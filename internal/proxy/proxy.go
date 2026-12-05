package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ab069/agentfw/internal/policy"
	"github.com/ab069/agentfw/internal/taint"
)

type Event struct {
	Timestamp time.Time
	Action    string
	Host      string
	Reason    string
	Tainted   bool
}

// Server is an egress HTTP/HTTPS CONNECT proxy enforcing domain allowlists,
// SSRF/IMDS protection, and taint-based egress lockdown.
type Server struct {
	cfg       *policy.Config
	tracker   *taint.Tracker
	sessionID uint64
	onEvent   func(Event)
	httpSrv   *http.Server
	listener  net.Listener
}

func NewServer(cfg *policy.Config, tracker *taint.Tracker, sessionID uint64, onEvent func(Event)) *Server {
	s := &Server{
		cfg:       cfg,
		tracker:   tracker,
		sessionID: sessionID,
		onEvent:   onEvent,
	}
	s.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

func (s *Server) Start(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("listen egress proxy %q: %w", addr, err)
	}
	s.listener = ln
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

func (s *Server) Close(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := extractHost(r)
	if host == "" {
		http.Error(w, "agentfw: missing host", http.StatusBadRequest)
		return
	}

	if err := s.checkAndTaint(host); err != nil {
		s.emit("BLOCK", host, err.Error())
		if s.cfg.IsEnforce() {
			http.Error(w, "agentfw blocked egress: "+err.Error(), http.StatusForbidden)
			return
		}
	} else {
		s.emit("ALLOW", host, "domain allowed")
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleForward(w, r)
}

func (s *Server) checkAndTaint(host string) error {
	if s.cfg.Network.BlockPrivateIPs {
		if err := verifyPublicHost(host); err != nil {
			return err
		}
	}

	tainted := s.tracker != nil && s.tracker.IsTainted(s.sessionID)
	if tainted {
		if !domainMatches(host, s.cfg.Taint.OnTaintAllowDomains) {
			return fmt.Errorf("domain %q blocked while session is TAINTED", host)
		}
		return nil
	}

	if len(s.cfg.Network.AllowDomains) > 0 && !domainMatches(host, s.cfg.Network.AllowDomains) {
		return fmt.Errorf("domain %q not in allow_domains", host)
	}

	// Flip to TAINTED if this domain is marked untrusted or outside core LLM APIs.
	if s.cfg.Taint.TriggerOnExternalFetch && s.tracker != nil {
		if domainMatches(host, s.cfg.Network.TaintOnDomains) ||
			(len(s.cfg.Taint.OnTaintAllowDomains) > 0 && !domainMatches(host, s.cfg.Taint.OnTaintAllowDomains)) {
			if s.tracker.MarkTainted(s.sessionID, "external egress to "+host) {
				s.emit("TAINT", host, "session marked TAINTED after external fetch")
			}
		}
	}

	return nil
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetConn, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = targetConn.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		_ = targetConn.Close()
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	go transfer(targetConn, clientConn)
	go transfer(clientConn, targetConn)
}

func (s *Server) handleForward(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) emit(action, host, reason string) {
	if s.onEvent == nil {
		return
	}
	tainted := s.tracker != nil && s.tracker.IsTainted(s.sessionID)
	s.onEvent(Event{
		Timestamp: time.Now(),
		Action:    action,
		Host:      host,
		Reason:    reason,
		Tainted:   tainted,
	})
}

func transfer(dst io.WriteCloser, src io.ReadCloser) {
	defer dst.Close()
	defer src.Close()
	_, _ = io.Copy(dst, src)
}

func extractHost(r *http.Request) string {
	target := r.Host
	if target == "" && r.URL != nil {
		target = r.URL.Host
	}
	if h, _, err := net.SplitHostPort(target); err == nil {
		return strings.ToLower(strings.TrimSpace(h))
	}
	return strings.ToLower(strings.TrimSpace(target))
}

func verifyPublicHost(host string) error {
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("private/link-local IP %s blocked", ip.String())
		}
		return nil
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(host, ".local") {
		return fmt.Errorf("local hostname %q blocked", host)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return fmt.Errorf("host %q resolved to blocked IP %s", host, ip.String())
		}
	}
	return nil
}

func isBlockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func domainMatches(host string, patterns []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := strings.TrimPrefix(p, "*")
			if strings.HasSuffix(host, suffix) || host == strings.TrimPrefix(suffix, ".") {
				return true
			}
			continue
		}
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

var ErrBlocked = errors.New("blocked by agentfw egress proxy")

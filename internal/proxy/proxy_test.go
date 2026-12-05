package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/ab069/agentfw/internal/policy"
	"github.com/ab069/agentfw/internal/taint"
)

func TestProxyBlocksIMDSAndTaintsOnExternalFetch(t *testing.T) {
	cfg := policy.Default()
	cfg.Network.AllowDomains = []string{"example.com", "api.openai.com"}
	cfg.Network.TaintOnDomains = []string{"example.com"}
	cfg.Taint.OnTaintAllowDomains = []string{"api.openai.com"}

	tracker := taint.NewTracker(nil)
	sid := tracker.NewSessionID()

	srv := NewServer(cfg, tracker, sid, nil)
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close(context.Background())

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// 1. IMDS must always be blocked.
	resp, err := client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for IMDS, got %d", resp.StatusCode)
	}

	// 2. Unlisted domain must be blocked.
	resp, err = client.Get("http://evil.invalid/steal")
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted domain, got %d", resp.StatusCode)
	}

	// 3. Direct checkAndTaint transitions session on untrusted external domain,
	// then blocks subsequent fetches to non-LLM domains.
	if err := srv.checkAndTaint("example.com"); err != nil {
		t.Fatalf("expected initial example.com fetch allowed, got %v", err)
	}
	if !tracker.IsTainted(sid) {
		t.Fatal("expected session to transition to TAINTED after fetching example.com")
	}
	if err := srv.checkAndTaint("example.com"); err == nil {
		t.Fatal("expected example.com to be blocked once session is TAINTED")
	}
	if err := srv.checkAndTaint("api.openai.com"); err != nil {
		t.Fatalf("expected LLM API allowed while TAINTED, got %v", err)
	}
}

func TestExtractHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodConnect, "https://api.github.com:443", nil)
	req.Host = "API.GITHUB.COM:443"
	if got := extractHost(req); got != "api.github.com" {
		t.Fatalf("got %q, want api.github.com", got)
	}
}

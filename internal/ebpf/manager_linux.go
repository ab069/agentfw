//go:build linux && !noebpf

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/ab069/agentfw/internal/policy"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Manager owns the loaded eBPF LSM/tracepoint objects and event ring buffer.
type Manager struct {
	objs   agentfwObjects
	links  []link.Link
	reader *ringbuf.Reader
}

// NewManager loads the compiled CO-RE eBPF objects, populates policy maps, and attaches hooks.
// Every process this agentfw process forks from then on, and all its descendants, joins sessionID.
func NewManager(cfg *policy.Config, proxyPort uint16, sessionID uint64) (*Manager, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	var objs agentfwObjects
	if err := loadAgentfwObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects (ensure kernel has CONFIG_BPF_LSM=y and lsm=...,bpf): %w", err)
	}

	m := &Manager{objs: objs}
	if err := m.ApplyPolicy(cfg, proxyPort, sessionID); err != nil {
		_ = m.Close()
		return nil, err
	}

	if err := m.attachHooks(); err != nil {
		_ = m.Close()
		return nil, err
	}

	rd, err := ringbuf.NewReader(m.objs.Events)
	if err != nil {
		_ = m.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	m.reader = rd
	return m, nil
}

func (m *Manager) attachHooks() error {
	lFork, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    "sched_process_fork",
		Program: m.objs.HandleFork,
	})
	if err != nil {
		return fmt.Errorf("attach sched_process_fork: %w", err)
	}
	m.links = append(m.links, lFork)

	// Raw tracepoints attach by name, without tracefs, so containers need no extra mounts.
	lExit, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    "sched_process_exit",
		Program: m.objs.HandleExit,
	})
	if err != nil {
		return fmt.Errorf("attach sched_process_exit: %w", err)
	}
	m.links = append(m.links, lExit)

	lExec, err := link.AttachLSM(link.LSMOptions{Program: m.objs.AgentfwBprmCheck})
	if err != nil {
		return fmt.Errorf("attach lsm/bprm_check_security: %w", err)
	}
	m.links = append(m.links, lExec)

	lFile, err := link.AttachLSM(link.LSMOptions{Program: m.objs.AgentfwFileOpen})
	if err != nil {
		return fmt.Errorf("attach lsm/file_open: %w", err)
	}
	m.links = append(m.links, lFile)

	lSock, err := link.AttachLSM(link.LSMOptions{Program: m.objs.AgentfwSocketConnect})
	if err != nil {
		return fmt.Errorf("attach lsm/socket_connect: %w", err)
	}
	m.links = append(m.links, lSock)

	return nil
}

func (m *Manager) ApplyPolicy(cfg *policy.Config, proxyPort uint16, sessionID uint64) error {
	// The fork hook recognizes agentfw by its PID within this PID namespace.
	var ns syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/pid", &ns); err != nil {
		return fmt.Errorf("stat pid namespace: %w", err)
	}
	var enforce uint8
	if cfg.IsEnforce() {
		enforce = 1
	}
	var blockPriv uint8
	if cfg.Network.BlockPrivateIPs {
		blockPriv = 1
	}
	pc := PolicyConfig{
		Enforce:                  enforce,
		BlockPrivateIPs:          blockPriv,
		BlockDirectEgressOnTaint: 1,
		ProxyPort:                proxyPort,
		LauncherTgid:             uint32(os.Getpid()),
		SessionID:                sessionID,
		PidnsDev:                 uint64(ns.Dev),
		PidnsIno:                 uint64(ns.Ino),
	}
	var zero uint32
	if err := m.objs.ConfigMap.Put(&zero, &pc); err != nil {
		return fmt.Errorf("update config_map: %w", err)
	}

	for name, flag := range cfg.ProtectedBasenames() {
		k := MakeNameKey(name)
		if err := m.objs.DenyFileMap.Put(&k, &flag); err != nil {
			return fmt.Errorf("populate deny_file_map (%s): %w", name, err)
		}
	}

	for bin, flag := range cfg.ExecBasenames() {
		k := MakeNameKey(bin)
		if err := m.objs.DenyExecMap.Put(&k, &flag); err != nil {
			return fmt.Errorf("populate deny_exec_map (%s): %w", bin, err)
		}
	}

	return nil
}

func (m *Manager) SetTaint(sessionID uint64, tainted bool) error {
	state := TaintClean
	if tainted {
		state = TaintExternal
	}
	return m.objs.SessionTaintMap.Put(&sessionID, &state)
}

func (m *Manager) StreamEvents(ctx context.Context, onEvent func(Event)) error {
	go func() {
		<-ctx.Done()
		if m.reader != nil {
			_ = m.reader.Close()
		}
	}()

	for {
		rec, err := m.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ev, err := DecodeEvent(rec.RawSample)
		if err != nil {
			continue
		}
		onEvent(ev)
	}
}

func (m *Manager) Close() error {
	var firstErr error
	if m.reader != nil {
		if err := m.reader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, l := range m.links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := m.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

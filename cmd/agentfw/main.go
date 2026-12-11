package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/ab069/agentfw/internal/ebpf"
	"github.com/ab069/agentfw/internal/mcp"
	"github.com/ab069/agentfw/internal/policy"
	"github.com/ab069/agentfw/internal/proxy"
	"github.com/ab069/agentfw/internal/sandbox"
	"github.com/ab069/agentfw/internal/taint"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	sub := os.Args[1]
	switch sub {
	case "version", "--version", "-v":
		fmt.Printf("agentfw %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	case "init":
		runInit()
	case "run":
		os.Exit(runWrapped(os.Args[2:]))
	case "mcp":
		os.Exit(runMCP(os.Args[2:]))
	case "proxy":
		os.Exit(runProxy(os.Args[2:]))
	default:
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `agentfw %s — Kernel-level runtime firewall & taint enforcement for AI agents

Usage:
  agentfw init                                Write starter agentfw.yaml
  agentfw run   [--policy FILE] -- <cmd...>   Run an AI agent under eBPF/Landlock + taint proxy
  agentfw mcp   [--policy FILE] -- <cmd...>   Wrap a stdio MCP server with poisoning + taint checks
  agentfw proxy [--policy FILE] [--listen ADDR] Run standalone egress firewall proxy
  agentfw version                             Print version
`, version)
}

func runInit() {
	const target = "agentfw.yaml"
	if _, err := os.Stat(target); err == nil {
		fmt.Fprintf(os.Stderr, "agentfw: %s already exists\n", target)
		os.Exit(1)
	}
	sample, err := os.ReadFile("agentfw.example.yaml")
	if err != nil {
		sample = []byte(`version: 1
mode: enforce

filesystem:
  allow_rw:
    - "${PWD}"
    - "/tmp"
  deny_always:
    - "${HOME}/.ssh"
    - "${HOME}/.aws"
    - "${HOME}/.kube"
  deny_on_taint:
    - ".env"
    - ".env.*"

exec:
  deny_always:
    - "nc"
    - "ncat"
    - "socat"
  deny_on_taint:
    - "curl"
    - "wget"
    - "ssh"

network:
  allow_domains:
    - "api.anthropic.com"
    - "api.openai.com"
    - "github.com"
    - "registry.npmjs.org"
  taint_on_domains:
    - "github.com"
  block_private_ips: true

taint:
  trigger_on_external_fetch: true
  trigger_on_untrusted_mcp: true
  on_taint_allow_domains:
    - "api.anthropic.com"
    - "api.openai.com"

mcp:
  scan_tool_poisoning: true
  block_poisoned_tools: true
`)
	}
	if err := os.WriteFile(target, sample, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "agentfw: write %s: %v\n", target, err)
		os.Exit(1)
	}
	fmt.Printf("Created %s\n", target)
}

func runWrapped(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	policyPath := fs.String("policy", defaultPolicyPath(), "path to agentfw.yaml")
	useLandlock := fs.Bool("landlock", false, "also confine the agent with Landlock (rootless filesystem allow-list)")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "agentfw run: missing command after --")
		return 2
	}

	cfg, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw: %v\n", err)
		return 1
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var mgr *ebpf.Manager
	tracker := taint.NewTracker(func(sid uint64, reason string) {
		fmt.Fprintf(os.Stderr, "[agentfw] TAINT FLIP session=%d reason=%q\n", sid, reason)
		if mgr != nil {
			_ = mgr.SetTaint(sid, true)
		}
	})
	sid := tracker.NewSessionID()

	srv := proxy.NewServer(cfg, tracker, sid, func(ev proxy.Event) {
		fmt.Fprintf(os.Stderr, "[agentfw/proxy] %s host=%s tainted=%v (%s)\n", ev.Action, ev.Host, ev.Tainted, ev.Reason)
	})
	proxyAddr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw: %v\n", err)
		return 1
	}
	defer srv.Close(context.Background())

	var proxyPort uint16
	_, _ = fmt.Sscanf(proxyAddr, "127.0.0.1:%d", &proxyPort)

	mgr, ebpfErr := ebpf.NewManager(cfg, proxyPort, sid)
	if ebpfErr != nil {
		if cfg.IsEnforce() && !*useLandlock {
			fmt.Fprintf(os.Stderr, "agentfw: eBPF LSM unavailable (%v); refusing to run in enforce mode with no kernel enforcement. Pass --landlock for the rootless filesystem sandbox, or set mode: audit.\n", ebpfErr)
			return 1
		}
		fmt.Fprintf(os.Stderr, "[agentfw] eBPF LSM unavailable (%v) — file deny, exec and socket rules are off\n", ebpfErr)
	} else {
		defer mgr.Close()
		fmt.Fprintf(os.Stderr, "[agentfw] eBPF LSM active (mode=%s, proxy=%s)\n", cfg.Mode, proxyAddr)
		go func() {
			_ = mgr.StreamEvents(ctx, func(ev ebpf.Event) {
				fmt.Fprintln(os.Stderr, ev.FormatLine())
			})
		}()
	}

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	proxyURL := "http://" + proxyAddr
	cmd.Env = append(os.Environ(),
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"https_proxy="+proxyURL,
		"AGENTFW_SESSION="+fmt.Sprintf("%d", sid),
	)

	if *useLandlock {
		err = startWithLandlock(cmd, cfg)
	} else {
		err = cmd.Start()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw: start %q: %v\n", cmdArgs[0], err)
		return 1
	}

	if err := cmd.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

func startWithLandlock(cmd *exec.Cmd, cfg *policy.Config) error {
	started := make(chan error, 1)
	go func() {
		// Landlock restricts the calling OS thread. Fork the child on that same
		// thread and let it retire when this goroutine returns.
		runtime.LockOSThread()
		if err := sandbox.ApplyLandlock(cfg); err != nil {
			if cfg.IsEnforce() {
				started <- fmt.Errorf("Landlock unavailable, refusing to run in enforce mode: %w", err)
				return
			}
			fmt.Fprintf(os.Stderr, "[agentfw] Landlock skipped: %v\n", err)
		} else {
			fmt.Fprintln(os.Stderr, "[agentfw] Landlock sandbox active")
		}
		started <- cmd.Start()
	}()
	return <-started
}

func runMCP(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	policyPath := fs.String("policy", defaultPolicyPath(), "path to agentfw.yaml")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "agentfw mcp: missing server command after --")
		return 2
	}

	cfg, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw: %v\n", err)
		return 1
	}

	tracker := taint.NewTracker(nil)
	sid := tracker.NewSessionID()

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stderr = os.Stderr
	srvIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw mcp: stdin pipe: %v\n", err)
		return 1
	}
	srvOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw mcp: stdout pipe: %v\n", err)
		return 1
	}

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "agentfw mcp: start %q: %v\n", cmdArgs[0], err)
		return 1
	}

	proxyErr := mcp.ProxyStreams(cfg, tracker, sid, os.Stdin, srvIn, srvOut, os.Stdout, func(msg string) {
		fmt.Fprintln(os.Stderr, msg)
	})
	_ = srvIn.Close()
	_ = cmd.Wait()
	if proxyErr != nil {
		return 1
	}
	return 0
}

func runProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	policyPath := fs.String("policy", defaultPolicyPath(), "path to agentfw.yaml")
	listenAddr := fs.String("listen", "127.0.0.1:8899", "listen address")
	_ = fs.Parse(args)

	cfg, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw: %v\n", err)
		return 1
	}

	tracker := taint.NewTracker(nil)
	sid := tracker.NewSessionID()
	srv := proxy.NewServer(cfg, tracker, sid, func(ev proxy.Event) {
		fmt.Fprintf(os.Stderr, "[agentfw/proxy] %s host=%s tainted=%v (%s)\n", ev.Action, ev.Host, ev.Tainted, ev.Reason)
	})
	addr, err := srv.Start(*listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentfw: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "[agentfw/proxy] listening on %s (mode=%s)\n", addr, cfg.Mode)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Close(ctx)
	return 0
}

func defaultPolicyPath() string {
	if _, err := os.Stat("agentfw.yaml"); err == nil {
		return "agentfw.yaml"
	}
	return ""
}

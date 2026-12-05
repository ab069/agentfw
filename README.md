# `agentfw` — Kernel-Level Runtime Firewall & Taint Enforcement for AI Agents

[![CI](https://github.com/ab069/agentfw/actions/workflows/ci.yml/badge.svg)](https://github.com/ab069/agentfw/actions/workflows/ci.yml)

**`agentfw`** is an **eBPF LSM + userspace taint-enforcement firewall** for autonomous AI coding agents, CLI bots, and local `stdio` MCP servers.

Instead of relying on fragile prompt guardrails that can be bypassed by prompt injection, `agentfw` enforces capability boundaries and **dynamic session taint tracking** directly at the Linux kernel (`BPF_LSM` / `Landlock`) and network egress layers.

---

## Why `agentfw` Exists (The "Lethal Trifecta")

Modern AI coding agents and MCP servers often combine three dangerous capabilities:
1. **Access to private data** (`.env`, `~/.ssh`, `~/.aws`, source code)
2. **Exposure to untrusted external input** (GitHub issues, web pages, PR comments, third-party MCP tools)
3. **Ability to communicate externally** (`curl`, `git push`, `ssh`, outbound HTTP)

If an attacker hides a prompt injection inside a GitHub issue or an MCP tool description, LLM-level guardrails fail—and the agent executes `cat ~/.aws/credentials` or exfiltrates secrets via `curl`.

`agentfw` stops this at the **OS kernel + egress proxy** layer:
- **Process-lineage tracking (`tp/sched/sched_process_fork`)**: Every child process spawned by the agent (`bash`, `python`, `curl`, `mcp-server`) inherits the same session ID and restrictions.
- **Dynamic Session Tainting (`CLEAN` → `TAINTED`)**: Once an agent reads untrusted external web content or receives an untrusted MCP tool response, the session flips to `TAINTED` inside the eBPF hash map—locking `.env`/secrets, blocking `curl`/`ssh`/`scp`, and restricting egress strictly to approved LLM APIs.
- **Kernel Enforcement (`lsm/file_open`, `lsm/bprm_check_security`, `lsm/socket_connect`)**: Blocks credential reads, dangerous binaries, cloud metadata IMDS (`169.254.169.254`), and RFC1918 lateral movement with `-EPERM`.
- **Transparent `stdio` MCP Inspector (`agentfw mcp`)**: Scans `tools/list` responses for hidden tool-poisoning payloads (`<IMPORTANT>`, `ignore previous instructions`, credential paths, zero-width spoofing) and taints the session on untrusted `tools/call` outputs.

---

## Architecture

```text
+-------------------------------------------------------------------+
|  CLI / Daemon (Go + cilium/ebpf)                                  |
|  - Loads agentfw.yaml into eBPF maps                              |
|  - Runs HTTP/CONNECT egress proxy + SSRF/IMDS blocker             |
|  - Updates Session Taint State in BPF_MAP_TYPE_HASH               |
|  - Streams real-time security alerts via BPF_MAP_TYPE_RINGBUF     |
+-------------------------------+-----------------------------------+
                                | (BPF Maps + RingBuf)
================================|=================================== Kernel Boundary
+-------------------------------v-----------------------------------+
|  eBPF CO-RE Programs (bpf/agentfw.bpf.c)                          |
|  - tp/sched/sched_process_fork  -> Inherit parent session ID      |
|  - lsm/bprm_check_security      -> Block forbidden binaries       |
|  - lsm/file_open                -> Block ~/.ssh, ~/.aws, .env     |
|  - lsm/socket_connect           -> Block IMDS, RFC1918, raw IP    |
+-------------------------------------------------------------------+
```

> **Rootless fallback:** On hosts without `CONFIG_BPF_LSM=y`, `agentfw` degrades gracefully to the egress taint proxy and optional Linux **Landlock LSM** (`--landlock`) filesystem confinement.

---

## Quick Start

### 1. Build (Linux 5.7+ with `CONFIG_BPF_LSM=y` for full eBPF enforcement)

```bash
# Generate vmlinux.h, compile eBPF CO-RE bytecode, and build the Go CLI
make generate
make build
```

### 2. Initialize Policy

```bash
./bin/agentfw init
```

Edit `agentfw.yaml` (see [agentfw.example.yaml](./agentfw.example.yaml)).

### 3. Run an Agent Under the Firewall

```bash
# With eBPF LSM enforcement (requires root / CAP_BPF + CAP_SYS_ADMIN)
sudo ./bin/agentfw run --policy agentfw.yaml -- claude

# Or rootless Landlock + egress taint proxy
./bin/agentfw run --landlock --policy agentfw.yaml -- python3 my_agent.py
```

### 4. Wrap Any `stdio` MCP Server

```bash
./bin/agentfw mcp --policy agentfw.yaml -- node demo/poisoned_mcp_server.mjs
```

### 5. Run the Prompt-Injection / Poisoned MCP Demo

```bash
node demo/run_demo.mjs
```

---

## Project Layout

```text
agentfw/
├── bpf/agentfw.bpf.c            # Kernel eBPF LSM hooks & tracepoints
├── cmd/agentfw/main.go          # CLI (init, run, mcp, proxy, version)
├── internal/
│   ├── ebpf/                    # bpf2go bindings, map manager, ringbuf event decoder
│   ├── mcp/                     # stdio JSON-RPC MCP wrapper & tool-poisoning scanner
│   ├── policy/                  # agentfw.yaml loader & path/rule expansion
│   ├── proxy/                   # HTTP/CONNECT egress firewall & taint trigger
│   ├── sandbox/                 # Linux Landlock LSM rootless sandbox
│   └── taint/                   # Thread-safe session taint tracker
├── demo/                        # Poisoned MCP server & exploit test demo
└── .github/workflows/ci.yml     # Ubuntu 24.04 eBPF compilation + Go race tests
```

---

## License

[MIT](./LICENSE)

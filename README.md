# `agentfw` — Kernel-Level Runtime Firewall & Taint Enforcement for AI Agents

[![CI](https://github.com/ab069/agentfw/actions/workflows/ci.yml/badge.svg)](https://github.com/ab069/agentfw/actions/workflows/ci.yml)

**`agentfw`** is an **eBPF LSM + userspace taint-enforcement firewall** for autonomous AI coding agents, CLI bots, and local `stdio` MCP servers.

Instead of relying on fragile prompt guardrails that can be bypassed by prompt injection, `agentfw` enforces capability boundaries and **dynamic session taint tracking** directly at the Linux kernel (`BPF_LSM` / `Landlock`) and network egress layers.

---

## Try one allowed and one blocked file read

Use a Linux x86-64 or arm64 machine with Landlock enabled (kernel 5.13 or later),
Go 1.23 or later, Make, and Python 3 at `/usr/bin/python3`. Run as your normal user.

```sh
git clone https://github.com/ab069/agentfw.git
cd agentfw
make demo-files
```

Look for these two lines:

```text
ALLOW allowed/sample.txt (read public sample)
BLOCK private/sample.txt (permission denied)
```

The demo creates two readable files in a temporary directory. It runs Python
through `agentfw run --landlock` with only the `allowed/` fixture directory in
`filesystem.allow_rw`. The same process reads the first file and receives
`EACCES` from Linux on the second. An unexpected result exits with an error.
If the CLI refuses to run because Landlock is unavailable, check that your
kernel and execution environment enable Landlock. The script removes its
fixtures on exit.

`make demo-files` builds a separate Landlock-only binary so you can try the
filesystem policy without installing an eBPF toolchain. For the full build,
see [Quick Start](#quick-start).

---

## Why `agentfw` Exists (The "Lethal Trifecta")

Modern AI coding agents and MCP servers often combine three dangerous capabilities:
1. **Access to private data** (`.env`, `~/.ssh`, `~/.aws`, source code)
2. **Exposure to untrusted external input** (GitHub issues, web pages, PR comments, third-party MCP tools)
3. **Ability to communicate externally** (`curl`, `git push`, `ssh`, outbound HTTP)

If an attacker hides a prompt injection inside a GitHub issue or an MCP tool description, LLM-level guardrails fail—and the agent executes `cat ~/.aws/credentials` or exfiltrates secrets via `curl`.

`agentfw` stops this at the **OS kernel + egress proxy** layer:
- **Process-lineage tracking (`raw_tp/sched_process_fork`)**: Every child process spawned by the agent (`bash`, `python`, `curl`, `mcp-server`) inherits the same session ID and restrictions.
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
|  - raw_tp/sched_process_fork    -> Inherit parent session ID      |
|  - lsm/bprm_check_security      -> Block forbidden binaries       |
|  - lsm/file_open                -> Block ~/.ssh, ~/.aws, .env     |
|  - lsm/socket_connect           -> Block IMDS, RFC1918, raw IP    |
+-------------------------------------------------------------------+
```

> **Fails closed:** In `mode: enforce`, `agentfw run` refuses to start the agent when the eBPF LSM cannot load, unless you pass `--landlock`. That flag confines the agent's files to `filesystem.allow_rw` with Linux **Landlock** (no root needed). Without eBPF, file deny, exec and socket rules are off and only Landlock and the egress proxy apply. When eBPF does load, `--landlock` adds Landlock on top.

---

## Quick Start

### 1. Build (Linux 5.7+ with `CONFIG_BPF_LSM=y` for full eBPF enforcement)

The kernel must also have `bpf` in its active LSM list. Check with
`cat /sys/kernel/security/lsm`. If `bpf` is missing, add it to the `lsm=` kernel
boot parameter (on WSL2, `kernelCommandLine` in `.wslconfig`). To run agentfw
inside a container, start the container with `--privileged`.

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

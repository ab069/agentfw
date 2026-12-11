//go:build ignore

// SPDX-License-Identifier: MIT
// Kernel-level runtime firewall and session taint enforcement for AI agents.

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define EPERM 1
#define AF_INET 2
#define AF_INET6 10

#define TASK_COMM_LEN 16
#define MAX_NAME_LEN 32
#define MAX_DETAIL_LEN 64

#define TAINT_CLEAN 0
#define TAINT_EXTERNAL 1

#define HOOK_FORK 1
#define HOOK_EXEC 2
#define HOOK_FILE_OPEN 3
#define HOOK_SOCKET_CONNECT 4

#define ACTION_ALLOW 0
#define ACTION_AUDIT 1
#define ACTION_BLOCK 2

#define RULE_ALWAYS_DENY 1
#define RULE_DENY_ON_TAINT 2

struct policy_config {
	__u8 enforce;
	__u8 block_private_ips;
	__u8 block_direct_egress_on_taint;
	__u8 reserved;
	__u16 proxy_port;
	__u16 pad;
	/* agentfw's own tgid inside its PID namespace; processes it forks join session_id. */
	__u32 launcher_tgid;
	__u32 pad2;
	__u64 session_id;
	__u64 pidns_dev;
	__u64 pidns_ino;
};

struct name_key {
	char name[MAX_NAME_LEN];
};

struct agentfw_event {
	__u64 timestamp_ns;
	__u64 session_id;
	__u32 pid;
	__u32 ppid;
	__u8 taint_state;
	__u8 hook;
	__u8 action;
	__u8 pad;
	char comm[TASK_COMM_LEN];
	char detail[MAX_DETAIL_LEN];
};

struct scratch_buf {
	char name[MAX_NAME_LEN];
	char parent[MAX_NAME_LEN];
};

/* Maps PID -> root session_id (0 = untracked). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} pid_session_map SEC(".maps");

/* Maps session_id -> taint state (0 = CLEAN, 1 = TAINTED). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} session_taint_map SEC(".maps");

/* Single-element global policy configuration. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct policy_config);
} config_map SEC(".maps");

/* Protected file/directory basenames -> rule flags (RULE_*). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct name_key);
	__type(value, __u8);
} deny_file_map SEC(".maps");

/* Protected binary basenames -> rule flags (RULE_*). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct name_key);
	__type(value, __u8);
} deny_exec_map SEC(".maps");

/* Per-CPU scratch space to keep stack usage well under 512 bytes. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch_buf);
} scratch_map SEC(".maps");

/* Ring buffer for streaming security events to userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline __u64 get_session_id(__u32 pid)
{
	__u64 *sid = bpf_map_lookup_elem(&pid_session_map, &pid);
	if (!sid)
		return 0;
	return *sid;
}

static __always_inline __u8 get_taint_state(__u64 session_id)
{
	__u8 *taint = bpf_map_lookup_elem(&session_taint_map, &session_id);
	if (!taint)
		return TAINT_CLEAN;
	return *taint;
}

static __always_inline struct policy_config *get_config(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&config_map, &zero);
}

static __always_inline void emit_event(__u64 session_id, __u32 pid, __u8 taint,
				       __u8 hook, __u8 action, const char *detail)
{
	struct agentfw_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return;

	__builtin_memset(ev, 0, sizeof(*ev));
	ev->timestamp_ns = bpf_ktime_get_ns();
	ev->session_id = session_id;
	ev->pid = pid;
	ev->taint_state = taint;
	ev->hook = hook;
	ev->action = action;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (task) {
		ev->ppid = BPF_CORE_READ(task, real_parent, tgid);
	}
	bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

	if (detail) {
		bpf_probe_read_kernel_str(&ev->detail, sizeof(ev->detail), detail);
	}

	bpf_ringbuf_submit(ev, 0);
}

/* Extract the basename of a path string into out[MAX_NAME_LEN]. */
static __always_inline void extract_basename(const char *path, char *out)
{
	__builtin_memset(out, 0, MAX_NAME_LEN);
	if (!path)
		return;

	char full[64];
	__builtin_memset(full, 0, sizeof(full));
	long n = bpf_probe_read_kernel_str(full, sizeof(full), path);
	if (n <= 1)
		return;

	int last_slash = -1;
	#pragma unroll
	for (int i = 0; i < 63; i++) {
		if (full[i] == '\0')
			break;
		if (full[i] == '/')
			last_slash = i;
	}

	int start = last_slash + 1;
	#pragma unroll
	for (int j = 0; j < MAX_NAME_LEN - 1; j++) {
		int idx = start + j;
		if (idx < 0 || idx >= 63)
			break;
		char c = full[idx];
		out[j] = c;
		if (c == '\0')
			break;
	}
}

static __always_inline int rule_triggers(__u8 rule, __u8 taint)
{
	if (rule == RULE_ALWAYS_DENY)
		return 1;
	if (rule == RULE_DENY_ON_TAINT && taint == TAINT_EXTERNAL)
		return 1;
	return 0;
}

/*
 * Session for a process forked by agentfw itself, else 0. The kernel works in
 * global PIDs, but inside a container agentfw only knows its namespaced PID,
 * so match the current task by its tgid within agentfw's PID namespace.
 */
static __always_inline __u64 launcher_session(void)
{
	struct policy_config *cfg = get_config();
	struct bpf_pidns_info ns = {};

	if (!cfg || !cfg->session_id)
		return 0;
	if (bpf_get_ns_current_pid_tgid(cfg->pidns_dev, cfg->pidns_ino, &ns, sizeof(ns)))
		return 0;
	return ns.tgid == cfg->launcher_tgid ? cfg->session_id : 0;
}

SEC("raw_tp/sched_process_fork")
int handle_fork(struct bpf_raw_tracepoint_args *ctx)
{
	/* Read the tasks directly so the trace event's string layout can vary. */
	struct task_struct *parent = (struct task_struct *)ctx->args[0];
	struct task_struct *child = (struct task_struct *)ctx->args[1];
	__u32 child_pid = BPF_CORE_READ(child, pid);

	/* A new thread is covered by its process's entry, which is keyed by tgid. */
	if (child_pid != BPF_CORE_READ(child, tgid))
		return 0;

	/* Any thread of a tracked process may fork, so look the parent up by tgid. */
	__u64 session_id = get_session_id(BPF_CORE_READ(parent, tgid));
	if (!session_id)
		session_id = launcher_session();
	if (!session_id)
		return 0;

	bpf_map_update_elem(&pid_session_map, &child_pid, &session_id, BPF_ANY);

	__u8 taint = get_taint_state(session_id);
	emit_event(session_id, child_pid, taint, HOOK_FORK, ACTION_ALLOW, child->comm);
	return 0;
}

SEC("raw_tp/sched_process_exit")
int handle_exit(struct bpf_raw_tracepoint_args *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	/* This fires for every thread; untrack only when the last one exits. */
	if (BPF_CORE_READ(task, signal, live.counter))
		return 0;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	bpf_map_delete_elem(&pid_session_map, &pid);
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(agentfw_bprm_check, struct linux_binprm *bprm)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 session_id = get_session_id(pid);
	if (!session_id)
		return 0;

	__u32 zero = 0;
	struct scratch_buf *buf = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!buf)
		return 0;

	const char *filename = BPF_CORE_READ(bprm, filename);
	extract_basename(filename, buf->name);

	struct name_key key = {};
	__builtin_memcpy(key.name, buf->name, MAX_NAME_LEN);

	__u8 *rule = bpf_map_lookup_elem(&deny_exec_map, &key);
	if (!rule)
		return 0;

	__u8 taint = get_taint_state(session_id);
	if (!rule_triggers(*rule, taint))
		return 0;

	struct policy_config *cfg = get_config();
	__u8 enforce = cfg ? cfg->enforce : 1;
	__u8 action = enforce ? ACTION_BLOCK : ACTION_AUDIT;

	emit_event(session_id, pid, taint, HOOK_EXEC, action, buf->name);
	return enforce ? -EPERM : 0;
}

SEC("lsm/file_open")
int BPF_PROG(agentfw_file_open, struct file *file)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 session_id = get_session_id(pid);
	if (!session_id)
		return 0;

	__u32 zero = 0;
	struct scratch_buf *buf = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!buf)
		return 0;

	struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	if (!dentry)
		return 0;

	__builtin_memset(buf, 0, sizeof(*buf));
	const unsigned char *dname = BPF_CORE_READ(dentry, d_name.name);
	bpf_probe_read_kernel_str(buf->name, sizeof(buf->name), dname);

	struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
	if (parent) {
		const unsigned char *pname = BPF_CORE_READ(parent, d_name.name);
		bpf_probe_read_kernel_str(buf->parent, sizeof(buf->parent), pname);
	}

	__u8 taint = get_taint_state(session_id);
	__u8 matched_rule = 0;
	const char *matched_label = buf->name;

	struct name_key key = {};
	__builtin_memcpy(key.name, buf->name, MAX_NAME_LEN);
	__u8 *r1 = bpf_map_lookup_elem(&deny_file_map, &key);
	if (r1 && rule_triggers(*r1, taint)) {
		matched_rule = *r1;
		matched_label = buf->name;
	}

	if (!matched_rule) {
		__builtin_memset(&key, 0, sizeof(key));
		__builtin_memcpy(key.name, buf->parent, MAX_NAME_LEN);
		__u8 *r2 = bpf_map_lookup_elem(&deny_file_map, &key);
		if (r2 && rule_triggers(*r2, taint)) {
			matched_rule = *r2;
			matched_label = buf->parent;
		}
	}

	if (!matched_rule)
		return 0;

	struct policy_config *cfg = get_config();
	__u8 enforce = cfg ? cfg->enforce : 1;
	__u8 action = enforce ? ACTION_BLOCK : ACTION_AUDIT;

	emit_event(session_id, pid, taint, HOOK_FILE_OPEN, action, matched_label);
	return enforce ? -EPERM : 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(agentfw_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 session_id = get_session_id(pid);
	if (!session_id)
		return 0;

	if (!address || addrlen < sizeof(struct sockaddr_in))
		return 0;

	__u16 family = BPF_CORE_READ(address, sa_family);
	if (family != AF_INET)
		return 0;

	struct sockaddr_in *addr4 = (struct sockaddr_in *)address;
	__u32 raw_ip = BPF_CORE_READ(addr4, sin_addr.s_addr);
	__u32 ip = bpf_ntohl(raw_ip);
	__u16 port = bpf_ntohs(BPF_CORE_READ(addr4, sin_port));

	/* Always allow loopback proxy connections (127.0.0.0/8). */
	if ((ip & 0xFF000000) == 0x7F000000)
		return 0;

	struct policy_config *cfg = get_config();
	__u8 enforce = cfg ? cfg->enforce : 1;
	__u8 taint = get_taint_state(session_id);

	/* 1. Always block cloud metadata IP 169.254.169.254 (link-local 169.254.0.0/16). */
	if ((ip & 0xFFFF0000) == 0xA9FE0000) {
		__u8 action = enforce ? ACTION_BLOCK : ACTION_AUDIT;
		emit_event(session_id, pid, taint, HOOK_SOCKET_CONNECT, action, "169.254.x.x (IMDS)");
		return enforce ? -EPERM : 0;
	}

	/* 2. Block private RFC1918 networks if configured. */
	if (cfg && cfg->block_private_ips) {
		int is_private = ((ip & 0xFF000000) == 0x0A000000) || /* 10.0.0.0/8 */
				 ((ip & 0xFFF00000) == 0xAC100000) || /* 172.16.0.0/12 */
				 ((ip & 0xFFFF0000) == 0xC0A80000);   /* 192.168.0.0/16 */
		if (is_private) {
			__u8 action = enforce ? ACTION_BLOCK : ACTION_AUDIT;
			emit_event(session_id, pid, taint, HOOK_SOCKET_CONNECT, action, "RFC1918 private egress");
			return enforce ? -EPERM : 0;
		}
	}

	/* 3. When tainted, block direct non-loopback sockets (force through proxy). */
	if (taint == TAINT_EXTERNAL && cfg && cfg->block_direct_egress_on_taint) {
		if (!cfg->proxy_port || port != cfg->proxy_port) {
			__u8 action = enforce ? ACTION_BLOCK : ACTION_AUDIT;
			emit_event(session_id, pid, taint, HOOK_SOCKET_CONNECT, action, "tainted direct egress");
			return enforce ? -EPERM : 0;
		}
	}

	return 0;
}

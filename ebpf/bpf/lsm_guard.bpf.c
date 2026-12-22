// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
/*
 * CR Monban LSM guard (BPF LSM, needs "bpf" in the kernel lsm= list).
 *
 * Part 1, self-protection. Stops anyone outside Monban from
 *   - sending signals to Monban                 (task_kill)
 *   - ptracing Monban or reading its memory     (ptrace_access_check)
 *   - opening Monban's files for write          (file_open)
 *   - deleting or renaming over those files     (inode_unlink, inode_rename)
 *   - using bpf() at all while bpf is locked    (bpf)
 * The last one keeps an attacker with root from deleting entries in these
 * maps, detaching programs, or loading an eBPF rootkit.
 *
 * Part 2, host flow guard (per-host tier).
 *   - socket_connect  ties every outbound IPv4/IPv6 connect to pid, comm,
 *                     parent comm and cgroup. A cgroup with a policy entry
 *                     may only connect to destinations in its allowlist.
 *   - bprm_check_security reports every exec with the parent comm, so user
 *                     space can flag "nginx started sh" style events.
 *
 * Trust comes from two places.
 *   - crmonban_trusted_cgroups, a cgroup v2 id. Every process in that cgroup
 *     or any cgroup below it is covered, so it survives Monban restarts and
 *     covers bpftool children. Put Monban and this loader in their own slice
 *     (crmonban.slice) and trust the slice, because systemd makes a new
 *     service cgroup, with a new id, every time a service restarts.
 *   - crmonban_protected_pids, single pids, and direct children of protected ones.
 * Writes to cgroup files (cgroup.procs, cgroup.kill, cgroup.freeze and so on)
 * of a trusted cgroup or below it are denied to everyone else, so nobody can
 * move a process into the trusted cgroup, or freeze or kill Monban through it.
 * Signals from the kernel itself (tty Ctrl-C, OOM killer) never reach this hook.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define AF_INET 2
#define AF_INET6 10
#define FMODE_WRITE 0x2
#define CGROUP2_SUPER_MAGIC 0x63677270
#define MAX_CG_DEPTH 8   /* levels walked up from a cgroup to look for a trusted one */

struct guard_cfg {
	__u32 enforce_tamper;  /* 1 = deny tamper attempts, 0 = report only */
	__u32 lock_bpf;        /* 1 = only trusted processes may call bpf() */
	__u32 report_exec;     /* 1 = send exec events */
	__u32 report_connect;  /* 1 = send an event for every connect */
};

struct inode_key {
	__u64 ino;
	__u32 dev;   /* kernel dev_t, (major << 20) | minor */
	__u32 pad;
};

struct conn_key {
	__u64 cgroup_id;
	__u8 addr[16];   /* v4 uses the first 4 bytes, rest zero. all zero = any address */
	__u16 port;      /* host byte order, 0 = any port */
	__u16 family;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_cfg);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_guard_cfg SEC(".maps");

/* tgids. Value 1 = protected and trusted (Monban, the loader).
 * Value 2 = trusted only (pid 1, so systemctl stop and systemd's own bpf() use still work). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_protected_pids SEC(".maps");

/* cgroup v2 ids. Value 1 = protected and trusted, 2 = trusted only. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_trusted_cgroups SEC(".maps");

/* Monban binary, config, rules, database, and the pinned map files. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_protected_inodes SEC(".maps");

/* cgroups under connect policy. Value 1 = enforce, 2 = report denials only. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_conn_policy SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct conn_key);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_conn_allow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_guard_events SEC(".maps");

static __always_inline struct guard_cfg *cfg(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&crmonban_guard_cfg, &zero);
}

static __always_inline __u8 pid_flag(__u32 tgid)
{
	__u8 *v = bpf_map_lookup_elem(&crmonban_protected_pids, &tgid);
	return v ? *v : 0;
}

/*
 * Walk from a cgroup up to the root. Returns the flag of the closest trusted
 * ancestor (1 or 2), or 0. Uses css.parent, which has the same name on all
 * kernels we care about (kernfs_node.parent was renamed in 6.15).
 */
static __always_inline __u8 cgroup_flag(struct cgroup *cg)
{
#pragma unroll
	for (int i = 0; i < MAX_CG_DEPTH; i++) {
		if (!cg)
			return 0;
		__u64 id = BPF_CORE_READ(cg, kn, id);
		__u8 *v = bpf_map_lookup_elem(&crmonban_trusted_cgroups, &id);
		if (v)
			return *v;
		struct cgroup_subsys_state *parent = BPF_CORE_READ(cg, self.parent);
		if (!parent)
			return 0;
		cg = BPF_CORE_READ(parent, cgroup);
	}
	return 0;
}

static __always_inline __u8 task_cgroup_flag(struct task_struct *t)
{
	return cgroup_flag(BPF_CORE_READ(t, cgroups, dfl_cgrp));
}

/* Target of a signal or ptrace is Monban. */
static __always_inline int task_protected(struct task_struct *t)
{
	if (pid_flag(BPF_CORE_READ(t, tgid)) == 1)
		return 1;
	return task_cgroup_flag(t) == 1;
}

/* The caller is Monban, something else trusted, or a direct child of Monban. */
static __always_inline int caller_trusted(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	if (pid_flag(BPF_CORE_READ(t, tgid)))
		return 1;
	if (task_cgroup_flag(t))
		return 1;
	return pid_flag(BPF_CORE_READ(t, real_parent, tgid)) == 1;
}

static __always_inline void fill_task(struct guard_event *e)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	__u64 pt = bpf_get_current_pid_tgid();
	e->pid = pt >> 32;
	e->ppid = BPF_CORE_READ(t, real_parent, tgid);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->ts_ns = bpf_ktime_get_ns();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	BPF_CORE_READ_STR_INTO(&e->pcomm, t, real_parent, comm);
}

/* Report a tamper attempt and return the verdict. */
static __always_inline int tamper(__u16 kind)
{
	struct guard_event *e = bpf_ringbuf_reserve(&crmonban_guard_events, sizeof(*e), 0);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		e->type = EV_TAMPER;
		e->detail = kind;
		fill_task(e);
		bpf_ringbuf_submit(e, 0);
	}
	struct guard_cfg *c = cfg();
	return (c && c->enforce_tamper) ? -EPERM : 0;
}

static __always_inline int inode_protected(struct inode *inode)
{
	if (!inode)
		return 0;
	struct inode_key k = {};
	k.ino = BPF_CORE_READ(inode, i_ino);
	k.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	return bpf_map_lookup_elem(&crmonban_protected_inodes, &k) != NULL;
}

/*
 * A write to a file in cgroupfs whose directory is a trusted cgroup or below
 * one. On cgroup v2 a directory's inode number is the cgroup id.
 */
static __always_inline int trusted_cgroup_file(struct file *file)
{
	if (BPF_CORE_READ(file, f_inode, i_sb, s_magic) != CGROUP2_SUPER_MAGIC)
		return 0;
	struct dentry *d = BPF_CORE_READ(file, f_path.dentry, d_parent);
#pragma unroll
	for (int i = 0; i < MAX_CG_DEPTH; i++) {
		if (!d)
			return 0;
		__u64 id = BPF_CORE_READ(d, d_inode, i_ino);
		if (bpf_map_lookup_elem(&crmonban_trusted_cgroups, &id))
			return 1;
		struct dentry *up = BPF_CORE_READ(d, d_parent);
		if (up == d)  /* reached the root */
			return 0;
		d = up;
	}
	return 0;
}

/* ---------- self-protection ---------- */

SEC("lsm/task_kill")
int BPF_PROG(crmonban_task_kill, struct task_struct *p, struct kernel_siginfo *info,
	     int sig, const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	if (sig == 0)  /* existence check, harmless */
		return 0;
	if (!task_protected(p))
		return 0;
	if (caller_trusted())
		return 0;
	return tamper(T_SIGNAL);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(crmonban_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	if (ret)
		return ret;
	if (!task_protected(child))
		return 0;
	if (caller_trusted())
		return 0;
	return tamper(T_PTRACE);
}

SEC("lsm/file_open")
int BPF_PROG(crmonban_file_open, struct file *file, int ret)
{
	if (ret)
		return ret;
	if (!(BPF_CORE_READ(file, f_mode) & FMODE_WRITE))
		return 0;
	if (!inode_protected(BPF_CORE_READ(file, f_inode)) && !trusted_cgroup_file(file))
		return 0;
	if (caller_trusted())
		return 0;
	return tamper(T_FILE_WRITE);
}

SEC("lsm/inode_unlink")
int BPF_PROG(crmonban_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	if (!inode_protected(BPF_CORE_READ(dentry, d_inode)))
		return 0;
	if (caller_trusted())
		return 0;
	return tamper(T_UNLINK);
}

SEC("lsm/inode_rename")
int BPF_PROG(crmonban_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;
	/* Moving a protected file away, or renaming another file over it. */
	if (!inode_protected(BPF_CORE_READ(old_dentry, d_inode)) &&
	    !inode_protected(BPF_CORE_READ(new_dentry, d_inode)))
		return 0;
	if (caller_trusted())
		return 0;
	return tamper(T_UNLINK);
}

/*
 * The bpf hook gained a fourth argument (bool kernel) in newer kernels, which
 * moves the "ret" slot. Read only cmd from ctx[0] so one object works on both.
 */
SEC("lsm/bpf")
int crmonban_bpf(unsigned long long *ctx)
{
	struct guard_cfg *c = cfg();
	if (!c || !c->lock_bpf)
		return 0;
	if (caller_trusted())
		return 0;
	return tamper(T_BPF);
}

/* ---------- host flow guard ---------- */

static __always_inline int allowed(struct conn_key *k)
{
	__u16 port = k->port;
	if (bpf_map_lookup_elem(&crmonban_conn_allow, k))
		return 1;
	k->port = 0;  /* address, any port */
	if (bpf_map_lookup_elem(&crmonban_conn_allow, k))
		return 1;
	k->port = port;  /* any address, this port */
	__builtin_memset(k->addr, 0, sizeof(k->addr));
	return bpf_map_lookup_elem(&crmonban_conn_allow, k) != NULL;
}

SEC("lsm/socket_connect")
int BPF_PROG(crmonban_connect, struct socket *sock, struct sockaddr *address,
	     int addrlen, int ret)
{
	if (ret)
		return ret;

	__u16 family = BPF_CORE_READ(address, sa_family);
	struct conn_key k = {};
	k.cgroup_id = bpf_get_current_cgroup_id();
	k.family = family;

	if (family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)address;
		__u32 a = BPF_CORE_READ(sin, sin_addr.s_addr);
		__builtin_memcpy(k.addr, &a, 4);
		k.port = __builtin_bswap16(BPF_CORE_READ(sin, sin_port));
	} else if (family == AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
		BPF_CORE_READ_INTO(&k.addr, sin6, sin6_addr.in6_u.u6_addr8);
		k.port = __builtin_bswap16(BPF_CORE_READ(sin6, sin6_port));
	} else {
		return 0;  /* unix sockets, netlink and so on */
	}

	__u8 daddr[16];
	__builtin_memcpy(daddr, k.addr, 16);
	__u16 dport = k.port;

	__u8 *mode = bpf_map_lookup_elem(&crmonban_conn_policy, &k.cgroup_id);
	int deny = mode && !allowed(&k);
	struct guard_cfg *c = cfg();

	if (deny || (c && c->report_connect)) {
		struct guard_event *e = bpf_ringbuf_reserve(&crmonban_guard_events, sizeof(*e), 0);
		if (e) {
			__builtin_memset(e, 0, sizeof(*e));
			e->type = deny ? EV_CONNECT_DENY : EV_CONNECT;
			e->family = family == AF_INET ? 4 : 6;
			e->dport = dport;
			e->detail = deny;
			__builtin_memcpy(e->daddr, daddr, 16);
			fill_task(e);
			bpf_ringbuf_submit(e, 0);
		}
	}
	if (deny && mode && *mode == 1)
		return -EPERM;
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(crmonban_exec, struct linux_binprm *bprm, int ret)
{
	if (ret)
		return ret;
	struct guard_cfg *c = cfg();
	if (!c || !c->report_exec)
		return 0;
	struct guard_event *e = bpf_ringbuf_reserve(&crmonban_guard_events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = EV_EXEC;
	fill_task(e);
	bpf_probe_read_kernel_str(e->file, sizeof(e->file), BPF_CORE_READ(bprm, filename));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

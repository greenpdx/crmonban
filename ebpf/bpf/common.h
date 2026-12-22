/* SPDX-License-Identifier: (GPL-2.0-only OR MIT) */
/* Shared definitions for the CR Monban eBPF programs. */
#ifndef CRMONBAN_COMMON_H
#define CRMONBAN_COMMON_H

#define ETH_P_IP     0x0800
#define ETH_P_IPV6   0x86DD
#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8

#define IPPROTO_ICMPV6 58
#define IP_MF     0x2000
#define IP_OFFSET 0x1FFF

/* XDP drop and pass reasons, used as the index into crmonban_xdp_stats. */
enum xdp_reason {
	R_PASS = 0,
	R_ALLOWLIST,
	R_BLOCK_V4,
	R_BLOCK_V6,
	R_MALFORMED,
	R_BAD_SRC,
	R_TINY_FRAG,
	R_TCP_FLAGS,
	R_SYN_RATE,
	R_MONITOR_ONLY, /* would have dropped, but enforce is off */
	R_MAX,
};

/* Runtime settings for the XDP program, slot 0 of crmonban_xdp_cfg. */
struct xdp_cfg {
	__u32 enforce;        /* 0 = count only, 1 = drop */
	__u32 syn_per_sec;    /* SYNs per source per second, 0 = no limit */
	__u32 drop_malformed; /* 1 = drop bad headers, bad TCP flags, tiny frags */
	__u32 slot;           /* 0 or 1, which sketch slot the kernel writes. User space flips it */
	__u32 heavy_pkts;     /* packets per source per interval to report a heavy hitter, 0 = off */
	__u32 port_scan_nz;   /* nonzero port registers to report a port scan, 0 = off */
	__u32 host_scan_nz;   /* nonzero host registers to report a host sweep, 0 = off */
	__u32 card_window_s;  /* seconds before a source's scan registers reset */
};

/* Event types sent to user space on ring buffers. */
enum ev_type {
	EV_SYN_FLOOD = 1,  /* XDP, source went over syn_per_sec */
	EV_CONNECT = 2,    /* LSM, outbound connect */
	EV_CONNECT_DENY = 3,
	EV_EXEC = 4,       /* LSM, process exec */
	EV_TAMPER = 5,     /* LSM, someone went after Monban itself */
	EV_HEAVY_HITTER = 6, /* XDP, source over heavy_pkts this interval */
	EV_PORT_SCAN = 7,    /* XDP, source touched many distinct ports */
	EV_HOST_SWEEP = 8,   /* XDP, source touched many distinct hosts */
};

struct xdp_event {
	__u32 type;
	__u32 family;  /* 4 or 6 */
	__u8 saddr[16];
	__u64 ts_ns;
	__u64 key;     /* source key, v4 = 0xFFFF << 48 | addr, v6 = first 64 bits */
	__u32 value;   /* packet estimate, or nonzero register count */
	__u32 pad;
};

/* Per interval totals, per CPU. User space sums counters and maxes registers. */
struct traffic {
	__u64 pkts;
	__u64 bytes;
	__u64 syn;       /* SYN without ACK */
	__u64 ack_only;  /* bare ACK, no payload. Low next to syn means half open */
	__u64 udp;
	__u64 icmp;
	__u8 src_hll[256];  /* distinct sources, jumps in a spoofed flood */
};

/* Per source scan state. */
struct card {
	__u64 start_ns;
	__u8 ports[64];  /* distinct (protocol, destination port) */
	__u8 hosts[64];  /* distinct destination addresses */
	__u16 nz_ports;
	__u16 nz_hosts;
	__u8 reported;   /* bit 0 port scan sent, bit 1 host sweep sent */
	__u8 pad[3];
};

/* Kind of tamper attempt in struct guard_event.detail. */
enum tamper_kind {
	T_SIGNAL = 1,
	T_PTRACE = 2,
	T_BPF = 3,
	T_FILE_WRITE = 4,
	T_UNLINK = 5,
};

struct guard_event {
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u64 cgroup_id;
	__u32 family;
	__u16 dport;
	__u16 detail;   /* tamper_kind, or 1 when a connect was denied */
	__u8 daddr[16];
	char comm[16];
	char pcomm[16];  /* parent comm, for "web server spawned a shell" */
	char file[64];   /* exec filename */
	__u64 ts_ns;
};

#endif

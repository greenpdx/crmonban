// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
/*
 * CR Monban XDP pre-filter.
 *
 * Runs at the NIC driver, before netfilter and before nfqueue hands packets
 * to Monban in user space. It drops what is cheap to judge and measures
 * traffic with fixed size sketches, so the nfqueue path and the vector
 * detector only see traffic that needs real inspection.
 *
 * Order of checks
 *   1. traffic totals and distinct source count (every packet)
 *   2. allowlist (LPM, v4 and v6)       always pass
 *   3. blocklist (Monban bans)          drop
 *   4. bogus source address             drop
 *   5. Count-Min heavy hitter           report once per interval
 *   6. malformed IP or TCP header       drop (if drop_malformed)
 *   7. tiny or overlapping fragments    drop (if drop_malformed)
 *   8. impossible TCP flag combos       drop (if drop_malformed)
 *   9. per source distinct ports and hosts (HyperLogLog), on SYN and UDP
 *                                       report port scan or host sweep once per window
 *  10. per source SYN rate              drop over the limit, event once per second
 *
 * Detection here only reports. Monban decides and writes bans back into
 * crmonban_blacklist, which step 3 enforces at line rate.
 *
 * With enforce = 0 nothing is dropped. Every would-be drop is counted under
 * its reason and under R_MONITOR_ONLY, which is the mode to use first.
 *
 * The heavy hitter sketch and the traffic totals are double buffered. The
 * kernel writes slot cfg->slot. Once per interval user space flips the slot,
 * reads the old one and zeroes it.
 *
 * Maps are pinned in /sys/fs/bpf by name. crmonban_blacklist uses the same key
 * and value that src/ebpf.rs already writes (4 byte address, value 01).
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "common.h"
#include "sketch.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct lpm4_key {
	__u32 prefixlen;
	__u32 addr;
};

struct lpm6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

struct rate {
	__u64 window_ns;
	__u32 count;
	__u32 reported;
};

struct cms {
	__u32 c[CMS_D][CMS_W];
	__u64 bloom[BLOOM_BITS / 64];
};

/* What the observe step needs to know about one packet. */
struct pkt {
	__u64 key;        /* source key */
	__u64 dst_hash;   /* destination address, hashed */
	__u32 family;
	__u8 saddr[16];
	__u16 dport;      /* host order, 0 when there is none */
	__u8 proto;
	__u8 scan_probe;  /* SYN without ACK, or any UDP. These feed the scan registers */
};

/* Bans written by Monban. Key is the address in network byte order. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_blacklist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u8[16]);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_blacklist6 SEC(".maps");

/* Never filtered or reported. Put the management network and clinic devices here. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__type(key, struct lpm4_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_allow4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__type(key, struct lpm6_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_allow6 SEC(".maps");

/* SYN rate per v4 source, and per v6 /64 so one host cannot rotate addresses. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, __u32);
	__type(value, struct rate);
} syn_rate4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct rate);
} syn_rate6 SEC(".maps");

/* Count-Min sketch of packets per source, two slots. About 33 KB each. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct cms);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_cms SEC(".maps");

/* Per source scan registers. LRU, so a spoofed flood evicts one-packet
 * sources first and a real scanner, which keeps coming back, stays. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct card);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_src_card SEC(".maps");

/* Interval totals, two slots, per CPU so there is no atomic contention. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct traffic);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_traffic SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_cfg);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_xdp_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, R_MAX);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_xdp_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} crmonban_xdp_events SEC(".maps");

static __always_inline void count(__u32 reason)
{
	__u64 *c = bpf_map_lookup_elem(&crmonban_xdp_stats, &reason);
	if (c)
		*c += 1;
}

/* Decide the verdict for a packet we want to drop. */
static __always_inline int drop(const struct xdp_cfg *cfg, __u32 reason)
{
	count(reason);
	if (cfg->enforce)
		return XDP_DROP;
	count(R_MONITOR_ONLY);
	return XDP_PASS;
}

static __always_inline void report(__u32 type, const struct pkt *p, __u32 value, __u64 now)
{
	struct xdp_event *e = bpf_ringbuf_reserve(&crmonban_xdp_events, sizeof(*e), 0);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = type;
	e->family = p->family;
	__builtin_memcpy(e->saddr, p->saddr, 16);
	e->ts_ns = now;
	e->key = p->key;
	e->value = value;
	bpf_ringbuf_submit(e, 0);
}

/* ---------- step 1, interval totals ---------- */

static __always_inline void traffic_add(const struct xdp_cfg *cfg, __u64 key, __u64 bytes)
{
	__u32 slot = cfg->slot & 1;
	struct traffic *t = bpf_map_lookup_elem(&crmonban_traffic, &slot);
	if (!t)
		return;
	t->pkts += 1;
	t->bytes += bytes;
	hll_add(t->src_hll, SRC_BITS, fmix64(key));
}

static __always_inline void traffic_l4(const struct xdp_cfg *cfg, __u8 proto, struct tcphdr *th,
				       __u32 tcp_payload)
{
	__u32 slot = cfg->slot & 1;
	struct traffic *t = bpf_map_lookup_elem(&crmonban_traffic, &slot);
	if (!t)
		return;
	if (proto == IPPROTO_UDP)
		t->udp += 1;
	else if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)
		t->icmp += 1;
	else if (th) {
		if (th->syn && !th->ack)
			t->syn += 1;
		else if (th->ack && !th->syn && !th->fin && !th->rst && tcp_payload == 0)
			t->ack_only += 1;
	}
}

/* ---------- step 5, Count-Min heavy hitters ---------- */

static __always_inline void cms_add(const struct xdp_cfg *cfg, const struct pkt *p, __u64 now)
{
	if (!cfg->heavy_pkts)
		return;
	__u32 slot = cfg->slot & 1;
	struct cms *s = bpf_map_lookup_elem(&crmonban_cms, &slot);
	if (!s)
		return;

	__u32 est = 0xFFFFFFFF;
#pragma unroll
	for (__u32 row = 0; row < CMS_D; row++) {
		__u32 col = (__u32)cms_hash(p->key, row) & (CMS_W - 1);
		__u32 v = __sync_fetch_and_add(&s->c[row][col], 1) + 1;
		if (v < est)
			est = v;
	}
	if (est < cfg->heavy_pkts)
		return;

	/* Report each source once per interval. */
	__u32 b = (__u32)fmix64(p->key) & (BLOOM_BITS - 1);
	__u64 bit = 1ULL << (b & 63);
	__u64 old = __sync_fetch_and_or(&s->bloom[b >> 6], bit);
	if (!(old & bit))
		report(EV_HEAVY_HITTER, p, est, now);
}

/* ---------- step 9, distinct ports and hosts per source ---------- */

static __always_inline void card_add(const struct xdp_cfg *cfg, const struct pkt *p, __u64 now)
{
	if (!p->scan_probe || (!cfg->port_scan_nz && !cfg->host_scan_nz))
		return;

	struct card *c = bpf_map_lookup_elem(&crmonban_src_card, &p->key);
	if (!c) {
		struct card fresh = { .start_ns = now };
		bpf_map_update_elem(&crmonban_src_card, &p->key, &fresh, BPF_NOEXIST);
		c = bpf_map_lookup_elem(&crmonban_src_card, &p->key);
		if (!c)
			return;
	}

	if (now - c->start_ns > (__u64)cfg->card_window_s * 1000000000ULL) {
		__builtin_memset(c->ports, 0, sizeof(c->ports));
		__builtin_memset(c->hosts, 0, sizeof(c->hosts));
		c->nz_ports = 0;
		c->nz_hosts = 0;
		c->reported = 0;
		c->start_ns = now;
	}

	__u64 port_elem = ((__u64)p->proto << 16) | p->dport;
	if (hll_add(c->ports, CARD_BITS, fmix64(port_elem ^ 0x5bd1e995ULL)))
		c->nz_ports += 1;
	if (hll_add(c->hosts, CARD_BITS, p->dst_hash))
		c->nz_hosts += 1;

	if (cfg->port_scan_nz && c->nz_ports >= cfg->port_scan_nz && !(c->reported & 1)) {
		c->reported |= 1;
		report(EV_PORT_SCAN, p, c->nz_ports, now);
	}
	if (cfg->host_scan_nz && c->nz_hosts >= cfg->host_scan_nz && !(c->reported & 2)) {
		c->reported |= 2;
		report(EV_HOST_SWEEP, p, c->nz_hosts, now);
	}
}

/* ---------- step 10, per source SYN rate ---------- */

static __always_inline int over_rate(struct rate *r, __u32 limit, __u64 now)
{
	if (now - r->window_ns >= 1000000000ULL) {
		r->window_ns = now;
		r->count = 1;
		r->reported = 0;
		return 0;
	}
	r->count += 1;
	return r->count > limit;
}

static __always_inline int syn_limit(const struct xdp_cfg *cfg, const struct pkt *p,
				     void *map, const void *mkey, __u64 now)
{
	struct rate *rt = bpf_map_lookup_elem(map, mkey);
	if (!rt) {
		struct rate fresh = { .window_ns = now, .count = 1 };
		bpf_map_update_elem(map, mkey, &fresh, BPF_ANY);
		return XDP_PASS;
	}
	if (!over_rate(rt, cfg->syn_per_sec, now))
		return XDP_PASS;
	if (!rt->reported) {
		rt->reported = 1;
		report(EV_SYN_FLOOD, p, rt->count, now);
	}
	return drop(cfg, R_SYN_RATE);
}

/* TCP checks shared by v4 and v6. Returns a drop reason or R_PASS. */
static __always_inline __u32 check_tcp(struct tcphdr *th, void *data_end, const struct xdp_cfg *cfg)
{
	if ((void *)(th + 1) > data_end)
		return cfg->drop_malformed ? R_MALFORMED : R_PASS;
	if (!cfg->drop_malformed)
		return R_PASS;
	if (th->doff < 5)
		return R_MALFORMED;
	/* null scan, xmas scan, SYN+FIN, SYN+RST */
	if (!th->syn && !th->ack && !th->fin && !th->rst && !th->psh && !th->urg)
		return R_TCP_FLAGS;
	if (th->fin && th->psh && th->urg && !th->ack)
		return R_TCP_FLAGS;
	if (th->syn && (th->fin || th->rst))
		return R_TCP_FLAGS;
	return R_PASS;
}

/* UDP destination port, for the scan registers. */
static __always_inline void udp_port(struct pkt *p, void *l4, void *data_end)
{
	struct udphdr *uh = l4;
	if ((void *)(uh + 1) > data_end)
		return;
	p->dport = bpf_ntohs(uh->dest);
	p->scan_probe = 1;
}

static __always_inline int handle_v4(void *data, void *data_end, struct iphdr *ip,
				     const struct xdp_cfg *cfg)
{
	if ((void *)(ip + 1) > data_end)
		return drop(cfg, R_MALFORMED);

	__u32 saddr = ip->saddr;
	__u64 now = bpf_ktime_get_ns();

	struct pkt p = {};
	p.family = 4;
	p.key = 0xFFFF000000000000ULL | saddr;
	p.dst_hash = fmix64(ip->daddr);
	p.proto = ip->protocol;
	__builtin_memcpy(p.saddr, &saddr, 4);

	traffic_add(cfg, p.key, data_end - data);

	struct lpm4_key ak = { .prefixlen = 32, .addr = saddr };
	if (bpf_map_lookup_elem(&crmonban_allow4, &ak)) {
		count(R_ALLOWLIST);
		return XDP_PASS;
	}

	if (bpf_map_lookup_elem(&crmonban_blacklist, &saddr))
		return drop(cfg, R_BLOCK_V4);

	/* Sources that can never be real on the wire: 0/8, 127/8, multicast, broadcast. */
	__u32 h = bpf_ntohl(saddr);
	if ((h >> 24) == 0 || (h >> 24) == 127 || (h >> 28) == 0xE || h == 0xFFFFFFFF)
		return drop(cfg, R_BAD_SRC);

	cms_add(cfg, &p, now);

	__u32 ihl = ip->ihl * 4;
	if (ip->ihl < 5 || bpf_ntohs(ip->tot_len) < ihl) {
		if (cfg->drop_malformed)
			return drop(cfg, R_MALFORMED);
		return XDP_PASS;
	}

	__u16 frag = bpf_ntohs(ip->frag_off);
	if (frag & IP_OFFSET) {
		/* An offset of 1 (8 bytes) rewrites the TCP header of the first fragment. */
		if (cfg->drop_malformed && ip->protocol == IPPROTO_TCP && (frag & IP_OFFSET) == 1)
			return drop(cfg, R_TINY_FRAG);
		return XDP_PASS; /* later fragments have no L4 header to check */
	}

	void *l4 = (void *)ip + ihl;
	if (ihl > 60)
		return drop(cfg, R_MALFORMED);

	if (ip->protocol == IPPROTO_UDP) {
		udp_port(&p, l4, data_end);
		traffic_l4(cfg, IPPROTO_UDP, NULL, 0);
		card_add(cfg, &p, now);
		return XDP_PASS;
	}
	if (ip->protocol != IPPROTO_TCP) {
		traffic_l4(cfg, ip->protocol, NULL, 0);
		return XDP_PASS;
	}

	struct tcphdr *th = l4;
	/* First fragment too small to hold a full TCP header. */
	if ((frag & IP_MF) && (void *)(th + 1) > data_end && cfg->drop_malformed)
		return drop(cfg, R_TINY_FRAG);

	__u32 r = check_tcp(th, data_end, cfg);
	if (r != R_PASS)
		return drop(cfg, r);
	if ((void *)(th + 1) > data_end)
		return XDP_PASS;

	__u32 hdrs = ihl + th->doff * 4;
	__u32 tot = bpf_ntohs(ip->tot_len);
	traffic_l4(cfg, IPPROTO_TCP, th, tot > hdrs ? tot - hdrs : 0);

	if (th->syn && !th->ack) {
		p.dport = bpf_ntohs(th->dest);
		p.scan_probe = 1;
		card_add(cfg, &p, now);
		if (cfg->syn_per_sec)
			return syn_limit(cfg, &p, &syn_rate4, &saddr, now);
	}
	return XDP_PASS;
}

static __always_inline int handle_v6(void *data, void *data_end, struct ipv6hdr *ip6,
				     const struct xdp_cfg *cfg)
{
	if ((void *)(ip6 + 1) > data_end)
		return drop(cfg, R_MALFORMED);

	__u64 now = bpf_ktime_get_ns();
	struct pkt p = {};
	p.family = 6;
	p.proto = ip6->nexthdr;
	__builtin_memcpy(p.saddr, &ip6->saddr, 16);
	__builtin_memcpy(&p.key, p.saddr, 8);  /* the /64 */
	__u64 dlo, dhi;
	__builtin_memcpy(&dhi, &ip6->daddr, 8);
	__builtin_memcpy(&dlo, (__u8 *)&ip6->daddr + 8, 8);
	p.dst_hash = fmix64(dhi ^ fmix64(dlo));

	traffic_add(cfg, p.key, data_end - data);

	struct lpm6_key ak = { .prefixlen = 128 };
	__builtin_memcpy(ak.addr, p.saddr, 16);
	if (bpf_map_lookup_elem(&crmonban_allow6, &ak)) {
		count(R_ALLOWLIST);
		return XDP_PASS;
	}

	if (bpf_map_lookup_elem(&crmonban_blacklist6, ak.addr))
		return drop(cfg, R_BLOCK_V6);

	/* Multicast (ff00::/8) is never a valid source. */
	if (ak.addr[0] == 0xff)
		return drop(cfg, R_BAD_SRC);

	cms_add(cfg, &p, now);

	/* Only headers right after the base header are inspected.
	 * Extension header chains go on to nfqueue. */
	void *l4 = ip6 + 1;
	if (ip6->nexthdr == IPPROTO_UDP) {
		udp_port(&p, l4, data_end);
		traffic_l4(cfg, IPPROTO_UDP, NULL, 0);
		card_add(cfg, &p, now);
		return XDP_PASS;
	}
	if (ip6->nexthdr != IPPROTO_TCP) {
		traffic_l4(cfg, ip6->nexthdr, NULL, 0);
		return XDP_PASS;
	}

	struct tcphdr *th = l4;
	__u32 r = check_tcp(th, data_end, cfg);
	if (r != R_PASS)
		return drop(cfg, r);
	if ((void *)(th + 1) > data_end)
		return XDP_PASS;

	__u32 doff = th->doff * 4;
	__u32 plen = bpf_ntohs(ip6->payload_len);
	traffic_l4(cfg, IPPROTO_TCP, th, plen > doff ? plen - doff : 0);

	if (th->syn && !th->ack) {
		p.dport = bpf_ntohs(th->dest);
		p.scan_probe = 1;
		card_add(cfg, &p, now);
		if (cfg->syn_per_sec)
			return syn_limit(cfg, &p, &syn_rate6, &p.key, now);
	}
	return XDP_PASS;
}

SEC("xdp")
int crmonban_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 zero = 0;

	struct xdp_cfg *cfg = bpf_map_lookup_elem(&crmonban_xdp_cfg, &zero);
	if (!cfg)
		return XDP_PASS;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	__u16 proto = eth->h_proto;
	void *l3 = eth + 1;

	/* Up to two VLAN tags (QinQ). */
#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD))
			break;
		struct vlan_hdr *vh = l3;
		if ((void *)(vh + 1) > data_end)
			return XDP_PASS;
		proto = vh->h_vlan_encapsulated_proto;
		l3 = vh + 1;
	}

	int verdict;
	if (proto == bpf_htons(ETH_P_IP))
		verdict = handle_v4(data, data_end, l3, cfg);
	else if (proto == bpf_htons(ETH_P_IPV6))
		verdict = handle_v6(data, data_end, l3, cfg);
	else
		return XDP_PASS;

	if (verdict == XDP_PASS)
		count(R_PASS);
	return verdict;
}

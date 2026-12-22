/* SPDX-License-Identifier: (GPL-2.0-only OR MIT) */
/*
 * Hashing and sketch helpers for the XDP pre-filter. Plain C with no BPF
 * calls, so tests/sketch_test.c can build the same code on the host.
 *
 * Count-Min sketch, CMS_D rows of CMS_W counters. Estimate is the minimum
 * over the rows, never below the true count, above it by at most
 * e/CMS_W of all packets in the interval with probability 1 - e^-CMS_D.
 *
 * HyperLogLog, m registers. Each register keeps the largest "rho" (position
 * of the first 1 bit) seen for hashes that land on it. The kernel only keeps
 * the registers and a count of nonzero ones, which gives a linear counting
 * estimate m*ln(m/zeros) with no floating point. User space does the full
 * HLL estimate when it reports.
 */
#ifndef CRMONBAN_SKETCH_H
#define CRMONBAN_SKETCH_H

#define CMS_D 4
#define CMS_W 2048            /* power of two */
#define BLOOM_BITS 8192       /* "already reported" bits per interval */

#define CARD_M 64             /* registers per source, about 13% error */
#define CARD_BITS 6
#define SRC_M 256             /* registers for distinct sources, about 6.5% error */
#define SRC_BITS 8

/* MurmurHash3 64 bit finalizer. Good avalanche, five operations. */
static __always_inline __u64 fmix64(__u64 k)
{
	k ^= k >> 33;
	k *= 0xff51afd7ed558ccdULL;
	k ^= k >> 33;
	k *= 0xc4ceb9fe1a85ec53ULL;
	k ^= k >> 33;
	return k;
}

/* Leading zeros of a 64 bit value. BPF has no clz instruction. */
static __always_inline __u32 clz64(__u64 x)
{
	__u32 n = 0;
	if (!x)
		return 64;
	if (!(x >> 32)) { n += 32; x <<= 32; }
	if (!(x >> 48)) { n += 16; x <<= 16; }
	if (!(x >> 56)) { n += 8;  x <<= 8; }
	if (!(x >> 60)) { n += 4;  x <<= 4; }
	if (!(x >> 62)) { n += 2;  x <<= 2; }
	if (!(x >> 63)) { n += 1; }
	return n;
}

/*
 * The low `bits` of h pick the register, the rest give rho. Returns 1 if the
 * register went from empty to used, so the caller can keep a nonzero count.
 */
static __always_inline int hll_add(__u8 *regs, __u32 bits, __u64 h)
{
	__u32 idx = h & ((1U << bits) - 1);
	__u64 rest = h & ~((1ULL << bits) - 1);
	__u8 rho = rest ? clz64(rest) + 1 : 64 - bits + 1;
	__u8 old = regs[idx];
	if (rho > old)
		regs[idx] = rho;
	return old == 0;
}

/* Different seed per Count-Min row. */
static __always_inline __u64 cms_hash(__u64 key, __u32 row)
{
	return fmix64(key ^ (0x9E3779B97F4A7C15ULL * (row + 1)));
}

#endif

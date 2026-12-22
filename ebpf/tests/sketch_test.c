// Host test of bpf/sketch.h. Builds the same helpers the XDP program uses.
//   cc -O2 -Ibpf tests/sketch_test.c -lm -o build/sketch_test && build/sketch_test
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <stdlib.h>

typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#include "sketch.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL "); } else printf("ok   "); printf(__VA_ARGS__); printf("\n"); } while (0)

/* Same threshold math as the loader, nonzero registers expected for n distinct. */
static unsigned nz_for(unsigned n, unsigned m) { return (unsigned)ceil(m * (1.0 - exp(-(double)n / m))); }

static double hll_estimate(const __u8 *r, unsigned m)
{
	double alpha = m == 16 ? 0.673 : m == 32 ? 0.697 : m == 64 ? 0.709 : 0.7213 / (1 + 1.079 / m);
	double sum = 0; unsigned zeros = 0;
	for (unsigned i = 0; i < m; i++) { sum += ldexp(1.0, -r[i]); zeros += r[i] == 0; }
	double e = alpha * m * m / sum;
	if (e <= 2.5 * m && zeros) e = m * log((double)m / zeros);
	return e;
}

int main(void)
{
	/* clz64 against the compiler builtin */
	int bad = 0;
	for (int i = 0; i < 1000000; i++) {
		__u64 x = fmix64(i) >> (i % 64);
		if (x && clz64(x) != (__u32)__builtin_clzll(x)) bad++;
	}
	CHECK(bad == 0 && clz64(0) == 64, "clz64 matches builtin on 1M values");

	/* Scan registers, 64 per source. How many distinct ports until the
	 * threshold fires, for the loader default of 25 ports. */
	unsigned thr = nz_for(25, CARD_M);
	int trials = 2000, fired_at[2000];
	double sum = 0;
	for (int t = 0; t < trials; t++) {
		__u8 regs[CARD_M] = {0}; unsigned nz = 0; int n = 0;
		while (nz < thr) {
			__u64 port_elem = ((__u64)6 << 16) | (__u64)((t * 7919 + n * 104729) & 0xFFFF);
			nz += hll_add(regs, CARD_BITS, fmix64(port_elem ^ 0x5bd1e995ULL ^ ((__u64)t << 32)));
			n++;
		}
		fired_at[t] = n; sum += n;
	}
	int lo = 0, hi = 0;
	for (int t = 0; t < trials; t++) { lo += fired_at[t] < 15; hi += fired_at[t] > 40; }
	printf("     port scan threshold %u registers, fires after %.1f ports on average\n", thr, sum / trials);
	CHECK(sum / trials > 20 && sum / trials < 30, "fires near 25 distinct ports");
	CHECK(lo < trials / 50 && hi < trials / 50, "under 2%% fire below 15 or above 40 (%d, %d)", lo, hi);

	/* A normal client hitting 3 ports many times never fires. */
	{
		__u8 regs[CARD_M] = {0}; unsigned nz = 0;
		for (int i = 0; i < 100000; i++) {
			__u64 port_elem = ((__u64)6 << 16) | (__u64)(i % 3 == 0 ? 443 : i % 3 == 1 ? 80 : 22);
			nz += hll_add(regs, CARD_BITS, fmix64(port_elem ^ 0x5bd1e995ULL));
		}
		CHECK(nz <= 3, "100k packets to 3 ports set %u registers", nz);
	}

	/* Distinct sources HLL, 256 registers. Normal day vs spoofed flood. */
	unsigned ns[] = {50, 500, 5000, 50000, 1000000};
	for (unsigned k = 0; k < 5; k++) {
		__u8 regs[SRC_M] = {0};
		for (unsigned i = 0; i < ns[k]; i++)
			hll_add(regs, SRC_BITS, fmix64(0xFFFF000000000000ULL | (0x0A000000u + i * 2654435761u)));
		double e = hll_estimate(regs, SRC_M), err = fabs(e - ns[k]) / ns[k];
		CHECK(err < 0.2, "distinct sources %u estimated %.0f (%.1f%% off)", ns[k], e, err * 100);
	}

	/* Count-Min. 50k packets, 10 sources make 60%%, 5000 sources the rest. */
	static __u32 c[CMS_D][CMS_W];
	static __u32 truth[5010];
	srand(1);
	int total = 50000;
	for (int i = 0; i < total; i++) {
		int src = (rand() % 100 < 60) ? rand() % 10 : 10 + rand() % 5000;
		truth[src]++;
		for (unsigned r = 0; r < CMS_D; r++)
			c[r][cms_hash(0xFFFF000000000000ULL | (__u64)src * 2654435761u, r) & (CMS_W - 1)]++;
	}
	int under = 0; double worst = 0;
	for (int s = 0; s < 5010; s++) {
		__u32 est = 0xFFFFFFFF;
		for (unsigned r = 0; r < CMS_D; r++) {
			__u32 v = c[r][cms_hash(0xFFFF000000000000ULL | (__u64)s * 2654435761u, r) & (CMS_W - 1)];
			if (v < est) est = v;
		}
		if (est < truth[s]) under++;
		double over = (double)(est - truth[s]) / total;
		if (over > worst) worst = over;
	}
	CHECK(under == 0, "Count-Min never under counts");
	CHECK(worst < M_E / CMS_W * 3, "worst over count %.4f%% of traffic (bound e/W = %.4f%%)",
	      worst * 100, M_E / CMS_W * 100);

	printf("\n%s, %d failed\n", fails ? "FAILED" : "all passed", fails);
	return fails != 0;
}

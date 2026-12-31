# Performance baseline, 31 December 2026

The first measurement of the real inline path (plan Phase 2.0). Every later
performance PR compares against these numbers and must also keep the lab
regression battery green (scan→ban, EXFILTEST exactly-once, ET download clean,
dashboard alive).

Code under test: main at the PR #35 merge (panic policy, ban gate and lint
wall all in). Two measurements: the pipeline replayed over a lab capture
(inspection cost only, no kernel), and live forwarding through the lab VM
(kernel + NFQUEUE round trip included).

## 1. Test bed

- Host (runs the replay benchmark): Intel Core Ultra 9 285K, 24 threads.
  Bench profile = release profile, `overflow-checks = true`, same as shipped.
- monban VM (runs the live daemon): Incus VM, 2 vCPU, 4 GiB, Debian 13,
  lite build. `enp6s0` = 198.18.66.0/24 (attacker side), `enp7s0` =
  198.18.77.0/24 (target side), `enp5s0` = WAN.
- artex container (198.18.66.10) and target container (198.18.77.10, python3
  http.server on :80) sit on either side; all artex→target traffic is routed
  by the VM through the forward chain and DPI queue 100.
- Rules: the ET Open set the daemon itself downloaded (`crmonban rules
  update`, 54 files, 47 MB) plus the local rules.

## 2. Capture replay (pipeline cost per packet, no kernel)

Recorded on the VM while generating the mix the plan asks for — HTTP (300
requests, varied URIs), an nmap SYN scan (`-sS -p 1-200`), the EXFILTEST DPI
pattern over a real handshake, UDP/ICMP noise (all on `enp6s0` →
`lab_lan_2026-12-31.pcap`, 2,846 packets) and a full `crmonban rules update`
(on `enp5s0` → `lab_wan_2026-12-31.pcap`, 6 MB of ET download). Recording
recipe and the capture files live outside the repo (binary blobs); the
commands are at the bottom of this document.

```sh
cargo bench --bench pcap_benchmark -- --pcap-path lab_lan_2026-12-31.pcap \
    --all --attacker-ips 198.18.66.10 --rules-dir <ET rules dir>
```

### LAN capture, every stage, ET rules

| metric | value |
|---|---|
| throughput | **3,661 packets/s** (one worker) |
| per-packet mean | **272 µs** |
| p50 / p95 / p99 / max | 276 / 312 / 327 / 508 µs |

Per stage (pipeline's own counters):

| stage | mean ns/packet | share |
|---|---|---|
| 0 ip_filter | 10,378 | 3.8% |
| 1 flow_tracker | 2,766 | 1.0% |
| 2 layer234 | 1,019 | 0.4% |
| **3 signatures** | **251,488** | **92.9%** |
| 4 protocols | 1,405 | 0.5% |
| 6 ml | 3,701 | 1.4% |

The WAN capture (ET download traffic) reads the same: 3,847 packets/s, mean
259 µs, signatures 93.3%. **The signature stage with the full ET set is the
pipeline**; everything else is noise next to it. A flow-tracker-only run
bounds the floor: 1.8 µs/packet, ~500k packets/s.

Detection ground truth on the LAN capture (attacker = 198.18.66.10): TP 209,
FP 0, precision 1.0; the attacker's first signature match lands at measured
packet 9. Recall is 0.13 because ground truth labels *every* attacker packet
(including each of the ~400 scan probes) as attack — per-packet recall is not
what the engine optimizes, time-to-first-detection is. The ET-download
capture produces zero signature events, matching the lab battery's
"ET download clean" check. (The lone PortScan event at end of input is the
replay artifact the bench header warns about: file replay compresses time.)

## 3. Live forwarding through the VM (kernel + DPI queue included)

artex→target through the VM, engine ON (daemon running, normal lab state)
vs OFF (daemon stopped **and** the `crmonban` nftables table deleted, so
nothing queues; plain kernel forwarding). iperf3 3.18, defaults except as
shown; ban list checked empty after each run.

| test | engine ON | engine OFF | cost |
|---|---|---|---|
| ping RTT avg (200 pkts) | 0.936 ms | 0.780 ms | **+0.16 ms** (+20%) |
| ping RTT max | 1.32 ms | 0.95 ms | |
| TCP bulk (iperf3, 8 s) | 2.6–3.5 Gbit/s | **70 Gbit/s** | **~20–27×** |
| UDP 64 B flood, received | 29.5 Mbit/s ≈ 58 kpps (92% loss) | 382 Mbit/s ≈ 748 kpps (0.3% loss) | **~13×** |
| UDP 1400 B flood, received | 1.09 Gbit/s | 8.32 Gbit/s | **~7.6×** |

Notes:

- The inline cost is the DPI path (NFQUEUE 100): every packet of a
  connection goes to userspace regex inspection until the conn's
  `packets_per_conn` budget is spent, and the queue is single. The engine's
  own pipeline taps AF_PACKET passively and adds no per-packet latency — but
  see the ceiling below.
- No detector fired on the iperf floods (ban list empty after every run):
  the throughput cost is pure inspection overhead, not enforcement.
- Sender offered ~750 kpps in both 64 B runs; with the engine on, 92% of it
  is dropped at the queue. An IPS that drops rather than passes under
  overload fails closed — correct for security, but it is the number to
  improve.

### The detection ceiling

Replay says one worker inspects ~3.7k packets/s with the ET set. The live
VM forwards ~58 kpps of flood through the DPI queue. The passive engine
pipeline therefore saturates at well under 10% of what the box forwards
under flood: beyond ~4k packets/s the AF_PACKET tap falls behind and drops,
and **detections (not traffic) are what gets lost under load**. Fanout
(plan 2.3) and the signature-stage cost (plan 2.5) are the same problem
seen from two sides.

## 4. What later PRs compare against

- **PR E (cheap wins)** — re-run section 2; the target is the non-signature
  stages and allocation waste (2.1, 2.4). Expect single-digit-% total gains;
  anything that moves the 272 µs mean must come from the signature stage.
- **Signature prefilter / Hyperscan (2.5)** — section 2 LAN run is the
  before: 272 µs mean, 92.9% signatures. An aho-corasick prefilter that
  gates full rule evaluation should cut the mean by an order of magnitude on
  clean traffic.
- **NFQUEUE fanout (2.3)** — section 3 is the before: 58 kpps forwarded
  under 64 B flood, 2.6–3.5 Gbit/s TCP bulk through the DPI queue on 2 vCPU.
- Acceptance for every perf PR: these tables re-measured, plus the full lab
  battery and the PR #34 spoof test green.

## 5. After PR E (cheap wins, same day)

PR E applied plan 2.1 (release `opt-level = 3`; `profiling` out of the
default stack) and 2.2's cheap half (the capture loop waits its idle
interval on the verdict channel, so a finished verdict applies immediately
instead of after the sleep). Re-measured with the same captures, rules and
method:

| metric | baseline | after PR E |
|---|---|---|
| LAN all-stages mean / p99 | 272 / 327 µs | **259 / 304 µs** (−5%) |
| LAN throughput (one worker) | 3,661 pkt/s | 3,850 pkt/s |
| ip_filter / flow / l234 / proto / ml | 10.4 / 2.8 / 1.0 / 1.4 / 3.7 µs | 6.7 / 2.1 / 0.7 / 0.9 / 3.4 µs |
| signatures stage | 251 µs (92.9%) | 244 µs (94.6%) |
| flow-only floor | 1.8 µs (498k/s) | 1.6 µs (556k/s) |
| detections (LAN replay) | TP 209, FP 0, first at pkt 9 | identical |
| live TCP / UDP64 / UDP1400 / RTT | §3 | unchanged within run variance |

As §2 predicted: the non-signature stages got 20–35% cheaper, detections
are bit-identical, and the mean barely moves because the signature stage is
the pipeline. The live numbers do not move at all — the DPI queue bounds
them, not the engine pipeline. The remaining 2.2 half (poll the NFQUEUE fd
and a verdict eventfd together instead of the 100 µs idle tick) needs the
nfq socket's fd, which the nfq crate does not expose; it folds into the
fanout PR (2.3), which rebuilds queue handling anyway. 2.4's payload-borrow
item is a lifetime refactor across the pipeline, not a cheap win; it is
parked until after the signature prefilter, which dwarfs it.

Measurement note: the lab battery's scan→ban step must not run within a few
minutes of another scan from the same source — TRW scores first-contact
novelty, so an immediately repeated scan of the same ports is invisible to
it by design (the log monitor's 60 s window also overlaps). A back-to-back
run fails step 1 spuriously; after a 5-minute cooldown it passes.

## 6. After the signature-candidate cache (same day)

The signature stage's 244 µs turned out not to be pattern matching at all.
`get_non_prefilter_rules` — the set of rules the Aho-Corasick prefilter
cannot cover — was recomputed on **every packet** by walking **every loaded
rule** (36,404 with the ET set) and scanning each rule's option list. Its
result depends only on (protocol, context kind) and the rule set, so it is
now computed once per key and cached (`non_prefilter_cache`, invalidated on
`add_rule`). With the ET set that cache holds 131 tcp+http candidates. A new
ignored micro-bench (`profile_match_packet_with_ruleset`) measures
`match_packet` against a real rules directory by hand.

| metric | after PR E | after the cache |
|---|---|---|
| LAN all-stages mean / p99 | 259 / 304 µs | **18.0 / 28.3 µs** (−93%) |
| LAN throughput (one worker) | 3,850 pkt/s | **55,027 pkt/s** (14.3×) |
| signatures stage | 244 µs (94.6%) | **7.3 µs** (41.6%) |
| WAN mean / throughput | 250 µs / 3,989 pkt/s | 29.2 µs / 33,722 pkt/s |
| match_packet micro (http+ctx / bare syn) | — | 10.8 / 7.0 µs |
| detections (LAN replay) | TP 209, FP 0, first at pkt 9 | **identical** |
| live 64 B flood forwarded | 29.7 Mbit/s ≈ 58 kpps (92% loss) | **123 Mbit/s ≈ 240 kpps (70% loss)** |
| live TCP bulk | 2.8–4.1 Gbit/s | 4.07 Gbit/s |

The live gain is indirect but real: the passive engine stops burning a vCPU
rescanning the rule table, and on the 2-vCPU VM that core now serves the
DPI queue. The detection ceiling moves from ~3.7k to ~34–55k packets/s —
the same order as what the box forwards under flood, so detections no
longer vanish wholesale under load. No rule semantics changed: candidate
membership is computed by the same test as before, memoized; replay
detections and the full lab battery (+ the #34 spoof test) are identical.

After the cache the remaining profile is ip_filter (5.7 µs, 33%) and the
AC scan itself on large payloads (WAN signatures 16.4 µs, 57%) — the next
perf PRs' targets, after fanout.

## 7. NFQUEUE fanout (plan 2.3, same day)

`packet_engine.workers` now means the number of NFQUEUE queues in nfqueue
mode (0 = one per CPU, capped at 16), and `dpi.queue_count` does the same
for the standalone DPI plane: the nft rule becomes
`queue flags bypass to base-(base+N-1)` and one listener (engine shard:
capture + pipeline + worker; DPI: listener + its own engine) binds each
queue. Given a queue range the kernel picks the queue by hashing the
SORTED address pair + protocol, so both directions of a connection always
share a shard and flow state stays shard-local.

Found the hard way, and now pinned by a test: nft's `fanout` FLAG is
`NFT_QUEUE_FLAG_CPU_FANOUT` — it picks the queue by the CPU that processes
the packet, which splits a connection's two directions across shards. With
the flag set, the lab's two-way exfil read as one-way everywhere and the
ban gate (correctly) refused to ban. The flag is not used; the plain range
is.

Verified in the lab (2-vCPU VM): DPI fanout 2 listeners on queues 110-111
with the full battery + spoof test green; engine inline fanout smoke with
2 shards on 100-101 (HTTP through inline verdicts, TRW scan ban fired from
a shard, enforcement held, both queues served packets). Distribution is by
host pair — with one attacker/one target the lab flood lands on one queue,
and a 64 B two-source flood measured the same total split across queues as
through one (~137 Mbit/s): at this VM's scale the box CPU is the ceiling,
not the listener thread. Fanout's value is on multi-core boxes carrying
many host pairs, where one listener/pipeline thread is the ceiling — the
per-queue `user_dropped` counters in `/proc/net/netfilter/nfnetlink_queue`
say when that point is reached. Per-SOURCE behavioral evidence spanning
many destinations (network sweeps) divides across shards; thresholds are
far below real volumes and the nft log monitor still sees everything
unsharded. The verdict channel stays unbounded (the plan said "bound it"):
a bounded channel can deadlock capture against pipeline — the reasoning is
in the engine source.

## 8. Reproduction

```sh
# Record (on the gateway VM; generates the same mix):
tcpdump -i <lan-if> -s 0 -c 120000 -w lab_lan.pcap &
tcpdump -i <wan-if> -s 0 -c 120000 -w lab_wan.pcap &
#   300 HTTP GETs, nmap -sS -p 1-200, the EXFILTEST pattern over a real
#   handshake, 50 UDP + 20 ICMP probes, `crmonban rules update`.
#   Flush bans between attack steps so enforcement doesn't mute the capture.

# Replay (host):
cargo bench --bench pcap_benchmark -- --pcap-path lab_lan.pcap --all \
    --attacker-ips <attacker-ip> --rules-dir <rules dir>

# Live (lab):
iperf3 -s -D                      # on target
ping -c 200 -i 0.01 <target>      # on attacker
iperf3 -c <target> -t 8           # TCP bulk
iperf3 -c <target> -u -l 64 -b 0 -t 6     # small-packet flood
iperf3 -c <target> -u -l 1400 -b 0 -t 6   # big-packet flood
# Engine OFF = systemctl stop crmonban && nft delete table inet crmonban
# (back up `nft list ruleset` first; restore and restart afterwards).
```

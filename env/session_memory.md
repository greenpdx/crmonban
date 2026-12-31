---
name: crmonban-work
description: "crmonban IPS optimization work — plan file, host clone, PR series, build quirks (user asked for this from the rv_pqc cwd)"
metadata:
  node_type: memory
  type: project
  originSessionId: 8b5ba0fa-31a0-4192-b4d8-81ff90c3c04a
  modified: 2026-12-31T23:06:19.369Z
---

crmonban (greenpdx/crmonban, user's nftables IPS) work started 2026-12-31 from this
unrelated cwd. The master plan (optimize / prevent panics / eBPF) is at
`/home/savages/crmonban_plan.md`; it builds on the repo's own
`docs/AUDIT_2026_12_31.md` and `docs/DEAD_CODE_INVENTORY.md`.

- Host working clone: `/home/savages/crmonban` (repo-local git identity set;
  `gh auth setup-git` done; gh account = greenpdx, repo owner).
- Host builds need `RUSTFLAGS="-L /home/savages/.local/lib"` — a `libpcap.so`
  symlink shim there, because libpcap-dev is absent and there is no sudo.
- Merged PR series (all lab-verified): #32/#33 panic policy + u8 overflow fix,
  #34 spoofing ban gate (two-way confirm), #35 lint/fuzz wall, #36 perf
  baseline doc (`docs/PERF_BASELINE_2026_12_31.md`), #37 cheap wins
  (opt-level 3, profiling off by default, verdict wait), #38/#39 signature
  candidate cache — the big one: `get_non_prefilter_rules` rescanned all 36k
  ET rules per packet; caching it took the pipeline from 259→18 µs/pkt
  (55k pkt/s single worker), live 64B flood forwarded 58→240 kpps,
  detections bit-identical. Stacking lesson: #38 was based on #37's branch
  and merged into it AFTER #37 landed, so main missed it; #39 carried it over.
- Lab gotcha: battery's scan→ban step fails spuriously if run within ~5 min
  of another scan from the same source (TRW first-contact novelty).
- PR F (#40) NFQUEUE fanout, lab-verified: `queue flags bypass to base-(base+N-1)`
  + one shard/listener per queue (engine: workers; DPI: dpi.queue_count;
  `effective_fanout` clamps). CRITICAL lesson: nft's `fanout` FLAG is
  CPU-fanout and splits a connection's directions across shards (broke the
  two-way ban gate live); the plain queue RANGE hashes sorted addr pair +
  proto and keeps both directions together — a firewall test pins the flag's
  absence. Distribution is per host pair. VM config now: dpi queue_num=110,
  queue_count=2 (dns_monitor owns 101). Verdict channel stays unbounded
  (bounding deadlocks capture vs pipeline).
- PR G (#41) eBPF bring-up: both BPF objects passed the 6.12 verifier
  unchanged; test_lab.sh 28/28 after fixing 3 bugs (cgroup ids must be the
  FULL 64-bit kernfs id via name_to_handle_at, not stat ino; bpftool keys
  need the `hex` keyword or writes silently fail; background jobs ignore
  SIGINT — use SIGTERM). EbpfManager wired: daemon mirrors ban/unban/flush
  via channel→writer task, CLI applies synchronously (CLI flush must empty
  the map NOW), reconcile re-adds all active bans each interval. Lab: ban →
  map → XDP drop at NIC verified; battery+spoof green with XDP enforcing.
  VM now runs crmonban-bpf-lab.service (enp6s0, --xdp-enforce, no tamper
  lock) + [ebpf] mapfile enabled; VM has clang/bpftool; ebpf tree at
  /root/ebpf_lab/ebpf.
- Next: PR H — Aya map writes instead of bpftool, ebpf_events loader
  ingestion validation (count-only → enforce → tamper rollout per plan 3.5).
  Then per-packet waste (plan 2.4), Hyperscan/DPI merge (2.5). Remaining
  pipeline hot spots: ip_filter (~5.7 µs), AC scan on large payloads.
- Full lab details and running state: [[monban-test-lab]] (in the
  `-home-savages` project's memory).

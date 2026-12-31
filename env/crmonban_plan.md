# crmonban plan — optimize, prevent panics, eBPF

Date: 2026-12-31. Repo state: greenpdx/crmonban main `308cfc5` (pushed today; includes
`docs/AUDIT_2026_12_31.md` and `docs/DEAD_CODE_INVENTORY.md`). Lab: monban VM + artex
running on this host. This plan builds on the audit's open findings (§4–6) and the
test-lab memory; each phase ends with live verification in the lab.

## Phase 0 — Two decisions that gate everything (audit 4.1, 4.2)

**D1. Panic policy.** Today `panic = "abort"` + NFQUEUE `bypass` flag + "accept
unparseable" means any panic on the packet path kills the daemon and the kernel fails
open until systemd restarts it. One crafted packet = inspection off.
Recommendation: switch release to `panic = "unwind"`, wrap each per-packet stage call
at the worker boundary (and the capture/pipeline threads) in `catch_unwind`; a
panicking packet is dropped, hex-logged, counted in metrics, and the pipeline keeps
running. Add a `std::panic::set_hook` that emits a SIEM/DB event. After unwind is in,
enable `overflow-checks = true` in release. Keep abort only for the lite/embedded
profile if size matters there. WAN tier config knob: fail-closed option on the queue
rule (drop when no listener) with `Restart=always` + start-limit in the unit.

**D2. Ban rule vs spoofing.** `BlockImmediately` on first Critical event bans
`ev.src_ip` for an hour; one spoofed UDP packet matching a priority-1 rule can ban an
arbitrary address (e.g. the site's resolver). Rule: **ban only sources seen in both
directions of a flow** (handshake or bidirectional UDP); spoofable single-packet
verdicts get a drop (or short XDP-level rate limit) without a ban. Same rule applies
to eBPF XDP events (port_scan/host_sweep are SYN-based, spoofable) — default those to
alert, not ban.

## Phase 1 — Panic prevention (defense in depth)

The audit already fixed the DNS-slice and SSH-reader panics. Remaining work:

1. **Boundary containment** (from D1): `catch_unwind` + panic hook + metrics. This is
   the safety net for everything below.
2. **Slice/index audit of the live path.** ~59 slicing sites in
   `layer234/`, `engine/`, `dpi.rs`, `flow/`; replace direct `[a..b]` indexing and
   unchecked offset arithmetic with `get()`/`checked_add` (the pattern already used in
   the SSH-reader fix). Priority files: `signatures/matcher.rs` (byte_test/byte_jump
   cursor walk), `layer234/parser.rs`, `http_detect/`, `core/parser.rs`.
   Live-path `unwrap`s are nearly all in test modules — the real ones to fix:
   `flow/tracker.rs:86` (`expect` after `get_or_create`), plus converting init-time
   expects (`workers.rs:551`, `dpi.rs:237`) into error returns.
3. **Lint wall.** On live-path modules: `#![deny(clippy::unwrap_used,
   clippy::expect_used, clippy::indexing_slicing, clippy::panic,
   clippy::arithmetic_side_effects)]` (allowed in `#[cfg(test)]`). Enforce in the
   CI clippy job so it can't regress.
4. **Fuzzing.** Extend `proto_fuzz` to cover every live parser: packet/etherparse
   wrapper, layer234 window parser, HTTP/DNS/TLS/SSH analyzers, signature byte-op
   evaluator, DPI regex preprocessing. Short run in CI, long run nightly. Keep the
   existing rule: no parser gets wired to the live path before it passes fuzz.
5. **Watch the backstop.** eBPF XDP ban map (Phase 3) keeps existing bans enforced at
   line rate even if the daemon dies — it converts "panic = fail open" into
   "panic = no *new* bans", a real mitigation for 4.2.

## Phase 2 — Optimize (measure first, then the known wins)

**2.0 Baseline.** No measurement of the real inline path exists yet.
- `cargo bench --bench pcap_benchmark -- --pcap-path <cap> --all` on a capture
  recorded in the lab (mix of nmap scan, HTTP, the ET-download traffic) → per-stage
  cost, per-packet percentiles, confusion matrix with `--attacker-ips`.
- Live NFQUEUE measurement in the lab: artex→target throughput through the monban VM
  (iperf-style bulk + hping3 packet rates) with the engine on/off → kernel round-trip
  cost. Record both in `docs/` as the baseline every later PR compares against.

**2.1 Cheap config/build wins (measure each delta):**
- `opt-level = "s"` → `3` for the WAN/default profile (keep "s"/"z" in the lite
  profile); LTO stays.
- Drop `profiling` from the default feature set (today every packet writes a histogram
  entry per stage); keep it for bench builds.

**2.2 Capture loop.** Replace the poll + 100 µs idle sleep with a blocking read;
apply verdicts as they arrive instead of once per loop turn. Lower latency and idle
CPU (echoes the ISSUE-01 lesson, which is fixed for the log monitor — 2 s interval,
incremental seek — but the packet loop still polls).

**2.3 Parallelism (audit 4.4).** `WorkerPool` is hardwired to one worker;
`packet_engine.workers` is a no-op; one slow packet stalls all traffic; the verdict
channel is unbounded. Preferred design: **NFQUEUE fanout** — nftables
`queue num 100-10N fanout` with one capture+pipeline+worker set per queue; the kernel
hashes by flow so per-flow ordering is preserved and the flow tables stay
shard-local (no shared-state rework). Bound the verdict channel. Make
`packet_engine.workers` mean the number of queues. (The parked `parallel-pipeline`
feature is the in-process alternative; fanout is simpler and scales the kernel side
too.)

**2.4 Per-packet waste:**
- `payload().to_vec()` in `core/parser.rs` — borrow (`&[u8]`/`Bytes`) instead of
  copying every payload.
- HTTP context rebuilt for the signature stage — build once per packet, share.
- Unknown flows probed by every protocol detector — gate probes by port + first-N
  packets per flow.
- Stop SSH inspection at NEWKEYS and kernel-bypass the rest of the flow (also removes
  the ciphertext-auth-counting false detection, audit 4.5.2).

**2.5 Bigger, later:**
- Hyperscan feature (or an aho-corasick prefilter) for signature content matching on
  the WAN tier.
- Merge the two inline paths (`dpi.rs` vs packet engine — two NFQUEUEs, two
  connection tables): fold DPI's regex rules in as an engine stage. Do this after
  fanout, since it changes the queue layout anyway.

**Acceptance for every perf PR:** bench numbers vs baseline + the lab regression
battery (scan→ban, EXFILTEST exactly-once, ET download clean, dashboard alive).

## Phase 3 — eBPF

Current state: `ebpf/` loader (XDP prefilter + LSM guard, Aya) **builds but has never
passed the kernel verifier** (build sandbox blocked bpf()); `src/ebpf_monitor.rs` is
live and already ingests loader JSON-stdout into the event pipeline (DB/D-Bus/SIEM —
the "loader needs logging" requirement is met); `src/ebpf.rs` `EbpfManager` (ban
writes into the XDP maps) is **never instantiated** and shells out to bpftool.

1. **Verifier bring-up in the lab.** Build `ebpf/` inside the monban VM (clang, llvm,
   libbpf-dev, bpftool; `make` generates vmlinux.h from the running 6.12 kernel), run
   `ebpf/test_lab.sh`. For the LSM guard, add `bpf` to the VM's `lsm=` cmdline +
   reboot. Expect verifier iterations — this is the step with unknowns.
2. **Wire `EbpfManager` into the ban path.** Instantiate when `[ebpf].enabled`; on
   ban/unban write the map alongside nftables (nftables stays the source of truth;
   XDP map is the fast path). Reconcile on `sync_interval_secs` and at startup so the
   map repopulates after a loader restart. First version can keep bpftool.
3. **Aya map writes instead of bpftool.** Removes a fork/exec per ban, the runtime
   bpftool dependency, and works cleanly under `--lock-bpf` with cgroup trust
   (`crmonban.slice` + `--trust-cgroup`, per ebpf/README).
4. **Event path verification end-to-end in the lab**, count-only mode first:
   hping3 flood from artex → `heavy_hitter`/`traffic` events → DB + dashboard;
   nmap → XDP `port_scan` event; confirm dedup/volume is sane. Then decide per event
   type: alert vs ban (D2 says spoofable XDP events default to alert). Add a
   CUSUM/EWMA consumer on the per-second `traffic` stats (distinct_src, syn_to_ack)
   for SYN-flood detection with an XDP rate-limit response rather than bans.
5. **Enforce + self-protection rollout order:** count-only → `--xdp-enforce` (with
   mgmt IPs in `--allow`!) → `--enforce-tamper --lock-bpf --trust-init` last.
   Document the escape hatch (reboot) before enabling tamper enforcement.
6. **Later:** move the "first N packets per connection" sampling / established-flow
   bypass from nftables conntrack-mark into XDP; per-interface stats onto the
   dashboard.

## Suggested PR sequence

| PR | Content | Verify |
|----|---------|--------|
| A | D1: unwind + catch_unwind boundary + panic hook/metrics + overflow-checks | kill-test: feed a forced-panic packet in a test build, daemon keeps inspecting |
| B | D2: two-way-seen ban gate; drop-not-ban for spoofable verdicts | lab: spoofed UDP critical rule → no ban; real scan → ban |
| C | Slice/arith audit + lint wall + proto_fuzz extension | CI green, fuzz corpus clean |
| D | Baselines: lab pcap + NFQUEUE throughput numbers into docs/ | numbers recorded |
| E | opt-level 3, profiling out of default, blocking capture read | bench delta vs D |
| F | NFQUEUE fanout multi-worker, bounded verdict channel | bench delta; ordering per flow holds |
| G | eBPF verifier bring-up + test_lab.sh in VM; EbpfManager wired (bpftool) | ban appears in XDP map; XDP drop at line rate |
| H | Aya map writes + startup/interval reconcile; event-path lab validation | flood → event → dashboard; loader restart → map repopulated |
| I | Payload borrow, HTTP-context dedup, probe gating, SSH NEWKEYS cutoff | bench delta + regression battery |
| J | (optional) Hyperscan/prefilter; DPI-engine merge | bench delta |

## Risks / watch items

- The audit's rule-direction fix (10) already changes what matches — watch alert/ban
  volume on first deploy of current main before layering more changes.
- Fanout changes flow-table sharding; keep TRW/bruteforce windows per shard keyed by
  source — a source hashing to multiple queues across flows is expected, thresholds
  may need a shared-nothing aggregation pass (check during F).
- `--xdp-enforce` can lock out management: allowlist 192.169.42.20 / mgmt nets before
  enforcing; mirror the mgmt_guard lesson.
- `extra234` has 1 failing test (`dot1x::test_hub_bypass_detection`) — fix before
  ever enabling that feature; not on this plan's critical path.

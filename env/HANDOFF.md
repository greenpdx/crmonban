# Session handoff — 31 December 2026

Everything a fresh machine/session needs to continue the crmonban
optimize/harden/eBPF work. This `env/` directory is a transfer branch
(`env/handoff-2026-12-31`), not meant to merge into main — the pcaps alone
would bloat history.

## Where the work stands

Merged PR series, each lab-verified on the Incus lab (all on main):

| PR | What |
|----|------|
| #32/#33 | Panic policy: unwind + catch_unwind containment, panic telemetry, overflow-checks; u8 overflow fix the lab battery caught |
| #34 | Spoofing ban gate: only two-way-confirmed flows (or behavioral multi-packet detections) may ban (audit 4.1) |
| #35 | Packet-path lint wall (no unwrap/indexing on live path, 456 fixes) + proto_fuzz to 828,844 cases |
| #36 | Perf baseline: `docs/PERF_BASELINE_2026_12_31.md` — every later perf PR measures against it |
| #37 | opt-level 3, profiling out of default build, verdict-wait in capture loop |
| #38/#39 | **Signature candidate cache**: get_non_prefilter_rules rescanned all 36k ET rules per packet; caching → pipeline 259→18 µs/pkt, 55k pkt/s single worker. (#38 was stacked on #37's branch and merged into it after #37 landed, so #39 carried it to main — don't stack again.) |
| #40 | NFQUEUE fanout: `queue flags bypass to base-(base+N-1)`, one capture+pipeline (engine) / listener (DPI) shard per queue. NEVER the nft `fanout` flag — that's CPU fanout and splits a connection's directions (broke the two-way ban gate live; a firewall test pins its absence) |
| #41 | eBPF bring-up: both BPF objects pass the 6.12 verifier, test_lab.sh 28/28, EbpfManager wired into ban/unban/flush with writer task + reconcile; ban → XDP map → NIC-level drop verified. `docs/EBPF_BRINGUP_2026_12_31.md` |

**Next: PR H** — Aya map writes from the daemon instead of bpftool (no fork
per ban; works under `--lock-bpf` with cgroup trust), `ebpf_events` loader
ingestion validation end-to-end (count-only → enforce → tamper rollout per
plan 3.5). Then plan 2.4 per-packet waste, 2.5 Hyperscan/DPI merge.
Remaining pipeline hot spots: ip_filter (~5.7 µs), AC scan on large payloads.

## This directory

- `crmonban_plan.md` — the master plan (lived at `~/crmonban_plan.md`)
- `scripts/battery.sh` — lab regression battery (scan→ban, enforcement,
  EXFILTEST exactly-once, ET download clean, panic check, dashboard)
- `scripts/spoof_test.sh` — the #34 gate check (spoofed single packets must
  not ban; real handshaked exfil must)
- `scripts/live_measure.sh` — engine on/off live throughput measurement
- `scripts/record_capture.sh` — records the baseline pcap mix on the VM
- `captures/` — the pcaps `docs/PERF_BASELINE_2026_12_31.md` §1 measures
  (replay with `cargo bench --bench pcap_benchmark -- --pcap-path ... --all
  --attacker-ips 198.18.66.10 --rules-dir <etrules>`)
- `monban_config.toml` — the VM's current `/etc/crmonban/config.toml`
  (DPI fanout on queues 110-111, `[ebpf]` mapfile fast path enabled,
  af_packet engine on enp6s0)
- `session_memory.md` — the assistant session's memory notes (quirks,
  lessons; written for Claude but human-readable)

Scripts assume the host runs them with `incus exec` against the lab below;
paths inside point at the session scratchpad — adjust log paths when reusing.

## The lab (Incus, host-local)

- **monban** VM (2 vCPU/4 GiB, Debian 13, kernel 6.12, has internet):
  enp5s0 = WAN 10.7.42.23, enp6s0 = attacker side 198.18.66.1,
  enp7s0 = target side 198.18.77.1. Services: crmonban.service (binary at
  /usr/local/bin), crmonban-bpf-lab.service (XDP enforce on enp6s0, no
  tamper lock — transient systemd-run unit, won't survive reboot),
  labhttp on target. BPF toolchain installed; ebpf tree at
  /root/ebpf_lab/ebpf; config backup /root/config.toml.pre_fanout.
- **artex** container = attacker 198.18.66.10 (nmap, hping3, curl, iperf3)
- **target** container = 198.18.77.10 (python http.server :80 "labhttp",
  iperf3, tcpdump)
- Containers have NO internet: install debs via host `apt-get download` +
  `incus file push` + `dpkg -i`. The VM has internet.
- ET rules on VM at /var/lib/crmonban/data/rules (54 files); host copy was
  at ~/crmonban_lab_captures/etrules (47 MB, re-pull from VM if needed).
- Authorization: offensive traffic from artex against monban/target inside
  this isolated lab is sanctioned IPS validation; keep scope to the lab.

## Host build quirks (old machine; adapt per machine)

- No libpcap-dev + no sudo → every cargo command needs
  `RUSTFLAGS="-L $HOME/.local/lib"` with a symlink
  `~/.local/lib/libpcap.so → /lib/x86_64-linux-gnu/libpcap.so.0.8`.
- Deploy build: `cargo build --release --no-default-features --features
  lite --bin crmonban --bin crmonban-display`, push with `incus file push`,
  install to /usr/local/bin, restart crmonban.service. Host and VM are both
  Debian 13/glibc 2.41 so host-built binaries run in the VM.
- The loader (`ebpf/` crate) builds on the host with plain cargo; the
  `.bpf.o` objects build in the VM (`make` needs the running kernel's BTF).

## CI parity (run before every PR)

`cargo test` (all targets), `cargo clippy --lib --bins --tests` (the deny
attributes make wall violations hard errors), `cargo check
--no-default-features --features lite --bin crmonban`, `cargo test --lib
--features all-protocols,tls-proxy,journald-monitor,parallel-pipeline,llm`,
`cargo check --lib --features extra234,extra34,wireless,scan,dbus`,
`cargo run --bin proto_fuzz` (expect 828,844 cases, 0 panics).

## Hard-won gotchas

- Battery's scan→ban step is invisible to TRW if repeated within ~5 min
  from the same source (first-contact novelty is by design) — cooldown
  between scans or step 1 fails spuriously.
- nft queue RANGE hashes sorted (saddr,daddr,proto) — both directions of a
  conn share a shard. The nft `fanout` FLAG is per-CPU and splits them.
- bpftool map keys need the `hex` keyword or writes fail silently.
- Cgroup ids for BPF maps are the full 64-bit kernfs id
  (`name_to_handle_at`), not `stat -c %i`.
- Background jobs in non-interactive shells ignore SIGINT — SIGTERM.
- The engine verdict channel must stay unbounded (bounding deadlocks
  capture against pipeline); reasoning at the channel in engine/mod.rs.
- dns_monitor owns NFQUEUE 101 on the VM — that's why DPI fanout moved to
  110-111.
- `crmonban flush/unban` from the CLI mirrors the XDP map synchronously;
  don't remove that path (lab-found staleness bug otherwise).

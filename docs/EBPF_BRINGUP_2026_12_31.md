# eBPF bring-up, 31 December 2026

Plan Phase 3, steps 1 and 2: first time the `ebpf/` programs met a kernel
verifier, plus `EbpfManager` wired into the ban path. Lab: the Monban VM
(Debian 13, kernel 6.12.122, 2 vCPU), `bpf` already in the boot LSM list and
`lockdown=integrity`, so no reboot was needed.

## Verifier bring-up (Phase 3.1)

Built in the VM (`clang 19`, `make` generates `vmlinux.h` from the running
kernel); loader built on the host (same glibc) and pushed. Both objects —
`xdp_prefilter.bpf.o` (XDP, `-mcpu=v3`) and `lsm_guard.bpf.o` (BPF LSM) —
**loaded and passed the verifier unchanged on the first attempt**.
`make test` (sketch math) passes on the host.

`test_lab.sh` now passes **28/28**: XDP blacklist/allowlist/scan-flag/
SYN-rate drops, all four sketch detections (`port_scan`, `host_sweep`,
`heavy_hitter`, spoofed-flood `traffic` totals), LSM self-protection
(signals, ptrace, file writes/unlink, bpf() lock, XDP-detach survival),
per-cgroup connect policy, exec reporting, and cgroup trust including
restart survival.

Three real bugs were found and fixed on the way:

1. **Cgroup ids were the bare inode number.** `bpf_get_current_cgroup_id()`
   returns the full 64-bit kernfs id — generation in the upper half, inode in
   the lower. Once a kernfs idr slot is reused (ordinary cgroup churn), the
   generation is nonzero and an ino-keyed map entry never matches again. The
   loader's `--trust-cgroup` and the test/README now resolve the full id from
   the directory's file handle (`name_to_handle_at`).
2. **The conn-policy test wrote its map key without bpftool's `hex`
   keyword**, so bytes like `2b` failed to parse and the policy write
   silently never happened — the exact trap `src/ebpf.rs::map_key_hex`
   documents. The connect-deny path itself was correct.
3. **`kill -INT` to the backgrounded test loader did nothing** — a
   non-interactive shell starts background jobs with SIGINT ignored. The
   script stops it with SIGTERM, and no longer leaves it running into the
   next phase's bpf() lock (which used to kill it mid-poll with a confusing
   EPERM).

## Ban path wiring (Phase 3.2)

`[ebpf].enabled` with `method.mapfile` now arms the fast path:

- `Crmonban::ban`/`unban`/`flush_all` mirror every change into the pinned
  XDP maps. In the daemon the mirror is an unbounded channel to an async
  writer task (the ban path is synchronous and must not block on a bpftool
  subprocess). In a CLI process there is no task and the mirror runs
  synchronously — found in the lab: a CLI `flush` restored nftables
  instantly while XDP kept dropping the source until the next reconcile.
- A reconcile task repopulates the maps from the ban table at startup and
  every `sync_interval_secs` (default 60, lab 30). It re-adds **every**
  active ban each pass — map updates are idempotent upserts, and the local
  cache cannot see a map wiped underneath it — and removes entries whose
  ban expired or was lifted out-of-band.
- nftables remains the source of truth everywhere; every map write is
  best-effort with the reconcile as repair.

## End-to-end in the lab

Loader on the attacker-facing interface (`--iface enp6s0 --xdp-enforce`,
no tamper lock yet), daemon with `[ebpf]` enabled:

- artex scan → TRW ban → `crmonban_blacklist` holds `198.18.66.10` within
  a second (bpftool dump), **XDP drops the source at the NIC**:
  `R_BLOCK_V4` 18 → 25 across 5 pings, 100% loss for the banned source.
  This is the Phase-3 backstop realized: the drop no longer needs the
  daemon alive.
- Loader restart: the pinned maps persist, the ban stays enforced; the
  startup + periodic reconcile covers the repin-empty case.
- CLI `flush`: the map empties immediately (synchronous mirror), and the
  periodic reconcile also removed CLI-flushed entries in the pre-fix build
  within one interval.
- Full lab battery + the #34 spoof test pass with XDP enforcement live on
  the attacker interface and the fast path armed.

## Still open (PR H)

Aya map writes from the daemon instead of bpftool (removes a fork/exec per
ban and works under `--lock-bpf` with cgroup trust); loader event ingestion
validation end-to-end (`ebpf_events` → DB/dashboard, count-only first);
then the enforce/tamper rollout order per plan 3.5.

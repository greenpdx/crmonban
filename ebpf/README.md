# CR Monban eBPF

eBPF programs for CR Monban, plus a Rust loader (Aya) that runs them and prints events as JSON lines.

## What is here

| File | Hook | Does |
|---|---|---|
| `bpf/xdp_prefilter.bpf.c` | XDP, WAN interface | Allowlist, Monban ban list (v4 and v6), bogus sources, malformed IP and TCP headers, tiny or overlapping fragments, null, xmas, SYN+FIN and SYN+RST scans, per source SYN rate (v6 counted per /64) |
| `bpf/sketch.h` | shared | Hash, Count-Min and HyperLogLog helpers, also built on the host by `make test` |
| `bpf/lsm_guard.bpf.c` | BPF LSM | Self-protection (signals, ptrace, writes, unlink and rename of Monban files, bpf() lock), per cgroup outbound connect allowlist, exec events with parent comm |
| `src/main.rs` | user space | Loads both, pins maps in /sys/fs/bpf, attaches, fills the maps, reads the ring buffers |
| `test_lab.sh` | lab VM | Builds a veth pair into a netns and checks every rule |

## Kernel needs

Debian 13 (6.12) or Ubuntu with kernel 7 both work. The XDP program works out of the box.
The LSM guard needs `bpf` in the LSM list. Check with `cat /sys/kernel/security/lsm`.
If it is missing, add it to the kernel command line, keeping the existing order, for example

    lsm=lockdown,capability,landlock,yama,apparmor,bpf

then `update-grub` and reboot. Turn on lockdown (`lockdown=integrity`) and set
`kernel.unprivileged_bpf_disabled=1` too.

## Build

    apt install clang llvm libbpf-dev bpftool hping3 strace
    make            # makes bpf/vmlinux.h from the running kernel, then build/*.bpf.o
    make test       # sketch math, runs anywhere
    cargo build --release

The XDP object uses BPF atomics (`-mcpu=v3`), which need kernel 5.12 or newer.
The objects use CO-RE, so one build runs on both kernels. The `lsm/bpf` program reads
only its first argument, because kernel 6.14 and later added a fourth argument to that hook.

## Run

Start in count only mode, watch the stats, then enforce.

    ./target/release/crmonban-bpf --iface enp1s0 --allow 192.168.10.0/24 \
        --protect-pid $(pidof crmonban) --protect-path /etc/crmonban \
        --protect-path /usr/local/bin/crmonban --report-exec

Then add `--xdp-enforce --enforce-tamper --lock-bpf`. Leave out `--iface` on a host tier box.
Run it as a systemd service. With `--enforce-tamper`, root cannot signal it from a shell,
so `--trust-init` is what lets `systemctl stop` work and lets systemd use bpf() for its
own unit firewalling. Without `--trust-init` the only way to stop it is a reboot, which is
the strongest setting but painful in the lab.

## Sketches (scan and DDoS detection)

The XDP program measures traffic with fixed size structures, so spoofed sources
can't exhaust them. It only reports. Monban decides and writes bans back into
`crmonban_blacklist`, which XDP enforces at line rate.

| Detection | How | Event |
|---|---|---|
| Heavy hitter | Count-Min sketch, 4 rows of 2048, packets per source per interval | `heavy_hitter` once per source per interval |
| Port scan | 64 HyperLogLog registers per source over (protocol, port) of SYNs and UDP | `port_scan` with distinct port estimate |
| Host sweep | 64 HyperLogLog registers per source over destination address | `host_sweep` with distinct host estimate |
| Spoofed flood | Per interval totals plus a 256 register HyperLogLog of all sources | `traffic` every interval |

The kernel keeps only registers and a count of nonzero ones, and compares that
count to a threshold the loader works out from `--scan-ports` and `--scan-hosts`.
No floating point runs in the kernel. Scan registers reset after `--scan-window-secs`
(default 300), so a slow scan that stays under 25 ports in 5 minutes is left for
the TRW stage in Monban.

The `traffic` line every second has `pps`, `syn_ps`, `ack_only_ps`, `distinct_src`
and `syn_to_ack`. In a spoofed SYN flood `distinct_src` jumps and `syn_to_ack`
climbs, because handshakes never finish. Run CUSUM or EWMA on those in Monban.

IPv6 sources are counted per /64. v4 keys are `0xFFFF << 48 | address`.

Default thresholds are 2000 packets per second for a heavy hitter, 25 ports and
15 hosts in 5 minutes. A clinic usually has few public addresses, so on the WAN
tier lower `--scan-hosts` to about the number of public IPs you have. Allowlist
known heavy peers such as a remote PACS or backup target.

`make test` checks the sketch math on the host. Thresholds fire near the
configured value, a client hitting 3 ports never fires, distinct source estimates
are within 10%, and Count-Min never under counts.

## Connect policy (host tier)

A cgroup listed in `crmonban_conn_policy` may only connect to entries in
`crmonban_conn_allow`. Value 1 enforces, value 2 only reports. Allow entries match
address plus port, then address with port 0 (any port), then port with an all zero
address (any address). The cgroup id is the FULL 64-bit kernfs id of the cgroup
directory — what `bpf_get_current_cgroup_id()` returns — not the bare inode
number, which is only its lower 32 bits and stops matching once the kernfs slot
has been reused (the upper half is a generation counter). Get it from the
directory's file handle (`name_to_handle_at`); `cgid_of` in `test_lab.sh` shows
how, and the loader's `--trust-cgroup` resolves ids the same way. See
`test_lab.sh` for the byte layout of the key.

## Monban side

Monban's `src/ebpf.rs` writes bans with `method = "mapfile"`. Point it at the maps
these programs pin

```toml
[ebpf]
enabled = true

[ebpf.method.mapfile]
path = "/sys/fs/bpf/crmonban_blacklist"
path6 = "/sys/fs/bpf/crmonban_blacklist6"
```

With `--lock-bpf`, Monban's bpftool runs must be trusted. Use cgroup trust (below)
and nothing else is needed. Writing the maps from Rust through Aya instead of
bpftool would remove a subprocess per ban and is faster.

## Cgroup trust (recommended over pids)

Put Monban and the loader in `crmonban.slice` and run the loader with
`--trust-cgroup crmonban.slice --trust-init`. Every process in the slice, and every
child such as bpftool, is trusted and protected. Monban can restart and stays
protected, with no pid to pass and no gap.

Trust the slice, not `crmonban.service`. systemd makes a new cgroup, with a new id,
each time a service restarts, but the slice stays as long as the loader runs in it.

Writes to cgroupfs files of the slice or anything below it (`cgroup.procs`,
`cgroup.kill`, `cgroup.freeze`, limits) are denied to everyone outside it, so an
attacker can't move a process into the slice, freeze Monban, or kill it through
`cgroup.kill`. systemd needs `--trust-init` to start and restart units in the slice.

Install

    cp systemd/crmonban.slice systemd/crmonban-bpf.service /etc/systemd/system/
    mkdir -p /etc/systemd/system/crmonban.service.d
    cp systemd/crmonban_slice.conf /etc/systemd/system/crmonban.service.d/slice.conf
    mkdir -p /var/log/crmonban /usr/local/lib/crmonban-bpf
    cp build/*.bpf.o /usr/local/lib/crmonban-bpf/
    cp target/release/crmonban-bpf /usr/local/bin/
    systemctl daemon-reload && systemctl enable --now crmonban-bpf crmonban

Edit `--iface` and `--allow` in `crmonban-bpf.service` first.

## Lab status

Verifier bring-up done (2026-12-31, Debian 13 / kernel 6.12, BPF LSM active):
both objects load, attach and pass the verifier; `test_lab.sh` passes 28/28.
End-to-end with the daemon on the Monban VM: a TRW scan ban appears in
`crmonban_blacklist`, XDP drops the source at the NIC (`R_BLOCK_V4` counts it),
the ban survives a loader restart, the reconcile repairs out-of-band changes,
and a CLI `unban`/`flush` clears the map immediately (synchronous mirror).
Details in `docs/EBPF_BRINGUP_2026_12_31.md`.

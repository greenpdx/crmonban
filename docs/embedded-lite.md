# monban-lite — embedded / architecture-agnostic builds

`monban-lite` is a Cargo feature profile for running monban on embedded gateways
and switches (OpenWrt, SONiC, DENT, or a vendor Linux on ARM / MIPS / aarch64),
where RAM, flash and CPU are tight and the host is not x86.

It keeps the full inline IPS and drops only what is cleanly separable and heavy
or non-portable.

## What lite keeps vs. drops

**Kept** — the whole data path and detection core:

- nftables ban engine and set management
- NFQUEUE deep packet inspection (the inline IPS path)
- log and journald monitors, port-scan detection, TRW
- layer234 scan/flood/brute-force detection
- the signature + protocol analyzers (TLS/HTTP/DNS/SSH/…)
- flow tracking, correlation, the packet engine
- the host malware detector — BPF syscall monitor (Symbiote / BPFDoor),
  port-hopping, and DNS covert-channel detection

**Dropped** (relative to the default build):

- `ml-advanced` — the `burn` neural-net models (tens of MB; not in the default
  build either)
- `profiling` — pipeline latency histograms
- `llm` — the local/cloud LLM triage integration
- `wireless` — 802.11 monitor-mode detection
- `hyperscan` — the discontinued Intel Hyperscan C library (x86-centric)
- the benchmark / synthetic-traffic / closed-loop **test harness**

The lightweight anomaly scorer (`ml-detection`: `rand`/`bincode`, pure Rust) is
kept, because it is woven through the packet-engine pipeline and costs almost
nothing. The heavy neural nets (`ml-advanced`) are what stays out.

> The detection core is compile-time entangled — the protocol analyzers
> reference the signature engine throughout, and flow/protocols build on the
> shared `core`/`engine` pipeline types — so lite cannot drop `signatures` or
> `packet-engine` at compile time. To shed their **runtime** cost on a
> constrained device, disable them in config (see below); the code stays in the
> binary but loads none of the heavy data.

## Architecture-agnostic by construction

Two changes make the build portable off x86 without per-target patching:

- **No OpenSSL.** `reqwest` and `lettre` use **rustls** (pure Rust) instead of
  native-tls, so there is no system OpenSSL to cross-provision.
- **Arch-correct BPF syscall match.** The malware detector's audit parser
  matches the enriched `SYSCALL=bpf` name, or the raw syscall number for the
  build target via `libc::SYS_bpf` (x86_64 321, aarch64 280, arm 386, …) — no
  hardcoded x86 number.

Remaining native dependencies, all standard and available for every Linux arch:
**libpcap** (packet capture), **libnetfilter_queue** (NFQUEUE), and **SQLite**
(bundled — compiled from source, no target package needed).

## Building

Native (verify the feature set compiles and links):

```
cargo build --release --no-default-features --features lite --bin crmonban
# add crmonban-display for the dashboard, or use lite-dbus for D-Bus control
```

Cross-compile with the `cross` tool (recommended — Docker image bundles the
toolchain; add the two C libs to a custom image if the base lacks them):

```
cargo install cross
cross build --release --no-default-features --features lite \
    --bin crmonban --target aarch64-unknown-linux-gnu
```

Cross-compile with a local GCC cross toolchain (linkers are preconfigured in
`.cargo/config.toml`):

```
sudo apt install gcc-aarch64-linux-gnu           # host toolchain
# plus target libpcap / libnetfilter_queue in the sysroot
rustup target add aarch64-unknown-linux-gnu
cargo build --release --no-default-features --features lite \
    --bin crmonban --target aarch64-unknown-linux-gnu
```

The release profile already optimizes for size (`opt-level = "s"`, LTO, symbol
strip, `panic = "abort"`). For the smallest binary use the `release-small`
profile (`opt-level = "z"`):

```
cargo build --profile release-small --no-default-features --features lite --bin crmonban
```

## Smallest runtime footprint

On a very constrained device, trim what the kept subsystems load at runtime via
config — no rebuild needed:

- `[signatures] enabled = false` — skip loading the Emerging Threats ruleset,
  the single largest memory user.
- `[packet_engine] enabled = false` — run NFQUEUE-only, skipping af_packet
  capture and the worker pipeline.
- Disable `[dns_monitor]` / `[port_hopping]` / `[ebpf_malware]` if a given
  malware check is not wanted (each is off by default).

With these off, monban runs as a lean nftables + NFQUEUE IPS with the malware
detector, well within a small router's budget.

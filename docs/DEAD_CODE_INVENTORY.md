# Dead code inventory

Code in this tree that the daemon does not run today, where it lives, whether
it still builds, and what it needs before it can be switched on.

"Not reached" means no caller from the daemon (`src/main.rs`, `src/cli.rs`,
`Daemon::run`, the packet engine). Benchmarks and tests may still use it. The
tracing was done by reading and by `grep`, then checked with the builds listed
under each table. Sizes are lines of Rust, tests included.

See `docs/AUDIT_2026_12_31.md` for the security and performance findings.

## 1. Parked behind a feature that is off by default

None of this is compiled into the default or lite build.

| Code | Lines | Feature | Builds | Tests |
|---|---|---|---|---|
| 18 protocol parsers, see 1.1 | 6,700 | `all-protocols`, or one `proto-*` each | yes | pass |
| `src/tls_proxy.rs` | 706 | `tls-proxy` | yes | pass |
| `src/journald_monitor.rs` | 460 | `journald-monitor` | yes | pass |
| `src/parallel/` | 295 | `parallel-pipeline` | yes | pass |
| `src/llm/` | 5,900 | `llm` | yes | pass |
| `src/layer234/extra234/` | 4,000 | `extra234` | yes | **1 fails** |
| `src/layer234/extra34/` | 1,750 | `extra34` | yes | pass |
| `src/wireless/` | 3,900 | `wireless` | yes | pass |
| `src/network/` | 1,700 | `scan` | yes | pass |
| ML neural models | not traced | `ml-advanced` | not checked (needs `burn`) | not run |
| Hyperscan matcher | part of `signatures/` | `hyperscan` | not checked (needs the C library) | not run |

The first four rows were parked in this change. Before it they were compiled
into every build. Moving them out removes about 8,100 lines and 24 crates from
the default build (344 crates down to 320), including `rcgen`, `x509-parser`
and `pem`.

Checked with.

```sh
cargo test  --locked --lib --features all-protocols,tls-proxy,journald-monitor,parallel-pipeline,llm
cargo check --locked --lib --features extra234,extra34,wireless,scan,dbus
cargo test  --locked --lib --features extra234                                                     # 1 fails
```

CI runs the first two on every push so parked code does not rot.

### 1.1 Protocol parsers

The default and lite builds now use `wired-protocols` (HTTP, DNS, TLS, SSH).
These 18 are complete parsers on the newer `ProtocolParser` trait. They
register through `protocols::init_registry()`, and only a test calls that.

| Parser | Lines | Feature |
|---|---|---|
| SMTP | 2,706 | `proto-smtp` |
| SMB | 1,943 | `proto-smb` |
| DCERPC | 240 | `proto-dcerpc` |
| FTP | 153 | `proto-ftp` |
| RFB (VNC) | 141 | `proto-rfb` |
| IKE | 141 | `proto-ike` |
| TFTP | 140 | `proto-tftp` |
| MQTT | 138 | `proto-mqtt` |
| NTP | 136 | `proto-ntp` |
| Modbus | 135 | `proto-modbus` |
| EtherNet/IP | 132 | `proto-enip` |
| DNP3 | 126 | `proto-dnp3` |
| SIP | 103 | `proto-sip` |
| SNMP | 92 | `proto-snmp` |
| DHCP | 91 | `proto-dhcp` |
| Kerberos | 87 | `proto-kerberos` |
| RDP | 86 | `proto-rdp` |
| NFS | 82 | `proto-nfs` |

To use one.

1. Create the registry once in `WorkerThread::new` with `init_registry()`.
2. In the protocol stage, look up a parser by port or by `probe()`, keep its
   `ProtocolState` on the flow, and call `parse()`.
3. Turn `ProtocolAlert` values into `DetectionEvent`s.
4. Add the `proto-*` feature to the build.

The same wiring brings in the newer HTTP, DNS, TLS and SSH parsers (see
section 3.1). Every parser must go through `proto_fuzz` first, since a panic
on the packet path stops inspection.

### 1.2 Known failures in parked code

Fix this before turning the feature on.

- **`extra234`. `dot1x::tests::test_hub_bypass_detection` fails.** No alert is
  produced.

The `llm` sanitizer used to fail two of its own tests and leak secrets. That
is fixed (see `llm/privacy.rs` and its tests). It is a set of regular
expressions, so it reduces what reaches a model and cannot promise that
nothing does. Keep `local_only` on for sites that must not send data out.

### 1.3 What each parked module needs

| Module | Entry point | Needed to wire it |
|---|---|---|
| `tls_proxy` | `start_tls_proxy()` | A task in `Daemon::run`. The firewall already installs redirect rules when `tls_proxy.enabled` is set, so today that setting sends TLS to a port with no listener. The daemon now logs a warning in that case |
| `journald_monitor` | `start_journald_monitoring()` | A task in `Daemon::run` next to the log monitor, and a config section |
| `parallel` | `parallel_process()` | A caller. The worker pool is single threaded (audit 4.4), and this is one way to change that |
| `llm` | `llm::analyzer` | A caller. Wire text is attacker controlled, so banners and usernames would be prompt input |
| `extra234`, `extra34` | trackers re-exported from `layer234` | Nothing instantiates them. `Detector` needs fields and calls for each. The layer 2 ones only see frames in AF_PACKET mode |
| `wireless` | `wireless::capture` | A monitor mode interface and a task |
| `network` (`scan`) | `network::cli` | CLI commands |

## 2. Compiled in, but not reached

This code is in the default build and cannot be parked cleanly, because types
from it are used by code that is live. It is listed so it can be found.

| Code | Lines | Why it is not reached | Needed to wire it |
|---|---|---|---|
| `ProtocolDetector::process` and `analyze_http_attacks`, `analyze_dns_attacks`, `analyze_tls_attacks`, `analyze_ssh_attacks` (`protocols/detector.rs`) | part of 720 | The worker calls `analyze()` (parse only) and does its own matching | Call `process()` from the worker, or move its checks into the worker's match |
| `src/http_detect/` | 1,300 | Only used through `ProtocolDetector::with_http_attack_engine`, which only a benchmark calls | Build the detector with a patterns file in `WorkerThread::new` |
| `src/threat_intel/` | 2,500 | `WorkerThread::load_threat_intel` has no caller | Call it at engine start, and refresh on a timer |
| GeoIP in `src/ipfilter/` | part of 1,200 | `WorkerThread::load_geoip` has no caller | Call it at engine start. Port to `maxminddb` 0.31 first (`.cargo/audit.toml`) |
| IP filter settings | | `WorkerThread::set_ipfilter_config` has no caller | Pass the config through `WorkerConfig` |
| `src/correlation/` | 2,400 | `enable_correlation: false` is hard coded in `start_packet_engine` | A config key. Check memory bounds first |
| `src/wasm/` | 1,400 | `enable_wasm` has no config key, and the loader is a stub | Audit 4.6 |
| `src/engine/actions.rs` | 445 | `ActionExecutor` is built in `PacketEngine::start` and dropped. Its ban, reject, drop and rate limit bodies are placeholders | Either delete it or route verdicts through it. The live path is the verdict channel and the ban bridge |
| `src/siem.rs` | 708 | Only `SiemConfig` is used | Create a `SiemExporter` and feed it events |
| `src/shared_whitelist.rs` | 396 | Only `SharedWhitelistConfig` is used | Start `watch_whitelist_file` |
| `src/ebpf.rs` | 449 | Only `EbpfConfig` is used. `ebpf_monitor` is live | Create an `EbpfManager` |
| `PacketEngine::set_db_writer` | | No caller | Pass a `BatchedWriterHandle` at engine start |
| `PacketEngine::process_packet` | | Returns an empty list (`engine/mod.rs`, marked TODO) | Implement or delete |
| `firewall.rs` `add_syn_scan_rule`, `add_null_scan_rule`, `add_xmas_scan_rule`, `add_fin_scan_rule`, `add_udp_scan_rule` | | Reported unused by the compiler | Call from the port scan rule set, or delete |
| `ipc/server.rs` `read_message`, `send_message` | | Reported unused by the compiler | Delete |
| `dpi.rs` `should_inspect_port` | | Reported unused by the compiler | Call from `process_packet`, or delete |
| `HasshDatabase::unverified_entries` | | Deliberately not loaded | Find the algorithm string and a source for each entry, then move it into `load_embedded` |

Parking `siem`, `shared_whitelist` and `ebpf` needs their config structs moved
into `config.rs` first, so the module can be gated without breaking config
parsing.

## 3. Duplicates

### 3.1 Two protocol stacks

- **Older, live.** `HttpAnalyzer`, `DnsAnalyzer`, `TlsAnalyzer` and
  `SshAnalyzer`, called through `ProtocolDetector::analyze`.
- **Newer, not reached.** The `ProtocolParser` trait with per flow
  `ProtocolState`, rule buffers and the registry. It has its own HTTP, DNS,
  TLS and SSH parsers, plus the 18 in section 1.1.

For SSH the newer one is better. It handles direction and fills the
`ssh.hassh` rule buffers (audit 4.5). Pick one stack and remove the other.

### 3.2 Two inline paths

`src/dpi.rs` and the packet engine both read an NFQUEUE and both issue
verdicts. Each has its own rules and its own connection table.

### 3.3 Two WASM stage entry points

`impl StageProcessor for WasmEngine` in `wasm/mod.rs` fills `FlowInfo`. The
worker does not use it. It calls `process_packet` with an empty context.

## 4. Settings that have no effect

| Setting | Why |
|---|---|
| `packet_engine.workers` | `WorkerPool::new` always creates one worker |
| Protocol analyzer settings | The worker builds `ProtocolDetector` from `ProtocolConfig::default()` |
| `WasmConfig` (`plugin_dir`, `hot_reload`) | The worker builds `WasmEngine::new()` |
| `PluginConfig.timeout_ms`, `max_memory_bytes` | No runtime enforces them |
| Flow reassembly buffers | Filled when enabled, but read only in `SignatureEngine`'s `StageProcessor::process`, which the worker does not call (it calls `match_packet`). The protocol parsers read one packet payload at a time |

## 5. Benchmarks

- `benches/pcap_benchmark.rs` was rewritten to drive `engine::WorkerPool`,
  the pipeline the daemon runs. The earlier version used removed modules and
  did not compile.
- Neither benchmark ran under `cargo bench` before. Both have their own
  `main`, and without `harness = false` cargo wrapped them in the test harness
  and never called it. `Cargo.toml` now declares both.

## 6. In the default build, but only for testing

- `src/testing/` (4,800 lines) is behind the `testing` feature, and `testing`
  is in `default`. The benchmark binaries depend on it. Dropping it from
  `default` needs `required-features` on those binaries.
- The `profiling` feature is part of `nids`, so each pipeline stage records a
  histogram entry for every packet in the default build.

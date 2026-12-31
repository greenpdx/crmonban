//! PCAP/CSV replay benchmark for the real detection pipeline.
//!
//! Reads packets from PCAP files, or flow records from NetFlow v3 CSV files,
//! and feeds them to `engine::WorkerPool`: the same stages, in the same order,
//! with the same alert analyzer that the daemon's packet engine runs. Nothing
//! is re-implemented here, so the numbers describe the shipped pipeline.
//!
//! ```sh
//! cargo bench --bench pcap_benchmark -- --pcap-path capture.pcap --all
//! cargo bench --bench pcap_benchmark -- --csv-path flows.csv --signatures
//! ```
//!
//! What it does not measure:
//!
//! - NFQUEUE. Packets come from a file, so there is no kernel round trip and
//!   no verdict latency. This is the cost of inspection only.
//! - Real time. Packets are replayed as fast as they can be processed, and the
//!   pipeline stamps them on arrival. Rate based detectors (scans, floods)
//!   therefore see compressed time and can fire more than on the live capture.
//! - More than one worker. The engine runs one worker (see
//!   docs/AUDIT_2026_12_31.md, 4.4). `--parallel`, `--threads` and
//!   `--batch-size` are accepted for old command lines and ignored.
//!
//! This file was rewritten. The earlier version drove its own copies of the
//! stages through `crmonban::scan_detect` and `crmonban::brute_force`, modules
//! that no longer exist, and had not compiled since they were removed.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use clap::Parser;
use pcap::{Capture, Linktype};

use crmonban::core::{IpProtocol, Packet, PacketAnalysis, TcpFlags};
use crmonban::engine::{PipelineConfig, PipelineStage, WorkerConfig, WorkerPool};

#[derive(Parser, Debug)]
#[command(name = "pcap_benchmark")]
#[command(about = "Benchmark the detection pipeline with PCAP or CSV traffic")]
struct Args {
    /// Path to PCAP file or directory
    #[arg(short, long, default_value = "data/pcap")]
    pcap_path: PathBuf,

    /// Maximum packets (or CSV records) to measure, after warmup (0 = unlimited)
    #[arg(short, long, default_value = "100000")]
    max_packets: usize,

    /// Enable flow tracking (stage 1). On by default; most stages need a flow
    #[arg(long, default_value = "true", action = clap::ArgAction::Set)]
    flow: bool,

    /// Enable layer 2-4 detection (stage 2: scans, floods, brute force)
    #[arg(long)]
    layer234: bool,

    /// Enable signature matching (stage 3)
    #[arg(long)]
    signatures: bool,

    /// Enable protocol analysis (stage 4: HTTP, DNS, TLS)
    #[arg(long)]
    protocols: bool,

    /// Enable the IP filter (stage 0). No threat intel feeds or GeoIP database
    /// are loaded, the same as in the daemon today
    #[arg(long)]
    threat_intel: bool,

    /// Enable ML detection (stage 6). The engine learns for its first 10,000
    /// flows before it scores anything
    #[arg(long)]
    ml: bool,

    /// Enable every stage the daemon can run (0, 1, 2, 3, 4 and 6)
    #[arg(long)]
    all: bool,

    /// Rules directory for the signature stage (falls back to ./rules)
    #[arg(long)]
    rules_dir: Option<PathBuf>,

    /// Packets (or records) to run before measuring
    #[arg(long, default_value = "1000")]
    warmup: usize,

    /// Path to CSV file or directory (NetFlow v3 format). Selects CSV mode
    #[arg(short, long)]
    csv_path: Option<PathBuf>,

    /// Ignored. The engine runs one worker
    #[arg(long)]
    parallel: bool,

    /// Ignored. The engine runs one worker
    #[arg(long, default_value = "0")]
    threads: usize,

    /// Ignored. The engine runs one worker
    #[arg(long, default_value = "1000")]
    batch_size: usize,

    /// CICIDS2017 dataset mode: enables ground truth labeling.
    /// Tuesday: FTP-Patator + SSH-Patator (attacker: 192.168.10.51)
    #[arg(long)]
    cicids2017: bool,

    /// Custom attacker IPs for ground truth (comma-separated)
    #[arg(long, value_delimiter = ',')]
    attacker_ips: Option<Vec<String>>,

    /// Attack ports for ground truth (comma-separated)
    #[arg(long, value_delimiter = ',')]
    attack_ports: Option<Vec<u16>>,

    // `cargo bench` passes `--bench` to every bench binary.
    #[arg(long, hide = true)]
    bench: bool,
}

/// Ground truth for PCAP mode: which sources are attackers, on which ports.
struct GroundTruth {
    attacker_ips: HashSet<IpAddr>,
    attack_ports: HashSet<u16>,
    /// Attackers seen in a signature match
    detected_attackers: HashSet<IpAddr>,
    /// Measured packets until the first detection of each attacker
    packets_to_detection: Vec<(IpAddr, usize)>,
}

impl GroundTruth {
    fn from_args(args: &Args) -> Option<Self> {
        if !args.cicids2017 && args.attacker_ips.is_none() {
            return None;
        }
        let mut attacker_ips = HashSet::new();
        let mut attack_ports = HashSet::new();

        if args.cicids2017 {
            // CICIDS2017 Tuesday dataset: FTP-Patator + SSH-Patator
            attacker_ips.insert("192.168.10.51".parse::<IpAddr>().unwrap());
            attack_ports.insert(21);
            attack_ports.insert(22);
        }
        for ip in args.attacker_ips.iter().flatten() {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                attacker_ips.insert(ip);
            }
        }
        attack_ports.extend(args.attack_ports.iter().flatten().copied());

        Some(Self {
            attacker_ips,
            attack_ports,
            detected_attackers: HashSet::new(),
            packets_to_detection: Vec::new(),
        })
    }

    fn is_attack(&self, src_ip: IpAddr, dst_port: u16) -> bool {
        self.attacker_ips.contains(&src_ip)
            && (self.attack_ports.is_empty() || self.attack_ports.contains(&dst_port))
    }
}

/// NetFlow v3 CSV record (NF-ToN-IoT format)
#[derive(Debug, Clone)]
#[allow(dead_code)] // fields kept as parsed from the dataset
struct CsvFlowRecord {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    l7_proto: u16,
    in_bytes: u64,
    in_pkts: u64,
    out_bytes: u64,
    out_pkts: u64,
    tcp_flags: u8,
    flow_duration_ms: u64,
    label: String,
    attack: String,
}

impl CsvFlowRecord {
    /// Parse a CSV line into a flow record
    fn from_csv_line(line: &str, header_map: &std::collections::HashMap<String, usize>) -> Option<Self> {
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() < 10 {
            return None;
        }

        let get_field = |name: &str| -> Option<&str> {
            header_map.get(name).and_then(|&idx| fields.get(idx).copied())
        };

        let src_ip = get_field("IPV4_SRC_ADDR")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
            .map(IpAddr::V4)?;
        let dst_ip = get_field("IPV4_DST_ADDR")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
            .map(IpAddr::V4)?;
        let src_port = get_field("L4_SRC_PORT")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let dst_port = get_field("L4_DST_PORT")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let protocol = get_field("PROTOCOL")
            .and_then(|s| s.parse().ok())
            .unwrap_or(6);
        let l7_proto = get_field("L7_PROTO")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let in_bytes = get_field("IN_BYTES")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let in_pkts = get_field("IN_PKTS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let out_bytes = get_field("OUT_BYTES")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let out_pkts = get_field("OUT_PKTS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let tcp_flags = get_field("TCP_FLAGS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let flow_duration_ms = get_field("FLOW_DURATION_MILLISECONDS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let label = get_field("Label")
            .unwrap_or("Unknown")
            .to_string();
        let attack = get_field("Attack")
            .unwrap_or("")
            .to_string();

        Some(Self {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            l7_proto,
            in_bytes,
            in_pkts,
            out_bytes,
            out_pkts,
            tcp_flags,
            flow_duration_ms,
            label,
            attack,
        })
    }

    /// Convert to a Packet for processing through the pipeline
    fn to_packet(&self) -> Packet {
        let protocol = match self.protocol {
            6 => IpProtocol::Tcp,
            17 => IpProtocol::Udp,
            1 => IpProtocol::Icmp,
            58 => IpProtocol::Icmpv6,
            other => IpProtocol::Other(other),
        };

        let mut pkt = Packet::new(0,self.src_ip, self.dst_ip, protocol,"lo");
        // Set ports and flags via layer access
        if let Some(tcp) = pkt.tcp_mut() {
            tcp.src_port = self.src_port;
            tcp.dst_port = self.dst_port;
            if self.protocol == 6 {
                tcp.flags = TcpFlags {
                    syn: (self.tcp_flags & 0x02) != 0,
                    ack: (self.tcp_flags & 0x10) != 0,
                    fin: (self.tcp_flags & 0x01) != 0,
                    rst: (self.tcp_flags & 0x04) != 0,
                    psh: (self.tcp_flags & 0x08) != 0,
                    urg: (self.tcp_flags & 0x20) != 0,
                    ece: false,
                    cwr: false,
                };
            }
        } else if let Some(udp) = pkt.udp_mut() {
            udp.src_port = self.src_port;
            udp.dst_port = self.dst_port;
        }
        pkt.raw_len = (self.in_bytes / self.in_pkts.max(1)) as u32;

        pkt
    }
}

/// Confusion matrix against ground truth.
#[derive(Debug, Default)]
struct Confusion {
    true_positives: u64,
    false_positives: u64,
    true_negatives: u64,
    false_negatives: u64,
}

impl Confusion {
    fn record(&mut self, detected: bool, is_attack: bool) {
        match (detected, is_attack) {
            (true, true) => self.true_positives += 1,
            (true, false) => self.false_positives += 1,
            (false, true) => self.false_negatives += 1,
            (false, false) => self.true_negatives += 1,
        }
    }

    fn total(&self) -> u64 {
        self.true_positives + self.false_positives + self.true_negatives + self.false_negatives
    }

    fn ratio(num: u64, den: u64) -> f64 {
        if den == 0 { 0.0 } else { num as f64 / den as f64 }
    }

    fn precision(&self) -> f64 {
        Self::ratio(self.true_positives, self.true_positives + self.false_positives)
    }

    fn recall(&self) -> f64 {
        Self::ratio(self.true_positives, self.true_positives + self.false_negatives)
    }

    fn f1(&self) -> f64 {
        let (p, r) = (self.precision(), self.recall());
        if p + r == 0.0 { 0.0 } else { 2.0 * p * r / (p + r) }
    }

    fn accuracy(&self) -> f64 {
        Self::ratio(self.true_positives + self.true_negatives, self.total())
    }

    fn print(&self) {
        println!("  TP {}  FP {}  TN {}  FN {}", self.true_positives, self.false_positives, self.true_negatives, self.false_negatives);
        println!(
            "  precision {:.4}  recall {:.4}  F1 {:.4}  accuracy {:.4}",
            self.precision(), self.recall(), self.f1(), self.accuracy()
        );
    }
}

/// Stages in pipeline order, with the name used in the report.
const STAGES: [(PipelineStage, &str); 8] = [
    (PipelineStage::IpFilter, "0 ip_filter"),
    (PipelineStage::FlowTracker, "1 flow_tracker"),
    (PipelineStage::Layer234Detect, "2 layer234"),
    (PipelineStage::SignatureMatching, "3 signatures"),
    (PipelineStage::ProtocolAnalysis, "4 protocols"),
    (PipelineStage::WasmPlugins, "5 wasm"),
    (PipelineStage::MLDetection, "6 ml"),
    (PipelineStage::Correlation, "7 correlation"),
];

/// Per stage counters read from the worker pool: (passes, marked, nanoseconds).
type StageCounters = Vec<(u64, u64, u64)>;

struct Benchmark {
    args: Args,
    config: PipelineConfig,
    pool: WorkerPool,
    ground_truth: Option<GroundTruth>,

    // Measured (after warmup)
    packets: usize,
    bytes: u64,
    parse_failures: usize,
    /// Per item time through the pipeline, nanoseconds
    latencies_ns: Vec<u64>,
    events_by_detector: BTreeMap<String, u64>,
    events_by_type: BTreeMap<String, u64>,
    items_with_events: u64,
    blocking_verdicts: u64,
    /// Events reported when the open detection windows were closed at the end
    window_events: u64,
    confusion: Confusion,
    labels: BTreeMap<String, u64>,
    stage_baseline: StageCounters,
    next_id: u64,
}

impl Benchmark {
    fn new(args: Args) -> Self {
        let all = args.all;
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = args.threat_intel || all;
        config.enable_flows = args.flow || all;
        config.enable_layer234 = args.layer234 || all;
        config.enable_signatures = args.signatures || all;
        config.enable_protocols = args.protocols || all;
        config.enable_ml = args.ml || all;
        // Not reachable in the daemon: no config key enables the WASM stage and
        // correlation is hard coded off. Leave both off so this matches it.
        config.enable_wasm = false;
        config.enable_correlation = false;

        let worker_config = WorkerConfig {
            rules_dir: args.rules_dir.clone().or_else(|| WorkerConfig::default().rules_dir),
            ..Default::default()
        };

        Self {
            ground_truth: GroundTruth::from_args(&args),
            pool: WorkerPool::new(worker_config),
            config,
            args,
            packets: 0,
            bytes: 0,
            parse_failures: 0,
            latencies_ns: Vec::new(),
            events_by_detector: BTreeMap::new(),
            events_by_type: BTreeMap::new(),
            items_with_events: 0,
            blocking_verdicts: 0,
            window_events: 0,
            confusion: Confusion::default(),
            labels: BTreeMap::new(),
            stage_baseline: Vec::new(),
            next_id: 0,
        }
    }

    fn stage_counters(&self) -> StageCounters {
        STAGES
            .iter()
            .map(|(stage, _)| {
                self.pool
                    .stage_metrics()
                    .get(*stage)
                    .map(|m| {
                        let s = m.snapshot();
                        (s.pass_count, s.marked_count, s.processing_time_ns)
                    })
                    .unwrap_or((0, 0, 0))
            })
            .collect()
    }

    fn print_setup(&self, what: &str) {
        println!("Stages enabled:");
        for (stage, name) in STAGES {
            println!("  {:<16} {}", name, if self.config.is_stage_enabled(stage) { "on" } else { "off" });
        }
        if self.args.parallel || self.args.threads != 0 {
            println!("Note: --parallel/--threads/--batch-size are ignored. The engine runs one worker.");
        }
        if self.config.enable_ml {
            println!("Note: the ML stage learns for its first 10,000 flows before it scores.");
        }
        if let Some(ref gt) = self.ground_truth {
            println!("Ground truth:");
            println!("  attacker IPs: {:?}", gt.attacker_ips);
            println!("  attack ports: {:?}", gt.attack_ports);
        }
        println!("Max {}: {}", what, if self.args.max_packets == 0 { "unlimited".to_string() } else { self.args.max_packets.to_string() });
        println!("Warmup: {} {}", self.args.warmup, what);
        println!();
    }

    /// Run one packet through the pipeline. Returns the analysis and the time
    /// the pipeline took.
    async fn run_packet(&mut self, packet: Packet) -> (PacketAnalysis, Duration) {
        let start = Instant::now();
        let analysis = self.pool.process_full(packet, &self.config).await;
        (analysis, start.elapsed())
    }

    /// Record a measured item. Returns true when a signature matched.
    fn record(&mut self, analysis: &PacketAnalysis, took: Duration, bytes: u64) -> bool {
        self.packets += 1;
        self.bytes += bytes;
        self.latencies_ns.push(took.as_nanos() as u64);

        if !analysis.events.is_empty() {
            self.items_with_events += 1;
        }
        let mut signature_hit = false;
        for event in &analysis.events {
            *self.events_by_detector.entry(event.detector.clone()).or_insert(0) += 1;
            *self.events_by_type.entry(format!("{:?}", event.event_type)).or_insert(0) += 1;
            signature_hit |= event.detector == "signature";
        }
        if analysis.verdict.is_blocking() {
            self.blocking_verdicts += 1;
        }
        signature_hit
    }

    /// The layer 2-4 stage judges scans and floods per time window and reports
    /// when a window closes. A replay finishes long before that, so close the
    /// open windows at the end of the input and count what they report.
    async fn flush_windows(&mut self) {
        if !self.config.enable_layer234 {
            return;
        }
        for event in self.pool.flush_layer234().await {
            self.window_events += 1;
            *self.events_by_detector.entry(event.detector.clone()).or_insert(0) += 1;
            *self.events_by_type.entry(format!("{:?}", event.event_type)).or_insert(0) += 1;
        }
    }

    fn collect_files(path: &Path, extensions: &[&str], recurse: bool) -> anyhow::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        if path.is_file() {
            files.push(path.to_path_buf());
        } else if path.is_dir() {
            for entry in fs::read_dir(path)? {
                let p = entry?.path();
                if p.is_dir() {
                    if recurse {
                        files.extend(Self::collect_files(&p, extensions, recurse)?);
                    }
                } else if p.extension().and_then(|e| e.to_str()).is_some_and(|e| extensions.contains(&e)) {
                    files.push(p);
                }
            }
        }
        files.sort();
        Ok(files)
    }

    /// Replay PCAP file(s).
    async fn run_pcap(&mut self) -> anyhow::Result<()> {
        let files = Self::collect_files(&self.args.pcap_path, &["pcap", "pcapng"], false)?;
        if files.is_empty() {
            println!("No PCAP files found at {:?}", self.args.pcap_path);
            return Ok(());
        }

        println!("PCAP replay benchmark");
        println!("=====================");
        println!("Files: {:?}", files.iter().filter_map(|p| p.file_name()).collect::<Vec<_>>());
        self.print_setup("packets");

        let limit = self.args.max_packets;
        let warmup = self.args.warmup;
        let mut seen = 0usize;
        let mut measured_start: Option<Instant> = None;

        'files: for file in files {
            println!("Processing {:?}...", file.file_name().unwrap_or_default());
            let mut cap = Capture::from_file(&file)?;
            let linktype = cap.get_datalink();

            while let Ok(raw) = cap.next_packet() {
                self.next_id += 1;
                let packet = match parse_frame(linktype, self.next_id, raw.data) {
                    Some(p) => p,
                    None => {
                        self.parse_failures += 1;
                        continue;
                    }
                };

                let is_warmup = seen < warmup;
                if !is_warmup && measured_start.is_none() {
                    self.stage_baseline = self.stage_counters();
                    measured_start = Some(Instant::now());
                }
                seen += 1;

                let (src_ip, dst_port, bytes) = (packet.src_ip(), packet.dst_port(), packet.raw_len as u64);
                let (analysis, took) = self.run_packet(packet).await;
                if is_warmup {
                    continue;
                }

                let signature_hit = self.record(&analysis, took, bytes);
                if let Some(ref mut gt) = self.ground_truth {
                    // As before: only signature matches count as a detection
                    // here. Scan and brute force alerts are behavioural and
                    // are reported in the event tables instead.
                    let is_attack = gt.is_attack(src_ip, dst_port);
                    if signature_hit && is_attack && gt.detected_attackers.insert(src_ip) {
                        gt.packets_to_detection.push((src_ip, self.packets));
                    }
                    self.confusion.record(signature_hit, is_attack);
                }

                if seen % 10_000 == 0 {
                    print!("\r  {} packets...", seen);
                    std::io::stdout().flush()?;
                }
                if limit > 0 && self.packets >= limit {
                    break 'files;
                }
            }
            println!();
        }

        let elapsed = measured_start.map(|s| s.elapsed()).unwrap_or_default();
        self.flush_windows().await;
        self.print_results("packets", elapsed);
        Ok(())
    }

    /// Replay NetFlow CSV record(s): one synthetic packet per flow record.
    async fn run_csv(&mut self, path: PathBuf) -> anyhow::Result<()> {
        let files = Self::collect_files(&path, &["csv"], true)?;
        if files.is_empty() {
            println!("No CSV files found at {:?}", path);
            return Ok(());
        }

        println!("CSV flow benchmark");
        println!("==================");
        println!("Files: {:?}", files.iter().filter_map(|p| p.file_name()).collect::<Vec<_>>());
        println!("Each flow record becomes one synthetic packet with no payload, so");
        println!("content signatures and protocol analysis have nothing to match.");
        self.print_setup("records");

        let limit = self.args.max_packets;
        let warmup = self.args.warmup;
        let mut seen = 0usize;
        let mut measured_start: Option<Instant> = None;

        'files: for file in files {
            println!("Processing {:?}...", file.file_name().unwrap_or_default());
            let mut lines = BufReader::new(File::open(&file)?).lines();

            let header_map: HashMap<String, usize> = match lines.next() {
                Some(Ok(line)) => line.split(',').enumerate().map(|(i, n)| (n.trim().to_string(), i)).collect(),
                _ => continue,
            };

            for line in lines.map_while(Result::ok) {
                let Some(record) = CsvFlowRecord::from_csv_line(&line, &header_map) else {
                    self.parse_failures += 1;
                    continue;
                };

                let is_warmup = seen < warmup;
                if !is_warmup && measured_start.is_none() {
                    self.stage_baseline = self.stage_counters();
                    measured_start = Some(Instant::now());
                }
                seen += 1;

                self.next_id += 1;
                let mut packet = record.to_packet();
                packet.id = self.next_id;
                let (analysis, took) = self.run_packet(packet).await;
                if is_warmup {
                    continue;
                }

                self.record(&analysis, took, record.in_bytes + record.out_bytes);
                // Dataset ground truth: the record's own label. Any event from
                // any stage counts as a detection.
                let is_attack = record.attack != "Benign" && !record.attack.is_empty();
                self.confusion.record(!analysis.events.is_empty(), is_attack);
                let label = if record.attack.is_empty() { record.label.clone() } else { record.attack.clone() };
                *self.labels.entry(label).or_insert(0) += 1;

                if seen % 100_000 == 0 {
                    print!("\r  {} records...", seen);
                    std::io::stdout().flush()?;
                }
                if limit > 0 && self.packets >= limit {
                    break 'files;
                }
            }
            println!();
        }

        let elapsed = measured_start.map(|s| s.elapsed()).unwrap_or_default();
        self.flush_windows().await;
        self.print_results("records", elapsed);
        Ok(())
    }

    fn print_results(&mut self, what: &str, elapsed: Duration) {
        println!();
        println!("Results");
        println!("=======");
        if self.packets == 0 {
            println!("Nothing was measured: the input had no more than the {} warmup {}.", self.args.warmup, what);
            if self.parse_failures > 0 {
                println!("{} {} could not be parsed.", self.parse_failures, what);
            }
            return;
        }

        let secs = elapsed.as_secs_f64().max(f64::EPSILON);
        println!("Measured {}: {}", what, self.packets);
        println!("Bytes: {}", self.bytes);
        println!("Unparseable (skipped): {}", self.parse_failures);
        println!("Elapsed: {:.3} s (wall clock, includes reading and parsing the input)", secs);
        println!("Throughput: {:.0} {}/s, {:.2} Mbit/s", self.packets as f64 / secs, what, self.bytes as f64 * 8.0 / secs / 1e6);

        self.latencies_ns.sort_unstable();
        let n = self.latencies_ns.len();
        let pct = |p: f64| self.latencies_ns[(((n - 1) as f64) * p).round() as usize] as f64 / 1000.0;
        let mean = self.latencies_ns.iter().sum::<u64>() as f64 / n as f64 / 1000.0;
        println!();
        println!("Pipeline time per item (microseconds)");
        println!(
            "  mean {:.2}  p50 {:.2}  p95 {:.2}  p99 {:.2}  max {:.2}",
            mean, pct(0.50), pct(0.95), pct(0.99), pct(1.0)
        );

        println!();
        println!("Per stage (from the pipeline's own counters, warmup excluded)");
        println!("  {:<16} {:>10} {:>10} {:>12} {:>8}", "stage", "passes", "marked", "mean ns", "share");
        let now = self.stage_counters();
        let deltas: Vec<(u64, u64, u64)> = now
            .iter()
            .enumerate()
            .map(|(i, &(p, m, t))| {
                let (bp, bm, bt) = self.stage_baseline.get(i).copied().unwrap_or((0, 0, 0));
                (p.saturating_sub(bp), m.saturating_sub(bm), t.saturating_sub(bt))
            })
            .collect();
        let total_ns: u64 = deltas.iter().map(|d| d.2).sum();
        for ((_, name), (passes, marked, ns)) in STAGES.iter().zip(&deltas) {
            if *passes == 0 {
                continue;
            }
            println!(
                "  {:<16} {:>10} {:>10} {:>12.0} {:>7.1}%",
                name,
                passes,
                marked,
                *ns as f64 / *passes as f64,
                if total_ns == 0 { 0.0 } else { *ns as f64 * 100.0 / total_ns as f64 }
            );
        }

        println!();
        println!("Detections");
        println!("  {} with at least one event: {}", what, self.items_with_events);
        println!("  blocking verdicts: {}", self.blocking_verdicts);
        println!("  events from closing open windows at end of input: {}", self.window_events);
        if self.events_by_detector.is_empty() {
            println!("  no events");
        } else {
            println!("  events by detector:");
            for (detector, count) in &self.events_by_detector {
                println!("    {:<24} {}", detector, count);
            }
            println!("  events by type:");
            for (kind, count) in &self.events_by_type {
                println!("    {:<24} {}", kind, count);
            }
        }

        if !self.labels.is_empty() {
            println!();
            println!("Dataset labels");
            for (label, count) in &self.labels {
                println!("  {:<24} {}", label, count);
            }
        }

        if self.confusion.total() > 0 {
            println!();
            if let Some(ref gt) = self.ground_truth {
                println!("Ground truth (a signature match counts as a detection)");
                self.confusion.print();
                println!("  attackers detected: {} of {}", gt.detected_attackers.len(), gt.attacker_ips.len());
                for (ip, at) in &gt.packets_to_detection {
                    println!("    {} first detected at measured packet {}", ip, at);
                }
            } else {
                println!("Ground truth (dataset label, any event counts as a detection)");
                self.confusion.print();
            }
        }
    }
}

/// Parse one captured frame according to the capture's link type.
fn parse_frame(linktype: Linktype, id: u64, data: &[u8]) -> Option<Packet> {
    match linktype {
        Linktype::ETHERNET => Packet::from_ethernet_bytes(id, data, "pcap"),
        // Raw IP, no link header.
        Linktype::RAW | Linktype::IPV4 | Linktype::IPV6 => Packet::from_ip_bytes(id, data, "pcap"),
        // Linux cooked capture v1: a 16 byte pseudo header, then IP.
        Linktype::LINUX_SLL => Packet::from_ip_bytes(id, data.get(16..)?, "pcap"),
        _ => Packet::from_ethernet_bytes(id, data, "pcap"),
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let csv_path = args.csv_path.clone();
    let mut benchmark = Benchmark::new(args);

    // The pipeline stages are async. One current-thread runtime drives the
    // whole run, the same shape as the engine's pipeline thread.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        match csv_path {
            Some(path) => benchmark.run_csv(path).await,
            None => benchmark.run_pcap().await,
        }
    })
}

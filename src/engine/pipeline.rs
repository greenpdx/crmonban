//! Processing pipeline
//!
//! Routes packets through the detection engines.
//!
//! ## Pipeline Design (v4)
//!
//! The pipeline processes packets through 8 sequential stages:
//! 0. IP Filter - IP blocklist, GeoIP, threat intel IOC matching (ipfilter + threat intel)
//! 1. Flow Tracker - Connection state tracking
//! 2. Layer2 Detect - Scans, DoS, brute force via vector similarity (layer2detect)
//! 3. Signature Matching - Aho-Corasick + rule verification
//! 4. Protocol Analysis - HTTP/DNS/TLS parsers + attack detection (httpAttack, DNS, TLS)
//! 5. WASM Plugins - Custom analysis via WebAssembly
//! 6. ML Detection - Flow-based anomaly scoring
//! 7. Correlation - DB write + alert generation
//!
//! Stage order is configurable via `PipelineConfig::stage_order` for optimization.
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

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender};
use futures_util::FutureExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::core::{
    DetectionAction, DetectionEvent, DetectionType, FlowKey, IpProtocol, Packet, Severity,
};
use crate::database::{BatchedWriterHandle, IntervalStats};

use super::flow_disposition::{FlowVerdictCache, FlowVerdictCacheConfig};
use super::workers::{WorkerPool, WorkerConfig};
use super::EngineStats;

// Re-export StageProcessor from crmonban-types
pub use crate::types::StageProcessor;

/// Pipeline configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineConfig {
    /// Packet buffer size
    pub buffer_size: usize,
    /// Enable IP filtering (Stage 0) - includes GeoIP and threat intel
    pub enable_ipfilter: bool,
    /// Enable flow tracking
    pub enable_flows: bool,
    /// Enable Layer 2-4 detection (Stage 2) - scans, DoS, brute force
    /// Replaces: enable_scan_detect, enable_dos, enable_brute_force
    pub enable_layer234: bool,
    /// Enable protocol analysis
    pub enable_protocols: bool,
    /// Enable signature matching
    pub enable_signatures: bool,
    /// Enable ML/anomaly detection
    pub enable_ml: bool,
    /// Enable correlation
    pub enable_correlation: bool,
    /// Enable WASM plugin processing
    pub enable_wasm: bool,
    /// Stats update interval (seconds)
    pub stats_interval_secs: u64,
    /// Stage execution order (configurable for optimization)
    /// Default order: IpFilter, Flow, Layer234Detect, Signatures, Protocols, Wasm, ML, Correlation
    #[serde(default = "default_stage_order")]
    pub stage_order: Vec<PipelineStage>,
    /// Trace each packet's journey through the stages to stderr (debugging).
    #[serde(default)]
    pub trace_packets: bool,

    /// Mark proven-good flows so the kernel bypasses the rest in-kernel (the
    /// queue-until-decided model). When false, good flows are re-inspected every
    /// packet (legacy / first-N relies on the nft count cutoff instead).
    #[serde(default)]
    pub bypass_good_flows: bool,

    /// Clean (accepted) packets a flow must accumulate before it is marked good
    /// for bypass. Bounds the "judged good too early" window.
    #[serde(default = "default_bypass_after_packets")]
    pub bypass_after_packets: u32,

    /// Interval (seconds) between PERF log lines (throughput, latency, drops,
    /// captured vs processed keep-up). Default 60; lower it for live debugging,
    /// raise it (or set the log level above INFO) to quiet it down.
    #[serde(default = "default_perf_interval_secs")]
    pub perf_interval_secs: u64,

    /// How often (milliseconds) to close layer 2-4 detection windows that have
    /// aged out, so a source that sent a burst and went quiet is still judged
    /// and its window memory released. 0 disables the sweep, which restores
    /// the old behaviour: a window is examined only when a later packet from
    /// the same source crosses its boundary.
    #[serde(default = "default_layer234_sweep_interval_ms")]
    pub layer234_sweep_interval_ms: u64,
}

fn default_layer234_sweep_interval_ms() -> u64 {
    1000
}

fn default_bypass_after_packets() -> u32 {
    4
}

fn default_perf_interval_secs() -> u64 {
    60
}

/// Default stage order per v4 spec (with Layer234Detect replacing individual stages)
fn default_stage_order() -> Vec<PipelineStage> {
    vec![
        PipelineStage::IpFilter,        // Stage 0: IP filtering + GeoIP + Threat Intel
        PipelineStage::FlowTracker,     // Stage 1: Connection tracking
        PipelineStage::Layer234Detect,    // Stage 2: Scans, DoS, brute force (replaces Stages 2, 2b, 3)
        PipelineStage::SignatureMatching,   // Stage 3: Signature matching
        PipelineStage::ProtocolAnalysis,    // Stage 4: Protocol parsing
        PipelineStage::WasmPlugins,         // Stage 5: WASM plugins
        PipelineStage::MLDetection,         // Stage 6: ML anomaly detection
        PipelineStage::Correlation,         // Stage 7: Alert correlation
    ]
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            buffer_size: 10_000,
            enable_ipfilter: true,       // Stage 0: IP filtering enabled by default
            enable_flows: true,          // Stage 1: Flow tracking enabled
            enable_layer234: true,   // Stage 2: Layer 2-4 detection enabled
            enable_protocols: false,
            enable_signatures: false,
            enable_ml: false,
            enable_correlation: false,
            enable_wasm: false,
            stats_interval_secs: 1,
            stage_order: default_stage_order(),
            trace_packets: false,
            bypass_good_flows: false,
            bypass_after_packets: default_bypass_after_packets(),
            perf_interval_secs: default_perf_interval_secs(),
            layer234_sweep_interval_ms: default_layer234_sweep_interval_ms(),
        }
    }
}

impl PipelineConfig {
    /// Check if a stage is enabled based on its type
    pub fn is_stage_enabled(&self, stage: PipelineStage) -> bool {
        match stage {
            PipelineStage::IpFilter => self.enable_ipfilter,
            PipelineStage::FlowTracker => self.enable_flows,
            PipelineStage::Layer234Detect => self.enable_layer234,
            PipelineStage::SignatureMatching => self.enable_signatures,
            PipelineStage::ProtocolAnalysis => self.enable_protocols,
            PipelineStage::WasmPlugins => self.enable_wasm,
            PipelineStage::MLDetection => self.enable_ml,
            PipelineStage::Correlation => self.enable_correlation,
        }
    }
}

/// Detections whose evidence is many packets of behavior from one source
/// (scans, sweeps, floods, brute force, long-term patterns). Their traffic is
/// unestablished by nature, so they may carry a ban without a two-way flow.
/// Everything else — a signature or content match, a protocol anomaly — can be
/// triggered by a single packet, which a blind spoofer can send with any
/// source address, so it may only ban when the flow is two-way confirmed
/// (audit 4.1).
fn may_ban_one_way(event_type: &DetectionType) -> bool {
    matches!(
        event_type,
        DetectionType::PortScan
            | DetectionType::NetworkScan
            | DetectionType::DoS
            | DetectionType::BruteForce
            | DetectionType::Beaconing
            | DetectionType::DataExfiltration
    )
}

/// Align emitted event actions with the ENFORCED policy verdict, so the
/// daemon's ban bridge bans the source exactly when the engine actually blocks
/// it, not on a pre-policy stage suggestion that the alert analyzer (confidence
/// plus per-severity policy) downgraded to Accept. At most one ban per blocking
/// verdict: the first ban-eligible event carries it and the rest alert.
fn align_event_actions(events: &mut [DetectionEvent], blocking: bool, src_two_way: bool) {
    if blocking {
        // The ban rides on the first event that is allowed to carry one
        // (audit 4.1): any event when the source's flow is two-way confirmed,
        // otherwise the first behavioral detection. When no event qualifies,
        // the first event records the enforcement as Drop — the packet and
        // flow are still blocked by the verdict, but the ban bridge bans only
        // on Ban, so a spoofable single-packet match cannot ban an address.
        let ban_idx = events
            .iter()
            .position(|ev| src_two_way || may_ban_one_way(&ev.event_type));
        for (i, ev) in events.iter_mut().enumerate() {
            ev.action = if Some(i) == ban_idx {
                DetectionAction::Ban
            } else if i == 0 && ban_idx.is_none() {
                DetectionAction::Drop
            } else {
                DetectionAction::Alert
            };
        }
    } else {
        for ev in events.iter_mut() {
            if matches!(
                ev.action,
                DetectionAction::Drop | DetectionAction::Reject | DetectionAction::Ban
            ) {
                ev.action = DetectionAction::Alert;
            }
        }
    }
}

/// Wall clock in nanoseconds since the Unix epoch, the clock packets are
/// stamped with (`Packet::timestamp_ns`).
fn wall_clock_ns() -> u64 {
    chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64
}

/// Processing pipeline
pub struct Pipeline {
    /// Configuration
    config: PipelineConfig,
    /// Packet input channel
    packet_rx: Receiver<Packet>,
    /// Event output channel
    event_tx: mpsc::Sender<DetectionEvent>,
    /// Optional batched writer for database persistence
    db_writer: Option<BatchedWriterHandle>,
    /// Optional sink routing inline verdicts (packet_id, accept) back to the
    /// capture layer. Used by NFQUEUE inline mode so every captured packet
    /// receives exactly one ACCEPT/DROP verdict.
    verdict_tx: Option<Sender<(u64, bool, bool)>>,
    /// Per-flow verdict cache: short-circuits the stages for streams already
    /// judged bad (drop) or proven good (bypass). See `flow_disposition`.
    flow_cache: FlowVerdictCache,
    /// Which fanout shard this pipeline serves (0 when the engine runs a single
    /// capture). Only labels the PERF log line; nothing is routed by it.
    shard: u16,
}

impl Pipeline {
    /// Create a new pipeline
    pub fn new(
        config: PipelineConfig,
        packet_rx: Receiver<Packet>,
        event_tx: mpsc::Sender<DetectionEvent>,
    ) -> Self {
        let flow_cache = FlowVerdictCache::new(FlowVerdictCacheConfig {
            bypass_good: config.bypass_good_flows,
            bypass_after_packets: config.bypass_after_packets,
            ..FlowVerdictCacheConfig::default()
        });
        Self {
            config,
            packet_rx,
            event_tx,
            db_writer: None,
            verdict_tx: None,
            flow_cache,
            shard: 0,
        }
    }

    /// Label this pipeline with its fanout shard index (for the PERF line).
    pub fn with_shard(mut self, shard: u16) -> Self {
        self.shard = shard;
        self
    }

    /// Set the database writer for event persistence
    pub fn with_db_writer(mut self, writer: BatchedWriterHandle) -> Self {
        self.db_writer = Some(writer);
        self
    }

    /// Set the verdict sink that routes inline ACCEPT/DROP decisions back to the
    /// capture layer (NFQUEUE inline mode). When unset (passive capture) the
    /// pipeline computes verdicts but issues none.
    pub fn with_verdict_sink(mut self, verdict_tx: Sender<(u64, bool, bool)>) -> Self {
        self.verdict_tx = Some(verdict_tx);
        self
    }

    /// Record events and send them to the event channel. Returns false when
    /// the channel is closed and the pipeline should stop.
    async fn forward_events(&self, events: Vec<DetectionEvent>) -> bool {
        for event in events {
            // Record to database if writer is available
            if let Some(ref writer) = self.db_writer {
                writer.record_event(event.clone());
            }

            debug!(
                "pipeline: forwarding {:?} from {} (action {:?})",
                event.event_type, event.src_ip, event.action
            );
            if self.event_tx.send(event).await.is_err() {
                // Channel closed
                warn!("pipeline: event channel closed, stopping pipeline");
                return false;
            }
        }
        true
    }

    /// Run the pipeline
    pub async fn run(
        mut self,
        worker_config: WorkerConfig,
        stats: Arc<RwLock<EngineStats>>,
    ) -> anyhow::Result<()> {
        // Create worker pool
        let mut worker_pool = WorkerPool::new(worker_config);

        // Processing loop
        let mut last_stats = Instant::now();
        let mut packets_this_interval = 0u64;
        let mut bytes_this_interval = 0u64;
        let mut events_this_interval = 0u64;
        let mut latency_sum_us = 0u64;
        let mut latency_max_us = 0u64;

        // 60s perf-snapshot accumulators: throughput + per-packet PROCESSING
        // latency (inspection cost; passive capture adds no wire latency) + kernel
        // drops (keep-up). Emitted to the log so a long observe run is evaluable.
        let mut last_perf = Instant::now();
        let mut perf_pkts = 0u64;
        let mut perf_bytes = 0u64;
        let mut perf_lat_sum = 0u64;
        let mut perf_lat_max = 0u64;
        let mut perf_events = 0u64;

        // Layer 2-4 window sweep (see below). None = disabled.
        let sweep_interval = (self.config.enable_layer234
            && self.config.layer234_sweep_interval_ms > 0)
            .then(|| Duration::from_millis(self.config.layer234_sweep_interval_ms));
        let mut last_sweep = Instant::now();

        loop {
            // Try to receive a packet with timeout
            match self.packet_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(packet) => {
                    let packet_start = Instant::now();
                    packets_this_interval += 1;
                    bytes_this_interval += packet.raw_len as u64;

                    let packet_id = packet.id;
                    let flow_key = FlowKey::from_packet(&packet);
                    let now = Instant::now();
                    // Kept out of the move below, for the panic-containment
                    // event's network context.
                    let (src_ip, dst_ip) = (packet.src_ip(), packet.dst_ip());

                    // Only connection-ish protocols are flow-cached; ICMP "ports"
                    // are not connection identifiers, so ICMP is always inspected.
                    let cacheable =
                        matches!(packet.protocol(), IpProtocol::Tcp | IpProtocol::Udp);
                    // A new TCP connection (SYN without ACK) is a new instance on a
                    // possibly-reused 5-tuple: forget any stale verdict so it is
                    // re-inspected instead of inheriting the old connection's.
                    let is_syn = packet
                        .tcp_flags()
                        .as_ref()
                        .map(|f| f.syn && !f.ack)
                        .unwrap_or(false);
                    if is_syn {
                        self.flow_cache.invalidate(&flow_key);
                    }

                    // Fast-path: a flow already judged short-circuits the 8 stages.
                    // A cached BAD stream is dropped without re-inspection (the
                    // sticky "new drop"); a cached GOOD stream is bypassed
                    // (accepted). See `flow_disposition`.
                    let cached = if cacheable && !is_syn {
                        self.flow_cache.lookup(&flow_key, now)
                    } else {
                        None
                    };
                    if let Some(accept) = cached {
                        if let Some(ref verdict_tx) = self.verdict_tx {
                            // A cached-GOOD hit (accept) re-marks the flow so the
                            // kernel keeps bypassing it; a cached-BAD hit drops.
                            let _ = verdict_tx.send((packet_id, accept, accept));
                        }
                        // Cached flows produce no new events; just account latency.
                        let latency_us = packet_start.elapsed().as_micros() as u64;
                        latency_sum_us += latency_us;
                        if latency_us > latency_max_us {
                            latency_max_us = latency_us;
                        }
                    } else {
                        // Full inspection, with panic containment: a stage that
                        // panics on a crafted packet costs that packet, not the
                        // process (and with it the queue's fail-open bypass —
                        // audit 4.2). Worker state may be mid-update for the
                        // packet when this fires; the detectors are per-flow
                        // heuristics, so that is accepted.
                        let caught =
                            AssertUnwindSafe(worker_pool.process_full(packet, &self.config))
                                .catch_unwind()
                                .await;
                        let analysis = match caught {
                            Ok(analysis) => analysis,
                            Err(_panic) => {
                                stats.write().panics_caught += 1;
                                crate::panic_guard::note_contained("engine-pipeline");
                                // Fail closed for this packet, and sticky-drop
                                // the rest of its flow so a crafted stream
                                // cannot re-panic a stage once per packet.
                                if cacheable {
                                    self.flow_cache.record(&flow_key, true, now);
                                }
                                if let Some(ref verdict_tx) = self.verdict_tx {
                                    let _ = verdict_tx.send((packet_id, false, false));
                                }
                                let mut event = DetectionEvent::new(
                                    DetectionType::MalformedPacket,
                                    Severity::High,
                                    src_ip,
                                    dst_ip,
                                    "packet-path panic contained; packet dropped, \
                                     flow sticky-dropped"
                                        .to_string(),
                                );
                                event.detector = "panic_guard".to_string();
                                event.action = DetectionAction::Drop;
                                events_this_interval += 1;
                                if !self.forward_events(vec![event]).await {
                                    return Ok(());
                                }
                                let latency_us = packet_start.elapsed().as_micros() as u64;
                                latency_sum_us += latency_us;
                                if latency_us > latency_max_us {
                                    latency_max_us = latency_us;
                                }
                                continue;
                            }
                        };
                        let blocking = analysis.verdict.is_blocking();
                        // Ban gate (audit 4.1): only a two-way-confirmed flow
                        // lets a single-packet detection ban its source.
                        let src_two_way = analysis
                            .flow
                            .as_ref()
                            .map(|f| f.two_way_confirmed())
                            .unwrap_or(false);

                        // Cache the flow disposition (TCP/UDP only). Bad is sticky
                        // for the rest of the stream; good is cached only when
                        // bypass is enabled and the flow stayed clean long enough.
                        // If the flow JUST became good-for-bypass, mark the verdict
                        // so nftables bypasses the rest of the flow in-kernel.
                        let became_good = if cacheable {
                            self.flow_cache.record(&flow_key, blocking, now)
                        } else {
                            false
                        };
                        // The learn-normal model (2b.2) can also mark a clean flow
                        // good for the in-kernel bypass, independent of the
                        // packet-count heuristic.
                        let mark_good = became_good || analysis.fast_path_good;

                        // Issue the inline verdict (NFQUEUE). accept = true for
                        // Accept/Queue, false for Drop/Reject; the bool channel
                        // downgrades Reject to DROP and Queue(n) to Accept (no stage
                        // emits those today — revisit with the full PacketVerdict).
                        if let Some(ref verdict_tx) = self.verdict_tx {
                            // Unbounded sink: send never blocks, so the async
                            // pipeline cannot deadlock against the bounded channel.
                            let _ = verdict_tx.send((packet_id, !blocking, mark_good));
                        }

                        // Align emitted event actions with the ENFORCED policy
                        // verdict so the daemon's ban bridge bans the source
                        // exactly when the engine actually blocks this flow — not
                        // on a pre-policy stage suggestion that the alert analyzer
                        // (confidence + per-severity policy) downgraded to Accept.
                        // One ban per newly-bad flow; the flow cache suppresses
                        // repeats for cacheable protocols.
                        let mut events = analysis.events;
                        align_event_actions(&mut events, blocking, src_two_way);

                        // Record latency
                        let latency_us = packet_start.elapsed().as_micros() as u64;
                        latency_sum_us += latency_us;
                        if latency_us > latency_max_us {
                            latency_max_us = latency_us;
                        }

                        // Send events and record to database
                        events_this_interval += events.len() as u64;
                        if !self.forward_events(events).await {
                            return Ok(());
                        }
                    }
                }
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                    // No packet, continue
                }
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                    // Channel closed. Judge whatever is still sitting in open
                    // windows before stopping, so the tail of the capture is
                    // not lost.
                    debug!("Packet channel closed, stopping pipeline");
                    if self.config.enable_layer234 {
                        let mut events = match AssertUnwindSafe(worker_pool.flush_layer234())
                            .catch_unwind()
                            .await
                        {
                            Ok(events) => events,
                            Err(_panic) => {
                                stats.write().panics_caught += 1;
                                crate::panic_guard::note_contained("layer234-flush");
                                Vec::new()
                            }
                        };
                        // Nothing is enforced at shutdown: report only.
                        align_event_actions(&mut events, false, false);
                        for event in events {
                            if let Some(ref writer) = self.db_writer {
                                writer.record_event(event.clone());
                            }
                            // try_send: never wait on a full or abandoned
                            // channel while shutting down.
                            let _ = self.event_tx.try_send(event);
                        }
                    }
                    break;
                }
            }

            // Close layer 2-4 windows that have aged out. Without this a
            // source's window is examined only when a later packet from the
            // same source crosses its boundary, so a scan that stops is never
            // reported and its packets stay in memory. The loop wakes at least
            // every 100 ms, so this also runs when no traffic arrives.
            if let Some(interval) = sweep_interval {
                if last_sweep.elapsed() >= interval {
                    last_sweep = Instant::now();
                    // Same containment as the per-packet call: a panic while
                    // judging aged-out windows loses that sweep, not the daemon.
                    let swept = match AssertUnwindSafe(worker_pool.sweep_layer234(wall_clock_ns()))
                        .catch_unwind()
                        .await
                    {
                        Ok(swept) => swept,
                        Err(_panic) => {
                            stats.write().panics_caught += 1;
                            crate::panic_guard::note_contained("layer234-sweep");
                            Vec::new()
                        }
                    };
                    for (mut events, blocking) in swept {
                        // Same rule as for packets. Swept events are the
                        // behavioral detectors' (scans that stopped), which
                        // may ban without a two-way flow by type.
                        align_event_actions(&mut events, blocking, false);
                        events_this_interval += events.len() as u64;
                        if !self.forward_events(events).await {
                            return Ok(());
                        }
                    }
                }
            }

            // Update stats periodically
            if last_stats.elapsed().as_secs() >= self.config.stats_interval_secs {
                let elapsed = last_stats.elapsed().as_secs_f64();

                let mut s = stats.write();
                s.packets_processed += packets_this_interval;
                s.events_generated += events_this_interval;
                s.packets_per_second = packets_this_interval as f64 / elapsed;
                s.events_per_second = events_this_interval as f64 / elapsed;
                s.worker_utilization = worker_pool.utilization();

                // Accumulate the perf window and emit a PERF snapshot line (every
                // perf_interval_secs) so throughput + processing-latency + keep-up
                // are visible for the run.
                perf_pkts += packets_this_interval;
                perf_bytes += bytes_this_interval;
                perf_lat_sum += latency_sum_us;
                perf_events += events_this_interval;
                if latency_max_us > perf_lat_max {
                    perf_lat_max = latency_max_us;
                }
                if last_perf.elapsed().as_secs() >= self.config.perf_interval_secs {
                    let psecs = last_perf.elapsed().as_secs_f64();
                    let lat_avg = if perf_pkts > 0 {
                        perf_lat_sum as f64 / perf_pkts as f64
                    } else {
                        0.0
                    };
                    info!(
                        "PERF shard={} window={:.0}s pps={:.0} bps={:.0} lat_avg_us={:.1} lat_max_us={} eps={:.2} drops={} util={:.2} captured={} processed_total={}",
                        self.shard,
                        psecs,
                        perf_pkts as f64 / psecs,
                        perf_bytes as f64 / psecs,
                        lat_avg,
                        perf_lat_max,
                        perf_events as f64 / psecs,
                        s.packets_dropped,
                        s.worker_utilization,
                        s.packets_captured,
                        s.packets_processed
                    );
                    perf_pkts = 0;
                    perf_bytes = 0;
                    perf_lat_sum = 0;
                    perf_lat_max = 0;
                    perf_events = 0;
                    last_perf = Instant::now();
                }

                // Record interval stats to database
                if let Some(ref writer) = self.db_writer {
                    let mut interval_stats = IntervalStats::new(self.config.stats_interval_secs as u32);
                    interval_stats.packets_processed = packets_this_interval;
                    interval_stats.bytes_processed = bytes_this_interval;
                    interval_stats.signature_matches = events_this_interval; // Simplified
                    interval_stats.latency_sum_us = latency_sum_us;
                    interval_stats.latency_count = packets_this_interval;
                    interval_stats.latency_max_us = latency_max_us;
                    writer.record_stats(interval_stats);
                }

                packets_this_interval = 0;
                bytes_this_interval = 0;
                events_this_interval = 0;
                latency_sum_us = 0;
                latency_max_us = 0;
                last_stats = Instant::now();
            }
        }

        Ok(())
    }
}

/// A processing stage in the pipeline
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    /// IP filtering (Stage 0) - IP blocklist, GeoIP, threat intel IOCs
    IpFilter,
    /// Flow tracking (Stage 1)
    FlowTracker,
    /// Layer 2-4 detection (Stage 2) - scans, DoS, brute force via vector similarity
    Layer234Detect,
    /// Signature matching (Stage 3) - Aho-Corasick + rules
    SignatureMatching,
    /// Protocol analysis (Stage 4) - HTTP/DNS/TLS/SSH parsers
    ProtocolAnalysis,
    /// WASM plugin processing (Stage 5) - custom detection plugins
    WasmPlugins,
    /// ML/Anomaly detection (Stage 6) - flow-based scoring
    MLDetection,
    /// Correlation (Stage 7) - DB write + alert generation
    Correlation,
}

impl PipelineStage {
    /// Get all stages in default order (v4 spec)
    pub fn all() -> Vec<Self> {
        default_stage_order()
    }

    /// Get stage name
    pub fn name(&self) -> &'static str {
        match self {
            PipelineStage::IpFilter => "ip_filter",
            PipelineStage::FlowTracker => "flow_tracker",
            PipelineStage::Layer234Detect => "layer234",
            PipelineStage::SignatureMatching => "signature_matching",
            PipelineStage::ProtocolAnalysis => "protocol_analysis",
            PipelineStage::WasmPlugins => "wasm_plugins",
            PipelineStage::MLDetection => "ml_detection",
            PipelineStage::Correlation => "correlation",
        }
    }

    /// Get stage index in default order (0-7)
    pub fn default_index(&self) -> usize {
        match self {
            PipelineStage::IpFilter => 0,
            PipelineStage::FlowTracker => 1,
            PipelineStage::Layer234Detect => 2,
            PipelineStage::SignatureMatching => 3,
            PipelineStage::ProtocolAnalysis => 4,
            PipelineStage::WasmPlugins => 5,
            PipelineStage::MLDetection => 6,
            PipelineStage::Correlation => 7,
        }
    }
}

/// Per-stage metrics with atomic counters for thread-safe updates
#[derive(Debug, Default)]
pub struct StageMetrics {
    /// Packets that passed through this stage
    pub pass_count: AtomicU64,
    /// Packets marked as suspicious by this stage
    pub marked_count: AtomicU64,
    /// Processing time (nanoseconds)
    pub processing_time_ns: AtomicU64,
    /// Errors encountered
    pub errors: AtomicU64,
}

impl StageMetrics {
    /// Create new stage metrics
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a packet passing through
    pub fn record_pass(&self) {
        self.pass_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a packet being marked
    pub fn record_marked(&self) {
        self.marked_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Record processing time
    pub fn record_time(&self, ns: u64) {
        self.processing_time_ns.fetch_add(ns, Ordering::Relaxed);
    }

    /// Record an error
    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Get snapshot of metrics
    pub fn snapshot(&self) -> StageMetricsSnapshot {
        StageMetricsSnapshot {
            pass_count: self.pass_count.load(Ordering::Relaxed),
            marked_count: self.marked_count.load(Ordering::Relaxed),
            processing_time_ns: self.processing_time_ns.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Snapshot of stage metrics (for reporting)
#[derive(Debug, Clone, Default)]
pub struct StageMetricsSnapshot {
    /// Packets that passed through this stage
    pub pass_count: u64,
    /// Packets marked as suspicious by this stage
    pub marked_count: u64,
    /// Processing time (nanoseconds)
    pub processing_time_ns: u64,
    /// Errors encountered
    pub errors: u64,
}

/// All pipeline stage metrics
#[derive(Debug, Default)]
pub struct PipelineMetrics {
    /// Metrics per stage
    pub stages: HashMap<PipelineStage, StageMetrics>,
}

impl PipelineMetrics {
    /// Create new pipeline metrics with all stages initialized
    pub fn new() -> Self {
        let mut stages = HashMap::new();
        for stage in PipelineStage::all() {
            stages.insert(stage, StageMetrics::new());
        }
        Self { stages }
    }

    /// Get metrics for a specific stage
    pub fn get(&self, stage: PipelineStage) -> Option<&StageMetrics> {
        self.stages.get(&stage)
    }

    /// Log all stage metrics (for debug)
    pub fn log_summary(&self) {
        for stage in PipelineStage::all() {
            if let Some(metrics) = self.stages.get(&stage) {
                let snap = metrics.snapshot();
                debug!(
                    "Stage {:20} | pass: {:>10} | marked: {:>10} | time: {:>10}ns | errors: {}",
                    stage.name(),
                    snap.pass_count,
                    snap.marked_count,
                    snap.processing_time_ns,
                    snap.errors
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::DetectionType;

    /// Start a pipeline on its own thread, as the engine does, with only the
    /// layer 2-4 stage enabled.
    fn spawn_layer234_pipeline(
        sweep_interval_ms: u64,
    ) -> (
        crossbeam_channel::Sender<Packet>,
        mpsc::Receiver<DetectionEvent>,
        std::thread::JoinHandle<()>,
    ) {
        let (packet_tx, packet_rx) = crossbeam_channel::bounded(2000);
        let (event_tx, event_rx) = mpsc::channel(2000);

        let mut config = PipelineConfig::default();
        config.enable_ipfilter = false;
        config.enable_flows = false;
        config.enable_layer234 = true;
        config.layer234_sweep_interval_ms = sweep_interval_ms;

        let pipeline = Pipeline::new(config, packet_rx, event_tx);
        let stats = Arc::new(RwLock::new(EngineStats::default()));
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let worker_config = WorkerConfig { rules_dir: None, ..Default::default() };
            rt.block_on(pipeline.run(worker_config, stats)).unwrap();
        });
        (packet_tx, event_rx, handle)
    }

    /// A burst of SYNs to 300 ports from one source, stamped 11 seconds ago, so
    /// the source's 10 second window has already aged out and the source sends
    /// nothing more.
    fn send_stopped_scan(packet_tx: &crossbeam_channel::Sender<Packet>) {
        let stamp = chrono::Utc::now() - chrono::Duration::seconds(11);
        for port in 1..=300u16 {
            let mut packet = Packet::new(
                port as u64,
                "203.0.113.9".parse().unwrap(),
                "192.168.1.10".parse().unwrap(),
                IpProtocol::Tcp,
                "lo",
            );
            if let Some(tcp) = packet.tcp_mut() {
                tcp.src_port = 40000;
                tcp.dst_port = port;
                tcp.flags.syn = true;
            }
            packet.raw_len = 60;
            packet.timestamp = stamp;
            packet_tx.send(packet).unwrap();
        }
    }

    /// Wait up to `wait` for a port scan event.
    fn wait_for_port_scan(
        event_rx: &mut mpsc::Receiver<DetectionEvent>,
        wait: Duration,
    ) -> Option<DetectionEvent> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            match event_rx.try_recv() {
                Ok(event) if matches!(event.event_type, DetectionType::PortScan) => {
                    return Some(event)
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        None
    }

    /// The run loop itself must report a scan that stopped, with no further
    /// packet from the scanner and no other traffic to wake it.
    #[test]
    fn run_loop_reports_a_scan_that_stopped() {
        let (packet_tx, mut event_rx, handle) = spawn_layer234_pipeline(50);
        send_stopped_scan(&packet_tx);

        let event = wait_for_port_scan(&mut event_rx, Duration::from_secs(5))
            .expect("the run loop never reported the stopped scan");
        assert_eq!(event.src_ip, "203.0.113.9".parse::<std::net::IpAddr>().unwrap());

        drop(packet_tx);
        handle.join().unwrap();
    }

    /// With the sweep disabled the old behaviour remains: the scan sits in its
    /// open window, unreported, for as long as the pipeline runs. It is judged
    /// only by the flush at shutdown, and that flush reports without banning.
    #[test]
    fn sweep_disabled_leaves_a_stopped_scan_unreported_until_shutdown() {
        let (packet_tx, mut event_rx, handle) = spawn_layer234_pipeline(0);
        send_stopped_scan(&packet_tx);

        assert!(
            wait_for_port_scan(&mut event_rx, Duration::from_millis(600)).is_none(),
            "reported with the sweep disabled"
        );

        drop(packet_tx);
        handle.join().unwrap();

        let event = wait_for_port_scan(&mut event_rx, Duration::from_secs(1))
            .expect("the shutdown flush did not report the scan");
        assert_eq!(event.action, DetectionAction::Alert, "nothing is enforced at shutdown");
    }

    /// A stage panic on one packet must cost that packet, not the daemon:
    /// the packet gets a fail-closed DROP verdict, a panic_guard event is
    /// emitted, the panic counter moves, and the loop goes on to inspect and
    /// verdict later packets. Before the containment boundary this test
    /// killed the pipeline thread on the first packet.
    #[test]
    fn panic_on_one_packet_is_contained_and_dropped() {
        let (packet_tx, packet_rx) = crossbeam_channel::bounded::<Packet>(100);
        let (event_tx, mut event_rx) = mpsc::channel(100);
        let (verdict_tx, verdict_rx) = crossbeam_channel::unbounded::<(u64, bool, bool)>();

        let mut config = PipelineConfig::default();
        config.enable_ipfilter = false;
        config.enable_flows = false;
        config.enable_layer234 = true;

        let pipeline = Pipeline::new(config, packet_rx, event_tx).with_verdict_sink(verdict_tx);
        let stats = Arc::new(RwLock::new(EngineStats::default()));
        let run_stats = stats.clone();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let worker_config = WorkerConfig { rules_dir: None, ..Default::default() };
            rt.block_on(pipeline.run(worker_config, run_stats)).unwrap();
        });

        // Packet 1 trips the worker's test-only panic.
        let mut evil = Packet::new(
            1,
            "203.0.113.9".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
            IpProtocol::Tcp,
            "lo",
        );
        if let Some(tcp) = evil.tcp_mut() {
            tcp.src_port = 40000;
            tcp.dst_port = 80;
            tcp.payload = b"__crmonban_panic__".to_vec();
        }
        packet_tx.send(evil).unwrap();

        // Packet 2 (a different flow) must still be inspected afterwards.
        let mut normal = Packet::new(
            2,
            "198.51.100.7".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
            IpProtocol::Tcp,
            "lo",
        );
        if let Some(tcp) = normal.tcp_mut() {
            tcp.src_port = 50000;
            tcp.dst_port = 443;
        }
        packet_tx.send(normal).unwrap();

        // The panicking packet fails closed; the next one is judged normally.
        let (id, accept, mark) = verdict_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("no verdict for the panicking packet — pipeline died?");
        assert_eq!(id, 1);
        assert!(!accept, "a packet that panics a stage must be dropped");
        assert!(!mark);

        let (id, accept, _mark) = verdict_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("no verdict for the packet after the panic — pipeline died?");
        assert_eq!(id, 2);
        assert!(accept, "a clean packet after a contained panic must pass");

        // The containment is counted and reported as an event.
        assert_eq!(stats.read().panics_caught, 1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_guard_event = false;
        while Instant::now() < deadline && !saw_guard_event {
            match event_rx.try_recv() {
                Ok(event) if event.detector == "panic_guard" => {
                    assert_eq!(event.event_type, DetectionType::MalformedPacket);
                    assert_eq!(event.action, DetectionAction::Drop);
                    assert_eq!(
                        event.src_ip,
                        "203.0.113.9".parse::<std::net::IpAddr>().unwrap()
                    );
                    saw_guard_event = true;
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        assert!(saw_guard_event, "no panic_guard event was emitted");

        // The pipeline thread shuts down cleanly — it never unwound.
        drop(packet_tx);
        handle.join().unwrap();
    }

    #[test]
    fn align_event_actions_gives_one_ban_when_blocking() {
        let ip = "203.0.113.9".parse().unwrap();
        let make = |action| {
            DetectionEvent::new(DetectionType::PortScan, crate::core::Severity::High, ip, ip, "x".into())
                .with_action(action)
        };

        let mut events = vec![make(DetectionAction::Alert), make(DetectionAction::Ban), make(DetectionAction::Drop)];
        align_event_actions(&mut events, true, true);
        let actions: Vec<_> = events.iter().map(|e| e.action).collect();
        assert_eq!(actions, vec![DetectionAction::Ban, DetectionAction::Alert, DetectionAction::Alert]);

        let mut events = vec![make(DetectionAction::Ban), make(DetectionAction::Drop), make(DetectionAction::Log)];
        align_event_actions(&mut events, false, true);
        let actions: Vec<_> = events.iter().map(|e| e.action).collect();
        assert_eq!(actions, vec![DetectionAction::Alert, DetectionAction::Alert, DetectionAction::Log]);
    }

    /// The ban gate of audit 4.1: on a one-way flow, only behavioral
    /// detections may carry the ban; single-packet content detections record
    /// a Drop (enforced, not banned), and when both kinds are present the ban
    /// moves to the behavioral event instead of being lost.
    #[test]
    fn align_event_actions_gates_bans_on_one_way_flows() {
        let ip = "203.0.113.9".parse().unwrap();
        let make = |t| {
            DetectionEvent::new(t, crate::core::Severity::Critical, ip, ip, "x".into())
                .with_action(DetectionAction::Drop)
        };

        // One-way flow, content-only evidence: no ban anywhere; the first
        // event records the enforced drop.
        let mut events = vec![
            make(DetectionType::SignatureMatch),
            make(DetectionType::ProtocolAnomaly),
        ];
        align_event_actions(&mut events, true, false);
        let actions: Vec<_> = events.iter().map(|e| e.action).collect();
        assert_eq!(actions, vec![DetectionAction::Drop, DetectionAction::Alert]);

        // One-way flow, mixed evidence: the ban rides the behavioral event,
        // not the (spoofable) signature match in front of it.
        let mut events = vec![
            make(DetectionType::SignatureMatch),
            make(DetectionType::PortScan),
        ];
        align_event_actions(&mut events, true, false);
        let actions: Vec<_> = events.iter().map(|e| e.action).collect();
        assert_eq!(actions, vec![DetectionAction::Alert, DetectionAction::Ban]);

        // Two-way-confirmed flow: a content detection may ban.
        let mut events = vec![make(DetectionType::SignatureMatch)];
        align_event_actions(&mut events, true, true);
        assert_eq!(events[0].action, DetectionAction::Ban);
    }


    #[test]
    fn test_pipeline_config_default() {
        let config = PipelineConfig::default();
        // Check defaults (v4 spec)
        assert!(config.enable_ipfilter);       // Stage 0 enabled by default
        assert!(config.enable_flows);          // Stage 1 enabled by default
        assert!(config.enable_layer234);   // Stage 2 enabled by default (replaces scan/dos/brute)
        assert!(!config.enable_signatures);    // Off by default
        assert!(!config.enable_wasm);          // Off by default
        assert_eq!(config.buffer_size, 10_000);
        // Default stage order should have 8 stages (v4 spec)
        assert_eq!(config.stage_order.len(), 8);
        // Verify v4 stage order
        assert_eq!(config.stage_order[0], PipelineStage::IpFilter);
        assert_eq!(config.stage_order[1], PipelineStage::FlowTracker);
        assert_eq!(config.stage_order[2], PipelineStage::Layer234Detect);
        assert_eq!(config.stage_order[3], PipelineStage::SignatureMatching);
        assert_eq!(config.stage_order[4], PipelineStage::ProtocolAnalysis);
        assert_eq!(config.stage_order[5], PipelineStage::WasmPlugins);
        assert_eq!(config.stage_order[6], PipelineStage::MLDetection);
        assert_eq!(config.stage_order[7], PipelineStage::Correlation);
    }

    #[test]
    fn test_pipeline_stages_order() {
        let stages = PipelineStage::all();
        // v4 spec: 8 stages (Layer234Detect replaces ScanDetection, DoSDetection, BruteForceDetection)
        assert_eq!(stages.len(), 8);
        // Verify order: IpFilter, Flow, Layer234Detect, Sig, Proto, Wasm, ML, Corr
        assert_eq!(stages[0], PipelineStage::IpFilter);
        assert_eq!(stages[1], PipelineStage::FlowTracker);
        assert_eq!(stages[2], PipelineStage::Layer234Detect);
        assert_eq!(stages[3], PipelineStage::SignatureMatching);
        assert_eq!(stages[4], PipelineStage::ProtocolAnalysis);
        assert_eq!(stages[5], PipelineStage::WasmPlugins);
        assert_eq!(stages[6], PipelineStage::MLDetection);
        assert_eq!(stages[7], PipelineStage::Correlation);
    }

    #[test]
    fn test_stage_names() {
        assert_eq!(PipelineStage::IpFilter.name(), "ip_filter");
        assert_eq!(PipelineStage::FlowTracker.name(), "flow_tracker");
        assert_eq!(PipelineStage::Layer234Detect.name(), "layer234");
        assert_eq!(PipelineStage::SignatureMatching.name(), "signature_matching");
        assert_eq!(PipelineStage::ProtocolAnalysis.name(), "protocol_analysis");
        assert_eq!(PipelineStage::WasmPlugins.name(), "wasm_plugins");
        assert_eq!(PipelineStage::MLDetection.name(), "ml_detection");
        assert_eq!(PipelineStage::Correlation.name(), "correlation");
    }

    #[test]
    fn test_stage_metrics() {
        let metrics = StageMetrics::new();
        metrics.record_pass();
        metrics.record_pass();
        metrics.record_marked();
        metrics.record_time(1000);

        let snap = metrics.snapshot();
        assert_eq!(snap.pass_count, 2);
        assert_eq!(snap.marked_count, 1);
        assert_eq!(snap.processing_time_ns, 1000);
    }

    #[test]
    fn test_pipeline_metrics() {
        let metrics = PipelineMetrics::new();
        // Should have all 8 stages (v4 spec)
        assert_eq!(metrics.stages.len(), 8);
        // Should be able to get each v4 stage
        assert!(metrics.get(PipelineStage::IpFilter).is_some());
        assert!(metrics.get(PipelineStage::FlowTracker).is_some());
        assert!(metrics.get(PipelineStage::Layer234Detect).is_some());
        assert!(metrics.get(PipelineStage::WasmPlugins).is_some());
        assert!(metrics.get(PipelineStage::Correlation).is_some());
    }

    #[test]
    fn test_is_stage_enabled() {
        let mut config = PipelineConfig::default();
        assert!(config.is_stage_enabled(PipelineStage::IpFilter));
        assert!(config.is_stage_enabled(PipelineStage::FlowTracker));
        assert!(config.is_stage_enabled(PipelineStage::Layer234Detect));

        config.enable_ipfilter = false;
        assert!(!config.is_stage_enabled(PipelineStage::IpFilter));

        config.enable_layer234 = false;
        assert!(!config.is_stage_enabled(PipelineStage::Layer234Detect));

        config.enable_flows = false;
        assert!(!config.is_stage_enabled(PipelineStage::FlowTracker));
    }
}

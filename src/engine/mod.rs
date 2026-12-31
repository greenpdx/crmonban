//! Packet Engine
//!
//! Multi-threaded packet capture and processing pipeline that integrates
//! all detection engines.
//!
//! # Architecture
//! ```text
//! ┌─────────────┐     ┌──────────────┐     ┌──────────────┐
//! │   Capture   │────▶│   Pipeline   │────▶│   Workers    │
//! │  (NFQUEUE)  │     │   (channel)  │     │  (N threads) │
//! └─────────────┘     └──────────────┘     └──────────────┘
//!                                                │
//!                     ┌──────────────────────────┼──────────────────────────┐
//!                     │                          │                          │
//!                     ▼                          ▼                          ▼
//!              ┌──────────────┐          ┌──────────────┐          ┌──────────────┐
//!              │ Flow Tracker │          │   Protocol   │          │  Signature   │
//!              │              │          │  Analyzers   │          │   Engine     │
//!              └──────────────┘          └──────────────┘          └──────────────┘
//!                     │                          │                          │
//!                     └──────────────────────────┼──────────────────────────┘
//!                                                ▼
//!                                         ┌──────────────┐
//!                                         │ ML/Anomaly   │
//!                                         │   Engine     │
//!                                         └──────────────┘
//!                                                │
//!                                                ▼
//!                                         ┌──────────────┐
//!                                         │ Correlation  │
//!                                         │   Engine     │
//!                                         └──────────────┘
//!                                                │
//!                                                ▼
//!                                         ┌──────────────┐
//!                                         │   Actions    │
//!                                         │ (ban/alert)  │
//!                                         └──────────────┘
//! ```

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

pub mod capture;
pub mod pipeline;
pub mod workers;
pub mod actions;
pub mod flow_buffer;
pub mod flow_disposition;

#[cfg(feature = "profiling")]
pub mod profiling;

use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::core::{DetectionEvent, Packet};
use crate::database::BatchedWriterHandle;

pub use capture::{PacketCapture, CaptureConfig, CaptureMethod};
pub use pipeline::{Pipeline, PipelineConfig, PipelineStage, StageProcessor};
pub use workers::{WorkerPool, WorkerThread, WorkerConfig};
pub use actions::{ActionExecutor, Action, ActionConfig};
pub use flow_buffer::{FlowBuffer, FlowBufferConfig, FlowBatch, FlushTrigger};
pub use flow_disposition::{
    FlowCacheStats, FlowDisposition, FlowVerdictCache, FlowVerdictCacheConfig,
};

#[cfg(feature = "profiling")]
pub use profiling::{PipelineProfiler, PipelineProfileSnapshot, StageProfile, StageProfileSnapshot};

/// Packet engine configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketEngineConfig {
    /// Enable the engine
    pub enabled: bool,
    /// Capture configuration
    pub capture: CaptureConfig,
    /// Pipeline configuration
    pub pipeline: PipelineConfig,
    /// Worker configuration
    pub worker: WorkerConfig,
    /// Action configuration
    pub action: ActionConfig,
}

impl Default for PacketEngineConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            capture: CaptureConfig::default(),
            pipeline: PipelineConfig::default(),
            worker: WorkerConfig::default(),
            action: ActionConfig::default(),
        }
    }
}

/// Engine state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineState {
    /// Not started
    Stopped,
    /// Starting up
    Starting,
    /// Running
    Running,
    /// Stopping
    Stopping,
    /// Error state
    Error,
}

/// Packet engine statistics
#[derive(Debug, Clone, Default, Serialize)]
pub struct EngineStats {
    /// Packets captured
    pub packets_captured: u64,
    /// Packets processed
    pub packets_processed: u64,
    /// Packets dropped
    pub packets_dropped: u64,
    /// Events generated
    pub events_generated: u64,
    /// Actions executed
    pub actions_executed: u64,
    /// Current packets per second
    pub packets_per_second: f64,
    /// Current events per second
    pub events_per_second: f64,
    /// Worker utilization (0.0-1.0)
    pub worker_utilization: f64,
    /// Panics contained on the packet path (each one dropped a packet or a
    /// sweep instead of aborting the daemon — audit 4.2)
    pub panics_caught: u64,
}

/// Main packet processing engine
pub struct PacketEngine {
    /// Configuration
    config: PacketEngineConfig,
    /// Current state
    state: Arc<RwLock<EngineState>>,
    /// Statistics
    stats: Arc<RwLock<EngineStats>>,
    /// Event output channel sender
    event_tx: Option<mpsc::Sender<DetectionEvent>>,
    /// Shutdown signal
    shutdown_tx: Option<tokio::sync::broadcast::Sender<()>>,
    /// Optional database writer for event persistence
    db_writer: Option<BatchedWriterHandle>,
    /// Capture thread handles (one per shard), joined on stop() so in-flight
    /// verdicts drain before the queues are closed.
    capture_handles: Vec<std::thread::JoinHandle<()>>,
}

/// How many capture+pipeline shards a capture config actually runs (plan 2.3).
/// NFQUEUE honours `queues` — the kernel fans packets out over that many
/// queues, hashing the sorted address pair + protocol so both directions of a
/// connection share a shard. Passive captures (af_packet/pcap/dummy) always
/// run one: N captures on one interface would each see every packet.
fn effective_shards(config: &capture::CaptureConfig) -> u16 {
    match config.method {
        CaptureMethod::Nfqueue => config.queues.max(1),
        _ => 1,
    }
}

impl PacketEngine {
    /// Create a new packet engine
    pub fn new(config: PacketEngineConfig) -> Self {
        Self {
            config,
            state: Arc::new(RwLock::new(EngineState::Stopped)),
            stats: Arc::new(RwLock::new(EngineStats::default())),
            event_tx: None,
            shutdown_tx: None,
            db_writer: None,
            capture_handles: Vec::new(),
        }
    }

    /// Set event output channel
    pub fn set_event_channel(&mut self, tx: mpsc::Sender<DetectionEvent>) {
        self.event_tx = Some(tx);
    }

    /// Set database writer for event persistence
    pub fn set_db_writer(&mut self, writer: BatchedWriterHandle) {
        self.db_writer = Some(writer);
    }

    /// Get current state
    pub fn state(&self) -> EngineState {
        *self.state.read()
    }

    /// Get statistics
    pub fn stats(&self) -> EngineStats {
        self.stats.read().clone()
    }

    /// Get configuration
    pub fn config(&self) -> &PacketEngineConfig {
        &self.config
    }

    /// Start the engine
    pub async fn start(&mut self) -> anyhow::Result<()> {
        if !self.config.enabled {
            warn!("Packet engine is disabled");
            return Ok(());
        }

        // Update state
        {
            let mut state = self.state.write();
            if *state != EngineState::Stopped {
                anyhow::bail!("Engine is not in stopped state");
            }
            *state = EngineState::Starting;
        }

        info!("Starting packet engine...");

        // Create shutdown channel
        let (shutdown_tx, _shutdown_rx) = tokio::sync::broadcast::channel(1);
        self.shutdown_tx = Some(shutdown_tx.clone());

        // Create event channel if not provided
        let event_tx = self.event_tx.clone().unwrap_or_else(|| {
            let (tx, _rx) = mpsc::channel(1000);
            tx
        });

        // Create action executor
        let _action_executor = ActionExecutor::new(self.config.action.clone());

        // Fanout (plan 2.3): one capture + pipeline + worker set per shard.
        // Shard i binds NFQUEUE (nfqueue_num + i); the matching nftables rule
        // `queue flags bypass to base-(base+N-1)` spreads traffic across the
        // shards, with both directions of a connection always on the same shard
        // (given a queue range the kernel hashes the sorted address pair +
        // protocol; the per-CPU `fanout` flag is never set). Each shard's flow
        // and detector state is therefore complete for the flows it sees, and
        // no state is shared between shards. Per-SOURCE behavioral evidence
        // against several targets does get divided across shards; the detector
        // thresholds are far below real scan/flood volumes, and the nft
        // log-monitor path sees everything unsharded. Passive captures always
        // run one shard (N captures on one interface each see every packet).
        let shards = effective_shards(&self.config.capture);
        if shards < self.config.capture.queues {
            warn!(
                "capture method {:?} is passive; running 1 capture, not {} (fanout needs nfqueue)",
                self.config.capture.method, self.config.capture.queues
            );
        }
        if shards > 1 {
            info!(
                "NFQUEUE fanout: {} shards on queues {}-{}",
                shards,
                self.config.capture.nfqueue_num,
                self.config.capture.nfqueue_num.saturating_add(shards - 1),
            );
        }

        for shard in 0..shards {
            // Per-shard packet channel (bounded: backpressure to the kernel).
            let (packet_tx, packet_rx) = crossbeam_channel::bounded::<Packet>(
                self.config.pipeline.buffer_size,
            );

            // Per-shard verdict channel: pipeline -> capture thread,
            // (packet_id, accept, mark). Unbounded on purpose — the plan's
            // "bound the verdict channel" is deliberately not done: the
            // pipeline must never block issuing a verdict while its capture
            // thread is blocked sending it a packet, or the pair deadlocks.
            // The capture thread drains this before each blocking packet send,
            // so in steady state the backlog stays small (~NFQUEUE depth); it
            // can grow transiently during a packet-send stall, bounded by
            // packets the pipeline processed meanwhile.
            let (verdict_tx, verdict_rx) =
                crossbeam_channel::unbounded::<(u64, bool, bool)>();

            // Create pipeline with optional database writer
            let mut pipeline = Pipeline::new(
                self.config.pipeline.clone(),
                packet_rx,
                event_tx.clone(),
            )
            .with_shard(shard);
            if let Some(ref writer) = self.db_writer {
                pipeline = pipeline.with_db_writer(writer.clone());
            }
            // Route inline ACCEPT/DROP verdicts back to this shard's capture.
            pipeline = pipeline.with_verdict_sink(verdict_tx);

            // Start capture thread
            let mut capture_config = self.config.capture.clone();
            capture_config.nfqueue_num =
                capture_config.nfqueue_num.saturating_add(shard);
            let capture_packet_tx = packet_tx;
            let capture_state = self.state.clone();
            let capture_stats = self.stats.clone();
            // The engine's DetectionEvent channel, for the capture's inline L2
            // tap (af_packet only). Clone here so the blocking capture thread
            // can emit ARP/DHCP/RA findings onto the same bridge as every other
            // detection.
            let capture_l2_event_tx = event_tx.clone();

            let capture_handle = std::thread::Builder::new()
                .name(format!("engine-capture-{shard}"))
                .spawn(move || {
            match capture::create_capture(&capture_config) {
                Ok(mut capture) => {
                    info!("Capture started: {:?}", capture_config.method);

                    // Fold inline L2 detection into the capture when configured
                    // (the capture itself ignores this unless it sees full
                    // Ethernet frames — i.e. af_packet).
                    if let Some(l2_cfg) = capture_config.l2_detection.clone() {
                        capture.enable_l2_detection(capture_l2_event_tx, l2_cfg);
                    }

                    // Shard-local cadence + last-seen kernel drop total, so N
                    // shards each ADD their drop delta to the shared stat
                    // instead of overwriting each other's totals.
                    let mut local_captured = 0u64;
                    let mut last_drop_total = 0u64;

                    loop {
                        // Check if should stop
                        if *capture_state.read() == EngineState::Stopping {
                            break;
                        }

                        // Apply verdicts the pipeline produced for previously
                        // captured packets. For NFQUEUE this issues the kernel
                        // ACCEPT/DROP; for passive captures set_verdict is a no-op.
                        while let Ok((id, accept, mark)) = verdict_rx.try_recv() {
                            if let Err(e) = capture.set_verdict_marked(id, accept, mark) {
                                warn!("Failed to set verdict for packet {}: {}", id, e);
                            }
                        }

                        // Containment boundary: a parser panic on a crafted
                        // frame costs that read, not the capture thread (and
                        // with it the daemon's enforcement — audit 4.2). The
                        // NFQUEUE message being read may be lost to its queue
                        // slot; that is still strictly better than abort.
                        let next = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                            || capture.next_packet(0),
                        ))
                        .unwrap_or_else(|_panic| {
                            capture_stats.write().panics_caught += 1;
                            crate::panic_guard::note_contained("engine-capture");
                            Err(anyhow::anyhow!("panic while reading next packet"))
                        });
                        match next {
                            Ok(Some(packet)) => {
                                {
                                    local_captured += 1;
                                    let mut cs = capture_stats.write();
                                    cs.packets_captured += 1;
                                    // Refresh the kernel drop counter periodically (it
                                    // is the keep-up signal: drops > 0 means the engine
                                    // can't inspect everything the wire carries). Cheap
                                    // but not free, so poll every 1024 packets —
                                    // per shard, adding this queue's delta.
                                    if local_captured % 1024 == 0 {
                                        let cap = capture.stats();
                                        let total = cap.dropped + cap.if_dropped;
                                        cs.packets_dropped +=
                                            total.saturating_sub(last_drop_total);
                                        last_drop_total = total;
                                    }
                                }

                                if capture_packet_tx.send(packet).is_err() {
                                    // Channel closed
                                    break;
                                }
                            }
                            Ok(None) => {
                                // No packet available. Instead of a blind sleep,
                                // wait the same interval ON THE VERDICT CHANNEL:
                                // a verdict the pipeline finishes during the wait
                                // is applied immediately (plan 2.2) rather than
                                // after the sleep, which mattered exactly when a
                                // lone queued packet was stalled on its verdict.
                                // AF_PACKET's next_packet already blocked for
                                // timeout_ms, so this wait is marginal there.
                                match verdict_rx.recv_timeout(Duration::from_micros(100)) {
                                    Ok((id, accept, mark)) => {
                                        if let Err(e) =
                                            capture.set_verdict_marked(id, accept, mark)
                                        {
                                            warn!(
                                                "Failed to set verdict for packet {}: {}",
                                                id, e
                                            );
                                        }
                                    }
                                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                                        // Pipeline gone; the state check at the top
                                        // of the loop decides whether to stop. Keep
                                        // the old pacing so this cannot spin.
                                        std::thread::sleep(Duration::from_micros(100));
                                    }
                                }
                            }
                            Err(e) => {
                                error!("Capture error: {}", e);
                                std::thread::sleep(Duration::from_millis(10));
                            }
                        }
                    }

                    // Shutdown: we stopped capturing new packets, but the pipeline
                    // is still computing verdicts for packets already handed off.
                    // Keep applying them until none remain parked, so close()'s
                    // default ACCEPT cannot override a real DROP for in-flight
                    // packets (otherwise every restart would leak blocked traffic).
                    // Bounded by a deadline so a wedged pipeline can't hang shutdown.
                    let drain_deadline =
                        std::time::Instant::now() + Duration::from_secs(5);
                    loop {
                        while let Ok((id, accept, mark)) = verdict_rx.try_recv() {
                            if let Err(e) = capture.set_verdict_marked(id, accept, mark) {
                                warn!("Failed to set verdict for packet {}: {}", id, e);
                            }
                        }
                        if capture.pending_verdicts() == 0 {
                            break;
                        }
                        if std::time::Instant::now() >= drain_deadline {
                            warn!(
                                "Shutdown drain timed out with {} packet(s) still \
                                 awaiting a verdict; accepting them",
                                capture.pending_verdicts()
                            );
                            break;
                        }
                        // The inner loop drained every ready verdict; wait briefly
                        // for the pipeline to produce the next one rather than
                        // busy-polling try_recv.
                        std::thread::sleep(Duration::from_millis(1));
                    }

                    // Flush a default ACCEPT for any genuinely-unverdicted leftovers
                    // (deadline case only) and unbind the queue.
                    capture.close();

                    info!("Capture stopped");
                }
                Err(e) => {
                    error!("Failed to create capture: {}", e);
                    *capture_state.write() = EngineState::Error;
                }
            }
        })
                .map_err(|e| anyhow::anyhow!("failed to spawn capture thread: {}", e))?;
            self.capture_handles.push(capture_handle);

            // Start this shard's worker pool + pipeline loop
            let worker_config = self.config.worker.clone();
            let pipeline_state = self.state.clone();
            let pipeline_stats = self.stats.clone();

        // Pipeline::run blocks on crossbeam recv_timeout between awaits, so on a
        // shared tokio worker it pins one executor thread inside a single poll —
        // and, worse, a task its event send wakes (the daemon's event bridge) is
        // put in that worker's non-stealable LIFO slot, where it starves forever:
        // engine detections then never reach the daemon after startup. Run the
        // loop on its own OS thread with a current-thread runtime instead; its
        // sends then wake the bridge cross-thread, onto the main runtime's
        // stealable global queue. The thread exits when the capture thread closes
        // the packet channel (recv_timeout returns Disconnected).
            std::thread::Builder::new()
                .name(format!("engine-pipeline-{shard}"))
                .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        error!("Failed to build pipeline runtime: {}", e);
                        *pipeline_state.write() = EngineState::Error;
                        return;
                    }
                };
                // Last-resort boundary: the per-packet containment lives inside
                // run(); this catches a panic in the loop machinery itself so
                // the thread's death is recorded as an engine error instead of
                // passing silently (the capture thread would otherwise keep
                // queueing packets nobody verdicts).
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    rt.block_on(pipeline.run(worker_config, pipeline_stats.clone()))
                }));
                match run {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        error!("Pipeline error: {}", e);
                        *pipeline_state.write() = EngineState::Error;
                    }
                    Err(_panic) => {
                        crate::panic_guard::note_contained("engine-pipeline-thread");
                        error!("Pipeline thread panicked; packet engine stopped");
                        *pipeline_state.write() = EngineState::Error;
                    }
                }
            })
                .map_err(|e| anyhow::anyhow!("failed to spawn pipeline thread: {}", e))?;
        }

        // Update state to running
        *self.state.write() = EngineState::Running;
        info!("Packet engine started ({} shard(s))", shards);

        Ok(())
    }

    /// Stop the engine
    pub async fn stop(&mut self) -> anyhow::Result<()> {
        info!("Stopping packet engine...");

        // Update state
        *self.state.write() = EngineState::Stopping;

        // Send shutdown signal
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(());
        }

        // Wait for the capture thread to drain in-flight verdicts and close the
        // queue cleanly before reporting stopped, so blocking decisions for
        // in-flight packets are not lost. Join off the async runtime
        // (spawn_blocking) so the pipeline task keeps being polled and feeding
        // verdicts during the drain. Termination is guaranteed by the capture
        // thread's 5s drain deadline, NOT by pipeline liveness — keep that
        // deadline as the load-bearing backstop so stop() can never hang.
        let handles = std::mem::take(&mut self.capture_handles);
        if handles.is_empty() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        } else {
            let _ = tokio::task::spawn_blocking(move || {
                for handle in handles {
                    let _ = handle.join();
                }
            })
            .await;
        }

        // Update state
        *self.state.write() = EngineState::Stopped;
        info!("Packet engine stopped");

        Ok(())
    }

    /// Process a single packet synchronously (for testing or manual injection)
    ///
    /// Note: For production use, prefer the async worker pool processing.
    /// This method is for testing and simple single-packet processing scenarios.
    pub fn process_packet(&self, _packet: Packet) -> Vec<DetectionEvent> {
        // This would normally go through the pipeline
        // For now just return empty
        // TODO: Implement synchronous single-packet processing
        Vec::new()
    }

    /// Get the pipeline configuration
    pub fn pipeline_config(&self) -> &PipelineConfig {
        &self.config.pipeline
    }

    /// Check if engine is running
    pub fn is_running(&self) -> bool {
        *self.state.read() == EngineState::Running
    }
}

impl Default for PacketEngine {
    fn default() -> Self {
        Self::new(PacketEngineConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_creation() {
        let engine = PacketEngine::default();
        assert_eq!(engine.state(), EngineState::Stopped);
    }

    #[test]
    fn test_engine_config() {
        let config = PacketEngineConfig::default();
        assert!(config.enabled);
    }

    #[test]
    fn test_engine_stats() {
        let engine = PacketEngine::default();
        let stats = engine.stats();
        assert_eq!(stats.packets_captured, 0);
    }

    /// Fanout shards apply only to NFQUEUE; a passive capture must run exactly
    /// one shard however many queues are configured (N passive captures on one
    /// interface would each see every packet), and queues = 0 still means one.
    #[test]
    fn fanout_shards_only_for_nfqueue() {
        let mut c = capture::CaptureConfig {
            method: CaptureMethod::Nfqueue,
            queues: 4,
            ..Default::default()
        };
        assert_eq!(effective_shards(&c), 4);
        c.method = CaptureMethod::AfPacket;
        assert_eq!(effective_shards(&c), 1);
        c.method = CaptureMethod::Pcap;
        assert_eq!(effective_shards(&c), 1);
        c.method = CaptureMethod::Nfqueue;
        c.queues = 0;
        assert_eq!(effective_shards(&c), 1);
    }
}

// Core types - re-exported at crate root for external use
pub mod types;
pub use types::*;

pub mod cloudflare;
pub mod cloudflare_api;
pub mod config;
pub mod database;
pub mod feedback;
#[cfg(feature = "dbus")]
pub mod dbus;
pub mod dpi;
pub mod ebpf;
pub mod ebpf_monitor;
pub mod firewall;
pub mod http_detect;
pub mod intel;
pub mod ipfilter;
pub mod ipc;
pub mod malware_detect;
pub mod models;
pub mod monitor;
pub mod panic_guard;
// Parked: not referenced by the daemon. See docs/DEAD_CODE_INVENTORY.md.
#[cfg(feature = "journald-monitor")]
pub mod journald_monitor;
pub mod layer234;
pub mod l2_monitor;
#[cfg(feature = "wireless")]
pub mod wireless;
pub mod port_scan_monitor;
pub mod shared_whitelist;
pub mod siem;
#[cfg(feature = "signatures")]
pub mod signatures;
#[cfg(feature = "testing")]
pub mod testing;
// Parked: nothing starts the proxy. See docs/DEAD_CODE_INVENTORY.md.
#[cfg(feature = "tls-proxy")]
pub mod tls_proxy;
pub mod zones;

// NIDS Stage 2 & 3: Flow tracking and protocol analysis
#[cfg(feature = "flow-tracking")]
pub mod core;
#[cfg(feature = "flow-tracking")]
pub mod flow;
#[cfg(feature = "protocols")]
pub mod protocols;

// NIDS Stage 5: Threat intelligence feeds
#[cfg(feature = "threat-intel")]
pub mod threat_intel;

// NIDS Stage 6: ML/Anomaly detection
#[cfg(feature = "ml-detection")]
pub mod ml;

// LLM Integration (optional)
#[cfg(feature = "llm")]
pub mod llm;

// NIDS Stage 7: Alert Correlation
#[cfg(feature = "correlation")]
pub mod correlation;

// NIDS Stage 7b: WASM Plugin Processing
#[cfg(feature = "packet-engine")]
pub mod wasm;

// NIDS Stage 8: Packet Engine
#[cfg(feature = "packet-engine")]
pub mod engine;

// Audit logging for offline analysis
#[cfg(feature = "packet-engine")]
pub mod audit;

// Parallel processing
// Parked: not referenced by the daemon. See docs/DEAD_CODE_INVENTORY.md.
#[cfg(feature = "parallel-pipeline")]
pub mod parallel;

// Network Scanning (Free: Nmap, Ettercap, Metasploit, Burp)
#[cfg(feature = "scan")]
pub mod network;

use anyhow::Result;
use chrono::Utc;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, error, info, warn};

use config::Config;
use database::Database;
#[cfg(feature = "dbus")]
use dbus::DbusServer;
use firewall::Firewall;
use intel::IntelGatherer;
use ipc::{
    ActionResponse, ActionType, BanEvent, BanInfo, BansResponse, ConfigResponse,
    DisplayProcess, ErrorResponse, EventInfo, EventsResponse, GeoInfo, GetBansRequest,
    GetEventsRequest, GetIntelRequest, IntelResponse, IpcMessage, IpcRequest, IpcServer,
    SecurityEvent, ServiceSummary, StatsResponse, StatusResponse, SystemEvent, WhoisInfo,
};
use models::{ActivityAction, Ban, BanSource, DaemonStatus, WhitelistEntry};
use monitor::{start_monitoring, MonitorEvent};

/// Check rules freshness and warn if they are outdated
#[cfg(feature = "signatures")]
fn check_rules_freshness(rules_dir: &str) {
    use std::time::SystemTime;

    let rules_path = Path::new(rules_dir);
    if !rules_path.exists() {
        warn!("Rules directory does not exist: {}", rules_dir);
        warn!("To download rules, run: crmonban rules update");
        return;
    }

    // Check for any .rules files
    let mut rules_found = false;
    let mut newest_mtime: Option<SystemTime> = None;

    if let Ok(entries) = std::fs::read_dir(rules_path) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map_or(false, |e| e == "rules") {
                rules_found = true;
                if let Ok(metadata) = path.metadata() {
                    if let Ok(mtime) = metadata.modified() {
                        if newest_mtime.is_none() || mtime > newest_mtime.unwrap() {
                            newest_mtime = Some(mtime);
                        }
                    }
                }
            }
        }
    }

    if !rules_found {
        warn!("No .rules files found in {}", rules_dir);
        warn!("To download rules, run: crmonban rules update");
        return;
    }

    // Check age of newest rules file
    if let Some(mtime) = newest_mtime {
        if let Ok(age) = SystemTime::now().duration_since(mtime) {
            let days = age.as_secs() / 86400;
            if days > 30 {
                warn!("Rules are {} days old - consider updating", days);
                warn!("To update rules, run: crmonban rules update");
            } else if days > 7 {
                info!("Rules are {} days old", days);
            } else {
                info!("Rules are up to date ({} days old)", days);
            }
        }
    }
}

/// What a ban request actually did. `Crmonban::ban` refuses some requests
/// without an error; only `Banned` means the IP is now blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanOutcome {
    /// Added to the database and pushed to the firewall
    Banned,
    /// Refused: internal/reserved address (infrastructure guard)
    RefusedInternal,
    /// Refused: the IP is whitelisted
    Whitelisted,
    /// Recorded as would_ban only (general.enforce = false)
    ObserveOnly,
}

/// TLS proxy settings to hand to the firewall, or `None` when disabled.
///
/// The firewall turns these settings into rules that redirect TLS traffic to
/// the proxy port. The daemon itself never starts the proxy: `start_tls_proxy`
/// has no caller and the module is parked behind the `tls-proxy` feature. So
/// unless something else is listening on that port, the redirect sends TLS
/// traffic nowhere. The rules are still installed, as before, because an
/// external listener may be in use; this only makes the situation visible.
fn tls_proxy_firewall_config(config: &Config) -> Option<config::TlsProxyConfig> {
    if !config.tls_proxy.enabled {
        return None;
    }
    warn!(
        "tls_proxy.enabled is set: TLS redirect rules will be installed, but this daemon \
         does not start the TLS proxy. Unless another process listens on the proxy port, \
         redirected TLS traffic will fail (see docs/DEAD_CODE_INVENTORY.md)"
    );
    Some(config.tls_proxy.clone())
}

/// Core crmonban instance
pub struct Crmonban {
    config: Config,
    db: Database,
    firewall: Firewall,
    intel: IntelGatherer,
    /// Fast-path mirror of the ban table: when the daemon wires it up
    /// ([ebpf].enabled), every ban/unban/flush is also sent to the eBPF writer
    /// task, which updates the XDP blacklist maps so banned sources are dropped
    /// at line rate — and stay dropped even if this daemon later dies (plan
    /// Phase 3: the XDP backstop turns "panic = fail open" into "panic = no
    /// NEW bans"). None outside the daemon (CLI). nftables stays the source of
    /// truth; sends are best-effort and the periodic reconcile repairs misses.
    ebpf_tx: Option<tokio::sync::mpsc::UnboundedSender<ebpf::EbpfOp>>,
}

impl Crmonban {
    /// Create a new crmonban instance
    pub fn new(config: Config) -> Result<Self> {
        let db = Database::open(config.db_path())?;
        let port_scan = if config.port_scan.enabled {
            Some(config.port_scan.clone())
        } else {
            None
        };
        // Enable the DPI nft queue rules when DPI is configured OR the packet
        // engine runs in NFQUEUE mode — otherwise the engine binds a queue the
        // kernel never feeds. Align the rule's queue number with the one the
        // engine binds, so queued packets actually reach the listener.
        let nfqueue_mode =
            config.packet_engine.enabled && config.packet_engine.capture_method == "nfqueue";
        let dpi = if config.dpi.enabled || nfqueue_mode {
            let mut d = config.dpi.clone();
            d.enabled = true;
            if nfqueue_mode {
                d.queue_num = config.packet_engine.nfqueue_num;
                d.queue_until_decided = config.packet_engine.queue_until_decided;
                // Fanout (plan 2.3): the queue rule must span exactly the
                // queues the engine binds, so both sides resolve the count
                // through the same helper.
                d.queue_count = config.packet_engine.nfqueue_fanout();
            }
            Some(d)
        } else {
            None
        };
        let tls_proxy = tls_proxy_firewall_config(&config);
        let port_rules = if config.port_rules.enabled {
            Some(config.port_rules.clone())
        } else {
            None
        };
        let firewall = Firewall::with_all(
            config.nftables.clone(),
            config.deployment.clone(),
            port_scan,
            dpi,
            tls_proxy,
            port_rules,
        );
        let intel = IntelGatherer::new(config.intel.clone())?;

        Ok(Self {
            config,
            db,
            firewall,
            intel,
            ebpf_tx: None,
        })
    }

    /// Wire the eBPF writer task's sender into the ban path (daemon only).
    /// From here on every ban/unban/flush is mirrored into the XDP maps.
    pub fn set_ebpf_sender(&mut self, tx: tokio::sync::mpsc::UnboundedSender<ebpf::EbpfOp>) {
        self.ebpf_tx = Some(tx);
    }

    /// Mirror one ban-table change into the XDP fast path. In the daemon the
    /// writer task applies it asynchronously; in a CLI process (no task) it is
    /// applied synchronously, because `crmonban unban`/`flush` must take effect
    /// in the map immediately, not at the daemon's next reconcile. Best-effort
    /// either way: nftables is the source of truth and the reconcile repairs.
    fn ebpf_mirror(&self, op: ebpf::EbpfOp) {
        if let Some(ref tx) = self.ebpf_tx {
            let _ = tx.send(op);
        } else if self.config.ebpf.enabled {
            if let Err(e) = ebpf::apply_sync(&self.config.ebpf, op) {
                warn!("eBPF map mirror ({:?}) failed: {}", op, e);
            }
        }
    }

    /// Create instance with custom database path
    pub fn with_db_path<P: AsRef<Path>>(config: Config, db_path: P) -> Result<Self> {
        let db = Database::open(db_path)?;
        let port_scan = if config.port_scan.enabled {
            Some(config.port_scan.clone())
        } else {
            None
        };
        // Enable the DPI nft queue rules when DPI is configured OR the packet
        // engine runs in NFQUEUE mode — otherwise the engine binds a queue the
        // kernel never feeds. Align the rule's queue number with the one the
        // engine binds, so queued packets actually reach the listener.
        let nfqueue_mode =
            config.packet_engine.enabled && config.packet_engine.capture_method == "nfqueue";
        let dpi = if config.dpi.enabled || nfqueue_mode {
            let mut d = config.dpi.clone();
            d.enabled = true;
            if nfqueue_mode {
                d.queue_num = config.packet_engine.nfqueue_num;
                d.queue_until_decided = config.packet_engine.queue_until_decided;
                // Fanout (plan 2.3): the queue rule must span exactly the
                // queues the engine binds, so both sides resolve the count
                // through the same helper.
                d.queue_count = config.packet_engine.nfqueue_fanout();
            }
            Some(d)
        } else {
            None
        };
        let tls_proxy = tls_proxy_firewall_config(&config);
        let port_rules = if config.port_rules.enabled {
            Some(config.port_rules.clone())
        } else {
            None
        };
        let firewall = Firewall::with_all(
            config.nftables.clone(),
            config.deployment.clone(),
            port_scan,
            dpi,
            tls_proxy,
            port_rules,
        );
        let intel = IntelGatherer::new(config.intel.clone())?;

        Ok(Self {
            config,
            db,
            firewall,
            intel,
            ebpf_tx: None,
        })
    }

    /// Initialize the firewall (create table, chains, sets)
    pub fn init_firewall(&self) -> Result<()> {
        self.firewall.init()?;
        // Populate the inline-DPI allow set so whitelisted AND Cloudflare sources
        // are accepted before the NFQUEUE and never inline-dropped by the engine.
        // NOTE: Firewall::init() early-returns when the table already exists, so
        // these rules only materialize on a FRESH table — an already-initialized
        // host needs a `cleanup` before the M2.2 queue/allow rules appear.
        let mut entries: Vec<String> = self
            .db
            .get_whitelist()?
            .into_iter()
            .map(|e| e.ip.to_string())
            .collect();
        entries.extend(
            crate::cloudflare::CLOUDFLARE_IPV4_RANGES
                .iter()
                .map(|s| s.to_string()),
        );
        entries.extend(
            crate::cloudflare::CLOUDFLARE_IPV6_RANGES
                .iter()
                .map(|s| s.to_string()),
        );
        self.firewall.sync_dpi_allow(&entries)?;
        Ok(())
    }

    /// Add a port rule to the firewall
    pub fn add_port_rule(&self, rule: &config::PortRule) -> Result<()> {
        self.firewall.add_port_rule(rule)
    }

    /// Sync database bans to nftables
    pub fn sync_bans(&self) -> Result<()> {
        // Observe-only: never push DB bans to the firewall. Record what we WOULD
        // sync and return, so the eval stays truly non-enforcing even across a
        // restart (the startup sync is the one ban path that doesn't funnel
        // through ban()/the enforce guard).
        if !self.config.general.enforce {
            let n = self.db.get_active_bans().map(|b| b.len()).unwrap_or(0);
            info!(
                "Observe-only: skipping firewall sync of {} active DB ban(s)",
                n
            );
            return Ok(());
        }
        let bans = self.db.get_active_bans()?;

        let ban_data: Vec<(IpAddr, Option<u64>)> = bans
            .iter()
            .map(|b| {
                let timeout = b.expires_at.map(|exp| {
                    let remaining = (exp - Utc::now()).num_seconds();
                    if remaining > 0 {
                        remaining as u64
                    } else {
                        0
                    }
                });
                (b.ip, timeout)
            })
            .collect();

        self.firewall.sync_from_db(&ban_data)
    }

    /// Ban an IP address. Ok does not mean banned: the guard, the whitelist
    /// and observe-only mode all refuse without an error, and the outcome says
    /// which — callers that report "banned" to a user must check it.
    pub fn ban(
        &self,
        ip: IpAddr,
        reason: String,
        source: BanSource,
        duration_secs: Option<i64>,
    ) -> Result<BanOutcome> {
        // Single infrastructure guard for EVERY ban producer (journald, DPI,
        // TLS proxy, port scanner, IPC, D-Bus). Refuse to ban our own
        // infrastructure / reserved ranges (RFC1918, loopback, link-local,
        // multicast, broadcast, unspecified). Centralizing it here means no
        // producer can bypass it, and a forged/log-injected reserved IP can
        // never be pushed into the firewall. (Security audit A2/A16.)
        if crate::monitor::is_internal_ip(ip) {
            warn!(
                "Refusing to ban internal/reserved IP {} (infrastructure guard)",
                ip
            );
            return Ok(BanOutcome::RefusedInternal);
        }

        // Check whitelist
        if self.db.is_whitelisted(&ip)? {
            warn!("IP {} is whitelisted, not banning", ip);
            return Ok(BanOutcome::Whitelisted);
        }

        // Repeat-offender escalation: a NEW ban episode for an IP whose last
        // episode started within the history window gets base ×
        // multiplier^(prior episodes), capped. A re-ban while a ban is still
        // active is the same incident seen by another detector and never
        // escalates — add_ban will not count it as a new episode either.
        let mut reason = reason;
        let mut duration_secs = duration_secs;
        let ro = &self.config.repeat_offender;
        if ro.enabled {
            if let (Some(base), Ok(Some((prior, last_start, active)))) =
                (duration_secs, self.db.ban_history(&ip))
            {
                let in_window =
                    Utc::now() - last_start <= chrono::Duration::days(i64::from(ro.history_days));
                if !active && in_window && prior >= 1 {
                    let scaled =
                        escalated_duration(base, prior, ro.multiplier, ro.max_ban_secs);
                    if scaled > base {
                        info!(
                            "Repeat offender {}: offense #{} within {} days, ban {}s -> {}s",
                            ip,
                            prior + 1,
                            ro.history_days,
                            base,
                            scaled
                        );
                    }
                    reason = format!("{} [offense #{}]", reason, prior + 1);
                    duration_secs = Some(scaled);
                }
            }
        }

        let source_str = format!("{:?}", source);

        // OBSERVE-ONLY (general.enforce = false): record exactly what we WOULD
        // have banned — with full context — but never touch the firewall or the
        // ban table. This is the evaluation instrument: it yields the real
        // false-positive rate on live traffic without affecting a single user.
        if !self.config.general.enforce {
            self.log_event_json("would_ban", &ip, &reason, &source_str, duration_secs);
            self.db.log_activity(
                ActivityAction::Ban,
                Some(&ip),
                &format!("WOULD_BAN (observe-only): {}", reason),
            )?;
            info!("WOULD_BAN (observe-only) {} (reason: {})", ip, reason);
            return Ok(BanOutcome::ObserveOnly);
        }

        // Add to database
        let ban = Ban::new(ip, reason.clone(), source, duration_secs);
        self.db.add_ban(&ban)?;

        // Add to firewall
        self.firewall.ban(&ip, duration_secs.map(|d| d as u64))?;

        // Mirror into the XDP fast path (best-effort; reconcile repairs misses).
        self.ebpf_mirror(ebpf::EbpfOp::Ban(ip));

        // Log activity
        self.db
            .log_activity(ActivityAction::Ban, Some(&ip), &reason)?;

        self.log_event_json("ban", &ip, &reason, &source_str, duration_secs);
        info!("Banned IP: {} (reason: {})", ip, reason);
        Ok(BanOutcome::Banned)
    }

    /// Append one JSON line to the configured events log (the observe/eval
    /// record). No-op when general.events_log is unset. Best-effort: a write
    /// failure is logged, never fatal.
    fn log_event_json(
        &self,
        kind: &str,
        ip: &IpAddr,
        reason: &str,
        source: &str,
        duration_secs: Option<i64>,
    ) {
        let Some(ref path) = self.config.general.events_log else {
            return;
        };
        let line = serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "type": kind,
            "ip": ip.to_string(),
            "source": source,
            "duration_secs": duration_secs,
            "enforced": self.config.general.enforce,
            "reason": reason,
        })
        .to_string();
        use std::io::Write;
        match std::fs::OpenOptions::new().create(true).append(true).open(path) {
            Ok(mut f) => {
                if let Err(e) = writeln!(f, "{}", line) {
                    warn!("events_log write to {} failed: {}", path, e);
                }
            }
            Err(e) => warn!("events_log open {} failed: {}", path, e),
        }
    }

    /// Ban with automatic intel gathering
    pub async fn ban_with_intel(
        &self,
        ip: IpAddr,
        reason: String,
        source: BanSource,
        duration_secs: Option<i64>,
    ) -> Result<()> {
        self.ban(ip, reason, source, duration_secs)?;

        // Gather intel in background if enabled
        if self.config.general.auto_intel {
            if let Err(e) = self.gather_and_save_intel(&ip.to_string()).await {
                warn!("Failed to gather intel for {}: {}", ip, e);
            }
        }

        Ok(())
    }

    /// Unban an IP address
    pub fn unban(&self, ip: &IpAddr) -> Result<bool> {
        let removed = self.db.remove_ban(ip)?;

        if removed {
            if let Err(e) = self.firewall.unban(ip) {
                warn!("Failed to remove {} from firewall: {}", ip, e);
            }

            self.ebpf_mirror(ebpf::EbpfOp::Unban(*ip));

            self.db
                .log_activity(ActivityAction::Unban, Some(ip), "Manual unban")?;

            info!("Unbanned IP: {}", ip);
        }

        Ok(removed)
    }

    /// Get list of active bans
    pub fn list_bans(&self) -> Result<Vec<Ban>> {
        self.db.get_active_bans()
    }

    /// Get ban for specific IP
    pub fn get_ban(&self, ip: &IpAddr) -> Result<Option<Ban>> {
        self.db.get_ban(ip)
    }

    /// Add IP to whitelist
    pub fn whitelist_add(&self, ip: IpAddr, comment: Option<String>) -> Result<()> {
        // Remove any existing ban
        if self.db.get_ban(&ip)?.is_some() {
            self.unban(&ip)?;
        }

        let entry = WhitelistEntry::new(ip, comment.clone());
        self.db.add_whitelist(&entry)?;

        // Keep the inline-DPI allow set in sync so the new whitelist entry takes
        // effect immediately, not only after a restart.
        if let Err(e) = self.firewall.sync_dpi_allow(&[ip.to_string()]) {
            warn!("Failed to add {} to inline-DPI allow set: {}", ip, e);
        }

        self.db.log_activity(
            ActivityAction::Whitelist,
            Some(&ip),
            &comment.unwrap_or_else(|| "Added to whitelist".to_string()),
        )?;

        info!("Added {} to whitelist", ip);
        Ok(())
    }

    /// Remove IP from whitelist
    pub fn whitelist_remove(&self, ip: &IpAddr) -> Result<bool> {
        let removed = self.db.remove_whitelist(ip)?;

        if removed {
            self.db
                .log_activity(ActivityAction::UnWhitelist, Some(ip), "Removed from whitelist")?;

            info!("Removed {} from whitelist", ip);
        }

        Ok(removed)
    }

    /// Get whitelist
    pub fn whitelist_list(&self) -> Result<Vec<WhitelistEntry>> {
        self.db.get_whitelist()
    }

    /// Gather intelligence for an IP
    pub async fn gather_intel(&self, ip: &str) -> Result<models::AttackerIntel> {
        self.intel.gather(ip).await
    }

    /// Gather and save intelligence
    pub async fn gather_and_save_intel(&self, ip: &str) -> Result<models::AttackerIntel> {
        let intel = self.intel.gather(ip).await?;
        self.db.save_intel(&intel)?;

        self.db.log_activity(
            ActivityAction::IntelGathered,
            ip.parse().ok().as_ref(),
            &format!("Gathered intel for {}", ip),
        )?;

        Ok(intel)
    }

    /// Get cached intelligence
    pub fn get_cached_intel(&self, ip: &str) -> Result<Option<models::AttackerIntel>> {
        self.db.get_intel(ip)
    }

    /// Get recent activity logs
    pub fn get_activity(&self, limit: u32) -> Result<Vec<models::ActivityLog>> {
        self.db.get_recent_activity(limit)
    }

    /// Get attack statistics
    pub fn get_stats(&self) -> Result<models::AttackStats> {
        self.db.get_stats()
    }

    /// Clean up expired bans
    pub fn cleanup_expired(&self) -> Result<u32> {
        let expired = self.db.get_expired_bans()?;
        let count = expired.len() as u32;

        for ban in expired {
            if let Err(e) = self.db.remove_ban(&ban.ip) {
                warn!("Failed to remove expired ban for {}: {}", ban.ip, e);
            }
        }

        if count > 0 {
            info!("Cleaned up {} expired bans", count);
        }

        Ok(count)
    }

    /// Flush all bans (dangerous!). Also erases the repeat-offender history:
    /// flush is the explicit start-from-zero command.
    pub fn flush_all(&self) -> Result<()> {
        self.firewall.flush()?;

        for ban in self.db.get_active_bans()? {
            self.db.remove_ban(&ban.ip)?;
            // Per-address, not a bulk op: a CLI flush must empty the XDP map
            // too, and the addresses being flushed are exactly these.
            self.ebpf_mirror(ebpf::EbpfOp::Unban(ban.ip));
        }
        self.db.clear_ban_history()?;

        info!("Flushed all bans");
        Ok(())
    }

    /// Get configuration reference
    pub fn config(&self) -> &Config {
        &self.config
    }
}

/// base × multiplier^(prior episodes), saturating, capped at max_ban_secs.
/// prior = 1 means this is the offender's second episode.
fn escalated_duration(base: i64, prior: u32, multiplier: u32, max_ban_secs: i64) -> i64 {
    let cap = max_ban_secs.max(base);
    let mult = i64::from(multiplier.max(1));
    let mut d = base.max(1);
    for _ in 0..prior {
        d = d.saturating_mul(mult);
        if d >= cap {
            return cap;
        }
    }
    d.min(cap)
}

#[cfg(test)]
mod escalation_tests {
    use super::escalated_duration;

    #[test]
    fn test_escalated_duration() {
        const DAY30: i64 = 2_592_000;
        // Second offense: 1h -> 8h.
        assert_eq!(escalated_duration(3600, 1, 8, DAY30), 28_800);
        // Third: 2.7 days.
        assert_eq!(escalated_duration(3600, 2, 8, DAY30), 230_400);
        // Fourth: 21.3 days.
        assert_eq!(escalated_duration(3600, 3, 8, DAY30), 1_843_200);
        // Fifth and beyond: capped at 30 days.
        assert_eq!(escalated_duration(3600, 4, 8, DAY30), DAY30);
        assert_eq!(escalated_duration(3600, 40, 8, DAY30), DAY30);
        // Multiplier 1 (and a bogus 0) never escalate.
        assert_eq!(escalated_duration(3600, 5, 1, DAY30), 3600);
        assert_eq!(escalated_duration(3600, 5, 0, DAY30), 3600);
        // A base already over the cap is kept, not shortened.
        assert_eq!(escalated_duration(DAY30 * 2, 1, 8, DAY30), DAY30 * 2);
        // Overflow-safe: huge exponent saturates to the cap.
        assert_eq!(escalated_duration(i64::MAX / 2, 3, u32::MAX, i64::MAX), i64::MAX);
    }
}

/// Daemon runner for monitoring and auto-banning
pub struct Daemon {
    crmonban: Arc<RwLock<Crmonban>>,
    shutdown_tx: Option<mpsc::Sender<()>>,
    events_processed: Arc<RwLock<u64>>,
    #[cfg(feature = "dbus")]
    dbus_server: Option<DbusServer>,
    ipc_server: Option<Arc<IpcServer>>,
    display_process: Option<DisplayProcess>,
}

impl Daemon {
    /// Create a new daemon
    pub fn new(crmonban: Crmonban) -> Self {
        Self {
            crmonban: Arc::new(RwLock::new(crmonban)),
            shutdown_tx: None,
            events_processed: Arc::new(RwLock::new(0)),
            #[cfg(feature = "dbus")]
            dbus_server: None,
            ipc_server: None,
            display_process: None,
        }
    }

    /// Run the daemon
    pub async fn run(&mut self) -> Result<()> {
        let crmonban = self.crmonban.read().await;

        // Initialize firewall
        crmonban.init_firewall()?;

        // Sync existing bans
        crmonban.sync_bans()?;

        // Log daemon start
        crmonban
            .db
            .log_activity(ActivityAction::DaemonStart, None, "Daemon started")?;

        let services = crmonban.config.services.clone();
        #[cfg(feature = "dbus")]
        let dbus_enabled = crmonban.config.dbus.enabled;
        let port_scan_config = crmonban.config.port_scan.clone();
        let dpi_config = crmonban.config.dpi.clone();
        let ebpf_events_config = crmonban.config.ebpf_events.clone();
        let ebpf_malware_config = crmonban.config.ebpf_malware.clone();
        let dns_monitor_config = crmonban.config.dns_monitor.clone();
        let port_hopping_config = crmonban.config.port_hopping.clone();
        let malware_db = Arc::new(crmonban.db.clone());
        let display_config = crmonban.config.display.clone();
        let packet_engine_config = crmonban.config.packet_engine.clone();
        let ebpf_config = crmonban.config.ebpf.clone();
        let db_path = crmonban.config.db_path().to_string_lossy().to_string();
        drop(crmonban);

        // eBPF fast-path wiring (plan Phase 3.2): when [ebpf] is enabled,
        // every ban/unban/flush is mirrored into the pinned XDP blacklist maps
        // through an async writer task, and a reconcile task repopulates the
        // maps from the ban table at startup and every sync_interval_secs —
        // so the maps survive a loader restart (the loader re-pins them empty)
        // and a missed write heals. nftables remains the source of truth.
        if ebpf_config.enabled {
            let manager = Arc::new(ebpf::EbpfManager::new(ebpf_config.clone()));
            if manager.is_enabled() {
                let tx = ebpf::EbpfManager::spawn_writer(manager.clone());
                self.crmonban.write().await.set_ebpf_sender(tx);
                let crmonban_for_sync = self.crmonban.clone();
                // Floor the cadence so a tiny configured interval cannot spin
                // bpftool; sync_with_bans has its own interval check as well.
                let every = ebpf_config.sync_interval_secs.clamp(5, 3600);
                tokio::spawn(async move {
                    loop {
                        // Collect the active bans and DROP the guard before the
                        // awaits in sync (bpftool subprocesses), so the daemon's
                        // writers are never blocked on map writes.
                        let bans = {
                            let guard = crmonban_for_sync.read().await;
                            guard.list_bans()
                        };
                        match bans {
                            Ok(bans) => {
                                let ips: Vec<std::net::IpAddr> =
                                    bans.iter().map(|b| b.ip).collect();
                                if let Err(e) = manager.sync_with_bans(&ips).await {
                                    warn!("eBPF blacklist reconcile failed: {}", e);
                                }
                            }
                            Err(e) => warn!("eBPF reconcile: listing bans failed: {}", e),
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(every)).await;
                    }
                });
                info!(
                    "eBPF ban fast-path enabled (reconcile every {}s)",
                    every
                );
            } else {
                warn!("[ebpf] enabled but method is disabled; no fast path");
            }
        }

        // Start IPC server for display communication
        if display_config.enabled {
            let socket_path = display_config.socket_path.clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(ipc::DEFAULT_SOCKET_PATH));

            let mut ipc_server = IpcServer::new(Some(socket_path.as_path()));
            // Take request receiver BEFORE starting (and wrapping in Arc)
            let request_rx = ipc_server.take_request_receiver();

            match ipc_server.start().await {
                Ok(()) => {
                    let server = Arc::new(ipc_server);
                    self.ipc_server = Some(server.clone());
                    info!("IPC server started");

                    // Spawn request handler task
                    if let Some(rx) = request_rx {
                        let crmonban_for_requests = self.crmonban.clone();
                        let events_for_requests = self.events_processed.clone();
                        tokio::spawn(async move {
                            handle_ipc_requests(rx, crmonban_for_requests, events_for_requests).await;
                        });
                        info!("IPC request handler started");
                    }

                    // Start display subprocess
                    let display_binary = display_config.binary_path.clone()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| {
                            DisplayProcess::find_binary()
                                .unwrap_or_else(|| PathBuf::from("crmonban-display"))
                        });

                    let mut display_proc = DisplayProcess::new(
                        display_binary,
                        socket_path.clone(),
                        PathBuf::from(&db_path),
                        display_config.port,
                    )
                    .with_security(
                        display_config.bind.clone(),
                        if display_config.https_enabled {
                            display_config.https_cert.clone()
                        } else {
                            None
                        },
                        if display_config.https_enabled {
                            display_config.https_key.clone()
                        } else {
                            None
                        },
                        if display_config.auth_enabled {
                            display_config.auth_token.clone()
                        } else {
                            None
                        },
                    );

                    match display_proc.spawn().await {
                        Ok(()) => {
                            info!("Display server started on port {}", display_config.port);
                            self.display_process = Some(display_proc);
                        }
                        Err(e) => {
                            warn!("Failed to start display server: {}. Dashboard will not be available.", e);
                        }
                    }
                }
                Err(e) => {
                    warn!("Failed to start IPC server: {}. Display server will not be available.", e);
                }
            }
        }

        // Start D-Bus server if enabled
        #[cfg(feature = "dbus")]
        if dbus_enabled {
            match DbusServer::start(self.crmonban.clone(), self.events_processed.clone()).await {
                Ok(server) => {
                    if let Err(e) = server.emit_daemon_started().await {
                        warn!("Failed to emit D-Bus daemon_started signal: {}", e);
                    }
                    self.dbus_server = Some(server);
                    info!("D-Bus interface enabled");
                }
                Err(e) => {
                    warn!("Failed to start D-Bus server: {}. Continuing without D-Bus.", e);
                }
            }
        }

        // Create channels
        let (event_tx, mut event_rx) = mpsc::channel::<MonitorEvent>(100);
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
        self.shutdown_tx = Some(shutdown_tx);

        // Spawn log monitoring task
        let event_tx_log = event_tx.clone();
        let monitor_handle = tokio::spawn(async move {
            if let Err(e) = start_monitoring(services, event_tx_log).await {
                error!("Monitor error: {}", e);
            }
        });

        // Spawn port scan monitoring task if enabled
        let port_scan_handle = if port_scan_config.enabled {
            let event_tx_portscan = event_tx.clone();
            Some(tokio::spawn(async move {
                if let Err(e) = port_scan_monitor::start_port_scan_monitoring(
                    port_scan_config,
                    event_tx_portscan,
                )
                .await
                {
                    error!("Port scan monitor error: {}", e);
                }
            }))
        } else {
            info!("Port scan detection is disabled");
            None
        };

        // Channel feeding the malware detector's packet-based analyzers (port
        // hopping, DNS covert channel) from the DPI packet loop. Created only
        // when a packet-based analyzer and DPI are both enabled — those
        // analyzers can only see traffic through DPI's inline capture.
        let (malware_obs_tx, malware_obs_rx) = if dpi_config.enabled
            && (dns_monitor_config.enabled || port_hopping_config.enabled)
        {
            let (tx, rx) = mpsc::channel::<malware_detect::MalwareObs>(1024);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        // Spawn DPI task if enabled
        let dpi_handle = if dpi_config.enabled {
            let event_tx_dpi = event_tx.clone();
            Some(tokio::spawn(async move {
                if let Err(e) = dpi::start_dpi(dpi_config, event_tx_dpi, malware_obs_tx).await {
                    error!("DPI error: {}", e);
                }
            }))
        } else {
            info!("Deep packet inspection is disabled");
            None
        };

        // Spawn eBPF loader event ingestion if enabled
        let ebpf_events_handle = if ebpf_events_config.enabled {
            let event_tx_ebpf = event_tx.clone();
            Some(tokio::spawn(async move {
                if let Err(e) =
                    ebpf_monitor::start_ebpf_events(ebpf_events_config, event_tx_ebpf).await
                {
                    error!("eBPF event monitor error: {}", e);
                }
            }))
        } else {
            info!("eBPF event ingestion is disabled");
            None
        };

        // Spawn the host-based malware detector (Symbiote / BPFDoor BPF-syscall
        // monitoring, port-hopping, DNS covert channels) when any of its three
        // sub-detectors is configured on. It feeds the same event sink as every
        // other producer, so its detections converge on the shared ban/alert
        // store.
        let malware_detect_handle = if ebpf_malware_config.enabled
            || dns_monitor_config.enabled
            || port_hopping_config.enabled
        {
            let event_tx_mw = event_tx.clone();
            Some(tokio::spawn(async move {
                if let Err(e) = malware_detect::start_malware_detect(
                    ebpf_malware_config,
                    dns_monitor_config,
                    port_hopping_config,
                    malware_db,
                    event_tx_mw,
                    malware_obs_rx,
                )
                .await
                {
                    error!("Malware detector error: {}", e);
                }
            }))
        } else {
            info!("Host-based malware detector is disabled");
            None
        };

        // Optional passive Layer-2 detection plane (ARP spoofing) on a raw-frame
        // capture — the inline nfqueue/IP path can't see ARP (NFQUEUE delivers IP
        // payloads with no Ethernet frame, and the core parser drops non-IP
        // frames). Runs as a dedicated monitor feeding the same event sink, so it
        // converges on the shared ban/alert store, not at the wire.
        //
        // The inline path now supersedes this: when the engine itself captures
        // full frames (af_packet) with L2 detection on, it taps ARP/DHCP/RA off
        // its own capture and the sidecar would only duplicate alerts on the same
        // wire. So run the standalone sidecar ONLY when the engine can't see L2
        // (non-af_packet mode) or it is pointed at a different interface.
        #[cfg(feature = "packet-engine")]
        let engine_inline_l2 = packet_engine_config.enabled
            && packet_engine_config.l2_detection
            && matches!(
                packet_engine_config.capture_method.as_str(),
                "af_packet" | "afpacket"
            );
        #[cfg(feature = "packet-engine")]
        let l2_iface: Option<String> = if packet_engine_config.enabled {
            match packet_engine_config.l2_af_packet_interface.clone() {
                Some(iface)
                    if engine_inline_l2
                        && packet_engine_config.interface.as_deref() == Some(iface.as_str()) =>
                {
                    info!(
                        "L2 sidecar on {} skipped: inline engine L2 detection already covers it",
                        iface
                    );
                    None
                }
                other => other,
            }
        } else {
            None
        };

        // Spawn packet engine task if enabled
        #[cfg(feature = "packet-engine")]
        let (packet_engine_handle, engine_shutdown_tx) = if packet_engine_config.enabled {
            let event_tx_engine = event_tx.clone();
            let crmonban_for_engine = self.crmonban.clone();
            let (eng_sd_tx, eng_sd_rx) = tokio::sync::oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                if let Err(e) = start_packet_engine(packet_engine_config, event_tx_engine, crmonban_for_engine, eng_sd_rx).await {
                    error!("Packet engine error: {}", e);
                }
            });
            (Some(handle), Some(eng_sd_tx))
        } else {
            info!("Packet engine is disabled");
            (None, None)
        };
        #[cfg(not(feature = "packet-engine"))]
        let (packet_engine_handle, engine_shutdown_tx): (
            Option<tokio::task::JoinHandle<()>>,
            Option<tokio::sync::oneshot::Sender<()>>,
        ) = {
            if packet_engine_config.enabled {
                warn!("Packet engine requested but not compiled in (missing packet-engine feature)");
            }
            (None, None)
        };

        // Spawn the L2 monitor (if configured) — passive raw-frame ARP detection,
        // same event sink as every other detector.
        #[cfg(feature = "packet-engine")]
        let l2_monitor_handle: Option<tokio::task::JoinHandle<()>> = if let Some(iface) = l2_iface {
            let event_tx_l2 = event_tx.clone();
            let handle = tokio::spawn(async move {
                let cfg = l2_monitor::L2MonitorConfig {
                    interface: iface,
                    ..Default::default()
                };
                if let Err(e) = l2_monitor::start_l2_monitor(cfg, event_tx_l2).await {
                    error!("L2 monitor error: {}", e);
                }
            });
            Some(handle)
        } else {
            None
        };
        #[cfg(not(feature = "packet-engine"))]
        let l2_monitor_handle: Option<tokio::task::JoinHandle<()>> = None;

        // Spawn cleanup task (runs every minute)
        let cleanup_crmonban = self.crmonban.clone();
        let cleanup_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                let crmonban = cleanup_crmonban.read().await;
                if let Err(e) = crmonban.cleanup_expired() {
                    warn!("Cleanup error: {}", e);
                }
            }
        });

        // CF push-on-ban kick: the ban hotpath signals here so a freshly-banned IP
        // is mirrored to the Cloudflare edge within ~1s, instead of riding the
        // periodic reconcile lag — which is the ONLY thing that blocks CF-proxied
        // attacks (the origin never sees their real client IP, so nft/conntrack are
        // both inert there).
        let (cf_kick_tx, cf_kick_rx) = tokio::sync::mpsc::channel::<()>(64);
        // Spawn Cloudflare-edge reconciler (M1): make the CF IP list equal the
        // active-ban set — on a ban-kick (debounced) AND a periodic backstop sweep.
        // Observe-safe — it only pushes when enforce=true.
        {
            let cf_enabled = self.crmonban.read().await.config.cloudflare.enabled;
            if cf_enabled {
                let cf_crmonban = self.crmonban.clone();
                tokio::spawn(async move {
                    let mut cf_kick_rx = cf_kick_rx;
                    let secs = cf_crmonban
                        .read()
                        .await
                        .config
                        .cloudflare
                        .reconcile_interval_secs
                        .max(10);
                    let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(secs));
                    // A push-on-ban kick can land between ticks; without this the
                    // next periodic tick fires immediately to "catch up" (tokio's
                    // default Burst), doubling the reconcile. Skip missed ticks so
                    // the periodic sweep stays exactly one-per-interval regardless
                    // of kicks.
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        // Reconcile on the periodic tick OR the moment a ban kicks us
                        // (debounced ~750ms to coalesce a ban burst into one push).
                        tokio::select! {
                            _ = interval.tick() => {}
                            _ = cf_kick_rx.recv() => {
                                tokio::time::sleep(tokio::time::Duration::from_millis(750)).await;
                                while cf_kick_rx.try_recv().is_ok() {}
                            }
                        }
                        // Snapshot config + active bans under the lock, then release it
                        // BEFORE the network round-trip (never hold the lock across I/O).
                        let snapshot = {
                            let c = cf_crmonban.read().await;
                            if !c.config.general.enforce {
                                None // observe-only: never touch the CF account
                            } else {
                                let active = c
                                    .db
                                    .get_active_bans()
                                    .map(|b| b.iter().map(|x| x.ip).collect::<Vec<_>>())
                                    .unwrap_or_default();
                                Some((c.config.cloudflare.clone(), active))
                            }
                        };
                        if let Some((cfg, active)) = snapshot {
                            if let Err(e) = crate::cloudflare_api::reconcile_once(&cfg, &active).await
                            {
                                warn!("cloudflare reconcile error: {}", e);
                            }
                        }
                    }
                });
                info!("Cloudflare-edge reconciler started (push-on-ban + periodic backstop)");
            }
        }

        info!("Daemon started, monitoring logs...");

        // Main event loop
        loop {
            tokio::select! {
                Some(event) = event_rx.recv() => {
                    // Increment events counter
                    {
                        let mut count = self.events_processed.write().await;
                        *count += 1;
                    }

                    match event {
                        MonitorEvent::Attack(attack_event) => {
                            let crmonban = self.crmonban.read().await;
                            if let Err(e) = crmonban.db.add_event(&attack_event) {
                                error!("Failed to record event: {}", e);
                            }

                            // Emit D-Bus signal
                            #[cfg(feature = "dbus")]
                            if let Some(ref dbus) = self.dbus_server {
                                let _ = dbus.emit_attack_detected(
                                    &attack_event.ip.to_string(),
                                    &attack_event.service,
                                    &attack_event.event_type.to_string(),
                                ).await;
                            }

                            // Broadcast to display via IPC
                            if let Some(ref ipc) = self.ipc_server {
                                let ipc_event = SecurityEvent {
                                    id: uuid::Uuid::new_v4().to_string(),
                                    timestamp: Utc::now().timestamp_millis(),
                                    src_ip: attack_event.ip,
                                    dst_port: None,
                                    service: attack_event.service.clone(),
                                    event_type: attack_event.event_type.to_string(),
                                    severity: 5, // Default severity
                                    description: format!("Attack detected from {}", attack_event.ip),
                                    banned: false,
                                };
                                ipc.broadcast(IpcMessage::Event(ipc_event));
                            }
                        }
                        MonitorEvent::Ban { ip, service, reason, duration_secs } => {
                            let crmonban = self.crmonban.read().await;

                            // Check whitelist
                            match crmonban.db.is_whitelisted(&ip) {
                                Ok(true) => {
                                    info!("Skipping ban for whitelisted IP: {}", ip);
                                    continue;
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    error!("Failed to check whitelist: {}", e);
                                    continue;
                                }
                            }

                            let duration = if duration_secs > 0 {
                                Some(duration_secs)
                            } else {
                                None
                            };

                            let ban_reason = reason.clone();
                            let ban_service = service.clone();
                            let duration_for_signal = duration_secs;
                            if let Err(e) = crmonban.ban(
                                ip,
                                reason,
                                BanSource::Monitor(service),
                                duration,
                            ) {
                                error!("Failed to ban {}: {}", ip, e);
                            } else {
                                // push-on-ban: nudge the CF reconciler to mirror this
                                // ban to the edge now (the only block that stops a
                                // CF-proxied attacker). Best-effort; the periodic
                                // sweep is the backstop.
                                let _ = cf_kick_tx.try_send(());

                                // Emit D-Bus signal
                                #[cfg(feature = "dbus")]
                                if let Some(ref dbus) = self.dbus_server {
                                    let _ = dbus.emit_ban_added(
                                        &ip.to_string(),
                                        &ban_reason,
                                        &format!("monitor:{}", ban_service),
                                        duration_for_signal as u32,
                                    ).await;
                                }

                                // Broadcast to display via IPC
                                if let Some(ref ipc) = self.ipc_server {
                                    let ban_event = BanEvent {
                                        action: "add".to_string(),
                                        ip,
                                        reason: Some(ban_reason.clone()),
                                        source: Some(format!("monitor:{}", ban_service)),
                                        duration_secs: if duration_for_signal > 0 {
                                            Some(duration_for_signal as u32)
                                        } else {
                                            None
                                        },
                                        timestamp: Utc::now().timestamp_millis(),
                                    };
                                    ipc.broadcast(IpcMessage::Ban(ban_event));
                                }
                            }

                            // Gather intel asynchronously
                            if crmonban.config.general.auto_intel {
                                let ip_str = ip.to_string();
                                let crmonban_clone = self.crmonban.clone();
                                tokio::spawn(async move {
                                    let crmonban = crmonban_clone.read().await;
                                    if let Err(e) = crmonban.gather_and_save_intel(&ip_str).await {
                                        warn!("Failed to gather intel for {}: {}", ip_str, e);
                                    }
                                });
                            }
                        }
                        MonitorEvent::Error(msg) => {
                            error!("Monitor error: {}", msg);
                        }
                    }
                }

                _ = shutdown_rx.recv() => {
                    info!("Shutdown signal received");
                    break;
                }
            }
        }

        // Emit D-Bus stopping signal
        #[cfg(feature = "dbus")]
        if let Some(ref dbus) = self.dbus_server {
            let _ = dbus.emit_daemon_stopping().await;
        }

        // Broadcast shutdown via IPC
        if let Some(ref ipc) = self.ipc_server {
            let system_event = SystemEvent {
                event_type: "stopping".to_string(),
                details: Some("Daemon shutting down".to_string()),
                timestamp: Utc::now().timestamp_millis(),
            };
            ipc.broadcast(IpcMessage::System(system_event));
        }

        // Cleanup
        monitor_handle.abort();
        if let Some(handle) = port_scan_handle {
            handle.abort();
        }
        if let Some(handle) = dpi_handle {
            handle.abort();
        }
        if let Some(handle) = ebpf_events_handle {
            // kill_on_drop on the loader child makes this also detach the eBPF programs
            handle.abort();
        }
        if let Some(handle) = malware_detect_handle {
            handle.abort();
        }
        if let Some(tx) = engine_shutdown_tx {
            let _ = tx.send(());
        }
        if let Some(handle) = l2_monitor_handle {
            // The L2 monitor blocks in libpcap; abort the task (the blocking
            // thread is reclaimed on process exit).
            handle.abort();
        }
        if let Some(handle) = packet_engine_handle {
            // Let the engine stop gracefully (drain in-flight verdicts + unbind
            // NFQUEUE), bounded so a stuck engine cannot hang shutdown.
            match tokio::time::timeout(std::time::Duration::from_secs(8), handle).await {
                Ok(_) => {}
                Err(_) => warn!("Packet engine did not stop within 8s"),
            }
        }
        cleanup_handle.abort();

        // Stop display subprocess
        if let Some(ref mut display) = self.display_process {
            if let Err(e) = display.stop().await {
                warn!("Failed to stop display server: {}", e);
            }
        }

        let crmonban = self.crmonban.read().await;
        crmonban
            .db
            .log_activity(ActivityAction::DaemonStop, None, "Daemon stopped")?;

        info!("Daemon stopped");
        Ok(())
    }

    /// Signal shutdown
    pub async fn shutdown(&self) {
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(()).await;
        }
    }

    /// Get status
    pub async fn status(&self) -> Result<DaemonStatus> {
        let crmonban = self.crmonban.read().await;
        let active_bans = crmonban.db.get_active_bans()?.len() as u64;
        let monitored_files: Vec<String> = crmonban
            .config
            .services
            .values()
            .filter(|s| s.enabled)
            .map(|s| s.log_path.clone())
            .collect();

        Ok(DaemonStatus {
            running: true,
            pid: Some(std::process::id()),
            uptime_secs: None, // Would need to track start time
            active_bans,
            events_processed: 0, // Would need counter
            monitored_files,
        })
    }
}

/// Handle IPC requests from display clients
async fn handle_ipc_requests(
    mut rx: mpsc::Receiver<IpcRequest>,
    crmonban: Arc<RwLock<Crmonban>>,
    events_processed: Arc<RwLock<u64>>,
) {
    use std::time::Instant;

    let start_time = Instant::now();

    while let Some(request) = rx.recv().await {
        let response = match request.message {
            IpcMessage::GetBans(req) => handle_get_bans(&crmonban, req).await,
            IpcMessage::GetStats => handle_get_stats(&crmonban).await,
            IpcMessage::GetIntel(req) => handle_get_intel(&crmonban, req).await,
            IpcMessage::GetEvents(req) => handle_get_events(&crmonban, req).await,
            IpcMessage::GetStatus => {
                handle_get_status(&crmonban, &events_processed, start_time).await
            }
            IpcMessage::GetConfig => handle_get_config(&crmonban).await,
            IpcMessage::Action(req) => handle_action(&crmonban, req, request.peer_uid).await,
            _ => IpcMessage::Error(ErrorResponse {
                request_id: None,
                code: "INVALID_REQUEST".to_string(),
                message: "Unknown request type".to_string(),
            }),
        };

        // Send response back to client (ignore errors if client disconnected)
        let _ = request.response_tx.send(response);
    }
}

async fn handle_get_bans(crmonban: &Arc<RwLock<Crmonban>>, req: GetBansRequest) -> IpcMessage {
    let crmonban = crmonban.read().await;

    match crmonban.list_bans() {
        Ok(bans) => {
            let mut ban_infos: Vec<BanInfo> = bans
                .iter()
                .filter(|b| {
                    // Apply IP filter if specified
                    if let Some(ref filter) = req.ip_filter {
                        b.ip.to_string().contains(filter)
                    } else {
                        true
                    }
                })
                .map(|b| {
                    // Get cached intel for country/ASN
                    let (country, asn) = crmonban
                        .get_cached_intel(&b.ip.to_string())
                        .ok()
                        .flatten()
                        .map(|intel| {
                            (
                                intel.country.clone(),
                                intel.asn.map(|a| a.to_string()),
                            )
                        })
                        .unwrap_or((None, None));

                    BanInfo {
                        ip: b.ip,
                        reason: b.reason.clone(),
                        source: b.source.to_string(),
                        created_at: b.created_at.timestamp_millis(),
                        expires_at: b.expires_at.map(|e| e.timestamp_millis()),
                        ban_count: b.ban_count,
                        country,
                        asn,
                    }
                })
                .collect();

            let total = ban_infos.len() as u64;

            // Apply limit
            if let Some(limit) = req.limit {
                ban_infos.truncate(limit as usize);
            }

            IpcMessage::BansResponse(BansResponse {
                request_id: req.request_id,
                bans: ban_infos,
                total,
            })
        }
        Err(e) => IpcMessage::Error(ErrorResponse {
            request_id: Some(req.request_id),
            code: "DATABASE_ERROR".to_string(),
            message: format!("Failed to get bans: {}", e),
        }),
    }
}

async fn handle_get_stats(crmonban: &Arc<RwLock<Crmonban>>) -> IpcMessage {
    let crmonban = crmonban.read().await;

    match crmonban.get_stats() {
        Ok(stats) => IpcMessage::StatsResponse(StatsResponse {
            request_id: None,
            total_bans: stats.total_bans,
            active_bans: stats.active_bans,
            total_events: stats.total_events,
            events_today: stats.events_today,
            events_this_hour: stats.events_this_hour,
            events_by_service: stats.events_by_service,
            top_countries: stats.top_countries,
            top_asns: stats.top_asns,
        }),
        Err(e) => IpcMessage::Error(ErrorResponse {
            request_id: None,
            code: "DATABASE_ERROR".to_string(),
            message: format!("Failed to get stats: {}", e),
        }),
    }
}

async fn handle_get_intel(crmonban: &Arc<RwLock<Crmonban>>, req: GetIntelRequest) -> IpcMessage {
    let crmonban = crmonban.read().await;

    // Try cached intel first
    let intel_result = if req.refresh {
        // Force refresh - gather new intel
        crmonban.gather_and_save_intel(&req.ip).await
    } else {
        // Try cache first
        match crmonban.get_cached_intel(&req.ip) {
            Ok(Some(cached)) => Ok(cached),
            Ok(None) => {
                // No cache, gather fresh
                crmonban.gather_and_save_intel(&req.ip).await
            }
            Err(e) => Err(e),
        }
    };

    match intel_result {
        Ok(intel) => {
            // Build GeoInfo if any geo fields are present
            let geo = if intel.country.is_some()
                || intel.city.is_some()
                || intel.latitude.is_some()
            {
                Some(GeoInfo {
                    country: intel.country.clone(),
                    country_code: intel.country_code.clone(),
                    region: intel.region.clone(),
                    city: intel.city.clone(),
                    latitude: intel.latitude,
                    longitude: intel.longitude,
                    timezone: intel.timezone.clone(),
                })
            } else {
                None
            };

            // Build WhoisInfo if any whois fields are present
            let whois = if intel.asn.is_some() || intel.as_org.is_some() || intel.isp.is_some() {
                Some(WhoisInfo {
                    asn: intel.asn.map(|a| a.to_string()),
                    org: intel.as_org.clone(),
                    isp: intel.isp.clone(),
                    cidr: None, // Not in AttackerIntel
                    abuse_email: intel.whois_abuse_contact.clone(),
                })
            } else {
                None
            };

            IpcMessage::IntelResponse(IntelResponse {
                request_id: req.request_id,
                ip: req.ip,
                geo,
                whois,
                rdns: intel.reverse_dns.clone(),
                threat_score: intel.threat_score.map(|s| s as u8),
                abuse_reports: None, // Not in AttackerIntel
                open_ports: intel.open_ports.clone().unwrap_or_default(),
                tags: intel.shodan_tags.clone().unwrap_or_default(),
                last_updated: intel.gathered_at.map(|t| t.timestamp_millis()),
            })
        }
        Err(e) => IpcMessage::Error(ErrorResponse {
            request_id: Some(req.request_id),
            code: "INTEL_ERROR".to_string(),
            message: format!("Failed to get intel: {}", e),
        }),
    }
}

async fn handle_get_events(crmonban: &Arc<RwLock<Crmonban>>, req: GetEventsRequest) -> IpcMessage {
    let crmonban = crmonban.read().await;

    // Get recent activity (events are stored as activity logs)
    match crmonban.get_activity(req.limit + req.offset) {
        Ok(activities) => {
            let events: Vec<EventInfo> = activities
                .into_iter()
                .skip(req.offset as usize)
                .take(req.limit as usize)
                .filter_map(|a| {
                    // Filter by service if specified
                    if let Some(ref service) = req.service {
                        if !a.details.contains(service) {
                            return None;
                        }
                    }
                    // Filter by IP if specified
                    if let Some(ref ip_filter) = req.ip {
                        if let Some(ref ip) = a.ip {
                            if !ip.to_string().contains(ip_filter) {
                                return None;
                            }
                        } else {
                            return None;
                        }
                    }
                    // Filter by since timestamp
                    if let Some(since) = req.since {
                        if a.timestamp.timestamp_millis() < since {
                            return None;
                        }
                    }

                    Some(EventInfo {
                        id: a.id.map(|i| i.to_string()).unwrap_or_else(|| "0".to_string()),
                        timestamp: a.timestamp.timestamp_millis(),
                        ip: a.ip.unwrap_or_else(|| "0.0.0.0".parse().unwrap()),
                        service: "system".to_string(),
                        event_type: a.action.to_string(),
                        details: Some(a.details),
                        banned: matches!(a.action, ActivityAction::Ban),
                    })
                })
                .collect();

            let total = events.len() as u64;
            let has_more = (req.offset + req.limit) < total as u32;

            IpcMessage::EventsResponse(EventsResponse {
                request_id: req.request_id,
                events,
                total,
                has_more,
            })
        }
        Err(e) => IpcMessage::Error(ErrorResponse {
            request_id: Some(req.request_id),
            code: "DATABASE_ERROR".to_string(),
            message: format!("Failed to get events: {}", e),
        }),
    }
}

async fn handle_get_status(
    crmonban: &Arc<RwLock<Crmonban>>,
    events_processed: &Arc<RwLock<u64>>,
    start_time: std::time::Instant,
) -> IpcMessage {
    let crmonban = crmonban.read().await;
    let events = *events_processed.read().await;

    let active_bans = crmonban.list_bans().map(|b| b.len() as u64).unwrap_or(0);

    let monitored_services: Vec<String> = crmonban
        .config
        .services
        .iter()
        .filter(|(_, s)| s.enabled)
        .map(|(name, _)| name.clone())
        .collect();

    // Get system resource usage
    let memory_bytes = {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
                .map(|pages| pages * 4096) // Page size is typically 4KB
                .unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    };

    IpcMessage::StatusResponse(StatusResponse {
        request_id: None,
        running: true,
        pid: std::process::id(),
        uptime_secs: start_time.elapsed().as_secs(),
        active_bans,
        events_processed: events,
        monitored_services,
        ipc_clients: 0, // Would need access to IpcServer to get this
        memory_bytes,
        cpu_usage: 0.0, // Would need to track CPU usage
    })
}

async fn handle_get_config(crmonban: &Arc<RwLock<Crmonban>>) -> IpcMessage {
    let crmonban = crmonban.read().await;
    let config = crmonban.config();

    let services: Vec<ServiceSummary> = config
        .services
        .iter()
        .map(|(name, s)| ServiceSummary {
            name: name.clone(),
            enabled: s.enabled,
            log_path: s.log_path.clone(),
            max_failures: s.max_failures,
            find_time: s.find_time,
            ban_time: s.ban_time,
        })
        .collect();

    IpcMessage::ConfigResponse(ConfigResponse {
        request_id: None,
        services,
        port_scan_enabled: config.port_scan.enabled,
        dpi_enabled: config.dpi.enabled,
        dbus_enabled: config.dbus.enabled,
        default_ban_duration: config.general.default_ban_duration,
        auto_intel: config.general.auto_intel,
    })
}

/// Authorize a mutating IPC action.
///
/// Mutating actions (Ban/Unban/Whitelist/UnWhitelist/RefreshIntel) are
/// privileged: on the local Unix socket they require the caller to be root or
/// the daemon's own effective UID (SO_PEERCRED); TCP callers (`peer_uid = None`)
/// are already authenticated by mTLS because the TCP listener refuses to start
/// without `require_client_cert`. This stops any local group member (the socket
/// is group-readable, 0o660) from banning infrastructure or whitelisting
/// themselves. (Security audit A4.)
fn action_authorized(peer_uid: Option<u32>) -> bool {
    match peer_uid {
        // TCP client — authenticated via mTLS client certificate.
        None => true,
        // Local peer: allow root or a process running as the daemon's own UID.
        Some(uid) => {
            let self_uid = unsafe { libc::geteuid() };
            uid == 0 || uid == self_uid
        }
    }
}

async fn handle_action(
    crmonban: &Arc<RwLock<Crmonban>>,
    req: ipc::ActionRequest,
    peer_uid: Option<u32>,
) -> IpcMessage {
    if !action_authorized(peer_uid) {
        warn!(
            "Rejected unauthorized IPC action from uid {:?} (mutating actions require root or the daemon UID)",
            peer_uid
        );
        return IpcMessage::ActionResponse(ActionResponse {
            request_id: req.request_id,
            success: false,
            message: "Not authorized: mutating actions require root or mTLS".to_string(),
        });
    }

    let result = match req.action {
        ActionType::Ban {
            ip,
            reason,
            duration_secs,
        } => {
            let guard = crmonban.read().await;
            guard.ban(ip, reason, BanSource::Manual, duration_secs).map(|_| ())
        }
        ActionType::Unban { ip } => {
            let guard = crmonban.read().await;
            guard.unban(&ip).map(|_| ())
        }
        ActionType::Whitelist { ip, comment } => {
            let guard = crmonban.read().await;
            guard.whitelist_add(ip, comment)
        }
        ActionType::UnWhitelist { ip } => {
            let guard = crmonban.read().await;
            guard.whitelist_remove(&ip).map(|_| ())
        }
        ActionType::RefreshIntel { ip } => {
            let guard = crmonban.read().await;
            guard.gather_and_save_intel(&ip).await.map(|_| ())
        }
    };

    match result {
        Ok(()) => IpcMessage::ActionResponse(ActionResponse {
            request_id: req.request_id,
            success: true,
            message: "Action completed successfully".to_string(),
        }),
        Err(e) => IpcMessage::ActionResponse(ActionResponse {
            request_id: req.request_id,
            success: false,
            message: format!("Action failed: {}", e),
        }),
    }
}

/// Start the packet engine for live packet capture and NIDS processing
#[cfg(feature = "packet-engine")]
async fn start_packet_engine(
    config: config::PacketEngineConfig,
    event_tx: mpsc::Sender<MonitorEvent>,
    _crmonban: Arc<RwLock<Crmonban>>,
    engine_shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    use crate::core::{DetectionAction, DetectionEvent};
    use crate::models::{AttackEvent, AttackEventType};
    use engine::capture::{CaptureConfig, CaptureMethod};
    use engine::{PacketEngine, PacketEngineConfig as EngineConfig, PipelineConfig, WorkerConfig};

    info!("Starting packet engine on interface: {:?}", config.interface);

    // Rules freshness check (carried over from the previous engine).
    if let Some(ref rules_dir) = config.rules_dir {
        check_rules_freshness(rules_dir);
    }

    let capture_method = match config.capture_method.as_str() {
        "af_packet" | "afpacket" => CaptureMethod::AfPacket,
        "nfqueue" => CaptureMethod::Nfqueue,
        "pcap" => CaptureMethod::Pcap,
        _ => CaptureMethod::AfPacket,
    };
    // Good-flow bypass (queue-until-decided) only applies inline: it stops queueing
    // a proven-good flow. In passive modes (af_packet/pcap) there is no queue and
    // no kernel bypass, so enabling it would only make the monitor skip a "good"
    // flow's later packets — blinding it. Force full inspection off-queue.
    let is_nfqueue = matches!(capture_method, CaptureMethod::Nfqueue);

    // Inline Layer-2 detection: only af_packet captures see full Ethernet frames,
    // so ARP/DHCP/RA can ride the engine's own capture seam there. In nfqueue/IP
    // mode the frame is gone before userspace, so L2 stays the standalone
    // sidecar's job. Gate on the config toggle (default on).
    let l2_inline_cfg = if matches!(capture_method, CaptureMethod::AfPacket) && config.l2_detection {
        info!("Inline L2 detection (ARP/DHCP/RA) active on the af_packet engine capture");
        Some(crate::layer234::L2InspectConfig::default())
    } else {
        None
    };

    // Map the daemon's packet-engine config onto the engine's config.
    let engine_config = EngineConfig {
        enabled: true,
        capture: CaptureConfig {
            method: capture_method,
            nfqueue_num: config.nfqueue_num,
            // Fanout (plan 2.3): in nfqueue mode, packet_engine.workers is the
            // number of queues/shards (0 = one per CPU), resolved by the same
            // helper that sizes the nft `queue ... fanout` rule so the engine
            // binds exactly the queues the kernel feeds.
            queues: if is_nfqueue { config.nfqueue_fanout() } else { 1 },
            interface: config.interface.clone(),
            pcap_file: None,
            snaplen: config.snaplen,
            timeout_ms: config.timeout_ms,
            buffer_size: 65536,
            promiscuous: config.promiscuous,
            l2_detection: l2_inline_cfg,
        },
        pipeline: PipelineConfig {
            enable_flows: true,
            enable_layer234: true,
            // Protocol analysis runs the HTTP/DNS/TLS analyzers and the web-attack
            // heuristic (SQLi/XSS/traversal/Log4Shell, DNS tunneling). It was
            // off-by-default, so none of that ran inline — enable it so the
            // protocol layer actually detects.
            enable_protocols: true,
            enable_signatures: config.signatures_enabled,
            enable_ml: config.ml_detection,
            enable_correlation: false,
            // Queue-until-decided: mark proven-good flows so the kernel bypasses
            // them in-kernel and keep inspecting undecided ones (paired with the
            // nft ct-mark queue rule). Gated to nfqueue inline mode (see
            // is_nfqueue above) so af_packet/observe stays full-inspection.
            // Gated on the explicit opt-in flag (default false). The in-kernel
            // good-flow bypass is direction-blind and lets a keep-alive/HTTP-2/
            // persistent-TLS connection carry an exploit uninspected once marked
            // good, so the default inline deployment now keeps inspecting every
            // packet. (Security audit B1.)
            bypass_good_flows: config.bypass_good_flows && config.queue_until_decided && is_nfqueue,
            // Per-packet, per-stage instrumentation toggle. Off by default (one
            // line per stage per packet is far too chatty for production); set
            // CRMONBAN_TRACE_PACKETS=1 to emit the `[trace] pkt N STAGE [gates]:
            // +Nev verdict=X` lines to stderr for live pipeline debugging.
            trace_packets: std::env::var("CRMONBAN_TRACE_PACKETS").is_ok(),
            // How often the engine emits its PERF keep-up line (default 60s).
            perf_interval_secs: config.perf_interval_secs,
            ..Default::default()
        },
        worker: WorkerConfig {
            // Wire the configured worker count through. 0 = auto-detect
            // (num_cpus); any positive value pins the pool size. Previously this
            // field was dropped on the floor (always auto), so config.workers was
            // a no-op — honour it now.
            num_workers: config.workers,
            rules_dir: config.rules_dir.clone().map(std::path::PathBuf::from),
            ssl_log: config.ssl_log.clone().map(std::path::PathBuf::from),
            ..Default::default()
        },
        action: Default::default(),
    };

    // The engine emits DetectionEvents; bridge them to the daemon's existing
    // MonitorEvent consumer so the packet engine shares the SAME ban+audit path as
    // the log monitors: record the event, and on a blocking detection call
    // crmonban.ban -> firewall @blocked + DB audit + whitelist check.
    let (det_tx, mut det_rx) = mpsc::channel::<DetectionEvent>(1024);
    let bridge_tx = event_tx.clone();
    tokio::spawn(async move {
        // Default ban length for packet-engine detections (seconds).
        const PACKET_ENGINE_BAN_SECS: i64 = 3600;
        // Suppress duplicate bans for the same source within this window (bounds
        // re-bans from a non-cacheable flood, e.g. ICMP).
        const BAN_DEDUPE_SECS: u64 = 60;
        let mut recently_banned: std::collections::HashMap<std::net::IpAddr, std::time::Instant> =
            std::collections::HashMap::new();
        // The daemon's Attack arm records to the DB without logging, which made
        // engine detections invisible in the journal; log them here instead,
        // deduped per (source, type) so a scan is one line, not one per window.
        let mut recently_logged: std::collections::HashMap<
            (std::net::IpAddr, String),
            std::time::Instant,
        > = std::collections::HashMap::new();
        const LOG_DEDUPE_SECS: u64 = 60;
        while let Some(ev) = det_rx.recv().await {
            debug!(
                "bridge: received {:?} from {} (action {:?})",
                ev.event_type, ev.src_ip, ev.action
            );
            let log_key = (ev.src_ip, format!("{:?}", ev.event_type));
            let now = std::time::Instant::now();
            let logged_recently = recently_logged
                .get(&log_key)
                .map(|t| now.duration_since(*t) < std::time::Duration::from_secs(LOG_DEDUPE_SECS))
                .unwrap_or(false);
            if !logged_recently {
                if recently_logged.len() > 100_000 {
                    recently_logged.clear();
                }
                recently_logged.insert(log_key, now);
                info!(
                    "packet-engine: {:?} ({:?}) from {} — {}",
                    ev.event_type, ev.severity, ev.src_ip, ev.message
                );
            }

            // Audit: record every detection as an attack event.
            let attack = AttackEvent {
                id: None,
                ip: ev.src_ip,
                timestamp: Utc::now(),
                service: "packet-engine".to_string(),
                event_type: AttackEventType::Other(format!("{:?}", ev.event_type)),
                details: Some(ev.message.clone()),
                log_line: ev.message.clone(),
            };
            if bridge_tx.send(MonitorEvent::Attack(attack)).await.is_err() {
                break;
            }

            // Resolution: a blocking verdict (the pipeline rewrites event.action
            // to Ban only when it actually enforces a block) escalates to banning
            // the source so its future traffic is dropped in-kernel (@blocked) and
            // never re-queued.
            //
            // Ban means ban, and nothing else does (audit 4.1): the pipeline's
            // align step grants Ban only to ban-eligible evidence — a two-way
            // confirmed flow, or a behavioral multi-packet detection. An event
            // that arrives here as Drop (a blocked one-way content match, a
            // contained panic) was enforced by the inline verdict already;
            // banning on it would let a blind spoofer ban any address with one
            // crafted packet.
            if matches!(ev.action, DetectionAction::Ban) {
                let now = std::time::Instant::now();
                let recent = recently_banned
                    .get(&ev.src_ip)
                    .map(|t| now.duration_since(*t) < std::time::Duration::from_secs(BAN_DEDUPE_SECS))
                    .unwrap_or(false);
                if !recent {
                    if recently_banned.len() > 100_000 {
                        recently_banned.clear();
                    }
                    recently_banned.insert(ev.src_ip, now);
                    let ban = MonitorEvent::Ban {
                        ip: ev.src_ip,
                        service: "packet-engine".to_string(),
                        reason: ev.message.clone(),
                        duration_secs: PACKET_ENGINE_BAN_SECS,
                    };
                    if bridge_tx.send(ban).await.is_err() {
                        break;
                    }
                }
            }
        }
        debug!("Packet-engine event bridge exiting");
    });

    // Build, wire, and run the engine. PacketEngine carries the 8-stage pipeline,
    // inline NFQUEUE verdict feedback, and the per-flow verdict cache.
    let mut engine = PacketEngine::new(engine_config);
    engine.set_event_channel(det_tx);
    engine.start().await?;

    info!("Packet engine started (PacketEngine): inline verdicts + flow cache + ban resolution active");

    // Run until the daemon signals shutdown, then stop the engine GRACEFULLY:
    // stop() flips state to Stopping, joins the capture thread (draining in-flight
    // verdicts within its 5s deadline) and unbinds the NFQUEUE — rather than being
    // aborted mid-flight, which would leak the capture thread and the queue bind.
    let _ = engine_shutdown_rx.await;
    info!("Packet engine: shutdown signal received, stopping...");
    if let Err(e) = engine.stop().await {
        warn!("Error stopping packet engine: {}", e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crmonban_creation() {
        let config = Config::default();
        // Note: This would fail without proper permissions, but tests the structure
        assert_eq!(config.nftables.table_name, "crmonban");
    }
}

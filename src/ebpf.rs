//! eBPF integration for fast-path blocking
//!
//! Provides line-rate IP blocking by updating eBPF maps directly,
//! bypassing the nftables slow path for sub-microsecond blocking.
//!
//! Integration methods:
//! 1. D-Bus: Call external eBPF manager via D-Bus (requires `crrouter` feature)
//! 2. BPF maps: Direct map manipulation (requires CAP_BPF)
//! 3. Disabled: Track locally only, no kernel integration

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// eBPF integration method
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum EbpfMethod {
    /// Call external eBPF manager via D-Bus (requires `crrouter` feature)
    #[cfg(feature = "crrouter")]
    Dbus,

    /// Direct BPF map file manipulation
    MapFile {
        /// Path to the pinned IPv4 BPF map (4 byte key)
        path: PathBuf,
        /// Path to the pinned IPv6 BPF map (16 byte key). A BPF hash map has
        /// one key size, so v6 bans need their own map.
        #[serde(default = "default_path6")]
        path6: PathBuf,
    },

    /// Disabled (default)
    #[default]
    Disabled,
}

/// eBPF configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EbpfConfig {
    /// Enable eBPF integration
    #[serde(default)]
    pub enabled: bool,

    /// Integration method
    #[serde(default)]
    pub method: EbpfMethod,

    /// Sync interval in seconds (how often to sync with nftables)
    #[serde(default = "default_sync_interval")]
    pub sync_interval_secs: u64,

    /// Maximum entries in eBPF blacklist
    #[serde(default = "default_max_entries")]
    pub max_entries: u32,
}

fn default_path6() -> PathBuf {
    PathBuf::from("/sys/fs/bpf/crmonban_blacklist6")
}

fn default_sync_interval() -> u64 {
    60
}

fn default_max_entries() -> u32 {
    10000
}

/// Map key for bpftool: the address in network byte order, as hex bytes.
/// Pass it after the `hex` keyword. Without it bpftool reads each byte as a C
/// number, so "0a" or "c0" fail to parse and the ban never reaches the map.
fn map_key_hex(ip: IpAddr) -> Vec<String> {
    let bytes: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// A ban-path operation forwarded to the async eBPF writer task.
///
/// `Crmonban::ban`/`unban`/`flush_all` are synchronous and called from every
/// ban producer; the map writes go through bpftool (a subprocess) and must not
/// block them. The ban path therefore just sends one of these over an
/// unbounded channel and the writer task (`EbpfManager::spawn_writer`) applies
/// it. nftables remains the source of truth — a lost map write is repaired by
/// the periodic reconcile (`sync_with_bans`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfOp {
    /// Add this address to the XDP blacklist map.
    Ban(IpAddr),
    /// Remove this address from the XDP blacklist map.
    Unban(IpAddr),
}

/// Apply one map operation synchronously (blocking bpftool), for short-lived
/// CLI contexts that have no writer task: `crmonban unban`/`flush` must take
/// the address out of the XDP map NOW, not whenever the daemon's next
/// reconcile runs — found in the lab, where a CLI flush restored nftables
/// instantly while XDP kept dropping the source for up to sync_interval_secs.
/// The daemon never calls this (its ban path goes through the writer task).
pub fn apply_sync(config: &EbpfConfig, op: EbpfOp) -> anyhow::Result<()> {
    let EbpfMethod::MapFile { path, path6 } = &config.method else {
        return Ok(()); // dbus/disabled: nothing to mirror synchronously
    };
    let (verb, ip, value): (&str, IpAddr, bool) = match op {
        EbpfOp::Ban(ip) => ("update", ip, true),
        EbpfOp::Unban(ip) => ("delete", ip, false),
    };
    let map = if ip.is_ipv4() { path } else { path6 };
    let mut cmd = std::process::Command::new("bpftool");
    cmd.args(["map", verb, "pinned", map.to_str().unwrap_or(""), "key", "hex"])
        .args(map_key_hex(ip));
    if value {
        cmd.args(["value", "hex", "01"]);
    }
    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // A delete for a key that is not there is success for our purposes.
        if !(verb == "delete"
            && (stderr.contains("No such") || stderr.contains("not found")))
        {
            anyhow::bail!("bpftool failed: {}", stderr);
        }
    }
    Ok(())
}

/// eBPF blacklist manager
pub struct EbpfManager {
    config: EbpfConfig,
    /// Cached blacklist entries (for sync tracking)
    blacklist: Arc<RwLock<HashSet<IpAddr>>>,
    /// Last successful reconcile; None = never synced, so the first
    /// `sync_with_bans` call (startup) always runs.
    last_sync: Arc<RwLock<Option<std::time::Instant>>>,
}

impl EbpfManager {
    /// Create a new eBPF manager
    pub fn new(config: EbpfConfig) -> Self {
        Self {
            config,
            blacklist: Arc::new(RwLock::new(HashSet::new())),
            last_sync: Arc::new(RwLock::new(None)),
        }
    }

    /// Spawn the async writer task that applies ban-path operations to the
    /// maps, and return the sender the (synchronous) ban path pushes into.
    /// Must be called on a tokio runtime. The task ends when every sender is
    /// dropped.
    pub fn spawn_writer(manager: Arc<EbpfManager>) -> tokio::sync::mpsc::UnboundedSender<EbpfOp> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<EbpfOp>();
        tokio::spawn(async move {
            while let Some(op) = rx.recv().await {
                let res = match op {
                    EbpfOp::Ban(ip) => manager.add_to_blacklist(ip).await,
                    EbpfOp::Unban(ip) => manager.remove_from_blacklist(&ip).await,
                };
                if let Err(e) = res {
                    // Best-effort fast path: nftables already enforces the ban;
                    // the periodic reconcile repairs the map.
                    warn!("eBPF map write ({:?}) failed: {}", op, e);
                }
            }
            debug!("eBPF writer task exiting (ban path dropped)");
        });
        tx
    }

    /// Check if eBPF integration is enabled
    pub fn is_enabled(&self) -> bool {
        self.config.enabled && !matches!(self.config.method, EbpfMethod::Disabled)
    }

    /// Add an IP to the eBPF blacklist
    pub async fn add_to_blacklist(&self, ip: IpAddr) -> anyhow::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }

        match &self.config.method {
            #[cfg(feature = "crrouter")]
            EbpfMethod::Dbus => self.dbus_add(ip).await?,
            EbpfMethod::MapFile { path, path6 } => {
                self.map_add(if ip.is_ipv4() { path } else { path6 }, ip).await?
            }
            EbpfMethod::Disabled => {}
        }

        // Update local cache
        self.blacklist.write().await.insert(ip);
        debug!("Added {} to eBPF blacklist", ip);

        Ok(())
    }

    /// Remove an IP from the eBPF blacklist
    pub async fn remove_from_blacklist(&self, ip: &IpAddr) -> anyhow::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }

        match &self.config.method {
            #[cfg(feature = "crrouter")]
            EbpfMethod::Dbus => self.dbus_remove(*ip).await?,
            EbpfMethod::MapFile { path, path6 } => {
                self.map_remove(if ip.is_ipv4() { path } else { path6 }, *ip).await?
            }
            EbpfMethod::Disabled => {}
        }

        // Update local cache
        self.blacklist.write().await.remove(ip);
        debug!("Removed {} from eBPF blacklist", ip);

        Ok(())
    }

    /// Sync the blacklist with nftables bans
    pub async fn sync_with_bans(&self, banned_ips: &[IpAddr]) -> anyhow::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }

        let now = std::time::Instant::now();

        // Check sync interval. None = never synced: the startup reconcile runs
        // unconditionally, so the maps repopulate after a daemon restart.
        {
            let last = self.last_sync.read().await;
            if let Some(last) = *last {
                if now.duration_since(last).as_secs() < self.config.sync_interval_secs {
                    return Ok(());
                }
            }
        }

        info!("Syncing eBPF blacklist with {} bans", banned_ips.len());

        let current: HashSet<IpAddr> = self.blacklist.read().await.clone();
        let target: HashSet<IpAddr> = banned_ips.iter().cloned().collect();

        // Write EVERY active ban, not just the ones missing from the local
        // cache: a map update is an idempotent upsert, and the cache cannot see
        // a map that was wiped underneath us (loader restart re-pins empty
        // maps). Re-adding everything makes each reconcile a full repair.
        for ip in &target {
            if let Err(e) = self.add_to_blacklist(*ip).await {
                warn!("Failed to add {} to eBPF blacklist: {}", ip, e);
            }
        }

        // Remove expired bans
        for ip in current.difference(&target) {
            if let Err(e) = self.remove_from_blacklist(ip).await {
                warn!("Failed to remove {} from eBPF blacklist: {}", ip, e);
            }
        }

        // Update sync time
        *self.last_sync.write().await = Some(now);

        info!(
            "eBPF blacklist synced: {} entries",
            self.blacklist.read().await.len()
        );

        Ok(())
    }

    /// Clear the entire blacklist
    pub async fn clear(&self) -> anyhow::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }

        let ips: Vec<IpAddr> = self.blacklist.read().await.iter().cloned().collect();

        for ip in ips {
            if let Err(e) = self.remove_from_blacklist(&ip).await {
                warn!("Failed to remove {} during clear: {}", ip, e);
            }
        }

        info!("eBPF blacklist cleared");
        Ok(())
    }

    /// Get current blacklist entries
    pub async fn get_blacklist(&self) -> Vec<IpAddr> {
        self.blacklist.read().await.iter().cloned().collect()
    }

    /// Get blacklist count
    pub async fn count(&self) -> usize {
        self.blacklist.read().await.len()
    }

    // D-Bus methods (requires crrouter feature)

    #[cfg(feature = "crrouter")]
    async fn dbus_add(&self, ip: IpAddr) -> anyhow::Result<()> {
        use tokio::process::Command;

        let output = Command::new("busctl")
            .args([
                "--system",
                "call",
                "org.crrouter.Daemon",
                "/org/crrouter/Daemon",
                "org.crrouter.Ebpf",
                "AddToBlacklist",
                "s",
                &ip.to_string(),
            ])
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Don't fail if crrouter_web isn't running
            if stderr.contains("not found") || stderr.contains("No such") {
                debug!("crrouter_web eBPF service not available");
                return Ok(());
            }
            anyhow::bail!("D-Bus call failed: {}", stderr);
        }

        Ok(())
    }

    #[cfg(feature = "crrouter")]
    async fn dbus_remove(&self, ip: IpAddr) -> anyhow::Result<()> {
        use tokio::process::Command;

        let output = Command::new("busctl")
            .args([
                "--system",
                "call",
                "org.crrouter.Daemon",
                "/org/crrouter/Daemon",
                "org.crrouter.Ebpf",
                "RemoveFromBlacklist",
                "s",
                &ip.to_string(),
            ])
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("not found") || stderr.contains("No such") {
                debug!("crrouter_web eBPF service not available");
                return Ok(());
            }
            anyhow::bail!("D-Bus call failed: {}", stderr);
        }

        Ok(())
    }

    // BPF map file methods

    async fn map_add(&self, path: &PathBuf, ip: IpAddr) -> anyhow::Result<()> {
        // This requires bpftool or direct map manipulation
        // For now, use bpftool if available
        use tokio::process::Command;

        let key = map_key_hex(ip);

        let output = Command::new("bpftool")
            .args([
                "map",
                "update",
                "pinned",
                path.to_str().unwrap_or(""),
                "key",
                "hex",
            ])
            .args(&key)
            .args([
                "value",
                "hex",
                "01", // 1 = blocked
            ])
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("bpftool failed: {}", stderr);
        }

        Ok(())
    }

    async fn map_remove(&self, path: &PathBuf, ip: IpAddr) -> anyhow::Result<()> {
        use tokio::process::Command;

        let key = map_key_hex(ip);

        let output = Command::new("bpftool")
            .args([
                "map",
                "delete",
                "pinned",
                path.to_str().unwrap_or(""),
                "key",
                "hex",
            ])
            .args(&key)
            .output()
            .await?;

        if !output.status.success() {
            // Key might not exist, that's okay
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.contains("No such") && !stderr.contains("not found") {
                anyhow::bail!("bpftool failed: {}", stderr);
            }
        }

        Ok(())
    }
}

/// Statistics for eBPF blacklist
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EbpfStats {
    pub enabled: bool,
    pub method: String,
    pub blacklist_count: usize,
    pub last_sync_secs_ago: u64,
}

impl EbpfManager {
    /// Get statistics
    pub async fn stats(&self) -> EbpfStats {
        let method = match &self.config.method {
            #[cfg(feature = "crrouter")]
            EbpfMethod::Dbus => "dbus".to_string(),
            EbpfMethod::MapFile { path, path6 } => {
                format!("map:{},{}", path.display(), path6.display())
            }
            EbpfMethod::Disabled => "disabled".to_string(),
        };

        let last_sync_secs_ago = self
            .last_sync
            .read()
            .await
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);

        EbpfStats {
            enabled: self.is_enabled(),
            method,
            blacklist_count: self.blacklist.read().await.len(),
            last_sync_secs_ago,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_disabled_manager() {
        let config = EbpfConfig {
            enabled: false,
            ..Default::default()
        };

        let manager = EbpfManager::new(config);
        assert!(!manager.is_enabled());

        // Should not error when disabled
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(manager.add_to_blacklist(ip).await.is_ok());
    }

    #[tokio::test]
    async fn test_local_cache() {
        let config = EbpfConfig {
            enabled: true,
            method: EbpfMethod::Disabled, // Use disabled to skip actual calls
            ..Default::default()
        };

        let manager = EbpfManager::new(config);

        let ip: IpAddr = "10.0.0.1".parse().unwrap();

        // Local cache should still work
        manager.blacklist.write().await.insert(ip);
        assert_eq!(manager.count().await, 1);

        let list = manager.get_blacklist().await;
        assert!(list.contains(&ip));
    }

    #[test]
    fn map_key_is_one_hex_byte_per_argument() {
        let v4: IpAddr = "10.66.192.2".parse().unwrap();
        assert_eq!(map_key_hex(v4), vec!["0a", "42", "c0", "02"]);
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let k = map_key_hex(v6);
        assert_eq!(k.len(), 16);
        assert_eq!(&k[..4], &["20", "01", "0d", "b8"]);
        assert_eq!(k[15], "01");
    }

    #[test]
    fn mapfile_config_without_path6_gets_the_default() {
        let m: EbpfMethod =
            toml::from_str("[mapfile]\npath = \"/sys/fs/bpf/crmonban_blacklist\"\n").unwrap();
        match m {
            EbpfMethod::MapFile { path, path6 } => {
                assert_eq!(path, PathBuf::from("/sys/fs/bpf/crmonban_blacklist"));
                assert_eq!(path6, PathBuf::from("/sys/fs/bpf/crmonban_blacklist6"));
            }
            _ => panic!("expected MapFile"),
        }
    }
}

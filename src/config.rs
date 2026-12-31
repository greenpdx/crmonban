use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::ebpf::EbpfConfig;
use crate::shared_whitelist::SharedWhitelistConfig;
use crate::siem::SiemConfig;
use crate::zones::ZoneConfig;

/// Main configuration structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,

    /// Deployment mode and network topology
    #[serde(default)]
    pub deployment: DeploymentConfig,

    /// Log forwarding to remote syslog/SIEM
    #[serde(default)]
    pub log_forward: LogForwardConfig,

    #[serde(default)]
    pub nftables: NftablesConfig,

    #[serde(default)]
    pub intel: IntelConfig,

    #[serde(default)]
    pub dbus: DbusConfig,

    #[serde(default)]
    pub display: DisplayConfig,

    #[serde(default)]
    pub siem: SiemConfig,

    #[serde(default)]
    pub zones: ZoneConfig,

    #[serde(default)]
    pub whitelist: SharedWhitelistConfig,

    #[serde(default)]
    pub ebpf: EbpfConfig,

    #[serde(default)]
    pub port_scan: PortScanConfig,

    #[serde(default)]
    pub dpi: DpiConfig,

    #[serde(default)]
    pub ebpf_events: EbpfEventsConfig,

    #[serde(default)]
    pub repeat_offender: RepeatOffenderConfig,

    #[serde(default)]
    pub tls_proxy: TlsProxyConfig,

    #[serde(default)]
    pub port_rules: PortRulesConfig,

    #[serde(default)]
    pub ebpf_malware: EbpfMalwareConfig,

    #[serde(default)]
    pub dns_monitor: DnsMonitorConfig,

    #[serde(default)]
    pub port_hopping: PortHoppingConfig,

    /// Packet engine for live packet capture and NIDS processing
    #[serde(default)]
    pub packet_engine: PacketEngineConfig,

    /// Cloudflare-edge enforcement: mirror active bans to a CF account IP list so
    /// CF-proxied attacks (whose real IP only shows at the edge) are blocked too.
    #[serde(default)]
    pub cloudflare: CloudflareConfig,

    #[serde(default)]
    pub services: HashMap<String, ServiceConfig>,
}

/// Cloudflare-edge enforcement plane (M1: reconcile active bans -> a CF IP list).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareConfig {
    /// Master switch. Off = crmonban never touches your Cloudflare account.
    #[serde(default)]
    pub enabled: bool,

    /// Path to a file containing the scoped API token (preferred; store mode 600).
    #[serde(default)]
    pub api_token_file: String,

    /// Inline API token (used only if api_token_file is empty). Avoid in shared configs.
    #[serde(default)]
    pub api_token: String,

    /// Cloudflare account ID that owns the IP list.
    #[serde(default)]
    pub account_id: String,

    /// Enforcement mode: "list" (account IP List + WAF rule — needs Account Filter
    /// Lists perm) or "access_rules" (per-zone IP Access Rules — needs zone Firewall
    /// Services perm). Access-rules is simpler and needs no WAF rule.
    #[serde(default = "default_cf_mode")]
    pub mode: String,

    /// access_rules mode only: zone IDs to apply blocks to. Empty = every zone the
    /// token can manage.
    #[serde(default)]
    pub zones: Vec<String>,

    /// Existing list ID. If empty, the list is created/looked-up by name on first run
    /// (the resolved ID is logged so you can pin it here).
    #[serde(default)]
    pub list_id: String,

    /// Name used to create/find the IP list.
    #[serde(default = "default_cf_list_name")]
    pub list_name: String,

    /// How often the reconciler makes the CF list equal the active-ban set (seconds).
    #[serde(default = "default_cf_reconcile_secs")]
    pub reconcile_interval_secs: u64,
}

fn default_cf_list_name() -> String {
    "crmonban_blocklist".to_string()
}

fn default_cf_mode() -> String {
    "list".to_string()
}

fn default_cf_reconcile_secs() -> u64 {
    60
}

impl Default for CloudflareConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_token_file: String::new(),
            api_token: String::new(),
            account_id: String::new(),
            mode: default_cf_mode(),
            zones: Vec::new(),
            list_id: String::new(),
            list_name: default_cf_list_name(),
            reconcile_interval_secs: default_cf_reconcile_secs(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        let mut services = HashMap::new();

        // Default SSH monitoring
        services.insert(
            "ssh".to_string(),
            ServiceConfig {
                enabled: true,
                log_path: "/var/log/auth.log".to_string(),
                patterns: vec![
                    PatternConfig {
                        name: "failed_password".to_string(),
                        regex: r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)".to_string(),
                        event_type: "failed_auth".to_string(),
                    },
                    PatternConfig {
                        name: "invalid_user".to_string(),
                        regex: r"Invalid user .* from (?P<ip>\d+\.\d+\.\d+\.\d+)".to_string(),
                        event_type: "invalid_user".to_string(),
                    },
                    PatternConfig {
                        name: "connection_closed".to_string(),
                        regex: r"Connection closed by (?P<ip>\d+\.\d+\.\d+\.\d+) port \d+ \[preauth\]"
                            .to_string(),
                        event_type: "failed_auth".to_string(),
                    },
                    // Dropbear SSH (common on embedded switches/routers) logs auth
                    // failures with different wording than OpenSSH and as IP:port.
                    // The greedy ".* from" anchors to the LAST (genuine) IP so a
                    // crafted username — which Dropbear echoes unescaped — can't
                    // forge the source address (cf. the pam_unix anti-injection
                    // pattern below).
                    PatternConfig {
                        name: "dropbear_bad_password".to_string(),
                        regex: r"Bad (?:PAM )?password attempt .* from (?P<ip>\d+\.\d+\.\d+\.\d+)"
                            .to_string(),
                        event_type: "failed_auth".to_string(),
                    },
                    PatternConfig {
                        name: "dropbear_nonexistent_user".to_string(),
                        regex: r"Login attempt for nonexistent user from (?P<ip>\d+\.\d+\.\d+\.\d+)"
                            .to_string(),
                        event_type: "invalid_user".to_string(),
                    },
                    PatternConfig {
                        name: "dropbear_exit_before_auth".to_string(),
                        regex: r"[Ee]xit before auth from <(?P<ip>\d+\.\d+\.\d+\.\d+)".to_string(),
                        event_type: "failed_auth".to_string(),
                    },
                ],
                max_failures: 5,
                find_time: 600,
                ban_time: 3600,
            },
        );

        // Default nginx monitoring
        services.insert(
            "nginx".to_string(),
            ServiceConfig {
                enabled: false,
                log_path: "/var/log/nginx/error.log".to_string(),
                patterns: vec![PatternConfig {
                    name: "limit_req".to_string(),
                    regex: r"limiting requests, excess: .* by zone .*, client: (?P<ip>\d+\.\d+\.\d+\.\d+)"
                        .to_string(),
                    event_type: "rate_limit".to_string(),
                }],
                max_failures: 10,
                find_time: 60,
                ban_time: 600,
            },
        );

        Self {
            general: GeneralConfig::default(),
            deployment: DeploymentConfig::default(),
            log_forward: LogForwardConfig::default(),
            nftables: NftablesConfig::default(),
            intel: IntelConfig::default(),
            dbus: DbusConfig::default(),
            display: DisplayConfig::default(),
            siem: SiemConfig::default(),
            zones: ZoneConfig::default(),
            whitelist: SharedWhitelistConfig::default(),
            ebpf: EbpfConfig::default(),
            port_scan: PortScanConfig::default(),
            dpi: DpiConfig::default(),
            ebpf_events: EbpfEventsConfig::default(),
            repeat_offender: RepeatOffenderConfig::default(),
            tls_proxy: TlsProxyConfig::default(),
            port_rules: PortRulesConfig::default(),
            ebpf_malware: EbpfMalwareConfig::default(),
            dns_monitor: DnsMonitorConfig::default(),
            port_hopping: PortHoppingConfig::default(),
            packet_engine: PacketEngineConfig::default(),
            cloudflare: CloudflareConfig::default(),
            services,
        }
    }
}

impl Config {
    /// Load configuration from file
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read config file: {}", path.as_ref().display()))?;

        let config: Config = toml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.as_ref().display()))?;

        Ok(config)
    }

    /// Load config from default locations or create default
    pub fn load_or_default() -> Result<Self> {
        let paths = [
            PathBuf::from("/etc/crmonban/config.toml"),
            dirs_next::config_dir()
                .map(|p| p.join("crmonban/config.toml"))
                .unwrap_or_default(),
            PathBuf::from("config.toml"),
        ];

        for path in &paths {
            if path.exists() {
                return Self::load(path);
            }
        }

        Ok(Self::default())
    }

    /// Save configuration to file.
    ///
    /// The serialized config can contain inline secrets (Cloudflare token,
    /// Shodan/AbuseIPDB/LLM keys), so it is written atomically via a temp file
    /// created with mode 0o600 and renamed into place — never world-readable,
    /// and no partially-written file is ever observable. (Security audit A10.)
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        use std::io::Write;
        let path = path.as_ref();
        let content = toml::to_string_pretty(self)?;

        let tmp = path.with_extension("toml.tmp");
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&tmp)
                .with_context(|| format!("Failed to create temp config {}", tmp.display()))?;
            f.write_all(content.as_bytes())?;
            f.flush()?;
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("Failed to persist config to {}", path.display()))?;
        Ok(())
    }

    /// Get the database path
    pub fn db_path(&self) -> PathBuf {
        PathBuf::from(&self.general.db_path)
    }

    /// Get the PID file path
    pub fn pid_path(&self) -> PathBuf {
        PathBuf::from(&self.general.pid_file)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    /// Path to SQLite database
    #[serde(default = "default_db_path")]
    pub db_path: String,

    /// Path to PID file
    #[serde(default = "default_pid_file")]
    pub pid_file: String,

    /// Log level (trace, debug, info, warn, error)
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Whether to gather intel automatically on ban
    #[serde(default = "default_true")]
    pub auto_intel: bool,

    /// Default ban duration in seconds (0 = permanent)
    #[serde(default = "default_ban_duration")]
    pub default_ban_duration: i64,

    /// Enforcement switch. true (default) = normal IPS (bans/drops are applied).
    /// false = OBSERVE-ONLY: every ban decision is logged and audited as a
    /// WOULD_BAN with full context, but the source is NOT banned and traffic is
    /// NOT dropped. For evaluating detection quality + false-positive rate against
    /// real traffic without affecting any user.
    #[serde(default = "default_true")]
    pub enforce: bool,

    /// Optional path to a structured JSON event log (one JSON object per line:
    /// detections and would-bans, with timing/context). None = disabled.
    #[serde(default)]
    pub events_log: Option<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            db_path: default_db_path(),
            pid_file: default_pid_file(),
            log_level: default_log_level(),
            auto_intel: true,
            default_ban_duration: default_ban_duration(),
            enforce: true,
            events_log: None,
        }
    }
}

/// Deployment mode for crmonban
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentMode {
    /// Protect this host only (INPUT chain) - full protection features
    #[default]
    Host,
    /// Network gateway/firewall between internal and external networks (FORWARD chain)
    /// Use `protect_self` in DeploymentConfig to also protect the gateway host
    Gateway,
    /// Lightweight host monitoring (INPUT + OUTPUT chains)
    /// Focused on application-level detection and unauthorized outbound traffic
    HostLite,
}

impl std::fmt::Display for DeploymentMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeploymentMode::Host => write!(f, "host"),
            DeploymentMode::Gateway => write!(f, "gateway"),
            DeploymentMode::HostLite => write!(f, "hostlite"),
        }
    }
}

/// Action for unauthorized outbound traffic (HostLite mode)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OutputAction {
    /// Log unauthorized outbound connections only
    #[default]
    Log,
    /// Block unauthorized outbound connections (not in allowlist)
    Block,
}

/// Deployment configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentConfig {
    /// Deployment mode: "host", "gateway", or "hostlite"
    #[serde(default)]
    pub mode: DeploymentMode,

    /// For gateway mode: also protect the gateway host itself (adds INPUT chain rules)
    #[serde(default = "default_true")]
    pub protect_self: bool,

    /// Drop banned IPs (@blocked) on the FORWARD hook too, not just INPUT. Required
    /// when local services run in containers behind Docker DNAT: web traffic is
    /// DNAT'd to the container on the FORWARD path, so an INPUT-only @blocked drop is
    /// bypassed and bans never take effect. Cheap and safe when there is no
    /// forwarding (the rule simply never matches). Default on.
    #[serde(default = "default_true")]
    pub forward_block: bool,

    /// External/WAN interface(s) - traffic from these is untrusted
    #[serde(default)]
    pub external_interfaces: Vec<String>,

    /// Internal/LAN interface(s) - traffic to these is protected
    #[serde(default)]
    pub internal_interfaces: Vec<String>,

    /// Whether to track connection state for stateful filtering
    #[serde(default = "default_true")]
    pub stateful: bool,

    /// Whether to inspect outbound traffic for data exfiltration/C2
    #[serde(default)]
    pub inspect_outbound: bool,

    /// Rate limit for new connections per source IP (0 = disabled)
    #[serde(default)]
    pub conn_rate_limit: u32,

    /// NAT mode: none, snat, masquerade
    #[serde(default)]
    pub nat_mode: NatMode,

    /// Action for unauthorized outbound traffic (HostLite mode): "log" or "block"
    #[serde(default)]
    pub output_action: OutputAction,

    /// Allowed outbound destinations (IPs/CIDRs) when output_action is "block"
    #[serde(default)]
    pub outbound_allowlist: Vec<String>,

    /// Enable auto-detection of deployment mode based on traffic patterns
    #[serde(default)]
    pub auto_detect_mode: bool,

    /// Threshold of FORWARD packets to trigger Gateway mode auto-detection
    #[serde(default = "default_forward_threshold")]
    pub forward_detect_threshold: u64,

    /// Window in seconds for auto-detection sampling
    #[serde(default = "default_detect_window")]
    pub detect_window_secs: u64,
}

impl Default for DeploymentConfig {
    fn default() -> Self {
        Self {
            mode: DeploymentMode::Host,
            protect_self: true,
            forward_block: true,
            external_interfaces: Vec::new(),
            internal_interfaces: Vec::new(),
            stateful: true,
            inspect_outbound: false,
            conn_rate_limit: 0,
            nat_mode: NatMode::None,
            output_action: OutputAction::Log,
            outbound_allowlist: Vec::new(),
            auto_detect_mode: false,
            forward_detect_threshold: default_forward_threshold(),
            detect_window_secs: default_detect_window(),
        }
    }
}

fn default_forward_threshold() -> u64 {
    100 // FORWARD packets to trigger gateway mode
}

fn default_detect_window() -> u64 {
    60 // seconds for auto-detection sampling
}

impl DeploymentConfig {
    /// Whether this config protects the local host (INPUT chain)
    pub fn has_input_protection(&self) -> bool {
        match self.mode {
            DeploymentMode::Host => true,
            DeploymentMode::HostLite => true,
            DeploymentMode::Gateway => self.protect_self,
        }
    }

    /// Whether this config inspects forwarded traffic (FORWARD chain)
    pub fn has_forward_protection(&self) -> bool {
        matches!(self.mode, DeploymentMode::Gateway)
    }

    /// Whether this config monitors outbound traffic (OUTPUT chain)
    pub fn has_output_protection(&self) -> bool {
        matches!(self.mode, DeploymentMode::HostLite) || self.inspect_outbound
    }
}

/// Feature defaults for each deployment mode
#[derive(Debug, Clone, Copy)]
pub struct ModeFeatures {
    /// Enable port scan detection
    pub port_scan_detection: bool,
    /// Enable deep packet inspection
    pub dpi: bool,
    /// Enable full packet engine
    pub packet_engine: bool,
    /// Enable log file monitoring
    pub log_monitoring: bool,
    /// Enable outbound traffic monitoring
    pub output_monitoring: bool,
    /// Enable ML-based detection
    pub ml_detection: bool,
}

impl DeploymentMode {
    /// Get default feature configuration for this deployment mode
    pub fn default_features(&self) -> ModeFeatures {
        match self {
            DeploymentMode::Host => ModeFeatures {
                port_scan_detection: true,
                dpi: true,
                packet_engine: true,
                log_monitoring: true,
                output_monitoring: false,
                ml_detection: true,
            },
            DeploymentMode::Gateway => ModeFeatures {
                port_scan_detection: true,
                dpi: true,
                packet_engine: true,
                log_monitoring: false, // Gateway typically doesn't monitor local service logs
                output_monitoring: false,
                ml_detection: true,
            },
            DeploymentMode::HostLite => ModeFeatures {
                port_scan_detection: false, // Lite mode focuses on app-level
                dpi: false,                 // Lightweight - no DPI
                packet_engine: false,       // Lightweight - no packet engine
                log_monitoring: true,       // Primary detection method
                output_monitoring: true,    // Key feature for unauthorized traffic
                ml_detection: false,        // Lightweight - no ML
            },
        }
    }
}

/// NAT mode for filter/edge deployments
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NatMode {
    #[default]
    None,
    /// Source NAT with specific IP
    Snat,
    /// Masquerade (dynamic SNAT)
    Masquerade,
}

/// Log forwarding configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogForwardConfig {
    /// Enable log forwarding
    #[serde(default)]
    pub enabled: bool,

    /// Syslog server address (host:port)
    #[serde(default)]
    pub syslog_server: Option<String>,

    /// Syslog protocol: udp, tcp, or tls
    #[serde(default = "default_syslog_protocol")]
    pub syslog_protocol: String,

    /// Syslog facility (0-23, default 1 = user)
    #[serde(default = "default_syslog_facility")]
    pub syslog_facility: u8,

    /// Forward security events
    #[serde(default = "default_true")]
    pub forward_events: bool,

    /// Forward ban/unban actions
    #[serde(default = "default_true")]
    pub forward_bans: bool,

    /// Forward statistics periodically
    #[serde(default)]
    pub forward_stats: bool,

    /// Stats forwarding interval in seconds
    #[serde(default = "default_stats_interval")]
    pub stats_interval: u64,

    /// JSON format for structured logging
    #[serde(default = "default_true")]
    pub json_format: bool,
}

impl Default for LogForwardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            syslog_server: None,
            syslog_protocol: default_syslog_protocol(),
            syslog_facility: default_syslog_facility(),
            forward_events: true,
            forward_bans: true,
            forward_stats: false,
            stats_interval: default_stats_interval(),
            json_format: true,
        }
    }
}

fn default_syslog_protocol() -> String {
    "udp".to_string()
}

fn default_syslog_facility() -> u8 {
    1 // user
}

fn default_stats_interval() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftablesConfig {
    /// Table name to use
    #[serde(default = "default_table_name")]
    pub table_name: String,

    /// Chain name for input filtering
    #[serde(default = "default_chain_name")]
    pub chain_name: String,

    /// Set name for blocked IPv4 addresses
    #[serde(default = "default_set_v4")]
    pub set_v4: String,

    /// Set name for blocked IPv6 addresses
    #[serde(default = "default_set_v6")]
    pub set_v6: String,

    /// Priority for the chain (lower = earlier)
    #[serde(default = "default_priority")]
    pub priority: i32,
}

impl Default for NftablesConfig {
    fn default() -> Self {
        Self {
            table_name: default_table_name(),
            chain_name: default_chain_name(),
            set_v4: default_set_v4(),
            set_v6: default_set_v6(),
            priority: default_priority(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelConfig {
    /// Enable GeoIP lookups
    #[serde(default = "default_true")]
    pub geoip_enabled: bool,

    /// Enable reverse DNS lookups
    #[serde(default = "default_true")]
    pub rdns_enabled: bool,

    /// Enable WHOIS lookups
    #[serde(default = "default_true")]
    pub whois_enabled: bool,

    /// Shodan API key (optional)
    #[serde(default)]
    pub shodan_api_key: Option<String>,

    /// AbuseIPDB API key (optional)
    #[serde(default)]
    pub abuseipdb_api_key: Option<String>,

    /// Request timeout in seconds
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            geoip_enabled: true,
            rdns_enabled: true,
            whois_enabled: true,
            shodan_api_key: None,
            abuseipdb_api_key: None,
            timeout_secs: default_timeout(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbusConfig {
    /// Enable D-Bus interface
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Use system bus (true) or session bus (false)
    #[serde(default = "default_true")]
    pub system_bus: bool,
}

impl Default for DbusConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            system_bus: true,
        }
    }
}

/// Display server (dashboard) configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayConfig {
    /// Enable the display server subprocess
    #[serde(default)]
    pub enabled: bool,

    /// HTTP port for the display server
    #[serde(default = "default_display_port")]
    pub port: u16,

    /// Path to display server binary (default: auto-detect)
    #[serde(default)]
    pub binary_path: Option<String>,

    /// Unix socket path for IPC (default: /run/crmonban/events.sock)
    #[serde(default)]
    pub socket_path: Option<String>,

    /// Auto-restart display server on crash
    #[serde(default = "default_true")]
    pub auto_restart: bool,

    /// Enable TCP listener for remote connections
    #[serde(default)]
    pub tcp_enabled: bool,

    /// TCP bind address for remote IPC (e.g., "0.0.0.0:3002")
    #[serde(default = "default_tcp_bind")]
    pub tcp_bind: String,

    /// TLS certificate path (server cert for remote connections)
    #[serde(default)]
    pub tls_cert: Option<String>,

    /// TLS private key path
    #[serde(default)]
    pub tls_key: Option<String>,

    /// CA certificate path for client verification (mTLS)
    #[serde(default)]
    pub tls_ca: Option<String>,

    /// Require client certificate for remote connections (mTLS)
    #[serde(default = "default_true")]
    pub require_client_cert: bool,

    // --- Dashboard HTTP server (the `port` above) security. All OFF by default,
    // --- so a fresh install serves the dashboard as plain HTTP on loopback;
    // --- turn these on deliberately once a certificate / token is in place.
    /// Bind address for the dashboard HTTP server. Loopback by default; set to
    /// a LAN/WAN address only behind a firewall or reverse proxy, or with
    /// `https_enabled` + `auth_enabled` turned on.
    #[serde(default = "default_display_bind")]
    pub bind: String,

    /// Serve the dashboard over HTTPS instead of plain HTTP. Requires
    /// `https_cert` and `https_key`.
    #[serde(default)]
    pub https_enabled: bool,

    /// PEM server-certificate (chain) path for the HTTPS dashboard.
    #[serde(default)]
    pub https_cert: Option<String>,

    /// PEM private-key path for the HTTPS dashboard.
    #[serde(default)]
    pub https_key: Option<String>,

    /// Require an auth token on every dashboard request. The token is accepted
    /// as an HTTP `Bearer` credential or as the password of an HTTP Basic
    /// prompt (so an unmodified browser can authenticate too).
    #[serde(default)]
    pub auth_enabled: bool,

    /// Shared secret checked when `auth_enabled` is true.
    #[serde(default)]
    pub auth_token: Option<String>,

    /// Remote crmonban hosts to aggregate data from
    #[serde(default)]
    pub remote_hosts: Vec<RemoteHostConfig>,
}

/// Configuration for a remote crmonban host
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteHostConfig {
    /// Display name for this host
    pub name: String,

    /// Address of the remote crmonban (host:port)
    pub address: String,

    /// Client certificate for mTLS connection to this host
    #[serde(default)]
    pub client_cert: Option<String>,

    /// Client private key for mTLS connection
    #[serde(default)]
    pub client_key: Option<String>,

    /// CA certificate to verify remote server
    #[serde(default)]
    pub ca_cert: Option<String>,

    /// Whether this host is enabled
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_display_port() -> u16 {
    3001
}

fn default_tcp_bind() -> String {
    "127.0.0.1:3002".to_string()
}

fn default_display_bind() -> String {
    "127.0.0.1".to_string()
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_display_port(),
            binary_path: None,
            socket_path: None,
            auto_restart: true,
            tcp_enabled: false,
            tcp_bind: default_tcp_bind(),
            tls_cert: None,
            tls_key: None,
            tls_ca: None,
            require_client_cert: true,
            bind: default_display_bind(),
            https_enabled: false,
            https_cert: None,
            https_key: None,
            auth_enabled: false,
            auth_token: None,
            remote_hosts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    /// Whether this service is enabled
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Path to the log file to monitor
    pub log_path: String,

    /// Patterns to match in the log file
    pub patterns: Vec<PatternConfig>,

    /// Number of failures before ban
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,

    /// Time window to count failures (seconds)
    #[serde(default = "default_find_time")]
    pub find_time: u64,

    /// Ban duration for this service (seconds)
    #[serde(default = "default_service_ban_time")]
    pub ban_time: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternConfig {
    /// Name for this pattern
    pub name: String,

    /// Regex pattern (must have `ip` named capture group)
    pub regex: String,

    /// Event type for matches
    pub event_type: String,
}

// Default value functions
fn default_db_path() -> String {
    "/var/lib/crmonban/crmonban.db".to_string()
}

fn default_pid_file() -> String {
    "/var/run/crmonban.pid".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_ban_duration() -> i64 {
    3600 // 1 hour
}

fn default_table_name() -> String {
    "crmonban".to_string()
}

fn default_chain_name() -> String {
    "input".to_string()
}

fn default_set_v4() -> String {
    "blocked_v4".to_string()
}

fn default_set_v6() -> String {
    "blocked_v6".to_string()
}

fn default_priority() -> i32 {
    -100 // Before most other rules
}

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    10
}

fn default_max_failures() -> u32 {
    5
}

fn default_find_time() -> u64 {
    600 // 10 minutes
}

fn default_service_ban_time() -> i64 {
    3600 // 1 hour
}

fn default_port_scan_threshold() -> u32 {
    10 // ports
}

fn default_port_scan_window() -> u64 {
    60 // seconds
}

fn default_port_scan_ban_time() -> i64 {
    3600 // 1 hour
}

/// Port scan detection configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanConfig {
    /// Enable port scan detection via nftables
    #[serde(default)]
    pub enabled: bool,

    /// Number of unique ports that triggers a port scan detection
    #[serde(default = "default_port_scan_threshold")]
    pub threshold: u32,

    /// Time window in seconds to count unique port hits
    #[serde(default = "default_port_scan_window")]
    pub window_secs: u64,

    /// Ban duration in seconds for port scanners
    #[serde(default = "default_port_scan_ban_time")]
    pub ban_time: i64,

    /// Ports to monitor (empty = all ports)
    #[serde(default)]
    pub monitored_ports: Vec<u16>,

    /// Ports to exclude from monitoring (e.g., common services you expect traffic on)
    #[serde(default = "default_excluded_ports")]
    pub excluded_ports: Vec<u16>,

    /// Detect TCP SYN scans (half-open connections)
    #[serde(default = "default_true")]
    pub detect_syn_scan: bool,

    /// Detect TCP NULL scans (no flags set)
    #[serde(default = "default_true")]
    pub detect_null_scan: bool,

    /// Detect TCP XMAS scans (FIN+PSH+URG flags)
    #[serde(default = "default_true")]
    pub detect_xmas_scan: bool,

    /// Detect TCP FIN scans (only FIN flag)
    #[serde(default = "default_true")]
    pub detect_fin_scan: bool,

    /// Detect UDP scans
    #[serde(default = "default_true")]
    pub detect_udp_scan: bool,

    /// Log file path for nftables port scan logs (via nflog or /var/log/kern.log)
    #[serde(default = "default_port_scan_log")]
    pub log_path: String,

    /// Use nflog group for logging (more efficient than kernel log)
    #[serde(default)]
    pub nflog_group: Option<u32>,
}

fn default_excluded_ports() -> Vec<u16> {
    vec![22, 80, 443] // Common service ports
}

fn default_port_scan_log() -> String {
    "/var/log/kern.log".to_string()
}

impl Default for PortScanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: default_port_scan_threshold(),
            window_secs: default_port_scan_window(),
            ban_time: default_port_scan_ban_time(),
            monitored_ports: vec![],
            excluded_ports: default_excluded_ports(),
            detect_syn_scan: true,
            detect_null_scan: true,
            detect_xmas_scan: true,
            detect_fin_scan: true,
            detect_udp_scan: true,
            log_path: default_port_scan_log(),
            nflog_group: None,
        }
    }
}

/// Deep packet inspection configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiConfig {
    /// Enable deep packet inspection
    #[serde(default)]
    pub enabled: bool,

    /// NFQUEUE number for packet inspection
    #[serde(default = "default_dpi_queue")]
    pub queue_num: u16,

    /// Number of NFQUEUE queues to fan packets out over (plan 2.3). 1 = single
    /// queue (the historical behavior). N > 1 installs the queue rule as
    /// `queue flags bypass to queue_num-(queue_num+N-1)` and runs one DPI listener
    /// (or one engine capture+pipeline shard, in packet-engine nfqueue mode)
    /// per queue. Given a queue range the kernel picks the queue by a hash of
    /// the SORTED address pair + protocol, so both directions of a connection
    /// always land on the same shard — per-flow ordering and the two-way ban
    /// gate hold per shard. (The nft `fanout` FLAG is never set: that one is
    /// per-CPU and splits a connection's directions.) 0 = one queue per CPU.
    #[serde(default = "default_dpi_queue_count")]
    pub queue_count: u16,

    /// Number of initial packets to inspect per connection (legacy first-N mode;
    /// used only when queue_until_decided is false)
    #[serde(default = "default_dpi_packet_count")]
    pub packets_per_conn: u8,

    /// Inline DPI: queue a flow until the engine DECIDES it (good/bad) instead of
    /// a fixed first-N count. The kernel queues while the conntrack mark is unset;
    /// once the flow is marked good it bypasses in-kernel, and a bad flow keeps
    /// being dropped for its whole life (first-N would leak a bad flow's later
    /// packets once the count was exceeded). Set from packet_engine.
    #[serde(default = "default_true")]
    pub queue_until_decided: bool,

    /// L4 protocols sent to the DPI queue. Defaults to tcp+udp+icmp+icmpv6 so the
    /// engine sees UDP (incl. QUIC/HTTP-3 on 443/udp), ICMP (ping sweeps), and not
    /// just TCP — needed for non-TCP scan/DoS detection. Narrow it (e.g. ["tcp"])
    /// if non-TCP volume (DNS/QUIC replies) overloads the queue.
    #[serde(default = "default_queue_l4protos")]
    pub queue_l4protos: Vec<String>,

    /// Maximum payload bytes to inspect per packet
    #[serde(default = "default_dpi_max_payload")]
    pub max_payload_bytes: usize,

    /// Ports to inspect (empty = all non-excluded ports)
    #[serde(default)]
    pub inspected_ports: Vec<u16>,

    /// Ports to exclude from inspection
    #[serde(default = "default_dpi_excluded_ports")]
    pub excluded_ports: Vec<u16>,

    /// Ban duration for detected threats (seconds)
    #[serde(default = "default_dpi_ban_time")]
    pub ban_time: i64,

    /// Enable SQL injection detection
    #[serde(default = "default_true")]
    pub detect_sqli: bool,

    /// Enable XSS detection
    #[serde(default = "default_true")]
    pub detect_xss: bool,

    /// Enable command injection detection
    #[serde(default = "default_true")]
    pub detect_cmdi: bool,

    /// Enable path traversal detection
    #[serde(default = "default_true")]
    pub detect_path_traversal: bool,

    /// Enable shellcode/exploit detection
    #[serde(default = "default_true")]
    pub detect_shellcode: bool,

    /// Enable protocol anomaly detection
    #[serde(default = "default_true")]
    pub detect_protocol_anomaly: bool,

    /// Custom patterns to match (regex)
    #[serde(default)]
    pub custom_patterns: Vec<DpiPattern>,

    /// Action on match: "ban", "log", "drop"
    #[serde(default = "default_dpi_action")]
    pub action: String,

    /// Path to external rules file (optional)
    /// If not set, uses embedded default rules from data/dpi_rules.toml
    #[serde(default)]
    pub rules_file: Option<std::path::PathBuf>,
}

/// Custom DPI pattern
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiPattern {
    /// Pattern name
    pub name: String,
    /// Regex pattern to match in payload
    pub pattern: String,
    /// Severity: "low", "medium", "high", "critical"
    #[serde(default = "default_pattern_severity")]
    pub severity: String,
    /// Description of the threat
    #[serde(default)]
    pub description: String,
}

fn default_dpi_queue() -> u16 {
    100
}

fn default_dpi_queue_count() -> u16 {
    1
}

/// Resolve a configured fanout count to the number of queues actually used:
/// 0 means one per CPU; anything is clamped to [1, MAX_NFQUEUE_FANOUT], and to
/// what still fits in u16 queue numbers above `base`.
pub fn effective_fanout(requested: u16, base: u16) -> u16 {
    /// More shards than this stops buying throughput (each shard is a full
    /// capture + pipeline or DPI listener) and multiplies per-shard detector
    /// state; cap hard so a typo cannot ask for thousands of queues.
    const MAX_NFQUEUE_FANOUT: u16 = 16;
    let auto = std::thread::available_parallelism()
        .map(|p| p.get() as u16)
        .unwrap_or(1);
    let n = if requested == 0 { auto } else { requested };
    let room = u16::MAX - base; // highest count whose last queue id still fits
    n.clamp(1, MAX_NFQUEUE_FANOUT).min(room.max(1))
}

fn default_dpi_packet_count() -> u8 {
    8 // Minimum needed to capture full TLS handshake
}

fn default_dpi_max_payload() -> usize {
    4096
}

fn default_queue_l4protos() -> Vec<String> {
    vec![
        "tcp".to_string(),
        "udp".to_string(),
        "icmp".to_string(),
        "icmpv6".to_string(),
    ]
}

fn default_dpi_excluded_ports() -> Vec<u16> {
    vec![] // Empty by default - inspect all ports including TLS handshakes
}

fn default_dpi_ban_time() -> i64 {
    7200 // 2 hours
}

fn default_dpi_action() -> String {
    "ban".to_string()
}

fn default_pattern_severity() -> String {
    "medium".to_string()
}

impl Default for DpiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_num: default_dpi_queue(),
            queue_count: default_dpi_queue_count(),
            packets_per_conn: default_dpi_packet_count(),
            queue_until_decided: true,
            queue_l4protos: default_queue_l4protos(),
            max_payload_bytes: default_dpi_max_payload(),
            inspected_ports: vec![],
            excluded_ports: default_dpi_excluded_ports(),
            ban_time: default_dpi_ban_time(),
            detect_sqli: true,
            detect_xss: true,
            detect_cmdi: true,
            detect_path_traversal: true,
            detect_shellcode: true,
            detect_protocol_anomaly: true,
            custom_patterns: vec![],
            action: default_dpi_action(),
            rules_file: None,
        }
    }
}

/// eBPF loader event ingestion: run the crmonban-bpf loader as a child
/// Repeat-offender ban escalation (fail2ban-style incremental banning).
/// Each NEW ban episode of an IP whose previous episode started within
/// history_days multiplies the ban duration: base × multiplier^(prior
/// episodes), capped at max_ban_secs. A re-ban while a ban is still active
/// (a second detector reporting the same incident) never escalates. Ban rows
/// survive unban/expiry as the offense record; `crmonban flush` erases it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepeatOffenderConfig {
    /// Enable escalation
    #[serde(default)]
    pub enabled: bool,

    /// Duration multiplier per prior episode (8: 1h → 8h → 2.7d → 21d → cap)
    #[serde(default = "default_repeat_multiplier")]
    pub multiplier: u32,

    /// Longest escalated ban in seconds (default 30 days)
    #[serde(default = "default_repeat_max_ban_secs")]
    pub max_ban_secs: i64,

    /// A prior episode older than this many days no longer counts
    #[serde(default = "default_repeat_history_days")]
    pub history_days: u32,
}

fn default_repeat_multiplier() -> u32 {
    8
}

fn default_repeat_max_ban_secs() -> i64 {
    2_592_000 // 30 days
}

fn default_repeat_history_days() -> u32 {
    30
}

impl Default for RepeatOffenderConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            multiplier: default_repeat_multiplier(),
            max_ban_secs: default_repeat_max_ban_secs(),
            history_days: default_repeat_history_days(),
        }
    }
}

/// process and feed its JSON stdout events into the daemon's event pipeline
/// (database, D-Bus, SIEM, optional bans) instead of losing them on stdout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfEventsConfig {
    /// Run the eBPF loader and ingest its events
    #[serde(default)]
    pub enabled: bool,

    /// Path to the crmonban-bpf loader binary
    #[serde(default = "default_ebpf_loader_path")]
    pub loader_path: String,

    /// Arguments passed to the loader (e.g. ["--iface", "eth0", "--xdp-enforce"])
    #[serde(default)]
    pub loader_args: Vec<String>,

    /// Seconds to wait before restarting the loader after it exits
    #[serde(default = "default_ebpf_restart_secs")]
    pub restart_secs: u64,

    /// What a source-attributed detection does: "log" records it as an attack
    /// event, "ban" also bans the source
    #[serde(default = "default_ebpf_events_action")]
    pub action: String,

    /// Event kinds allowed to ban when action = "ban"
    #[serde(default = "default_ebpf_ban_events")]
    pub ban_events: Vec<String>,

    /// Ban duration in seconds
    #[serde(default = "default_ebpf_events_ban_time")]
    pub ban_time: i64,
}

fn default_ebpf_loader_path() -> String {
    "/usr/local/bin/crmonban-bpf".to_string()
}

fn default_ebpf_restart_secs() -> u64 {
    5
}

fn default_ebpf_events_action() -> String {
    "log".to_string()
}

fn default_ebpf_ban_events() -> Vec<String> {
    vec![
        "syn_flood".to_string(),
        "port_scan".to_string(),
        "host_sweep".to_string(),
    ]
}

fn default_ebpf_events_ban_time() -> i64 {
    3600
}

impl Default for EbpfEventsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            loader_path: default_ebpf_loader_path(),
            loader_args: vec![],
            restart_secs: default_ebpf_restart_secs(),
            action: default_ebpf_events_action(),
            ban_events: default_ebpf_ban_events(),
            ban_time: default_ebpf_events_ban_time(),
        }
    }
}

/// TLS interception proxy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsProxyConfig {
    /// Enable TLS interception proxy
    #[serde(default)]
    pub enabled: bool,

    /// Listen address for the proxy
    #[serde(default = "default_tls_proxy_listen")]
    pub listen_addr: String,

    /// Listen port for the proxy
    #[serde(default = "default_tls_proxy_port")]
    pub listen_port: u16,

    /// Path to CA certificate file (PEM format)
    /// If not specified, will auto-generate and store in data_dir
    #[serde(default)]
    pub ca_cert_path: Option<String>,

    /// Path to CA private key file (PEM format)
    #[serde(default)]
    pub ca_key_path: Option<String>,

    /// Directory to cache generated certificates
    #[serde(default = "default_tls_cert_cache")]
    pub cert_cache_dir: String,

    /// Ports to intercept (redirect to proxy)
    #[serde(default = "default_tls_intercept_ports")]
    pub intercept_ports: Vec<u16>,

    /// Domains to bypass (no interception, passthrough)
    #[serde(default)]
    pub bypass_domains: Vec<String>,

    /// Enable certificate validation for upstream connections
    #[serde(default = "default_true")]
    pub verify_upstream: bool,

    /// Log decrypted traffic to file (for debugging)
    #[serde(default)]
    pub log_decrypted: bool,

    /// Path for decrypted traffic log
    #[serde(default)]
    pub decrypted_log_path: Option<String>,

    /// Maximum concurrent connections
    #[serde(default = "default_tls_max_connections")]
    pub max_connections: usize,

    /// Connection timeout in seconds
    #[serde(default = "default_tls_timeout")]
    pub timeout_secs: u64,

    /// Enable inspection of decrypted content via DPI
    #[serde(default = "default_true")]
    pub inspect_decrypted: bool,

    /// CA certificate validity in days
    #[serde(default = "default_ca_validity_days")]
    pub ca_validity_days: u32,

    /// Generated certificate validity in days
    #[serde(default = "default_cert_validity_days")]
    pub cert_validity_days: u32,

    /// CA common name
    #[serde(default = "default_ca_cn")]
    pub ca_common_name: String,

    /// CA organization
    #[serde(default = "default_ca_org")]
    pub ca_organization: String,
}

fn default_tls_proxy_listen() -> String {
    "127.0.0.1".to_string()
}

fn default_tls_proxy_port() -> u16 {
    8443
}

fn default_tls_cert_cache() -> String {
    "/var/lib/crmonban/certs".to_string()
}

fn default_tls_intercept_ports() -> Vec<u16> {
    vec![443, 8443, 993, 995, 465, 587] // HTTPS, IMAPS, POP3S, SMTPS
}

fn default_tls_max_connections() -> usize {
    1000
}

fn default_tls_timeout() -> u64 {
    30
}

fn default_ca_validity_days() -> u32 {
    3650 // 10 years
}

fn default_cert_validity_days() -> u32 {
    365 // 1 year
}

fn default_ca_cn() -> String {
    "crmonban Inspection CA".to_string()
}

fn default_ca_org() -> String {
    "crmonban Security".to_string()
}

impl Default for TlsProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_tls_proxy_listen(),
            listen_port: default_tls_proxy_port(),
            ca_cert_path: None,
            ca_key_path: None,
            cert_cache_dir: default_tls_cert_cache(),
            intercept_ports: default_tls_intercept_ports(),
            bypass_domains: vec![],
            verify_upstream: true,
            log_decrypted: false,
            decrypted_log_path: None,
            max_connections: default_tls_max_connections(),
            timeout_secs: default_tls_timeout(),
            inspect_decrypted: true,
            ca_validity_days: default_ca_validity_days(),
            cert_validity_days: default_cert_validity_days(),
            ca_common_name: default_ca_cn(),
            ca_organization: default_ca_org(),
        }
    }
}

/// eBPF malware detection configuration
/// Detects malicious eBPF programs like Symbiote and BPFDoor
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfMalwareConfig {
    /// Enable eBPF malware detection
    #[serde(default)]
    pub enabled: bool,

    /// Monitor bpf() syscalls for unauthorized program loading
    #[serde(default = "default_true")]
    pub monitor_bpf_syscalls: bool,

    /// Monitor raw socket creation with SO_ATTACH_FILTER
    #[serde(default = "default_true")]
    pub monitor_socket_filters: bool,

    /// Alert on any eBPF program attachment
    #[serde(default = "default_true")]
    pub alert_on_attach: bool,

    /// Whitelist of processes allowed to load eBPF programs
    #[serde(default = "default_ebpf_whitelist")]
    pub whitelist_processes: Vec<String>,

    /// Known malicious port patterns (Symbiote-style port hopping)
    #[serde(default = "default_malicious_ports")]
    pub known_malicious_ports: Vec<u16>,

    /// Ban duration for detected eBPF malware C2 IPs
    #[serde(default = "default_ebpf_ban_time")]
    pub ban_time: i64,
}

fn default_ebpf_whitelist() -> Vec<String> {
    vec![
        "systemd".to_string(),
        "dockerd".to_string(),
        "containerd".to_string(),
        "cilium".to_string(),
        "bpftrace".to_string(),
        "tcpdump".to_string(),
        "wireshark".to_string(),
    ]
}

fn default_malicious_ports() -> Vec<u16> {
    // Known Symbiote port-hopping ports
    vec![54778, 58870, 59666, 54879, 57987, 64322, 45677, 63227]
}

fn default_ebpf_ban_time() -> i64 {
    86400 // 24 hours for malware C2
}

impl Default for EbpfMalwareConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            monitor_bpf_syscalls: true,
            monitor_socket_filters: true,
            alert_on_attach: true,
            whitelist_processes: default_ebpf_whitelist(),
            known_malicious_ports: default_malicious_ports(),
            ban_time: default_ebpf_ban_time(),
        }
    }
}

/// DNS covert channel detection configuration
/// Detects DNS-based C2 channels like BPFDoor
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsMonitorConfig {
    /// Enable DNS monitoring
    #[serde(default)]
    pub enabled: bool,

    /// Detect potential covert channels in DNS traffic
    #[serde(default = "default_true")]
    pub detect_covert_channels: bool,

    /// Maximum allowed DNS query name length (longer may indicate tunneling)
    #[serde(default = "default_max_query_length")]
    pub max_query_length: usize,

    /// Minimum entropy threshold for detecting encoded data in queries
    #[serde(default = "default_entropy_threshold")]
    pub entropy_threshold: f64,

    /// Maximum queries per minute from single IP before flagging
    #[serde(default = "default_max_dns_rate")]
    pub max_queries_per_minute: u32,

    /// Detect TXT record abuse (common for data exfiltration)
    #[serde(default = "default_true")]
    pub detect_txt_abuse: bool,

    /// Maximum TXT record response size (bytes)
    #[serde(default = "default_max_txt_size")]
    pub max_txt_response_size: usize,

    /// Ban duration for DNS tunneling attempts
    #[serde(default = "default_dns_ban_time")]
    pub ban_time: i64,

    /// NFQUEUE number for DNS inspection
    #[serde(default = "default_dns_queue")]
    pub queue_num: u16,
}

fn default_max_query_length() -> usize {
    63 // Standard max label length
}

fn default_entropy_threshold() -> f64 {
    4.0 // High entropy indicates encoded/encrypted data
}

fn default_max_dns_rate() -> u32 {
    100 // queries per minute
}

fn default_max_txt_size() -> usize {
    512 // bytes
}

fn default_dns_ban_time() -> i64 {
    3600 // 1 hour
}

fn default_dns_queue() -> u16 {
    101 // Different from DPI queue
}

impl Default for DnsMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            detect_covert_channels: true,
            max_query_length: default_max_query_length(),
            entropy_threshold: default_entropy_threshold(),
            max_queries_per_minute: default_max_dns_rate(),
            detect_txt_abuse: true,
            max_txt_response_size: default_max_txt_size(),
            ban_time: default_dns_ban_time(),
            queue_num: default_dns_queue(),
        }
    }
}

/// Port hopping detection configuration
/// Detects malware-style rapid port cycling (like Symbiote)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortHoppingConfig {
    /// Enable port hopping detection
    #[serde(default)]
    pub enabled: bool,

    /// Number of unique high ports that triggers detection
    #[serde(default = "default_hopping_threshold")]
    pub threshold: u32,

    /// Time window in seconds to count port accesses
    #[serde(default = "default_hopping_window")]
    pub window_secs: u64,

    /// Minimum port number to consider (ignore well-known ports)
    #[serde(default = "default_min_port")]
    pub min_port: u16,

    /// Ban duration for port hopping detection
    #[serde(default = "default_hopping_ban_time")]
    pub ban_time: i64,

    /// Protocols to monitor: tcp, udp, both
    #[serde(default = "default_hopping_protocols")]
    pub protocols: Vec<String>,
}

fn default_hopping_threshold() -> u32 {
    5 // 5 different high ports
}

fn default_hopping_window() -> u64 {
    30 // 30 seconds
}

fn default_min_port() -> u16 {
    1024 // Ignore well-known ports
}

fn default_hopping_ban_time() -> i64 {
    7200 // 2 hours
}

fn default_hopping_protocols() -> Vec<String> {
    vec!["tcp".to_string(), "udp".to_string()]
}

impl Default for PortHoppingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: default_hopping_threshold(),
            window_secs: default_hopping_window(),
            min_port: default_min_port(),
            ban_time: default_hopping_ban_time(),
            protocols: default_hopping_protocols(),
        }
    }
}

/// Port-based firewall rules configuration (like UFW)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortRulesConfig {
    /// Enable port-based filtering (default deny policy)
    #[serde(default)]
    pub enabled: bool,

    /// Default policy for incoming traffic: "drop", "reject", or "accept"
    #[serde(default = "default_port_policy")]
    pub default_input_policy: String,

    /// Default policy for outgoing traffic: "drop", "reject", or "accept"
    #[serde(default = "default_accept_policy")]
    pub default_output_policy: String,

    /// Default policy for forwarded traffic: "drop", "reject", or "accept"
    #[serde(default = "default_port_policy")]
    pub default_forward_policy: String,

    /// Allow established/related connections (stateful firewall)
    #[serde(default = "default_true")]
    pub allow_established: bool,

    /// Allow loopback traffic
    #[serde(default = "default_true")]
    pub allow_loopback: bool,

    /// Allow ICMP (ping)
    #[serde(default = "default_true")]
    pub allow_icmp: bool,

    /// Port rules
    #[serde(default)]
    pub rules: Vec<PortRule>,
}

/// A single port rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortRule {
    /// Rule number/priority (lower = evaluated first)
    #[serde(default)]
    pub priority: u32,

    /// Action: "allow", "deny", "reject", "log"
    pub action: PortAction,

    /// Direction: "in", "out", "both"
    #[serde(default = "default_direction")]
    pub direction: String,

    /// Protocol: "tcp", "udp", "any"
    #[serde(default = "default_protocol")]
    pub protocol: String,

    /// Port number or range (e.g., "22", "80", "1000-2000")
    pub port: String,

    /// Source IP/CIDR (optional, empty = any)
    #[serde(default)]
    pub from: Option<String>,

    /// Destination IP/CIDR (optional, empty = any)
    #[serde(default)]
    pub to: Option<String>,

    /// Comment/description
    #[serde(default)]
    pub comment: String,

    /// Whether this rule is enabled
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Port rule action
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortAction {
    Allow,
    Deny,
    Reject,
    Log,
}

impl std::fmt::Display for PortAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortAction::Allow => write!(f, "allow"),
            PortAction::Deny => write!(f, "deny"),
            PortAction::Reject => write!(f, "reject"),
            PortAction::Log => write!(f, "log"),
        }
    }
}

impl std::str::FromStr for PortAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "allow" => Ok(PortAction::Allow),
            "deny" | "drop" => Ok(PortAction::Deny),
            "reject" => Ok(PortAction::Reject),
            "log" => Ok(PortAction::Log),
            _ => Err(format!("Invalid action: {}", s)),
        }
    }
}

fn default_port_policy() -> String {
    "drop".to_string()
}

fn default_accept_policy() -> String {
    "accept".to_string()
}

fn default_direction() -> String {
    "in".to_string()
}

fn default_protocol() -> String {
    "tcp".to_string()
}

impl Default for PortRulesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_input_policy: default_port_policy(),
            default_output_policy: default_accept_policy(),
            default_forward_policy: default_port_policy(),
            allow_established: true,
            allow_loopback: true,
            allow_icmp: true,
            rules: vec![
                // Default allow SSH
                PortRule {
                    priority: 100,
                    action: PortAction::Allow,
                    direction: "in".to_string(),
                    protocol: "tcp".to_string(),
                    port: "22".to_string(),
                    from: None,
                    to: None,
                    comment: "Allow SSH".to_string(),
                    enabled: true,
                },
            ],
        }
    }
}

impl PortRule {
    /// Create a new allow rule
    pub fn allow(port: &str, protocol: &str) -> Self {
        Self {
            priority: 100,
            action: PortAction::Allow,
            direction: "in".to_string(),
            protocol: protocol.to_string(),
            port: port.to_string(),
            from: None,
            to: None,
            comment: String::new(),
            enabled: true,
        }
    }

    /// Create a new deny rule
    pub fn deny(port: &str, protocol: &str) -> Self {
        Self {
            priority: 100,
            action: PortAction::Deny,
            direction: "in".to_string(),
            protocol: protocol.to_string(),
            port: port.to_string(),
            from: None,
            to: None,
            comment: String::new(),
            enabled: true,
        }
    }

    /// Parse port string to get port number(s)
    pub fn parse_ports(&self) -> Result<Vec<u16>, String> {
        if self.port.contains('-') {
            // Port range
            let parts: Vec<&str> = self.port.split('-').collect();
            if parts.len() != 2 {
                return Err(format!("Invalid port range: {}", self.port));
            }
            let start: u16 = parts[0].parse().map_err(|_| format!("Invalid port: {}", parts[0]))?;
            let end: u16 = parts[1].parse().map_err(|_| format!("Invalid port: {}", parts[1]))?;
            Ok((start..=end).collect())
        } else if self.port.contains(',') {
            // Multiple ports
            self.port
                .split(',')
                .map(|p| p.trim().parse::<u16>().map_err(|_| format!("Invalid port: {}", p)))
                .collect()
        } else {
            // Single port
            let port: u16 = self.port.parse().map_err(|_| format!("Invalid port: {}", self.port))?;
            Ok(vec![port])
        }
    }
}

/// Packet engine configuration for live packet capture
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketEngineConfig {
    /// Enable packet engine
    pub enabled: bool,
    /// Capture method: "af_packet", "nfqueue", or "pcap"
    pub capture_method: String,
    /// Interface to capture on (for af_packet mode)
    pub interface: Option<String>,
    /// NFQUEUE number (for nfqueue mode)
    pub nfqueue_num: u16,
    /// Inline DPI: queue each flow until the engine decides it (good/bad) rather
    /// than inspecting only the first-N packets. Drives both the nft queue rule
    /// (queue while the conntrack mark is unset) and the engine's good-flow bypass.
    #[serde(default = "default_true")]
    pub queue_until_decided: bool,
    /// Opt-in in-kernel bypass of flows judged "good". When true, a flow that
    /// stays clean for `bypass_after_packets` is marked in conntrack so the
    /// kernel accepts the rest of it WITHOUT inspection. This is a throughput
    /// optimization with a real security cost: the clean-packet counter is
    /// direction-blind and per-flow, so a keep-alive / HTTP-2 / persistent-TLS
    /// connection can be marked "good" after a few benign packets and then carry
    /// an exploit on the SAME connection, uninspected. Left OFF by default so the
    /// default inline deployment inspects every packet; only enable for
    /// latency-critical, non-multiplexed workloads. (Security audit B1.)
    #[serde(default)]
    pub bypass_good_flows: bool,
    /// Enable promiscuous mode
    pub promiscuous: bool,
    /// Snapshot length (max bytes per packet)
    pub snaplen: u32,
    /// Read timeout in milliseconds
    pub timeout_ms: u32,
    /// Number of worker threads (0 = auto-detect)
    pub workers: usize,
    /// Enable signature matching
    pub signatures_enabled: bool,
    /// Path to rules directory
    pub rules_dir: Option<String>,
    /// Path to the SSL/TLS connection log (one JSON record per TLS ClientHello:
    /// src/dst IP, SNI, JA3, cipher/version — no decryption). None = disabled.
    #[serde(default)]
    pub ssl_log: Option<String>,
    /// Enable flow tracking
    pub flow_tracking: bool,
    /// Enable ML anomaly detection
    pub ml_detection: bool,
    /// Enable threat intel lookups
    pub threat_intel: bool,
    /// Ban duration for detected attacks (seconds)
    pub ban_duration: i64,
    /// Auto-ban on signature match
    pub auto_ban: bool,
    /// Optional second capture: run a passive af_packet engine on this interface
    /// for Layer-2 detection (ARP/DHCP/RA spoofing) that the inline nfqueue plane
    /// cannot see — NFQUEUE delivers IP-layer payloads with no Ethernet frame.
    /// The two captures share the event sink + ban store. None = single capture.
    #[serde(default)]
    pub l2_af_packet_interface: Option<String>,

    /// Inline Layer-2 detection: when the engine captures full Ethernet frames
    /// (capture_method = "af_packet"), tap ARP/DHCP/RA off the engine's own
    /// capture and emit findings through its event bridge — no separate socket.
    /// Honoured only in af_packet mode (NFQUEUE/IP captures never carry L2).
    /// Defaults to on; set false to disable the inline L2 plane.
    #[serde(default = "default_true")]
    pub l2_detection: bool,

    /// Seconds between engine PERF log lines (throughput / latency / drops /
    /// captured-vs-processed keep-up). Default 60; lower for live debugging.
    #[serde(default = "default_perf_interval_secs")]
    pub perf_interval_secs: u64,
}

fn default_perf_interval_secs() -> u64 {
    60
}

impl PacketEngineConfig {
    /// Number of NFQUEUE queues (= capture+pipeline shards) the engine runs in
    /// nfqueue mode: `workers` resolved by `effective_fanout` (0 = one per
    /// CPU, clamped). In passive modes (af_packet/pcap) the engine always runs
    /// one capture, whatever `workers` says — N passive captures on one
    /// interface would see every packet N times.
    pub fn nfqueue_fanout(&self) -> u16 {
        let requested = u16::try_from(self.workers).unwrap_or(u16::MAX);
        effective_fanout(requested, self.nfqueue_num)
    }
}

impl Default for PacketEngineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            capture_method: "af_packet".to_string(),
            interface: None,
            nfqueue_num: 100,
            queue_until_decided: true,
            bypass_good_flows: false,
            promiscuous: true,
            snaplen: 65535,
            timeout_ms: 100,
            workers: 0,
            signatures_enabled: true,
            rules_dir: Some("/var/lib/crmonban/data/rules".to_string()),
            ssl_log: None,
            flow_tracking: true,
            ml_detection: false,
            threat_intel: false,
            ban_duration: 3600,
            auto_ban: false,
            l2_af_packet_interface: None,
            l2_detection: true,
            perf_interval_secs: 60,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert!(config.services.contains_key("ssh"));
        assert_eq!(config.nftables.table_name, "crmonban");
        // Fanout default: one queue, exactly the historical behavior.
        assert_eq!(config.dpi.queue_count, 1);
    }

    /// 0 = one queue per CPU; everything is clamped to [1, 16] and to queue
    /// ids that still fit in u16 above the base queue number.
    #[test]
    fn effective_fanout_resolves_and_clamps() {
        assert_eq!(effective_fanout(1, 100), 1);
        assert_eq!(effective_fanout(4, 100), 4);
        assert_eq!(effective_fanout(999, 100), 16);
        let auto = effective_fanout(0, 100);
        assert!((1..=16).contains(&auto));
        // Near the top of the u16 queue-id space the count shrinks so
        // base + count - 1 cannot overflow.
        assert_eq!(effective_fanout(16, u16::MAX - 2), 2);
        assert_eq!(effective_fanout(5, u16::MAX), 1);
    }

    #[test]
    fn test_config_serialization() {
        let config = Config::default();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: Config = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.nftables.table_name, config.nftables.table_name);
    }
}

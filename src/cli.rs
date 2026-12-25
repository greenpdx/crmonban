use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use colored::Colorize;
use std::net::IpAddr;
use std::path::PathBuf;
use tabled::{Table, Tabled};

use crmonban::config::{Config, PortAction, PortRule};
#[cfg(feature = "dbus")]
use crmonban::dbus::DbusClient;
use crmonban::intel::format_intel;
use crmonban::models::BanSource;
use crmonban::{BanOutcome, Crmonban, Daemon};

#[derive(Parser)]
#[command(name = "crmonban")]
#[command(author, version, about = "nftables-based intrusion prevention system")]
#[command(propagate_version = true)]
pub struct Cli {
    /// Path to configuration file
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    /// Enable debug logging
    #[arg(short, long, global = true)]
    pub debug: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Start the monitoring daemon
    Start {
        /// Run in foreground (don't daemonize)
        #[arg(short, long)]
        foreground: bool,
    },

    /// Stop the monitoring daemon
    Stop,

    /// Show daemon status
    Status,

    /// Ban an IP address
    Ban {
        /// IP address to ban
        ip: IpAddr,

        /// Ban duration in seconds (0 = permanent)
        #[arg(short, long, default_value = "3600")]
        duration: i64,

        /// Reason for the ban
        #[arg(short, long, default_value = "Manual ban")]
        reason: String,
    },

    /// Unban an IP address
    Unban {
        /// IP address to unban
        ip: IpAddr,
    },

    /// Ingest a detection event from an external sensor (e.g. Caddy's exec on a
    /// bad URL) and apply the ban policy. Honors observe-only (general.enforce).
    ///   caddy:  exec crmonban event --ip {client_ip} --kind hack --url {uri}
    Event {
        /// Real client IP (CF-Connecting-IP for proxied, packet src for direct)
        #[arg(long)]
        ip: IpAddr,
        /// Event kind: block/hack/attack = one-strike ban now (v1 policy)
        #[arg(long, default_value = "block")]
        kind: String,
        /// The request URL/URI that triggered it (audit trail)
        #[arg(long, default_value = "")]
        url: String,
        /// Ban duration in seconds (0 = permanent)
        #[arg(long, default_value = "86400")]
        duration: i64,
    },

    /// List active bans
    List {
        /// Output format (table, json, simple)
        #[arg(short, long, default_value = "table")]
        format: String,
    },

    /// Gather and show intelligence for an IP
    Intel {
        /// IP address to investigate
        ip: String,

        /// Force refresh (don't use cached data)
        #[arg(short, long)]
        refresh: bool,

        /// Output as JSON
        #[arg(short, long)]
        json: bool,
    },

    /// Manage whitelist
    Whitelist {
        #[command(subcommand)]
        action: WhitelistAction,
    },

    /// Cloudflare-edge enforcement (mirror active bans to a CF IP list)
    Cloudflare {
        #[command(subcommand)]
        action: CloudflareAction,
    },

    /// Show recent activity logs
    Logs {
        /// Number of entries to show
        #[arg(short, long, default_value = "20")]
        limit: u32,
    },

    /// Show attack statistics
    Stats,

    /// Initialize nftables configuration
    Init,

    /// Flush all bans (dangerous!)
    Flush {
        /// Confirm the action
        #[arg(long)]
        yes: bool,
    },

    /// Generate default configuration file
    GenConfig {
        /// Output path (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Manage port rules (UFW-like firewall)
    Port {
        #[command(subcommand)]
        action: PortRuleAction,
    },

    /// Manage detection rules (ET Open signatures)
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
}

#[derive(Subcommand)]
pub enum RulesAction {
    /// Download the latest rules archive into the rules directory
    Update {
        /// Rules archive URL (a tar.gz containing .rules files)
        #[arg(
            long,
            default_value = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"
        )]
        url: String,
    },

    /// Show the rules directory, file count and age
    Status,
}

#[derive(Subcommand)]
pub enum PortRuleAction {
    /// Allow a port (like: crmonban port allow 80/tcp)
    Allow {
        /// Port specification (e.g., "80", "443/tcp", "53/udp", "1000-2000")
        port_spec: String,

        /// Source IP/CIDR to allow from (optional)
        #[arg(short, long)]
        from: Option<String>,

        /// Comment for the rule
        #[arg(short, long)]
        comment: Option<String>,
    },

    /// Deny a port
    Deny {
        /// Port specification (e.g., "80", "443/tcp", "53/udp")
        port_spec: String,

        /// Source IP/CIDR to deny from (optional)
        #[arg(short, long)]
        from: Option<String>,

        /// Comment for the rule
        #[arg(short, long)]
        comment: Option<String>,
    },

    /// Log traffic to a port (without blocking)
    Log {
        /// Port specification
        port_spec: String,
    },

    /// List current port rules
    List,

    /// Enable port filtering (default deny policy)
    Enable,

    /// Disable port filtering (accept all)
    Disable,

    /// Show port filter status
    Status,
}

#[derive(Subcommand)]
pub enum WhitelistAction {
    /// Add IP to whitelist
    Add {
        /// IP address to whitelist
        ip: IpAddr,

        /// Comment/reason
        #[arg(short, long)]
        comment: Option<String>,
    },

    /// Remove IP from whitelist
    Remove {
        /// IP address to remove
        ip: IpAddr,
    },

    /// List whitelisted IPs
    List,
}

#[derive(Subcommand)]
pub enum CloudflareAction {
    /// Run one reconcile pass now: active bans -> the CF IP list
    Sync,
    /// List the IPs currently blocked at the Cloudflare edge
    List,
}

/// Table row for ban list
#[derive(Tabled)]
struct BanRow {
    #[tabled(rename = "IP")]
    ip: String,
    #[tabled(rename = "Reason")]
    reason: String,
    #[tabled(rename = "Source")]
    source: String,
    #[tabled(rename = "Expires")]
    expires: String,
    #[tabled(rename = "Count")]
    count: u32,
}

/// Table row for whitelist
#[derive(Tabled)]
struct WhitelistRow {
    #[tabled(rename = "IP")]
    ip: String,
    #[tabled(rename = "Comment")]
    comment: String,
    #[tabled(rename = "Added")]
    added: String,
}

/// Table row for activity log
#[derive(Tabled)]
struct ActivityRow {
    #[tabled(rename = "Time")]
    time: String,
    #[tabled(rename = "Action")]
    action: String,
    #[tabled(rename = "IP")]
    ip: String,
    #[tabled(rename = "Details")]
    details: String,
}

pub async fn run_command(cli: Cli) -> Result<()> {
    let config = match &cli.config {
        Some(path) => Config::load(path)?,
        None => Config::load_or_default()?,
    };

    match cli.command {
        Commands::Start { foreground } => cmd_start(config, foreground).await,
        Commands::Stop => cmd_stop(config).await,
        Commands::Status => cmd_status(config).await,
        Commands::Ban {
            ip,
            duration,
            reason,
        } => cmd_ban(config, ip, duration, reason).await,
        Commands::Unban { ip } => cmd_unban(config, ip).await,
        Commands::Event {
            ip,
            kind,
            url,
            duration,
        } => cmd_event(config, ip, kind, url, duration).await,
        Commands::List { format } => cmd_list(config, format).await,
        Commands::Intel { ip, refresh, json } => cmd_intel(config, ip, refresh, json).await,
        Commands::Whitelist { action } => cmd_whitelist(config, action).await,
        Commands::Cloudflare { action } => cmd_cloudflare(config, action).await,
        Commands::Logs { limit } => cmd_logs(config, limit).await,
        Commands::Stats => cmd_stats(config).await,
        Commands::Init => cmd_init(config).await,
        Commands::Flush { yes } => cmd_flush(config, yes).await,
        Commands::GenConfig { output } => cmd_gen_config(output),
        Commands::Port { action } => cmd_port(config, action).await,
        Commands::Rules { action } => cmd_rules(config, action).await,
    }
}

async fn cmd_rules(config: Config, action: RulesAction) -> Result<()> {
    let rules_dir = config
        .packet_engine
        .rules_dir
        .clone()
        .unwrap_or_else(|| "/var/lib/crmonban/data/rules".to_string());

    match action {
        RulesAction::Status => cmd_rules_status(&rules_dir),
        RulesAction::Update { url } => cmd_rules_update(&rules_dir, &url).await,
    }
}

fn cmd_rules_status(rules_dir: &str) -> Result<()> {
    let dir = std::path::Path::new(rules_dir);
    println!("Rules directory: {}", rules_dir);
    if !dir.exists() {
        println!(
            "{}",
            "Directory does not exist — run: crmonban rules update".yellow()
        );
        return Ok(());
    }

    let mut count = 0usize;
    let mut newest: Option<std::time::SystemTime> = None;
    for entry in std::fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        if path.extension().map_or(false, |e| e == "rules") {
            count += 1;
            if let Ok(mtime) = entry.metadata().and_then(|m| m.modified()) {
                if newest.map_or(true, |n| mtime > n) {
                    newest = Some(mtime);
                }
            }
        }
    }
    println!("Rules files: {}", count);
    match newest {
        Some(n) => {
            if let Ok(age) = std::time::SystemTime::now().duration_since(n) {
                println!("Newest file: {} days old", age.as_secs() / 86400);
            }
        }
        None => println!(
            "{}",
            "No .rules files — run: crmonban rules update".yellow()
        ),
    }
    Ok(())
}

async fn cmd_rules_update(rules_dir: &str, url: &str) -> Result<()> {
    println!("Downloading {}", url);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()?;
    let bytes = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to download {}", url))?
        .error_for_status()?
        .bytes()
        .await?;
    println!("Downloaded {} bytes, extracting .rules files", bytes.len());

    let dir = std::path::Path::new(rules_dir);
    std::fs::create_dir_all(dir)
        .with_context(|| format!("Failed to create {}", rules_dir))?;

    let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(&bytes[..]));
    let mut archive = tar::Archive::new(gz);
    let mut count = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if path.extension().map_or(false, |e| e == "rules") {
            // Only the file name is used, so a hostile archive path cannot
            // write outside the rules directory.
            if let Some(name) = path.file_name() {
                let dest = dir.join(name);
                let mut out = std::fs::File::create(&dest)
                    .with_context(|| format!("Failed to write {}", dest.display()))?;
                std::io::copy(&mut entry, &mut out)?;
                count += 1;
            }
        }
    }
    if count == 0 {
        anyhow::bail!("archive from {} contained no .rules files", url);
    }

    println!(
        "{}",
        format!("Installed {} rules files into {}", count, rules_dir)
            .green()
            .bold()
    );
    println!("Restart the daemon to load them: systemctl restart crmonban");
    Ok(())
}

async fn cmd_start(config: Config, foreground: bool) -> Result<()> {
    if !foreground {
        // Check if already running
        let pid_path = config.pid_path();
        if pid_path.exists() {
            let pid_str = std::fs::read_to_string(&pid_path)?;
            if let Ok(pid) = pid_str.trim().parse::<u32>() {
                // Check if process is still running
                let proc_path = format!("/proc/{}", pid);
                if std::path::Path::new(&proc_path).exists() {
                    anyhow::bail!("Daemon already running with PID {}", pid);
                }
            }
        }

        println!("Starting crmonban daemon...");

        // Daemonize
        let daemonize = daemonize::Daemonize::new()
            .pid_file(&pid_path)
            .chown_pid_file(true)
            .working_directory("/");

        match daemonize.start() {
            Ok(_) => {
                // We're now in the daemon process
            }
            Err(e) => {
                anyhow::bail!("Failed to daemonize: {}", e);
            }
        }
    } else {
        println!("Starting crmonban in foreground mode...");
    }

    let crmonban = Crmonban::new(config)?;
    let mut daemon = Daemon::new(crmonban);

    // Handle signals
    let shutdown_signal = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install CTRL+C handler");
    };

    tokio::select! {
        result = daemon.run() => {
            result?;
        }
        _ = shutdown_signal => {
            println!("\nShutting down...");
            daemon.shutdown().await;
        }
    }

    Ok(())
}

async fn cmd_stop(config: Config) -> Result<()> {
    let pid_path = config.pid_path();

    if !pid_path.exists() {
        println!("Daemon is not running (no PID file found)");
        return Ok(());
    }

    let pid_str = std::fs::read_to_string(&pid_path)?;
    let pid: i32 = pid_str
        .trim()
        .parse()
        .context("Invalid PID in pid file")?;

    // Send SIGTERM
    unsafe {
        if libc::kill(pid, libc::SIGTERM) == 0 {
            println!("Sent stop signal to daemon (PID {})", pid);
            std::fs::remove_file(&pid_path)?;
        } else {
            println!("Failed to send signal to PID {} (process may have exited)", pid);
            std::fs::remove_file(&pid_path)?;
        }
    }

    Ok(())
}

/// Detect the running daemon: trust the pid file if present, otherwise scan /proc
/// for a `crmonban … start` process (systemd runs it without writing a pid file).
fn daemon_is_running(config: &Config) -> bool {
    if let Some(pid) = std::fs::read_to_string(config.pid_path())
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        if std::path::Path::new(&format!("/proc/{}", pid)).exists() {
            return true;
        }
    }
    let me = std::process::id();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                if pid == me {
                    continue;
                }
                if let Ok(cmd) = std::fs::read_to_string(format!("/proc/{}/cmdline", pid)) {
                    let cmd = cmd.replace('\0', " ");
                    if cmd.contains("crmonban") && cmd.contains("start") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

async fn cmd_status(config: Config) -> Result<()> {
    // Read filtering config before `config` is moved into Crmonban.
    let enforce = config.general.enforce;
    let capture = config.packet_engine.capture_method.clone();
    let mode = config.deployment.mode.to_string();
    let mut monitors: Vec<String> = config
        .services
        .iter()
        .filter(|(_, s)| s.enabled)
        .map(|(name, _)| name.clone())
        .collect();
    monitors.sort();
    let cf = config.cloudflare.clone();

    // Is the daemon process alive?
    let running = daemon_is_running(&config);

    let crmonban = Crmonban::new(config)?;
    let bans = crmonban.list_bans().unwrap_or_default();
    let whitelist = crmonban.whitelist_list().map(|w| w.len()).unwrap_or(0);

    // Live edge state (network query; only when enabled)
    let cf_status = crmonban::cloudflare_api::edge_status(&cf).await;

    println!("{}", "crmonban status".bold());
    println!(
        "  Time:      {}",
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    );
    println!(
        "  Daemon:    {}",
        if running {
            "RUNNING".green().to_string()
        } else {
            "STOPPED".red().to_string()
        }
    );
    println!(
        "  Filtering: {}  |  capture={}  |  mode={}",
        if enforce {
            "ENFORCE (blocking)".green().to_string()
        } else {
            "OBSERVE (log-only)".yellow().to_string()
        },
        capture,
        mode
    );
    println!(
        "  Monitors:  {}",
        if monitors.is_empty() {
            "(none)".to_string()
        } else {
            monitors.join(", ")
        }
    );
    println!("  Whitelist: {} IP(s)", whitelist);

    // Cloudflare edge plane
    let cf_line = if !cf.enabled {
        "off".to_string()
    } else {
        match &cf_status {
            Ok(Some((ips, zones))) => format!(
                "{} ({}) — {} IP(s) at edge across {} zone(s)",
                "ENFORCING".green(),
                cf.mode,
                ips,
                zones
            ),
            Ok(None) => format!("enabled ({})", cf.mode),
            Err(e) => format!("enabled ({}) — edge query failed: {}", cf.mode, e),
        }
    };
    println!("  Cloudflare: {}", cf_line);

    println!(
        "  Blocked:   {}  (nft @blocked, drops direct hits)",
        format!("{} IP(s)", bans.len()).bold()
    );
    for ban in &bans {
        let banned = ban.created_at.format("%m-%d %H:%M").to_string();
        let expires = ban
            .expires_at
            .map(|e| e.format("%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "never".to_string());
        println!(
            "    {:<18} {:<10} banned {} -> exp {}  ({})",
            ban.ip.to_string(),
            ban.source.to_string(),
            banned,
            expires,
            ban.reason
        );
    }
    Ok(())
}

async fn cmd_cloudflare(config: Config, action: CloudflareAction) -> Result<()> {
    match action {
        CloudflareAction::Sync => {
            if !config.cloudflare.enabled {
                println!(
                    "{}",
                    "Cloudflare enforcement is disabled — set [cloudflare] enabled = true".yellow()
                );
                return Ok(());
            }
            let cf = config.cloudflare.clone();
            let crmonban = Crmonban::new(config)?;
            let active: Vec<IpAddr> = crmonban.list_bans()?.iter().map(|b| b.ip).collect();
            let target = if cf.mode == "access_rules" {
                "Cloudflare zone access-rules".to_string()
            } else {
                format!("Cloudflare list '{}'", cf.list_name)
            };
            println!("Reconciling {} active ban(s) -> {}...", active.len(), target);
            match crmonban::cloudflare_api::reconcile_once(&cf, &active).await? {
                Some(r) => println!(
                    "{} list {} now {} IP(s)  (+{} -{})",
                    "OK".green().bold(),
                    r.list_id,
                    r.edge_total,
                    r.added,
                    r.removed
                ),
                None => println!("(disabled)"),
            }
        }
        CloudflareAction::List => {
            if !config.cloudflare.enabled {
                println!(
                    "{}",
                    "Cloudflare enforcement is disabled — set [cloudflare] enabled = true".yellow()
                );
                return Ok(());
            }
            let cf = config.cloudflare.clone();
            let groups = crmonban::cloudflare_api::edge_list(&cf).await?;
            if cf.mode == "access_rules" {
                // Same ban set is mirrored to every zone, so collapse to unique
                // IPs and show how many zones each is blocked in (a count below
                // the zone total flags a partially-reconciled / diverged IP).
                use std::collections::BTreeMap;
                let zone_n = groups.len();
                let mut counts: BTreeMap<String, usize> = BTreeMap::new();
                for (_zone, ips) in &groups {
                    for ip in ips {
                        *counts.entry(ip.clone()).or_default() += 1;
                    }
                }
                println!(
                    "Cloudflare blocked IPs (access_rules mode, {} zone(s)):",
                    zone_n
                );
                if counts.is_empty() {
                    println!("  (none)");
                } else {
                    let mut rows: Vec<(String, usize)> = counts.into_iter().collect();
                    rows.sort_by_key(|(ip, _)| ip.parse::<IpAddr>().ok());
                    for (ip, n) in &rows {
                        let tag = format!("{}/{} zones", n, zone_n);
                        let tag = if *n == zone_n { tag.dimmed().to_string() } else { tag.yellow().to_string() };
                        println!("  {:<18} {}", ip, tag);
                    }
                    println!(
                        "\nTotal: {} unique IP(s) across {} zone(s)",
                        rows.len(),
                        zone_n
                    );
                }
            } else {
                for (list_name, ips) in &groups {
                    println!("Cloudflare list '{}' ({} IP(s)):", list_name, ips.len());
                    for ip in ips {
                        println!("  {}", ip);
                    }
                }
            }
        }
    }
    Ok(())
}

async fn cmd_event(
    config: Config,
    ip: IpAddr,
    kind: String,
    url: String,
    duration: i64,
) -> Result<()> {
    let crmonban = Crmonban::new(config)?;
    let duration_opt = if duration == 0 { None } else { Some(duration) };
    let reason = if url.is_empty() {
        format!("caddy event [{}]", kind)
    } else {
        format!("caddy event [{}] {}", kind, url)
    };
    // v1 policy: an event = a one-strike ban (honors observe-only via ban()).
    // The per-source counting policy ("N events in M seconds -> ban") is the
    // daemon-side follow-up; see docs/PLAN-CLOUDFLARE-ENFORCEMENT and the
    // threshold engine.
    let outcome = crmonban.ban(ip, reason.clone(), BanSource::Monitor("caddy".into()), duration_opt)?;
    match outcome {
        BanOutcome::Banned => {
            println!("{} {} ({})", "event -> ban:".green().bold(), ip, reason)
        }
        _ => print_ban_refusal(outcome, ip),
    }
    Ok(())
}

/// Tell the user why their ban request did not ban
fn print_ban_refusal(outcome: BanOutcome, ip: IpAddr) {
    match outcome {
        BanOutcome::Banned => {}
        BanOutcome::RefusedInternal => println!(
            "{} {} is an internal/reserved address (infrastructure guard) — not banned",
            "Refused:".red().bold(),
            ip
        ),
        BanOutcome::Whitelisted => println!(
            "{} {} is whitelisted — not banned",
            "Refused:".yellow().bold(),
            ip
        ),
        BanOutcome::ObserveOnly => println!(
            "{} observe-only mode (general.enforce = false): {} recorded as would_ban — not banned",
            "Note:".yellow().bold(),
            ip
        ),
    }
}

async fn cmd_ban(config: Config, ip: IpAddr, duration: i64, reason: String) -> Result<()> {
    let crmonban = Crmonban::new(config)?;

    let duration_opt = if duration == 0 {
        None
    } else {
        Some(duration)
    };

    match crmonban.ban(ip, reason.clone(), BanSource::Manual, duration_opt)? {
        BanOutcome::Banned => println!(
            "{} {} ({})",
            "Banned:".green().bold(),
            ip,
            if duration == 0 {
                "permanent".to_string()
            } else {
                format!("{}s", duration)
            }
        ),
        outcome => print_ban_refusal(outcome, ip),
    }

    Ok(())
}

async fn cmd_unban(config: Config, ip: IpAddr) -> Result<()> {
    let crmonban = Crmonban::new(config)?;

    if crmonban.unban(&ip)? {
        println!("{} {}", "Unbanned:".green().bold(), ip);
    } else {
        println!("{} {} was not banned", "Note:".yellow().bold(), ip);
    }

    Ok(())
}

async fn cmd_list(config: Config, format: String) -> Result<()> {
    let crmonban = Crmonban::new(config)?;
    let bans = crmonban.list_bans()?;

    if bans.is_empty() {
        println!("No active bans");
        return Ok(());
    }

    match format.as_str() {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&bans)?);
        }
        "simple" => {
            for ban in &bans {
                println!("{}", ban.ip);
            }
        }
        _ => {
            let rows: Vec<BanRow> = bans
                .iter()
                .map(|b| BanRow {
                    ip: b.ip.to_string(),
                    reason: b.reason.clone(),
                    source: b.source.to_string(),
                    expires: b
                        .expires_at
                        .map(|e| e.format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_else(|| "never".to_string()),
                    count: b.ban_count,
                })
                .collect();

            println!("{}", Table::new(rows));
        }
    }

    Ok(())
}

async fn cmd_intel(config: Config, ip: String, refresh: bool, json: bool) -> Result<()> {
    let crmonban = Crmonban::new(config)?;

    // Check cache first
    let intel = if !refresh {
        if let Some(cached) = crmonban.get_cached_intel(&ip)? {
            println!("{}", "(Using cached data)".dimmed());
            cached
        } else {
            println!("Gathering intelligence for {}...", ip);
            crmonban.gather_and_save_intel(&ip).await?
        }
    } else {
        println!("Gathering fresh intelligence for {}...", ip);
        crmonban.gather_and_save_intel(&ip).await?
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&intel)?);
    } else {
        println!("\n{}", format_intel(&intel));
    }

    Ok(())
}

async fn cmd_whitelist(config: Config, action: WhitelistAction) -> Result<()> {
    let crmonban = Crmonban::new(config)?;

    match action {
        WhitelistAction::Add { ip, comment } => {
            crmonban.whitelist_add(ip, comment)?;
            println!("{} {} to whitelist", "Added".green().bold(), ip);
        }
        WhitelistAction::Remove { ip } => {
            if crmonban.whitelist_remove(&ip)? {
                println!("{} {} from whitelist", "Removed".green().bold(), ip);
            } else {
                println!("{} {} was not in whitelist", "Note:".yellow().bold(), ip);
            }
        }
        WhitelistAction::List => {
            let entries = crmonban.whitelist_list()?;

            if entries.is_empty() {
                println!("Whitelist is empty");
                return Ok(());
            }

            let rows: Vec<WhitelistRow> = entries
                .iter()
                .map(|e| WhitelistRow {
                    ip: e.ip.to_string(),
                    comment: e.comment.clone().unwrap_or_default(),
                    added: e.created_at.format("%Y-%m-%d %H:%M").to_string(),
                })
                .collect();

            println!("{}", Table::new(rows));
        }
    }

    Ok(())
}

async fn cmd_logs(config: Config, limit: u32) -> Result<()> {
    let crmonban = Crmonban::new(config)?;
    let logs = crmonban.get_activity(limit)?;

    if logs.is_empty() {
        println!("No activity logs");
        return Ok(());
    }

    let rows: Vec<ActivityRow> = logs
        .iter()
        .map(|l| ActivityRow {
            time: l.timestamp.format("%Y-%m-%d %H:%M:%S").to_string(),
            action: l.action.to_string(),
            ip: l.ip.map(|i| i.to_string()).unwrap_or_default(),
            details: l.details.clone(),
        })
        .collect();

    println!("{}", Table::new(rows));
    Ok(())
}

async fn cmd_stats(config: Config) -> Result<()> {
    let crmonban = Crmonban::new(config)?;
    let stats = crmonban.get_stats()?;

    println!("{}", "=== crmonban Statistics ===".bold());
    println!();
    println!("Total bans (all time): {}", stats.total_bans);
    println!(
        "Active bans:          {}",
        stats.active_bans.to_string().yellow()
    );
    println!("Total events:         {}", stats.total_events);
    println!(
        "Events today:         {}",
        stats.events_today.to_string().cyan()
    );
    println!(
        "Events (last hour):   {}",
        stats.events_this_hour.to_string().cyan()
    );

    if !stats.events_by_service.is_empty() {
        println!("\n{}", "Events by Service:".bold());
        for (service, count) in &stats.events_by_service {
            println!("  {}: {}", service, count);
        }
    }

    if !stats.top_countries.is_empty() {
        println!("\n{}", "Top Countries:".bold());
        for (country, count) in &stats.top_countries {
            println!("  {}: {}", country, count);
        }
    }

    if !stats.top_asns.is_empty() {
        println!("\n{}", "Top ASNs:".bold());
        for (asn, count) in &stats.top_asns {
            println!("  {}: {}", asn, count);
        }
    }

    Ok(())
}

async fn cmd_init(config: Config) -> Result<()> {
    let crmonban = Crmonban::new(config)?;
    crmonban.init_firewall()?;
    println!("{}", "nftables configuration initialized".green().bold());
    Ok(())
}

async fn cmd_flush(config: Config, yes: bool) -> Result<()> {
    if !yes {
        println!(
            "{}",
            "WARNING: This will remove ALL bans!".red().bold()
        );
        println!("Run with --yes to confirm");
        return Ok(());
    }

    let crmonban = Crmonban::new(config)?;
    crmonban.flush_all()?;
    println!("{}", "All bans have been flushed".yellow().bold());
    Ok(())
}

fn cmd_gen_config(output: Option<PathBuf>) -> Result<()> {
    let config = Config::default();
    let toml_str = toml::to_string_pretty(&config)?;

    match output {
        Some(path) => {
            std::fs::write(&path, &toml_str)?;
            println!("Configuration written to {}", path.display());
        }
        None => {
            println!("{}", toml_str);
        }
    }

    Ok(())
}

/// Parse port specification like "80", "443/tcp", "53/udp", "1000-2000/tcp"
fn parse_port_spec(spec: &str) -> Result<(String, String)> {
    let parts: Vec<&str> = spec.split('/').collect();
    match parts.len() {
        1 => Ok((parts[0].to_string(), "tcp".to_string())), // Default to TCP
        2 => Ok((parts[0].to_string(), parts[1].to_lowercase())),
        _ => anyhow::bail!("Invalid port specification: {}", spec),
    }
}

async fn cmd_port(mut config: Config, action: PortRuleAction) -> Result<()> {
    match action {
        PortRuleAction::Allow { port_spec, from, comment } => {
            let (port, protocol) = parse_port_spec(&port_spec)?;
            let rule = PortRule {
                priority: 100,
                action: PortAction::Allow,
                direction: "in".to_string(),
                protocol,
                port: port.clone(),
                from,
                to: None,
                comment: comment.unwrap_or_else(|| format!("Allow port {}", port_spec)),
                enabled: true,
            };

            // Add to config and save
            config.port_rules.rules.push(rule.clone());
            save_port_rules_config(&config)?;

            // Apply to firewall if enabled
            if config.port_rules.enabled {
                let crmonban = Crmonban::new(config)?;
                crmonban.add_port_rule(&rule)?;
            }

            println!("{} port {} ({})", "Allowed".green().bold(), port, port_spec);
        }

        PortRuleAction::Deny { port_spec, from, comment } => {
            let (port, protocol) = parse_port_spec(&port_spec)?;
            let rule = PortRule {
                priority: 100,
                action: PortAction::Deny,
                direction: "in".to_string(),
                protocol,
                port: port.clone(),
                from,
                to: None,
                comment: comment.unwrap_or_else(|| format!("Deny port {}", port_spec)),
                enabled: true,
            };

            config.port_rules.rules.push(rule.clone());
            save_port_rules_config(&config)?;

            if config.port_rules.enabled {
                let crmonban = Crmonban::new(config)?;
                crmonban.add_port_rule(&rule)?;
            }

            println!("{} port {} ({})", "Denied".red().bold(), port, port_spec);
        }

        PortRuleAction::Log { port_spec } => {
            let (port, protocol) = parse_port_spec(&port_spec)?;
            let rule = PortRule {
                priority: 50, // Log rules should be early
                action: PortAction::Log,
                direction: "in".to_string(),
                protocol,
                port: port.clone(),
                from: None,
                to: None,
                comment: format!("Log port {}", port_spec),
                enabled: true,
            };

            config.port_rules.rules.push(rule.clone());
            save_port_rules_config(&config)?;

            if config.port_rules.enabled {
                let crmonban = Crmonban::new(config)?;
                crmonban.add_port_rule(&rule)?;
            }

            println!("{} port {} ({})", "Logging".cyan().bold(), port, port_spec);
        }

        PortRuleAction::List => {
            println!("{}", "=== Port Filter Rules ===".bold());
            println!();
            println!("Status: {}", if config.port_rules.enabled {
                "ENABLED".green().bold()
            } else {
                "DISABLED".red().bold()
            });
            println!("Default policy (input):   {}", config.port_rules.default_input_policy.to_uppercase().yellow());
            println!("Default policy (output):  {}", config.port_rules.default_output_policy.to_uppercase());
            println!("Default policy (forward): {}", config.port_rules.default_forward_policy.to_uppercase());
            println!();

            if config.port_rules.rules.is_empty() {
                println!("No port rules defined");
            } else {
                println!("{:<6} {:<10} {:<8} {:<15} {:<20} {}",
                    "PRIO", "ACTION", "PROTO", "PORT", "FROM", "COMMENT");
                println!("{}", "-".repeat(80));

                let mut rules = config.port_rules.rules.clone();
                rules.sort_by_key(|r| r.priority);

                for rule in &rules {
                    if !rule.enabled {
                        continue;
                    }
                    let action_str = match rule.action {
                        PortAction::Allow => "ALLOW".green().to_string(),
                        PortAction::Deny => "DENY".red().to_string(),
                        PortAction::Reject => "REJECT".yellow().to_string(),
                        PortAction::Log => "LOG".cyan().to_string(),
                    };
                    println!("{:<6} {:<10} {:<8} {:<15} {:<20} {}",
                        rule.priority,
                        action_str,
                        rule.protocol.to_uppercase(),
                        rule.port,
                        rule.from.as_deref().unwrap_or("any"),
                        rule.comment);
                }
            }
        }

        PortRuleAction::Enable => {
            config.port_rules.enabled = true;
            save_port_rules_config(&config)?;

            // Initialize port rules in firewall
            let crmonban = Crmonban::new(config.clone())?;
            crmonban.init_firewall()?;

            println!("{}", "Port filtering ENABLED".green().bold());
            println!("Default policy: {} all incoming traffic", "DROP".red().bold());
            println!("Only explicitly allowed ports will be accessible");
        }

        PortRuleAction::Disable => {
            config.port_rules.enabled = false;
            save_port_rules_config(&config)?;

            println!("{}", "Port filtering DISABLED".yellow().bold());
            println!("All ports are now accessible (only IP bans apply)");
            println!("Run 'crmonban init' to apply changes to firewall");
        }

        PortRuleAction::Status => {
            println!("{}", "=== Port Filter Status ===".bold());
            println!();
            if config.port_rules.enabled {
                println!("Status: {}", "ENABLED".green().bold());
                println!("Default policy: {} (drop all, allow explicit)", "DENY".red().bold());
            } else {
                println!("Status: {}", "DISABLED".yellow().bold());
                println!("Default policy: {} (allow all)", "ACCEPT".green().bold());
            }
            println!();
            println!("Allow loopback:     {}", if config.port_rules.allow_loopback { "yes".green() } else { "no".red() });
            println!("Allow established:  {}", if config.port_rules.allow_established { "yes".green() } else { "no".red() });
            println!("Allow ICMP (ping):  {}", if config.port_rules.allow_icmp { "yes".green() } else { "no".red() });
            println!();
            println!("Rules defined: {}", config.port_rules.rules.len());
        }
    }

    Ok(())
}

fn save_port_rules_config(config: &Config) -> Result<()> {
    // Try to save to the config file that was loaded
    let paths = [
        std::path::PathBuf::from("/etc/crmonban/config.toml"),
        dirs_next::config_dir()
            .map(|p| p.join("crmonban/config.toml"))
            .unwrap_or_default(),
        std::path::PathBuf::from("config.toml"),
    ];

    for path in &paths {
        if path.exists() {
            config.save(path)?;
            return Ok(());
        }
    }

    // If no config exists, save to local config.toml
    config.save("config.toml")?;
    Ok(())
}

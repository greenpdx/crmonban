//! Ingest crmonban-bpf loader events into the daemon event pipeline.
//!
//! The eBPF loader (ebpf/, built separately) prints one JSON object per line
//! on stdout: XDP detections (syn_flood, heavy_hitter, port_scan, host_sweep),
//! LSM guard reports (tamper, connect_denied, exec), and periodic traffic
//! sketches. On its own that output goes nowhere. This monitor runs the
//! loader as a child process, parses the lines, and turns them into
//! MonitorEvents so they reach the database, D-Bus, SIEM and (when
//! configured) the ban path exactly like every other monitor's events.

use anyhow::Result;
use chrono::Utc;
use std::net::IpAddr;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::config::EbpfEventsConfig;
use crate::models::{AttackEvent, AttackEventType};
use crate::monitor::MonitorEvent;

/// Run the loader forever, restarting it when it exits. Returns only when
/// the event channel closes (daemon shutdown).
pub async fn start_ebpf_events(
    config: EbpfEventsConfig,
    event_tx: mpsc::Sender<MonitorEvent>,
) -> Result<()> {
    if !config.enabled {
        info!("eBPF event ingestion is disabled");
        return Ok(());
    }

    loop {
        match run_loader(&config, &event_tx).await {
            Ok(()) => info!("eBPF loader exited cleanly"),
            Err(e) => error!("eBPF loader failed: {}", e),
        }
        if event_tx.is_closed() {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_secs(config.restart_secs)).await;
        info!("Restarting eBPF loader");
    }
}

async fn run_loader(
    config: &EbpfEventsConfig,
    event_tx: &mpsc::Sender<MonitorEvent>,
) -> Result<()> {
    info!(
        "Starting eBPF loader: {} {}",
        config.loader_path,
        config.loader_args.join(" ")
    );
    let mut child = Command::new(&config.loader_path)
        .args(&config.loader_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    // The loader reports status (attachments, thresholds, warnings) on
    // stderr: forward it into our log stream instead of losing it.
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                info!("ebpf-loader: {}", line);
            }
        });
    }

    let stdout = child.stdout.take().expect("stdout was piped");
    let mut lines = BufReader::new(stdout).lines();
    while let Some(line) = lines.next_line().await? {
        if let Err(e) = handle_line(&line, config, event_tx).await {
            warn!("eBPF event not processed: {} ({})", line, e);
        }
    }

    let status = child.wait().await?;
    anyhow::ensure!(status.success(), "loader exited with {}", status);
    Ok(())
}

async fn handle_line(
    line: &str,
    config: &EbpfEventsConfig,
    event_tx: &mpsc::Sender<MonitorEvent>,
) -> Result<()> {
    let v: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => {
            debug!("ebpf-loader (non-JSON): {}", line);
            return Ok(());
        }
    };

    let kind = v["event"].as_str().unwrap_or("");
    match kind {
        // Periodic telemetry: useful for debugging, not an event
        "traffic" | "xdp_stats" => debug!("ebpf {}: {}", kind, v),

        // Detections attributed to a source address
        "syn_flood" | "heavy_hitter" | "port_scan" | "host_sweep" => {
            let Some(src) = v["src"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) else {
                anyhow::bail!("missing src address");
            };
            let detail = detail_for(kind, &v);
            info!("eBPF detection from {}: {}", src, detail);

            let event_type = match kind {
                "port_scan" => AttackEventType::PortScan,
                "syn_flood" => AttackEventType::RateLimit,
                other => AttackEventType::Other(other.to_string()),
            };
            event_tx
                .send(MonitorEvent::Attack(AttackEvent {
                    id: None,
                    ip: src,
                    timestamp: Utc::now(),
                    service: "ebpf".to_string(),
                    event_type,
                    details: Some(detail.clone()),
                    log_line: line.to_string(),
                }))
                .await
                .ok();

            if config.action == "ban" && config.ban_events.iter().any(|b| b == kind) {
                event_tx
                    .send(MonitorEvent::Ban {
                        ip: src,
                        service: "ebpf".to_string(),
                        reason: format!("eBPF: {}", detail),
                        duration_secs: config.ban_time,
                    })
                    .await
                    .ok();
            }
        }

        // LSM guard reports concern local processes: no bannable source,
        // but they must be visible in the daemon log
        "tamper" => warn!("eBPF tamper attempt: {}", v),
        "connect_denied" => warn!("eBPF connect denied: {}", v),
        "connect" | "exec" => info!("ebpf {}: {}", kind, v),

        _ => debug!("ebpf unknown event: {}", v),
    }
    Ok(())
}

fn detail_for(kind: &str, v: &serde_json::Value) -> String {
    match kind {
        "syn_flood" => format!(
            "SYN flood ({} SYN/s)",
            v["syns_this_second"].as_u64().unwrap_or(0)
        ),
        "heavy_hitter" => format!(
            "heavy hitter ({} pkts/interval)",
            v["packets_this_interval"].as_u64().unwrap_or(0)
        ),
        "port_scan" => format!(
            "port scan (~{} distinct ports)",
            v["distinct_ports"].as_u64().unwrap_or(0)
        ),
        "host_sweep" => format!(
            "host sweep (~{} distinct hosts)",
            v["distinct_hosts"].as_u64().unwrap_or(0)
        ),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(action: &str) -> EbpfEventsConfig {
        EbpfEventsConfig {
            enabled: true,
            action: action.to_string(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn port_scan_event_becomes_attack() {
        let (tx, mut rx) = mpsc::channel(8);
        let line = r#"{"event":"port_scan","src":"203.0.113.9","registers":30,"distinct_ports":42,"ts_ns":1}"#;
        handle_line(line, &test_config("log"), &tx).await.unwrap();

        match rx.try_recv().expect("one event expected") {
            MonitorEvent::Attack(a) => {
                assert_eq!(a.ip.to_string(), "203.0.113.9");
                assert_eq!(a.service, "ebpf");
                assert_eq!(a.event_type, AttackEventType::PortScan);
            }
            other => panic!("expected Attack, got {:?}", other),
        }
        // action = "log": no ban event follows
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn ban_action_also_emits_ban() {
        let (tx, mut rx) = mpsc::channel(8);
        let line = r#"{"event":"syn_flood","src":"203.0.113.9","syns_this_second":900,"ts_ns":1}"#;
        handle_line(line, &test_config("ban"), &tx).await.unwrap();

        assert!(matches!(rx.try_recv(), Ok(MonitorEvent::Attack(_))));
        match rx.try_recv().expect("ban event expected") {
            MonitorEvent::Ban { ip, service, .. } => {
                assert_eq!(ip.to_string(), "203.0.113.9");
                assert_eq!(service, "ebpf");
            }
            other => panic!("expected Ban, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn telemetry_and_garbage_are_ignored() {
        let (tx, mut rx) = mpsc::channel(8);
        let cfg = test_config("ban");
        handle_line(r#"{"event":"traffic","pps":100}"#, &cfg, &tx).await.unwrap();
        handle_line("not json at all", &cfg, &tx).await.unwrap();
        handle_line(r#"{"event":"tamper","pid":4}"#, &cfg, &tx).await.unwrap();
        assert!(rx.try_recv().is_err(), "no MonitorEvent expected");
    }
}

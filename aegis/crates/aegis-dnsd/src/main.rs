//! `aegis-dnsd`: Unprivileged loopback-only filtering DNS resolver binary for Aegis.
//!
//! CLI flags:
//! - `--config <path>` (default `/etc/aegis/config.toml`)
//! - `--listen <addr>` (loopback `ip:port` override)
//! - `--upstream <addr>` (upstream `ip:port` override)
//! - `--aegis-sock <path>` (default `/run/aegis/aegis.sock` or `config.ipc.socket_path`)
//! - `--dry-run` (force dry-run forwarding mode regardless of config file)

use aegis_common::config::AegisConfig;
use aegis_dnsd::server::{start_dns_server, ResolverRuntimeConfig};
use anyhow::{bail, Context, Result};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG_PATH: &str = "/etc/aegis/config.toml";
const BINARY_BUILD_MARKER: &str = "aegis_dnsd_stage6a_resolver_v1";

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    config_path: PathBuf,
    listen_override: Option<String>,
    upstream_override: Option<String>,
    aegis_sock_override: Option<PathBuf>,
    force_dry_run: bool,
    show_help: bool,
}

fn parse_cli_args(args: &[String]) -> Result<CliArgs> {
    let mut config_path = env::var("AEGIS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_CONFIG_PATH));
    let mut listen_override = None;
    let mut upstream_override = None;
    let mut aegis_sock_override = None;
    let mut force_dry_run = false;
    let mut show_help = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                show_help = true;
                i += 1;
            }
            "--dry-run" => {
                force_dry_run = true;
                i += 1;
            }
            "--config" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--config requires a path argument"))?;
                config_path = PathBuf::from(val);
                i += 2;
            }
            "--listen" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--listen requires an ip:port argument"))?;
                listen_override = Some(val.clone());
                i += 2;
            }
            "--upstream" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--upstream requires an ip:port argument"))?;
                upstream_override = Some(val.clone());
                i += 2;
            }
            "--aegis-sock" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--aegis-sock requires a socket path"))?;
                aegis_sock_override = Some(PathBuf::from(val));
                i += 2;
            }
            other => bail!("unknown argument '{}'; pass --help for usage", other),
        }
    }

    Ok(CliArgs {
        config_path,
        listen_override,
        upstream_override,
        aegis_sock_override,
        force_dry_run,
        show_help,
    })
}

fn init_logging(default_level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_level));
    match tracing_journald::layer() {
        Ok(journald) => {
            tracing_subscriber::registry()
                .with(filter)
                .with(journald)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_target(true)
                        .with_writer(std::io::stderr),
                )
                .init();
        }
        Err(_) => {
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_target(true)
                        .with_writer(std::io::stderr),
                )
                .init();
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = env::args().collect();
    let cli = parse_cli_args(&raw_args)?;
    if cli.show_help {
        println!(
            "Usage: aegis-dnsd [--config <path>] [--listen <ip:port>] [--upstream <ip:port>] [--aegis-sock <path>] [--dry-run]"
        );
        return Ok(());
    }

    let config = if cli.config_path.exists() {
        AegisConfig::load_from_path(&cli.config_path)?
    } else {
        AegisConfig::default()
    };

    init_logging(&config.general.log_level);

    let listen_raw = cli
        .listen_override
        .unwrap_or_else(|| config.dns.listen_addr.clone());
    let listen_addr: SocketAddr = listen_raw
        .parse()
        .with_context(|| format!("invalid --listen address '{}'", listen_raw))?;
    if !listen_addr.ip().is_loopback() {
        bail!(
            "refusing non-loopback listen address '{}' (must be 127.0.0.0/8 or ::1)",
            listen_addr
        );
    }

    let upstream_raw = cli
        .upstream_override
        .unwrap_or_else(|| config.dns.upstream_addr.clone());
    let upstream_addr: SocketAddr = upstream_raw
        .parse()
        .with_context(|| format!("invalid --upstream address '{}'", upstream_raw))?;
    if upstream_addr == listen_addr {
        bail!(
            "upstream address '{}' must not equal listen address",
            upstream_addr
        );
    }

    let dry_run = cli.force_dry_run || config.general.is_dry_run();
    let aegis_socket_path = cli
        .aegis_sock_override
        .unwrap_or_else(|| config.ipc.socket_path.clone());

    info!(
        marker = BINARY_BUILD_MARKER,
        config = %cli.config_path.display(),
        listen = %listen_addr,
        upstream = %upstream_addr,
        aegis_sock = %aegis_socket_path.display(),
        dry_run,
        "starting aegis-dnsd"
    );

    let (shutdown_tx, _) = watch::channel(false);
    let server = start_dns_server(
        ResolverRuntimeConfig {
            listen_addr,
            upstream_addr,
            upstream_timeout: Duration::from_millis(config.dns.upstream_timeout_ms),
            max_in_flight: config.dns.max_in_flight,
            dry_run,
            block_response: config.dns.block_response,
            dga_enabled: config.dns.dga_enabled,
            dga_block_in_enforce: config.dns.dga_block_in_enforce,
            blocklist_paths: config.dns.blocklist_paths.clone(),
            allowlist_path: config.dns.allowlist_path.clone(),
            reload_interval: Duration::from_secs(config.dns.reload_interval_secs),
            aegis_socket_path,
        },
        shutdown_tx.clone(),
    )
    .await?;

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => info!("received SIGINT; shutting down aegis-dnsd"),
        _ = sigterm.recv() => info!("received SIGTERM; shutting down aegis-dnsd"),
    }

    server.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_flags_parsing_and_validation() {
        let args = vec![
            "aegis-dnsd".to_string(),
            "--config".to_string(),
            "/tmp/custom.toml".to_string(),
            "--listen".to_string(),
            "127.0.0.54:5353".to_string(),
            "--upstream".to_string(),
            "127.0.0.53:53".to_string(),
            "--aegis-sock".to_string(),
            "/tmp/aegis.sock".to_string(),
            "--dry-run".to_string(),
        ];
        let parsed = parse_cli_args(&args).expect("parse valid flags");
        assert_eq!(parsed.config_path, PathBuf::from("/tmp/custom.toml"));
        assert_eq!(parsed.listen_override.as_deref(), Some("127.0.0.54:5353"));
        assert_eq!(parsed.upstream_override.as_deref(), Some("127.0.0.53:53"));
        assert_eq!(
            parsed.aegis_sock_override,
            Some(PathBuf::from("/tmp/aegis.sock"))
        );
        assert!(parsed.force_dry_run);
        assert!(!parsed.show_help);

        assert!(parse_cli_args(&["aegis-dnsd".to_string(), "--unknown".to_string()]).is_err());
        assert!(parse_cli_args(&["aegis-dnsd".to_string(), "--listen".to_string()]).is_err());
    }
}

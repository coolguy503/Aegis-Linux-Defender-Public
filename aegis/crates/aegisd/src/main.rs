//! Entrypoint for the `aegisd` privileged system daemon.

mod audit;
mod behavior;
mod btrfs_snapshot;
mod db;
mod ebpf_mon;
mod fanotify_mon;
mod ip_reputation;
mod ipc_server;
mod net_anomaly;
mod net_clients;
mod polkit;
mod proc_tree;
mod quarantine;
mod ransomware;
mod scanner;
mod state;

use crate::db::Database;
use crate::state::DaemonState;
use aegis_common::config::AegisConfig;
use aegis_common::event::{AegisEvent, EventSource, Severity};
use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::{debug, info, warn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG_PATH: &str = "/etc/aegis/config.toml";

#[tokio::main]
async fn main() -> Result<()> {
    let config_path = parse_config_path();
    let config = if config_path.exists() {
        AegisConfig::load_from_path(&config_path)?
    } else {
        AegisConfig::default()
    };

    init_logging(&config.general.log_level);

    if !config_path.exists() {
        warn!(
            path = %config_path.display(),
              "configuration file not found; running with built-in safe defaults (dry_run = true)"
        );
    }

    fs::create_dir_all(&config.general.quarantine_dir).with_context(|| {
        format!(
            "failed to create quarantine directory {}",
            config.general.quarantine_dir.display()
        )
    })?;
    fs::set_permissions(
        &config.general.quarantine_dir,
        fs::Permissions::from_mode(0o700),
    )?;
    fs::create_dir_all(&config.scanner.feeds_dir)?;
    fs::create_dir_all(&config.scanner.yara_rules_dir)?;
    fs::create_dir_all(&config.scanner.custom_yara_dir)?;
    fs::create_dir_all(&config.behavior.rules_dir)?;

    let db = Database::open_and_init(
        &config.database.db_path,
        &config.database.event_log_path,
        config.database.event_log_max_size_mb,
        config.database.event_log_max_files,
    )?;
    match db.run_ebpf_sensor_cleanup_migration() {
        Ok(stats) if !stats.already_applied => info!(
            deleted_rows = stats.deleted_rows,
            batches_executed = stats.batches_executed,
            wal_checkpointed = stats.wal_checkpointed,
            "one-time ebpf_sensor SQLite cleanup migration completed"
        ),
        Ok(_) => {}
        Err(err) => warn!(
            error = %format!("{:#}", err),
            "one-time ebpf_sensor SQLite cleanup migration failed; failing open and continuing"
        ),
    }
    let startup_retention = db::RetentionPolicy {
        alerts_retention_days: config.database.alerts_retention_days,
        alerts_max_rows: config.database.alerts_max_rows,
        explanations_retention_days: config.database.explanations_retention_days,
    };
    match db.prune_retention(&startup_retention) {
        Ok(stats) => info!(
            alerts_deleted_by_age = stats.alerts_deleted_by_age,
            alerts_deleted_by_cap = stats.alerts_deleted_by_cap,
            explanations_deleted_by_age = stats.explanations_deleted_by_age,
            batches_executed = stats.batches_executed,
            wal_checkpointed = stats.wal_checkpointed,
            "startup SQLite retention pruning completed"
        ),
        Err(err) => warn!(
            error = %format!("{:#}", err),
            "startup SQLite retention pruning failed; failing open and continuing"
        ),
    }
    match db.run_bounded_maintenance(db::DB_INCREMENTAL_VACUUM_PAGES) {
        Ok(m) => info!(
            marker = db::STAGE9A_TUNING_MARKER,
            flatpak_marker = net_anomaly::STAGE10_FLATPAK_MARKER,
            flatpak_rule6_marker = behavior::STAGE10_FLATPAK_RULE6_MARKER,
            flatpak_robind_marker = proc_tree::STAGE10_FLATPAK_ROBIND_MARKER,
            auto_vacuum_mode = m.auto_vacuum_mode,
            freelist_before = m.freelist_before,
            freelist_after = m.freelist_after,
            incremental_vacuum_ran = m.incremental_vacuum_ran,
            wal_busy = m.wal_busy,
            wal_checkpointed_frames = m.wal_checkpointed_frames,
            "startup bounded SQLite maintenance completed"
        ),
        Err(err) => warn!(
            error = %format!("{:#}", err),
            "startup bounded SQLite maintenance failed; failing open and continuing"
        ),
    }
    let dry_run = config.general.is_dry_run();
    let state = Arc::new(DaemonState::new(config_path.clone(), config, db));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Start bounded, rate-limited alert-explanation snapshot worker
    let snapshot_handle =
        state::start_alert_snapshot_worker(Arc::clone(&state), shutdown_rx.clone());

    // Start bounded non-blocking aegis-netd IP auto-block worker
    let netd_block_handle =
        state::start_netd_block_worker(Arc::clone(&state), shutdown_rx.clone());

    // Probe Btrfs snapshot support once at startup and start bounded non-blocking Btrfs worker
    let _ = state.probe_btrfs_host();
    let btrfs_worker_handle =
        state::start_btrfs_snapshot_worker(Arc::clone(&state), shutdown_rx.clone());
    let btrfs_sched_state = Arc::clone(&state);
    let mut btrfs_sched_shutdown = shutdown_rx.clone();
    let btrfs_periodic_handle = tokio::spawn(async move {
        run_periodic_btrfs_snapshots(btrfs_sched_state, &mut btrfs_sched_shutdown).await;
    });

    // Start daily SQLite retention pruner
    let retention_state = Arc::clone(&state);
    let mut retention_shutdown = shutdown_rx.clone();
    let retention_handle = tokio::spawn(async move {
        run_daily_retention_pruner(retention_state, &mut retention_shutdown).await;
    });

    // Start periodic bounded process-tree reconciliation (every 60s)
    let reconcile_state = Arc::clone(&state);
    let mut reconcile_shutdown = shutdown_rx.clone();
    let reconcile_handle = tokio::spawn(async move {
        run_proc_tree_reconciler(reconcile_state, &mut reconcile_shutdown).await;
    });

    // Start fanotify FAN_OPEN_EXEC_PERM monitor
    if let Err(err) = fanotify_mon::start_fanotify_monitor(Arc::clone(&state), shutdown_rx.clone())
    {
        warn!(
            error = %err,
            "fanotify execution monitor unavailable; continuing with on-demand and scheduled scanning"
        );
    }

    // Start non-blocking fanotify anti-ransomware monitor (Stage 7a)
    let ransomware_handle =
        match ransomware::start_ransomware_monitor(Arc::clone(&state), shutdown_rx.clone()) {
            Ok(h) => h,
            Err(err) => {
                warn!(
                    error = %err,
                    "anti-ransomware fanotify monitor unavailable; continuing fail-open"
                );
                None
            }
        };

    // Start eBPF Sensors
    ebpf_mon::start_ebpf_monitor(Arc::clone(&state), shutdown_rx.clone());

    // Start periodic passive ARP spoofing / gateway MAC change monitor (strictly alert-only)
    let arp_state = Arc::clone(&state);
    let mut arp_shutdown = shutdown_rx.clone();
    let arp_handle = tokio::spawn(async move {
        run_arp_monitor(arp_state, &mut arp_shutdown).await;
    });

    // Start scheduled background scanner
    let sched_state = Arc::clone(&state);
    let mut sched_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        run_scheduled_scanner(sched_state, &mut sched_shutdown).await;
    });

    state.publish_event(AegisEvent::new(
        EventSource::Core,
        Severity::Info,
        Some(std::process::id()),
                                        Some("aegisd".to_string()),
                                        format!(
                                            "aegisd v{} started (dry_run = {})",
                                                env!("CARGO_PKG_VERSION"),
                                                dry_run
                                        ),
                                        serde_json::json!({
                                            "config_path": config_path,
                                            "dry_run": dry_run,
                                            "pid": std::process::id()
                                        }),
    ));

    let ipc_state = Arc::clone(&state);
    let ipc_handle =
    tokio::spawn(async move { ipc_server::run_ipc_server(ipc_state, shutdown_rx).await });

    let mut sigterm = signal(SignalKind::terminate()).context("failed to bind SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("failed to bind SIGINT handler")?;

    tokio::select! {
        _ = sigterm.recv() => {
            info!("received SIGTERM; initiating graceful shutdown");
        }
        _ = sigint.recv() => {
            info!("received SIGINT; initiating graceful shutdown");
        }
    }

    state.publish_event(AegisEvent::new(
        EventSource::Core,
        Severity::Info,
        Some(std::process::id()),
                                        Some("aegisd".to_string()),
                                        "aegisd stopping cleanly".to_string(),
                                        serde_json::json!({ "pid": std::process::id() }),
    ));

    let _ = shutdown_tx.send(true);
    let _ = snapshot_handle.await;
    let _ = netd_block_handle.await;
    let _ = btrfs_periodic_handle.await;
    let _ = btrfs_worker_handle.await;
    let _ = retention_handle.await;
    let _ = reconcile_handle.await;
    let _ = arp_handle.await;
    if let Some(handle) = ransomware_handle {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = handle.join();
        })
        .await;
    }
    ipc_handle.await??;

    Ok(())
}

async fn run_periodic_btrfs_snapshots(
    state: Arc<DaemonState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    loop {
        let (enabled, interval_mins, dry_run) = state
            .config
            .read()
            .map(|c| {
                let s = btrfs_snapshot::BtrfsSnapshotSettings::from(&c.ransomware);
                (s.enabled, s.interval_mins.clamp(5, 1_440), c.general.is_dry_run())
            })
            .unwrap_or((true, 60, true));

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(interval_mins * 60)) => {}
            _ = shutdown_rx.changed() => break,
        }

        if !enabled {
            continue;
        }
        if !state.probe_btrfs_host().is_available() {
            continue;
        }

        let st = Arc::clone(&state);
        let job = state::BtrfsSnapshotJob {
            kind: btrfs_snapshot::SnapshotKind::Periodic,
            explicit_name: None,
            reason: "periodic clean baseline".to_string(),
            dry_run,
        };
        let _ = tokio::task::spawn_blocking(move || {
            st.execute_btrfs_snapshot_job(&job);
        })
        .await;
    }
}

async fn run_arp_monitor(
    state: Arc<DaemonState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let monitor = Arc::new(std::sync::Mutex::new(net_anomaly::ArpMonitor::new()));

    loop {
        let (enabled, poll_secs, dry_run) = state
            .config
            .read()
            .map(|c| {
                (
                    c.network.anomaly_detection_enabled && c.network.arp_monitor_enabled,
                    c.network.arp_poll_interval_secs.clamp(2, 300),
                    c.general.is_dry_run(),
                )
            })
            .unwrap_or((true, 10, true));

        if enabled {
            let mono_ms = state.started_at.elapsed().as_millis() as u64;
            let wall_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
            let mon_c = Arc::clone(&monitor);
            if let Ok(hits) = tokio::task::spawn_blocking(move || {
                mon_c
                    .lock()
                    .map(|mut m| m.poll_host(mono_ms, wall_ms))
                    .unwrap_or_default()
            })
            .await
            {
                for hit in hits {
                    state.publish_arp_anomaly(&hit, dry_run);
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(poll_secs)) => {}
            _ = shutdown_rx.changed() => break,
        }
    }
}

async fn run_proc_tree_reconciler(
    state: Arc<DaemonState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.tick().await; // Startup just seeded /proc

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let st = Arc::clone(&state);
                match tokio::task::spawn_blocking(move || {
                    let (removed, active, evictions) = {
                        let mut tree = st
                            .proc_tree
                            .lock()
                            .map_err(|_| anyhow::anyhow!("proc_tree lock poisoned"))?;
                        let removed = tree.reconcile_procfs(proc_tree::RECONCILE_DEFAULT_MAX_CHECKS);
                        (removed, tree.len(), tree.evictions())
                    };
                    let pruned_suspended = st.prune_dead_suspended_trees();
                    let _ = st.refresh_ip_reputation_periodic();
                    Ok::<(usize, usize, u64, usize), anyhow::Error>((
                        removed,
                        active,
                        evictions,
                        pruned_suspended,
                    ))
                })
                .await
                {
                    Ok(Ok((removed, active, evictions, pruned_suspended)))
                        if removed > 0 || pruned_suspended > 0 =>
                    {
                        debug!(
                            removed,
                            active,
                            evictions,
                            pruned_suspended,
                            "periodic process-tree reconciliation removed stale nodes"
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        warn!(error = %err, "periodic process-tree reconciliation failed");
                    }
                    Err(err) => {
                        warn!(error = %err, "periodic process-tree reconciliation task failed");
                    }
                }
            }
            _ = shutdown_rx.changed() => break,
        }
    }
}

async fn run_daily_retention_pruner(
    state: Arc<DaemonState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(24 * 3600));
    interval.tick().await; // Startup already ran initial pruning

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let policy = state
                    .config
                    .read()
                    .map(|c| db::RetentionPolicy {
                        alerts_retention_days: c.database.alerts_retention_days,
                        alerts_max_rows: c.database.alerts_max_rows,
                        explanations_retention_days: c.database.explanations_retention_days,
                    })
                    .unwrap_or_default();
                let st = Arc::clone(&state);
                match tokio::task::spawn_blocking(move || {
                    let db = st
                        .db
                        .lock()
                        .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
                    let prune_stats = db.prune_retention(&policy)?;
                    let maint_stats = db.run_bounded_maintenance(db::DB_INCREMENTAL_VACUUM_PAGES);
                    Ok::<_, anyhow::Error>((prune_stats, maint_stats))
                })
                .await
                {
                    Ok(Ok((stats, maint_res))) => {
                        info!(
                            alerts_deleted_by_age = stats.alerts_deleted_by_age,
                            alerts_deleted_by_cap = stats.alerts_deleted_by_cap,
                            explanations_deleted_by_age = stats.explanations_deleted_by_age,
                            batches_executed = stats.batches_executed,
                            wal_checkpointed = stats.wal_checkpointed,
                            "daily SQLite retention pruning completed"
                        );
                        match maint_res {
                            Ok(m) => info!(
                                marker = db::STAGE9A_TUNING_MARKER,
                                auto_vacuum_mode = m.auto_vacuum_mode,
                                freelist_before = m.freelist_before,
                                freelist_after = m.freelist_after,
                                incremental_vacuum_ran = m.incremental_vacuum_ran,
                                wal_busy = m.wal_busy,
                                wal_checkpointed_frames = m.wal_checkpointed_frames,
                                "daily bounded SQLite maintenance completed"
                            ),
                            Err(err) => warn!(
                                error = %format!("{:#}", err),
                                "daily bounded SQLite maintenance failed; failing open"
                            ),
                        }
                    }
                    Ok(Err(err)) => warn!(
                        error = %format!("{:#}", err),
                        "daily SQLite retention pruning failed; failing open"
                    ),
                    Err(err) => warn!(error = %err, "daily SQLite retention pruner task failed"),
                }
            }
            _ = shutdown_rx.changed() => break,
        }
    }
}

async fn run_scheduled_scanner(
    state: Arc<DaemonState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let (interval_hours, paths) = {
        let cfg = match state.config.read() {
            Ok(c) => c,
            Err(_) => return,
        };
        (
            cfg.scanner.scheduled_scan_interval_hours,
         cfg.scanner.scheduled_scan_paths.clone(),
        )
    };

    if interval_hours == 0 || paths.is_empty() {
        return;
    }

    let mut interval = tokio::time::interval(Duration::from_secs(interval_hours * 3600));
    interval.tick().await;

    loop {
        tokio::select! {
            _ = interval.tick() => {
                for target in &paths {
                    if !target.exists() {
                        continue;
                    }
                    let st = Arc::clone(&state);
                    let path_clone = target.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        st.scanner.scan_path_tree(&path_clone, &st, "scheduled_scanner")
                    }).await;
                }
            }
            _ = shutdown_rx.changed() => break,
        }
    }
}

fn parse_config_path() -> PathBuf {
    let args: Vec<String> = env::args().collect();
    for window in args.windows(2) {
        if window[0] == "--config" {
            return PathBuf::from(&window[1]);
        }
    }
    if let Ok(env_path) = env::var("AEGIS_CONFIG") {
        return PathBuf::from(env_path);
    }
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

fn init_logging(default_level: &str) {
    let filter =
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    match tracing_journald::layer() {
        Ok(journald_layer) => {
            tracing_subscriber::registry()
            .with(filter)
            .with(journald_layer)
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

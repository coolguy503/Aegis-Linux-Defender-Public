//! Shared daemon state, bounded in-memory event buffer, process tree, behavior engine,
//! static scanner, and reload handler.

use crate::audit::{AuditCoordinator, AuditTool};
use crate::behavior::{
    collect_unprotected_tree_targets, execute_tree_signal_plan, finalize_hit_with_action,
    BehaviorEngine, PendingActionContext, TreeActionKind,
};
use crate::btrfs_snapshot::{
    generate_snapshot_name, BtrfsProbeStatus, BtrfsSnapshotManager, BtrfsSnapshotSettings,
    SnapshotKind,
};
use crate::db::{Database, JsonlWriter};
use crate::ip_reputation::{snapshot_file_stamps, FileStamp, IpReputationSnapshot};
use crate::net_anomaly::{ArpAnomalyHit, ConnectAnomalyHit};
use crate::proc_tree::{
    check_protected_process, is_process_alive_verified, read_logind_graphical_leader_pids,
    read_proc_direct_children, PidfdSignaler, ProcessKey, ProcessSignaler, ProcessTree,
    ProcessTreeView, SignalOutcome,
};
use crate::ransomware::RansomwareIncident;
use crate::scanner::StaticScanner;
use aegis_common::config::{
    validate_ebpf_event_queue_capacity, validate_ebpf_ringbuf_bytes, AegisConfig,
    EBPF_EVENT_QUEUE_DEFAULT_CAPACITY, EBPF_RINGBUF_DEFAULT_BYTES,
    IP_REPUTATION_BLOCK_TIMEOUT_MAX_SECS, IP_REPUTATION_BLOCK_TIMEOUT_MIN_SECS,
};
use aegis_common::event::{AegisEvent, EventSource, Severity};
use aegis_common::ipc::{
    AlertExplanationDto, AllowEntryDto, AllowKind, AuditHygieneDto, AuditRunDto,
    AuditRunQueuedDto, AuditStatusDto, AuditToolTarget, DaemonStatusDto, FeedStatusDto,
    FindingEntryDto, RollbackPlanDto, RuleHitDto, SnapshotListDto, SuspendedProcessDto,
    SuspendedTreeDto,
};
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, error, info, warn};

/// Bounded capacity for asynchronous alert-explanation SQLite snapshot writes.
pub const ALERT_SNAPSHOT_QUEUE_CAPACITY: usize = 256;

/// Bounded capacity for asynchronous non-blocking `aegis-netd` auto-block dispatch.
pub const NETD_BLOCK_QUEUE_CAPACITY: usize = 128;

/// Bounded capacity for asynchronous non-blocking Stage 7b Btrfs snapshot jobs.
pub const BTRFS_SNAPSHOT_QUEUE_CAPACITY: usize = 8;

/// Event schema tag emitted on Stage 8 `EventSource::SystemAudit` alerts and summaries.
pub const AUDIT_PIPELINE_SCHEMA_TAG: &str = "aegisd_stage8_audit_pipeline_v1";

/// Single non-blocking Btrfs snapshot job executed off the fanotify hot path.
#[derive(Debug, Clone)]
pub struct BtrfsSnapshotJob {
    pub kind: SnapshotKind,
    pub explicit_name: Option<String>,
    pub reason: String,
    pub dry_run: bool,
}

/// Maximum tracked per-IP auto-block dedup cooldown entries.
const MAX_IP_BLOCK_RECENT_ENTRIES: usize = 4_096;

/// Single non-blocking IP auto-block job queued for the background `aegis-netd` worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpBlockJob {
    pub ip: String,
    pub timeout_secs: u64,
    pub reason: String,
}

/// Maximum SQLite alert-explanation snapshot writes performed per second by the worker.
pub const ALERT_SNAPSHOT_MAX_PER_SEC: usize = 32;

/// Default kernel eBPF ring buffer size (`events_rb`, configurable via `ebpf.ringbuf_bytes`).
pub const EBPF_RINGBUF_BYTES: usize = EBPF_RINGBUF_DEFAULT_BYTES;

/// Number of slots in BPF `drop_counts_by_kind` array map (`EVT_KIND_MAX` in `aegis.bpf.c`).
pub const EBPF_EVENT_KIND_MAX: usize = 16;

/// Canonical human-readable name for an eBPF `enum ebpf_event_kind` value.
pub fn ebpf_event_kind_name(kind: u32) -> String {
    match kind {
        1 => "exec".to_string(),
        2 => "open_sensitive".to_string(),
        3 => "ptrace".to_string(),
        4 => "memfd_create".to_string(),
        5 => "mprotect_exec".to_string(),
        6 => "mmap_exec".to_string(),
        7 => "chmod_exec".to_string(),
        8 => "persistence_write".to_string(),
        9 => "net_connect".to_string(),
        10 => "dup_stdio".to_string(),
        11 => "fork".to_string(),
        12 => "exit".to_string(),
        other => format!("unknown_{}", other),
    }
}

const MAX_ALERT_DEDUP_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AlertDedupKey {
    rule_id: String,
    exe_path: String,
    action_level: String,
}

#[derive(Debug, Clone)]
struct AlertDedupEntry {
    alert_id: String,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    repeat_count: u64,
}

fn extract_alert_dedup_key(event: &AegisEvent) -> Option<AlertDedupKey> {
    if !event.is_alert() || event.source == EventSource::Quarantine {
        return None;
    }
    let d = &event.details;
    match event.source {
        EventSource::BehaviorEngine => {
            let rule_id = d.get("rule_id").and_then(|v| v.as_str()).unwrap_or("");
            let action_level = d.get("action").and_then(|v| v.as_str()).unwrap_or("");
            if rule_id.is_empty() || action_level.is_empty() {
                return None;
            }
            let exe_path = d
                .get("target_exe")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Some(AlertDedupKey {
                rule_id: rule_id.to_string(),
                exe_path,
                action_level: action_level.to_string(),
            })
        }
        EventSource::StaticScanner => {
            let rule_id = d.get("signature").and_then(|v| v.as_str()).unwrap_or("");
            if rule_id.is_empty() {
                return None;
            }
            let exe_path = d
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let action_level = d
                .get("verdict")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| event.severity.as_str())
                .to_string();
            Some(AlertDedupKey {
                rule_id: rule_id.to_string(),
                exe_path,
                action_level,
            })
        }
        EventSource::SystemAudit | EventSource::AntiRansomware | EventSource::NetworkDefense => {
            let rule_id = d
                .get("finding_id")
                .or_else(|| d.get("rule_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if rule_id.is_empty() {
                return None;
            }
            let base_exe = d
                .get("exe_path")
                .or_else(|| d.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let exe_path = match d.get("dest_ip").and_then(|v| v.as_str()) {
                Some(dest_ip) if !dest_ip.is_empty() => format!("{}->{}", base_exe, dest_ip),
                _ => base_exe.to_string(),
            };
            let action_level = d
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| event.severity.as_str())
                .to_string();
            Some(AlertDedupKey {
                rule_id: rule_id.to_string(),
                exe_path,
                action_level,
            })
        }
        EventSource::EbpfSensor | EventSource::Core | EventSource::Quarantine => None,
    }
}

/// Immutable in-memory snapshot of the SQLite `allowlist` table so eBPF and fanotify hot paths
/// never acquire `state.db.lock()` or run per-event SQLite `SELECT` queries.
#[derive(Debug, Clone, Default)]
pub struct AllowlistSnapshot {
    pub paths: HashSet<String>,
    pub sha256s: HashSet<String>,
    pub rpms: HashSet<String>,
}

impl AllowlistSnapshot {
    pub fn from_entries(entries: &[AllowEntryDto]) -> Self {
        let mut snap = Self::default();
        for entry in entries {
            match entry.kind {
                AllowKind::Path => {
                    snap.paths.insert(entry.value.clone());
                }
                AllowKind::Sha256 => {
                    snap.sha256s.insert(entry.value.clone());
                }
                AllowKind::Rpm => {
                    snap.rpms.insert(entry.value.clone());
                }
            }
        }
        snap
    }

    pub fn is_path_or_hash_allowlisted(&self, path: &str, sha256: Option<&str>) -> bool {
        if !path.is_empty() && self.paths.contains(path) {
            return true;
        }
        if let Some(hash) = sha256 {
            if !hash.is_empty() && self.sha256s.contains(hash) {
                return true;
            }
        }
        false
    }

    pub fn has_rpm_allowlist(&self) -> bool {
        !self.rpms.is_empty()
    }

    pub fn is_rpm_allowlisted(&self, pkg: &str) -> bool {
        self.rpms.contains(pkg)
    }
}

/// Maximum simultaneously tracked suspended process trees.
pub const MAX_SUSPENDED_TREES: usize = 512;

/// Summary of an operator `tree_kill` or `tree_resume` action.
#[derive(Debug, Clone)]
pub struct TreeActionReport {
    pub tree_id: u32,
    pub message: String,
    pub signaled_pids: Vec<u32>,
    pub already_exited: usize,
    pub protected_skipped: usize,
    pub dry_run: bool,
}

type LivenessCheckerFn = dyn Fn(u32, u64, bool) -> bool + Send + Sync;
type LogindLeadersFn = dyn Fn() -> HashSet<u32> + Send + Sync;

/// Central thread-safe state shared across all daemon tasks.
pub struct DaemonState {
    pub config_path: PathBuf,
    pub config: RwLock<AegisConfig>,
    pub db: Mutex<Database>,
    /// Persistent buffered JSONL event writer decoupled from `db` so telemetry never blocks SQLite.
    jsonl_writer: Mutex<Option<JsonlWriter>>,
    /// In-memory snapshot of `allowlist` refreshed on `AllowAdd`, `AllowRemove`, and `reload_config`.
    allowlist_snapshot: RwLock<Arc<AllowlistSnapshot>>,
    /// Immutable IP/CIDR reputation snapshot swapped lock-free after off-lock parsing/refresh.
    ip_reputation: RwLock<Arc<IpReputationSnapshot>>,
    ip_reputation_stamps: Mutex<Vec<FileStamp>>,
    ip_block_tx: mpsc::Sender<IpBlockJob>,
    ip_block_rx: Mutex<Option<mpsc::Receiver<IpBlockJob>>>,
    ip_block_recent: Mutex<HashMap<String, Instant>>,
    pub dropped_ip_block_jobs: AtomicU64,
    pub recent_events: Mutex<VecDeque<AegisEvent>>,
    pub memory_event_cap: usize,
    pub proc_tree: Mutex<ProcessTree>,
    pub behavior: RwLock<BehaviorEngine>,
    /// Tracked suspended process trees awaiting operator action (never auto-resumed).
    pub suspended_trees: Mutex<HashMap<u32, SuspendedTreeDto>>,
    signaler: Arc<dyn ProcessSignaler>,
    liveness_checker: Arc<LivenessCheckerFn>,
    logind_leaders_provider: Arc<LogindLeadersFn>,
    enable_proc_child_sweep: bool,
    pub scanner: StaticScanner,
    pub audit: RwLock<Arc<AuditCoordinator>>,
    pub btrfs_snapshots: RwLock<Arc<BtrfsSnapshotManager>>,
    pub btrfs_available: AtomicBool,
    btrfs_unavailable_logged: AtomicBool,
    btrfs_incident_last_ms: Mutex<Option<u64>>,
    btrfs_job_tx: mpsc::Sender<BtrfsSnapshotJob>,
    btrfs_job_rx: Mutex<Option<mpsc::Receiver<BtrfsSnapshotJob>>>,
    pub fanotify_active: AtomicBool,
    pub fanotify_exec_timeouts: AtomicU64,
    pub ebpf_status: RwLock<String>,
    pub ebpf_attached_hooks: AtomicUsize,
    pub ebpf_total_hooks: AtomicUsize,
    pub ebpf_ringbuf_bytes: AtomicUsize,
    pub ebpf_queue_capacity: AtomicUsize,
    pub ebpf_queue_depth: AtomicUsize,
    pub ebpf_dropped_events: AtomicU64,
    pub ebpf_dropped_by_kind: [AtomicU64; EBPF_EVENT_KIND_MAX],
    pub ebpf_userspace_dropped_events: AtomicU64,
    pub ebpf_userspace_dropped_by_kind: [AtomicU64; EBPF_EVENT_KIND_MAX],
    pub ebpf_userspace_tier3_dropped: AtomicU64,
    pub aggregated_low_signal_count: AtomicU64,
    pub deduplicated_alerts_count: AtomicU64,
    pub dropped_alert_snapshots: AtomicU64,
    pub ipc_stream_lagged_events: AtomicU64,
    alert_dedup: Mutex<HashMap<AlertDedupKey, AlertDedupEntry>>,
    alert_snapshot_tx: mpsc::Sender<RuleHitDto>,
    alert_snapshot_rx: Mutex<Option<mpsc::Receiver<RuleHitDto>>>,
    pub event_tx: broadcast::Sender<AegisEvent>,
    pub started_at: Instant,
}

impl DaemonState {
    pub fn new(config_path: PathBuf, config: AegisConfig, db: Database) -> Self {
        Self::new_with_hooks(
            config_path,
            config,
            db,
            Arc::new(PidfdSignaler),
            Arc::new(is_process_alive_verified),
            Arc::new(read_logind_graphical_leader_pids),
            true,
            true,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn new_for_test_with_hooks(
        config_path: PathBuf,
        config: AegisConfig,
        db: Database,
        signaler: Arc<dyn ProcessSignaler>,
        liveness_checker: Arc<LivenessCheckerFn>,
        logind_leaders_provider: Arc<LogindLeadersFn>,
    ) -> Self {
        Self::new_with_hooks(
            config_path,
            config,
            db,
            signaler,
            liveness_checker,
            logind_leaders_provider,
            false,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_hooks(
        config_path: PathBuf,
        config: AegisConfig,
        db: Database,
        signaler: Arc<dyn ProcessSignaler>,
        liveness_checker: Arc<LivenessCheckerFn>,
        logind_leaders_provider: Arc<LogindLeadersFn>,
        enable_proc_child_sweep: bool,
        seed_procfs: bool,
    ) -> Self {
        let (event_tx, _) = broadcast::channel(1024);
        let (alert_snapshot_tx, alert_snapshot_rx) = mpsc::channel(ALERT_SNAPSHOT_QUEUE_CAPACITY);
        let (ip_block_tx, ip_block_rx) = mpsc::channel(NETD_BLOCK_QUEUE_CAPACITY);
        let (btrfs_job_tx, btrfs_job_rx) = mpsc::channel(BTRFS_SNAPSHOT_QUEUE_CAPACITY);
        let btrfs_snapshots = Arc::new(BtrfsSnapshotManager::new());
        let audit = Arc::new(AuditCoordinator::new());
        let scanner = StaticScanner::new();
        let mem_cap = config.database.memory_event_buffer_size.max(256);
        let tree_cap = config.ebpf.max_tracked_processes.max(512);
        let rpm_timeout = Duration::from_millis(config.ebpf.rpm_lookup_timeout_ms);
        let ringbuf_bytes =
            validate_ebpf_ringbuf_bytes(config.ebpf.ringbuf_bytes).unwrap_or(EBPF_RINGBUF_BYTES);
        let queue_cap = validate_ebpf_event_queue_capacity(config.ebpf.event_queue_capacity)
            .unwrap_or(EBPF_EVENT_QUEUE_DEFAULT_CAPACITY);
        let behavior_engine = BehaviorEngine::new(&config.behavior);
        let proc_tree = if seed_procfs {
            ProcessTree::new_with_rpm_timeout(tree_cap, rpm_timeout)
        } else {
            ProcessTree::new_empty_with_rpm_timeout(tree_cap, rpm_timeout)
        };
        let initial_allowlist = db
            .list_allowlist()
            .map(|entries| AllowlistSnapshot::from_entries(&entries))
            .unwrap_or_default();
        let initial_ip_stamps = snapshot_file_stamps(
            &config.network.ip_reputation_feeds,
            &config.network.ip_allowlist_path,
        );
        let initial_ip_reputation = IpReputationSnapshot::load_from_paths(
            &config.network.ip_reputation_feeds,
            &config.network.ip_allowlist_path,
        );
        let jsonl_writer = match JsonlWriter::open(
            &config.database.event_log_path,
            config.database.event_log_max_size_mb,
            config.database.event_log_max_files,
        ) {
            Ok(w) => Some(w),
            Err(err) => {
                warn!(
                    path = %config.database.event_log_path.display(),
                    error = %err,
                    "failed to open buffered JSONL event writer at startup; continuing fail-open"
                );
                None
            }
        };

        Self {
            config_path,
            config: RwLock::new(config),
            db: Mutex::new(db),
            jsonl_writer: Mutex::new(jsonl_writer),
            allowlist_snapshot: RwLock::new(Arc::new(initial_allowlist)),
            ip_reputation: RwLock::new(Arc::new(initial_ip_reputation)),
            ip_reputation_stamps: Mutex::new(initial_ip_stamps),
            ip_block_tx,
            ip_block_rx: Mutex::new(Some(ip_block_rx)),
            ip_block_recent: Mutex::new(HashMap::new()),
            dropped_ip_block_jobs: AtomicU64::new(0),
            recent_events: Mutex::new(VecDeque::with_capacity(mem_cap.min(4096))),
            memory_event_cap: mem_cap,
            proc_tree: Mutex::new(proc_tree),
            behavior: RwLock::new(behavior_engine),
            suspended_trees: Mutex::new(HashMap::new()),
            signaler,
            liveness_checker,
            logind_leaders_provider,
            enable_proc_child_sweep,
            scanner,
            audit: RwLock::new(audit),
            btrfs_snapshots: RwLock::new(btrfs_snapshots),
            btrfs_available: AtomicBool::new(false),
            btrfs_unavailable_logged: AtomicBool::new(false),
            btrfs_incident_last_ms: Mutex::new(None),
            btrfs_job_tx,
            btrfs_job_rx: Mutex::new(Some(btrfs_job_rx)),
            fanotify_active: AtomicBool::new(false),
            fanotify_exec_timeouts: AtomicU64::new(0),
            ebpf_status: RwLock::new("INITIALIZING".to_string()),
            ebpf_attached_hooks: AtomicUsize::new(0),
            ebpf_total_hooks: AtomicUsize::new(13),
            ebpf_ringbuf_bytes: AtomicUsize::new(ringbuf_bytes),
            ebpf_queue_capacity: AtomicUsize::new(queue_cap),
            ebpf_queue_depth: AtomicUsize::new(0),
            ebpf_dropped_events: AtomicU64::new(0),
            ebpf_dropped_by_kind: std::array::from_fn(|_| AtomicU64::new(0)),
            ebpf_userspace_dropped_events: AtomicU64::new(0),
            ebpf_userspace_dropped_by_kind: std::array::from_fn(|_| AtomicU64::new(0)),
            ebpf_userspace_tier3_dropped: AtomicU64::new(0),
            aggregated_low_signal_count: AtomicU64::new(0),
            deduplicated_alerts_count: AtomicU64::new(0),
            dropped_alert_snapshots: AtomicU64::new(0),
            ipc_stream_lagged_events: AtomicU64::new(0),
            alert_dedup: Mutex::new(HashMap::new()),
            alert_snapshot_tx,
            alert_snapshot_rx: Mutex::new(Some(alert_snapshot_rx)),
            event_tx,
            started_at: Instant::now(),
        }
    }

    /// Attempts a non-blocking enqueue of an alert explanation snapshot onto the bounded queue.
    /// Increments `dropped_alert_snapshots` if the queue is full or closed; never blocks.
    pub fn enqueue_alert_snapshot(&self, hit: RuleHitDto) -> bool {
        match self.alert_snapshot_tx.try_send(hit) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                let total = self.dropped_alert_snapshots.fetch_add(1, Ordering::Relaxed) + 1;
                warn!(
                    alert_id = %dropped.alert_id,
                    rule_id = %dropped.rule_id,
                    dropped_total = total,
                    "alert explanation snapshot queue full; dropping snapshot while preserving alert"
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(dropped)) => {
                let total = self.dropped_alert_snapshots.fetch_add(1, Ordering::Relaxed) + 1;
                warn!(
                    alert_id = %dropped.alert_id,
                    rule_id = %dropped.rule_id,
                    dropped_total = total,
                    "alert explanation snapshot worker closed; dropping snapshot while preserving alert"
                );
                false
            }
        }
    }

    fn take_alert_snapshot_receiver(&self) -> Option<mpsc::Receiver<RuleHitDto>> {
        self.alert_snapshot_rx.lock().ok().and_then(|mut g| g.take())
    }

    fn take_ip_block_receiver(&self) -> Option<mpsc::Receiver<IpBlockJob>> {
        self.ip_block_rx.lock().ok().and_then(|mut g| g.take())
    }

    fn take_btrfs_job_receiver(&self) -> Option<mpsc::Receiver<BtrfsSnapshotJob>> {
        self.btrfs_job_rx.lock().ok().and_then(|mut g| g.take())
    }

    pub fn btrfs_manager(&self) -> Arc<BtrfsSnapshotManager> {
        self.btrfs_snapshots
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(BtrfsSnapshotManager::new()))
    }

    #[cfg(test)]
    pub fn set_btrfs_manager_for_test(&self, mgr: Arc<BtrfsSnapshotManager>) {
        if let Ok(mut g) = self.btrfs_snapshots.write() {
            *g = mgr;
        }
        self.btrfs_unavailable_logged.store(false, Ordering::Relaxed);
        let _ = self.probe_btrfs_host();
    }

    /// Probes host Btrfs availability, updates `btrfs_available`, and logs once at `INFO` when unavailable.
    pub fn probe_btrfs_host(&self) -> BtrfsProbeStatus {
        let settings = self
            .config
            .read()
            .map(|c| BtrfsSnapshotSettings::from(&c.ransomware))
            .unwrap_or_else(|_| BtrfsSnapshotSettings::from(&aegis_common::config::RansomwareConfig::default()));
        let status = self.btrfs_manager().probe_host(&settings);
        let avail = status.is_available();
        self.btrfs_available.store(avail, Ordering::Relaxed);
        if !avail {
            if let BtrfsProbeStatus::Unavailable { ref reason } = status {
                if !self.btrfs_unavailable_logged.swap(true, Ordering::Relaxed) {
                    info!(
                        reason = %reason,
                        "btrfs snapshots unavailable; falling back cleanly to Stage 7a detect-and-suspend"
                    );
                }
            }
        }
        status
    }

    /// Executes a single Btrfs snapshot job (periodic or incident) and publishes structured audit events.
    pub fn execute_btrfs_snapshot_job(&self, job: &BtrfsSnapshotJob) {
        let settings = self
            .config
            .read()
            .map(|c| BtrfsSnapshotSettings::from(&c.ransomware))
            .unwrap_or_else(|_| BtrfsSnapshotSettings::from(&aegis_common::config::RansomwareConfig::default()));
        if !settings.enabled {
            return;
        }
        let mgr = self.btrfs_manager();
        match mgr.create_snapshot(&settings, job.kind, job.explicit_name.as_deref(), job.dry_run) {
            Ok(outcome) => {
                self.btrfs_available.store(true, Ordering::Relaxed);
                let prefix = if outcome.dry_run { "[dry-run] " } else { "" };
                let action = if outcome.dry_run {
                    "would_create_snapshot"
                } else {
                    "created_snapshot"
                };
                self.publish_event(AegisEvent::new(
                    EventSource::AntiRansomware,
                    Severity::Info,
                    Some(std::process::id()),
                    Some("aegisd-btrfs".to_string()),
                    format!(
                        "{}Btrfs {} snapshot {} ({}) at {}",
                        prefix,
                        outcome.kind.as_str(),
                        outcome.name,
                        job.reason,
                        outcome.path.display()
                    ),
                    serde_json::json!({
                        "rule_id": "btrfs_snapshot",
                        "action": action,
                        "snapshot_name": outcome.name,
                        "planned_snapshot_name": outcome.name,
                        "snapshot_kind": outcome.kind.as_str(),
                        "path": outcome.path.to_string_lossy(),
                        "reason": job.reason,
                        "pruned": outcome.pruned,
                        "would_prune": outcome.would_prune,
                        "dry_run": outcome.dry_run,
                        "schema": "aegisd_stage7b_btrfs_snapshot_v1",
                    }),
                ));
                for pruned_name in &outcome.pruned {
                    self.publish_event(AegisEvent::new(
                        EventSource::AntiRansomware,
                        Severity::Info,
                        Some(std::process::id()),
                        Some("aegisd-btrfs".to_string()),
                        format!("Pruned expired Btrfs snapshot {}", pruned_name),
                        serde_json::json!({
                            "rule_id": "btrfs_snapshot_prune",
                            "action": "pruned_snapshot",
                            "snapshot_name": pruned_name,
                            "dry_run": false,
                            "schema": "aegisd_stage7b_btrfs_snapshot_v1",
                        }),
                    ));
                }
                for would_prune_name in &outcome.would_prune {
                    self.publish_event(AegisEvent::new(
                        EventSource::AntiRansomware,
                        Severity::Info,
                        Some(std::process::id()),
                        Some("aegisd-btrfs".to_string()),
                        format!("[dry-run] Would prune expired Btrfs snapshot {}", would_prune_name),
                        serde_json::json!({
                            "rule_id": "btrfs_snapshot_prune",
                            "action": "would_prune_snapshot",
                            "snapshot_name": would_prune_name,
                            "dry_run": true,
                            "schema": "aegisd_stage7b_btrfs_snapshot_v1",
                        }),
                    ));
                }
            }
            Err(err) => {
                warn!(
                    kind = job.kind.as_str(),
                    dry_run = job.dry_run,
                    error = %err,
                    "Btrfs snapshot job did not complete; continuing fail-open"
                );
            }
        }
    }

    /// Lists Aegis-managed read-only Btrfs snapshots without mutating the filesystem.
    pub fn list_btrfs_snapshots(&self) -> SnapshotListDto {
        let settings = self
            .config
            .read()
            .map(|c| BtrfsSnapshotSettings::from(&c.ransomware))
            .unwrap_or_else(|_| BtrfsSnapshotSettings::from(&aegis_common::config::RansomwareConfig::default()));
        let dto = self.btrfs_manager().list_snapshots(&settings);
        self.btrfs_available
            .store(dto.btrfs_available, Ordering::Relaxed);
        dto
    }

    /// Operator IPC handler for `SnapshotCreate` (honors `mode = "dry-run"` with zero mutations).
    pub fn create_btrfs_snapshot_ipc(
        &self,
        reason: Option<String>,
        caller_uid: u32,
        caller_pid: i32,
    ) -> Result<String> {
        let (settings, dry_run) = self
            .config
            .read()
            .map(|c| (BtrfsSnapshotSettings::from(&c.ransomware), c.general.is_dry_run()))
            .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        let outcome = self
            .btrfs_manager()
            .create_snapshot(&settings, SnapshotKind::Manual, None, dry_run)?;
        let reason_str = reason
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("operator manual snapshot");
        let prefix = if outcome.dry_run { "[dry-run] " } else { "" };
        let action = if outcome.dry_run {
            "would_create_snapshot"
        } else {
            "created_snapshot"
        };
        let msg = format!(
            "{}{} read-only Btrfs snapshot '{}' ({})",
            prefix,
            if outcome.dry_run { "would create" } else { "created" },
            outcome.name,
            outcome.path.display()
        );
        self.publish_event(AegisEvent::new(
            EventSource::AntiRansomware,
            Severity::Info,
            Some(caller_pid.max(0) as u32),
            Some("aegisctl".to_string()),
            msg.clone(),
            serde_json::json!({
                "rule_id": "btrfs_snapshot_manual",
                "action": action,
                "snapshot_name": outcome.name,
                "planned_snapshot_name": outcome.name,
                "snapshot_kind": outcome.kind.as_str(),
                "path": outcome.path.to_string_lossy(),
                "reason": reason_str,
                "pruned": outcome.pruned,
                "would_prune": outcome.would_prune,
                "dry_run": outcome.dry_run,
                "uid": caller_uid,
                "schema": "aegisd_stage7b_btrfs_snapshot_v1",
            }),
        ));
        Ok(msg)
    }

    /// Operator IPC handler for `SnapshotDelete` (honors `mode = "dry-run"` with zero mutations).
    pub fn delete_btrfs_snapshot_ipc(
        &self,
        name: &str,
        caller_uid: u32,
        caller_pid: i32,
    ) -> Result<String> {
        let (settings, dry_run) = self
            .config
            .read()
            .map(|c| (BtrfsSnapshotSettings::from(&c.ransomware), c.general.is_dry_run()))
            .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        let outcome = self
            .btrfs_manager()
            .delete_snapshot(&settings, name, dry_run)?;
        let prefix = if outcome.dry_run { "[dry-run] " } else { "" };
        let action = if outcome.dry_run {
            "would_delete_snapshot"
        } else {
            "deleted_snapshot"
        };
        let msg = format!(
            "{}{} Btrfs snapshot '{}' ({})",
            prefix,
            if outcome.dry_run { "would delete" } else { "deleted" },
            outcome.name,
            outcome.path.display()
        );
        self.publish_event(AegisEvent::new(
            EventSource::AntiRansomware,
            Severity::Medium,
            Some(caller_pid.max(0) as u32),
            Some("aegisctl".to_string()),
            msg.clone(),
            serde_json::json!({
                "rule_id": "btrfs_snapshot_delete",
                "action": action,
                "snapshot_name": outcome.name,
                "path": outcome.path.to_string_lossy(),
                "dry_run": outcome.dry_run,
                "uid": caller_uid,
                "schema": "aegisd_stage7b_btrfs_snapshot_v1",
            }),
        ));
        Ok(msg)
    }

    /// Operator IPC handler for `SnapshotRestoreFile` (honors `mode = "dry-run"` with zero writes).
    pub fn restore_file_from_btrfs_snapshot_ipc(
        &self,
        snapshot_name: &str,
        rel_path: &str,
        caller_uid: u32,
        caller_pid: i32,
    ) -> Result<String> {
        let (settings, dry_run) = self
            .config
            .read()
            .map(|c| (BtrfsSnapshotSettings::from(&c.ransomware), c.general.is_dry_run()))
            .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        let outcome = self.btrfs_manager().restore_file_from_snapshot(
            &settings,
            snapshot_name,
            rel_path,
            dry_run,
        )?;
        let prefix = if outcome.dry_run { "[dry-run] " } else { "" };
        let action = if outcome.dry_run {
            "would_restore_file"
        } else {
            "restored_file"
        };
        let msg = format!(
            "{}{} '{}' from snapshot '{}' to '{}' ({} bytes, reflink={})",
            prefix,
            if outcome.dry_run { "would restore" } else { "restored" },
            outcome.rel_path,
            outcome.snapshot_name,
            outcome.dest_path.display(),
            outcome.bytes_restored,
            outcome.used_reflink
        );
        self.publish_event(AegisEvent::new(
            EventSource::AntiRansomware,
            Severity::Medium,
            Some(caller_pid.max(0) as u32),
            Some("aegisctl".to_string()),
            msg.clone(),
            serde_json::json!({
                "rule_id": "btrfs_snapshot_restore_file",
                "action": action,
                "snapshot_name": outcome.snapshot_name,
                "rel_path": outcome.rel_path,
                "path": outcome.dest_path.to_string_lossy(),
                "bytes_restored": outcome.bytes_restored,
                "used_reflink": outcome.used_reflink,
                "dry_run": outcome.dry_run,
                "uid": caller_uid,
                "schema": "aegisd_stage7b_btrfs_snapshot_v1",
            }),
        ));
        Ok(msg)
    }

    /// Operator IPC handler for read-only `SnapshotRollbackPlan`.
    pub fn rollback_plan_for_btrfs_snapshot(&self, name: &str) -> Result<RollbackPlanDto> {
        let settings = self
            .config
            .read()
            .map(|c| BtrfsSnapshotSettings::from(&c.ransomware))
            .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        self.btrfs_manager().build_rollback_plan(&settings, name)
    }

    /// Returns the current immutable IP reputation snapshot (brief `.read()` + `Arc::clone`, zero file I/O).
    pub fn ip_reputation_snapshot(&self) -> Arc<IpReputationSnapshot> {
        self.ip_reputation
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(IpReputationSnapshot::default()))
    }

    /// Reloads IP reputation feeds + allowlist + live gateway/DNS sets completely OFF-LOCK,
    /// then swaps the `Arc<IpReputationSnapshot>` under a brief `.write()`.
    pub fn reload_ip_reputation(&self, feeds: &[PathBuf], allowlist: &Path) -> (usize, usize) {
        let stamps = snapshot_file_stamps(feeds, allowlist);
        let next = Arc::new(IpReputationSnapshot::load_from_paths(feeds, allowlist));
        let counts = (next.exact_count(), next.cidr_count());
        if let Ok(mut guard) = self.ip_reputation.write() {
            *guard = next;
        }
        if let Ok(mut st) = self.ip_reputation_stamps.lock() {
            *st = stamps;
        }
        counts
    }

    /// Periodic 60 s refresh:
    /// - If any feed/allowlist `FileStamp` changed, reloads feeds off-lock and returns `(true, false)`.
    /// - Otherwise re-reads live system gateways & DNS off-lock; if changed (e.g. Wi-Fi/VPN switch),
    ///   swaps a refreshed snapshot reusing existing `Arc<ParsedFeedData>` (no feed re-parse) and
    ///   returns `(false, true)`.
    pub fn refresh_ip_reputation_periodic(&self) -> (bool, bool) {
        let (feeds, allowlist) = match self.config.read() {
            Ok(c) => (
                c.network.ip_reputation_feeds.clone(),
                c.network.ip_allowlist_path.clone(),
            ),
            Err(_) => return (false, false),
        };

        let cur_stamps = snapshot_file_stamps(&feeds, &allowlist);
        let stamps_changed = self
            .ip_reputation_stamps
            .lock()
            .map(|prev| *prev != cur_stamps)
            .unwrap_or(false);

        if stamps_changed {
            let (exact, cidrs) = self.reload_ip_reputation(&feeds, &allowlist);
            info!(
                exact_ips = exact,
                cidrs,
                "reloaded IP reputation feeds after file change"
            );
            return (true, false);
        }

        let current = self.ip_reputation_snapshot();
        if let Some(refreshed) = current.refresh_live_system_protected() {
            if let Ok(mut guard) = self.ip_reputation.write() {
                *guard = Arc::new(refreshed);
            }
            info!("refreshed IP reputation dynamic gateway/DNS protection sets");
            return (false, true);
        }

        (false, false)
    }

    /// Enqueues a non-blocking `aegis-netd` `BlockIp` job off the eBPF hot path, deduplicating
    /// repeated requests for the same IP within its cooldown window. Never blocks; fails open.
    pub fn enqueue_ip_block(&self, ip: String, timeout_secs: u64, reason: String) -> bool {
        let clamped_timeout = timeout_secs.clamp(
            IP_REPUTATION_BLOCK_TIMEOUT_MIN_SECS,
            IP_REPUTATION_BLOCK_TIMEOUT_MAX_SECS,
        );
        let cooldown = Duration::from_secs(clamped_timeout.min(600));
        let now = Instant::now();

        if let Ok(mut recent) = self.ip_block_recent.lock() {
            if recent.len() > MAX_IP_BLOCK_RECENT_ENTRIES {
                recent.retain(|_, ts| now.saturating_duration_since(*ts) < cooldown);
                if recent.len() > MAX_IP_BLOCK_RECENT_ENTRIES {
                    recent.clear();
                }
            }
            if recent
                .get(&ip)
                .is_some_and(|&ts| now.saturating_duration_since(ts) < cooldown)
            {
                return false;
            }
        }

        let job = IpBlockJob {
            ip: ip.clone(),
            timeout_secs: clamped_timeout,
            reason,
        };
        match self.ip_block_tx.try_send(job) {
            Ok(()) => {
                if let Ok(mut recent) = self.ip_block_recent.lock() {
                    recent.insert(ip, now);
                }
                true
            }
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                let total = self.dropped_ip_block_jobs.fetch_add(1, Ordering::Relaxed) + 1;
                warn!(
                    ip = %dropped.ip,
                    dropped_total = total,
                    "aegis-netd auto-block queue full; dropping block request (failing open)"
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(dropped)) => {
                let total = self.dropped_ip_block_jobs.fetch_add(1, Ordering::Relaxed) + 1;
                warn!(
                    ip = %dropped.ip,
                    dropped_total = total,
                    "aegis-netd auto-block worker closed; dropping block request (failing open)"
                );
                false
            }
        }
    }

    pub fn set_ebpf_status(&self, status: impl Into<String>) {
        if let Ok(mut guard) = self.ebpf_status.write() {
            *guard = status.into();
        }
    }

    pub fn set_ebpf_dropped_by_kind(&self, counts: &[u64; EBPF_EVENT_KIND_MAX]) {
        for (slot, &val) in self.ebpf_dropped_by_kind.iter().zip(counts.iter()) {
            slot.store(val, Ordering::Relaxed);
        }
    }

    pub fn snapshot_ebpf_dropped_by_kind(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (idx, slot) in self.ebpf_dropped_by_kind.iter().enumerate() {
            let count = slot.load(Ordering::Relaxed);
            if count > 0 {
                out.insert(ebpf_event_kind_name(idx as u32), count);
            }
        }
        out
    }

    /// Records one event dropped or shed at the userspace single-FIFO eBPF event queue.
    pub fn record_ebpf_userspace_drop(&self, kind: u32, is_tier3: bool) {
        self.ebpf_userspace_dropped_events
            .fetch_add(1, Ordering::Relaxed);
        let slot_idx = if (kind as usize) < EBPF_EVENT_KIND_MAX {
            kind as usize
        } else {
            0
        };
        self.ebpf_userspace_dropped_by_kind[slot_idx].fetch_add(1, Ordering::Relaxed);
        if is_tier3 {
            self.ebpf_userspace_tier3_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns a map of non-zero per-kind userspace eBPF queue drop counts keyed by canonical kind name.
    pub fn snapshot_ebpf_userspace_dropped_by_kind(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (idx, slot) in self.ebpf_userspace_dropped_by_kind.iter().enumerate() {
            let count = slot.load(Ordering::Relaxed);
            if count > 0 {
                out.insert(ebpf_event_kind_name(idx as u32), count);
            }
        }
        out
    }

    /// Returns the current immutable in-memory allowlist snapshot without locking SQLite.
    pub fn allowlist_snapshot(&self) -> Arc<AllowlistSnapshot> {
        self.allowlist_snapshot
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(AllowlistSnapshot::default()))
    }

    /// Reloads the in-memory allowlist snapshot from SQLite. Must NOT be called while holding `self.db`.
    pub fn refresh_allowlist_snapshot(&self) {
        let entries = match self.db.lock() {
            Ok(db) => match db.list_allowlist() {
                Ok(e) => e,
                Err(err) => {
                    warn!(error = %err, "failed to refresh allowlist snapshot from SQLite");
                    return;
                }
            },
            Err(_) => return,
        };
        let next = Arc::new(AllowlistSnapshot::from_entries(&entries));
        if let Ok(mut guard) = self.allowlist_snapshot.write() {
            *guard = next;
        }
    }

    /// Flushes any buffered lines in the persistent JSONL writer to disk.
    pub fn flush_jsonl(&self) {
        if let Ok(mut guard) = self.jsonl_writer.lock() {
            if let Some(ref mut writer) = *guard {
                if let Err(err) = writer.flush() {
                    error!(error = %err, "failed to flush buffered JSONL writer");
                }
            }
        }
    }

    fn append_jsonl(&self, event: &AegisEvent, flush_now: bool) {
        if let Ok(mut guard) = self.jsonl_writer.lock() {
            if guard.is_none() {
                if let Ok(cfg) = self.config.read() {
                    *guard = JsonlWriter::open(
                        &cfg.database.event_log_path,
                        cfg.database.event_log_max_size_mb,
                        cfg.database.event_log_max_files,
                    )
                    .ok();
                }
            }
            if let Some(ref mut writer) = *guard {
                if let Err(err) = writer.append_event(event, flush_now) {
                    error!(error = %err, "failed to append event to buffered JSONL writer");
                }
            }
        }
    }

    /// Publishes an event into the bounded in-memory ring buffer, size-rotated `events.jsonl`,
    /// live broadcast subscribers, and (if `event.is_alert()`) the SQLite `events` table.
    /// Also feeds `EbpfSensor` events through the Stage 4 `BehaviorEngine`.
    pub fn publish_event(&self, event: AegisEvent) {
        self.publish_event_with_flush(event, true);
    }

    /// Batch-friendly variant used by the single eBPF processing thread: buffers non-alert
    /// JSONL writes in `BufWriter` until the caller invokes `flush_jsonl()`, while still
    /// flushing immediately for alerts.
    pub fn publish_event_buffered(&self, event: AegisEvent) {
        self.publish_event_with_flush(event, false);
    }

    fn publish_event_with_flush(&self, event: AegisEvent, flush_jsonl: bool) {
        self.store_and_broadcast_single_event(event.clone(), flush_jsonl);

        if event.source == EventSource::EbpfSensor {
            if self.is_event_allowlisted(&event) {
                return;
            }
            let dry_run = self
                .config
                .read()
                .map(|c| c.general.is_dry_run())
                .unwrap_or(true);

            // Step 1: Pure in-memory rule & score evaluation under brief `behavior` lock (ZERO IO/syscalls).
            let pending_hits = self
                .behavior
                .write()
                .map(|mut eng| eng.evaluate_rules_only(&event, dry_run, true))
                .unwrap_or_default();

            for pending in pending_hits {
                let (hit, alert_ev) = if let Some(ctx) = pending.pending_action.clone() {
                    // Step 2 (outside all locks): read logind graphical leaders once for this action.
                    let logind_leaders = (self.logind_leaders_provider)();

                    // Step 3 (brief `suspended_trees` lock): collect any existing members on Kill escalation.
                    let existing_members = if ctx.kind == TreeActionKind::Kill {
                        self.suspended_trees
                            .lock()
                            .ok()
                            .and_then(|map| map.get(&ctx.tree_id).map(|t| t.members.clone()))
                    } else {
                        None
                    };

                    // Step 4 (brief `proc_tree` lock, pure in-memory): collect & vet subtree members.
                    let (targets, protected_skipped) = self
                        .proc_tree
                        .lock()
                        .map(|tree| {
                            collect_unprotected_tree_targets(
                                &ctx,
                                &*tree,
                                &logind_leaders,
                                existing_members.as_deref(),
                            )
                        })
                        .unwrap_or_default();

                    // Step 5 (outside ALL locks): execute verified pidfd signaling (or dry-run simulation).
                    let mut outcome = execute_tree_signal_plan(
                        ctx.kind,
                        &targets,
                        protected_skipped,
                        ctx.dry_run,
                        ctx.execute_actions,
                        self.signaler.as_ref(),
                    );

                    // Step 5b (enforce Suspend only, outside ALL locks): second sweep over direct children
                    // of newly-stopped parents to catch any child forked before SIGSTOP landed.
                    if !ctx.dry_run
                        && ctx.execute_actions
                        && ctx.kind == TreeActionKind::Suspend
                        && outcome.should_track_suspended
                        && self.enable_proc_child_sweep
                    {
                        let mut known: HashSet<(u32, u64)> = outcome
                            .signaled_members
                            .iter()
                            .map(|m| (m.pid, m.start_time_ns))
                            .collect();
                        let stopped_pids: Vec<u32> =
                            outcome.signaled_members.iter().map(|m| m.pid).collect();
                        let mut raw_children = Vec::new();
                        for ppid in stopped_pids {
                            raw_children.extend(read_proc_direct_children(ppid));
                        }
                        if !raw_children.is_empty() {
                            let mut new_targets = Vec::new();
                            if let Ok(tree) = self.proc_tree.lock() {
                                for (cpid, cstart, ccomm, cexe) in raw_children {
                                    if !known.insert((cpid, cstart)) {
                                        continue;
                                    }
                                    let ckey = ProcessKey {
                                        pid: cpid,
                                        start_time_ns: cstart,
                                    };
                                    let (exe_deleted, host_inode_matches, rpm_pkg, rpm_ver) = tree
                                        .get_node(ckey)
                                        .or_else(|| {
                                            tree.latest_key_for_pid(cpid)
                                                .and_then(|lk| tree.get_node(lk))
                                        })
                                        .map(|n| {
                                            (
                                                n.identity.exe_deleted,
                                                n.identity.host_inode_matches,
                                                n.identity.rpm_package.clone(),
                                                n.identity.rpm_verified,
                                            )
                                        })
                                        .unwrap_or((
                                            cexe.ends_with(" (deleted)"),
                                            !cexe.ends_with(" (deleted)"),
                                            None,
                                            false,
                                        ));
                                    if check_protected_process(
                                        ckey,
                                        &cexe,
                                        exe_deleted,
                                        host_inode_matches,
                                        rpm_pkg.as_deref(),
                                        rpm_ver,
                                        &[],
                                        &logind_leaders,
                                        &*tree,
                                    )
                                    .is_some()
                                    {
                                        outcome.protected_skipped += 1;
                                        continue;
                                    }
                                    new_targets.push(SuspendedProcessDto {
                                        pid: cpid,
                                        start_time_ns: cstart,
                                        start_time_from_proc: true,
                                        comm: ccomm,
                                        exe_path: cexe,
                                    });
                                }
                            }
                            for child in new_targets {
                                if let Ok(SignalOutcome::Sent) = self.signaler.send_signal(
                                    child.pid,
                                    child.start_time_ns,
                                    child.start_time_from_proc,
                                    libc::SIGSTOP,
                                ) {
                                    outcome.signaled_members.push(child);
                                }
                            }
                        }
                    }

                    // Step 6 (brief `suspended_trees` lock): record or clear tracked suspended tree.
                    if outcome.should_track_suspended && !outcome.signaled_members.is_empty() {
                        let root_member = &outcome.signaled_members[0];
                        let record = SuspendedTreeDto {
                            tree_id: ctx.tree_id,
                            root_pid: root_member.pid,
                            root_start_time_ns: root_member.start_time_ns,
                            root_exe: if !root_member.exe_path.is_empty() {
                                root_member.exe_path.clone()
                            } else {
                                pending.hit.target_exe.clone()
                            },
                            members: outcome.signaled_members.clone(),
                            protected_skipped: outcome.protected_skipped,
                            rule_id: pending.hit.rule_id.clone(),
                            alert_id: pending.hit.alert_id.clone(),
                            score: pending.hit.cumulative_score,
                            suspended_at: Utc::now(),
                            kept_suspended: false,
                            dry_run: ctx.dry_run,
                        };
                        if let Ok(mut map) = self.suspended_trees.lock() {
                            if let Some(existing) = map.get_mut(&ctx.tree_id) {
                                // Never overwrite a genuinely frozen tree with a dry-run record.
                                if existing.dry_run || !record.dry_run {
                                    let kept = existing.kept_suspended;
                                    let mut merged = record;
                                    merged.kept_suspended = kept;
                                    *existing = merged;
                                }
                            } else {
                                if map.len() >= MAX_SUSPENDED_TREES {
                                    if let Some(oldest_key) = map
                                        .iter()
                                        .min_by_key(|(_, v)| v.suspended_at)
                                        .map(|(k, _)| *k)
                                    {
                                        map.remove(&oldest_key);
                                    }
                                }
                                map.insert(ctx.tree_id, record);
                            }
                        }
                    } else if outcome.should_clear_suspended {
                        if let Ok(mut map) = self.suspended_trees.lock() {
                            if ctx.dry_run {
                                // Mode-switch safety: dry-run auto-kill never clears a genuinely frozen tree.
                                if map.get(&ctx.tree_id).is_some_and(|e| e.dry_run) {
                                    map.remove(&ctx.tree_id);
                                }
                            } else {
                                map.remove(&ctx.tree_id);
                            }
                        }
                    }

                    let persist_pids: Option<Vec<u32>> =
                        if !ctx.dry_run && outcome.action == "suspend" {
                            Some(outcome.signaled_members.iter().map(|m| m.pid).collect())
                        } else {
                            None
                        };
                    let (final_hit, final_ev) = finalize_hit_with_action(
                        pending,
                        outcome.action,
                        persist_pids.as_deref(),
                    );
                    if let Ok(mut eng) = self.behavior.write() {
                        eng.record_explain_hit(final_hit.clone());
                    }
                    (final_hit, final_ev)
                } else {
                    (pending.hit, pending.alert_event)
                };

                let is_repeat = self.store_and_broadcast_single_event(alert_ev, true).is_some();
                if !is_repeat {
                    self.enqueue_alert_snapshot(hit);
                }
            }
        }
    }

    fn store_and_broadcast_single_event(
        &self,
        mut event: AegisEvent,
        flush_jsonl: bool,
    ) -> Option<u64> {
        let dedup_window_secs = self
            .config
            .read()
            .map(|c| c.database.alert_dedup_window_secs)
            .unwrap_or(600);

        let mut dedup_repeat: Option<(String, u64, DateTime<Utc>)> = None;
        if dedup_window_secs > 0 {
            if let Some(key) = extract_alert_dedup_key(&event) {
                if let Ok(mut map) = self.alert_dedup.lock() {
                    if map.len() > MAX_ALERT_DEDUP_ENTRIES {
                        let win = dedup_window_secs as i64;
                        map.retain(|_, v| (event.timestamp - v.first_seen).num_seconds() < win);
                        if map.len() > MAX_ALERT_DEDUP_ENTRIES {
                            map.clear();
                        }
                    }
                    let within_window = map.get(&key).is_some_and(|entry| {
                        let elapsed = (event.timestamp - entry.first_seen).num_seconds();
                        elapsed >= 0 && elapsed < dedup_window_secs as i64
                    });
                    if within_window {
                        if let Some(entry) = map.get_mut(&key) {
                            entry.repeat_count = entry.repeat_count.saturating_add(1);
                            entry.last_seen = event.timestamp;
                            dedup_repeat = Some((
                                entry.alert_id.clone(),
                                entry.repeat_count,
                                entry.last_seen,
                            ));
                        }
                    } else {
                        map.insert(
                            key,
                            AlertDedupEntry {
                                alert_id: event.id.clone(),
                                first_seen: event.timestamp,
                                last_seen: event.timestamp,
                                repeat_count: 1,
                            },
                        );
                        if let Some(obj) = event.details.as_object_mut() {
                            obj.insert("repeat_count".to_string(), serde_json::json!(1u64));
                            obj.insert(
                                "last_seen".to_string(),
                                serde_json::json!(event.timestamp.to_rfc3339()),
                            );
                        }
                    }
                }
            }
        }

        if let Some((ref orig_alert_id, repeat_count, last_seen)) = dedup_repeat {
            self.deduplicated_alerts_count
                .fetch_add(1, Ordering::Relaxed);
            if let Some(obj) = event.details.as_object_mut() {
                obj.insert("repeat_count".to_string(), serde_json::json!(repeat_count));
                obj.insert(
                    "last_seen".to_string(),
                    serde_json::json!(last_seen.to_rfc3339()),
                );
                obj.insert(
                    "dedup_of_alert_id".to_string(),
                    serde_json::json!(orig_alert_id),
                );
            }
        }

        if event.is_alert() {
            if let Some((ref orig_alert_id, repeat_count, _)) = dedup_repeat {
                debug!(
                    event_id = %event.id,
                    dedup_of_alert_id = %orig_alert_id,
                    repeat_count,
                    source = event.source.as_str(),
                    severity = event.severity.as_str(),
                    pid = event.pid,
                    summary = %event.summary,
                    "aegis security alert (deduplicated repeat)"
                );
            } else {
                info!(
                    event_id = %event.id,
                    source = event.source.as_str(),
                    severity = event.severity.as_str(),
                    pid = event.pid,
                    summary = %event.summary,
                    "aegis security alert"
                );
            }
        }

        if let Ok(mut ring) = self.recent_events.lock() {
            if ring.len() >= self.memory_event_cap {
                ring.pop_front();
            }
            ring.push_back(event.clone());
        }

        // Only acquire `self.db` when SQLite actually needs a write (alerts); raw sensor telemetry
        // never contends with SQLite / fanotify / retention locks.
        if event.is_alert() {
            match self.db.lock() {
                Ok(db) => {
                    if let Some((ref orig_alert_id, repeat_count, last_seen)) = dedup_repeat {
                        match db.update_alert_dedup_repeat(orig_alert_id, repeat_count, last_seen) {
                            Ok(true) => {}
                            Ok(false) => {
                                if let Err(err) = db.insert_alert_if_alert(&event) {
                                    error!(error = %err, "failed to persist alert to SQLite");
                                }
                            }
                            Err(err) => {
                                error!(error = %err, "failed to update deduplicated alert row in SQLite");
                            }
                        }
                    } else if let Err(err) = db.insert_alert_if_alert(&event) {
                        error!(error = %err, "failed to persist alert to SQLite");
                    }
                }
                Err(err) => {
                    error!(error = %err, "database mutex poisoned while recording alert");
                }
            }
        }

        // Write JSONL through the decoupled persistent buffered writer (flush immediately on alerts).
        self.append_jsonl(&event, flush_jsonl || event.is_alert());

        let _ = self.event_tx.send(event);
        dedup_repeat.map(|(_, count, _)| count)
    }

    /// Publishes an alert-only Stage 6c connect-pattern anomaly (`c2_beaconing`, `port_scan`, `host_sweep`).
    /// Never invokes `aegis-netd` or signals any process (even in `enforce` mode).
    pub fn publish_connect_anomaly(
        &self,
        pid: u32,
        comm: &str,
        exe_path: &str,
        hit: &ConnectAnomalyHit,
        dry_run: bool,
    ) {
        let prefix = if dry_run { "[dry-run] " } else { "" };
        let kind = hit.anomaly_kind();
        let (summary, details) = match hit {
            ConnectAnomalyHit::Beaconing {
                dest_ip,
                dest_port,
                sample_count,
                median_interval_secs,
                cv,
            } => (
                format!(
                    "{}Network anomaly (c2_beaconing): {} (pid={}) -> {}:{} ({} connects, median={:.1}s, cv={:.3})",
                    prefix, comm, pid, dest_ip, dest_port, sample_count, median_interval_secs, cv
                ),
                serde_json::json!({
                    "action": "network_anomaly",
                    "rule_id": format!("net_anomaly:{}", kind),
                    "anomaly_kind": kind,
                    "pid": pid,
                    "comm": comm,
                    "exe_path": exe_path,
                    "dest_ip": dest_ip.to_string(),
                    "dest_port": dest_port,
                    "sample_count": sample_count,
                    "median_interval_secs": median_interval_secs,
                    "cv": cv,
                    "dry_run": dry_run,
                    "schema": "aegisd_stage6c_net_anomaly_v1",
                }),
            ),
            ConnectAnomalyHit::PortScan {
                dest_ip,
                distinct_ports,
                window_secs,
            } => (
                format!(
                    "{}Network anomaly (port_scan): {} (pid={}) probed {} distinct ports on {} in {}s",
                    prefix, comm, pid, distinct_ports, dest_ip, window_secs
                ),
                serde_json::json!({
                    "action": "network_anomaly",
                    "rule_id": format!("net_anomaly:{}", kind),
                    "anomaly_kind": kind,
                    "pid": pid,
                    "comm": comm,
                    "exe_path": exe_path,
                    "dest_ip": dest_ip.to_string(),
                    "distinct_count": distinct_ports,
                    "window_secs": window_secs,
                    "dry_run": dry_run,
                    "schema": "aegisd_stage6c_net_anomaly_v1",
                }),
            ),
            ConnectAnomalyHit::HostSweep {
                dest_port,
                distinct_hosts,
                window_secs,
            } => (
                format!(
                    "{}Network anomaly (host_sweep): {} (pid={}) probed {} distinct hosts on port {} in {}s",
                    prefix, comm, pid, distinct_hosts, dest_port, window_secs
                ),
                serde_json::json!({
                    "action": "network_anomaly",
                    "rule_id": format!("net_anomaly:{}", kind),
                    "anomaly_kind": kind,
                    "pid": pid,
                    "comm": comm,
                    "exe_path": exe_path,
                    "dest_port": dest_port,
                    "distinct_count": distinct_hosts,
                    "window_secs": window_secs,
                    "dry_run": dry_run,
                    "schema": "aegisd_stage6c_net_anomaly_v1",
                }),
            ),
        };

        self.publish_event(AegisEvent::new(
            EventSource::NetworkDefense,
            Severity::High,
            Some(pid),
            Some(comm.to_string()),
            summary,
            details,
        ));
    }

    /// Publishes an alert-only Stage 6c passive ARP anomaly (`arp_gateway_mac_change`, `arp_duplicate_mac`).
    /// Never mutates `nftables` or blocks gateway/LAN IPs.
    pub fn publish_arp_anomaly(&self, hit: &ArpAnomalyHit, dry_run: bool) {
        let prefix = if dry_run { "[dry-run] " } else { "" };
        let kind = hit.anomaly_kind();
        let (summary, details) = match hit {
            ArpAnomalyHit::GatewayMacChange {
                interface,
                gateway_ip,
                old_mac,
                new_mac,
            } => (
                format!(
                    "{}Network anomaly (arp_gateway_mac_change): gateway {} on {} changed MAC {} -> {}",
                    prefix, gateway_ip, interface, old_mac, new_mac
                ),
                serde_json::json!({
                    "action": "network_anomaly",
                    "rule_id": format!("net_anomaly:{}", kind),
                    "anomaly_kind": kind,
                    "interface": interface,
                    "gateway_ip": gateway_ip.to_string(),
                    "dest_ip": gateway_ip.to_string(),
                    "old_mac": old_mac,
                    "new_mac": new_mac,
                    "dry_run": dry_run,
                    "schema": "aegisd_stage6c_net_anomaly_v1",
                }),
            ),
            ArpAnomalyHit::DuplicateMac {
                interface,
                mac,
                duplicate_ips,
            } => {
                let ip_list: Vec<String> = duplicate_ips.iter().map(|ip| ip.to_string()).collect();
                (
                    format!(
                        "{}Network anomaly (arp_duplicate_mac): MAC {} claimed by multiple IPs on {} ({})",
                        prefix,
                        mac,
                        interface,
                        ip_list.join(", ")
                    ),
                    serde_json::json!({
                        "action": "network_anomaly",
                        "rule_id": format!("net_anomaly:{}", kind),
                        "anomaly_kind": kind,
                        "interface": interface,
                        "mac": mac,
                        "duplicate_ips": ip_list,
                        "dry_run": dry_run,
                        "schema": "aegisd_stage6c_net_anomaly_v1",
                    }),
                )
            }
        };

        self.publish_event(AegisEvent::new(
            EventSource::NetworkDefense,
            Severity::High,
            None,
            Some("aegisd-arp".to_string()),
            summary,
            details,
        ));
    }

    /// Stage 7b pre-incident Btrfs snapshot hook invoked on critical Stage 7a ransomware triggers.
    /// - Runs strictly non-blocking off the fanotify hot path via `btrfs_job_tx` (`try_send`).
    /// - Cooldown-guarded (`btrfs_incident_cooldown_secs`) to prevent snapshot storms.
    /// - In `mode = "dry-run"`: keeps `snapshot_id = None` on the incident event while emitting a
    ///   `[dry-run]` `would_create_snapshot` audit event carrying `planned_snapshot_name` (ZERO btrfs calls).
    /// - In `mode = "enforce"`: enqueues read-only incident snapshot creation and returns `Some(snapshot_id)`.
    fn trigger_ransomware_snapshot_hook(&self, incident: &RansomwareIncident) -> Option<String> {
        let (settings, dry_run) = self
            .config
            .read()
            .map(|c| (BtrfsSnapshotSettings::from(&c.ransomware), c.general.is_dry_run()))
            .ok()?;

        if !settings.enabled {
            return None;
        }
        if !self.probe_btrfs_host().is_available() {
            return None;
        }

        let now_ms = self.started_at.elapsed().as_millis() as u64;
        let cooldown_ms = settings.incident_cooldown_secs.saturating_mul(1_000);
        if let Ok(mut guard) = self.btrfs_incident_last_ms.lock() {
            if let Some(prev_ms) = *guard {
                if now_ms >= prev_ms && now_ms - prev_ms < cooldown_ms {
                    return None;
                }
            }
            *guard = Some(now_ms);
        }

        let planned_name = generate_snapshot_name(SnapshotKind::Incident);
        let reason = format!(
            "ransomware incident {} (pid={}, tree={})",
            incident.rule_id(),
            incident.pid(),
            incident.tree_id()
        );

        if dry_run {
            // Validate disk-space guard without mutating anything, emit `[dry-run]` audit event,
            // and keep `snapshot_id = None` on the incident event so `snapshot_id` always refers
            // strictly to a real snapshot or `None`.
            let mgr = self.btrfs_manager();
            let space_ok = mgr.check_disk_space(&settings).is_ok();
            let dest_path = settings.snapshot_dir.join(&planned_name);
            self.publish_event(AegisEvent::new(
                EventSource::AntiRansomware,
                Severity::Info,
                Some(incident.pid()),
                Some(incident.comm().to_string()),
                format!(
                    "[dry-run] Would create read-only Btrfs incident snapshot '{}' ({}, disk_space_ok={})",
                    planned_name, reason, space_ok
                ),
                serde_json::json!({
                    "rule_id": "btrfs_snapshot_incident",
                    "action": "would_create_snapshot",
                    "planned_snapshot_name": planned_name,
                    "snapshot_kind": "incident",
                    "path": dest_path.to_string_lossy(),
                    "reason": reason,
                    "disk_space_ok": space_ok,
                    "dry_run": true,
                    "schema": "aegisd_stage7b_btrfs_snapshot_v1",
                }),
            ));
            return None;
        }

        let job = BtrfsSnapshotJob {
            kind: SnapshotKind::Incident,
            explicit_name: Some(planned_name.clone()),
            reason,
            dry_run: false,
        };
        match self.btrfs_job_tx.try_send(job) {
            Ok(()) => Some(planned_name),
            Err(err) => {
                warn!(
                    snapshot = %planned_name,
                    error = %err,
                    "Btrfs incident snapshot queue full/closed; continuing fail-open"
                );
                None
            }
        }
    }

    /// Handles a Stage 7a anti-ransomware incident (`CanaryTamper`, `HighEntropyMassWrite`, `MassRenameBurst`):
    /// - `mode = "dry-run"`: emits a `Severity::Critical` alert (`action = "would_suspend_tree"`,
    ///   `requires_operator_action = false`, `persistent_notification = false`) with ZERO process signals.
    /// - `mode = "enforce"`: suspends the unprotected process tree via verified `pidfd` `SIGSTOP`
    ///   (plus direct-child sweep), skips all protected system/session processes, tracks the tree in
    ///   `suspended_trees`, and emits a persistent operator-actionable `Severity::Critical` alert.
    pub fn handle_ransomware_incident(&self, incident: &RansomwareIncident) -> AegisEvent {
        let dry_run = self
            .config
            .read()
            .map(|c| c.general.is_dry_run())
            .unwrap_or(true);

        let pid = incident.pid();
        let tree_id = incident.tree_id();
        let comm = incident.comm().to_string();
        let exe_path = incident.exe_path().to_string();

        // Step 1 (brief `proc_tree` lock): resolve trigger identity + lineage.
        let (trigger_key, trigger_ident, trigger_lineage) = if let Ok(mut tree) = self.proc_tree.lock()
        {
            if let Some(key) = tree.latest_key_for_pid(pid) {
                let ident = tree
                    .get_node(key)
                    .map(|n| n.identity.clone())
                    .unwrap_or_default();
                let lineage = tree.resolve_full_lineage(key);
                (key, ident, lineage)
            } else {
                (
                    ProcessKey {
                        pid,
                        start_time_ns: 0,
                    },
                    crate::proc_tree::ExeIdentity {
                        exe_path: exe_path.clone(),
                        exe_deleted: exe_path.ends_with(" (deleted)"),
                        host_inode_matches: !exe_path.ends_with(" (deleted)"),
                        ..Default::default()
                    },
                    Vec::new(),
                )
            }
        } else {
            (
                ProcessKey {
                    pid,
                    start_time_ns: 0,
                },
                crate::proc_tree::ExeIdentity::default(),
                Vec::new(),
            )
        };

        let ctx = PendingActionContext {
            kind: TreeActionKind::Suspend,
            tree_id,
            trigger_key,
            trigger_comm: comm.clone(),
            trigger_exe: if !trigger_ident.exe_path.is_empty() {
                trigger_ident.exe_path.clone()
            } else {
                exe_path.clone()
            },
            trigger_exe_deleted: trigger_ident.exe_deleted,
            trigger_host_inode_matches: trigger_ident.host_inode_matches,
            trigger_rpm_package: trigger_ident.rpm_package.clone(),
            trigger_rpm_verified: trigger_ident.rpm_verified,
            trigger_lineage,
            dry_run,
            execute_actions: true,
        };

        // Step 2 (outside all locks): read logind graphical leaders once.
        let logind_leaders = (self.logind_leaders_provider)();

        // Step 3 (brief `proc_tree` lock, pure in-memory): collect & vet unprotected subtree members.
        let (targets, protected_skipped) = self
            .proc_tree
            .lock()
            .map(|tree| collect_unprotected_tree_targets(&ctx, &*tree, &logind_leaders, None))
            .unwrap_or_default();

        // Step 4 (outside ALL locks): execute verified pidfd `SIGSTOP` in enforce, or 0 signals in dry-run.
        let mut outcome = execute_tree_signal_plan(
            TreeActionKind::Suspend,
            &targets,
            protected_skipped,
            dry_run,
            true,
            self.signaler.as_ref(),
        );

        // Step 4b (enforce Suspend only, outside ALL locks): direct-child second sweep.
        if !dry_run
            && outcome.should_track_suspended
            && self.enable_proc_child_sweep
        {
            let mut known: HashSet<(u32, u64)> = outcome
                .signaled_members
                .iter()
                .map(|m| (m.pid, m.start_time_ns))
                .collect();
            let stopped_pids: Vec<u32> =
                outcome.signaled_members.iter().map(|m| m.pid).collect();
            let mut raw_children = Vec::new();
            for ppid in stopped_pids {
                raw_children.extend(read_proc_direct_children(ppid));
            }
            if !raw_children.is_empty() {
                let mut new_targets = Vec::new();
                if let Ok(tree) = self.proc_tree.lock() {
                    for (cpid, cstart, ccomm, cexe) in raw_children {
                        if !known.insert((cpid, cstart)) {
                            continue;
                        }
                        let ckey = ProcessKey {
                            pid: cpid,
                            start_time_ns: cstart,
                        };
                        let (exe_deleted, host_inode_matches, rpm_pkg, rpm_ver) = tree
                            .get_node(ckey)
                            .or_else(|| {
                                tree.latest_key_for_pid(cpid)
                                    .and_then(|lk| tree.get_node(lk))
                            })
                            .map(|n| {
                                (
                                    n.identity.exe_deleted,
                                    n.identity.host_inode_matches,
                                    n.identity.rpm_package.clone(),
                                    n.identity.rpm_verified,
                                )
                            })
                            .unwrap_or((
                                cexe.ends_with(" (deleted)"),
                                !cexe.ends_with(" (deleted)"),
                                None,
                                false,
                            ));
                        if check_protected_process(
                            ckey,
                            &cexe,
                            exe_deleted,
                            host_inode_matches,
                            rpm_pkg.as_deref(),
                            rpm_ver,
                            &[],
                            &logind_leaders,
                            &*tree,
                        )
                        .is_some()
                        {
                            outcome.protected_skipped += 1;
                            continue;
                        }
                        new_targets.push(SuspendedProcessDto {
                            pid: cpid,
                            start_time_ns: cstart,
                            start_time_from_proc: true,
                            comm: ccomm,
                            exe_path: cexe,
                        });
                    }
                }
                for child in new_targets {
                    if let Ok(SignalOutcome::Sent) = self.signaler.send_signal(
                        child.pid,
                        child.start_time_ns,
                        child.start_time_from_proc,
                        libc::SIGSTOP,
                    ) {
                        outcome.signaled_members.push(child);
                    }
                }
            }
        }

        let snapshot_id = self.trigger_ransomware_snapshot_hook(incident);
        let event_id = uuid::Uuid::new_v4().to_string();

        // Step 5 (brief `suspended_trees` lock): track suspended tree in enforce (and dry-run simulation).
        if outcome.should_track_suspended && !outcome.signaled_members.is_empty() {
            let root_member = &outcome.signaled_members[0];
            let record = SuspendedTreeDto {
                tree_id,
                root_pid: root_member.pid,
                root_start_time_ns: root_member.start_time_ns,
                root_exe: if !root_member.exe_path.is_empty() {
                    root_member.exe_path.clone()
                } else {
                    ctx.trigger_exe.clone()
                },
                members: outcome.signaled_members.clone(),
                protected_skipped: outcome.protected_skipped,
                rule_id: incident.rule_id().to_string(),
                alert_id: event_id.clone(),
                score: 100.0,
                suspended_at: Utc::now(),
                kept_suspended: false,
                dry_run,
            };
            if let Ok(mut map) = self.suspended_trees.lock() {
                if let Some(existing) = map.get_mut(&tree_id) {
                    // Mode-switch safety: never overwrite a genuinely frozen tree with a dry-run record.
                    if existing.dry_run || !record.dry_run {
                        let kept = existing.kept_suspended;
                        let mut merged = record;
                        merged.kept_suspended = kept;
                        *existing = merged;
                    }
                } else {
                    if map.len() >= MAX_SUSPENDED_TREES {
                        if let Some(oldest_key) = map
                            .iter()
                            .min_by_key(|(_, v)| v.suspended_at)
                            .map(|(k, _)| *k)
                        {
                            map.remove(&oldest_key);
                        }
                    }
                    map.insert(tree_id, record);
                }
            }
        }

        let (action_str, requires_operator_action, persistent_notification, signaled_pids) =
            if dry_run {
                let act = if targets.is_empty() && outcome.protected_skipped > 0 {
                    outcome.action.clone()
                } else {
                    "would_suspend_tree".to_string()
                };
                (act, false, false, Vec::new())
            } else {
                let suspended_any =
                    outcome.action == "suspend" && !outcome.signaled_members.is_empty();
                let pids: Vec<u32> = if suspended_any {
                    outcome.signaled_members.iter().map(|m| m.pid).collect()
                } else {
                    Vec::new()
                };
                (outcome.action.clone(), suspended_any, suspended_any, pids)
            };

        let prefix = if dry_run { "[dry-run] " } else { "" };
        let (summary, mut details) = match incident {
            RansomwareIncident::CanaryTamper {
                canary_path,
                trigger_kind,
                reason,
                ..
            } => (
                format!(
                    "{}Anti-ransomware canary tamper ({}): {} (pid={}, tree={}) touched {} — {}",
                    prefix,
                    action_str,
                    comm,
                    pid,
                    tree_id,
                    canary_path.display(),
                    reason
                ),
                serde_json::json!({
                    "incident_kind": "canary_tamper",
                    "canary_path": canary_path.to_string_lossy(),
                    "path": canary_path.to_string_lossy(),
                    "trigger_kind": trigger_kind,
                    "reason": reason,
                }),
            ),
            RansomwareIncident::HighEntropyMassWrite {
                distinct_files,
                high_entropy_files,
                max_entropy,
                window_secs,
                sample_paths,
                ..
            } => (
                format!(
                    "{}Anti-ransomware mass-write burst ({}): {} (pid={}, tree={}) wrote {} files ({} high-entropy, max H={:.2}) in {}s",
                    prefix,
                    action_str,
                    comm,
                    pid,
                    tree_id,
                    distinct_files,
                    high_entropy_files,
                    max_entropy,
                    window_secs
                ),
                serde_json::json!({
                    "incident_kind": "high_entropy_mass_write",
                    "distinct_files": distinct_files,
                    "high_entropy_files": high_entropy_files,
                    "max_entropy": max_entropy,
                    "window_secs": window_secs,
                    "sample_paths": sample_paths,
                }),
            ),
            RansomwareIncident::MassRenameBurst {
                distinct_renames,
                window_secs,
                sample_renames,
                ..
            } => (
                format!(
                    "{}Anti-ransomware mass-rename burst ({}): {} (pid={}, tree={}) renamed {} files with extension changes in {}s",
                    prefix,
                    action_str,
                    comm,
                    pid,
                    tree_id,
                    distinct_renames,
                    window_secs
                ),
                serde_json::json!({
                    "incident_kind": "mass_rename_burst",
                    "distinct_renames": distinct_renames,
                    "window_secs": window_secs,
                    "sample_renames": sample_renames,
                }),
            ),
        };

        if let Some(obj) = details.as_object_mut() {
            obj.insert("rule_id".to_string(), serde_json::json!(incident.rule_id()));
            obj.insert("action".to_string(), serde_json::json!(action_str));
            obj.insert("dry_run".to_string(), serde_json::json!(dry_run));
            obj.insert(
                "requires_operator_action".to_string(),
                serde_json::json!(requires_operator_action),
            );
            obj.insert(
                "persistent_notification".to_string(),
                serde_json::json!(persistent_notification),
            );
            obj.insert("tree_id".to_string(), serde_json::json!(tree_id));
            obj.insert("target_pid".to_string(), serde_json::json!(pid));
            obj.insert("target_comm".to_string(), serde_json::json!(comm));
            obj.insert("target_exe".to_string(), serde_json::json!(ctx.trigger_exe));
            obj.insert("exe_path".to_string(), serde_json::json!(ctx.trigger_exe));
            obj.insert("signaled_pids".to_string(), serde_json::json!(signaled_pids));
            obj.insert(
                "protected_skipped".to_string(),
                serde_json::json!(outcome.protected_skipped),
            );
            obj.insert("snapshot_id".to_string(), serde_json::json!(snapshot_id));
            obj.insert(
                "schema".to_string(),
                serde_json::json!("aegisd_stage7a_ransomware_v1"),
            );
        }

        let mut event = AegisEvent::new(
            EventSource::AntiRansomware,
            Severity::Critical,
            Some(pid),
            Some(comm),
            summary,
            details,
        );
        event.id = event_id;
        self.publish_event(event.clone());
        event
    }

    fn is_event_allowlisted(&self, event: &AegisEvent) -> bool {
        let snap = self.allowlist_snapshot();
        if let Some(path) = event.details.get("path").and_then(|v| v.as_str()) {
            let sha_opt = event.details.get("sha256").and_then(|v| v.as_str());
            if !path.is_empty() && snap.is_path_or_hash_allowlisted(path, sha_opt) {
                return true;
            }
        }

        // Also honor exe_path and rpm_package allowlist entries on eBPF events (such as
        // `mprotect_exec` / `mmap_exec` which carry `exe_path` rather than `path`), strictly
        // requiring a non-deleted, host-inode-matching executable (never `comm`).
        let exe_deleted = event
            .details
            .get("exe_deleted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let host_inode_matches = event
            .details
            .get("host_inode_matches")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if exe_deleted || !host_inode_matches {
            return false;
        }

        if let Some(exe_path) = event.details.get("exe_path").and_then(|v| v.as_str()) {
            let exe_sha = event.details.get("exe_sha256").and_then(|v| v.as_str());
            if !exe_path.is_empty() && snap.is_path_or_hash_allowlisted(exe_path, exe_sha) {
                return true;
            }
        }

        let rpm_verified = event
            .details
            .get("rpm_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if rpm_verified {
            if let Some(pkg) = event.details.get("rpm_package").and_then(|v| v.as_str()) {
                if !pkg.is_empty() && snap.is_rpm_allowlisted(pkg) {
                    return true;
                }
            }
        }

        false
    }

    /// Records a formal finding in SQLite and emits a corresponding alert event.
    pub fn record_finding(&self, finding: FindingEntryDto) {
        if let Ok(db) = self.db.lock() {
            if let Err(err) = db.upsert_finding(&finding) {
                error!(error = %err, "failed to upsert finding into SQLite");
            }
        }
        self.store_and_broadcast_single_event(
            AegisEvent::new(
                EventSource::SystemAudit,
                Severity::from_str_lossy(&finding.severity),
                None,
                Some(finding.module.clone()),
                format!("Finding [{}]: {}", finding.id, finding.title),
                serde_json::json!({
                    "finding_id": finding.id,
                    "title": finding.title,
                    "description": finding.description,
                    "remediation": finding.remediation,
                }),
            ),
            true,
        );
    }

    /// Returns the most recent `limit` events from the in-memory ring buffer, backfilling
    /// from rotated `events.jsonl` when the ring buffer holds fewer than `limit` events
    /// (for example right after a daemon restart), and falling back to SQLite alerts only if
    /// both RAM and `events.jsonl` are empty.
    pub fn get_recent_events(&self, limit: usize) -> Result<Vec<AegisEvent>> {
        let ram_events: Vec<AegisEvent> = if let Ok(ring) = self.recent_events.lock() {
            let len = ring.len();
            let start = len.saturating_sub(limit);
            ring.iter().skip(start).cloned().collect()
        } else {
            Vec::new()
        };

        if ram_events.len() >= limit {
            return Ok(ram_events);
        }

        self.flush_jsonl();
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let jsonl_events = db.read_recent_jsonl_events(limit).unwrap_or_default();

        if !jsonl_events.is_empty() || !ram_events.is_empty() {
            let mut seen = std::collections::HashSet::with_capacity(jsonl_events.len() + ram_events.len());
            let mut merged = Vec::with_capacity(jsonl_events.len() + ram_events.len());
            for ev in jsonl_events.into_iter().chain(ram_events) {
                if seen.insert(ev.id.clone()) {
                    merged.push(ev);
                }
            }
            let start = merged.len().saturating_sub(limit);
            return Ok(merged.split_off(start));
        }

        db.list_events(limit)
    }

    /// Looks up a behavior alert by `alert_id` in memory or SQLite `alert_explanations` table.
    pub fn explain_alert(&self, alert_id: &str) -> Result<Option<AlertExplanationDto>> {
        if let Ok(eng) = self.behavior.read() {
            if let Some(found) = eng.explain_from_cache(alert_id) {
                return Ok(Some(found));
            }
        }
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        if let Some(hit) = db.get_alert_explanation(alert_id)? {
            return Ok(Some(AlertExplanationDto { hit }));
        }
        for ev in db.list_events(500)? {
            if ev.id == alert_id && ev.source == EventSource::BehaviorEngine {
                if let Ok(hit) = serde_json::from_value::<RuleHitDto>(ev.details) {
                    return Ok(Some(AlertExplanationDto { hit }));
                }
            }
        }
        Ok(None)
    }

    /// Atomically validates `/etc/aegis/config.toml` and `/etc/aegis/rules.d/*.yaml`.
    /// If YAML validation fails, keeps the old behavior rules and returns `Err`.
    pub fn reload_config(&self) -> Result<(usize, usize)> {
        self.reload_config_with(|eng, cfg| eng.reload_from_dir(&cfg.behavior))
    }

    fn reload_config_with<F>(&self, reload_behavior: F) -> Result<(usize, usize)>
    where
        F: FnOnce(&mut BehaviorEngine, &AegisConfig) -> Result<usize>,
    {
        let new_cfg = if self.config_path.exists() {
            AegisConfig::load_from_path(&self.config_path)?
        } else {
            AegisConfig::default()
        };

        // 1. Validate and swap behavior rules first (fails cleanly without clobbering old rules)
        let behavior_loaded = {
            let mut eng = self
                .behavior
                .write()
                .map_err(|_| anyhow::anyhow!("behavior engine lock poisoned"))?;
            reload_behavior(&mut eng, &new_cfg)?
        };

        let new_rpm_timeout = Duration::from_millis(new_cfg.ebpf.rpm_lookup_timeout_ms);
        let new_ip_feeds = new_cfg.network.ip_reputation_feeds.clone();
        let new_ip_allowlist = new_cfg.network.ip_allowlist_path.clone();
        if let Ok(mut guard) = self.config.write() {
            *guard = new_cfg;
        }
        if let Ok(mut tree) = self.proc_tree.lock() {
            tree.identity_cache.set_rpm_timeout(new_rpm_timeout);
        }
        self.refresh_allowlist_snapshot();
        let (ip_exact, ip_cidrs) = self.reload_ip_reputation(&new_ip_feeds, &new_ip_allowlist);
        info!(
            ip_exact,
            ip_cidrs,
            "reloaded IP reputation feeds during RulesReload"
        );

        let yara_loaded = match self.scanner.reload_worker(self) {
            Ok(y) => y,
            Err(err) => {
                warn!(error = %err, "aegis-scand reload returned warning");
                0
            }
        };

        Ok((behavior_loaded, yara_loaded))
    }

    /// Called on `EVT_EXIT` (outside `proc_tree` lock) to remove exited members from any
    /// tracked suspended tree and delete the tree entry once all members have exited.
    pub fn on_process_exited(&self, key: ProcessKey) -> usize {
        let Ok(mut map) = self.suspended_trees.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, tree| {
            tree.members.retain(|m| {
                !(m.pid == key.pid
                    && (m.start_time_ns == key.start_time_ns
                        || key.start_time_ns == 0
                        || m.start_time_from_proc))
            });
            !tree.members.is_empty()
        });
        before.saturating_sub(map.len())
    }

    /// Prunes suspended tree members whose `(pid, start_time_ns)` is no longer alive.
    /// Snapshots under a brief lock, performs `/proc` liveness checks OUTSIDE all locks,
    /// and then removes dead members/empty trees under a second brief lock.
    pub fn prune_dead_suspended_trees(&self) -> usize {
        let snapshot: Vec<(u32, Vec<(u32, u64, bool)>)> = {
            let Ok(map) = self.suspended_trees.lock() else {
                return 0;
            };
            if map.is_empty() {
                return 0;
            }
            map.iter()
                .map(|(&tid, t)| {
                    (
                        tid,
                        t.members
                            .iter()
                            .map(|m| (m.pid, m.start_time_ns, m.start_time_from_proc))
                            .collect(),
                    )
                })
                .collect()
        };

        let mut dead_members: HashSet<(u32, u32, u64)> = HashSet::new();
        for (tid, members) in snapshot {
            for (pid, start_ns, from_proc) in members {
                if !(self.liveness_checker)(pid, start_ns, from_proc) {
                    dead_members.insert((tid, pid, start_ns));
                }
            }
        }

        if dead_members.is_empty() {
            return 0;
        }

        let Ok(mut map) = self.suspended_trees.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|&tid, tree| {
            tree.members
                .retain(|m| !dead_members.contains(&(tid, m.pid, m.start_time_ns)));
            !tree.members.is_empty()
        });
        before.saturating_sub(map.len())
    }

    /// Returns all currently tracked suspended process trees (after pruning dead entries),
    /// ordered newest-first.
    pub fn list_suspended_trees(&self) -> Vec<SuspendedTreeDto> {
        let _ = self.prune_dead_suspended_trees();
        let mut trees: Vec<SuspendedTreeDto> = self
            .suspended_trees
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        trees.sort_by(|a, b| {
            b.suspended_at
                .cmp(&a.suspended_at)
                .then_with(|| a.tree_id.cmp(&b.tree_id))
        });
        trees
    }

    /// Marks a tracked suspended tree as explicitly kept suspended by the operator.
    /// Sends zero signals (suspended trees are never auto-resumed).
    pub fn keep_tree_suspended(
        &self,
        tree_id: u32,
        caller_uid: u32,
        caller_pid: i32,
    ) -> Result<SuspendedTreeDto> {
        let updated = {
            let mut map = self
                .suspended_trees
                .lock()
                .map_err(|_| anyhow::anyhow!("suspended_trees lock poisoned"))?;
            let Some(entry) = map.get_mut(&tree_id) else {
                bail!("tree {} is not currently suspended", tree_id);
            };
            entry.kept_suspended = true;
            entry.clone()
        };

        let prefix = if updated.dry_run { "[dry-run] " } else { "" };
        self.publish_event(AegisEvent::new(
            EventSource::BehaviorEngine,
            Severity::Info,
            Some(caller_pid as u32),
            Some("aegisctl".to_string()),
            format!(
                "{}Operator marked suspended tree {} (root pid={}, exe={}) as kept-suspended",
                prefix, tree_id, updated.root_pid, updated.root_exe
            ),
            serde_json::json!({
                "action": "tree_keep_suspended",
                "tree_id": tree_id,
                "root_pid": updated.root_pid,
                "root_exe": updated.root_exe,
                "kept_suspended": true,
                "dry_run": updated.dry_run,
                "uid": caller_uid,
            }),
        ));

        Ok(updated)
    }

    /// Resumes a tracked suspended tree (Polkit `org.aegis.process.resume` verified by IPC server).
    /// - If `entry.dry_run == true`: sends ZERO signals even if config was reloaded to enforce.
    /// - If `entry.dry_run == false`: ALWAYS delivers verified `SIGCONT` top-down even if config
    ///   was reloaded back to dry-run so genuinely frozen processes are never stranded.
    /// Resets the tree's behavior score and removes the entry from `suspended_trees`.
    pub fn resume_suspended_tree(
        &self,
        tree_id: u32,
        caller_uid: u32,
        caller_pid: i32,
    ) -> Result<TreeActionReport> {
        let entry = {
            let map = self
                .suspended_trees
                .lock()
                .map_err(|_| anyhow::anyhow!("suspended_trees lock poisoned"))?;
            let Some(e) = map.get(&tree_id) else {
                bail!("tree {} is not currently suspended", tree_id);
            };
            e.clone()
        };

        if entry.dry_run {
            if let Ok(mut map) = self.suspended_trees.lock() {
                map.remove(&tree_id);
            }
            if let Ok(mut eng) = self.behavior.write() {
                eng.reset_tree_score(tree_id);
            }
            let message = format!(
                "[dry-run] would resume tree {} ({} process(es), 0 signals sent)",
                tree_id,
                entry.members.len()
            );
            self.publish_event(AegisEvent::new(
                EventSource::BehaviorEngine,
                Severity::Medium,
                Some(caller_pid as u32),
                Some("aegisctl".to_string()),
                message.clone(),
                serde_json::json!({
                    "action": "tree_resume",
                    "tree_id": tree_id,
                    "root_pid": entry.root_pid,
                    "dry_run": true,
                    "signals_sent": 0,
                    "uid": caller_uid,
                }),
            ));
            return Ok(TreeActionReport {
                tree_id,
                message,
                signaled_pids: Vec::new(),
                already_exited: 0,
                protected_skipped: 0,
                dry_run: true,
            });
        }

        // Genuinely frozen tree (`entry.dry_run == false`): vet under brief `proc_tree` lock,
        // then deliver verified `SIGCONT` top-down OUTSIDE all locks.
        let logind_leaders = (self.logind_leaders_provider)();
        let (targets, protected_skipped) = self
            .filter_protected_members(&entry.members, &logind_leaders, "resume");

        let mut signaled_pids = Vec::new();
        let mut already_exited = 0usize;
        for m in &targets {
            match self.signaler.send_signal(
                m.pid,
                m.start_time_ns,
                m.start_time_from_proc,
                libc::SIGCONT,
            ) {
                Ok(SignalOutcome::Sent) => signaled_pids.push(m.pid),
                Ok(SignalOutcome::AlreadyExited) => already_exited += 1,
                Err(err) => {
                    warn!(pid = m.pid, tree_id, error = %err, "pidfd verified SIGCONT failed");
                }
            }
        }

        if let Ok(mut map) = self.suspended_trees.lock() {
            map.remove(&tree_id);
        }
        if let Ok(mut eng) = self.behavior.write() {
            eng.reset_tree_score(tree_id);
        }

        let message = format!(
            "resumed tree {} (SIGCONT sent to {} process(es), {} already exited, {} protected skipped)",
            tree_id,
            signaled_pids.len(),
            already_exited,
            protected_skipped
        );
        self.publish_event(AegisEvent::new(
            EventSource::BehaviorEngine,
            Severity::Medium,
            Some(caller_pid as u32),
            Some("aegisctl".to_string()),
            message.clone(),
            serde_json::json!({
                "action": "tree_resume",
                "tree_id": tree_id,
                "root_pid": entry.root_pid,
                "signaled_pids": signaled_pids,
                "already_exited": already_exited,
                "protected_skipped": protected_skipped,
                "dry_run": false,
                "uid": caller_uid,
            }),
        ));

        Ok(TreeActionReport {
            tree_id,
            message,
            signaled_pids,
            already_exited,
            protected_skipped,
            dry_run: false,
        })
    }

    /// Terminates a tracked suspended tree (`tree_id` MUST exist in `suspended_trees`).
    /// - If `entry.dry_run == true`: sends ZERO signals, removes record, logs `[dry-run]`.
    /// - Mode-switch safety: if `entry.dry_run == false` and daemon is now in `dry-run`,
    ///   refuses `SIGKILL` (ZERO signals) AND keeps `tree_id` in `suspended_trees` so it
    ///   remains visible and resumable via `tree_resume`.
    /// - In enforce on a genuinely frozen tree: top-down `SIGSTOP` freeze + bottom-up `SIGKILL`
    ///   via verified `pidfd` OUTSIDE all locks, then removes from `suspended_trees`.
    pub fn kill_suspended_tree(
        &self,
        tree_id: u32,
        caller_uid: u32,
        caller_pid: i32,
    ) -> Result<TreeActionReport> {
        let current_dry_run = self
            .config
            .read()
            .map(|c| c.general.is_dry_run())
            .unwrap_or(true);

        let entry = {
            let map = self
                .suspended_trees
                .lock()
                .map_err(|_| anyhow::anyhow!("suspended_trees lock poisoned"))?;
            let Some(e) = map.get(&tree_id) else {
                bail!("tree {} is not currently suspended", tree_id);
            };
            e.clone()
        };

        // Case A: Simulated dry-run entry -> never signal, clear record.
        if entry.dry_run {
            if let Ok(mut map) = self.suspended_trees.lock() {
                map.remove(&tree_id);
            }
            let message = format!(
                "[dry-run] would kill tree {} ({} process(es), 0 signals sent)",
                tree_id,
                entry.members.len()
            );
            self.publish_event(AegisEvent::new(
                EventSource::BehaviorEngine,
                Severity::High,
                Some(caller_pid as u32),
                Some("aegisctl".to_string()),
                message.clone(),
                serde_json::json!({
                    "action": "tree_kill",
                    "tree_id": tree_id,
                    "root_pid": entry.root_pid,
                    "dry_run": true,
                    "signals_sent": 0,
                    "uid": caller_uid,
                }),
            ));
            return Ok(TreeActionReport {
                tree_id,
                message,
                signaled_pids: Vec::new(),
                already_exited: 0,
                protected_skipped: 0,
                dry_run: true,
            });
        }

        // Case B: Mode-switch safety — genuinely frozen tree while daemon is in dry-run.
        // Refuse SIGKILL AND preserve the entry in `suspended_trees` so it stays resumable.
        if current_dry_run {
            let refusal_msg = format!(
                "[dry-run] refusing SIGKILL for genuinely frozen tree {} while daemon is in dry-run mode (tree kept in suspended_trees; use `aegisctl tree resume {}` to unfreeze)",
                tree_id, tree_id
            );
            self.publish_event(AegisEvent::new(
                EventSource::BehaviorEngine,
                Severity::High,
                Some(caller_pid as u32),
                Some("aegisctl".to_string()),
                refusal_msg.clone(),
                serde_json::json!({
                    "action": "tree_kill_refused_dry_run",
                    "tree_id": tree_id,
                    "root_pid": entry.root_pid,
                    "dry_run": true,
                    "signals_sent": 0,
                    "uid": caller_uid,
                }),
            ));
            bail!("{}", refusal_msg);
        }

        // Case C: Enforce mode on genuinely frozen tree.
        let logind_leaders = (self.logind_leaders_provider)();
        let (targets, protected_skipped) = {
            let mut merged = entry.members.clone();
            let mut seen: HashSet<(u32, u64)> =
                merged.iter().map(|m| (m.pid, m.start_time_ns)).collect();
            if let Ok(tree) = self.proc_tree.lock() {
                for node in tree.subtree_bfs_ordered(tree_id) {
                    if seen.insert((node.key.pid, node.key.start_time_ns)) {
                        merged.push(SuspendedProcessDto {
                            pid: node.key.pid,
                            start_time_ns: node.key.start_time_ns,
                            start_time_from_proc: node.start_time_from_proc,
                            comm: node.comm,
                            exe_path: node.identity.exe_path,
                        });
                    }
                }
            }
            self.filter_protected_members(&merged, &logind_leaders, "kill")
        };

        // Outside ALL locks: top-down SIGSTOP freeze, then bottom-up verified SIGKILL.
        for m in &targets {
            let _ = self.signaler.send_signal(
                m.pid,
                m.start_time_ns,
                m.start_time_from_proc,
                libc::SIGSTOP,
            );
        }
        let mut signaled_pids = Vec::new();
        let mut already_exited = 0usize;
        for m in targets.iter().rev() {
            match self.signaler.send_signal(
                m.pid,
                m.start_time_ns,
                m.start_time_from_proc,
                libc::SIGKILL,
            ) {
                Ok(SignalOutcome::Sent) => signaled_pids.push(m.pid),
                Ok(SignalOutcome::AlreadyExited) => already_exited += 1,
                Err(err) => {
                    warn!(pid = m.pid, tree_id, error = %err, "pidfd verified SIGKILL failed");
                }
            }
        }

        if let Ok(mut map) = self.suspended_trees.lock() {
            map.remove(&tree_id);
        }

        let message = format!(
            "killed tree {} (SIGKILL sent to {} process(es), {} already exited, {} protected skipped)",
            tree_id,
            signaled_pids.len(),
            already_exited,
            protected_skipped
        );
        self.publish_event(AegisEvent::new(
            EventSource::BehaviorEngine,
            Severity::High,
            Some(caller_pid as u32),
            Some("aegisctl".to_string()),
            message.clone(),
            serde_json::json!({
                "action": "tree_kill",
                "tree_id": tree_id,
                "root_pid": entry.root_pid,
                "signaled_pids": signaled_pids,
                "already_exited": already_exited,
                "protected_skipped": protected_skipped,
                "dry_run": false,
                "uid": caller_uid,
            }),
        ));

        Ok(TreeActionReport {
            tree_id,
            message,
            signaled_pids,
            already_exited,
            protected_skipped,
            dry_run: false,
        })
    }

    /// Pure in-memory protection filter acquiring `proc_tree` briefly and releasing it immediately.
    fn filter_protected_members(
        &self,
        members: &[SuspendedProcessDto],
        logind_leaders: &HashSet<u32>,
        intended_action: &str,
    ) -> (Vec<SuspendedProcessDto>, usize) {
        let mut allowed = Vec::new();
        let mut protected_skipped = 0usize;
        let Ok(tree) = self.proc_tree.lock() else {
            return (allowed, members.len());
        };
        for m in members {
            let key = ProcessKey {
                pid: m.pid,
                start_time_ns: m.start_time_ns,
            };
            let (exe_deleted, host_inode_matches, rpm_pkg, rpm_ver) = tree
                .get_node(key)
                .map(|n| {
                    (
                        n.identity.exe_deleted,
                        n.identity.host_inode_matches,
                        n.identity.rpm_package.clone(),
                        n.identity.rpm_verified,
                    )
                })
                .unwrap_or((
                    m.exe_path.ends_with(" (deleted)"),
                    !m.exe_path.ends_with(" (deleted)"),
                    None,
                    false,
                ));
            if let Some(reason) = check_protected_process(
                key,
                &m.exe_path,
                exe_deleted,
                host_inode_matches,
                rpm_pkg.as_deref(),
                rpm_ver,
                &[],
                logind_leaders,
                &*tree,
            ) {
                protected_skipped += 1;
                warn!(
                    pid = m.pid,
                    exe = %m.exe_path,
                    intended_action,
                    reason = %reason,
                    "protected: skipped signaling suspended tree member"
                );
                continue;
            }
            allowed.push(m.clone());
        }
        (allowed, protected_skipped)
    }

    /// Returns a cloned handle to the Stage 8 read-only audit coordinator.
    pub fn audit_coordinator(&self) -> Arc<AuditCoordinator> {
        self.audit
            .read()
            .map(|guard| Arc::clone(&*guard))
            .unwrap_or_else(|_| Arc::new(AuditCoordinator::new()))
    }

    #[cfg(test)]
    pub fn set_audit_coordinator_for_test(&self, coordinator: Arc<AuditCoordinator>) {
        if let Ok(mut guard) = self.audit.write() {
            *guard = coordinator;
        }
    }

    /// Returns active running audit tools, latest run per tool, and recent run history.
    pub fn audit_status(&self) -> Result<AuditStatusDto> {
        let running_tools = self.audit_coordinator().running_tool_names();
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let latest_runs = db.list_latest_audit_runs()?;
        let history = db.list_audit_runs(20)?;
        Ok(AuditStatusDto {
            running_tools,
            latest_runs,
            history,
        })
    }

    /// Runs the 6 read-only host security hygiene checks using pre-fetched DB snapshots
    /// without holding any SQLite or config locks during external host probes.
    pub fn evaluate_hygiene_with_snapshot(
        &self,
        feeds: &[FeedStatusDto],
        latest_runs: &[AuditRunDto],
    ) -> AuditHygieneDto {
        let (audit_cfg, feeds_dir, yara_dir) = self
            .config
            .read()
            .map(|c| {
                (
                    c.audit.clone(),
                    c.scanner.feeds_dir.clone(),
                    c.scanner.yara_rules_dir.clone(),
                )
            })
            .unwrap_or_else(|_| {
                let d = AegisConfig::default();
                (d.audit, d.scanner.feeds_dir, d.scanner.yara_rules_dir)
            });
        let latest_db_feed_update = feeds.iter().map(|f| f.last_updated).max();
        self.audit_coordinator().evaluate_hygiene_checks(
            Utc::now(),
            &audit_cfg,
            &feeds_dir,
            &yara_dir,
            latest_db_feed_update,
            latest_runs,
        )
    }

    /// Fetches feed/audit timestamps briefly from SQLite, releases the lock, and evaluates
    /// all 6 read-only host security hygiene checks (call from `spawn_blocking`).
    pub fn evaluate_hygiene(&self) -> Result<AuditHygieneDto> {
        let (feeds, latest_runs) = {
            let db = self
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
            (db.list_feeds()?, db.list_latest_audit_runs()?)
        };
        Ok(self.evaluate_hygiene_with_snapshot(&feeds, &latest_runs))
    }

    /// Queues one or more strictly read-only Stage 8 audit tools for asynchronous background
    /// execution with per-tool RAII single-flight guards. Never blocks the IPC caller.
    pub fn queue_audit_runs(
        self: &Arc<Self>,
        target: AuditToolTarget,
        caller_uid: u32,
        caller_pid: i32,
    ) -> Result<AuditRunQueuedDto> {
        let (audit_cfg, dry_run) = self
            .config
            .read()
            .map(|c| (c.audit.clone(), c.general.is_dry_run()))
            .unwrap_or_else(|_| (AegisConfig::default().audit, true));

        if !audit_cfg.enabled {
            bail!("audit pipeline is disabled in configuration ([audit].enabled = false)");
        }
        if dry_run && !audit_cfg.allow_runs_in_dry_run {
            bail!(
                "[dry-run] audit runs are disabled in dry-run mode ([audit].allow_runs_in_dry_run = false)"
            );
        }

        let coord = self.audit_coordinator();
        let tools = AuditTool::from_target(target);
        let mut acquired = Vec::new();
        let mut queued_tools = Vec::new();
        let mut already_running = Vec::new();

        for tool in tools {
            if let Some(guard) = coord.try_acquire_tool(tool) {
                queued_tools.push(tool.as_str().to_string());
                acquired.push((tool, guard));
            } else {
                already_running.push(tool.as_str().to_string());
            }
        }

        if !acquired.is_empty() {
            let state_clone = Arc::clone(self);
            let worker = move || {
                for (tool, _guard) in acquired {
                    let (run_dto, parsed) = coord.execute_tool_blocking(tool, &audit_cfg, dry_run);

                    if let Ok(db) = state_clone.db.lock() {
                        if let Err(err) = db.insert_audit_run(&run_dto) {
                            warn!(
                                tool = tool.as_str(),
                                error = %err,
                                "failed to persist audit_runs row in SQLite"
                            );
                        }
                        if run_dto.status == "warnings" {
                            let finding = FindingEntryDto {
                                id: format!("audit-{}-latest", tool.as_str()),
                                timestamp: run_dto.finished_at,
                                module: tool.finding_module().to_string(),
                                severity: parsed.severity_for_alert.to_string(),
                                title: format!("Audit warning from {}", tool.as_str()),
                                description: run_dto.summary.clone(),
                                remediation: parsed.remediation.clone(),
                            };
                            if let Err(err) = db.upsert_finding(&finding) {
                                warn!(
                                    tool = tool.as_str(),
                                    error = %err,
                                    "failed to upsert audit finding in SQLite"
                                );
                            }
                        } else if run_dto.status == "clean" {
                            if let Err(err) = db.clear_findings_for_module(tool.finding_module()) {
                                warn!(
                                    tool = tool.as_str(),
                                    error = %err,
                                    "failed to clear resolved audit findings in SQLite"
                                );
                            }
                        }
                    }

                    let severity = match run_dto.status.as_str() {
                        "warnings" => Severity::from_str_lossy(parsed.severity_for_alert),
                        "timeout" | "error" => Severity::Medium,
                        _ => Severity::Info,
                    };
                    let prefix = if dry_run { "[dry-run] " } else { "" };
                    let summary = format!("{}Audit [{}]: {}", prefix, tool.as_str(), run_dto.summary);
                    state_clone.publish_event(AegisEvent::new(
                        EventSource::SystemAudit,
                        severity,
                        Some(caller_pid.max(0) as u32),
                        Some(tool.as_str().to_string()),
                        summary,
                        serde_json::json!({
                            "schema": AUDIT_PIPELINE_SCHEMA_TAG,
                            "run_id": run_dto.id,
                            "tool": run_dto.tool,
                            "status": run_dto.status,
                            "exit_code": run_dto.exit_code,
                            "warnings_count": run_dto.warnings_count,
                            "score": run_dto.score,
                            "dry_run": dry_run,
                            "caller_uid": caller_uid,
                            "caller_pid": caller_pid,
                            "details": run_dto.details,
                        }),
                    ));
                }
            };

            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(worker);
            } else if let Err(err) = std::thread::Builder::new()
                .name("aegis-audit-worker".to_string())
                .spawn(worker)
            {
                bail!("failed to spawn audit worker thread: {}", err);
            }
        }

        Ok(AuditRunQueuedDto {
            queued_tools,
            already_running,
            dry_run,
        })
    }

    pub fn status_snapshot(&self) -> Result<DaemonStatusDto> {
        let _ = self.prune_dead_suspended_trees();
        let (mode_str, dry_run) = self
            .config
            .read()
            .map(|c| (c.general.mode.as_str().to_string(), c.general.is_dry_run()))
            .unwrap_or_else(|_| ("dry-run".to_string(), true));

        let (alerts_in_sqlite, quarantine, allowlist, findings, local_hashes) = {
            let db = self
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
            db.summary_counts()?
        };

        let (scand_online, scand_pid, yara_files, worker_hashes, clamd_avail) =
            self.scanner.query_worker_status(self);

        let ebpf_status_str = self
            .ebpf_status
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "UNKNOWN".to_string());

        let (tracked_procs, proc_tree_max_entries, proc_tree_evictions) = self
            .proc_tree
            .lock()
            .map(|t| (t.len(), t.max_entries(), t.evictions()))
            .unwrap_or((0, 0, 0));
        let (behavior_rules_loaded, active_behavior_trees) = self
            .behavior
            .read()
            .map(|b| (b.rules_count(), b.active_trees_count()))
            .unwrap_or((0, 0));
        let suspended_trees_count = self
            .suspended_trees
            .lock()
            .map(|m| m.len() as u32)
            .unwrap_or(0);
        let mem_events = self.recent_events.lock().map(|r| r.len()).unwrap_or(0);
        let ip_rep = self.ip_reputation_snapshot();
        let btrfs_list = self.list_btrfs_snapshots();

        Ok(DaemonStatusDto {
            version: env!("CARGO_PKG_VERSION").to_string(),
            mode: mode_str,
            dry_run,
            uptime_seconds: self.started_at.elapsed().as_secs(),
            fanotify_active: self.fanotify_active.load(Ordering::SeqCst),
            fanotify_exec_timeouts: self.fanotify_exec_timeouts.load(Ordering::Relaxed),
            scand_online,
            scand_pid,
            ebpf_status: ebpf_status_str,
            ebpf_attached_hooks: self.ebpf_attached_hooks.load(Ordering::SeqCst),
            ebpf_total_hooks: self.ebpf_total_hooks.load(Ordering::SeqCst),
            ebpf_ringbuf_bytes: self.ebpf_ringbuf_bytes.load(Ordering::Relaxed),
            ebpf_queue_capacity: self.ebpf_queue_capacity.load(Ordering::Relaxed),
            ebpf_queue_depth: self.ebpf_queue_depth.load(Ordering::Relaxed),
            ebpf_dropped_events: self.ebpf_dropped_events.load(Ordering::Relaxed),
            ebpf_dropped_by_kind: self.snapshot_ebpf_dropped_by_kind(),
            ebpf_userspace_dropped_events: self
                .ebpf_userspace_dropped_events
                .load(Ordering::Relaxed),
            ebpf_userspace_dropped_by_kind: self.snapshot_ebpf_userspace_dropped_by_kind(),
            tracked_processes_count: tracked_procs,
            proc_tree_max_entries,
            proc_tree_evictions,
            behavior_rules_loaded,
            active_behavior_trees,
            suspended_trees_count: Some(suspended_trees_count),
            dropped_alert_snapshots: self.dropped_alert_snapshots.load(Ordering::Relaxed),
            ipc_stream_lagged_events: self.ipc_stream_lagged_events.load(Ordering::Relaxed),
            aggregated_low_signal_count: self
                .aggregated_low_signal_count
                .load(Ordering::Relaxed),
            deduplicated_alerts_count: self.deduplicated_alerts_count.load(Ordering::Relaxed),
            memory_events_count: mem_events,
            yara_rules_files_loaded: yara_files,
            threat_hashes_count: worker_hashes.max(local_hashes),
            ip_reputation_exact_count: ip_rep.exact_count(),
            ip_reputation_cidr_count: ip_rep.cidr_count(),
            btrfs_available: btrfs_list.btrfs_available,
            btrfs_snapshots_count: btrfs_list.snapshots.len(),
            clamd_available: clamd_avail,
            total_events_recorded: alerts_in_sqlite,
            quarantined_files_count: quarantine,
            allowlist_count: allowlist,
            open_findings_count: findings,
        })
    }
}

/// Spawns the background worker that drains the bounded alert-explanation snapshot queue,
/// enforcing a 32/sec write gate and performing SQLite persistence inside `spawn_blocking`.
pub fn start_alert_snapshot_worker(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let rx_opt = state.take_alert_snapshot_receiver();
    tokio::spawn(async move {
        let Some(mut rx) = rx_opt else {
            warn!("alert snapshot worker already started; skipping duplicate worker");
            return;
        };

        let mut window_start = Instant::now();
        let mut written_in_window: usize = 0;

        loop {
            let hit = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                maybe_hit = rx.recv() => match maybe_hit {
                    Some(h) => h,
                    None => break,
                },
            };

            let now = Instant::now();
            let elapsed = now.saturating_duration_since(window_start);
            if elapsed >= Duration::from_secs(1) {
                window_start = now;
                written_in_window = 0;
            } else if written_in_window >= ALERT_SNAPSHOT_MAX_PER_SEC {
                let remaining = Duration::from_secs(1).saturating_sub(elapsed);
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(remaining) => {}
                }
                window_start = Instant::now();
                written_in_window = 0;
            }
            written_in_window += 1;

            let st = Arc::clone(&state);
            if let Err(err) = tokio::task::spawn_blocking(move || {
                if let Ok(db) = st.db.lock() {
                    if let Err(db_err) = db.insert_alert_explanation(&hit) {
                        error!(
                            error = %db_err,
                            alert_id = %hit.alert_id,
                            "failed to snapshot alert explanation to SQLite"
                        );
                    }
                }
            })
            .await
            {
                error!(error = %err, "alert snapshot spawn_blocking worker task panicked or cancelled");
            }
        }
    })
}

/// Spawns the background worker draining bounded Stage 7b Btrfs snapshot jobs off the fanotify thread.
pub fn start_btrfs_snapshot_worker(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let rx_opt = state.take_btrfs_job_receiver();
    tokio::spawn(async move {
        let Some(mut rx) = rx_opt else {
            warn!("Btrfs snapshot worker already started; skipping duplicate worker");
            return;
        };

        loop {
            let job = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                maybe_job = rx.recv() => match maybe_job {
                    Some(j) => j,
                    None => break,
                }
            };

            let st = Arc::clone(&state);
            if let Err(err) = tokio::task::spawn_blocking(move || {
                st.execute_btrfs_snapshot_job(&job);
            })
            .await
            {
                error!(error = %err, "Btrfs snapshot spawn_blocking worker task panicked or cancelled");
            }
        }
    })
}

/// Spawns the background worker draining bounded `aegis-netd` auto-block jobs off the eBPF thread.
pub fn start_netd_block_worker(
    state: Arc<DaemonState>,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    start_netd_block_worker_with_dispatcher(state, shutdown_rx, |job| {
        crate::net_clients::request_block_ip(&job.ip, Some(job.timeout_secs), &job.reason, false)
            .map(|(msg, _)| msg)
    })
}

/// Testable `aegis-netd` auto-block worker accepting an injectable blocking dispatcher.
pub fn start_netd_block_worker_with_dispatcher<F>(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
    dispatcher: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(IpBlockJob) -> Result<String> + Send + Sync + 'static,
{
    let rx_opt = state.take_ip_block_receiver();
    let dispatcher = Arc::new(dispatcher);
    tokio::spawn(async move {
        let Some(mut rx) = rx_opt else {
            warn!("netd auto-block worker already started; skipping duplicate worker");
            return;
        };

        loop {
            let job = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                maybe_job = rx.recv() => match maybe_job {
                    Some(j) => j,
                    None => break,
                },
            };

            let disp = Arc::clone(&dispatcher);
            let ip_log = job.ip.clone();
            let ttl_log = job.timeout_secs;
            match tokio::task::spawn_blocking(move || disp(job)).await {
                Ok(Ok(msg)) => {
                    info!(ip = %ip_log, timeout_secs = ttl_log, netd_message = %msg, "aegis-netd auto-blocked reputation IP");
                }
                Ok(Err(err)) => {
                    warn!(
                        ip = %ip_log,
                        error = %format!("{:#}", err),
                        "aegis-netd auto-block failed; failing open"
                    );
                }
                Err(err) => {
                    error!(ip = %ip_log, error = %err, "netd auto-block worker task join failed");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::fs;
    use uuid::Uuid;

    fn make_test_state() -> (Arc<DaemonState>, PathBuf) {
        let tmp_dir = std::env::temp_dir().join(format!("aegis-state-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");

        let mut cfg = AegisConfig::default();
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.behavior.rules_dir = tmp_dir.join("rules.d");

        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));
        assert!(
            state
                .behavior
                .read()
                .expect("read behavior engine")
                .rules_count()
                > 0,
            "starter rules must be loaded"
        );
        (state, tmp_dir)
    }

    fn make_dummy_hit(alert_id: &str) -> RuleHitDto {
        RuleHitDto {
            alert_id: alert_id.to_string(),
            rule_id: "test_rule".to_string(),
            description: "test description".to_string(),
            severity: "high".to_string(),
            tree_id: 1000,
            target_pid: 1000,
            target_start_time_ns: 12345,
            target_comm: "test".to_string(),
            target_exe: "/tmp/test".to_string(),
            target_sha256: None,
            target_rpm: None,
            target_rpm_verified: false,
            score_added: 50,
            cumulative_score: 50.0,
            action: "would_warn".to_string(),
            reason: "unit test".to_string(),
            promoted_by: None,
            matched_events: Vec::new(),
            lineage: Vec::new(),
        }
    }

    #[test]
    fn test_alert_snapshot_queue_overflow_increments_dropped_counter() {
        let (state, tmp_dir) = make_test_state();

        // Fill all 256 bounded slots (worker is not started, so queue fills deterministically)
        for i in 0..ALERT_SNAPSHOT_QUEUE_CAPACITY {
            assert!(
                state.enqueue_alert_snapshot(make_dummy_hit(&format!("hit-{}", i))),
                "slot {} should enqueue without dropping",
                i
            );
        }
        assert_eq!(state.dropped_alert_snapshots.load(Ordering::Relaxed), 0);

        // Next 10 enqueues must overflow and increment dropped_alert_snapshots without blocking
        for i in 0..10 {
            assert!(
                !state.enqueue_alert_snapshot(make_dummy_hit(&format!("overflow-{}", i))),
                "overflow item {} must be dropped",
                i
            );
        }
        assert_eq!(state.dropped_alert_snapshots.load(Ordering::Relaxed), 10);

        let status = state.status_snapshot().expect("status snapshot");
        assert_eq!(status.dropped_alert_snapshots, 10);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_alert_and_finding_written_when_snapshot_dropped() {
        let (state, tmp_dir) = make_test_state();

        // Fill snapshot queue to capacity so the next snapshot is guaranteed to be dropped
        for i in 0..ALERT_SNAPSHOT_QUEUE_CAPACITY {
            assert!(state.enqueue_alert_snapshot(make_dummy_hit(&format!("fill-{}", i))));
        }

        // Publish an eBPF event that triggers a behavior alert while snapshot queue is full
        let ebpf_ev = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(4700),
            Some("injector".to_string()),
            "ptrace non-child test".to_string(),
            serde_json::json!({
                "sensor": "sys_enter_ptrace",
                "subkind": "",
                "pid": 4700,
                "start_time_ns": 500_000_000u64,
                "ppid": 3000,
                "uid": 1000,
                "comm": "gdb",
                "exe_path": "/tmp/injector",
                "rpm_package": null,
                "rpm_verified": false,
                "path": "",
                "request": 16,
                "target_pid": 1234,
                "lineage": []
            }),
        );
        state.publish_event(ebpf_ev);

        assert_eq!(
            state.dropped_alert_snapshots.load(Ordering::Relaxed),
            1,
            "snapshot must have been dropped on full queue"
        );

        // The behavior alert must STILL be persisted in SQLite `events`
        {
            let db = state.db.lock().expect("lock db");
            let events = db.list_events(50).expect("list events");
            assert!(
                events.iter().any(|e| e.source == EventSource::BehaviorEngine),
                "behavior alert must still be written to SQLite even when snapshot is dropped"
            );
        }

        // Formal finding must ALSO still be written to SQLite even when snapshot queue is full
        let finding = FindingEntryDto {
            id: "finding-drop-test-1".to_string(),
            timestamp: Utc::now(),
            module: "behavior_test".to_string(),
            severity: Severity::High.as_str().to_string(),
            title: "Finding persisted during snapshot overflow".to_string(),
            description: "Verifies findings are never dropped with snapshots".to_string(),
            remediation: "Inspect process".to_string(),
        };
        state.record_finding(finding);

        {
            let db = state.db.lock().expect("lock db");
            let findings = db.list_findings().expect("list findings");
            assert!(
                findings.iter().any(|f| f.id == "finding-drop-test-1"),
                "finding must be persisted in SQLite even when snapshot queue is full"
            );
            let events = db.list_events(50).expect("list events");
            assert!(
                events
                    .iter()
                    .any(|e| e.source == EventSource::SystemAudit
                        && e.summary.contains("finding-drop-test-1")),
                "finding alert event must be persisted in SQLite"
            );
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_alert_snapshot_worker_persists_explanation_and_shuts_down() {
        let (state, tmp_dir) = make_test_state();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = start_alert_snapshot_worker(Arc::clone(&state), shutdown_rx);

        let hit = make_dummy_hit("worker-alert-1");
        assert!(state.enqueue_alert_snapshot(hit));

        let mut persisted = None;
        for _ in 0..200 {
            if let Ok(db) = state.db.lock() {
                if let Ok(Some(found)) = db.get_alert_explanation("worker-alert-1") {
                    persisted = Some(found);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let found = persisted.expect("worker must persist alert explanation via spawn_blocking");
        assert_eq!(found.alert_id, "worker-alert-1");
        assert_eq!(found.rule_id, "test_rule");

        let _ = shutdown_tx.send(true);
        handle.await.expect("worker must exit cleanly on shutdown");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_behavior_alert_persists_sqlite_row_and_explanation_without_raw_sensor_rows() {
        let (state, tmp_dir) = make_test_state();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = start_alert_snapshot_worker(Arc::clone(&state), shutdown_rx);

        // Publish raw eBPF sensor events triggering Rule 1 (exec_from_temp_then_connect)
        let ev_exec = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Medium,
            Some(9101),
            Some("dropper".to_string()),
            "execve /tmp/dropper".to_string(),
            serde_json::json!({
                "sensor": "sched_process_exec",
                "pid": 9101,
                "start_time_ns": 500_000_000u64,
                "ppid": 3000,
                "uid": 1000,
                "comm": "dropper",
                "exe_path": "/tmp/dropper",
                "rpm_package": null,
                "rpm_verified": false,
                "path": "/tmp/dropper",
                "lineage": []
            }),
        );
        let ev_conn = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(9101),
            Some("dropper".to_string()),
            "net connect 198.51.100.10:4444".to_string(),
            serde_json::json!({
                "sensor": "security_socket_connect",
                "pid": 9101,
                "start_time_ns": 500_000_000u64,
                "ppid": 3000,
                "uid": 1000,
                "comm": "dropper",
                "exe_path": "/tmp/dropper",
                "rpm_package": null,
                "rpm_verified": false,
                "dest_ip": "198.51.100.10",
                "dest_port": 4444,
                "lineage": []
            }),
        );
        state.publish_event(ev_exec);
        state.publish_event(ev_conn);

        // SQLite `events` must contain ONLY the BehaviorEngine alert and ZERO EbpfSensor rows
        let alert_id = {
            let db = state.db.lock().expect("lock db");
            let sqlite_events = db.list_events(50).expect("list sqlite events");
            assert!(
                sqlite_events
                    .iter()
                    .all(|e| e.source != EventSource::EbpfSensor),
                "no raw ebpf_sensor events may be written to SQLite"
            );
            let beh = sqlite_events
                .iter()
                .find(|e| e.source == EventSource::BehaviorEngine)
                .expect("behavior alert must be written to SQLite events");
            beh.id.clone()
        };

        // Alert explanation snapshot must be persisted by the worker
        let mut explanation = None;
        for _ in 0..200 {
            if let Ok(db) = state.db.lock() {
                if let Ok(Some(found)) = db.get_alert_explanation(&alert_id) {
                    explanation = Some(found);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let found = explanation.expect("alert_explanations row must be persisted for behavior alert");
        assert_eq!(found.rule_id, "exec_from_temp_then_connect");

        // Verify `aegisctl events` (`get_recent_events`) still works from events.jsonl even after RAM buffer reset
        state.recent_events.lock().expect("lock recent").clear();
        let after_restart = state
            .get_recent_events(10)
            .expect("get_recent_events must backfill from events.jsonl");
        assert!(
            after_restart
                .iter()
                .any(|e| e.source == EventSource::EbpfSensor),
            "get_recent_events must return sensor telemetry from events.jsonl after RAM buffer reset"
        );
        assert!(
            after_restart
                .iter()
                .any(|e| e.source == EventSource::BehaviorEngine && e.id == alert_id),
            "get_recent_events must return behavior alerts from events.jsonl"
        );

        let _ = shutdown_tx.send(true);
        handle.await.expect("worker must exit cleanly");
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_quarantine_events_always_persisted_for_all_severities() {
        let (state, tmp_dir) = make_test_state();

        for sev in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            state.publish_event(AegisEvent::new(
                EventSource::Quarantine,
                sev,
                None,
                Some("aegisd".to_string()),
                format!("quarantine event {}", sev.as_str()),
                serde_json::json!({"severity": sev.as_str()}),
            ));
        }

        // Also check StaticScanner: Info skip is NOT in SQLite, Critical detection IS in SQLite
        state.publish_event(AegisEvent::new(
            EventSource::StaticScanner,
            Severity::Info,
            None,
            Some("scanner".to_string()),
            "skipped: too large (/tmp/big.iso)".to_string(),
            serde_json::json!({}),
        ));
        state.publish_event(AegisEvent::new(
            EventSource::StaticScanner,
            Severity::Critical,
            None,
            Some("scanner".to_string()),
            "Malicious file detected by YARA [EICAR]".to_string(),
            serde_json::json!({}),
        ));

        let db = state.db.lock().expect("lock db");
        let persisted = db.list_events(50).expect("list sqlite events");
        let quar_count = persisted
            .iter()
            .filter(|e| e.source == EventSource::Quarantine)
            .count();
        assert_eq!(
            quar_count, 5,
            "all 5 quarantine severities (Info..Critical) must be persisted to SQLite"
        );
        let scanner_persisted: Vec<&AegisEvent> = persisted
            .iter()
            .filter(|e| e.source == EventSource::StaticScanner)
            .collect();
        assert_eq!(
            scanner_persisted.len(),
            1,
            "only scanner detections (High/Critical), not Info skips, may be persisted to SQLite"
        );
        assert_eq!(scanner_persisted[0].severity, Severity::Critical);
        drop(db);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_alert_dedup_grouping_action_escalation_quarantine_and_first_snapshot_only() {
        let (state, tmp_dir) = make_test_state();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = start_alert_snapshot_worker(Arc::clone(&state), shutdown_rx);

        // Seed a corroborating chmod_exec so Rule 6 promotes immediately on each mprotect
        let chmod_ev = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Medium,
            Some(9801),
            Some("noisy_app".to_string()),
            "chmod".to_string(),
            serde_json::json!({
                "sensor": "sys_enter_chmod",
                "pid": 9801,
                "start_time_ns": 500_000_000u64,
                "ppid": 3800,
                "uid": 1000,
                "comm": "noisy_app",
                "exe_path": "/opt/untrusted/noisy_app",
                "rpm_package": null,
                "rpm_verified": false,
                "path": "/tmp/noisy_probe",
                "mode": 493,
                "lineage": []
            }),
        );
        state.publish_event(chmod_ev);

        // Fire 3 identical Rule 6 alerts on the same (rule_id, exe, action="would_warn") within 10m
        for idx in 0..3u64 {
            let mp = AegisEvent::new(
                EventSource::EbpfSensor,
                Severity::Medium,
                Some(9801),
                Some("noisy_app".to_string()),
                format!("mprotect #{}", idx),
                serde_json::json!({
                    "sensor": "sys_enter_mprotect",
                    "pid": 9801,
                    "start_time_ns": 500_000_000u64,
                    "ppid": 3800,
                    "uid": 1000,
                    "comm": "noisy_app",
                    "exe_path": "/opt/untrusted/noisy_app",
                    "rpm_package": null,
                    "rpm_verified": false,
                    "len_bytes": 4096 + idx,
                    "prot": 5,
                    "lineage": []
                }),
            );
            state.publish_event(mp);
        }

        // Wait for snapshot worker to flush the first-of-group explanation
        tokio::time::sleep(Duration::from_millis(80)).await;

        {
            let db = state.db.lock().expect("lock db");
            let events = db.list_events(50).expect("list sqlite events");
            let r6_rows: Vec<&AegisEvent> = events
                .iter()
                .filter(|e| {
                    e.source == EventSource::BehaviorEngine
                        && e.details.get("rule_id").and_then(|v| v.as_str())
                            == Some("suspicious_rwx_or_mprotect_exec")
                })
                .collect();
            assert_eq!(
                r6_rows.len(),
                1,
                "3 identical alerts in dedup window must collapse into 1 SQLite row"
            );
            assert_eq!(
                r6_rows[0].details.get("repeat_count").and_then(|v| v.as_u64()),
                Some(3),
                "collapsed alert row must record repeat_count == 3"
            );
            assert!(
                r6_rows[0].details.get("last_seen").and_then(|v| v.as_str()).is_some(),
                "collapsed alert row must record last_seen"
            );
            // Verify only ONE snapshot was written for the dedup group
            assert!(
                db.get_alert_explanation(&r6_rows[0].id)
                    .expect("get explanation")
                    .is_some(),
                "first alert of dedup group must have an explanation snapshot"
            );
        }

        // Check status split counters
        let status = state.status_snapshot().expect("status snapshot");
        assert_eq!(status.deduplicated_alerts_count, 2);
        assert_eq!(status.ebpf_ringbuf_bytes, EBPF_RINGBUF_BYTES);

        // Escalation to a DIFFERENT action level for the same (rule_id, exe) must NOT dedup
        let escalated = AegisEvent::new(
            EventSource::BehaviorEngine,
            Severity::High,
            Some(9801),
            Some("noisy_app".to_string()),
            "escalated action".to_string(),
            serde_json::json!({
                "rule_id": "suspicious_rwx_or_mprotect_exec",
                "target_exe": "/opt/untrusted/noisy_app",
                "action": "would_suspend"
            }),
        );
        state.publish_event(escalated);

        // Identical Quarantine events must NEVER dedup
        for _ in 0..2 {
            state.publish_event(AegisEvent::new(
                EventSource::Quarantine,
                Severity::High,
                None,
                Some("aegisd".to_string()),
                "quarantined /tmp/evil".to_string(),
                serde_json::json!({
                    "rule_id": "yara_evil",
                    "path": "/tmp/evil",
                    "action": "quarantined"
                }),
            ));
        }

        {
            let db = state.db.lock().expect("lock db");
            let events = db.list_events(50).expect("list sqlite events");
            let r6_rows = events
                .iter()
                .filter(|e| {
                    e.source == EventSource::BehaviorEngine
                        && e.details.get("rule_id").and_then(|v| v.as_str())
                            == Some("suspicious_rwx_or_mprotect_exec")
                })
                .count();
            assert_eq!(
                r6_rows, 2,
                "different action level (would_warn vs would_suspend) must NOT dedup together"
            );
            let quar_rows = events
                .iter()
                .filter(|e| e.source == EventSource::Quarantine)
                .count();
            assert_eq!(quar_rows, 2, "quarantine events must NEVER be deduplicated");
        }

        let _ = shutdown_tx.send(true);
        handle.await.expect("worker must exit cleanly");
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_allowlist_snapshot_loads_refreshes_and_avoids_sqlite_lock() {
        let tmp_dir =
            std::env::temp_dir().join(format!("aegis-allow-snap-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");

        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");
        db.add_allowlist(AllowKind::Path, "/opt/initial/tool", "startup path")
            .expect("seed startup path");
        db.add_allowlist(AllowKind::Rpm, "trusted-pkg", "startup rpm")
            .expect("seed startup rpm");

        let mut cfg = AegisConfig::default();
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.behavior.rules_dir = tmp_dir.join("rules.d");
        let state = DaemonState::new(tmp_dir.join("config.toml"), cfg, db);

        // Startup snapshot has initial entries immediately.
        let snap1 = state.allowlist_snapshot();
        assert!(snap1.is_path_or_hash_allowlisted("/opt/initial/tool", None));
        assert!(snap1.is_rpm_allowlisted("trusted-pkg"));
        assert!(!snap1.is_path_or_hash_allowlisted("/opt/added/tool", None));

        // Add new entries in SQLite and refresh snapshot.
        {
            let db = state.db.lock().expect("lock db");
            db.add_allowlist(AllowKind::Path, "/opt/added/tool", "added path")
                .expect("add path");
            db.add_allowlist(AllowKind::Sha256, "deadbeef", "added hash")
                .expect("add hash");
        }
        state.refresh_allowlist_snapshot();
        let snap2 = state.allowlist_snapshot();
        assert!(snap2.is_path_or_hash_allowlisted("/opt/added/tool", None));
        assert!(snap2.is_path_or_hash_allowlisted("/other", Some("deadbeef")));

        // Verify `is_event_allowlisted` does NOT lock `state.db` (holding `state.db.lock()`
        // on the same thread would deadlock if it tried).
        {
            let _db_guard = state.db.lock().expect("hold db lock");
            let ev = AegisEvent::new(
                EventSource::EbpfSensor,
                Severity::Info,
                Some(500),
                Some("tool".to_string()),
                "exec".to_string(),
                serde_json::json!({"path": "/opt/added/tool"}),
            );
            assert!(state.is_event_allowlisted(&ev));
        }

        // Remove entry and refresh snapshot.
        {
            let db = state.db.lock().expect("lock db");
            db.remove_allowlist("/opt/added/tool").expect("remove path");
        }
        state.refresh_allowlist_snapshot();
        let snap3 = state.allowlist_snapshot();
        assert!(!snap3.is_path_or_hash_allowlisted("/opt/added/tool", None));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_fanotify_exec_timeouts_exposed_in_status_snapshot() {
        let (state, tmp_dir) = make_test_state();
        assert_eq!(
            state
                .status_snapshot()
                .expect("initial status")
                .fanotify_exec_timeouts,
            0
        );

        state.fanotify_exec_timeouts.fetch_add(3, Ordering::Relaxed);
        let status = state.status_snapshot().expect("updated status");
        assert_eq!(status.fanotify_exec_timeouts, 3);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    struct MockSignaler {
        calls: Arc<Mutex<Vec<(u32, u64, bool, i32)>>>,
    }

    impl ProcessSignaler for MockSignaler {
        fn send_signal(
            &self,
            pid: u32,
            expected_start_time_ns: u64,
            start_time_from_proc: bool,
            sig: i32,
        ) -> Result<SignalOutcome> {
            self.calls
                .lock()
                .unwrap()
                .push((pid, expected_start_time_ns, start_time_from_proc, sig));
            Ok(SignalOutcome::Sent)
        }
    }

    fn make_stage5c_test_state(
        mode: aegis_common::config::RunMode,
    ) -> (
        Arc<DaemonState>,
        Arc<Mutex<Vec<(u32, u64, bool, i32)>>>,
        Arc<Mutex<HashSet<(u32, u64)>>>,
        PathBuf,
    ) {
        let tmp_dir =
            std::env::temp_dir().join(format!("aegis-stage5c-state-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open db");

        let mut cfg = AegisConfig::default();
        cfg.general.mode = mode;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.behavior.rules_dir = tmp_dir.join("rules.d");
        cfg.behavior.threshold_warn = 10;
        cfg.behavior.threshold_suspend = 60;
        cfg.behavior.threshold_kill = 120;

        let calls = Arc::new(Mutex::new(Vec::new()));
        let signaler = Arc::new(MockSignaler {
            calls: Arc::clone(&calls),
        });
        let alive_set = Arc::new(Mutex::new(HashSet::new()));
        let alive_ref = Arc::clone(&alive_set);
        let liveness = Arc::new(move |pid: u32, start_ns: u64, _from_proc: bool| {
            alive_ref.lock().unwrap().contains(&(pid, start_ns))
        });
        let leaders = Arc::new(HashSet::new);

        let state = Arc::new(DaemonState::new_for_test_with_hooks(
            tmp_dir.join("config.toml"),
            cfg,
            db,
            signaler,
            liveness,
            leaders,
        ));
        (state, calls, alive_set, tmp_dir)
    }

    fn make_persist_write_event(pid: u32, start_ns: u64, root_pid: u32, root_start_ns: u64) -> AegisEvent {
        let lineage = if pid == root_pid {
            serde_json::json!([
                { "pid": 1, "start_time_ns": 10, "comm": "systemd", "exe_path": "/usr/lib/systemd/systemd", "rpm_verified": true }
            ])
        } else {
            serde_json::json!([
                { "pid": root_pid, "start_time_ns": root_start_ns, "comm": "dropper", "exe_path": "/tmp/dropper", "rpm_verified": false },
                { "pid": 1, "start_time_ns": 10, "comm": "systemd", "exe_path": "/usr/lib/systemd/systemd", "rpm_verified": true }
            ])
        };
        AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::High,
            Some(pid),
            Some("dropper".to_string()),
            "persistence write".to_string(),
            serde_json::json!({
                "sensor": "security_file_open",
                "subkind": "persistence_write",
                "pid": pid,
                "start_time_ns": start_ns,
                "ppid": if pid == root_pid { 1 } else { root_pid },
                "uid": 1000,
                "comm": "dropper",
                "exe_path": "/tmp/dropper",
                "rpm_verified": false,
                "path": "/home/alice/.bashrc",
                "lineage": lineage
            }),
        )
    }

    fn make_memfd_create_event(pid: u32, start_ns: u64, root_pid: u32, root_start_ns: u64) -> AegisEvent {
        AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Medium,
            Some(pid),
            Some("child".to_string()),
            "memfd create".to_string(),
            serde_json::json!({
                "sensor": "sys_enter_memfd_create",
                "pid": pid,
                "start_time_ns": start_ns,
                "ppid": root_pid,
                "uid": 1000,
                "comm": "child",
                "exe_path": "/tmp/child",
                "rpm_verified": false,
                "memfd_name": "stage2",
                "lineage": [
                    { "pid": root_pid, "start_time_ns": root_start_ns, "comm": "dropper", "exe_path": "/tmp/dropper", "rpm_verified": false },
                    { "pid": 1, "start_time_ns": 10, "comm": "systemd", "exe_path": "/usr/lib/systemd/systemd", "rpm_verified": true }
                ]
            }),
        )
    }

    fn make_memfd_exec_event(pid: u32, start_ns: u64, root_pid: u32, root_start_ns: u64) -> AegisEvent {
        AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Critical,
            Some(pid),
            Some("child".to_string()),
            "memfd exec".to_string(),
            serde_json::json!({
                "sensor": "sched_process_exec",
                "pid": pid,
                "start_time_ns": start_ns,
                "ppid": root_pid,
                "uid": 1000,
                "comm": "child",
                "exe_path": "/memfd:stage2",
                "rpm_verified": false,
                "path": "/memfd:stage2",
                "lineage": [
                    { "pid": root_pid, "start_time_ns": root_start_ns, "comm": "dropper", "exe_path": "/tmp/dropper", "rpm_verified": false },
                    { "pid": 1, "start_time_ns": 10, "comm": "systemd", "exe_path": "/usr/lib/systemd/systemd", "rpm_verified": true }
                ]
            }),
        )
    }

    #[test]
    fn test_suspended_tree_enforce_lifecycle_keep_resume_kill_autokill_and_exit_cleanup() {
        use crate::proc_tree::ExeIdentity;
        use aegis_common::config::RunMode;

        let (state, calls, alive, tmp_dir) = make_stage5c_test_state(RunMode::Enforce);
        let unverified = |p: &str| ExeIdentity {
            exe_path: p.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        };

        let k_root = ProcessKey {
            pid: 8000,
            start_time_ns: 100_000,
        };
        let k_child = ProcessKey {
            pid: 8001,
            start_time_ns: 200_000,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(k_root, None, "dropper", unverified("/tmp/dropper"));
            tree.insert_synthetic_node(k_child, Some(k_root), "child", unverified("/tmp/child"));
        }
        alive.lock().unwrap().insert((8000, 100_000));
        alive.lock().unwrap().insert((8001, 200_000));

        // 1. Trigger suspend threshold (+65 >= 60, < 120).
        state.publish_event(make_persist_write_event(8000, 100_000, 8000, 100_000));
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(1)
        );
        let listed = state.list_suspended_trees();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].tree_id, 8000);
        assert!(!listed[0].kept_suspended);
        assert!(!listed[0].dry_run);
        assert_eq!(listed[0].members.len(), 2);
        {
            let sigs: Vec<(u32, i32)> = calls
                .lock()
                .unwrap()
                .iter()
                .map(|(p, _, _, s)| (*p, *s))
                .collect();
            assert_eq!(sigs, vec![(8000, libc::SIGSTOP), (8001, libc::SIGSTOP)]);
        }
        calls.lock().unwrap().clear();

        // 2. Keep suspended -> marks flag, sends ZERO signals, stays tracked (never auto-resumed).
        let kept = state
            .keep_tree_suspended(8000, 1000, 999)
            .expect("keep_tree_suspended must succeed");
        assert!(kept.kept_suspended);
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(1)
        );

        // 3. Resume -> sends SIGCONT top-down, clears suspended entry, resets tree score.
        let resumed = state
            .resume_suspended_tree(8000, 0, 999)
            .expect("resume_suspended_tree must succeed");
        assert_eq!(resumed.signaled_pids, vec![8000, 8001]);
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(0)
        );
        {
            let sigs: Vec<(u32, i32)> = calls
                .lock()
                .unwrap()
                .iter()
                .map(|(p, _, _, s)| (*p, *s))
                .collect();
            assert_eq!(sigs, vec![(8000, libc::SIGCONT), (8001, libc::SIGCONT)]);
        }
        calls.lock().unwrap().clear();

        // 4. Unknown tree_id must be rejected (cannot target arbitrary PIDs).
        assert!(state.kill_suspended_tree(99_999, 1000, 999).is_err());
        assert!(state.resume_suspended_tree(99_999, 0, 999).is_err());
        assert!(state.keep_tree_suspended(99_999, 1000, 999).is_err());

        // 5. Re-suspend tree 8000, then manual tree_kill -> freeze top-down + SIGKILL bottom-up.
        state.publish_event(make_persist_write_event(8000, 100_000, 8000, 100_000));
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(1)
        );
        calls.lock().unwrap().clear();

        let killed = state
            .kill_suspended_tree(8000, 1000, 999)
            .expect("kill_suspended_tree must succeed");
        assert_eq!(killed.signaled_pids, vec![8001, 8000]);
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(0)
        );
        {
            let sigs: Vec<(u32, i32)> = calls
                .lock()
                .unwrap()
                .iter()
                .map(|(p, _, _, s)| (*p, *s))
                .collect();
            assert_eq!(
                sigs,
                vec![
                    (8000, libc::SIGSTOP),
                    (8001, libc::SIGSTOP),
                    (8001, libc::SIGKILL),
                    (8000, libc::SIGKILL),
                ]
            );
        }
        calls.lock().unwrap().clear();

        // 6. Auto-kill at threshold_kill (65 + 75 = 140 >= 120) freezes top-down, kills bottom-up,
        //    and clears suspended entry automatically.
        let k_root2 = ProcessKey {
            pid: 8100,
            start_time_ns: 500_000,
        };
        let k_child2 = ProcessKey {
            pid: 8101,
            start_time_ns: 600_000,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(k_root2, None, "dropper", unverified("/tmp/dropper"));
            tree.insert_synthetic_node(k_child2, Some(k_root2), "child", unverified("/tmp/child"));
        }
        alive.lock().unwrap().insert((8100, 500_000));
        alive.lock().unwrap().insert((8101, 600_000));

        state.publish_event(make_persist_write_event(8100, 500_000, 8100, 500_000));
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(1)
        );
        calls.lock().unwrap().clear();

        state.publish_event(make_memfd_create_event(8101, 600_000, 8100, 500_000));
        state.publish_event(make_memfd_exec_event(8101, 600_000, 8100, 500_000));
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(0),
            "auto-kill must clear suspended_trees entry"
        );
        {
            let sigs: Vec<(u32, i32)> = calls
                .lock()
                .unwrap()
                .iter()
                .map(|(p, _, _, s)| (*p, *s))
                .collect();
            assert_eq!(
                sigs,
                vec![
                    (8100, libc::SIGSTOP),
                    (8101, libc::SIGSTOP),
                    (8101, libc::SIGKILL),
                    (8100, libc::SIGKILL),
                ]
            );
        }

        // 7. Automatic exit cleanup via `on_process_exited` and `prune_dead_suspended_trees`.
        let k_root3 = ProcessKey {
            pid: 8200,
            start_time_ns: 700_000,
        };
        let k_child3 = ProcessKey {
            pid: 8201,
            start_time_ns: 800_000,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(k_root3, None, "dropper", unverified("/tmp/dropper"));
            tree.insert_synthetic_node(k_child3, Some(k_root3), "child", unverified("/tmp/child"));
        }
        alive.lock().unwrap().insert((8200, 700_000));
        alive.lock().unwrap().insert((8201, 800_000));

        state.publish_event(make_persist_write_event(8200, 700_000, 8200, 700_000));
        assert_eq!(state.list_suspended_trees().len(), 1);

        // First member exits -> tree still tracked with 1 remaining member.
        assert_eq!(state.on_process_exited(k_root3), 0);
        alive.lock().unwrap().remove(&(8200, 700_000));
        let remaining = state.list_suspended_trees();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].members.len(), 1);
        assert_eq!(remaining[0].members[0].pid, 8201);

        // Last member dies (missed EVT_EXIT) -> reconciler liveness pruning removes tree.
        alive.lock().unwrap().remove(&(8201, 800_000));
        assert_eq!(state.prune_dead_suspended_trees(), 1);
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(0)
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_suspended_tree_dry_run_zero_signals_and_mode_switch_safety() {
        use crate::proc_tree::ExeIdentity;
        use aegis_common::config::RunMode;

        let (state, calls, alive, tmp_dir) = make_stage5c_test_state(RunMode::DryRun);
        let unverified = |p: &str| ExeIdentity {
            exe_path: p.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        };

        let k_dry = ProcessKey {
            pid: 9000,
            start_time_ns: 111_000,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(k_dry, None, "dropper", unverified("/tmp/dropper"));
        }
        alive.lock().unwrap().insert((9000, 111_000));

        // 1. Dry-run suspend tracks entry (`dry_run: true`) with ZERO signals.
        state.publish_event(make_persist_write_event(9000, 111_000, 9000, 111_000));
        assert!(calls.lock().unwrap().is_empty());
        let listed = state.list_suspended_trees();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].dry_run);

        let kept = state.keep_tree_suspended(9000, 1000, 500).unwrap();
        assert!(kept.kept_suspended && kept.dry_run);
        assert!(calls.lock().unwrap().is_empty());

        // 2. Mode switch dry-run -> enforce on a `dry_run: true` entry STILL sends ZERO signals!
        state.config.write().unwrap().general.mode = RunMode::Enforce;
        let dry_res = state.resume_suspended_tree(9000, 0, 500).unwrap();
        assert!(dry_res.dry_run);
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(0)
        );

        // 3. Mode switch enforce -> dry-run on a genuinely frozen (`dry_run: false`) tree:
        //    - tree_kill MUST refuse SIGKILL AND keep the tree in suspended_trees!
        //    - tree_resume MUST STILL send SIGCONT so frozen processes are never stranded!
        let k_frozen = ProcessKey {
            pid: 9100,
            start_time_ns: 222_000,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(k_frozen, None, "dropper", unverified("/tmp/dropper"));
        }
        alive.lock().unwrap().insert((9100, 222_000));

        state.publish_event(make_persist_write_event(9100, 222_000, 9100, 222_000));
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(calls.lock().unwrap()[0].3, libc::SIGSTOP);
        calls.lock().unwrap().clear();

        // Switch back to dry-run while tree 9100 is genuinely frozen.
        state.config.write().unwrap().general.mode = RunMode::DryRun;

        let kill_err = state
            .kill_suspended_tree(9100, 1000, 500)
            .expect_err("tree_kill in dry-run on genuinely frozen tree must refuse SIGKILL");
        assert!(kill_err.to_string().contains("refusing SIGKILL"));
        assert!(
            calls.lock().unwrap().is_empty(),
            "refused tree_kill must send ZERO signals"
        );
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(1),
            "genuinely frozen tree MUST remain in suspended_trees after dry-run kill refusal"
        );

        // Operator can still unfreeze it via tree_resume!
        let unfrozen = state
            .resume_suspended_tree(9100, 0, 500)
            .expect("tree_resume must still unfreeze genuinely frozen tree even in dry-run");
        assert!(!unfrozen.dry_run);
        assert_eq!(unfrozen.signaled_pids, vec![9100]);
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(calls.lock().unwrap()[0].3, libc::SIGCONT);
        assert_eq!(
            state.status_snapshot().unwrap().suspended_trees_count,
            Some(0)
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ip_reputation_hot_reload_via_rules_reload_and_periodic_refresh() {
        use std::io::Write;

        let tmp_dir = std::env::temp_dir().join(format!("aegis-state-iprep-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let rules_dir = PathBuf::from("/var/empty");
        let feed_path = tmp_dir.join("feodo_ipblocklist.txt");
        let allow_path = tmp_dir.join("ip-allowlist.txt");
        let cfg_path = tmp_dir.join("config.toml");

        // Write config TOML pointing to our temp feed + allowlist.
        let cfg_toml = format!(
            "[general]\nmode = \"dry-run\"\n[database]\ndb_path = \"{}\"\nevent_log_path = \"{}\"\n[behavior]\nrules_dir = \"{}\"\n[network]\nip_reputation_feeds = [\"{}\"]\nip_allowlist_path = \"{}\"\n",
            db_path.display(),
            log_path.display(),
            rules_dir.display(),
            feed_path.display(),
            allow_path.display(),
        );
        fs::write(&cfg_path, &cfg_toml).unwrap();

        let cfg = AegisConfig::load_from_path(&cfg_path).unwrap();
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).unwrap();
        let state = Arc::new(DaemonState::new(cfg_path, cfg, db));

        // Initially feed does not exist -> 0 exact, 0 cidrs.
        let st0 = state.status_snapshot().unwrap();
        assert_eq!(st0.ip_reputation_exact_count, 0);
        assert_eq!(st0.ip_reputation_cidr_count, 0);

        // Populate feed and trigger RulesReload (`reload_config`).
        {
            let mut f = fs::File::create(&feed_path).unwrap();
            writeln!(f, "198.51.100.42").unwrap();
            writeln!(f, "203.0.113.0/24 ; SBL9999").unwrap();
        }
        state
            .reload_config_with(|_, _| Ok(0))
            .expect("reload_config must succeed");

        let st1 = state.status_snapshot().unwrap();
        assert_eq!(st1.ip_reputation_exact_count, 1);
        assert_eq!(st1.ip_reputation_cidr_count, 1);
        assert!(state
            .ip_reputation_snapshot()
            .match_ip_str("198.51.100.42")
            .is_some());

        // Unchanged periodic tick must NOT re-parse feeds.
        let (reloaded_unchanged, _) = state.refresh_ip_reputation_periodic();
        assert!(!reloaded_unchanged);

        // Atomically replace feed (changing inode + size) -> periodic tick detects & reloads off-lock!
        let feed_tmp = tmp_dir.join("feodo.new");
        {
            let mut f = fs::File::create(&feed_tmp).unwrap();
            writeln!(f, "198.51.100.42").unwrap();
            writeln!(f, "198.51.100.43").unwrap();
            writeln!(f, "203.0.113.0/24 ; SBL9999").unwrap();
        }
        fs::rename(&feed_tmp, &feed_path).unwrap();

        let (reloaded_changed, _) = state.refresh_ip_reputation_periodic();
        assert!(reloaded_changed);
        let st2 = state.status_snapshot().unwrap();
        assert_eq!(st2.ip_reputation_exact_count, 2);
        assert_eq!(st2.ip_reputation_cidr_count, 1);
        assert!(state
            .ip_reputation_snapshot()
            .match_ip_str("198.51.100.43")
            .is_some());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_netd_block_worker_dispatches_non_blocking_dedups_and_fails_open() {
        let (state, tmp_dir) = make_test_state();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let dispatched: Arc<Mutex<Vec<IpBlockJob>>> = Arc::new(Mutex::new(Vec::new()));
        let disp_c = Arc::clone(&dispatched);

        let worker = start_netd_block_worker_with_dispatcher(
            Arc::clone(&state),
            shutdown_rx,
            move |job| {
                disp_c.lock().unwrap().push(job.clone());
                if job.ip == "203.0.113.7" {
                    anyhow::bail!("simulated aegis-netd offline");
                }
                Ok(format!("blocked_ip {} for {}s", job.ip, job.timeout_secs))
            },
        );

        // First enqueue succeeds; duplicate within cooldown is deduplicated.
        assert!(state.enqueue_ip_block("198.51.100.42".to_string(), 60, "feodo".to_string()));
        assert!(!state.enqueue_ip_block("198.51.100.42".to_string(), 60, "feodo".to_string()));
        // Failing IP must not crash worker; subsequent IP still executes.
        assert!(state.enqueue_ip_block("203.0.113.7".to_string(), 5, "spamhaus".to_string())); // clamped to 10s
        assert!(state.enqueue_ip_block("198.51.100.99".to_string(), 120, "emerging".to_string()));

        for _ in 0..40 {
            if dispatched.lock().unwrap().len() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let got = dispatched.lock().unwrap().clone();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].ip, "198.51.100.42");
        assert_eq!(got[0].timeout_secs, 60);
        assert_eq!(got[1].ip, "203.0.113.7");
        assert_eq!(got[1].timeout_secs, 10); // clamped from 5 -> 10
        assert_eq!(got[2].ip, "198.51.100.99");

        let _ = shutdown_tx.send(true);
        let _ = worker.await;
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_publish_arp_anomalies_persists_dry_run_and_enforce_alerts() {
        use std::net::Ipv4Addr;

        let (state, tmp_dir) = make_test_state();
        state.publish_arp_anomaly(
            &ArpAnomalyHit::GatewayMacChange {
                interface: "wlp2s0".to_string(),
                gateway_ip: Ipv4Addr::new(192, 168, 1, 1),
                old_mac: "aa:bb:cc:dd:ee:01".to_string(),
                new_mac: "de:ad:be:ef:00:02".to_string(),
            },
            true,
        );
        state.publish_arp_anomaly(
            &ArpAnomalyHit::DuplicateMac {
                interface: "wlp2s0".to_string(),
                mac: "de:ad:be:ef:00:02".to_string(),
                duplicate_ips: vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 20)],
            },
            false,
        );

        let rows = state.db.lock().unwrap().list_events(10).unwrap();
        assert_eq!(rows.len(), 2);
        let gw = rows
            .iter()
            .find(|r| r.details["anomaly_kind"] == "arp_gateway_mac_change")
            .expect("gateway MAC change persisted");
        assert_eq!(gw.source, EventSource::NetworkDefense);
        assert_eq!(gw.severity, Severity::High);
        assert!(gw.summary.starts_with("[dry-run] "));
        assert_eq!(gw.details["old_mac"], "aa:bb:cc:dd:ee:01");
        assert_eq!(gw.details["new_mac"], "de:ad:be:ef:00:02");
        assert_eq!(gw.details["schema"], "aegisd_stage6c_net_anomaly_v1");

        let dup = rows
            .iter()
            .find(|r| r.details["anomaly_kind"] == "arp_duplicate_mac")
            .expect("duplicate MAC persisted");
        assert!(!dup.summary.starts_with("[dry-run] "));
        assert_eq!(dup.details["mac"], "de:ad:be:ef:00:02");
        assert_eq!(dup.details["schema"], "aegisd_stage6c_net_anomaly_v1");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ransomware_incident_dry_run_sends_zero_signals_and_persists_critical_alert() {
        use crate::proc_tree::ExeIdentity;
        use aegis_common::config::RunMode;

        let (state, calls, alive, tmp_dir) = make_stage5c_test_state(RunMode::DryRun);
        let mut rx = state.event_tx.subscribe();

        let k_root = ProcessKey {
            pid: 9100,
            start_time_ns: 500_000,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(
                k_root,
                None,
                "locker",
                ExeIdentity {
                    exe_path: "/tmp/locker".to_string(),
                    exe_deleted: false,
                    other_mount_ns: false,
                    host_inode_matches: true,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
            );
        }
        alive.lock().unwrap().insert((9100, 500_000));

        let incident = RansomwareIncident::CanaryTamper {
            pid: 9100,
            tree_id: 9100,
            exe_path: "/tmp/locker".to_string(),
            comm: "locker".to_string(),
            canary_path: PathBuf::from("/home/alice/Documents/.00_aegis_accounts_backup.txt"),
            trigger_kind: "modify".to_string(),
            reason: "canary content SHA-256 mismatch".to_string(),
        };

        let ev = state.handle_ransomware_incident(&incident);

        // Zero signals sent in dry-run.
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(ev.source, EventSource::AntiRansomware);
        assert_eq!(ev.severity, Severity::Critical);
        assert!(ev.summary.starts_with("[dry-run] "));
        assert_eq!(ev.details["rule_id"], "ransomware:canary_tamper");
        assert_eq!(ev.details["action"], "would_suspend_tree");
        assert_eq!(ev.details["dry_run"], true);
        assert_eq!(ev.details["requires_operator_action"], false);
        assert_eq!(ev.details["persistent_notification"], false);
        assert_eq!(ev.details["tree_id"], 9100);
        assert_eq!(ev.details["snapshot_id"], serde_json::Value::Null);
        assert_eq!(ev.details["schema"], "aegisd_stage7a_ransomware_v1");

        // Persisted to SQLite and broadcast to live subscribers (`aegis-notify`).
        let rows = state.db.lock().unwrap().list_events(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, ev.id);
        assert_eq!(rows[0].source, EventSource::AntiRansomware);
        assert_eq!(rows[0].severity, Severity::Critical);

        let streamed = rx.try_recv().expect("broadcast event received");
        assert_eq!(streamed.id, ev.id);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ransomware_incident_enforce_suspends_unprotected_tree_skips_protected_and_supports_resume_kill() {
        use crate::proc_tree::ExeIdentity;
        use aegis_common::config::RunMode;

        let (state, calls, alive, tmp_dir) = make_stage5c_test_state(RunMode::Enforce);
        let unverified = |p: &str| ExeIdentity {
            exe_path: p.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        };
        let verified_aegis = ExeIdentity {
            exe_path: "/usr/local/sbin/aegisd".to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        };

        let k_root = ProcessKey {
            pid: 9200,
            start_time_ns: 600_000,
        };
        let k_child = ProcessKey {
            pid: 9201,
            start_time_ns: 600_100,
        };
        let k_protected = ProcessKey {
            pid: 9202,
            start_time_ns: 600_200,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(k_root, None, "ransom", unverified("/tmp/ransom"));
            tree.insert_synthetic_node(k_child, Some(k_root), "worker", unverified("/tmp/worker"));
            // Protected Aegis binary attached under the subtree must NEVER be signaled.
            tree.insert_synthetic_node(k_protected, Some(k_root), "aegisd", verified_aegis);
        }
        alive.lock().unwrap().insert((9200, 600_000));
        alive.lock().unwrap().insert((9201, 600_100));
        alive.lock().unwrap().insert((9202, 600_200));

        let incident = RansomwareIncident::HighEntropyMassWrite {
            pid: 9201,
            tree_id: 9200,
            exe_path: "/tmp/worker".to_string(),
            comm: "worker".to_string(),
            distinct_files: 16,
            high_entropy_files: 14,
            max_entropy: 7.94,
            window_secs: 10,
            sample_paths: vec!["/home/alice/Documents/a.docx".to_string()],
        };

        // 1. Enforce suspends unprotected members top-down and skips protected member.
        let ev = state.handle_ransomware_incident(&incident);
        assert_eq!(ev.source, EventSource::AntiRansomware);
        assert_eq!(ev.severity, Severity::Critical);
        assert!(!ev.summary.starts_with("[dry-run] "));
        assert_eq!(ev.details["rule_id"], "ransomware:high_entropy_mass_write");
        assert_eq!(ev.details["action"], "suspend");
        assert_eq!(ev.details["dry_run"], false);
        assert_eq!(ev.details["requires_operator_action"], true);
        assert_eq!(ev.details["persistent_notification"], true);
        assert_eq!(ev.details["protected_skipped"], 1);
        assert_eq!(ev.details["schema"], "aegisd_stage7a_ransomware_v1");

        {
            let sigs: Vec<(u32, i32)> = calls
                .lock()
                .unwrap()
                .iter()
                .map(|(p, _, _, s)| (*p, *s))
                .collect();
            assert_eq!(sigs, vec![(9200, libc::SIGSTOP), (9201, libc::SIGSTOP)]);
        }
        calls.lock().unwrap().clear();

        let listed = state.list_suspended_trees();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].tree_id, 9200);
        assert!(!listed[0].dry_run);
        assert_eq!(listed[0].protected_skipped, 1);

        // 2. Operator resume delivers SIGCONT to unprotected members and clears suspended_trees.
        let resumed = state
            .resume_suspended_tree(9200, 0, 777)
            .expect("resume_suspended_tree must succeed");
        assert_eq!(resumed.signaled_pids, vec![9200, 9201]);
        assert!(state.list_suspended_trees().is_empty());
        calls.lock().unwrap().clear();

        // 3. Re-trigger with mass-rename burst, then operator kill delivers SIGSTOP + bottom-up SIGKILL.
        let rename_incident = RansomwareIncident::MassRenameBurst {
            pid: 9201,
            tree_id: 9200,
            exe_path: "/tmp/worker".to_string(),
            comm: "worker".to_string(),
            distinct_renames: 18,
            window_secs: 10,
            sample_renames: vec!["/home/alice/a.pdf -> /home/alice/a.pdf.locked".to_string()],
        };
        let ev2 = state.handle_ransomware_incident(&rename_incident);
        assert_eq!(ev2.details["rule_id"], "ransomware:mass_rename_burst");
        assert_eq!(ev2.details["action"], "suspend");
        calls.lock().unwrap().clear();

        let killed = state
            .kill_suspended_tree(9200, 1000, 777)
            .expect("kill_suspended_tree must succeed");
        assert_eq!(killed.signaled_pids, vec![9201, 9200]);
        assert_eq!(killed.protected_skipped, 1);
        assert!(state.list_suspended_trees().is_empty());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_ransomware_incident_hook_attaches_snapshot_id_and_respects_dry_run_and_cooldown() {
        use crate::btrfs_snapshot::{
            DiskSpaceInfo, FsProbe, FsStatInfo, BTRFS_SUBVOL_ROOT_INO, BTRFS_SUPER_MAGIC_I64,
        };
        use crate::proc_tree::ExeIdentity;
        use aegis_common::config::RunMode;
        use std::os::unix::fs::PermissionsExt;

        struct FakeBtrfsProbe {
            source: PathBuf,
            snap_dir: PathBuf,
            btrfs_bin: PathBuf,
        }
        impl FsProbe for FakeBtrfsProbe {
            fn stat_dir_nofollow(&self, path: &Path) -> std::io::Result<FsStatInfo> {
                if path == self.source || (path == self.snap_dir && self.snap_dir.exists()) {
                    return Ok(FsStatInfo {
                        fs_type: BTRFS_SUPER_MAGIC_I64,
                        fsid: [11, 22],
                        st_ino: BTRFS_SUBVOL_ROOT_INO,
                        st_dev: 99,
                        st_uid: 0,
                        st_mode: (libc::S_IFDIR | 0o700) as u32,
                    });
                }
                Err(std::io::Error::from_raw_os_error(libc::ENOENT))
            }
            fn disk_space(&self, _path: &Path) -> std::io::Result<DiskSpaceInfo> {
                Ok(DiskSpaceInfo {
                    total_bytes: 100 * 1024 * 1024 * 1024,
                    free_bytes: 50 * 1024 * 1024 * 1024,
                    free_percent: 50.0,
                })
            }
            fn find_btrfs_bin(&self) -> Option<PathBuf> {
                Some(self.btrfs_bin.clone())
            }
        }

        let (state, _calls, alive, tmp_dir) = make_stage5c_test_state(RunMode::DryRun);
        let source_subvol = tmp_dir.join("home");
        let snapshot_dir = source_subvol.join(".aegis-snapshots");
        fs::create_dir_all(&source_subvol).unwrap();

        let call_log = tmp_dir.join("mock_btrfs.log");
        let mock_btrfs = tmp_dir.join("mock_btrfs.py");
        fs::write(
            &mock_btrfs,
            format!(
                r#"#!/usr/bin/python3
import os, sys
with open({log:?}, "a", encoding="utf-8") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
args = sys.argv[1:]
if args[:3] == ["subvolume", "create", "--"]:
    os.makedirs(args[3], exist_ok=True)
    sys.exit(0)
if args[:4] == ["subvolume", "snapshot", "-r", "--"]:
    os.makedirs(args[5], exist_ok=True)
    sys.exit(0)
sys.exit(1)
"#,
                log = call_log.to_string_lossy().to_string()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_btrfs, fs::Permissions::from_mode(0o755)).unwrap();

        {
            let mut cfg = state.config.write().unwrap();
            cfg.ransomware.enable_btrfs_snapshots = true;
            cfg.ransomware.btrfs_source_subvol = source_subvol.clone();
            cfg.ransomware.btrfs_snapshot_dir = snapshot_dir.clone();
            cfg.ransomware.btrfs_incident_cooldown_secs = 300;
        }
        state.set_btrfs_manager_for_test(Arc::new(BtrfsSnapshotManager::with_probe(Arc::new(
            FakeBtrfsProbe {
                source: source_subvol.clone(),
                snap_dir: snapshot_dir.clone(),
                btrfs_bin: mock_btrfs.clone(),
            },
        ))));
        assert!(state.status_snapshot().unwrap().btrfs_available);

        let k_root = ProcessKey {
            pid: 9300,
            start_time_ns: 700_000,
        };
        {
            let mut tree = state.proc_tree.lock().unwrap();
            tree.insert_synthetic_node(
                k_root,
                None,
                "locker",
                ExeIdentity {
                    exe_path: "/tmp/locker".to_string(),
                    exe_deleted: false,
                    other_mount_ns: false,
                    host_inode_matches: true,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
            );
        }
        alive.lock().unwrap().insert((9300, 700_000));

        let incident = RansomwareIncident::CanaryTamper {
            pid: 9300,
            tree_id: 9300,
            exe_path: "/tmp/locker".to_string(),
            comm: "locker".to_string(),
            canary_path: source_subvol.join("alice/.00_aegis_accounts_backup.txt"),
            trigger_kind: "modify".to_string(),
            reason: "canary tampered".to_string(),
        };

        // 1. DRY-RUN: `snapshot_id` on incident event MUST remain `None`, audit event records
        //    `would_create_snapshot` with `planned_snapshot_name`, and ZERO `btrfs` calls occur!
        let ev_dry = state.handle_ransomware_incident(&incident);
        assert_eq!(ev_dry.details["snapshot_id"], serde_json::Value::Null);
        assert!(!call_log.exists(), "dry-run must NEVER invoke btrfs");
        assert!(!snapshot_dir.exists(), "dry-run must NEVER create snapshot_dir");

        let rows = state.db.lock().unwrap().list_events(10).unwrap();
        let audit_dry = rows
            .iter()
            .find(|r| r.details["action"] == "would_create_snapshot")
            .expect("dry-run would_create_snapshot audit event emitted");
        assert!(audit_dry.summary.starts_with("[dry-run] "));
        assert!(audit_dry.details["planned_snapshot_name"]
            .as_str()
            .is_some_and(|n| n.starts_with("aegis-incident-")));
        assert_eq!(
            audit_dry.details["schema"],
            "aegisd_stage7b_btrfs_snapshot_v1"
        );

        // 2. ENFORCE: reset cooldown, start background worker -> incident attaches non-null
        //    `snapshot_id`, worker creates nested subvol + read-only `-r` snapshot, and second
        //    immediate incident within cooldown returns `snapshot_id = None`.
        *state.btrfs_incident_last_ms.lock().unwrap() = None;
        state.config.write().unwrap().general.mode = RunMode::Enforce;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker = start_btrfs_snapshot_worker(Arc::clone(&state), shutdown_rx);

        let ev_enf = state.handle_ransomware_incident(&incident);
        let snap_id = ev_enf.details["snapshot_id"]
            .as_str()
            .expect("enforce incident must attach real snapshot_id")
            .to_string();
        assert!(snap_id.starts_with("aegis-incident-"));

        // Wait for background worker to execute mock btrfs.
        for _ in 0..40 {
            if snapshot_dir.join(&snap_id).is_dir() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(snapshot_dir.join(&snap_id).is_dir());
        let logged = fs::read_to_string(&call_log).unwrap();
        assert!(logged.contains("subvolume create --"));
        assert!(logged.contains("subvolume snapshot -r --"));

        // Second immediate incident hits cooldown -> `snapshot_id == null`.
        let ev_cooldown = state.handle_ransomware_incident(&incident);
        assert_eq!(ev_cooldown.details["snapshot_id"], serde_json::Value::Null);

        let _ = shutdown_tx.send(true);
        let _ = worker.await;
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_allowlist_exe_path_and_verified_rpm_suppresses_mprotect_rule6_without_weakening_deleted_exe() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "aegis_allowlist_mprotect_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 5, 2).unwrap();
        db.add_allowlist(
            AllowKind::Path,
            "/opt/custom-ide/Custom IDE/custom-ide",
            "local IDE JIT",
        )
        .unwrap();
        db.add_allowlist(AllowKind::Rpm, "custom-jit-rpm", "trusted RPM")
            .unwrap();

        let mut cfg = AegisConfig::default();
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.behavior.rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("crates/aegisd must live under <workspace>/crates/aegisd")
            .join("config/rules.d");
        let state = DaemonState::new(tmp_dir.join("config.toml"), cfg, db);

        let make_mprotect = |pid: u32,
                             exe: &str,
                             deleted: bool,
                             host_match: bool,
                             rpm_pkg: Option<&str>,
                             rpm_ver: bool| {
            AegisEvent::new(
                EventSource::EbpfSensor,
                Severity::Medium,
                Some(pid),
                Some("custom-ide".to_string()),
                "mprotect PROT_EXEC".to_string(),
                serde_json::json!({
                    "sensor": "sys_enter_mprotect",
                    "pid": pid,
                    "start_time_ns": 1000,
                    "ppid": 1,
                    "parent_start_time_ns": 1,
                    "uid": 1000,
                    "comm": "custom-ide",
                    "exe_path": exe,
                    "exe_deleted": deleted,
                    "host_inode_matches": host_match,
                    "rpm_package": rpm_pkg,
                    "rpm_verified": rpm_ver,
                    "len_bytes": 4096,
                    "prot": 7,
                    "lineage": [],
                }),
            )
        };

        // 1. Allowlisted exe_path with host_inode_matches=true && !deleted is suppressed.
        let ev_allowed = make_mprotect(
            4001,
            "/opt/custom-ide/Custom IDE/custom-ide",
            false,
            true,
            None,
            false,
        );
        assert!(state.is_event_allowlisted(&ev_allowed));
        state.publish_event(ev_allowed);

        // 2. Allowlisted verified RPM with host_inode_matches=true && !deleted is suppressed.
        let ev_rpm = make_mprotect(
            4002,
            "/opt/custom/jit",
            false,
            true,
            Some("custom-jit-rpm"),
            true,
        );
        assert!(state.is_event_allowlisted(&ev_rpm));
        state.publish_event(ev_rpm);

        // Verify Rule 6 recorded ZERO hits for the two allowlisted events.
        let stats_before = state.behavior.read().unwrap().stats_snapshot();
        let r6_before = stats_before
            .rules
            .iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("Rule 6 loaded");
        assert_eq!(r6_before.hits_count, 0);

        // 3. Deleted or mismatched-inode binary at the SAME path is NEVER allowlisted -> triggers Rule 6!
        let ev_deleted = make_mprotect(
            4003,
            "/opt/custom-ide/Custom IDE/custom-ide",
            true,
            true,
            None,
            false,
        );
        assert!(!state.is_event_allowlisted(&ev_deleted));
        state.publish_event(ev_deleted);

        let ev_mismatch = make_mprotect(
            4004,
            "/opt/custom-ide/Custom IDE/custom-ide",
            false,
            false,
            None,
            false,
        );
        assert!(!state.is_event_allowlisted(&ev_mismatch));
        state.publish_event(ev_mismatch);

        let stats_after = state.behavior.read().unwrap().stats_snapshot();
        let r6_after = stats_after
            .rules
            .iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("Rule 6 loaded");
        assert_eq!(
            r6_after.hits_count, 2,
            "deleted and mismatched-inode executables must still trigger Rule 6"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

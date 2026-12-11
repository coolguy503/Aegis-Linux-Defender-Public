//! JSON-lines IPC request and response protocol definitions for `/run/aegis/aegis.sock`.

use crate::event::AegisEvent;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Category of allowlist item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowKind {
    Path,
    Sha256,
    Rpm,
}

impl AllowKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Sha256 => "sha256",
            Self::Rpm => "rpm",
        }
    }

    pub fn from_str_checked(value: &str) -> Option<Self> {
        match value {
            "path" => Some(Self::Path),
            "sha256" => Some(Self::Sha256),
            "rpm" => Some(Self::Rpm),
            _ => None,
        }
    }
}

/// Action taken or observed by `aegis-dnsd` when evaluating a DNS query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsReportAction {
    WouldBlockDomain,
    BlockedDomain,
    DgaDetected,
}

impl DnsReportAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WouldBlockDomain => "would_block_domain",
            Self::BlockedDomain => "blocked_domain",
            Self::DgaDetected => "dga_detected",
        }
    }
}

/// Target tool selector for `IpcRequest::AuditRun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditToolTarget {
    Aide,
    Lynis,
    Rkhunter,
    Chkrootkit,
    All,
}

impl AuditToolTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aide => "aide",
            Self::Lynis => "lynis",
            Self::Rkhunter => "rkhunter",
            Self::Chkrootkit => "chkrootkit",
            Self::All => "all",
        }
    }
}

/// Request sent by `aegisctl`, `aegis-notify`, or `aegis-dnsd` as a single JSON line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    ListEvents { limit: usize },
    SubscribeEvents,
    Scan { path: PathBuf },
    QuarantineList,
    QuarantineFile {
        path: PathBuf,
        reason: String,
        #[serde(default)]
        rule_or_alert_id: Option<String>,
    },
    QuarantineRestore { id: String },
    AllowList,
    AllowAdd {
        kind: AllowKind,
        value: String,
        comment: String,
    },
    AllowRemove { value: String },
    RulesReload,
    RulesTest { path: PathBuf },
    RulesExplain { alert_id: String },
    RulesStats,
    RuleDisable { rule_id: String },
    RuleEnable { rule_id: String },
    TreeList,
    TreeKill { tree_id: u32 },
    TreeKeepSuspended { tree_id: u32 },
    TreeResume { tree_id: u32 },
    NetBlockIp {
        ip: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
        reason: String,
    },
    NetUnblockIp { ip: String },
    NetListBlocked,
    ReportDnsEvent {
        domain: String,
        qtype: String,
        action: DnsReportAction,
        reason: String,
        #[serde(default)]
        matched_rule: Option<String>,
        dry_run: bool,
        #[serde(default)]
        client_ip: Option<String>,
    },
    SnapshotList,
    SnapshotCreate {
        #[serde(default)]
        reason: Option<String>,
    },
    SnapshotDelete {
        name: String,
    },
    SnapshotRestoreFile {
        snapshot_name: String,
        rel_path: String,
    },
    SnapshotRollbackPlan {
        name: String,
    },
    AuditStatus,
    AuditHygiene,
    AuditRun {
        tool: AuditToolTarget,
    },
    DbStatus,
    DbVacuum,
    Update,
    Report,
}

impl IpcRequest {
    /// Internal event report strictly restricted to `aegis-dnsd` (or `root` for tests).
    pub fn is_dns_daemon_report(&self) -> bool {
        matches!(self, Self::ReportDnsEvent { .. })
    }
    /// Read-only commands allowed for any member of group `aegis` (or `root`).
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Status
            | Self::ListEvents { .. }
            | Self::SubscribeEvents
            | Self::QuarantineList
            | Self::AllowList
            | Self::RulesTest { .. }
            | Self::RulesExplain { .. }
            | Self::RulesStats
            | Self::TreeList
            | Self::NetListBlocked
            | Self::SnapshotList
            | Self::SnapshotRollbackPlan { .. }
            | Self::AuditStatus
            | Self::AuditHygiene
            | Self::DbStatus
            | Self::Update
            | Self::Report
        )
    }

    /// Restrictive defensive actions allowed for group `aegis` (via `SO_PEERCRED`) with no Polkit prompt.
    pub fn is_restrictive_group_action(&self) -> bool {
        matches!(
            self,
            Self::TreeKill { .. }
            | Self::TreeKeepSuspended { .. }
            | Self::QuarantineFile { .. }
            | Self::NetBlockIp { .. }
            | Self::Scan { .. }
            | Self::RulesReload
        )
    }

    /// Permissive actions that relax security posture and MUST pass Polkit (`auth_admin_keep`).
    pub fn polkit_action_id(&self) -> Option<&'static str> {
        match self {
            Self::AllowAdd { .. } | Self::AllowRemove { .. } => Some("org.aegis.allow.manage"),
            Self::QuarantineRestore { .. } | Self::SnapshotRestoreFile { .. } => {
                Some("org.aegis.quarantine.restore")
            }
            Self::TreeResume { .. } => Some("org.aegis.process.resume"),
            Self::RuleDisable { .. }
            | Self::RuleEnable { .. }
            | Self::NetUnblockIp { .. }
            | Self::SnapshotCreate { .. }
            | Self::SnapshotDelete { .. }
            | Self::AuditRun { .. }
            | Self::DbVacuum => Some("org.aegis.rules.manage"),
            _ => None,
        }
    }
}

/// Response returned by `aegisd` as a single JSON line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok {
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<IpcPayload>,
    },
    Error {
        message: String,
    },
    StreamEvent {
        event: AegisEvent,
    },
}

/// Typed payload variants inside an `IpcResponse::Ok`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcPayload {
    DaemonStatus(DaemonStatusDto),
    Events { events: Vec<AegisEvent> },
    QuarantineEntries { entries: Vec<QuarantineEntryDto> },
    AllowEntries { entries: Vec<AllowEntryDto> },
    FeedStatuses { feeds: Vec<FeedStatusDto> },
    ScanResult(ScanReportDto),
    RuleTestReport(RuleTestReportDto),
    AlertExplanation(AlertExplanationDto),
    RuleStatsReport(RuleStatsReportDto),
    SuspendedTrees { trees: Vec<SuspendedTreeDto> },
    BlockedIps { entries: Vec<BlockedIpDto> },
    Snapshots(SnapshotListDto),
    RollbackPlan(RollbackPlanDto),
    AuditStatus(AuditStatusDto),
    AuditHygiene(AuditHygieneDto),
    AuditRunQueued(AuditRunQueuedDto),
    DbStatus(DbStatusDto),
    DbVacuum(DbVacuumReportDto),
    Report(UnifiedReportDto),
}

/// Summary of `aegisd`, `aegis-scand`, eBPF sensors, behavior engine, and retention state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusDto {
    pub version: String,
    pub mode: String,
    pub dry_run: bool,
    pub uptime_seconds: u64,
    pub fanotify_active: bool,
    /// Number of fanotify exec-hook scans that exceeded `fanotify_timeout_ms` and failed open.
    #[serde(default)]
    pub fanotify_exec_timeouts: u64,
    pub scand_online: bool,
    pub scand_pid: Option<u32>,
    pub ebpf_status: String,
    pub ebpf_attached_hooks: usize,
    pub ebpf_total_hooks: usize,
    #[serde(default)]
    pub ebpf_ringbuf_bytes: usize,
    /// Configured capacity of the userspace single-FIFO eBPF event queue.
    #[serde(default)]
    pub ebpf_queue_capacity: usize,
    /// Current number of raw events waiting in the userspace single-FIFO eBPF event queue.
    #[serde(default)]
    pub ebpf_queue_depth: usize,
    /// Kernel eBPF ring-buffer reserve failures (`stats_map[0]`).
    pub ebpf_dropped_events: u64,
    /// Per-event-kind kernel eBPF ring-buffer reserve failures (non-zero kinds only).
    #[serde(default)]
    pub ebpf_dropped_by_kind: BTreeMap<String, u64>,
    /// Total events shed or dropped at the userspace single-FIFO eBPF event queue.
    #[serde(default)]
    pub ebpf_userspace_dropped_events: u64,
    /// Per-event-kind userspace eBPF event queue drops (non-zero kinds only).
    #[serde(default)]
    pub ebpf_userspace_dropped_by_kind: BTreeMap<String, u64>,
    pub tracked_processes_count: usize,
    #[serde(default)]
    pub proc_tree_max_entries: usize,
    #[serde(default)]
    pub proc_tree_evictions: u64,
    pub behavior_rules_loaded: usize,
    pub active_behavior_trees: usize,
    /// Number of currently tracked suspended process trees (Stage 5c).
    pub suspended_trees_count: Option<u32>,
    /// Userspace alert-explanation snapshot queue-full drops (`ALERT_SNAPSHOT_QUEUE_CAPACITY = 256`).
    pub dropped_alert_snapshots: u64,
    /// Userspace live IPC broadcast channel lag drops (`event_tx`, capacity 1024).
    #[serde(default)]
    pub ipc_stream_lagged_events: u64,
    /// Rate-limiter, connect-dedup, and non-socket dup2 low-signal suppressions.
    pub aggregated_low_signal_count: u64,
    /// Repeat alerts collapsed within the configurable alert deduplication window.
    #[serde(default)]
    pub deduplicated_alerts_count: u64,
    pub memory_events_count: usize,
    pub yara_rules_files_loaded: usize,
    pub threat_hashes_count: u64,
    #[serde(default)]
    pub ip_reputation_exact_count: usize,
    #[serde(default)]
    pub ip_reputation_cidr_count: usize,
    #[serde(default)]
    pub btrfs_available: bool,
    #[serde(default)]
    pub btrfs_snapshots_count: usize,
    pub clamd_available: bool,
    pub total_events_recorded: u64,
    pub quarantined_files_count: u64,
    pub allowlist_count: u64,
    pub open_findings_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDetectionDto {
    pub path: String,
    pub sha256: String,
    pub engine: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReportDto {
    pub target_path: String,
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub skipped_oversized: u64,
    pub duration_ms: u64,
    pub detections: Vec<ScanDetectionDto>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageHopDto {
    pub pid: u32,
    pub start_time_ns: u64,
    pub comm: String,
    pub exe_path: String,
    #[serde(default)]
    pub exe_deleted: bool,
    #[serde(default)]
    pub other_mount_ns: bool,
    #[serde(default = "default_true")]
    pub host_inode_matches: bool,
    #[serde(default)]
    pub exe_sha256: Option<String>,
    #[serde(default)]
    pub rpm_package: Option<String>,
    #[serde(default)]
    pub rpm_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedEventStepDto {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub pid: u32,
    pub start_time_ns: u64,
    pub comm: String,
    pub exe_path: String,
    #[serde(default)]
    pub exe_sha256: Option<String>,
    #[serde(default)]
    pub rpm_package: Option<String>,
    #[serde(default)]
    pub rpm_verified: bool,
    pub path: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromotedByDto {
    pub event_kind: String,
    pub pid: u32,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleHitDto {
    pub alert_id: String,
    pub rule_id: String,
    pub description: String,
    pub severity: String,
    pub tree_id: u32,
    pub target_pid: u32,
    pub target_start_time_ns: u64,
    pub target_comm: String,
    pub target_exe: String,
    #[serde(default)]
    pub target_sha256: Option<String>,
    #[serde(default)]
    pub target_rpm: Option<String>,
    #[serde(default)]
    pub target_rpm_verified: bool,
    pub score_added: u32,
    pub cumulative_score: f64,
    pub action: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_by: Option<PromotedByDto>,
    pub matched_events: Vec<MatchedEventStepDto>,
    pub lineage: Vec<LineageHopDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestReportDto {
    pub file_path: String,
    pub events_processed: u64,
    pub parse_errors: u64,
    pub rules_evaluated: usize,
    pub hits: Vec<RuleHitDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertExplanationDto {
    pub hit: RuleHitDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopProcessHitDto {
    pub exe_path: String,
    pub display_comm: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleStatEntryDto {
    pub rule_id: String,
    pub description: String,
    pub severity: String,
    pub score: u32,
    pub enabled: bool,
    pub hits_count: u64,
    pub last_hit_at: Option<DateTime<Utc>>,
    pub top_processes: Vec<TopProcessHitDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleStatsReportDto {
    pub rules: Vec<RuleStatEntryDto>,
}

/// Quarantine metadata record with preserved POSIX mode, uid/gid, xattrs, and alert/rule ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntryDto {
    pub id: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub sha256: String,
    pub file_mode: u32,
    pub file_uid: u32,
    pub file_gid: u32,
    pub xattrs_json: String,
    pub rule_or_alert_id: String,
    pub reason: String,
    pub quarantined_at: DateTime<Utc>,
    pub restored: bool,
}

/// Single tracked process inside a suspended process tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuspendedProcessDto {
    pub pid: u32,
    pub start_time_ns: u64,
    /// True when `start_time_ns` came from `/proc/<pid>/stat` (`CLOCK_BOOTTIME` ticks)
    /// rather than eBPF `task->start_time` (`CLOCK_MONOTONIC` ns).
    #[serde(default)]
    pub start_time_from_proc: bool,
    pub comm: String,
    pub exe_path: String,
}

/// Tracked suspended process tree awaiting operator decision (`kill`, `resume`, or `keep-suspended`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspendedTreeDto {
    pub tree_id: u32,
    pub root_pid: u32,
    pub root_start_time_ns: u64,
    pub root_exe: String,
    pub members: Vec<SuspendedProcessDto>,
    #[serde(default)]
    pub protected_skipped: usize,
    pub rule_id: String,
    pub alert_id: String,
    pub score: f64,
    pub suspended_at: DateTime<Utc>,
    pub kept_suspended: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedIpDto {
    pub ip: String,
    pub reason: String,
    pub blocked_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotEntryDto {
    pub name: String,
    pub kind: String,
    pub created_at: String,
    pub path: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotListDto {
    pub btrfs_available: bool,
    pub source_subvol: String,
    pub snapshot_dir: String,
    #[serde(default)]
    pub free_bytes: Option<u64>,
    #[serde(default)]
    pub free_percent: Option<f64>,
    pub snapshots: Vec<SnapshotEntryDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackPlanDto {
    pub snapshot_name: String,
    pub snapshot_path: String,
    pub source_subvol: String,
    pub read_only: bool,
    pub warning: String,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowEntryDto {
    pub id: i64,
    pub kind: AllowKind,
    pub value: String,
    pub comment: String,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingEntryDto {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub module: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedStatusDto {
    pub feed_name: String,
    pub last_updated: DateTime<Utc>,
    pub item_count: u64,
    pub sha256: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRunDto {
    pub id: String,
    pub tool: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// One of `"clean"`, `"warnings"`, `"error"`, `"unavailable"`, `"timeout"`.
    pub status: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub warnings_count: u64,
    #[serde(default)]
    pub score: Option<u32>,
    pub summary: String,
    #[serde(default)]
    pub details: serde_json::Value,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStatusDto {
    pub running_tools: Vec<String>,
    pub latest_runs: Vec<AuditRunDto>,
    pub history: Vec<AuditRunDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HygieneCheckDto {
    pub id: String,
    pub title: String,
    /// One of `"pass"`, `"warn"`, `"fail"`, `"unknown"`.
    pub status: String,
    pub summary: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditHygieneDto {
    pub checked_at: DateTime<Utc>,
    pub checks: Vec<HygieneCheckDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRunQueuedDto {
    pub queued_tools: Vec<String>,
    pub already_running: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStatusDto {
    pub db_path: String,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_count: u64,
    pub reclaimable_bytes: u64,
    pub auto_vacuum_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbVacuumReportDto {
    pub db_path: String,
    pub pages_before: u64,
    pub pages_after: u64,
    pub freelist_before: u64,
    pub freelist_after: u64,
    pub size_bytes_before: u64,
    pub size_bytes_after: u64,
    pub reclaimed_bytes: u64,
    pub wal_checkpoint_busy: i64,
    pub auto_vacuum_mode: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedReportDto {
    pub generated_at: DateTime<Utc>,
    pub status: DaemonStatusDto,
    pub feeds: Vec<FeedStatusDto>,
    pub findings: Vec<FindingEntryDto>,
    pub recent_events: Vec<AegisEvent>,
    #[serde(default)]
    pub audit_runs: Vec<AuditRunDto>,
    #[serde(default)]
    pub hygiene_checks: Vec<HygieneCheckDto>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_daemon_status_dto_phase_a1_fields_roundtrip_and_defaults() {
        // Legacy payload missing the Phase A1 fields must deserialize cleanly via #[serde(default)].
        let legacy_json = serde_json::json!({
            "version": "0.4.5",
            "mode": "dry-run",
            "dry_run": true,
            "uptime_seconds": 12,
            "fanotify_active": true,
            "scand_online": true,
            "scand_pid": 1234,
            "ebpf_status": "ACTIVE",
            "ebpf_attached_hooks": 13,
            "ebpf_total_hooks": 13,
            "ebpf_dropped_events": 0,
            "tracked_processes_count": 42,
            "behavior_rules_loaded": 9,
            "active_behavior_trees": 1,
            "suspended_trees_count": null,
            "dropped_alert_snapshots": 0,
            "aggregated_low_signal_count": 0,
            "memory_events_count": 0,
            "yara_rules_files_loaded": 0,
            "threat_hashes_count": 0,
            "clamd_available": false,
            "total_events_recorded": 0,
            "quarantined_files_count": 0,
            "allowlist_count": 0,
            "open_findings_count": 0
        });

        let mut dto: DaemonStatusDto =
            serde_json::from_value(legacy_json).expect("legacy status JSON must deserialize");
        assert_eq!(dto.fanotify_exec_timeouts, 0);
        assert_eq!(dto.ebpf_queue_capacity, 0);
        assert_eq!(dto.ebpf_queue_depth, 0);
        assert_eq!(dto.ebpf_userspace_dropped_events, 0);
        assert!(dto.ebpf_userspace_dropped_by_kind.is_empty());
        assert_eq!(dto.ip_reputation_exact_count, 0);
        assert_eq!(dto.ip_reputation_cidr_count, 0);
        assert!(!dto.btrfs_available);
        assert_eq!(dto.btrfs_snapshots_count, 0);

        dto.fanotify_exec_timeouts = 4;
        dto.ebpf_queue_capacity = 65_536;
        dto.ebpf_queue_depth = 128;
        dto.ebpf_userspace_dropped_events = 9;
        dto.ip_reputation_exact_count = 1_234;
        dto.ip_reputation_cidr_count = 567;
        dto.btrfs_available = true;
        dto.btrfs_snapshots_count = 5;
        dto.ebpf_userspace_dropped_by_kind
            .insert("mmap_exec".to_string(), 7);
        dto.ebpf_userspace_dropped_by_kind
            .insert("exec".to_string(), 2);

        let encoded = serde_json::to_string(&dto).expect("serialize status DTO");
        let decoded: DaemonStatusDto =
            serde_json::from_str(&encoded).expect("deserialize status DTO");
        assert_eq!(decoded.fanotify_exec_timeouts, 4);
        assert_eq!(decoded.ebpf_queue_capacity, 65_536);
        assert_eq!(decoded.ebpf_queue_depth, 128);
        assert_eq!(decoded.ebpf_userspace_dropped_events, 9);
        assert_eq!(decoded.ip_reputation_exact_count, 1_234);
        assert_eq!(decoded.ip_reputation_cidr_count, 567);
        assert!(decoded.btrfs_available);
        assert_eq!(decoded.btrfs_snapshots_count, 5);
        assert_eq!(decoded.ebpf_userspace_dropped_by_kind.get("mmap_exec"), Some(&7));
        assert_eq!(decoded.ebpf_userspace_dropped_by_kind.get("exec"), Some(&2));

        // Verify Stage 7b snapshot IPC auth classification (reusing installed Polkit actions).
        assert!(IpcRequest::SnapshotList.is_read_only());
        assert!(IpcRequest::SnapshotRollbackPlan {
            name: "aegis-periodic-20261129T120000Z-abcdef01".to_string()
        }
        .is_read_only());
        assert_eq!(
            IpcRequest::SnapshotCreate { reason: None }.polkit_action_id(),
            Some("org.aegis.rules.manage")
        );
        assert_eq!(
            IpcRequest::SnapshotDelete {
                name: "aegis-periodic-20261129T120000Z-abcdef01".to_string()
            }
            .polkit_action_id(),
            Some("org.aegis.rules.manage")
        );
        assert_eq!(
            IpcRequest::SnapshotRestoreFile {
                snapshot_name: "aegis-periodic-20261129T120000Z-abcdef01".to_string(),
                rel_path: "alice/doc.txt".to_string(),
            }
            .polkit_action_id(),
            Some("org.aegis.quarantine.restore")
        );

        // Verify Stage 8 audit IPC auth classification and UnifiedReportDto legacy defaults.
        assert!(IpcRequest::AuditStatus.is_read_only());
        assert!(IpcRequest::AuditHygiene.is_read_only());
        assert_eq!(
            IpcRequest::AuditRun {
                tool: AuditToolTarget::All
            }
            .polkit_action_id(),
            Some("org.aegis.rules.manage")
        );
        let legacy_report_json = serde_json::json!({
            "generated_at": "2026-11-30T12:00:00Z",
            "status": decoded,
            "feeds": [],
            "findings": [],
            "recent_events": []
        });
        let report_dto: UnifiedReportDto =
            serde_json::from_value(legacy_report_json).expect("legacy report JSON must deserialize");
        assert!(report_dto.audit_runs.is_empty());
        assert!(report_dto.hygiene_checks.is_empty());
    }
}

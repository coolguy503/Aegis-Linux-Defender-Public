//! Stage 4.5 Userspace Behavior Engine:
//! - Exe path + RPM (`rpm -qf` / `rpm -Vf`) + SHA256 matching (`comm` is display-only)
//! - `pidfd_open` + `start_time_ns` verified signaling + hard-coded protected list
//! - Real YAML parser (`serde_norway` pinned) with strict `lstat` ownership/mode checks
//! - Per-rule hit statistics (`aegisctl rules stats`)

use crate::proc_tree::{
    check_protected_process, read_logind_graphical_leader_pids, EmptyProcessTree, PidfdSignaler,
    ProcessKey, ProcessSignaler, ProcessTreeView, SignalOutcome,
};
use aegis_common::config::BehaviorConfig;
use aegis_common::event::{AegisEvent, EventSource, Severity};
use aegis_common::ipc::{
    AlertExplanationDto, LineageHopDto, MatchedEventStepDto, PromotedByDto, RuleHitDto,
    RuleStatEntryDto, RuleStatsReportDto, RuleTestReportDto, SuspendedProcessDto,
    TopProcessHitDto,
};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use tracing::{info, warn};
use uuid::Uuid;

const MAX_ACTIVE_TREES: usize = 2048;
const MAX_EVENTS_PER_TREE: usize = 64;
const MAX_EXPLAIN_CACHE: usize = 512;
const SCORE_HALF_LIFE_SECS: f64 = 60.0;
const SCORE_STACKING_WINDOW_SECS: i64 = SCORE_HALF_LIFE_SECS as i64;

/// Built-in starter rules YAML embedded at compile time from `config/rules.d/00-starter-rules.yaml`.
pub const DEFAULT_STARTER_RULES_YAML: &str =
    include_str!("../../../config/rules.d/00-starter-rules.yaml");

/// Top-level YAML file wrapper (`rules: [...]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFileSchema {
    pub rules: Vec<BehaviorRule>,
}

/// Schema for a single behavior rule in `/etc/aegis/rules.d/*.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorRule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    pub score: u32,
    pub window_sec: u64,
    #[serde(default)]
    pub score_only_standalone: bool,
    pub conditions: Vec<ConditionStep>,
    #[serde(default)]
    pub allow_if: Vec<AllowException>,
}

/// Single step in a rule's `conditions` list.
/// `#[serde(deny_unknown_fields)]` guarantees `comm_in` / `ancestor_comm_in` are rejected at load time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConditionStep {
    pub event_type: String,
    pub path_globs: Vec<String>,
    pub exe_path_globs: Vec<String>,
    pub sha256_in: Vec<String>,
    pub rpm_packages: Vec<String>,
    pub require_rpm_verified: Option<bool>,
    pub uid_eq: Option<u32>,
    pub uid_ne: Option<u32>,
    pub ancestor_exe_globs: Vec<String>,
    pub ancestor_rpm_packages: Vec<String>,
    pub ancestor_sha256_in: Vec<String>,
    pub require_non_child_target: Option<bool>,
    pub allow_same_flatpak_instance: Option<bool>,
    pub require_fd_is_socket: Option<bool>,
    pub same_path_as_previous: Option<bool>,
}

/// Benign exception matcher in `allow_if`.
/// Programs are identified strictly by `exe_path_globs`, verified `rpm_packages`, or `sha256_in` (never `comm`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AllowException {
    pub exe_path_globs: Vec<String>,
    pub path_globs: Vec<String>,
    pub sha256_in: Vec<String>,
    pub rpm_packages: Vec<String>,
    pub require_rpm_verified: Option<bool>,
    pub ancestor_exe_globs: Vec<String>,
    pub ancestor_rpm_packages: Vec<String>,
    pub ancestor_sha256_in: Vec<String>,
    pub require_clean_lineage: Option<bool>,
}

/// Binary verification marker embedded into `aegisd` for Pre-Public Step 1 Flatpak Rule 6 tuning.
pub const STAGE10_FLATPAK_RULE6_MARKER: &str = "aegisd_stage10_flatpak_rule6_v1";

/// Rule ID for Rule 6 (`mprotect PROT_EXEC` / `mmap RWX`).
const RULE6_SUSPICIOUS_RWX_ID: &str = "suspicious_rwx_or_mprotect_exec";

/// Shell, script interpreter, and generic transfer basenames NEVER exempted from Rule 6
/// inside a Flatpak sandbox (matched strictly on `exe_path` basename, never `comm`).
const RULE6_EXCLUDED_SHELL_OR_INTERPRETER_BASENAMES: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "ash",
    "busybox",
    "python",
    "python2",
    "python3",
    "pypy",
    "pypy3",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "deno",
    "bun",
    "php",
    "lua",
    "luajit",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "tclsh",
    "wish",
    "guile",
    "rscript",
    "pwsh",
    "env",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "curl",
    "wget",
];

/// Version-suffixed interpreter prefixes (e.g. `python3.14`, `perl5.38`, `lua5.4`, `php8.3`).
const RULE6_VERSIONED_INTERPRETER_PREFIXES: &[&str] = &[
    "python", "pypy", "perl", "ruby", "node", "php", "lua", "gawk", "tclsh",
];

/// Returns `true` when `exe_path` refers to a shell or script interpreter (checked strictly via
/// resolved `exe_path` basename, never `comm`).
pub fn is_shell_or_interpreter_exe(exe_path: &str) -> bool {
    let Some(base) = Path::new(exe_path).file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    let lower = base.to_ascii_lowercase();
    for &name in RULE6_EXCLUDED_SHELL_OR_INTERPRETER_BASENAMES {
        if lower == name || lower.starts_with(&format!("{}.", name)) {
            return true;
        }
    }
    for &prefix in RULE6_VERSIONED_INTERPRETER_PREFIXES {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// Extracted, normalized fields from an `AegisEvent` for fast rule matching.
#[derive(Debug, Clone)]
struct NormalizedEvent {
    event_id: String,
    timestamp: DateTime<Utc>,
    event_type: String,
    pid: u32,
    start_time_ns: u64,
    _ppid: u32,
    uid: u32,
    comm: String, // Display-only! Never used for rule or allow_if matching.
    exe_path: String,
    exe_deleted: bool,
    _other_mount_ns: bool,
    host_inode_matches: bool,
    exe_sha256: Option<String>,
    rpm_package: Option<String>,
    rpm_verified: bool,
    flatpak_app_id: Option<String>,
    path: String,
    target_pid: u32,
    ptrace_request: u32,
    ptrace_same_flatpak_instance: bool,
    fd_is_socket: bool,
    lineage: Vec<LineageHopDto>,
    summary: String,
}

impl NormalizedEvent {
    fn from_aegis_event(ev: &AegisEvent) -> Option<Self> {
        if ev.source != EventSource::EbpfSensor {
            return None;
        }
        let d = &ev.details;
        if d.get("aggregated").and_then(|v| v.as_bool()) == Some(true) {
            return None;
        }

        let sensor = d.get("sensor").and_then(|v| v.as_str()).unwrap_or("");
        let subkind = d.get("subkind").and_then(|v| v.as_str()).unwrap_or("");

        let event_type = match (sensor, subkind) {
            ("sched_process_exec", _) => "exec",
            ("security_file_open", "persistence_write") => "persistence_write",
            ("security_file_open", _) => "sensitive_open",
            ("security_socket_connect", _) => "net_connect",
            ("sys_enter_dup2", _) | ("sys_enter_dup3", _) => "dup_stdio",
            ("sys_enter_ptrace", _) => "ptrace",
            ("sys_enter_memfd_create", _) => "memfd_create",
            ("sys_enter_mprotect", _) => "mprotect_exec",
            ("sys_enter_mmap", _) => "mmap_exec",
            ("sys_enter_chmod", _) | ("sys_enter_fchmodat", _) => "chmod_exec",
            _ => return None,
        }
        .to_string();

        let pid = d
            .get("pid")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .or(ev.pid)
            .unwrap_or(0);
        let start_time_ns = d.get("start_time_ns").and_then(|v| v.as_u64()).unwrap_or(0);
        let ppid = d.get("ppid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let uid = d.get("uid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;

        let comm = d
            .get("comm")
            .and_then(|v| v.as_str())
            .or(ev.process_name.as_deref())
            .unwrap_or("")
            .to_string();

        let mut path = d
            .get("path")
            .or_else(|| d.get("memfd_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        if event_type == "exec" {
            if let Some(dentry) = d.get("bprm_dentry").and_then(|v| v.as_str()) {
                if dentry.starts_with("memfd:") && !path.starts_with("/memfd:") {
                    path = format!("/memfd:{}", dentry.trim_start_matches("memfd:"));
                }
            }
        }

        let raw_exe_path = d
            .get("exe_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if event_type == "exec" {
                    path.clone()
                } else {
                    String::new()
                }
            });
        let (exe_path, suffix_deleted) = match raw_exe_path.strip_suffix(" (deleted)") {
            Some(base) => (base.trim().to_string(), true),
            None => (raw_exe_path, false),
        };
        let exe_deleted = d
            .get("exe_deleted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || suffix_deleted;
        let other_mount_ns = d
            .get("other_mount_ns")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let host_inode_matches = d
            .get("host_inode_matches")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let exe_sha256 = d
            .get("exe_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let rpm_package = d
            .get("rpm_package")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let rpm_verified = d
            .get("rpm_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let flatpak_app_id = d
            .get("flatpak_app_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        let target_pid = d.get("target_pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let ptrace_request = d.get("request").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let ptrace_same_flatpak_instance = d
            .get("ptrace_same_flatpak_instance")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let raw_fd_is_socket = d
            .get("fd_is_socket")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let fd_family_is_inet = match d.get("fd_socket_family").and_then(|v| v.as_str()) {
            Some("AF_INET") | Some("AF_INET6") => Some(true),
            Some(_) => Some(false),
            None => d
                .get("fd_socket_family_num")
                .and_then(|v| v.as_u64())
                .map(|n| n as i32 == libc::AF_INET || n as i32 == libc::AF_INET6),
        };
        let fd_is_socket = raw_fd_is_socket && fd_family_is_inet.unwrap_or(true);

        let mut lineage: Vec<LineageHopDto> = Vec::new();
        if let Some(arr) = d.get("lineage").and_then(|v| v.as_array()) {
            for hop in arr {
                if let Ok(parsed_hop) = serde_json::from_value::<LineageHopDto>(hop.clone()) {
                    lineage.push(parsed_hop);
                }
            }
        }

        Some(Self {
            event_id: ev.id.clone(),
            timestamp: ev.timestamp,
            event_type,
            pid,
            start_time_ns,
            _ppid: ppid,
            uid,
            comm,
            exe_path,
            exe_deleted,
            _other_mount_ns: other_mount_ns,
            host_inode_matches,
            exe_sha256,
            rpm_package,
            rpm_verified,
            flatpak_app_id,
            path,
            target_pid,
            ptrace_request,
            ptrace_same_flatpak_instance,
            fd_is_socket,
            lineage,
            summary: ev.summary.clone(),
        })
    }

    fn to_step_dto(&self) -> MatchedEventStepDto {
        MatchedEventStepDto {
            event_id: self.event_id.clone(),
            timestamp: self.timestamp,
            event_type: self.event_type.clone(),
            pid: self.pid,
            start_time_ns: self.start_time_ns,
            comm: self.comm.clone(),
            exe_path: self.exe_path.clone(),
            exe_sha256: self.exe_sha256.clone(),
            rpm_package: self.rpm_package.clone(),
            rpm_verified: self.rpm_verified,
            path: self.path.clone(),
            summary: self.summary.clone(),
        }
    }

    fn has_suspicious_lineage(&self) -> bool {
        if self.exe_deleted
            || !self.host_inode_matches
            || is_temp_or_memfd_path(&self.exe_path)
            || is_temp_or_memfd_path(&self.path)
        {
            return true;
        }
        for hop in &self.lineage {
            if hop.exe_deleted
                || !hop.host_inode_matches
                || hop.exe_path.ends_with(" (deleted)")
                || is_temp_or_memfd_path(&hop.exe_path)
            {
                return true;
            }
        }
        false
    }
}

fn is_temp_or_memfd_path(p: &str) -> bool {
    p.starts_with("/tmp/")
        || p.starts_with("/dev/shm/")
        || p.starts_with("/var/tmp/")
        || p.starts_with("/memfd:")
        || p.contains("/memfd:")
}

#[derive(Debug, Clone)]
struct PendingScoreOnlyHit {
    hit_timestamp: DateTime<Utc>,
    window_sec: i64,
    rule_id: String,
    rule_description: String,
    rule_severity: Severity,
    rule_score: u32,
    source_event: NormalizedEvent,
    matched_events: Vec<MatchedEventStepDto>,
}

/// Per-process-tree scoring and event history state.
#[derive(Debug, Clone)]
struct TreeBehaviorState {
    _tree_id: u32,
    /// Decaying cumulative score from non-`score_only_standalone` rules.
    regular_score: f64,
    /// Decaying per-rule score from `score_only_standalone` rules; each rule's own
    /// contribution is strictly capped below `threshold_suspend` so a `score_only_standalone`
    /// rule by itself can never reach `suspend` or `kill` (only `warn`), while distinct rules
    /// still add up.
    score_only_rule_scores: HashMap<String, f64>,
    last_updated: DateTime<Utc>,
    events: VecDeque<NormalizedEvent>,
    fired_single_event_ids: HashSet<(String, String)>,
    /// Tracks `(rule_id, exe_key) -> last_scored_at` so repeated identical hits of a regular
    /// rule by the same exe in one tree contribute score at most once per decay window.
    scored_rule_exe_windows: HashMap<(String, String), DateTime<Utc>>,
    /// Tracks `rule_id -> last_scored_at` for `score_only_standalone` rules so each such rule
    /// contributes its score at most once per decay window across ALL exes in the tree.
    scored_score_only_rule_windows: HashMap<String, DateTime<Utc>>,
    pending_score_only: Vec<PendingScoreOnlyHit>,
    last_touched_seq: u64,
}

impl TreeBehaviorState {
    fn total_score(&self) -> f64 {
        self.regular_score + self.score_only_rule_scores.values().sum::<f64>()
    }

    fn apply_decay(&mut self, decay_factor: f64) {
        if self.regular_score > 0.0 {
            self.regular_score *= decay_factor;
            if self.regular_score < 0.1 {
                self.regular_score = 0.0;
            }
        }
        self.score_only_rule_scores.retain(|_, v| {
            *v *= decay_factor;
            *v >= 0.1
        });
    }
}

/// Per-rule runtime telemetry for `aegisctl rules stats`.
#[derive(Debug, Clone, Default)]
struct RuleRuntimeStats {
    hits_count: u64,
    last_hit_at: Option<DateTime<Utc>>,
    process_counts: HashMap<String, (String, u64)>, // key: exe_path -> (display_comm, count)
}

/// Userspace Behavior Engine.
pub struct BehaviorEngine {
    rules: Vec<BehaviorRule>,
    trees: HashMap<u32, TreeBehaviorState>,
    rule_stats: HashMap<String, RuleRuntimeStats>,
    recent_chmod_paths: VecDeque<(String, NormalizedEvent)>,
    explain_cache: VecDeque<RuleHitDto>,
    threshold_warn: u32,
    threshold_suspend: u32,
    threshold_kill: u32,
    touch_seq: u64,
}

impl BehaviorEngine {
    pub fn new(cfg: &BehaviorConfig) -> Self {
        let rules = match Self::load_and_validate_rules_dir(&cfg.rules_dir) {
            Ok(loaded) if !loaded.is_empty() => {
                info!(
                    count = loaded.len(),
                    dir = %cfg.rules_dir.display(),
                    "loaded and validated YAML behavior rules"
                );
                loaded
            }
            Ok(_) => {
                let starter = Self::parse_and_validate_yaml_str(DEFAULT_STARTER_RULES_YAML)
                    .unwrap_or_default();
                info!(
                    count = starter.len(),
                    "rules.d directory empty; initialized built-in starter rules"
                );
                starter
            }
            Err(err) => {
                warn!(
                    error = %err,
                    dir = %cfg.rules_dir.display(),
                    "failed to load rules.d on startup; falling back to built-in starter rules"
                );
                Self::parse_and_validate_yaml_str(DEFAULT_STARTER_RULES_YAML).unwrap_or_default()
            }
        };

        Self {
            rules,
            trees: HashMap::new(),
            rule_stats: HashMap::new(),
            recent_chmod_paths: VecDeque::with_capacity(64),
            explain_cache: VecDeque::with_capacity(MAX_EXPLAIN_CACHE),
            threshold_warn: cfg.threshold_warn,
            threshold_suspend: cfg.threshold_suspend,
            threshold_kill: cfg.threshold_kill,
            touch_seq: 1,
        }
    }

    pub fn rules_count(&self) -> usize {
        self.rules.len()
    }

    pub fn active_trees_count(&self) -> usize {
        self.trees.len()
    }

    /// Resets accumulated behavior score for `tree_id` (invoked after operator Polkit-authorized
    /// `tree_resume` so the resumed process tree does not immediately re-suspend on its next event).
    pub fn reset_tree_score(&mut self, tree_id: u32) {
        if let Some(tree) = self.trees.get_mut(&tree_id) {
            tree.regular_score = 0.0;
            tree.score_only_rule_scores.clear();
            tree.pending_score_only.clear();
            tree.scored_rule_exe_windows.clear();
            tree.scored_score_only_rule_windows.clear();
        }
    }

    /// Stores a finalized `RuleHitDto` in the bounded in-memory explanation cache.
    pub fn record_explain_hit(&mut self, hit: RuleHitDto) {
        if self.explain_cache.len() >= MAX_EXPLAIN_CACHE {
            self.explain_cache.pop_front();
        }
        self.explain_cache.push_back(hit);
    }

    /// Atomically validates `/etc/aegis/rules.d` and all `*.yaml` files.
    /// On ANY error, leaves the existing ruleset untouched and returns `Err`.
    pub fn reload_from_dir(&mut self, cfg: &BehaviorConfig) -> Result<usize> {
        let new_rules = Self::load_and_validate_rules_dir(&cfg.rules_dir)?;
        if new_rules.is_empty() {
            bail!(
                "no valid .yaml rule files found in {}",
                cfg.rules_dir.display()
            );
        }

        self.threshold_warn = cfg.threshold_warn;
        self.threshold_suspend = cfg.threshold_suspend;
        self.threshold_kill = cfg.threshold_kill;
        let count = new_rules.len();
        self.rules = new_rules;
        Ok(count)
    }

    /// Strict directory and file permission validator:
    /// - Rejects `dir` if it is a symlink, `uid != 0`, or mode is not `0755`/`0750` (or has group/other write).
    /// - Rejects any `.yaml`/`.yml` file that is a symlink, not a regular file, `uid != 0`, or has group/other write (`mode & 0o022 != 0`).
    pub fn load_and_validate_rules_dir(dir: &Path) -> Result<Vec<BehaviorRule>> {
        if !dir.exists() {
            bail!("rules directory {} does not exist", dir.display());
        }

        let dir_meta = fs::symlink_metadata(dir).with_context(|| {
            format!("failed to lstat behavior rules directory {}", dir.display())
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            bail!(
                "security violation: rules directory {} must be a real directory (not a symlink)",
                dir.display()
            );
        }
        if dir_meta.uid() != 0 {
            bail!(
                "security violation: rules directory {} is owned by uid {} (must be root uid 0)",
                dir.display(),
                dir_meta.uid()
            );
        }
        let dir_mode = dir_meta.mode() & 0o7777;
        if (dir_mode & 0o022) != 0 || (dir_mode != 0o755 && dir_mode != 0o750) {
            bail!(
                "security violation: rules directory {} has unsafe mode 0{:o} (must be 0755 or 0750 with no group/other write)",
                dir.display(),
                dir_mode
            );
        }

        let mut entries: Vec<_> = fs::read_dir(dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("yaml") | Some("yml")
                )
            })
            .collect();
        entries.sort();

        let mut all_rules = Vec::new();
        let mut seen_ids = HashSet::new();

        for path in entries {
            let meta = fs::symlink_metadata(&path).with_context(|| {
                format!("failed to lstat behavior rule file {}", path.display())
            })?;
            if meta.file_type().is_symlink() {
                bail!(
                    "security violation: rule file {} is a symlink (must be a regular root-owned file)",
                    path.display()
                );
            }
            if !meta.is_file() {
                bail!("behavior rule path {} is not a regular file", path.display());
            }
            if meta.uid() != 0 {
                bail!(
                    "security violation: rule file {} is owned by uid {} (must be owned by root uid 0)",
                    path.display(),
                    meta.uid()
                );
            }
            let file_mode = meta.mode() & 0o7777;
            if (file_mode & 0o022) != 0 {
                bail!(
                    "security violation: rule file {} has group or world write permissions (mode 0{:o})",
                    path.display(),
                    file_mode
                );
            }

            let raw = fs::read_to_string(&path)
                .with_context(|| format!("failed to read rule file {}", path.display()))?;
            let parsed = Self::parse_and_validate_yaml_str(&raw)
                .with_context(|| format!("validation failed in {}", path.display()))?;

            for rule in parsed {
                if !seen_ids.insert(rule.id.clone()) {
                    bail!(
                        "duplicate rule id '{}' found in {}",
                        rule.id,
                        path.display()
                    );
                }
                all_rules.push(rule);
            }
        }

        Ok(all_rules)
    }

    /// Parses and validates a YAML string into `Vec<BehaviorRule>` using `serde_norway`.
    pub fn parse_and_validate_yaml_str(raw_yaml: &str) -> Result<Vec<BehaviorRule>> {
        let parsed: RuleFileSchema =
            serde_norway::from_str(raw_yaml).context("YAML syntax or schema error")?;
        if parsed.rules.is_empty() {
            bail!("rule file contains 0 rules");
        }
        let mut seen = HashSet::new();
        for r in &parsed.rules {
            if r.id.trim().is_empty() {
                bail!("rule has empty 'id'");
            }
            if !seen.insert(r.id.clone()) {
                bail!("duplicate rule id '{}'", r.id);
            }
            if r.score == 0 {
                bail!("rule '{}' must have score > 0", r.id);
            }
            if r.window_sec == 0 || r.window_sec > 86_400 {
                bail!(
                    "rule '{}' has invalid window_sec {} (must be 1..=86400)",
                    r.id,
                    r.window_sec
                );
            }
            if r.conditions.is_empty() {
                bail!("rule '{}' must define at least 1 condition step", r.id);
            }
            for step in &r.conditions {
                if !matches!(
                    step.event_type.as_str(),
                    "exec"
                        | "sensitive_open"
                        | "persistence_write"
                        | "net_connect"
                        | "dup_stdio"
                        | "ptrace"
                        | "memfd_create"
                        | "mprotect_exec"
                        | "mmap_exec"
                        | "mprotect_or_mmap_exec"
                        | "chmod_exec"
                ) {
                    bail!(
                        "rule '{}' has unknown condition event_type '{}'",
                        r.id,
                        step.event_type
                    );
                }
            }
        }
        Ok(parsed.rules)
    }

    /// Evaluates a single `AegisEvent` against all loaded rules using an empty process tree.
    pub fn evaluate_event(
        &mut self,
        ev: &AegisEvent,
        dry_run: bool,
        execute_actions: bool,
    ) -> Vec<(RuleHitDto, AegisEvent)> {
        self.evaluate_event_with_context(
            ev,
            dry_run,
            execute_actions,
            None::<&EmptyProcessTree>,
            None,
        )
    }

    /// Evaluates a single `AegisEvent` against all loaded rules with an injectable process tree
    /// and optional logind graphical session leader override (used for deterministic testing).
    pub fn evaluate_event_with_context<T: ProcessTreeView>(
        &mut self,
        ev: &AegisEvent,
        dry_run: bool,
        execute_actions: bool,
        proc_tree: Option<&T>,
        logind_leaders_override: Option<&HashSet<u32>>,
    ) -> Vec<(RuleHitDto, AegisEvent)> {
        self.evaluate_event_with_signaler(
            ev,
            dry_run,
            execute_actions,
            proc_tree,
            logind_leaders_override,
            &PidfdSignaler,
        )
    }

    /// Evaluates a single `AegisEvent` using an injectable `ProcessSignaler` (used by unit tests
    /// to assert multi-process signal ordering, protected-member skipping, and dry-run isolation).
    pub fn evaluate_event_with_signaler<T: ProcessTreeView>(
        &mut self,
        ev: &AegisEvent,
        dry_run: bool,
        execute_actions: bool,
        proc_tree: Option<&T>,
        logind_leaders_override: Option<&HashSet<u32>>,
        signaler: &dyn ProcessSignaler,
    ) -> Vec<(RuleHitDto, AegisEvent)> {
        let pending_hits = self.evaluate_rules_only(ev, dry_run, execute_actions);
        let mut finalized = Vec::with_capacity(pending_hits.len());
        let empty_tree = EmptyProcessTree;
        let mut cached_leaders: Option<HashSet<u32>> = None;

        for pending in pending_hits {
            if let Some(ctx) = pending.pending_action.clone() {
                let leaders: &HashSet<u32> = match logind_leaders_override {
                    Some(l) => l,
                    None => cached_leaders.get_or_insert_with(read_logind_graphical_leader_pids),
                };
                let (targets, protected_skipped) = match proc_tree {
                    Some(t) => collect_unprotected_tree_targets(&ctx, t, leaders, None),
                    None => collect_unprotected_tree_targets(&ctx, &empty_tree, leaders, None),
                };
                let outcome = execute_tree_signal_plan(
                    ctx.kind,
                    &targets,
                    protected_skipped,
                    ctx.dry_run,
                    ctx.execute_actions,
                    signaler,
                );
                let persist_pids: Option<Vec<u32>> =
                    if !ctx.dry_run && outcome.action == "suspend" {
                        Some(outcome.signaled_members.iter().map(|m| m.pid).collect())
                    } else {
                        None
                    };
                let (hit, alert_ev) =
                    finalize_hit_with_action(pending, outcome.action, persist_pids.as_deref());
                self.record_explain_hit(hit.clone());
                finalized.push((hit, alert_ev));
            } else {
                finalized.push((pending.hit, pending.alert_event));
            }
        }
        finalized
    }

    /// Pure in-memory rule & score evaluation (ZERO `/proc` reads, ZERO `/run/systemd/sessions`
    /// reads, ZERO `pidfd` syscalls). Hits reaching `threshold_suspend` or `threshold_kill`
    /// return `pending_action = Some(...)` so callers can release locks before doing IO/signaling.
    pub fn evaluate_rules_only(
        &mut self,
        ev: &AegisEvent,
        dry_run: bool,
        execute_actions: bool,
    ) -> Vec<EvaluatedHitPending> {
        let Some(norm) = NormalizedEvent::from_aegis_event(ev) else {
            return Vec::new();
        };

        if norm.event_type == "chmod_exec" && !norm.path.is_empty() {
            if self.recent_chmod_paths.len() >= 64 {
                self.recent_chmod_paths.pop_front();
            }
            self.recent_chmod_paths
                .push_back((norm.path.clone(), norm.clone()));
        }

        let tree_id = resolve_tree_root_id(&norm);
        self.evict_trees_if_full();
        self.touch_seq = self.touch_seq.wrapping_add(1);
        let seq = self.touch_seq;

        let max_window = self
            .rules
            .iter()
            .map(|r| r.window_sec)
            .max()
            .unwrap_or(120) as i64;

        let tree = self.trees.entry(tree_id).or_insert_with(|| TreeBehaviorState {
            _tree_id: tree_id,
            regular_score: 0.0,
            score_only_rule_scores: HashMap::new(),
            last_updated: norm.timestamp,
            events: VecDeque::with_capacity(MAX_EVENTS_PER_TREE),
            fired_single_event_ids: HashSet::new(),
            scored_rule_exe_windows: HashMap::new(),
            scored_score_only_rule_windows: HashMap::new(),
            pending_score_only: Vec::new(),
            last_touched_seq: seq,
        });
        tree.last_touched_seq = seq;

        // Exponential time decay
        let elapsed_secs = (norm.timestamp - tree.last_updated)
            .num_milliseconds()
            .max(0) as f64
            / 1000.0;
        if elapsed_secs > 0.0 && tree.total_score() > 0.0 {
            let decay_factor = (0.5_f64).powf(elapsed_secs / SCORE_HALF_LIFE_SECS);
            tree.apply_decay(decay_factor);
        }
        tree.last_updated = norm.timestamp;
        tree.scored_rule_exe_windows
            .retain(|_, ts| (norm.timestamp - *ts).num_seconds() < SCORE_STACKING_WINDOW_SECS);
        tree.scored_score_only_rule_windows
            .retain(|_, ts| (norm.timestamp - *ts).num_seconds() < SCORE_STACKING_WINDOW_SECS);

        while let Some(front) = tree.events.front() {
            if (norm.timestamp - front.timestamp).num_seconds() > max_window {
                tree.events.pop_front();
            } else {
                break;
            }
        }
        if tree.events.len() >= MAX_EVENTS_PER_TREE {
            tree.events.pop_front();
        }
        tree.events.push_back(norm.clone());

        tree.pending_score_only
            .retain(|p| (norm.timestamp - p.hit_timestamp).num_seconds() <= p.window_sec);

        let mut results: Vec<EvaluatedHitPending> = Vec::new();

        // If a corroborating signal arrives in the same tree, promote any deferred
        // `score_only_standalone` hits within their time window.
        if is_corroborating_tree_signal(&norm) && !tree.pending_score_only.is_empty() {
            let promoted = std::mem::take(&mut tree.pending_score_only);
            let cumulative = (tree.total_score() * 100.0).round() / 100.0;
            for pending in promoted {
                let (action, pending_action) = classify_action_for_score(
                    &pending.source_event,
                    tree_id,
                    cumulative,
                    self.threshold_warn,
                    self.threshold_suspend,
                    self.threshold_kill,
                    dry_run,
                    execute_actions,
                );
                let mut steps_dto = pending.matched_events;
                steps_dto.push(norm.to_step_dto());
                let alert_id = Uuid::new_v4().to_string();
                let reason = format!(
                    "Rule '{}' matched {} event(s) in tree {} on exe '{}' (corroborated by {}, added +{}, tree_score={:.1}, action={})",
                    pending.rule_id,
                    steps_dto.len(),
                    tree_id,
                    pending.source_event.exe_path,
                    norm.event_type,
                    pending.rule_score,
                    cumulative,
                    action
                );
                let promoted_by = Some(PromotedByDto {
                    event_kind: norm.event_type.clone(),
                    pid: norm.pid,
                    timestamp: norm.timestamp,
                });
                let hit = RuleHitDto {
                    alert_id: alert_id.clone(),
                    rule_id: pending.rule_id.clone(),
                    description: pending.rule_description.clone(),
                    severity: pending.rule_severity.as_str().to_string(),
                    tree_id,
                    target_pid: pending.source_event.pid,
                    target_start_time_ns: pending.source_event.start_time_ns,
                    target_comm: pending.source_event.comm.clone(),
                    target_exe: pending.source_event.exe_path.clone(),
                    target_sha256: pending.source_event.exe_sha256.clone(),
                    target_rpm: pending.source_event.rpm_package.clone(),
                    target_rpm_verified: pending.source_event.rpm_verified,
                    score_added: pending.rule_score,
                    cumulative_score: cumulative,
                    action: action.clone(),
                    reason,
                    promoted_by,
                    matched_events: steps_dto,
                    lineage: pending.source_event.lineage.clone(),
                };
                let mut alert_event = AegisEvent::new(
                    EventSource::BehaviorEngine,
                    pending.rule_severity,
                    Some(pending.source_event.pid),
                    Some(pending.source_event.comm.clone()),
                    format!(
                        "Behavior alert [{}] ({}): {} on {} [{}] (pid={}, score={:.1})",
                        pending.rule_id,
                        action,
                        pending.rule_description,
                        pending.source_event.exe_path,
                        pending.source_event.comm,
                        pending.source_event.pid,
                        cumulative
                    ),
                    serde_json::to_value(&hit).unwrap_or(serde_json::Value::Null),
                );
                alert_event.id = alert_id;
                alert_event.timestamp = norm.timestamp;
                results.push(EvaluatedHitPending {
                    hit,
                    alert_event,
                    pending_action,
                });
            }
        }

        for rule in &self.rules {
            if matches_any_allow_exception(&norm, &rule.allow_if)
                || is_rule6_verified_flatpak_exempt(rule, &norm)
            {
                continue;
            }

            let Some(matched_chain) =
                match_rule_sequence(rule, &tree.events, &norm, &self.recent_chmod_paths)
            else {
                continue;
            };

            let dedup_key = (
                rule.id.clone(),
                matched_chain
                    .iter()
                    .map(|m| m.event_id.as_str())
                    .collect::<Vec<_>>()
                    .join("->"),
            );
            if !tree.fired_single_event_ids.insert(dedup_key) {
                continue;
            }

            // Prevent score stacking:
            // - For `score_only_standalone` rules: score at most once per decay window across ALL
            //   exes in the tree, and cap that rule's decaying contribution strictly below
            //   `threshold_suspend` so by itself it can never exceed `warn`.
            // - For regular rules: score at most once per `(rule_id, exe)` per decay window.
            // Distinct rules still add up, and `rules_stats` still counts every hit.
            let score_added = if rule.score_only_standalone {
                let already_scored_in_window = tree
                    .scored_score_only_rule_windows
                    .get(&rule.id)
                    .is_some_and(|&ts| {
                        (norm.timestamp - ts).num_seconds() < SCORE_STACKING_WINDOW_SECS
                    });
                if already_scored_in_window {
                    0
                } else {
                    let max_single_score_only = self.threshold_suspend.saturating_sub(1) as f64;
                    let rule_score_entry = tree
                        .score_only_rule_scores
                        .entry(rule.id.clone())
                        .or_insert(0.0);
                    let before = *rule_score_entry;
                    *rule_score_entry =
                        (*rule_score_entry + rule.score as f64).min(max_single_score_only);
                    tree.scored_score_only_rule_windows
                        .insert(rule.id.clone(), norm.timestamp);
                    (*rule_score_entry - before).max(0.0).round() as u32
                }
            } else {
                let score_exe_key = if !norm.exe_path.is_empty() {
                    norm.exe_path.clone()
                } else {
                    format!("pid:{}", norm.pid)
                };
                let stack_key = (rule.id.clone(), score_exe_key);
                let already_scored_in_window = tree
                    .scored_rule_exe_windows
                    .get(&stack_key)
                    .is_some_and(|&ts| {
                        (norm.timestamp - ts).num_seconds() < SCORE_STACKING_WINDOW_SECS
                    });
                if already_scored_in_window {
                    0
                } else {
                    tree.regular_score += rule.score as f64;
                    tree.scored_rule_exe_windows.insert(stack_key, norm.timestamp);
                    rule.score
                }
            };
            let cumulative = (tree.total_score() * 100.0).round() / 100.0;

            // Update per-rule runtime stats (`aegisctl rules stats`) on every hit
            let st = self.rule_stats.entry(rule.id.clone()).or_default();
            st.hits_count = st.hits_count.saturating_add(1);
            st.last_hit_at = Some(norm.timestamp);
            let proc_key = if !norm.exe_path.is_empty() {
                norm.exe_path.clone()
            } else {
                format!("pid:{} ({})", norm.pid, norm.comm)
            };
            let entry = st
                .process_counts
                .entry(proc_key)
                .or_insert_with(|| (norm.comm.clone(), 0));
            entry.1 = entry.1.saturating_add(1);

            let steps_dto: Vec<MatchedEventStepDto> =
                matched_chain.iter().map(|e| e.to_step_dto()).collect();

            let promoted_by = if rule.score_only_standalone {
                match find_corroborating_signal_in_tree(&tree.events, &norm, rule.window_sec as i64)
                {
                    Some(promoter) => Some(promoter),
                    None => {
                        if tree.pending_score_only.len() >= 16 {
                            tree.pending_score_only.remove(0);
                        }
                        tree.pending_score_only.push(PendingScoreOnlyHit {
                            hit_timestamp: norm.timestamp,
                            window_sec: rule.window_sec as i64,
                            rule_id: rule.id.clone(),
                            rule_description: rule.description.trim().to_string(),
                            rule_severity: rule.severity,
                            rule_score: score_added,
                            source_event: norm.clone(),
                            matched_events: steps_dto,
                        });
                        continue;
                    }
                }
            } else {
                None
            };

            let (action, pending_action) = classify_action_for_score(
                &norm,
                tree_id,
                cumulative,
                self.threshold_warn,
                self.threshold_suspend,
                self.threshold_kill,
                dry_run,
                execute_actions,
            );

            let alert_id = Uuid::new_v4().to_string();

            let reason = if let Some(ref p) = promoted_by {
                format!(
                    "Rule '{}' matched {} event(s) in tree {} on exe '{}' (promoted by {} pid={}, added +{}, tree_score={:.1}, action={})",
                    rule.id,
                    steps_dto.len(),
                    tree_id,
                    norm.exe_path,
                    p.event_kind,
                    p.pid,
                    score_added,
                    cumulative,
                    action
                )
            } else {
                format!(
                    "Rule '{}' matched {} event(s) in tree {} on exe '{}' (added +{}, tree_score={:.1}, action={})",
                    rule.id,
                    steps_dto.len(),
                    tree_id,
                    norm.exe_path,
                    score_added,
                    cumulative,
                    action
                )
            };

            let hit = RuleHitDto {
                alert_id: alert_id.clone(),
                rule_id: rule.id.clone(),
                description: rule.description.trim().to_string(),
                severity: rule.severity.as_str().to_string(),
                tree_id,
                target_pid: norm.pid,
                target_start_time_ns: norm.start_time_ns,
                target_comm: norm.comm.clone(),
                target_exe: norm.exe_path.clone(),
                target_sha256: norm.exe_sha256.clone(),
                target_rpm: norm.rpm_package.clone(),
                target_rpm_verified: norm.rpm_verified,
                score_added,
                cumulative_score: cumulative,
                action: action.clone(),
                reason: reason.clone(),
                promoted_by,
                matched_events: steps_dto,
                lineage: norm.lineage.clone(),
            };

            let mut alert_event = AegisEvent::new(
                EventSource::BehaviorEngine,
                rule.severity,
                Some(norm.pid),
                Some(norm.comm.clone()),
                format!(
                    "Behavior alert [{}] ({}): {} on {} [{}] (pid={}, score={:.1})",
                    rule.id,
                    action,
                    rule.description.trim(),
                    norm.exe_path,
                    norm.comm,
                    norm.pid,
                    cumulative
                ),
                serde_json::to_value(&hit).unwrap_or(serde_json::Value::Null),
            );
            alert_event.id = alert_id;
            alert_event.timestamp = norm.timestamp;

            results.push(EvaluatedHitPending {
                hit,
                alert_event,
                pending_action,
            });
        }

        for item in &results {
            if item.pending_action.is_none() {
                self.record_explain_hit(item.hit.clone());
            }
        }

        results
    }

    /// Generates the `RuleStatsReportDto` for `aegisctl rules stats`.
    pub fn stats_snapshot(&self) -> RuleStatsReportDto {
        let mut entries = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let st = self.rule_stats.get(&rule.id);
            let hits_count = st.map(|s| s.hits_count).unwrap_or(0);
            let last_hit_at = st.and_then(|s| s.last_hit_at);

            let mut top_processes = Vec::new();
            if let Some(s) = st {
                let mut vec: Vec<_> = s
                    .process_counts
                    .iter()
                    .map(|(exe, (comm, cnt))| TopProcessHitDto {
                        exe_path: exe.clone(),
                        display_comm: comm.clone(),
                        count: *cnt,
                    })
                    .collect();
                vec.sort_by(|a, b| b.count.cmp(&a.count));
                vec.truncate(5);
                top_processes = vec;
            }

            entries.push(RuleStatEntryDto {
                rule_id: rule.id.clone(),
                description: rule.description.trim().to_string(),
                severity: rule.severity.as_str().to_string(),
                score: rule.score,
                enabled: true,
                hits_count,
                last_hit_at,
                top_processes,
            });
        }
        RuleStatsReportDto { rules: entries }
    }

    pub fn replay_jsonl_file(&self, path: &Path) -> Result<RuleTestReportDto> {
        let file = File::open(path)
            .with_context(|| format!("failed to open JSONL file at {}", path.display()))?;
        let reader = BufReader::new(file);

        let mut sandbox = Self {
            rules: self.rules.clone(),
            trees: HashMap::new(),
            rule_stats: HashMap::new(),
            recent_chmod_paths: VecDeque::with_capacity(64),
            explain_cache: VecDeque::new(),
            threshold_warn: self.threshold_warn,
            threshold_suspend: self.threshold_suspend,
            threshold_kill: self.threshold_kill,
            touch_seq: 1,
        };

        let mut events_processed = 0u64;
        let mut parse_errors = 0u64;
        let mut hits = Vec::new();

        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<AegisEvent>(trimmed) {
                Ok(ev) => {
                    events_processed += 1;
                    let triggered = sandbox.evaluate_event(&ev, true, false);
                    for (hit, _) in triggered {
                        hits.push(hit);
                    }
                }
                Err(_) => {
                    parse_errors += 1;
                }
            }
        }

        Ok(RuleTestReportDto {
            file_path: path.to_string_lossy().to_string(),
            events_processed,
            parse_errors,
            rules_evaluated: self.rules.len(),
            hits,
        })
    }

    pub fn explain_from_cache(&self, alert_id: &str) -> Option<AlertExplanationDto> {
        self.explain_cache
            .iter()
            .find(|h| h.alert_id == alert_id)
            .cloned()
            .map(|hit| AlertExplanationDto { hit })
    }

    fn evict_trees_if_full(&mut self) {
        if self.trees.len() < MAX_ACTIVE_TREES {
            return;
        }
        if let Some(victim_key) = self
            .trees
            .iter()
            .min_by_key(|(_, t)| t.last_touched_seq)
            .map(|(k, _)| *k)
        {
            self.trees.remove(&victim_key);
        }
    }
}

fn is_corroborating_tree_signal(ev: &NormalizedEvent) -> bool {
    match ev.event_type.as_str() {
        "persistence_write" | "sensitive_open" | "ptrace" | "chmod_exec" => true,
        "dup_stdio" => ev.fd_is_socket,
        "exec" => is_temp_or_memfd_path(&ev.path) || is_temp_or_memfd_path(&ev.exe_path),
        _ => false,
    }
}

fn find_corroborating_signal_in_tree(
    tree_events: &VecDeque<NormalizedEvent>,
    current: &NormalizedEvent,
    window_sec: i64,
) -> Option<PromotedByDto> {
    let earliest = current.timestamp - chrono::Duration::seconds(window_sec);
    tree_events
        .iter()
        .rev()
        .find(|e| {
            e.event_id != current.event_id
                && e.timestamp >= earliest
                && e.timestamp <= current.timestamp
                && is_corroborating_tree_signal(e)
        })
        .map(|e| PromotedByDto {
            event_kind: e.event_type.clone(),
            pid: e.pid,
            timestamp: e.timestamp,
        })
}

pub fn resolve_tree_root_id_from_lineage(pid: u32, lineage: &[LineageHopDto]) -> u32 {
    for (idx, hop) in lineage.iter().enumerate() {
        if is_session_boundary_exe(&hop.exe_path) || hop.pid <= 2 {
            if idx == 0 {
                return pid;
            } else {
                return lineage[idx - 1].pid;
            }
        }
    }
    lineage.last().map(|h| h.pid).unwrap_or(pid)
}

fn resolve_tree_root_id(ev: &NormalizedEvent) -> u32 {
    resolve_tree_root_id_from_lineage(ev.pid, &ev.lineage)
}

fn is_session_boundary_exe(exe_path: &str) -> bool {
    let base = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        base,
        "systemd"
            | "init"
            | "kthreadd"
            | "sshd"
            | "login"
            | "sddm"
            | "sddm-helper"
            | "gdm"
            | "plasmashell"
            | "kwin_wayland"
            | "gnome-shell"
            | "konsole"
            | "gnome-terminal-server"
            | "alacritty"
            | "kitty"
            | "wezterm-gui"
            | "tmux"
            | "sudo"
    )
}

/// Automated response tier triggered when a tree crosses suspend or kill thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeActionKind {
    Suspend,
    Kill,
}

impl TreeActionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Kill => "kill",
        }
    }
}

/// Pure in-memory context produced during rule evaluation so callers can drop `behavior`
/// and `proc_tree` locks before performing `/run/systemd/sessions` reads or `pidfd` syscalls.
#[derive(Debug, Clone)]
pub struct PendingActionContext {
    pub kind: TreeActionKind,
    pub tree_id: u32,
    pub trigger_key: ProcessKey,
    pub trigger_comm: String,
    pub trigger_exe: String,
    pub trigger_exe_deleted: bool,
    pub trigger_host_inode_matches: bool,
    pub trigger_rpm_package: Option<String>,
    pub trigger_rpm_verified: bool,
    pub trigger_lineage: Vec<LineageHopDto>,
    pub dry_run: bool,
    pub execute_actions: bool,
}

/// Rule match returned by [`BehaviorEngine::evaluate_rules_only`].
#[derive(Debug, Clone)]
pub struct EvaluatedHitPending {
    pub hit: RuleHitDto,
    pub alert_event: AegisEvent,
    pub pending_action: Option<PendingActionContext>,
}

/// Result of executing (or dry-run simulating) a multi-process suspend or kill action.
#[derive(Debug, Clone)]
pub struct TreeSignalOutcome {
    pub action: String,
    pub signaled_members: Vec<SuspendedProcessDto>,
    pub protected_skipped: usize,
    pub should_track_suspended: bool,
    pub should_clear_suspended: bool,
}

#[allow(clippy::too_many_arguments)]
fn classify_action_for_score(
    ev: &NormalizedEvent,
    tree_id: u32,
    score: f64,
    warn_thresh: u32,
    suspend_thresh: u32,
    kill_thresh: u32,
    dry_run: bool,
    execute_actions: bool,
) -> (String, Option<PendingActionContext>) {
    let kind = if score >= kill_thresh as f64 {
        TreeActionKind::Kill
    } else if score >= suspend_thresh as f64 {
        TreeActionKind::Suspend
    } else if score >= warn_thresh as f64 {
        let act = if dry_run || !execute_actions {
            "would_warn".to_string()
        } else {
            "warn".to_string()
        };
        return (act, None);
    } else {
        return ("logged".to_string(), None);
    };

    let ctx = PendingActionContext {
        kind,
        tree_id,
        trigger_key: ProcessKey {
            pid: ev.pid,
            start_time_ns: ev.start_time_ns,
        },
        trigger_comm: ev.comm.clone(),
        trigger_exe: ev.exe_path.clone(),
        trigger_exe_deleted: ev.exe_deleted,
        trigger_host_inode_matches: ev.host_inode_matches,
        trigger_rpm_package: ev.rpm_package.clone(),
        trigger_rpm_verified: ev.rpm_verified,
        trigger_lineage: ev.lineage.clone(),
        dry_run,
        execute_actions,
    };
    (format!("pending_{}", kind.as_str()), Some(ctx))
}

/// Collects all non-protected target members of `ctx.tree_id` in parent-first BFS order.
/// Pure in-memory (caller holds a brief `proc_tree` lock and releases it before signaling).
pub fn collect_unprotected_tree_targets<T: ProcessTreeView>(
    ctx: &PendingActionContext,
    tree: &T,
    logind_leaders: &HashSet<u32>,
    existing_members: Option<&[SuspendedProcessDto]>,
) -> (Vec<SuspendedProcessDto>, usize) {
    let mut seen: HashSet<(u32, u64)> = HashSet::new();
    let mut targets: Vec<SuspendedProcessDto> = Vec::new();
    let mut protected_skipped: usize = 0;

    let mut consider = |key: ProcessKey,
                        start_time_from_proc: bool,
                        comm: &str,
                        exe_path: &str,
                        exe_deleted: bool,
                        host_inode_matches: bool,
                        rpm_package: Option<&str>,
                        rpm_verified: bool,
                        lineage: &[LineageHopDto]| {
        if key.pid == 0 || !seen.insert((key.pid, key.start_time_ns)) {
            return;
        }
        if let Some(reason) = check_protected_process(
            key,
            exe_path,
            exe_deleted,
            host_inode_matches,
            rpm_package,
            rpm_verified,
            lineage,
            logind_leaders,
            tree,
        ) {
            protected_skipped += 1;
            warn!(
                pid = key.pid,
                exe = %exe_path,
                intended_action = ctx.kind.as_str(),
                reason = %reason,
                "protected: would have acted"
            );
            return;
        }
        targets.push(SuspendedProcessDto {
            pid: key.pid,
            start_time_ns: key.start_time_ns,
            start_time_from_proc,
            comm: comm.to_string(),
            exe_path: exe_path.to_string(),
        });
    };

    // 1. Parent-first BFS subtree rooted at `ctx.tree_id`
    for node in tree.subtree_bfs_ordered(ctx.tree_id) {
        consider(
            node.key,
            node.start_time_from_proc,
            &node.comm,
            &node.identity.exe_path,
            node.identity.exe_deleted,
            node.identity.host_inode_matches,
            node.identity.rpm_package.as_deref(),
            node.identity.rpm_verified,
            &[],
        );
    }

    // 2. Include any previously-tracked suspended members (e.g. escalating suspend -> kill)
    if let Some(prev_list) = existing_members {
        for m in prev_list {
            let k = ProcessKey {
                pid: m.pid,
                start_time_ns: m.start_time_ns,
            };
            if let Some(node) = tree.get_node(k) {
                consider(
                    node.key,
                    node.start_time_from_proc,
                    &node.comm,
                    &node.identity.exe_path,
                    node.identity.exe_deleted,
                    node.identity.host_inode_matches,
                    node.identity.rpm_package.as_deref(),
                    node.identity.rpm_verified,
                    &[],
                );
            } else {
                consider(
                    k,
                    m.start_time_from_proc,
                    &m.comm,
                    &m.exe_path,
                    false,
                    true,
                    None,
                    false,
                    &[],
                );
            }
        }
    }

    // 3. Always include the triggering event's process if not already collected above
    if let Some(node) = tree.get_node(ctx.trigger_key) {
        consider(
            node.key,
            node.start_time_from_proc,
            &node.comm,
            &node.identity.exe_path,
            node.identity.exe_deleted,
            node.identity.host_inode_matches,
            node.identity.rpm_package.as_deref(),
            node.identity.rpm_verified,
            &ctx.trigger_lineage,
        );
    } else {
        consider(
            ctx.trigger_key,
            false,
            &ctx.trigger_comm,
            &ctx.trigger_exe,
            ctx.trigger_exe_deleted,
            ctx.trigger_host_inode_matches,
            ctx.trigger_rpm_package.as_deref(),
            ctx.trigger_rpm_verified,
            &ctx.trigger_lineage,
        );
    }

    (targets, protected_skipped)
}

/// Executes (or dry-run simulates) multi-process signaling OUTSIDE all daemon locks.
/// - `Suspend`: parent-first top-down `SIGSTOP`
/// - `Kill`: parent-first `SIGSTOP` freeze (prevents respawn), then bottom-up `SIGKILL`
/// - `dry_run || !execute_actions`: ZERO signals sent.
pub fn execute_tree_signal_plan(
    kind: TreeActionKind,
    targets: &[SuspendedProcessDto],
    protected_skipped: usize,
    dry_run: bool,
    execute_actions: bool,
    signaler: &dyn ProcessSignaler,
) -> TreeSignalOutcome {
    let intended = kind.as_str();

    if targets.is_empty() && protected_skipped > 0 {
        return TreeSignalOutcome {
            action: format!("protected: would have acted ({})", intended),
            signaled_members: Vec::new(),
            protected_skipped,
            should_track_suspended: false,
            should_clear_suspended: false,
        };
    }

    if dry_run || !execute_actions {
        return TreeSignalOutcome {
            action: format!("would_{}", intended),
            signaled_members: targets.to_vec(),
            protected_skipped,
            should_track_suspended: kind == TreeActionKind::Suspend && !targets.is_empty(),
            should_clear_suspended: kind == TreeActionKind::Kill,
        };
    }

    match kind {
        TreeActionKind::Suspend => {
            let mut signaled_members = Vec::new();
            let mut already_exited = 0usize;
            let mut first_err: Option<String> = None;

            for m in targets {
                match signaler.send_signal(
                    m.pid,
                    m.start_time_ns,
                    m.start_time_from_proc,
                    libc::SIGSTOP,
                ) {
                    Ok(SignalOutcome::Sent) => signaled_members.push(m.clone()),
                    Ok(SignalOutcome::AlreadyExited) => already_exited += 1,
                    Err(err) => {
                        warn!(pid = m.pid, error = %err, "pidfd verified SIGSTOP failed");
                        if first_err.is_none() {
                            first_err = Some(err.to_string());
                        }
                    }
                }
            }

            let action = if !signaled_members.is_empty() {
                "suspend".to_string()
            } else if already_exited > 0 && first_err.is_none() {
                "suspend_exited".to_string()
            } else {
                format!(
                    "suspend_failed ({})",
                    first_err.unwrap_or_else(|| "no live targets".to_string())
                )
            };

            TreeSignalOutcome {
                should_track_suspended: !signaled_members.is_empty(),
                should_clear_suspended: false,
                action,
                signaled_members,
                protected_skipped,
            }
        }
        TreeActionKind::Kill => {
            // Phase 1: parent-first top-down SIGSTOP freeze so parents cannot fork/respawn children.
            for m in targets {
                let _ = signaler.send_signal(
                    m.pid,
                    m.start_time_ns,
                    m.start_time_from_proc,
                    libc::SIGSTOP,
                );
            }

            // Phase 2: bottom-up (leaves -> parents -> root) verified SIGKILL.
            let mut killed_members = Vec::new();
            let mut already_exited = 0usize;
            let mut first_err: Option<String> = None;

            for m in targets.iter().rev() {
                match signaler.send_signal(
                    m.pid,
                    m.start_time_ns,
                    m.start_time_from_proc,
                    libc::SIGKILL,
                ) {
                    Ok(SignalOutcome::Sent) => killed_members.push(m.clone()),
                    Ok(SignalOutcome::AlreadyExited) => already_exited += 1,
                    Err(err) => {
                        warn!(pid = m.pid, error = %err, "pidfd verified SIGKILL failed");
                        if first_err.is_none() {
                            first_err = Some(err.to_string());
                        }
                    }
                }
            }

            let action = if !killed_members.is_empty()
                || (already_exited > 0 && first_err.is_none())
            {
                "kill".to_string()
            } else {
                format!(
                    "kill_failed ({})",
                    first_err.unwrap_or_else(|| "no live targets".to_string())
                )
            };

            TreeSignalOutcome {
                action,
                signaled_members: killed_members,
                protected_skipped,
                should_track_suspended: false,
                should_clear_suspended: true,
            }
        }
    }
}

/// Finalizes a pending behavior alert after signaling/dry-run outcome is resolved outside locks.
pub fn finalize_hit_with_action(
    mut pending: EvaluatedHitPending,
    action: String,
    persistent_suspend_pids: Option<&[u32]>,
) -> (RuleHitDto, AegisEvent) {
    let old_action = pending.hit.action.clone();
    pending.hit.action = action.clone();
    pending.hit.reason = pending
        .hit
        .reason
        .replace(&format!("action={})", old_action), &format!("action={})", action));
    pending.alert_event.summary = format!(
        "Behavior alert [{}] ({}): {} on {} [{}] (pid={}, score={:.1})",
        pending.hit.rule_id,
        action,
        pending.hit.description,
        pending.hit.target_exe,
        pending.hit.target_comm,
        pending.hit.target_pid,
        pending.hit.cumulative_score
    );
    let mut details = serde_json::to_value(&pending.hit).unwrap_or(serde_json::Value::Null);
    if let Some(pids) = persistent_suspend_pids {
        if let Some(obj) = details.as_object_mut() {
            obj.insert(
                "requires_operator_action".to_string(),
                serde_json::json!(true),
            );
            obj.insert(
                "persistent_notification".to_string(),
                serde_json::json!(true),
            );
            obj.insert("suspended_pids".to_string(), serde_json::json!(pids));
        }
    }
    pending.alert_event.details = details;
    (pending.hit, pending.alert_event)
}

fn matches_any_allow_exception(ev: &NormalizedEvent, allow_list: &[AllowException]) -> bool {
    if ev.exe_deleted || !ev.host_inode_matches {
        return false;
    }
    for allow in allow_list {
        if allow.require_clean_lineage == Some(true) && ev.has_suspicious_lineage() {
            continue;
        }
        if allow.require_rpm_verified == Some(true) && !ev.rpm_verified {
            continue;
        }

        let mut matched_criteria = false;
        let mut all_ok = true;

        if !allow.exe_path_globs.is_empty() {
            matched_criteria = true;
            if ev.exe_path.is_empty()
                || !allow
                    .exe_path_globs
                    .iter()
                    .any(|g| glob_matches(g, &ev.exe_path))
            {
                all_ok = false;
            }
        }

        if all_ok && !allow.path_globs.is_empty() {
            matched_criteria = true;
            if !allow.path_globs.iter().any(|g| glob_matches(g, &ev.path)) {
                all_ok = false;
            }
        }

        if all_ok && !allow.sha256_in.is_empty() {
            matched_criteria = true;
            match ev.exe_sha256.as_deref() {
                Some(h) if allow.sha256_in.iter().any(|s| s == h) => {}
                _ => all_ok = false,
            }
        }

        if all_ok && !allow.rpm_packages.is_empty() {
            matched_criteria = true;
            match ev.rpm_package.as_deref() {
                Some(pkg)
                    if !pkg.is_empty()
                        && allow
                            .rpm_packages
                            .iter()
                            .any(|p| rpm_package_glob_matches(p, pkg)) => {}
                _ => all_ok = false,
            }
        }

        if all_ok && !allow.ancestor_exe_globs.is_empty() {
            matched_criteria = true;
            if !allow.ancestor_exe_globs.iter().any(|ag| {
                ev.lineage.iter().any(|hop| {
                    !hop.exe_deleted
                        && hop.host_inode_matches
                        && !hop.exe_path.ends_with(" (deleted)")
                        && !hop.exe_path.is_empty()
                        && glob_matches(ag, &hop.exe_path)
                })
            }) {
                all_ok = false;
            }
        }

        if all_ok && !allow.ancestor_rpm_packages.is_empty() {
            matched_criteria = true;
            if !allow.ancestor_rpm_packages.iter().any(|apkg| {
                ev.lineage.iter().any(|hop| {
                    !hop.exe_deleted
                        && hop.host_inode_matches
                        && !hop.exe_path.ends_with(" (deleted)")
                        && hop.rpm_verified
                        && hop
                            .rpm_package
                            .as_deref()
                            .map(|pkg| rpm_package_glob_matches(apkg, pkg))
                            .unwrap_or(false)
                })
            }) {
                all_ok = false;
            }
        }

        if all_ok && !allow.ancestor_sha256_in.is_empty() {
            matched_criteria = true;
            if !allow.ancestor_sha256_in.iter().any(|asha| {
                ev.lineage
                    .iter()
                    .any(|hop| hop.exe_sha256.as_deref() == Some(asha.as_str()))
            }) {
                all_ok = false;
            }
        }

        if matched_criteria && all_ok {
            return true;
        }
    }
    false
}

/// Narrow Rule 6 (`suspicious_rwx_or_mprotect_exec`) exemption for kernel-verified Flatpak apps
/// executing compiled binaries from the read-only `/app/` or `/usr/` sandbox mount.
///
/// Strictly refuses exemption when:
/// - `rule.id != "suspicious_rwx_or_mprotect_exec"` (never weakens Rules 1–5 or 7–9)
/// - `flatpak_app_id` is absent or invalid (must be kernel-verified via `resolve_flatpak_instance`)
/// - `exe_deleted` is true or `exe_path` ends with `" (deleted)"`
/// - `exe_path` does not start with `/app/` or `/usr/`, contains `..`, or is temp/memfd
/// - `exe_path` basename is a shell or script interpreter (`sh`, `bash`, `python*`, `perl`, etc.)
/// - any ancestor hop in `lineage` is deleted or under `/tmp/`, `/var/tmp/`, `/dev/shm/`, `/memfd:`
fn is_rule6_verified_flatpak_exempt(rule: &BehaviorRule, ev: &NormalizedEvent) -> bool {
    if rule.id != RULE6_SUSPICIOUS_RWX_ID {
        return false;
    }
    let Some(app_id) = ev.flatpak_app_id.as_deref() else {
        return false;
    };
    if !crate::proc_tree::is_safe_flatpak_app_id(app_id) {
        return false;
    }
    if ev.exe_deleted || ev.exe_path.is_empty() || ev.exe_path.ends_with(" (deleted)") {
        return false;
    }
    if !(ev.exe_path.starts_with("/app/") || ev.exe_path.starts_with("/usr/")) {
        return false;
    }
    if ev.exe_path.contains("..") || is_temp_or_memfd_path(&ev.exe_path) {
        return false;
    }
    if is_shell_or_interpreter_exe(&ev.exe_path) {
        return false;
    }
    for hop in &ev.lineage {
        if hop.exe_deleted
            || hop.exe_path.ends_with(" (deleted)")
            || is_temp_or_memfd_path(&hop.exe_path)
        {
            return false;
        }
    }
    true
}

fn match_rule_sequence(
    rule: &BehaviorRule,
    tree_events: &VecDeque<NormalizedEvent>,
    latest: &NormalizedEvent,
    recent_chmod_paths: &VecDeque<(String, NormalizedEvent)>,
) -> Option<Vec<NormalizedEvent>> {
    let steps = &rule.conditions;
    let last_step = steps.last()?;

    if !matches_condition_step(last_step, latest, None) {
        return None;
    }

    if steps.len() == 1 {
        return Some(vec![latest.clone()]);
    }

    let window_sec = rule.window_sec as i64;
    let earliest_allowed = latest.timestamp - chrono::Duration::seconds(window_sec);

    if steps.len() == 2 && last_step.same_path_as_previous == Some(true) {
        for (_, prev_ev) in recent_chmod_paths.iter().rev() {
            if prev_ev.timestamp >= earliest_allowed
                && prev_ev.timestamp <= latest.timestamp
                && prev_ev.event_id != latest.event_id
                && matches_condition_step(&steps[0], prev_ev, None)
                && matches_condition_step(last_step, latest, Some(prev_ev))
            {
                return Some(vec![prev_ev.clone(), latest.clone()]);
            }
        }
    }

    let candidates: Vec<&NormalizedEvent> = tree_events
        .iter()
        .filter(|e| e.timestamp >= earliest_allowed && e.timestamp <= latest.timestamp)
        .collect();

    if candidates.len() < steps.len() {
        return None;
    }

    let mut matched_chain: Vec<NormalizedEvent> = Vec::with_capacity(steps.len());
    let mut step_idx = 0usize;

    for &cand in &candidates[..candidates.len() - 1] {
        if step_idx < steps.len() - 1 {
            let prev = matched_chain.last();
            if matches_condition_step(&steps[step_idx], cand, prev) {
                matched_chain.push(cand.clone());
                step_idx += 1;
            }
        }
    }

    if step_idx == steps.len() - 1 {
        let prev = matched_chain.last();
        if matches_condition_step(last_step, latest, prev) {
            matched_chain.push(latest.clone());
            return Some(matched_chain);
        }
    }

    None
}

fn matches_condition_step(
    step: &ConditionStep,
    ev: &NormalizedEvent,
    prev_ev: Option<&NormalizedEvent>,
) -> bool {
    let type_ok = if step.event_type == "mprotect_or_mmap_exec" {
        ev.event_type == "mprotect_exec" || ev.event_type == "mmap_exec"
    } else {
        ev.event_type == step.event_type
    };
    if !type_ok {
        return false;
    }

    if !step.path_globs.is_empty() && !step.path_globs.iter().any(|g| glob_matches(g, &ev.path)) {
        return false;
    }

    if !step.exe_path_globs.is_empty()
        && (ev.exe_path.is_empty()
            || !step
                .exe_path_globs
                .iter()
                .any(|g| glob_matches(g, &ev.exe_path)))
    {
        return false;
    }

    if !step.sha256_in.is_empty() {
        match ev.exe_sha256.as_deref() {
            Some(h) if step.sha256_in.iter().any(|s| s == h) => {}
            _ => return false,
        }
    }

    if !step.rpm_packages.is_empty() {
        match ev.rpm_package.as_deref() {
            Some(pkg)
                if !pkg.is_empty()
                    && step
                        .rpm_packages
                        .iter()
                        .any(|p| rpm_package_glob_matches(p, pkg)) => {}
            _ => return false,
        }
    }

    if step.require_rpm_verified == Some(true) && !ev.rpm_verified {
        return false;
    }

    if let Some(req_uid) = step.uid_eq {
        if ev.uid != req_uid {
            return false;
        }
    }

    if let Some(not_uid) = step.uid_ne {
        if ev.uid == not_uid {
            return false;
        }
    }

    if !step.ancestor_exe_globs.is_empty()
        && !step.ancestor_exe_globs.iter().any(|ag| {
            ev.lineage
                .iter()
                .any(|hop| !hop.exe_path.is_empty() && glob_matches(ag, &hop.exe_path))
        })
    {
        return false;
    }

    if !step.ancestor_rpm_packages.is_empty()
        && !step.ancestor_rpm_packages.iter().any(|apkg| {
            ev.lineage.iter().any(|hop| {
                hop.rpm_package
                    .as_deref()
                    .map(|pkg| rpm_package_glob_matches(apkg, pkg))
                    .unwrap_or(false)
            })
        })
    {
        return false;
    }

    if !step.ancestor_sha256_in.is_empty()
        && !step.ancestor_sha256_in.iter().any(|asha| {
            ev.lineage
                .iter()
                .any(|hop| hop.exe_sha256.as_deref() == Some(asha.as_str()))
        })
    {
        return false;
    }

    if step.require_non_child_target == Some(true) {
        if ev.ptrace_request == 0 && ev.target_pid == 0 {
            return false;
        }
        if ev.target_pid == ev.pid {
            return false;
        }
    }

    // Minimal, documented exception for Rule 8 (`ptrace_non_child_by_non_debugger`) ONLY:
    // exempt same-instance Flatpak internal ptrace (e.g. Crashpad/Breakpad/sandbox broker)
    // without granting trust to the exe for any other rule.
    if step.allow_same_flatpak_instance == Some(true)
        && ev.event_type == "ptrace"
        && ev.ptrace_same_flatpak_instance
    {
        return false;
    }

    if step.require_fd_is_socket == Some(true) && !ev.fd_is_socket {
        return false;
    }

    if step.same_path_as_previous == Some(true) {
        if let Some(prev) = prev_ev {
            if prev.path.is_empty() || prev.path != ev.path {
                return false;
            }
        }
    }

    true
}

/// Matches an RPM database package name against a simple glob supporting ONLY `*` wildcards.
pub fn rpm_package_glob_matches(pattern: &str, rpm_name: &str) -> bool {
    let p = pattern.as_bytes();
    let t = rpm_name.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }

    pi == p.len()
}

pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_tree::verify_proc_start_time;
    use aegis_common::config::BehaviorConfig;

    fn make_engine() -> BehaviorEngine {
        let mut eng = BehaviorEngine::new(&BehaviorConfig::default());
        eng.rules = BehaviorEngine::parse_and_validate_yaml_str(DEFAULT_STARTER_RULES_YAML)
            .expect("Failed to parse default starter rules YAML in tests");
        eng
    }

    #[allow(clippy::too_many_arguments)]
    fn synth_event_with_identity(
        sensor: &str,
        subkind: &str,
        pid: u32,
        ppid: u32,
        comm: &str,
        exe_path: &str,
        rpm_package: Option<&str>,
        rpm_verified: bool,
        parent_exe: &str,
        parent_rpm: Option<&str>,
        path: &str,
        extra: serde_json::Value,
    ) -> AegisEvent {
        let mut details = serde_json::json!({
            "sensor": sensor,
            "subkind": subkind,
            "pid": pid,
            "start_time_ns": 500_000_000u64,
            "ppid": ppid,
            "uid": 1000,
            "comm": comm,
            "exe_path": exe_path,
            "rpm_package": rpm_package,
            "rpm_verified": rpm_verified,
            "path": path,
            "lineage": [
                {
                    "pid": ppid,
                    "start_time_ns": 100_000_000u64,
                    "comm": "parent",
                    "exe_path": parent_exe,
                    "exe_sha256": null,
                    "rpm_package": parent_rpm,
                    "rpm_verified": parent_rpm.is_some()
                }
            ]
        });
        if let (Some(base), Some(ext)) = (details.as_object_mut(), extra.as_object()) {
            for (k, v) in ext {
                base.insert(k.clone(), v.clone());
            }
        }
        AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(pid),
            Some(comm.to_string()),
            format!("test {} on {}", sensor, path),
            details,
        )
    }

    #[test]
    fn test_yaml_multiline_with_comments_and_rejects_comm_field() {
        let yaml_with_comments = r#"
# Multi-line YAML comment header
rules:
  - id: custom_multiline_rule
    description: |
      Multi-line block scalar description
      with embedded comments and folds.
    severity: high # inline comment
    score: 50
    window_sec: 90
    conditions:
      - event_type: exec
        exe_path_globs:
          - "/tmp/*"
"#;
        let parsed = BehaviorEngine::parse_and_validate_yaml_str(yaml_with_comments)
            .expect("multi-line YAML with comments must parse");
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].description.contains("Multi-line block scalar"));

        // Verify that trying to use `comm_in` is strictly rejected by `deny_unknown_fields`
        let forbidden_comm_yaml = r#"
rules:
  - id: bad_comm_rule
    description: "forbidden comm matcher"
    severity: high
    score: 50
    window_sec: 60
    conditions:
      - event_type: exec
        comm_in: ["bash"]
"#;
        assert!(
            BehaviorEngine::parse_and_validate_yaml_str(forbidden_comm_yaml).is_err(),
            "YAML parser must reject legacy comm_in field"
        );
    }

    #[test]
    fn test_rule_1_exec_from_temp_then_connect() {
        let mut eng = make_engine();
        let ev1 = synth_event_with_identity(
            "sched_process_exec",
            "",
            4001,
            3000,
            "spoofed_comm",
            "/tmp/dropper",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/dropper",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&ev1, true, false).is_empty());

        let ev2 = synth_event_with_identity(
            "security_socket_connect",
            "",
            4001,
            3000,
            "spoofed_comm",
            "/tmp/dropper",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"dest_ip": "198.51.100.10", "dest_port": 4444}),
        );
        let hits = eng.evaluate_event(&ev2, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "exec_from_temp_then_connect");
    }

    #[test]
    fn test_rule_2_non_browser_reading_browser_profile_ignores_spoofed_comm() {
        let mut eng = make_engine();
        // Attacker renames comm to "firefox", but exe_path is /tmp/stealer (not RPM-owned firefox)
        let ev = synth_event_with_identity(
            "security_file_open",
            "sensitive_read",
            4100,
            3000,
            "firefox",
            "/tmp/stealer",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/home/alice/.mozilla/firefox/abcd.default-release/cookies.sqlite",
            serde_json::json!({}),
        );
        let hits = eng.evaluate_event(&ev, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "non_browser_reading_browser_profile");
    }

    #[test]
    fn test_rule_3_shell_spawned_by_browser_or_doc_viewer() {
        let mut eng = make_engine();
        let ev = synth_event_with_identity(
            "sched_process_exec",
            "",
            4200,
            4199,
            "renamed_proc",
            "/usr/bin/sh",
            Some("bash"),
            true,
            "/usr/lib64/firefox/firefox",
            Some("firefox"),
            "/usr/bin/sh",
            serde_json::json!({}),
        );
        let hits = eng.evaluate_event(&ev, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "shell_spawned_by_browser_or_doc_viewer");
    }

    #[test]
    fn test_rule_4_reverse_shell_sequence() {
        let mut eng = make_engine();
        let ev1 = synth_event_with_identity(
            "security_socket_connect",
            "",
            4300,
            3000,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"dest_ip": "203.0.113.5", "dest_port": 9001}),
        );
        let ev2 = synth_event_with_identity(
            "sys_enter_dup2",
            "",
            4300,
            3000,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"oldfd": 3, "newfd": 0, "fd_is_socket": true}),
        );
        let ev3 = synth_event_with_identity(
            "sched_process_exec",
            "",
            4300,
            3000,
            "spoofed_name",
            "/usr/bin/bash",
            Some("bash"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/usr/bin/bash",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&ev1, true, false).is_empty());
        assert!(eng.evaluate_event(&ev2, true, false).is_empty());
        let hits = eng.evaluate_event(&ev3, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "reverse_shell_sequence");
    }

    #[test]
    fn test_rule_5_fileless_memfd_exec() {
        let mut eng = make_engine();
        let ev1 = synth_event_with_identity(
            "sys_enter_memfd_create",
            "",
            4400,
            3000,
            "stager",
            "/tmp/stager",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "payload",
            serde_json::json!({"memfd_name": "payload"}),
        );
        assert!(eng.evaluate_event(&ev1, true, false).is_empty());

        let ev2 = synth_event_with_identity(
            "sched_process_exec",
            "",
            4400,
            3000,
            "payload",
            "/memfd:payload",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/memfd:payload",
            serde_json::json!({"bprm_dentry": "memfd:payload"}),
        );
        let hits = eng.evaluate_event(&ev2, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "fileless_memfd_exec");
    }

    #[test]
    fn test_rule_6_suspicious_rwx_or_mprotect_exec() {
        let mut eng = make_engine();
        let ev = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            4500,
            3000,
            "firefox", // Spoofed comm!
            "/usr/local/bin/unverified_elf",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/usr/local/bin/unverified_elf",
            serde_json::json!({"len_bytes": 4096, "prot": 5}),
        );
        // Lone mprotect adds score and updates rules_stats, but emits no standalone alert
        assert!(eng.evaluate_event(&ev, true, false).is_empty());
        let stats = eng.stats_snapshot();
        let r6_stat = stats
            .rules
            .iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("rule 6 stat must exist");
        assert_eq!(r6_stat.hits_count, 1);

        // Combining with chmod +x in /tmp in the same tree promotes and alerts
        let chmod_ev = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            4500,
            3000,
            "firefox",
            "/usr/local/bin/unverified_elf",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/unverified_dropper",
            serde_json::json!({"mode": 493}),
        );
        let hits = eng.evaluate_event(&chmod_ev, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");
    }

    #[test]
    fn test_rule_7_persistence_write_untrusted() {
        let mut eng = make_engine();
        let ev = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            4600,
            3000,
            "nvim", // Spoofed comm!
            "/usr/bin/curl",
            Some("curl"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/home/alice/.ssh/authorized_keys",
            serde_json::json!({}),
        );
        let hits = eng.evaluate_event(&ev, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "persistence_write_untrusted");
    }

    #[test]
    fn test_rule_8_ptrace_non_child_by_non_debugger() {
        let mut eng = make_engine();
        let ev = synth_event_with_identity(
            "sys_enter_ptrace",
            "",
            4700,
            3000,
            "gdb", // Spoofed comm!
            "/tmp/injector",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"request": 16, "target_pid": 1234}),
        );
        let hits = eng.evaluate_event(&ev, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "ptrace_non_child_by_non_debugger");
    }

    #[test]
    fn test_rule_9_chmod_exec_then_exec_temp() {
        let mut eng = make_engine();
        let ev1 = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            4801,
            3000,
            "chmod",
            "/usr/bin/chmod",
            Some("coreutils"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/stage45_agent.bin",
            serde_json::json!({"mode": 493}),
        );
        assert!(eng.evaluate_event(&ev1, true, false).is_empty());

        let ev2 = synth_event_with_identity(
            "sched_process_exec",
            "",
            4802,
            3000,
            "stage45_agent",
            "/tmp/stage45_agent.bin",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/stage45_agent.bin",
            serde_json::json!({}),
        );
        let hits = eng.evaluate_event(&ev2, true, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.rule_id, "chmod_exec_then_exec_temp");
    }

    #[test]
    fn test_false_positives_verified_rpm_binaries_score_zero() {
        let mut eng = make_engine();

        // 1. Verified RPM Firefox reading profile & calling mprotect PROT_EXEC
        let ff_open = synth_event_with_identity(
            "security_file_open",
            "sensitive_read",
            5001,
            1,
            "MainThread",
            "/usr/lib64/firefox/firefox",
            Some("firefox"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/home/alice/.mozilla/firefox/profile/cookies.sqlite",
            serde_json::json!({}),
        );
        let ff_jit = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            5001,
            1,
            "Isolated Web Co",
            "/usr/lib64/firefox/firefox",
            Some("firefox"),
            true,
            "/usr/lib64/firefox/firefox",
            Some("firefox"),
            "",
            serde_json::json!({"len_bytes": 65536, "prot": 5}),
        );

        // 2. Verified dnf5 writing /etc/systemd/system unit & verified neovim editing ~/.bashrc
        let dnf_write = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            5005,
            3000,
            "dnf5",
            "/usr/bin/dnf5",
            Some("dnf5"),
            true,
            "/usr/bin/sudo",
            Some("sudo"),
            "/etc/systemd/system/some-package.service",
            serde_json::json!({}),
        );
        let nvim_write = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            5006,
            3000,
            "nvim",
            "/usr/bin/nvim",
            Some("neovim"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/home/alice/.bashrc",
            serde_json::json!({}),
        );

        for benign in [ff_open, ff_jit, dnf_write, nvim_write] {
            let hits = eng.evaluate_event(&benign, true, false);
            assert!(
                hits.is_empty(),
                "expected 0 alerts on verified RPM activity, got: {:?}",
                hits
            );
        }
    }

    #[test]
    fn test_protected_list_and_pidfd_start_time_mismatch() {
        use crate::proc_tree::{ExeIdentity, ProcessTree};

        let mut tree = ProcessTree::new_empty(512);
        let k_pid1 = ProcessKey {
            pid: 1,
            start_time_ns: 10,
        };
        let k_systemd_user = ProcessKey {
            pid: 1100,
            start_time_ns: 200,
        };
        tree.insert_synthetic_node(
            k_pid1,
            None,
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );
        tree.insert_synthetic_node(
            k_systemd_user,
            Some(k_pid1),
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );

        let no_logind_leaders = HashSet::new();
        assert!(
            check_protected_process(
                k_pid1,
                "/usr/lib/systemd/systemd",
                false,
                true,
                None,
                false,
                &[],
                &no_logind_leaders,
                &tree,
            )
            .is_some(),
            "PID 1 must be protected"
        );

        let k_kwin = ProcessKey {
            pid: 1500,
            start_time_ns: 300,
        };
        tree.insert_synthetic_node(
            k_kwin,
            Some(k_systemd_user),
            "kwin_wayland",
            ExeIdentity {
                exe_path: "/usr/bin/kwin_wayland".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("kwin".to_string()),
                rpm_verified: true,
            },
        );
        assert!(
            check_protected_process(
                k_kwin,
                "/usr/bin/kwin_wayland",
                false,
                true,
                Some("kwin"),
                true,
                &[],
                &no_logind_leaders,
                &tree,
            )
            .is_some(),
            "rpm-verified kwin_wayland under verified ancestors must be protected"
        );

        let k_plasma = ProcessKey {
            pid: 1600,
            start_time_ns: 400,
        };
        tree.insert_synthetic_node(
            k_plasma,
            Some(k_systemd_user),
            "plasmashell",
            ExeIdentity {
                exe_path: "/usr/bin/plasmashell".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("plasma-workspace".to_string()),
                rpm_verified: true,
            },
        );
        assert!(
            check_protected_process(
                k_plasma,
                "/usr/bin/plasmashell",
                false,
                true,
                Some("plasma-workspace"),
                true,
                &[],
                &no_logind_leaders,
                &tree,
            )
            .is_some(),
            "rpm-verified plasmashell under verified ancestors must be protected"
        );

        let k_pipewire = ProcessKey {
            pid: 1700,
            start_time_ns: 500,
        };
        tree.insert_synthetic_node(
            k_pipewire,
            Some(k_systemd_user),
            "pipewire",
            ExeIdentity {
                exe_path: "/usr/bin/pipewire".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("pipewire".to_string()),
                rpm_verified: true,
            },
        );
        assert!(
            check_protected_process(
                k_pipewire,
                "/usr/bin/pipewire",
                false,
                true,
                Some("pipewire"),
                true,
                &[],
                &no_logind_leaders,
                &tree,
            )
            .is_some(),
            "rpm-verified pipewire under verified ancestors must be protected"
        );

        let k_bash = ProcessKey {
            pid: 2200,
            start_time_ns: 600,
        };
        tree.insert_synthetic_node(
            k_bash,
            Some(k_systemd_user),
            "bash",
            ExeIdentity {
                exe_path: "/usr/bin/bash".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("bash".to_string()),
                rpm_verified: true,
            },
        );
        assert!(
            check_protected_process(
                k_bash,
                "/usr/bin/bash",
                false,
                true,
                Some("bash"),
                true,
                &[],
                &no_logind_leaders,
                &tree,
            )
            .is_none(),
            "generic rpm-owned bash must not be protected"
        );

        // 2. pidfd start_time_ns mismatch check against current process
        let self_pid = std::process::id();
        let bogus_start_time_ns = 123_456_789u64;
        let err = verify_proc_start_time(self_pid, bogus_start_time_ns);
        assert!(
            err.is_err(),
            "verify_proc_start_time must reject mismatched start_time_ns"
        );
    }

    #[test]
    fn test_protected_process_still_fires_detection_without_signaling() {
        use crate::proc_tree::{ExeIdentity, ProcessTree};

        let mut eng = make_engine();
        // Configure low kill threshold so a single matching rule reaches kill tier
        eng.threshold_warn = 10;
        eng.threshold_suspend = 20;
        eng.threshold_kill = 30;

        let mut tree = ProcessTree::new_empty(512);
        let k_pid1 = ProcessKey {
            pid: 1,
            start_time_ns: 10,
        };
        let k_systemd_user = ProcessKey {
            pid: 1100,
            start_time_ns: 200,
        };
        let k_kwin = ProcessKey {
            pid: 99_991,
            start_time_ns: 500_000_000,
        };
        tree.insert_synthetic_node(
            k_pid1,
            None,
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );
        tree.insert_synthetic_node(
            k_systemd_user,
            Some(k_pid1),
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );
        tree.insert_synthetic_node(
            k_kwin,
            Some(k_systemd_user),
            "kwin_wayland",
            ExeIdentity {
                exe_path: "/usr/bin/kwin_wayland".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("kwin".to_string()),
                rpm_verified: true,
            },
        );

        let ev = synth_event_with_identity(
            "sys_enter_ptrace",
            "",
            99_991,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            Some("kwin"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"request": 16, "target_pid": 1234}),
        );

        let leaders = HashSet::new();
        let hits = eng.evaluate_event_with_context(&ev, false, true, Some(&tree), Some(&leaders));
        assert_eq!(
            hits.len(),
            1,
            "detection and alert must still fire for protected process"
        );
        assert_eq!(hits[0].0.action, "protected: would have acted (kill)");
    }

    #[test]
    fn test_deleted_temp_memfd_and_shell_still_match_detection_rules() {
        let mut eng = make_engine();

        // (a1) "/tmp/x (deleted)" still matches Rule 1 ("/tmp/*")
        let tmp_exec = synth_event_with_identity(
            "sched_process_exec",
            "",
            6101,
            3000,
            "x",
            "/tmp/x (deleted)",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/x (deleted)",
            serde_json::json!({"exe_deleted": true}),
        );
        assert!(eng.evaluate_event(&tmp_exec, true, false).is_empty());
        let tmp_conn = synth_event_with_identity(
            "security_socket_connect",
            "",
            6101,
            3000,
            "x",
            "/tmp/x (deleted)",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"exe_deleted": true, "dest_ip": "198.51.100.10", "dest_port": 4444}),
        );
        let hits1 = eng.evaluate_event(&tmp_conn, true, false);
        assert_eq!(hits1.len(), 1);
        assert_eq!(hits1[0].0.rule_id, "exec_from_temp_then_connect");

        // (a2) "/memfd:payload (deleted)" still matches Rule 5 ("/memfd:*")
        let memfd_create = synth_event_with_identity(
            "sys_enter_memfd_create",
            "",
            6102,
            3001,
            "stager",
            "/tmp/stager (deleted)",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "payload",
            serde_json::json!({"exe_deleted": true, "memfd_name": "payload"}),
        );
        assert!(eng.evaluate_event(&memfd_create, true, false).is_empty());
        let memfd_exec = synth_event_with_identity(
            "sched_process_exec",
            "",
            6102,
            3001,
            "payload",
            "/memfd:payload (deleted)",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/memfd:payload (deleted)",
            serde_json::json!({"exe_deleted": true, "bprm_dentry": "memfd:payload"}),
        );
        let hits5 = eng.evaluate_event(&memfd_exec, true, false);
        assert_eq!(hits5.len(), 1);
        assert_eq!(hits5[0].0.rule_id, "fileless_memfd_exec");

        // (a3) Deleted shell binary still matches exact exe_path_globs in Rule 4 ("/usr/bin/bash")
        let rev1 = synth_event_with_identity(
            "security_socket_connect",
            "",
            6103,
            3002,
            "python3",
            "/usr/bin/python3",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"dest_ip": "203.0.113.5", "dest_port": 9001}),
        );
        let rev2 = synth_event_with_identity(
            "sys_enter_dup2",
            "",
            6103,
            3002,
            "python3",
            "/usr/bin/python3",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"oldfd": 3, "newfd": 0, "fd_is_socket": true}),
        );
        let rev3 = synth_event_with_identity(
            "sched_process_exec",
            "",
            6103,
            3002,
            "bash",
            "/usr/bin/bash (deleted)",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/usr/bin/bash (deleted)",
            serde_json::json!({"exe_deleted": true}),
        );
        assert!(eng.evaluate_event(&rev1, true, false).is_empty());
        assert!(eng.evaluate_event(&rev2, true, false).is_empty());
        let hits4 = eng.evaluate_event(&rev3, true, false);
        assert_eq!(hits4.len(), 1);
        assert_eq!(hits4[0].0.rule_id, "reverse_shell_sequence");
    }

    #[test]
    fn test_deleted_rpm_owned_exe_gets_no_allow_if_and_no_protection() {
        use crate::proc_tree::{ExeIdentity, ProcessTree};

        let mut eng = make_engine();
        eng.threshold_warn = 10;
        eng.threshold_suspend = 20;
        eng.threshold_kill = 30;

        // 1. Deleted Firefox gets NO allow_if exception on Rule 2 (even if rpm_verified were true)
        let del_ff = synth_event_with_identity(
            "security_file_open",
            "sensitive_read",
            6201,
            1,
            "firefox",
            "/usr/lib64/firefox/firefox",
            Some("firefox"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/home/alice/.mozilla/firefox/abcd.default-release/cookies.sqlite",
            serde_json::json!({"exe_deleted": true}),
        );
        let ff_hits = eng.evaluate_event(&del_ff, true, false);
        assert_eq!(
            ff_hits.len(),
            1,
            "deleted rpm-owned firefox must NOT receive allow_if exception"
        );
        assert_eq!(ff_hits[0].0.rule_id, "non_browser_reading_browser_profile");

        // 2. Child of a deleted Firefox ancestor gets NO ancestor allow_if exception on Rule 2
        let child_of_del_ff = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(6202),
            Some("helper".to_string()),
            "open cookies".to_string(),
            serde_json::json!({
                "sensor": "security_file_open",
                "subkind": "sensitive_read",
                "pid": 6202,
                "start_time_ns": 500_000_000u64,
                "ppid": 6201,
                "uid": 1000,
                "comm": "helper",
                "exe_path": "/usr/bin/helper",
                "exe_deleted": false,
                "rpm_package": "helper",
                "rpm_verified": true,
                "path": "/home/alice/.mozilla/firefox/abcd.default-release/cookies.sqlite",
                "lineage": [
                    {
                        "pid": 6201,
                        "start_time_ns": 100_000_000u64,
                        "comm": "firefox",
                        "exe_path": "/usr/lib64/firefox/firefox",
                        "exe_deleted": true,
                        "exe_sha256": null,
                        "rpm_package": "firefox",
                        "rpm_verified": true
                    }
                ]
            }),
        );
        let child_hits = eng.evaluate_event(&child_of_del_ff, true, false);
        assert_eq!(
            child_hits.len(),
            1,
            "child of deleted firefox ancestor must NOT receive allow_if exception"
        );

        // 3. Deleted kwin_wayland under verified ancestors gets NO allow_if on Rule 6 AND NO protection
        let mut tree = ProcessTree::new_empty(512);
        let k_pid1 = ProcessKey {
            pid: 1,
            start_time_ns: 10,
        };
        let k_systemd_user = ProcessKey {
            pid: 1100,
            start_time_ns: 200,
        };
        let k_del_kwin = ProcessKey {
            pid: 6203,
            start_time_ns: 500_000_000,
        };
        tree.insert_synthetic_node(
            k_pid1,
            None,
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );
        tree.insert_synthetic_node(
            k_systemd_user,
            Some(k_pid1),
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );
        tree.insert_synthetic_node(
            k_del_kwin,
            Some(k_systemd_user),
            "kwin_wayland",
            ExeIdentity {
                exe_path: "/usr/bin/kwin_wayland".to_string(),
                exe_deleted: true,
                other_mount_ns: false,
                host_inode_matches: false,
                sha256: None,
                rpm_package: Some("kwin".to_string()),
                rpm_verified: true,
            },
        );

        let leaders = HashSet::new();
        let del_kwin_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            6203,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            Some("kwin"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/kwin_stage",
            serde_json::json!({"exe_deleted": true, "mode": 493}),
        );
        let _ = eng.evaluate_event_with_context(
            &del_kwin_chmod,
            true,
            false,
            Some(&tree),
            Some(&leaders),
        );

        let del_kwin_jit = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            6203,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            Some("kwin"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"exe_deleted": true, "len_bytes": 4096, "prot": 5}),
        );
        let kwin_hits =
            eng.evaluate_event_with_context(&del_kwin_jit, true, false, Some(&tree), Some(&leaders));
        assert_eq!(
            kwin_hits.len(),
            1,
            "deleted kwin_wayland must NOT receive allow_if exception on Rule 6"
        );
        assert_eq!(kwin_hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");
        assert_eq!(
            kwin_hits[0].0.action, "would_warn",
            "Rule 6 alone is score-capped to warn"
        );

        // A high-severity regular rule (Rule 8 ptrace) on deleted kwin_wayland reaches would_kill
        // and proves deleted kwin_wayland gets NO protection.
        let del_kwin_ptrace = synth_event_with_identity(
            "sys_enter_ptrace",
            "",
            6203,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            Some("kwin"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"exe_deleted": true, "request": 16, "target_pid": 1234}),
        );
        let kwin_ptrace_hits = eng.evaluate_event_with_context(
            &del_kwin_ptrace,
            true,
            false,
            Some(&tree),
            Some(&leaders),
        );
        assert_eq!(kwin_ptrace_hits.len(), 1);
        assert_eq!(
            kwin_ptrace_hits[0].0.action, "would_kill",
            "deleted kwin_wayland must NOT be protected"
        );
    }

    #[test]
    fn test_starter_rules_rpm_packages_non_empty_and_no_spaces() {
        let rules = BehaviorEngine::parse_and_validate_yaml_str(DEFAULT_STARTER_RULES_YAML)
            .expect("starter rules must parse");
        let mut checked = 0usize;
        for rule in &rules {
            for step in &rule.conditions {
                for pkg in step
                    .rpm_packages
                    .iter()
                    .chain(step.ancestor_rpm_packages.iter())
                {
                    assert!(
                        !pkg.is_empty() && !pkg.chars().any(char::is_whitespace),
                        "rule '{}' condition has invalid rpm package '{}'",
                        rule.id,
                        pkg
                    );
                    checked += 1;
                }
            }
            for allow in &rule.allow_if {
                for pkg in allow
                    .rpm_packages
                    .iter()
                    .chain(allow.ancestor_rpm_packages.iter())
                {
                    assert!(
                        !pkg.is_empty() && !pkg.chars().any(char::is_whitespace),
                        "rule '{}' allow_if has invalid rpm package '{}'",
                        rule.id,
                        pkg
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 0, "starter rules must define rpm_packages entries");

        let rule6 = rules
            .iter()
            .find(|r| r.id == "suspicious_rwx_or_mprotect_exec")
            .expect("Rule 6 must exist");
        assert_eq!(rule6.allow_if.len(), 1);
        assert_eq!(rule6.allow_if[0].rpm_packages, vec!["*".to_string()]);
        assert_eq!(rule6.allow_if[0].require_rpm_verified, Some(true));
        assert_eq!(rule6.allow_if[0].require_clean_lineage, Some(true));
    }

    #[test]
    fn test_rpm_package_glob_matching() {
        // `*` wildcard matching against RPM database names
        assert!(rpm_package_glob_matches("nodejs*", "nodejs22"));
        assert!(rpm_package_glob_matches("nodejs*", "nodejs-evil-thing"));
        assert!(rpm_package_glob_matches("nodejs*", "nodejs"));
        assert!(!rpm_package_glob_matches("nodejs*", "node"));

        assert!(rpm_package_glob_matches(
            "java-*-openjdk*",
            "java-21-openjdk-headless"
        ));
        assert!(rpm_package_glob_matches(
            "java-*-openjdk*",
            "java-25-openjdk"
        ));
        assert!(!rpm_package_glob_matches(
            "java-*-openjdk*",
            "java-21-oracle"
        ));
        assert!(rpm_package_glob_matches("python3*", "python3.14"));
        assert!(!rpm_package_glob_matches("python3*", "python2"));
        assert!(rpm_package_glob_matches("emacs*", "emacs-pgtk"));
        assert!(rpm_package_glob_matches(
            "google-chrome*",
            "google-chrome-stable"
        ));
        assert!(rpm_package_glob_matches("*", "any-rpm-package"));

        // Only `*` is a wildcard (`?` is literal)
        assert!(!rpm_package_glob_matches("nodejs?", "nodejs2"));
        assert!(rpm_package_glob_matches("nodejs?", "nodejs?"));

        // End-to-end Rule 7 allow_if glob matching: verified emacs-pgtk matches "emacs*", "emac" does not
        let mut eng = make_engine();
        let ev_emacs_pgtk = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            7101,
            1,
            "emacs",
            "/usr/bin/emacs-pgtk",
            Some("emacs-pgtk"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/home/alice/.bashrc",
            serde_json::json!({}),
        );
        assert!(
            eng.evaluate_event(&ev_emacs_pgtk, true, false).is_empty(),
            "verified emacs-pgtk must match emacs* in Rule 7 allow_if"
        );

        let ev_emac = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            7102,
            1,
            "emacs",
            "/usr/bin/emacs-pgtk",
            Some("emac"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/home/alice/.bashrc",
            serde_json::json!({}),
        );
        let hits = eng.evaluate_event(&ev_emac, true, false);
        assert_eq!(
            hits.len(),
            1,
            "package 'emac' must NOT match 'emacs*' in Rule 7 allow_if"
        );
        assert_eq!(hits[0].0.rule_id, "persistence_write_untrusted");
    }

    #[test]
    fn test_file_identity_private_mount_ns_vs_flatpak_and_descendants() {
        use crate::proc_tree::{ExeIdentity, ProcessTree};

        let mut eng = make_engine();
        eng.threshold_warn = 10;
        eng.threshold_suspend = 20;
        eng.threshold_kill = 30;

        let mut tree = ProcessTree::new_empty(512);
        let k_pid1 = ProcessKey {
            pid: 1,
            start_time_ns: 10,
        };
        let k_systemd_user = ProcessKey {
            pid: 1100,
            start_time_ns: 200,
        };
        let k_sandbox_kwin = ProcessKey {
            pid: 7200,
            start_time_ns: 500_000_000,
        };
        let k_flatpak_kwin = ProcessKey {
            pid: 7201,
            start_time_ns: 500_000_000,
        };
        tree.insert_synthetic_node(
            k_pid1,
            None,
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );
        tree.insert_synthetic_node(
            k_systemd_user,
            Some(k_pid1),
            "systemd",
            ExeIdentity {
                exe_path: "/usr/lib/systemd/systemd".to_string(),
                exe_deleted: false,
                other_mount_ns: true,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("systemd".to_string()),
                rpm_verified: true,
            },
        );
        // Systemd-sandboxed kwin_wayland: other_mount_ns=true (informational), same host inode!
        tree.insert_synthetic_node(
            k_sandbox_kwin,
            Some(k_systemd_user),
            "kwin_wayland",
            ExeIdentity {
                exe_path: "/usr/bin/kwin_wayland".to_string(),
                exe_deleted: false,
                other_mount_ns: true,
                host_inode_matches: true,
                sha256: None,
                rpm_package: Some("kwin".to_string()),
                rpm_verified: true,
            },
        );
        // Flatpak-like kwin_wayland: other_mount_ns=true AND different inode (host_inode_matches=false)
        tree.insert_synthetic_node(
            k_flatpak_kwin,
            Some(k_systemd_user),
            "kwin_wayland",
            ExeIdentity {
                exe_path: "/usr/bin/kwin_wayland".to_string(),
                exe_deleted: false,
                other_mount_ns: true,
                host_inode_matches: false,
                sha256: None,
                rpm_package: None,
                rpm_verified: false,
            },
        );

        let leaders = HashSet::new();

        // 1. Systemd-sandboxed host inode keeps allow_if (Rule 6) AND protection (Rule 8)
        let sandbox_mprotect = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            7200,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            Some("kwin"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": true,
                "len_bytes": 4096,
                "prot": 5
            }),
        );
        assert!(
            eng.evaluate_event_with_context(
                &sandbox_mprotect,
                true,
                false,
                Some(&tree),
                Some(&leaders),
            )
            .is_empty(),
            "systemd-sandboxed process with matching host inode must keep Rule 6 allow_if"
        );

        let sandbox_ptrace = synth_event_with_identity(
            "sys_enter_ptrace",
            "",
            7200,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            Some("kwin"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": true,
                "request": 16,
                "target_pid": 1234
            }),
        );
        let sandbox_hits = eng.evaluate_event_with_context(
            &sandbox_ptrace,
            true,
            false,
            Some(&tree),
            Some(&leaders),
        );
        assert_eq!(sandbox_hits.len(), 1);
        assert_eq!(
            sandbox_hits[0].0.action, "protected: would have acted (kill)",
            "systemd-sandboxed verified kwin_wayland with matching host inode must stay protected"
        );

        // 2. Flatpak-like process with different inode named like kwin_wayland:
        //    no allow_if exception, detection still fires when combined with chmod_exec, and NOT protected
        let flatpak_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            7201,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            None,
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/flatpak_stage",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "mode": 493
            }),
        );
        let _ = eng.evaluate_event_with_context(
            &flatpak_chmod,
            true,
            false,
            Some(&tree),
            Some(&leaders),
        );

        let flatpak_kwin_ev = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            7201,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            None,
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "len_bytes": 4096,
                "prot": 5
            }),
        );
        let hits = eng.evaluate_event_with_context(
            &flatpak_kwin_ev,
            true,
            false,
            Some(&tree),
            Some(&leaders),
        );
        assert_eq!(
            hits.len(),
            1,
            "detection rules must still fire for different-inode container processes"
        );
        assert_eq!(hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");
        assert_eq!(
            hits[0].0.action, "would_warn",
            "Rule 6 alone is score-capped to warn"
        );

        let flatpak_kwin_ptrace = synth_event_with_identity(
            "sys_enter_ptrace",
            "",
            7201,
            1100,
            "kwin_wayland",
            "/usr/bin/kwin_wayland",
            None,
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "request": 16,
                "target_pid": 1234
            }),
        );
        let ptrace_hits = eng.evaluate_event_with_context(
            &flatpak_kwin_ptrace,
            true,
            false,
            Some(&tree),
            Some(&leaders),
        );
        assert_eq!(ptrace_hits.len(), 1);
        assert_eq!(
            ptrace_hits[0].0.action, "would_kill",
            "Flatpak-like kwin_wayland with different inode must NOT be protected"
        );

        // 3. Descendant of a different-inode process loses allow_if (suspicious lineage)
        let desc_nvim_ev = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(7202),
            Some("nvim".to_string()),
            "persistence write under container parent".to_string(),
            serde_json::json!({
                "sensor": "security_file_open",
                "subkind": "persistence_write",
                "pid": 7202,
                "start_time_ns": 500_000_000u64,
                "ppid": 7201,
                "uid": 1000,
                "comm": "nvim",
                "exe_path": "/usr/bin/nvim",
                "exe_deleted": false,
                "other_mount_ns": false,
                "host_inode_matches": true,
                "rpm_package": "neovim",
                "rpm_verified": true,
                "path": "/home/alice/.bashrc",
                "lineage": [
                    {
                        "pid": 7201,
                        "start_time_ns": 100_000_000u64,
                        "comm": "bwrap-app",
                        "exe_path": "/usr/bin/bwrap",
                        "exe_deleted": false,
                        "other_mount_ns": true,
                        "host_inode_matches": false,
                        "exe_sha256": null,
                        "rpm_package": null,
                        "rpm_verified": false
                    }
                ]
            }),
        );
        let desc_hits = eng.evaluate_event(&desc_nvim_ev, true, false);
        assert_eq!(
            desc_hits.len(),
            1,
            "descendant of different-inode ancestor must lose allow_if on Rule 7"
        );
        assert_eq!(desc_hits[0].0.rule_id, "persistence_write_untrusted");

        // 4. Descendant of a different-inode browser ancestor loses Rule 2 ancestor allow_if
        let desc_ff_ev = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(7203),
            Some("helper".to_string()),
            "open cookies under flatpak firefox".to_string(),
            serde_json::json!({
                "sensor": "security_file_open",
                "subkind": "sensitive_read",
                "pid": 7203,
                "start_time_ns": 500_000_000u64,
                "ppid": 7201,
                "uid": 1000,
                "comm": "helper",
                "exe_path": "/usr/bin/helper",
                "exe_deleted": false,
                "other_mount_ns": false,
                "host_inode_matches": true,
                "rpm_package": "helper",
                "rpm_verified": true,
                "path": "/home/alice/.mozilla/firefox/abcd.default-release/cookies.sqlite",
                "lineage": [
                    {
                        "pid": 7201,
                        "start_time_ns": 100_000_000u64,
                        "comm": "firefox",
                        "exe_path": "/usr/lib64/firefox/firefox",
                        "exe_deleted": false,
                        "other_mount_ns": true,
                        "host_inode_matches": false,
                        "exe_sha256": null,
                        "rpm_package": "firefox",
                        "rpm_verified": true
                    }
                ]
            }),
        );
        let ff_desc_hits = eng.evaluate_event(&desc_ff_ev, true, false);
        assert_eq!(
            ff_desc_hits.len(),
            1,
            "descendant of different-inode browser ancestor must lose allow_if on Rule 2"
        );
        assert_eq!(ff_desc_hits[0].0.rule_id, "non_browser_reading_browser_profile");
    }

    #[test]
    fn test_reverse_shell_rejects_non_socket_dup2_and_matches_socket_dup2() {
        let mut eng = make_engine();

        // Tree A: connect -> non-socket dup2 (`exec 3>&1`) + missing-flag dup2 -> shell exec => NO match
        let a_conn = synth_event_with_identity(
            "security_socket_connect",
            "",
            8201,
            3100,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"dest_ip": "203.0.113.10", "dest_port": 4444}),
        );
        let a_dup_non_sock = synth_event_with_identity(
            "sys_enter_dup2",
            "",
            8201,
            3100,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"oldfd": 3, "newfd": 1, "fd_is_socket": false}),
        );
        let a_dup_omitted = synth_event_with_identity(
            "sys_enter_dup2",
            "",
            8201,
            3100,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"oldfd": 3, "newfd": 2}),
        );
        let a_shell = synth_event_with_identity(
            "sched_process_exec",
            "",
            8201,
            3100,
            "bash",
            "/usr/bin/bash",
            Some("bash"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/usr/bin/bash",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&a_conn, true, false).is_empty());
        assert!(eng.evaluate_event(&a_dup_non_sock, true, false).is_empty());
        assert!(eng.evaluate_event(&a_dup_omitted, true, false).is_empty());
        assert!(
            eng.evaluate_event(&a_shell, true, false).is_empty(),
            "plain non-socket stdio redirects must never trigger reverse_shell_sequence"
        );

        // Tree B: connect -> socket dup2 (`fd_is_socket: true`) -> shell exec => MATCH
        let b_conn = synth_event_with_identity(
            "security_socket_connect",
            "",
            8202,
            3101,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"dest_ip": "203.0.113.11", "dest_port": 4444}),
        );
        let b_dup_sock = synth_event_with_identity(
            "sys_enter_dup2",
            "",
            8202,
            3101,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"oldfd": 3, "newfd": 0, "fd_is_socket": true}),
        );
        let b_shell = synth_event_with_identity(
            "sched_process_exec",
            "",
            8202,
            3101,
            "bash",
            "/usr/bin/bash",
            Some("bash"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/usr/bin/bash",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&b_conn, true, false).is_empty());
        assert!(eng.evaluate_event(&b_dup_sock, true, false).is_empty());
        let b_hits = eng.evaluate_event(&b_shell, true, false);
        assert_eq!(
            b_hits.len(),
            1,
            "socket dup2 after connect followed by shell exec must match reverse_shell_sequence"
        );
        assert_eq!(b_hits[0].0.rule_id, "reverse_shell_sequence");
    }

    #[test]
    fn test_lone_mprotect_gives_no_alert_but_combined_with_connect_alerts() {
        let mut eng = make_engine();

        // Tree A: lone mprotect from an unverified/container binary produces NO standalone alert
        let a_mprotect = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            8301,
            3200,
            "app_jit",
            "/app/bin/jit_app",
            None,
            false,
            "/usr/bin/bwrap",
            None,
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "len_bytes": 65536,
                "prot": 5
            }),
        );
        assert!(
            eng.evaluate_event(&a_mprotect, true, false).is_empty(),
            "lone mprotect PROT_EXEC must not emit a standalone alert"
        );
        let stats_after_lone = eng.stats_snapshot();
        let r6_hits = stats_after_lone
            .rules
            .iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("rule 6 stat must exist")
            .hits_count;
        assert_eq!(
            r6_hits, 1,
            "rules-stats counter must still increment on score-only match"
        );

        // Tree A: net_connect and memfd_create must NOT promote Rule 6
        let a_connect = synth_event_with_identity(
            "security_socket_connect",
            "",
            8301,
            3200,
            "app_jit",
            "/app/bin/jit_app",
            None,
            false,
            "/usr/bin/bwrap",
            None,
            "",
            serde_json::json!({"dest_ip": "198.51.100.77", "dest_port": 443}),
        );
        assert!(
            eng.evaluate_event(&a_connect, true, false).is_empty(),
            "net_connect must NOT promote score_only_standalone Rule 6"
        );
        let a_memfd = synth_event_with_identity(
            "sys_enter_memfd_create",
            "",
            8301,
            3200,
            "app_jit",
            "/app/bin/jit_app",
            None,
            false,
            "/usr/bin/bwrap",
            None,
            "wayland-shm",
            serde_json::json!({"memfd_name": "wayland-shm"}),
        );
        assert!(
            eng.evaluate_event(&a_memfd, true, false).is_empty(),
            "memfd_create must NOT promote score_only_standalone Rule 6"
        );

        // Tree A: adding a kept corroborator (chmod_exec) in the same tree promotes and emits the alert
        let a_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            8301,
            3200,
            "app_jit",
            "/app/bin/jit_app",
            None,
            false,
            "/usr/bin/bwrap",
            None,
            "/tmp/jit_stage",
            serde_json::json!({"mode": 493}),
        );
        let a_hits = eng.evaluate_event(&a_chmod, true, false);
        assert_eq!(
            a_hits.len(),
            1,
            "mprotect followed by chmod_exec in the same tree must alert"
        );
        assert_eq!(a_hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");

        // Tree B: reverse order (sensitive_open first, then mprotect in the same tree) also alerts
        let b_sensitive = synth_event_with_identity(
            "security_file_open",
            "sensitive_read",
            8302,
            3201,
            "loader",
            "/opt/untrusted/loader",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/etc/shadow",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&b_sensitive, true, false).is_empty());

        let b_mprotect = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            8302,
            3201,
            "loader",
            "/opt/untrusted/loader",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"len_bytes": 8192, "prot": 5}),
        );
        let b_hits = eng.evaluate_event(&b_mprotect, true, false);
        assert_eq!(
            b_hits.len(),
            1,
            "sensitive_open followed by mprotect in the same tree must alert"
        );
        assert_eq!(b_hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");
    }

    #[test]
    fn test_promoted_by_recorded_for_both_promotion_orders() {
        let mut eng = make_engine();

        // Path A: mprotect arrives first (deferred), then chmod_exec promotes it
        let a_mprotect = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            9401,
            3400,
            "jit_app",
            "/opt/untrusted/jit_app",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"len_bytes": 4096, "prot": 5}),
        );
        assert!(eng.evaluate_event(&a_mprotect, true, false).is_empty());

        let a_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            9401,
            3400,
            "jit_app",
            "/opt/untrusted/jit_app",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/jit_dropper",
            serde_json::json!({"mode": 493}),
        );
        let a_hits = eng.evaluate_event(&a_chmod, true, false);
        assert_eq!(a_hits.len(), 1);
        let promoted_a = a_hits[0]
            .0
            .promoted_by
            .as_ref()
            .expect("retroactive promotion must record promoted_by");
        assert_eq!(promoted_a.event_kind, "chmod_exec");
        assert_eq!(promoted_a.pid, 9401);
        assert_eq!(
            a_hits[0].1.details["promoted_by"]["event_kind"].as_str(),
            Some("chmod_exec")
        );
        assert_eq!(
            a_hits[0].1.details["promoted_by"]["pid"].as_u64(),
            Some(9401)
        );
        assert!(a_hits[0].1.details["promoted_by"]["timestamp"]
            .as_str()
            .is_some());

        // Path B: sensitive_open arrives first, then mprotect is immediately promoted
        let b_sensitive = synth_event_with_identity(
            "security_file_open",
            "sensitive_read",
            9402,
            3401,
            "loader",
            "/opt/untrusted/loader",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/etc/shadow",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&b_sensitive, true, false).is_empty());

        let b_mprotect = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            9402,
            3401,
            "loader",
            "/opt/untrusted/loader",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"len_bytes": 4096, "prot": 5}),
        );
        let b_hits = eng.evaluate_event(&b_mprotect, true, false);
        assert_eq!(b_hits.len(), 1);
        let promoted_b = b_hits[0]
            .0
            .promoted_by
            .as_ref()
            .expect("immediate promotion must record promoted_by");
        assert_eq!(promoted_b.event_kind, "sensitive_open");
        assert_eq!(promoted_b.pid, 9402);
        assert_eq!(
            b_hits[0].1.details["promoted_by"]["event_kind"].as_str(),
            Some("sensitive_open")
        );
    }

    #[test]
    fn test_score_stacking_cap_per_rule_exe_and_distinct_rules_add_up() {
        let mut eng = make_engine();

        // Seed a corroborating chmod_exec in tree (pid 9501, ppid 3500)
        let chmod_ev = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            9501,
            3500,
            "app",
            "/opt/untrusted/repeat_jit",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/repeat_jit_stage",
            serde_json::json!({"mode": 493}),
        );
        assert!(eng.evaluate_event(&chmod_ev, true, false).is_empty());

        // Trigger Rule 6 (score 45) 5 times on the SAME exe in the SAME tree within the decay window
        for idx in 0..5usize {
            let mp = synth_event_with_identity(
                "sys_enter_mprotect",
                "",
                9501,
                3500,
                "app",
                "/opt/untrusted/repeat_jit",
                None,
                false,
                "/usr/bin/bash",
                Some("bash"),
                "",
                serde_json::json!({"len_bytes": 4096 + idx as u64, "prot": 5}),
            );
            let hits = eng.evaluate_event(&mp, true, false);
            assert_eq!(hits.len(), 1);
            if idx == 0 {
                assert_eq!(hits[0].0.score_added, 45);
                assert_eq!(hits[0].0.cumulative_score, 45.0);
                assert_eq!(hits[0].0.action, "would_warn");
            } else {
                assert_eq!(
                    hits[0].0.score_added, 0,
                    "repeat {} of same rule+exe in decay window must contribute 0 score",
                    idx
                );
                assert!(
                    hits[0].0.cumulative_score <= 45.0,
                    "repeated identical hits must never stack to suspend/kill (got {})",
                    hits[0].0.cumulative_score
                );
                assert_eq!(hits[0].0.action, "would_warn");
            }
        }

        // rules-stats counter must still count ALL 5 hits
        let stats = eng.stats_snapshot();
        let r6_hits = stats
            .rules
            .iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("rule 6 stat")
            .hits_count;
        assert_eq!(r6_hits, 5, "rules-stats must count every hit even when score is capped");

        // A distinct rule in the same tree (Rule 7, score 65) MUST still add up (45 + 65 = 110 -> would_kill)
        let persist = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            9501,
            3500,
            "app",
            "/opt/untrusted/repeat_jit",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/home/alice/.bashrc",
            serde_json::json!({}),
        );
        let persist_hits = eng.evaluate_event(&persist, true, false);
        assert_eq!(persist_hits.len(), 1);
        assert_eq!(persist_hits[0].0.rule_id, "persistence_write_untrusted");
        assert_eq!(persist_hits[0].0.score_added, 65);
        assert!(
            persist_hits[0].0.cumulative_score >= 100.0,
            "distinct rules in the same tree must add up (got {})",
            persist_hits[0].0.cumulative_score
        );
        assert_eq!(persist_hits[0].0.action, "would_kill");
    }

    #[test]
    fn test_rule_6_kde_rpm_allow_if_trust_and_exclusions() {
        let mut eng = make_engine();

        // 1. Verified RPM KDE/Plasma exes with matching host inode get 0 Rule 6 alerts even with chmod_exec
        for (idx, (exe, pkg)) in [
            ("/usr/bin/plasma-systemmonitor", "plasma-systemmonitor"),
            ("/usr/bin/kded6", "kf6-kded"),
            ("/usr/libexec/kscreenlocker_greet", "kscreenlocker"),
            ("/usr/libexec/org_kde_powerdevil", "powerdevil"),
            ("/usr/libexec/xdg-desktop-portal-kde", "xdg-desktop-portal-kde"),
        ]
        .iter()
        .enumerate()
        {
            let pid = 9600 + idx as u32;
            let ppid = 3600 + idx as u32;
            let chmod_ev = synth_event_with_identity(
                "sys_enter_chmod",
                "",
                pid,
                ppid,
                "kde",
                exe,
                Some(pkg),
                true,
                "/usr/lib/systemd/systemd",
                Some("systemd"),
                "/tmp/kde_probe",
                serde_json::json!({"mode": 493}),
            );
            let mp = synth_event_with_identity(
                "sys_enter_mprotect",
                "",
                pid,
                ppid,
                "kde",
                exe,
                Some(pkg),
                true,
                "/usr/lib/systemd/systemd",
                Some("systemd"),
                "",
                serde_json::json!({"len_bytes": 4096, "prot": 5}),
            );
            assert!(eng.evaluate_event(&chmod_ev, true, false).is_empty());
            assert!(
                eng.evaluate_event(&mp, true, false).is_empty(),
                "rpm-verified {} ({}) must be allowed by Rule 6 KDE allow_if",
                exe,
                pkg
            );
        }

        // 2. Unverified exe claiming plasma-workspace MUST STILL ALERT
        let unv_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            9650,
            3650,
            "plasma",
            "/usr/bin/plasma-systemmonitor",
            Some("plasma-systemmonitor"),
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/unv_probe",
            serde_json::json!({"mode": 493}),
        );
        let unv_mp = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            9650,
            3650,
            "plasma",
            "/usr/bin/plasma-systemmonitor",
            Some("plasma-systemmonitor"),
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"len_bytes": 4096, "prot": 5}),
        );
        assert!(eng.evaluate_event(&unv_chmod, true, false).is_empty());
        let unv_hits = eng.evaluate_event(&unv_mp, true, false);
        assert_eq!(unv_hits.len(), 1, "unverified plasma exe must still alert on Rule 6");

        // 3. Different-inode (container/Flatpak) exe claiming plasma-workspace MUST STILL ALERT
        let diff_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            9651,
            3651,
            "plasma",
            "/usr/bin/plasma-systemmonitor",
            Some("plasma-systemmonitor"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/diff_probe",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "mode": 493
            }),
        );
        let diff_mp = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            9651,
            3651,
            "plasma",
            "/usr/bin/plasma-systemmonitor",
            Some("plasma-systemmonitor"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "len_bytes": 4096,
                "prot": 5
            }),
        );
        assert!(eng.evaluate_event(&diff_chmod, true, false).is_empty());
        let diff_hits = eng.evaluate_event(&diff_mp, true, false);
        assert_eq!(
            diff_hits.len(),
            1,
            "different-inode exe claiming plasma package must still alert on Rule 6"
        );
    }

    #[test]
    fn test_flatpak_ptrace_same_instance_exempt_but_cross_app_and_other_rules_alert() {
        let mut eng = make_engine();

        // 1. Same Flatpak instance ptrace -> exempt on Rule 8
        let same_inst = synth_event_with_identity(
            "sys_enter_ptrace",
            "",
            9701,
            3700,
            "crashpad",
            "/app/bin/app_handler",
            None,
            false,
            "/usr/bin/bwrap",
            None,
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "request": 16,
                "target_pid": 9702,
                "ptrace_same_flatpak_instance": true
            }),
        );
        assert!(
            eng.evaluate_event(&same_inst, true, false).is_empty(),
            "same-instance Flatpak ptrace must be exempt on ptrace_non_child_by_non_debugger"
        );

        // 2. Cross-app or Flatpak-to-host ptrace -> MUST STILL ALERT
        let cross_app = synth_event_with_identity(
            "sys_enter_ptrace",
            "",
            9701,
            3700,
            "crashpad",
            "/app/bin/app_handler",
            None,
            false,
            "/usr/bin/bwrap",
            None,
            "",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false,
                "request": 16,
                "target_pid": 9999,
                "ptrace_same_flatpak_instance": false
            }),
        );
        let cross_hits = eng.evaluate_event(&cross_app, true, false);
        assert_eq!(cross_hits.len(), 1, "cross-app or Flatpak-to-host ptrace must alert");
        assert_eq!(cross_hits[0].0.rule_id, "ptrace_non_child_by_non_debugger");

        // 3. Same Flatpak exe still alerts on other rules (exception grants ZERO general trust)
        let persist = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            9701,
            3700,
            "crashpad",
            "/app/bin/app_handler",
            None,
            false,
            "/usr/bin/bwrap",
            None,
            "/home/alice/.bashrc",
            serde_json::json!({
                "other_mount_ns": true,
                "host_inode_matches": false
            }),
        );
        let persist_hits = eng.evaluate_event(&persist, true, false);
        assert_eq!(persist_hits.len(), 1);
        assert_eq!(persist_hits[0].0.rule_id, "persistence_write_untrusted");
    }

    #[test]
    fn test_reverse_shell_rejects_af_unix_socket_dup2_and_matches_inet_sockets() {
        let mut eng = make_engine();

        // Tree A: connect -> AF_UNIX socket dup2 -> shell exec => NO match
        let a_conn = synth_event_with_identity(
            "security_socket_connect",
            "",
            9801,
            3800,
            "systemd-helper",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"dest_ip": "203.0.113.20", "dest_port": 443}),
        );
        let a_unix_dup = synth_event_with_identity(
            "sys_enter_dup2",
            "",
            9801,
            3800,
            "systemd-helper",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({
                "oldfd": 4,
                "newfd": 1,
                "fd_is_socket": true,
                "fd_socket_family": "AF_UNIX",
                "fd_socket_family_num": libc::AF_UNIX
            }),
        );
        let a_shell = synth_event_with_identity(
            "sched_process_exec",
            "",
            9801,
            3800,
            "sh",
            "/usr/bin/sh",
            Some("bash"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/usr/bin/sh",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&a_conn, true, false).is_empty());
        assert!(eng.evaluate_event(&a_unix_dup, true, false).is_empty());
        assert!(
            eng.evaluate_event(&a_shell, true, false).is_empty(),
            "AF_UNIX socket dup2 must NEVER match reverse_shell_sequence"
        );

        // Tree B: connect -> AF_INET6 socket dup2 -> shell exec => MATCH
        let b_conn = synth_event_with_identity(
            "security_socket_connect",
            "",
            9802,
            3801,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({"dest_ip": "2001:db8::1", "dest_port": 4444}),
        );
        let b_inet6_dup = synth_event_with_identity(
            "sys_enter_dup2",
            "",
            9802,
            3801,
            "python3",
            "/usr/bin/python3.12",
            Some("python3"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "",
            serde_json::json!({
                "oldfd": 4,
                "newfd": 0,
                "fd_is_socket": true,
                "fd_socket_family": "AF_INET6",
                "fd_socket_family_num": libc::AF_INET6
            }),
        );
        let b_shell = synth_event_with_identity(
            "sched_process_exec",
            "",
            9802,
            3801,
            "bash",
            "/usr/bin/bash",
            Some("bash"),
            true,
            "/usr/bin/bash",
            Some("bash"),
            "/usr/bin/bash",
            serde_json::json!({}),
        );
        assert!(eng.evaluate_event(&b_conn, true, false).is_empty());
        assert!(eng.evaluate_event(&b_inet6_dup, true, false).is_empty());
        let b_hits = eng.evaluate_event(&b_shell, true, false);
        assert_eq!(b_hits.len(), 1);
        assert_eq!(b_hits[0].0.rule_id, "reverse_shell_sequence");
    }

    #[test]
    fn test_rule_6_corroborators_removed_and_kept_signals() {
        let mut eng = make_engine();

        // Helper: run an unverified mprotect followed by `signal` in an isolated tree and return
        // whether Rule 6 (`suspicious_rwx_or_mprotect_exec`) was promoted.
        let mut check_promotes_rule6 = |tree_seed: u32,
                                        sensor: &str,
                                        subkind: &str,
                                        path: &str,
                                        extra: serde_json::Value|
         -> bool {
            let pid = 9900 + tree_seed;
            let ppid = 3900 + tree_seed;
            let mp = synth_event_with_identity(
                "sys_enter_mprotect",
                "",
                pid,
                ppid,
                "untrusted",
                "/opt/untrusted/app",
                None,
                false,
                "/usr/bin/bash",
                Some("bash"),
                "",
                serde_json::json!({"len_bytes": 4096, "prot": 5}),
            );
            assert!(eng.evaluate_event(&mp, true, false).is_empty());

            let sig = synth_event_with_identity(
                sensor,
                subkind,
                pid,
                ppid,
                "untrusted",
                if sensor == "sched_process_exec" {
                    path
                } else {
                    "/opt/untrusted/app"
                },
                None,
                false,
                "/usr/bin/bash",
                Some("bash"),
                path,
                extra,
            );
            let hits = eng.evaluate_event(&sig, true, false);
            hits.iter()
                .any(|(h, _)| h.rule_id == "suspicious_rwx_or_mprotect_exec")
        };

        // REMOVED signals must NOT promote Rule 6:
        assert!(
            !check_promotes_rule6(
                1,
                "sys_enter_memfd_create",
                "",
                "wayland-shm",
                serde_json::json!({"memfd_name": "wayland-shm"}),
            ),
            "memfd_create must NOT promote Rule 6"
        );
        assert!(
            !check_promotes_rule6(
                2,
                "security_socket_connect",
                "",
                "",
                serde_json::json!({"dest_ip": "198.51.100.1", "dest_port": 443}),
            ),
            "net_connect must NOT promote Rule 6"
        );
        assert!(
            !check_promotes_rule6(
                3,
                "sys_enter_dup2",
                "",
                "",
                serde_json::json!({
                    "oldfd": 5,
                    "newfd": 1,
                    "fd_is_socket": true,
                    "fd_socket_family": "AF_UNIX",
                    "fd_socket_family_num": libc::AF_UNIX
                }),
            ),
            "AF_UNIX dup_stdio must NOT promote Rule 6"
        );
        assert!(
            !check_promotes_rule6(
                4,
                "sched_process_exec",
                "",
                "/usr/bin/true",
                serde_json::json!({}),
            ),
            "normal non-temp exec must NOT promote Rule 6"
        );

        // KEPT signals MUST promote Rule 6:
        assert!(
            check_promotes_rule6(
                10,
                "sched_process_exec",
                "",
                "/tmp/stage_bin",
                serde_json::json!({}),
            ),
            "exec from /tmp must promote Rule 6"
        );
        assert!(
            check_promotes_rule6(
                11,
                "sched_process_exec",
                "",
                "/memfd:payload",
                serde_json::json!({"bprm_dentry": "memfd:payload"}),
            ),
            "exec from /memfd: must promote Rule 6"
        );
        assert!(
            check_promotes_rule6(
                12,
                "security_file_open",
                "persistence_write",
                "/home/alice/.bashrc",
                serde_json::json!({}),
            ),
            "persistence_write must promote Rule 6"
        );
        assert!(
            check_promotes_rule6(
                13,
                "security_file_open",
                "sensitive_read",
                "/etc/shadow",
                serde_json::json!({}),
            ),
            "sensitive_open must promote Rule 6"
        );
        assert!(
            check_promotes_rule6(
                14,
                "sys_enter_ptrace",
                "",
                "",
                serde_json::json!({"request": 16, "target_pid": 1234}),
            ),
            "ptrace must promote Rule 6"
        );
        assert!(
            check_promotes_rule6(
                15,
                "sys_enter_chmod",
                "",
                "/tmp/chmod_target",
                serde_json::json!({"mode": 493}),
            ),
            "chmod_exec must promote Rule 6"
        );
        assert!(
            check_promotes_rule6(
                16,
                "sys_enter_dup2",
                "",
                "",
                serde_json::json!({
                    "oldfd": 4,
                    "newfd": 0,
                    "fd_is_socket": true,
                    "fd_socket_family": "AF_INET",
                    "fd_socket_family_num": libc::AF_INET
                }),
            ),
            "AF_INET dup_stdio must promote Rule 6"
        );
        assert!(
            check_promotes_rule6(
                17,
                "sys_enter_dup2",
                "",
                "",
                serde_json::json!({
                    "oldfd": 4,
                    "newfd": 0,
                    "fd_is_socket": true,
                    "fd_socket_family": "AF_INET6",
                    "fd_socket_family_num": libc::AF_INET6
                }),
            ),
            "AF_INET6 dup_stdio must promote Rule 6"
        );
    }

    #[test]
    fn test_rule_6_any_rpm_verified_exe_quiet_while_unverified_deleted_diff_inode_match() {
        let mut eng = make_engine();

        // 1. Verified exe from an arbitrary RPM package + matching host inode + clean lineage -> QUIET
        let arb_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            10101,
            4101,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/arb_stage",
            serde_json::json!({"mode": 493}),
        );
        let arb_mp = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            10101,
            4101,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"len_bytes": 4096, "prot": 5}),
        );
        assert!(eng.evaluate_event(&arb_chmod, true, false).is_empty());
        assert!(
            eng.evaluate_event(&arb_mp, true, false).is_empty(),
            "any rpm-verified host-inode clean-lineage exe must never trigger Rule 6"
        );

        // 2. Unverified exe -> MATCHES Rule 6
        let unv_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            10102,
            4102,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/unv_stage",
            serde_json::json!({"mode": 493}),
        );
        let unv_mp = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            10102,
            4102,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"len_bytes": 4096, "prot": 5}),
        );
        assert!(eng.evaluate_event(&unv_chmod, true, false).is_empty());
        let unv_hits = eng.evaluate_event(&unv_mp, true, false);
        assert_eq!(unv_hits.len(), 1);
        assert_eq!(unv_hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");

        // 3. Deleted exe (even with rpm_verified=true) -> MATCHES Rule 6
        let del_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            10103,
            4103,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/del_stage",
            serde_json::json!({"exe_deleted": true, "mode": 493}),
        );
        let del_mp = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            10103,
            4103,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"exe_deleted": true, "len_bytes": 4096, "prot": 5}),
        );
        assert!(eng.evaluate_event(&del_chmod, true, false).is_empty());
        let del_hits = eng.evaluate_event(&del_mp, true, false);
        assert_eq!(del_hits.len(), 1);
        assert_eq!(del_hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");

        // 4. Different-inode exe (Flatpak/container) -> MATCHES Rule 6
        let diff_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            10104,
            4104,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/tmp/diff_stage",
            serde_json::json!({"host_inode_matches": false, "other_mount_ns": true, "mode": 493}),
        );
        let diff_mp = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            10104,
            4104,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "",
            serde_json::json!({"host_inode_matches": false, "other_mount_ns": true, "len_bytes": 4096, "prot": 5}),
        );
        assert!(eng.evaluate_event(&diff_chmod, true, false).is_empty());
        let diff_hits = eng.evaluate_event(&diff_mp, true, false);
        assert_eq!(diff_hits.len(), 1);
        assert_eq!(diff_hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");

        // 5. Verified exe under suspicious (/tmp) lineage -> MATCHES Rule 6
        let susp_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            10105,
            4105,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/tmp/dropper_parent",
            None,
            "/tmp/susp_stage",
            serde_json::json!({"mode": 493}),
        );
        let susp_mp = synth_event_with_identity(
            "sys_enter_mprotect",
            "",
            10105,
            4105,
            "arbitrary",
            "/usr/bin/arbitrary-fedora-tool",
            Some("arbitrary-fedora-pkg-42"),
            true,
            "/tmp/dropper_parent",
            None,
            "",
            serde_json::json!({"len_bytes": 4096, "prot": 5}),
        );
        assert!(eng.evaluate_event(&susp_chmod, true, false).is_empty());
        let susp_hits = eng.evaluate_event(&susp_mp, true, false);
        assert_eq!(susp_hits.len(), 1);
        assert_eq!(susp_hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");
    }

    #[test]
    fn test_score_only_rule_tree_wide_cap_across_distinct_exes_and_windows_cannot_exceed_warn() {
        let mut eng = make_engine();
        let base_ts = Utc::now();

        // Seed a corroborating chmod_exec in one tree (ppid = 4200 -> tree_id = 4200)
        let mut seed_chmod = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            10200,
            4200,
            "launcher",
            "/opt/untrusted/launcher",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/tmp/tree_stage",
            serde_json::json!({"mode": 493}),
        );
        seed_chmod.timestamp = base_ts;
        assert!(eng.evaluate_event(&seed_chmod, true, false).is_empty());

        // 1. Ten DISTINCT exes in the SAME tree matching Rule 6 within one decay window:
        //    only the first adds score (+45); all 10 stay at `would_warn` (never suspend/kill).
        for idx in 0..10u32 {
            let exe = format!("/opt/untrusted/worker_{}", idx);
            let mut mp = synth_event_with_identity(
                "sys_enter_mprotect",
                "",
                10201 + idx,
                4200,
                "worker",
                &exe,
                None,
                false,
                "/usr/bin/bash",
                Some("bash"),
                "",
                serde_json::json!({"len_bytes": 4096, "prot": 5}),
            );
            mp.timestamp = base_ts + chrono::Duration::seconds(1 + idx as i64);
            let hits = eng.evaluate_event(&mp, true, false);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");
            if idx == 0 {
                assert_eq!(hits[0].0.score_added, 45);
                assert_eq!(hits[0].0.cumulative_score, 45.0);
            } else {
                assert_eq!(
                    hits[0].0.score_added, 0,
                    "distinct exe {} in same tree within decay window must add 0 score",
                    idx
                );
                assert!(hits[0].0.cumulative_score <= 45.0);
            }
            assert_eq!(
                hits[0].0.action, "would_warn",
                "many distinct exes matching Rule 6 in one tree must never exceed warn"
            );
        }

        // 2. Across 6 consecutive decay windows (every 65s), Rule 6 alone STILL never exceeds warn
        for win in 1..=6i64 {
            let t = base_ts + chrono::Duration::seconds(win * 65);
            let mut chmod_refresh = synth_event_with_identity(
                "sys_enter_chmod",
                "",
                10200,
                4200,
                "launcher",
                "/opt/untrusted/launcher",
                None,
                false,
                "/usr/bin/bash",
                Some("bash"),
                "/tmp/tree_stage_next",
                serde_json::json!({"mode": 493}),
            );
            chmod_refresh.timestamp = t;
            assert!(eng.evaluate_event(&chmod_refresh, true, false).is_empty());

            let exe = format!("/opt/untrusted/window_worker_{}", win);
            let mut mp = synth_event_with_identity(
                "sys_enter_mprotect",
                "",
                10300 + win as u32,
                4200,
                "worker",
                &exe,
                None,
                false,
                "/usr/bin/bash",
                Some("bash"),
                "",
                serde_json::json!({"len_bytes": 8192, "prot": 5}),
            );
            mp.timestamp = t + chrono::Duration::seconds(1);
            let hits = eng.evaluate_event(&mp, true, false);
            assert_eq!(hits.len(), 1);
            assert!(
                hits[0].0.cumulative_score < eng.threshold_suspend as f64,
                "Rule 6 alone across multiple decay windows must stay strictly below suspend ({}), got {}",
                eng.threshold_suspend,
                hits[0].0.cumulative_score
            );
            assert_eq!(hits[0].0.action, "would_warn");
        }

        // 3. rules-stats still counted ALL 16 hits (10 in window 0 + 6 across windows 1..=6)
        let stats = eng.stats_snapshot();
        let r6_hits = stats
            .rules
            .iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("Rule 6 stat must exist")
            .hits_count;
        assert_eq!(r6_hits, 16, "rules-stats must count every Rule 6 hit");

        // 4. A distinct rule (Rule 7 persistence_write_untrusted, +65) STILL adds up to kill/suspend
        let mut persist = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            10399,
            4200,
            "worker",
            "/opt/untrusted/worker_persist",
            None,
            false,
            "/usr/bin/bash",
            Some("bash"),
            "/home/alice/.bashrc",
            serde_json::json!({}),
        );
        persist.timestamp = base_ts + chrono::Duration::seconds(6 * 65 + 2);
        let persist_hits = eng.evaluate_event(&persist, true, false);
        assert_eq!(persist_hits.len(), 1);
        assert_eq!(persist_hits[0].0.rule_id, "persistence_write_untrusted");
        assert_eq!(persist_hits[0].0.score_added, 65);
        assert!(
            persist_hits[0].0.cumulative_score >= eng.threshold_suspend as f64,
            "distinct rules must still add up past suspend/kill"
        );
        assert!(
            matches!(
                persist_hits[0].0.action.as_str(),
                "would_suspend" | "would_kill"
            ),
            "distinct rules combining with Rule 6 must still reach suspend/kill, got {}",
            persist_hits[0].0.action
        );
    }

    #[test]
    fn test_multi_process_suspend_and_kill_ordering_and_protected_skip_with_mock_signaler() {
        use crate::proc_tree::{ExeIdentity, ProcessTree};
        use std::sync::{Arc, Mutex};

        struct RecordingSignaler {
            calls: Arc<Mutex<Vec<(u32, u64, bool, i32)>>>,
        }
        impl ProcessSignaler for RecordingSignaler {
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

        let mut eng = make_engine();
        eng.threshold_warn = 10;
        eng.threshold_suspend = 60;
        eng.threshold_kill = 120;

        let mut tree = ProcessTree::new_empty(512);
        let k_root = ProcessKey {
            pid: 5000,
            start_time_ns: 100_000,
        };
        let k_child = ProcessKey {
            pid: 5001,
            start_time_ns: 200_000,
        };
        let k_grandchild = ProcessKey {
            pid: 5002,
            start_time_ns: 300_000,
        };
        let k_protected = ProcessKey {
            pid: 5003,
            start_time_ns: 400_000,
        };
        let unverified = |p: &str| ExeIdentity {
            exe_path: p.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        };
        tree.insert_synthetic_node(k_root, None, "dropper", unverified("/tmp/dropper"));
        tree.insert_synthetic_node(k_child, Some(k_root), "child", unverified("/tmp/child"));
        tree.insert_synthetic_node(
            k_grandchild,
            Some(k_child),
            "grandchild",
            unverified("/tmp/grandchild"),
        );
        // Protected Aegis binary nested in the same tree must NEVER be signaled.
        tree.insert_synthetic_node(
            k_protected,
            Some(k_root),
            "aegisctl",
            unverified("/usr/local/bin/aegisctl"),
        );

        let calls = Arc::new(Mutex::new(Vec::new()));
        let signaler = RecordingSignaler {
            calls: Arc::clone(&calls),
        };
        let leaders = HashSet::new();

        // 1. Dry-run suspend -> ZERO signals sent.
        let ev_dry = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            5000,
            1,
            "dropper",
            "/tmp/dropper",
            None,
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/home/alice/.bashrc",
            serde_json::json!({}),
        );
        let dry_hits = eng.evaluate_event_with_signaler(
            &ev_dry,
            true,
            true,
            Some(&tree),
            Some(&leaders),
            &signaler,
        );
        assert_eq!(dry_hits.len(), 1);
        assert_eq!(dry_hits[0].0.action, "would_suspend");
        assert!(
            calls.lock().unwrap().is_empty(),
            "dry-run must send zero signals"
        );

        // 2. Enforce suspend -> parent-first SIGSTOP [5000, 5001, 5002]; protected 5003 skipped.
        let mut eng_enf = make_engine();
        eng_enf.threshold_warn = 10;
        eng_enf.threshold_suspend = 60;
        eng_enf.threshold_kill = 120;

        let mut ev_susp = synth_event_with_identity(
            "security_file_open",
            "persistence_write",
            5000,
            1,
            "dropper",
            "/tmp/dropper",
            None,
            false,
            "/usr/lib/systemd/systemd",
            Some("systemd"),
            "/home/alice/.bashrc",
            serde_json::json!({}),
        );
        ev_susp.details["start_time_ns"] = serde_json::json!(100_000u64);
        let susp_hits = eng_enf.evaluate_event_with_signaler(
            &ev_susp,
            false,
            true,
            Some(&tree),
            Some(&leaders),
            &signaler,
        );
        assert_eq!(susp_hits.len(), 1);
        assert_eq!(susp_hits[0].0.action, "suspend");
        assert_eq!(
            susp_hits[0].1.details.get("persistent_notification"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            susp_hits[0].1.details.get("requires_operator_action"),
            Some(&serde_json::json!(true))
        );
        {
            let log = calls.lock().unwrap();
            let seq: Vec<(u32, i32)> = log.iter().map(|(p, _, _, s)| (*p, *s)).collect();
            assert_eq!(
                seq,
                vec![
                    (5000, libc::SIGSTOP),
                    (5001, libc::SIGSTOP),
                    (5002, libc::SIGSTOP),
                ],
                "suspend must signal parent-first and skip protected PID 5003"
            );
        }
        calls.lock().unwrap().clear();

        // 3. Second distinct rule (Rule 5 fileless_memfd_exec: memfd_create -> exec /memfd:*, +90)
        //    pushes tree over kill threshold (65 + 90 = 155 >= 120):
        //    top-down SIGSTOP freeze [5000, 5001, 5002], then bottom-up SIGKILL [5002, 5001, 5000].
        let mut ev_memfd = synth_event_with_identity(
            "sys_enter_memfd_create",
            "",
            5002,
            5001,
            "grandchild",
            "/tmp/grandchild",
            None,
            false,
            "/tmp/dropper",
            None,
            "stage2",
            serde_json::json!({"memfd_name": "stage2"}),
        );
        ev_memfd.details["start_time_ns"] = serde_json::json!(300_000u64);
        ev_memfd.details["lineage"] = serde_json::json!([
            { "pid": 5001, "start_time_ns": 200_000, "comm": "child", "exe_path": "/tmp/child", "rpm_verified": false },
            { "pid": 5000, "start_time_ns": 100_000, "comm": "dropper", "exe_path": "/tmp/dropper", "rpm_verified": false },
            { "pid": 1, "start_time_ns": 10, "comm": "systemd", "exe_path": "/usr/lib/systemd/systemd", "rpm_verified": true }
        ]);
        assert!(eng_enf
            .evaluate_event_with_signaler(
                &ev_memfd,
                false,
                true,
                Some(&tree),
                Some(&leaders),
                &signaler,
            )
            .is_empty());

        let mut ev_kill = synth_event_with_identity(
            "sched_process_exec",
            "",
            5002,
            5001,
            "grandchild",
            "/memfd:stage2",
            None,
            false,
            "/tmp/dropper",
            None,
            "/memfd:stage2",
            serde_json::json!({}),
        );
        ev_kill.details["start_time_ns"] = serde_json::json!(300_000u64);
        ev_kill.details["lineage"] = serde_json::json!([
            { "pid": 5001, "start_time_ns": 200_000, "comm": "child", "exe_path": "/tmp/child", "rpm_verified": false },
            { "pid": 5000, "start_time_ns": 100_000, "comm": "dropper", "exe_path": "/tmp/dropper", "rpm_verified": false },
            { "pid": 1, "start_time_ns": 10, "comm": "systemd", "exe_path": "/usr/lib/systemd/systemd", "rpm_verified": true }
        ]);
        let kill_hits = eng_enf.evaluate_event_with_signaler(
            &ev_kill,
            false,
            true,
            Some(&tree),
            Some(&leaders),
            &signaler,
        );
        assert_eq!(kill_hits.len(), 1);
        assert_eq!(kill_hits[0].0.action, "kill");
        let log = calls.lock().unwrap();
        let seq: Vec<(u32, i32)> = log.iter().map(|(p, _, _, s)| (*p, *s)).collect();
        assert_eq!(
            seq,
            vec![
                (5000, libc::SIGSTOP),
                (5001, libc::SIGSTOP),
                (5002, libc::SIGSTOP),
                (5002, libc::SIGKILL),
                (5001, libc::SIGKILL),
                (5000, libc::SIGKILL),
            ],
            "kill must freeze top-down, SIGKILL bottom-up, and skip protected PID 5003"
        );
    }

    #[test]
    fn test_rule_6_verified_flatpak_exempts_ro_app_binaries_but_not_unverified_temp_deleted_interpreters_or_other_rules() {
        let mut eng = make_engine();

        let make_mprotect_and_corroborator = |pid: u32,
                                              exe: &str,
                                              deleted: bool,
                                              flatpak_app_id: Option<&str>| {
            let mut mprot = synth_event_with_identity(
                "sys_enter_mprotect",
                "",
                pid,
                1,
                "keepassxc",
                exe,
                None,
                false,
                "/usr/bin/bwrap",
                Some("bubblewrap"),
                "",
                serde_json::json!({
                    "len_bytes": 4096,
                    "prot": 7,
                    "other_mount_ns": true,
                    "host_inode_matches": false,
                    "exe_deleted": deleted,
                }),
            );
            if let Some(aid) = flatpak_app_id {
                mprot.details["flatpak_app_id"] = serde_json::json!(aid);
            }
            let mut corr = synth_event_with_identity(
                "sys_enter_chmod",
                "",
                pid,
                1,
                "keepassxc",
                exe,
                None,
                false,
                "/usr/bin/bwrap",
                Some("bubblewrap"),
                "/tmp/helper_script",
                serde_json::json!({
                    "mode": 0o755,
                    "other_mount_ns": true,
                    "host_inode_matches": false,
                    "exe_deleted": deleted,
                }),
            );
            if let Some(aid) = flatpak_app_id {
                corr.details["flatpak_app_id"] = serde_json::json!(aid);
            }
            (mprot, corr)
        };

        // 1. Kernel-verified Flatpak `/app/bin/keepassxc` doing mprotect(PROT_EXEC) + corroborator -> 0 Rule 6 alerts & 0 hits!
        let (m1, c1) = make_mprotect_and_corroborator(
            6101,
            "/app/bin/keepassxc",
            false,
            Some("org.keepassxc.KeePassXC"),
        );
        assert!(eng.evaluate_event(&m1, true, false).is_empty());
        assert!(
            eng.evaluate_event(&c1, true, false).is_empty(),
            "verified Flatpak /app/bin/keepassxc must produce 0 Rule 6 alerts"
        );
        let r6_after_flatpak = eng
            .stats_snapshot()
            .rules
            .into_iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("rule 6 stat must exist");
        assert_eq!(r6_after_flatpak.hits_count, 0);

        // 1b. Verified Flatpak `/app/bin/keepassxc` doing `mmap_exec` + `chmod_exec` (on `/tmp/...`)
        //     in BOTH orders -> 0 Rule 6 alerts & 0 hits!
        let mut mmap_ev = synth_event_with_identity(
            "sys_enter_mmap",
            "",
            6111,
            1,
            "keepassxc",
            "/app/bin/keepassxc",
            None,
            false,
            "/usr/bin/bwrap",
            Some("bubblewrap"),
            "",
            serde_json::json!({
                "len_bytes": 4096,
                "prot": 7,
                "mmap_flags": 0x22,
                "other_mount_ns": true,
                "host_inode_matches": false,
                "exe_deleted": false,
                "flatpak_app_id": "org.keepassxc.KeePassXC",
            }),
        );
        mmap_ev.details["start_time_ns"] = serde_json::json!(6111_000u64);
        let mut chmod_ev = synth_event_with_identity(
            "sys_enter_chmod",
            "",
            6111,
            1,
            "keepassxc",
            "/app/bin/keepassxc",
            None,
            false,
            "/usr/bin/bwrap",
            Some("bubblewrap"),
            "/tmp/keepassxc_tmp_socket",
            serde_json::json!({
                "mode": 0o700,
                "other_mount_ns": true,
                "host_inode_matches": false,
                "exe_deleted": false,
                "flatpak_app_id": "org.keepassxc.KeePassXC",
            }),
        );
        chmod_ev.details["start_time_ns"] = serde_json::json!(6111_000u64);
        assert!(eng.evaluate_event(&mmap_ev, true, false).is_empty());
        assert!(
            eng.evaluate_event(&chmod_ev, true, false).is_empty(),
            "mmap_exec + chmod_exec on verified Flatpak /app/bin/keepassxc must produce 0 Rule 6 alerts"
        );
        // Reverse order (chmod_exec first, then mmap_exec) must also produce 0 Rule 6 alerts!
        let mut mmap_ev2 = mmap_ev.clone();
        mmap_ev2.id = uuid::Uuid::new_v4().to_string();
        assert!(
            eng.evaluate_event(&mmap_ev2, true, false).is_empty(),
            "chmod_exec followed by mmap_exec on verified Flatpak /app/bin/keepassxc must produce 0 Rule 6 alerts"
        );
        let r6_after_mmap = eng
            .stats_snapshot()
            .rules
            .into_iter()
            .find(|r| r.rule_id == "suspicious_rwx_or_mprotect_exec")
            .expect("rule 6 stat must exist");
        assert_eq!(r6_after_mmap.hits_count, 0);

        // 2. Non-Flatpak / unverified process at the SAME `/app/bin/keepassxc` path -> STILL alerts on Rule 6!
        let (m2, c2) = make_mprotect_and_corroborator(6102, "/app/bin/keepassxc", false, None);
        assert!(eng.evaluate_event(&m2, true, false).is_empty());
        let h2 = eng.evaluate_event(&c2, true, false);
        assert_eq!(h2.len(), 1);
        assert_eq!(h2[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");

        // 3. Verified Flatpak running a binary in `/tmp/...`, `/home/...`, deleted, or shell/interpreter
        //    (`/usr/bin/python3`, `/usr/bin/bash`) -> MUST STILL alert on Rule 6!
        let must_alert_cases = [
            (6103u32, "/tmp/payload", false),
            (6104u32, "/home/alice/.var/app/org.keepassxc.KeePassXC/data/evil", false),
            (6105u32, "/app/bin/keepassxc", true),
            (6106u32, "/usr/bin/python3", false),
            (6107u32, "/usr/bin/python3.14", false),
            (6108u32, "/usr/bin/bash", false),
            (6109u32, "/app/bin/sh", false),
        ];
        for (pid, exe, deleted) in must_alert_cases {
            let (m, c) = make_mprotect_and_corroborator(
                pid,
                exe,
                deleted,
                Some("org.keepassxc.KeePassXC"),
            );
            assert!(eng.evaluate_event(&m, true, false).is_empty());
            let hits = eng.evaluate_event(&c, true, false);
            assert_eq!(
                hits.len(),
                1,
                "expected Rule 6 alert for Flatpak exe='{}' deleted={}",
                exe,
                deleted
            );
            assert_eq!(hits[0].0.rule_id, "suspicious_rwx_or_mprotect_exec");
        }

        // 4. Verified Flatpak triggering Rule 5 (fileless_memfd_exec) MUST STILL alert normally!
        let mut memfd_create = synth_event_with_identity(
            "sys_enter_memfd_create",
            "",
            6110,
            1,
            "keepassxc",
            "/app/bin/keepassxc",
            None,
            false,
            "/usr/bin/bwrap",
            Some("bubblewrap"),
            "stage2",
            serde_json::json!({
                "memfd_name": "stage2",
                "other_mount_ns": true,
                "host_inode_matches": false,
                "flatpak_app_id": "org.keepassxc.KeePassXC",
            }),
        );
        memfd_create.details["start_time_ns"] = serde_json::json!(6110_000u64);
        assert!(eng.evaluate_event(&memfd_create, true, false).is_empty());

        let mut memfd_exec = synth_event_with_identity(
            "sched_process_exec",
            "",
            6110,
            1,
            "keepassxc",
            "/memfd:stage2",
            None,
            false,
            "/usr/bin/bwrap",
            Some("bubblewrap"),
            "/memfd:stage2",
            serde_json::json!({
                "bprm_dentry": "memfd:stage2",
                "other_mount_ns": true,
                "host_inode_matches": false,
                "flatpak_app_id": "org.keepassxc.KeePassXC",
            }),
        );
        memfd_exec.details["start_time_ns"] = serde_json::json!(6110_000u64);
        let r5_hits = eng.evaluate_event(&memfd_exec, true, false);
        assert!(
            r5_hits.iter().any(|(h, _)| h.rule_id == "fileless_memfd_exec"),
            "Rule 5 fileless_memfd_exec must still fire inside a verified Flatpak"
        );
    }
}

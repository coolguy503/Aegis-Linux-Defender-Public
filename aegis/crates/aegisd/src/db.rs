//! SQLite persistence layer (alerts, findings, quarantine, allowlist, feed_status)
//! and size-rotated JSONL event stream writer.

use aegis_common::event::{AegisEvent, EventSource, Severity};
use aegis_common::ipc::{
    AllowEntryDto, AllowKind, AuditRunDto, DbStatusDto, DbVacuumReportDto, FeedStatusDto,
    FindingEntryDto, QuarantineEntryDto,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

const EICAR_SHA256_68: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const EICAR_SHA256_69: &str = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267";

/// Maximum number of rows pruned per short SQLite transaction.
pub const RETENTION_PRUNE_BATCH_SIZE: usize = 5_000;

/// Maximum serialized byte size of a single `alert_explanations.explanation_json` snapshot (64 KiB).
pub const MAX_ALERT_EXPLANATION_BYTES: usize = 64 * 1024;

/// Marker appended when truncating oversized fields in an alert explanation snapshot.
pub const SNAPSHOT_TRUNCATION_MARKER: &str = "...[truncated]";

/// One-time migration identifier for removing historical raw `ebpf_sensor` rows from `events`.
pub const MIGRATION_CLEANUP_EBPF_SENSOR_EVENTS: &str = "cleanup_ebpf_sensor_events_v1";

/// Stage 9a verification marker embedded in `aegisd` and emitted on DB maintenance audit events.
pub const STAGE9A_TUNING_MARKER: &str = "aegisd_stage9a_tuning_v1";

/// Default bounded page reclamation cap per daily maintenance tick (~2 MiB at 4 KiB/page).
pub const DB_INCREMENTAL_VACUUM_PAGES: u32 = 500;

/// Summary metrics returned by bounded periodic SQLite maintenance (`incremental_vacuum` +
/// non-blocking `wal_checkpoint(PASSIVE)` + `PRAGMA optimize`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DbMaintenanceStats {
    pub auto_vacuum_mode: i64,
    pub freelist_before: u64,
    pub freelist_after: u64,
    pub incremental_vacuum_ran: bool,
    pub wal_busy: i64,
    pub wal_log_frames: i64,
    pub wal_checkpointed_frames: i64,
    pub optimized: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupMigrationStats {
    pub already_applied: bool,
    pub deleted_rows: usize,
    pub batches_executed: usize,
    pub wal_checkpointed: bool,
}

/// Retention limits for SQLite `events` (alerts) and `alert_explanations`.
/// Never prunes `findings`, `quarantine`, `allowlist`, `feed_status`, `threat_hashes`,
/// or any alert/explanation referenced by an open finding.
#[derive(Debug, Clone, Copy)]
pub struct RetentionPolicy {
    pub alerts_retention_days: u64,
    pub alerts_max_rows: usize,
    pub explanations_retention_days: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            alerts_retention_days: 30,
            alerts_max_rows: 20_000,
            explanations_retention_days: 90,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub alerts_deleted_by_age: usize,
    pub alerts_deleted_by_cap: usize,
    pub explanations_deleted_by_age: usize,
    pub batches_executed: usize,
    pub wal_checkpointed: bool,
}

#[derive(Debug, Clone)]
struct OpenFindingRef {
    id: String,
    title: String,
    description: String,
    remediation: String,
}

fn sql_context_err(stmt: &str, err: rusqlite::Error) -> anyhow::Error {
    anyhow::anyhow!("SQLite error: {} | failed statement: {}", err, stmt)
}

fn is_event_referenced_by_findings(
    event_id: &str,
    details_json: &str,
    findings: &[OpenFindingRef],
) -> bool {
    findings.iter().any(|f| {
        (!f.id.is_empty() && (f.id == event_id || details_json.contains(&f.id)))
            || (!event_id.is_empty()
                && (f.title.contains(event_id)
                    || f.description.contains(event_id)
                    || f.remediation.contains(event_id)))
    })
}

fn is_explanation_referenced_by_findings(alert_id: &str, findings: &[OpenFindingRef]) -> bool {
    findings.iter().any(|f| {
        (!f.id.is_empty() && f.id == alert_id)
            || (!alert_id.is_empty()
                && (f.title.contains(alert_id)
                    || f.description.contains(alert_id)
                    || f.remediation.contains(alert_id)))
    })
}

/// Default buffer capacity for the persistent buffered JSONL writer (64 KiB).
const JSONL_BUF_CAPACITY: usize = 64 * 1024;

/// Persistent buffered JSONL event writer with size-based rotation, decoupled from the SQLite
/// `Database` mutex so raw telemetry never contends with SQLite alert/scanner/retention queries.
pub struct JsonlWriter {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    bytes_written: u64,
    writer: Option<BufWriter<File>>,
}

impl JsonlWriter {
    pub fn open(path: &Path, max_size_mb: u64, max_files: usize) -> Result<Self> {
        let max_bytes = max_size_mb.max(1).saturating_mul(1024 * 1024);
        Self::open_with_max_bytes(path, max_bytes, max_files)
    }

    pub fn open_with_max_bytes(path: &Path, max_bytes: u64, max_files: usize) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create event log directory {}", parent.display())
            })?;
        }
        let (writer, existing_len) = open_jsonl_file_for_append(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes: max_bytes.max(1),
            max_files: max_files.max(1),
            bytes_written: existing_len,
            writer: Some(writer),
        })
    }

    /// Current tracked byte size of the active JSONL file (initialized from file metadata on open).
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Appends one serialized JSONL event to the persistent buffer, rotating when `bytes_written`
    /// reaches `max_bytes`. Flushes immediately if `flush_now` is true (e.g. alerts or non-batch writes).
    pub fn append_event(&mut self, event: &AegisEvent, flush_now: bool) -> Result<()> {
        if self.bytes_written >= self.max_bytes {
            self.rotate()?;
        }
        if self.writer.is_none() {
            let (writer, existing_len) = open_jsonl_file_for_append(&self.path)?;
            self.bytes_written = existing_len;
            self.writer = Some(writer);
        }

        let mut line = serde_json::to_string(event)?;
        line.push('\n');
        let line_bytes = line.as_bytes();

        if let Some(ref mut w) = self.writer {
            w.write_all(line_bytes)?;
            self.bytes_written = self.bytes_written.saturating_add(line_bytes.len() as u64);
            if flush_now {
                w.flush()?;
            }
        }
        Ok(())
    }

    /// Flushes any buffered JSONL bytes to the underlying file descriptor.
    pub fn flush(&mut self) -> Result<()> {
        if let Some(ref mut w) = self.writer {
            w.flush()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        if let Some(mut w) = self.writer.take() {
            let _ = w.flush();
        }

        let base = self.path.to_string_lossy();
        for idx in (1..self.max_files).rev() {
            let src = PathBuf::from(format!("{}.{}", base, idx));
            let dst = PathBuf::from(format!("{}.{}", base, idx + 1));
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }

        let first_rot = PathBuf::from(format!("{}.1", base));
        if self.path.exists() {
            let _ = fs::rename(&self.path, &first_rot);
        }

        let new_file = File::create(&self.path).with_context(|| {
            format!(
                "failed to create rotated JSONL log at {}",
                self.path.display()
            )
        })?;
        let _ = new_file.set_permissions(fs::Permissions::from_mode(0o640));
        self.bytes_written = 0;
        self.writer = Some(BufWriter::with_capacity(JSONL_BUF_CAPACITY, new_file));
        Ok(())
    }
}

impl Drop for JsonlWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

fn open_jsonl_file_for_append(path: &Path) -> Result<(BufWriter<File>, u64)> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open JSONL log at {}", path.display()))?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o640));
    let existing_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((BufWriter::with_capacity(JSONL_BUF_CAPACITY, file), existing_len))
}

pub struct Database {
    conn: Connection,
    db_path: PathBuf,
    event_log_path: PathBuf,
    event_log_max_bytes: u64,
    event_log_max_files: usize,
}

impl Database {
    pub fn open_and_init(
        db_path: &Path,
        event_log_path: &Path,
        event_log_max_size_mb: u64,
        event_log_max_files: usize,
    ) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create database directory {}", parent.display())
            })?;
        }
        if let Some(parent) = event_log_path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create event log directory {}", parent.display())
            })?;
        }

        let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open SQLite database at {}", db_path.display()))?;

        if db_path.exists() {
            let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o640));
        }

        // Enable incremental auto-vacuum on brand-new databases before creating any tables
        // so deleted pages can be reclaimed incrementally without full-table VACUUM stalls.
        let initial_pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap_or(1);
        if initial_pages == 0 {
            let _ = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;");
        }

        conn.execute_batch(
            "PRAGMA temp_store = MEMORY;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                pid INTEGER,
                process_name TEXT,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);

        CREATE TABLE IF NOT EXISTS quarantine (
            id TEXT PRIMARY KEY,
            original_path TEXT NOT NULL,
            quarantine_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            reason TEXT NOT NULL,
            quarantined_at TEXT NOT NULL,
            restored INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS allowlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            value TEXT NOT NULL UNIQUE,
            comment TEXT NOT NULL,
            added_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alert_explanations (
                 alert_id TEXT PRIMARY KEY,
                 rule_id TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 target_pid INTEGER NOT NULL,
                 target_exe TEXT NOT NULL,
                 explanation_json TEXT NOT NULL
        );
    
        CREATE INDEX IF NOT EXISTS idx_alert_explanations_created ON alert_explanations(created_at DESC);
        
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            module TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            remediation TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS feed_status (
            feed_name TEXT PRIMARY KEY,
            last_updated TEXT NOT NULL,
            item_count INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            status TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS threat_hashes (
            sha256 TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            added_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS schema_migrations (
            name TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_runs (
            id TEXT PRIMARY KEY,
            tool TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            status TEXT NOT NULL,
            exit_code INTEGER,
            warnings_count INTEGER NOT NULL DEFAULT 0,
            score INTEGER,
            summary TEXT NOT NULL,
            details_json TEXT NOT NULL,
            dry_run INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_audit_runs_tool_finished
            ON audit_runs(tool, finished_at DESC);",
        )
        .context("failed to initialize SQLite schema")?;

        for alter in [
            "ALTER TABLE quarantine ADD COLUMN file_mode INTEGER NOT NULL DEFAULT 384",
            "ALTER TABLE quarantine ADD COLUMN file_uid INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE quarantine ADD COLUMN file_gid INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE quarantine ADD COLUMN xattrs_json TEXT NOT NULL DEFAULT '{}'",
            "ALTER TABLE quarantine ADD COLUMN rule_or_alert_id TEXT NOT NULL DEFAULT ''",
        ] {
            apply_alter_migration(&conn, alter)?;
        }

        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO threat_hashes (sha256, source, added_at) VALUES (?1, 'EICAR-Test-Signature', ?2)",
                     params![EICAR_SHA256_68, &now],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO threat_hashes (sha256, source, added_at) VALUES (?1, 'EICAR-Test-Signature', ?2)",
                     params![EICAR_SHA256_69, &now],
        )?;

        Ok(Self {
            conn,
            db_path: db_path.to_path_buf(),
            event_log_path: event_log_path.to_path_buf(),
           event_log_max_bytes: event_log_max_size_mb.max(1) * 1024 * 1024,
           event_log_max_files: event_log_max_files.max(1),
        })
    }
    /// Snapshots a `RuleHitDto` (capped at `MAX_ALERT_EXPLANATION_BYTES` = 64 KiB)
    /// into SQLite so `aegisctl rules explain <alert-id>` works even after the memory buffer rotates.
    pub fn insert_alert_explanation(&self, hit: &aegis_common::ipc::RuleHitDto) -> Result<()> {
        let json_str = serialize_capped_alert_explanation(hit, MAX_ALERT_EXPLANATION_BYTES)?;
        let ts = hit
            .matched_events
            .last()
            .map(|e| e.timestamp.to_rfc3339())
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        self.conn.execute(
            "INSERT OR REPLACE INTO alert_explanations
             (alert_id, rule_id, created_at, target_pid, target_exe, explanation_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                hit.alert_id,
                hit.rule_id,
                ts,
                hit.target_pid,
                hit.target_exe,
                json_str
            ],
        )?;
        Ok(())
    }

    /// Retrieves a persisted `RuleHitDto` explanation snapshot from SQLite by `alert_id`.
    pub fn get_alert_explanation(
        &self,
        alert_id: &str,
    ) -> Result<Option<aegis_common::ipc::RuleHitDto>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT explanation_json FROM alert_explanations WHERE alert_id = ?1",
        )?;
        let raw_opt = stmt
            .query_row(params![alert_id], |row| row.get::<_, String>(0))
            .optional()?;
        match raw_opt {
            Some(raw) => {
                let hit: aegis_common::ipc::RuleHitDto = serde_json::from_str(&raw)?;
                Ok(Some(hit))
            }
            None => Ok(None),
        }
    }
    /// Persists an event to SQLite ONLY if `event.is_alert()` (does not touch `events.jsonl`).
    pub fn insert_alert_if_alert(&self, event: &AegisEvent) -> Result<()> {
        if event.is_alert() {
            self.insert_alert_sqlite(event)?;
        }
        Ok(())
    }

    /// Appends an event to `events.jsonl` (rotating by size) and persists to SQLite ONLY if `event.is_alert()`.
    pub fn record_event(&self, event: &AegisEvent) -> Result<()> {
        if event.is_alert() {
            self.insert_alert_sqlite(event)?;
        }
        self.append_rotated_jsonl(event)?;
        Ok(())
    }

    /// Appends an event to `events.jsonl` without inserting a new row into SQLite `events`.
    pub fn record_event_jsonl_only(&self, event: &AegisEvent) -> Result<()> {
        self.append_rotated_jsonl(event)
    }

    /// Updates `repeat_count` and `last_seen` inside `details_json` on an existing deduplicated
    /// alert row in SQLite `events`. Returns `Ok(true)` if the row existed and was updated.
    pub fn update_alert_dedup_repeat(
        &self,
        alert_id: &str,
        repeat_count: u64,
        last_seen: DateTime<Utc>,
    ) -> Result<bool> {
        let existing_opt: Option<String> = self
            .conn
            .query_row(
                "SELECT details_json FROM events WHERE id = ?1",
                params![alert_id],
                |r| r.get(0),
            )
            .optional()?;

        let Some(existing_raw) = existing_opt else {
            return Ok(false);
        };

        let mut details: serde_json::Value =
            serde_json::from_str(&existing_raw).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(obj) = details.as_object_mut() {
            obj.insert("repeat_count".to_string(), serde_json::json!(repeat_count));
            obj.insert(
                "last_seen".to_string(),
                serde_json::json!(last_seen.to_rfc3339()),
            );
        } else {
            details = serde_json::json!({
                "repeat_count": repeat_count,
                "last_seen": last_seen.to_rfc3339(),
            });
        }

        let updated_raw = serde_json::to_string(&details)?;
        let affected = self.conn.execute(
            "UPDATE events SET details_json = ?1 WHERE id = ?2",
            params![updated_raw, alert_id],
        )?;
        Ok(affected > 0)
    }

    fn insert_alert_sqlite(&self, event: &AegisEvent) -> Result<()> {
        let details_str = serde_json::to_string(&event.details)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO events (id, timestamp, source, severity, pid, process_name, summary, details_json)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                          params![
                              event.id,
                          event.timestamp.to_rfc3339(),
                          event.source.as_str(),
                          event.severity.as_str(),
                          event.pid,
                          event.process_name,
                          event.summary,
                          details_str,
                          ],
        )?;
        Ok(())
    }

    fn append_rotated_jsonl(&self, event: &AegisEvent) -> Result<()> {
        self.rotate_jsonl_if_needed()?;
        let mut line = serde_json::to_string(event)?;
        line.push('\n');

        let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&self.event_log_path)
        .with_context(|| {
            format!(
                "failed to open JSONL log at {}",
                self.event_log_path.display()
            )
        })?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o640));
        file.write_all(line.as_bytes())?;
        Ok(())
    }

    fn rotate_jsonl_if_needed(&self) -> Result<()> {
        let Ok(meta) = fs::metadata(&self.event_log_path) else {
            return Ok(());
        };
        if meta.len() < self.event_log_max_bytes {
            return Ok(());
        }

        let base = self.event_log_path.to_string_lossy();
        for idx in (1..self.event_log_max_files).rev() {
            let src = PathBuf::from(format!("{}.{}", base, idx));
            let dst = PathBuf::from(format!("{}.{}", base, idx + 1));
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }

        let first_rot = PathBuf::from(format!("{}.1", base));
        let _ = fs::rename(&self.event_log_path, &first_rot);
        let new_file = File::create(&self.event_log_path)?;
        let _ = new_file.set_permissions(fs::Permissions::from_mode(0o640));
        Ok(())
    }

    /// Reads up to `limit` most recent events from `events.jsonl` (and `events.jsonl.1` if
    /// needed), bounded to the last 4 MiB per file so `aegisctl events` stays fast and memory-safe.
    pub fn read_recent_jsonl_events(&self, limit: usize) -> Result<Vec<AegisEvent>> {
        const MAX_TAIL_BYTES: u64 = 4 * 1024 * 1024;
        if limit == 0 {
            return Ok(Vec::new());
        }

        let mut events = read_tail_jsonl_file(&self.event_log_path, MAX_TAIL_BYTES);
        if events.len() < limit {
            let rotated = PathBuf::from(format!("{}.1", self.event_log_path.to_string_lossy()));
            if rotated.exists() {
                let mut older = read_tail_jsonl_file(&rotated, MAX_TAIL_BYTES);
                older.append(&mut events);
                events = older;
            }
        }

        let start = events.len().saturating_sub(limit);
        Ok(events.split_off(start))
    }

    /// Inserts or updates a security finding in the SQLite `findings` table.
    pub fn upsert_finding(&self, finding: &FindingEntryDto) -> Result<()> {
        self.conn.execute(
            "INSERT INTO findings (id, timestamp, module, severity, title, description, remediation)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(id) DO UPDATE SET
        timestamp = excluded.timestamp,
        severity = excluded.severity,
        title = excluded.title,
        description = excluded.description,
        remediation = excluded.remediation",
        params![
            finding.id,
            finding.timestamp.to_rfc3339(),
                          finding.module,
                          finding.severity,
                          finding.title,
                          finding.description,
                          finding.remediation,
        ],
        )?;
        Ok(())
    }

    pub fn lookup_threat_hash(&self, sha256_hex: &str) -> Result<Option<String>> {
        let mut stmt = self
        .conn
        .prepare_cached("SELECT source FROM threat_hashes WHERE sha256 = ?1")?;
        let res = stmt
        .query_row(params![sha256_hex], |row| row.get::<_, String>(0))
        .optional()?;
        Ok(res)
    }

    pub fn is_path_or_hash_allowlisted(&self, path: &str, sha256: Option<&str>) -> Result<bool> {
        let count_path: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM allowlist WHERE kind = 'path' AND value = ?1",
                                                  params![path],
                                                  |r| r.get(0),
        )?;
        if count_path > 0 {
            return Ok(true);
        }
        if let Some(hash) = sha256 {
            let count_hash: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM allowlist WHERE kind = 'sha256' AND value = ?1",
                                                      params![hash],
                                                      |r| r.get(0),
            )?;
            if count_hash > 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn list_allowlisted_rpms(&self) -> Result<Vec<String>> {
        let mut stmt = self
        .conn
        .prepare("SELECT value FROM allowlist WHERE kind = 'rpm'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<AegisEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, source, severity, pid, process_name, summary, details_json
            FROM events
            ORDER BY timestamp DESC
            LIMIT ?1",
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let id: String = row.get(0)?;
            let ts_str: String = row.get(1)?;
            let source_str: String = row.get(2)?;
            let sev_str: String = row.get(3)?;
            let pid: Option<u32> = row.get(4)?;
            let process_name: Option<String> = row.get(5)?;
            let summary: String = row.get(6)?;
            let details_str: String = row.get(7)?;

            let timestamp = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
            let details = serde_json::from_str(&details_str).unwrap_or(serde_json::Value::Null);

            Ok(AegisEvent {
                id,
                timestamp,
                source: EventSource::from_str_lossy(&source_str),
               severity: Severity::from_str_lossy(&sev_str),
               pid,
               process_name,
               summary,
               details,
            })
        })?;

        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        events.reverse();
        Ok(events)
    }

    pub fn insert_quarantine(&self, entry: &QuarantineEntryDto) -> Result<()> {
        self.conn.execute(
            "INSERT INTO quarantine
            (id, original_path, quarantine_path, sha256, reason, quarantined_at, restored,
                          file_mode, file_uid, file_gid, xattrs_json, rule_or_alert_id)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                          params![
                              entry.id,
                          entry.original_path,
                          entry.quarantine_path,
                          entry.sha256,
                          entry.reason,
                          entry.quarantined_at.to_rfc3339(),
                          i32::from(entry.restored),
                          entry.file_mode,
                          entry.file_uid,
                          entry.file_gid,
                          entry.xattrs_json,
                          entry.rule_or_alert_id,
                          ],
        )?;
        Ok(())
    }

    pub fn get_quarantine(&self, id: &str) -> Result<Option<QuarantineEntryDto>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, original_path, quarantine_path, sha256, reason, quarantined_at, restored,
            file_mode, file_uid, file_gid, xattrs_json, rule_or_alert_id
            FROM quarantine WHERE id = ?1",
        )?;
        let res = stmt
        .query_row(params![id], |row| {
            let ts_str: String = row.get(5)?;
            let quarantined_at = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
            Ok(QuarantineEntryDto {
                id: row.get(0)?,
               original_path: row.get(1)?,
               quarantine_path: row.get(2)?,
               sha256: row.get(3)?,
               reason: row.get(4)?,
               quarantined_at,
               restored: row.get::<_, i32>(6)? != 0,
               file_mode: row.get::<_, u32>(7).unwrap_or(0o600),
               file_uid: row.get::<_, u32>(8).unwrap_or(0),
               file_gid: row.get::<_, u32>(9).unwrap_or(0),
               xattrs_json: row.get::<_, String>(10).unwrap_or_else(|_| "{}".to_string()),
               rule_or_alert_id: row.get::<_, String>(11).unwrap_or_default(),
            })
        })
        .optional()?;
        Ok(res)
    }

    pub fn list_quarantine(&self) -> Result<Vec<QuarantineEntryDto>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, original_path, quarantine_path, sha256, reason, quarantined_at, restored,
            file_mode, file_uid, file_gid, xattrs_json, rule_or_alert_id
            FROM quarantine ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ts_str: String = row.get(5)?;
            let quarantined_at = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
            Ok(QuarantineEntryDto {
                id: row.get(0)?,
               original_path: row.get(1)?,
               quarantine_path: row.get(2)?,
               sha256: row.get(3)?,
               reason: row.get(4)?,
               quarantined_at,
               restored: row.get::<_, i32>(6)? != 0,
               file_mode: row.get::<_, u32>(7).unwrap_or(0o600),
               file_uid: row.get::<_, u32>(8).unwrap_or(0),
               file_gid: row.get::<_, u32>(9).unwrap_or(0),
               xattrs_json: row.get::<_, String>(10).unwrap_or_else(|_| "{}".to_string()),
               rule_or_alert_id: row.get::<_, String>(11).unwrap_or_default(),
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn mark_quarantine_restored(&self, id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE quarantine SET restored = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn conn_execute_for_test(&self, sql: &str, values: &[&str]) {
        self.conn
            .execute(sql, rusqlite::params_from_iter(values.iter()))
            .expect("test SQL execute");
    }

    pub fn list_allowlist(&self) -> Result<Vec<AllowEntryDto>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, value, comment, added_at FROM allowlist ORDER BY id ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            let kind_str: String = row.get(1)?;
            let ts_str: String = row.get(4)?;
            let added_at = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());

            Ok(AllowEntryDto {
                id: row.get(0)?,
               kind: AllowKind::from_str_checked(&kind_str).unwrap_or(AllowKind::Path),
               value: row.get(2)?,
               comment: row.get(3)?,
               added_at,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn add_allowlist(&self, kind: AllowKind, value: &str, comment: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO allowlist (kind, value, comment, added_at)
        VALUES (?1, ?2, ?3, ?4)",
                          params![kind.as_str(), value, comment, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn remove_allowlist(&self, value: &str) -> Result<usize> {
        let affected = self
        .conn
        .execute("DELETE FROM allowlist WHERE value = ?1", params![value])?;
        Ok(affected)
    }

    pub fn list_feeds(&self) -> Result<Vec<FeedStatusDto>> {
        let mut stmt = self.conn.prepare(
            "SELECT feed_name, last_updated, item_count, sha256, status
            FROM feed_status ORDER BY feed_name ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            let ts_str: String = row.get(1)?;
            let last_updated = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
            let count_i64: i64 = row.get(2)?;

            Ok(FeedStatusDto {
                feed_name: row.get(0)?,
               last_updated,
               item_count: count_i64.max(0) as u64,
               sha256: row.get(3)?,
               status: row.get(4)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_findings(&self) -> Result<Vec<FindingEntryDto>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, module, severity, title, description, remediation
            FROM findings ORDER BY timestamp DESC",
        )?;

        let rows = stmt.query_map([], |row| {
            let ts_str: String = row.get(1)?;
            let timestamp = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());

            Ok(FindingEntryDto {
                id: row.get(0)?,
               timestamp,
               module: row.get(2)?,
               severity: row.get(3)?,
               title: row.get(4)?,
               description: row.get(5)?,
               remediation: row.get(6)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Clears open findings belonging to a specific audit module (e.g. `audit.aide`) after a clean run.
    pub fn clear_findings_for_module(&self, module: &str) -> Result<usize> {
        let affected = self
            .conn
            .execute("DELETE FROM findings WHERE module = ?1", params![module])?;
        Ok(affected)
    }

    /// Persists a completed Stage 8 read-only audit tool run in SQLite `audit_runs`.
    pub fn insert_audit_run(&self, run: &AuditRunDto) -> Result<()> {
        let details_str = serde_json::to_string(&run.details)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO audit_runs
             (id, tool, started_at, finished_at, status, exit_code, warnings_count, score, summary, details_json, dry_run)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                run.id,
                run.tool,
                run.started_at.to_rfc3339(),
                run.finished_at.to_rfc3339(),
                run.status,
                run.exit_code,
                run.warnings_count as i64,
                run.score.map(i64::from),
                run.summary,
                details_str,
                i32::from(run.dry_run),
            ],
        )?;
        Ok(())
    }

    /// Lists up to `limit` most recent audit tool runs ordered by `finished_at DESC`.
    pub fn list_audit_runs(&self, limit: usize) -> Result<Vec<AuditRunDto>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, tool, started_at, finished_at, status, exit_code, warnings_count, score, summary, details_json, dry_run
             FROM audit_runs
             ORDER BY finished_at DESC, rowid DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], decode_audit_run_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Returns the single most recent run per distinct audit tool (`tool ASC`).
    pub fn list_latest_audit_runs(&self) -> Result<Vec<AuditRunDto>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.tool, a.started_at, a.finished_at, a.status, a.exit_code,
                    a.warnings_count, a.score, a.summary, a.details_json, a.dry_run
             FROM audit_runs a
             INNER JOIN (
                 SELECT tool, MAX(finished_at) AS max_finished
                 FROM audit_runs
                 GROUP BY tool
             ) latest ON a.tool = latest.tool AND a.finished_at = latest.max_finished
             ORDER BY a.tool ASC, a.rowid DESC",
        )?;
        let rows = stmt.query_map([], decode_audit_run_row)?;
        let mut out = Vec::new();
        let mut seen_tools = std::collections::HashSet::new();
        for row in rows {
            let dto = row?;
            if seen_tools.insert(dto.tool.clone()) {
                out.push(dto);
            }
        }
        Ok(out)
    }

    pub fn summary_counts(&self) -> Result<(u64, u64, u64, u64, u64)> {
        let events: i64 = self
        .conn
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        let quarantine: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM quarantine WHERE restored = 0",
                                                  [],
                                                  |r| r.get(0),
        )?;
        let allowlist: i64 = self
        .conn
        .query_row("SELECT COUNT(*) FROM allowlist", [], |r| r.get(0))?;
        let findings: i64 = self
        .conn
        .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))?;
        let hashes: i64 = self
        .conn
        .query_row("SELECT COUNT(*) FROM threat_hashes", [], |r| r.get(0))?;

        Ok((
            events.max(0) as u64,
            quarantine.max(0) as u64,
            allowlist.max(0) as u64,
            findings.max(0) as u64,
            hashes.max(0) as u64,
        ))
    }

    fn load_open_finding_refs(&self) -> Result<Vec<OpenFindingRef>> {
        let sql = "SELECT id, title, description, remediation FROM findings";
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| sql_context_err(sql, e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(OpenFindingRef {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    description: row.get(2)?,
                    remediation: row.get(3)?,
                })
            })
            .map_err(|e| sql_context_err(sql, e))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| sql_context_err(sql, e))?);
        }
        Ok(out)
    }

    pub fn checkpoint_wal_truncate(&self) -> Result<(i64, i64, i64)> {
        let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) = self
            .conn
            .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| sql_context_err(sql, e))?;
        info!(
            busy,
            log_frames,
            checkpointed_frames,
            "completed SQLite PRAGMA wal_checkpoint(TRUNCATE)"
        );
        Ok((busy, log_frames, checkpointed_frames))
    }

    fn auto_vacuum_mode_name(code: i64) -> String {
        match code {
            0 => "none".to_string(),
            1 => "full".to_string(),
            2 => "incremental".to_string(),
            other => format!("unknown({})", other),
        }
    }

    /// Returns read-only SQLite file, WAL, page, freelist, and auto_vacuum metrics.
    pub fn db_status(&self) -> Result<DbStatusDto> {
        let page_size: i64 = self
            .conn
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(|e| sql_context_err("PRAGMA page_size", e))?;
        let page_count: i64 = self
            .conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .map_err(|e| sql_context_err("PRAGMA page_count", e))?;
        let freelist_count: i64 = self
            .conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .map_err(|e| sql_context_err("PRAGMA freelist_count", e))?;
        let auto_vacuum: i64 = self
            .conn
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .map_err(|e| sql_context_err("PRAGMA auto_vacuum", e))?;

        let db_size_bytes = fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0);
        let wal_path = PathBuf::from(format!("{}-wal", self.db_path.to_string_lossy()));
        let wal_size_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

        let ps = page_size.max(0) as u64;
        let pc = page_count.max(0) as u64;
        let fl = freelist_count.max(0) as u64;

        Ok(DbStatusDto {
            db_path: self.db_path.to_string_lossy().into_owned(),
            db_size_bytes,
            wal_size_bytes,
            page_size: ps,
            page_count: pc,
            freelist_count: fl,
            reclaimable_bytes: fl.saturating_mul(ps),
            auto_vacuum_mode: Self::auto_vacuum_mode_name(auto_vacuum),
        })
    }

    /// Runs bounded, non-blocking SQLite maintenance off the hot event loop:
    /// 1. `PRAGMA incremental_vacuum(N)` when `auto_vacuum = INCREMENTAL` and freelist > 0
    /// 2. `PRAGMA wal_checkpoint(PASSIVE)` (never blocks concurrent readers/writers)
    /// 3. `PRAGMA optimize` (refreshes query planner statistics)
    pub fn run_bounded_maintenance(
        &self,
        max_incremental_pages: u32,
    ) -> Result<DbMaintenanceStats> {
        let auto_vacuum_mode: i64 = self
            .conn
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .map_err(|e| sql_context_err("PRAGMA auto_vacuum", e))?;
        let freelist_before: i64 = self
            .conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .map_err(|e| sql_context_err("PRAGMA freelist_count", e))?;

        let mut incremental_vacuum_ran = false;
        if auto_vacuum_mode == 2 && freelist_before > 0 && max_incremental_pages > 0 {
            let inc_sql = format!("PRAGMA incremental_vacuum({})", max_incremental_pages);
            self.conn
                .execute_batch(&inc_sql)
                .map_err(|e| sql_context_err(&inc_sql, e))?;
            incremental_vacuum_ran = true;
        }

        let wal_sql = "PRAGMA wal_checkpoint(PASSIVE)";
        let (wal_busy, wal_log_frames, wal_checkpointed_frames): (i64, i64, i64) = self
            .conn
            .query_row(wal_sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| sql_context_err(wal_sql, e))?;

        self.conn
            .execute_batch("PRAGMA optimize;")
            .map_err(|e| sql_context_err("PRAGMA optimize", e))?;

        let freelist_after: i64 = self
            .conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .map_err(|e| sql_context_err("PRAGMA freelist_count", e))?;

        Ok(DbMaintenanceStats {
            auto_vacuum_mode,
            freelist_before: freelist_before.max(0) as u64,
            freelist_after: freelist_after.max(0) as u64,
            incremental_vacuum_ran,
            wal_busy,
            wal_log_frames,
            wal_checkpointed_frames,
            optimized: true,
        })
    }

    /// Compacts Aegis's internal `aegis.db` (`PRAGMA auto_vacuum = INCREMENTAL`, `VACUUM`,
    /// `PRAGMA wal_checkpoint(TRUNCATE)`, `PRAGMA optimize`), reclaiming historical freelist
    /// pages and permanently enabling incremental vacuum for future daily maintenance ticks.
    pub fn vacuum_and_enable_incremental(&self, dry_run: bool) -> Result<DbVacuumReportDto> {
        let before = self.db_status()?;
        self.conn
            .execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")
            .map_err(|e| sql_context_err("PRAGMA auto_vacuum = INCREMENTAL; VACUUM", e))?;
        let (wal_busy, _, _) = self.checkpoint_wal_truncate()?;
        self.conn
            .execute_batch("PRAGMA optimize;")
            .map_err(|e| sql_context_err("PRAGMA optimize", e))?;
        let after = self.db_status()?;

        let total_before = before.db_size_bytes.saturating_add(before.wal_size_bytes);
        let total_after = after.db_size_bytes.saturating_add(after.wal_size_bytes);

        Ok(DbVacuumReportDto {
            db_path: after.db_path,
            pages_before: before.page_count,
            pages_after: after.page_count,
            freelist_before: before.freelist_count,
            freelist_after: after.freelist_count,
            size_bytes_before: total_before,
            size_bytes_after: total_after,
            reclaimed_bytes: total_before.saturating_sub(total_after),
            wal_checkpoint_busy: wal_busy,
            auto_vacuum_mode: after.auto_vacuum_mode,
            dry_run,
        })
    }

    /// Prunes expired alerts (`events`) and `alert_explanations` in bounded short transactions,
    /// preserving `findings`, `quarantine`, `allowlist`, `feed_status`, `threat_hashes`,
    /// and any alert/explanation referenced by an open finding.
    /// Never runs `VACUUM`; checkpoints WAL (`TRUNCATE`) after a large prune.
    pub fn prune_retention(&self, policy: &RetentionPolicy) -> Result<PruneStats> {
        self.prune_retention_at(Utc::now(), policy)
    }

    pub fn prune_retention_at(
        &self,
        now: DateTime<Utc>,
        policy: &RetentionPolicy,
    ) -> Result<PruneStats> {
        self.prune_retention_at_with_batch_size(now, policy, RETENTION_PRUNE_BATCH_SIZE)
    }

    pub fn prune_retention_at_with_batch_size(
        &self,
        now: DateTime<Utc>,
        policy: &RetentionPolicy,
        batch_size: usize,
    ) -> Result<PruneStats> {
        let batch_size = batch_size.max(1);
        let mut stats = PruneStats::default();
        let open_findings = self.load_open_finding_refs()?;

        // 1. Prune expired `events` in short batches using `idx_events_timestamp` (no full-table sort)
        if policy.alerts_retention_days > 0 {
            let cutoff = (now - chrono::Duration::days(policy.alerts_retention_days as i64))
                .to_rfc3339();
            let mut cursor_ts: Option<String> = None;
            let mut skip_at_cursor: usize = 0;

            loop {
                let batch: Vec<(i64, String, String, String)> = if let Some(ref ts) = cursor_ts {
                    let sql = "SELECT rowid, id, timestamp, details_json \
                               FROM events \
                               WHERE timestamp >= ?1 AND timestamp < ?2 \
                               ORDER BY timestamp ASC \
                               LIMIT ?3 OFFSET ?4";
                    let mut stmt = self
                        .conn
                        .prepare(sql)
                        .map_err(|e| sql_context_err(sql, e))?;
                    let rows = stmt
                        .query_map(
                            params![ts, &cutoff, batch_size as i64, skip_at_cursor as i64],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .map_err(|e| sql_context_err(sql, e))?;
                    let mut collected = Vec::new();
                    for r in rows {
                        collected.push(r.map_err(|e| sql_context_err(sql, e))?);
                    }
                    collected
                } else {
                    let sql = "SELECT rowid, id, timestamp, details_json \
                               FROM events \
                               WHERE timestamp < ?1 \
                               ORDER BY timestamp ASC \
                               LIMIT ?2";
                    let mut stmt = self
                        .conn
                        .prepare(sql)
                        .map_err(|e| sql_context_err(sql, e))?;
                    let rows = stmt
                        .query_map(params![&cutoff, batch_size as i64], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .map_err(|e| sql_context_err(sql, e))?;
                    let mut collected = Vec::new();
                    for r in rows {
                        collected.push(r.map_err(|e| sql_context_err(sql, e))?);
                    }
                    collected
                };

                if batch.is_empty() {
                    break;
                }

                let fetched_len = batch.len();
                let mut to_delete: Vec<i64> = Vec::with_capacity(fetched_len);
                for (rowid, id, ts, details_json) in batch {
                    if is_event_referenced_by_findings(&id, &details_json, &open_findings) {
                        if cursor_ts.as_deref() == Some(ts.as_str()) {
                            skip_at_cursor += 1;
                        } else {
                            cursor_ts = Some(ts);
                            skip_at_cursor = 1;
                        }
                    } else {
                        to_delete.push(rowid);
                    }
                }

                if !to_delete.is_empty() {
                    let deleted = self.delete_event_rowids_batch(&to_delete)?;
                    stats.alerts_deleted_by_age += deleted;
                    stats.batches_executed += 1;
                }

                if fetched_len < batch_size {
                    break;
                }
            }
        }

        // 2. Enforce `alerts_max_rows` cap, deleting oldest unprotected rows in short batches
        if policy.alerts_max_rows > 0 {
            let count_sql = "SELECT COUNT(*) FROM events";
            let total_events: i64 = self
                .conn
                .query_row(count_sql, [], |r| r.get(0))
                .map_err(|e| sql_context_err(count_sql, e))?;
            let total_usize = total_events.max(0) as usize;

            if total_usize > policy.alerts_max_rows {
                let mut remaining = total_usize - policy.alerts_max_rows;
                let mut cursor_ts: Option<String> = None;
                let mut skip_at_cursor: usize = 0;

                while remaining > 0 {
                    let limit = batch_size.min(remaining);
                    let batch: Vec<(i64, String, String, String)> = if let Some(ref ts) = cursor_ts
                    {
                        let sql = "SELECT rowid, id, timestamp, details_json \
                                   FROM events \
                                   WHERE timestamp >= ?1 \
                                   ORDER BY timestamp ASC \
                                   LIMIT ?2 OFFSET ?3";
                        let mut stmt = self
                            .conn
                            .prepare(sql)
                            .map_err(|e| sql_context_err(sql, e))?;
                        let rows = stmt
                            .query_map(
                                params![ts, limit as i64, skip_at_cursor as i64],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                            )
                            .map_err(|e| sql_context_err(sql, e))?;
                        let mut collected = Vec::new();
                        for r in rows {
                            collected.push(r.map_err(|e| sql_context_err(sql, e))?);
                        }
                        collected
                    } else {
                        let sql = "SELECT rowid, id, timestamp, details_json \
                                   FROM events \
                                   ORDER BY timestamp ASC \
                                   LIMIT ?1";
                        let mut stmt = self
                            .conn
                            .prepare(sql)
                            .map_err(|e| sql_context_err(sql, e))?;
                        let rows = stmt
                            .query_map(params![limit as i64], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                            })
                            .map_err(|e| sql_context_err(sql, e))?;
                        let mut collected = Vec::new();
                        for r in rows {
                            collected.push(r.map_err(|e| sql_context_err(sql, e))?);
                        }
                        collected
                    };

                    if batch.is_empty() {
                        break;
                    }

                    let fetched_len = batch.len();
                    let mut to_delete: Vec<i64> = Vec::with_capacity(fetched_len);
                    for (rowid, id, ts, details_json) in batch {
                        if is_event_referenced_by_findings(&id, &details_json, &open_findings) {
                            if cursor_ts.as_deref() == Some(ts.as_str()) {
                                skip_at_cursor += 1;
                            } else {
                                cursor_ts = Some(ts);
                                skip_at_cursor = 1;
                            }
                        } else {
                            to_delete.push(rowid);
                        }
                    }

                    if !to_delete.is_empty() {
                        let deleted = self.delete_event_rowids_batch(&to_delete)?;
                        stats.alerts_deleted_by_cap += deleted;
                        stats.batches_executed += 1;
                        remaining = remaining.saturating_sub(deleted);
                    }

                    if fetched_len < limit {
                        break;
                    }
                }
            }
        }

        // 3. Prune expired `alert_explanations` in short batches using `idx_alert_explanations_created`
        if policy.explanations_retention_days > 0 {
            let exp_cutoff = (now
                - chrono::Duration::days(policy.explanations_retention_days as i64))
            .to_rfc3339();
            let mut cursor_ts: Option<String> = None;
            let mut skip_at_cursor: usize = 0;

            loop {
                let batch: Vec<(i64, String, String)> = if let Some(ref ts) = cursor_ts {
                    let sql = "SELECT rowid, alert_id, created_at \
                               FROM alert_explanations \
                               WHERE created_at >= ?1 AND created_at < ?2 \
                               ORDER BY created_at ASC \
                               LIMIT ?3 OFFSET ?4";
                    let mut stmt = self
                        .conn
                        .prepare(sql)
                        .map_err(|e| sql_context_err(sql, e))?;
                    let rows = stmt
                        .query_map(
                            params![ts, &exp_cutoff, batch_size as i64, skip_at_cursor as i64],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .map_err(|e| sql_context_err(sql, e))?;
                    let mut collected = Vec::new();
                    for r in rows {
                        collected.push(r.map_err(|e| sql_context_err(sql, e))?);
                    }
                    collected
                } else {
                    let sql = "SELECT rowid, alert_id, created_at \
                               FROM alert_explanations \
                               WHERE created_at < ?1 \
                               ORDER BY created_at ASC \
                               LIMIT ?2";
                    let mut stmt = self
                        .conn
                        .prepare(sql)
                        .map_err(|e| sql_context_err(sql, e))?;
                    let rows = stmt
                        .query_map(params![&exp_cutoff, batch_size as i64], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                        })
                        .map_err(|e| sql_context_err(sql, e))?;
                    let mut collected = Vec::new();
                    for r in rows {
                        collected.push(r.map_err(|e| sql_context_err(sql, e))?);
                    }
                    collected
                };

                if batch.is_empty() {
                    break;
                }

                let fetched_len = batch.len();
                let mut to_delete: Vec<i64> = Vec::with_capacity(fetched_len);
                for (rowid, alert_id, created_at) in batch {
                    if is_explanation_referenced_by_findings(&alert_id, &open_findings) {
                        if cursor_ts.as_deref() == Some(created_at.as_str()) {
                            skip_at_cursor += 1;
                        } else {
                            cursor_ts = Some(created_at);
                            skip_at_cursor = 1;
                        }
                    } else {
                        to_delete.push(rowid);
                    }
                }

                if !to_delete.is_empty() {
                    let deleted = self.delete_explanation_rowids_batch(&to_delete)?;
                    stats.explanations_deleted_by_age += deleted;
                    stats.batches_executed += 1;
                }

                if fetched_len < batch_size {
                    break;
                }
            }
        }

        // 4. After a large prune (>= one batch), truncate the WAL without running VACUUM
        let total_deleted = stats.alerts_deleted_by_age
            + stats.alerts_deleted_by_cap
            + stats.explanations_deleted_by_age;
        if total_deleted >= batch_size {
            if let Err(err) = self.checkpoint_wal_truncate() {
                warn!(
                    error = %format!("{:#}", err),
                    "WAL checkpoint after retention prune failed; continuing"
                );
            } else {
                stats.wal_checkpointed = true;
            }
        }

        Ok(stats)
    }

    fn delete_event_rowids_batch(&self, rowids: &[i64]) -> Result<usize> {
        let begin_sql = "BEGIN TRANSACTION (delete events batch)";
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| sql_context_err(begin_sql, e))?;
        let del_sql = "DELETE FROM events WHERE rowid = ?1";
        let mut deleted = 0usize;
        {
            let mut stmt = tx
                .prepare_cached(del_sql)
                .map_err(|e| sql_context_err(del_sql, e))?;
            for &rowid in rowids {
                deleted += stmt
                    .execute(params![rowid])
                    .map_err(|e| sql_context_err(del_sql, e))?;
            }
        }
        tx.commit()
            .map_err(|e| sql_context_err("COMMIT (delete events batch)", e))?;
        Ok(deleted)
    }

    fn delete_explanation_rowids_batch(&self, rowids: &[i64]) -> Result<usize> {
        let begin_sql = "BEGIN TRANSACTION (delete alert_explanations batch)";
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| sql_context_err(begin_sql, e))?;
        let del_sql = "DELETE FROM alert_explanations WHERE rowid = ?1";
        let mut deleted = 0usize;
        {
            let mut stmt = tx
                .prepare_cached(del_sql)
                .map_err(|e| sql_context_err(del_sql, e))?;
            for &rowid in rowids {
                deleted += stmt
                    .execute(params![rowid])
                    .map_err(|e| sql_context_err(del_sql, e))?;
            }
        }
        tx.commit()
            .map_err(|e| sql_context_err("COMMIT (delete alert_explanations batch)", e))?;
        Ok(deleted)
    }

    /// One-time migration: deletes historical `events` rows with `source = 'ebpf_sensor'`
    /// in short `RETENTION_PRUNE_BATCH_SIZE` transactions, preserving any row referenced by
    /// an open finding or by `alert_explanations`, then checkpoints the WAL (`TRUNCATE`).
    pub fn run_ebpf_sensor_cleanup_migration(&self) -> Result<CleanupMigrationStats> {
        self.run_ebpf_sensor_cleanup_migration_with_batch_size(RETENTION_PRUNE_BATCH_SIZE)
    }

    pub fn run_ebpf_sensor_cleanup_migration_with_batch_size(
        &self,
        batch_size: usize,
    ) -> Result<CleanupMigrationStats> {
        let batch_size = batch_size.max(1);
        let check_sql = "SELECT 1 FROM schema_migrations WHERE name = ?1";
        let applied: Option<i64> = self
            .conn
            .query_row(check_sql, params![MIGRATION_CLEANUP_EBPF_SENSOR_EVENTS], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| sql_context_err(check_sql, e))?;

        if applied.is_some() {
            return Ok(CleanupMigrationStats {
                already_applied: true,
                ..CleanupMigrationStats::default()
            });
        }

        let open_findings = self.load_open_finding_refs()?;
        let mut stats = CleanupMigrationStats::default();
        let mut last_rowid: i64 = 0;

        let select_sql = "SELECT rowid, id, details_json \
                          FROM events \
                          WHERE rowid > ?1 AND source = 'ebpf_sensor' \
                          ORDER BY rowid ASC \
                          LIMIT ?2";
        let expl_sql = "SELECT 1 FROM alert_explanations WHERE alert_id = ?1";

        loop {
            let batch: Vec<(i64, String, String)> = {
                let mut stmt = self
                    .conn
                    .prepare_cached(select_sql)
                    .map_err(|e| sql_context_err(select_sql, e))?;
                let rows = stmt
                    .query_map(params![last_rowid, batch_size as i64], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })
                    .map_err(|e| sql_context_err(select_sql, e))?;
                let mut collected = Vec::new();
                for r in rows {
                    collected.push(r.map_err(|e| sql_context_err(select_sql, e))?);
                }
                collected
            };

            if batch.is_empty() {
                break;
            }

            let fetched_len = batch.len();
            let mut to_delete = Vec::with_capacity(fetched_len);

            {
                let mut expl_stmt = self
                    .conn
                    .prepare_cached(expl_sql)
                    .map_err(|e| sql_context_err(expl_sql, e))?;
                for (rowid, id, details_json) in batch {
                    last_rowid = rowid;
                    if is_event_referenced_by_findings(&id, &details_json, &open_findings) {
                        continue;
                    }
                    let referenced_by_expl: Option<i64> = expl_stmt
                        .query_row(params![&id], |r| r.get(0))
                        .optional()
                        .map_err(|e| sql_context_err(expl_sql, e))?;
                    if referenced_by_expl.is_some() {
                        continue;
                    }
                    to_delete.push(rowid);
                }
            }

            if !to_delete.is_empty() {
                let deleted = self.delete_event_rowids_batch(&to_delete)?;
                stats.deleted_rows += deleted;
                stats.batches_executed += 1;
            }

            if fetched_len < batch_size {
                break;
            }
        }

        let mark_sql = "INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?1, ?2)";
        self.conn
            .execute(
                mark_sql,
                params![MIGRATION_CLEANUP_EBPF_SENSOR_EVENTS, Utc::now().to_rfc3339()],
            )
            .map_err(|e| sql_context_err(mark_sql, e))?;

        if let Err(err) = self.checkpoint_wal_truncate() {
            warn!(
                error = %format!("{:#}", err),
                "WAL checkpoint after ebpf_sensor cleanup migration failed; continuing"
            );
        } else {
            stats.wal_checkpointed = true;
        }

        Ok(stats)
    }
}

fn decode_audit_run_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRunDto> {
    let started_str: String = row.get(2)?;
    let finished_str: String = row.get(3)?;
    let started_at = DateTime::parse_from_rfc3339(&started_str)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let finished_at = DateTime::parse_from_rfc3339(&finished_str)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let warnings_i64: i64 = row.get(6)?;
    let score_i64: Option<i64> = row.get(7)?;
    let details_str: String = row.get(9)?;
    let details = serde_json::from_str(&details_str).unwrap_or(serde_json::Value::Null);
    let dry_run_i32: i32 = row.get(10)?;

    Ok(AuditRunDto {
        id: row.get(0)?,
        tool: row.get(1)?,
        started_at,
        finished_at,
        status: row.get(4)?,
        exit_code: row.get(5)?,
        warnings_count: warnings_i64.max(0) as u64,
        score: score_i64.and_then(|v| u32::try_from(v).ok()),
        summary: row.get(8)?,
        details,
        dry_run: dry_run_i32 != 0,
    })
}

fn truncate_utf8_with_marker(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let marker = SNAPSHOT_TRUNCATION_MARKER;
    if max_bytes <= marker.len() {
        return marker[..max_bytes].to_string();
    }
    let mut cut = max_bytes - marker.len();
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = String::with_capacity(cut + marker.len());
    out.push_str(&s[..cut]);
    out.push_str(marker);
    out
}

/// Serializes a `RuleHitDto` to JSON, guaranteeing the result fits within `max_bytes`
/// (64 KiB by default) by truncating long fields and oversized arrays with `...[truncated]`.
pub fn serialize_capped_alert_explanation(
    hit: &aegis_common::ipc::RuleHitDto,
    max_bytes: usize,
) -> Result<String> {
    let initial = serde_json::to_string(hit)?;
    if initial.len() <= max_bytes {
        return Ok(initial);
    }

    let mut capped = hit.clone();
    capped.description = truncate_utf8_with_marker(&capped.description, 1024);
    capped.reason = truncate_utf8_with_marker(&capped.reason, 1024);
    capped.target_exe = truncate_utf8_with_marker(&capped.target_exe, 1024);
    capped.target_comm = truncate_utf8_with_marker(&capped.target_comm, 128);
    for step in &mut capped.matched_events {
        step.summary = truncate_utf8_with_marker(&step.summary, 512);
        step.path = truncate_utf8_with_marker(&step.path, 512);
        step.exe_path = truncate_utf8_with_marker(&step.exe_path, 512);
        step.comm = truncate_utf8_with_marker(&step.comm, 128);
    }
    for hop in &mut capped.lineage {
        hop.exe_path = truncate_utf8_with_marker(&hop.exe_path, 512);
        hop.comm = truncate_utf8_with_marker(&hop.comm, 128);
    }

    let mut json_str = serde_json::to_string(&capped)?;
    if json_str.len() <= max_bytes {
        return Ok(json_str);
    }

    let mut trimmed_arrays = false;
    if capped.matched_events.len() > 8 {
        capped.matched_events.truncate(8);
        trimmed_arrays = true;
    }
    if capped.lineage.len() > 16 {
        capped.lineage.truncate(16);
        trimmed_arrays = true;
    }
    if trimmed_arrays && !capped.reason.contains(SNAPSHOT_TRUNCATION_MARKER) {
        capped.reason.push(' ');
        capped.reason.push_str(SNAPSHOT_TRUNCATION_MARKER);
    }

    json_str = serde_json::to_string(&capped)?;
    while json_str.len() > max_bytes {
        if !capped.lineage.is_empty() {
            let new_len = capped.lineage.len() / 2;
            capped.lineage.truncate(new_len);
            if !capped.reason.contains(SNAPSHOT_TRUNCATION_MARKER) {
                capped.reason.push(' ');
                capped.reason.push_str(SNAPSHOT_TRUNCATION_MARKER);
            }
        } else if !capped.matched_events.is_empty() {
            let new_len = capped.matched_events.len() / 2;
            capped.matched_events.truncate(new_len);
            if !capped.reason.contains(SNAPSHOT_TRUNCATION_MARKER) {
                capped.reason.push(' ');
                capped.reason.push_str(SNAPSHOT_TRUNCATION_MARKER);
            }
        } else if capped.reason.len() > 128 {
            let next = (capped.reason.len() / 2).max(128);
            capped.reason = truncate_utf8_with_marker(&capped.reason, next);
        } else if capped.description.len() > 128 {
            let next = (capped.description.len() / 2).max(128);
            capped.description = truncate_utf8_with_marker(&capped.description, next);
        } else {
            break;
        }
        json_str = serde_json::to_string(&capped)?;
    }

    Ok(json_str)
}

fn read_tail_jsonl_file(path: &Path, max_bytes: u64) -> Vec<AegisEvent> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    let skip_first_partial =
        len > max_bytes && file.seek(SeekFrom::Start(len - max_bytes)).is_ok();

    let mut reader = BufReader::new(file);
    let mut line = String::new();
    if skip_first_partial {
        let _ = reader.read_line(&mut line);
        line.clear();
    }

    let mut out = Vec::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<AegisEvent>(trimmed) {
                    out.push(ev);
                }
            }
            Err(_) => break,
        }
    }
    out
}

fn is_duplicate_column_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(sqlite_err, Some(msg))
            if sqlite_err.code == rusqlite::ErrorCode::Unknown
                && msg.to_ascii_lowercase().contains("duplicate column name")
    )
}

fn apply_alter_migration(conn: &Connection, alter_sql: &str) -> Result<()> {
    match conn.execute(alter_sql, []) {
        Ok(_) => Ok(()),
        Err(err) if is_duplicate_column_error(&err) => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("failed to run SQLite migration: {}", alter_sql))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_open_and_init_migrations_idempotent_on_existing_db() {
        let tmp_dir = std::env::temp_dir().join(format!("aegis-db-mig-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");

        // First init creates schema and applies all ALTER TABLE migrations
        let db1 = Database::open_and_init(&db_path, &log_path, 1, 2)
            .expect("first open_and_init must succeed");

        let entry = QuarantineEntryDto {
            id: "quar-test-1".to_string(),
            original_path: "/tmp/sample.bin".to_string(),
            quarantine_path: "/var/lib/aegis/quarantine/quar-test-1.quar".to_string(),
            sha256: "a".repeat(64),
            file_mode: 0o640,
            file_uid: 1000,
            file_gid: 1000,
            xattrs_json: "{\"user.test\":\"01\"}".to_string(),
            rule_or_alert_id: "rule-test-1".to_string(),
            reason: "unit test".to_string(),
            quarantined_at: Utc::now(),
            restored: false,
        };
        db1.insert_quarantine(&entry)
            .expect("insert_quarantine must succeed after first migration");
        drop(db1);

        // Second init on the same DB must ignore duplicate-column errors and preserve data
        let db2 = Database::open_and_init(&db_path, &log_path, 1, 2)
            .expect("second open_and_init on existing DB must succeed");
        let loaded = db2
            .get_quarantine("quar-test-1")
            .expect("get_quarantine must succeed")
            .expect("quarantine entry must persist across re-init");
        assert_eq!(loaded.file_mode, 0o640);
        assert_eq!(loaded.file_uid, 1000);
        assert_eq!(loaded.file_gid, 1000);
        assert_eq!(loaded.xattrs_json, "{\"user.test\":\"01\"}");
        assert_eq!(loaded.rule_or_alert_id, "rule-test-1");
        drop(db2);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_migration_propagates_non_duplicate_column_errors() {
        let conn = Connection::open_in_memory().expect("open in-memory SQLite");
        conn.execute("CREATE TABLE sample (id TEXT PRIMARY KEY)", [])
            .expect("create sample table");

        // Adding a column once succeeds, and repeating it ignores duplicate-column error
        apply_alter_migration(
            &conn,
            "ALTER TABLE sample ADD COLUMN extra INTEGER NOT NULL DEFAULT 0",
        )
        .expect("first ALTER TABLE must succeed");
        apply_alter_migration(
            &conn,
            "ALTER TABLE sample ADD COLUMN extra INTEGER NOT NULL DEFAULT 0",
        )
        .expect("duplicate column ALTER TABLE must be ignored");

        // Non-duplicate-column errors must NOT be swallowed
        let missing_table = apply_alter_migration(
            &conn,
            "ALTER TABLE nonexistent_table ADD COLUMN extra INTEGER",
        );
        assert!(
            missing_table.is_err(),
            "missing-table error must be propagated"
        );

        let bad_syntax = apply_alter_migration(&conn, "ALTER TABLE sample ADD COLUMN");
        assert!(bad_syntax.is_err(), "syntax error must be propagated");
    }

    #[test]
    fn test_retention_pruning_respects_age_count_and_protected_rows() {
        use aegis_common::ipc::RuleHitDto;

        let tmp_dir = std::env::temp_dir().join(format!("aegis-db-ret-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");

        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");
        let now = Utc::now();
        let old_120d = now - chrono::Duration::days(120);
        let old_100d = now - chrono::Duration::days(100);
        let old_40d = now - chrono::Duration::days(40);

        // 1. Insert protected table rows (all aged > 100d; none may EVER be deleted)
        let open_finding = FindingEntryDto {
            id: "finding-open-1".to_string(),
            timestamp: old_120d,
            module: "behavior".to_string(),
            severity: "high".to_string(),
            title: "Open security finding".to_string(),
            description: "Correlated with alert-old-ref-desc and expl-old-ref-finding".to_string(),
            remediation: "Investigate".to_string(),
        };
        db.upsert_finding(&open_finding)
            .expect("insert open finding");

        let quar_entry = QuarantineEntryDto {
            id: "quar-old-1".to_string(),
            original_path: "/tmp/old-malware.bin".to_string(),
            quarantine_path: "/var/lib/aegis/quarantine/quar-old-1.quar".to_string(),
            sha256: "b".repeat(64),
            file_mode: 0o600,
            file_uid: 1000,
            file_gid: 1000,
            xattrs_json: "{}".to_string(),
            rule_or_alert_id: "rule-1".to_string(),
            reason: "malware".to_string(),
            quarantined_at: old_120d,
            restored: false,
        };
        db.insert_quarantine(&quar_entry)
            .expect("insert quarantine");

        db.add_allowlist(AllowKind::Path, "/opt/custom/allowed", "user allow")
            .expect("insert allowlist");
        db.conn
            .execute(
                "UPDATE allowlist SET added_at = ?1 WHERE value = '/opt/custom/allowed'",
                params![old_120d.to_rfc3339()],
            )
            .expect("backdate allowlist");

        db.conn
            .execute(
                "INSERT INTO feed_status (feed_name, last_updated, item_count, sha256, status)
                 VALUES ('yara-community', ?1, 42, ?2, 'ok')",
                params![old_120d.to_rfc3339(), "c".repeat(64)],
            )
            .expect("insert feed_status");

        // 2. Insert alerts (`events`):
        // - 1 old unprotected (>30d) -> pruned by age
        // - 2 old protected (>30d, referenced by open finding) -> preserved
        // - 4 recent unprotected (4d, 3d, 2d, 1d ago) -> 2 oldest pruned by alerts_max_rows=4
        let make_ev = |id: &str, ts: DateTime<Utc>, details: serde_json::Value| AegisEvent {
            id: id.to_string(),
            timestamp: ts,
            source: EventSource::BehaviorEngine,
            severity: Severity::High,
            pid: Some(1234),
            process_name: Some("proc".to_string()),
            summary: format!("event {}", id),
            details,
        };

        db.record_event(&make_ev("alert-old-unprotected", old_40d, serde_json::json!({})))
            .expect("insert old unprotected");
        db.record_event(&make_ev(
            "alert-old-ref-details",
            old_40d,
            serde_json::json!({"finding_id": "finding-open-1"}),
        ))
        .expect("insert old ref details");
        db.record_event(&make_ev("alert-old-ref-desc", old_40d, serde_json::json!({})))
            .expect("insert old ref desc");
        db.record_event(&make_ev(
            "alert-recent-1",
            now - chrono::Duration::days(4),
            serde_json::json!({}),
        ))
        .expect("insert recent 1");
        db.record_event(&make_ev(
            "alert-recent-2",
            now - chrono::Duration::days(3),
            serde_json::json!({}),
        ))
        .expect("insert recent 2");
        db.record_event(&make_ev(
            "alert-recent-3",
            now - chrono::Duration::days(2),
            serde_json::json!({}),
        ))
        .expect("insert recent 3");
        db.record_event(&make_ev(
            "alert-recent-4",
            now - chrono::Duration::days(1),
            serde_json::json!({}),
        ))
        .expect("insert recent 4");

        // 3. Insert alert_explanations:
        // - 1 old unprotected (>90d) -> pruned by age
        // - 1 old protected (>90d, referenced by open finding description) -> preserved
        // - 1 recent (10d) -> preserved
        let insert_expl = |alert_id: &str, created_at: DateTime<Utc>| {
            let hit = RuleHitDto {
                alert_id: alert_id.to_string(),
                rule_id: "test_rule".to_string(),
                description: "test".to_string(),
                severity: "high".to_string(),
                tree_id: 1,
                target_pid: 1234,
                target_start_time_ns: 1,
                target_comm: "proc".to_string(),
                target_exe: "/tmp/proc".to_string(),
                target_sha256: None,
                target_rpm: None,
                target_rpm_verified: false,
                score_added: 50,
                cumulative_score: 50.0,
                action: "would_warn".to_string(),
                reason: "test".to_string(),
                promoted_by: None,
                matched_events: Vec::new(),
                lineage: Vec::new(),
            };
            db.conn
                .execute(
                    "INSERT INTO alert_explanations
                     (alert_id, rule_id, created_at, target_pid, target_exe, explanation_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        alert_id,
                        hit.rule_id,
                        created_at.to_rfc3339(),
                        hit.target_pid,
                        hit.target_exe,
                        serde_json::to_string(&hit).expect("serialize hit")
                    ],
                )
                .expect("insert explanation");
        };

        insert_expl("expl-old-unprotected", old_100d);
        insert_expl("expl-old-ref-finding", old_100d);
        insert_expl("expl-recent", now - chrono::Duration::days(10));

        // 4. Execute retention prune
        let policy = RetentionPolicy {
            alerts_retention_days: 30,
            alerts_max_rows: 4,
            explanations_retention_days: 90,
        };
        let stats = db
            .prune_retention_at(now, &policy)
            .expect("prune_retention_at must succeed");

        assert_eq!(stats.alerts_deleted_by_age, 1);
        assert_eq!(stats.alerts_deleted_by_cap, 2);
        assert_eq!(stats.explanations_deleted_by_age, 1);

        // Verify surviving events: both finding-referenced old rows + 2 newest recent rows
        let remaining_events: Vec<String> = db
            .list_events(50)
            .expect("list remaining events")
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(remaining_events.len(), 4);
        assert!(!remaining_events.contains(&"alert-old-unprotected".to_string()));
        assert!(!remaining_events.contains(&"alert-recent-1".to_string()));
        assert!(!remaining_events.contains(&"alert-recent-2".to_string()));
        assert!(remaining_events.contains(&"alert-old-ref-details".to_string()));
        assert!(remaining_events.contains(&"alert-old-ref-desc".to_string()));
        assert!(remaining_events.contains(&"alert-recent-3".to_string()));
        assert!(remaining_events.contains(&"alert-recent-4".to_string()));

        // Verify surviving alert_explanations
        assert!(
            db.get_alert_explanation("expl-old-unprotected")
                .expect("query old expl")
                .is_none(),
            "expired unprotected explanation must be pruned"
        );
        assert!(
            db.get_alert_explanation("expl-old-ref-finding")
                .expect("query finding-referenced expl")
                .is_some(),
            "explanation referenced by open finding must never be pruned"
        );
        assert!(
            db.get_alert_explanation("expl-recent")
                .expect("query recent expl")
                .is_some(),
            "recent explanation must be kept"
        );

        // Verify protected tables are completely untouched
        assert_eq!(db.list_findings().expect("list findings").len(), 1);
        assert_eq!(db.list_quarantine().expect("list quarantine").len(), 1);
        assert_eq!(db.list_allowlist().expect("list allowlist").len(), 1);
        assert_eq!(db.list_feeds().expect("list feeds").len(), 1);

        drop(db);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_config_toml_parses_with_dry_run_and_retention_defaults() {
        use aegis_common::config::{AegisConfig, RunMode};

        let cfg_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/config.toml");
        let cfg = AegisConfig::load_from_path(&cfg_path).expect("config.toml must parse");
        assert_eq!(cfg.general.mode, RunMode::DryRun);
        assert_eq!(cfg.database.alerts_retention_days, 30);
        assert_eq!(cfg.database.alerts_max_rows, 20_000);
        assert_eq!(cfg.database.explanations_retention_days, 90);
        assert_eq!(cfg.database.alert_dedup_window_secs, 600);
        assert_eq!(cfg.ebpf.ringbuf_bytes, 4 * 1024 * 1024);
    }

    #[test]
    fn test_retention_pruning_multi_batch_temp_store_memory_and_no_temp_btree() {
        let tmp_dir = std::env::temp_dir().join(format!("aegis-db-batch-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");

        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");

        // 1. Verify PRAGMA temp_store = MEMORY (2) is active on the connection
        let temp_store: i64 = db
            .conn
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .expect("query PRAGMA temp_store");
        assert_eq!(temp_store, 2, "PRAGMA temp_store must be MEMORY (2)");

        // 2. Verify age and cap pruning queries use the timestamp index without TEMP B-TREE
        for sql in [
            "EXPLAIN QUERY PLAN SELECT rowid, id, timestamp, details_json FROM events WHERE timestamp < '2026-01-01T00:00:00+00:00' ORDER BY timestamp ASC LIMIT 5000",
            "EXPLAIN QUERY PLAN SELECT rowid, id, timestamp, details_json FROM events ORDER BY timestamp ASC LIMIT 5000",
            "EXPLAIN QUERY PLAN SELECT rowid, id, details_json FROM events WHERE rowid > 0 AND source = 'ebpf_sensor' ORDER BY rowid ASC LIMIT 5000",
        ] {
            let mut stmt = db.conn.prepare(sql).expect("prepare explain");
            let plan_details: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(3))
                .expect("query explain")
                .map(|r| r.expect("read plan detail"))
                .collect();
            let joined = plan_details.join(" | ");
            assert!(
                !joined.to_ascii_uppercase().contains("TEMP B-TREE"),
                "query must not require a TEMP B-TREE: {} -> {}",
                sql,
                joined
            );
        }

        // 3. Seed > 1 full batch (5,250 expired + 2 protected expired + 5,150 recent)
        let now = Utc::now();
        let old_45d = now - chrono::Duration::days(45);
        let finding = FindingEntryDto {
            id: "finding-batch-keep".to_string(),
            timestamp: old_45d,
            module: "behavior".to_string(),
            severity: "high".to_string(),
            title: "Open finding".to_string(),
            description: "References expired-protected-desc".to_string(),
            remediation: "Inspect".to_string(),
        };
        db.upsert_finding(&finding).expect("upsert finding");

        {
            let tx = db.conn.unchecked_transaction().expect("begin seed tx");
            let mut ins = tx
                .prepare(
                    "INSERT INTO events (id, timestamp, source, severity, pid, process_name, summary, details_json)
                     VALUES (?1, ?2, 'behavior_engine', 'high', 100, 'proc', 's', ?3)",
                )
                .expect("prepare seed insert");

            for i in 0..5_250usize {
                let ts = (old_45d + chrono::Duration::milliseconds(i as i64)).to_rfc3339();
                ins.execute(params![format!("exp-{}", i), ts, "{}"])
                    .expect("insert expired row");
            }
            ins.execute(params![
                "expired-protected-details",
                old_45d.to_rfc3339(),
                "{\"finding_id\":\"finding-batch-keep\"}"
            ])
            .expect("insert protected details row");
            ins.execute(params![
                "expired-protected-desc",
                old_45d.to_rfc3339(),
                "{}"
            ])
            .expect("insert protected desc row");

            for i in 0..5_150usize {
                let ts = (now - chrono::Duration::hours(48)
                    + chrono::Duration::milliseconds(i as i64))
                .to_rfc3339();
                ins.execute(params![format!("rec-{}", i), ts, "{}"])
                    .expect("insert recent row");
            }
            drop(ins);
            tx.commit().expect("commit seed tx");
        }

        // 4. Prune with real default 5,000-row batch size
        let policy = RetentionPolicy {
            alerts_retention_days: 30,
            alerts_max_rows: 100,
            explanations_retention_days: 90,
        };
        let stats = db
            .prune_retention_at(now, &policy)
            .expect("multi-batch prune must succeed");

        assert_eq!(stats.alerts_deleted_by_age, 5_250);
        assert_eq!(stats.alerts_deleted_by_cap, 5_052);
        assert!(
            stats.batches_executed >= 4,
            "expected >= 4 batches for >10k rows, got {}",
            stats.batches_executed
        );
        assert!(
            stats.wal_checkpointed,
            "large prune (>= one batch) must trigger PRAGMA wal_checkpoint(TRUNCATE)"
        );

        let remaining_count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .expect("count remaining events");
        assert_eq!(remaining_count, 100);

        let remaining_ids: Vec<String> = db
            .list_events(200)
            .expect("list remaining")
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert!(remaining_ids.contains(&"expired-protected-details".to_string()));
        assert!(remaining_ids.contains(&"expired-protected-desc".to_string()));
        assert!(remaining_ids.contains(&"rec-5149".to_string()));
        assert!(!remaining_ids.contains(&"rec-0".to_string()));

        drop(db);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ebpf_sensor_cleanup_migration_runs_once_and_respects_references() {
        use aegis_common::ipc::RuleHitDto;

        let tmp_dir = std::env::temp_dir().join(format!("aegis-db-clean-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");

        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");
        let now = Utc::now();

        let finding = FindingEntryDto {
            id: "finding-clean-1".to_string(),
            timestamp: now,
            module: "ebpf_sensor".to_string(),
            severity: "high".to_string(),
            title: "Open finding".to_string(),
            description: "References ebpf-ref-finding-desc".to_string(),
            remediation: "Investigate".to_string(),
        };
        db.upsert_finding(&finding).expect("insert finding");

        let hit = RuleHitDto {
            alert_id: "ebpf-ref-explanation".to_string(),
            rule_id: "test_rule".to_string(),
            description: "test".to_string(),
            severity: "high".to_string(),
            tree_id: 1,
            target_pid: 100,
            target_start_time_ns: 1,
            target_comm: "proc".to_string(),
            target_exe: "/tmp/proc".to_string(),
            target_sha256: None,
            target_rpm: None,
            target_rpm_verified: false,
            score_added: 50,
            cumulative_score: 50.0,
            action: "would_warn".to_string(),
            reason: "test".to_string(),
            promoted_by: None,
            matched_events: Vec::new(),
            lineage: Vec::new(),
        };
        db.insert_alert_explanation(&hit)
            .expect("insert alert explanation");

        // Seed 5,100 unprotected ebpf_sensor rows (> 1 batch) + 3 referenced ebpf_sensor rows + 1 behavior_engine row
        {
            let tx = db.conn.unchecked_transaction().expect("begin seed tx");
            let mut ins = tx
                .prepare(
                    "INSERT INTO events (id, timestamp, source, severity, pid, process_name, summary, details_json)
                     VALUES (?1, ?2, ?3, 'high', 100, 'proc', 's', ?4)",
                )
                .expect("prepare seed insert");

            for i in 0..5_100usize {
                let ts = (now - chrono::Duration::seconds((6000 - i) as i64)).to_rfc3339();
                ins.execute(params![format!("ebpf-raw-{}", i), ts, "ebpf_sensor", "{}"])
                    .expect("insert ebpf_sensor row");
            }
            ins.execute(params![
                "ebpf-ref-finding-details",
                now.to_rfc3339(),
                "ebpf_sensor",
                "{\"finding_id\":\"finding-clean-1\"}"
            ])
            .expect("insert finding-details ref");
            ins.execute(params![
                "ebpf-ref-finding-desc",
                now.to_rfc3339(),
                "ebpf_sensor",
                "{}"
            ])
            .expect("insert finding-desc ref");
            ins.execute(params![
                "ebpf-ref-explanation",
                now.to_rfc3339(),
                "ebpf_sensor",
                "{}"
            ])
            .expect("insert explanation ref");
            ins.execute(params![
                "beh-keep-1",
                now.to_rfc3339(),
                "behavior_engine",
                "{}"
            ])
            .expect("insert behavior row");
            drop(ins);
            tx.commit().expect("commit seed tx");
        }

        // First run deletes all 5,100 unprotected ebpf_sensor rows across >= 2 batches and checkpoints WAL
        let stats1 = db
            .run_ebpf_sensor_cleanup_migration()
            .expect("first cleanup migration run must succeed");
        assert!(!stats1.already_applied);
        assert_eq!(stats1.deleted_rows, 5_100);
        assert!(
            stats1.batches_executed >= 2,
            "expected >= 2 batches for 5,100 rows, got {}",
            stats1.batches_executed
        );
        assert!(stats1.wal_checkpointed);

        let remaining: Vec<String> = db
            .list_events(50)
            .expect("list remaining")
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(remaining.len(), 4);
        assert!(remaining.contains(&"ebpf-ref-finding-details".to_string()));
        assert!(remaining.contains(&"ebpf-ref-finding-desc".to_string()));
        assert!(remaining.contains(&"ebpf-ref-explanation".to_string()));
        assert!(remaining.contains(&"beh-keep-1".to_string()));

        // Insert another ebpf_sensor row and verify second run is a no-op (runs once only)
        db.conn
            .execute(
                "INSERT INTO events (id, timestamp, source, severity, pid, process_name, summary, details_json)
                 VALUES ('ebpf-after-migration', ?1, 'ebpf_sensor', 'info', 100, 'proc', 's', '{}')",
                params![now.to_rfc3339()],
            )
            .expect("insert post-migration row");

        let stats2 = db
            .run_ebpf_sensor_cleanup_migration()
            .expect("second cleanup migration run must succeed as no-op");
        assert!(stats2.already_applied);
        assert_eq!(stats2.deleted_rows, 0);
        assert_eq!(stats2.batches_executed, 0);

        let remaining_after: Vec<String> = db
            .list_events(50)
            .expect("list remaining after second run")
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert!(
            remaining_after.contains(&"ebpf-after-migration".to_string()),
            "second run must not re-delete after migration flag is recorded"
        );

        drop(db);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_alert_explanation_snapshot_capped_at_64kib_with_truncation_marker() {
        use aegis_common::ipc::{LineageHopDto, MatchedEventStepDto, RuleHitDto};

        let tmp_dir = std::env::temp_dir().join(format!("aegis-db-cap-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");

        // Build an oversized RuleHitDto (> 150 KiB)
        let huge_str = "X".repeat(20_000);
        let mut matched_events = Vec::new();
        for i in 0..40u32 {
            matched_events.push(MatchedEventStepDto {
                event_id: format!("ev-{}", i),
                timestamp: Utc::now(),
                event_type: "mprotect_exec".to_string(),
                pid: 1000 + i,
                start_time_ns: 1,
                comm: "noisy".to_string(),
                exe_path: format!("/opt/long/{}/bin", "dir/".repeat(200)),
                exe_sha256: None,
                rpm_package: None,
                rpm_verified: false,
                path: format!("/tmp/{}", "a".repeat(2000)),
                summary: format!("summary-{} {}", i, "S".repeat(2000)),
            });
        }
        let mut lineage = Vec::new();
        for i in 0..40u32 {
            lineage.push(LineageHopDto {
                pid: 2000 + i,
                start_time_ns: 1,
                comm: "hop".to_string(),
                exe_path: format!("/usr/bin/{}", "p".repeat(2000)),
                exe_deleted: false,
                other_mount_ns: false,
                host_inode_matches: true,
                exe_sha256: None,
                rpm_package: None,
                rpm_verified: false,
            });
        }

        let big_hit = RuleHitDto {
            alert_id: "oversized-alert-1".to_string(),
            rule_id: "suspicious_rwx_or_mprotect_exec".to_string(),
            description: huge_str.clone(),
            severity: "high".to_string(),
            tree_id: 1,
            target_pid: 1000,
            target_start_time_ns: 1,
            target_comm: "noisy".to_string(),
            target_exe: "/opt/untrusted/noisy".to_string(),
            target_sha256: None,
            target_rpm: None,
            target_rpm_verified: false,
            score_added: 45,
            cumulative_score: 45.0,
            action: "would_warn".to_string(),
            reason: huge_str,
            promoted_by: None,
            matched_events,
            lineage,
        };

        let raw_uncapped = serde_json::to_string(&big_hit).expect("serialize uncapped");
        assert!(
            raw_uncapped.len() > MAX_ALERT_EXPLANATION_BYTES * 2,
            "test fixture must exceed 64 KiB before capping"
        );

        let capped_json = serialize_capped_alert_explanation(&big_hit, MAX_ALERT_EXPLANATION_BYTES)
            .expect("capped serialization must succeed");
        assert!(
            capped_json.len() <= MAX_ALERT_EXPLANATION_BYTES,
            "capped snapshot must be <= 64 KiB, got {} bytes",
            capped_json.len()
        );
        assert!(
            capped_json.contains(SNAPSHOT_TRUNCATION_MARKER),
            "capped snapshot must include truncation marker"
        );

        db.insert_alert_explanation(&big_hit)
            .expect("insert capped alert explanation");
        let stored_len: i64 = db
            .conn
            .query_row(
                "SELECT length(CAST(explanation_json AS BLOB)) FROM alert_explanations WHERE alert_id = 'oversized-alert-1'",
                [],
                |r| r.get(0),
            )
            .expect("query stored explanation byte length");
        assert!(stored_len as usize <= MAX_ALERT_EXPLANATION_BYTES);

        let loaded = db
            .get_alert_explanation("oversized-alert-1")
            .expect("deserialize stored capped explanation")
            .expect("capped explanation row must exist");
        assert!(loaded.description.contains(SNAPSHOT_TRUNCATION_MARKER));
        assert!(loaded.reason.contains(SNAPSHOT_TRUNCATION_MARKER));

        drop(db);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_jsonl_writer_startup_size_init_permissions_and_rotation() {
        let tmp_dir =
            std::env::temp_dir().join(format!("aegis-jsonl-writer-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let log_path = tmp_dir.join("events.jsonl");

        // Pre-populate events.jsonl so restart size initialization is verified.
        let initial_bytes = vec![b'x'; 400];
        fs::write(&log_path, &initial_bytes).expect("seed existing events.jsonl");

        let mut writer =
            JsonlWriter::open_with_max_bytes(&log_path, 500, 3).expect("open JsonlWriter");
        assert_eq!(
            writer.bytes_written(),
            400,
            "JsonlWriter must initialize bytes_written from existing events.jsonl size"
        );
        let mode = fs::metadata(&log_path)
            .expect("stat events.jsonl")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "events.jsonl permissions must be 0o640");

        let ev1 = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(101),
            Some("curl".to_string()),
            "first buffered event".to_string(),
            serde_json::json!({"seq": 1}),
        );
        writer
            .append_event(&ev1, false)
            .expect("append buffered event 1");
        assert!(writer.bytes_written() > 500);
        writer.flush().expect("flush buffered event 1");

        // Next write sees bytes_written >= 500 and rotates events.jsonl -> events.jsonl.1.
        let ev2 = AegisEvent::new(
            EventSource::EbpfSensor,
            Severity::Info,
            Some(102),
            Some("bash".to_string()),
            "post-rotation event".to_string(),
            serde_json::json!({"seq": 2}),
        );
        writer
            .append_event(&ev2, true)
            .expect("append event 2 triggering rotation");

        let rot1 = tmp_dir.join("events.jsonl.1");
        assert!(rot1.exists(), "rotation must create events.jsonl.1");
        assert!(
            fs::metadata(&rot1).expect("stat .1").len() > 500,
            "rotated .1 must contain pre-rotation data"
        );
        assert!(
            writer.bytes_written() < 500,
            "bytes_written must reset after rotation"
        );
        let rot_mode = fs::metadata(&log_path)
            .expect("stat new events.jsonl")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(rot_mode, 0o640, "rotated events.jsonl permissions must stay 0o640");

        let current_content = fs::read_to_string(&log_path).expect("read active events.jsonl");
        assert!(current_content.contains("post-rotation event"));
        assert!(!current_content.contains("first buffered event"));

        drop(writer);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_audit_runs_sqlite_persistence_and_latest_lookup() {
        let tmp_dir = std::env::temp_dir().join(format!("aegis_db_audit_runs_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");

        let db = Database::open_and_init(&db_path, &log_path, 5, 2).expect("open db");
        let t0 = Utc::now() - chrono::Duration::hours(2);
        let t1 = Utc::now() - chrono::Duration::hours(1);
        let t2 = Utc::now();

        let r_aide_old = AuditRunDto {
            id: "run-aide-1".to_string(),
            tool: "aide".to_string(),
            started_at: t0,
            finished_at: t0,
            status: "warnings".to_string(),
            exit_code: Some(4),
            warnings_count: 2,
            score: None,
            summary: "AIDE detected 2 changes".to_string(),
            details: serde_json::json!({"changed": 2}),
            dry_run: true,
        };
        let r_aide_new = AuditRunDto {
            id: "run-aide-2".to_string(),
            tool: "aide".to_string(),
            started_at: t2,
            finished_at: t2,
            status: "clean".to_string(),
            exit_code: Some(0),
            warnings_count: 0,
            score: None,
            summary: "AIDE clean".to_string(),
            details: serde_json::json!({"changed": 0}),
            dry_run: true,
        };
        let r_lynis = AuditRunDto {
            id: "run-lynis-1".to_string(),
            tool: "lynis".to_string(),
            started_at: t1,
            finished_at: t1,
            status: "clean".to_string(),
            exit_code: Some(0),
            warnings_count: 0,
            score: Some(82),
            summary: "Lynis hardening index 82".to_string(),
            details: serde_json::json!({"hardening_index": 82}),
            dry_run: false,
        };

        db.insert_audit_run(&r_aide_old).unwrap();
        db.insert_audit_run(&r_lynis).unwrap();
        db.insert_audit_run(&r_aide_new).unwrap();

        let history = db.list_audit_runs(10).unwrap();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].id, "run-aide-2");
        assert_eq!(history[1].id, "run-lynis-1");
        assert_eq!(history[2].id, "run-aide-1");

        let latest = db.list_latest_audit_runs().unwrap();
        assert_eq!(latest.len(), 2);
        assert_eq!(latest[0].tool, "aide");
        assert_eq!(latest[0].id, "run-aide-2");
        assert_eq!(latest[0].status, "clean");
        assert!(latest[0].dry_run);
        assert_eq!(latest[1].tool, "lynis");
        assert_eq!(latest[1].score, Some(82));
        assert!(!latest[1].dry_run);

        // Verify finding upsert + clear_findings_for_module lifecycle
        db.upsert_finding(&FindingEntryDto {
            id: "audit-aide-latest".to_string(),
            timestamp: t0,
            module: "audit.aide".to_string(),
            severity: "high".to_string(),
            title: "AIDE drift".to_string(),
            description: "2 files changed".to_string(),
            remediation: "Inspect changes".to_string(),
        })
        .unwrap();
        assert_eq!(db.list_findings().unwrap().len(), 1);
        let cleared = db.clear_findings_for_module("audit.aide").unwrap();
        assert_eq!(cleared, 1);
        assert!(db.list_findings().unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_db_incremental_auto_vacuum_bounded_maintenance_and_vacuum_reclaim() {
        let tmp_dir =
            std::env::temp_dir().join(format!("aegis_db_maint_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();

        // 1. Brand-new database enables `auto_vacuum = INCREMENTAL` automatically and
        //    reclaims freelist pages cleanly via bounded `run_bounded_maintenance`.
        let new_db_path = tmp_dir.join("new.db");
        let new_log_path = tmp_dir.join("new.jsonl");
        let new_db = Database::open_and_init(&new_db_path, &new_log_path, 5, 2).unwrap();
        let st0 = new_db.db_status().unwrap();
        assert_eq!(st0.auto_vacuum_mode, "incremental");

        // Populate and delete enough rows to create real freelist pages.
        let big_blob = "X".repeat(4096);
        for i in 0..80u32 {
            new_db.conn_execute_for_test(
                "INSERT INTO events (id, timestamp, source, severity, summary, details_json) VALUES (?1, ?2, 'behavior_engine', 'high', ?3, '{}')",
                &[&format!("ev-{}", i), "2026-01-01T00:00:00Z", &big_blob],
            );
        }
        new_db.conn_execute_for_test("DELETE FROM events", &[]);
        let st_before = new_db.db_status().unwrap();
        assert!(
            st_before.freelist_count > 0,
            "expected freelist pages after bulk delete"
        );

        let maint = new_db
            .run_bounded_maintenance(DB_INCREMENTAL_VACUUM_PAGES)
            .unwrap();
        assert_eq!(maint.auto_vacuum_mode, 2);
        assert!(maint.incremental_vacuum_ran);
        assert!(maint.optimized);
        assert!(
            maint.freelist_after < maint.freelist_before,
            "incremental_vacuum should reduce freelist ({} -> {})",
            maint.freelist_before,
            maint.freelist_after
        );

        // 2. Legacy DB with `auto_vacuum = 0` (`none`): `vacuum_and_enable_incremental` switches
        //    it to `incremental`, reclaims freelist pages, and shrinks the DB file.
        let legacy_path = tmp_dir.join("legacy.db");
        let legacy_log = tmp_dir.join("legacy.jsonl");
        {
            let raw = Connection::open(&legacy_path).unwrap();
            raw.execute_batch("PRAGMA auto_vacuum = NONE; CREATE TABLE legacy_pad (id INT);")
                .unwrap();
        }
        let legacy_db = Database::open_and_init(&legacy_path, &legacy_log, 5, 2).unwrap();
        assert_eq!(legacy_db.db_status().unwrap().auto_vacuum_mode, "none");
        for i in 0..80u32 {
            legacy_db.conn_execute_for_test(
                "INSERT INTO events (id, timestamp, source, severity, summary, details_json) VALUES (?1, ?2, 'behavior_engine', 'high', ?3, '{}')",
                &[&format!("leg-{}", i), "2026-01-01T00:00:00Z", &big_blob],
            );
        }
        legacy_db.conn_execute_for_test("DELETE FROM events", &[]);
        let report = legacy_db.vacuum_and_enable_incremental(true).unwrap();
        assert_eq!(report.auto_vacuum_mode, "incremental");
        assert!(report.freelist_before > 0);
        assert_eq!(report.freelist_after, 0);
        assert!(report.pages_after < report.pages_before);
        assert!(report.reclaimed_bytes > 0);
        assert!(report.dry_run);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

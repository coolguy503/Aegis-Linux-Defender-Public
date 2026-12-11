//! Stage 7b Btrfs Snapshot & Rollback Manager:
//! - Safe Btrfs filesystem & subvolume root validation (`BTRFS_SUPER_MAGIC`, `st_ino == 256`, matching `f_fsid`)
//! - Fresh-host missing-snapshot-dir parent fallback so `dry-run` accurately probes Btrfs availability
//! - Read-only snapshots only (`btrfs subvolume snapshot -r`) with bounded timeout (kill + reap)
//! - Nested subvolume creation for `btrfs_snapshot_dir` in `enforce` mode so `/home` snapshots never recurse
//! - `statvfs` disk-space guard and incident-preserving retention pruning
//! - Safe `O_NOFOLLOW` + `FICLONE`/atomic-rename single-file restore and read-only full rollback plan
//! - Strict `mode = "dry-run"` zero-mutation contract (never runs `btrfs` mutations or writes files)

use crate::proc_tree::{run_command_with_deadline, CommandDeadlineOutcome};
use aegis_common::config::RansomwareConfig;
use aegis_common::ipc::{RollbackPlanDto, SnapshotEntryDto, SnapshotListDto};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Btrfs filesystem superblock magic (`BTRFS_SUPER_MAGIC = 0x9123683e`).
pub const BTRFS_SUPER_MAGIC_I64: i64 = 0x9123_683e;
/// Inode number of every Btrfs subvolume root (`BTRFS_FIRST_FREE_OBJECTID = 256`).
pub const BTRFS_SUBVOL_ROOT_INO: u64 = 256;
/// Maximum bytes copied in a single chunk during fallback non-reflink file restore.
const RESTORE_COPY_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum file size allowed for single-file restore fallback (4 GiB).
const MAX_RESTORE_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Category of an Aegis-managed read-only Btrfs snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    Periodic,
    Incident,
    Manual,
}

impl SnapshotKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Periodic => "periodic",
            Self::Incident => "incident",
            Self::Manual => "manual",
        }
    }

    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "periodic" => Some(Self::Periodic),
            "incident" => Some(Self::Incident),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Parsed fields from a strictly validated Aegis snapshot name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSnapshotName {
    pub kind: SnapshotKind,
    pub timestamp_compact: String,
    pub created_at_rfc3339: String,
    pub short_id: String,
}

/// Validates an Aegis snapshot name against the strict grammar:
/// `aegis-(periodic|incident|manual)-YYYYMMDDTHHMMSSZ-<8 lowercase hex>`
/// Rejects any path separators, `..`, leading `-`, NULs, whitespace, or unexpected characters.
pub fn parse_snapshot_name(name: &str) -> Option<ParsedSnapshotName> {
    if name.len() > 64 || !name.is_ascii() {
        return None;
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.starts_with('-') {
        return None;
    }
    let rest = name.strip_prefix("aegis-")?;
    let (kind_str, tail) = rest.split_once('-')?;
    let kind = SnapshotKind::from_str_strict(kind_str)?;
    let (ts_str, short_id) = tail.split_once('-')?;

    // Strict `YYYYMMDDTHHMMSSZ` (16 bytes)
    if ts_str.len() != 16 {
        return None;
    }
    let tb = ts_str.as_bytes();
    if tb[8] != b'T' || tb[15] != b'Z' {
        return None;
    }
    if !tb[0..8].iter().all(|b| b.is_ascii_digit())
        || !tb[9..15].iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }

    // Strict 8 lowercase hex digits
    if short_id.len() != 8
        || !short_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }

    let created_at_rfc3339 = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &ts_str[0..4],
        &ts_str[4..6],
        &ts_str[6..8],
        &ts_str[9..11],
        &ts_str[11..13],
        &ts_str[13..15],
    );

    Some(ParsedSnapshotName {
        kind,
        timestamp_compact: ts_str.to_string(),
        created_at_rfc3339,
        short_id: short_id.to_string(),
    })
}

/// Returns `Ok(ParsedSnapshotName)` iff `name` strictly matches Aegis's snapshot naming grammar.
pub fn validate_snapshot_name(name: &str) -> Result<ParsedSnapshotName> {
    parse_snapshot_name(name).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid snapshot name '{}': expected 'aegis-(periodic|incident|manual)-YYYYMMDDTHHMMSSZ-<8hex>'",
            name
        )
    })
}

/// Generates a new strictly-valid snapshot name for `kind` at the current UTC timestamp.
pub fn generate_snapshot_name(kind: SnapshotKind) -> String {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let raw_uuid = Uuid::new_v4().simple().to_string();
    let short_id = &raw_uuid[..8];
    format!("aegis-{}-{}-{}", kind.as_str(), ts, short_id)
}

/// Validates a relative file path inside a snapshot for safe single-file restoration.
/// Rejects empty paths, leading `/`, `..`, `.`, interior NULs, or control characters.
pub fn validate_relative_restore_path(rel_path: &str) -> Result<Vec<String>> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\0')
        || rel_path.bytes().any(|b| b < 0x20)
    {
        bail!("invalid relative restore path '{}'", rel_path);
    }
    let mut parts = Vec::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path component in restore path"))?;
                if s.is_empty() || s == "." || s == ".." {
                    bail!("invalid path component '{}' in restore path", s);
                }
                parts.push(s.to_string());
            }
            _ => bail!(
                "unsafe path component in restore path '{}': only normal relative components allowed",
                rel_path
            ),
        }
    }
    if parts.is_empty() {
        bail!("restore path must contain at least one filename component");
    }
    Ok(parts)
}

/// Low-level directory stat + statfs result used by `FsProbe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStatInfo {
    pub fs_type: i64,
    pub fsid: [i32; 2],
    pub st_ino: u64,
    pub st_dev: u64,
    pub st_uid: u32,
    pub st_mode: u32,
}

/// Disk-space statistics returned by `FsProbe::disk_space`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiskSpaceInfo {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub free_percent: f64,
}

/// Injectable filesystem + `btrfs` binary probe for deterministic offline unit testing.
pub trait FsProbe: Send + Sync {
    /// Opens `path` with `O_DIRECTORY | O_NOFOLLOW` and returns combined `fstat` + `fstatfs` metadata.
    fn stat_dir_nofollow(&self, path: &Path) -> std::io::Result<FsStatInfo>;
    /// Queries free/total space on the filesystem hosting `path` via `statvfs`.
    fn disk_space(&self, path: &Path) -> std::io::Result<DiskSpaceInfo>;
    /// Locates a safe system `btrfs` binary (`/usr/sbin/btrfs` or `/usr/bin/btrfs`).
    fn find_btrfs_bin(&self) -> Option<PathBuf>;
}

/// Production host filesystem probe backed by `libc::open(O_DIRECTORY|O_NOFOLLOW)`, `fstat`,
/// `fstatfs`, and `statvfs`.
#[derive(Debug, Default)]
pub struct RealFsProbe;

impl FsProbe for RealFsProbe {
    fn stat_dir_nofollow(&self, path: &Path) -> std::io::Result<FsStatInfo> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL"))?;
        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(owned.as_raw_fd(), &mut sfs) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fsid: [i32; 2] = unsafe { std::mem::transmute_copy(&sfs.f_fsid) };
        Ok(FsStatInfo {
            fs_type: sfs.f_type as i64,
            fsid,
            st_ino: st.st_ino as u64,
            st_dev: st.st_dev as u64,
            st_uid: st.st_uid,
            st_mode: st.st_mode as u32,
        })
    }

    fn disk_space(&self, path: &Path) -> std::io::Result<DiskSpaceInfo> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL"))?;
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let frsize = if vfs.f_frsize > 0 {
            vfs.f_frsize as u64
        } else {
            vfs.f_bsize as u64
        };
        let total_bytes = (vfs.f_blocks as u64).saturating_mul(frsize);
        let free_bytes = (vfs.f_bavail as u64).saturating_mul(frsize);
        let free_percent = if vfs.f_blocks > 0 {
            ((vfs.f_bavail as f64) * 100.0) / (vfs.f_blocks as f64)
        } else {
            0.0
        };
        Ok(DiskSpaceInfo {
            total_bytes,
            free_bytes,
            free_percent,
        })
    }

    fn find_btrfs_bin(&self) -> Option<PathBuf> {
        for candidate in ["/usr/sbin/btrfs", "/usr/bin/btrfs"] {
            let p = Path::new(candidate);
            if let Ok(canon) = fs::canonicalize(p) {
                if canon.starts_with("/usr/") {
                    if let Ok(meta) = fs::metadata(&canon) {
                        if meta.is_file() {
                            return Some(canon);
                        }
                    }
                }
            }
        }
        None
    }
}

/// Snapshot settings copied from `RansomwareConfig`.
#[derive(Debug, Clone)]
pub struct BtrfsSnapshotSettings {
    pub enabled: bool,
    pub source_subvol: PathBuf,
    pub snapshot_dir: PathBuf,
    pub interval_mins: u64,
    pub max_snapshots: usize,
    pub max_incident_snapshots: usize,
    pub min_free_percent: u8,
    pub min_free_bytes: u64,
    pub command_timeout: Duration,
    pub incident_cooldown_secs: u64,
}

impl From<&RansomwareConfig> for BtrfsSnapshotSettings {
    fn from(cfg: &RansomwareConfig) -> Self {
        Self {
            enabled: cfg.enable_btrfs_snapshots,
            source_subvol: cfg.btrfs_source_subvol.clone(),
            snapshot_dir: cfg.btrfs_snapshot_dir.clone(),
            interval_mins: cfg.btrfs_snapshot_interval_mins,
            max_snapshots: cfg.btrfs_max_snapshots,
            max_incident_snapshots: cfg.btrfs_max_incident_snapshots,
            min_free_percent: cfg.btrfs_min_free_percent,
            min_free_bytes: cfg.btrfs_min_free_bytes,
            command_timeout: Duration::from_secs(cfg.btrfs_command_timeout_secs),
            incident_cooldown_secs: cfg.btrfs_incident_cooldown_secs,
        }
    }
}

/// Outcome of probing whether the host supports Btrfs snapshots for the configured paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtrfsProbeStatus {
    Available {
        btrfs_bin: PathBuf,
        snapshot_dir_exists: bool,
    },
    Unavailable {
        reason: String,
    },
}

impl BtrfsProbeStatus {
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

/// Outcome of creating (or dry-run planning) a read-only Btrfs snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotCreateOutcome {
    pub name: String,
    pub kind: SnapshotKind,
    pub path: PathBuf,
    pub dry_run: bool,
    pub pruned: Vec<String>,
    pub would_prune: Vec<String>,
}

/// Outcome of deleting (or dry-run planning deletion of) a single Btrfs snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotDeleteOutcome {
    pub name: String,
    pub path: PathBuf,
    pub dry_run: bool,
}

/// Outcome of safely restoring a single regular file from a read-only snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotRestoreFileOutcome {
    pub snapshot_name: String,
    pub rel_path: String,
    pub dest_path: PathBuf,
    pub bytes_restored: u64,
    pub used_reflink: bool,
    pub dry_run: bool,
}

/// Pure retention planner returning snapshot names to prune so that at most `target_keep`
/// snapshots remain, pruning oldest `periodic`/`manual` snapshots first while protecting up to
/// `max_incident_snapshots` recent `incident` snapshots.
pub fn plan_retention_prune(
    existing: &[SnapshotEntryDto],
    target_keep: usize,
    max_incident_snapshots: usize,
) -> Vec<String> {
    let mut non_incidents: Vec<(&str, &str)> = Vec::new();
    let mut incidents: Vec<(&str, &str)> = Vec::new();

    for entry in existing {
        let Some(parsed) = parse_snapshot_name(&entry.name) else {
            continue;
        };
        match parsed.kind {
            SnapshotKind::Incident => incidents.push((&entry.created_at, &entry.name)),
            SnapshotKind::Periodic | SnapshotKind::Manual => {
                non_incidents.push((&entry.created_at, &entry.name))
            }
        }
    }

    // Sort oldest-first deterministically by (created_at, name).
    non_incidents.sort_unstable();
    incidents.sort_unstable();

    let mut to_prune = Vec::new();

    // 1. Cap incident snapshots if they exceed `max_incident_snapshots`.
    while incidents.len() > max_incident_snapshots {
        let (_, name) = incidents.remove(0);
        to_prune.push(name.to_string());
    }

    // 2. While total remaining exceeds `target_keep`, prune oldest non-incident first;
    //    only prune oldest incident if no non-incident snapshots remain.
    while non_incidents.len() + incidents.len() > target_keep {
        if !non_incidents.is_empty() {
            let (_, name) = non_incidents.remove(0);
            to_prune.push(name.to_string());
        } else if !incidents.is_empty() {
            let (_, name) = incidents.remove(0);
            to_prune.push(name.to_string());
        } else {
            break;
        }
    }

    to_prune
}

/// Manages safe Btrfs read-only snapshots, disk-space guards, retention, and file restoration.
pub struct BtrfsSnapshotManager {
    probe: Arc<dyn FsProbe>,
}

impl BtrfsSnapshotManager {
    pub fn new() -> Self {
        Self {
            probe: Arc::new(RealFsProbe),
        }
    }

    #[cfg(test)]
    pub fn with_probe(probe: Arc<dyn FsProbe>) -> Self {
        Self { probe }
    }

    /// Probes Btrfs availability, subvolume root identity (`st_ino == 256`), same-filesystem
    /// `f_fsid` match, and `btrfs` CLI presence.
    ///
    /// Fresh-host fallback: if `snapshot_dir` returns `ENOENT`, validates its existing parent
    /// directory via `O_DIRECTORY | O_NOFOLLOW` + `statfs` (`BTRFS_SUPER_MAGIC` + matching
    /// `f_fsid`) so fresh Fedora Btrfs hosts report `Available` even in `dry-run`.
    pub fn probe_host(&self, settings: &BtrfsSnapshotSettings) -> BtrfsProbeStatus {
        let Some(btrfs_bin) = self.probe.find_btrfs_bin() else {
            return BtrfsProbeStatus::Unavailable {
                reason: "btrfs CLI binary (/usr/sbin/btrfs or /usr/bin/btrfs) not found"
                    .to_string(),
            };
        };

        let source_info = match self.probe.stat_dir_nofollow(&settings.source_subvol) {
            Ok(info) => info,
            Err(err) => {
                return BtrfsProbeStatus::Unavailable {
                    reason: format!(
                        "source subvolume '{}' unavailable: {}",
                        settings.source_subvol.display(),
                        err
                    ),
                };
            }
        };

        if source_info.fs_type != BTRFS_SUPER_MAGIC_I64 {
            return BtrfsProbeStatus::Unavailable {
                reason: format!(
                    "source '{}' is not on a Btrfs filesystem (f_type=0x{:x})",
                    settings.source_subvol.display(),
                    source_info.fs_type
                ),
            };
        }

        if source_info.st_ino != BTRFS_SUBVOL_ROOT_INO {
            return BtrfsProbeStatus::Unavailable {
                reason: format!(
                    "source '{}' is not a Btrfs subvolume root (st_ino={}, expected 256)",
                    settings.source_subvol.display(),
                    source_info.st_ino
                ),
            };
        }

        match self.probe.stat_dir_nofollow(&settings.snapshot_dir) {
            Ok(dest_info) => {
                if dest_info.fs_type != BTRFS_SUPER_MAGIC_I64 {
                    return BtrfsProbeStatus::Unavailable {
                        reason: format!(
                            "snapshot_dir '{}' is not on a Btrfs filesystem (f_type=0x{:x})",
                            settings.snapshot_dir.display(),
                            dest_info.fs_type
                        ),
                    };
                }
                if dest_info.fsid != source_info.fsid {
                    return BtrfsProbeStatus::Unavailable {
                        reason: format!(
                            "snapshot_dir '{}' is on a different Btrfs filesystem than '{}'",
                            settings.snapshot_dir.display(),
                            settings.source_subvol.display()
                        ),
                    };
                }
                BtrfsProbeStatus::Available {
                    btrfs_bin,
                    snapshot_dir_exists: true,
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = settings.snapshot_dir.parent() else {
                    return BtrfsProbeStatus::Unavailable {
                        reason: format!(
                            "snapshot_dir '{}' has no valid parent directory",
                            settings.snapshot_dir.display()
                        ),
                    };
                };
                match self.probe.stat_dir_nofollow(parent) {
                    Ok(parent_info) => {
                        if parent_info.fs_type != BTRFS_SUPER_MAGIC_I64 {
                            return BtrfsProbeStatus::Unavailable {
                                reason: format!(
                                    "snapshot_dir parent '{}' is not on a Btrfs filesystem (f_type=0x{:x})",
                                    parent.display(),
                                    parent_info.fs_type
                                ),
                            };
                        }
                        if parent_info.fsid != source_info.fsid {
                            return BtrfsProbeStatus::Unavailable {
                                reason: format!(
                                    "snapshot_dir parent '{}' is on a different Btrfs filesystem than '{}'",
                                    parent.display(),
                                    settings.source_subvol.display()
                                ),
                            };
                        }
                        BtrfsProbeStatus::Available {
                            btrfs_bin,
                            snapshot_dir_exists: false,
                        }
                    }
                    Err(parent_err) => BtrfsProbeStatus::Unavailable {
                        reason: format!(
                            "snapshot_dir parent '{}' unavailable: {}",
                            parent.display(),
                            parent_err
                        ),
                    },
                }
            }
            Err(err) => BtrfsProbeStatus::Unavailable {
                reason: format!(
                    "snapshot_dir '{}' failed safe O_NOFOLLOW validation: {}",
                    settings.snapshot_dir.display(),
                    err
                ),
            },
        }
    }

    /// Verifies free space on the source Btrfs filesystem meets both percentage and byte thresholds.
    pub fn check_disk_space(&self, settings: &BtrfsSnapshotSettings) -> Result<DiskSpaceInfo> {
        let info = self.probe.disk_space(&settings.source_subvol).with_context(|| {
            format!(
                "statvfs failed on '{}'",
                settings.source_subvol.display()
            )
        })?;
        if info.free_percent < settings.min_free_percent as f64 {
            bail!(
                "refusing Btrfs snapshot: free space {:.1}% is below minimum {}%",
                info.free_percent,
                settings.min_free_percent
            );
        }
        if info.free_bytes < settings.min_free_bytes {
            bail!(
                "refusing Btrfs snapshot: free space {} bytes is below minimum {} bytes",
                info.free_bytes,
                settings.min_free_bytes
            );
        }
        Ok(info)
    }

    /// Enumerates strictly-validated Aegis-managed snapshots under `snapshot_dir`, newest-first.
    pub fn list_snapshots(&self, settings: &BtrfsSnapshotSettings) -> SnapshotListDto {
        let probe_status = self.probe_host(settings);
        let btrfs_available = probe_status.is_available();
        let disk = self.probe.disk_space(&settings.source_subvol).ok();
        let snapshots = self.scan_snapshot_dir(settings);

        SnapshotListDto {
            btrfs_available,
            source_subvol: settings.source_subvol.to_string_lossy().into_owned(),
            snapshot_dir: settings.snapshot_dir.to_string_lossy().into_owned(),
            free_bytes: disk.map(|d| d.free_bytes),
            free_percent: disk.map(|d| (d.free_percent * 10.0).round() / 10.0),
            snapshots,
        }
    }

    /// Scans `snapshot_dir` safely (never follows symlinks, ignores unmanaged entries).
    pub fn scan_snapshot_dir(&self, settings: &BtrfsSnapshotSettings) -> Vec<SnapshotEntryDto> {
        if self.probe.stat_dir_nofollow(&settings.snapshot_dir).is_err() {
            return Vec::new();
        }
        let Ok(entries) = fs::read_dir(&settings.snapshot_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            let Some(parsed) = parse_snapshot_name(name) else {
                continue;
            };
            let full_path = settings.snapshot_dir.join(name);
            let Ok(meta) = fs::symlink_metadata(&full_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            out.push(SnapshotEntryDto {
                name: name.to_string(),
                kind: parsed.kind.as_str().to_string(),
                created_at: parsed.created_at_rfc3339,
                path: full_path.to_string_lossy().into_owned(),
                read_only: true,
            });
        }
        // Newest-first for operator listing
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.name.cmp(&a.name))
        });
        out
    }

    /// Creates a read-only Btrfs snapshot (or simulates cleanly with ZERO mutations in `dry_run`).
    pub fn create_snapshot(
        &self,
        settings: &BtrfsSnapshotSettings,
        kind: SnapshotKind,
        explicit_name: Option<&str>,
        dry_run: bool,
    ) -> Result<SnapshotCreateOutcome> {
        let (btrfs_bin, snapshot_dir_exists) = match self.probe_host(settings) {
            BtrfsProbeStatus::Available {
                btrfs_bin,
                snapshot_dir_exists,
            } => (btrfs_bin, snapshot_dir_exists),
            BtrfsProbeStatus::Unavailable { reason } => {
                bail!("Btrfs snapshots unavailable: {}", reason);
            }
        };

        let _space = self.check_disk_space(settings)?;

        let name = match explicit_name {
            Some(n) => {
                validate_snapshot_name(n)?;
                n.to_string()
            }
            None => generate_snapshot_name(kind),
        };
        let dest_path = settings.snapshot_dir.join(&name);

        let existing = self.scan_snapshot_dir(settings);
        let max_keep_before_new = settings.max_snapshots.saturating_sub(1);
        let max_inc_before_new = if kind == SnapshotKind::Incident {
            settings.max_incident_snapshots.saturating_sub(1)
        } else {
            settings.max_incident_snapshots
        };
        let prune_candidates =
            plan_retention_prune(&existing, max_keep_before_new, max_inc_before_new);

        if dry_run {
            return Ok(SnapshotCreateOutcome {
                name,
                kind,
                path: dest_path,
                dry_run: true,
                pruned: Vec::new(),
                would_prune: prune_candidates,
            });
        }

        // Enforce mode: ensure `snapshot_dir` exists as a nested Btrfs subvolume (mode 0o700)
        // so snapshots of `source_subvol` stop at the subvolume boundary and never recurse.
        if !snapshot_dir_exists {
            self.ensure_snapshot_dir_subvolume_enforce(&btrfs_bin, settings)?;
        }

        let src_str = settings.source_subvol.to_string_lossy();
        let dst_str = dest_path.to_string_lossy();
        run_btrfs_command(
            &btrfs_bin,
            &["subvolume", "snapshot", "-r", "--", &src_str, &dst_str],
            settings.command_timeout,
        )
        .with_context(|| {
            format!(
                "btrfs read-only snapshot failed for {} -> {}",
                settings.source_subvol.display(),
                dest_path.display()
            )
        })?;

        info!(
            snapshot = %name,
            kind = kind.as_str(),
            dest = %dest_path.display(),
            "created read-only Btrfs snapshot"
        );

        // Retention pruning runs after the new snapshot succeeds so we never reduce coverage on failure.
        let mut pruned = Vec::new();
        for old_name in prune_candidates {
            match self.delete_snapshot_enforce(&btrfs_bin, settings, &old_name) {
                Ok(()) => pruned.push(old_name),
                Err(err) => {
                    warn!(
                        snapshot = %old_name,
                        error = %err,
                        "failed to prune expired Btrfs snapshot; continuing"
                    );
                }
            }
        }

        Ok(SnapshotCreateOutcome {
            name,
            kind,
            path: dest_path,
            dry_run: false,
            pruned,
            would_prune: Vec::new(),
        })
    }

    fn ensure_snapshot_dir_subvolume_enforce(
        &self,
        btrfs_bin: &Path,
        settings: &BtrfsSnapshotSettings,
    ) -> Result<()> {
        let dir_str = settings.snapshot_dir.to_string_lossy();
        let create_res = run_btrfs_command(
            btrfs_bin,
            &["subvolume", "create", "--", &dir_str],
            settings.command_timeout,
        );

        match create_res {
            Ok(()) => {
                debug!(
                    dir = %settings.snapshot_dir.display(),
                    "created nested Btrfs subvolume for snapshots"
                );
            }
            Err(err) => {
                // Safe fallback only if `snapshot_dir` already exists as a non-symlink dir on Btrfs.
                match self.probe.stat_dir_nofollow(&settings.snapshot_dir) {
                    Ok(info) if info.fs_type == BTRFS_SUPER_MAGIC_I64 => {
                        let is_root = unsafe { libc::geteuid() } == 0;
                        if is_root && info.st_uid != 0 {
                            bail!(
                                "existing snapshot_dir '{}' is not owned by root (uid={})",
                                settings.snapshot_dir.display(),
                                info.st_uid
                            );
                        }
                    }
                    _ => return Err(err).context("failed to create nested Btrfs snapshot subvolume"),
                }
            }
        }

        // Enforce 0o700 permissions on an `O_DIRECTORY | O_NOFOLLOW` fd (zero symlink race).
        let c_dir = CString::new(settings.snapshot_dir.as_os_str().as_bytes())
            .context("snapshot_dir contains NUL")?;
        let raw_fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let _ = unsafe { libc::fchmod(owned.as_raw_fd(), 0o700) };
        }
        Ok(())
    }

    fn delete_snapshot_enforce(
        &self,
        btrfs_bin: &Path,
        settings: &BtrfsSnapshotSettings,
        name: &str,
    ) -> Result<()> {
        validate_snapshot_name(name)?;
        let target = settings.snapshot_dir.join(name);
        // Verify non-symlink directory inside `snapshot_dir` before calling btrfs delete.
        let meta = fs::symlink_metadata(&target)
            .with_context(|| format!("snapshot '{}' not found", target.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "refusing to delete '{}': not a non-symlink snapshot directory",
                target.display()
            );
        }
        let target_str = target.to_string_lossy();
        run_btrfs_command(
            btrfs_bin,
            &["subvolume", "delete", "--", &target_str],
            settings.command_timeout,
        )
        .with_context(|| format!("btrfs subvolume delete failed for '{}'", target.display()))
    }

    /// Deletes a single validated Aegis snapshot (or simulates cleanly with ZERO mutations in `dry_run`).
    pub fn delete_snapshot(
        &self,
        settings: &BtrfsSnapshotSettings,
        name: &str,
        dry_run: bool,
    ) -> Result<SnapshotDeleteOutcome> {
        validate_snapshot_name(name)?;
        let btrfs_bin = match self.probe_host(settings) {
            BtrfsProbeStatus::Available { btrfs_bin, .. } => btrfs_bin,
            BtrfsProbeStatus::Unavailable { reason } => {
                bail!("Btrfs snapshots unavailable: {}", reason);
            }
        };
        let target = settings.snapshot_dir.join(name);
        let meta = fs::symlink_metadata(&target)
            .with_context(|| format!("snapshot '{}' does not exist", name))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("refusing to delete '{}': not a valid snapshot directory", name);
        }

        if dry_run {
            return Ok(SnapshotDeleteOutcome {
                name: name.to_string(),
                path: target,
                dry_run: true,
            });
        }

        self.delete_snapshot_enforce(&btrfs_bin, settings, name)?;
        Ok(SnapshotDeleteOutcome {
            name: name.to_string(),
            path: target,
            dry_run: false,
        })
    }

    /// Safely restores a single regular file from a read-only snapshot into `source_subvol` using
    /// component-by-component `O_DIRECTORY | O_NOFOLLOW` traversal, `O_NOFOLLOW` file opens,
    /// CoW `FICLONE` reflink (with streaming fallback), and atomic `renameat`.
    /// Performs ZERO filesystem writes when `dry_run == true`.
    pub fn restore_file_from_snapshot(
        &self,
        settings: &BtrfsSnapshotSettings,
        snapshot_name: &str,
        rel_path: &str,
        dry_run: bool,
    ) -> Result<SnapshotRestoreFileOutcome> {
        validate_snapshot_name(snapshot_name)?;
        let components = validate_relative_restore_path(rel_path)?;
        let (dir_components, file_name) = components.split_at(components.len() - 1);
        let file_name = &file_name[0];

        let snap_root = settings.snapshot_dir.join(snapshot_name);
        let src_dir_fd = open_dir_chain_nofollow(&snap_root, dir_components).with_context(|| {
            format!(
                "failed to traverse snapshot '{}' path '{}' safely",
                snapshot_name, rel_path
            )
        })?;
        let c_fname = CString::new(file_name.as_str()).context("filename contains NUL")?;
        let src_raw_fd = unsafe {
            libc::openat(
                src_dir_fd.as_raw_fd(),
                c_fname.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if src_raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            bail!(
                "failed to open snapshot file '{}/{}' safely (O_NOFOLLOW): {}",
                snapshot_name,
                rel_path,
                err
            );
        }
        let src_fd = unsafe { OwnedFd::from_raw_fd(src_raw_fd) };
        let mut src_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(src_fd.as_raw_fd(), &mut src_st) } != 0 {
            bail!("fstat failed on snapshot source file '{}'", rel_path);
        }
        if (src_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing to restore '{}': source in snapshot is not a regular file",
                rel_path
            );
        }
        let file_size = src_st.st_size.max(0) as u64;
        if file_size > MAX_RESTORE_FILE_BYTES {
            bail!(
                "refusing to restore '{}': file size {} exceeds safety cap",
                rel_path,
                file_size
            );
        }

        // Traverse destination parent directory under `source_subvol` strictly with `O_NOFOLLOW`.
        let dst_dir_fd = open_dir_chain_nofollow(&settings.source_subvol, dir_components)
            .with_context(|| {
                format!(
                    "destination parent directory for '{}' under '{}' is missing or unsafe",
                    rel_path,
                    settings.source_subvol.display()
                )
            })?;

        // If destination target already exists, refuse if it is a symlink or directory.
        let mut dst_existing: libc::stat = unsafe { std::mem::zeroed() };
        let fstat_rc = unsafe {
            libc::fstatat(
                dst_dir_fd.as_raw_fd(),
                c_fname.as_ptr(),
                &mut dst_existing,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if fstat_rc == 0 && (dst_existing.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!(
                "refusing to overwrite non-regular destination '{}' (symlink/directory)",
                rel_path
            );
        }

        let dest_path = settings.source_subvol.join(rel_path);
        if dry_run {
            return Ok(SnapshotRestoreFileOutcome {
                snapshot_name: snapshot_name.to_string(),
                rel_path: rel_path.to_string(),
                dest_path,
                bytes_restored: file_size,
                used_reflink: false,
                dry_run: true,
            });
        }

        // Stage into a sibling temp file with O_CREAT | O_EXCL | O_NOFOLLOW, clone/copy, fsync, atomic renameat.
        let tmp_name = format!(".aegis-restore-{}.tmp", Uuid::new_v4().simple());
        let c_tmp = CString::new(tmp_name.as_str()).context("temp filename NUL")?;
        let mode_bits = (src_st.st_mode & 0o7777) as libc::c_uint;

        let tmp_raw_fd = unsafe {
            libc::openat(
                dst_dir_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode_bits,
            )
        };
        if tmp_raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            bail!("failed to create staging file for restore: {}", err);
        }
        let tmp_fd = unsafe { OwnedFd::from_raw_fd(tmp_raw_fd) };

        let clone_and_sync = || -> Result<(u64, bool)> {
            // 1. Try instant CoW Btrfs reflink (`FICLONE`).
            let ficlone_rc = unsafe {
                libc::ioctl(
                    tmp_fd.as_raw_fd(),
                    libc::FICLONE,
                    src_fd.as_raw_fd() as libc::c_int,
                )
            };
            let (copied, used_reflink) = if ficlone_rc == 0 {
                (file_size, true)
            } else {
                let n = copy_fd_bounded(src_fd.as_raw_fd(), tmp_fd.as_raw_fd(), file_size)?;
                (n, false)
            };

            let _ = unsafe { libc::fchmod(tmp_fd.as_raw_fd(), src_st.st_mode & 0o7777) };
            if unsafe { libc::geteuid() } == 0 {
                let _ = unsafe { libc::fchown(tmp_fd.as_raw_fd(), src_st.st_uid, src_st.st_gid) };
            }
            if unsafe { libc::fsync(tmp_fd.as_raw_fd()) } != 0 {
                let err = std::io::Error::last_os_error();
                bail!("fsync failed on restored staging file: {}", err);
            }
            Ok((copied, used_reflink))
        };

        let (bytes_restored, used_reflink) = match clone_and_sync() {
            Ok(res) => res,
            Err(err) => {
                drop(tmp_fd);
                unsafe {
                    libc::unlinkat(dst_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
                }
                return Err(err);
            }
        };
        drop(tmp_fd);

        let rename_rc = unsafe {
            libc::renameat(
                dst_dir_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                dst_dir_fd.as_raw_fd(),
                c_fname.as_ptr(),
            )
        };
        if rename_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dst_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            bail!("atomic renameat failed restoring '{}': {}", rel_path, err);
        }

        Ok(SnapshotRestoreFileOutcome {
            snapshot_name: snapshot_name.to_string(),
            rel_path: rel_path.to_string(),
            dest_path,
            bytes_restored,
            used_reflink,
            dry_run: false,
        })
    }

    /// Generates an explicit, read-only step-by-step full-subvolume recovery plan for `snapshot_name`.
    /// Never mutates a live mounted subvolume.
    pub fn build_rollback_plan(
        &self,
        settings: &BtrfsSnapshotSettings,
        snapshot_name: &str,
    ) -> Result<RollbackPlanDto> {
        validate_snapshot_name(snapshot_name)?;
        let snap_path = settings.snapshot_dir.join(snapshot_name);
        let meta = fs::symlink_metadata(&snap_path)
            .with_context(|| format!("snapshot '{}' not found under {}", snapshot_name, settings.snapshot_dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("'{}' is not a valid non-symlink snapshot directory", snapshot_name);
        }

        let src = settings.source_subvol.to_string_lossy();
        let snap = snap_path.to_string_lossy();
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");

        Ok(RollbackPlanDto {
            snapshot_name: snapshot_name.to_string(),
            snapshot_path: snap.into_owned(),
            source_subvol: src.into_owned(),
            read_only: true,
            warning: "Full subvolume rollback is NEVER executed automatically on a live mounted /home. Review and run these commands from a TTY/rescue environment after terminating any compromised processes.".to_string(),
            steps: vec![
                "1. Log out of your graphical session and switch to a root TTY (or Fedora Live/rescue environment).".to_string(),
                format!("2. Mount the top-level Btrfs volume (subvolid=5), e.g.: sudo mkdir -p /mnt/btrfs-root && sudo mount -o subvolid=5 <BTRFS_DEVICE> /mnt/btrfs-root"),
                format!("3. Move the compromised subvolume aside for forensics: sudo mv /mnt/btrfs-root/home /mnt/btrfs-root/home.compromised-{}", ts),
                format!("4. Create a writable replacement subvolume from the clean read-only snapshot: sudo btrfs subvolume snapshot /mnt/btrfs-root/home.compromised-{}/.aegis-snapshots/{} /mnt/btrfs-root/home", ts, snapshot_name),
                "5. Verify ownership and SELinux contexts if needed (restorecon -Rv /mnt/btrfs-root/home), then unmount /mnt/btrfs-root and reboot.".to_string(),
                format!("6. Alternatively, for targeted recovery without full rollback, run: aegisctl snapshot restore-file {} <relative/path>", snapshot_name),
            ],
        })
    }
}

/// Traverses `root` followed by `dir_components` strictly via `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
fn open_dir_chain_nofollow(root: &Path, dir_components: &[String]) -> Result<OwnedFd> {
    let c_root = CString::new(root.as_os_str().as_bytes()).context("root path contains NUL")?;
    let raw_root = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_root < 0 {
        let err = std::io::Error::last_os_error();
        bail!(
            "failed to open root directory '{}' safely (O_DIRECTORY|O_NOFOLLOW): {}",
            root.display(),
            err
        );
    }
    let mut current = unsafe { OwnedFd::from_raw_fd(raw_root) };

    for seg in dir_components {
        let c_seg = CString::new(seg.as_str()).context("directory segment contains NUL")?;
        let next_raw = unsafe {
            libc::openat(
                current.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            bail!(
                "failed to open directory component '{}' safely (O_DIRECTORY|O_NOFOLLOW): {}",
                seg,
                err
            );
        }
        current = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    Ok(current)
}

fn copy_fd_bounded(src_fd: RawFd, dst_fd: RawFd, max_bytes: u64) -> Result<u64> {
    let mut buf = vec![0u8; RESTORE_COPY_CHUNK_BYTES];
    let mut total = 0u64;
    let mut offset = 0i64;

    loop {
        let rc = unsafe {
            libc::pread(
                src_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                offset as libc::off_t,
            )
        };
        if rc == 0 {
            break;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            bail!("pread failed during file restore: {}", err);
        }
        let n = rc as usize;
        total = total.saturating_add(n as u64);
        if total > max_bytes.saturating_add(RESTORE_COPY_CHUNK_BYTES as u64) {
            bail!("source file grew beyond safety bound during restore");
        }
        offset += n as i64;

        let mut written = 0usize;
        while written < n {
            let wrc = unsafe {
                libc::write(
                    dst_fd,
                    buf.as_ptr().add(written) as *const libc::c_void,
                    n - written,
                )
            };
            if wrc > 0 {
                written += wrc as usize;
            } else if wrc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                bail!("write failed during file restore: {}", err);
            } else {
                bail!("write returned 0 bytes during file restore");
            }
        }
    }

    Ok(total)
}

/// Runs `btrfs` with fixed argv (zero shell) under a bounded timeout (kill + reap on hang).
fn run_btrfs_command(btrfs_bin: &Path, args: &[&str], timeout: Duration) -> Result<()> {
    let bin_str = btrfs_bin.to_string_lossy();
    let deadline = Instant::now() + timeout;
    match run_command_with_deadline(&bin_str, args, deadline) {
        CommandDeadlineOutcome::Completed { success: true, .. } => Ok(()),
        CommandDeadlineOutcome::Completed {
            success: false,
            stdout,
        } => {
            let detail = String::from_utf8_lossy(&stdout).trim().to_string();
            if detail.is_empty() {
                bail!("btrfs {:?} exited with non-zero status", args);
            }
            bail!("btrfs {:?} failed: {}", args, detail);
        }
        CommandDeadlineOutcome::TimedOut => {
            bail!(
                "btrfs {:?} timed out after {}ms (killed and reaped)",
                args,
                timeout.as_millis()
            );
        }
        CommandDeadlineOutcome::SpawnFailed => {
            bail!("failed to spawn btrfs binary '{}'", bin_str);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct MockFsProbe {
        dirs: HashMap<PathBuf, FsStatInfo>,
        space: DiskSpaceInfo,
        btrfs_bin: Option<PathBuf>,
    }

    impl FsProbe for MockFsProbe {
        fn stat_dir_nofollow(&self, path: &Path) -> std::io::Result<FsStatInfo> {
            if let Some(info) = self.dirs.get(path) {
                return Ok(*info);
            }
            // Fall back to real symlink check if path exists on disk and wasn't explicitly mocked.
            Err(std::io::Error::from_raw_os_error(libc::ENOENT))
        }

        fn disk_space(&self, _path: &Path) -> std::io::Result<DiskSpaceInfo> {
            Ok(self.space)
        }

        fn find_btrfs_bin(&self) -> Option<PathBuf> {
            self.btrfs_bin.clone()
        }
    }

    fn btrfs_dir_info(fsid: [i32; 2], ino: u64) -> FsStatInfo {
        FsStatInfo {
            fs_type: BTRFS_SUPER_MAGIC_I64,
            fsid,
            st_ino: ino,
            st_dev: 42,
            st_uid: 0,
            st_mode: (libc::S_IFDIR | 0o700) as u32,
        }
    }

    #[test]
    fn test_btrfs_probe_available_vs_ext4_graceful_degradation_and_low_space_refusal() {
        let mut settings = BtrfsSnapshotSettings::from(&RansomwareConfig::default());
        settings.source_subvol = PathBuf::from("/home");
        settings.snapshot_dir = PathBuf::from("/home/.aegis-snapshots");

        let ok_space = DiskSpaceInfo {
            total_bytes: 100 * 1024 * 1024 * 1024,
            free_bytes: 40 * 1024 * 1024 * 1024,
            free_percent: 40.0,
        };

        // 1. Fresh-host Btrfs fallback: `/home/.aegis-snapshots` does NOT exist yet (`ENOENT`),
        //    so probe validates parent `/home` (BTRFS_SUPER_MAGIC, matching fsid) -> Available!
        let mut dirs = HashMap::new();
        dirs.insert(PathBuf::from("/home"), btrfs_dir_info([1, 2], 256));
        let mgr_fresh = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: dirs.clone(),
            space: ok_space,
            btrfs_bin: Some(PathBuf::from("/usr/sbin/btrfs")),
        }));
        assert_eq!(
            mgr_fresh.probe_host(&settings),
            BtrfsProbeStatus::Available {
                btrfs_bin: PathBuf::from("/usr/sbin/btrfs"),
                snapshot_dir_exists: false,
            }
        );

        // 2. Existing snapshot_dir on same Btrfs fsid -> Available (snapshot_dir_exists = true).
        dirs.insert(
            PathBuf::from("/home/.aegis-snapshots"),
            btrfs_dir_info([1, 2], 256),
        );
        let mgr_ok = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: dirs.clone(),
            space: ok_space,
            btrfs_bin: Some(PathBuf::from("/usr/sbin/btrfs")),
        }));
        assert!(mgr_ok.probe_host(&settings).is_available());

        // 3. Different Btrfs fsid -> Unavailable.
        let mut diff_fsid = HashMap::new();
        diff_fsid.insert(PathBuf::from("/home"), btrfs_dir_info([1, 2], 256));
        diff_fsid.insert(
            PathBuf::from("/home/.aegis-snapshots"),
            btrfs_dir_info([9, 9], 256),
        );
        let mgr_diff = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: diff_fsid,
            space: ok_space,
            btrfs_bin: Some(PathBuf::from("/usr/sbin/btrfs")),
        }));
        assert!(!mgr_diff.probe_host(&settings).is_available());

        // 4. ext4 host -> graceful Unavailable.
        let mut ext4_dirs = HashMap::new();
        ext4_dirs.insert(
            PathBuf::from("/home"),
            FsStatInfo {
                fs_type: 0xEF53, // EXT4_SUPER_MAGIC
                fsid: [1, 2],
                st_ino: 2,
                st_dev: 10,
                st_uid: 0,
                st_mode: (libc::S_IFDIR | 0o755) as u32,
            },
        );
        let mgr_ext4 = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: ext4_dirs,
            space: ok_space,
            btrfs_bin: Some(PathBuf::from("/usr/sbin/btrfs")),
        }));
        assert!(!mgr_ext4.probe_host(&settings).is_available());
        assert!(!mgr_ext4.list_snapshots(&settings).btrfs_available);

        // 5. Source not a subvolume root (`st_ino != 256`) -> Unavailable.
        let mut non_subvol = HashMap::new();
        non_subvol.insert(PathBuf::from("/home"), btrfs_dir_info([1, 2], 9999));
        let mgr_non_sub = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: non_subvol,
            space: ok_space,
            btrfs_bin: Some(PathBuf::from("/usr/sbin/btrfs")),
        }));
        assert!(!mgr_non_sub.probe_host(&settings).is_available());

        // 6. Missing btrfs binary -> Unavailable.
        let mgr_nobin = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: dirs.clone(),
            space: ok_space,
            btrfs_bin: None,
        }));
        assert!(!mgr_nobin.probe_host(&settings).is_available());

        // 7. Low free percentage (< 15%) AND low free bytes (< 4 GiB) both refused.
        let mgr_low_pct = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: dirs.clone(),
            space: DiskSpaceInfo {
                total_bytes: 100 * 1024 * 1024 * 1024,
                free_bytes: 10 * 1024 * 1024 * 1024,
                free_percent: 10.0,
            },
            btrfs_bin: Some(PathBuf::from("/usr/sbin/btrfs")),
        }));
        assert!(mgr_low_pct.check_disk_space(&settings).is_err());

        let mgr_low_bytes = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs,
            space: DiskSpaceInfo {
                total_bytes: 4 * 1024 * 1024 * 1024,
                free_bytes: 2 * 1024 * 1024 * 1024,
                free_percent: 50.0,
            },
            btrfs_bin: Some(PathBuf::from("/usr/sbin/btrfs")),
        }));
        assert!(mgr_low_bytes.check_disk_space(&settings).is_err());
    }

    #[test]
    fn test_snapshot_name_validation_traversal_rejection_and_retention_protects_incidents() {
        let valid_p = "aegis-periodic-20261129T120000Z-abcdef01";
        let valid_i = "aegis-incident-20261129T120500Z-12345678";
        let valid_m = "aegis-manual-20261129T121000Z-deadbeef";
        assert!(validate_snapshot_name(valid_p).is_ok());
        assert!(validate_snapshot_name(valid_i).is_ok());
        assert!(validate_snapshot_name(valid_m).is_ok());

        for bad in [
            "",
            "../etc/passwd",
            "aegis-periodic-20261129T120000Z-abcdef01/sub",
            "-r",
            "aegis-evil-20261129T120000Z-abcdef01",
            "aegis-periodic-20261129T120000Z-ABCDEF01", // uppercase hex rejected
            "aegis-periodic-20261129T120000Z-abc",      // short hex rejected
            "aegis-periodic-20261129X120000Z-abcdef01", // missing T
            "user-manual-backup",
        ] {
            assert!(
                validate_snapshot_name(bad).is_err(),
                "expected invalid snapshot name '{}' to be rejected",
                bad
            );
        }

        // Relative restore path validation rejects traversal and absolute paths.
        assert!(validate_relative_restore_path("alice/Documents/budget.xlsx").is_ok());
        for bad_rel in [
            "",
            "/etc/shadow",
            "../root/.ssh/id_rsa",
            "alice/../../etc/passwd",
            "./alice/doc.txt",
            "alice/bad\nfile",
        ] {
            assert!(
                validate_relative_restore_path(bad_rel).is_err(),
                "expected bad restore path '{}' to be rejected",
                bad_rel
            );
        }

        // Retention: 4 periodic + 3 incident; keep max 4 total, protect up to 3 incidents ->
        // MUST prune 3 oldest periodic snapshots and keep ALL 3 incident snapshots + 1 newest periodic!
        let make_entry = |name: &str, ts: &str, kind: &str| SnapshotEntryDto {
            name: name.to_string(),
            kind: kind.to_string(),
            created_at: ts.to_string(),
            path: format!("/home/.aegis-snapshots/{}", name),
            read_only: true,
        };
        let existing = vec![
            make_entry(
                "aegis-periodic-20261129T010000Z-00000001",
                "2026-11-29T01:00:00Z",
                "periodic",
            ),
            make_entry(
                "aegis-incident-20261129T013000Z-00000002",
                "2026-11-29T01:30:00Z",
                "incident",
            ),
            make_entry(
                "aegis-periodic-20261129T020000Z-00000003",
                "2026-11-29T02:00:00Z",
                "periodic",
            ),
            make_entry(
                "aegis-incident-20261129T023000Z-00000004",
                "2026-11-29T02:30:00Z",
                "incident",
            ),
            make_entry(
                "aegis-periodic-20261129T030000Z-00000005",
                "2026-11-29T03:00:00Z",
                "periodic",
            ),
            make_entry(
                "aegis-incident-20261129T033000Z-00000006",
                "2026-11-29T03:30:00Z",
                "incident",
            ),
            make_entry(
                "aegis-periodic-20261129T040000Z-00000007",
                "2026-11-29T04:00:00Z",
                "periodic",
            ),
            // Unmanaged directory entry must NEVER be pruned
            make_entry("custom-user-snap", "2020-01-01T00:00:00Z", "manual"),
        ];

        let pruned = plan_retention_prune(&existing, 4, 3);
        assert_eq!(
            pruned,
            vec![
                "aegis-periodic-20261129T010000Z-00000001",
                "aegis-periodic-20261129T020000Z-00000003",
                "aegis-periodic-20261129T030000Z-00000005",
            ]
        );
    }

    #[test]
    fn test_snapshot_dry_run_zero_mutations_vs_enforce_readonly_create_timeout_and_safe_file_restore()
    {
        let base = std::env::temp_dir().join(format!("aegis_btrfs_test_{}", Uuid::new_v4()));
        let source_subvol = base.join("home");
        let snapshot_dir = source_subvol.join(".aegis-snapshots");
        let user_docs = source_subvol.join("alice/Documents");
        fs::create_dir_all(&user_docs).unwrap();
        let victim_file = user_docs.join("report.txt");
        fs::write(&victim_file, b"original clean user document\n").unwrap();

        let log_file = base.join("btrfs_invocations.log");
        let mock_btrfs = base.join("mock_btrfs.py");
        fs::write(
            &mock_btrfs,
            format!(
                r#"#!/usr/bin/python3
import os, shutil, sys
log_path = {log:?}
args = sys.argv[1:]
with open(log_path, "a", encoding="utf-8") as f:
    f.write(" ".join(args) + "\n")
if args[:3] == ["subvolume", "create", "--"]:
    os.makedirs(args[3], exist_ok=True)
    sys.exit(0)
if args[:4] == ["subvolume", "snapshot", "-r", "--"]:
    src, dst = args[4], args[5]
    os.makedirs(dst, exist_ok=True)
    # Copy user subtree (excluding .aegis-snapshots like Btrfs subvol boundary)
    for name in os.listdir(src):
        if name == ".aegis-snapshots":
            continue
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if os.path.isdir(s):
            shutil.copytree(s, d)
        else:
            shutil.copy2(s, d)
    sys.exit(0)
if args[:3] == ["subvolume", "delete", "--"]:
    shutil.rmtree(args[3])
    sys.exit(0)
sys.exit(1)
"#,
                log = log_file.to_string_lossy().to_string()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_btrfs, fs::Permissions::from_mode(0o755)).unwrap();

        let mut settings = BtrfsSnapshotSettings::from(&RansomwareConfig::default());
        settings.source_subvol = source_subvol.clone();
        settings.snapshot_dir = snapshot_dir.clone();
        settings.max_snapshots = 2;
        settings.max_incident_snapshots = 1;

        let ok_space = DiskSpaceInfo {
            total_bytes: 100 * 1024 * 1024 * 1024,
            free_bytes: 40 * 1024 * 1024 * 1024,
            free_percent: 40.0,
        };

        // 1. DRY-RUN: `snapshot_dir` does not exist yet -> fresh-host parent fallback succeeds,
        //    ZERO `btrfs` invocations, ZERO directories/snapshots created!
        let mut dirs = HashMap::new();
        dirs.insert(source_subvol.clone(), btrfs_dir_info([7, 8], 256));
        let mgr_dry = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: dirs.clone(),
            space: ok_space,
            btrfs_bin: Some(mock_btrfs.clone()),
        }));
        let dry_res = mgr_dry
            .create_snapshot(&settings, SnapshotKind::Periodic, None, true)
            .expect("dry-run snapshot planning must succeed");
        assert!(dry_res.dry_run);
        assert!(!snapshot_dir.exists(), "dry-run must NEVER create snapshot_dir");
        assert!(!log_file.exists(), "dry-run must NEVER invoke btrfs");

        // 2. ENFORCE: creates nested subvolume `snapshot_dir`, creates read-only snapshot `-r`,
        //    and enforces `0o700` on `snapshot_dir`.
        let enf_res = mgr_dry
            .create_snapshot(&settings, SnapshotKind::Periodic, None, false)
            .expect("enforce snapshot creation must succeed");
        assert!(!enf_res.dry_run);
        assert!(snapshot_dir.is_dir());
        assert!(enf_res.path.is_dir());
        let logged = fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains("subvolume create --"));
        assert!(logged.contains("subvolume snapshot -r --"));

        // Update mock dirs now that snapshot_dir exists on disk.
        dirs.insert(snapshot_dir.clone(), btrfs_dir_info([7, 8], 256));
        let mgr_live = BtrfsSnapshotManager::with_probe(Arc::new(MockFsProbe {
            dirs: dirs.clone(),
            space: ok_space,
            btrfs_bin: Some(mock_btrfs.clone()),
        }));

        // 3. Rollback plan is read-only and references the exact snapshot name.
        let plan = mgr_live
            .build_rollback_plan(&settings, &enf_res.name)
            .expect("rollback plan must succeed");
        assert_eq!(plan.snapshot_name, enf_res.name);
        assert!(plan.read_only);
        assert!(plan.steps.iter().any(|s| s.contains(&enf_res.name)));

        // 4. Simulate ransomware corrupting `report.txt`, verify dry-run restore does NOT touch disk,
        //    then enforce restore restores original bytes atomically!
        fs::write(&victim_file, b"ENCRYPTED_GARBAGE_BYTES").unwrap();
        let dry_restore = mgr_live
            .restore_file_from_snapshot(&settings, &enf_res.name, "alice/Documents/report.txt", true)
            .expect("dry-run file restore must succeed");
        assert!(dry_restore.dry_run);
        assert_eq!(fs::read(&victim_file).unwrap(), b"ENCRYPTED_GARBAGE_BYTES");

        let live_restore = mgr_live
            .restore_file_from_snapshot(
                &settings,
                &enf_res.name,
                "alice/Documents/report.txt",
                false,
            )
            .expect("enforce file restore must succeed");
        assert!(!live_restore.dry_run);
        assert_eq!(
            fs::read(&victim_file).unwrap(),
            b"original clean user document\n"
        );

        // 5. Symlink destination MUST be refused on file restore.
        let sym_target = user_docs.join("evil_link.txt");
        symlink(&victim_file, &sym_target).unwrap();
        fs::write(
            enf_res.path.join("alice/Documents/evil_link.txt"),
            b"clean data",
        )
        .unwrap();
        assert!(
            mgr_live
                .restore_file_from_snapshot(
                    &settings,
                    &enf_res.name,
                    "alice/Documents/evil_link.txt",
                    false
                )
                .is_err(),
            "symlink destination must be refused"
        );

        // 6. Dry-run delete leaves snapshot intact; enforce delete removes it.
        let dry_del = mgr_live
            .delete_snapshot(&settings, &enf_res.name, true)
            .expect("dry-run delete must succeed");
        assert!(dry_del.dry_run);
        assert!(enf_res.path.exists());

        let live_del = mgr_live
            .delete_snapshot(&settings, &enf_res.name, false)
            .expect("enforce delete must succeed");
        assert!(!live_del.dry_run);
        assert!(!enf_res.path.exists());

        // 7. Hung `btrfs` binary hits bounded timeout, kills + reaps child cleanly.
        let slow_btrfs = base.join("slow_btrfs.py");
        fs::write(&slow_btrfs, "#!/usr/bin/python3\nimport time\ntime.sleep(5)\n").unwrap();
        fs::set_permissions(&slow_btrfs, fs::Permissions::from_mode(0o755)).unwrap();
        let started = Instant::now();
        let err = run_btrfs_command(
            &slow_btrfs,
            &["subvolume", "snapshot", "-r"],
            Duration::from_millis(150),
        )
        .expect_err("hung btrfs must time out");
        assert!(err.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_millis(700));

        let _ = fs::remove_dir_all(&base);
    }
}

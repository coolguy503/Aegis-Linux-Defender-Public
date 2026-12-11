//! Stage 7a Anti-Ransomware Detection Engine:
//! - Opt-in canary (honeypot) file deployment and tamper verification
//! - Bounded raw-byte Shannon entropy sampling (zero format parsing)
//! - Sliding-window high-entropy mass-write and extension-mutating mass-rename burst detection
//! - Non-blocking `FAN_CLASS_NOTIF` `fanotify` monitor (added in Step 3)

use crate::behavior::resolve_tree_root_id_from_lineage;
use crate::proc_tree::{ExeIdentity, ProcessKey, ProcessTreeView};
use crate::state::{AllowlistSnapshot, DaemonState};
use aegis_common::config::RansomwareConfig;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// Maximum tracked `(tree_id, exe_key)` keys in `MassBurstTracker`.
const MAX_BURST_TRACKER_KEYS: usize = 2_048;
/// Maximum retained distinct file records per key in a single sliding window.
const MAX_WINDOW_EVENTS_PER_KEY: usize = 256;
/// Cooldown (ms) per `(tree_id, exe_key, burst_kind)` after a mass-burst incident fires.
const BURST_COOLDOWN_MS: u64 = 120_000;
/// Cooldown (ms) per `(tree_id, canary_path)` after a canary incident fires.
const CANARY_COOLDOWN_MS: u64 = 60_000;
/// Maximum canary bytes read back during tamper verification.
const MAX_CANARY_VERIFY_BYTES: usize = 64 * 1024;
/// Maximum sample paths attached to an incident summary payload.
const MAX_SAMPLE_PATHS: usize = 8;
/// Maximum `file_handle.handle_bytes` accepted from kernel FID info records (`MAX_HANDLE_SZ = 128`).
const MAX_FID_HANDLE_BYTES: usize = 128;
/// Bounded cache size for `(fsid, dir_handle) -> PathBuf` lookups on `FAN_RENAME` events.
const MAX_DIR_HANDLE_CACHE_ENTRIES: usize = 1_024;
/// Minimum interval between `FAN_Q_OVERFLOW` warning logs.
const OVERFLOW_WARN_COOLDOWN: Duration = Duration::from_secs(30);
/// Sentinel `meta.fd` returned by kernel on `FAN_REPORT_FID` / `FAN_Q_OVERFLOW` (`FAN_NOFD`).
const FAN_NOFD: i32 = -1;

/// Static decoy specifications deployed in each opted-in canary directory.
struct CanarySpec {
    file_name: &'static str,
    payload: &'static [u8],
}

const CANARY_SPECS: &[CanarySpec] = &[
    CanarySpec {
        file_name: ".00_aegis_accounts_backup.txt",
        payload: concat!(
            "AEGIS DECOY LEDGER - DO NOT MODIFY\n",
            "Quarter: Q1-Q4 Annual Personal Finance Summary\n",
            "Account: Checking-001 | Status: Active | Reconciled: Yes\n",
            "Account: Savings-002  | Status: Active | Reconciled: Yes\n",
            "Account: Archive-003  | Status: Closed | Reconciled: Yes\n",
            "Notes: Routine personal records backup reference document.\n",
            "Line 01: January utility statement archived.\n",
            "Line 02: February utility statement archived.\n",
            "Line 03: March utility statement archived.\n",
            "Line 04: April utility statement archived.\n",
            "Line 05: May utility statement archived.\n",
            "Line 06: June utility statement archived.\n",
            "Line 07: July utility statement archived.\n",
            "Line 08: August utility statement archived.\n",
            "Line 09: September utility statement archived.\n",
            "Line 10: October utility statement archived.\n",
            "Line 11: November utility statement archived.\n",
            "Line 12: December utility statement archived.\n"
        )
        .as_bytes(),
    },
    CanarySpec {
        file_name: ".01_aegis_tax_summary.pdf",
        payload: concat!(
            "%PDF-1.4\n",
            "% Aegis benign decoy document header\n",
            "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n",
            "4 0 obj << /Length 120 >> stream\n",
            "BT /F1 12 Tf 72 720 Td (Annual Tax Summary Reference Document - Benign Placeholder) Tj ET\n",
            "endstream endobj\n",
            "xref\n0 5\n0000000000 65535 f \n",
            "trailer << /Size 5 /Root 1 0 R >>\nstartxref\n320\n%%EOF\n"
        )
        .as_bytes(),
    },
    CanarySpec {
        file_name: ".zz_aegis_notes_archive.docx",
        payload: concat!(
            "Aegis benign decoy notes archive document.\n",
            "Section 1: Project planning notes and meeting summaries.\n",
            "Section 2: Travel checklists and personal reminders.\n",
            "Section 3: Reading list and reference bookmarks.\n",
            "Section 4: Home maintenance schedule and warranty records.\n",
            "Section 5: Emergency contact sheet placeholder.\n",
            "Section 6: End of reference archive.\n"
        )
        .as_bytes(),
    },
];

/// Verified RPM package families exempt from mass-write / mass-rename burst alerts.
/// Strictly checked ONLY when `rpm_verified == true && host_inode_matches && !exe_deleted`.
/// Never exempts shells, interpreters, `coreutils`, or `openssl`.
const EXEMPT_RPM_PACKAGES: &[&str] = &[
    "rpm",
    "dnf",
    "dnf5",
    "libdnf",
    "libdnf5",
    "tar",
    "gzip",
    "bzip2",
    "xz",
    "zstd",
    "unzip",
    "zip",
    "p7zip",
    "p7zip-plugins",
    "git-core",
    "git",
    "rsync",
    "rust",
    "cargo",
    "gcc",
    "gcc-c++",
    "clang",
    "lld",
    "binutils",
    "flatpak",
    "podman",
    "buildah",
    "ostree",
    "borgbackup",
    "restic",
    "btrfs-progs",
];

/// Extensions already compressed, encrypted, media, or binary that naturally exhibit high entropy.
const COMPRESSED_OR_BINARY_EXTENSIONS: &[&str] = &[
    "zip",
    "gz",
    "gzip",
    "tgz",
    "bz2",
    "xz",
    "zst",
    "zstd",
    "lz4",
    "lzma",
    "7z",
    "rar",
    "tar",
    "cab",
    "jpg",
    "jpeg",
    "png",
    "webp",
    "avif",
    "gif",
    "heic",
    "heif",
    "bmp",
    "ico",
    "mp3",
    "ogg",
    "opus",
    "flac",
    "aac",
    "m4a",
    "mp4",
    "m4v",
    "mkv",
    "webm",
    "mov",
    "avi",
    "iso",
    "img",
    "qcow2",
    "vmdk",
    "vdi",
    "vhd",
    "db",
    "sqlite",
    "sqlite3",
    "sqlite-wal",
    "sqlite-shm",
    "ldb",
    "sst",
    "kdbx",
    "gpg",
    "pgp",
    "age",
    "p12",
    "pfx",
    "woff",
    "woff2",
    "ttf",
    "otf",
    "jar",
    "war",
    "whl",
    "rpm",
    "deb",
    "flatpak",
    "appimage",
    "o",
    "a",
    "so",
    "rlib",
    "rmeta",
    "pyc",
    "pyo",
    "wasm",
    "pack",
    "idx",
];

/// Suffixes associated with normal editor, browser, and desktop atomic-save operations.
const ATOMIC_SAVE_EXTENSIONS: &[&str] = &[
    "tmp",
    "temp",
    "part",
    "crdownload",
    "download",
    "swp",
    "swo",
    "swx",
    "kate-swp",
    "new",
    "bak",
    "orig",
    "lock",
    "lck",
    "partial",
    "filepart",
];

/// Absolute path prefixes excluded from mass-write and mass-rename burst tracking.
const EXCLUDED_PATH_PREFIXES: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/var/cache/",
    "/dev/",
    "/proc/",
    "/sys/",
    "/run/",
    "/boot/",
    "/usr/",
    "/etc/",
    "/lib/",
    "/lib64/",
];

/// Directory segments excluded anywhere inside a user path (caches, build outputs, VCS, Trash).
const EXCLUDED_PATH_SEGMENTS: &[&str] = &[
    "/.cache/",
    "/.git/",
    "/.hg/",
    "/.svn/",
    "/.cargo/",
    "/.rustup/",
    "/.local/share/Trash/",
    "/.local/share/flatpak/",
    "/.mozilla/",
    "/.config/google-chrome/",
    "/.config/chromium/",
    "/.config/BraveSoftware/",
    "/target/",
    "/node_modules/",
    "/__pycache__/",
    "/.venv/",
    "/venv/",
    "/build/",
    "/dist/",
    "/.gradle/",
    "/.m2/",
    "/.npm/",
];

/// Live detection parameters snapshot copied from `RansomwareConfig`.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RansomwareSettings {
    pub enabled: bool,
    pub enable_canaries: bool,
    pub canary_dirs: Vec<PathBuf>,
    pub mass_write_enabled: bool,
    pub mass_rename_enabled: bool,
    pub watch_mounts: Vec<PathBuf>,
    pub burst_window_secs: u64,
    pub mass_write_threshold: usize,
    pub high_entropy_min_files: usize,
    pub mass_rename_threshold: usize,
    pub entropy_threshold: f64,
    pub min_entropy_file_bytes: u64,
    pub entropy_sample_bytes: usize,
    pub allowlist_paths: Vec<PathBuf>,
}

impl From<&RansomwareConfig> for RansomwareSettings {
    fn from(cfg: &RansomwareConfig) -> Self {
        Self {
            enabled: cfg.enabled,
            enable_canaries: cfg.enable_canaries,
            canary_dirs: cfg.canary_dirs.clone(),
            mass_write_enabled: cfg.mass_write_enabled,
            mass_rename_enabled: cfg.mass_rename_enabled,
            watch_mounts: cfg.watch_mounts.clone(),
            burst_window_secs: cfg.burst_window_secs,
            mass_write_threshold: cfg.mass_write_threshold,
            high_entropy_min_files: cfg.high_entropy_min_files,
            mass_rename_threshold: cfg.mass_rename_threshold,
            entropy_threshold: cfg.entropy_threshold,
            min_entropy_file_bytes: cfg.min_entropy_file_bytes,
            entropy_sample_bytes: cfg.entropy_sample_bytes,
            allowlist_paths: cfg.allowlist_paths.clone(),
        }
    }
}

/// High-confidence Stage 7a anti-ransomware detection incident.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum RansomwareIncident {
    CanaryTamper {
        pid: u32,
        tree_id: u32,
        exe_path: String,
        comm: String,
        canary_path: PathBuf,
        trigger_kind: String,
        reason: String,
    },
    HighEntropyMassWrite {
        pid: u32,
        tree_id: u32,
        exe_path: String,
        comm: String,
        distinct_files: usize,
        high_entropy_files: usize,
        max_entropy: f64,
        window_secs: u64,
        sample_paths: Vec<String>,
    },
    MassRenameBurst {
        pid: u32,
        tree_id: u32,
        exe_path: String,
        comm: String,
        distinct_renames: usize,
        window_secs: u64,
        sample_renames: Vec<String>,
    },
}

impl RansomwareIncident {
    #[allow(dead_code)]
    pub fn rule_id(&self) -> &'static str {
        match self {
            Self::CanaryTamper { .. } => "ransomware:canary_tamper",
            Self::HighEntropyMassWrite { .. } => "ransomware:high_entropy_mass_write",
            Self::MassRenameBurst { .. } => "ransomware:mass_rename_burst",
        }
    }

    #[allow(dead_code)]
    pub fn pid(&self) -> u32 {
        match self {
            Self::CanaryTamper { pid, .. }
            | Self::HighEntropyMassWrite { pid, .. }
            | Self::MassRenameBurst { pid, .. } => *pid,
        }
    }

    #[allow(dead_code)]
    pub fn tree_id(&self) -> u32 {
        match self {
            Self::CanaryTamper { tree_id, .. }
            | Self::HighEntropyMassWrite { tree_id, .. }
            | Self::MassRenameBurst { tree_id, .. } => *tree_id,
        }
    }

    #[allow(dead_code)]
    pub fn exe_path(&self) -> &str {
        match self {
            Self::CanaryTamper { exe_path, .. }
            | Self::HighEntropyMassWrite { exe_path, .. }
            | Self::MassRenameBurst { exe_path, .. } => exe_path,
        }
    }

    #[allow(dead_code)]
    pub fn comm(&self) -> &str {
        match self {
            Self::CanaryTamper { comm, .. }
            | Self::HighEntropyMassWrite { comm, .. }
            | Self::MassRenameBurst { comm, .. } => comm,
        }
    }
}

/// Computes Shannon entropy in bits/byte (`[0.0, 8.0]`) over raw bytes using a fixed `[u32; 256]`
/// frequency histogram. Performs zero format parsing.
pub fn compute_shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy.clamp(0.0, 8.0)
}

/// Computes Shannon entropy over a bounded prefix of an already-open regular-file descriptor
/// using `pread` (never modifies file offset; never follows symlinks; skips non-regular files
/// and files smaller than `min_file_bytes`).
pub fn read_bounded_entropy_sample_fd(
    fd: RawFd,
    min_file_bytes: u64,
    sample_bytes: usize,
) -> Option<f64> {
    if fd < 0 {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    if st.st_size < 0 || (st.st_size as u64) < min_file_bytes {
        return None;
    }

    let cap = sample_bytes.clamp(1_024, 65_536);
    let to_read = (st.st_size as usize).min(cap);
    let mut buf = vec![0u8; to_read];
    let mut offset = 0usize;

    while offset < to_read {
        let rc = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr().add(offset) as *mut libc::c_void,
                to_read - offset,
                offset as libc::off_t,
            )
        };
        if rc > 0 {
            offset += rc as usize;
        } else if rc == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
    }

    let min_required = (min_file_bytes as usize).min(1_024).max(512);
    if offset < min_required {
        return None;
    }

    Some(compute_shannon_entropy(&buf[..offset]))
}

/// Safely opens `path` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (refusing symlinks)
/// and returns its bounded Shannon entropy sample.
#[allow(dead_code)]
pub fn read_bounded_entropy_sample(
    path: &Path,
    min_file_bytes: u64,
    sample_bytes: usize,
) -> Option<f64> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    read_bounded_entropy_sample_fd(owned.as_raw_fd(), min_file_bytes, sample_bytes)
}

/// Application-state root prefixes under which known browser cache subdirs may safely be excluded.
/// Prevents ransomware from bypassing detection by writing to e.g. `~/Documents/Cache_Data/...`.
const BROWSER_CACHE_ROOT_SEGMENTS: &[&str] = &[
    "/.var/app/",
    "/.config/",
    "/.cache/",
    "/.mozilla/",
    "/.local/share/",
];

/// Chromium/Firefox browser cache subdirectories (excluded ONLY when rooted under
/// `BROWSER_CACHE_ROOT_SEGMENTS`).
const BROWSER_CACHE_SUBDIR_SEGMENTS: &[&str] = &[
    "/Cache/Cache_Data/",
    "/Cache_Data/",
    "/Code Cache/",
    "/GPUCache/",
    "/DawnCache/",
    "/DawnGraphiteCache/",
    "/DawnWebGPUCache/",
    "/ShaderCache/",
    "/GrShaderCache/",
    "/cache2/entries/",
];

/// Returns true if `path` falls strictly inside a Flatpak per-app cache directory
/// (`<prefix>/.var/app/<app-id>/cache/...`). Does NOT exclude `data/` or `config/` dirs.
pub fn is_flatpak_app_cache_path(path: &str) -> bool {
    let Some(idx) = path.find("/.var/app/") else {
        return false;
    };
    let rest = &path[idx + "/.var/app/".len()..];
    let Some((app_id, after_app)) = rest.split_once('/') else {
        return false;
    };
    if app_id.is_empty() || app_id == "." || app_id == ".." || app_id.contains("..") {
        return false;
    }
    after_app.starts_with("cache/")
}

/// Returns true if `path` falls inside a browser cache subdirectory (e.g. `Cache_Data`,
/// `Code Cache`, `GPUCache`, `DawnCache`, `cache2/entries`) located beneath a known
/// application state prefix (`/.var/app/`, `/.config/`, `/.cache/`, `/.mozilla/`, `/.local/share/`).
pub fn is_browser_cache_subdir(path: &str) -> bool {
    for root in BROWSER_CACHE_ROOT_SEGMENTS {
        if let Some(root_idx) = path.find(root) {
            let after_root = &path[root_idx + root.len() - 1..];
            if BROWSER_CACHE_SUBDIR_SEGMENTS
                .iter()
                .any(|seg| after_root.contains(seg))
            {
                return true;
            }
        }
    }
    false
}

/// Returns true if `path` falls under excluded system/temp/cache/build/VCS locations.
pub fn is_excluded_ransomware_path(path: &str) -> bool {
    if path.is_empty() || !path.starts_with('/') {
        return true;
    }
    if EXCLUDED_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return true;
    }
    if EXCLUDED_PATH_SEGMENTS.iter().any(|seg| path.contains(seg)) {
        return true;
    }
    is_flatpak_app_cache_path(path) || is_browser_cache_subdir(path)
}

/// Returns true if `path` ends in an already-compressed, media, encrypted, or binary extension.
pub fn is_compressed_or_binary_extension(path: &str) -> bool {
    let Some(ext) = extract_lowercase_extension(path) else {
        return false;
    };
    COMPRESSED_OR_BINARY_EXTENSIONS.contains(&ext.as_str())
}

fn extract_basename(path: &str) -> &str {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
}

fn extract_lowercase_extension(path: &str) -> Option<String> {
    let base = extract_basename(path);
    // Treat hidden dotfiles with no other dot (e.g. `.bashrc`) as having no extension.
    let trimmed = base.strip_prefix('.').unwrap_or(base);
    let (_, ext) = trimmed.rsplit_once('.')?;
    if ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Returns true if a rename looks like a normal editor/browser/desktop atomic save or temp swap.
pub fn is_atomic_save_rename(old_name: &str, new_name: &str) -> bool {
    for candidate in [extract_basename(old_name), extract_basename(new_name)] {
        if candidate.is_empty()
            || candidate.starts_with(".goutputstream-")
            || candidate.starts_with(".~")
            || candidate.starts_with(".#")
            || candidate.ends_with('~')
        {
            return true;
        }
        if let Some(ext) = extract_lowercase_extension(candidate) {
            if ATOMIC_SAVE_EXTENSIONS.contains(&ext.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Returns true if the rename mutates or appends a non-empty file extension (typical of ransomware
/// renaming `doc.pdf -> doc.pdf.locked` or `notes.txt -> notes.enc`), excluding atomic saves.
pub fn is_extension_mutating_rename(old_name: &str, new_name: &str) -> bool {
    if is_atomic_save_rename(old_name, new_name) {
        return false;
    }
    let old_base = extract_basename(old_name);
    let new_base = extract_basename(new_name);
    if old_base.is_empty() || new_base.is_empty() || old_base == new_base {
        return false;
    }
    let old_ext = extract_lowercase_extension(old_base);
    let Some(new_ext) = extract_lowercase_extension(new_base) else {
        return false;
    };
    old_ext.as_deref() != Some(new_ext.as_str())
}

/// Returns true if the executable identity is allowlisted by the operator (`AllowlistSnapshot` or
/// `ransomware.allowlist_paths`). Never inspects `comm`.
pub fn is_operator_allowlisted_exe(
    identity: &ExeIdentity,
    allowlist: &AllowlistSnapshot,
    extra_allowlist_paths: &[PathBuf],
) -> bool {
    if identity.exe_deleted || !identity.host_inode_matches || identity.exe_path.is_empty() {
        return false;
    }
    if allowlist.is_path_or_hash_allowlisted(&identity.exe_path, identity.sha256.as_deref()) {
        return true;
    }
    if identity.rpm_verified {
        if let Some(pkg) = identity.rpm_package.as_deref() {
            if allowlist.is_rpm_allowlisted(pkg) {
                return true;
            }
        }
    }
    extra_allowlist_paths
        .iter()
        .any(|p| p.to_string_lossy() == identity.exe_path)
}

/// Returns true if the process is an RPM-verified package manager, archiver, compiler, VCS, or
/// backup binary (strictly via `ExeIdentity`, never `comm`). Deleted or unverified binaries
/// receive zero exemption.
pub fn is_exempt_burst_process(
    identity: &ExeIdentity,
    allowlist: &AllowlistSnapshot,
    extra_allowlist_paths: &[PathBuf],
) -> bool {
    if is_operator_allowlisted_exe(identity, allowlist, extra_allowlist_paths) {
        return true;
    }
    if identity.exe_deleted
        || !identity.host_inode_matches
        || !identity.rpm_verified
        || identity.exe_path.is_empty()
    {
        return false;
    }
    let Some(pkg) = identity.rpm_package.as_deref() else {
        return false;
    };
    EXEMPT_RPM_PACKAGES.contains(&pkg)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Kind of filesystem event observed on a canary directory/file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum CanaryEventKind {
    Modify,
    CloseWrite,
    MovedFrom,
    Delete,
    DeleteSelf,
    MoveSelf,
    ReadOnly,
}

impl CanaryEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Modify => "modify",
            Self::CloseWrite => "close_write",
            Self::MovedFrom => "moved_from",
            Self::Delete => "delete",
            Self::DeleteSelf => "delete_self",
            Self::MoveSelf => "move_self",
            Self::ReadOnly => "read_only",
        }
    }
}

/// Metadata tracked for a single deployed decoy file.
#[derive(Debug, Clone)]
pub struct CanaryRecord {
    pub dir_path: PathBuf,
    pub file_name: String,
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub expected_sha256: String,
}

/// Opens and validates a target canary directory with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// refusing symlinks, relative/root paths, and (unless overridden in tests) world-writable dirs.
fn open_validated_canary_dir(
    dir: &Path,
    allow_world_writable: bool,
) -> Result<(OwnedFd, u32, u32)> {
    if !dir.is_absolute()
        || dir == Path::new("/")
        || dir.components().any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "refusing unsafe canary directory '{}': must be a clean absolute non-root path",
            dir.display()
        );
    }

    // Also verify no path component up to `dir` is a symlink when rejecting symlinks.
    let c_dir = CString::new(dir.as_os_str().as_bytes())
        .context("canary directory path contains interior NUL")?;
    let raw_fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        bail!(
            "failed to open canary directory '{}' safely (O_DIRECTORY|O_NOFOLLOW): {}",
            dir.display(),
            err
        );
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        bail!("fstat failed on canary directory '{}': {}", dir.display(), err);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!(
            "canary target '{}' is not a directory",
            dir.display()
        );
    }
    if !allow_world_writable && (st.st_mode & 0o002) != 0 {
        bail!(
            "refusing world-writable canary directory '{}' (mode {:o})",
            dir.display(),
            st.st_mode & 0o7777
        );
    }

    Ok((dir_fd, st.st_uid, st.st_gid))
}

fn read_fd_bounded(fd: RawFd, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut offset = 0usize;
    while offset < max_bytes {
        let to_read = chunk.len().min(max_bytes - offset);
        let rc = unsafe {
            libc::pread(
                fd,
                chunk.as_mut_ptr() as *mut libc::c_void,
                to_read,
                offset as libc::off_t,
            )
        };
        if rc > 0 {
            let n = rc as usize;
            buf.extend_from_slice(&chunk[..n]);
            offset += n;
        } else if rc == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
    Ok(buf)
}

/// Manages opt-in canary file deployment and tamper verification.
#[derive(Debug, Default)]
pub struct CanaryManager {
    /// Keyed by `(dir_path, file_name)`.
    records: HashMap<(PathBuf, String), CanaryRecord>,
    /// Cooldown keyed by `(tree_id, canary_path) -> last_alert_ts_ms`.
    cooldowns: HashMap<(u32, PathBuf), u64>,
}

impl CanaryManager {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn canary_count(&self) -> usize {
        self.records.len()
    }

    #[allow(dead_code)]
    pub fn deployed_dirs(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self
            .records
            .values()
            .map(|r| r.dir_path.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        dirs.sort();
        dirs
    }

    /// Deploys opt-in canary files into the explicitly configured directories.
    /// Production entrypoint: ALWAYS refuses world-writable directories (`mode & 0o002 != 0`).
    #[allow(dead_code)]
    pub fn deploy_dirs(&mut self, dirs: &[PathBuf]) -> usize {
        self.deploy_dirs_internal(dirs, false)
    }

    #[cfg(test)]
    pub fn deploy_dirs_for_test(&mut self, dirs: &[PathBuf], allow_world_writable: bool) -> usize {
        self.deploy_dirs_internal(dirs, allow_world_writable)
    }

    fn deploy_dirs_internal(&mut self, dirs: &[PathBuf], allow_world_writable: bool) -> usize {
        let mut deployed = 0usize;
        let is_root = unsafe { libc::geteuid() } == 0;

        for dir in dirs {
            let (dir_fd, dir_uid, dir_gid) =
                match open_validated_canary_dir(dir, allow_world_writable) {
                    Ok(v) => v,
                    Err(err) => {
                        warn!(dir = %dir.display(), error = %err, "skipping canary directory");
                        continue;
                    }
                };

            for spec in CANARY_SPECS {
                let expected_sha256 = sha256_hex(spec.payload);
                match self.deploy_or_adopt_single_canary(
                    dir_fd.as_raw_fd(),
                    dir,
                    dir_uid,
                    dir_gid,
                    is_root,
                    spec,
                    expected_sha256,
                ) {
                    Ok(Some(rec)) => {
                        self.records
                            .insert((rec.dir_path.clone(), rec.file_name.clone()), rec);
                        deployed += 1;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        warn!(
                            dir = %dir.display(),
                            file = spec.file_name,
                            error = %err,
                            "failed to deploy canary file; continuing fail-open"
                        );
                    }
                }
            }
        }

        if deployed > 0 {
            info!(
                canaries = self.records.len(),
                "anti-ransomware canary files armed"
            );
        }
        deployed
    }

    #[allow(clippy::too_many_arguments)]
    fn deploy_or_adopt_single_canary(
        &self,
        dir_fd: RawFd,
        dir_path: &Path,
        dir_uid: u32,
        dir_gid: u32,
        is_root: bool,
        spec: &CanarySpec,
        expected_sha256: String,
    ) -> Result<Option<CanaryRecord>> {
        let c_name = CString::new(spec.file_name).context("invalid canary filename")?;
        let full_path = dir_path.join(spec.file_name);

        // First try atomic exclusive creation (`O_CREAT | O_EXCL | O_NOFOLLOW`).
        let create_fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };

        if create_fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(create_fd) };
            // Write payload via raw File borrowed from fd (we duplicate or write directly via libc).
            write_all_fd(owned.as_raw_fd(), spec.payload)
                .context("failed to write canary payload")?;

            // Match parent directory owner when running as root so unprivileged ransomware running
            // as that user can open/write the decoy and trip `FAN_MODIFY`/`FAN_CLOSE_WRITE`.
            if is_root {
                if unsafe { libc::fchown(owned.as_raw_fd(), dir_uid, dir_gid) } != 0 {
                    let err = std::io::Error::last_os_error();
                    warn!(
                        path = %full_path.display(),
                        uid = dir_uid,
                        gid = dir_gid,
                        error = %err,
                        "fchown on canary file failed"
                    );
                }
            }

            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
                let err = std::io::Error::last_os_error();
                bail!("fstat on new canary '{}' failed: {}", full_path.display(), err);
            }

            return Ok(Some(CanaryRecord {
                dir_path: dir_path.to_path_buf(),
                file_name: spec.file_name.to_string(),
                path: full_path,
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
                size: st.st_size.max(0) as u64,
                expected_sha256,
            }));
        }

        let create_err = std::io::Error::last_os_error();
        if create_err.kind() != std::io::ErrorKind::AlreadyExists {
            bail!(
                "openat(O_CREAT|O_EXCL|O_NOFOLLOW) failed on '{}': {}",
                full_path.display(),
                create_err
            );
        }

        // File already exists: adopt ONLY if it is a non-symlink regular file matching our exact
        // deterministic canary SHA-256 (never overwrite or claim user data).
        let open_fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if open_fd < 0 {
            debug!(
                path = %full_path.display(),
                "existing path at canary location could not be opened safely (symlink/restricted); skipping"
            );
            return Ok(None);
        }
        let owned = unsafe { OwnedFd::from_raw_fd(open_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        {
            return Ok(None);
        }
        let existing_bytes = read_fd_bounded(owned.as_raw_fd(), MAX_CANARY_VERIFY_BYTES)?;
        if existing_bytes.len() != spec.payload.len() || sha256_hex(&existing_bytes) != expected_sha256
        {
            warn!(
                path = %full_path.display(),
                "existing file at canary path does not match Aegis canary payload; refusing to overwrite"
            );
            return Ok(None);
        }

        if is_root && (st.st_uid != dir_uid || st.st_gid != dir_gid) {
            let _ = unsafe { libc::fchown(owned.as_raw_fd(), dir_uid, dir_gid) };
        }

        Ok(Some(CanaryRecord {
            dir_path: dir_path.to_path_buf(),
            file_name: spec.file_name.to_string(),
            path: full_path,
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            size: st.st_size.max(0) as u64,
            expected_sha256,
        }))
    }

    /// Evaluates a filesystem event against deployed canaries.
    /// Read-only events (`CanaryEventKind::ReadOnly`) are unconditionally ignored.
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)]
    pub fn evaluate_event(
        &mut self,
        dir_path: &Path,
        file_name: Option<&str>,
        kind: CanaryEventKind,
        pid: u32,
        tree_id: u32,
        comm: &str,
        identity: &ExeIdentity,
        allowlist: &AllowlistSnapshot,
        extra_allowlist_paths: &[PathBuf],
        ts_ms: u64,
    ) -> Option<RansomwareIncident> {
        if kind == CanaryEventKind::ReadOnly {
            return None;
        }
        if is_operator_allowlisted_exe(identity, allowlist, extra_allowlist_paths) {
            return None;
        }

        let matched_record = match (kind, file_name) {
            (CanaryEventKind::DeleteSelf | CanaryEventKind::MoveSelf, _) => self
                .records
                .values()
                .find(|r| r.dir_path == dir_path)
                .cloned(),
            (_, Some(name)) => self
                .records
                .get(&(dir_path.to_path_buf(), name.to_string()))
                .cloned(),
            _ => None,
        }?;

        let tamper_reason = self.verify_canary_tampered(&matched_record, kind)?;

        let cd_key = (tree_id, matched_record.path.clone());
        if let Some(&last_ts) = self.cooldowns.get(&cd_key) {
            if ts_ms >= last_ts && ts_ms - last_ts < CANARY_COOLDOWN_MS {
                return None;
            }
        }
        if self.cooldowns.len() >= 1_024 {
            self.cooldowns
                .retain(|_, &mut t| ts_ms >= t && ts_ms - t < CANARY_COOLDOWN_MS);
        }
        self.cooldowns.insert(cd_key, ts_ms);

        Some(RansomwareIncident::CanaryTamper {
            pid,
            tree_id,
            exe_path: identity.exe_path.clone(),
            comm: comm.to_string(),
            canary_path: matched_record.path,
            trigger_kind: kind.as_str().to_string(),
            reason: tamper_reason,
        })
    }

    /// Confirms that the canary file actually experienced tampering/removal/replacement rather than
    /// a spurious zero-change event. Uses `O_NOFOLLOW` so symlinks never trick verification.
    fn verify_canary_tampered(&self, rec: &CanaryRecord, kind: CanaryEventKind) -> Option<String> {
        let c_path = CString::new(rec.path.as_os_str().as_bytes()).ok()?;
        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Some(format!(
                "canary '{}' unavailable after {} ({})",
                rec.path.display(),
                kind.as_str(),
                err
            ));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
            return Some(format!(
                "canary '{}' fstat failed after {}",
                rec.path.display(),
                kind.as_str()
            ));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Some(format!(
                "canary '{}' replaced with non-regular file after {}",
                rec.path.display(),
                kind.as_str()
            ));
        }
        if st.st_dev as u64 != rec.dev || st.st_ino as u64 != rec.ino {
            return Some(format!(
                "canary '{}' inode changed ({}:{} -> {}:{}) after {}",
                rec.path.display(),
                rec.dev,
                rec.ino,
                st.st_dev,
                st.st_ino,
                kind.as_str()
            ));
        }
        if st.st_size.max(0) as u64 != rec.size {
            return Some(format!(
                "canary '{}' size changed ({} -> {} bytes) after {}",
                rec.path.display(),
                rec.size,
                st.st_size,
                kind.as_str()
            ));
        }

        let current_bytes = match read_fd_bounded(owned.as_raw_fd(), MAX_CANARY_VERIFY_BYTES) {
            Ok(b) => b,
            Err(err) => {
                return Some(format!(
                    "canary '{}' unreadable after {} ({})",
                    rec.path.display(),
                    kind.as_str(),
                    err
                ));
            }
        };
        let actual_sha = sha256_hex(&current_bytes);
        if actual_sha != rec.expected_sha256 {
            return Some(format!(
                "canary '{}' content SHA-256 mismatch after {} ({} != {})",
                rec.path.display(),
                kind.as_str(),
                &actual_sha[..16],
                &rec.expected_sha256[..16]
            ));
        }

        // File is completely intact (same inode, size, SHA-256) -> no tamper.
        None
    }
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        let rc = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if rc > 0 {
            data = &data[rc as usize..];
        } else if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write returned 0 bytes",
            ));
        }
    }
    Ok(())
}

/// Observation for a single closed-for-write file event (`FAN_CLOSE_WRITE`).
#[derive(Debug, Clone)]
pub struct WriteObservation {
    pub pid: u32,
    pub tree_id: u32,
    pub comm: String,
    pub identity: ExeIdentity,
    pub path: String,
    pub entropy: Option<f64>,
    pub ts_ms: u64,
}

/// Observation for a single rename event (`FAN_RENAME` / `FAN_MOVED_FROM`+`FAN_MOVED_TO`).
#[derive(Debug, Clone)]
pub struct RenameObservation {
    pub pid: u32,
    pub tree_id: u32,
    pub comm: String,
    pub identity: ExeIdentity,
    pub old_path: String,
    pub new_path: String,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BurstActorKey {
    tree_id: u32,
    exe_key: String,
}

#[derive(Debug, Clone)]
struct WriteFileEntry {
    ts_ms: u64,
    high_entropy: bool,
    entropy: f64,
}

#[derive(Debug, Default)]
struct ActorBurstState {
    writes: HashMap<String, WriteFileEntry>,
    renames: HashMap<String, (u64, String)>,
    last_write_alert_ms: Option<u64>,
    last_rename_alert_ms: Option<u64>,
    last_touched: u64,
}

/// Bounded sliding-window detector for high-entropy mass-write and extension-mutating mass-rename
/// ransomware bursts.
#[derive(Debug, Default)]
pub struct MassBurstTracker {
    actors: HashMap<BurstActorKey, ActorBurstState>,
    seq: u64,
}

impl MassBurstTracker {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn tracked_actor_count(&self) -> usize {
        self.actors.len()
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn actor_key(tree_id: u32, pid: u32, identity: &ExeIdentity) -> BurstActorKey {
        let exe_key = if !identity.exe_path.is_empty() {
            identity.exe_path.clone()
        } else {
            format!("pid:{}", pid)
        };
        BurstActorKey { tree_id, exe_key }
    }

    fn evict_lru_if_full(&mut self) {
        if self.actors.len() < MAX_BURST_TRACKER_KEYS {
            return;
        }
        let target = MAX_BURST_TRACKER_KEYS / 8;
        let mut keys_by_age: Vec<(BurstActorKey, u64)> = self
            .actors
            .iter()
            .map(|(k, v)| (k.clone(), v.last_touched))
            .collect();
        keys_by_age.sort_unstable_by_key(|(_, touched)| *touched);
        for (k, _) in keys_by_age.into_iter().take(target.max(1)) {
            self.actors.remove(&k);
        }
    }

    /// Evaluates one `FAN_CLOSE_WRITE` observation against sliding-window mass-write + entropy thresholds.
    #[allow(dead_code)]
    pub fn record_write(
        &mut self,
        obs: &WriteObservation,
        settings: &RansomwareSettings,
        allowlist: &AllowlistSnapshot,
    ) -> Option<RansomwareIncident> {
        if !settings.enabled || !settings.mass_write_enabled {
            return None;
        }
        if is_exempt_burst_process(&obs.identity, allowlist, &settings.allowlist_paths) {
            return None;
        }
        if is_excluded_ransomware_path(&obs.path) || is_compressed_or_binary_extension(&obs.path) {
            return None;
        }

        let key = Self::actor_key(obs.tree_id, obs.pid, &obs.identity);
        if !self.actors.contains_key(&key) {
            self.evict_lru_if_full();
        }
        let seq = self.next_seq();
        let window_ms = settings.burst_window_secs.saturating_mul(1_000);
        let cutoff = obs.ts_ms.saturating_sub(window_ms);

        let state = self.actors.entry(key).or_default();
        state.last_touched = seq;
        state.writes.retain(|_, entry| entry.ts_ms >= cutoff);

        let ent_val = obs.entropy.unwrap_or(0.0);
        let is_high = obs
            .entropy
            .is_some_and(|h| h.is_finite() && h >= settings.entropy_threshold);

        if state.writes.len() >= MAX_WINDOW_EVENTS_PER_KEY && !state.writes.contains_key(&obs.path)
        {
            if let Some(oldest_path) = state
                .writes
                .iter()
                .min_by_key(|(_, e)| e.ts_ms)
                .map(|(p, _)| p.clone())
            {
                state.writes.remove(&oldest_path);
            }
        }

        state
            .writes
            .entry(obs.path.clone())
            .and_modify(|e| {
                if obs.ts_ms > e.ts_ms {
                    e.ts_ms = obs.ts_ms;
                }
                if is_high {
                    e.high_entropy = true;
                }
                if ent_val > e.entropy {
                    e.entropy = ent_val;
                }
            })
            .or_insert(WriteFileEntry {
                ts_ms: obs.ts_ms,
                high_entropy: is_high,
                entropy: ent_val,
            });

        let distinct_files = state.writes.len();
        let high_entropy_files = state.writes.values().filter(|e| e.high_entropy).count();
        if distinct_files < settings.mass_write_threshold
            || high_entropy_files < settings.high_entropy_min_files
        {
            return None;
        }

        if let Some(last_alert) = state.last_write_alert_ms {
            if obs.ts_ms >= last_alert && obs.ts_ms - last_alert < BURST_COOLDOWN_MS {
                return None;
            }
        }

        let max_entropy = state
            .writes
            .values()
            .map(|e| e.entropy)
            .fold(0.0f64, f64::max);
        let mut sample_paths: Vec<String> = state.writes.keys().cloned().collect();
        sample_paths.sort();
        sample_paths.truncate(MAX_SAMPLE_PATHS);

        state.last_write_alert_ms = Some(obs.ts_ms);
        state.writes.clear();

        Some(RansomwareIncident::HighEntropyMassWrite {
            pid: obs.pid,
            tree_id: obs.tree_id,
            exe_path: obs.identity.exe_path.clone(),
            comm: obs.comm.clone(),
            distinct_files,
            high_entropy_files,
            max_entropy,
            window_secs: settings.burst_window_secs,
            sample_paths,
        })
    }

    /// Evaluates one rename observation against sliding-window extension-mutating mass-rename thresholds.
    /// Ignores atomic-save suffixes and build/cache/VCS paths.
    #[allow(dead_code)]
    pub fn record_rename(
        &mut self,
        obs: &RenameObservation,
        settings: &RansomwareSettings,
        allowlist: &AllowlistSnapshot,
    ) -> Option<RansomwareIncident> {
        if !settings.enabled || !settings.mass_rename_enabled {
            return None;
        }
        if is_exempt_burst_process(&obs.identity, allowlist, &settings.allowlist_paths) {
            return None;
        }
        if is_excluded_ransomware_path(&obs.old_path) || is_excluded_ransomware_path(&obs.new_path) {
            return None;
        }
        if !is_extension_mutating_rename(&obs.old_path, &obs.new_path) {
            return None;
        }

        let key = Self::actor_key(obs.tree_id, obs.pid, &obs.identity);
        if !self.actors.contains_key(&key) {
            self.evict_lru_if_full();
        }
        let seq = self.next_seq();
        let window_ms = settings.burst_window_secs.saturating_mul(1_000);
        let cutoff = obs.ts_ms.saturating_sub(window_ms);

        let state = self.actors.entry(key).or_default();
        state.last_touched = seq;
        state.renames.retain(|_, (ts, _)| *ts >= cutoff);

        if state.renames.len() >= MAX_WINDOW_EVENTS_PER_KEY
            && !state.renames.contains_key(&obs.old_path)
        {
            if let Some(oldest) = state
                .renames
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(p, _)| p.clone())
            {
                state.renames.remove(&oldest);
            }
        }

        state
            .renames
            .insert(obs.old_path.clone(), (obs.ts_ms, obs.new_path.clone()));

        let distinct_renames = state.renames.len();
        if distinct_renames < settings.mass_rename_threshold {
            return None;
        }

        if let Some(last_alert) = state.last_rename_alert_ms {
            if obs.ts_ms >= last_alert && obs.ts_ms - last_alert < BURST_COOLDOWN_MS {
                return None;
            }
        }

        let mut sample_renames: Vec<String> = state
            .renames
            .iter()
            .map(|(old_p, (_, new_p))| format!("{} -> {}", old_p, new_p))
            .collect();
        sample_renames.sort();
        sample_renames.truncate(MAX_SAMPLE_PATHS);

        state.last_rename_alert_ms = Some(obs.ts_ms);
        state.renames.clear();

        Some(RansomwareIncident::MassRenameBurst {
            pid: obs.pid,
            tree_id: obs.tree_id,
            exe_path: obs.identity.exe_path.clone(),
            comm: obs.comm.clone(),
            distinct_renames,
            window_secs: settings.burst_window_secs,
            sample_renames,
        })
    }
}

/// Filesystem + opaque kernel file handle identifying a directory across `fanotify` FID records.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DirFidKey {
    pub fsid: [i32; 2],
    pub handle_type: i32,
    pub handle_bytes: Vec<u8>,
}

/// Parsed `(DirFidKey, optional basename)` extracted from a `FAN_EVENT_INFO_TYPE_*DFID*` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFidRecord {
    pub dir_fid: DirFidKey,
    pub file_name: Option<String>,
}

/// Parsed event decoded from a `FAN_REPORT_DFID_NAME` `fanotify` read buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFidEvent {
    pub mask: u64,
    pub pid: i32,
    pub is_overflow: bool,
    pub dfid_name: Option<ParsedFidRecord>,
    pub old_dfid_name: Option<ParsedFidRecord>,
    pub new_dfid_name: Option<ParsedFidRecord>,
}

/// Component-safe check that `path` resides under at least one configured `watch_mounts` prefix.
/// Prevents false triggers outside `/home` when `/home` shares the root mount point.
pub fn path_starts_with_watch_mount(path: &Path, watch_mounts: &[PathBuf]) -> bool {
    if watch_mounts.is_empty() {
        return false;
    }
    watch_mounts.iter().any(|mount| path.starts_with(mount))
}

/// Parses a raw byte buffer read from a `FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME` `fanotify` fd
/// with strict bounds validation (zero panics or UB on truncated/malformed input).
pub fn parse_fanotify_fid_events(buf: &[u8]) -> Vec<ParsedFidEvent> {
    let mut events = Vec::new();
    let meta_size = size_of::<libc::fanotify_event_metadata>();
    let hdr_size = size_of::<libc::fanotify_event_info_header>();
    let fid_prefix_size = hdr_size + 8 + 4 + 4; // header + fsid(8) + handle_bytes(4) + handle_type(4)
    let mut offset = 0usize;

    while offset.saturating_add(meta_size) <= buf.len() {
        let meta = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr().add(offset) as *const libc::fanotify_event_metadata
            )
        };

        let event_len = meta.event_len as usize;
        let metadata_len = meta.metadata_len as usize;
        if event_len < meta_size || metadata_len < meta_size || metadata_len > event_len {
            break;
        }
        let Some(event_end) = offset.checked_add(event_len) else {
            break;
        };
        if event_end > buf.len() {
            break;
        }

        // Defensively close any unexpected fd >= 0 if a buffer ever carried one outside FID mode.
        // Note: pure unit-test buffers always pass `meta.fd = FAN_NOFD (-1)`.
        if meta.vers == libc::FANOTIFY_METADATA_VERSION {
            let is_overflow = (meta.mask & libc::FAN_Q_OVERFLOW) != 0;
            let mut dfid_name: Option<ParsedFidRecord> = None;
            let mut old_dfid_name: Option<ParsedFidRecord> = None;
            let mut new_dfid_name: Option<ParsedFidRecord> = None;

            let mut info_off = offset + metadata_len;
            while info_off.saturating_add(hdr_size) <= event_end {
                let hdr = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr().add(info_off) as *const libc::fanotify_event_info_header
                    )
                };
                let info_len = hdr.len as usize;
                if info_len < hdr_size {
                    break;
                }
                let Some(info_end) = info_off.checked_add(info_len) else {
                    break;
                };
                if info_end > event_end {
                    break;
                }

                let has_name = matches!(
                    hdr.info_type,
                    libc::FAN_EVENT_INFO_TYPE_DFID_NAME
                        | libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME
                        | libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME
                );
                let is_fid_record = has_name
                    || matches!(
                        hdr.info_type,
                        libc::FAN_EVENT_INFO_TYPE_FID | libc::FAN_EVENT_INFO_TYPE_DFID
                    );

                if is_fid_record && info_off.saturating_add(fid_prefix_size) <= info_end {
                    let fsid0 = i32::from_ne_bytes(
                        buf[info_off + hdr_size..info_off + hdr_size + 4]
                            .try_into()
                            .unwrap_or([0; 4]),
                    );
                    let fsid1 = i32::from_ne_bytes(
                        buf[info_off + hdr_size + 4..info_off + hdr_size + 8]
                            .try_into()
                            .unwrap_or([0; 4]),
                    );
                    let handle_len = u32::from_ne_bytes(
                        buf[info_off + hdr_size + 8..info_off + hdr_size + 12]
                            .try_into()
                            .unwrap_or([0; 4]),
                    ) as usize;
                    let handle_type = i32::from_ne_bytes(
                        buf[info_off + hdr_size + 12..info_off + hdr_size + 16]
                            .try_into()
                            .unwrap_or([0; 4]),
                    );

                    let handle_start = info_off + fid_prefix_size;
                    if handle_len <= MAX_FID_HANDLE_BYTES
                        && handle_start
                            .checked_add(handle_len)
                            .is_some_and(|h_end| h_end <= info_end)
                    {
                        let handle_end = handle_start + handle_len;
                        let handle_bytes = buf[handle_start..handle_end].to_vec();
                        let file_name = if has_name && handle_end < info_end {
                            let tail = &buf[handle_end..info_end];
                            let nul_pos = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                            if nul_pos > 0 {
                                Some(String::from_utf8_lossy(&tail[..nul_pos]).into_owned())
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        let rec = ParsedFidRecord {
                            dir_fid: DirFidKey {
                                fsid: [fsid0, fsid1],
                                handle_type,
                                handle_bytes,
                            },
                            file_name,
                        };
                        match hdr.info_type {
                            libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => old_dfid_name = Some(rec),
                            libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => new_dfid_name = Some(rec),
                            _ => {
                                if dfid_name.is_none() || rec.file_name.is_some() {
                                    dfid_name = Some(rec);
                                }
                            }
                        }
                    }
                }

                info_off = info_end;
            }

            events.push(ParsedFidEvent {
                mask: meta.mask,
                pid: meta.pid,
                is_overflow,
                dfid_name,
                old_dfid_name,
                new_dfid_name,
            });
        }

        offset = event_end;
    }

    events
}

#[repr(C)]
struct RawFileHandle {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; MAX_FID_HANDLE_BYTES],
}

/// Captures the kernel `(fsid, handle_type, handle_bytes)` identity for an existing directory.
fn capture_dir_fid(dir_path: &Path) -> Result<DirFidKey> {
    let c_path = CString::new(dir_path.as_os_str().as_bytes())
        .context("directory path contains interior NUL")?;
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } != 0 {
        let err = std::io::Error::last_os_error();
        bail!("statfs({}) failed: {}", dir_path.display(), err);
    }
    let fsid: [i32; 2] = unsafe { std::mem::transmute_copy(&sfs.f_fsid) };

    let mut fh = RawFileHandle {
        handle_bytes: MAX_FID_HANDLE_BYTES as u32,
        handle_type: 0,
        f_handle: [0u8; MAX_FID_HANDLE_BYTES],
    };
    let mut mount_id: libc::c_int = 0;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            &mut fh as *mut RawFileHandle,
            &mut mount_id as *mut libc::c_int,
            0 as libc::c_int,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        bail!("name_to_handle_at({}) failed: {}", dir_path.display(), err);
    }
    let len = (fh.handle_bytes as usize).min(MAX_FID_HANDLE_BYTES);
    Ok(DirFidKey {
        fsid,
        handle_type: fh.handle_type,
        handle_bytes: fh.f_handle[..len].to_vec(),
    })
}

/// Bounded LRU cache mapping `(fsid, dir_handle) -> PathBuf` using `open_by_handle_at(..., O_PATH)`
/// anchored on watched mount fds. Fails open (`None`) on `ESTALE` or unsupported filesystems.
struct DirHandlePathCache {
    mount_anchors: HashMap<[i32; 2], OwnedFd>,
    entries: HashMap<DirFidKey, (PathBuf, u64)>,
    seq: u64,
}

impl DirHandlePathCache {
    fn new() -> Self {
        Self {
            mount_anchors: HashMap::new(),
            entries: HashMap::new(),
            seq: 1,
        }
    }

    fn register_mount_anchor(&mut self, mount_path: &Path) {
        let Ok(c_path) = CString::new(mount_path.as_os_str().as_bytes()) else {
            return;
        };
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } != 0 {
            return;
        }
        let fsid: [i32; 2] = unsafe { std::mem::transmute_copy(&sfs.f_fsid) };
        if self.mount_anchors.contains_key(&fsid) {
            return;
        }
        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw_fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            self.mount_anchors.insert(fsid, owned);
        }
    }

    fn resolve_dir(&mut self, fid: &DirFidKey) -> Option<PathBuf> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        if let Some((path, last)) = self.entries.get_mut(fid) {
            *last = seq;
            return Some(path.clone());
        }

        let anchor_fd = self.mount_anchors.get(&fid.fsid)?.as_raw_fd();
        if fid.handle_bytes.len() > MAX_FID_HANDLE_BYTES {
            return None;
        }
        let mut fh = RawFileHandle {
            handle_bytes: fid.handle_bytes.len() as u32,
            handle_type: fid.handle_type,
            f_handle: [0u8; MAX_FID_HANDLE_BYTES],
        };
        fh.f_handle[..fid.handle_bytes.len()].copy_from_slice(&fid.handle_bytes);

        let dir_fd = unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                anchor_fd,
                &mut fh as *mut RawFileHandle,
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return None;
        }
        let owned = unsafe { OwnedFd::from_raw_fd(dir_fd as RawFd) };
        let resolved = fs::read_link(format!("/proc/self/fd/{}", owned.as_raw_fd())).ok()?;

        if self.entries.len() >= MAX_DIR_HANDLE_CACHE_ENTRIES {
            let mut ages: Vec<(DirFidKey, u64)> = self
                .entries
                .iter()
                .map(|(k, (_, s))| (k.clone(), *s))
                .collect();
            ages.sort_unstable_by_key(|(_, s)| *s);
            for (k, _) in ages.into_iter().take(MAX_DIR_HANDLE_CACHE_ENTRIES / 8) {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(fid.clone(), (resolved.clone(), seq));
        Some(resolved)
    }
}

/// Resolved process context for a `fanotify` PID event (never identifies programs by `comm`).
struct ResolvedPidActor {
    tree_id: u32,
    comm: String,
    identity: ExeIdentity,
}

fn resolve_pid_actor(state: &DaemonState, pid: u32) -> ResolvedPidActor {
    let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let Ok(mut tree) = state.proc_tree.lock() else {
        return ResolvedPidActor {
            tree_id: pid,
            comm,
            identity: ExeIdentity::default(),
        };
    };

    if let Some(key) = tree.latest_key_for_pid(pid) {
        if let Some(node) = tree.get_node(key).cloned() {
            let lineage = tree.resolve_full_lineage(key);
            let tree_id = resolve_tree_root_id_from_lineage(pid, &lineage);
            let final_comm = if !node.comm.is_empty() {
                node.comm
            } else {
                comm
            };
            return ResolvedPidActor {
                tree_id,
                comm: final_comm,
                identity: node.identity,
            };
        }
    }

    // Backfill from `/proc/<pid>` if the process predates or missed eBPF tracking.
    let exe_str = fs::read_link(format!("/proc/{}/exe", pid))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let key = ProcessKey {
        pid,
        start_time_ns: 0,
    };
    let identity = tree.upsert_process(key, None, 0, 0, &comm, exe_str.as_deref());
    let lineage = tree.resolve_full_lineage(key);
    let tree_id = resolve_tree_root_id_from_lineage(pid, &lineage);

    ResolvedPidActor {
        tree_id,
        comm,
        identity,
    }
}

fn dispatch_ransomware_incident(state: &DaemonState, incident: &RansomwareIncident) {
    let _ = state.handle_ransomware_incident(incident);
}

fn canary_kind_from_mask(mask: u64) -> Option<CanaryEventKind> {
    if (mask & libc::FAN_DELETE_SELF) != 0 {
        Some(CanaryEventKind::DeleteSelf)
    } else if (mask & libc::FAN_MOVE_SELF) != 0 {
        Some(CanaryEventKind::MoveSelf)
    } else if (mask & libc::FAN_DELETE) != 0 {
        Some(CanaryEventKind::Delete)
    } else if (mask & libc::FAN_MOVED_FROM) != 0 {
        Some(CanaryEventKind::MovedFrom)
    } else if (mask & libc::FAN_MODIFY) != 0 {
        Some(CanaryEventKind::Modify)
    } else if (mask & libc::FAN_CLOSE_WRITE) != 0 {
        Some(CanaryEventKind::CloseWrite)
    } else {
        None
    }
}

/// Filesystem deduplication key for `FAN_MARK_FILESYSTEM` so multiple `watch_mounts` sharing
/// one superblock (e.g., Btrfs subvolumes with identical `f_fsid`) are marked once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FsDedupKey {
    Fsid([i32; 2]),
    Dev(u64),
}

fn mount_fs_dedup_key(path: &Path) -> Option<FsDedupKey> {
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } == 0 {
            let fsid: [i32; 2] = unsafe { std::mem::transmute_copy(&sfs.f_fsid) };
            if fsid != [0, 0] {
                return Some(FsDedupKey::Fsid(fsid));
            }
        }
    }
    fs::metadata(path).ok().map(|m| FsDedupKey::Dev(m.dev()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteMarkApplied {
    Filesystem,
    MountFallback,
    AlreadyMarkedFs,
}

/// Applies a `FAN_CLOSE_WRITE` mark preferring `FAN_MARK_FILESYSTEM` (cross-mount-namespace
/// superblock coverage for systemd-sandboxed `aegisd`), deduplicated per filesystem, falling
/// back to `FAN_MARK_MOUNT` only if `FAN_MARK_FILESYSTEM` fails.
fn apply_close_write_mark_with<F>(
    fs_key: Option<FsDedupKey>,
    seen_fs: &mut HashSet<FsDedupKey>,
    mut mark_fn: F,
) -> std::result::Result<WriteMarkApplied, (i32, i32)>
where
    F: FnMut(libc::c_uint) -> std::result::Result<(), i32>,
{
    if let Some(key) = fs_key {
        if seen_fs.contains(&key) {
            return Ok(WriteMarkApplied::AlreadyMarkedFs);
        }
    }
    match mark_fn(libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM) {
        Ok(()) => {
            if let Some(key) = fs_key {
                seen_fs.insert(key);
            }
            Ok(WriteMarkApplied::Filesystem)
        }
        Err(fs_errno) => match mark_fn(libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT) {
            Ok(()) => Ok(WriteMarkApplied::MountFallback),
            Err(mount_errno) => Err((fs_errno, mount_errno)),
        },
    }
}

/// Returns true when a `FAN_REPORT_DFID_NAME` + `FAN_MARK_FILESYSTEM` error is the expected
/// multi-subvolume Btrfs `EXDEV` restriction (logged at INFO instead of WARN).
fn is_expected_btrfs_fid_fs_exdev(raw_os_error: Option<i32>) -> bool {
    raw_os_error == Some(libc::EXDEV)
}

/// Initializes non-blocking `FAN_CLASS_NOTIF` `fanotify` monitors for canary files, high-entropy
/// mass writes (`FAN_CLOSE_WRITE`), and mass extension-mutating renames (`FAN_RENAME`), and spawns
/// the single multiplexed `aegis-ransomware` monitor thread. Fails open cleanly if unprivileged.
#[allow(dead_code)]
pub fn start_ransomware_monitor(
    state: Arc<DaemonState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Option<std::thread::JoinHandle<()>>> {
    let settings = state
        .config
        .read()
        .map(|c| RansomwareSettings::from(&c.ransomware))
        .unwrap_or_else(|_| RansomwareSettings::from(&RansomwareConfig::default()));

    if !settings.enabled {
        info!("anti-ransomware monitor is disabled in configuration");
        return Ok(None);
    }

    // 1. Deploy opt-in canaries and mark canary directories on a dedicated FAN_REPORT_DFID_NAME fd.
    let mut canary_mgr = CanaryManager::new();
    let mut canary_dir_fids: HashMap<DirFidKey, PathBuf> = HashMap::new();
    let mut canary_fd: Option<OwnedFd> = None;

    if settings.enable_canaries && !settings.canary_dirs.is_empty() {
        let deployed = canary_mgr.deploy_dirs(&settings.canary_dirs);
        if deployed > 0 {
            let raw_fd = unsafe {
                libc::fanotify_init(
                    libc::FAN_CLASS_NOTIF
                        | libc::FAN_CLOEXEC
                        | libc::FAN_NONBLOCK
                        | libc::FAN_REPORT_DFID_NAME,
                    (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
                )
            };
            if raw_fd >= 0 {
                let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                let canary_mask = libc::FAN_MODIFY
                    | libc::FAN_CLOSE_WRITE
                    | libc::FAN_MOVED_FROM
                    | libc::FAN_DELETE
                    | libc::FAN_DELETE_SELF
                    | libc::FAN_MOVE_SELF
                    | libc::FAN_EVENT_ON_CHILD;
                for dir in canary_mgr.deployed_dirs() {
                    let Ok(fid_key) = capture_dir_fid(&dir) else {
                        warn!(dir = %dir.display(), "could not capture FID for canary directory; skipping mark");
                        continue;
                    };
                    let Ok(c_dir) = CString::new(dir.as_os_str().as_bytes()) else {
                        continue;
                    };
                    let rc = unsafe {
                        libc::fanotify_mark(
                            owned.as_raw_fd(),
                            libc::FAN_MARK_ADD
                                | libc::FAN_MARK_INODE
                                | libc::FAN_MARK_ONLYDIR
                                | libc::FAN_MARK_DONT_FOLLOW,
                            canary_mask,
                            libc::AT_FDCWD,
                            c_dir.as_ptr(),
                        )
                    };
                    if rc == 0 {
                        info!(dir = %dir.display(), "applied non-blocking fanotify canary mark");
                        canary_dir_fids.insert(fid_key, dir);
                    } else {
                        let err = std::io::Error::last_os_error();
                        warn!(dir = %dir.display(), error = %err, "failed to mark canary directory");
                    }
                }
                if !canary_dir_fids.is_empty() {
                    canary_fd = Some(owned);
                }
            } else {
                let err = std::io::Error::last_os_error();
                warn!(error = %err, "fanotify_init(FAN_REPORT_DFID_NAME) for canaries failed; continuing fail-open");
            }
        }
    }

    // 2. Mass-write FD-mode monitor (`FAN_CLASS_NOTIF` + `FAN_MARK_FILESYSTEM` with `FAN_MARK_MOUNT` fallback + `FAN_CLOSE_WRITE`).
    //    `FAN_MARK_FILESYSTEM` marks the underlying superblock across all mount namespaces (required when
    //    `aegisd.service` runs in a private systemd mount namespace) and avoids the `FAN_REPORT_DFID_NAME` Btrfs `EXDEV` restriction.
    let mut write_fd: Option<OwnedFd> = None;
    if settings.mass_write_enabled && !settings.watch_mounts.is_empty() {
        let raw_fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
            )
        };
        if raw_fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let mut marked = 0usize;
            let mut seen_write_fs: HashSet<FsDedupKey> = HashSet::new();
            for mount in &settings.watch_mounts {
                if !mount.exists() {
                    continue;
                }
                let Ok(c_mount) = CString::new(mount.as_os_str().as_bytes()) else {
                    continue;
                };
                let fs_key = mount_fs_dedup_key(mount);
                let res = apply_close_write_mark_with(fs_key, &mut seen_write_fs, |flags| {
                    let rc = unsafe {
                        libc::fanotify_mark(
                            owned.as_raw_fd(),
                            flags,
                            libc::FAN_CLOSE_WRITE,
                            libc::AT_FDCWD,
                            c_mount.as_ptr(),
                        )
                    };
                    if rc == 0 {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EINVAL))
                    }
                });
                match res {
                    Ok(WriteMarkApplied::Filesystem) => {
                        marked += 1;
                        info!(
                            mount = %mount.display(),
                            "applied non-blocking fanotify FAN_CLOSE_WRITE filesystem mark (cross-mount-ns)"
                        );
                    }
                    Ok(WriteMarkApplied::MountFallback) => {
                        marked += 1;
                        info!(
                            mount = %mount.display(),
                            "applied non-blocking fanotify FAN_CLOSE_WRITE mount mark (fallback)"
                        );
                    }
                    Ok(WriteMarkApplied::AlreadyMarkedFs) => {
                        debug!(
                            mount = %mount.display(),
                            "skipping duplicate FAN_CLOSE_WRITE filesystem mark on shared superblock"
                        );
                    }
                    Err((fs_errno, mount_errno)) => {
                        let fs_err = std::io::Error::from_raw_os_error(fs_errno);
                        let mount_err = std::io::Error::from_raw_os_error(mount_errno);
                        warn!(
                            mount = %mount.display(),
                            fs_error = %fs_err,
                            mount_error = %mount_err,
                            "failed to mark filesystem/mount for mass-write monitoring"
                        );
                    }
                }
            }
            if marked > 0 {
                write_fd = Some(owned);
            }
        } else {
            let err = std::io::Error::last_os_error();
            warn!(error = %err, "fanotify_init(FAN_CLASS_NOTIF) for mass-write failed; continuing fail-open");
        }
    }

    // 3. Mass-rename FID-mode monitor (`FAN_REPORT_DFID_NAME` + `FAN_MARK_FILESYSTEM` + `FAN_RENAME`).
    let mut rename_fd: Option<OwnedFd> = None;
    let mut dir_cache = DirHandlePathCache::new();
    if settings.mass_rename_enabled && !settings.watch_mounts.is_empty() {
        let raw_fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF
                    | libc::FAN_CLOEXEC
                    | libc::FAN_NONBLOCK
                    | libc::FAN_REPORT_DFID_NAME,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
            )
        };
        if raw_fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let mut marked = 0usize;
            let mut seen_rename_fs: HashSet<FsDedupKey> = HashSet::new();
            for mount in &settings.watch_mounts {
                if !mount.exists() {
                    continue;
                }
                let fs_key = mount_fs_dedup_key(mount);
                if let Some(key) = fs_key {
                    if seen_rename_fs.contains(&key) {
                        dir_cache.register_mount_anchor(mount);
                        continue;
                    }
                }
                let Ok(c_mount) = CString::new(mount.as_os_str().as_bytes()) else {
                    continue;
                };
                let mut rc = unsafe {
                    libc::fanotify_mark(
                        owned.as_raw_fd(),
                        libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                        libc::FAN_RENAME,
                        libc::AT_FDCWD,
                        c_mount.as_ptr(),
                    )
                };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                    // Older kernel fallback: `FAN_MOVED_FROM | FAN_MOVED_TO`.
                    rc = unsafe {
                        libc::fanotify_mark(
                            owned.as_raw_fd(),
                            libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                            libc::FAN_MOVED_FROM | libc::FAN_MOVED_TO,
                            libc::AT_FDCWD,
                            c_mount.as_ptr(),
                        )
                    };
                }
                if rc == 0 {
                    marked += 1;
                    if let Some(key) = fs_key {
                        seen_rename_fs.insert(key);
                    }
                    dir_cache.register_mount_anchor(mount);
                    info!(mount = %mount.display(), "applied non-blocking fanotify FAN_RENAME filesystem mark");
                } else {
                    let err = std::io::Error::last_os_error();
                    if is_expected_btrfs_fid_fs_exdev(err.raw_os_error()) {
                        info!(
                            mount = %mount.display(),
                            error = %err,
                            "FAN_REPORT_DFID_NAME filesystem mark skipped on multi-subvolume Btrfs (EXDEV); canary inode marks and FAN_CLOSE_WRITE mass-write monitoring remain active"
                        );
                    } else {
                        warn!(mount = %mount.display(), error = %err, "failed to mark filesystem for mass-rename monitoring");
                    }
                }
            }
            if marked > 0 {
                rename_fd = Some(owned);
            }
        } else {
            let err = std::io::Error::last_os_error();
            warn!(error = %err, "fanotify_init(FAN_REPORT_DFID_NAME) for mass-rename failed; continuing fail-open");
        }
    }

    if canary_fd.is_none() && write_fd.is_none() && rename_fd.is_none() {
        warn!("anti-ransomware fanotify monitor could not arm any watchers; continuing fail-open");
        return Ok(None);
    }

    let self_pid = std::process::id() as i32;
    let handle = std::thread::Builder::new()
        .name("aegis-ransomware".to_string())
        .spawn(move || {
            run_ransomware_loop(
                state,
                shutdown_rx,
                self_pid,
                canary_fd,
                canary_mgr,
                canary_dir_fids,
                write_fd,
                rename_fd,
                dir_cache,
            );
        })?;

    Ok(Some(handle))
}

#[allow(clippy::too_many_arguments)]
fn run_ransomware_loop(
    state: Arc<DaemonState>,
    shutdown_rx: watch::Receiver<bool>,
    self_pid: i32,
    canary_fd: Option<OwnedFd>,
    mut canary_mgr: CanaryManager,
    canary_dir_fids: HashMap<DirFidKey, PathBuf>,
    write_fd: Option<OwnedFd>,
    rename_fd: Option<OwnedFd>,
    mut dir_cache: DirHandlePathCache,
) {
    let mut burst_tracker = MassBurstTracker::new();
    let mut pending_moves: HashMap<i32, (String, u64)> = HashMap::new();
    let mut last_overflow_warn: Option<Instant> = None;
    let mut read_buf = vec![0u8; 32 * 1024];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let mut poll_fds: Vec<libc::pollfd> = Vec::with_capacity(3);
        let canary_idx = canary_fd.as_ref().map(|fd| {
            let idx = poll_fds.len();
            poll_fds.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        let write_idx = write_fd.as_ref().map(|fd| {
            let idx = poll_fds.len();
            poll_fds.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        let rename_idx = rename_fd.as_ref().map(|fd| {
            let idx = poll_fds.len();
            poll_fds.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });

        let poll_rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), poll_fds.len() as libc::nfds_t, 500) };
        if poll_rc <= 0 {
            continue;
        }

        let settings = state
            .config
            .read()
            .map(|c| RansomwareSettings::from(&c.ransomware))
            .unwrap_or_else(|_| RansomwareSettings::from(&RansomwareConfig::default()));
        let allowlist = state.allowlist_snapshot();
        let now_ms = state.started_at.elapsed().as_millis() as u64;

        // 1. Drain canary FID events.
        if let (Some(idx), Some(ref fd)) = (canary_idx, &canary_fd) {
            if (poll_fds[idx].revents & libc::POLLIN) != 0 {
                drain_canary_fd(
                    fd.as_raw_fd(),
                    &mut read_buf,
                    &state,
                    self_pid,
                    &settings,
                    &allowlist,
                    &mut canary_mgr,
                    &canary_dir_fids,
                    now_ms,
                    &mut last_overflow_warn,
                );
            }
        }

        // 2. Drain mass-write FD-mode events (`FAN_CLOSE_WRITE`).
        if let (Some(idx), Some(ref fd)) = (write_idx, &write_fd) {
            if (poll_fds[idx].revents & libc::POLLIN) != 0 {
                drain_write_fd(
                    fd.as_raw_fd(),
                    &mut read_buf,
                    &state,
                    self_pid,
                    &settings,
                    &allowlist,
                    &mut burst_tracker,
                    now_ms,
                    &mut last_overflow_warn,
                );
            }
        }

        // 3. Drain mass-rename FID events (`FAN_RENAME` / `FAN_MOVED_*`).
        if let (Some(idx), Some(ref fd)) = (rename_idx, &rename_fd) {
            if (poll_fds[idx].revents & libc::POLLIN) != 0 {
                drain_rename_fd(
                    fd.as_raw_fd(),
                    &mut read_buf,
                    &state,
                    self_pid,
                    &settings,
                    &allowlist,
                    &mut burst_tracker,
                    &mut dir_cache,
                    &mut pending_moves,
                    now_ms,
                    &mut last_overflow_warn,
                );
            }
        }
    }

    info!("anti-ransomware fanotify monitor stopped");
}

fn warn_rate_limited_overflow(channel: &str, last_warn: &mut Option<Instant>) {
    let should_log = last_warn
        .map(|t| t.elapsed() >= OVERFLOW_WARN_COOLDOWN)
        .unwrap_or(true);
    if should_log {
        *last_warn = Some(Instant::now());
        warn!(
            channel,
            "anti-ransomware fanotify queue overflow (FAN_Q_OVERFLOW); some filesystem notifications were dropped"
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_canary_fd(
    raw_fd: RawFd,
    buf: &mut [u8],
    state: &DaemonState,
    self_pid: i32,
    settings: &RansomwareSettings,
    allowlist: &AllowlistSnapshot,
    canary_mgr: &mut CanaryManager,
    canary_dir_fids: &HashMap<DirFidKey, PathBuf>,
    now_ms: u64,
    last_overflow_warn: &mut Option<Instant>,
) {
    loop {
        let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        let parsed = parse_fanotify_fid_events(&buf[..n as usize]);
        for ev in parsed {
            if ev.is_overflow {
                warn_rate_limited_overflow("canary", last_overflow_warn);
                continue;
            }
            if !settings.enabled || !settings.enable_canaries {
                continue;
            }
            if ev.pid <= 2
                || ev.pid == self_pid
                || state.scanner.scand_pid() == Some(ev.pid as u32)
            {
                continue;
            }
            let Some(kind) = canary_kind_from_mask(ev.mask) else {
                continue;
            };
            let Some(ref fid_rec) = ev.dfid_name else {
                continue;
            };
            let Some(dir_path) = canary_dir_fids.get(&fid_rec.dir_fid) else {
                continue;
            };
            let actor = resolve_pid_actor(state, ev.pid as u32);
            if let Some(incident) = canary_mgr.evaluate_event(
                dir_path,
                fid_rec.file_name.as_deref(),
                kind,
                ev.pid as u32,
                actor.tree_id,
                &actor.comm,
                &actor.identity,
                allowlist,
                &settings.allowlist_paths,
                now_ms,
            ) {
                dispatch_ransomware_incident(state, &incident);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_write_fd(
    raw_fd: RawFd,
    buf: &mut [u8],
    state: &DaemonState,
    self_pid: i32,
    settings: &RansomwareSettings,
    allowlist: &AllowlistSnapshot,
    burst_tracker: &mut MassBurstTracker,
    now_ms: u64,
    last_overflow_warn: &mut Option<Instant>,
) {
    let meta_size = size_of::<libc::fanotify_event_metadata>();
    loop {
        let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        let total = n as usize;
        let mut offset = 0usize;

        while offset.saturating_add(meta_size) <= total {
            let meta = unsafe {
                std::ptr::read_unaligned(
                    buf.as_ptr().add(offset) as *const libc::fanotify_event_metadata
                )
            };
            let event_len = meta.event_len as usize;
            if event_len < meta_size || offset.saturating_add(event_len) > total {
                break;
            }
            offset += event_len;

            if meta.vers != libc::FANOTIFY_METADATA_VERSION {
                continue;
            }

            // Handle FAN_Q_OVERFLOW / FAN_NOFD (-1) cleanly without closing -1 or reading /proc/self/fd/-1.
            if (meta.mask & libc::FAN_Q_OVERFLOW) != 0 {
                warn_rate_limited_overflow("mass_write", last_overflow_warn);
                if meta.fd >= 0 {
                    let _guard = unsafe { OwnedFd::from_raw_fd(meta.fd) };
                }
                continue;
            }
            if meta.fd < 0 || meta.fd == FAN_NOFD {
                continue;
            }

            // Immediately wrap valid `meta.fd >= 0` in RAII `OwnedFd` BEFORE any filtering or early returns.
            let event_fd = unsafe { OwnedFd::from_raw_fd(meta.fd) };

            if !settings.enabled || !settings.mass_write_enabled {
                continue;
            }
            if meta.pid <= 2
                || meta.pid == self_pid
                || state.scanner.scand_pid() == Some(meta.pid as u32)
            {
                continue;
            }

            let Ok(target_path) = fs::read_link(format!("/proc/self/fd/{}", event_fd.as_raw_fd()))
            else {
                continue;
            };
            // Scope strictly to configured `watch_mounts` prefixes (important when `/home` shares `/`).
            if !path_starts_with_watch_mount(&target_path, &settings.watch_mounts) {
                continue;
            }
            let path_str = target_path.to_string_lossy();
            if path_str.ends_with(" (deleted)")
                || is_excluded_ransomware_path(&path_str)
                || is_compressed_or_binary_extension(&path_str)
            {
                continue;
            }

            let entropy = read_bounded_entropy_sample_fd(
                event_fd.as_raw_fd(),
                settings.min_entropy_file_bytes,
                settings.entropy_sample_bytes,
            );
            let actor = resolve_pid_actor(state, meta.pid as u32);
            let obs = WriteObservation {
                pid: meta.pid as u32,
                tree_id: actor.tree_id,
                comm: actor.comm,
                identity: actor.identity,
                path: path_str.into_owned(),
                entropy,
                ts_ms: now_ms,
            };
            if let Some(incident) = burst_tracker.record_write(&obs, settings, allowlist) {
                dispatch_ransomware_incident(state, &incident);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_rename_fd(
    raw_fd: RawFd,
    buf: &mut [u8],
    state: &DaemonState,
    self_pid: i32,
    settings: &RansomwareSettings,
    allowlist: &AllowlistSnapshot,
    burst_tracker: &mut MassBurstTracker,
    dir_cache: &mut DirHandlePathCache,
    pending_moves: &mut HashMap<i32, (String, u64)>,
    now_ms: u64,
    last_overflow_warn: &mut Option<Instant>,
) {
    loop {
        let n = unsafe { libc::read(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        let parsed = parse_fanotify_fid_events(&buf[..n as usize]);
        for ev in parsed {
            if ev.is_overflow {
                warn_rate_limited_overflow("mass_rename", last_overflow_warn);
                continue;
            }
            if !settings.enabled || !settings.mass_rename_enabled {
                continue;
            }
            if ev.pid <= 2
                || ev.pid == self_pid
                || state.scanner.scand_pid() == Some(ev.pid as u32)
            {
                continue;
            }

            // Prefer atomic `FAN_RENAME` containing both `OLD_DFID_NAME` and `NEW_DFID_NAME`.
            let rename_pair: Option<(PathBuf, PathBuf)> =
                if let (Some(ref old_rec), Some(ref new_rec)) = (&ev.old_dfid_name, &ev.new_dfid_name)
                {
                    match (
                        dir_cache.resolve_dir(&old_rec.dir_fid),
                        old_rec.file_name.as_deref(),
                        dir_cache.resolve_dir(&new_rec.dir_fid),
                        new_rec.file_name.as_deref(),
                    ) {
                        (Some(old_d), Some(old_n), Some(new_d), Some(new_n)) => {
                            Some((old_d.join(old_n), new_d.join(new_n)))
                        }
                        _ => None,
                    }
                } else if let Some(ref rec) = ev.dfid_name {
                    // Fallback correlation for kernels using `FAN_MOVED_FROM` + `FAN_MOVED_TO`.
                    if (ev.mask & libc::FAN_MOVED_FROM) != 0 {
                        if let (Some(d), Some(name)) =
                            (dir_cache.resolve_dir(&rec.dir_fid), rec.file_name.as_deref())
                        {
                            if pending_moves.len() >= 1_024 {
                                pending_moves.retain(|_, (_, ts)| now_ms.saturating_sub(*ts) < 500);
                            }
                            pending_moves.insert(ev.pid, (d.join(name).to_string_lossy().into_owned(), now_ms));
                        }
                        None
                    } else if (ev.mask & libc::FAN_MOVED_TO) != 0 {
                        if let Some((old_p, ts)) = pending_moves.remove(&ev.pid) {
                            if now_ms.saturating_sub(ts) <= 500 {
                                match (dir_cache.resolve_dir(&rec.dir_fid), rec.file_name.as_deref())
                                {
                                    (Some(d), Some(name)) => Some((PathBuf::from(old_p), d.join(name))),
                                    _ => None,
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

            let Some((old_path, new_path)) = rename_pair else {
                continue;
            };
            if !path_starts_with_watch_mount(&old_path, &settings.watch_mounts)
                && !path_starts_with_watch_mount(&new_path, &settings.watch_mounts)
            {
                continue;
            }

            let actor = resolve_pid_actor(state, ev.pid as u32);
            let obs = RenameObservation {
                pid: ev.pid as u32,
                tree_id: actor.tree_id,
                comm: actor.comm,
                identity: actor.identity,
                old_path: old_path.to_string_lossy().into_owned(),
                new_path: new_path.to_string_lossy().into_owned(),
                ts_ms: now_ms,
            };
            if let Some(incident) = burst_tracker.record_rename(&obs, settings, allowlist) {
                dispatch_ransomware_incident(state, &incident);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use uuid::Uuid;

    fn untrusted_ident(exe: &str) -> ExeIdentity {
        ExeIdentity {
            exe_path: exe.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        }
    }

    fn verified_rpm_ident(exe: &str, pkg: &str) -> ExeIdentity {
        ExeIdentity {
            exe_path: exe.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: Some(pkg.to_string()),
            rpm_verified: true,
        }
    }

    fn deterministic_high_entropy_bytes(len: usize) -> Vec<u8> {
        // xorshift64* PRNG produces uniform byte distribution (H ~ 7.98 bits/byte) deterministically.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let v = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            out.push((v >> 56) as u8);
        }
        out
    }

    #[test]
    fn test_shannon_entropy_plaintext_vs_high_entropy_vs_compressed_extension_skip() {
        let zeros = vec![0u8; 8192];
        assert_eq!(compute_shannon_entropy(&zeros), 0.0);

        let plaintext = b"The quick brown fox jumps over the lazy dog. Personal invoice 2026.\n".repeat(128);
        let h_plain = compute_shannon_entropy(&plaintext);
        assert!(
            h_plain > 3.0 && h_plain < 5.5,
            "expected plaintext entropy in (3.0, 5.5), got {}",
            h_plain
        );

        let encrypted = deterministic_high_entropy_bytes(16_384);
        let h_enc = compute_shannon_entropy(&encrypted);
        assert!(
            h_enc >= 7.8 && h_enc <= 8.0,
            "expected encrypted entropy >= 7.8, got {}",
            h_enc
        );

        // Verify bounded file sampling with O_NOFOLLOW refuses symlinks and samples regular files.
        let base = std::env::temp_dir().join(format!("aegis_ent_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let enc_path = base.join("victim.docx");
        fs::write(&enc_path, &encrypted).unwrap();
        let link_path = base.join("link.docx");
        symlink(&enc_path, &link_path).unwrap();

        let sampled = read_bounded_entropy_sample(&enc_path, 4_096, 16_384)
            .expect("regular file entropy sample");
        assert!(sampled >= 7.8);
        assert!(
            read_bounded_entropy_sample(&link_path, 4_096, 16_384).is_none(),
            "O_NOFOLLOW must refuse symlinks"
        );
        let tiny_path = base.join("tiny.txt");
        fs::write(&tiny_path, b"short").unwrap();
        assert!(
            read_bounded_entropy_sample(&tiny_path, 4_096, 16_384).is_none(),
            "files below min_entropy_file_bytes must be skipped"
        );

        // Compressed/binary/encrypted extensions skipped; user documents are not.
        for skipped in [
            "/home/alice/archive.zip",
            "/home/alice/backup.tar.gz",
            "/home/alice/dump.zst",
            "/home/alice/photo.JPG",
            "/home/alice/video.mkv",
            "/home/alice/notes.sqlite",
            "/home/alice/vault.kdbx",
            "/home/alice/secret.gpg",
        ] {
            assert!(
                is_compressed_or_binary_extension(skipped),
                "expected '{}' to be skipped",
                skipped
            );
        }
        for watched in [
            "/home/alice/report.docx",
            "/home/alice/budget.xlsx",
            "/home/alice/thesis.txt",
            "/home/alice/statement.pdf",
            "/home/alice/notes.md",
        ] {
            assert!(
                !is_compressed_or_binary_extension(watched),
                "expected '{}' to be evaluated",
                watched
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_canary_lifecycle_write_rename_delete_trigger_vs_readonly_and_symlink_refusal() {
        let base = std::env::temp_dir().join(format!("aegis_canary_test_{}", Uuid::new_v4()));
        let safe_dir = base.join("docs");
        let world_writable_dir = base.join("public_777");
        let symlink_dir = base.join("docs_link");
        fs::create_dir_all(&safe_dir).unwrap();
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&world_writable_dir).unwrap();
        fs::set_permissions(&world_writable_dir, fs::Permissions::from_mode(0o777)).unwrap();
        symlink(&safe_dir, &symlink_dir).unwrap();

        let mut mgr = CanaryManager::new();
        // Production deploy_dirs rejects world-writable directories and symlinked directories.
        let count_bad = mgr.deploy_dirs(&[world_writable_dir.clone(), symlink_dir.clone()]);
        assert_eq!(count_bad, 0);
        assert_eq!(mgr.canary_count(), 0);

        // Deploy into safe 0o700 directory.
        let count_ok = mgr.deploy_dirs(&[safe_dir.clone()]);
        assert_eq!(count_ok, CANARY_SPECS.len());
        assert_eq!(mgr.canary_count(), CANARY_SPECS.len());

        let allowlist = AllowlistSnapshot::default();
        let ident = untrusted_ident("/tmp/ransom");
        let canary0 = CANARY_SPECS[0].file_name;
        let canary1 = CANARY_SPECS[1].file_name;
        let canary2 = CANARY_SPECS[2].file_name;

        // 1. Read-only access (e.g. KDE Baloo, backup reader) NEVER triggers.
        assert!(mgr
            .evaluate_event(
                &safe_dir,
                Some(canary0),
                CanaryEventKind::ReadOnly,
                4242,
                4242,
                "baloo_file",
                &ident,
                &allowlist,
                &[],
                1_000,
            )
            .is_none());

        // 2. Spurious Modify event with unchanged content does NOT trigger.
        assert!(mgr
            .evaluate_event(
                &safe_dir,
                Some(canary0),
                CanaryEventKind::Modify,
                4242,
                4242,
                "editor",
                &ident,
                &allowlist,
                &[],
                2_000,
            )
            .is_none());

        // 3. Real modification (overwriting canary0) triggers Critical CanaryTamper.
        fs::write(safe_dir.join(canary0), b"ENCRYPTED_PAYLOAD_DATA").unwrap();
        let hit_write = mgr
            .evaluate_event(
                &safe_dir,
                Some(canary0),
                CanaryEventKind::Modify,
                4242,
                4242,
                "ransom",
                &ident,
                &allowlist,
                &[],
                3_000,
            )
            .expect("canary overwrite must trigger");
        assert_eq!(hit_write.rule_id(), "ransomware:canary_tamper");

        // 4. Rename (canary1 -> canary1.locked) triggers CanaryTamper.
        fs::rename(
            safe_dir.join(canary1),
            safe_dir.join(format!("{}.locked", canary1)),
        )
        .unwrap();
        let hit_rename = mgr
            .evaluate_event(
                &safe_dir,
                Some(canary1),
                CanaryEventKind::MovedFrom,
                4242,
                4242,
                "ransom",
                &ident,
                &allowlist,
                &[],
                4_000,
            )
            .expect("canary rename must trigger");
        assert_eq!(hit_rename.rule_id(), "ransomware:canary_tamper");

        // 5. Delete (canary2 unlinked) triggers CanaryTamper.
        fs::remove_file(safe_dir.join(canary2)).unwrap();
        let hit_delete = mgr
            .evaluate_event(
                &safe_dir,
                Some(canary2),
                CanaryEventKind::Delete,
                4242,
                4242,
                "ransom",
                &ident,
                &allowlist,
                &[],
                5_000,
            )
            .expect("canary delete must trigger");
        assert_eq!(hit_delete.rule_id(), "ransomware:canary_tamper");

        // 6. Existing user file with mismatched content at canary path is never overwritten on redeploy.
        fs::write(safe_dir.join(canary2), b"user custom content").unwrap();
        let mut mgr2 = CanaryManager::new();
        let redeployed = mgr2.deploy_dirs_for_test(&[safe_dir.clone()], false);
        assert_eq!(redeployed, 1); // canary1 was moved away so recreated; canary0 & canary2 had custom content so skipped
        assert_eq!(
            fs::read(safe_dir.join(canary2)).unwrap(),
            b"user custom content"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_mass_write_and_rename_burst_detection_vs_build_cache_and_rpm_archiver_guards() {
        let mut tracker = MassBurstTracker::new();
        let settings = RansomwareSettings::from(&RansomwareConfig::default());
        let allowlist = AllowlistSnapshot::default();

        // 1. Build/cache/VCS paths and compressed extensions NEVER trigger even for untrusted exe.
        let untrusted = untrusted_ident("/tmp/encryptor");
        for i in 0..25 {
            let obs_build = WriteObservation {
                pid: 5000,
                tree_id: 5000,
                comm: "encryptor".to_string(),
                identity: untrusted.clone(),
                path: format!("/home/alice/project/target/debug/dep_{}.o", i),
                entropy: Some(7.95),
                ts_ms: 1_000 + i * 100,
            };
            assert!(tracker.record_write(&obs_build, &settings, &allowlist).is_none());

            let obs_zip = WriteObservation {
                pid: 5000,
                tree_id: 5000,
                comm: "encryptor".to_string(),
                identity: untrusted.clone(),
                path: format!("/home/alice/Documents/bundle_{}.zst", i),
                entropy: Some(7.98),
                ts_ms: 1_000 + i * 100,
            };
            assert!(tracker.record_write(&obs_zip, &settings, &allowlist).is_none());
        }

        // 2. RPM-verified archiver (`tar`) writing high-entropy files is exempt, whereas a process
        //    only spoofing `comm = "tar"` with an unverified binary is NOT exempt.
        let verified_tar = verified_rpm_ident("/usr/bin/tar", "tar");
        for i in 0..20 {
            let obs = WriteObservation {
                pid: 5100,
                tree_id: 5100,
                comm: "tar".to_string(),
                identity: verified_tar.clone(),
                path: format!("/home/alice/Documents/file_{}.docx", i),
                entropy: Some(7.92),
                ts_ms: 2_000 + i * 100,
            };
            assert!(tracker.record_write(&obs, &settings, &allowlist).is_none());
        }

        // 3. Untrusted process (even spoofing `comm = "tar"`) writing 15 high-entropy user docs in 10s triggers!
        let mut fired_write = None;
        for i in 0..15 {
            let obs = WriteObservation {
                pid: 5200,
                tree_id: 5200,
                comm: "tar".to_string(), // spoofed comm must NOT exempt
                identity: untrusted.clone(),
                path: format!("/home/alice/Documents/doc_{}.docx", i),
                entropy: Some(7.88),
                ts_ms: 10_000 + i * 200,
            };
            if let Some(hit) = tracker.record_write(&obs, &settings, &allowlist) {
                fired_write = Some(hit);
            }
        }
        let hit = fired_write.expect("high-entropy mass write burst must trigger");
        assert_eq!(hit.rule_id(), "ransomware:high_entropy_mass_write");
        if let RansomwareIncident::HighEntropyMassWrite {
            distinct_files,
            high_entropy_files,
            ..
        } = hit
        {
            assert_eq!(distinct_files, 15);
            assert_eq!(high_entropy_files, 15);
        } else {
            panic!("expected HighEntropyMassWrite");
        }

        // 4. Atomic-save renames (.tmp, .part, .goutputstream-*, .kate-swp, same-ext renames) NEVER trigger.
        for i in 0..25 {
            for (old_p, new_p) in [
                (
                    format!("/home/alice/Documents/note_{}.txt.tmp", i),
                    format!("/home/alice/Documents/note_{}.txt", i),
                ),
                (
                    format!("/home/alice/Documents/.goutputstream-ABC{}", i),
                    format!("/home/alice/Documents/doc_{}.docx", i),
                ),
                (
                    format!("/home/alice/Documents/dl_{}.pdf.crdownload", i),
                    format!("/home/alice/Documents/dl_{}.pdf", i),
                ),
                (
                    format!("/home/alice/Documents/v1_{}.docx", i),
                    format!("/home/alice/Documents/v2_{}.docx", i),
                ),
                (
                    format!("/home/alice/project/.git/objects/tmp_{}", i),
                    format!("/home/alice/project/.git/objects/obj_{}.locked", i),
                ),
            ] {
                let r_obs = RenameObservation {
                    pid: 5300,
                    tree_id: 5300,
                    comm: "editor".to_string(),
                    identity: untrusted.clone(),
                    old_path: old_p,
                    new_path: new_p,
                    ts_ms: 20_000 + i * 100,
                };
                assert!(tracker.record_rename(&r_obs, &settings, &allowlist).is_none());
            }
        }

        // 5. Mass extension-mutating rename burst (`doc_i.pdf -> doc_i.pdf.locked`) triggers!
        let mut fired_rename = None;
        for i in 0..15 {
            let r_obs = RenameObservation {
                pid: 5400,
                tree_id: 5400,
                comm: "locker".to_string(),
                identity: untrusted.clone(),
                old_path: format!("/home/alice/Documents/invoice_{}.pdf", i),
                new_path: format!("/home/alice/Documents/invoice_{}.pdf.locked", i),
                ts_ms: 30_000 + i * 150,
            };
            if let Some(hit) = tracker.record_rename(&r_obs, &settings, &allowlist) {
                fired_rename = Some(hit);
            }
        }
        let r_hit = fired_rename.expect("mass extension-mutating rename burst must trigger");
        assert_eq!(r_hit.rule_id(), "ransomware:mass_rename_burst");

        // 6. LRU actor cap bounds memory cleanly.
        for k in 0..(MAX_BURST_TRACKER_KEYS + 300) {
            let obs = WriteObservation {
                pid: 10_000 + k as u32,
                tree_id: 10_000 + k as u32,
                comm: "worker".to_string(),
                identity: untrusted_ident(&format!("/tmp/bin_{}", k)),
                path: "/home/alice/Documents/single.txt".to_string(),
                entropy: Some(4.0),
                ts_ms: 50_000 + k as u64,
            };
            let _ = tracker.record_write(&obs, &settings, &allowlist);
        }
        assert!(tracker.tracked_actor_count() <= MAX_BURST_TRACKER_KEYS);
    }

    fn build_fid_info_record(
        info_type: u8,
        fsid: [i32; 2],
        handle_type: i32,
        handle: &[u8],
        name: Option<&str>,
    ) -> Vec<u8> {
        let mut rec = Vec::new();
        // Placeholder 4-byte header
        rec.extend_from_slice(&[info_type, 0, 0, 0]);
        rec.extend_from_slice(&fsid[0].to_ne_bytes());
        rec.extend_from_slice(&fsid[1].to_ne_bytes());
        rec.extend_from_slice(&(handle.len() as u32).to_ne_bytes());
        rec.extend_from_slice(&handle_type.to_ne_bytes());
        rec.extend_from_slice(handle);
        if let Some(n) = name {
            rec.extend_from_slice(n.as_bytes());
            rec.push(0);
        }
        // Align to 4 bytes like kernel fanotify info records.
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        let len_u16 = rec.len() as u16;
        rec[2..4].copy_from_slice(&len_u16.to_ne_bytes());
        rec
    }

    fn build_fanotify_event(mask: u64, pid: i32, fd: i32, info_records: &[Vec<u8>]) -> Vec<u8> {
        let meta_len = size_of::<libc::fanotify_event_metadata>();
        let info_total: usize = info_records.iter().map(|r| r.len()).sum();
        let event_len = meta_len + info_total;
        let meta = libc::fanotify_event_metadata {
            event_len: event_len as u32,
            vers: libc::FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: meta_len as u16,
            mask,
            fd,
            pid,
        };
        let mut out = Vec::with_capacity(event_len);
        let meta_bytes = unsafe {
            std::slice::from_raw_parts(
                (&meta as *const libc::fanotify_event_metadata) as *const u8,
                meta_len,
            )
        };
        out.extend_from_slice(meta_bytes);
        for rec in info_records {
            out.extend_from_slice(rec);
        }
        out
    }

    #[test]
    fn test_fanotify_fid_name_event_buffer_parser_handles_dfid_rename_and_truncated_buffers() {
        // 1. Combined buffer: canary DFID_NAME modify + atomic FAN_RENAME (OLD + NEW) + FAN_Q_OVERFLOW.
        let canary_info = build_fid_info_record(
            libc::FAN_EVENT_INFO_TYPE_DFID_NAME,
            [0x1122, 0x3344],
            1,
            &[0xAA, 0xBB, 0xCC, 0xDD],
            Some(".00_aegis_accounts_backup.txt"),
        );
        let ev1 = build_fanotify_event(libc::FAN_MODIFY, 4321, FAN_NOFD, &[canary_info]);

        let old_info = build_fid_info_record(
            libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME,
            [0x5566, 0x7788],
            2,
            &[1, 2, 3, 4, 5, 6, 7, 8],
            Some("report.pdf"),
        );
        let new_info = build_fid_info_record(
            libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME,
            [0x5566, 0x7788],
            2,
            &[1, 2, 3, 4, 5, 6, 7, 8],
            Some("report.pdf.locked"),
        );
        let ev2 = build_fanotify_event(libc::FAN_RENAME, 9876, FAN_NOFD, &[old_info, new_info]);

        let ev3 = build_fanotify_event(libc::FAN_Q_OVERFLOW, 0, FAN_NOFD, &[]);

        let mut combined = Vec::new();
        combined.extend_from_slice(&ev1);
        combined.extend_from_slice(&ev2);
        combined.extend_from_slice(&ev3);

        let parsed = parse_fanotify_fid_events(&combined);
        assert_eq!(parsed.len(), 3);

        assert_eq!(parsed[0].pid, 4321);
        assert!(!parsed[0].is_overflow);
        let dfid0 = parsed[0].dfid_name.as_ref().expect("dfid_name present");
        assert_eq!(dfid0.dir_fid.fsid, [0x1122, 0x3344]);
        assert_eq!(dfid0.dir_fid.handle_bytes, vec![0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(
            dfid0.file_name.as_deref(),
            Some(".00_aegis_accounts_backup.txt")
        );

        assert_eq!(parsed[1].pid, 9876);
        assert_eq!(
            parsed[1]
                .old_dfid_name
                .as_ref()
                .and_then(|r| r.file_name.as_deref()),
            Some("report.pdf")
        );
        assert_eq!(
            parsed[1]
                .new_dfid_name
                .as_ref()
                .and_then(|r| r.file_name.as_deref()),
            Some("report.pdf.locked")
        );

        assert!(parsed[2].is_overflow);
        assert_eq!(parsed[2].pid, 0);

        // 2. Truncated, zero-length, and malformed buffers MUST produce zero panics.
        assert!(parse_fanotify_fid_events(&[]).is_empty());
        assert!(parse_fanotify_fid_events(&ev1[..10]).is_empty());
        assert!(parse_fanotify_fid_events(&ev1[..ev1.len() - 1]).is_empty());
        let mut corrupt_len = ev1.clone();
        corrupt_len[0..4].copy_from_slice(&0u32.to_ne_bytes());
        assert!(parse_fanotify_fid_events(&corrupt_len).is_empty());

        // 3. Component-safe watch_mounts prefix scoping.
        let mounts = vec![PathBuf::from("/home")];
        assert!(path_starts_with_watch_mount(
            Path::new("/home/alice/Documents/a.docx"),
            &mounts
        ));
        assert!(!path_starts_with_watch_mount(
            Path::new("/home2/alice/Documents/a.docx"),
            &mounts
        ));
        assert!(!path_starts_with_watch_mount(
            Path::new("/var/log/messages"),
            &mounts
        ));
    }

    #[test]
    fn test_close_write_mark_prefers_filesystem_dedups_and_falls_back_to_mount() {
        let mut seen = HashSet::new();
        let fs_a = Some(FsDedupKey::Fsid([10, 20]));
        let fs_b = Some(FsDedupKey::Dev(99));

        // 1. Prefers FAN_MARK_FILESYSTEM on first mount of a superblock.
        let mut called_flags = Vec::new();
        let r1 = apply_close_write_mark_with(fs_a, &mut seen, |flags| {
            called_flags.push(flags);
            Ok(())
        });
        assert_eq!(r1, Ok(WriteMarkApplied::Filesystem));
        assert_eq!(called_flags, vec![libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM]);

        // 2. Second watch_mount on the same superblock (same fsid) is deduplicated with 0 syscalls.
        called_flags.clear();
        let r2 = apply_close_write_mark_with(fs_a, &mut seen, |flags| {
            called_flags.push(flags);
            Ok(())
        });
        assert_eq!(r2, Ok(WriteMarkApplied::AlreadyMarkedFs));
        assert!(called_flags.is_empty());

        // 3. Falls back to FAN_MARK_MOUNT only when FAN_MARK_FILESYSTEM fails.
        called_flags.clear();
        let r3 = apply_close_write_mark_with(fs_b, &mut seen, |flags| {
            called_flags.push(flags);
            if (flags & libc::FAN_MARK_FILESYSTEM) != 0 {
                Err(libc::EPERM)
            } else {
                Ok(())
            }
        });
        assert_eq!(r3, Ok(WriteMarkApplied::MountFallback));
        assert_eq!(
            called_flags,
            vec![
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
            ]
        );

        // 4. Both failing returns both errnos cleanly.
        let r4 = apply_close_write_mark_with(None, &mut seen, |flags| {
            if (flags & libc::FAN_MARK_FILESYSTEM) != 0 {
                Err(libc::EXDEV)
            } else {
                Err(libc::EPERM)
            }
        });
        assert_eq!(r4, Err((libc::EXDEV, libc::EPERM)));

        // 5. EXDEV classification helper for Btrfs FID filesystem mark downgrade to INFO.
        assert!(is_expected_btrfs_fid_fs_exdev(Some(libc::EXDEV)));
        assert!(!is_expected_btrfs_fid_fs_exdev(Some(libc::EPERM)));
        assert!(!is_expected_btrfs_fid_fs_exdev(None));
    }

    #[test]
    fn test_flatpak_and_browser_cache_exclusions_preserve_documents_flatpak_data_and_canaries() {
        // 1. Flatpak app cache paths and app-rooted browser cache subdirs MUST be excluded.
        let excluded_paths = [
            "/home/alice/.var/app/com.brave.Browser/cache/BraveSoftware/Brave-Browser/Default/Cache/Cache_Data/f_000012",
            "/home/alice/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/Code Cache/js/0a1b2c3d",
            "/home/alice/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/GPUCache/data_1",
            "/home/alice/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/DawnCache/001",
            "/home/alice/.var/app/io.gitlab.librewolf-community/cache/librewolf/prof.default/cache2/entries/ABC123",
            "/home/alice/.var/app/org.mozilla.firefox/config/mozilla/firefox/prof/cache2/entries/DEF456",
        ];
        for p in excluded_paths {
            assert!(
                is_excluded_ransomware_path(p),
                "expected Flatpak/browser cache path '{}' to be excluded",
                p
            );
        }

        // 2. User document folders (even with spoofed `Cache_Data` / `Code Cache` subdir),
        //    Flatpak `data/` dirs, non-cache Flatpak config files, and canaries MUST NOT be excluded.
        let protected_paths = [
            "/home/alice/Documents/report.docx",
            "/home/alice/Documents/Cache_Data/secret.docx",
            "/home/alice/Desktop/Code Cache/notes.txt",
            "/home/alice/Pictures/GPUCache/family.raw",
            "/home/alice/Downloads/cache2/entries/archive.bin",
            "/home/alice/Projects/DawnCache/main.rs",
            "/home/alice/.var/app/md.obsidian.Obsidian/data/vault/journal.md",
            "/home/alice/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/Bookmarks",
            "/home/alice/.var/app/../cache/escape.bin",
            "/home/alice/Documents/.00_aegis_accounts_backup.txt",
        ];
        for p in protected_paths {
            assert!(
                !is_excluded_ransomware_path(p),
                "protected path '{}' must NEVER be excluded from ransomware tracking",
                p
            );
        }

        // 3. Burst tracker stays completely silent for 45 high-entropy Flatpak Brave cache writes,
        //    but STILL fires HighEntropyMassWrite on 20 high-entropy writes to `~/Documents/Cache_Data/`.
        let mut tracker = MassBurstTracker::default();
        let settings = RansomwareSettings::from(&RansomwareConfig::default());
        let allow = AllowlistSnapshot::default();
        let brave_ident = ExeIdentity {
            exe_path: "/app/brave/brave".to_string(),
            exe_deleted: false,
            other_mount_ns: true,
            host_inode_matches: false,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        };

        for i in 0..45u64 {
            let obs = WriteObservation {
                pid: 9001,
                tree_id: 9000,
                comm: "ThreadPoolForeg".to_string(),
                identity: brave_ident.clone(),
                path: format!(
                    "/home/alice/.var/app/com.brave.Browser/cache/BraveSoftware/Brave-Browser/Default/Cache/Cache_Data/f_{:06}",
                    i
                ),
                entropy: Some(7.99),
                ts_ms: 100_000 + i * 50,
            };
            assert!(
                tracker.record_write(&obs, &settings, &allow).is_none(),
                "Flatpak Brave cache writes must not trigger ransomware alert"
            );
        }

        let mut hit = None;
        for i in 0..25u64 {
            let obs = WriteObservation {
                pid: 9002,
                tree_id: 9002,
                comm: "locker".to_string(),
                identity: ExeIdentity {
                    exe_path: "/tmp/locker".to_string(),
                    exe_deleted: false,
                    other_mount_ns: false,
                    host_inode_matches: true,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
                path: format!("/home/alice/Documents/Cache_Data/file_{}.docx", i),
                entropy: Some(7.98),
                ts_ms: 200_000 + i * 50,
            };
            if let Some(inc) = tracker.record_write(&obs, &settings, &allow) {
                hit = Some(inc);
                break;
            }
        }
        assert!(
            matches!(hit, Some(RansomwareIncident::HighEntropyMassWrite { .. })),
            "ransomware writing into ~/Documents/Cache_Data/ must still fire HighEntropyMassWrite"
        );
    }
}

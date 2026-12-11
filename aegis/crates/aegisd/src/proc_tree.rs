//! Full userspace process-tree tracker keyed by `(pid, start_time_ns)`,
//! cached exe SHA256 + `rpm -qf`/`rpm -Vf` verifier, protected session-ancestor list,
//! and `pidfd_open` + `start_time_ns` verified signal sender.

use aegis_common::config::EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS;
use aegis_common::ipc::LineageHopDto;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Unique composite key identifying a Linux process instance across PID wraparounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub start_time_ns: u64,
}

/// Resolved binary identity (canonical path, deleted flag, informational mount-ns flag,
/// host-inode match flag, SHA256, and RPM ownership/integrity).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExeIdentity {
    pub exe_path: String,
    #[serde(default)]
    pub exe_deleted: bool,
    /// Informational only: true when `/proc/<pid>/ns/mnt` differs from PID 1's mount ns
    /// (does NOT by itself decide RPM trust — `(dev, ino)` file identity does).
    #[serde(default)]
    pub other_mount_ns: bool,
    /// True ONLY when `(dev, ino)` of the process's exe matches `(dev, ino)` of the
    /// canonical path as seen from the host filesystem (and `exe_deleted == false`).
    #[serde(default)]
    pub host_inode_matches: bool,
    pub sha256: Option<String>,
    pub rpm_package: Option<String>,
    pub rpm_verified: bool,
}

/// Reads the mount namespace inode number from `/proc/<pid>/ns/mnt`.
pub fn read_mount_ns_inode(pid: u32) -> Option<u64> {
    fs::metadata(format!("/proc/{}/ns/mnt", pid))
        .ok()
        .map(|m| m.ino())
}

/// Verifies that an open file descriptor `raw_fd` has the exact same `(dev, ino)` as the
/// canonical host path resolved from `target_path` (and that `target_path` is not deleted).
///
/// Used by the fanotify/scanner fast-path so systemd-sandboxed processes executing host inodes
/// stay verifiable while Flatpak/Podman/bwrap files with different inodes never skip scanning.
pub fn fd_matches_host_canonical_path(raw_fd: RawFd, target_path: &Path) -> Option<PathBuf> {
    let raw_str = target_path.to_string_lossy();
    if raw_str.is_empty() || raw_str.ends_with(" (deleted)") {
        return None;
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
        return None;
    }
    let fd_dev = st.st_dev as u64;
    let fd_ino = st.st_ino as u64;

    let canonical = fs::canonicalize(target_path).ok()?;
    let host_meta = fs::metadata(&canonical).ok()?;
    if host_meta.dev() == fd_dev && host_meta.ino() == fd_ino {
        Some(canonical)
    } else {
        None
    }
}

fn proc_exe_matches_host_canonical(pid: u32, clean_exe: &str) -> bool {
    if clean_exe.is_empty() || !clean_exe.starts_with('/') {
        return false;
    }
    let Ok(proc_meta) = fs::metadata(format!("/proc/{}/exe", pid)) else {
        return false;
    };
    let Ok(canonical) = fs::canonicalize(clean_exe) else {
        return false;
    };
    let Ok(host_meta) = fs::metadata(&canonical) else {
        return false;
    };
    host_meta.dev() == proc_meta.dev() && host_meta.ino() == proc_meta.ino()
}

/// Binary verification marker embedded into `aegisd` for real-Fedora `bwrap --ro-bind-data`
/// Flatpak `.flatpak-info` verification.
pub const STAGE10_FLATPAK_ROBIND_MARKER: &str = "aegisd_stage10_flatpak_robind_v1";

/// Maximum size accepted when reading `.flatpak-info` files (64 KiB).
const MAX_FLATPAK_INFO_BYTES: usize = 65_536;
/// Maximum size accepted when reading `/proc/<pid>/mountinfo` (512 KiB).
const MAX_MOUNTINFO_BYTES: usize = 512 * 1024;

/// Verified Flatpak instance identity used ONLY for minimal verified Flatpak exceptions
/// (same-instance `ptrace`, verified Flatpak browser web-sweep, and Rule 6 RO `/app`+`/usr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatpakInstanceIdentity {
    pub uid: u32,
    pub app_id: String,
    pub instance_id: String,
    pub info_dev_ino: (u64, u64),
    pub cgroup_scope: String,
}

fn is_safe_flatpak_token(s: &str, allow_dot: bool) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || (allow_dot && b == b'.')
        })
}

/// Returns `true` when `s` is a syntactically valid Flatpak application ID (no traversal/control chars).
pub fn is_safe_flatpak_app_id(s: &str) -> bool {
    is_safe_flatpak_token(s, true)
}

/// Parses `[Application] name=<app_id>` and `[Instance] instance-id=<instance_id>`
/// from a `.flatpak-info` INI file. Rejects path traversal or control characters.
pub fn parse_flatpak_info(raw: &str) -> Option<(String, String)> {
    let mut section = "";
    let mut app_id: Option<String> = None;
    let mut instance_id: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = &trimmed[1..trimmed.len() - 1];
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match (section, key) {
            ("Application", "name") if is_safe_flatpak_token(val, true) => {
                app_id = Some(val.to_string());
            }
            ("Instance", "instance-id") if is_safe_flatpak_token(val, false) => {
                instance_id = Some(val.to_string());
            }
            _ => {}
        }
    }

    Some((app_id?, instance_id?))
}

fn unescape_systemd_unit_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a cgroup v2 line (`0::<path>`) and extracts `(scope_path, unescaped_app_id)` for a
/// systemd Flatpak scope (`app-flatpak-<escaped_app_id>-<suffix>.scope`).
pub fn parse_flatpak_cgroup_scope(raw_cgroup: &str) -> Option<(String, String)> {
    for line in raw_cgroup.lines() {
        let Some(cg_path) = line.strip_prefix("0::") else {
            continue;
        };
        let cg_path = cg_path.trim();
        let mut prefix_segments: Vec<&str> = Vec::new();
        for seg in cg_path.split('/') {
            if seg.is_empty() {
                continue;
            }
            prefix_segments.push(seg);
            if let Some(rest) = seg
                .strip_prefix("app-flatpak-")
                .and_then(|s| s.strip_suffix(".scope"))
            {
                let (escaped_app, suffix) = rest.rsplit_once('-')?;
                if escaped_app.is_empty() || suffix.is_empty() {
                    return None;
                }
                let unescaped_app = unescape_systemd_unit_segment(escaped_app);
                let scope_path = format!("/{}", prefix_segments.join("/"));
                return Some((scope_path, unescaped_app));
            }
        }
    }
    None
}

fn flatpak_cgroup_app_matches_info_app(cgroup_app: &str, info_app_id: &str) -> bool {
    if cgroup_app == info_app_id {
        return true;
    }
    // Flatpak/systemd may replace '-' with '_' when constructing transient scope unit names.
    cgroup_app.replace('_', "-") == info_app_id.replace('_', "-")
}

fn read_real_uid_from_proc_status(status_path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(status_path).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

/// Parses `/proc/<pid>/mountinfo` and returns `true` ONLY when the active (last) mount entry
/// whose mount point (field 5) is `/.flatpak-info` has `ro` in its comma-separated per-mount
/// options (field 6). Handles real Fedora `bwrap --ro-bind-data` private tmpfs mounts.
pub fn mountinfo_has_ro_flatpak_info(raw_mountinfo: &str) -> bool {
    let mut active_is_ro: Option<bool> = None;
    for line in raw_mountinfo.lines() {
        let mut fields = line.split_ascii_whitespace();
        let _mount_id = fields.next();
        let _parent_id = fields.next();
        let _maj_min = fields.next();
        let _root = fields.next();
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(mount_opts) = fields.next() else {
            continue;
        };
        if mount_point == "/.flatpak-info" {
            active_is_ro = Some(mount_opts.split(',').any(|opt| opt == "ro"));
        }
    }
    active_is_ro == Some(true)
}

/// Safely reads a non-symlink regular file up to `max_bytes`, returning `(dev, ino, bytes)`.
/// Refuses symlinks, non-regular files, and files exceeding `max_bytes`.
fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Option<(u64, u64, Vec<u8>)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some((meta.dev(), meta.ino(), buf))
}

/// Reads `/proc/<pid>/mountinfo` with a hard byte cap (`MAX_MOUNTINFO_BYTES`).
fn read_mountinfo_bounded(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take((MAX_MOUNTINFO_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_MOUNTINFO_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Resolves and cross-verifies a process's Flatpak instance identity against kernel-enforced
/// mount namespace, cgroup v2 scope, and host-side `/run/user/<uid>/.flatpak/<instance>/info`.
///
/// Verification paths:
/// 1. Fast path: exact `(dev, ino)` match between `/proc/<pid>/root/.flatpak-info` and
///    `/run/user/<uid>/.flatpak/<instance_id>/info`.
/// 2. Real-Fedora `bwrap --ro-bind-data` path: when `(dev, ino)` differs because bubblewrap
///    bind-mounted a private read-only tmpfs file onto `/.flatpak-info`, require BOTH:
///    - `/proc/<pid>/mountinfo` active mount for `/.flatpak-info` carries `ro` in field 6, AND
///    - byte-for-byte identical contents (<= 64 KiB, regular non-symlink files) parsing to the
///      exact same `(app_id, instance_id)` matching the systemd cgroup v2 scope.
pub fn resolve_flatpak_instance_with_roots(
    pid: u32,
    proc_root: &Path,
    run_user_root: &Path,
) -> Option<FlatpakInstanceIdentity> {
    if pid <= 2 {
        return None;
    }

    // 1. Must be in a non-host mount namespace (rejects host processes immediately)
    let pid1_mnt_ns = fs::metadata(proc_root.join("1/ns/mnt")).ok()?.ino();
    let proc_mnt_ns = fs::metadata(proc_root.join(format!("{}/ns/mnt", pid)))
        .ok()?
        .ino();
    if proc_mnt_ns == pid1_mnt_ns {
        return None;
    }

    // 2. Process real UID from /proc/<pid>/status
    let uid = read_real_uid_from_proc_status(&proc_root.join(format!("{}/status", pid)))?;

    // 3. Kernel-enforced cgroup v2 Flatpak scope (`app-flatpak-<app>-<suffix>.scope`)
    let cg_raw = fs::read_to_string(proc_root.join(format!("{}/cgroup", pid))).ok()?;
    let (cgroup_scope, cgroup_app_id) = parse_flatpak_cgroup_scope(&cg_raw)?;

    // 4. Read `/proc/<pid>/root/.flatpak-info` (regular file, non-symlink, <= 64 KiB)
    let proc_info_path = proc_root.join(format!("{}/root/.flatpak-info", pid));
    let (proc_dev, proc_ino, proc_bytes) =
        read_regular_file_bounded(&proc_info_path, MAX_FLATPAK_INFO_BYTES)?;
    let proc_info_raw = std::str::from_utf8(&proc_bytes).ok()?;
    let (app_id, instance_id) = parse_flatpak_info(proc_info_raw)?;

    if !flatpak_cgroup_app_matches_info_app(&cgroup_app_id, &app_id) {
        return None;
    }

    // 5. Cross-verify against host-side `/run/user/<uid>/.flatpak/<instance_id>/info`
    let host_info_path = run_user_root
        .join(uid.to_string())
        .join(".flatpak")
        .join(&instance_id)
        .join("info");
    let (host_dev, host_ino, host_bytes) =
        read_regular_file_bounded(&host_info_path, MAX_FLATPAK_INFO_BYTES)?;

    let exact_inode_match = (host_dev, host_ino) == (proc_dev, proc_ino);
    if !exact_inode_match {
        // Real-Fedora `bwrap --ro-bind-data` fallback: require kernel mountinfo `ro` on
        // `/.flatpak-info` AND byte-for-byte identical contents parsing to the same identity.
        let mountinfo_path = proc_root.join(format!("{}/mountinfo", pid));
        let mountinfo_raw = read_mountinfo_bounded(&mountinfo_path)?;
        if !mountinfo_has_ro_flatpak_info(&mountinfo_raw) {
            return None;
        }
        if proc_bytes != host_bytes {
            return None;
        }
        let host_info_raw = std::str::from_utf8(&host_bytes).ok()?;
        let (host_app_id, host_instance_id) = parse_flatpak_info(host_info_raw)?;
        if host_app_id != app_id || host_instance_id != instance_id {
            return None;
        }
    }

    Some(FlatpakInstanceIdentity {
        uid,
        app_id,
        instance_id,
        info_dev_ino: (host_dev, host_ino),
        cgroup_scope,
    })
}

/// Resolves and cross-verifies a process's Flatpak instance identity on the live host
/// (`/proc` + `/run/user`). Fails closed (`None`) for non-Flatpak or spoofed processes.
pub fn resolve_flatpak_instance(pid: u32) -> Option<FlatpakInstanceIdentity> {
    resolve_flatpak_instance_with_roots(pid, Path::new("/proc"), Path::new("/run/user"))
}

pub fn are_same_flatpak_instance_with_roots(
    tracer_pid: u32,
    tracee_pid: u32,
    proc_root: &Path,
    run_user_root: &Path,
) -> bool {
    if tracer_pid <= 2 || tracee_pid <= 2 || tracer_pid == tracee_pid {
        return false;
    }
    let Some(tracer) = resolve_flatpak_instance_with_roots(tracer_pid, proc_root, run_user_root)
    else {
        return false;
    };
    let Some(tracee) = resolve_flatpak_instance_with_roots(tracee_pid, proc_root, run_user_root)
    else {
        return false;
    };
    tracer == tracee
}

/// Returns true ONLY when both `tracer_pid` and `tracee_pid` are verified to belong to the
/// exact same Flatpak app instance (same UID, app-id, instance-id, host-anchored `.flatpak-info`
/// `(dev, ino)`, and systemd `app-flatpak-*.scope` cgroup). Fails closed (`false`) on any error.
pub fn are_same_flatpak_instance(tracer_pid: u32, tracee_pid: u32) -> bool {
    are_same_flatpak_instance_with_roots(
        tracer_pid,
        tracee_pid,
        Path::new("/proc"),
        Path::new("/run/user"),
    )
}

/// Cooldown applied to `ExeIdentityCache` after an RPM lookup times out so repeated events
/// during `dnf`/rpmdb lock contention do not re-spawn `rpm` continuously.
pub const RPM_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(30);

/// Maximum stdout bytes read from an `rpm` child process before truncating.
const MAX_RPM_STDOUT_BYTES: usize = 256 * 1024;

/// Outcome of executing a subprocess under a single shared `Instant` deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandDeadlineOutcome {
    Completed { success: bool, stdout: Vec<u8> },
    TimedOut,
    SpawnFailed,
}

/// Runs `bin` with fixed `args` (no shell) under a shared wall-clock `deadline`.
/// Drains stdout non-blockingly so pipes cannot deadlock, and kills + reaps the child
/// if `deadline` is reached so no zombie processes leak.
pub fn run_command_with_deadline(
    bin: &str,
    args: &[&str],
    deadline: Instant,
) -> CommandDeadlineOutcome {
    if Instant::now() >= deadline {
        return CommandDeadlineOutcome::TimedOut;
    }

    let mut child = match Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return CommandDeadlineOutcome::SpawnFailed,
    };

    let mut stdout_buf = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        let fd = stdout.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let mut chunk = [0u8; 4096];
        loop {
            let now = Instant::now();
            if now >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return CommandDeadlineOutcome::TimedOut;
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 25) as libc::c_int;

            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            let poll_rc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
            if poll_rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if poll_rc == 0 {
                continue;
            }

            let mut eof = false;
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        let space = MAX_RPM_STDOUT_BYTES.saturating_sub(stdout_buf.len());
                        if space > 0 {
                            stdout_buf.extend_from_slice(&chunk[..n.min(space)]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }
            if eof {
                break;
            }
        }
    }

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return CommandDeadlineOutcome::Completed {
                    success: status.success(),
                    stdout: stdout_buf,
                };
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return CommandDeadlineOutcome::TimedOut;
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(5));
                std::thread::sleep(sleep_for);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return CommandDeadlineOutcome::SpawnFailed;
            }
        }
    }
}

/// Result of an RPM ownership + integrity verification lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmLookupOutcome {
    /// Definitive result: owned by `Some(pkg)` (verified or unverified) or cleanly unowned `(None, false)`.
    Resolved {
        rpm_package: Option<String>,
        rpm_verified: bool,
    },
    /// Timed out before completion: MUST resolve strictly to `(None, false)` (never verified)
    /// and leave `ProcessNode::rpm_checked = false` so verification retries after the cooldown.
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ExeCacheKey {
    dev: u64,
    ino: u64,
    exe_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    size: u64,
}

struct CachedExeEntry {
    fingerprint: FileFingerprint,
    identity: ExeIdentity,
    /// `true` for definitive outcomes (verified, failed verify, unowned, non-matching inode);
    /// `false` for temporary timeout cooldown entries.
    definitive: bool,
    /// `Some(deadline)` for temporary timeout cooldown entries; `None` for definitive entries.
    expires_at: Option<Instant>,
    last_touched: u64,
}

/// Bounded maximum number of RPM packages retained in the per-package `rpm -Vf` verification cache.
pub const MAX_PACKAGE_VERIFY_CACHE: usize = 512;

/// TTL for cached per-package `rpm -Vf --nodeps --noscripts` results (10 minutes).
const PACKAGE_VERIFY_TTL: Duration = Duration::from_secs(600);

/// Minimum first-time verification budget for multi-file packages (`plasma-workspace`, `brave-browser`).
const PACKAGE_VERIFY_MIN_BUDGET: Duration = Duration::from_millis(2_000);

struct CachedPackageVerify {
    failed_paths: HashSet<String>,
    verified_at: Instant,
    last_touched: u64,
}

/// Outcome of querying `rpm -qf --qf %{NAME} <path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RpmOwnerOutcome {
    Owned(String),
    Unowned,
    TimedOut,
}

/// Outcome of running `rpm -Vf --nodeps --noscripts <path>` for a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RpmPackageVerifyOutcome {
    Verified { failed_paths: HashSet<String> },
    SpawnFailed,
    TimedOut,
}

/// LRU cache for `rpm -qf` / `rpm -Vf` verification results, keyed by `(dev, ino, exe_path)`
/// so different-inode container binaries never inherit host RPM identity, plus a bounded
/// per-package `rpm -Vf` cache so verifying one binary in a multi-binary package verifies
/// sibling binaries in O(1). Does NOT compute per-miss SHA-256 on the eBPF hot path.
pub struct ExeIdentityCache {
    entries: HashMap<ExeCacheKey, CachedExeEntry>,
    pkg_verify_cache: HashMap<String, CachedPackageVerify>,
    host_mount_ns_ino: Option<u64>,
    max_entries: usize,
    max_pkg_verify_entries: usize,
    rpm_timeout: Duration,
    timeout_cooldown: Duration,
    seq: u64,
}

impl ExeIdentityCache {
    pub fn new(max_entries: usize) -> Self {
        Self::with_rpm_timeout(
            max_entries,
            Duration::from_millis(EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS),
        )
    }

    pub fn with_rpm_timeout(max_entries: usize, rpm_timeout: Duration) -> Self {
        Self::with_options(
            max_entries,
            read_mount_ns_inode(1),
            rpm_timeout,
            RPM_TIMEOUT_COOLDOWN,
        )
    }

    pub fn with_host_mount_ns(max_entries: usize, host_mount_ns_ino: Option<u64>) -> Self {
        Self::with_options(
            max_entries,
            host_mount_ns_ino,
            Duration::from_millis(EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS),
            RPM_TIMEOUT_COOLDOWN,
        )
    }

    pub fn with_options(
        max_entries: usize,
        host_mount_ns_ino: Option<u64>,
        rpm_timeout: Duration,
        timeout_cooldown: Duration,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            pkg_verify_cache: HashMap::new(),
            host_mount_ns_ino,
            max_entries: max_entries.max(256),
            max_pkg_verify_entries: MAX_PACKAGE_VERIFY_CACHE,
            rpm_timeout,
            timeout_cooldown,
            seq: 1,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_max_pkg_verify_entries_for_test(&mut self, max_entries: usize) {
        self.max_pkg_verify_entries = max_entries.max(1);
    }

    #[cfg(test)]
    pub(crate) fn pkg_verify_cache_len(&self) -> usize {
        self.pkg_verify_cache.len()
    }

    pub fn set_rpm_timeout(&mut self, rpm_timeout: Duration) {
        self.rpm_timeout = rpm_timeout;
    }

    pub fn is_other_ns(&self, proc_mount_ns_ino: Option<u64>) -> bool {
        matches!(
            (self.host_mount_ns_ino, proc_mount_ns_ino),
            (Some(host_ino), Some(proc_ino)) if proc_ino != host_ino
        )
    }

    /// Resolves binary identity for a running process `pid`, returning `(identity, rpm_checked_definitive)`.
    /// Trusts RPM lookups ONLY when `(dev, ino)` of `/proc/<pid>/exe` matches `(dev, ino)`
    /// of the canonical host path (and `exe_deleted == false`).
    pub fn resolve_for_pid_checked(&mut self, pid: u32, exe_path: &str) -> (ExeIdentity, bool) {
        let proc_mnt_ns = read_mount_ns_inode(pid);
        let proc_exe = PathBuf::from(format!("/proc/{}/exe", pid));
        let timeout = self.rpm_timeout;
        let verify_budget = timeout.max(PACKAGE_VERIFY_MIN_BUDGET);
        self.resolve_with_pkg_verifier(
            exe_path,
            proc_mnt_ns,
            Some(&proc_exe),
            |p| query_rpm_owner_default_bin(p, timeout),
            |_pkg, p| verify_rpm_package_default_bin(p, verify_budget),
        )
    }

    /// Resolves binary identity for a running process `pid`.
    pub fn resolve_for_pid(&mut self, pid: u32, exe_path: &str) -> ExeIdentity {
        self.resolve_for_pid_checked(pid, exe_path).0
    }

    /// Resolves binary identity for a host-filesystem path.
    pub fn resolve_host_path(&mut self, exe_path: &str) -> ExeIdentity {
        let timeout = self.rpm_timeout;
        let verify_budget = timeout.max(PACKAGE_VERIFY_MIN_BUDGET);
        self.resolve_with_pkg_verifier(
            exe_path,
            self.host_mount_ns_ino,
            None,
            |p| query_rpm_owner_default_bin(p, timeout),
            |_pkg, p| verify_rpm_package_default_bin(p, verify_budget),
        )
        .0
    }

    #[cfg(test)]
    fn resolve_with_verifier<F>(
        &mut self,
        exe_path: &str,
        proc_mount_ns_ino: Option<u64>,
        proc_exe_path: Option<&Path>,
        mut rpm_verifier: F,
    ) -> ExeIdentity
    where
        F: FnMut(&str) -> (Option<String>, bool),
    {
        self.resolve_with_outcome_verifier(exe_path, proc_mount_ns_ino, proc_exe_path, |p| {
            let (rpm_package, rpm_verified) = rpm_verifier(p);
            RpmLookupOutcome::Resolved {
                rpm_package,
                rpm_verified,
            }
        })
        .0
    }

    pub(crate) fn resolve_with_outcome_verifier<F>(
        &mut self,
        exe_path: &str,
        proc_mount_ns_ino: Option<u64>,
        proc_exe_path: Option<&Path>,
        mut rpm_verifier: F,
    ) -> (ExeIdentity, bool)
    where
        F: FnMut(&str) -> RpmLookupOutcome,
    {
        let other_mount_ns = self.is_other_ns(proc_mount_ns_ino);

        let trimmed = exe_path.trim();
        if let Some(base) = trimmed.strip_suffix(" (deleted)") {
            return (
                ExeIdentity {
                    exe_path: base.trim().to_string(),
                    exe_deleted: true,
                    other_mount_ns,
                    host_inode_matches: false,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
                true,
            );
        }
        let cleaned = trimmed;
        if cleaned.is_empty()
            || !cleaned.starts_with('/')
            || cleaned.starts_with("/memfd:")
            || cleaned.starts_with("/proc/")
            || cleaned.starts_with("/dev/")
        {
            return (
                ExeIdentity {
                    exe_path: cleaned.to_string(),
                    exe_deleted: false,
                    other_mount_ns,
                    host_inode_matches: false,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
                true,
            );
        }

        // Stat the actual executable (`/proc/<pid>/exe` for a process, or host path directly).
        let actual_file: &Path = proc_exe_path.unwrap_or_else(|| Path::new(cleaned));
        let actual_meta = match fs::metadata(actual_file) {
            Ok(m) => m,
            Err(err) => {
                // Short-lived host-namespace process may exit before `/proc/<pid>/exe` is stat'd.
                // Never apply host fallback to foreign mount namespaces, deleted paths, or temp/memfd paths.
                if proc_exe_path.is_some()
                    && err.kind() == std::io::ErrorKind::NotFound
                    && !other_mount_ns
                    && !is_suspicious_exec_path(cleaned)
                {
                    if let Some(cached) = self.lookup_verified_host_cached_entry(cleaned) {
                        return (cached, true);
                    }
                    return (
                        ExeIdentity {
                            exe_path: cleaned.to_string(),
                            exe_deleted: false,
                            other_mount_ns,
                            host_inode_matches: false,
                            sha256: None,
                            rpm_package: None,
                            rpm_verified: false,
                        },
                        false,
                    );
                }
                return (
                    ExeIdentity {
                        exe_path: cleaned.to_string(),
                        exe_deleted: false,
                        other_mount_ns,
                        host_inode_matches: false,
                        sha256: None,
                        rpm_package: None,
                        rpm_verified: false,
                    },
                    true,
                );
            }
        };

        // Compare `(dev, ino)` of the process exe against `(dev, ino)` of the canonical host path.
        let canonical_host = fs::canonicalize(cleaned).ok();
        let host_meta = canonical_host.as_deref().and_then(|p| fs::metadata(p).ok());
        let host_inode_matches = match host_meta {
            Some(ref hm) => hm.dev() == actual_meta.dev() && hm.ino() == actual_meta.ino(),
            None => false,
        };
        let resolved_exe_path = if host_inode_matches {
            canonical_host
                .as_deref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| cleaned.to_string())
        } else {
            cleaned.to_string()
        };

        let fp = FileFingerprint {
            dev: actual_meta.dev(),
            ino: actual_meta.ino(),
            mtime_sec: actual_meta.mtime(),
            size: actual_meta.len(),
        };

        self.seq = self.seq.wrapping_add(1);
        let cur_seq = self.seq;
        let now = Instant::now();

        let cache_key = ExeCacheKey {
            dev: fp.dev,
            ino: fp.ino,
            exe_path: resolved_exe_path.clone(),
        };

        if let Some(hit) = self.entries.get_mut(&cache_key) {
            let not_expired = hit.expires_at.is_none_or(|exp| now < exp);
            if hit.fingerprint == fp
                && hit.identity.host_inode_matches == host_inode_matches
                && not_expired
            {
                hit.last_touched = cur_seq;
                let mut out = hit.identity.clone();
                // `other_mount_ns` is informational per process, not a property of the file.
                out.other_mount_ns = other_mount_ns;
                return (out, hit.definitive);
            }
        }

        // Never compute 64 MiB SHA-256 on the eBPF hot path; static scanner/allowlist handles hashing.
        let (rpm_package, rpm_verified, definitive, expires_at) = if host_inode_matches {
            match rpm_verifier(&resolved_exe_path) {
                RpmLookupOutcome::Resolved {
                    rpm_package,
                    rpm_verified,
                } => (rpm_package, rpm_verified, true, None),
                RpmLookupOutcome::TimedOut => {
                    // Fail closed: timeout MUST resolve to unverified with a 30s negative cooldown
                    // and leave `node.rpm_checked = false` so the node re-verifies after cooldown.
                    (None, false, false, Some(now + self.timeout_cooldown))
                }
            }
        } else {
            (None, false, true, None)
        };

        let identity = ExeIdentity {
            exe_path: resolved_exe_path,
            exe_deleted: false,
            other_mount_ns,
            host_inode_matches,
            sha256: None,
            rpm_package,
            rpm_verified,
        };

        if self.entries.len() >= self.max_entries {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_touched)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }

        self.entries.insert(
            cache_key,
            CachedExeEntry {
                fingerprint: fp,
                identity: identity.clone(),
                definitive,
                expires_at,
                last_touched: cur_seq,
            },
        );

        (identity, definitive)
    }

    /// Checks whether `cleaned` matches an already-verified canonical host binary in the LRU cache
    /// (verified `(dev, ino, mtime, size)` on disk right now). Used strictly for host-namespace
    /// short-lived processes whose `/proc/<pid>/exe` disappeared (`ENOENT`) on exit.
    fn lookup_verified_host_cached_entry(&mut self, cleaned: &str) -> Option<ExeIdentity> {
        let canonical = fs::canonicalize(cleaned).ok()?;
        let host_meta = fs::metadata(&canonical).ok()?;
        let canonical_str = canonical.to_string_lossy().to_string();
        let fp = FileFingerprint {
            dev: host_meta.dev(),
            ino: host_meta.ino(),
            mtime_sec: host_meta.mtime(),
            size: host_meta.len(),
        };
        let key = ExeCacheKey {
            dev: fp.dev,
            ino: fp.ino,
            exe_path: canonical_str,
        };
        let now = Instant::now();
        self.seq = self.seq.wrapping_add(1);
        let cur_seq = self.seq;
        let hit = self.entries.get_mut(&key)?;
        let not_expired = hit.expires_at.is_none_or(|exp| now < exp);
        if hit.definitive
            && not_expired
            && hit.fingerprint == fp
            && hit.identity.host_inode_matches
            && hit.identity.rpm_verified
            && !hit.identity.exe_deleted
        {
            hit.last_touched = cur_seq;
            let mut out = hit.identity.clone();
            out.other_mount_ns = false;
            return Some(out);
        }
        None
    }

    /// Package-cache-aware resolver separating fast `rpm -qf` ownership lookup from bounded
    /// per-package `rpm -Vf --nodeps --noscripts` verification so verifying one binary in a
    /// multi-binary package (e.g. `plasma-workspace`, `kf6-kconfig`, `brave-browser`) verifies
    /// sibling binaries in O(1) without re-running `rpm -Vf`.
    pub(crate) fn resolve_with_pkg_verifier<FOwner, FVerify>(
        &mut self,
        exe_path: &str,
        proc_mount_ns_ino: Option<u64>,
        proc_exe_path: Option<&Path>,
        mut owner_fn: FOwner,
        mut verify_pkg_fn: FVerify,
    ) -> (ExeIdentity, bool)
    where
        FOwner: FnMut(&str) -> RpmOwnerOutcome,
        FVerify: FnMut(&str, &str) -> RpmPackageVerifyOutcome,
    {
        let other_mount_ns = self.is_other_ns(proc_mount_ns_ino);
        let trimmed = exe_path.trim();
        if let Some(base) = trimmed.strip_suffix(" (deleted)") {
            return (
                ExeIdentity {
                    exe_path: base.trim().to_string(),
                    exe_deleted: true,
                    other_mount_ns,
                    host_inode_matches: false,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
                true,
            );
        }
        let cleaned = trimmed;
        if cleaned.is_empty()
            || !cleaned.starts_with('/')
            || cleaned.starts_with("/memfd:")
            || cleaned.starts_with("/proc/")
            || cleaned.starts_with("/dev/")
        {
            return (
                ExeIdentity {
                    exe_path: cleaned.to_string(),
                    exe_deleted: false,
                    other_mount_ns,
                    host_inode_matches: false,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
                true,
            );
        }

        let actual_file: &Path = proc_exe_path.unwrap_or_else(|| Path::new(cleaned));
        let actual_meta = match fs::metadata(actual_file) {
            Ok(m) => m,
            Err(err) => {
                if proc_exe_path.is_some()
                    && err.kind() == std::io::ErrorKind::NotFound
                    && !other_mount_ns
                    && !is_suspicious_exec_path(cleaned)
                {
                    if let Some(cached) = self.lookup_verified_host_cached_entry(cleaned) {
                        return (cached, true);
                    }
                    return (
                        ExeIdentity {
                            exe_path: cleaned.to_string(),
                            exe_deleted: false,
                            other_mount_ns,
                            host_inode_matches: false,
                            sha256: None,
                            rpm_package: None,
                            rpm_verified: false,
                        },
                        false,
                    );
                }
                return (
                    ExeIdentity {
                        exe_path: cleaned.to_string(),
                        exe_deleted: false,
                        other_mount_ns,
                        host_inode_matches: false,
                        sha256: None,
                        rpm_package: None,
                        rpm_verified: false,
                    },
                    true,
                );
            }
        };

        let canonical_host = fs::canonicalize(cleaned).ok();
        let host_meta = canonical_host.as_deref().and_then(|p| fs::metadata(p).ok());
        let host_inode_matches = match host_meta {
            Some(ref hm) => hm.dev() == actual_meta.dev() && hm.ino() == actual_meta.ino(),
            None => false,
        };
        let resolved_exe_path = if host_inode_matches {
            canonical_host
                .as_deref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| cleaned.to_string())
        } else {
            cleaned.to_string()
        };

        let fp = FileFingerprint {
            dev: actual_meta.dev(),
            ino: actual_meta.ino(),
            mtime_sec: actual_meta.mtime(),
            size: actual_meta.len(),
        };

        self.seq = self.seq.wrapping_add(1);
        let cur_seq = self.seq;
        let now = Instant::now();

        let cache_key = ExeCacheKey {
            dev: fp.dev,
            ino: fp.ino,
            exe_path: resolved_exe_path.clone(),
        };

        let mut fingerprint_changed = false;
        if let Some(hit) = self.entries.get_mut(&cache_key) {
            let not_expired = hit.expires_at.is_none_or(|exp| now < exp);
            if hit.fingerprint == fp
                && hit.identity.host_inode_matches == host_inode_matches
                && not_expired
            {
                hit.last_touched = cur_seq;
                let mut out = hit.identity.clone();
                out.other_mount_ns = other_mount_ns;
                return (out, hit.definitive);
            }
            if hit.fingerprint != fp {
                fingerprint_changed = true;
            }
        }

        let (rpm_package, rpm_verified, definitive, expires_at) = if host_inode_matches {
            match owner_fn(&resolved_exe_path) {
                RpmOwnerOutcome::Unowned => (None, false, true, None),
                RpmOwnerOutcome::TimedOut => (None, false, false, Some(now + self.timeout_cooldown)),
                RpmOwnerOutcome::Owned(pkg) => {
                    // Invalidate cached package verification if this file's fingerprint changed on disk.
                    if fingerprint_changed {
                        self.pkg_verify_cache.remove(&pkg);
                    }
                    let cached_pkg_result = self.pkg_verify_cache.get_mut(&pkg).and_then(|entry| {
                        if now.duration_since(entry.verified_at) < PACKAGE_VERIFY_TTL {
                            entry.last_touched = cur_seq;
                            Some(!entry.failed_paths.contains(&resolved_exe_path))
                        } else {
                            None
                        }
                    });

                    if let Some(vf_ok) = cached_pkg_result {
                        (Some(pkg), vf_ok, true, None)
                    } else {
                        match verify_pkg_fn(&pkg, &resolved_exe_path) {
                            RpmPackageVerifyOutcome::Verified { failed_paths } => {
                                let vf_ok = !failed_paths.contains(&resolved_exe_path);
                                if !self.pkg_verify_cache.contains_key(&pkg)
                                    && self.pkg_verify_cache.len() >= self.max_pkg_verify_entries
                                {
                                    if let Some(oldest_pkg) = self
                                        .pkg_verify_cache
                                        .iter()
                                        .min_by_key(|(_, v)| v.last_touched)
                                        .map(|(k, _)| k.clone())
                                    {
                                        self.pkg_verify_cache.remove(&oldest_pkg);
                                    }
                                }
                                self.pkg_verify_cache.insert(
                                    pkg.clone(),
                                    CachedPackageVerify {
                                        failed_paths,
                                        verified_at: now,
                                        last_touched: cur_seq,
                                    },
                                );
                                (Some(pkg), vf_ok, true, None)
                            }
                            RpmPackageVerifyOutcome::SpawnFailed => (Some(pkg), false, true, None),
                            RpmPackageVerifyOutcome::TimedOut => {
                                (None, false, false, Some(now + self.timeout_cooldown))
                            }
                        }
                    }
                }
            }
        } else {
            (None, false, true, None)
        };

        let identity = ExeIdentity {
            exe_path: resolved_exe_path,
            exe_deleted: false,
            other_mount_ns,
            host_inode_matches,
            sha256: None,
            rpm_package,
            rpm_verified,
        };

        if self.entries.len() >= self.max_entries {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_touched)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }

        self.entries.insert(
            cache_key,
            CachedExeEntry {
                fingerprint: fp,
                identity: identity.clone(),
                definitive,
                expires_at,
                last_touched: cur_seq,
            },
        );

        (identity, definitive)
    }
}

fn default_rpm_bin() -> Option<&'static str> {
    if Path::new("/usr/bin/rpm").exists() {
        Some("/usr/bin/rpm")
    } else if Path::new("/bin/rpm").exists() {
        Some("/bin/rpm")
    } else {
        None
    }
}

/// Parses `rpm -Vf --nodeps --noscripts` stdout into the set of paths failing digest (`5`),
/// size (`S`), or symlink (`L`) integrity checks. Ignores unrelated package config files marked `c`
/// so modified `/etc/*.conf` files do not falsely invalidate verified binaries in the same package.
pub(crate) fn parse_rpm_verify_failed_paths(stdout: &str) -> HashSet<String> {
    let mut failed = HashSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(ws_idx) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let flags_part = &trimmed[..ws_idx];
        let rest = trimmed[ws_idx..].trim_start();
        let (attr, file_path) = if rest.len() >= 2
            && matches!(rest.as_bytes()[0], b'c' | b'd' | b'g' | b'l' | b'r')
            && rest.as_bytes()[1].is_ascii_whitespace()
        {
            (Some(rest.as_bytes()[0] as char), rest[2..].trim())
        } else {
            (None, rest.trim())
        };
        if attr == Some('c') || file_path.is_empty() {
            continue;
        }
        if flags_part.contains('5') || flags_part.contains('S') || flags_part.contains('L') {
            failed.insert(file_path.to_string());
            if let Ok(canon) = fs::canonicalize(file_path) {
                failed.insert(canon.to_string_lossy().to_string());
            }
        }
    }
    failed
}

fn query_rpm_owner_default_bin(path: &str, timeout: Duration) -> RpmOwnerOutcome {
    let Some(rpm_bin) = default_rpm_bin() else {
        return RpmOwnerOutcome::Unowned;
    };
    query_rpm_owner_with_deadline(rpm_bin, path, Instant::now() + timeout)
}

fn verify_rpm_package_default_bin(path: &str, timeout: Duration) -> RpmPackageVerifyOutcome {
    let Some(rpm_bin) = default_rpm_bin() else {
        return RpmPackageVerifyOutcome::SpawnFailed;
    };
    verify_rpm_package_with_deadline(rpm_bin, path, Instant::now() + timeout)
}

pub(crate) fn query_rpm_owner_with_deadline(
    rpm_bin: &str,
    path: &str,
    deadline: Instant,
) -> RpmOwnerOutcome {
    match run_command_with_deadline(rpm_bin, &["-qf", "--qf", "%{NAME}", path], deadline) {
        CommandDeadlineOutcome::TimedOut => RpmOwnerOutcome::TimedOut,
        CommandDeadlineOutcome::SpawnFailed => RpmOwnerOutcome::Unowned,
        CommandDeadlineOutcome::Completed { success, stdout } => {
            if !success {
                return RpmOwnerOutcome::Unowned;
            }
            let pkg = String::from_utf8_lossy(&stdout).trim().to_string();
            if pkg.is_empty() || pkg.contains("is not owned by any package") {
                RpmOwnerOutcome::Unowned
            } else {
                RpmOwnerOutcome::Owned(pkg)
            }
        }
    }
}

pub(crate) fn verify_rpm_package_with_deadline(
    rpm_bin: &str,
    path: &str,
    deadline: Instant,
) -> RpmPackageVerifyOutcome {
    match run_command_with_deadline(rpm_bin, &["-Vf", "--nodeps", "--noscripts", path], deadline) {
        CommandDeadlineOutcome::TimedOut => RpmPackageVerifyOutcome::TimedOut,
        CommandDeadlineOutcome::SpawnFailed => RpmPackageVerifyOutcome::SpawnFailed,
        CommandDeadlineOutcome::Completed { success, stdout } => {
            let failed_paths = if success {
                HashSet::new()
            } else {
                parse_rpm_verify_failed_paths(&String::from_utf8_lossy(&stdout))
            };
            RpmPackageVerifyOutcome::Verified { failed_paths }
        }
    }
}

/// Queries `rpm -qf <path>` and `rpm -Vf --nodeps --noscripts <path>` using fixed argv (no shell)
/// under ONE shared wall-clock deadline across both calls combined. On timeout, kills and reaps
/// the child and returns `RpmLookupOutcome::TimedOut` (never verified).
pub fn query_rpm_ownership_and_verify_with_timeout(
    path: &str,
    timeout: Duration,
) -> RpmLookupOutcome {
    let Some(rpm_bin) = default_rpm_bin() else {
        return RpmLookupOutcome::Resolved {
            rpm_package: None,
            rpm_verified: false,
        };
    };

    let deadline = Instant::now() + timeout;
    query_rpm_with_bin_and_deadline(rpm_bin, path, deadline)
}

/// Shared-deadline RPM ownership + verify helper with injectable binary path for unit testing.
pub fn query_rpm_with_bin_and_deadline(
    rpm_bin: &str,
    path: &str,
    deadline: Instant,
) -> RpmLookupOutcome {
    let pkg = match query_rpm_owner_with_deadline(rpm_bin, path, deadline) {
        RpmOwnerOutcome::TimedOut => return RpmLookupOutcome::TimedOut,
        RpmOwnerOutcome::Unowned => {
            return RpmLookupOutcome::Resolved {
                rpm_package: None,
                rpm_verified: false,
            }
        }
        RpmOwnerOutcome::Owned(p) => p,
    };

    // Verify integrity of this specific binary inside the owning RPM under the SAME shared deadline.
    match verify_rpm_package_with_deadline(rpm_bin, path, deadline) {
        RpmPackageVerifyOutcome::TimedOut => RpmLookupOutcome::TimedOut,
        RpmPackageVerifyOutcome::SpawnFailed => RpmLookupOutcome::Resolved {
            rpm_package: Some(pkg),
            rpm_verified: false,
        },
        RpmPackageVerifyOutcome::Verified { failed_paths } => {
            let vf_ok = !failed_paths.contains(path);
            RpmLookupOutcome::Resolved {
                rpm_package: Some(pkg),
                rpm_verified: vf_ok,
            }
        }
    }
}

/// Tracked metadata for a single process in the userspace tree.
#[derive(Debug, Clone)]
pub struct ProcessNode {
    pub key: ProcessKey,
    pub parent_key: Option<ProcessKey>,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub identity: ExeIdentity,
    /// `true` once a definitive RPM lookup (or non-RPM-eligible classification) has completed
    /// for this node's current executable; remains `false` for `/proc`-seeded nodes and after
    /// an RPM timeout so the node re-verifies cleanly once the cooldown expires.
    pub rpm_checked: bool,
    pub has_active_net_connect: bool,
    pub exited: bool,
    /// True when `key.start_time_ns` came from `/proc/<pid>/stat` (10ms `start_boottime` ticks)
    /// rather than eBPF `task->start_time` (1ns monotonic clock).
    pub start_time_from_proc: bool,
    pub last_touched: u64,
    pub updated_at: Instant,
}

/// Default per-tick node inspection cap for periodic `/proc` reconciliation (bounded cost).
pub const RECONCILE_DEFAULT_MAX_CHECKS: usize = 2048;

/// Maximum number of descendants returned by `subtree_bfs_ordered` to keep signaling bounded.
pub const MAX_SUBTREE_ENUM: usize = 512;

/// Read-only view of a process tree keyed by `(pid, start_time_ns)` so
/// protection checks never perform live `/proc` reads and remain unit-testable.
pub trait ProcessTreeView {
    fn latest_key_for_pid(&self, pid: u32) -> Option<ProcessKey>;
    fn get_node(&self, key: ProcessKey) -> Option<&ProcessNode>;

    /// Returns all non-exited nodes in the subtree rooted at `root_pid` in parent-first BFS order
    /// (root first, then direct children, then grandchildren), bounded at `MAX_SUBTREE_ENUM`.
    fn subtree_bfs_ordered(&self, _root_pid: u32) -> Vec<ProcessNode> {
        Vec::new()
    }
}

/// Empty `ProcessTreeView` for contexts without a live process tree (e.g. offline replay).
pub struct EmptyProcessTree;

impl ProcessTreeView for EmptyProcessTree {
    fn latest_key_for_pid(&self, _pid: u32) -> Option<ProcessKey> {
        None
    }

    fn get_node(&self, _key: ProcessKey) -> Option<&ProcessNode> {
        None
    }
}

/// LRU-bounded process tree maintaining complete parent-child chains and binary identities.
pub struct ProcessTree {
    nodes: HashMap<ProcessKey, ProcessNode>,
    latest_by_pid: HashMap<u32, ProcessKey>,
    pub identity_cache: ExeIdentityCache,
    max_entries: usize,
    evictions: u64,
    reconcile_cursor_pid: u32,
    touch_seq: u64,
    ticks_per_sec: u64,
}

impl ProcessTreeView for ProcessTree {
    fn latest_key_for_pid(&self, pid: u32) -> Option<ProcessKey> {
        self.latest_by_pid.get(&pid).copied()
    }

    fn get_node(&self, key: ProcessKey) -> Option<&ProcessNode> {
        self.nodes.get(&key)
    }

    fn subtree_bfs_ordered(&self, root_pid: u32) -> Vec<ProcessNode> {
        if root_pid == 0 {
            return Vec::new();
        }
        let Some(root_key) = self.latest_by_pid.get(&root_pid).copied() else {
            return Vec::new();
        };
        let Some(root_node) = self.nodes.get(&root_key) else {
            return Vec::new();
        };
        if root_node.exited {
            return Vec::new();
        }

        // Index active children by exact parent_key and (for /proc-seeded parents or start_time=0) by parent PID.
        let mut children_by_key: HashMap<ProcessKey, Vec<ProcessKey>> = HashMap::new();
        let mut children_by_parent_pid: HashMap<u32, Vec<ProcessKey>> = HashMap::new();
        for node in self.nodes.values() {
            if node.exited {
                continue;
            }
            if let Some(pk) = node.parent_key {
                if pk.pid > 0 {
                    children_by_key.entry(pk).or_default().push(node.key);
                    if pk.start_time_ns == 0
                        || self
                            .latest_by_pid
                            .get(&pk.pid)
                            .and_then(|lk| self.nodes.get(lk))
                            .is_some_and(|pn| pn.start_time_from_proc)
                    {
                        children_by_parent_pid
                            .entry(pk.pid)
                            .or_default()
                            .push(node.key);
                    }
                }
            }
        }

        let mut visited: HashSet<ProcessKey> = HashSet::new();
        let mut queue: VecDeque<ProcessKey> = VecDeque::new();
        let mut out: Vec<ProcessNode> = Vec::new();

        visited.insert(root_key);
        queue.push_back(root_key);

        while let Some(cur_key) = queue.pop_front() {
            if out.len() >= MAX_SUBTREE_ENUM {
                break;
            }
            let Some(cur_node) = self.nodes.get(&cur_key) else {
                continue;
            };
            if cur_node.exited {
                continue;
            }
            out.push(cur_node.clone());

            let mut next_children: Vec<ProcessKey> = Vec::new();
            if let Some(list) = children_by_key.get(&cur_key) {
                next_children.extend(list.iter().copied());
            }
            if cur_node.start_time_from_proc {
                if let Some(list) = children_by_parent_pid.get(&cur_key.pid) {
                    next_children.extend(list.iter().copied());
                }
            }
            next_children.sort_unstable_by_key(|k| (k.pid, k.start_time_ns));
            next_children.dedup();

            for child_key in next_children {
                if visited.insert(child_key) {
                    queue.push_back(child_key);
                }
            }
        }

        out
    }
}

impl ProcessTree {
    pub fn new(max_entries: usize) -> Self {
        Self::new_with_rpm_timeout(
            max_entries,
            Duration::from_millis(EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS),
        )
    }

    pub fn new_with_rpm_timeout(max_entries: usize, rpm_timeout: Duration) -> Self {
        let mut tree = Self::new_empty_with_rpm_timeout(max_entries, rpm_timeout);
        tree.seed_initial_procfs();
        tree
    }

    /// Creates an empty process tree without scanning `/proc` (used by unit tests).
    pub fn new_empty(max_entries: usize) -> Self {
        Self::new_empty_with_rpm_timeout(
            max_entries,
            Duration::from_millis(EBPF_RPM_LOOKUP_DEFAULT_TIMEOUT_MS),
        )
    }

    pub fn new_empty_with_rpm_timeout(max_entries: usize, rpm_timeout: Duration) -> Self {
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let ticks_per_sec = if clk_tck > 0 { clk_tck as u64 } else { 100 };

        Self {
            nodes: HashMap::new(),
            latest_by_pid: HashMap::new(),
            identity_cache: ExeIdentityCache::with_rpm_timeout(2048, rpm_timeout),
            max_entries: max_entries.max(512),
            evictions: 0,
            reconcile_cursor_pid: 0,
            touch_seq: 1,
            ticks_per_sec,
        }
    }

    /// Inserts a synthetic process node directly into the tree without touching `/proc`.
    #[cfg(test)]
    pub fn insert_synthetic_node(
        &mut self,
        key: ProcessKey,
        parent_key: Option<ProcessKey>,
        comm: &str,
        identity: ExeIdentity,
    ) {
        let seq = self.next_seq();
        self.nodes.insert(
            key,
            ProcessNode {
                key,
                parent_key,
                uid: 1000,
                gid: 1000,
                comm: comm.to_string(),
                identity,
                rpm_checked: true,
                has_active_net_connect: false,
                exited: false,
                start_time_from_proc: false,
                last_touched: seq,
                updated_at: Instant::now(),
            },
        );
        self.latest_by_pid.insert(key.pid, key);
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    fn next_seq(&mut self) -> u64 {
        self.touch_seq = self.touch_seq.wrapping_add(1);
        self.touch_seq
    }

    fn seed_initial_procfs(&mut self) {
        let Ok(entries) = fs::read_dir("/proc") else {
            return;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            if let Ok(pid) = pid_str.parse::<u32>() {
                let _ = self.backfill_from_procfs(pid, None, false);
            }
        }
    }

    /// Upserts a process on `fork`, `execve`, or any sensor event and returns its resolved `ExeIdentity`.
    pub fn upsert_process(
        &mut self,
        key: ProcessKey,
        parent_key: Option<ProcessKey>,
        uid: u32,
        gid: u32,
        comm: &str,
        exe_path: Option<&str>,
    ) -> ExeIdentity {
        if key.pid == 0 {
            return ExeIdentity::default();
        }

        // If this PID previously had a `/proc`-seeded node with 10ms-rounded `start_time_ns`,
        // replace it cleanly instead of leaking a duplicate entry for the same PID.
        let mut inherited_parent: Option<ProcessKey> = None;
        if !self.nodes.contains_key(&key) {
            if let Some(prev_key) = self.latest_by_pid.get(&key.pid).copied() {
                if prev_key != key
                    && self
                        .nodes
                        .get(&prev_key)
                        .is_some_and(|n| n.start_time_from_proc)
                {
                    if let Some(prev_node) = self.nodes.remove(&prev_key) {
                        inherited_parent = prev_node.parent_key;
                    }
                }
            }
            self.evict_if_full();
        }

        let seq = self.next_seq();
        let now = Instant::now();

        let resolved_parent = match parent_key {
            Some(pk) if pk.pid > 0 => {
                if !self.nodes.contains_key(&pk) {
                    self.backfill_from_procfs(pk.pid, Some(pk.start_time_ns), true);
                }
                Some(pk)
            }
            _ => inherited_parent,
        };

        let reuse_existing = exe_path.filter(|s| !s.is_empty()).is_none()
            && self
                .nodes
                .get(&key)
                .is_some_and(|n| n.rpm_checked && !n.identity.exe_path.is_empty());

        let (identity, rpm_checked) = if reuse_existing {
            let existing = self.nodes.get(&key).unwrap();
            (existing.identity.clone(), existing.rpm_checked)
        } else {
            let proc_exe = exe_path
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .or_else(|| {
                    fs::read_link(format!("/proc/{}/exe", key.pid))
                        .ok()
                        .map(|p| p.to_string_lossy().to_string())
                })
                .unwrap_or_default();

            if !proc_exe.is_empty() {
                self.identity_cache
                    .resolve_for_pid_checked(key.pid, &proc_exe)
            } else if let Some(existing) = self.nodes.get(&key) {
                (existing.identity.clone(), existing.rpm_checked)
            } else {
                (ExeIdentity::default(), false)
            }
        };

        let entry = self.nodes.entry(key).or_insert_with(|| ProcessNode {
            key,
            parent_key: resolved_parent,
            uid,
            gid,
            comm: comm.to_string(),
            identity: identity.clone(),
            rpm_checked,
            has_active_net_connect: false,
            exited: false,
            start_time_from_proc: false,
            last_touched: seq,
            updated_at: now,
        });

        if resolved_parent.is_some() {
            entry.parent_key = resolved_parent;
        }
        entry.uid = uid;
        entry.gid = gid;
        entry.start_time_from_proc = false;
        if !comm.is_empty() {
            entry.comm = comm.to_string();
        }
        if !identity.exe_path.is_empty() {
            let preserve_verified_on_exit = exe_path.filter(|s| !s.is_empty()).is_none()
                && entry.identity.host_inode_matches
                && !entry.identity.exe_deleted
                && !entry.identity.exe_path.is_empty()
                && !identity.host_inode_matches
                && !identity.exe_deleted
                && !rpm_checked;
            if !preserve_verified_on_exit {
                entry.identity = identity.clone();
                entry.rpm_checked = rpm_checked;
            }
        }
        entry.last_touched = seq;
        entry.updated_at = now;
        self.latest_by_pid.insert(key.pid, key);

        entry.identity.clone()
    }

    pub fn mark_net_connect(&mut self, key: ProcessKey) {
        let seq = self.next_seq();
        if let Some(node) = self.nodes.get_mut(&key) {
            node.has_active_net_connect = true;
            node.last_touched = seq;
        }
    }

    /// Removes an exited process node from the tree.
    ///
    /// Matches by exact `(pid, start_time_ns)` first. If not found (for example when the
    /// process was seeded from `/proc/<pid>/stat` at 10ms resolution and never emitted an
    /// earlier BPF event), removes a matching `/proc`-seeded entry for `key.pid` without
    /// ever removing a newer BPF-tracked process that reused the same PID.
    pub fn remove_exited(&mut self, key: ProcessKey) -> bool {
        if self.nodes.remove(&key).is_some() {
            if self.latest_by_pid.get(&key.pid) == Some(&key) {
                self.latest_by_pid.remove(&key.pid);
            }
            return true;
        }

        if let Some(latest_key) = self.latest_by_pid.get(&key.pid).copied() {
            let is_proc_seeded = self
                .nodes
                .get(&latest_key)
                .is_some_and(|n| n.start_time_from_proc);
            if is_proc_seeded {
                self.nodes.remove(&latest_key);
                self.latest_by_pid.remove(&key.pid);
                return true;
            }
        }

        false
    }

    /// Periodically reconciles tracked nodes against `/proc`, removing stale nodes whose
    /// `(pid, start_time_ns)` no longer exists (missed exits, ring-buffer drops, or
    /// leader-exited-first multithreaded processes). Bounded to at most `max_checks` nodes
    /// per call using a round-robin PID cursor.
    pub fn reconcile_procfs(&mut self, max_checks: usize) -> usize {
        self.reconcile_with_proc_root(Path::new("/proc"), max_checks)
    }

    /// Injectable-`/proc` variant of [`Self::reconcile_procfs`] for deterministic unit testing.
    pub fn reconcile_with_proc_root(&mut self, proc_root: &Path, max_checks: usize) -> usize {
        if self.nodes.is_empty() || max_checks == 0 {
            return 0;
        }

        let mut all_keys: Vec<ProcessKey> = self.nodes.keys().copied().collect();
        all_keys.sort_unstable_by_key(|k| (k.pid, k.start_time_ns));

        let start_idx = all_keys
            .iter()
            .position(|k| k.pid > self.reconcile_cursor_pid)
            .unwrap_or(0);

        let total = all_keys.len();
        let to_check = max_checks.min(total);
        let boot_minus_mono_ns = if proc_root == Path::new("/proc") {
            read_boot_minus_mono_ns()
        } else {
            0
        };

        let mut stale: Vec<ProcessKey> = Vec::new();
        let mut last_pid_checked = 0u32;

        for offset in 0..to_check {
            let idx = (start_idx + offset) % total;
            let key = all_keys[idx];
            last_pid_checked = key.pid;

            let start_time_from_proc = self
                .nodes
                .get(&key)
                .map(|n| n.start_time_from_proc)
                .unwrap_or(false);

            let stat_path = proc_root.join(format!("{}/stat", key.pid));
            let Some(proc_start_ns) = read_proc_stat_start_ns(&stat_path, self.ticks_per_sec) else {
                stale.push(key);
                continue;
            };

            if key.start_time_ns > 0 {
                let tolerance_ns: u64 = 30_000_000;
                let extra_boot_drift = if start_time_from_proc {
                    0
                } else {
                    boot_minus_mono_ns
                };
                let min_valid = key.start_time_ns.saturating_sub(tolerance_ns);
                let max_valid = key
                    .start_time_ns
                    .saturating_add(extra_boot_drift)
                    .saturating_add(tolerance_ns);
                if proc_start_ns < min_valid || proc_start_ns > max_valid {
                    stale.push(key);
                }
            }
        }

        self.reconcile_cursor_pid = if to_check >= total || start_idx + to_check >= total {
            0
        } else {
            last_pid_checked
        };

        let mut removed = 0usize;
        for k in stale {
            if self.nodes.remove(&k).is_some() {
                removed += 1;
                if self.latest_by_pid.get(&k.pid) == Some(&k) {
                    self.latest_by_pid.remove(&k.pid);
                }
            }
        }
        removed
    }

    /// Resolves the complete ancestor chain from the process's parent up to PID 1 (bounded at 64 hops).
    pub fn resolve_full_lineage(&mut self, key: ProcessKey) -> Vec<LineageHopDto> {
        let mut chain = Vec::new();
        let mut cur_opt = self.nodes.get(&key).and_then(|n| n.parent_key);
        let seq = self.next_seq();

        for _ in 0..64 {
            let Some(cur_key) = cur_opt else {
                break;
            };
            if cur_key.pid == 0
                || chain
                    .iter()
                    .any(|h: &LineageHopDto| h.pid == cur_key.pid && h.start_time_ns == cur_key.start_time_ns)
            {
                break;
            }

            if !self.nodes.contains_key(&cur_key) {
                if let Some(actual_key) = self.latest_by_pid.get(&cur_key.pid).copied() {
                    if let Some(node) = self.nodes.get_mut(&actual_key) {
                        if !node.rpm_checked
                            && !node.identity.exe_deleted
                            && node.identity.host_inode_matches
                            && !node.identity.exe_path.is_empty()
                        {
                            let (ident, definitive) = self
                                .identity_cache
                                .resolve_for_pid_checked(node.key.pid, &node.identity.exe_path);
                            node.identity = ident;
                            node.rpm_checked = definitive;
                        }
                        node.last_touched = seq;
                        chain.push(LineageHopDto {
                            pid: node.key.pid,
                            start_time_ns: node.key.start_time_ns,
                            comm: node.comm.clone(),
                            exe_path: node.identity.exe_path.clone(),
                            exe_deleted: node.identity.exe_deleted,
                            other_mount_ns: node.identity.other_mount_ns,
                            host_inode_matches: node.identity.host_inode_matches,
                            exe_sha256: node.identity.sha256.clone(),
                            rpm_package: node.identity.rpm_package.clone(),
                            rpm_verified: node.identity.rpm_verified,
                        });
                        cur_opt = node.parent_key;
                        continue;
                    }
                }
                self.backfill_from_procfs(cur_key.pid, Some(cur_key.start_time_ns), true);
            }

            if let Some(node) = self.nodes.get_mut(&cur_key) {
                if !node.rpm_checked
                    && !node.identity.exe_deleted
                    && node.identity.host_inode_matches
                    && !node.identity.exe_path.is_empty()
                {
                    let (ident, definitive) = self
                        .identity_cache
                        .resolve_for_pid_checked(node.key.pid, &node.identity.exe_path);
                    node.identity = ident;
                    node.rpm_checked = definitive;
                }
                node.last_touched = seq;
                chain.push(LineageHopDto {
                    pid: node.key.pid,
                    start_time_ns: node.key.start_time_ns,
                    comm: node.comm.clone(),
                    exe_path: node.identity.exe_path.clone(),
                    exe_deleted: node.identity.exe_deleted,
                    other_mount_ns: node.identity.other_mount_ns,
                    host_inode_matches: node.identity.host_inode_matches,
                    exe_sha256: node.identity.sha256.clone(),
                    rpm_package: node.identity.rpm_package.clone(),
                    rpm_verified: node.identity.rpm_verified,
                });
                if cur_key.pid <= 1 {
                    break;
                }
                cur_opt = node.parent_key;
            } else {
                break;
            }
        }

        chain
    }

    /// Evaluates whether the process or any hop in an already-resolved `lineage` is suspicious,
    /// avoiding a redundant second `resolve_full_lineage` traversal.
    pub fn has_suspicious_lineage_for(&self, key: ProcessKey, lineage: &[LineageHopDto]) -> bool {
        if let Some(node) = self.nodes.get(&key) {
            if node.identity.exe_deleted
                || !node.identity.host_inode_matches
                || is_suspicious_exec_path(&node.identity.exe_path)
                || node.has_active_net_connect
            {
                return true;
            }
        }
        for hop in lineage {
            if hop.exe_deleted
                || !hop.host_inode_matches
                || is_suspicious_exec_path(&hop.exe_path)
                || is_browser_or_viewer_exe(&hop.exe_path, hop.rpm_package.as_deref())
            {
                return true;
            }
        }
        false
    }

    /// Returns true if the process or any ancestor in its full tree has a suspicious execution path or lineage.
    pub fn has_suspicious_lineage(&mut self, key: ProcessKey) -> bool {
        let lineage = self.resolve_full_lineage(key);
        self.has_suspicious_lineage_for(key, &lineage)
    }

    fn backfill_from_procfs(
        &mut self,
        pid: u32,
        start_ns_override: Option<u64>,
        resolve_rpm: bool,
    ) -> Option<ProcessKey> {
        if pid == 0 {
            return None;
        }
        let stat_raw = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
        let open_paren = stat_raw.find('(')?;
        let close_paren = stat_raw.rfind(')')?;
        let comm = stat_raw[open_paren + 1..close_paren].to_string();
        let rest: Vec<&str> = stat_raw[close_paren + 2..].split_whitespace().collect();
        if rest.len() < 20 {
            return None;
        }

        let ppid: u32 = rest[1].parse().unwrap_or(0);
        let start_ticks: u64 = rest[19].parse().unwrap_or(0);
        let start_time_ns = start_ns_override
            .filter(|&ns| ns > 0)
            .unwrap_or_else(|| (start_ticks * 1_000_000_000) / self.ticks_per_sec);

        let raw_exe = fs::read_link(format!("/proc/{}/exe", pid))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let (clean_exe, exe_deleted) = match raw_exe.strip_suffix(" (deleted)") {
            Some(base) => (base.trim().to_string(), true),
            None => (raw_exe, false),
        };
        let other_mount_ns = self.identity_cache.is_other_ns(read_mount_ns_inode(pid));

        let (identity, rpm_checked) = if resolve_rpm && !clean_exe.is_empty() && !exe_deleted {
            self.identity_cache.resolve_for_pid_checked(pid, &clean_exe)
        } else {
            let host_inode_matches =
                !exe_deleted && proc_exe_matches_host_canonical(pid, &clean_exe);
            (
                ExeIdentity {
                    exe_path: clean_exe,
                    exe_deleted,
                    other_mount_ns,
                    host_inode_matches,
                    sha256: None,
                    rpm_package: None,
                    rpm_verified: false,
                },
                resolve_rpm,
            )
        };

        let parent_key = if ppid > 0 && ppid != pid {
            self.latest_by_pid
                .get(&ppid)
                .copied()
                .or_else(|| self.backfill_from_procfs(ppid, None, resolve_rpm))
        } else {
            None
        };

        let key = ProcessKey { pid, start_time_ns };
        let start_time_from_proc = start_ns_override.filter(|&ns| ns > 0).is_none();
        if !self.nodes.contains_key(&key) {
            self.evict_if_full();
        }
        let seq = self.next_seq();
        self.nodes.insert(
            key,
            ProcessNode {
                key,
                parent_key,
                uid: 0,
                gid: 0,
                comm,
                identity,
                rpm_checked,
                has_active_net_connect: false,
                exited: false,
                start_time_from_proc,
                last_touched: seq,
                updated_at: Instant::now(),
            },
        );
        self.latest_by_pid.insert(pid, key);
        Some(key)
    }

    fn evict_if_full(&mut self) {
        if self.nodes.len() < self.max_entries {
            return;
        }
        let victim = self
            .nodes
            .iter()
            .filter(|(_, n)| n.exited)
            .min_by_key(|(_, n)| n.last_touched)
            .map(|(k, _)| *k)
            .or_else(|| {
                self.nodes
                    .iter()
                    .min_by_key(|(_, n)| n.last_touched)
                    .map(|(k, _)| *k)
            });

        if let Some(v_key) = victim {
            self.nodes.remove(&v_key);
            self.evictions = self.evictions.saturating_add(1);
            if self.latest_by_pid.get(&v_key.pid) == Some(&v_key) {
                self.latest_by_pid.remove(&v_key.pid);
            }
        }
    }
}

fn read_proc_stat_start_ns(stat_path: &Path, ticks_per_sec: u64) -> Option<u64> {
    let stat_raw = fs::read_to_string(stat_path).ok()?;
    let close_paren = stat_raw.rfind(')')?;
    let rest: Vec<&str> = stat_raw[close_paren + 2..].split_whitespace().collect();
    if rest.len() < 20 {
        return None;
    }
    let start_ticks: u64 = rest[19].parse().ok()?;
    Some((start_ticks * 1_000_000_000) / ticks_per_sec.max(1))
}

fn read_boot_minus_mono_ns() -> u64 {
    let mut boot = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut mono = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let boot_ok = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut boot) } == 0;
    let mono_ok = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) } == 0;
    if !boot_ok || !mono_ok {
        return 0;
    }
    let boot_ns = (boot.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(boot.tv_nsec.max(0) as u64);
    let mono_ns = (mono.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(mono.tv_nsec.max(0) as u64);
    boot_ns.saturating_sub(mono_ns)
}

/// Canonical system paths of Aegis binaries.
const AEGIS_OWN_BINARIES: &[&str] = &[
    "/usr/local/sbin/aegisd",
    "/usr/local/sbin/aegis-scand",
    "/usr/local/sbin/aegis-netd",
    "/usr/local/sbin/aegis-update",
    "/usr/local/bin/aegis-update",
    "/usr/local/bin/aegisctl",
    "/usr/local/bin/aegis-notify",
];

/// Exact graphical/session infrastructure binaries and their required owning RPM package.
/// Protected ONLY when `rpm -Vf` verifies the exact path AND every ancestor up to PID 1
/// in the process tree has an RPM-verified executable.
const PROTECTED_SESSION_INFRA_EXES: &[(&str, &str)] = &[
    ("/usr/bin/kwin_wayland", "kwin"),
    ("/usr/bin/plasmashell", "plasma-workspace"),
    ("/usr/bin/Xwayland", "xorg-x11-server-Xwayland"),
    ("/usr/bin/pipewire", "pipewire"),
    ("/usr/bin/dbus-broker", "dbus-broker"),
];

/// Parses a single `/run/systemd/sessions/*` state file and returns `LEADER`
/// only when `CLASS=user` and `TYPE` is `wayland` or `x11`.
pub fn parse_logind_graphical_session_leader(content: &str) -> Option<u32> {
    let mut leader_pid: Option<u32> = None;
    let mut is_graphical_type = false;
    let mut is_user_class = false;
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("LEADER=") {
            leader_pid = val.trim().parse::<u32>().ok();
        } else if let Some(val) = line.strip_prefix("TYPE=") {
            let t = val.trim();
            if t == "wayland" || t == "x11" {
                is_graphical_type = true;
            }
        } else if let Some(val) = line.strip_prefix("CLASS=") {
            if val.trim() == "user" {
                is_user_class = true;
            }
        }
    }
    if is_graphical_type && is_user_class {
        leader_pid
    } else {
        None
    }
}

/// Reads active graphical user (`CLASS=user`, `TYPE=wayland|x11`) session leaders
/// from `/run/systemd/sessions/*` (`sd-login` state files).
pub fn read_logind_graphical_leader_pids() -> HashSet<u32> {
    let mut leaders = HashSet::new();
    let Ok(entries) = fs::read_dir("/run/systemd/sessions") else {
        return leaders;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(pid) = parse_logind_graphical_session_leader(&content) {
            leaders.insert(pid);
        }
    }
    leaders
}

fn is_verified_exe_identity(
    exe_path: &str,
    exe_deleted: bool,
    host_inode_matches: bool,
    rpm_package: Option<&str>,
    rpm_verified: bool,
) -> bool {
    !exe_deleted
        && host_inode_matches
        && !exe_path.is_empty()
        && !exe_path.ends_with(" (deleted)")
        && rpm_verified
        && rpm_package.map(|pkg| !pkg.is_empty()).unwrap_or(false)
}

fn matches_protected_session_infra(
    exe_path: &str,
    exe_deleted: bool,
    host_inode_matches: bool,
    rpm_package: Option<&str>,
    rpm_verified: bool,
) -> bool {
    if exe_deleted || !host_inode_matches || !rpm_verified || exe_path.ends_with(" (deleted)") {
        return false;
    }
    let Some(pkg) = rpm_package else {
        return false;
    };
    PROTECTED_SESSION_INFRA_EXES
        .iter()
        .any(|(sys_path, expected_pkg)| *sys_path == exe_path && *expected_pkg == pkg)
}

fn is_leader_or_ancestor<T: ProcessTreeView>(
    target: ProcessKey,
    leaders: &HashSet<u32>,
    tree: &T,
) -> bool {
    for &leader_pid in leaders {
        let Some(mut cur_key) = tree.latest_key_for_pid(leader_pid) else {
            if target.pid == leader_pid {
                return true;
            }
            continue;
        };
        let mut visited = HashSet::new();
        for _ in 0..64 {
            if !visited.insert(cur_key) {
                break;
            }
            if cur_key.pid == target.pid
                && (target.start_time_ns == 0 || cur_key.start_time_ns == target.start_time_ns)
            {
                return true;
            }
            let Some(node) = tree.get_node(cur_key) else {
                break;
            };
            let Some(parent_key) = node.parent_key else {
                break;
            };
            if parent_key.pid == 0 {
                break;
            }
            cur_key = parent_key;
        }
    }
    false
}

fn all_ancestors_rpm_verified_to_pid1<T: ProcessTreeView>(
    target: ProcessKey,
    lineage: &[LineageHopDto],
    tree: &T,
) -> bool {
    if let Some(target_node) = tree.get_node(target) {
        let mut cur_opt = target_node.parent_key;
        let mut visited = HashSet::new();
        visited.insert(target);

        for _ in 0..64 {
            let Some(cur_key) = cur_opt else {
                return false;
            };
            if cur_key.pid == 0 || !visited.insert(cur_key) {
                return false;
            }
            let Some(anc) = tree.get_node(cur_key) else {
                return false;
            };
            if !is_verified_exe_identity(
                &anc.identity.exe_path,
                anc.identity.exe_deleted,
                anc.identity.host_inode_matches,
                anc.identity.rpm_package.as_deref(),
                anc.identity.rpm_verified,
            ) {
                return false;
            }
            if anc.key.pid == 1 {
                return true;
            }
            cur_opt = anc.parent_key;
        }
        return false;
    }

    if lineage.is_empty() {
        return false;
    }
    for hop in lineage {
        if !is_verified_exe_identity(
            &hop.exe_path,
            hop.exe_deleted,
            hop.host_inode_matches,
            hop.rpm_package.as_deref(),
            hop.rpm_verified,
        ) {
            return false;
        }
        if hop.pid == 1 {
            return true;
        }
    }
    false
}

/// Protected-process check preventing automatic `SIGSTOP`/`SIGKILL` signaling
/// (detection and alerts still fire normally).
///
/// Matches strictly by canonical `exe_path`, `exe_deleted == false`, `host_inode_matches == true`,
/// `rpm -Vf` verification, and process-tree lineage keyed by `(pid, start_time_ns)`.
/// Never uses `comm`, `sid`, SHA256 bypasses, or live `/proc` reads.
/// Deleted exes and executables whose `(dev, ino)` does not match the canonical host file
/// get no protection; systemd-sandboxed processes running the same host inode stay protected.
///
/// Protects ONLY:
/// 1. PID 1 and PID 2
/// 2. `aegis*` binaries identified by canonical `exe_path` + host inode match (regardless of mount ns)
/// 3. The logind graphical user session leader (`CLASS=user`, `TYPE=wayland|x11`) and its ancestor chain
/// 4. The five exact session-infra paths (`kwin_wayland`, `plasmashell`, `Xwayland`, `pipewire`,
///    `dbus-broker`) when `rpm -Vf` verifies the exact path and expected RPM package AND every
///    ancestor up to PID 1 has an RPM-verified host-inode executable.
#[allow(clippy::too_many_arguments)]
pub fn check_protected_process<T: ProcessTreeView>(
    key: ProcessKey,
    exe_path: &str,
    exe_deleted: bool,
    host_inode_matches: bool,
    rpm_package: Option<&str>,
    rpm_verified: bool,
    lineage: &[LineageHopDto],
    logind_leaders: &HashSet<u32>,
    tree: &T,
) -> Option<String> {
    if key.pid <= 2 {
        return Some(format!("kernel/init process (pid={})", key.pid));
    }

    if key.pid == std::process::id() {
        return Some("aegisd self process".to_string());
    }

    if exe_deleted || !host_inode_matches || exe_path.ends_with(" (deleted)") {
        return None;
    }

    if AEGIS_OWN_BINARIES.contains(&exe_path) {
        return Some(format!("protected Aegis binary ({})", exe_path));
    }

    if is_leader_or_ancestor(key, logind_leaders, tree) {
        return Some(format!(
            "protected logind graphical session leader/ancestor (pid={}, exe={})",
            key.pid, exe_path
        ));
    }

    if matches_protected_session_infra(
        exe_path,
        exe_deleted,
        host_inode_matches,
        rpm_package,
        rpm_verified,
    ) && all_ancestors_rpm_verified_to_pid1(key, lineage, tree)
    {
        return Some(format!(
            "protected RPM-verified session binary ({}, rpm={:?})",
            exe_path, rpm_package
        ));
    }

    None
}

/// Outcome of delivering a verified signal via `pidfd_send_signal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalOutcome {
    /// Signal was delivered to the verified `(pid, start_time_ns)` process.
    Sent,
    /// Target process already exited before signal delivery (`ESRCH` / missing `/proc` / reaped `pidfd`).
    AlreadyExited,
}

/// Injectable verified-signaling interface so behavior engine and suspended-tree controllers
/// can be unit-tested offline without signaling real OS processes.
pub trait ProcessSignaler: Send + Sync {
    fn send_signal(
        &self,
        pid: u32,
        expected_start_time_ns: u64,
        start_time_from_proc: bool,
        sig: i32,
    ) -> Result<SignalOutcome>;
}

/// Production signaler backed by `SYS_pidfd_open` + pre/post `start_time_ns` + `fdinfo` + `SYS_pidfd_send_signal`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PidfdSignaler;

impl ProcessSignaler for PidfdSignaler {
    fn send_signal(
        &self,
        pid: u32,
        expected_start_time_ns: u64,
        start_time_from_proc: bool,
        sig: i32,
    ) -> Result<SignalOutcome> {
        signal_process_verified_checked(pid, expected_start_time_ns, start_time_from_proc, sig)
    }
}

fn system_ticks_per_sec() -> u64 {
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if clk_tck > 0 {
        clk_tck as u64
    } else {
        100
    }
}

/// Reads `(state_char, start_ticks)` from a `/proc/<pid>/stat` file.
fn read_proc_stat_state_and_ticks(stat_path: &Path) -> std::io::Result<Option<(char, u64)>> {
    let stat_raw = fs::read_to_string(stat_path)?;
    let Some(close_paren) = stat_raw.rfind(')') else {
        return Ok(None);
    };
    let rest: Vec<&str> = stat_raw[close_paren + 2..].split_whitespace().collect();
    if rest.len() < 20 {
        return Ok(None);
    }
    let state = rest[0].chars().next().unwrap_or('?');
    let Ok(start_ticks) = rest[19].parse::<u64>() else {
        return Ok(None);
    };
    Ok(Some((state, start_ticks)))
}

/// Checks whether a `/proc/<pid>/stat` `start_boottime` nanosecond value is consistent with
/// `expected_start_time_ns`, accounting for `CLOCK_BOOTTIME - CLOCK_MONOTONIC` suspend drift
/// when `expected_start_time_ns` originated from eBPF `task->start_time` (`start_time_from_proc == false`).
pub fn start_time_matches_bounds(
    proc_start_ns: u64,
    expected_start_time_ns: u64,
    start_time_from_proc: bool,
    boot_minus_mono_ns: u64,
) -> bool {
    if expected_start_time_ns == 0 {
        return false;
    }
    // 1 tick at 100 Hz is 10 ms; allow 30 ms quantization tolerance.
    const TOLERANCE_NS: u64 = 30_000_000;
    let extra_boot_drift = if start_time_from_proc {
        0
    } else {
        boot_minus_mono_ns
    };
    let min_valid = expected_start_time_ns.saturating_sub(TOLERANCE_NS);
    let max_valid = expected_start_time_ns
        .saturating_add(extra_boot_drift)
        .saturating_add(TOLERANCE_NS);
    proc_start_ns >= min_valid && proc_start_ns <= max_valid
}

/// Verifies `/proc/<pid>/stat` `starttime` against `expected_start_time_ns` inside `proc_root`
/// and returns the exact raw clock ticks (`starttime`) on match.
pub fn verify_proc_start_time_in_root(
    proc_root: &Path,
    pid: u32,
    expected_start_time_ns: u64,
    start_time_from_proc: bool,
    boot_minus_mono_ns: u64,
    ticks_per_sec: u64,
) -> Result<u64> {
    if expected_start_time_ns == 0 {
        bail!(
            "refusing to signal pid={}: expected_start_time_ns is 0 (unverified identity)",
            pid
        );
    }
    let stat_path = proc_root.join(format!("{}/stat", pid));
    let parsed = read_proc_stat_state_and_ticks(&stat_path)
        .map_err(|e| anyhow::anyhow!("failed to read {}: {}", stat_path.display(), e))?;
    let Some((_, start_ticks)) = parsed else {
        bail!("malformed /proc/{}/stat", pid);
    };
    let proc_start_ns = (start_ticks * 1_000_000_000) / ticks_per_sec.max(1);
    if !start_time_matches_bounds(
        proc_start_ns,
        expected_start_time_ns,
        start_time_from_proc,
        boot_minus_mono_ns,
    ) {
        bail!(
            "pidfd start_time_ns mismatch for pid={}: expected {} ns (from_proc={}, boot_drift={} ns) vs /proc {} ns",
            pid,
            expected_start_time_ns,
            start_time_from_proc,
            boot_minus_mono_ns,
            proc_start_ns
        );
    }
    Ok(start_ticks)
}

/// Reads field 22 (`starttime` in clock ticks) of `/proc/<pid>/stat` and verifies it against
/// `expected_start_time_ns` (allowing `CLOCK_BOOTTIME - CLOCK_MONOTONIC` drift for eBPF timestamps).
pub fn verify_proc_start_time(pid: u32, expected_start_time_ns: u64) -> Result<()> {
    verify_proc_start_time_in_root(
        Path::new("/proc"),
        pid,
        expected_start_time_ns,
        false,
        read_boot_minus_mono_ns(),
        system_ticks_per_sec(),
    )
    .map(|_| ())
}

/// Parses the `Pid:` line from `/proc/self/fdinfo/<pidfd>`.
/// Linux reports `-1` when the referenced process has already been reaped.
pub fn parse_pidfd_fdinfo_pid(fdinfo_content: &str) -> Option<i32> {
    for line in fdinfo_content.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            return rest.trim().parse::<i32>().ok();
        }
    }
    None
}

/// Returns `true` iff `pid` exists in `proc_root`, is not a zombie/dead (`Z`/`X`) process,
/// and its `/proc/<pid>/stat` `starttime` matches `expected_start_time_ns`.
pub fn is_process_alive_verified_in_root(
    proc_root: &Path,
    pid: u32,
    expected_start_time_ns: u64,
    start_time_from_proc: bool,
    boot_minus_mono_ns: u64,
    ticks_per_sec: u64,
) -> bool {
    if pid == 0 || expected_start_time_ns == 0 {
        return false;
    }
    let stat_path = proc_root.join(format!("{}/stat", pid));
    let Ok(Some((state, start_ticks))) = read_proc_stat_state_and_ticks(&stat_path) else {
        return false;
    };
    if state == 'Z' || state == 'X' || state == 'x' {
        return false;
    }
    let proc_start_ns = (start_ticks * 1_000_000_000) / ticks_per_sec.max(1);
    start_time_matches_bounds(
        proc_start_ns,
        expected_start_time_ns,
        start_time_from_proc,
        boot_minus_mono_ns,
    )
}

/// Returns `true` iff `(pid, expected_start_time_ns)` is still alive (non-zombie) in `/proc`.
pub fn is_process_alive_verified(
    pid: u32,
    expected_start_time_ns: u64,
    start_time_from_proc: bool,
) -> bool {
    is_process_alive_verified_in_root(
        Path::new("/proc"),
        pid,
        expected_start_time_ns,
        start_time_from_proc,
        read_boot_minus_mono_ns(),
        system_ticks_per_sec(),
    )
}

/// Reads direct child `(pid, start_time_ns_from_proc, comm, exe_path)` entries of `parent_pid`
/// from `/proc/<parent_pid>/task/*/children`. Must be called OUTSIDE any daemon locks.
pub fn read_proc_direct_children(parent_pid: u32) -> Vec<(u32, u64, String, String)> {
    let mut child_pids: HashSet<u32> = HashSet::new();
    let task_dir = format!("/proc/{}/task", parent_pid);
    if let Ok(entries) = fs::read_dir(&task_dir) {
        for entry in entries.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(raw) = fs::read_to_string(&children_path) {
                for tok in raw.split_whitespace() {
                    if let Ok(cpid) = tok.parse::<u32>() {
                        if cpid > 2 && cpid != parent_pid {
                            child_pids.insert(cpid);
                        }
                    }
                }
            }
        }
    }
    let tps = system_ticks_per_sec();
    let mut out = Vec::new();
    let mut sorted_pids: Vec<u32> = child_pids.into_iter().collect();
    sorted_pids.sort_unstable();
    for cpid in sorted_pids {
        let stat_path = PathBuf::from(format!("/proc/{}/stat", cpid));
        let Ok(stat_raw) = fs::read_to_string(&stat_path) else {
            continue;
        };
        let (Some(open_p), Some(close_p)) = (stat_raw.find('('), stat_raw.rfind(')')) else {
            continue;
        };
        let comm = stat_raw[open_p + 1..close_p].to_string();
        let rest: Vec<&str> = stat_raw[close_p + 2..].split_whitespace().collect();
        if rest.len() < 20 {
            continue;
        }
        let state = rest[0].chars().next().unwrap_or('?');
        if state == 'Z' || state == 'X' || state == 'x' {
            continue;
        }
        let Ok(ticks) = rest[19].parse::<u64>() else {
            continue;
        };
        let start_ns = (ticks * 1_000_000_000) / tps.max(1);
        let exe_path = fs::read_link(format!("/proc/{}/exe", cpid))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        out.push((cpid, start_ns, comm, exe_path));
    }
    out
}

/// Strictly verifies `(pid, expected_start_time_ns)` BEFORE `SYS_pidfd_open`, wraps the
/// returned descriptor in RAII `OwnedFd`, re-verifies BOTH `/proc/self/fdinfo/<pidfd>` (`Pid:`)
/// AND exact `/proc/<pid>/stat` `starttime` tick equality AFTER `SYS_pidfd_open`, and only then
/// delivers `sig` via `SYS_pidfd_send_signal`.
pub fn signal_process_verified_checked(
    pid: u32,
    expected_start_time_ns: u64,
    start_time_from_proc: bool,
    sig: i32,
) -> Result<SignalOutcome> {
    if pid <= 2 {
        bail!("refusing to signal kernel/init pid {}", pid);
    }
    if pid == std::process::id() {
        bail!("refusing to signal aegisd self pid {}", pid);
    }
    if expected_start_time_ns == 0 {
        bail!(
            "refusing to signal pid={}: expected_start_time_ns is 0 (unverified identity)",
            pid
        );
    }

    let proc_root = Path::new("/proc");
    let boot_drift = read_boot_minus_mono_ns();
    let tps = system_ticks_per_sec();

    // 1. Pre-pidfd_open check: verify start_time_ns and capture exact clock ticks.
    let stat_path = proc_root.join(format!("{}/stat", pid));
    let pre_ticks = match read_proc_stat_state_and_ticks(&stat_path) {
        Ok(Some((_, ticks))) => {
            let proc_start_ns = (ticks * 1_000_000_000) / tps.max(1);
            if !start_time_matches_bounds(
                proc_start_ns,
                expected_start_time_ns,
                start_time_from_proc,
                boot_drift,
            ) {
                bail!(
                    "pidfd pre-open start_time_ns mismatch for pid={}: expected {} ns vs /proc {} ns",
                    pid,
                    expected_start_time_ns,
                    proc_start_ns
                );
            }
            ticks
        }
        Ok(None) => bail!("malformed /proc/{}/stat before pidfd_open", pid),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SignalOutcome::AlreadyExited);
        }
        Err(err) => {
            bail!(
                "failed to read /proc/{}/stat before pidfd_open: {}",
                pid,
                err
            );
        }
    };

    // 2. Open pidfd and immediately bind it to RAII OwnedFd.
    let pidfd_raw = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            pid as libc::pid_t,
            0 as libc::c_uint,
        )
    };
    if pidfd_raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(SignalOutcome::AlreadyExited);
        }
        bail!("pidfd_open({}) failed: {}", pid, err);
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_raw as RawFd) };

    // 3. Post-pidfd_open verification:
    //    (a) Verify `/proc/self/fdinfo/<pidfd>` binds `pidfd` to `pid` (not `-1` / reaped).
    let fdinfo_path = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
    let fdinfo_raw = fs::read_to_string(&fdinfo_path)
        .map_err(|e| anyhow::anyhow!("failed to read {}: {}", fdinfo_path, e))?;
    match parse_pidfd_fdinfo_pid(&fdinfo_raw) {
        Some(-1) => return Ok(SignalOutcome::AlreadyExited),
        Some(fd_pid) if fd_pid > 0 && fd_pid as u32 == pid => {}
        other => {
            bail!(
                "pidfd fdinfo Pid mismatch for pid={}: got {:?}",
                pid,
                other
            );
        }
    }

    //    (b) Re-read `/proc/<pid>/stat` and require exact tick equality with pre_ticks.
    match read_proc_stat_state_and_ticks(&stat_path) {
        Ok(Some((_, post_ticks))) => {
            if post_ticks != pre_ticks {
                bail!(
                    "pidfd PID-reuse detected for pid={}: pre_ticks={} != post_ticks={}",
                    pid,
                    pre_ticks,
                    post_ticks
                );
            }
        }
        Ok(None) => bail!("malformed /proc/{}/stat after pidfd_open", pid),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SignalOutcome::AlreadyExited);
        }
        Err(err) => {
            bail!("failed to read /proc/{}/stat after pidfd_open: {}", pid, err);
        }
    }

    // 4. Send signal strictly through the verified pidfd.
    let send_ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            sig as libc::c_int,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    if send_ret < 0 {
        let send_err = std::io::Error::last_os_error();
        if send_err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(SignalOutcome::AlreadyExited);
        }
        bail!(
            "pidfd_send_signal(pid={}, sig={}) failed: {}",
            pid,
            sig,
            send_err
        );
    }
    Ok(SignalOutcome::Sent)
}

/// Compatibility wrapper returning `Err` if the target process exited or failed verification.
pub fn signal_process_verified(pid: u32, expected_start_time_ns: u64, sig: i32) -> Result<()> {
    match signal_process_verified_checked(pid, expected_start_time_ns, false, sig)? {
        SignalOutcome::Sent => Ok(()),
        SignalOutcome::AlreadyExited => {
            bail!("pidfd_open({}) failed: No such process", pid)
        }
    }
}

fn is_suspicious_exec_path(path: &str) -> bool {
    path.starts_with("/tmp/")
        || path.starts_with("/dev/shm/")
        || path.starts_with("/var/tmp/")
        || path.starts_with("/memfd:")
        || path.contains("memfd:")
}

fn is_browser_or_viewer_exe(exe_path: &str, rpm_pkg: Option<&str>) -> bool {
    if let Some(pkg) = rpm_pkg {
        if matches!(
            pkg,
            "firefox"
                | "chromium"
                | "google-chrome-stable"
                | "brave-browser"
                | "libreoffice-core"
                | "evince"
                | "okular"
                | "zathura"
        ) {
            return true;
        }
    }
    matches!(
        exe_path,
        "/usr/lib64/firefox/firefox"
            | "/usr/lib64/chromium-browser/chromium-browser"
            | "/opt/google/chrome/chrome"
            | "/opt/brave.com/brave/brave"
            | "/usr/lib64/libreoffice/program/soffice.bin"
            | "/usr/bin/evince"
            | "/usr/bin/okular"
            | "/usr/bin/zathura"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified_ident(exe: &str, pkg: &str) -> ExeIdentity {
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

    fn unverified_ident(exe: &str, pkg: Option<&str>) -> ExeIdentity {
        ExeIdentity {
            exe_path: exe.to_string(),
            exe_deleted: false,
            other_mount_ns: false,
            host_inode_matches: true,
            sha256: None,
            rpm_package: pkg.map(|p| p.to_string()),
            rpm_verified: false,
        }
    }

    fn deleted_ident(exe: &str, pkg: Option<&str>, rpm_verified: bool) -> ExeIdentity {
        ExeIdentity {
            exe_path: exe.to_string(),
            exe_deleted: true,
            other_mount_ns: false,
            host_inode_matches: false,
            sha256: None,
            rpm_package: pkg.map(|p| p.to_string()),
            rpm_verified,
        }
    }

    fn flatpak_diff_inode_ident(exe: &str) -> ExeIdentity {
        ExeIdentity {
            exe_path: exe.to_string(),
            exe_deleted: false,
            other_mount_ns: true,
            host_inode_matches: false,
            sha256: None,
            rpm_package: None,
            rpm_verified: false,
        }
    }

    fn build_session_tree() -> (ProcessTree, HashSet<u32>) {
        let mut tree = ProcessTree::new_empty(512);
        let k_pid1 = ProcessKey {
            pid: 1,
            start_time_ns: 10,
        };
        let k_sddm = ProcessKey {
            pid: 900,
            start_time_ns: 100,
        };
        let k_sddm_helper = ProcessKey {
            pid: 1000,
            start_time_ns: 200,
        };
        let k_systemd_user = ProcessKey {
            pid: 1100,
            start_time_ns: 250,
        };

        tree.insert_synthetic_node(
            k_pid1,
            None,
            "systemd",
            verified_ident("/usr/lib/systemd/systemd", "systemd"),
        );
        tree.insert_synthetic_node(
            k_sddm,
            Some(k_pid1),
            "sddm",
            verified_ident("/usr/bin/sddm", "sddm"),
        );
        tree.insert_synthetic_node(
            k_sddm_helper,
            Some(k_sddm),
            "sddm-helper",
            verified_ident("/usr/libexec/sddm-helper", "sddm"),
        );
        tree.insert_synthetic_node(
            k_systemd_user,
            Some(k_pid1),
            "systemd",
            verified_ident("/usr/lib/systemd/systemd", "systemd"),
        );

        let mut leaders = HashSet::new();
        leaders.insert(k_sddm_helper.pid);
        (tree, leaders)
    }

    #[test]
    fn test_pid_1_2_and_aegis_binaries_protected() {
        let tree = ProcessTree::new_empty(512);
        let leaders = HashSet::new();

        assert!(check_protected_process(
            ProcessKey {
                pid: 1,
                start_time_ns: 10
            },
            "/usr/lib/systemd/systemd",
            false,
            true,
            None,
            false,
            &[],
            &leaders,
            &tree,
        )
        .is_some());
        assert!(check_protected_process(
            ProcessKey {
                pid: 2,
                start_time_ns: 10
            },
            "",
            false,
            true,
            None,
            false,
            &[],
            &leaders,
            &tree,
        )
        .is_some());

        for bin in AEGIS_OWN_BINARIES {
            assert!(
                check_protected_process(
                    ProcessKey {
                        pid: 4500,
                        start_time_ns: 5000
                    },
                    bin,
                    false,
                    true,
                    None,
                    false,
                    &[],
                    &leaders,
                    &tree,
                )
                .is_some(),
                "aegis binary {} with host inode match must be protected",
                bin
            );
            assert!(
                check_protected_process(
                    ProcessKey {
                        pid: 4501,
                        start_time_ns: 5001
                    },
                    bin,
                    false,
                    false,
                    None,
                    false,
                    &[],
                    &leaders,
                    &tree,
                )
                .is_none(),
                "aegis binary {} with mismatched inode must NOT be protected",
                bin
            );
        }
    }

    #[test]
    fn test_aegisd_and_aegis_scand_in_private_mount_ns_still_protected() {
        let mut tree = ProcessTree::new_empty(512);
        let leaders = HashSet::new();
        let k_pid1 = ProcessKey {
            pid: 1,
            start_time_ns: 10,
        };
        let k_aegisd = ProcessKey {
            pid: 4600,
            start_time_ns: 5100,
        };
        let k_scand = ProcessKey {
            pid: 4601,
            start_time_ns: 5101,
        };
        tree.insert_synthetic_node(
            k_pid1,
            None,
            "systemd",
            verified_ident("/usr/lib/systemd/systemd", "systemd"),
        );
        // Both aegisd and aegis-scand run with systemd ProtectSystem=strict (other_mount_ns=true)
        // while executing the exact host binary inode (host_inode_matches=true).
        tree.insert_synthetic_node(
            k_aegisd,
            Some(k_pid1),
            "aegisd",
            ExeIdentity {
                exe_path: "/usr/local/sbin/aegisd".to_string(),
                exe_deleted: false,
                other_mount_ns: true,
                host_inode_matches: true,
                sha256: None,
                rpm_package: None,
                rpm_verified: false,
            },
        );
        tree.insert_synthetic_node(
            k_scand,
            Some(k_pid1),
            "aegis-scand",
            ExeIdentity {
                exe_path: "/usr/local/sbin/aegis-scand".to_string(),
                exe_deleted: false,
                other_mount_ns: true,
                host_inode_matches: true,
                sha256: None,
                rpm_package: None,
                rpm_verified: false,
            },
        );

        assert!(
            check_protected_process(
                k_aegisd,
                "/usr/local/sbin/aegisd",
                false,
                true,
                None,
                false,
                &[],
                &leaders,
                &tree,
            )
            .is_some(),
            "aegisd inside a private mount ns with matching host inode must be protected"
        );
        assert!(
            check_protected_process(
                k_scand,
                "/usr/local/sbin/aegis-scand",
                false,
                true,
                None,
                false,
                &[],
                &leaders,
                &tree,
            )
            .is_some(),
            "aegis-scand inside a private mount ns with matching host inode must be protected"
        );
    }

    #[test]
    fn test_logind_session_parser_requires_user_class_and_graphical_type() {
        let wayland_user = "UID=1000\nUSER=alice\nCLASS=user\nTYPE=wayland\nLEADER=1000\n";
        assert_eq!(
            parse_logind_graphical_session_leader(wayland_user),
            Some(1000)
        );

        let x11_user = "CLASS=user\nTYPE=x11\nLEADER=1001\n";
        assert_eq!(parse_logind_graphical_session_leader(x11_user), Some(1001));

        let tty_user = "CLASS=user\nTYPE=tty\nLEADER=1002\n";
        assert_eq!(parse_logind_graphical_session_leader(tty_user), None);

        let greeter_wayland = "CLASS=greeter\nTYPE=wayland\nLEADER=1003\n";
        assert_eq!(parse_logind_graphical_session_leader(greeter_wayland), None);
    }

    #[test]
    fn test_session_leader_chain_protected_and_pid_reuse_rejected() {
        let (mut tree, leaders) = build_session_tree();

        // Session leader itself (sddm-helper)
        assert!(check_protected_process(
            ProcessKey {
                pid: 1000,
                start_time_ns: 200
            },
            "/usr/libexec/sddm-helper",
            false,
            true,
            Some("sddm"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_some());

        // Ancestor of session leader (sddm)
        assert!(check_protected_process(
            ProcessKey {
                pid: 900,
                start_time_ns: 100
            },
            "/usr/bin/sddm",
            false,
            true,
            Some("sddm"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_some());

        // PID reuse (same PID as leader ancestor, wrong start_time_ns) must NOT be protected
        assert!(check_protected_process(
            ProcessKey {
                pid: 900,
                start_time_ns: 999_999
            },
            "/tmp/fake",
            false,
            true,
            None,
            false,
            &[],
            &leaders,
            &tree,
        )
        .is_none());

        // Generic child of session leader is NOT protected
        let k_child = ProcessKey {
            pid: 2100,
            start_time_ns: 600,
        };
        tree.insert_synthetic_node(
            k_child,
            Some(ProcessKey {
                pid: 1000,
                start_time_ns: 200,
            }),
            "bash",
            verified_ident("/usr/bin/bash", "bash"),
        );
        assert!(check_protected_process(
            k_child,
            "/usr/bin/bash",
            false,
            true,
            Some("bash"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_none());
    }

    #[test]
    fn test_setsid_process_unprotected() {
        let (mut tree, leaders) = build_session_tree();
        // Process that called setsid() (not a logind graphical session leader)
        let k_setsid = ProcessKey {
            pid: 3100,
            start_time_ns: 700,
        };
        tree.insert_synthetic_node(
            k_setsid,
            Some(ProcessKey {
                pid: 1,
                start_time_ns: 10,
            }),
            "daemon",
            verified_ident("/usr/bin/bash", "bash"),
        );
        assert!(check_protected_process(
            k_setsid,
            "/usr/bin/bash",
            false,
            true,
            Some("bash"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_none());
    }

    #[test]
    fn test_process_named_like_system_binary_unprotected() {
        let (mut tree, leaders) = build_session_tree();
        let k_spoof = ProcessKey {
            pid: 3200,
            start_time_ns: 800,
        };
        tree.insert_synthetic_node(
            k_spoof,
            Some(ProcessKey {
                pid: 1100,
                start_time_ns: 250,
            }),
            "kwin_wayland",
            unverified_ident("/tmp/kwin_wayland", None),
        );
        assert!(check_protected_process(
            k_spoof,
            "/tmp/kwin_wayland",
            false,
            true,
            None,
            false,
            &[],
            &leaders,
            &tree,
        )
        .is_none());
    }

    #[test]
    fn test_rpm_verified_python3_in_session_unprotected() {
        let (mut tree, leaders) = build_session_tree();
        let k_py = ProcessKey {
            pid: 3300,
            start_time_ns: 900,
        };
        tree.insert_synthetic_node(
            k_py,
            Some(ProcessKey {
                pid: 1000,
                start_time_ns: 200,
            }),
            "python3",
            verified_ident("/usr/bin/python3", "python3"),
        );
        assert!(check_protected_process(
            k_py,
            "/usr/bin/python3",
            false,
            true,
            Some("python3"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_none());
    }

    #[test]
    fn test_kwin_wayland_unverified_or_wrong_rpm_unprotected() {
        let (mut tree, leaders) = build_session_tree();
        let k_kwin = ProcessKey {
            pid: 3400,
            start_time_ns: 1000,
        };
        tree.insert_synthetic_node(
            k_kwin,
            Some(ProcessKey {
                pid: 1100,
                start_time_ns: 250,
            }),
            "kwin_wayland",
            unverified_ident("/usr/bin/kwin_wayland", Some("kwin")),
        );

        // rpm_verified=false must NOT be protected
        assert!(check_protected_process(
            k_kwin,
            "/usr/bin/kwin_wayland",
            false,
            true,
            Some("kwin"),
            false,
            &[],
            &leaders,
            &tree,
        )
        .is_none());

        // Wrong RPM package name must NOT be protected even if rpm_verified=true
        assert!(check_protected_process(
            k_kwin,
            "/usr/bin/kwin_wayland",
            false,
            true,
            Some("rogue-pkg"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_none());
    }

    #[test]
    fn test_deleted_exe_unprotected() {
        let (mut tree, leaders) = build_session_tree();
        let k_del = ProcessKey {
            pid: 3500,
            start_time_ns: 1100,
        };
        tree.insert_synthetic_node(
            k_del,
            Some(ProcessKey {
                pid: 1100,
                start_time_ns: 250,
            }),
            "kwin_wayland",
            deleted_ident("/usr/bin/kwin_wayland", Some("kwin"), true),
        );
        // Clean path + exe_deleted=true must NOT be protected
        assert!(check_protected_process(
            k_del,
            "/usr/bin/kwin_wayland",
            true,
            true,
            Some("kwin"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_none());

        // Raw " (deleted)" suffix must also NOT be protected even if exe_deleted=false
        assert!(check_protected_process(
            k_del,
            "/usr/bin/kwin_wayland (deleted)",
            false,
            true,
            Some("kwin"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_none());

        assert!(check_protected_process(
            ProcessKey {
                pid: 3501,
                start_time_ns: 1101
            },
            "/usr/local/sbin/aegisd",
            true,
            true,
            None,
            false,
            &[],
            &leaders,
            &tree,
        )
        .is_none());

        // ExeIdentityCache strips " (deleted)" into exe_deleted=true without verifying
        let mut cache = ExeIdentityCache::with_host_mount_ns(256, Some(4026531841));
        let ident = cache.resolve_host_path("/usr/bin/kwin_wayland (deleted)");
        assert_eq!(ident.exe_path, "/usr/bin/kwin_wayland");
        assert!(ident.exe_deleted);
        assert!(!ident.other_mount_ns);
        assert!(!ident.host_inode_matches);
        assert!(!ident.rpm_verified);
        assert!(ident.rpm_package.is_none());
        assert!(ident.sha256.is_none());
    }

    #[test]
    fn test_pipewire_from_tmp_parent_unprotected() {
        let (mut tree, leaders) = build_session_tree();
        let k_tmp_parent = ProcessKey {
            pid: 3600,
            start_time_ns: 1200,
        };
        let k_pw = ProcessKey {
            pid: 3601,
            start_time_ns: 1250,
        };
        tree.insert_synthetic_node(
            k_tmp_parent,
            Some(ProcessKey {
                pid: 1,
                start_time_ns: 10,
            }),
            "launcher",
            unverified_ident("/tmp/launcher", None),
        );
        tree.insert_synthetic_node(
            k_pw,
            Some(k_tmp_parent),
            "pipewire",
            verified_ident("/usr/bin/pipewire", "pipewire"),
        );

        assert!(check_protected_process(
            k_pw,
            "/usr/bin/pipewire",
            false,
            true,
            Some("pipewire"),
            true,
            &[],
            &leaders,
            &tree,
        )
        .is_none());
    }

    #[test]
    fn test_pipewire_and_infra_under_systemd_user_with_verified_ancestors_protected() {
        let (mut tree, leaders) = build_session_tree();
        let k_systemd_user = ProcessKey {
            pid: 1100,
            start_time_ns: 250,
        };

        for (idx, (exe_path, expected_pkg)) in PROTECTED_SESSION_INFRA_EXES.iter().enumerate() {
            let key = ProcessKey {
                pid: 3700 + idx as u32,
                start_time_ns: 1300 + idx as u64,
            };
            tree.insert_synthetic_node(
                key,
                Some(k_systemd_user),
                "infra",
                verified_ident(exe_path, expected_pkg),
            );
            assert!(
                check_protected_process(
                    key,
                    exe_path,
                    false,
                    true,
                    Some(expected_pkg),
                    true,
                    &[],
                    &leaders,
                    &tree,
                )
                .is_some(),
                "verified {} ({}) under systemd --user must be protected",
                exe_path,
                expected_pkg
            );
        }
    }

    #[test]
    fn test_same_inode_in_private_mount_ns_verified_and_different_inode_untrusted() {
        use std::os::unix::io::AsRawFd;

        let tmp_dir =
            std::env::temp_dir().join(format!("aegis-fileid-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let host_bin = tmp_dir.join("fake_kwin_wayland");
        let container_bin = tmp_dir.join("flatpak_proc_exe");
        fs::write(&host_bin, b"host-binary-bytes").expect("write host bin");
        fs::write(&container_bin, b"flatpak-different-inode-bytes").expect("write container bin");

        let exe_path = host_bin.to_string_lossy().to_string();
        let host_ns = 4026531841u64;
        let systemd_sandbox_ns = 4026532222u64;
        let flatpak_ns = 4026539999u64;
        let mut cache = ExeIdentityCache::with_host_mount_ns(256, Some(host_ns));
        let mut rpm_calls = 0usize;

        // 1. Systemd-sandboxed process in a private mount ns executing the SAME inode as host:
        //    other_mount_ns=true (informational), host_inode_matches=true, RPM verified!
        let sandbox_ident = cache.resolve_with_verifier(
            &exe_path,
            Some(systemd_sandbox_ns),
            Some(&host_bin),
            |_| {
                rpm_calls += 1;
                (Some("kwin".to_string()), true)
            },
        );
        assert!(sandbox_ident.other_mount_ns);
        assert!(sandbox_ident.host_inode_matches);
        assert!(sandbox_ident.rpm_verified);
        assert_eq!(sandbox_ident.rpm_package.as_deref(), Some("kwin"));
        assert!(
            sandbox_ident.sha256.is_none(),
            "eBPF ExeIdentityCache must not compute per-miss SHA-256 on the hot path"
        );
        assert_eq!(rpm_calls, 1);

        // 2. Host mount ns process executing the SAME inode hits the (dev, ino, exe_path) cache
        //    without re-running rpm, and clears the informational other_mount_ns flag.
        let host_ident = cache.resolve_with_verifier(&exe_path, Some(host_ns), None, |_| {
            rpm_calls += 1;
            (Some("kwin".to_string()), true)
        });
        assert!(!host_ident.other_mount_ns);
        assert!(host_ident.host_inode_matches);
        assert!(host_ident.rpm_verified);
        assert_eq!(host_ident.rpm_package.as_deref(), Some("kwin"));
        assert_eq!(rpm_calls, 1);

        // 3. Flatpak/Podman/bwrap process executing a DIFFERENT inode at the same exe_path:
        //    host_inode_matches=false, rpm_verified=false, rpm_package=None, NEVER runs rpm,
        //    separate cache entry by (dev, ino).
        let flatpak_ident = cache.resolve_with_verifier(
            &exe_path,
            Some(flatpak_ns),
            Some(&container_bin),
            |_| {
                rpm_calls += 1;
                (Some("kwin".to_string()), true)
            },
        );
        assert!(flatpak_ident.other_mount_ns);
        assert!(!flatpak_ident.host_inode_matches);
        assert!(!flatpak_ident.rpm_verified);
        assert!(flatpak_ident.rpm_package.is_none());
        assert_eq!(
            rpm_calls, 1,
            "RPM lookup must NOT run when (dev, ino) differs from canonical host path"
        );
        assert!(
            flatpak_ident.sha256.is_none(),
            "eBPF ExeIdentityCache must not compute per-miss SHA-256 on the hot path"
        );

        // 4. Scanner fast-path helper uses the exact same (dev, ino) check:
        let host_f = fs::File::open(&host_bin).expect("open host bin");
        let container_f = fs::File::open(&container_bin).expect("open container bin");
        assert!(
            fd_matches_host_canonical_path(host_f.as_raw_fd(), &host_bin).is_some(),
            "open fd to host inode must match canonical host path"
        );
        assert!(
            fd_matches_host_canonical_path(container_f.as_raw_fd(), &host_bin).is_none(),
            "open fd to different inode must NOT match canonical host path"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_flatpak_like_kwin_wayland_different_inode_unprotected() {
        let (mut tree, leaders) = build_session_tree();
        let k_systemd_user = ProcessKey {
            pid: 1100,
            start_time_ns: 250,
        };
        let k_flatpak = ProcessKey {
            pid: 3800,
            start_time_ns: 1400,
        };
        tree.insert_synthetic_node(
            k_flatpak,
            Some(k_systemd_user),
            "kwin_wayland",
            flatpak_diff_inode_ident("/usr/bin/kwin_wayland"),
        );

        assert!(
            check_protected_process(
                k_flatpak,
                "/usr/bin/kwin_wayland",
                false,
                false,
                Some("kwin"),
                true,
                &[],
                &leaders,
                &tree,
            )
            .is_none(),
            "Flatpak/container process with different inode must NOT be protected"
        );

        // Descendant of a different-inode process is suspicious and loses infra protection
        let k_desc = ProcessKey {
            pid: 3801,
            start_time_ns: 1450,
        };
        tree.insert_synthetic_node(
            k_desc,
            Some(k_flatpak),
            "pipewire",
            verified_ident("/usr/bin/pipewire", "pipewire"),
        );
        assert!(
            check_protected_process(
                k_desc,
                "/usr/bin/pipewire",
                false,
                true,
                Some("pipewire"),
                true,
                &[],
                &leaders,
                &tree,
            )
            .is_none(),
            "descendant of different-inode ancestor must NOT be protected"
        );
        assert!(
            tree.has_suspicious_lineage(k_desc),
            "different-inode ancestor must mark descendant lineage suspicious"
        );
    }

    #[test]
    fn test_flatpak_instance_verification_same_cross_host_and_spoof() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis-flatpak-verify-{}",
            std::process::id() ^ 0x55AA_1234
        ));
        let _ = fs::remove_dir_all(&tmp);
        let proc_root = tmp.join("proc");
        let run_user_root = tmp.join("run_user");

        // Host PID 1 mount namespace stub
        fs::create_dir_all(proc_root.join("1/ns")).unwrap();
        fs::write(proc_root.join("1/ns/mnt"), b"host-mnt-ns").unwrap();

        // Host-side Flatpak info files outside sandbox
        let host_info_a = run_user_root.join("1000/.flatpak/111111/info");
        let host_info_b = run_user_root.join("1000/.flatpak/222222/info");
        fs::create_dir_all(host_info_a.parent().unwrap()).unwrap();
        fs::create_dir_all(host_info_b.parent().unwrap()).unwrap();
        let info_a_txt = "[Application]\nname=org.mozilla.firefox\n\n[Instance]\ninstance-id=111111\n";
        let info_b_txt = "[Application]\nname=com.discordapp.Discord\n\n[Instance]\ninstance-id=222222\n";
        fs::write(&host_info_a, info_a_txt).unwrap();
        fs::write(&host_info_b, info_b_txt).unwrap();

        // Helper to create synthetic /proc/<pid> entries
        let setup_proc = |pid: u32,
                          same_mnt_as_pid1: bool,
                          uid: u32,
                          cgroup: &str,
                          hardlink_from: Option<&Path>,
                          spoof_content: Option<&str>| {
            let pdir = proc_root.join(pid.to_string());
            fs::create_dir_all(pdir.join("ns")).unwrap();
            fs::create_dir_all(pdir.join("root")).unwrap();
            if same_mnt_as_pid1 {
                fs::hard_link(proc_root.join("1/ns/mnt"), pdir.join("ns/mnt")).unwrap();
            } else {
                fs::write(pdir.join("ns/mnt"), format!("mnt-{}", pid)).unwrap();
            }
            fs::write(
                pdir.join("status"),
                format!("Name:\tproc\nUid:\t{}\t{}\t{}\t{}\n", uid, uid, uid, uid),
            )
            .unwrap();
            fs::write(pdir.join("cgroup"), cgroup).unwrap();
            if let Some(src) = hardlink_from {
                fs::hard_link(src, pdir.join("root/.flatpak-info")).unwrap();
            } else if let Some(txt) = spoof_content {
                fs::write(pdir.join("root/.flatpak-info"), txt).unwrap();
            }
        };

        let cg_a = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-500.scope\n";
        let cg_b = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.discordapp.Discord-600.scope\n";
        let cg_host = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole-700.scope\n";

        // PID 501 & 502: legitimate same Flatpak instance A (hard-linked to host_info_a -> identical (dev, ino))
        setup_proc(501, false, 1000, cg_a, Some(&host_info_a), None);
        setup_proc(502, false, 1000, cg_a, Some(&host_info_a), None);

        // PID 601: legitimate different Flatpak app B
        setup_proc(601, false, 1000, cg_b, Some(&host_info_b), None);

        // PID 701: host process
        setup_proc(701, true, 1000, cg_host, None, None);

        // PID 801: spoofed `.flatpak-info` copy (same content + cgroup A, but DIFFERENT inode than host_info_a)
        setup_proc(801, false, 1000, cg_a, None, Some(info_a_txt));

        assert!(
            are_same_flatpak_instance_with_roots(501, 502, &proc_root, &run_user_root),
            "verified same Flatpak instance tracer/tracee must match"
        );
        assert!(
            !are_same_flatpak_instance_with_roots(501, 601, &proc_root, &run_user_root),
            "cross-app Flatpak ptrace must NOT match"
        );
        assert!(
            !are_same_flatpak_instance_with_roots(501, 701, &proc_root, &run_user_root),
            "Flatpak-to-host ptrace must NOT match"
        );
        assert!(
            !are_same_flatpak_instance_with_roots(801, 502, &proc_root, &run_user_root),
            "spoofed .flatpak-info with different inode must NOT match"
        );

        // Verify both dotted (`com.brave.Browser`) and hyphenated (`io.gitlab.librewolf-community`)
        // Flatpak app IDs resolve cleanly across systemd cgroup scope encodings (`_`, `\x2d`, `-`).
        let host_brave = run_user_root.join("1000/.flatpak/inst-brave/info");
        fs::create_dir_all(host_brave.parent().unwrap()).unwrap();
        fs::write(
            &host_brave,
            "[Application]\nname=com.brave.Browser\n[Instance]\ninstance-id=inst-brave\n",
        )
        .unwrap();
        let cg_brave = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.brave.Browser-9100.scope\n";
        setup_proc(910, false, 1000, cg_brave, Some(&host_brave), None);
        let id_brave = resolve_flatpak_instance_with_roots(910, &proc_root, &run_user_root)
            .expect("dotted com.brave.Browser must resolve");
        assert_eq!(id_brave.app_id, "com.brave.Browser");

        let host_lw = run_user_root.join("1000/.flatpak/inst-lw/info");
        fs::create_dir_all(host_lw.parent().unwrap()).unwrap();
        fs::write(
            &host_lw,
            "[Application]\nname=io.gitlab.librewolf-community\n[Instance]\ninstance-id=inst-lw\n",
        )
        .unwrap();
        for (pid_lw, cg_lw) in [
            (
                911u32,
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-io.gitlab.librewolf_community-9110.scope\n",
            ),
            (
                912u32,
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-io.gitlab.librewolf\\x2dcommunity-9120.scope\n",
            ),
            (
                913u32,
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-io.gitlab.librewolf-community-9130.scope\n",
            ),
        ] {
            setup_proc(pid_lw, false, 1000, cg_lw, Some(&host_lw), None);
            let id_lw = resolve_flatpak_instance_with_roots(pid_lw, &proc_root, &run_user_root)
                .unwrap_or_else(|| panic!("hyphenated librewolf scope {} must resolve", cg_lw));
            assert_eq!(id_lw.app_id, "io.gitlab.librewolf-community");
        }

        // Real-Fedora `bwrap --ro-bind-data` verification tests (different (dev, ino)):
        let host_kp = run_user_root.join("1000/.flatpak/inst-kp/info");
        fs::create_dir_all(host_kp.parent().unwrap()).unwrap();
        let kp_info_txt =
            "[Application]\nname=org.keepassxc.KeePassXC\n\n[Instance]\ninstance-id=inst-kp\n";
        fs::write(&host_kp, kp_info_txt).unwrap();
        let cg_kp = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.keepassxc.KeePassXC-9200.scope\n";
        let ro_mountinfo = "1200 1190 0:126 / / rw,nosuid,nodev - tmpfs tmpfs rw\n\
1204 1200 0:126 /bindfile42//deleted /.flatpak-info ro,nosuid,nodev,relatime - tmpfs tmpfs rw,seclabel,inode64\n";
        let rw_mountinfo = "1200 1190 0:126 / / rw,nosuid,nodev - tmpfs tmpfs rw\n\
1204 1200 0:126 /bindfile42//deleted /.flatpak-info rw,nosuid,nodev,relatime - tmpfs tmpfs rw,seclabel,inode64\n";

        // 1. Different (dev, ino) + `ro` mountinfo for `/.flatpak-info` + byte-identical contents -> VERIFIED!
        setup_proc(920, false, 1000, cg_kp, None, Some(kp_info_txt));
        fs::write(proc_root.join("920/mountinfo"), ro_mountinfo).unwrap();
        let id_kp = resolve_flatpak_instance_with_roots(920, &proc_root, &run_user_root)
            .expect("bwrap --ro-bind-data with ro mountinfo + identical bytes must verify");
        assert_eq!(id_kp.app_id, "org.keepassxc.KeePassXC");
        assert_eq!(id_kp.instance_id, "inst-kp");

        // Second PID in the same ro-bind-data instance also matches via are_same_flatpak_instance!
        setup_proc(921, false, 1000, cg_kp, None, Some(kp_info_txt));
        fs::write(proc_root.join("921/mountinfo"), ro_mountinfo).unwrap();
        assert!(are_same_flatpak_instance_with_roots(
            920,
            921,
            &proc_root,
            &run_user_root
        ));

        // 2. Missing mountinfo entry for `/.flatpak-info` -> REJECTED!
        setup_proc(922, false, 1000, cg_kp, None, Some(kp_info_txt));
        fs::write(
            proc_root.join("922/mountinfo"),
            "1200 1190 0:126 / / rw,nosuid,nodev - tmpfs tmpfs rw\n",
        )
        .unwrap();
        assert!(
            resolve_flatpak_instance_with_roots(922, &proc_root, &run_user_root).is_none(),
            "missing /.flatpak-info mountinfo entry must be rejected"
        );

        // 3. `rw`-only mountinfo for `/.flatpak-info` -> REJECTED!
        setup_proc(923, false, 1000, cg_kp, None, Some(kp_info_txt));
        fs::write(proc_root.join("923/mountinfo"), rw_mountinfo).unwrap();
        assert!(
            resolve_flatpak_instance_with_roots(923, &proc_root, &run_user_root).is_none(),
            "rw /.flatpak-info mount must be rejected"
        );

        // 4. Overmounted `rw` after earlier `ro` line -> REJECTED!
        setup_proc(924, false, 1000, cg_kp, None, Some(kp_info_txt));
        fs::write(
            proc_root.join("924/mountinfo"),
            format!("{}{}", ro_mountinfo, rw_mountinfo),
        )
        .unwrap();
        assert!(
            resolve_flatpak_instance_with_roots(924, &proc_root, &run_user_root).is_none(),
            "rw overmount over ro /.flatpak-info must be rejected"
        );

        // 5. Mismatched bytes (trailing whitespace/tamper) even with `ro` mountinfo -> REJECTED!
        setup_proc(
            925,
            false,
            1000,
            cg_kp,
            None,
            Some(&format!("{}# tampered\n", kp_info_txt)),
        );
        fs::write(proc_root.join("925/mountinfo"), ro_mountinfo).unwrap();
        assert!(
            resolve_flatpak_instance_with_roots(925, &proc_root, &run_user_root).is_none(),
            "mismatched .flatpak-info bytes must be rejected"
        );

        // 6. Mismatched app_id vs cgroup -> REJECTED!
        setup_proc(926, false, 1000, cg_a, None, Some(kp_info_txt));
        fs::write(proc_root.join("926/mountinfo"), ro_mountinfo).unwrap();
        assert!(
            resolve_flatpak_instance_with_roots(926, &proc_root, &run_user_root).is_none(),
            "mismatched app_id vs cgroup must be rejected"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_proc_tree_exit_removes_nodes_and_preserves_reused_pid() {
        let mut tree = ProcessTree::new_empty(512);
        let k_old = ProcessKey {
            pid: 4242,
            start_time_ns: 1_000_000_000,
        };
        let k_new = ProcessKey {
            pid: 4242,
            start_time_ns: 2_000_000_000,
        };

        tree.insert_synthetic_node(k_old, None, "shortlived", unverified_ident("/tmp/a", None));
        assert_eq!(tree.len(), 1);
        assert!(tree.remove_exited(k_old), "exit must remove tracked node");
        assert_eq!(tree.len(), 0);
        assert!(tree.latest_key_for_pid(4242).is_none());

        // PID reuse: a stale exit for k_old must NOT remove newer process k_new
        tree.insert_synthetic_node(k_new, None, "newproc", unverified_ident("/tmp/b", None));
        assert!(!tree.remove_exited(k_old), "stale exit must not remove newer PID owner");
        assert_eq!(tree.len(), 1);
        assert_eq!(tree.latest_key_for_pid(4242), Some(k_new));

        // `/proc`-seeded node (10ms-rounded start_time) is cleaned up when BPF exit arrives
        let k_proc_seeded = ProcessKey {
            pid: 5151,
            start_time_ns: 5_000_000_000,
        };
        tree.insert_synthetic_node(
            k_proc_seeded,
            None,
            "seeded",
            unverified_ident("/usr/bin/cat", None),
        );
        tree.nodes
            .get_mut(&k_proc_seeded)
            .unwrap()
            .start_time_from_proc = true;
        let k_bpf_exit = ProcessKey {
            pid: 5151,
            start_time_ns: 5_004_321_999,
        };
        assert!(
            tree.remove_exited(k_bpf_exit),
            "BPF exit must clean up /proc-seeded node with rounded start_time_ns"
        );
        assert!(tree.get_node(k_proc_seeded).is_none());
        assert!(tree.latest_key_for_pid(5151).is_none());
    }

    #[test]
    fn test_proc_tree_reconciliation_removes_stale_and_bounds_work_and_counts_evictions() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis-proc-reconcile-{}",
            std::process::id() ^ 0x1357_2468
        ));
        let _ = fs::remove_dir_all(&tmp);
        let proc_root = tmp.join("proc");
        fs::create_dir_all(&proc_root).unwrap();

        let mut tree = ProcessTree::new_empty(512);
        let ticks_per_sec = tree.ticks_per_sec;

        // Helper to write a valid /proc/<pid>/stat with field 22 = start_ticks
        let write_stat = |pid: u32, comm: &str, start_ticks: u64| {
            let pdir = proc_root.join(pid.to_string());
            fs::create_dir_all(&pdir).unwrap();
            // fields 3..21 (19 tokens: state + ppid + 17 zeros) then field 22 (start_ticks)
            let stat = format!(
                "{} ({}) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {} 0 0\n",
                pid, comm, start_ticks
            );
            fs::write(pdir.join("stat"), stat).unwrap();
        };

        let live_ticks: u64 = 12_345;
        let live_start_ns = (live_ticks * 1_000_000_000) / ticks_per_sec;
        let reused_ticks: u64 = 99_999;

        // Live process (PID 1001, matching start_time_ns)
        write_stat(1001, "alive", live_ticks);
        let k_live = ProcessKey {
            pid: 1001,
            start_time_ns: live_start_ns + 5_000_000, // within 30ms tolerance
        };
        tree.insert_synthetic_node(k_live, None, "alive", unverified_ident("/usr/bin/sleep", None));

        // Dead process (PID 1002 has no /proc/1002/stat)
        let k_dead = ProcessKey {
            pid: 1002,
            start_time_ns: live_start_ns,
        };
        tree.insert_synthetic_node(k_dead, None, "gone", unverified_ident("/tmp/gone", None));

        // Reused PID (PID 1003 exists in /proc, but with a much newer start_time)
        write_stat(1003, "reused", reused_ticks);
        let k_reused_stale = ProcessKey {
            pid: 1003,
            start_time_ns: live_start_ns,
        };
        tree.insert_synthetic_node(
            k_reused_stale,
            None,
            "old_1003",
            unverified_ident("/tmp/old", None),
        );

        // Bounded cost: check at most 2 entries on first tick, then remaining on second tick
        let removed_pass1 = tree.reconcile_with_proc_root(&proc_root, 2);
        assert_eq!(removed_pass1, 1, "pass 1 (PIDs 1001, 1002) should remove dead PID 1002");
        assert!(tree.get_node(k_live).is_some(), "live PID 1001 must remain");
        assert!(tree.get_node(k_dead).is_none(), "dead PID 1002 must be removed");
        assert!(
            tree.get_node(k_reused_stale).is_some(),
            "PID 1003 was beyond max_checks=2 budget on pass 1"
        );

        let removed_pass2 = tree.reconcile_with_proc_root(&proc_root, 2);
        assert_eq!(removed_pass2, 1, "pass 2 should remove PID-reused stale PID 1003");
        assert!(tree.get_node(k_live).is_some(), "live PID 1001 must still remain");
        assert!(
            tree.get_node(k_reused_stale).is_none(),
            "PID-reused stale PID 1003 must be removed"
        );
        assert_eq!(tree.len(), 1);

        // LRU safety-net cap still enforces max_entries (min 512) and increments evictions
        assert_eq!(tree.evictions(), 0);
        for i in 0..600u32 {
            let k = ProcessKey {
                pid: 20_000 + i,
                start_time_ns: 10_000_000_000 + i as u64,
            };
            tree.upsert_process(k, None, 1000, 1000, "burst", None);
        }
        assert_eq!(tree.len(), tree.max_entries());
        assert!(
            tree.evictions() > 0,
            "LRU safety-net cap must increment eviction counter when exceeded"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_rpm_shared_deadline_timeout_kills_child_and_cooldown_recovers() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("aegis-rpm-timeout-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).expect("create temp dir");
        let host_bin = tmp.join("fake_binary");
        fs::write(&host_bin, b"elf-bytes").expect("write fake binary");
        let exe_path = host_bin.to_string_lossy().to_string();

        // 1. Mock rpm script: each invocation sleeps 140ms (-qf prints "coreutils", -Vf exits 0).
        //    Combined = 280ms > 200ms shared deadline -> MUST time out within ONE shared deadline,
        //    kill + reap the child, and return TimedOut (never verified).
        let mock_rpm = tmp.join("mock_rpm.py");
        fs::write(
            &mock_rpm,
            "#!/usr/bin/python3\nimport sys, time\ntime.sleep(0.14)\nif '-qf' in sys.argv:\n    print('coreutils')\n    sys.exit(0)\nsys.exit(0)\n",
        )
        .expect("write mock rpm");
        fs::set_permissions(&mock_rpm, fs::Permissions::from_mode(0o755))
            .expect("chmod mock rpm");

        let started = Instant::now();
        let outcome = query_rpm_with_bin_and_deadline(
            &mock_rpm.to_string_lossy(),
            &exe_path,
            started + Duration::from_millis(200),
        );
        let elapsed = started.elapsed();
        assert_eq!(
            outcome,
            RpmLookupOutcome::TimedOut,
            "combined -qf + -Vf exceeding single shared deadline must time out"
        );
        assert!(
            elapsed < Duration::from_millis(360),
            "shared deadline must bound -qf + -Vf combined (elapsed {:?})",
            elapsed
        );

        // 2. ExeIdentityCache timeout cooldown + recovery vs definitive negative cache:
        let host_ns = 4026531841u64;
        let mut cache = ExeIdentityCache::with_options(
            256,
            Some(host_ns),
            Duration::from_millis(200),
            Duration::from_millis(60),
        );
        let mut calls = 0usize;

        // First call times out -> strictly unverified (None, false), definitive=false, sha256=None.
        let (ident1, def1) = cache.resolve_with_outcome_verifier(
            &exe_path,
            Some(host_ns),
            None,
            |_| {
                calls += 1;
                RpmLookupOutcome::TimedOut
            },
        );
        assert_eq!(calls, 1);
        assert!(!def1, "timeout must keep node.rpm_checked = false");
        assert!(!ident1.rpm_verified, "timeout must NEVER resolve to verified");
        assert!(ident1.rpm_package.is_none());
        assert!(ident1.sha256.is_none());

        // Second call inside cooldown -> hits negative cache (no re-spawn), still definitive=false.
        let (ident2, def2) = cache.resolve_with_outcome_verifier(
            &exe_path,
            Some(host_ns),
            None,
            |_| {
                calls += 1;
                RpmLookupOutcome::Resolved {
                    rpm_package: Some("coreutils".to_string()),
                    rpm_verified: true,
                }
            },
        );
        assert_eq!(calls, 1, "active timeout cooldown must avoid re-running rpm");
        assert!(!def2, "cooldown hit must keep node.rpm_checked = false");
        assert!(!ident2.rpm_verified);

        // After cooldown expires -> re-verifies cleanly and becomes definitive=true!
        std::thread::sleep(Duration::from_millis(75));
        let (ident3, def3) = cache.resolve_with_outcome_verifier(
            &exe_path,
            Some(host_ns),
            None,
            |_| {
                calls += 1;
                RpmLookupOutcome::Resolved {
                    rpm_package: Some("coreutils".to_string()),
                    rpm_verified: true,
                }
            },
        );
        assert_eq!(calls, 2, "expired cooldown must re-verify");
        assert!(def3, "successful verification must mark definitive=true");
        assert!(ident3.rpm_verified);
        assert_eq!(ident3.rpm_package.as_deref(), Some("coreutils"));

        // 3. Definitive unowned binary sets definitive=true (rpm_checked=true) and caches cleanly.
        let unowned_bin = tmp.join("local_unowned");
        fs::write(&unowned_bin, b"custom-bin").expect("write unowned bin");
        let unowned_path = unowned_bin.to_string_lossy().to_string();
        let mut unowned_calls = 0usize;
        let (u1, udef1) = cache.resolve_with_outcome_verifier(
            &unowned_path,
            Some(host_ns),
            None,
            |_| {
                unowned_calls += 1;
                RpmLookupOutcome::Resolved {
                    rpm_package: None,
                    rpm_verified: false,
                }
            },
        );
        assert!(udef1, "definitive unowned binary must set rpm_checked=true");
        assert!(!u1.rpm_verified);
        assert!(u1.rpm_package.is_none());
        let (_u2, udef2) = cache.resolve_with_outcome_verifier(
            &unowned_path,
            Some(host_ns),
            None,
            |_| {
                unowned_calls += 1;
                RpmLookupOutcome::Resolved {
                    rpm_package: None,
                    rpm_verified: false,
                }
            },
        );
        assert!(udef2);
        assert_eq!(
            unowned_calls, 1,
            "definitive unowned binary must stay negatively cached"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_pidfd_start_time_bounds_fdinfo_liveness_and_self_refusal() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis-pidfd-unit-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join("4242")).expect("create mock proc pid dir");
        fs::create_dir_all(tmp.join("4243")).expect("create mock zombie proc pid dir");

        // Field 22 (index 19 after ') ') = 500_000 ticks at 100 Hz => 5_000_000_000_000 ns (5000s)
        let write_stat = |pid: u32, state: char, ticks: u64| {
            let content = format!(
                "{} (evil (1)) {} 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 {} 0 0 0\n",
                pid, state, ticks
            );
            fs::write(tmp.join(format!("{}/stat", pid)), content).expect("write mock stat");
        };
        write_stat(4242, 'S', 5_000_000);
        write_stat(4243, 'Z', 5_000_000);

        let tps = 100u64;
        let exact_ns = 5_000_000u64 * 1_000_000_000 / tps;
        let ten_hours_ns = 10u64 * 3600 * 1_000_000_000;

        // 1. Expected start_time_ns == 0 must ALWAYS be refused.
        assert!(verify_proc_start_time_in_root(&tmp, 4242, 0, true, 0, tps).is_err());

        // 2. Exact match (from_proc = true) succeeds and returns exact ticks; >30ms drift fails.
        assert_eq!(
            verify_proc_start_time_in_root(&tmp, 4242, exact_ns, true, 0, tps).unwrap(),
            5_000_000
        );
        assert!(
            verify_proc_start_time_in_root(&tmp, 4242, exact_ns - 50_000_000, true, ten_hours_ns, tps)
                .is_err(),
            "from_proc=true must NOT apply boot_minus_mono_ns tolerance"
        );

        // 3. eBPF monotonic timestamp (from_proc = false) allows CLOCK_BOOTTIME suspend drift,
        //    while still rejecting mismatched/reused PIDs outside the bound.
        let ebpf_mono_before_suspend = exact_ns - ten_hours_ns;
        assert_eq!(
            verify_proc_start_time_in_root(
                &tmp,
                4242,
                ebpf_mono_before_suspend,
                false,
                ten_hours_ns,
                tps
            )
            .unwrap(),
            5_000_000
        );
        assert!(
            verify_proc_start_time_in_root(&tmp, 4242, exact_ns + 100_000_000, false, ten_hours_ns, tps)
                .is_err(),
            "future start_time_ns (PID reuse) must be rejected"
        );
        assert!(
            verify_proc_start_time_in_root(
                &tmp,
                4242,
                ebpf_mono_before_suspend - 100_000_000,
                false,
                ten_hours_ns,
                tps
            )
            .is_err(),
            "start_time_ns beyond boot_minus_mono_ns + 30ms must be rejected"
        );

        // 4. fdinfo Pid: parsing (live PID, reaped -1, missing).
        assert_eq!(
            parse_pidfd_fdinfo_pid("pos:\t0\nflags:\t02000002\nPid:\t4242\nNSpid:\t4242\n"),
            Some(4242)
        );
        assert_eq!(parse_pidfd_fdinfo_pid("pos:\t0\nPid:\t-1\n"), Some(-1));
        assert_eq!(parse_pidfd_fdinfo_pid("pos:\t0\nflags:\t0\n"), None);

        // 5. Verified liveness check rejects zombies, reused PIDs, and missing PIDs.
        assert!(is_process_alive_verified_in_root(
            &tmp, 4242, exact_ns, true, 0, tps
        ));
        assert!(is_process_alive_verified_in_root(
            &tmp,
            4242,
            ebpf_mono_before_suspend,
            false,
            ten_hours_ns,
            tps
        ));
        assert!(
            !is_process_alive_verified_in_root(&tmp, 4243, exact_ns, true, 0, tps),
            "zombie process must be treated as exited"
        );
        assert!(!is_process_alive_verified_in_root(
            &tmp,
            4242,
            exact_ns + 1_000_000_000,
            true,
            0,
            tps
        ));
        assert!(!is_process_alive_verified_in_root(
            &tmp, 99999, exact_ns, true, 0, tps
        ));

        // 6. signal_process_verified_checked refuses pid <= 2, self PID, and start_time_ns == 0.
        assert!(signal_process_verified_checked(1, 1000, false, libc::SIGSTOP).is_err());
        assert!(signal_process_verified_checked(2, 1000, false, libc::SIGSTOP).is_err());
        assert!(
            signal_process_verified_checked(std::process::id(), 1000, false, libc::SIGSTOP).is_err()
        );
        assert!(signal_process_verified_checked(4242, 0, false, libc::SIGSTOP).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_self_pid_protected_even_when_exe_deleted_and_aegis_update_both_paths() {
        let tree = ProcessTree::new_empty(512);
        let leaders = HashSet::new();
        let self_key = ProcessKey {
            pid: std::process::id(),
            start_time_ns: 12345,
        };

        // Self PID must remain protected even after an in-place binary upgrade (`exe_deleted = true`).
        assert!(
            check_protected_process(
                self_key,
                "/usr/local/sbin/aegisd (deleted)",
                true,
                false,
                None,
                false,
                &[],
                &leaders,
                &tree,
            )
            .is_some(),
            "aegisd self PID must stay protected even when exe is deleted"
        );

        let other = ProcessKey {
            pid: 55_555,
            start_time_ns: 12345,
        };
        for path in ["/usr/local/bin/aegis-update", "/usr/local/sbin/aegis-update"] {
            assert!(
                check_protected_process(
                    other, path, false, true, None, false, &[], &leaders, &tree
                )
                .is_some(),
                "{} must be protected",
                path
            );
        }
    }

    #[test]
    fn test_subtree_bfs_ordered_parent_first_and_cycle_safe() {
        let mut tree = ProcessTree::new_empty(512);
        let k_root = ProcessKey {
            pid: 500,
            start_time_ns: 1000,
        };
        let k_c1 = ProcessKey {
            pid: 501,
            start_time_ns: 2000,
        };
        let k_c2 = ProcessKey {
            pid: 502,
            start_time_ns: 2100,
        };
        let k_gc = ProcessKey {
            pid: 503,
            start_time_ns: 3000,
        };
        let k_exited = ProcessKey {
            pid: 504,
            start_time_ns: 3100,
        };
        let k_other = ProcessKey {
            pid: 600,
            start_time_ns: 4000,
        };

        tree.insert_synthetic_node(k_root, None, "dropper", unverified_ident("/tmp/dropper", None));
        tree.insert_synthetic_node(k_c1, Some(k_root), "c1", unverified_ident("/tmp/c1", None));
        tree.insert_synthetic_node(k_c2, Some(k_root), "c2", unverified_ident("/tmp/c2", None));
        tree.insert_synthetic_node(k_gc, Some(k_c1), "gc", unverified_ident("/tmp/gc", None));
        tree.insert_synthetic_node(
            k_exited,
            Some(k_c2),
            "dead",
            unverified_ident("/tmp/dead", None),
        );
        tree.nodes.get_mut(&k_exited).unwrap().exited = true;
        tree.insert_synthetic_node(
            k_other,
            None,
            "other",
            unverified_ident("/tmp/other", None),
        );

        let ordered = tree.subtree_bfs_ordered(500);
        let pids: Vec<u32> = ordered.iter().map(|n| n.key.pid).collect();
        assert_eq!(pids, vec![500, 501, 502, 503]);

        // Cycle safety: 700 <-> 701 must terminate cleanly without infinite loop.
        let k_cyc_a = ProcessKey {
            pid: 700,
            start_time_ns: 7000,
        };
        let k_cyc_b = ProcessKey {
            pid: 701,
            start_time_ns: 7100,
        };
        tree.insert_synthetic_node(
            k_cyc_a,
            Some(k_cyc_b),
            "ca",
            unverified_ident("/tmp/ca", None),
        );
        tree.insert_synthetic_node(
            k_cyc_b,
            Some(k_cyc_a),
            "cb",
            unverified_ident("/tmp/cb", None),
        );
        let cyc_pids: Vec<u32> = tree
            .subtree_bfs_ordered(700)
            .into_iter()
            .map(|n| n.key.pid)
            .collect();
        assert_eq!(cyc_pids, vec![700, 701]);
    }

    #[test]
    fn test_rpm_package_verify_cache_reuses_single_package_check_and_exited_pid_preserves_verified_identity() {
        let base = std::env::temp_dir().join(format!("aegis_pkg_verify_cache_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let bin_a = base.join("startplasma-wayland");
        let bin_b = base.join("plasma-fallback-session-restore");
        let bin_tampered = base.join("tampered-helper");
        let bin_other_pkg_1 = base.join("pkg1-bin");
        let bin_other_pkg_2 = base.join("pkg2-bin");
        for p in [&bin_a, &bin_b, &bin_tampered, &bin_other_pkg_1, &bin_other_pkg_2] {
            fs::write(p, b"ELF-stub").unwrap();
        }
        let canon_a = fs::canonicalize(&bin_a).unwrap().to_string_lossy().to_string();
        let canon_b = fs::canonicalize(&bin_b).unwrap().to_string_lossy().to_string();
        let canon_tampered = fs::canonicalize(&bin_tampered).unwrap().to_string_lossy().to_string();
        let canon_p1 = fs::canonicalize(&bin_other_pkg_1).unwrap().to_string_lossy().to_string();
        let canon_p2 = fs::canonicalize(&bin_other_pkg_2).unwrap().to_string_lossy().to_string();

        // 1. Parse `rpm -Vf --nodeps --noscripts` output: ignore modified config (`c`), flag tampered binary (`5`/`S`).
        let rpm_v_out = format!(
            "S.5....T.  c /etc/plasma-workspace.conf\nS.5....T.    {}\n.......T.    {}\n",
            canon_tampered, canon_a
        );
        let parsed_failed = parse_rpm_verify_failed_paths(&rpm_v_out);
        assert!(parsed_failed.contains(&canon_tampered));
        assert!(!parsed_failed.contains("/etc/plasma-workspace.conf"));
        assert!(!parsed_failed.contains(&canon_a));

        // 2. Bounded per-package verify cache: verifying bin_a verifies sibling bin_b in O(1)
        //    with ZERO second `rpm -Vf` call, while tampered sibling still fails verification.
        let mut cache = ExeIdentityCache::with_host_mount_ns(256, Some(100));
        cache.set_max_pkg_verify_entries_for_test(2);
        let mut vf_calls = 0usize;

        let owner_lookup = |p: &str| -> RpmOwnerOutcome {
            if p == canon_a || p == canon_b || p == canon_tampered {
                RpmOwnerOutcome::Owned("plasma-workspace".to_string())
            } else if p == canon_p1 {
                RpmOwnerOutcome::Owned("pkg-one".to_string())
            } else if p == canon_p2 {
                RpmOwnerOutcome::Owned("pkg-two".to_string())
            } else {
                RpmOwnerOutcome::Unowned
            }
        };

        let (id_a, def_a) = cache.resolve_with_pkg_verifier(
            &canon_a,
            Some(100),
            Some(Path::new(&canon_a)),
            owner_lookup,
            |_pkg, _| {
                vf_calls += 1;
                RpmPackageVerifyOutcome::Verified {
                    failed_paths: parsed_failed.clone(),
                }
            },
        );
        assert!(def_a && id_a.host_inode_matches && id_a.rpm_verified);
        assert_eq!(id_a.rpm_package.as_deref(), Some("plasma-workspace"));
        assert_eq!(vf_calls, 1);

        // Sibling binary in SAME package hits per-package cache -> vf_calls stays 1!
        let (id_b, def_b) = cache.resolve_with_pkg_verifier(
            &canon_b,
            Some(100),
            Some(Path::new(&canon_b)),
            owner_lookup,
            |_pkg, _| {
                vf_calls += 1;
                RpmPackageVerifyOutcome::Verified {
                    failed_paths: HashSet::new(),
                }
            },
        );
        assert!(def_b && id_b.host_inode_matches && id_b.rpm_verified);
        assert_eq!(vf_calls, 1, "sibling binary must reuse cached package verification");

        // Tampered sibling in SAME package is flagged unverified via cached failed_paths!
        let (id_t, def_t) = cache.resolve_with_pkg_verifier(
            &canon_tampered,
            Some(100),
            Some(Path::new(&canon_tampered)),
            owner_lookup,
            |_pkg, _| {
                vf_calls += 1;
                RpmPackageVerifyOutcome::Verified {
                    failed_paths: HashSet::new(),
                }
            },
        );
        assert!(def_t && id_t.host_inode_matches && !id_t.rpm_verified);
        assert_eq!(vf_calls, 1);

        // 3. Short-lived exited host-ns PID (missing `/proc/<pid>/exe`) preserves verified cached
        //    identity for a canonical non-temp host binary (`/usr/bin/true`), while `/tmp/*`,
        //    foreign mount-ns (`other_mount_ns = true`), and deleted executables NEVER get host fallback!
        let host_sys_bin = fs::canonicalize("/usr/bin/true")
            .unwrap_or_else(|_| PathBuf::from("/usr/bin/true"))
            .to_string_lossy()
            .to_string();
        let (id_sys, def_sys) = cache.resolve_with_pkg_verifier(
            &host_sys_bin,
            Some(100),
            Some(Path::new(&host_sys_bin)),
            |_| RpmOwnerOutcome::Owned("coreutils".to_string()),
            |_pkg, _| RpmPackageVerifyOutcome::Verified {
                failed_paths: HashSet::new(),
            },
        );
        assert!(def_sys && id_sys.host_inode_matches && id_sys.rpm_verified);

        let missing_proc_exe = base.join("proc_exited_exe");
        let (exited_host, exited_def) = cache.resolve_with_pkg_verifier(
            &host_sys_bin,
            Some(100),
            Some(&missing_proc_exe),
            owner_lookup,
            |_pkg, _| panic!("should reuse verified host cache without spawning rpm"),
        );
        assert!(exited_def && exited_host.host_inode_matches && exited_host.rpm_verified);

        // `/tmp/*` path must NEVER receive host fallback on exit.
        let (exited_tmp, _) = cache.resolve_with_pkg_verifier(
            &canon_a,
            Some(100),
            Some(&missing_proc_exe),
            owner_lookup,
            |_pkg, _| panic!("/tmp path must never receive host fallback"),
        );
        assert!(!exited_tmp.host_inode_matches && !exited_tmp.rpm_verified);

        let (exited_foreign, _) = cache.resolve_with_pkg_verifier(
            &host_sys_bin,
            Some(999), // different mount ns!
            Some(&missing_proc_exe),
            owner_lookup,
            |_pkg, _| panic!("foreign mount-ns must never receive host fallback"),
        );
        assert!(exited_foreign.other_mount_ns);
        assert!(!exited_foreign.host_inode_matches);
        assert!(!exited_foreign.rpm_verified);

        let (deleted_ident, _) = cache.resolve_with_pkg_verifier(
            &format!("{} (deleted)", host_sys_bin),
            Some(100),
            Some(&missing_proc_exe),
            owner_lookup,
            |_pkg, _| panic!("deleted exe must never be verified"),
        );
        assert!(deleted_ident.exe_deleted && !deleted_ident.host_inode_matches && !deleted_ident.rpm_verified);

        // 4. Verify bounded LRU eviction on `pkg_verify_cache` (cap = 2).
        for p in [&canon_p1, &canon_p2] {
            let (id, _) = cache.resolve_with_pkg_verifier(
                p,
                Some(100),
                Some(Path::new(p)),
                owner_lookup,
                |_pkg, _| {
                    vf_calls += 1;
                    RpmPackageVerifyOutcome::Verified {
                        failed_paths: HashSet::new(),
                    }
                },
            );
            assert!(id.rpm_verified);
        }
        assert!(
            cache.pkg_verify_cache_len() <= 2,
            "pkg_verify_cache must stay bounded at cap 2 (got {})",
            cache.pkg_verify_cache_len()
        );

        let _ = fs::remove_dir_all(&base);
    }
}

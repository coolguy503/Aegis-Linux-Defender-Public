//! File-only Quarantine Engine with symlink-free `openat(..., O_NOFOLLOW)` directory traversal,
//! pinned-FD SHA-256 + xattr preservation, atomic `renameat2(RENAME_NOREPLACE)` / cross-fs
//! copy+verify+unlink, and fail-safe RPM / allowlist protection.

use crate::proc_tree::{query_rpm_ownership_and_verify_with_timeout, RpmLookupOutcome};
use crate::state::DaemonState;
use aegis_common::event::{AegisEvent, EventSource, Severity};
use aegis_common::ipc::{FindingEntryDto, QuarantineEntryDto};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

/// System paths that Aegis refuses to quarantine unconditionally (before even invoking `rpm`).
const PROTECTED_QUARANTINE_PREFIXES: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/etc/aegis/",
    "/boot/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/var/lib/aegis/",
];

const PROTECTED_AEGIS_BINARIES: &[&str] = &[
    "/usr/local/sbin/aegisd",
    "/usr/local/sbin/aegis-scand",
    "/usr/local/sbin/aegis-update",
    "/usr/local/bin/aegisctl",
];

/// System/internal paths that Aegis refuses as quarantine restore destinations.
const PROTECTED_RESTORE_PREFIXES: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/etc/",
    "/boot/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/run/",
    "/var/lib/aegis/",
];

/// Outcome of a quarantine attempt.
#[derive(Debug, Clone)]
pub enum QuarantineOutcome {
    Quarantined(QuarantineEntryDto),
    DryRunWouldQuarantine(QuarantineEntryDto),
    ProtectedCreatedFinding(FindingEntryDto),
}

fn is_protected_quarantine_path(path: &str) -> bool {
    PROTECTED_QUARANTINE_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || PROTECTED_AEGIS_BINARIES.contains(&path)
}

fn is_protected_restore_path(path: &str) -> bool {
    PROTECTED_RESTORE_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("fstat failed");
    }
    Ok(st)
}

fn fstatat_nofollow(dir_fd: RawFd, name: &CString) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

fn fchmod_fd(fd: RawFd, mode: u32) -> Result<()> {
    let rc = unsafe { libc::fchmod(fd, mode as libc::mode_t) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fchmod(0o{:04o}) failed", mode));
    }
    Ok(())
}

fn fchown_fd_if_root(fd: RawFd, uid: u32, gid: u32) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let rc = unsafe { libc::fchown(fd, uid as libc::uid_t, gid as libc::gid_t) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fchown({}:{}) failed", uid, gid));
    }
    Ok(())
}

fn fsync_fd(fd: RawFd) {
    unsafe {
        let _ = libc::fsync(fd);
    }
}

fn unlinkat_file(dir_fd: RawFd, name: &CString) -> std::io::Result<()> {
    let rc = unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn renameat2_noreplace(
    old_dir_fd: RawFd,
    old_name: &CString,
    new_dir_fd: RawFd,
    new_name: &CString,
) -> std::io::Result<()> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_dir_fd,
            old_name.as_ptr(),
            new_dir_fd,
            new_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Normalizes an absolute path without following symlinks and rejects any `..` traversal.
fn split_strict_absolute_components(path: &Path) -> Result<(Vec<CString>, PathBuf)> {
    if !path.is_absolute() {
        bail!("path '{}' must be absolute", path.display());
    }
    let mut comps: Vec<CString> = Vec::new();
    let mut normalized = PathBuf::from("/");
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                bail!("path '{}' cannot contain '..' traversal", path.display());
            }
            Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes()).with_context(|| {
                    format!("path component contains interior NUL in {}", path.display())
                })?;
                comps.push(c_seg);
                normalized.push(seg);
            }
            Component::Prefix(_) => {
                bail!("unsupported path prefix in {}", path.display());
            }
        }
    }
    if comps.is_empty() {
        bail!("path '{}' has no filename component", path.display());
    }
    Ok((comps, normalized))
}

/// Walks every directory component from `/` using `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
/// so no ancestor component can be a symlink.
fn open_dir_nofollow(dir_path: &Path) -> Result<(OwnedFd, PathBuf)> {
    let (comps, normalized) = split_strict_absolute_components(dir_path)?;
    let root_c = CString::new("/").expect("valid cstr");
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open '/'");
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for seg in comps {
        let next_raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            let is_symlink = err.raw_os_error() == Some(libc::ELOOP)
                || (err.raw_os_error() == Some(libc::ENOTDIR)
                    && fstatat_nofollow(cur_fd.as_raw_fd(), &seg)
                        .is_ok_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFLNK));
            if is_symlink {
                bail!(
                    "refusing to traverse symlink directory component '{}' in {}",
                    seg.to_string_lossy(),
                    dir_path.display()
                );
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to open directory component '{}' in {}",
                    seg.to_string_lossy(),
                    dir_path.display()
                )
            });
        }
        cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }
    Ok((cur_fd, normalized))
}

/// Opens the parent directory of `target_path` step-by-step from `/` with `O_NOFOLLOW` and
/// returns `(parent_dir_fd, final_basename_cstr, normalized_full_path)`.
fn open_parent_dir_nofollow(target_path: &Path) -> Result<(OwnedFd, CString, PathBuf)> {
    let (mut comps, normalized) = split_strict_absolute_components(target_path)?;
    let basename = comps
        .pop()
        .ok_or_else(|| anyhow::anyhow!("path '{}' has no basename", target_path.display()))?;

    let root_c = CString::new("/").expect("valid cstr");
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open '/'");
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for seg in comps {
        let next_raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            let is_symlink = err.raw_os_error() == Some(libc::ELOOP)
                || (err.raw_os_error() == Some(libc::ENOTDIR)
                    && fstatat_nofollow(cur_fd.as_raw_fd(), &seg)
                        .is_ok_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFLNK));
            if is_symlink {
                bail!(
                    "refusing to traverse symlink directory component '{}' in {}",
                    seg.to_string_lossy(),
                    target_path.display()
                );
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to open parent directory component '{}' in {}",
                    seg.to_string_lossy(),
                    target_path.display()
                )
            });
        }
        cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }
    Ok((cur_fd, basename, normalized))
}

/// Ensures the quarantine directory exists, is not a symlink (at any component), has mode `0700`,
/// and is owned by `root:root` (when running as root). Returns a pinned directory FD.
fn ensure_and_open_quarantine_dir(q_dir: &Path) -> Result<OwnedFd> {
    let _ = split_strict_absolute_components(q_dir)?;
    if !q_dir.exists() {
        fs::create_dir_all(q_dir).with_context(|| {
            format!("failed to create quarantine directory {}", q_dir.display())
        })?;
    }
    let (q_dir_fd, _) = open_dir_nofollow(q_dir)?;
    let st = fstat_fd(q_dir_fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!("quarantine path {} is not a directory", q_dir.display());
    }
    fchown_fd_if_root(q_dir_fd.as_raw_fd(), 0, 0)?;
    fchmod_fd(q_dir_fd.as_raw_fd(), 0o700)?;
    Ok(q_dir_fd)
}

/// RAII guard that reverts a temporarily `0400` quarantined payload back to `0000` via its
/// pinned `O_PATH` `/proc/self/fd/<fd>` reference if restore fails before completion.
struct QuarantineRelockGuard {
    path_fd: OwnedFd,
    armed: bool,
}

impl QuarantineRelockGuard {
    fn new(path_fd: OwnedFd) -> Self {
        Self {
            path_fd,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for QuarantineRelockGuard {
    fn drop(&mut self) {
        if self.armed {
            let proc_fd = format!("/proc/self/fd/{}", self.path_fd.as_raw_fd());
            if let Ok(c_proc) = CString::new(proc_fd) {
                unsafe {
                    let _ = libc::chmod(c_proc.as_ptr(), 0o000);
                }
            }
        }
    }
}

/// Opens a `0000` quarantined payload with zero `0400` window when root (`O_RDONLY | O_NOFOLLOW`).
/// Only falls back to `O_PATH | O_NOFOLLOW` + temporary `0400` + RAII revert to `0000` on `EACCES`.
fn open_quarantined_payload(
    q_dir_fd: RawFd,
    c_q_name: &CString,
) -> Result<(OwnedFd, Option<QuarantineRelockGuard>)> {
    let direct_raw = unsafe {
        libc::openat(
            q_dir_fd,
            c_q_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if direct_raw >= 0 {
        return Ok((unsafe { OwnedFd::from_raw_fd(direct_raw) }, None));
    }

    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ELOOP) {
        bail!(
            "refusing to open symlink quarantined payload '{}'",
            c_q_name.to_string_lossy()
        );
    }
    if err.raw_os_error() != Some(libc::EACCES) {
        return Err(err).with_context(|| {
            format!(
                "failed to open quarantined payload '{}'",
                c_q_name.to_string_lossy()
            )
        });
    }

    // Fallback on EACCES (e.g. non-root tests or dropped CAP_DAC_OVERRIDE):
    // pin inode via O_PATH | O_NOFOLLOW, temporarily chmod 0400 via /proc/self/fd/<fd>
    // with an RAII guard reverting to 0000 on any error, then open O_RDONLY | O_NOFOLLOW.
    let path_raw = unsafe {
        libc::openat(
            q_dir_fd,
            c_q_name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if path_raw < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to pin quarantined payload with O_PATH | O_NOFOLLOW");
    }
    let path_fd = unsafe { OwnedFd::from_raw_fd(path_raw) };
    let path_st = fstat_fd(path_fd.as_raw_fd())?;
    if (path_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!("quarantined payload is not a regular file");
    }

    let proc_fd_path = CString::new(format!("/proc/self/fd/{}", path_fd.as_raw_fd()))
        .expect("valid /proc/self/fd path");
    if unsafe { libc::chmod(proc_fd_path.as_ptr(), 0o400) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to temporarily grant 0400 on quarantined payload");
    }
    let guard = QuarantineRelockGuard::new(path_fd);

    let read_raw = unsafe {
        libc::openat(
            q_dir_fd,
            c_q_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if read_raw < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to open quarantined payload after temporary 0400");
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(read_raw) };
    let read_st = fstat_fd(read_fd.as_raw_fd())?;
    if read_st.st_dev != path_st.st_dev || read_st.st_ino != path_st.st_ino {
        bail!("quarantined payload inode changed during open");
    }
    Ok((read_fd, Some(guard)))
}

/// Quarantines a regular file. Never quarantines RPM-owned, allowlisted, or protected system files
/// (creates a Finding instead; fails safe if RPM ownership lookup times out).
pub fn quarantine_file(
    state: &DaemonState,
    target_path: &Path,
    reason: &str,
    rule_or_alert_id: Option<&str>,
) -> Result<QuarantineOutcome> {
    quarantine_file_with_hooks(
        state,
        target_path,
        reason,
        rule_or_alert_id,
        false,
        query_rpm_ownership_and_verify_with_timeout,
        |_| {},
    )
}

/// Internal quarantine implementation with injectable cross-fs toggle, RPM verifier, and post-copy
/// hook (for deterministic offline unit testing of RPM timeout fail-safe and SHA-256 mismatch).
pub(crate) fn quarantine_file_with_hooks<F, C>(
    state: &DaemonState,
    target_path: &Path,
    reason: &str,
    rule_or_alert_id: Option<&str>,
    force_cross_fs: bool,
    rpm_checker: F,
    mut after_copy_hook: C,
) -> Result<QuarantineOutcome>
where
    F: FnOnce(&str, Duration) -> RpmLookupOutcome,
    C: FnMut(RawFd),
{
    let (parent_fd, c_name, norm_path) = open_parent_dir_nofollow(target_path)?;
    let norm_str = norm_path.to_string_lossy().to_string();

    // Open target file strictly without following symlinks and pin its inode via `file_fd`.
    let file_raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if file_raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            bail!(
                "refusing to quarantine {}: target is a symlink",
                target_path.display()
            );
        }
        return Err(err).with_context(|| format!("failed to open {}", target_path.display()));
    }
    let file_fd = unsafe { OwnedFd::from_raw_fd(file_raw) };
    let st = fstat_fd(file_fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!(
            "refusing to quarantine {}: target must be a regular file (not a directory, symlink, or device)",
            target_path.display()
        );
    }

    let file_dev = st.st_dev;
    let file_ino = st.st_ino;
    let file_mode = st.st_mode & 0o7777;
    let file_uid = st.st_uid;
    let file_gid = st.st_gid;
    let file_nlink = st.st_nlink as u64;

    let sha256 = compute_fd_sha256(file_fd.as_raw_fd())?;
    let xattrs = read_all_xattrs_fd(file_fd.as_raw_fd());

    let (dry_run, q_dir, rpm_timeout_ms) = state
        .config
        .read()
        .map(|c| {
            (
                c.general.is_dry_run(),
                c.general.quarantine_dir.clone(),
                c.ebpf.rpm_lookup_timeout_ms,
            )
        })
        .unwrap_or_else(|_| (true, PathBuf::from("/var/lib/aegis/quarantine"), 500));

    let allowlist = state.allowlist_snapshot();
    let is_protected_path = is_protected_quarantine_path(&norm_str);
    let path_or_hash_allowlisted = allowlist.is_path_or_hash_allowlisted(&norm_str, Some(&sha256));

    // Perform bounded-timeout RPM check OUTSIDE `state.proc_tree.lock()`.
    // Fail-safe: if RPM lookup times out, refuse to quarantine rather than risking a system file.
    let (rpm_pkg, rpm_verified, rpm_timed_out) = if is_protected_path || path_or_hash_allowlisted {
        (None, false, false)
    } else {
        match rpm_checker(&norm_str, Duration::from_millis(rpm_timeout_ms)) {
            RpmLookupOutcome::Resolved {
                rpm_package,
                rpm_verified,
            } => (rpm_package, rpm_verified, false),
            RpmLookupOutcome::TimedOut => (None, false, true),
        }
    };

    let rpm_allowlisted = rpm_pkg
        .as_deref()
        .is_some_and(|pkg| allowlist.is_rpm_allowlisted(pkg));
    let is_allowlisted = path_or_hash_allowlisted || rpm_allowlisted;

    if is_protected_path || rpm_pkg.is_some() || is_allowlisted || rpm_timed_out {
        let cause = if rpm_timed_out {
            "RPM ownership lookup timed out (failing safe)"
        } else if is_protected_path {
            "protected system path"
        } else if rpm_pkg.is_some() {
            "RPM-owned file"
        } else {
            "allowlisted file"
        };
        let finding = FindingEntryDto {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            module: "quarantine_guard".to_string(),
            severity: Severity::High.as_str().to_string(),
            title: format!("Refused to quarantine {} ({})", norm_str, cause),
            description: format!(
                "File {} (sha256={}, rpm={:?}, verified={}, rpm_timed_out={}, allowlisted={}, protected_path={}) triggered quarantine reason '{}', but Aegis never quarantines protected, RPM-owned, allowlisted, or RPM-unverifiable files.",
                norm_str, sha256, rpm_pkg, rpm_verified, rpm_timed_out, is_allowlisted, is_protected_path, reason
            ),
            remediation: "Inspect package integrity with `rpm -Vf` or review allowlist entries.".to_string(),
        };
        if let Ok(db) = state.db.lock() {
            let _ = db.upsert_finding(&finding);
        }
        state.publish_event(AegisEvent::new(
            EventSource::Quarantine,
            Severity::Medium,
            None,
            None,
            finding.title.clone(),
            serde_json::to_value(&finding).unwrap_or(serde_json::Value::Null),
        ));
        return Ok(QuarantineOutcome::ProtectedCreatedFinding(finding));
    }

    if file_nlink > 1 {
        warn!(
            path = %norm_str,
            st_nlink = file_nlink,
            "quarantined file has multiple hardlinks; other directory entries to this inode remain"
        );
    }

    let xattrs_json = serde_json::to_string(&xattrs).unwrap_or_else(|_| "{}".to_string());
    let id = Uuid::new_v4().to_string();
    let dest_filename = format!("{}.quar", id);
    let c_dest_name = CString::new(dest_filename.as_bytes()).expect("valid uuid filename");
    let dest_path = q_dir.join(&dest_filename);

    let entry = QuarantineEntryDto {
        id: id.clone(),
        original_path: norm_str.clone(),
        quarantine_path: dest_path.to_string_lossy().to_string(),
        sha256: sha256.clone(),
        file_mode,
        file_uid,
        file_gid,
        xattrs_json,
        rule_or_alert_id: rule_or_alert_id.unwrap_or("").to_string(),
        reason: reason.to_string(),
        quarantined_at: Utc::now(),
        restored: false,
    };

    let mut event_details = serde_json::to_value(&entry).unwrap_or_else(|_| serde_json::json!({}));
    if file_nlink > 1 {
        if let Some(obj) = event_details.as_object_mut() {
            obj.insert("st_nlink".to_string(), serde_json::json!(file_nlink));
            obj.insert(
                "hardlink_warning".to_string(),
                serde_json::json!(format!(
                    "target had {} hardlinks; additional links to this inode may still exist",
                    file_nlink
                )),
            );
        }
    }

    if dry_run {
        state.publish_event(AegisEvent::new(
            EventSource::Quarantine,
            Severity::High,
            None,
            None,
            format!(
                "[dry-run] would_quarantine {} (sha256={}) -> {}",
                norm_str,
                sha256,
                dest_path.display()
            ),
            event_details,
        ));
        return Ok(QuarantineOutcome::DryRunWouldQuarantine(entry));
    }

    // Ensure quarantine directory exists with 0700 (and root:root when euid 0), symlink-free.
    let q_dir_fd = ensure_and_open_quarantine_dir(&q_dir)?;
    let q_dir_st = fstat_fd(q_dir_fd.as_raw_fd())?;

    let mut did_same_fs_rename = false;
    if !force_cross_fs && q_dir_st.st_dev == file_dev {
        // Re-verify directory entry still points to our pinned inode before atomic rename.
        let cur_st = fstatat_nofollow(parent_fd.as_raw_fd(), &c_name)
            .with_context(|| format!("source disappeared before rename: {}", norm_str))?;
        if cur_st.st_dev != file_dev || cur_st.st_ino != file_ino {
            bail!(
                "refusing to quarantine {}: directory entry changed (TOCTOU detected)",
                norm_str
            );
        }

        match renameat2_noreplace(
            parent_fd.as_raw_fd(),
            &c_name,
            q_dir_fd.as_raw_fd(),
            &c_dest_name,
        ) {
            Ok(()) => {
                // Lock down quarantined payload immediately via pinned `file_fd`.
                fchown_fd_if_root(file_fd.as_raw_fd(), 0, 0)?;
                fchmod_fd(file_fd.as_raw_fd(), 0o000)?;
                fsync_fd(q_dir_fd.as_raw_fd());
                did_same_fs_rename = true;
            }
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                // Bind mount or btrfs subvolume boundary: fall through to cross-fs copy+verify.
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "same-fs renameat2(RENAME_NOREPLACE) failed from {} to {}",
                        norm_str,
                        dest_path.display()
                    )
                });
            }
        }
    }

    if !did_same_fs_rename {
        let dest_raw = unsafe {
            libc::openat(
                q_dir_fd.as_raw_fd(),
                c_dest_name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if dest_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to create quarantine destination {}",
                    dest_path.display()
                )
            });
        }
        let dest_fd = unsafe { OwnedFd::from_raw_fd(dest_raw) };

        if let Err(err) = copy_fd_contents(file_fd.as_raw_fd(), dest_fd.as_raw_fd()) {
            let _ = unlinkat_file(q_dir_fd.as_raw_fd(), &c_dest_name);
            return Err(err).context("cross-fs quarantine copy failed");
        }
        fsync_fd(dest_fd.as_raw_fd());
        after_copy_hook(dest_fd.as_raw_fd());

        let copied_sha256 = compute_fd_sha256(dest_fd.as_raw_fd())?;
        if copied_sha256 != sha256 {
            let _ = unlinkat_file(q_dir_fd.as_raw_fd(), &c_dest_name);
            bail!(
                "quarantine copy SHA256 mismatch (expected {}, got {})",
                sha256,
                copied_sha256
            );
        }

        // Lock down copied payload via pinned `dest_fd` before unlinking source.
        fchown_fd_if_root(dest_fd.as_raw_fd(), 0, 0)?;
        fchmod_fd(dest_fd.as_raw_fd(), 0o000)?;
        fsync_fd(dest_fd.as_raw_fd());
        fsync_fd(q_dir_fd.as_raw_fd());

        // Re-verify `(parent_fd, c_name)` still matches our pinned inode before unlinking!
        let cur_st = fstatat_nofollow(parent_fd.as_raw_fd(), &c_name)
            .with_context(|| format!("source disappeared before unlink: {}", norm_str))?;
        if cur_st.st_dev != file_dev || cur_st.st_ino != file_ino {
            let _ = unlinkat_file(q_dir_fd.as_raw_fd(), &c_dest_name);
            bail!(
                "refusing to unlink {}: source inode changed during copy (TOCTOU detected)",
                norm_str
            );
        }

        unlinkat_file(parent_fd.as_raw_fd(), &c_name).with_context(|| {
            format!(
                "failed to unlink original file {} after verified cross-fs copy",
                norm_str
            )
        })?;
        fsync_fd(parent_fd.as_raw_fd());
    }

    {
        let db = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned while recording quarantine"))?;
        db.insert_quarantine(&entry)?;
    }

    state.publish_event(AegisEvent::new(
        EventSource::Quarantine,
        Severity::High,
        None,
        None,
        format!("Quarantined file {} (sha256={}) [id={}]", norm_str, sha256, id),
        event_details,
    ));

    Ok(QuarantineOutcome::Quarantined(entry))
}

/// Restores a quarantined file after re-verifying destination path safety (symlink-free walk,
/// no protected system/aegis dirs, no world-writable non-sticky dirs, no overwrite) and SHA-256.
pub fn restore_quarantined_file(state: &DaemonState, id: &str) -> Result<QuarantineEntryDto> {
    restore_quarantined_file_with_options(state, id, false)
}

pub(crate) fn restore_quarantined_file_with_options(
    state: &DaemonState,
    id: &str,
    force_cross_fs: bool,
) -> Result<QuarantineEntryDto> {
    let entry = {
        let db = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        db.get_quarantine(id)?
            .ok_or_else(|| anyhow::anyhow!("quarantine entry '{}' not found", id))?
    };

    if entry.restored {
        bail!("quarantine entry '{}' has already been restored", id);
    }

    let orig_path = Path::new(&entry.original_path);
    validate_restore_destination_path_syntax(orig_path)?;

    let (parent_fd, c_orig_name, _) = open_parent_dir_nofollow(orig_path)?;
    let parent_st = fstat_fd(parent_fd.as_raw_fd())?;
    if (parent_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!("restore parent directory is not a directory");
    }
    // Reject world-writable directories without sticky bit (e.g. 0777 attacker-controlled dirs).
    if (parent_st.st_mode & 0o002) != 0 && (parent_st.st_mode & 0o1000) == 0 {
        bail!(
            "refusing to restore into world-writable non-sticky directory for {}",
            orig_path.display()
        );
    }

    // Refuse overwriting an existing file or symlink at the destination.
    match fstatat_nofollow(parent_fd.as_raw_fd(), &c_orig_name) {
        Ok(existing_st) => {
            if (existing_st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                bail!(
                    "refusing to restore over existing symlink at {}",
                    orig_path.display()
                );
            }
            bail!(
                "refusing to overwrite existing file at {}",
                orig_path.display()
            );
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!("failed to inspect restore destination {}", orig_path.display())
            });
        }
    }

    let q_dir = state
        .config
        .read()
        .map(|c| c.general.quarantine_dir.clone())
        .unwrap_or_else(|_| PathBuf::from("/var/lib/aegis/quarantine"));
    let expected_filename = format!("{}.quar", entry.id);
    let expected_q_path = q_dir.join(&expected_filename);
    if Path::new(&entry.quarantine_path) != expected_q_path {
        bail!(
            "quarantine entry '{}' path '{}' does not match expected '{}'",
            entry.id,
            entry.quarantine_path,
            expected_q_path.display()
        );
    }

    let (q_dir_fd, _) = open_dir_nofollow(&q_dir)?;
    let c_q_name = CString::new(expected_filename.as_bytes()).expect("valid uuid filename");

    // Open quarantined payload directly with O_RDONLY | O_NOFOLLOW (zero 0400 window as root);
    // only fall back to O_PATH + temp 0400 + RAII relock guard on EACCES.
    let (q_fd, mut relock_guard) = open_quarantined_payload(q_dir_fd.as_raw_fd(), &c_q_name)?;
    let q_st = fstat_fd(q_fd.as_raw_fd())?;
    if (q_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!("quarantined payload '{}' is not a regular file", entry.id);
    }

    let current_sha = compute_fd_sha256(q_fd.as_raw_fd())?;
    if current_sha != entry.sha256 {
        bail!(
            "quarantined payload SHA256 mismatch (expected {}, got {})",
            entry.sha256,
            current_sha
        );
    }

    let saved_xattrs: BTreeMap<String, String> =
        serde_json::from_str(&entry.xattrs_json).unwrap_or_default();

    let mut did_same_fs_restore = false;
    if !force_cross_fs && q_st.st_dev == parent_st.st_dev {
        // Apply ownership, mode, and xattrs on pinned `q_fd` while STILL isolated inside 0700 q_dir,
        // then place atomically with RENAME_NOREPLACE so there is zero post-placement race window.
        fchown_fd_if_root(q_fd.as_raw_fd(), entry.file_uid, entry.file_gid)?;
        fchmod_fd(q_fd.as_raw_fd(), entry.file_mode & 0o7777)?;
        restore_all_xattrs_fd(q_fd.as_raw_fd(), &saved_xattrs);

        match renameat2_noreplace(
            q_dir_fd.as_raw_fd(),
            &c_q_name,
            parent_fd.as_raw_fd(),
            &c_orig_name,
        ) {
            Ok(()) => {
                if let Some(ref mut g) = relock_guard {
                    g.disarm();
                }
                fsync_fd(parent_fd.as_raw_fd());
                fsync_fd(q_dir_fd.as_raw_fd());
                did_same_fs_restore = true;
            }
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                // Revert quarantine metadata before falling through to cross-fs copy.
                let _ = fchown_fd_if_root(q_fd.as_raw_fd(), 0, 0);
                let _ = fchmod_fd(q_fd.as_raw_fd(), 0o000);
            }
            Err(e) => {
                let _ = fchown_fd_if_root(q_fd.as_raw_fd(), 0, 0);
                let _ = fchmod_fd(q_fd.as_raw_fd(), 0o000);
                return Err(e).with_context(|| {
                    format!(
                        "atomic same-fs restore failed to {}",
                        orig_path.display()
                    )
                });
            }
        }
    }

    if !did_same_fs_restore {
        // Create destination strictly with O_CREAT | O_EXCL | O_NOFOLLOW at mode 0000.
        let dest_raw = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_orig_name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o000,
            )
        };
        if dest_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to exclusively create restore destination {}",
                    orig_path.display()
                )
            });
        }
        let dest_fd = unsafe { OwnedFd::from_raw_fd(dest_raw) };

        if let Err(err) = copy_fd_contents(q_fd.as_raw_fd(), dest_fd.as_raw_fd()) {
            let _ = unlinkat_file(parent_fd.as_raw_fd(), &c_orig_name);
            return Err(err).context("cross-fs restore copy failed");
        }
        fsync_fd(dest_fd.as_raw_fd());

        let restored_sha = compute_fd_sha256(dest_fd.as_raw_fd())?;
        if restored_sha != entry.sha256 {
            let _ = unlinkat_file(parent_fd.as_raw_fd(), &c_orig_name);
            bail!("restored file SHA256 verification failed");
        }

        // Apply ownership, mode, and xattrs strictly via pinned `dest_fd`.
        fchown_fd_if_root(dest_fd.as_raw_fd(), entry.file_uid, entry.file_gid)?;
        fchmod_fd(dest_fd.as_raw_fd(), entry.file_mode & 0o7777)?;
        restore_all_xattrs_fd(dest_fd.as_raw_fd(), &saved_xattrs);
        fsync_fd(dest_fd.as_raw_fd());

        if let Some(ref mut g) = relock_guard {
            g.disarm();
        }
        unlinkat_file(q_dir_fd.as_raw_fd(), &c_q_name)
            .context("failed to remove quarantined payload after cross-fs restore")?;
        fsync_fd(parent_fd.as_raw_fd());
        fsync_fd(q_dir_fd.as_raw_fd());
    }

    {
        let db = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned while marking restore"))?;
        db.mark_quarantine_restored(id)?;
    }

    let mut updated = entry;
    updated.restored = true;

    state.publish_event(AegisEvent::new(
        EventSource::Quarantine,
        Severity::Info,
        None,
        None,
        format!(
            "Restored quarantined file {} -> {}",
            id, updated.original_path
        ),
        serde_json::to_value(&updated).unwrap_or(serde_json::Value::Null),
    ));

    Ok(updated)
}

fn validate_restore_destination_path_syntax(dest: &Path) -> Result<()> {
    let (_, normalized) = split_strict_absolute_components(dest)?;
    let norm_str = normalized.to_string_lossy();
    if is_protected_restore_path(&norm_str) {
        bail!(
            "refusing to restore into protected system or aegis directory: {}",
            norm_str
        );
    }
    Ok(())
}

fn compute_fd_sha256(fd: RawFd) -> Result<String> {
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("dup fd for sha256 failed");
    }
    let mut file = unsafe { File::from_raw_fd(dup_fd) };
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(hex::encode(hasher.finalize()))
}

fn copy_fd_contents(src_fd: RawFd, dst_fd: RawFd) -> Result<()> {
    let src_dup = unsafe { libc::fcntl(src_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if src_dup < 0 {
        return Err(std::io::Error::last_os_error()).context("dup src fd for copy failed");
    }
    let dst_dup = unsafe { libc::fcntl(dst_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dst_dup < 0 {
        unsafe {
            libc::close(src_dup);
        }
        return Err(std::io::Error::last_os_error()).context("dup dst fd for copy failed");
    }
    let mut src = unsafe { File::from_raw_fd(src_dup) };
    let mut dst = unsafe { File::from_raw_fd(dst_dup) };
    src.seek(SeekFrom::Start(0))?;
    dst.seek(SeekFrom::Start(0))?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
    }
    dst.flush()?;
    Ok(())
}

fn read_all_xattrs_fd(fd: RawFd) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let list_len = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0) };
    if !(1..=65536).contains(&list_len) {
        return map;
    }
    let mut name_buf = vec![0u8; list_len as usize];
    let read_len = unsafe {
        libc::flistxattr(
            fd,
            name_buf.as_mut_ptr() as *mut libc::c_char,
            name_buf.len(),
        )
    };
    if read_len <= 0 {
        return map;
    }
    name_buf.truncate(read_len as usize);

    for name_bytes in name_buf.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Ok(c_name) = CString::new(name_bytes) else {
            continue;
        };
        let val_len = unsafe { libc::fgetxattr(fd, c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if !(0..=65536).contains(&val_len) {
            continue;
        }
        let mut val_buf = vec![0u8; val_len as usize];
        let got = unsafe {
            libc::fgetxattr(
                fd,
                c_name.as_ptr(),
                val_buf.as_mut_ptr() as *mut libc::c_void,
                val_buf.len(),
            )
        };
        if got >= 0 {
            val_buf.truncate(got as usize);
            map.insert(
                String::from_utf8_lossy(name_bytes).to_string(),
                hex::encode(val_buf),
            );
        }
    }
    map
}

fn restore_all_xattrs_fd(fd: RawFd, xattrs: &BTreeMap<String, String>) {
    for (name, hex_val) in xattrs {
        // Never restore file capabilities onto an untrusted/quarantined file automatically.
        if name == "security.capability" {
            warn!(
                xattr = %name,
                "stripping security.capability xattr during quarantine restore"
            );
            continue;
        }
        let Ok(c_name) = CString::new(name.as_bytes()) else {
            continue;
        };
        let Ok(val_bytes) = hex::decode(hex_val) else {
            continue;
        };
        let rc = unsafe {
            libc::fsetxattr(
                fd,
                c_name.as_ptr(),
                val_bytes.as_ptr() as *const libc::c_void,
                val_bytes.len(),
                0,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if name == "security.selinux" {
                warn!(
                    xattr = %name,
                    error = %err,
                    "failed to restore security.selinux xattr; run restorecon on restored file if needed"
                );
            } else {
                warn!(xattr = %name, error = %err, "failed to restore xattr on restored file");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use aegis_common::config::{AegisConfig, RunMode};
    use aegis_common::ipc::AllowKind;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::Arc;

    fn make_quarantine_test_state(mode: RunMode) -> (Arc<DaemonState>, PathBuf) {
        let tmp_dir =
            std::env::temp_dir().join(format!("aegis-quar-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp test dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let q_dir = tmp_dir.join("quarantine");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open test db");

        let mut cfg = AegisConfig::default();
        cfg.general.mode = mode;
        cfg.general.quarantine_dir = q_dir;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.behavior.rules_dir = tmp_dir.join("rules.d");

        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));
        (state, tmp_dir)
    }

    fn unowned_rpm(_path: &str, _timeout: Duration) -> RpmLookupOutcome {
        RpmLookupOutcome::Resolved {
            rpm_package: None,
            rpm_verified: false,
        }
    }

    #[test]
    fn test_quarantine_refuses_symlinks_intermediate_symlinks_and_dirs() {
        let (state, tmp_dir) = make_quarantine_test_state(RunMode::Enforce);

        let real_dir = tmp_dir.join("real_dir");
        fs::create_dir_all(&real_dir).expect("create real_dir");
        let real_file = real_dir.join("payload.bin");
        fs::write(&real_file, b"malicious-bytes").expect("write real_file");

        // 1. Direct symlink to file -> refused.
        let direct_sym = tmp_dir.join("link.bin");
        symlink(&real_file, &direct_sym).expect("create direct symlink");
        let err = quarantine_file_with_hooks(
            &state,
            &direct_sym,
            "test",
            None,
            false,
            unowned_rpm,
            |_| {},
        )
        .expect_err("direct symlink must be refused");
        assert!(err.to_string().contains("symlink"));

        // 2. Intermediate directory symlink -> refused.
        let sym_dir = tmp_dir.join("sym_dir");
        symlink(&real_dir, &sym_dir).expect("create symlink dir");
        let via_sym_dir = sym_dir.join("payload.bin");
        let err2 = quarantine_file_with_hooks(
            &state,
            &via_sym_dir,
            "test",
            None,
            false,
            unowned_rpm,
            |_| {},
        )
        .expect_err("intermediate directory symlink must be refused");
        assert!(err2.to_string().contains("symlink"));

        // 3. Directory target -> refused.
        assert!(quarantine_file_with_hooks(
            &state,
            &real_dir,
            "test",
            None,
            false,
            unowned_rpm,
            |_| {},
        )
        .is_err());

        // Original file remains untouched.
        assert!(real_file.exists());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_quarantine_refuses_rpm_owned_rpm_timeout_and_allowlisted_creating_finding() {
        let (state, tmp_dir) = make_quarantine_test_state(RunMode::Enforce);
        let target = tmp_dir.join("candidate.bin");
        fs::write(&target, b"hello-binary").expect("write candidate");

        // 1. RPM-owned file -> refused with Finding, file untouched.
        let res1 = quarantine_file_with_hooks(
            &state,
            &target,
            "suspicious",
            None,
            false,
            |_, _| RpmLookupOutcome::Resolved {
                rpm_package: Some("coreutils".to_string()),
                rpm_verified: true,
            },
            |_| {},
        )
        .expect("rpm refusal returns ProtectedCreatedFinding");
        assert!(matches!(res1, QuarantineOutcome::ProtectedCreatedFinding(_)));
        assert!(target.exists());

        // 2. RPM timeout -> FAILS SAFE (refuses to quarantine, records Finding, file untouched).
        let res2 = quarantine_file_with_hooks(
            &state,
            &target,
            "suspicious",
            None,
            false,
            |_, _| RpmLookupOutcome::TimedOut,
            |_| {},
        )
        .expect("rpm timeout fails safe with ProtectedCreatedFinding");
        match res2 {
            QuarantineOutcome::ProtectedCreatedFinding(f) => {
                assert!(f.title.contains("timed out") || f.description.contains("rpm_timed_out=true"));
            }
            _ => panic!("expected ProtectedCreatedFinding on RPM timeout"),
        }
        assert!(target.exists());

        // 3. Allowlisted path -> refused with Finding via AllowlistSnapshot.
        {
            let db = state.db.lock().expect("lock db");
            db.add_allowlist(AllowKind::Path, &target.to_string_lossy(), "trusted")
                .expect("add path allowlist");
        }
        state.refresh_allowlist_snapshot();
        let res3 = quarantine_file_with_hooks(
            &state,
            &target,
            "suspicious",
            None,
            false,
            unowned_rpm,
            |_| {},
        )
        .expect("allowlisted path returns ProtectedCreatedFinding");
        assert!(matches!(res3, QuarantineOutcome::ProtectedCreatedFinding(_)));
        assert!(target.exists());

        // Verify Findings and EventSource::Quarantine events persisted to SQLite.
        let db = state.db.lock().expect("lock db");
        assert_eq!(db.list_findings().expect("list findings").len(), 3);
        let quar_events: Vec<_> = db
            .list_events(50)
            .expect("list events")
            .into_iter()
            .filter(|e| e.source == EventSource::Quarantine)
            .collect();
        assert_eq!(quar_events.len(), 3);

        drop(db);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_quarantine_dry_run_vs_enforce_hardlink_warning_and_no_dedup() {
        // 1. Dry-run leaves file untouched, inserts no quarantine row, persists Quarantine event.
        let (dry_state, dry_tmp) = make_quarantine_test_state(RunMode::DryRun);
        let dry_target = dry_tmp.join("dry.bin");
        fs::write(&dry_target, b"dry-run-payload").expect("write dry.bin");
        let dry_res = quarantine_file_with_hooks(
            &dry_state,
            &dry_target,
            "yara_test",
            Some("alert-1"),
            false,
            unowned_rpm,
            |_| {},
        )
        .expect("dry-run quarantine");
        assert!(matches!(dry_res, QuarantineOutcome::DryRunWouldQuarantine(_)));
        assert!(dry_target.exists(), "dry-run must not move original file");
        {
            let db = dry_state.db.lock().expect("lock db");
            assert!(db.list_quarantine().expect("list quarantine").is_empty());
            assert_eq!(db.list_events(10).expect("list events").len(), 1);
        }
        let _ = fs::remove_dir_all(&dry_tmp);

        // 2. Enforce mode: creates 0700 quarantine dir, chmod 0000 payload, records st_nlink warning,
        //    and persists every Quarantine event without deduplication.
        let (state, tmp_dir) = make_quarantine_test_state(RunMode::Enforce);
        let target1 = tmp_dir.join("evil1.bin");
        let hardlink = tmp_dir.join("evil1_hardlink.bin");
        fs::write(&target1, b"evil-payload-1").expect("write evil1");
        fs::set_permissions(&target1, fs::Permissions::from_mode(0o751)).expect("chmod 751");
        fs::hard_link(&target1, &hardlink).expect("create hardlink");

        let entry1 = match quarantine_file_with_hooks(
            &state,
            &target1,
            "yara_test",
            Some("alert-2"),
            false,
            unowned_rpm,
            |_| {},
        )
        .expect("enforce quarantine 1")
        {
            QuarantineOutcome::Quarantined(e) => e,
            _ => panic!("expected Quarantined outcome"),
        };

        assert!(!target1.exists(), "original path must be moved into quarantine");
        let q_dir = tmp_dir.join("quarantine");
        assert_eq!(
            fs::metadata(&q_dir).expect("stat q_dir").permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&entry1.quarantine_path)
                .expect("stat quar file")
                .permissions()
                .mode()
                & 0o777,
            0o000
        );

        // Second quarantine with same reason verifies zero deduplication.
        let target2 = tmp_dir.join("evil2.bin");
        fs::write(&target2, b"evil-payload-2").expect("write evil2");
        assert!(matches!(
            quarantine_file_with_hooks(
                &state,
                &target2,
                "yara_test",
                Some("alert-2"),
                false,
                unowned_rpm,
                |_| {},
            )
            .expect("enforce quarantine 2"),
            QuarantineOutcome::Quarantined(_)
        ));

        {
            let db = state.db.lock().expect("lock db");
            let events = db.list_events(20).expect("list events");
            assert_eq!(events.len(), 2, "quarantine events must never be deduplicated");
            let first = &events[0];
            assert_eq!(first.source, EventSource::Quarantine);
            assert_eq!(first.details.get("st_nlink").and_then(|v| v.as_u64()), Some(2));
            assert!(first.details.get("hardlink_warning").is_some());
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_quarantine_forced_cross_fs_copy_verify_and_sha256_mismatch_aborts() {
        let (state, tmp_dir) = make_quarantine_test_state(RunMode::Enforce);

        // 1. Corrupt copy -> SHA256 mismatch aborts and preserves original file intact.
        let bad_target = tmp_dir.join("corrupt_test.bin");
        fs::write(&bad_target, b"original-good-bytes").expect("write target");
        let err = quarantine_file_with_hooks(
            &state,
            &bad_target,
            "cross_fs_corrupt",
            None,
            true,
            unowned_rpm,
            |dest_fd| {
                // Flip a byte in the copied destination FD before SHA-256 verification.
                let dup_fd = unsafe { libc::fcntl(dest_fd, libc::F_DUPFD_CLOEXEC, 0) };
                let mut f = unsafe { File::from_raw_fd(dup_fd) };
                let _ = f.seek(SeekFrom::Start(0));
                let _ = f.write_all(b"X");
            },
        )
        .expect_err("corrupted cross-fs copy must fail SHA256 verification");
        assert!(err.to_string().contains("SHA256 mismatch"));
        assert!(
            bad_target.exists(),
            "original file must be preserved when cross-fs SHA256 verification fails"
        );
        let q_dir = tmp_dir.join("quarantine");
        assert_eq!(
            fs::read_dir(&q_dir).expect("read q_dir").count(),
            0,
            "corrupted .quar file must be cleaned up"
        );

        // 2. Clean forced cross-fs copy -> verifies SHA256, chmod 0000, unlinks original.
        let good_target = tmp_dir.join("cross_fs_ok.bin");
        fs::write(&good_target, b"cross-fs-verified-bytes").expect("write target");
        let entry = match quarantine_file_with_hooks(
            &state,
            &good_target,
            "cross_fs_ok",
            None,
            true,
            unowned_rpm,
            |_| {},
        )
        .expect("clean forced cross-fs quarantine must succeed")
        {
            QuarantineOutcome::Quarantined(e) => e,
            _ => panic!("expected Quarantined"),
        };
        assert!(!good_target.exists());
        assert_eq!(
            fs::metadata(&entry.quarantine_path)
                .expect("stat .quar")
                .permissions()
                .mode()
                & 0o777,
            0o000
        );

        // Restore via forced cross-fs path as well!
        let restored = restore_quarantined_file_with_options(&state, &entry.id, true)
            .expect("forced cross-fs restore must succeed");
        assert!(restored.restored);
        assert_eq!(
            fs::read(&good_target).expect("read restored"),
            b"cross-fs-verified-bytes"
        );
        assert!(!Path::new(&entry.quarantine_path).exists());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_restore_safety_refusals_tampered_relock_and_capability_strip() {
        let (state, tmp_dir) = make_quarantine_test_state(RunMode::Enforce);

        // 1. Protected destination checks include /var/lib/aegis/, /etc/, /usr/, and '..'.
        for bad_dest in [
            "/var/lib/aegis/aegis.db",
            "/etc/shadow",
            "/usr/bin/sudo",
            "/tmp/../etc/passwd",
            "relative/path",
        ] {
            assert!(
                validate_restore_destination_path_syntax(Path::new(bad_dest)).is_err(),
                "restore path '{}' must be refused",
                bad_dest
            );
        }

        // Quarantine a real file in a safe directory (0o700).
        let safe_dir = tmp_dir.join("user_home");
        fs::create_dir_all(&safe_dir).expect("create safe_dir");
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let orig = safe_dir.join("script.sh");
        fs::write(&orig, b"#!/bin/sh\necho hi\n").expect("write script");
        fs::set_permissions(&orig, fs::Permissions::from_mode(0o740)).expect("chmod 740");

        let entry = match quarantine_file_with_hooks(
            &state,
            &orig,
            "test_restore",
            None,
            false,
            unowned_rpm,
            |_| {},
        )
        .expect("quarantine script")
        {
            QuarantineOutcome::Quarantined(e) => e,
            _ => panic!("expected Quarantined"),
        };

        // Inject a synthetic `security.capability` xattr into the DB row to verify stripping.
        {
            let db = state.db.lock().expect("lock db");
            let mut xattrs: BTreeMap<String, String> =
                serde_json::from_str(&entry.xattrs_json).unwrap_or_default();
            xattrs.insert("security.capability".to_string(), "01000002".to_string());
            let updated_json = serde_json::to_string(&xattrs).unwrap();
            db.conn_execute_for_test(
                "UPDATE quarantine SET xattrs_json = ?1 WHERE id = ?2",
                &[&updated_json, &entry.id],
            );
        }

        // 2. Refuse restoring over existing file (no overwrite).
        fs::write(&orig, b"pre-existing").expect("create decoy file");
        let err_exist = restore_quarantined_file(&state, &entry.id)
            .expect_err("must refuse overwriting existing file");
        assert!(err_exist.to_string().contains("overwrite"));
        fs::remove_file(&orig).expect("remove decoy");

        // 3. Refuse restoring over existing symlink.
        let decoy_target = tmp_dir.join("decoy_target");
        fs::write(&decoy_target, b"decoy").expect("write decoy target");
        symlink(&decoy_target, &orig).expect("create dest symlink");
        let err_sym = restore_quarantined_file(&state, &entry.id)
            .expect_err("must refuse restoring over symlink");
        assert!(err_sym.to_string().contains("symlink"));
        fs::remove_file(&orig).expect("remove dest symlink");

        // 4. Refuse restoring into world-writable non-sticky directory (0o777).
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o777)).expect("chmod 777");
        let err_ww = restore_quarantined_file(&state, &entry.id)
            .expect_err("must refuse world-writable non-sticky parent dir");
        assert!(err_ww.to_string().contains("world-writable"));
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).expect("restore 700");

        // 5. Tampered payload SHA-256 -> fails AND re-locks payload back to 0o000!
        let q_path = Path::new(&entry.quarantine_path);
        fs::set_permissions(q_path, fs::Permissions::from_mode(0o600)).expect("chmod 600 to tamper");
        fs::write(q_path, b"TAMPERED-BYTES").expect("tamper payload");
        fs::set_permissions(q_path, fs::Permissions::from_mode(0o000)).expect("relock 000");

        let err_sha = restore_quarantined_file(&state, &entry.id)
            .expect_err("tampered payload must fail SHA256 check");
        assert!(err_sha.to_string().contains("SHA256 mismatch"));
        assert_eq!(
            fs::metadata(q_path).expect("stat q_path").permissions().mode() & 0o777,
            0o000,
            "failed restore on tampered payload must leave payload locked at 0o000"
        );

        // Restore valid bytes on .quar, then perform legitimate restore.
        fs::set_permissions(q_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        fs::write(q_path, b"#!/bin/sh\necho hi\n").expect("restore original payload");
        fs::set_permissions(q_path, fs::Permissions::from_mode(0o000)).expect("relock 000");

        let restored = restore_quarantined_file(&state, &entry.id).expect("valid restore succeeds");
        assert!(restored.restored);
        assert_eq!(fs::read(&orig).expect("read restored"), b"#!/bin/sh\necho hi\n");
        assert_eq!(
            fs::metadata(&orig).expect("stat restored").permissions().mode() & 0o777,
            0o740
        );
        // Verify security.capability was NOT set on the restored file.
        let restored_f = File::open(&orig).expect("open restored");
        let restored_xattrs = read_all_xattrs_fd(restored_f.as_raw_fd());
        assert!(!restored_xattrs.contains_key("security.capability"));

        // Second restore attempt must be rejected as already restored.
        assert!(restore_quarantined_file(&state, &entry.id).is_err());

        // Restore event persisted to SQLite as EventSource::Quarantine (Severity::Info).
        let db = state.db.lock().expect("lock db");
        let restore_events: Vec<_> = db
            .list_events(20)
            .expect("list events")
            .into_iter()
            .filter(|e| e.source == EventSource::Quarantine && e.severity == Severity::Info)
            .collect();
        assert_eq!(restore_events.len(), 1);

        drop(db);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

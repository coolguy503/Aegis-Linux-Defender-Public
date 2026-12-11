//! Stage 8 Read-Only Audit Pipeline & Host Security Hygiene Evaluator:
//! - Strictly read-only fixed-argv wrappers for `aide`, `lynis`, `rkhunter`, and `chkrootkit`
//! - Process-group isolation (`process_group(0)`) with `-pid` `SIGKILL` + reap on timeout
//! - Sanitized deterministic environment (`env_clear()`, `PATH`, `LC_ALL=C`, `LANG=C`, `TERM=dumb`)
//! - Bounded stdout+stderr capture, false-positive filtering, graceful missing-binary skip
//! - RAII single-flight concurrency guard preventing overlapping runs
//! - Six fast, zero-network, read-only security hygiene checks (zero NIST-discouraged password nags)

use aegis_common::config::AuditConfig;
use aegis_common::ipc::{AuditHygieneDto, AuditRunDto, AuditToolTarget, HygieneCheckDto};
use chrono::{DateTime, Utc};
use std::cmp::Ordering;
#[cfg(test)]
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

/// Concrete external audit tool supported by the Stage 8 read-only audit pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AuditTool {
    Aide,
    Lynis,
    Rkhunter,
    Chkrootkit,
}

impl AuditTool {
    pub const ALL: [AuditTool; 4] = [
        AuditTool::Aide,
        AuditTool::Lynis,
        AuditTool::Rkhunter,
        AuditTool::Chkrootkit,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aide => "aide",
            Self::Lynis => "lynis",
            Self::Rkhunter => "rkhunter",
            Self::Chkrootkit => "chkrootkit",
        }
    }

    pub fn finding_module(&self) -> &'static str {
        match self {
            Self::Aide => "audit:aide",
            Self::Lynis => "audit:lynis",
            Self::Rkhunter => "audit:rkhunter",
            Self::Chkrootkit => "audit:chkrootkit",
        }
    }

    pub fn from_target(target: AuditToolTarget) -> Vec<Self> {
        match target {
            AuditToolTarget::Aide => vec![Self::Aide],
            AuditToolTarget::Lynis => vec![Self::Lynis],
            AuditToolTarget::Rkhunter => vec![Self::Rkhunter],
            AuditToolTarget::Chkrootkit => vec![Self::Chkrootkit],
            AuditToolTarget::All => Self::ALL.to_vec(),
        }
    }
}

/// Outcome of executing an external audit tool with process-group isolation and bounded output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditCommandOutcome {
    Completed {
        exit_code: Option<i32>,
        output: String,
        truncated: bool,
    },
    TimedOut {
        output: String,
        truncated: bool,
    },
    SpawnFailed {
        error: String,
    },
}

/// Executes `bin` with fixed `args` (zero shell), sanitized deterministic environment,
/// dedicated process group (`process_group(0)`), bounded stdout+stderr capture, and
/// whole-process-group `SIGKILL` (`kill(-pid, SIGKILL)`) + `wait()` reaping on timeout.
pub fn run_audit_command_with_deadline(
    bin: &Path,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
) -> AuditCommandOutcome {
    run_audit_command_with_cwd_and_deadline(bin, args, None, None, timeout, max_output_bytes)
}

/// Executes `bin` with fixed `args` (zero shell), optional validated working directory and
/// appended helper `PATH` directory, sanitized deterministic environment, dedicated process
/// group (`process_group(0)`), bounded stdout+stderr capture, and whole-process-group
/// `SIGKILL` (`kill(-pid, SIGKILL)`) + `wait()` reaping on timeout.
pub fn run_audit_command_with_cwd_and_deadline(
    bin: &Path,
    args: &[&str],
    current_dir: Option<&Path>,
    extra_path_dir: Option<&Path>,
    timeout: Duration,
    max_output_bytes: usize,
) -> AuditCommandOutcome {
    let cap = max_output_bytes.max(1_024);
    let deadline = Instant::now() + timeout;

    let path_env = match extra_path_dir {
        Some(dir) => format!("/usr/sbin:/usr/bin:/sbin:/bin:{}", dir.display()),
        None => "/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    };

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("PATH", path_env)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return AuditCommandOutcome::SpawnFailed {
                error: err.to_string(),
            };
        }
    };

    let child_pgid = child.id() as libc::pid_t;
    let mut stdout_opt = child.stdout.take();
    let mut stderr_opt = child.stderr.take();

    for fd_opt in [
        stdout_opt.as_ref().map(|s| s.as_raw_fd()),
        stderr_opt.as_ref().map(|s| s.as_raw_fd()),
    ] {
        if let Some(fd) = fd_opt {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
        }
    }

    let mut combined = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 4096];

    loop {
        if stdout_opt.is_none() && stderr_opt.is_none() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            kill_process_group_and_reap(&mut child, child_pgid);
            return AuditCommandOutcome::TimedOut {
                output: String::from_utf8_lossy(&combined).into_owned(),
                truncated,
            };
        }

        let remaining_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, 50) as libc::c_int;

        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(2);
        let out_idx = stdout_opt.as_ref().map(|s| {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            });
            idx
        });
        let err_idx = stderr_opt.as_ref().map(|s| {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            });
            idx
        });

        let poll_rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, remaining_ms) };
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

        if let Some(idx) = out_idx {
            if pfds[idx].revents != 0 {
                if let Some(ref mut pipe) = stdout_opt {
                    if drain_nonblocking_pipe(pipe, &mut chunk, &mut combined, cap, &mut truncated) {
                        stdout_opt = None;
                    }
                }
            }
        }
        if let Some(idx) = err_idx {
            if pfds[idx].revents != 0 {
                if let Some(ref mut pipe) = stderr_opt {
                    if drain_nonblocking_pipe(pipe, &mut chunk, &mut combined, cap, &mut truncated) {
                        stderr_opt = None;
                    }
                }
            }
        }
    }

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return AuditCommandOutcome::Completed {
                    exit_code: status.code(),
                    output: String::from_utf8_lossy(&combined).into_owned(),
                    truncated,
                };
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_process_group_and_reap(&mut child, child_pgid);
                    return AuditCommandOutcome::TimedOut {
                        output: String::from_utf8_lossy(&combined).into_owned(),
                        truncated,
                    };
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(10));
                std::thread::sleep(sleep_for);
            }
            Err(err) => {
                kill_process_group_and_reap(&mut child, child_pgid);
                return AuditCommandOutcome::SpawnFailed {
                    error: format!("try_wait failed: {}", err),
                };
            }
        }
    }
}

/// Sends `SIGKILL` to the entire child process group (`-pgid`) and reaps the child to prevent
/// orphaned grandchildren or zombie processes when shell-based audit tools time out.
fn kill_process_group_and_reap(child: &mut std::process::Child, child_pgid: libc::pid_t) {
    if child_pgid > 1 {
        unsafe {
            let _ = libc::kill(-child_pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Drains available bytes from a non-blocking pipe until `WouldBlock` or EOF (`true`).
/// Keeps draining past `cap` so the child never blocks on a full pipe, while capping stored memory.
fn drain_nonblocking_pipe<R: Read>(
    pipe: &mut R,
    chunk: &mut [u8],
    out: &mut Vec<u8>,
    cap: usize,
    truncated: &mut bool,
) -> bool {
    loop {
        match pipe.read(chunk) {
            Ok(0) => return true,
            Ok(n) => {
                let space = cap.saturating_sub(out.len());
                if space > 0 {
                    let take = n.min(space);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        *truncated = true;
                    }
                } else {
                    *truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

/// Strips ANSI CSI escape sequences and control characters from untrusted external tool output.
pub fn sanitize_audit_text(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() {
            if ch == '\t' || ch == '\n' || ch == '\r' {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            continue;
        }
        out.push(ch);
        if out.len() >= max_len {
            break;
        }
    }
    out.trim().to_string()
}

/// Parsed structured result from an external audit tool run.
#[derive(Debug, Clone)]
pub struct ParsedToolOutput {
    pub status: String,
    pub warnings_count: u64,
    pub score: Option<u32>,
    pub summary: String,
    pub severity_for_alert: &'static str,
    pub remediation: String,
    pub details: serde_json::Value,
}

/// Parses `aide --check` stdout/stderr and exit code bitmask (`0` clean, `1..=7` drift, `>=14` error).
pub fn parse_aide_output(exit_code: Option<i32>, raw: &str, truncated: bool) -> ParsedToolOutput {
    let mut added: u64 = 0;
    let mut removed: u64 = 0;
    let mut changed: u64 = 0;
    let mut sample_paths: Vec<String> = Vec::new();
    let mut db_missing = false;

    for line in raw.lines() {
        let clean = sanitize_audit_text(line, 240);
        let lower = clean.to_ascii_lowercase();
        if lower.contains("couldn't open file")
            || lower.contains("cannot open database")
            || lower.contains("no such file") && lower.contains("aide.db")
        {
            db_missing = true;
        }
        if let Some(v) = parse_colon_u64(&clean, "Added entries:") {
            added = v;
        } else if let Some(v) = parse_colon_u64(&clean, "Removed entries:") {
            removed = v;
        } else if let Some(v) = parse_colon_u64(&clean, "Changed entries:") {
            changed = v;
        } else if (lower.starts_with("added:")
            || lower.starts_with("removed:")
            || lower.starts_with("changed:")
            || lower.starts_with("f+++")
            || lower.starts_with("f---")
            || lower.starts_with("f =")
            || lower.starts_with("f >")
            || lower.starts_with("f <"))
            && sample_paths.len() < 10
        {
            sample_paths.push(clean);
        }
    }

    let code = exit_code.unwrap_or(-1);
    if code == 0 && added == 0 && removed == 0 && changed == 0 {
        return ParsedToolOutput {
            status: "clean".to_string(),
            warnings_count: 0,
            score: None,
            summary: "AIDE file integrity check passed with 0 differences".to_string(),
            severity_for_alert: "info",
            remediation: "No action required.".to_string(),
            details: serde_json::json!({
                "added": 0,
                "removed": 0,
                "changed": 0,
                "sample_paths": [],
                "truncated": truncated,
            }),
        };
    }

    if (1..=7).contains(&code) || added > 0 || removed > 0 || changed > 0 {
        let total = (added + removed + changed).max(sample_paths.len() as u64).max(1);
        return ParsedToolOutput {
            status: "warnings".to_string(),
            warnings_count: total,
            score: None,
            summary: format!(
                "AIDE detected file integrity drift: {} added, {} removed, {} changed",
                added, removed, changed
            ),
            severity_for_alert: "high",
            remediation: "Review the modified paths (`sudo aide --check`) and re-initialize the AIDE database only after verifying changes are expected.".to_string(),
            details: serde_json::json!({
                "added": added,
                "removed": removed,
                "changed": changed,
                "sample_paths": sample_paths,
                "truncated": truncated,
            }),
        };
    }

    let summary = if db_missing {
        "AIDE baseline database not initialized (run `sudo aide --init` and install aide.db.gz)"
            .to_string()
    } else {
        format!("AIDE check failed with exit code {}", code)
    };
    ParsedToolOutput {
        status: "error".to_string(),
        warnings_count: 0,
        score: None,
        summary,
        severity_for_alert: "medium",
        remediation: "Initialize or repair the AIDE baseline database (`sudo aide --init`)."
            .to_string(),
        details: serde_json::json!({
            "exit_code": exit_code,
            "db_missing": db_missing,
            "truncated": truncated,
        }),
    }
}

/// Parses `lynis audit system --quick --no-colors` output for Hardening index, Warnings, Suggestions.
pub fn parse_lynis_output(exit_code: Option<i32>, raw: &str, truncated: bool) -> ParsedToolOutput {
    let mut score: Option<u32> = None;
    let mut warnings_header_count: Option<u64> = None;
    let mut suggestions_count: u64 = 0;
    let mut warning_lines: Vec<String> = Vec::new();
    let mut in_warnings_section = false;

    for line in raw.lines() {
        let clean = sanitize_audit_text(line, 240);
        if clean.is_empty() {
            continue;
        }
        let lower = clean.to_ascii_lowercase();

        if lower.contains("hardening index") {
            if let Some((_, rhs)) = clean.split_once(':') {
                if let Some(num_tok) = rhs.split_whitespace().next() {
                    if let Ok(val) = num_tok.parse::<u32>() {
                        score = Some(val.min(100));
                    }
                }
            }
        }

        if lower.starts_with("warnings (") {
            in_warnings_section = true;
            if let Some(n) = extract_paren_u64(&clean) {
                warnings_header_count = Some(n);
            }
            continue;
        }
        if lower.starts_with("suggestions (") {
            in_warnings_section = false;
            if let Some(n) = extract_paren_u64(&clean) {
                suggestions_count = n;
            }
            continue;
        }
        if lower.starts_with("follow-up")
            || lower.starts_with("lynis security scan details")
            || lower.starts_with("====")
        {
            in_warnings_section = false;
            continue;
        }

        if in_warnings_section {
            if clean.starts_with('!') || clean.starts_with('-') || clean.starts_with('*') {
                let item = clean.trim_start_matches(['!', '-', '*', ' ']).to_string();
                if !item.is_empty() && !item.chars().all(|c| c == '-') && warning_lines.len() < 20 {
                    warning_lines.push(item);
                }
            }
        }
    }

    let warnings_count = warnings_header_count.unwrap_or(warning_lines.len() as u64);
    let score_str = score
        .map(|s| format!("{}/100", s))
        .unwrap_or_else(|| "n/a".to_string());

    if exit_code.is_some_and(|c| c != 0) && score.is_none() && warnings_count == 0 {
        return ParsedToolOutput {
            status: "error".to_string(),
            warnings_count: 0,
            score: None,
            summary: format!("Lynis exited with code {}", exit_code.unwrap_or(-1)),
            severity_for_alert: "medium",
            remediation: "Inspect Lynis installation and run `sudo lynis audit system --quick` manually.".to_string(),
            details: serde_json::json!({
                "exit_code": exit_code,
                "truncated": truncated,
            }),
        };
    }

    if warnings_count > 0 {
        ParsedToolOutput {
            status: "warnings".to_string(),
            warnings_count,
            score,
            summary: format!(
                "Lynis hardening index {}: {} warning(s), {} suggestion(s)",
                score_str, warnings_count, suggestions_count
            ),
            severity_for_alert: "medium",
            remediation: "Review Lynis warnings and apply hardening changes manually as appropriate.".to_string(),
            details: serde_json::json!({
                "hardening_index": score,
                "warnings_count": warnings_count,
                "suggestions_count": suggestions_count,
                "warnings": warning_lines,
                "truncated": truncated,
            }),
        }
    } else {
        ParsedToolOutput {
            status: "clean".to_string(),
            warnings_count: 0,
            score,
            summary: format!(
                "Lynis hardening index {}: 0 warnings, {} suggestion(s)",
                score_str, suggestions_count
            ),
            severity_for_alert: "info",
            remediation: "No urgent warnings found.".to_string(),
            details: serde_json::json!({
                "hardening_index": score,
                "warnings_count": 0,
                "suggestions_count": suggestions_count,
                "warnings": [],
                "truncated": truncated,
            }),
        }
    }
}

/// Known benign Fedora/container `rkhunter` noise lines filtered to reduce false-positive fatigue.
const RKHUNTER_BENIGN_SUBSTRINGS: &[&str] = &[
    "no display specified",
    "the ssh and rkhunter configuration options should be the same",
    "/dev/.udev",
    "/etc/.updated",
    "/usr/lib/.build-id",
    "hidden directory found: /dev/.udev",
    "hidden file found: /etc/.updated",
];

/// Parses `rkhunter --check --sk --nocolors --rwo` warnings-only output, filtering benign noise.
pub fn parse_rkhunter_output(
    exit_code: Option<i32>,
    raw: &str,
    truncated: bool,
) -> ParsedToolOutput {
    let mut warnings: Vec<String> = Vec::new();
    let mut filtered_noise: u64 = 0;

    for line in raw.lines() {
        let clean = sanitize_audit_text(line, 240);
        if clean.is_empty() {
            continue;
        }
        let lower = clean.to_ascii_lowercase();
        let is_warning = lower.starts_with("warning:")
            || lower.contains(" warning:")
            || lower.contains("[ warning ]");
        if !is_warning {
            continue;
        }
        if RKHUNTER_BENIGN_SUBSTRINGS
            .iter()
            .any(|noise| lower.contains(noise))
        {
            filtered_noise += 1;
            continue;
        }
        if warnings.len() < 25 {
            warnings.push(clean);
        }
    }

    if !warnings.is_empty() {
        let count = warnings.len() as u64;
        return ParsedToolOutput {
            status: "warnings".to_string(),
            warnings_count: count,
            score: None,
            summary: format!(
                "rkhunter reported {} actionable warning(s) ({} benign filtered)",
                count, filtered_noise
            ),
            severity_for_alert: "high",
            remediation: "Investigate rkhunter warnings (`sudo rkhunter --check --rwo`) and verify RPM ownership with `rpm -Vf`.".to_string(),
            details: serde_json::json!({
                "warnings": warnings,
                "filtered_noise": filtered_noise,
                "truncated": truncated,
            }),
        };
    }

    if exit_code.is_some_and(|c| c != 0 && c != 1) {
        return ParsedToolOutput {
            status: "error".to_string(),
            warnings_count: 0,
            score: None,
            summary: format!("rkhunter exited with error code {}", exit_code.unwrap_or(-1)),
            severity_for_alert: "medium",
            remediation: "Verify rkhunter configuration and local property database.".to_string(),
            details: serde_json::json!({
                "exit_code": exit_code,
                "filtered_noise": filtered_noise,
                "truncated": truncated,
            }),
        };
    }

    ParsedToolOutput {
        status: "clean".to_string(),
        warnings_count: 0,
        score: None,
        summary: format!(
            "rkhunter check clean (0 actionable warnings, {} benign filtered)",
            filtered_noise
        ),
        severity_for_alert: "info",
        remediation: "No action required.".to_string(),
        details: serde_json::json!({
            "warnings": [],
            "filtered_noise": filtered_noise,
            "truncated": truncated,
        }),
    }
}

/// Legitimate host network daemons frequently flagged by `chkrootkit`'s `PACKET SNIFFER` check.
const CHKROOTKIT_BENIGN_SNIFFERS: &[&str] = &[
    "networkmanager",
    "systemd-networkd",
    "systemd-resolved",
    "dhclient",
    "dhcpcd",
    "wpa_supplicant",
    "dnsmasq",
    "chronyd",
    "avahi-daemon",
];

/// Benign `chkrootkit` lines caused by normal Fedora/container mounts or skipped checks.
const CHKROOTKIT_BENIGN_SUBSTRINGS: &[&str] = &[
    "nothing found",
    "not infected",
    "not tested",
    "no suspect",
    "/usr/lib/.build-id",
    "/usr/lib/modules",
    "/etc/.updated",
    "searching for",
];

fn is_benign_chkrootkit_packet_sniffer(lower_line: &str) -> bool {
    if !lower_line.contains("packet sniffer") {
        return false;
    }
    // Extract process list inside `PACKET SNIFFER(...)` if present, ensuring every listed token is benign.
    if let Some(start) = lower_line.find("packet sniffer(") {
        let rest = &lower_line[start + "packet sniffer(".len()..];
        if let Some(end) = rest.find(')') {
            let inside = &rest[..end];
            let tokens: Vec<&str> = inside
                .split([',', ' '])
                .map(|t| t.trim())
                .filter(|t| !t.is_empty() && !t.chars().all(|c| c.is_ascii_digit()))
                .collect();
            if tokens.is_empty() {
                return false;
            }
            return tokens.iter().all(|tok| {
                let base = tok.rsplit('/').next().unwrap_or(tok);
                let base = base
                    .split('[')
                    .next()
                    .unwrap_or(base)
                    .trim_matches(['[', ']', '(', ')']);
                CHKROOTKIT_BENIGN_SNIFFERS.contains(&base)
            });
        }
    }
    CHKROOTKIT_BENIGN_SNIFFERS
        .iter()
        .any(|daemon| lower_line.contains(daemon))
}

/// Parses `chkrootkit -q` output, filtering known Fedora/container false positives.
pub fn parse_chkrootkit_output(
    exit_code: Option<i32>,
    raw: &str,
    truncated: bool,
) -> ParsedToolOutput {
    let mut findings: Vec<String> = Vec::new();
    let mut filtered_noise: u64 = 0;

    for line in raw.lines() {
        let clean = sanitize_audit_text(line, 240);
        if clean.is_empty() {
            continue;
        }
        let lower = clean.to_ascii_lowercase();
        if CHKROOTKIT_BENIGN_SUBSTRINGS
            .iter()
            .any(|b| lower.contains(b))
        {
            continue;
        }
        if is_benign_chkrootkit_packet_sniffer(&lower) {
            filtered_noise += 1;
            continue;
        }
        let actionable = lower.contains("infected")
            || lower.contains("warning")
            || lower.contains("suspicious")
            || lower.contains("packet sniffer")
            || lower.contains("possible ");
        if actionable && findings.len() < 25 {
            findings.push(clean);
        }
    }

    if !findings.is_empty() {
        let count = findings.len() as u64;
        return ParsedToolOutput {
            status: "warnings".to_string(),
            warnings_count: count,
            score: None,
            summary: format!(
                "chkrootkit reported {} actionable finding(s) ({} benign filtered)",
                count, filtered_noise
            ),
            severity_for_alert: "high",
            remediation: "Investigate chkrootkit findings (`sudo chkrootkit`) and verify affected binaries against RPM packages.".to_string(),
            details: serde_json::json!({
                "findings": findings,
                "filtered_noise": filtered_noise,
                "truncated": truncated,
            }),
        };
    }

    if exit_code.is_some_and(|c| c != 0) {
        return ParsedToolOutput {
            status: "error".to_string(),
            warnings_count: 0,
            score: None,
            summary: format!("chkrootkit exited with error code {}", exit_code.unwrap_or(-1)),
            severity_for_alert: "medium",
            remediation: "Check chkrootkit installation and permissions.".to_string(),
            details: serde_json::json!({
                "exit_code": exit_code,
                "filtered_noise": filtered_noise,
                "truncated": truncated,
            }),
        };
    }

    ParsedToolOutput {
        status: "clean".to_string(),
        warnings_count: 0,
        score: None,
        summary: format!(
            "chkrootkit check clean (0 actionable findings, {} benign filtered)",
            filtered_noise
        ),
        severity_for_alert: "info",
        remediation: "No action required.".to_string(),
        details: serde_json::json!({
            "findings": [],
            "filtered_noise": filtered_noise,
            "truncated": truncated,
        }),
    }
}

fn parse_colon_u64(line: &str, prefix: &str) -> Option<u64> {
    let idx = line.find(prefix)?;
    let rest = line[idx + prefix.len()..].trim();
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

fn extract_paren_u64(line: &str) -> Option<u64> {
    let start = line.find('(')?;
    let end = line[start + 1..].find(')')?;
    line[start + 1..start + 1 + end].trim().parse::<u64>().ok()
}

/// Injectable binary locator for external audit tools.
pub trait AuditBinaryLocator: Send + Sync {
    fn locate(&self, tool: AuditTool) -> Option<PathBuf>;
}

/// Returns `true` when `path` resolves to Fedora's `consolehelper` wrapper (which exits 255
/// in headless systemd units instead of running the underlying audit binary).
fn is_consolehelper_binary(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("consolehelper" | "consolehelper-gtk")
    )
}

/// Validates and locates an audit tool binary under `root` (`/` in production; tempdir in tests).
/// Refuses `consolehelper` wrappers, and for Fedora `chkrootkit` discovers the newest safe
/// non-symlink, non-group/world-writable executable in `usr/lib64/chkrootkit-*` or `usr/lib/chkrootkit-*`.
pub(crate) fn locate_tool_in_root(
    tool: AuditTool,
    root: &Path,
    require_root_owner: bool,
) -> Option<PathBuf> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let usr_prefix = canon_root.join("usr");
    let name = tool.as_str();

    for rel_dir in ["usr/sbin", "usr/bin"] {
        let candidate = root.join(rel_dir).join(name);
        if let Ok(canon) = fs::canonicalize(&candidate) {
            if canon.starts_with(&usr_prefix) && !is_consolehelper_binary(&canon) {
                if let Ok(meta) = fs::metadata(&canon) {
                    if meta.is_file() && (meta.mode() & 0o111) != 0 {
                        return Some(canon);
                    }
                }
            }
        }
    }

    if tool == AuditTool::Chkrootkit {
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for lib_rel in ["usr/lib64", "usr/lib"] {
            let lib_dir = root.join(lib_rel);
            let Ok(canon_lib_dir) = fs::canonicalize(&lib_dir) else {
                continue;
            };
            if !canon_lib_dir.starts_with(&usr_prefix) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&lib_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let Some(dir_name) = fname.to_str() else {
                    continue;
                };
                let Some(ver_suffix) = dir_name.strip_prefix("chkrootkit-") else {
                    continue;
                };
                if ver_suffix.is_empty() {
                    continue;
                }
                let dir_path = entry.path();
                // Refuse symlinked, group/world-writable, or non-root-owned helper directories (`lstat`).
                let Ok(dir_lmeta) = fs::symlink_metadata(&dir_path) else {
                    continue;
                };
                if !dir_lmeta.file_type().is_dir()
                    || dir_lmeta.file_type().is_symlink()
                    || (dir_lmeta.mode() & 0o022) != 0
                    || (require_root_owner && dir_lmeta.uid() != 0)
                {
                    continue;
                }

                let bin_path = dir_path.join("chkrootkit");
                // Refuse symlinked, non-regular, non-executable, group/world-writable, or non-root binaries (`lstat`).
                let Ok(bin_lmeta) = fs::symlink_metadata(&bin_path) else {
                    continue;
                };
                if !bin_lmeta.file_type().is_file()
                    || bin_lmeta.file_type().is_symlink()
                    || (bin_lmeta.mode() & 0o111) == 0
                    || (bin_lmeta.mode() & 0o022) != 0
                    || (require_root_owner && bin_lmeta.uid() != 0)
                {
                    continue;
                }

                if let Ok(canon_bin) = fs::canonicalize(&bin_path) {
                    if canon_bin.starts_with(&canon_lib_dir) && !is_consolehelper_binary(&canon_bin)
                    {
                        candidates.push((ver_suffix.to_string(), canon_bin));
                    }
                }
            }
        }

        candidates.sort_by(|(va, pa), (vb, pb)| {
            compare_kernel_releases(vb, va).then_with(|| pa.cmp(pb))
        });
        if let Some((_, best_bin)) = candidates.into_iter().next() {
            return Some(best_bin);
        }
    }

    None
}

/// Returns the helper directory when `bin_path` is a Fedora `chkrootkit-<ver>/chkrootkit`
/// executable so `chkrootkit` can run with `current_dir(helper_dir)` and locate `./chkproc`,
/// `./chkdirs`, `./ifpromisc`, and `./strings-static`.
fn chkrootkit_helper_dir_for_bin(bin_path: &Path) -> Option<&Path> {
    let parent = bin_path.parent()?;
    let dir_name = parent.file_name()?.to_str()?;
    if !dir_name.starts_with("chkrootkit-") {
        return None;
    }
    let grand = parent.parent()?.file_name()?.to_str()?;
    if grand == "lib64" || grand == "lib" {
        Some(parent)
    } else {
        None
    }
}

/// Production binary locator resolving strictly canonical system binaries under `/usr/`.
#[derive(Debug, Default)]
pub struct SystemAuditBinaryLocator;

impl AuditBinaryLocator for SystemAuditBinaryLocator {
    fn locate(&self, tool: AuditTool) -> Option<PathBuf> {
        let require_root = unsafe { libc::geteuid() == 0 };
        locate_tool_in_root(tool, Path::new("/"), require_root)
    }
}

/// RAII single-flight guard ensuring `running_tools` is ALWAYS cleared on early return or panic.
pub struct RunningToolGuard {
    tool: AuditTool,
    running: Arc<Mutex<HashSet<AuditTool>>>,
}

impl Drop for RunningToolGuard {
    fn drop(&mut self) {
        let mut set = self.running.lock().unwrap_or_else(|e| e.into_inner());
        set.remove(&self.tool);
    }
}

/// SELinux enforcement state probed locally from `/sys/fs/selinux/enforce`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelinuxProbeState {
    Enforcing,
    Permissive,
    Disabled,
    Unknown(String),
}

/// Host firewall state probed locally (zero network).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallProbeState {
    Active(String),
    Inactive,
    Unknown(String),
}

/// Local LUKS / dm-crypt state probed passively from `/sys/block/dm-*/dm/uuid` and `/proc/mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LuksProbeState {
    Detected(Vec<String>),
    NotDetected,
    Unknown(String),
}

/// Injectable local hygiene probe trait for 100% deterministic offline unit testing.
pub trait HygieneProbe: Send + Sync {
    fn probe_selinux(&self) -> SelinuxProbeState;
    fn probe_firewall(&self) -> FirewallProbeState;
    fn probe_luks(&self) -> LuksProbeState;
    fn newest_feed_mtime(&self, feeds_dir: &Path, yara_dir: &Path) -> Option<DateTime<Utc>>;
    fn read_running_kernel(&self) -> Option<String>;
    fn list_boot_kernels(&self) -> Option<Vec<String>>;
}

/// Production zero-network read-only hygiene probe reading sysfs/procfs/boot and local status commands.
#[derive(Debug, Default)]
pub struct RealHygieneProbe;

impl HygieneProbe for RealHygieneProbe {
    fn probe_selinux(&self) -> SelinuxProbeState {
        let selinux_root = Path::new("/sys/fs/selinux");
        if !selinux_root.exists() {
            return SelinuxProbeState::Disabled;
        }
        match fs::read_to_string(selinux_root.join("enforce")) {
            Ok(raw) => match raw.trim() {
                "1" => SelinuxProbeState::Enforcing,
                "0" => SelinuxProbeState::Permissive,
                other => SelinuxProbeState::Unknown(format!("unexpected enforce value '{}'", other)),
            },
            Err(err) => SelinuxProbeState::Unknown(err.to_string()),
        }
    }

    fn probe_firewall(&self) -> FirewallProbeState {
        let mut saw_tool = false;
        let systemctl = Path::new("/usr/bin/systemctl");
        if systemctl.is_file() {
            saw_tool = true;
            match run_audit_command_with_deadline(
                systemctl,
                &["is-active", "firewalld"],
                Duration::from_secs(2),
                1024,
            ) {
                AuditCommandOutcome::Completed {
                    exit_code: Some(0),
                    output,
                    ..
                } if output.trim() == "active" => {
                    return FirewallProbeState::Active("firewalld (active)".to_string());
                }
                _ => {}
            }
        }

        for nft_path in ["/usr/sbin/nft", "/usr/bin/nft"] {
            let p = Path::new(nft_path);
            if p.is_file() {
                saw_tool = true;
                match run_audit_command_with_deadline(
                    p,
                    &["list", "tables"],
                    Duration::from_secs(2),
                    8192,
                ) {
                    AuditCommandOutcome::Completed {
                        exit_code: Some(0),
                        output,
                        ..
                    } => {
                        let tables: Vec<&str> = output
                            .lines()
                            .map(|l| l.trim())
                            .filter(|l| l.starts_with("table "))
                            .collect();
                        if !tables.is_empty() {
                            return FirewallProbeState::Active(format!(
                                "nftables ({} table(s))",
                                tables.len()
                            ));
                        }
                        return FirewallProbeState::Inactive;
                    }
                    _ => {}
                }
                break;
            }
        }

        if saw_tool {
            FirewallProbeState::Unknown("unable to query firewalld/nftables state".to_string())
        } else {
            FirewallProbeState::Unknown("neither systemctl nor nft binary available".to_string())
        }
    }

    fn probe_luks(&self) -> LuksProbeState {
        let mut found: Vec<String> = Vec::new();
        let mut sys_block_readable = false;

        if let Ok(entries) = fs::read_dir("/sys/block") {
            sys_block_readable = true;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else {
                    continue;
                };
                if !s.starts_with("dm-") {
                    continue;
                }
                let uuid_path = entry.path().join("dm/uuid");
                if let Ok(uuid_raw) = fs::read_to_string(&uuid_path) {
                    let trimmed = uuid_raw.trim();
                    if trimmed.starts_with("CRYPT-") {
                        let dm_name = fs::read_to_string(entry.path().join("dm/name"))
                            .map(|n| n.trim().to_string())
                            .unwrap_or_else(|_| s.to_string());
                        found.push(dm_name);
                    }
                }
            }
        }

        if found.is_empty() {
            if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
                for line in mounts.lines() {
                    if let Some(dev) = line.split_whitespace().next() {
                        if dev.starts_with("/dev/mapper/luks-") || dev.starts_with("/dev/mapper/crypt")
                        {
                            found.push(dev.to_string());
                        }
                    }
                }
            }
        }

        found.sort();
        found.dedup();
        if !found.is_empty() {
            LuksProbeState::Detected(found)
        } else if sys_block_readable {
            LuksProbeState::NotDetected
        } else {
            LuksProbeState::Unknown("/sys/block unreadable".to_string())
        }
    }

    fn newest_feed_mtime(&self, feeds_dir: &Path, yara_dir: &Path) -> Option<DateTime<Utc>> {
        let mut newest: Option<SystemTime> = None;
        let scan_dirs = [feeds_dir.join("network"), feeds_dir.to_path_buf(), yara_dir.to_path_buf()];
        for dir in scan_dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                if let Ok(mtime) = meta.modified() {
                    newest = match newest {
                        Some(prev) if prev >= mtime => Some(prev),
                        _ => Some(mtime),
                    };
                }
            }
        }
        newest.map(DateTime::<Utc>::from)
    }

    fn read_running_kernel(&self) -> Option<String> {
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn list_boot_kernels(&self) -> Option<Vec<String>> {
        let entries = fs::read_dir("/boot").ok()?;
        let mut versions = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if let Some(ver) = name.strip_prefix("vmlinuz-") {
                if ver.contains("rescue") || ver.is_empty() {
                    continue;
                }
                versions.push(ver.to_string());
            }
        }
        if versions.is_empty() {
            None
        } else {
            Some(versions)
        }
    }
}

/// Compares Linux/Fedora kernel release strings (`6.12.10-200.fc41.x86_64` vs `6.12.9-200.fc41.x86_64`)
/// numerically per segment so `10 > 9` accurately.
pub fn compare_kernel_releases(a: &str, b: &str) -> Ordering {
    fn split_tokens(s: &str) -> Vec<&str> {
        s.split(['.', '-', '_']).filter(|t| !t.is_empty()).collect()
    }
    let ta = split_tokens(a);
    let tb = split_tokens(b);
    for (sa, sb) in ta.iter().zip(tb.iter()) {
        let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            _ => sa.cmp(sb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ta.len().cmp(&tb.len())
}

/// Coordinates single-flight external audit tool execution and local security hygiene evaluation.
pub struct AuditCoordinator {
    running_tools: Arc<Mutex<HashSet<AuditTool>>>,
    binary_locator: Arc<dyn AuditBinaryLocator>,
    hygiene_probe: Arc<dyn HygieneProbe>,
}

impl AuditCoordinator {
    pub fn new() -> Self {
        Self {
            running_tools: Arc::new(Mutex::new(HashSet::new())),
            binary_locator: Arc::new(SystemAuditBinaryLocator),
            hygiene_probe: Arc::new(RealHygieneProbe),
        }
    }

    #[cfg(test)]
    pub fn with_probes(
        binary_locator: Arc<dyn AuditBinaryLocator>,
        hygiene_probe: Arc<dyn HygieneProbe>,
    ) -> Self {
        Self {
            running_tools: Arc::new(Mutex::new(HashSet::new())),
            binary_locator,
            hygiene_probe,
        }
    }

    /// Attempts to claim single-flight ownership for `tool`, returning an RAII `RunningToolGuard`
    /// that unconditionally releases `tool` on drop (including early returns or panics).
    pub fn try_acquire_tool(&self, tool: AuditTool) -> Option<RunningToolGuard> {
        let mut set = self
            .running_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !set.insert(tool) {
            return None;
        }
        Some(RunningToolGuard {
            tool,
            running: Arc::clone(&self.running_tools),
        })
    }

    /// Returns currently running audit tool names in deterministic order.
    pub fn running_tool_names(&self) -> Vec<String> {
        let set = self
            .running_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut tools: Vec<AuditTool> = set.iter().copied().collect();
        tools.sort();
        tools.into_iter().map(|t| t.as_str().to_string()).collect()
    }

    /// Executes one external read-only audit tool synchronously (caller holds `RunningToolGuard`
    /// and runs on a blocking thread off the Tokio executor).
    pub fn execute_tool_blocking(
        &self,
        tool: AuditTool,
        cfg: &AuditConfig,
        dry_run: bool,
    ) -> (AuditRunDto, ParsedToolOutput) {
        let started_at = Utc::now();
        let run_id = Uuid::new_v4().to_string();
        let timeout = Duration::from_secs(cfg.command_timeout_secs);

        let Some(bin_path) = self.binary_locator.locate(tool) else {
            let finished_at = Utc::now();
            let parsed = ParsedToolOutput {
                status: "unavailable".to_string(),
                warnings_count: 0,
                score: None,
                summary: format!("{} is not installed on this host (skipped)", tool.as_str()),
                severity_for_alert: "info",
                remediation: format!(
                    "Optionally install '{}' via dnf to enable this audit check.",
                    tool.as_str()
                ),
                details: serde_json::json!({ "installed": false }),
            };
            let dto = AuditRunDto {
                id: run_id,
                tool: tool.as_str().to_string(),
                started_at,
                finished_at,
                status: parsed.status.clone(),
                exit_code: None,
                warnings_count: 0,
                score: None,
                summary: parsed.summary.clone(),
                details: parsed.details.clone(),
                dry_run,
            };
            return (dto, parsed);
        };

        let outcome = match tool {
            AuditTool::Aide => {
                run_audit_command_with_deadline(&bin_path, &["--check"], timeout, cfg.max_output_bytes)
            }
            AuditTool::Lynis => {
                let first = run_audit_command_with_deadline(
                    &bin_path,
                    &["audit", "system", "--quick", "--no-colors", "--no-log"],
                    timeout,
                    cfg.max_output_bytes,
                );
                // Fallback without `--no-log` only if an older Lynis rejects the flag.
                match &first {
                    AuditCommandOutcome::Completed {
                        exit_code: Some(c),
                        output,
                        ..
                    } if *c != 0 && output.to_ascii_lowercase().contains("no-log") => {
                        run_audit_command_with_deadline(
                            &bin_path,
                            &["audit", "system", "--quick", "--no-colors"],
                            timeout,
                            cfg.max_output_bytes,
                        )
                    }
                    _ => first,
                }
            }
            AuditTool::Rkhunter => {
                let first = run_audit_command_with_deadline(
                    &bin_path,
                    &["--check", "--sk", "--nocolors", "--rwo", "--nolog"],
                    timeout,
                    cfg.max_output_bytes,
                );
                match &first {
                    AuditCommandOutcome::Completed {
                        exit_code: Some(c),
                        output,
                        ..
                    } if *c != 0 && output.to_ascii_lowercase().contains("nolog") => {
                        run_audit_command_with_deadline(
                            &bin_path,
                            &["--check", "--sk", "--nocolors", "--rwo"],
                            timeout,
                            cfg.max_output_bytes,
                        )
                    }
                    _ => first,
                }
            }
            AuditTool::Chkrootkit => {
                let helper_dir = chkrootkit_helper_dir_for_bin(&bin_path);
                run_audit_command_with_cwd_and_deadline(
                    &bin_path,
                    &["-q"],
                    helper_dir,
                    helper_dir,
                    timeout,
                    cfg.max_output_bytes,
                )
            }
        };

        let finished_at = Utc::now();
        let (exit_code, parsed) = match outcome {
            AuditCommandOutcome::Completed {
                exit_code,
                output,
                truncated,
            } => {
                let p = match tool {
                    AuditTool::Aide => parse_aide_output(exit_code, &output, truncated),
                    AuditTool::Lynis => parse_lynis_output(exit_code, &output, truncated),
                    AuditTool::Rkhunter => parse_rkhunter_output(exit_code, &output, truncated),
                    AuditTool::Chkrootkit => parse_chkrootkit_output(exit_code, &output, truncated),
                };
                (exit_code, p)
            }
            AuditCommandOutcome::TimedOut { truncated, .. } => (
                None,
                ParsedToolOutput {
                    status: "timeout".to_string(),
                    warnings_count: 0,
                    score: None,
                    summary: format!(
                        "{} timed out after {}s (process group killed and reaped)",
                        tool.as_str(),
                        cfg.command_timeout_secs
                    ),
                    severity_for_alert: "medium",
                    remediation: "Increase `audit.command_timeout_secs` or run the tool manually to inspect slow paths.".to_string(),
                    details: serde_json::json!({
                        "timeout_secs": cfg.command_timeout_secs,
                        "truncated": truncated,
                    }),
                },
            ),
            AuditCommandOutcome::SpawnFailed { error } => (
                None,
                ParsedToolOutput {
                    status: "error".to_string(),
                    warnings_count: 0,
                    score: None,
                    summary: format!(
                        "failed to spawn '{}': {}",
                        bin_path.display(),
                        sanitize_audit_text(&error, 160)
                    ),
                    severity_for_alert: "medium",
                    remediation: "Verify tool binary permissions and SELinux context.".to_string(),
                    details: serde_json::json!({
                        "error": sanitize_audit_text(&error, 200),
                    }),
                },
            ),
        };

        let dto = AuditRunDto {
            id: run_id,
            tool: tool.as_str().to_string(),
            started_at,
            finished_at,
            status: parsed.status.clone(),
            exit_code,
            warnings_count: parsed.warnings_count,
            score: parsed.score,
            summary: parsed.summary.clone(),
            details: parsed.details.clone(),
            dry_run,
        };
        (dto, parsed)
    }

    /// Evaluates all 6 fast, zero-network, read-only local host security hygiene checks.
    /// Does NOT nag users to periodically rotate passwords (per NIST SP 800-63B).
    pub fn evaluate_hygiene_checks(
        &self,
        now: DateTime<Utc>,
        cfg: &AuditConfig,
        feeds_dir: &Path,
        yara_dir: &Path,
        latest_db_feed_update: Option<DateTime<Utc>>,
        latest_audit_runs: &[AuditRunDto],
    ) -> AuditHygieneDto {
        let mut checks = Vec::with_capacity(6);

        // 1. SELinux mode
        let selinux_check = match self.hygiene_probe.probe_selinux() {
            SelinuxProbeState::Enforcing => HygieneCheckDto {
                id: "selinux_enforcing".to_string(),
                title: "SELinux Enforcement".to_string(),
                status: "pass".to_string(),
                summary: "SELinux is active in Enforcing mode.".to_string(),
                recommendation: "Keep SELinux enforcing for mandatory access control.".to_string(),
            },
            SelinuxProbeState::Permissive => HygieneCheckDto {
                id: "selinux_enforcing".to_string(),
                title: "SELinux Enforcement".to_string(),
                status: "fail".to_string(),
                summary: "SELinux is in Permissive mode (policy violations are not blocked).".to_string(),
                recommendation: "Enable enforcing mode with `sudo setenforce 1` and verify `/etc/selinux/config` sets `SELINUX=enforcing`.".to_string(),
            },
            SelinuxProbeState::Disabled => HygieneCheckDto {
                id: "selinux_enforcing".to_string(),
                title: "SELinux Enforcement".to_string(),
                status: "fail".to_string(),
                summary: "SELinux is disabled or `/sys/fs/selinux` is not mounted.".to_string(),
                recommendation: "Enable SELinux enforcing mode in `/etc/selinux/config` and relabel on next boot.".to_string(),
            },
            SelinuxProbeState::Unknown(reason) => HygieneCheckDto {
                id: "selinux_enforcing".to_string(),
                title: "SELinux Enforcement".to_string(),
                status: "unknown".to_string(),
                summary: format!("Unable to determine SELinux status ({}).", sanitize_audit_text(&reason, 120)),
                recommendation: "Run `getenforce` on the host to verify SELinux status.".to_string(),
            },
        };
        checks.push(selinux_check);

        // 2. Host firewall active
        let firewall_check = match self.hygiene_probe.probe_firewall() {
            FirewallProbeState::Active(desc) => HygieneCheckDto {
                id: "firewall_active".to_string(),
                title: "Host Firewall".to_string(),
                status: "pass".to_string(),
                summary: format!("Host firewall is active ({}).", sanitize_audit_text(&desc, 80)),
                recommendation: "Keep default-deny inbound firewall rules enabled.".to_string(),
            },
            FirewallProbeState::Inactive => HygieneCheckDto {
                id: "firewall_active".to_string(),
                title: "Host Firewall".to_string(),
                status: "fail".to_string(),
                summary: "No active firewalld service or nftables tables detected.".to_string(),
                recommendation: "Enable firewalld (`sudo systemctl enable --now firewalld`) or load an nftables policy.".to_string(),
            },
            FirewallProbeState::Unknown(reason) => HygieneCheckDto {
                id: "firewall_active".to_string(),
                title: "Host Firewall".to_string(),
                status: "unknown".to_string(),
                summary: format!("Could not confirm host firewall state ({}).", sanitize_audit_text(&reason, 120)),
                recommendation: "Run `sudo firewall-cmd --state` or `sudo nft list tables` on the host.".to_string(),
            },
        };
        checks.push(firewall_check);

        // 3. Disk encryption (LUKS / dm-crypt)
        let luks_check = match self.hygiene_probe.probe_luks() {
            LuksProbeState::Detected(devs) => HygieneCheckDto {
                id: "disk_encryption_luks".to_string(),
                title: "Disk Encryption (LUKS)".to_string(),
                status: "pass".to_string(),
                summary: format!("Detected {} dm-crypt/LUKS volume(s): {}.", devs.len(), devs.join(", ")),
                recommendation: "Keep LUKS recovery keys backed up offline in a secure location.".to_string(),
            },
            LuksProbeState::NotDetected => HygieneCheckDto {
                id: "disk_encryption_luks".to_string(),
                title: "Disk Encryption (LUKS)".to_string(),
                status: "warn".to_string(),
                summary: "No active LUKS / dm-crypt block devices detected.".to_string(),
                recommendation: "For laptops or portable workstations, full-disk LUKS encryption protects data at rest against physical theft.".to_string(),
            },
            LuksProbeState::Unknown(reason) => HygieneCheckDto {
                id: "disk_encryption_luks".to_string(),
                title: "Disk Encryption (LUKS)".to_string(),
                status: "unknown".to_string(),
                summary: format!("Unable to inspect dm-crypt status ({}).", sanitize_audit_text(&reason, 120)),
                recommendation: "Verify disk encryption on the host with `lsblk -f`.".to_string(),
            },
        };
        checks.push(luks_check);

        // 4. Threat intelligence feed freshness (graceful when network feeds exist without yara/)
        let disk_mtime = self.hygiene_probe.newest_feed_mtime(feeds_dir, yara_dir);
        let newest_feed_ts = match (disk_mtime, latest_db_feed_update) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let feed_check = match newest_feed_ts {
            Some(ts) => {
                let age_days = (now - ts).num_days().max(0) as u64;
                if age_days <= cfg.feed_stale_days {
                    HygieneCheckDto {
                        id: "threat_feeds_fresh".to_string(),
                        title: "Threat Intelligence Freshness".to_string(),
                        status: "pass".to_string(),
                        summary: format!(
                            "Threat feeds updated {} day(s) ago (threshold {} days).",
                            age_days, cfg.feed_stale_days
                        ),
                        recommendation: "Keep `aegis-update.timer` enabled for periodic offline feed refreshes.".to_string(),
                    }
                } else {
                    HygieneCheckDto {
                        id: "threat_feeds_fresh".to_string(),
                        title: "Threat Intelligence Freshness".to_string(),
                        status: "warn".to_string(),
                        summary: format!(
                            "Threat feeds are {} day(s) old (stale threshold {} days).",
                            age_days, cfg.feed_stale_days
                        ),
                        recommendation: "Refresh local feeds with `sudo aegisctl update --now`.".to_string(),
                    }
                }
            }
            None => HygieneCheckDto {
                id: "threat_feeds_fresh".to_string(),
                title: "Threat Intelligence Freshness".to_string(),
                status: "warn".to_string(),
                summary: "No local threat intelligence feeds found yet.".to_string(),
                recommendation: "Run `sudo aegisctl update --now` to download signed/staged threat feeds.".to_string(),
            },
        };
        checks.push(feed_check);

        // 5. Security audit recency
        let newest_completed_audit = latest_audit_runs
            .iter()
            .filter(|r| r.status == "clean" || r.status == "warnings")
            .map(|r| r.finished_at)
            .max();
        let recency_check = match newest_completed_audit {
            Some(ts) => {
                let age_days = (now - ts).num_days().max(0) as u64;
                if age_days <= cfg.recency_warn_days {
                    HygieneCheckDto {
                        id: "audit_recency".to_string(),
                        title: "Security Audit Recency".to_string(),
                        status: "pass".to_string(),
                        summary: format!(
                            "Last completed host audit ran {} day(s) ago (threshold {} days).",
                            age_days, cfg.recency_warn_days
                        ),
                        recommendation: "Continue running periodic read-only system audits (`aegisctl audit run all`).".to_string(),
                    }
                } else {
                    HygieneCheckDto {
                        id: "audit_recency".to_string(),
                        title: "Security Audit Recency".to_string(),
                        status: "warn".to_string(),
                        summary: format!(
                            "Last completed host audit is {} day(s) old (threshold {} days).",
                            age_days, cfg.recency_warn_days
                        ),
                        recommendation: "Run `aegisctl audit run all` to refresh AIDE/Lynis/rkhunter/chkrootkit baselines.".to_string(),
                    }
                }
            }
            None => HygieneCheckDto {
                id: "audit_recency".to_string(),
                title: "Security Audit Recency".to_string(),
                status: "warn".to_string(),
                summary: "No completed host security audit runs recorded yet.".to_string(),
                recommendation: "Run `aegisctl audit run all` to establish an audit history.".to_string(),
            },
        };
        checks.push(recency_check);

        // 6. Pending kernel reboot (zero-network comparison of running kernel vs `/boot/vmlinuz-*`)
        let kernel_check = match (
            self.hygiene_probe.read_running_kernel(),
            self.hygiene_probe.list_boot_kernels(),
        ) {
            (Some(running), Some(installed)) if !installed.is_empty() => {
                let latest = installed
                    .iter()
                    .max_by(|a, b| compare_kernel_releases(a, b))
                    .cloned()
                    .unwrap_or_else(|| running.clone());
                if compare_kernel_releases(&latest, &running) == Ordering::Greater {
                    HygieneCheckDto {
                        id: "kernel_reboot_pending".to_string(),
                        title: "Kernel Reboot Status".to_string(),
                        status: "warn".to_string(),
                        summary: format!(
                            "Running kernel '{}' is older than installed '{}'.",
                            running, latest
                        ),
                        recommendation: format!(
                            "Reboot at your convenience to activate installed kernel '{}' and security patches.",
                            latest
                        ),
                    }
                } else {
                    HygieneCheckDto {
                        id: "kernel_reboot_pending".to_string(),
                        title: "Kernel Reboot Status".to_string(),
                        status: "pass".to_string(),
                        summary: format!(
                            "Running kernel '{}' matches the newest installed kernel in /boot.",
                            running
                        ),
                        recommendation: "No pending kernel reboot required.".to_string(),
                    }
                }
            }
            _ => HygieneCheckDto {
                id: "kernel_reboot_pending".to_string(),
                title: "Kernel Reboot Status".to_string(),
                status: "unknown".to_string(),
                summary: "Unable to compare running kernel against `/boot/vmlinuz-*` (e.g. container environment).".to_string(),
                recommendation: "Check installed kernels on the host with `uname -r` and `ls /boot/vmlinuz-*`.".to_string(),
            },
        };
        checks.push(kernel_check);

        AuditHygieneDto {
            checked_at: now,
            checks,
        }
    }
}

/// Test-only helper map locator for offline unit tests.
#[cfg(test)]
pub struct MapBinaryLocator(pub HashMap<AuditTool, PathBuf>);

#[cfg(test)]
impl AuditBinaryLocator for MapBinaryLocator {
    fn locate(&self, tool: AuditTool) -> Option<PathBuf> {
        self.0.get(&tool).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_audit_tool_parsers_aide_lynis_rkhunter_chkrootkit_and_fp_filtering() {
        // 1. AIDE clean vs drift vs missing DB
        let aide_clean = parse_aide_output(Some(0), "AIDE found NO differences.\n", false);
        assert_eq!(aide_clean.status, "clean");
        assert_eq!(aide_clean.warnings_count, 0);

        let aide_drift_out = "\
Start timestamp: 2026-11-30 10:00:00
Summary:
  Total number of entries: 12000
  Added entries:           2
  Removed entries:         1
  Changed entries:         3
Added entries:
added: /usr/local/bin/rogue
Changed entries:
changed: /etc/ssh/sshd_config
";
        let aide_drift = parse_aide_output(Some(7), aide_drift_out, false);
        assert_eq!(aide_drift.status, "warnings");
        assert_eq!(aide_drift.warnings_count, 6);
        assert_eq!(aide_drift.details["added"], 2);
        assert_eq!(aide_drift.details["removed"], 1);
        assert_eq!(aide_drift.details["changed"], 3);

        let aide_missing = parse_aide_output(
            Some(17),
            "Couldn't open file /var/lib/aide/aide.db.gz for reading\n",
            false,
        );
        assert_eq!(aide_missing.status, "error");
        assert!(aide_missing.summary.contains("aide --init"));

        // 2. Lynis hardening index + warnings + suggestions
        let lynis_out = "\
\x1b[1;32mLynis 3.1.1\x1b[0m
  Warnings (2):
  ----------------------------
  ! Reboot of system is most likely needed [KRNL-5830]
  ! Found one or more vulnerable packages [PKGS-7392]

  Suggestions (14):
  ----------------------------
  * Install a PAM module for password strength testing

  Hardening index : 78 [###############     ]
";
        let lynis_res = parse_lynis_output(Some(0), lynis_out, false);
        assert_eq!(lynis_res.status, "warnings");
        assert_eq!(lynis_res.score, Some(78));
        assert_eq!(lynis_res.warnings_count, 2);
        assert_eq!(lynis_res.details["suggestions_count"], 14);

        // 3. rkhunter filters known Fedora/container benign noise while preserving real warnings
        let rkh_benign_only = "\
Warning: No display specified
Warning: The SSH and rkhunter configuration options should be the same:
Warning: Hidden file found: /etc/.updated
";
        let rkh_clean = parse_rkhunter_output(Some(1), rkh_benign_only, false);
        assert_eq!(rkh_clean.status, "clean");
        assert_eq!(rkh_clean.warnings_count, 0);
        assert_eq!(rkh_clean.details["filtered_noise"], 3);

        let rkh_real = "\
Warning: Hidden file found: /etc/.updated
Warning: The file '/usr/bin/curl' has been replaced by a script
";
        let rkh_warn = parse_rkhunter_output(Some(1), rkh_real, false);
        assert_eq!(rkh_warn.status, "warnings");
        assert_eq!(rkh_warn.warnings_count, 1);

        // 4. chkrootkit filters benign NetworkManager/systemd-networkd/dhclient PACKET SNIFFER lines
        let chk_benign = "\
eth0: PACKET SNIFFER(/usr/sbin/NetworkManager[912], /usr/lib/systemd/systemd-networkd[410], /usr/sbin/wpa_supplicant[990])
/usr/lib/.build-id/ab/1234
nothing found
";
        let chk_clean = parse_chkrootkit_output(Some(0), chk_benign, false);
        assert_eq!(chk_clean.status, "clean");
        assert_eq!(chk_clean.warnings_count, 0);
        assert_eq!(chk_clean.details["filtered_noise"], 1);

        let chk_infected = "\
eth0: PACKET SNIFFER(/usr/sbin/NetworkManager[912])
eth0: PACKET SNIFFER(/tmp/evil_sniffer[7777])
Checking `sshd'... INFECTED
";
        let chk_warn = parse_chkrootkit_output(Some(0), chk_infected, false);
        assert_eq!(chk_warn.status, "warnings");
        assert_eq!(chk_warn.warnings_count, 2);
    }

    #[test]
    fn test_audit_runner_mock_binaries_timeout_kill_reap_missing_binary_and_single_flight() {
        let base = std::env::temp_dir().join(format!("aegis_audit_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();

        // 1. Mock `lynis` asserting sanitized env (`LC_ALL=C`, `TERM=dumb`, inherited var cleared).
        let mock_lynis = base.join("mock_lynis.py");
        fs::write(
            &mock_lynis,
            r#"#!/usr/bin/python3
import os, sys
assert os.environ.get("LC_ALL") == "C", os.environ
assert os.environ.get("LANG") == "C", os.environ
assert os.environ.get("TERM") == "dumb", os.environ
assert os.environ.get("PATH") == "/usr/sbin:/usr/bin:/sbin:/bin", os.environ
assert "AEGIS_TEST_LEAKED_ENV" not in os.environ
print("  Hardening index : 84 [################    ]")
print("  Suggestions (5):")
sys.exit(0)
"#,
        )
        .unwrap();
        fs::set_permissions(&mock_lynis, fs::Permissions::from_mode(0o755)).unwrap();

        // 2. Mock hung shell script spawning a child sleep process to verify whole process-group SIGKILL.
        let child_pid_file = base.join("grandchild.pid");
        let mock_slow = base.join("mock_rkhunter.sh");
        fs::write(
            &mock_slow,
            format!(
                "#!/bin/sh\n/usr/bin/sleep 30 &\necho $! > {}\nwait\n",
                child_pid_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_slow, fs::Permissions::from_mode(0o755)).unwrap();

        let mut map = HashMap::new();
        map.insert(AuditTool::Lynis, mock_lynis);
        map.insert(AuditTool::Rkhunter, mock_slow);
        // Aide intentionally absent -> graceful `unavailable`

        let coord = AuditCoordinator::with_probes(
            Arc::new(MapBinaryLocator(map)),
            Arc::new(RealHygieneProbe),
        );

        let cfg = AuditConfig::default();

        // Missing binary -> graceful `unavailable`
        let (aide_dto, _) = coord.execute_tool_blocking(AuditTool::Aide, &cfg, true);
        assert_eq!(aide_dto.status, "unavailable");
        assert_eq!(aide_dto.warnings_count, 0);

        // Sanitized env + clean Lynis execution
        let (lynis_dto, _) = coord.execute_tool_blocking(AuditTool::Lynis, &cfg, true);
        assert_eq!(lynis_dto.status, "clean", "summary={}", lynis_dto.summary);
        assert_eq!(lynis_dto.score, Some(84));

        // Process-group timeout kills both shell script AND grandchild sleep process!
        let started = Instant::now();
        let outcome = run_audit_command_with_deadline(
            &base.join("mock_rkhunter.sh"),
            &["--check"],
            Duration::from_millis(250),
            16_384,
        );
        assert!(matches!(outcome, AuditCommandOutcome::TimedOut { .. }));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "process-group kill+reap must return promptly (elapsed {:?})",
            started.elapsed()
        );
        let pid_str = fs::read_to_string(&child_pid_file)
            .expect("mock_rkhunter.sh should have written grandchild.pid before timeout");
        let gpid: i32 = pid_str
            .trim()
            .parse()
            .expect("grandchild.pid should contain numeric PID");
        let is_process_dead_or_zombie = |pid: i32| -> bool {
            if unsafe { libc::kill(pid, 0) } != 0 {
                return true;
            }
            match fs::read_to_string(format!("/proc/{}/stat", pid)) {
                Err(_) => true,
                Ok(stat) => {
                    // Field 3 (after final `') '`) is the process state; 'Z' or 'X' means terminated.
                    if let Some(after_comm) = stat.rsplit_once(") ").map(|(_, rest)| rest) {
                        matches!(after_comm.chars().next(), Some('Z' | 'X' | 'x'))
                    } else {
                        false
                    }
                }
            }
        };
        let mut dead = false;
        for _ in 0..20 {
            if is_process_dead_or_zombie(gpid) {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            dead,
            "grandchild pid {} must be killed with process group",
            gpid
        );

        // RAII single-flight guard blocks duplicate acquire and releases even across a panic.
        {
            let guard = coord
                .try_acquire_tool(AuditTool::Chkrootkit)
                .expect("first acquire succeeds");
            assert!(coord.try_acquire_tool(AuditTool::Chkrootkit).is_none());
            assert_eq!(coord.running_tool_names(), vec!["chkrootkit"]);
            drop(guard);
        }
        assert!(coord.running_tool_names().is_empty());

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = coord
                .try_acquire_tool(AuditTool::Aide)
                .expect("acquire before panic");
            panic!("simulated worker panic");
        }));
        assert!(panic_res.is_err());
        assert!(
            coord.running_tool_names().is_empty(),
            "RAII guard must clear running_tools on panic"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_hygiene_checks_all_six_posture_states_and_kernel_version_ordering() {
        // Verify numeric kernel version comparison (`6.12.10` > `6.12.9`).
        assert_eq!(
            compare_kernel_releases("6.12.10-200.fc41.x86_64", "6.12.9-200.fc41.x86_64"),
            Ordering::Greater
        );
        assert_eq!(
            compare_kernel_releases("6.12.10-200.fc41.x86_64", "6.12.10-200.fc41.x86_64"),
            Ordering::Equal
        );

        struct MockHygieneProbe {
            selinux: SelinuxProbeState,
            firewall: FirewallProbeState,
            luks: LuksProbeState,
            feed_mtime: Option<DateTime<Utc>>,
            running_kernel: Option<String>,
            boot_kernels: Option<Vec<String>>,
        }
        impl HygieneProbe for MockHygieneProbe {
            fn probe_selinux(&self) -> SelinuxProbeState {
                self.selinux.clone()
            }
            fn probe_firewall(&self) -> FirewallProbeState {
                self.firewall.clone()
            }
            fn probe_luks(&self) -> LuksProbeState {
                self.luks.clone()
            }
            fn newest_feed_mtime(&self, _f: &Path, _y: &Path) -> Option<DateTime<Utc>> {
                self.feed_mtime
            }
            fn read_running_kernel(&self) -> Option<String> {
                self.running_kernel.clone()
            }
            fn list_boot_kernels(&self) -> Option<Vec<String>> {
                self.boot_kernels.clone()
            }
        }

        let now = Utc::now();
        let cfg = AuditConfig::default();

        // Case 1: Healthy host -> all 6 pass; zero password-rotation nags.
        let healthy_probe = Arc::new(MockHygieneProbe {
            selinux: SelinuxProbeState::Enforcing,
            firewall: FirewallProbeState::Active("firewalld (active)".to_string()),
            luks: LuksProbeState::Detected(vec!["luks-root".to_string()]),
            feed_mtime: Some(now - ChronoDuration::days(1)),
            running_kernel: Some("6.12.10-200.fc41.x86_64".to_string()),
            boot_kernels: Some(vec![
                "6.12.9-200.fc41.x86_64".to_string(),
                "6.12.10-200.fc41.x86_64".to_string(),
            ]),
        });
        let recent_run = AuditRunDto {
            id: "r1".to_string(),
            tool: "lynis".to_string(),
            started_at: now - ChronoDuration::days(2),
            finished_at: now - ChronoDuration::days(2),
            status: "clean".to_string(),
            exit_code: Some(0),
            warnings_count: 0,
            score: Some(80),
            summary: "ok".to_string(),
            details: serde_json::Value::Null,
            dry_run: true,
        };
        let coord_ok = AuditCoordinator::with_probes(
            Arc::new(MapBinaryLocator(HashMap::new())),
            healthy_probe,
        );
        let res_ok = coord_ok.evaluate_hygiene_checks(
            now,
            &cfg,
            Path::new("/var/lib/aegis/feeds"),
            Path::new("/var/lib/aegis/feeds/yara"),
            None,
            &[recent_run],
        );
        assert_eq!(res_ok.checks.len(), 6);
        for c in &res_ok.checks {
            assert_eq!(c.status, "pass", "expected pass for {}", c.id);
            let combined = format!("{} {} {}", c.title, c.summary, c.recommendation).to_ascii_lowercase();
            assert!(
                !combined.contains("rotate password") && !combined.contains("change your password"),
                "must not nag for periodic password rotation: {:?}",
                c
            );
        }

        // Case 2: Degraded host -> SELinux permissive (fail), firewall inactive (fail),
        //         no LUKS (warn), stale feeds (warn), no audit runs (warn), newer kernel installed (warn).
        let degraded_probe = Arc::new(MockHygieneProbe {
            selinux: SelinuxProbeState::Permissive,
            firewall: FirewallProbeState::Inactive,
            luks: LuksProbeState::NotDetected,
            feed_mtime: Some(now - ChronoDuration::days(20)),
            running_kernel: Some("6.12.9-200.fc41.x86_64".to_string()),
            boot_kernels: Some(vec![
                "6.12.9-200.fc41.x86_64".to_string(),
                "6.12.10-200.fc41.x86_64".to_string(),
            ]),
        });
        let coord_bad = AuditCoordinator::with_probes(
            Arc::new(MapBinaryLocator(HashMap::new())),
            degraded_probe,
        );
        let res_bad = coord_bad.evaluate_hygiene_checks(
            now,
            &cfg,
            Path::new("/var/lib/aegis/feeds"),
            Path::new("/var/lib/aegis/feeds/yara"),
            None,
            &[],
        );
        let by_id: HashMap<&str, &str> = res_bad
            .checks
            .iter()
            .map(|c| (c.id.as_str(), c.status.as_str()))
            .collect();
        assert_eq!(by_id["selinux_enforcing"], "fail");
        assert_eq!(by_id["firewall_active"], "fail");
        assert_eq!(by_id["disk_encryption_luks"], "warn");
        assert_eq!(by_id["threat_feeds_fresh"], "warn");
        assert_eq!(by_id["audit_recency"], "warn");
        assert_eq!(by_id["kernel_reboot_pending"], "warn");

        // Case 3: RealHygieneProbe::newest_feed_mtime succeeds when `feeds/network/` has files
        //         even when `feeds/yara/` does NOT exist yet (Adjustment 4).
        let tmp = std::env::temp_dir().join(format!("aegis_hygiene_feeds_{}", Uuid::new_v4()));
        let net_dir = tmp.join("network");
        fs::create_dir_all(&net_dir).unwrap();
        fs::write(net_dir.join("feodo_ipblocklist.txt"), "198.51.100.1\n").unwrap();
        let real_probe = RealHygieneProbe;
        let mtime = real_probe.newest_feed_mtime(&tmp, &tmp.join("yara_missing"));
        assert!(
            mtime.is_some(),
            "newest_feed_mtime must succeed when network feeds exist without yara/"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_chkrootkit_locator_skips_consolehelper_picks_newest_lib_dir_and_sets_cwd() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("aegis_chkrootkit_root_{}", Uuid::new_v4()));
        let usr_bin = root.join("usr/bin");
        let usr_sbin = root.join("usr/sbin");
        let usr_lib64 = root.join("usr/lib64");
        fs::create_dir_all(&usr_bin).unwrap();
        fs::create_dir_all(&usr_sbin).unwrap();
        fs::create_dir_all(&usr_lib64).unwrap();

        // Fedora consolehelper target + /usr/{sbin,bin}/chkrootkit symlinks to it.
        let consolehelper = usr_bin.join("consolehelper");
        fs::write(&consolehelper, "#!/usr/bin/python3\nimport sys\nsys.exit(255)\n").unwrap();
        fs::set_permissions(&consolehelper, fs::Permissions::from_mode(0o755)).unwrap();
        symlink("../bin/consolehelper", usr_sbin.join("chkrootkit")).unwrap();
        symlink("consolehelper", usr_bin.join("chkrootkit")).unwrap();

        // Older valid version (0.57)
        let dir_057 = usr_lib64.join("chkrootkit-0.57");
        fs::create_dir_all(&dir_057).unwrap();
        fs::set_permissions(&dir_057, fs::Permissions::from_mode(0o755)).unwrap();
        let bin_057 = dir_057.join("chkrootkit");
        fs::write(&bin_057, "#!/bin/sh\necho old\n").unwrap();
        fs::set_permissions(&bin_057, fs::Permissions::from_mode(0o755)).unwrap();

        // Higher-numbered world-writable directory (0.59) -> MUST be refused!
        let dir_059_bad = usr_lib64.join("chkrootkit-0.59");
        fs::create_dir_all(&dir_059_bad).unwrap();
        let bin_059_bad = dir_059_bad.join("chkrootkit");
        fs::write(&bin_059_bad, "#!/bin/sh\necho bad\n").unwrap();
        fs::set_permissions(&bin_059_bad, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir_059_bad, fs::Permissions::from_mode(0o777)).unwrap();

        // Higher-numbered symlinked directory (0.60) -> MUST be refused!
        symlink(&dir_057, usr_lib64.join("chkrootkit-0.60")).unwrap();

        // Higher-numbered valid dir with symlinked binary (0.61) -> MUST be refused!
        let dir_061_symbin = usr_lib64.join("chkrootkit-0.61");
        fs::create_dir_all(&dir_061_symbin).unwrap();
        fs::set_permissions(&dir_061_symbin, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&bin_057, dir_061_symbin.join("chkrootkit")).unwrap();

        // Newest SAFE version (0.58) with sibling `./chkproc` helper and strict env/cwd checks.
        let dir_058 = usr_lib64.join("chkrootkit-0.58");
        fs::create_dir_all(&dir_058).unwrap();
        fs::set_permissions(&dir_058, fs::Permissions::from_mode(0o755)).unwrap();
        let helper_chkproc = dir_058.join("chkproc");
        fs::write(&helper_chkproc, "#!/usr/bin/python3\nprint('chkproc ok')\n").unwrap();
        fs::set_permissions(&helper_chkproc, fs::Permissions::from_mode(0o755)).unwrap();

        let bin_058 = dir_058.join("chkrootkit");
        fs::write(
            &bin_058,
            r#"#!/usr/bin/python3
import os, subprocess, sys
assert os.environ.get("LC_ALL") == "C", os.environ
assert os.environ.get("LANG") == "C", os.environ
assert os.environ.get("TERM") == "dumb", os.environ
cwd = os.getcwd()
assert cwd.endswith("chkrootkit-0.58"), cwd
path_env = os.environ.get("PATH", "")
assert path_env.startswith("/usr/sbin:/usr/bin:/sbin:/bin:"), path_env
assert path_env.endswith(cwd), path_env
out = subprocess.check_output(["./chkproc"], text=True).strip()
assert out == "chkproc ok", out
print("nothing found")
sys.exit(0)
"#,
        )
        .unwrap();
        fs::set_permissions(&bin_058, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Locator must skip consolehelper, world-writable 0.59, symlink dir 0.60, symlink bin 0.61, and pick 0.58.
        let located = locate_tool_in_root(AuditTool::Chkrootkit, &root, false)
            .expect("must locate safe chkrootkit-0.58");
        assert_eq!(located, fs::canonicalize(&bin_058).unwrap());

        // 2. Executing via AuditCoordinator runs with current_dir = chkrootkit-0.58 and sanitized env.
        let mut map = HashMap::new();
        map.insert(AuditTool::Chkrootkit, located);
        let coord = AuditCoordinator::with_probes(
            Arc::new(MapBinaryLocator(map)),
            Arc::new(RealHygieneProbe),
        );
        let (dto, _) = coord.execute_tool_blocking(AuditTool::Chkrootkit, &AuditConfig::default(), true);
        assert_eq!(dto.status, "clean", "summary={}", dto.summary);
        assert_eq!(dto.exit_code, Some(0));

        let _ = fs::remove_dir_all(&root);
    }
}

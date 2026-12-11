//! Unix domain socket server with `SO_PEERCRED` authentication and JSON-lines protocol.

use crate::net_clients;
use crate::polkit;
use crate::quarantine::{self, QuarantineOutcome};
use crate::state::DaemonState;
use aegis_common::event::{AegisEvent, EventSource, Severity};
use aegis_common::ipc::{IpcPayload, IpcRequest, IpcResponse, UnifiedReportDto};
use anyhow::{Context, Result};
use chrono::Utc;
use nix::unistd::{chown, getgrouplist, Group, Uid, User};
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

const MAX_IPC_LINE_BYTES: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerRole {
    Root,
    DnsDaemon,
    GroupMember,
    Unauthorized,
}

#[derive(Debug, Clone, Copy)]
struct PeerIdentity {
    role: PeerRole,
    uid: u32,
    pid: u32,
    /// Verified `/proc/<pid>/stat` start ticks captured immediately at `SO_PEERCRED` time.
    start_ticks: Option<u64>,
}

/// Binds `/run/aegis/aegis.sock`, configures permissions, and serves IPC clients until shutdown.
pub async fn run_ipc_server(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (socket_path, control_group) = {
        let cfg = state
        .config
        .read()
        .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        (cfg.ipc.socket_path.clone(), cfg.ipc.control_group.clone())
    };

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create socket directory {}", parent.display())
        })?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o750)).with_context(|| {
            format!("failed to set permissions on {}", parent.display())
        })?;
        apply_group_ownership(parent, &control_group);
    }

    if socket_path.exists() {
        fs::remove_file(&socket_path).with_context(|| {
            format!("failed to remove stale socket {}", socket_path.display())
        })?;
    }

    let listener = UnixListener::bind(&socket_path)
    .with_context(|| format!("failed to bind Unix socket at {}", socket_path.display()))?;

    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660)).with_context(|| {
        format!(
            "failed to set 0660 permissions on {}",
            socket_path.display()
        )
    })?;
    if !apply_group_ownership(&socket_path, &control_group) {
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).ok();
    }

    info!(
        socket = %socket_path.display(),
          control_group = %control_group,
          "IPC server listening"
    );

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let peer_state = Arc::clone(&state);
                        let shutdown_clone = shutdown_rx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_client(stream, peer_state, shutdown_clone).await {
                                debug!(error = %err, "IPC client session ended");
                            }
                        });
                    }
                    Err(err) => {
                        error!(error = %err, "failed to accept connection on IPC socket");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                info!("shutting down IPC server");
                break;
            }
        }
    }

    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }

    Ok(())
}

fn apply_group_ownership(path: &Path, group_name: &str) -> bool {
    match Group::from_name(group_name) {
        Ok(Some(group)) => {
            if let Err(err) = chown(path, Some(Uid::from_raw(0)), Some(group.gid)) {
                warn!(
                    path = %path.display(),
                      group = group_name,
                      error = %err,
                      "failed to chown path to control group"
                );
                false
            } else {
                true
            }
        }
        Ok(None) => {
            warn!(
                group = group_name,
                path = %path.display(),
                  "configured control_group does not exist in /etc/group; restricting socket to root only"
            );
            false
        }
        Err(err) => {
            warn!(
                group = group_name,
                error = %err,
                "failed to query /etc/group for control_group"
            );
            false
        }
    }
}

/// Resolves the `aegis-dnsd` system user UID dynamically so creating the user after daemon start works cleanly.
fn lookup_dnsd_uid() -> Option<u32> {
    User::from_name("aegis-dnsd")
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw())
}

/// Pure peer-role classification helper (injectable `dnsd_uid` for offline tests).
///
/// Precedence:
/// 1. Invalid PID (`<= 0`) -> `Unauthorized`
/// 2. `uid == 0` -> `Root`
/// 3. `Some(uid) == dnsd_uid` -> `DnsDaemon` (MUST precede `GroupMember` because
///    `aegis-dnsd` uses `SupplementaryGroups=aegis` to reach `/run/aegis/aegis.sock`)
/// 4. Member of `control_group` -> `GroupMember`
/// 5. Otherwise -> `Unauthorized`
pub(crate) fn classify_peer_role(
    uid: u32,
    raw_pid: i32,
    dnsd_uid: Option<u32>,
    is_group_member: bool,
) -> PeerRole {
    if raw_pid <= 0 {
        return PeerRole::Unauthorized;
    }
    if uid == 0 {
        return PeerRole::Root;
    }
    if let Some(expected_dnsd_uid) = dnsd_uid {
        if uid == expected_dnsd_uid {
            return PeerRole::DnsDaemon;
        }
    }
    if is_group_member {
        return PeerRole::GroupMember;
    }
    PeerRole::Unauthorized
}

fn authenticate_peer(stream: &UnixStream, control_group: &str) -> Result<PeerIdentity> {
    authenticate_peer_with_dnsd_uid(stream, control_group, lookup_dnsd_uid())
}

fn authenticate_peer_with_dnsd_uid(
    stream: &UnixStream,
    control_group: &str,
    dnsd_uid: Option<u32>,
) -> Result<PeerIdentity> {
    let cred = stream
        .peer_cred()
        .context("failed to read SO_PEERCRED from Unix socket")?;
    let uid = cred.uid();
    let gid = cred.gid();
    let raw_pid = cred.pid().unwrap_or(0);
    if raw_pid <= 0 {
        return Ok(PeerIdentity {
            role: PeerRole::Unauthorized,
            uid,
            pid: 0,
            start_ticks: None,
        });
    }
    let pid = raw_pid as u32;

    // Fast path for Root and DnsDaemon before any group lookup so `aegis-dnsd`
    // (which carries `SupplementaryGroups=aegis`) is NEVER elevated to `GroupMember`.
    let pre_role = classify_peer_role(uid, raw_pid, dnsd_uid, false);
    if matches!(pre_role, PeerRole::Root | PeerRole::DnsDaemon) {
        return Ok(PeerIdentity {
            role: pre_role,
            uid,
            pid,
            start_ticks: None,
        });
    }

    let mut is_group_member = false;
    if let Ok(Some(target_grp)) = Group::from_name(control_group) {
        if gid == target_grp.gid.as_raw() {
            is_group_member = true;
        } else if let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) {
            if let Ok(c_user) = CString::new(user.name.as_str()) {
                if let Ok(groups) = getgrouplist(&c_user, user.gid) {
                    if groups.contains(&target_grp.gid) {
                        is_group_member = true;
                    }
                }
            }
        }
    }

    let role = classify_peer_role(uid, raw_pid, dnsd_uid, is_group_member);
    if role == PeerRole::GroupMember {
        // Capture verified `/proc/<pid>/stat` start ticks + UID match immediately while
        // the peer still holds the Unix socket connection open.
        let start_ticks = polkit::read_proc_start_ticks_verified(raw_pid, uid).ok();
        return Ok(PeerIdentity {
            role,
            uid,
            pid,
            start_ticks,
        });
    }

    Ok(PeerIdentity {
        role: PeerRole::Unauthorized,
        uid,
        pid,
        start_ticks: None,
    })
}

/// Pure 4-tier authorization gate enforced for every IPC request:
/// 0. `DnsDaemon`: strictly allowlisted to `IpcRequest::ReportDnsEvent` ONLY.
///    `ReportDnsEvent` is allowed ONLY for `DnsDaemon` or `Root` (never `GroupMember`).
/// 1. Read-only (`is_read_only`): `Root` and `GroupMember` without Polkit.
/// 2. Restrictive (`is_restrictive_group_action`): `Root` and `GroupMember` without Polkit.
/// 3. Permissive (`polkit_action_id`): `Root` directly; `GroupMember` MUST pass Polkit
///    `auth_admin_keep` bound to verified `(pid, start_ticks, uid)`.
pub(crate) fn authorize_ipc_request_with_polkit<F>(
    req: &IpcRequest,
    role: PeerRole,
    uid: u32,
    pid: u32,
    start_ticks: Option<u64>,
    control_group: &str,
    polkit_checker: F,
) -> std::result::Result<(), String>
where
    F: FnOnce(u32, u64, u32, &str) -> Result<()>,
{
    if role == PeerRole::Unauthorized {
        return Err(format!(
            "permission denied: UID {} is neither root nor a member of group '{}'",
            uid, control_group
        ));
    }

    if role == PeerRole::DnsDaemon {
        return if req.is_dns_daemon_report() {
            Ok(())
        } else {
            Err("permission denied: aegis-dnsd peer is restricted to report_dns_event only".to_string())
        };
    }

    if req.is_dns_daemon_report() {
        return if role == PeerRole::Root {
            Ok(())
        } else {
            Err("permission denied: report_dns_event is restricted to aegis-dnsd or root".to_string())
        };
    }

    if req.is_read_only() || req.is_restrictive_group_action() {
        return Ok(());
    }

    if let Some(action_id) = req.polkit_action_id() {
        if role == PeerRole::Root {
            if !polkit::is_allowed_polkit_action(action_id) {
                return Err(format!(
                    "permission denied: unknown Polkit action '{}'",
                    action_id
                ));
            }
            return Ok(());
        }
        let ticks = start_ticks.ok_or_else(|| {
            format!(
                "permission denied: failed to verify caller PID {} start-time for Polkit action '{}'",
                pid, action_id
            )
        })?;
        return polkit_checker(pid, ticks, uid, action_id)
            .map_err(|err| format!("permission denied: {:#}", err));
    }

    Err("permission denied: unclassified IPC request".to_string())
}

async fn handle_client(
    stream: UnixStream,
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let control_group = {
        let cfg = state
            .config
            .read()
            .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        cfg.ipc.control_group.clone()
    };

    let peer = authenticate_peer(&stream, &control_group)?;
    let (read_half, mut write_half) = stream.into_split();

    if peer.role == PeerRole::Unauthorized {
        warn!(uid = peer.uid, pid = peer.pid, "rejected unauthorized IPC connection");
        let resp = IpcResponse::Error {
            message: format!(
                "permission denied: UID {} is neither root nor a member of group '{}'",
                peer.uid, control_group
            ),
        };
        send_json_line(&mut write_half, &resp).await?;
        return Ok(());
    }

    let mut limited_reader = BufReader::new(read_half.take(MAX_IPC_LINE_BYTES));
    let mut line = String::new();
    let bytes_read = limited_reader.read_line(&mut line).await?;
    if bytes_read == 0 {
        return Ok(());
    }

    let req: IpcRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(err) => {
            let resp = IpcResponse::Error {
                message: format!("invalid IPC JSON request: {}", err),
            };
            send_json_line(&mut write_half, &resp).await?;
            return Ok(());
        }
    };

    if matches!(req, IpcRequest::SubscribeEvents) {
        if peer.role == PeerRole::DnsDaemon {
            let resp = IpcResponse::Error {
                message: "permission denied: aegis-dnsd peer is restricted to report_dns_event only"
                    .to_string(),
            };
            send_json_line(&mut write_half, &resp).await?;
            return Ok(());
        }
        let mut event_rx = state.event_tx.subscribe();
        let initial = IpcResponse::Ok {
            message: "subscribed to live event stream (read-only)".to_string(),
            data: None,
        };
        send_json_line(&mut write_half, &initial).await?;

        loop {
            tokio::select! {
                recv_res = event_rx.recv() => {
                    match recv_res {
                        Ok(event) => {
                            let item = IpcResponse::StreamEvent { event };
                            if send_json_line(&mut write_half, &item).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            state
                                .ipc_stream_lagged_events
                                .fetch_add(skipped, std::sync::atomic::Ordering::Relaxed);
                            warn!(uid = peer.uid, pid = peer.pid, skipped, "IPC event stream subscriber lagged");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = shutdown_rx.changed() => break,
            }
        }
        return Ok(());
    }

    let exec_state = Arc::clone(&state);
    let auth_group = control_group.clone();
    let response = tokio::task::spawn_blocking(move || {
        if let Err(msg) = authorize_ipc_request_with_polkit(
            &req,
            peer.role,
            peer.uid,
            peer.pid,
            peer.start_ticks,
            &auth_group,
            polkit::authorize_polkit_action_with_ticks,
        ) {
            warn!(
                uid = peer.uid,
                pid = peer.pid,
                ?req,
                reason = %msg,
                "rejected unauthorized IPC request"
            );
            return IpcResponse::Error { message: msg };
        }
        execute_request(req, &exec_state, peer.uid, peer.pid as i32)
    })
    .await
    .unwrap_or_else(|err| IpcResponse::Error {
        message: format!("internal task join error: {}", err),
    });

    send_json_line(&mut write_half, &response).await?;
    Ok(())
}

fn execute_request(req: IpcRequest, state: &Arc<DaemonState>, uid: u32, pid: i32) -> IpcResponse {
    match req {
        IpcRequest::Status => match state.status_snapshot() {
            Ok(status) => IpcResponse::Ok {
                message: "aegisd is running".to_string(),
                data: Some(IpcPayload::DaemonStatus(status)),
            },
            Err(err) => IpcResponse::Error {
                message: format!("failed to gather status: {}", err),
            },
        },

        IpcRequest::ListEvents { limit } => {
            let capped = limit.clamp(1, 500);
            match state.get_recent_events(capped) {
                Ok(events) => IpcResponse::Ok {
                    message: format!("fetched {} event(s)", events.len()),
                    data: Some(IpcPayload::Events { events }),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to list events: {}", err),
                },
            }
        }

        IpcRequest::SubscribeEvents => IpcResponse::Error {
            message: "internal routing error for SubscribeEvents".to_string(),
        },

        IpcRequest::Scan { path } => {
            if !path.exists() {
                return IpcResponse::Error {
                    message: format!("scan target does not exist: {}", path.display()),
                };
            }

            let report = state.scanner.scan_path_tree(&path, state, "aegisctl");
            let msg = format!(
                "scanned {} files ({} skipped) in {}ms: {} detections",
                              report.files_scanned,
                              report.files_skipped,
                              report.duration_ms,
                              report.detections.len()
            );

            IpcResponse::Ok {
                message: msg,
                data: Some(IpcPayload::ScanResult(report)),
            }
        }

        IpcRequest::QuarantineList => {
            let res = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))
            .and_then(|db| db.list_quarantine());

            match res {
                Ok(entries) => IpcResponse::Ok {
                    message: format!("{} quarantine entries", entries.len()),
                    data: Some(IpcPayload::QuarantineEntries { entries }),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to list quarantine: {}", err),
                },
            }
        }

        IpcRequest::QuarantineRestore { id } => {
            match quarantine::restore_quarantined_file(state, &id) {
                Ok(entry) => IpcResponse::Ok {
                    message: format!("restored {} to {}", entry.id, entry.original_path),
                    data: Some(IpcPayload::QuarantineEntries {
                        entries: vec![entry],
                    }),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to restore quarantine entry '{}': {:#}", id, err),
                },
            }
        }

        IpcRequest::AllowList => {
            let res = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))
            .and_then(|db| db.list_allowlist());

            match res {
                Ok(entries) => IpcResponse::Ok {
                    message: format!("{} allowlist entries", entries.len()),
                    data: Some(IpcPayload::AllowEntries { entries }),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to list allowlist: {}", err),
                },
            }
        }

        IpcRequest::AllowAdd {
            kind,
            value,
            comment,
        } => {
            let res = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))
            .and_then(|db| db.add_allowlist(kind, &value, &comment));

            match res {
                Ok(()) => {
                    state.refresh_allowlist_snapshot();
                    state.publish_event(AegisEvent::new(
                        EventSource::Core,
                        Severity::Info,
                        Some(pid as u32),
                                                        Some("aegisctl".to_string()),
                                                        format!("Added {} allowlist entry: {}", kind.as_str(), value),
                                                            serde_json::json!({
                                                                "kind": kind.as_str(),
                                                                              "value": value,
                                                                              "comment": comment,
                                                                              "uid": uid
                                                            }),
                    ));
                    IpcResponse::Ok {
                        message: format!("added {} '{}' to allowlist", kind.as_str(), value),
                        data: None,
                    }
                }
                Err(err) => IpcResponse::Error {
                    message: format!("failed to add allowlist entry: {}", err),
                },
            }
        }

        IpcRequest::AllowRemove { value } => {
            let remove_res = {
                let db = match state.db.lock() {
                    Ok(d) => d,
                    Err(_) => {
                        return IpcResponse::Error {
                            message: "db lock poisoned".to_string(),
                        }
                    }
                };
                db.remove_allowlist(&value)
            };
            match remove_res {
                Ok(count) if count > 0 => {
                    state.refresh_allowlist_snapshot();
                    IpcResponse::Ok {
                        message: format!("removed '{}' from allowlist", value),
                        data: None,
                    }
                }
                Ok(_) => IpcResponse::Error {
                    message: format!("value '{}' not found in allowlist", value),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to remove from allowlist: {}", err),
                },
            }
        }
        IpcRequest::RulesReload => match state.reload_config() {
            Ok((behavior_loaded, yara_loaded)) => {
                state.publish_event(AegisEvent::new(
                    EventSource::Core,
                    Severity::Info,
                    None, // Fixed: Removed peer.pid dependency
                    Some("aegisctl".to_string()),
                                                    format!(
                                                        "Reloaded Aegis rules ({} behavior rules, {} YARA files)",
                                                            behavior_loaded, yara_loaded
                                                    ),
                                                    serde_json::json!({
                                                        "behavior_rules_loaded": behavior_loaded,
                                                        "yara_files_loaded": yara_loaded
                                                    }), // Fixed: Removed peer.uid dependency
                ));
                IpcResponse::Ok {
                    message: format!(
                        "reloaded configuration ({} behavior rule(s), {} YARA file(s) active)",
                                     behavior_loaded, yara_loaded
                    ),
                    data: None,
                }
            }
            Err(err) => IpcResponse::Error {
                message: format!(
                    "rule reload rejected (kept existing active rules): {:#}",
                                 err
                ),
            },
        },

        IpcRequest::RulesTest { path } => {
            let res = state
            .behavior
            .read()
            .map_err(|_| anyhow::anyhow!("behavior engine lock poisoned"))
            .and_then(|eng| eng.replay_jsonl_file(&path));

            match res {
                Ok(report) => IpcResponse::Ok {
                    message: format!(
                        "replayed {} event(s) against {} behavior rule(s): {} hit(s)",
                                     report.events_processed,
                                     report.rules_evaluated,
                                     report.hits.len()
                    ),
                    data: Some(IpcPayload::RuleTestReport(report)),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("rules test failed: {:#}", err),
                },
            }
        }

        IpcRequest::RulesExplain { alert_id } => match state.explain_alert(&alert_id) {
            Ok(Some(explanation)) => IpcResponse::Ok {
                message: format!("explained behavior alert {}", alert_id),
                data: Some(IpcPayload::AlertExplanation(explanation)),
            },
            Ok(None) => IpcResponse::Error {
                message: format!("behavior alert '{}' not found in memory or SQLite", alert_id),
            },
            Err(err) => IpcResponse::Error {
                message: format!("failed to explain alert '{}': {:#}", alert_id, err),
            },
        },

        IpcRequest::RulesStats => {
            match state.behavior.read() {
                Ok(eng) => {
                    let report = eng.stats_snapshot();
                    IpcResponse::Ok {
                        message: format!("fetched statistics for {} behavior rule(s)", report.rules.len()),
                        data: Some(IpcPayload::RuleStatsReport(report)),
                    }
                }
                Err(_) => IpcResponse::Error {
                    message: "behavior engine lock poisoned".to_string(),
                },
            }
        }

        IpcRequest::QuarantineFile {
            path,
            reason,
            rule_or_alert_id,
        } => match quarantine::quarantine_file(state, &path, &reason, rule_or_alert_id.as_deref()) {
            Ok(QuarantineOutcome::Quarantined(entry)) => IpcResponse::Ok {
                message: format!(
                    "quarantined '{}' (id={}, sha256={})",
                    entry.original_path, entry.id, entry.sha256
                ),
                data: Some(IpcPayload::QuarantineEntries {
                    entries: vec![entry],
                }),
            },
            Ok(QuarantineOutcome::DryRunWouldQuarantine(entry)) => IpcResponse::Ok {
                message: format!(
                    "[dry-run] would quarantine '{}' (sha256={})",
                    entry.original_path, entry.sha256
                ),
                data: Some(IpcPayload::QuarantineEntries {
                    entries: vec![entry],
                }),
            },
            Ok(QuarantineOutcome::ProtectedCreatedFinding(finding)) => IpcResponse::Ok {
                message: format!(
                    "refused to quarantine protected/RPM/allowlisted file (finding id={}): {}",
                    finding.id, finding.title
                ),
                data: None,
            },
            Err(err) => IpcResponse::Error {
                message: format!("quarantine failed for '{}': {:#}", path.display(), err),
            },
        },

        IpcRequest::RuleDisable { .. } => IpcResponse::Error {
            message: "command 'rule_disable' is not implemented".to_string(),
        },

        IpcRequest::RuleEnable { .. } => IpcResponse::Error {
            message: "command 'rule_enable' is not implemented".to_string(),
        },

        IpcRequest::TreeList => {
            let trees = state.list_suspended_trees();
            IpcResponse::Ok {
                message: format!("{} suspended process tree(s)", trees.len()),
                data: Some(IpcPayload::SuspendedTrees { trees }),
            }
        }

        IpcRequest::TreeKill { tree_id } => match state.kill_suspended_tree(tree_id, uid, pid) {
            Ok(report) => IpcResponse::Ok {
                message: report.message,
                data: None,
            },
            Err(err) => IpcResponse::Error {
                message: format!("failed to kill tree {}: {:#}", tree_id, err),
            },
        },

        IpcRequest::TreeKeepSuspended { tree_id } => {
            match state.keep_tree_suspended(tree_id, uid, pid) {
                Ok(entry) => {
                    let prefix = if entry.dry_run { "[dry-run] " } else { "" };
                    IpcResponse::Ok {
                        message: format!(
                            "{}tree {} marked kept-suspended ({} process(es))",
                            prefix,
                            entry.tree_id,
                            entry.members.len()
                        ),
                        data: Some(IpcPayload::SuspendedTrees { trees: vec![entry] }),
                    }
                }
                Err(err) => IpcResponse::Error {
                    message: format!("failed to mark tree {} kept-suspended: {:#}", tree_id, err),
                },
            }
        }

        IpcRequest::TreeResume { tree_id } => match state.resume_suspended_tree(tree_id, uid, pid) {
            Ok(report) => IpcResponse::Ok {
                message: report.message,
                data: None,
            },
            Err(err) => IpcResponse::Error {
                message: format!("failed to resume tree {}: {:#}", tree_id, err),
            },
        },

        IpcRequest::NetBlockIp {
            ip,
            timeout_secs,
            reason,
        } => {
            let dry_run = state
                .config
                .read()
                .map(|c| c.general.is_dry_run())
                .unwrap_or(true);
            match net_clients::request_block_ip(&ip, timeout_secs, &reason, dry_run) {
                Ok((message, entries)) => {
                    let display_msg = if dry_run {
                        format!("[dry-run] {}", message)
                    } else {
                        message.clone()
                    };
                    let summary = if dry_run {
                        format!("[dry-run] Network IP block: {}", message)
                    } else {
                        format!("Network IP block: {}", message)
                    };
                    state.publish_event(AegisEvent::new(
                        EventSource::NetworkDefense,
                        Severity::High,
                        Some(pid as u32),
                        Some("aegisctl".to_string()),
                        summary,
                        serde_json::json!({
                            "action": "net_block_ip",
                            "ip": ip,
                            "timeout_secs": timeout_secs,
                            "reason": reason,
                            "dry_run": dry_run,
                            "uid": uid,
                            "netd_message": message,
                        }),
                    ));
                    IpcResponse::Ok {
                        message: display_msg,
                        data: Some(IpcPayload::BlockedIps { entries }),
                    }
                }
                Err(err) => IpcResponse::Error {
                    message: format!("failed to block IP '{}': {:#}", ip, err),
                },
            }
        }

        IpcRequest::NetUnblockIp { ip } => {
            let dry_run = state
                .config
                .read()
                .map(|c| c.general.is_dry_run())
                .unwrap_or(true);
            match net_clients::request_unblock_ip(&ip, dry_run) {
                Ok(message) => {
                    let display_msg = if dry_run {
                        format!("[dry-run] {}", message)
                    } else {
                        message.clone()
                    };
                    let summary = if dry_run {
                        format!("[dry-run] Network IP unblock: {}", message)
                    } else {
                        format!("Network IP unblock: {}", message)
                    };
                    state.publish_event(AegisEvent::new(
                        EventSource::NetworkDefense,
                        Severity::Info,
                        Some(pid as u32),
                        Some("aegisctl".to_string()),
                        summary,
                        serde_json::json!({
                            "action": "net_unblock_ip",
                            "ip": ip,
                            "dry_run": dry_run,
                            "uid": uid,
                            "netd_message": message,
                        }),
                    ));
                    IpcResponse::Ok {
                        message: display_msg,
                        data: None,
                    }
                }
                Err(err) => IpcResponse::Error {
                    message: format!("failed to unblock IP '{}': {:#}", ip, err),
                },
            }
        }

        IpcRequest::NetListBlocked => match net_clients::request_list_blocked() {
            Ok(entries) => IpcResponse::Ok {
                message: format!("{} active blocked IP(s)", entries.len()),
                data: Some(IpcPayload::BlockedIps { entries }),
            },
            Err(err) => IpcResponse::Error {
                message: format!("failed to list blocked IPs: {:#}", err),
            },
        },

        IpcRequest::ReportDnsEvent {
            domain,
            qtype,
            action,
            reason,
            matched_rule,
            dry_run,
            client_ip,
        } => {
            let clean_domain = sanitize_ipc_field(&domain, 253);
            if clean_domain.is_empty() {
                return IpcResponse::Error {
                    message: "invalid report_dns_event: empty domain".to_string(),
                };
            }
            let clean_qtype = sanitize_ipc_field(&qtype, 16);
            let qtype_display = if clean_qtype.is_empty() {
                "UNKNOWN".to_string()
            } else {
                clean_qtype.to_ascii_uppercase()
            };
            let clean_reason = sanitize_ipc_field(&reason, 256);
            let clean_rule = matched_rule
                .as_deref()
                .map(|r| sanitize_ipc_field(r, 128))
                .filter(|r| !r.is_empty());
            let clean_client_ip = client_ip
                .as_deref()
                .map(|ip| sanitize_ipc_field(ip, 64))
                .filter(|ip| !ip.is_empty());

            let daemon_dry_run = state
                .config
                .read()
                .map(|c| c.general.is_dry_run())
                .unwrap_or(true);
            let effective_dry_run =
                dry_run || daemon_dry_run || matches!(action, aegis_common::ipc::DnsReportAction::WouldBlockDomain);
            let action_str = action.as_str();
            let rule_id = clean_rule
                .clone()
                .unwrap_or_else(|| action_str.to_string());

            let prefix = if effective_dry_run { "[dry-run] " } else { "" };
            let summary = format!(
                "{}DNS defense ({}): {} [{}] - {}",
                prefix,
                action_str,
                clean_domain,
                qtype_display,
                if clean_reason.is_empty() {
                    action_str
                } else {
                    clean_reason.as_str()
                }
            );

            state.publish_event(AegisEvent::new(
                EventSource::NetworkDefense,
                Severity::High,
                Some(pid as u32),
                Some("aegis-dnsd".to_string()),
                summary,
                serde_json::json!({
                    "action": action_str,
                    "rule_id": rule_id,
                    "domain": clean_domain,
                    "qtype": qtype_display,
                    "reason": clean_reason,
                    "matched_rule": clean_rule,
                    "client_ip": clean_client_ip,
                    "dry_run": effective_dry_run,
                    "reporter_uid": uid,
                    "schema": "aegisd_stage6a_report_dns_event_v1",
                }),
            ));

            IpcResponse::Ok {
                message: format!("recorded dns defense event for {}", clean_domain),
                data: None,
            }
        }

        IpcRequest::SnapshotList => {
            let dto = state.list_btrfs_snapshots();
            let msg = if dto.btrfs_available {
                format!(
                    "found {} Aegis Btrfs snapshot(s) in {}",
                    dto.snapshots.len(),
                    dto.snapshot_dir
                )
            } else {
                format!(
                    "Btrfs snapshots unavailable for {} ({} snapshot(s) listed)",
                    dto.source_subvol,
                    dto.snapshots.len()
                )
            };
            IpcResponse::Ok {
                message: msg,
                data: Some(IpcPayload::Snapshots(dto)),
            }
        }
        IpcRequest::SnapshotCreate { reason } => {
            match state.create_btrfs_snapshot_ipc(reason, uid, pid) {
                Ok(message) => IpcResponse::Ok {
                    message,
                    data: None,
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to create Btrfs snapshot: {:#}", err),
                },
            }
        }
        IpcRequest::SnapshotDelete { name } => {
            match state.delete_btrfs_snapshot_ipc(&name, uid, pid) {
                Ok(message) => IpcResponse::Ok {
                    message,
                    data: None,
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to delete Btrfs snapshot: {:#}", err),
                },
            }
        }
        IpcRequest::SnapshotRestoreFile {
            snapshot_name,
            rel_path,
        } => match state.restore_file_from_btrfs_snapshot_ipc(&snapshot_name, &rel_path, uid, pid) {
            Ok(message) => IpcResponse::Ok {
                message,
                data: None,
            },
            Err(err) => IpcResponse::Error {
                message: format!("failed to restore file from Btrfs snapshot: {:#}", err),
            },
        },
        IpcRequest::SnapshotRollbackPlan { name } => {
            match state.rollback_plan_for_btrfs_snapshot(&name) {
                Ok(plan) => IpcResponse::Ok {
                    message: format!("generated read-only rollback plan for '{}'", name),
                    data: Some(IpcPayload::RollbackPlan(plan)),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to build rollback plan: {:#}", err),
                },
            }
        }
        IpcRequest::AuditStatus => match state.audit_status() {
            Ok(dto) => IpcResponse::Ok {
                message: format!(
                    "{} audit tool(s) running; {} latest tool run(s) recorded",
                    dto.running_tools.len(),
                    dto.latest_runs.len()
                ),
                data: Some(IpcPayload::AuditStatus(dto)),
            },
            Err(err) => IpcResponse::Error {
                message: format!("failed to query audit status: {:#}", err),
            },
        },
        IpcRequest::AuditHygiene => {
            // Executed inside handle_client's `tokio::task::spawn_blocking` pool so external
            // read-only probes never block the Tokio async runtime or hold SQLite locks.
            match state.evaluate_hygiene() {
                Ok(dto) => {
                    let pass_count = dto.checks.iter().filter(|c| c.status == "pass").count();
                    IpcResponse::Ok {
                        message: format!(
                            "evaluated {} security hygiene check(s) ({} passing)",
                            dto.checks.len(),
                            pass_count
                        ),
                        data: Some(IpcPayload::AuditHygiene(dto)),
                    }
                }
                Err(err) => IpcResponse::Error {
                    message: format!("failed to evaluate security hygiene: {:#}", err),
                },
            }
        }
        IpcRequest::AuditRun { tool } => match state.queue_audit_runs(tool, uid, pid) {
            Ok(queued) => {
                let prefix = if queued.dry_run { "[dry-run] " } else { "" };
                let msg = if queued.queued_tools.is_empty() && !queued.already_running.is_empty() {
                    format!(
                        "{}audit tool(s) already running: {}",
                        prefix,
                        queued.already_running.join(", ")
                    )
                } else if !queued.already_running.is_empty() {
                    format!(
                        "{}queued read-only audit tool(s): {} (already running: {})",
                        prefix,
                        queued.queued_tools.join(", "),
                        queued.already_running.join(", ")
                    )
                } else {
                    format!(
                        "{}queued read-only audit tool(s): {}",
                        prefix,
                        queued.queued_tools.join(", ")
                    )
                };
                IpcResponse::Ok {
                    message: msg,
                    data: Some(IpcPayload::AuditRunQueued(queued)),
                }
            }
            Err(err) => IpcResponse::Error {
                message: format!("failed to queue audit run: {:#}", err),
            },
        },
        IpcRequest::DbStatus => {
            let res = state
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("database lock poisoned"))
                .and_then(|db| db.db_status());
            match res {
                Ok(dto) => IpcResponse::Ok {
                    message: format!(
                        "SQLite DB {} ({} bytes, WAL {} bytes, freelist {} pages, auto_vacuum={})",
                        dto.db_path,
                        dto.db_size_bytes,
                        dto.wal_size_bytes,
                        dto.freelist_count,
                        dto.auto_vacuum_mode
                    ),
                    data: Some(IpcPayload::DbStatus(dto)),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("failed to query SQLite DB status: {:#}", err),
                },
            }
        }
        IpcRequest::DbVacuum => {
            // Executed inside handle_client's `tokio::task::spawn_blocking` pool.
            // Compacts Aegis's own internal SQLite telemetry DB (zero host/user mutation)
            // in both dry-run and enforce modes (Polkit-gated via `org.aegis.rules.manage`).
            let dry_run = state
                .config
                .read()
                .map(|c| c.general.is_dry_run())
                .unwrap_or(true);
            let res = state
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("database lock poisoned"))
                .and_then(|db| db.vacuum_and_enable_incremental(dry_run));
            match res {
                Ok(report) => {
                    let msg = format!(
                        "compacted SQLite DB {} ({} -> {} bytes, reclaimed {} bytes, freelist {} -> {}, auto_vacuum={})",
                        report.db_path,
                        report.size_bytes_before,
                        report.size_bytes_after,
                        report.reclaimed_bytes,
                        report.freelist_before,
                        report.freelist_after,
                        report.auto_vacuum_mode
                    );
                    state.publish_event(AegisEvent::new(
                        EventSource::Core,
                        Severity::Info,
                        Some(pid.max(0) as u32),
                        Some("aegisctl".to_string()),
                        format!("SQLite maintenance: {}", msg),
                        serde_json::json!({
                            "action": "db_vacuum",
                            "schema": crate::db::STAGE9A_TUNING_MARKER,
                            "db_path": report.db_path,
                            "size_bytes_before": report.size_bytes_before,
                            "size_bytes_after": report.size_bytes_after,
                            "reclaimed_bytes": report.reclaimed_bytes,
                            "freelist_before": report.freelist_before,
                            "freelist_after": report.freelist_after,
                            "auto_vacuum_mode": report.auto_vacuum_mode,
                            "dry_run": dry_run,
                            "uid": uid,
                        }),
                    ));
                    IpcResponse::Ok {
                        message: msg,
                        data: Some(IpcPayload::DbVacuum(report)),
                    }
                }
                Err(err) => IpcResponse::Error {
                    message: format!("failed to vacuum SQLite DB: {:#}", err),
                },
            }
        }
        IpcRequest::Update => {
            let feeds = state
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))
            .and_then(|db| db.list_feeds())
            .unwrap_or_default();

            IpcResponse::Ok {
                message: format!("{} feeds tracked", feeds.len()),
                data: Some(IpcPayload::FeedStatuses { feeds }),
            }
        }

        IpcRequest::Report => {
            // Executed inside handle_client's `tokio::task::spawn_blocking` pool.
            let status = match state.status_snapshot() {
                Ok(s) => s,
                Err(err) => {
                    return IpcResponse::Error {
                        message: format!("failed to build report status: {}", err),
                    }
                }
            };
            let recent_events = state.get_recent_events(25).unwrap_or_default();
            let db_res = (|| -> Result<(Vec<aegis_common::ipc::FeedStatusDto>, Vec<aegis_common::ipc::FindingEntryDto>, Vec<aegis_common::ipc::AuditRunDto>)> {
                let db = state
                    .db
                    .lock()
                    .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
                Ok((
                    db.list_feeds()?,
                    db.list_findings()?,
                    db.list_latest_audit_runs()?,
                ))
            })();
            match db_res {
                Ok((feeds, findings, audit_runs)) => {
                    // DB lock is released before running read-only host hygiene probes.
                    let hygiene = state.evaluate_hygiene_with_snapshot(&feeds, &audit_runs);
                    let report = UnifiedReportDto {
                        generated_at: Utc::now(),
                        status,
                        feeds,
                        findings,
                        recent_events,
                        audit_runs,
                        hygiene_checks: hygiene.checks,
                    };
                    IpcResponse::Ok {
                        message: "generated unified security report".to_string(),
                        data: Some(IpcPayload::Report(report)),
                    }
                }
                Err(err) => IpcResponse::Error {
                    message: format!("failed to generate report: {}", err),
                },
            }
        }
    }
}

fn sanitize_ipc_field(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_string()
}

async fn send_json_line(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    response: &IpcResponse,
) -> Result<()> {
    let mut payload = serde_json::to_string(response)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::ipc::AllowKind;
    use std::path::PathBuf;
    use std::process::Command;

    #[test]
    fn test_three_tier_ipc_auth_matrix() {
        let read_only_reqs: Vec<IpcRequest> = vec![
            IpcRequest::Status,
            IpcRequest::ListEvents { limit: 10 },
            IpcRequest::SubscribeEvents,
            IpcRequest::QuarantineList,
            IpcRequest::AllowList,
            IpcRequest::RulesTest {
                path: PathBuf::from("/tmp/events.jsonl"),
            },
            IpcRequest::RulesExplain {
                alert_id: "abc".to_string(),
            },
            IpcRequest::RulesStats,
            IpcRequest::TreeList,
            IpcRequest::NetListBlocked,
            IpcRequest::Update,
            IpcRequest::Report,
        ];

        let restrictive_reqs: Vec<IpcRequest> = vec![
            IpcRequest::Scan {
                path: PathBuf::from("/tmp/f"),
            },
            IpcRequest::RulesReload,
            IpcRequest::QuarantineFile {
                path: PathBuf::from("/tmp/evil"),
                reason: "malware".to_string(),
                rule_or_alert_id: None,
            },
            IpcRequest::TreeKill { tree_id: 100 },
            IpcRequest::TreeKeepSuspended { tree_id: 100 },
            IpcRequest::NetBlockIp {
                ip: "198.51.100.1".to_string(),
                timeout_secs: Some(60),
                reason: "c2".to_string(),
            },
        ];

        let permissive_reqs: Vec<(IpcRequest, &str)> = vec![
            (
                IpcRequest::AllowAdd {
                    kind: AllowKind::Path,
                    value: "/tmp/a".to_string(),
                    comment: "ok".to_string(),
                },
                "org.aegis.allow.manage",
            ),
            (
                IpcRequest::AllowRemove {
                    value: "/tmp/a".to_string(),
                },
                "org.aegis.allow.manage",
            ),
            (
                IpcRequest::QuarantineRestore {
                    id: "q1".to_string(),
                },
                "org.aegis.quarantine.restore",
            ),
            (
                IpcRequest::TreeResume { tree_id: 100 },
                "org.aegis.process.resume",
            ),
            (
                IpcRequest::RuleDisable {
                    rule_id: "r1".to_string(),
                },
                "org.aegis.rules.manage",
            ),
            (
                IpcRequest::RuleEnable {
                    rule_id: "r1".to_string(),
                },
                "org.aegis.rules.manage",
            ),
            (
                IpcRequest::NetUnblockIp {
                    ip: "198.51.100.1".to_string(),
                },
                "org.aegis.rules.manage",
            ),
        ];

        // 1. Read-only & restrictive: Unauthorized denied; GroupMember & Root allowed WITHOUT Polkit.
        for req in read_only_reqs.iter().chain(restrictive_reqs.iter()) {
            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::Unauthorized,
                1001,
                500,
                Some(111),
                "aegis",
                |_, _, _, _| panic!("Polkit must not run for Unauthorized"),
            )
            .is_err());

            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::GroupMember,
                1000,
                500,
                Some(111),
                "aegis",
                |_, _, _, _| panic!("Polkit must not run for read-only or restrictive action"),
            )
            .is_ok());

            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::Root,
                0,
                500,
                None,
                "aegis",
                |_, _, _, _| panic!("Polkit must not run for Root"),
            )
            .is_ok());
        }

        // 2. Permissive: Unauthorized denied; Root allowed directly; GroupMember ALWAYS requires Polkit.
        for (req, expected_action) in &permissive_reqs {
            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::Unauthorized,
                1001,
                500,
                Some(111),
                "aegis",
                |_, _, _, _| Ok(()),
            )
            .is_err());

            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::Root,
                0,
                500,
                None,
                "aegis",
                |_, _, _, _| panic!("Root must bypass Polkit"),
            )
            .is_ok());

            // Missing verified start_ticks fails closed for GroupMember.
            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::GroupMember,
                1000,
                500,
                None,
                "aegis",
                |_, _, _, _| Ok(()),
            )
            .is_err());

            // Polkit allow succeeds with exact expected action ID and verified ticks.
            let mut seen_action = String::new();
            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::GroupMember,
                1000,
                500,
                Some(99999),
                "aegis",
                |pid, ticks, uid, action| {
                    assert_eq!(pid, 500);
                    assert_eq!(ticks, 99999);
                    assert_eq!(uid, 1000);
                    seen_action = action.to_string();
                    Ok(())
                },
            )
            .is_ok());
            assert_eq!(seen_action, *expected_action);

            // Polkit deny rejects GroupMember.
            assert!(authorize_ipc_request_with_polkit(
                req,
                PeerRole::GroupMember,
                1000,
                500,
                Some(99999),
                "aegis",
                |_, _, _, _| anyhow::bail!("denied"),
            )
            .is_err());
        }
    }

    fn workspace_aegis_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("crates/aegisd must live under <workspace>/crates/aegisd")
            .to_path_buf()
    }

    #[test]
    fn test_aegisctl_quarantine_and_allowlist_argparse() {
        let script = r#"
import importlib.machinery, importlib.util, os
aegisctl_path = os.path.join(os.environ['AEGIS_WORKSPACE_ROOT'], 'cli', 'aegisctl')
loader = importlib.machinery.SourceFileLoader('aegisctl_mod', aegisctl_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

a1 = p.parse_args(['quarantine', 'list'])
assert a1.quarantine_cmd == 'list' and a1.func is mod.cmd_quarantine

a2 = p.parse_args(['quarantine', 'file', '/tmp/evil', '--reason', 'yara hit', '--alert-id', 'alert-99'])
assert a2.quarantine_cmd == 'file' and a2.path == '/tmp/evil' and a2.reason == 'yara hit' and a2.alert_id == 'alert-99'

a3 = p.parse_args(['quarantine', 'restore', 'uuid-123'])
assert a3.quarantine_cmd == 'restore' and a3.id == 'uuid-123'

a4 = p.parse_args(['allowlist', 'list'])
assert a4.allow_cmd == 'list' and a4.func is mod.cmd_allow

a5 = p.parse_args(['allowlist', 'add', 'path', '/opt/tool', '-c', 'trusted'])
assert a5.allow_cmd == 'add' and a5.kind == 'path' and a5.value == '/opt/tool' and a5.comment == 'trusted'

a6 = p.parse_args(['allowlist', 'remove', '/opt/tool'])
assert a6.allow_cmd == 'remove' and a6.value == '/opt/tool'
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl argparse check");
        assert!(
            output.status.success(),
            "aegisctl argparse check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn test_aegisctl_net_argparse() {
        let script = r#"
import importlib.machinery, importlib.util, os
aegisctl_path = os.path.join(os.environ['AEGIS_WORKSPACE_ROOT'], 'cli', 'aegisctl')
loader = importlib.machinery.SourceFileLoader('aegisctl_mod', aegisctl_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

n1 = p.parse_args(['net', 'list'])
assert n1.net_cmd == 'list' and n1.func is mod.cmd_net

n2 = p.parse_args(['net', 'block', '198.51.100.42', '--reason', 'c2 probe', '--timeout', '120'])
assert n2.net_cmd == 'block' and n2.ip == '198.51.100.42' and n2.reason == 'c2 probe' and n2.timeout == 120

n3 = p.parse_args(['net', 'block', '203.0.113.7', '--reason', 'default ttl'])
assert n3.net_cmd == 'block' and n3.ip == '203.0.113.7' and n3.timeout is None

n4 = p.parse_args(['net', 'unblock', '198.51.100.42'])
assert n4.net_cmd == 'unblock' and n4.ip == '198.51.100.42' and n4.func is mod.cmd_net
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl net argparse check");
        assert!(
            output.status.success(),
            "aegisctl net argparse check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn test_net_ipc_dispatch_dry_run_audit_events_and_sqlite_persistence() {
        use crate::db::Database;
        use aegis_common::config::{AegisConfig, RunMode};
        use aegis_common::ipc::BlockedIpDto;
        use std::io::{BufRead, BufReader as StdBufReader, Write as StdWrite};
        use std::os::unix::net::UnixListener as StdUnixListener;
        use uuid::Uuid;

        let tmp_dir = std::env::temp_dir().join(format!("aegis-ipc-net-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let sock_path = tmp_dir.join("netd.sock");
        let listener = StdUnixListener::bind(&sock_path).expect("bind mock netd socket");

        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open db");
        let mut cfg = AegisConfig::default();
        cfg.general.mode = RunMode::DryRun;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));

        let now = Utc::now();
        let dto = BlockedIpDto {
            ip: "198.51.100.42".to_string(),
            reason: "stage5b dry-run".to_string(),
            blocked_at: now,
            expires_at: now + chrono::Duration::seconds(60),
            dry_run: true,
        };
        let dto_server = dto.clone();

        let server = std::thread::spawn(move || {
            for step in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut reader = StdBufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("read req");
                let req: serde_json::Value =
                    serde_json::from_str(line.trim()).expect("parse netd req");
                let resp = match step {
                    0 => {
                        assert_eq!(req["op"], "block_ip");
                        assert_eq!(req["dry_run"], true);
                        serde_json::json!({
                            "status": "ok",
                            "message": "would_block_ip 198.51.100.42 for 60s",
                            "entries": [dto_server],
                        })
                    }
                    1 => {
                        assert_eq!(req["op"], "list_blocked");
                        serde_json::json!({
                            "status": "ok",
                            "message": "1 active blocked IP(s)",
                            "entries": [dto_server],
                        })
                    }
                    _ => {
                        assert_eq!(req["op"], "unblock_ip");
                        assert_eq!(req["dry_run"], true);
                        serde_json::json!({
                            "status": "ok",
                            "message": "would_unblock_ip 198.51.100.42",
                            "entries": [],
                        })
                    }
                };
                let mut out = serde_json::to_string(&resp).expect("serialize");
                out.push('\n');
                stream.write_all(out.as_bytes()).expect("write");
            }
        });

        let prev = std::env::var_os("AEGIS_NETD_SOCK");
        std::env::set_var("AEGIS_NETD_SOCK", &sock_path);

        let block_resp = execute_request(
            IpcRequest::NetBlockIp {
                ip: "198.51.100.42".to_string(),
                timeout_secs: Some(60),
                reason: "stage5b dry-run".to_string(),
            },
            &state,
            1000,
            4242,
        );
        match block_resp {
            IpcResponse::Ok { message, data } => {
                assert!(message.starts_with("[dry-run] "));
                assert!(matches!(data, Some(IpcPayload::BlockedIps { entries }) if entries.len() == 1));
            }
            other => panic!("unexpected block response: {:?}", other),
        }

        let list_resp = execute_request(IpcRequest::NetListBlocked, &state, 1000, 4242);
        assert!(matches!(
            list_resp,
            IpcResponse::Ok {
                data: Some(IpcPayload::BlockedIps { entries }),
                ..
            } if entries.len() == 1
        ));

        let unblock_resp = execute_request(
            IpcRequest::NetUnblockIp {
                ip: "198.51.100.42".to_string(),
            },
            &state,
            0,
            4242,
        );
        match unblock_resp {
            IpcResponse::Ok { message, data } => {
                assert_eq!(message, "[dry-run] would_unblock_ip 198.51.100.42");
                assert!(data.is_none());
            }
            other => panic!("unexpected unblock response: {:?}", other),
        }

        if let Some(v) = prev {
            std::env::set_var("AEGIS_NETD_SOCK", v);
        } else {
            std::env::remove_var("AEGIS_NETD_SOCK");
        }
        server.join().expect("join mock server");

        // Verify NetBlockIp was persisted in SQLite with Severity::High and `[dry-run]` prefix,
        // while NetUnblockIp was published at Severity::Info (visible in recent events, not alert-persisted).
        let persisted = state
            .db
            .lock()
            .expect("lock db")
            .list_events(10)
            .expect("query sqlite events");
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].source, EventSource::NetworkDefense);
        assert_eq!(persisted[0].severity, Severity::High);
        assert!(persisted[0].summary.starts_with("[dry-run] "));

        let recent = state.get_recent_events(10).expect("recent ring events");
        assert!(recent.iter().any(|e| {
            e.source == EventSource::NetworkDefense
                && e.severity == Severity::Info
                && e.summary.contains("[dry-run]")
                && e.summary.contains("would_unblock_ip")
        }));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_tree_ipc_dispatch_and_aegisctl_tree_argparse() {
        use crate::db::Database;
        use aegis_common::config::{AegisConfig, RunMode};
        use aegis_common::ipc::{SuspendedProcessDto, SuspendedTreeDto};
        use std::collections::HashSet;
        use uuid::Uuid;

        // 1. Verify aegisctl tree {list,kill,resume,keep-suspended} argparse wiring.
        let script = r#"
import importlib.machinery, importlib.util, os
aegisctl_path = os.path.join(os.environ['AEGIS_WORKSPACE_ROOT'], 'cli', 'aegisctl')
loader = importlib.machinery.SourceFileLoader('aegisctl_mod', aegisctl_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

t1 = p.parse_args(['tree', 'list'])
assert t1.tree_cmd == 'list' and t1.func is mod.cmd_tree

t2 = p.parse_args(['tree', 'kill', '4242'])
assert t2.tree_cmd == 'kill' and t2.tree_id == 4242 and t2.func is mod.cmd_tree

t3 = p.parse_args(['tree', 'resume', '4242'])
assert t3.tree_cmd == 'resume' and t3.tree_id == 4242 and t3.func is mod.cmd_tree

t4 = p.parse_args(['tree', 'keep-suspended', '4242'])
assert t4.tree_cmd == 'keep-suspended' and t4.tree_id == 4242 and t4.func is mod.cmd_tree
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl tree argparse check");
        assert!(
            output.status.success(),
            "aegisctl tree argparse check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        // 2. Verify IPC dispatch for TreeList, TreeKeepSuspended, TreeResume, TreeKill, and unknown tree_id.
        let tmp_dir = std::env::temp_dir().join(format!("aegis-ipc-tree-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open db");
        let mut cfg = AegisConfig::default();
        cfg.general.mode = RunMode::DryRun;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;

        let signaler = Arc::new(crate::proc_tree::PidfdSignaler);
        let state = Arc::new(DaemonState::new_for_test_with_hooks(
            tmp_dir.join("config.toml"),
            cfg,
            db,
            signaler,
            Arc::new(|_, _, _| true),
            Arc::new(HashSet::new),
        ));

        state.suspended_trees.lock().unwrap().insert(
            7777,
            SuspendedTreeDto {
                tree_id: 7777,
                root_pid: 7777,
                root_start_time_ns: 123_456,
                root_exe: "/tmp/dropper".to_string(),
                members: vec![SuspendedProcessDto {
                    pid: 7777,
                    start_time_ns: 123_456,
                    start_time_from_proc: false,
                    comm: "dropper".to_string(),
                    exe_path: "/tmp/dropper".to_string(),
                }],
                protected_skipped: 0,
                rule_id: "persistence_write_untrusted".to_string(),
                alert_id: "alert-7777".to_string(),
                score: 65.0,
                suspended_at: Utc::now(),
                kept_suspended: false,
                dry_run: true,
            },
        );

        match execute_request(IpcRequest::TreeList, &state, 1000, 1234) {
            IpcResponse::Ok {
                data: Some(IpcPayload::SuspendedTrees { trees }),
                ..
            } => {
                assert_eq!(trees.len(), 1);
                assert_eq!(trees[0].tree_id, 7777);
            }
            other => panic!("unexpected TreeList response: {:?}", other),
        }

        match execute_request(
            IpcRequest::TreeKeepSuspended { tree_id: 7777 },
            &state,
            1000,
            1234,
        ) {
            IpcResponse::Ok {
                data: Some(IpcPayload::SuspendedTrees { trees }),
                ..
            } => {
                assert_eq!(trees.len(), 1);
                assert!(trees[0].kept_suspended);
            }
            other => panic!("unexpected TreeKeepSuspended response: {:?}", other),
        }

        match execute_request(IpcRequest::TreeResume { tree_id: 7777 }, &state, 0, 1234) {
            IpcResponse::Ok { message, .. } => {
                assert!(message.contains("[dry-run] would resume tree 7777"));
            }
            other => panic!("unexpected TreeResume response: {:?}", other),
        }

        // Unknown tree_id after resume must return Error.
        assert!(matches!(
            execute_request(IpcRequest::TreeKill { tree_id: 7777 }, &state, 1000, 1234),
            IpcResponse::Error { .. }
        ));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_aegisctl_all_subcommands_argparse_and_namespace_attrs() {
        let script = r#"
import ast, importlib.machinery, importlib.util, os

src_path = os.path.join(os.environ['AEGIS_WORKSPACE_ROOT'], 'cli', 'aegisctl')
loader = importlib.machinery.SourceFileLoader('aegisctl_all_mod', src_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

cases = [
    (['status'], mod.cmd_status, {'socket': '/run/aegis/aegis.sock'}),
    (['events'], mod.cmd_events, {'lines': 50, 'follow': False}),
    (['events', '-n', '20'], mod.cmd_events, {'lines': 20, 'follow': False}),
    (['events', '--lines', '15', '-f'], mod.cmd_events, {'lines': 15, 'follow': True}),
    (['scan', '/tmp/sample.bin'], mod.cmd_scan, {'path': '/tmp/sample.bin'}),
    (['report'], mod.cmd_report, {'socket': '/run/aegis/aegis.sock'}),
    (['update'], mod.cmd_update, {'now': False}),
    (['update', '--now'], mod.cmd_update, {'now': True}),
    (['rules', 'reload'], mod.cmd_rules, {'rules_cmd': 'reload'}),
    (['rules', 'test', '/tmp/events.jsonl'], mod.cmd_rules, {'rules_cmd': 'test', 'file': '/tmp/events.jsonl'}),
    (['rules', 'explain', 'alert-uuid-1'], mod.cmd_rules, {'rules_cmd': 'explain', 'alert_id': 'alert-uuid-1'}),
    (['rules', 'stats'], mod.cmd_rules, {'rules_cmd': 'stats'}),
    (['quarantine', 'list'], mod.cmd_quarantine, {'quarantine_cmd': 'list'}),
    (['quarantine', 'file', '/tmp/evil', '--reason', 'yara', '--alert-id', 'a1'], mod.cmd_quarantine,
     {'quarantine_cmd': 'file', 'path': '/tmp/evil', 'reason': 'yara', 'alert_id': 'a1'}),
    (['quarantine', 'restore', 'qid-1'], mod.cmd_quarantine, {'quarantine_cmd': 'restore', 'id': 'qid-1'}),
    (['allowlist', 'list'], mod.cmd_allow, {'allow_cmd': 'list'}),
    (['allowlist', 'add', 'path', '/opt/tool', '-c', 'trusted'], mod.cmd_allow,
     {'allow_cmd': 'add', 'kind': 'path', 'value': '/opt/tool', 'comment': 'trusted'}),
    (['allowlist', 'remove', '/opt/tool'], mod.cmd_allow, {'allow_cmd': 'remove', 'value': '/opt/tool'}),
    (['net', 'list'], mod.cmd_net, {'net_cmd': 'list'}),
    (['net', 'block', '198.51.100.42', '--reason', 'probe', '--timeout', '60'], mod.cmd_net,
     {'net_cmd': 'block', 'ip': '198.51.100.42', 'reason': 'probe', 'timeout': 60}),
    (['net', 'unblock', '198.51.100.42'], mod.cmd_net, {'net_cmd': 'unblock', 'ip': '198.51.100.42'}),
    (['tree', 'list'], mod.cmd_tree, {'tree_cmd': 'list'}),
    (['tree', 'kill', '4242'], mod.cmd_tree, {'tree_cmd': 'kill', 'tree_id': 4242}),
    (['tree', 'resume', '4242'], mod.cmd_tree, {'tree_cmd': 'resume', 'tree_id': 4242}),
    (['tree', 'keep-suspended', '4242'], mod.cmd_tree, {'tree_cmd': 'keep-suspended', 'tree_id': 4242}),
    (['snapshot', 'list'], mod.cmd_snapshot, {'snapshot_cmd': 'list'}),
    (['snapshot', 'create', '--reason', 'pre-test'], mod.cmd_snapshot,
     {'snapshot_cmd': 'create', 'reason': 'pre-test'}),
    (['snapshot', 'delete', 'aegis-periodic-20261129T120000Z-abcdef01'], mod.cmd_snapshot,
     {'snapshot_cmd': 'delete', 'name': 'aegis-periodic-20261129T120000Z-abcdef01'}),
    (['snapshot', 'restore-file', 'aegis-periodic-20261129T120000Z-abcdef01', 'alice/doc.txt'], mod.cmd_snapshot,
     {'snapshot_cmd': 'restore-file', 'name': 'aegis-periodic-20261129T120000Z-abcdef01', 'rel_path': 'alice/doc.txt'}),
    (['snapshot', 'rollback-plan', 'aegis-periodic-20261129T120000Z-abcdef01'], mod.cmd_snapshot,
     {'snapshot_cmd': 'rollback-plan', 'name': 'aegis-periodic-20261129T120000Z-abcdef01'}),
    (['audit', 'status'], mod.cmd_audit, {'audit_cmd': 'status'}),
    (['audit', 'hygiene'], mod.cmd_audit, {'audit_cmd': 'hygiene'}),
    (['audit', 'run', 'aide'], mod.cmd_audit, {'audit_cmd': 'run', 'tool': 'aide'}),
    (['audit', 'run', 'lynis'], mod.cmd_audit, {'audit_cmd': 'run', 'tool': 'lynis'}),
    (['audit', 'run', 'rkhunter'], mod.cmd_audit, {'audit_cmd': 'run', 'tool': 'rkhunter'}),
    (['audit', 'run', 'chkrootkit'], mod.cmd_audit, {'audit_cmd': 'run', 'tool': 'chkrootkit'}),
    (['audit', 'run', 'all'], mod.cmd_audit, {'audit_cmd': 'run', 'tool': 'all'}),
    (['db', 'status'], mod.cmd_db, {'db_cmd': 'status'}),
    (['db', 'vacuum'], mod.cmd_db, {'db_cmd': 'vacuum'}),
    (['doctor'], mod.cmd_doctor, {'max_rule_hits': 10, 'json': False, 'strict': False}),
    (['doctor', '--json'], mod.cmd_doctor, {'max_rule_hits': 10, 'json': True, 'strict': False}),
    (['doctor', '--strict', '--max-rule-hits', '5'], mod.cmd_doctor, {'max_rule_hits': 5, 'json': False, 'strict': True}),
    (['service', 'status'], mod.cmd_service, {'action': 'status'}),
]

parsed_by_func = {}
for argv, expected_fn, expected_attrs in cases:
    ns = p.parse_args(argv)
    assert ns.func is expected_fn, f'{argv}: wrong func {ns.func}'
    for k, v in expected_attrs.items():
        assert hasattr(ns, k), f'{argv}: missing attr {k}'
        assert getattr(ns, k) == v, f'{argv}: attr {k}={getattr(ns, k)!r} != {v!r}'
    parsed_by_func.setdefault(expected_fn.__name__, []).append(ns)

# Verify every `args.<attr>` referenced in every `cmd_*` function exists in at least one parsed Namespace for that func.
tree = ast.parse(open(src_path, encoding='utf-8').read())
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name.startswith('cmd_'):
        referenced = {
            sub.attr
            for sub in ast.walk(node)
            if isinstance(sub, ast.Attribute)
            and isinstance(sub.value, ast.Name)
            and sub.value.id == 'args'
        }
        namespaces = parsed_by_func.get(node.name, [])
        assert namespaces, f'no test cases for {node.name}'
        for attr in referenced:
            assert any(hasattr(ns, attr) for ns in namespaces), (
                f'{node.name} references args.{attr}, which is missing from all parsed namespaces'
            )

# Directly exercise cmd_events with `events -n 20` using a stubbed send_request.
captured = []
def fake_send_request(sock, payload, timeout=120.0):
    captured.append((sock, payload))
    return {'status': 'ok', 'data': {'events': []}}

mod.send_request = fake_send_request
rc = mod.cmd_events(p.parse_args(['events', '-n', '20']))
assert rc == 0
assert captured == [('/run/aegis/aegis.sock', {'cmd': 'list_events', 'limit': 20})], captured
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl full argparse check");
        assert!(
            output.status.success(),
            "aegisctl full argparse check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn test_dns_daemon_peer_role_precedence_auth_matrix_and_event_publishing() {
        use crate::db::Database;
        use aegis_common::config::{AegisConfig, RunMode};
        use aegis_common::ipc::DnsReportAction;
        use uuid::Uuid;

        // 1. PeerRole precedence: DnsDaemon MUST beat GroupMember even when SupplementaryGroups=aegis.
        assert_eq!(classify_peer_role(991, 4242, Some(991), true), PeerRole::DnsDaemon);
        assert_eq!(classify_peer_role(991, 4242, Some(991), false), PeerRole::DnsDaemon);
        assert_eq!(classify_peer_role(1000, 4242, Some(991), true), PeerRole::GroupMember);
        assert_eq!(classify_peer_role(1000, 4242, Some(991), false), PeerRole::Unauthorized);
        assert_eq!(classify_peer_role(0, 4242, Some(991), true), PeerRole::Root);
        assert_eq!(classify_peer_role(991, 0, Some(991), true), PeerRole::Unauthorized);
        assert_eq!(classify_peer_role(991, -1, Some(991), true), PeerRole::Unauthorized);

        // 2. Authorization gate: DnsDaemon allowed ONLY ReportDnsEvent; GroupMember denied ReportDnsEvent.
        let dns_report_req = IpcRequest::ReportDnsEvent {
            domain: "evil.example\r\n\x1b[31m".to_string(),
            qtype: "a".to_string(),
            action: DnsReportAction::WouldBlockDomain,
            reason: "matched stevenblack_hosts\nfake".to_string(),
            matched_rule: Some("stevenblack_hosts".to_string()),
            dry_run: true,
            client_ip: Some("127.0.0.1".to_string()),
        };

        assert!(authorize_ipc_request_with_polkit(
            &dns_report_req,
            PeerRole::DnsDaemon,
            991,
            4242,
            None,
            "aegis",
            |_, _, _, _| panic!("Polkit must not run for DnsDaemon"),
        )
        .is_ok());

        assert!(authorize_ipc_request_with_polkit(
            &dns_report_req,
            PeerRole::Root,
            0,
            4242,
            None,
            "aegis",
            |_, _, _, _| panic!("Polkit must not run for Root"),
        )
        .is_ok());

        assert!(authorize_ipc_request_with_polkit(
            &dns_report_req,
            PeerRole::GroupMember,
            1000,
            4242,
            Some(999),
            "aegis",
            |_, _, _, _| Ok(()),
        )
        .is_err());

        assert!(authorize_ipc_request_with_polkit(
            &dns_report_req,
            PeerRole::Unauthorized,
            1001,
            4242,
            None,
            "aegis",
            |_, _, _, _| Ok(()),
        )
        .is_err());

        // DnsDaemon MUST be rejected on every non-ReportDnsEvent request (read-only, restrictive, permissive).
        for forbidden in [
            IpcRequest::Status,
            IpcRequest::SubscribeEvents,
            IpcRequest::ListEvents { limit: 5 },
            IpcRequest::TreeKill { tree_id: 1 },
            IpcRequest::NetBlockIp {
                ip: "198.51.100.1".to_string(),
                timeout_secs: Some(60),
                reason: "x".to_string(),
            },
            IpcRequest::AllowAdd {
                kind: AllowKind::Path,
                value: "/tmp/x".to_string(),
                comment: "x".to_string(),
            },
        ] {
            assert!(
                authorize_ipc_request_with_polkit(
                    &forbidden,
                    PeerRole::DnsDaemon,
                    991,
                    4242,
                    None,
                    "aegis",
                    |_, _, _, _| Ok(()),
                )
                .is_err(),
                "DnsDaemon must be denied {:?}",
                forbidden
            );
        }

        // 3. Dispatching ReportDnsEvent sanitizes untrusted strings and persists Severity::High NetworkDefense alert.
        let tmp_dir = std::env::temp_dir().join(format!("aegis-ipc-dns-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).expect("open db");
        let mut cfg = AegisConfig::default();
        cfg.general.mode = RunMode::DryRun;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));

        match execute_request(dns_report_req, &state, 991, 4242) {
            IpcResponse::Ok { message, data } => {
                assert!(message.contains("evil.example"));
                assert!(data.is_none());
            }
            other => panic!("unexpected ReportDnsEvent response: {:?}", other),
        }

        // Empty/control-only domain must be rejected cleanly.
        assert!(matches!(
            execute_request(
                IpcRequest::ReportDnsEvent {
                    domain: "\r\n\t".to_string(),
                    qtype: "A".to_string(),
                    action: DnsReportAction::DgaDetected,
                    reason: "bad".to_string(),
                    matched_rule: None,
                    dry_run: true,
                    client_ip: None,
                },
                &state,
                991,
                4242,
            ),
            IpcResponse::Error { .. }
        ));

        let persisted = state
            .db
            .lock()
            .expect("lock db")
            .list_events(10)
            .expect("query sqlite events");
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].source, EventSource::NetworkDefense);
        assert_eq!(persisted[0].severity, Severity::High);
        assert!(persisted[0].summary.starts_with("[dry-run] "));
        assert!(!persisted[0].summary.contains('\r'));
        assert!(!persisted[0].summary.contains('\n'));
        assert!(!persisted[0].summary.contains('\x1b'));
        assert_eq!(persisted[0].details["action"], "would_block_domain");
        assert_eq!(persisted[0].details["qtype"], "A");
        assert_eq!(persisted[0].details["dry_run"], true);
        assert_eq!(
            persisted[0].details["schema"],
            "aegisd_stage6a_report_dns_event_v1"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_btrfs_snapshot_ipc_polkit_auth_matrix_and_dry_run_dispatch() {
        use crate::btrfs_snapshot::{
            BtrfsSnapshotManager, DiskSpaceInfo, FsProbe, FsStatInfo, BTRFS_SUBVOL_ROOT_INO,
            BTRFS_SUPER_MAGIC_I64,
        };
        use crate::db::Database;
        use aegis_common::config::{AegisConfig, RunMode};
        use std::path::PathBuf;
        use uuid::Uuid;

        let valid_name = "aegis-periodic-20261129T120000Z-abcdef01".to_string();

        // 1. Read-only snapshot commands: GroupMember allowed with 0 Polkit calls.
        for ro_req in [
            IpcRequest::SnapshotList,
            IpcRequest::SnapshotRollbackPlan {
                name: valid_name.clone(),
            },
        ] {
            let mut called = false;
            assert!(authorize_ipc_request_with_polkit(
                &ro_req,
                PeerRole::GroupMember,
                1000,
                4242,
                Some(12345),
                "aegis",
                |_, _, _, _| {
                    called = true;
                    Ok(())
                },
            )
            .is_ok());
            assert!(!called, "read-only snapshot request must not prompt Polkit");

            // DnsDaemon and Unauthorized MUST be denied.
            assert!(authorize_ipc_request_with_polkit(
                &ro_req,
                PeerRole::DnsDaemon,
                991,
                4242,
                None,
                "aegis",
                |_, _, _, _| Ok(()),
            )
            .is_err());
            assert!(authorize_ipc_request_with_polkit(
                &ro_req,
                PeerRole::Unauthorized,
                1001,
                4242,
                None,
                "aegis",
                |_, _, _, _| Ok(()),
            )
            .is_err());
        }

        // 2. Mutating snapshot commands: GroupMember requires existing installed Polkit actions,
        //    Root bypasses Polkit, DnsDaemon is rejected.
        let mutating_cases = [
            (
                IpcRequest::SnapshotCreate {
                    reason: Some("test".to_string()),
                },
                "org.aegis.rules.manage",
            ),
            (
                IpcRequest::SnapshotDelete {
                    name: valid_name.clone(),
                },
                "org.aegis.rules.manage",
            ),
            (
                IpcRequest::SnapshotRestoreFile {
                    snapshot_name: valid_name.clone(),
                    rel_path: "alice/doc.txt".to_string(),
                },
                "org.aegis.quarantine.restore",
            ),
        ];

        for (req, expected_action) in mutating_cases {
            // Denied when Polkit denies
            assert!(authorize_ipc_request_with_polkit(
                &req,
                PeerRole::GroupMember,
                1000,
                4242,
                Some(12345),
                "aegis",
                |_, _, _, act| {
                    assert_eq!(act, expected_action);
                    anyhow::bail!("denied")
                },
            )
            .is_err());

            // Allowed when Polkit approves
            let mut got_action = String::new();
            assert!(authorize_ipc_request_with_polkit(
                &req,
                PeerRole::GroupMember,
                1000,
                4242,
                Some(12345),
                "aegis",
                |_, _, _, act| {
                    got_action = act.to_string();
                    Ok(())
                },
            )
            .is_ok());
            assert_eq!(got_action, expected_action);

            // Root succeeds without invoking Polkit
            assert!(authorize_ipc_request_with_polkit(
                &req,
                PeerRole::Root,
                0,
                4242,
                None,
                "aegis",
                |_, _, _, _| unreachable!("root must not call Polkit"),
            )
            .is_ok());

            // DnsDaemon rejected
            assert!(authorize_ipc_request_with_polkit(
                &req,
                PeerRole::DnsDaemon,
                991,
                4242,
                None,
                "aegis",
                |_, _, _, _| Ok(()),
            )
            .is_err());
        }

        // 3. Dry-run IPC dispatch: SnapshotCreate emits [dry-run] audit event with ZERO btrfs calls.
        struct DryRunProbe {
            source: PathBuf,
        }
        impl FsProbe for DryRunProbe {
            fn stat_dir_nofollow(&self, path: &Path) -> std::io::Result<FsStatInfo> {
                if path == self.source {
                    return Ok(FsStatInfo {
                        fs_type: BTRFS_SUPER_MAGIC_I64,
                        fsid: [3, 4],
                        st_ino: BTRFS_SUBVOL_ROOT_INO,
                        st_dev: 50,
                        st_uid: 0,
                        st_mode: (libc::S_IFDIR | 0o700) as u32,
                    });
                }
                Err(std::io::Error::from_raw_os_error(libc::ENOENT))
            }
            fn disk_space(&self, _path: &Path) -> std::io::Result<DiskSpaceInfo> {
                Ok(DiskSpaceInfo {
                    total_bytes: 100 * 1024 * 1024 * 1024,
                    free_bytes: 40 * 1024 * 1024 * 1024,
                    free_percent: 40.0,
                })
            }
            fn find_btrfs_bin(&self) -> Option<PathBuf> {
                Some(PathBuf::from("/nonexistent/mock-btrfs-must-not-run"))
            }
        }

        let tmp_dir = std::env::temp_dir().join(format!("aegis-ipc-btrfs-{}", Uuid::new_v4()));
        let source_subvol = tmp_dir.join("home");
        let snapshot_dir = source_subvol.join(".aegis-snapshots");
        fs::create_dir_all(&source_subvol).unwrap();
        let db_path = tmp_dir.join("aegis.db");
        let log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&db_path, &log_path, 1, 2).unwrap();
        let mut cfg = AegisConfig::default();
        cfg.general.mode = RunMode::DryRun;
        cfg.database.db_path = db_path;
        cfg.database.event_log_path = log_path;
        cfg.ransomware.btrfs_source_subvol = source_subvol.clone();
        cfg.ransomware.btrfs_snapshot_dir = snapshot_dir.clone();
        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));
        state.set_btrfs_manager_for_test(Arc::new(BtrfsSnapshotManager::with_probe(Arc::new(
            DryRunProbe {
                source: source_subvol,
            },
        ))));

        match execute_request(IpcRequest::SnapshotList, &state, 1000, 4242) {
            IpcResponse::Ok {
                data: Some(IpcPayload::Snapshots(dto)),
                ..
            } => {
                assert!(dto.btrfs_available);
                assert!(dto.snapshots.is_empty());
            }
            other => panic!("unexpected SnapshotList response: {:?}", other),
        }

        match execute_request(
            IpcRequest::SnapshotCreate {
                reason: Some("pre-upgrade".to_string()),
            },
            &state,
            0,
            4242,
        ) {
            IpcResponse::Ok { message, .. } => {
                assert!(message.starts_with("[dry-run] "));
                assert!(message.contains("aegis-manual-"));
            }
            other => panic!("unexpected dry-run SnapshotCreate response: {:?}", other),
        }
        assert!(!snapshot_dir.exists(), "dry-run must never create snapshot_dir");

        let persisted = state.db.lock().unwrap().list_events(10).unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].details["action"], "would_create_snapshot");
        assert_eq!(
            persisted[0].details["schema"],
            "aegisd_stage7b_btrfs_snapshot_v1"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_aegisctl_snapshot_argparse() {
        let script = r#"
import importlib.machinery, importlib.util, os

aegisctl_path = os.path.join(os.environ['AEGIS_WORKSPACE_ROOT'], 'cli', 'aegisctl')
loader = importlib.machinery.SourceFileLoader('aegisctl_snap_mod', aegisctl_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

captured = []
def fake_send(sock, payload, timeout=120.0):
    captured.append(payload)
    cmd = payload['cmd']
    if cmd == 'snapshot_list':
        return {'status': 'ok', 'data': {'btrfs_available': True, 'source_subvol': '/home', 'snapshot_dir': '/home/.aegis-snapshots', 'free_bytes': 10737418240, 'free_percent': 42.5, 'snapshots': []}}
    if cmd == 'snapshot_rollback_plan':
        return {'status': 'ok', 'data': {'snapshot_name': payload['name'], 'snapshot_path': '/home/.aegis-snapshots/' + payload['name'], 'source_subvol': '/home', 'read_only': True, 'warning': 'manual only', 'steps': ['1. step']}}
    return {'status': 'ok', 'message': '[dry-run] ok'}

mod.send_request = fake_send
snap = 'aegis-periodic-20261129T120000Z-abcdef01'
assert mod.cmd_snapshot(p.parse_args(['snapshot', 'list'])) == 0
assert mod.cmd_snapshot(p.parse_args(['snapshot', 'create', '--reason', 'manual check'])) == 0
assert mod.cmd_snapshot(p.parse_args(['snapshot', 'delete', snap])) == 0
assert mod.cmd_snapshot(p.parse_args(['snapshot', 'restore-file', snap, 'alice/Documents/a.txt'])) == 0
assert mod.cmd_snapshot(p.parse_args(['snapshot', 'rollback-plan', snap])) == 0

assert captured == [
    {'cmd': 'snapshot_list'},
    {'cmd': 'snapshot_create', 'reason': 'manual check'},
    {'cmd': 'snapshot_delete', 'name': snap},
    {'cmd': 'snapshot_restore_file', 'snapshot_name': snap, 'rel_path': 'alice/Documents/a.txt'},
    {'cmd': 'snapshot_rollback_plan', 'name': snap},
], captured
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl snapshot argparse check");
        assert!(
            output.status.success(),
            "aegisctl snapshot argparse check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn test_audit_ipc_polkit_auth_matrix_single_flight_and_report_integration() {
        use crate::audit::{
            AuditBinaryLocator, AuditCoordinator, AuditTool, FirewallProbeState, HygieneProbe,
            LuksProbeState, SelinuxProbeState,
        };
        use crate::db::Database;
        use crate::state::AUDIT_PIPELINE_SCHEMA_TAG;
        use aegis_common::config::AegisConfig;
        use aegis_common::ipc::AuditToolTarget;
        use std::collections::HashMap;
        use std::path::Path;
        use std::time::{Duration, Instant};

        // 1. Verify 4-tier Polkit authorization matrix for all Stage 8 IPC commands.
        for ro_req in [IpcRequest::AuditStatus, IpcRequest::AuditHygiene] {
            assert!(ro_req.is_read_only());
            assert!(authorize_ipc_request_with_polkit(
                &ro_req,
                PeerRole::Unauthorized,
                1001,
                500,
                Some(10),
                "aegis",
                |_, _, _, _| panic!("Polkit must not run for Unauthorized"),
            )
            .is_err());
            assert!(authorize_ipc_request_with_polkit(
                &ro_req,
                PeerRole::DnsDaemon,
                990,
                501,
                None,
                "aegis",
                |_, _, _, _| panic!("Polkit must not run for DnsDaemon"),
            )
            .is_err());
            assert!(authorize_ipc_request_with_polkit(
                &ro_req,
                PeerRole::GroupMember,
                1000,
                502,
                Some(10),
                "aegis",
                |_, _, _, _| panic!("Polkit must not run for read-only AuditStatus/AuditHygiene"),
            )
            .is_ok());
            assert!(authorize_ipc_request_with_polkit(
                &ro_req,
                PeerRole::Root,
                0,
                503,
                None,
                "aegis",
                |_, _, _, _| panic!("Polkit must not run for Root"),
            )
            .is_ok());
        }

        let run_req = IpcRequest::AuditRun {
            tool: AuditToolTarget::Lynis,
        };
        assert_eq!(run_req.polkit_action_id(), Some("org.aegis.rules.manage"));
        assert!(authorize_ipc_request_with_polkit(
            &run_req,
            PeerRole::Unauthorized,
            1001,
            504,
            Some(10),
            "aegis",
            |_, _, _, _| panic!("Polkit must not run for Unauthorized"),
        )
        .is_err());
        assert!(authorize_ipc_request_with_polkit(
            &run_req,
            PeerRole::DnsDaemon,
            990,
            505,
            None,
            "aegis",
            |_, _, _, _| panic!("Polkit must not run for DnsDaemon"),
        )
        .is_err());
        assert!(authorize_ipc_request_with_polkit(
            &run_req,
            PeerRole::GroupMember,
            1000,
            506,
            Some(42),
            "aegis",
            |_, _, _, _| anyhow::bail!("polkit denied"),
        )
        .is_err());
        let mut polkit_action_seen = String::new();
        assert!(authorize_ipc_request_with_polkit(
            &run_req,
            PeerRole::GroupMember,
            1000,
            506,
            Some(42),
            "aegis",
            |_, _, _, action| {
                polkit_action_seen = action.to_string();
                Ok(())
            },
        )
        .is_ok());
        assert_eq!(polkit_action_seen, "org.aegis.rules.manage");
        assert!(authorize_ipc_request_with_polkit(
            &run_req,
            PeerRole::Root,
            0,
            507,
            None,
            "aegis",
            |_, _, _, _| panic!("Polkit must not run for Root"),
        )
        .is_ok());

        // 2. End-to-end IPC dispatch with mock binaries + mock hygiene probes.
        struct TestLocator(HashMap<AuditTool, PathBuf>);
        impl AuditBinaryLocator for TestLocator {
            fn locate(&self, tool: AuditTool) -> Option<PathBuf> {
                self.0.get(&tool).cloned()
            }
        }
        struct TestHygieneProbe;
        impl HygieneProbe for TestHygieneProbe {
            fn probe_selinux(&self) -> SelinuxProbeState {
                SelinuxProbeState::Enforcing
            }
            fn probe_firewall(&self) -> FirewallProbeState {
                FirewallProbeState::Active("firewalld".to_string())
            }
            fn probe_luks(&self) -> LuksProbeState {
                LuksProbeState::Detected(vec!["luks-root".to_string()])
            }
            fn newest_feed_mtime(&self, _feeds_dir: &Path, _yara_dir: &Path) -> Option<chrono::DateTime<Utc>> {
                Some(Utc::now())
            }
            fn read_running_kernel(&self) -> Option<String> {
                Some("6.12.10-200.fc41.x86_64".to_string())
            }
            fn list_boot_kernels(&self) -> Option<Vec<String>> {
                Some(vec!["6.12.10-200.fc41.x86_64".to_string()])
            }
        }

        let tmp_dir =
            std::env::temp_dir().join(format!("aegis_ipc_audit_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();

        let mock_lynis = tmp_dir.join("mock_lynis.py");
        fs::write(
            &mock_lynis,
            "#!/usr/bin/python3\nimport time\ntime.sleep(0.15)\nprint('  Hardening index : 88 [##################  ]')\n",
        )
        .unwrap();
        fs::set_permissions(&mock_lynis, fs::Permissions::from_mode(0o755)).unwrap();

        let aide_mode_file = tmp_dir.join("aide_mode.txt");
        fs::write(&aide_mode_file, "warn").unwrap();
        let mock_aide = tmp_dir.join("mock_aide.py");
        fs::write(
            &mock_aide,
            format!(
                "#!/usr/bin/python3\nimport sys\nmode = open({:?}).read().strip()\nif mode == 'warn':\n    print('Changed entries: 1')\n    print('changed: /etc/hosts')\n    sys.exit(4)\nelse:\n    print('Added entries: 0')\n    sys.exit(0)\n",
                aide_mode_file.to_string_lossy()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_aide, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = AegisConfig::default();
        cfg.database.db_path = tmp_dir.join("aegis.db");
        cfg.database.event_log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&cfg.database.db_path, &cfg.database.event_log_path, 5, 2)
            .unwrap();
        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));

        let mut bin_map = HashMap::new();
        bin_map.insert(AuditTool::Lynis, mock_lynis);
        bin_map.insert(AuditTool::Aide, mock_aide);
        state.set_audit_coordinator_for_test(Arc::new(AuditCoordinator::with_probes(
            Arc::new(TestLocator(bin_map)),
            Arc::new(TestHygieneProbe),
        )));

        // Non-blocking queue + single-flight rejection while lynis sleeps 150ms.
        let r1 = execute_request(
            IpcRequest::AuditRun {
                tool: AuditToolTarget::Lynis,
            },
            &state,
            0,
            1000,
        );
        match r1 {
            IpcResponse::Ok {
                data: Some(IpcPayload::AuditRunQueued(q)),
                ..
            } => {
                assert_eq!(q.queued_tools, vec!["lynis"]);
                assert!(q.already_running.is_empty());
                assert!(q.dry_run);
            }
            other => panic!("expected AuditRunQueued, got {:?}", other),
        }

        let r_dup = execute_request(
            IpcRequest::AuditRun {
                tool: AuditToolTarget::Lynis,
            },
            &state,
            0,
            1000,
        );
        match r_dup {
            IpcResponse::Ok {
                data: Some(IpcPayload::AuditRunQueued(q)),
                ..
            } => {
                assert!(q.queued_tools.is_empty());
                assert_eq!(q.already_running, vec!["lynis"]);
            }
            other => panic!("expected duplicate AuditRunQueued with already_running, got {:?}", other),
        }

        // Wait for background lynis run to persist into SQLite audit_runs.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let IpcResponse::Ok {
                data: Some(IpcPayload::AuditStatus(st)),
                ..
            } = execute_request(IpcRequest::AuditStatus, &state, 0, 1000)
            {
                if st.running_tools.is_empty()
                    && st.latest_runs.iter().any(|r| r.tool == "lynis")
                {
                    let lynis_run = st.latest_runs.iter().find(|r| r.tool == "lynis").unwrap();
                    assert_eq!(lynis_run.status, "clean");
                    assert_eq!(lynis_run.score, Some(88));
                    break;
                }
            }
            assert!(Instant::now() < deadline, "timed out waiting for lynis audit run");
            std::thread::sleep(Duration::from_millis(25));
        }

        // Verify SystemAudit event published with Stage 8 schema marker.
        let events = state.get_recent_events(20).unwrap();
        assert!(
            events.iter().any(|e| {
                e.source == EventSource::SystemAudit
                    && e.details.get("schema").and_then(|v| v.as_str())
                        == Some(AUDIT_PIPELINE_SCHEMA_TAG)
            }),
            "expected SystemAudit event carrying {}",
            AUDIT_PIPELINE_SCHEMA_TAG
        );

        // Run AIDE with warnings -> upserts finding; then run AIDE clean -> clears finding.
        let _ = execute_request(
            IpcRequest::AuditRun {
                tool: AuditToolTarget::Aide,
            },
            &state,
            0,
            1000,
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let findings = state.db.lock().unwrap().list_findings().unwrap();
            if findings
                .iter()
                .any(|f| f.module == AuditTool::Aide.finding_module())
            {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for audit:aide finding");
            std::thread::sleep(Duration::from_millis(25));
        }
        // Wait until aide guard clears before starting second aide run.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !state.audit_coordinator().running_tool_names().is_empty() {
            assert!(Instant::now() < deadline, "aide guard did not clear");
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::write(&aide_mode_file, "clean").unwrap();
        let _ = execute_request(
            IpcRequest::AuditRun {
                tool: AuditToolTarget::Aide,
            },
            &state,
            0,
            1000,
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let findings = state.db.lock().unwrap().list_findings().unwrap();
            let running = state.audit_coordinator().running_tool_names();
            if running.is_empty()
                && !findings
                    .iter()
                    .any(|f| f.module == AuditTool::Aide.finding_module())
            {
                break;
            }
            assert!(Instant::now() < deadline, "clean AIDE run did not clear audit:aide finding");
            std::thread::sleep(Duration::from_millis(25));
        }

        // Verify AuditHygiene and UnifiedReport include all 6 hygiene checks + latest audit runs.
        match execute_request(IpcRequest::AuditHygiene, &state, 0, 1000) {
            IpcResponse::Ok {
                data: Some(IpcPayload::AuditHygiene(h)),
                ..
            } => {
                assert_eq!(h.checks.len(), 6);
                assert!(h.checks.iter().all(|c| c.status == "pass"));
            }
            other => panic!("expected AuditHygiene payload, got {:?}", other),
        }

        match execute_request(IpcRequest::Report, &state, 0, 1000) {
            IpcResponse::Ok {
                data: Some(IpcPayload::Report(rep)),
                ..
            } => {
                assert_eq!(rep.hygiene_checks.len(), 6);
                assert!(rep.audit_runs.iter().any(|r| r.tool == "lynis"));
                assert!(rep.audit_runs.iter().any(|r| r.tool == "aide"));
            }
            other => panic!("expected Report payload, got {:?}", other),
        }

        // Verify dry-run refusal when allow_runs_in_dry_run = false.
        state.config.write().unwrap().audit.allow_runs_in_dry_run = false;
        match execute_request(
            IpcRequest::AuditRun {
                tool: AuditToolTarget::Lynis,
            },
            &state,
            0,
            1000,
        ) {
            IpcResponse::Error { message } => {
                assert!(message.contains("[dry-run]"), "message={}", message);
            }
            other => panic!("expected dry-run refusal error, got {:?}", other),
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_aegisctl_audit_argparse() {
        let script = r#"
import contextlib, importlib.machinery, importlib.util, io, os

aegisctl_path = os.path.join(os.environ['AEGIS_WORKSPACE_ROOT'], 'cli', 'aegisctl')
loader = importlib.machinery.SourceFileLoader('aegisctl_audit_mod', aegisctl_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

captured = []
def fake_send(sock, payload, timeout=120.0):
    captured.append(payload)
    cmd = payload['cmd']
    if cmd == 'audit_status':
        return {
            'status': 'ok',
            'data': {
                'running_tools': ['lynis'],
                'latest_runs': [{
                    'id': 'r1', 'tool': 'aide', 'started_at': '2026-11-30T10:00:00Z',
                    'finished_at': '2026-11-30T10:01:00Z', 'status': 'clean',
                    'warnings_count': 0, 'score': None, 'summary': 'AIDE clean', 'dry_run': True
                }],
                'history': []
            }
        }
    if cmd == 'audit_hygiene':
        return {
            'status': 'ok',
            'data': {
                'checked_at': '2026-11-30T10:05:00Z',
                'checks': [{
                    'id': 'selinux_enforcing', 'title': 'SELinux Enforcement',
                    'status': 'pass', 'summary': 'Enforcing', 'recommendation': 'Keep enforcing'
                }]
            }
        }
    if cmd == 'audit_run':
        return {
            'status': 'ok',
            'message': f"[dry-run] queued read-only audit tool(s): {payload['tool']}",
            'data': {'queued_tools': [payload['tool']], 'already_running': [], 'dry_run': True}
        }
    if cmd == 'report':
        return {
            'status': 'ok',
            'data': {
                'generated_at': '2026-11-30T10:06:00Z',
                'status': {
                    'version': '0.4.5', 'dry_run': True, 'uptime_seconds': 42,
                    'fanotify_active': True, 'threat_hashes_count': 2,
                    'yara_rules_files_loaded': 1, 'clamd_available': False,
                    'total_events_recorded': 0, 'quarantined_files_count': 0,
                    'allowlist_count': 0, 'open_findings_count': 0
                },
                'feeds': [],
                'findings': [],
                'recent_events': [],
                'hygiene_checks': [{
                    'id': 'kernel_reboot_pending', 'title': 'Kernel Reboot Pending',
                    'status': 'warn', 'summary': 'Newer kernel installed',
                    'recommendation': 'Reboot to activate newer kernel.'
                }],
                'audit_runs': [{
                    'id': 'r2', 'tool': 'lynis', 'started_at': '2026-11-30T10:00:00Z',
                    'finished_at': '2026-11-30T10:02:00Z', 'status': 'clean',
                    'warnings_count': 0, 'score': 86, 'summary': 'Lynis index 86', 'dry_run': True
                }]
            }
        }
    return {'status': 'ok', 'message': 'ok'}

mod.send_request = fake_send

buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    assert mod.cmd_audit(p.parse_args(['audit', 'status'])) == 0
    assert mod.cmd_audit(p.parse_args(['audit', 'hygiene'])) == 0
    assert mod.cmd_audit(p.parse_args(['audit', 'run', 'aide'])) == 0
    assert mod.cmd_audit(p.parse_args(['audit', 'run', 'lynis'])) == 0
    assert mod.cmd_audit(p.parse_args(['audit', 'run', 'rkhunter'])) == 0
    assert mod.cmd_audit(p.parse_args(['audit', 'run', 'chkrootkit'])) == 0
    assert mod.cmd_audit(p.parse_args(['audit', 'run', 'all'])) == 0
    assert mod.cmd_report(p.parse_args(['report'])) == 0

out = buf.getvalue()
assert '--- Security Hygiene ---' in out, out
assert '--- Latest Audit Runs ---' in out, out
assert 'Kernel Reboot Pending' in out, out
assert 'score=86' in out, out

assert captured == [
    {'cmd': 'audit_status'},
    {'cmd': 'audit_hygiene'},
    {'cmd': 'audit_run', 'tool': 'aide'},
    {'cmd': 'audit_run', 'tool': 'lynis'},
    {'cmd': 'audit_run', 'tool': 'rkhunter'},
    {'cmd': 'audit_run', 'tool': 'chkrootkit'},
    {'cmd': 'audit_run', 'tool': 'all'},
    {'cmd': 'report'},
], captured
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl audit argparse check");
        assert!(
            output.status.success(),
            "aegisctl audit argparse check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn test_db_ipc_polkit_auth_and_aegisctl_db_argparse() {
        use crate::db::Database;
        use aegis_common::config::AegisConfig;

        // 1. Polkit 4-tier auth matrix: DbStatus is read-only; DbVacuum requires org.aegis.rules.manage.
        assert!(IpcRequest::DbStatus.is_read_only());
        assert!(authorize_ipc_request_with_polkit(
            &IpcRequest::DbStatus,
            PeerRole::GroupMember,
            1000,
            700,
            Some(10),
            "aegis",
            |_, _, _, _| panic!("DbStatus must not invoke Polkit"),
        )
        .is_ok());
        assert!(authorize_ipc_request_with_polkit(
            &IpcRequest::DbStatus,
            PeerRole::Unauthorized,
            1001,
            701,
            Some(10),
            "aegis",
            |_, _, _, _| panic!("Unauthorized must not invoke Polkit"),
        )
        .is_err());
        assert!(authorize_ipc_request_with_polkit(
            &IpcRequest::DbStatus,
            PeerRole::DnsDaemon,
            990,
            702,
            None,
            "aegis",
            |_, _, _, _| panic!("DnsDaemon must not invoke Polkit"),
        )
        .is_err());

        assert_eq!(
            IpcRequest::DbVacuum.polkit_action_id(),
            Some("org.aegis.rules.manage")
        );
        assert!(authorize_ipc_request_with_polkit(
            &IpcRequest::DbVacuum,
            PeerRole::GroupMember,
            1000,
            703,
            Some(10),
            "aegis",
            |_, _, _, _| anyhow::bail!("polkit denied"),
        )
        .is_err());
        let mut seen_action = String::new();
        assert!(authorize_ipc_request_with_polkit(
            &IpcRequest::DbVacuum,
            PeerRole::GroupMember,
            1000,
            703,
            Some(10),
            "aegis",
            |_, _, _, act| {
                seen_action = act.to_string();
                Ok(())
            },
        )
        .is_ok());
        assert_eq!(seen_action, "org.aegis.rules.manage");
        assert!(authorize_ipc_request_with_polkit(
            &IpcRequest::DbVacuum,
            PeerRole::Root,
            0,
            704,
            None,
            "aegis",
            |_, _, _, _| panic!("Root must bypass Polkit"),
        )
        .is_ok());

        // 2. End-to-end IPC dispatch for DbStatus + DbVacuum (compacts cleanly even in dry-run).
        let tmp_dir =
            std::env::temp_dir().join(format!("aegis_ipc_db_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let mut cfg = AegisConfig::default();
        cfg.database.db_path = tmp_dir.join("aegis.db");
        cfg.database.event_log_path = tmp_dir.join("events.jsonl");
        let db = Database::open_and_init(&cfg.database.db_path, &cfg.database.event_log_path, 5, 2)
            .unwrap();
        let state = Arc::new(DaemonState::new(tmp_dir.join("config.toml"), cfg, db));

        match execute_request(IpcRequest::DbStatus, &state, 1000, 800) {
            IpcResponse::Ok {
                data: Some(IpcPayload::DbStatus(st)),
                ..
            } => {
                assert_eq!(st.auto_vacuum_mode, "incremental");
                assert!(st.page_size > 0);
            }
            other => panic!("expected DbStatus payload, got {:?}", other),
        }

        match execute_request(IpcRequest::DbVacuum, &state, 0, 800) {
            IpcResponse::Ok {
                data: Some(IpcPayload::DbVacuum(rep)),
                ..
            } => {
                assert_eq!(rep.auto_vacuum_mode, "incremental");
                assert_eq!(rep.freelist_after, 0);
                assert!(rep.dry_run);
            }
            other => panic!("expected DbVacuum payload, got {:?}", other),
        }

        let recent = state.get_recent_events(10).unwrap();
        assert!(
            recent.iter().any(|e| {
                e.details.get("action").and_then(|v| v.as_str()) == Some("db_vacuum")
                    && e.details.get("schema").and_then(|v| v.as_str())
                        == Some(crate::db::STAGE9A_TUNING_MARKER)
            }),
            "expected db_vacuum audit event with {}",
            crate::db::STAGE9A_TUNING_MARKER
        );

        let _ = fs::remove_dir_all(&tmp_dir);

        // 3. Verify `aegisctl db status` and `aegisctl db vacuum` argparse + output.
        let script = r#"
import contextlib, importlib.machinery, importlib.util, io, os

aegisctl_path = os.path.join(os.environ['AEGIS_WORKSPACE_ROOT'], 'cli', 'aegisctl')
loader = importlib.machinery.SourceFileLoader('aegisctl_db_mod', aegisctl_path)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

captured = []
def fake_send(sock, payload, timeout=120.0):
    captured.append(payload)
    if payload['cmd'] == 'db_status':
        return {
            'status': 'ok',
            'data': {
                'db_path': '/var/lib/aegis/aegis.db',
                'db_size_bytes': 65536,
                'wal_size_bytes': 4096,
                'page_size': 4096,
                'page_count': 16,
                'freelist_count': 2,
                'reclaimable_bytes': 8192,
                'auto_vacuum_mode': 'incremental',
            }
        }
    if payload['cmd'] == 'db_vacuum':
        return {
            'status': 'ok',
            'message': 'compacted SQLite DB',
            'data': {
                'db_path': '/var/lib/aegis/aegis.db',
                'pages_before': 16,
                'pages_after': 14,
                'freelist_before': 2,
                'freelist_after': 0,
                'size_bytes_before': 65536,
                'size_bytes_after': 57344,
                'reclaimed_bytes': 8192,
                'wal_checkpoint_busy': 0,
                'auto_vacuum_mode': 'incremental',
                'dry_run': True,
            }
        }
    return {'status': 'ok', 'message': 'ok'}

mod.send_request = fake_send
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    assert mod.cmd_db(p.parse_args(['db', 'status'])) == 0
    assert mod.cmd_db(p.parse_args(['db', 'vacuum'])) == 0

out = buf.getvalue()
assert 'incremental' in out, out
assert 'reclaimed' in out.lower() or 'compacted' in out.lower(), out
assert captured == [{'cmd': 'db_status'}, {'cmd': 'db_vacuum'}], captured
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl db argparse check");
        assert!(
            output.status.success(),
            "aegisctl db argparse check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn test_aegisctl_doctor_preflight_and_stage9b_artifacts() {
        let script = r#"
import contextlib, importlib.machinery, importlib.util, io, json, os, re

root = os.environ['AEGIS_WORKSPACE_ROOT']
loader = importlib.machinery.SourceFileLoader('aegisctl_doctor_mod', os.path.join(root, 'cli', 'aegisctl'))
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
p = mod.build_parser()

def healthy_responses():
    return {
        'status': {
            'status': 'ok',
            'data': {
                'version': '0.4.5',
                'mode': 'dry-run',
                'dry_run': True,
                'uptime_seconds': 3600,
                'fanotify_active': True,
                'fanotify_exec_timeouts': 0,
                'scand_online': True,
                'scand_pid': 4242,
                'ebpf_status': 'ACTIVE (13/13 CO-RE hooks attached)',
                'ebpf_attached_hooks': 13,
                'ebpf_total_hooks': 13,
                'ebpf_dropped_events': 0,
                'ebpf_userspace_dropped_events': 0,
                'behavior_rules_loaded': 9,
                'yara_rules_files_loaded': 4,
            },
        },
        'audit_hygiene': {
            'status': 'ok',
            'data': {
                'checked_at': '2026-12-02T20:00:00Z',
                'checks': [
                    {'id': 'selinux_enforcing', 'title': 'SELinux', 'status': 'pass', 'summary': 'SELinux Enforcing', 'recommendation': ''},
                    {'id': 'firewall_active', 'title': 'Firewall', 'status': 'pass', 'summary': 'firewalld active', 'recommendation': ''},
                    {'id': 'disk_encryption_luks', 'title': 'LUKS', 'status': 'pass', 'summary': 'LUKS active', 'recommendation': ''},
                ],
            },
        },
        'snapshot_list': {
            'status': 'ok',
            'data': {
                'btrfs_available': True,
                'source_subvol': '/home',
                'snapshot_dir': '/home/.aegis-snapshots',
                'free_percent': 42.5,
                'snapshots': [{'name': 'aegis-manual-20261202T200000Z-12345678', 'read_only': True}],
            },
        },
        'db_status': {
            'status': 'ok',
            'data': {
                'db_path': '/var/lib/aegis/aegis.db',
                'db_size_bytes': 65536,
                'wal_size_bytes': 4096,
                'reclaimable_bytes': 0,
                'auto_vacuum_mode': 'incremental',
            },
        },
        'rules_stats': {
            'status': 'ok',
            'data': {
                'rules': [
                    {'rule_id': 'r1', 'enabled': True, 'hits_count': 2},
                    {'rule_id': 'r2', 'enabled': True, 'hits_count': 0},
                ],
            },
        },
    }

def run_doctor(argv, responses, raise_on_status=False):
    seen = []
    def fake_send(sock, payload, timeout=120.0):
        cmd = payload['cmd']
        seen.append(cmd)
        if raise_on_status and cmd == 'status':
            raise mod.IpcClientError('Socket not found')
        return responses[cmd]
    mod.send_request = fake_send
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod.cmd_doctor(p.parse_args(argv))
    return rc, buf.getvalue(), seen

# 1. Clean READY FOR ENFORCE verdict (exit 0 normal and --strict, valid JSON)
rc, out, seen = run_doctor(['doctor', '--strict', '--json'], healthy_responses())
assert rc == 0, (rc, out)
assert seen == ['status', 'audit_hygiene', 'snapshot_list', 'db_status', 'rules_stats'], seen
rep = json.loads(out)
assert rep['verdict'] == 'READY FOR ENFORCE', rep
assert rep['fail_count'] == 0 and rep['warn_count'] == 0
assert rep['hygiene_summary_note'] is None

# 2. READY WITH WARNINGS: noisy rule + non-pass hygiene check -> exit 0 normal, exit 1 --strict
warn_resp = healthy_responses()
warn_resp['rules_stats']['data']['rules'][0]['hits_count'] = 12
warn_resp['audit_hygiene']['data']['checks'][1]['status'] = 'warn'
rc, out, _ = run_doctor(['doctor'], warn_resp)
assert rc == 0, (rc, out)
assert 'READY WITH WARNINGS' in out, out
assert 'Hygiene Note:' in out and 'firewall_active (warn)' in out, out
assert 'r1 (12 hits)' in out, out

rc_strict, out_strict, _ = run_doctor(['doctor', '--strict', '--json'], warn_resp)
assert rc_strict == 1, (rc_strict, out_strict)
rep_warn = json.loads(out_strict)
assert rep_warn['verdict'] == 'READY WITH WARNINGS'
assert rep_warn['warn_count'] >= 2
assert 'firewall_active (warn)' in (rep_warn['hygiene_summary_note'] or '')

# Raising --max-rule-hits above 12 clears the rule-noise warning
rc_hi, out_hi, _ = run_doctor(['doctor', '--max-rule-hits', '20', '--json'], warn_resp)
assert rc_hi == 0
rep_hi = json.loads(out_hi)
noise_chk = [c for c in rep_hi['checks'] if c['id'] == 'behavior_rules_noise'][0]
assert noise_chk['status'] == 'pass', noise_chk

# 3. NOT READY FOR ENFORCE: degraded eBPF + SELinux fail + offline scand -> exit 1
fail_resp = healthy_responses()
fail_resp['status']['data']['ebpf_status'] = 'DEGRADED (10/13 CO-RE hooks attached)'
fail_resp['status']['data']['ebpf_attached_hooks'] = 10
fail_resp['status']['data']['scand_online'] = False
fail_resp['audit_hygiene']['data']['checks'][0]['status'] = 'fail'
rc_fail, out_fail, _ = run_doctor(['doctor', '--json'], fail_resp)
assert rc_fail == 1, (rc_fail, out_fail)
rep_fail = json.loads(out_fail)
assert rep_fail['verdict'] == 'NOT READY FOR ENFORCE', rep_fail
assert rep_fail['fail_count'] >= 3, rep_fail
assert 'selinux_enforcing (fail)' in (rep_fail['hygiene_summary_note'] or '')

# ACTIVE prefix with attached < total still fails eBPF sensor check
partial_hooks_resp = healthy_responses()
partial_hooks_resp['status']['data']['ebpf_attached_hooks'] = 12
rc_ph, out_ph, _ = run_doctor(['doctor', '--json'], partial_hooks_resp)
assert rc_ph == 1, (rc_ph, out_ph)
rep_ph = json.loads(out_ph)
ebpf_chk_ph = [c for c in rep_ph['checks'] if c['id'] == 'ebpf_sensor'][0]
assert ebpf_chk_ph['status'] == 'fail', ebpf_chk_ph

# 4. Graceful degradation when daemon is offline or optional IPC endpoint fails (no crash)
rc_off, out_off, _ = run_doctor(['doctor', '--json'], {}, raise_on_status=True)
assert rc_off == 1
rep_off = json.loads(out_off)
assert rep_off['verdict'] == 'NOT READY FOR ENFORCE'

partial_resp = healthy_responses()
partial_resp['snapshot_list'] = {'status': 'error', 'message': 'btrfs probe disabled'}
rc_part, out_part, _ = run_doctor(['doctor', '--json'], partial_resp)
assert rc_part == 0
rep_part = json.loads(out_part)
assert rep_part['verdict'] == 'READY WITH WARNINGS'
snap_chk = [c for c in rep_part['checks'] if c['id'] == 'btrfs_snapshots'][0]
assert snap_chk['status'] == 'warn' and 'btrfs probe disabled' in snap_chk['detail']

# 5. Offline Stage 9b artifact invariant checks
def read_text(*rel_parts):
    with open(os.path.join(root, *rel_parts), encoding='utf-8') as f:
        return f.read()

aegisd_u = read_text('systemd', 'aegisd.service')
assert 'IPAddressDeny=any' in aegisd_u
assert 'MemoryDenyWriteExecute=true' in aegisd_u
assert '-/run/aegis-netd' in aegisd_u
assert 'ProtectKernelLogs=true' in aegisd_u
assert 'LimitCORE=0' in aegisd_u

scand_u = read_text('systemd', 'aegis-scand.service')
assert 'MemoryDenyWriteExecute=no' in scand_u
assert '-/run/clamd.scan' in scand_u

netd_u = read_text('systemd', 'aegis-netd.service')
assert 'IPAddressDeny=any' in netd_u
assert 'RestrictAddressFamilies=AF_UNIX AF_NETLINK' in netd_u
assert 'CapabilityBoundingSet=CAP_NET_ADMIN' in netd_u
assert 'MemoryDenyWriteExecute=true' in netd_u
assert 'PrivateNetwork=yes' not in netd_u

dnsd_u = read_text('systemd', 'aegis-dnsd.service')
assert 'User=aegis-dnsd' in dnsd_u
assert 'SupplementaryGroups=aegis' in dnsd_u
assert 'CapabilityBoundingSet=\n' in dnsd_u
assert 'MemoryDenyWriteExecute=true' in dnsd_u
assert 'PrivateUsers=yes' in dnsd_u

apply_u = read_text('systemd', 'aegis-update-apply.service')
assert '-/var/lib/clamav' in apply_u

notify_u = read_text('notify', 'aegis-notify.service')
assert 'IPAddressDeny=any' in notify_u
assert 'RestrictAddressFamilies=AF_UNIX' in notify_u

te = read_text('selinux', 'aegis.te')
assert te.count('{') == te.count('}'), 'unbalanced braces in aegis.te'
assert 'module aegis 1.0.0;' in te
assert 'role system_r types { aegisd_t aegis_scand_t aegis_netd_t aegis_dnsd_t };' in te
for dom, exe in [
    ('aegisd_t', 'aegisd_exec_t'),
    ('aegis_scand_t', 'aegis_scand_exec_t'),
    ('aegis_netd_t', 'aegis_netd_exec_t'),
    ('aegis_dnsd_t', 'aegis_dnsd_exec_t'),
]:
    assert f'type_transition init_t {exe}:process {dom};' in te, dom
assert 'allow unconfined_t aegisd_t:unix_stream_socket connectto;' in te
# Verify execmem is granted ONLY to aegis_scand_t
for line in te.splitlines():
    code = line.split('#')[0]
    if 'allow ' in code and 'execmem' in code:
        assert 'aegis_scand_t' in code and 'aegisd_t' not in code, line
    if 'allow aegisd_t ' in code:
        assert 'tcp_socket' not in code and 'udp_socket' not in code, line

fc = read_text('selinux', 'aegis.fc')
assert 'gen_context(' not in fc
for bin_name in ('aegisd', 'aegis-scand', 'aegis-netd', 'aegis-dnsd'):
    assert f'/usr/local/s?bin/{bin_name}' in fc, bin_name

resolved = read_text('config', 'resolved-aegis.conf.example')
active_lines = [l.strip() for l in resolved.splitlines() if l.strip() and not l.strip().startswith('#')]
assert 'DNS=127.0.0.55:5354' in active_lines
assert 'DNSOverTLS=opportunistic' in active_lines
assert 'DNSOverTLS=yes' not in active_lines
assert 'Domains=~.' not in active_lines
"#;
        let output = Command::new("/usr/bin/python3")
            .env("AEGIS_WORKSPACE_ROOT", workspace_aegis_root())
            .args(["-B", "-c", script])
            .output()
            .expect("execute python3 for aegisctl doctor and stage9b artifact checks");
        assert!(
            output.status.success(),
            "aegisctl doctor & stage9b artifact check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

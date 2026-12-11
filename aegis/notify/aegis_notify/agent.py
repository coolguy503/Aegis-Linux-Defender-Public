"""Core event-filtering, rate-limiting, persistence, and action-dispatch logic for `aegis-notify`."""

from __future__ import annotations

import logging
import os
import re
import subprocess
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple

from .dbus_backend import NotificationBackend, NotificationBackendError, NotificationSpec
from .ipc_client import IpcClientError, NotifyIpcClient
from .sanitizer import (
    escape_markup_field,
    sanitize_body_lines,
    sanitize_summary,
    validate_quarantine_target_path,
)

LOG = logging.getLogger("aegis_notify.agent")

DEDUP_WINDOW_SECS: float = 30.0
COALESCE_WINDOW_SECS: float = 10.0
MIN_NOTIFY_INTERVAL_SECS: float = 0.5
EXCESS_GENERATION_COOLDOWN_SECS: float = 10.0
RATE_LIMIT_BURST: float = 5.0
RATE_LIMIT_REFILL_SECS: float = 3.0  # 1 token every 3 s
MAX_TRACKED_NOTIFICATIONS: int = 256
DEFAULT_UI_BIN = "/usr/local/bin/aegis-ui"
SAFE_ALERT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def validate_alert_id(raw: Optional[str]) -> Optional[str]:
    """Validates an alert/event ID before passing it to `aegis-ui --alert-id` (rejects leading `-`)."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate or candidate.startswith("-"):
        return None
    if not SAFE_ALERT_ID_RE.match(candidate):
        return None
    return candidate

_EXCESS_NOTIFICATION_MARKER = "ExcessNotificationGeneration"

OPERATOR_ECHO_ACTIONS: FrozenSet[str] = frozenset(
    {
        "tree_keep_suspended",
        "tree_resume",
        "tree_kill",
        "tree_kill_refused_dry_run",
    }
)


class TokenBucket:
    """Thread-safe burst token bucket to prevent desktop notification floods."""

    def __init__(
        self,
        capacity: float = RATE_LIMIT_BURST,
        refill_interval_secs: float = RATE_LIMIT_REFILL_SECS,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._capacity = max(1.0, float(capacity))
        self._refill_interval = max(0.01, float(refill_interval_secs))
        self._clock = clock
        self._tokens = self._capacity
        self._last_refill = self._clock()

    def consume(self, cost: float = 1.0) -> bool:
        now = self._clock()
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0.0:
            self._tokens = min(
                self._capacity, self._tokens + (elapsed / self._refill_interval)
            )
            self._last_refill = now
        if self._tokens >= cost:
            self._tokens -= cost
            return True
        return False


@dataclass
class _CoalesceEntry:
    """Tracks rapid alerts sharing `(source, rule_id)` for in-place `replaces_id` updates."""

    first_ts: float
    last_ts: float
    notification_id: int
    count: int = 1


@dataclass
class NotificationContext:
    """Tracked metadata bound to a live D-Bus notification ID for safe action dispatch."""

    notification_id: int
    dedup_key: Tuple[str, str, str, str]
    coalesce_key: Tuple[str, str]
    source: str
    alert_id: Optional[str]
    rule_id_or_sig: str
    tree_id: Optional[int]
    is_suspended_tree: bool
    quarantine_path: Optional[str]
    allowed_actions: FrozenSet[str]
    dry_run: bool
    summary_text: str
    created_at: float


def _is_excess_notification_error(exc: BaseException) -> bool:
    return _EXCESS_NOTIFICATION_MARKER in str(exc)


def is_persistent_suspended_event(event: Dict[str, Any]) -> bool:
    """Returns True if the event represents a suspended process tree requiring operator action."""
    details = event.get("details")
    if not isinstance(details, dict):
        return False
    if details.get("requires_operator_action") is True:
        return True
    if details.get("persistent_notification") is True:
        return True
    action = str(details.get("action", "")).strip().lower()
    return action in {"suspend", "would_suspend"}


def extract_tree_id(details: Dict[str, Any]) -> Optional[int]:
    raw = details.get("tree_id")
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int) and raw > 0:
        return raw
    return None


def _default_ui_launcher(argv: List[str]) -> None:
    subprocess.Popen(
        argv,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


class AegisNotifyAgent:
    """Connects `aegisd` live events to freedesktop/KDE notifications and IPC actions."""

    def __init__(
        self,
        ipc_client: NotifyIpcClient,
        backend: NotificationBackend,
        *,
        ui_bin: Optional[str] = DEFAULT_UI_BIN,
        clock: Callable[[], float] = time.monotonic,
        dedup_window_secs: float = DEDUP_WINDOW_SECS,
        coalesce_window_secs: float = COALESCE_WINDOW_SECS,
        min_notify_interval_secs: float = MIN_NOTIFY_INTERVAL_SECS,
        excess_cooldown_secs: float = EXCESS_GENERATION_COOLDOWN_SECS,
        burst_capacity: float = RATE_LIMIT_BURST,
        refill_interval_secs: float = RATE_LIMIT_REFILL_SECS,
        max_tracked: int = MAX_TRACKED_NOTIFICATIONS,
        ui_launcher: Optional[Callable[[List[str]], None]] = None,
    ) -> None:
        self.ipc_client = ipc_client
        self.backend = backend
        self.ui_bin = ui_bin
        self._clock = clock
        self._dedup_window = float(dedup_window_secs)
        self._coalesce_window = max(0.0, float(coalesce_window_secs))
        self._min_notify_interval = max(0.0, float(min_notify_interval_secs))
        self._excess_cooldown_secs = max(0.0, float(excess_cooldown_secs))
        self._max_tracked = max(16, int(max_tracked))
        self._ui_launcher = ui_launcher or _default_ui_launcher

        self._lock = threading.Lock()
        self._bucket = TokenBucket(
            capacity=burst_capacity,
            refill_interval_secs=refill_interval_secs,
            clock=clock,
        )
        self._daemon_dry_run: bool = True
        self._contexts: "OrderedDict[int, NotificationContext]" = OrderedDict()
        # Maps dedup_key -> (last_notified_ts, active_notification_id_or_0)
        self._dedup_state: Dict[Tuple[str, str, str, str], Tuple[float, int]] = {}
        # Maps (source, rule_or_sig) -> _CoalesceEntry for in-place `replaces_id` coalescing
        self._coalesce_state: Dict[Tuple[str, str], _CoalesceEntry] = {}
        self._last_notify_ts: Optional[float] = None
        self._excess_cooldown_until: float = 0.0
        self._stop_event = threading.Event()
        self._executor = ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="aegis-notify-action"
        )

    @property
    def stop_event(self) -> threading.Event:
        return self._stop_event

    def request_stop(self) -> None:
        self._stop_event.set()

    def set_daemon_dry_run(self, dry_run: bool) -> None:
        with self._lock:
            self._daemon_dry_run = bool(dry_run)

    def should_notify(self, event: Dict[str, Any]) -> bool:
        """Filters out raw sensor noise, core info, operator echoes, and low-signal repeats."""
        source = str(event.get("source", "")).strip().lower()
        severity = str(event.get("severity", "info")).strip().lower()
        details = event.get("details")
        if not isinstance(details, dict):
            details = {}

        if source in {"ebpf_sensor", "core", ""}:
            return False

        action = str(details.get("action", "")).strip().lower()
        if action in OPERATOR_ECHO_ACTIONS:
            return False

        is_persistent = is_persistent_suspended_event(event)
        if details.get("dedup_of_alert_id") and not is_persistent:
            return False

        if source == "behavior_engine":
            return action != "logged"
        if source in {"quarantine", "anti_ransomware"}:
            return True
        if source in {"static_scanner", "network_defense", "system_audit"}:
            return severity in {"high", "critical"}
        return False

    def _is_dry_run_event(self, event: Dict[str, Any], details: Dict[str, Any]) -> bool:
        if details.get("dry_run") is True:
            return True
        if details.get("dry_run") is False:
            return False
        action = str(details.get("action", "")).lower()
        if action.startswith("would_"):
            return True
        action_taken = str(details.get("action_taken", "")).upper()
        if action_taken.startswith("DRY_RUN"):
            return True
        summary = str(event.get("summary", ""))
        if summary.startswith("[dry-run]"):
            return True
        with self._lock:
            return self._daemon_dry_run

    def _build_dedup_key(
        self,
        source: str,
        details: Dict[str, Any],
        is_persistent: bool,
        tree_id: Optional[int],
    ) -> Tuple[str, str, str, str]:
        if is_persistent and tree_id is not None:
            return ("suspended_tree", str(tree_id), "", "")
        rule_or_sig = str(
            details.get("rule_id")
            or details.get("signature")
            or details.get("finding_id")
            or details.get("ip")
            or ""
        )
        exe_or_path = str(
            details.get("target_exe")
            or details.get("original_path")
            or details.get("path")
            or ""
        )
        action = str(details.get("action") or "")
        return (source, rule_or_sig, exe_or_path, action)

    def _build_coalesce_key(
        self,
        source: str,
        details: Dict[str, Any],
        is_persistent: bool,
        tree_id: Optional[int],
    ) -> Tuple[str, str]:
        if is_persistent and tree_id is not None:
            return ("suspended_tree", str(tree_id))
        rule_or_sig = str(
            details.get("rule_id")
            or details.get("signature")
            or details.get("finding_id")
            or details.get("action")
            or ""
        )
        return (source, rule_or_sig)

    def _build_notification_spec(
        self,
        event: Dict[str, Any],
        details: Dict[str, Any],
        *,
        is_persistent: bool,
        dry_run: bool,
        tree_id: Optional[int],
        quarantine_path: Optional[str],
        replaces_id: int,
        coalesced_count: int = 1,
    ) -> Tuple[NotificationSpec, FrozenSet[str]]:
        source = str(event.get("source", "")).strip().lower()
        severity = str(event.get("severity", "info")).strip().lower()
        action = str(details.get("action", "")).strip()
        prefix = "[DRY-RUN] " if dry_run else ""

        if is_persistent:
            base_title = "Aegis: Process Tree Suspended"
        elif source == "behavior_engine":
            base_title = f"Aegis Behavior Alert ({severity.upper()})"
        elif source == "quarantine":
            base_title = "Aegis Quarantine"
        elif source == "static_scanner":
            base_title = "Aegis Malware Detection"
        elif source == "network_defense":
            base_title = "Aegis Network Defense"
        elif source == "anti_ransomware":
            base_title = "Aegis Anti-Ransomware Alert"
        else:
            base_title = f"Aegis Security Alert ({severity.upper()})"

        title = sanitize_summary(f"{prefix}{base_title}", max_len=160)

        body_lines: List[str] = []
        rule_or_sig = (
            details.get("rule_id")
            or details.get("signature")
            or details.get("finding_id")
        )
        if rule_or_sig:
            body_lines.append(f"Rule: {escape_markup_field(rule_or_sig, max_len=120)}")
        if action:
            body_lines.append(f"Action: {escape_markup_field(action, max_len=80)}")

        exe_or_path = (
            details.get("target_exe")
            or details.get("original_path")
            or details.get("path")
        )
        if exe_or_path:
            body_lines.append(f"Target: {escape_markup_field(exe_or_path, max_len=200)}")

        comm = details.get("target_comm") or event.get("process_name")
        pid = details.get("target_pid") or event.get("pid")
        proc_parts: List[str] = []
        if comm:
            proc_parts.append(escape_markup_field(comm, max_len=64))
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            proc_parts.append(f"pid={pid}")
        if tree_id is not None:
            proc_parts.append(f"tree={tree_id}")
        if proc_parts:
            body_lines.append("Process: " + " ".join(proc_parts))

        reason_or_summary = event.get("summary") or details.get("reason")
        if reason_or_summary:
            body_lines.append(escape_markup_field(reason_or_summary, max_len=240))
        if coalesced_count > 1:
            body_lines.append(
                f"Coalesced: {coalesced_count} matching alerts in last {int(round(self._coalesce_window))}s"
            )

        body = sanitize_body_lines(body_lines, max_body_len=600)

        actions: List[Tuple[str, str]] = [("default", "Open Aegis")]
        if is_persistent and tree_id is not None:
            actions.append(("kill", "Kill"))
        if quarantine_path is not None:
            actions.append(("quarantine", "Quarantine"))
        if is_persistent and tree_id is not None:
            actions.append(("allow_once", "Allow-once"))
        actions.append(("details", "Details"))

        allowed_actions = frozenset(k for k, _ in actions)

        if is_persistent:
            urgency = 2
            resident = True
            expire_ms = 0
            icon = "dialog-warning"
        else:
            urgency = 2 if (severity == "critical" or action in {"kill", "would_kill"}) else 1
            resident = False
            expire_ms = 10_000
            icon = "security-high"

        spec = NotificationSpec(
            app_name="Aegis",
            replaces_id=replaces_id,
            app_icon=icon,
            summary=title,
            body=body,
            actions=actions,
            urgency=urgency,
            resident=resident,
            category="security.alert",
            expire_timeout_ms=expire_ms,
        )
        return spec, allowed_actions

    def _record_excess_cooldown(self, exc: NotificationBackendError) -> None:
        if not _is_excess_notification_error(exc):
            return
        now = self._clock()
        with self._lock:
            self._excess_cooldown_until = max(
                self._excess_cooldown_until, now + self._excess_cooldown_secs
            )
        LOG.warning(
            "KDE notification spam guard triggered (%s); pausing desktop notifications for %.1fs",
            _EXCESS_NOTIFICATION_MARKER,
            self._excess_cooldown_secs,
        )

    def handle_event(self, event: Dict[str, Any]) -> Optional[int]:
        """Evaluates one `AegisEvent` and delivers a desktop notification if policy allows."""
        if not isinstance(event, dict) or not self.should_notify(event):
            return None

        source = str(event.get("source", "")).strip().lower()
        details = event.get("details")
        if not isinstance(details, dict):
            details = {}

        is_persistent = is_persistent_suspended_event(event)
        tree_id = extract_tree_id(details)
        dry_run = self._is_dry_run_event(event, details)
        dedup_key = self._build_dedup_key(source, details, is_persistent, tree_id)
        coalesce_key = self._build_coalesce_key(source, details, is_persistent, tree_id)
        now = self._clock()

        replaces_id = 0
        coalesced_count = 1
        with self._lock:
            if now < self._excess_cooldown_until:
                LOG.debug(
                    "suppressing desktop notification during ExcessNotificationGeneration cooldown (%.1fs left)",
                    self._excess_cooldown_until - now,
                )
                return None

            # Prune expired dedup and coalesce entries lazily to keep memory bounded.
            if len(self._dedup_state) > self._max_tracked * 2:
                cutoff = now - self._dedup_window
                self._dedup_state = {
                    k: v for k, v in self._dedup_state.items() if v[0] >= cutoff or v[1] != 0
                }
            if len(self._coalesce_state) > self._max_tracked * 2:
                coal_cutoff = now - self._coalesce_window
                self._coalesce_state = {
                    k: v
                    for k, v in self._coalesce_state.items()
                    if v.last_ts >= coal_cutoff or v.notification_id != 0
                }

            coal = self._coalesce_state.get(coalesce_key)
            coal_active = (
                coal is not None
                and self._coalesce_window > 0.0
                and (now - coal.last_ts) <= self._coalesce_window
            )
            if coal_active and coal is not None and coal.notification_id != 0 and coal.notification_id in self._contexts:
                replaces_id = coal.notification_id
                coalesced_count = coal.count + 1

            if replaces_id == 0:
                prev = self._dedup_state.get(dedup_key)
                if prev is not None:
                    prev_ts, prev_nid = prev
                    if prev_nid != 0 and prev_nid in self._contexts:
                        replaces_id = prev_nid
                    elif not is_persistent and (now - prev_ts) < self._dedup_window:
                        # Identical alert already shown and dismissed within cooldown window.
                        return None

            # Global minimum inter-notification spacing prevents tripping KDE's spam guard.
            if (
                not is_persistent
                and self._min_notify_interval > 0.0
                and self._last_notify_ts is not None
                and (now - self._last_notify_ts) < self._min_notify_interval
            ):
                if coal_active and coal is not None:
                    coal.count += 1
                    coal.last_ts = now
                LOG.debug(
                    "throttled desktop notification by %.2fs global cap for key=%s",
                    self._min_notify_interval,
                    coalesce_key,
                )
                return None

            # Persistent suspended-tree alerts bypass normal token-bucket throttling.
            if not is_persistent and not self._bucket.consume():
                if coal_active and coal is not None:
                    coal.count += 1
                    coal.last_ts = now
                LOG.debug("rate-limited desktop notification for key=%s", dedup_key)
                return None

            self._last_notify_ts = now

        raw_target = details.get("target_exe") or details.get("path")
        # Do not offer Quarantine button on an already-quarantined confirmation event.
        quarantine_path = (
            None
            if source == "quarantine"
            else validate_quarantine_target_path(raw_target)
        )

        spec, allowed_actions = self._build_notification_spec(
            event,
            details,
            is_persistent=is_persistent,
            dry_run=dry_run,
            tree_id=tree_id,
            quarantine_path=quarantine_path,
            replaces_id=replaces_id,
            coalesced_count=coalesced_count,
        )

        try:
            nid = self.backend.notify(spec)
        except NotificationBackendError as exc:
            self._record_excess_cooldown(exc)
            LOG.warning("failed to deliver notification: %s", exc)
            return None

        alert_id_raw = details.get("alert_id") or event.get("id")
        alert_id = str(alert_id_raw) if isinstance(alert_id_raw, str) and alert_id_raw else None
        rule_or_sig = str(
            details.get("rule_id")
            or details.get("signature")
            or details.get("finding_id")
            or source
        )

        ctx = NotificationContext(
            notification_id=nid,
            dedup_key=dedup_key,
            coalesce_key=coalesce_key,
            source=source,
            alert_id=alert_id,
            rule_id_or_sig=rule_or_sig,
            tree_id=tree_id,
            is_suspended_tree=is_persistent and tree_id is not None,
            quarantine_path=quarantine_path,
            allowed_actions=allowed_actions,
            dry_run=dry_run,
            summary_text=str(event.get("summary", "")),
            created_at=now,
        )

        with self._lock:
            self._contexts[nid] = ctx
            self._contexts.move_to_end(nid)
            while len(self._contexts) > self._max_tracked:
                evicted_nid, evicted_ctx = self._contexts.popitem(last=False)
                cur_dedup = self._dedup_state.get(evicted_ctx.dedup_key)
                if cur_dedup is not None and cur_dedup[1] == evicted_nid:
                    self._dedup_state[evicted_ctx.dedup_key] = (cur_dedup[0], 0)
                cur_coal = self._coalesce_state.get(evicted_ctx.coalesce_key)
                if cur_coal is not None and cur_coal.notification_id == evicted_nid:
                    cur_coal.notification_id = 0
            self._dedup_state[dedup_key] = (now, nid)
            prev_coal = self._coalesce_state.get(coalesce_key)
            if (
                prev_coal is not None
                and replaces_id != 0
                and prev_coal.notification_id == replaces_id
            ):
                prev_coal.last_ts = now
                prev_coal.notification_id = nid
                prev_coal.count = coalesced_count
            else:
                self._coalesce_state[coalesce_key] = _CoalesceEntry(
                    first_ts=now,
                    last_ts=now,
                    notification_id=nid,
                    count=1,
                )

        return nid

    def handle_notification_closed(self, notification_id: int, reason: int) -> None:
        """Cleans up tracked context when KDE/user closes a notification."""
        _ = reason
        with self._lock:
            ctx = self._contexts.pop(notification_id, None)
            if ctx is not None:
                prev = self._dedup_state.get(ctx.dedup_key)
                if prev is not None and prev[1] == notification_id:
                    self._dedup_state[ctx.dedup_key] = (prev[0], 0)
                cur_coal = self._coalesce_state.get(ctx.coalesce_key)
                if cur_coal is not None and cur_coal.notification_id == notification_id:
                    cur_coal.notification_id = 0

    def handle_action_invoked(
        self, notification_id: int, action_key: str
    ) -> Optional[Future[None]]:
        """Validates notification_id + action_key and dispatches IPC work off the monitor thread."""
        LOG.info(
            "ActionInvoked received: notification_id=%d action=%r",
            notification_id,
            action_key,
        )
        with self._lock:
            ctx = self._contexts.get(notification_id)

        if ctx is None:
            LOG.warning(
                "ignoring ActionInvoked for unknown/stale notification_id=%d action=%r",
                notification_id,
                action_key,
            )
            return None

        if action_key not in ctx.allowed_actions:
            LOG.warning(
                "ignoring disallowed action %r for notification_id=%d (allowed=%s)",
                action_key,
                notification_id,
                sorted(ctx.allowed_actions),
            )
            return None

        return self._executor.submit(self._execute_action, ctx, action_key)

    def _send_feedback_toast(
        self, title: str, body: str, *, is_error: bool = False
    ) -> None:
        now = self._clock()
        with self._lock:
            if now < self._excess_cooldown_until:
                return
        spec = NotificationSpec(
            app_name="Aegis",
            replaces_id=0,
            app_icon="dialog-error" if is_error else "dialog-information",
            summary=sanitize_summary(title, max_len=160),
            body=sanitize_body_lines([escape_markup_field(body, max_len=550)], max_body_len=600),
            actions=[],
            urgency=1,
            resident=False,
            category="security.alert",
            expire_timeout_ms=8_000,
        )
        try:
            self.backend.notify(spec)
        except NotificationBackendError as exc:
            self._record_excess_cooldown(exc)
            LOG.warning("failed to send feedback toast: %s", exc)

    def _clear_resolved_notification(self, ctx: NotificationContext) -> None:
        self.handle_notification_closed(ctx.notification_id, 0)
        self.backend.close(ctx.notification_id)

    def _execute_action(self, ctx: NotificationContext, action_key: str) -> None:
        try:
            if action_key == "kill":
                if ctx.tree_id is None:
                    return
                resp = self.ipc_client.tree_kill(ctx.tree_id)
                if resp.get("status") == "ok":
                    self._clear_resolved_notification(ctx)
                    self._send_feedback_toast(
                        "Aegis: Process Tree Terminated",
                        str(resp.get("message", f"tree {ctx.tree_id} killed")),
                    )
                else:
                    self._send_feedback_toast(
                        "Aegis: Kill Failed",
                        str(resp.get("message", "tree_kill failed")),
                        is_error=True,
                    )
                return

            if action_key == "allow_once":
                if ctx.tree_id is None or not ctx.is_suspended_tree:
                    return
                resp = self.ipc_client.tree_resume(ctx.tree_id)
                if resp.get("status") == "ok":
                    self._clear_resolved_notification(ctx)
                    self._send_feedback_toast(
                        "Aegis: Process Tree Resumed",
                        str(resp.get("message", f"tree {ctx.tree_id} resumed")),
                    )
                else:
                    self._send_feedback_toast(
                        "Aegis: Resume Denied / Failed",
                        str(resp.get("message", "tree_resume failed")),
                        is_error=True,
                    )
                return

            if action_key == "quarantine":
                if not ctx.quarantine_path:
                    return
                reason = f"operator quarantine via aegis-notify ({ctx.rule_id_or_sig})"
                resp = self.ipc_client.quarantine_file(
                    ctx.quarantine_path,
                    reason,
                    rule_or_alert_id=ctx.alert_id,
                )
                if resp.get("status") == "ok":
                    self._send_feedback_toast(
                        "Aegis: Quarantine Result",
                        str(resp.get("message", "quarantine completed")),
                    )
                else:
                    self._send_feedback_toast(
                        "Aegis: Quarantine Failed",
                        str(resp.get("message", "quarantine_file failed")),
                        is_error=True,
                    )
                return

            if action_key in {"default", "details"}:
                self._handle_details_action(ctx)
                return
        except IpcClientError as exc:
            self._send_feedback_toast(
                f"Aegis: Action '{action_key}' Error",
                str(exc),
                is_error=True,
            )
        except Exception as exc:
            LOG.exception("unexpected error executing notification action %r", action_key)
            self._send_feedback_toast(
                f"Aegis: Action '{action_key}' Error",
                str(exc),
                is_error=True,
            )

    def _handle_details_action(self, ctx: NotificationContext) -> None:
        # 1. Prefer launching `aegis-ui --socket <socket_path> [--alert-id <safe_id>]` with fixed
        #    argv (shell=False) whenever `--ui-bin` exists and is executable.
        if (
            self.ui_bin
            and os.path.isfile(self.ui_bin)
            and os.access(self.ui_bin, os.X_OK)
        ):
            argv = [self.ui_bin, "--socket", self.ipc_client.socket_path]
            safe_alert_id = validate_alert_id(ctx.alert_id)
            if safe_alert_id is not None:
                argv.extend(["--alert-id", safe_alert_id])
            try:
                LOG.info("launching aegis-ui via fixed argv: %s", argv)
                self._ui_launcher(argv)
                return
            except OSError as exc:
                LOG.warning(
                    "failed to launch aegis-ui (%s); falling back to explanation toast",
                    exc,
                )
        else:
            LOG.warning(
                "ui-bin %r is missing or not executable; falling back to explanation toast",
                self.ui_bin,
            )

        # 2. Fallback: query `rules_explain` for behavior_engine alerts and show sanitized summary.
        if ctx.source == "behavior_engine" and ctx.alert_id:
            resp = self.ipc_client.rules_explain(ctx.alert_id)
            if resp.get("status") == "ok":
                hit = resp.get("data", {}).get("hit", {})
                if isinstance(hit, dict):
                    steps = hit.get("matched_events")
                    step_count = len(steps) if isinstance(steps, list) else 0
                    lines = [
                        f"Rule: {escape_markup_field(hit.get('rule_id', ctx.rule_id_or_sig), max_len=120)}",
                        f"Action: {escape_markup_field(hit.get('action', ''), max_len=80)} "
                        f"(score={hit.get('cumulative_score', 0)})",
                        f"Target: {escape_markup_field(hit.get('target_exe', ''), max_len=180)}",
                        f"Matched steps: {step_count}",
                    ]
                    if hit.get("reason"):
                        lines.append(escape_markup_field(hit.get("reason"), max_len=200))
                    spec = NotificationSpec(
                        app_name="Aegis",
                        replaces_id=0,
                        app_icon="dialog-information",
                        summary=sanitize_summary("Aegis: Alert Explanation", max_len=160),
                        body=sanitize_body_lines(lines, max_body_len=600),
                        actions=[],
                        urgency=1,
                        resident=False,
                        category="security.alert",
                        expire_timeout_ms=12_000,
                    )
                    try:
                        self.backend.notify(spec)
                    except NotificationBackendError as exc:
                        self._record_excess_cooldown(exc)
                        LOG.warning("failed to show details toast: %s", exc)
                    return

        self._send_feedback_toast(
            "Aegis: Event Details",
            ctx.summary_text or f"Alert {ctx.rule_id_or_sig}",
        )

    def run(self) -> None:
        """Starts the D-Bus signal listener and blocks on the reconnecting IPC event stream."""
        self.backend.start_signal_listener(
            self.handle_action_invoked,
            self.handle_notification_closed,
            self._stop_event,
        )
        try:
            self.ipc_client.stream_events(
                self._stop_event,
                self.handle_event,
                on_connect=self.set_daemon_dry_run,
            )
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self._stop_event.set()
        self.backend.stop()
        self._executor.shutdown(wait=True, cancel_futures=False)

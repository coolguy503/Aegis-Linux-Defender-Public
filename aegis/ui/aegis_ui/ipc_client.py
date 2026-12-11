"""Tiered JSON-lines Unix socket IPC clients and Qt background workers for aegis-ui.

HARD SECURITY BOUNDARIES:
- `ReadOnlyIpcClient` allowlists ONLY the 13 read-only IPC commands.
- `OperatorIpcClient` allowlists ONLY the 7 explicit Polkit/daemon-gated operator action
  commands (`net_unblock_ip`, `tree_resume`, `tree_kill`, `snapshot_create`,
  `snapshot_restore_file`, `audit_run`, `db_vacuum`) with a 70 s Polkit timeout.
- Any command outside these allowlists is rejected before serializing or opening a socket.
- Caps incoming line length to bound memory against malformed/oversized responses.
- Zero subprocess, direct Polkit, or network calls (`aegisd` enforces SO_PEERCRED & Polkit).
"""

from __future__ import annotations

import json
import queue
import re
import socket
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Tuple

from PySide6.QtCore import QThread, Signal

DEFAULT_SOCKET_PATH = "/run/aegis/aegis.sock"

# Strictly enforced client-side read-only IPC allowlist (13 commands covering Stages 1-9).
ALLOWED_READ_ONLY_CMDS: FrozenSet[str] = frozenset(
    {
        "status",
        "list_events",
        "subscribe_events",
        "report",
        "rules_stats",
        "rules_explain",
        "net_list_blocked",
        "tree_list",
        "snapshot_list",
        "snapshot_rollback_plan",
        "audit_status",
        "audit_hygiene",
        "db_status",
    }
)

# Strictly enforced client-side operator action allowlist (7 explicit Polkit/daemon-gated commands).
ALLOWED_OPERATOR_ACTION_CMDS: FrozenSet[str] = frozenset(
    {
        "net_unblock_ip",
        "tree_resume",
        "tree_kill",
        "snapshot_create",
        "snapshot_restore_file",
        "audit_run",
        "db_vacuum",
    }
)

# Socket timeout for interactive Polkit-gated actions (exceeds aegisd's 60 s Polkit deadline).
POLKIT_ACTION_TIMEOUT_SECS: float = 70.0

# Maximum bytes accepted for a single JSON-lines response from aegisd (4 MiB).
MAX_INCOMING_LINE_BYTES: int = 4 * 1024 * 1024

# Maximum bytes accepted for a single outgoing request (matches aegisd MAX_IPC_LINE_BYTES).
MAX_OUTGOING_LINE_BYTES: int = 65_536

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")


def sanitize_plain_text(value: Any, *, allow_newlines: bool = False) -> str:
    """Normalizes untrusted daemon strings for safe plain-text Qt display.

    Strips ANSI escape sequences and replaces C0/DEL/C1 control characters so untrusted
    filenames, process comms, or details cannot inject terminal/UI control sequences.
    HTML metacharacters (`<`, `>`, `&`) are intentionally preserved verbatim as plain text
    because all Qt widgets use `Qt.TextFormat.PlainText` / `QPlainTextEdit` / `DisplayRole`.
    """
    if value is None:
        return ""
    text = str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    out: List[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\n":
            out.append("\n" if allow_newlines else " ")
        elif ch == "\t":
            out.append("\t" if allow_newlines else " ")
        elif ch == "\r":
            continue
        elif code < 0x20 or (0x7F <= code <= 0x9F):
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


class IpcClientError(Exception):
    """Raised when IPC communication fails, exceeds limits, or aegisd returns an error."""


class ReadOnlyViolationError(IpcClientError):
    """Raised when a caller attempts to send any command outside ALLOWED_READ_ONLY_CMDS."""


class OperatorActionViolationError(IpcClientError):
    """Raised when a caller attempts to send an action outside ALLOWED_OPERATOR_ACTION_CMDS."""


class IpcPermissionError(IpcClientError):
    """Raised when the Unix socket rejects connection due to missing permissions/group."""


class BoundedSocketLineReader:
    """Reads newline-delimited UTF-8 lines from a socket with a strict per-line byte cap."""

    def __init__(self, sock: socket.socket, max_line_bytes: int = MAX_INCOMING_LINE_BYTES) -> None:
        self._sock = sock
        self._max_line_bytes = max(64, int(max_line_bytes))
        self._buf = bytearray()

    def readline(self) -> Optional[str]:
        """Returns the next complete line (without trailing newline), or None on clean EOF."""
        while True:
            nl_idx = self._buf.find(b"\n")
            if nl_idx != -1:
                if nl_idx > self._max_line_bytes:
                    raise IpcClientError(
                        f"incoming IPC line exceeded {self._max_line_bytes} byte cap"
                    )
                raw = bytes(self._buf[:nl_idx])
                del self._buf[: nl_idx + 1]
                return raw.decode("utf-8", errors="replace")

            if len(self._buf) > self._max_line_bytes:
                raise IpcClientError(
                    f"incoming IPC line exceeded {self._max_line_bytes} byte cap"
                )

            chunk = self._sock.recv(16384)
            if not chunk:
                if not self._buf:
                    return None
                if len(self._buf) > self._max_line_bytes:
                    raise IpcClientError(
                        f"incoming IPC line exceeded {self._max_line_bytes} byte cap"
                    )
                raw = bytes(self._buf)
                self._buf.clear()
                return raw.decode("utf-8", errors="replace")
            self._buf.extend(chunk)


class ReadOnlyIpcClient:
    """Strictly read-only JSON-lines Unix socket client for aegisd."""

    def __init__(
        self,
        socket_path: str = DEFAULT_SOCKET_PATH,
        *,
        timeout: float = 10.0,
        max_line_bytes: int = MAX_INCOMING_LINE_BYTES,
    ) -> None:
        self.socket_path = socket_path
        self.timeout = float(timeout)
        self.max_line_bytes = max(64, int(max_line_bytes))

    @staticmethod
    def validate_read_only_payload(payload: Dict[str, Any]) -> str:
        """Enforces the strict 6-command read-only allowlist before any serialization."""
        if not isinstance(payload, dict):
            raise ReadOnlyViolationError("IPC payload must be a dict")
        cmd = payload.get("cmd")
        if not isinstance(cmd, str) or cmd not in ALLOWED_READ_ONLY_CMDS:
            raise ReadOnlyViolationError(
                f"command {cmd!r} is forbidden in read-only aegis-ui client"
            )
        return cmd

    def _encode_request(self, payload: Dict[str, Any]) -> bytes:
        self.validate_read_only_payload(payload)
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        if len(encoded) > MAX_OUTGOING_LINE_BYTES:
            raise IpcClientError(
                f"outgoing IPC request exceeded {MAX_OUTGOING_LINE_BYTES} bytes"
            )
        return encoded

    def _connect(self, timeout: Optional[float] = None) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout if timeout is None else timeout)
        try:
            sock.connect(self.socket_path)
            return sock
        except FileNotFoundError as exc:
            sock.close()
            raise IpcClientError(
                f"Socket '{self.socket_path}' not found. Is aegisd.service running?"
            ) from exc
        except PermissionError as exc:
            sock.close()
            raise IpcPermissionError(
                f"Permission denied connecting to '{self.socket_path}'. "
                "Ensure your user is in the 'aegis' group."
            ) from exc
        except OSError as exc:
            sock.close()
            raise IpcClientError(f"Socket connection failed: {exc}") from exc

    def send_request(
        self,
        payload: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Validates, sends one read-only JSON-line request, and returns the parsed response."""
        cmd = self.validate_read_only_payload(payload)
        if cmd == "subscribe_events":
            raise IpcClientError("use open_event_stream() for subscribe_events")
        wire = self._encode_request(payload)

        sock = self._connect(timeout=timeout)
        try:
            sock.sendall(wire)
            reader = BoundedSocketLineReader(sock, max_line_bytes=self.max_line_bytes)
            raw_line = reader.readline()
            if raw_line is None or not raw_line.strip():
                raise IpcClientError("aegisd closed the connection without responding")
            try:
                resp = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise IpcClientError(f"malformed JSON response from aegisd: {exc}") from exc
            if not isinstance(resp, dict):
                raise IpcClientError("unexpected non-object IPC response from aegisd")
            return resp
        except socket.timeout as exc:
            raise IpcClientError("timed out waiting for response from aegisd") from exc
        except OSError as exc:
            raise IpcClientError(f"socket I/O error: {exc}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _require_ok_data(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        resp = self.send_request(payload)
        if resp.get("status") != "ok":
            msg = sanitize_plain_text(resp.get("message", "aegisd returned an error"))
            raise IpcClientError(msg)
        data = resp.get("data")
        if not isinstance(data, dict):
            return {}
        return data

    def get_status(self) -> Dict[str, Any]:
        return self._require_ok_data({"cmd": "status"})

    def list_events(self, limit: int = 500) -> List[Dict[str, Any]]:
        clamped = max(1, min(500, int(limit)))
        data = self._require_ok_data({"cmd": "list_events", "limit": clamped})
        events = data.get("events", [])
        return [ev for ev in events if isinstance(ev, dict)] if isinstance(events, list) else []

    def get_report(self) -> Dict[str, Any]:
        return self._require_ok_data({"cmd": "report"})

    def get_rules_stats(self) -> List[Dict[str, Any]]:
        data = self._require_ok_data({"cmd": "rules_stats"})
        rules = data.get("rules", [])
        return [r for r in rules if isinstance(r, dict)] if isinstance(rules, list) else []

    def explain_alert(self, alert_id: str) -> Dict[str, Any]:
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise IpcClientError("alert_id must be a non-empty string")
        data = self._require_ok_data({"cmd": "rules_explain", "alert_id": alert_id.strip()})
        hit = data.get("hit")
        if not isinstance(hit, dict):
            raise IpcClientError("missing 'hit' object in rules_explain response")
        return hit

    def list_blocked_ips(self) -> List[Dict[str, Any]]:
        data = self._require_ok_data({"cmd": "net_list_blocked"})
        entries = data.get("entries", [])
        return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []

    def list_suspended_trees(self) -> List[Dict[str, Any]]:
        data = self._require_ok_data({"cmd": "tree_list"})
        trees = data.get("trees", [])
        return [t for t in trees if isinstance(t, dict)] if isinstance(trees, list) else []

    def list_snapshots(self) -> Dict[str, Any]:
        return self._require_ok_data({"cmd": "snapshot_list"})

    def get_snapshot_rollback_plan(self, name: str) -> Dict[str, Any]:
        if not isinstance(name, str) or not name.strip():
            raise IpcClientError("snapshot name must be a non-empty string")
        return self._require_ok_data({"cmd": "snapshot_rollback_plan", "name": name.strip()})

    def get_audit_status(self) -> Dict[str, Any]:
        return self._require_ok_data({"cmd": "audit_status"})

    def get_audit_hygiene(self) -> Dict[str, Any]:
        return self._require_ok_data({"cmd": "audit_hygiene"})

    def get_db_status(self) -> Dict[str, Any]:
        return self._require_ok_data({"cmd": "db_status"})

    def open_event_stream(
        self,
        *,
        connect_timeout: float = 5.0,
        read_timeout: float = 1.0,
    ) -> Tuple[socket.socket, BoundedSocketLineReader, str]:
        """Opens a live `subscribe_events` stream and verifies the initial `ok` header line.

        Returns `(sock, reader, header_message)`. Caller owns closing `sock`.
        """
        wire = self._encode_request({"cmd": "subscribe_events"})
        sock = self._connect(timeout=connect_timeout)
        try:
            sock.sendall(wire)
            reader = BoundedSocketLineReader(sock, max_line_bytes=self.max_line_bytes)
            first_line = reader.readline()
            if first_line is None or not first_line.strip():
                raise IpcClientError("aegisd closed event stream before sending header")
            header = json.loads(first_line)
            if not isinstance(header, dict) or header.get("status") != "ok":
                msg = (
                    sanitize_plain_text(header.get("message", "subscription rejected"))
                    if isinstance(header, dict)
                    else "invalid subscribe_events header"
                )
                raise IpcClientError(msg)
            sock.settimeout(read_timeout)
            return sock, reader, sanitize_plain_text(header.get("message", "subscribed"))
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def iter_stream_events(
        self,
        reader: BoundedSocketLineReader,
        stop_event: threading.Event,
    ) -> Iterator[Dict[str, Any]]:
        """Yields live `AegisEvent` dicts from an already-subscribed `BoundedSocketLineReader`."""
        while not stop_event.is_set():
            try:
                line = reader.readline()
            except socket.timeout:
                continue
            except OSError as exc:
                if stop_event.is_set():
                    return
                raise IpcClientError(f"event stream read failed: {exc}") from exc

            if line is None:
                if stop_event.is_set():
                    return
                raise IpcClientError("aegisd closed live event stream")
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("status") == "stream_event":
                ev = msg.get("event")
                if isinstance(ev, dict):
                    yield ev


class OperatorIpcClient(ReadOnlyIpcClient):
    """Tiered IPC client adding ONLY the 7 explicit Polkit/daemon-gated operator actions."""

    @staticmethod
    def validate_operator_action_payload(payload: Dict[str, Any]) -> str:
        if not isinstance(payload, dict):
            raise OperatorActionViolationError("operator action payload must be a dict")
        cmd = payload.get("cmd")
        if not isinstance(cmd, str) or cmd not in ALLOWED_OPERATOR_ACTION_CMDS:
            raise OperatorActionViolationError(
                f"command {cmd!r} is forbidden in aegis-ui operator action client"
            )
        return cmd

    def send_action(
        self,
        payload: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Validates against `ALLOWED_OPERATOR_ACTION_CMDS` and sends one action request."""
        self.validate_operator_action_payload(payload)
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        if len(encoded) > MAX_OUTGOING_LINE_BYTES:
            raise IpcClientError(
                f"outgoing IPC action exceeded {MAX_OUTGOING_LINE_BYTES} bytes"
            )
        sock = self._connect(
            timeout=POLKIT_ACTION_TIMEOUT_SECS if timeout is None else float(timeout)
        )
        try:
            sock.sendall(encoded)
            reader = BoundedSocketLineReader(sock, max_line_bytes=self.max_line_bytes)
            raw_line = reader.readline()
            if raw_line is None or not raw_line.strip():
                raise IpcClientError("aegisd closed the connection without responding")
            try:
                resp = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise IpcClientError(f"malformed JSON response from aegisd: {exc}") from exc
            if not isinstance(resp, dict):
                raise IpcClientError("unexpected non-object IPC response from aegisd")
            if resp.get("status") != "ok":
                msg = sanitize_plain_text(resp.get("message", "aegisd rejected action"))
                raise IpcClientError(msg)
            return resp
        except socket.timeout as exc:
            raise IpcClientError("timed out waiting for Polkit/aegisd action response") from exc
        except OSError as exc:
            raise IpcClientError(f"socket I/O error: {exc}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def net_unblock_ip(self, ip: str) -> Dict[str, Any]:
        if not isinstance(ip, str) or not ip.strip():
            raise IpcClientError("ip must be a non-empty string")
        return self.send_action({"cmd": "net_unblock_ip", "ip": ip.strip()})

    def tree_resume(self, tree_id: int) -> Dict[str, Any]:
        tid = int(tree_id)
        if tid <= 0:
            raise IpcClientError("tree_id must be a positive integer")
        return self.send_action({"cmd": "tree_resume", "tree_id": tid})

    def tree_kill(self, tree_id: int) -> Dict[str, Any]:
        tid = int(tree_id)
        if tid <= 0:
            raise IpcClientError("tree_id must be a positive integer")
        return self.send_action({"cmd": "tree_kill", "tree_id": tid})

    def snapshot_create(self, reason: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"cmd": "snapshot_create"}
        if isinstance(reason, str) and reason.strip():
            payload["reason"] = reason.strip()
        return self.send_action(payload)

    def snapshot_restore_file(self, name: str, rel_path: str) -> Dict[str, Any]:
        if not isinstance(name, str) or not name.strip():
            raise IpcClientError("snapshot name must be non-empty")
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise IpcClientError("rel_path must be non-empty")
        return self.send_action(
            {"cmd": "snapshot_restore_file", "name": name.strip(), "rel_path": rel_path.strip()}
        )

    def audit_run(self, tool: str) -> Dict[str, Any]:
        allowed_tools = {"aide", "lynis", "rkhunter", "chkrootkit", "all"}
        clean = str(tool or "").strip().lower()
        if clean not in allowed_tools:
            raise IpcClientError(f"invalid audit tool {tool!r}")
        return self.send_action({"cmd": "audit_run", "tool": clean})

    def db_vacuum(self) -> Dict[str, Any]:
        return self.send_action({"cmd": "db_vacuum"})


class ActionWorker(QThread):
    """Runs a single allowlisted `OperatorIpcClient` action off the Qt GUI thread."""

    action_succeeded = Signal(str, str, dict)
    action_failed = Signal(str, str)

    def __init__(
        self,
        client: OperatorIpcClient,
        payload: Dict[str, Any],
        *,
        timeout: float = POLKIT_ACTION_TIMEOUT_SECS,
        parent: Optional[Any] = None,
    ) -> None:
        super().__init__(parent)
        self._client = client
        self._payload = dict(payload)
        self._timeout = float(timeout)

    def run(self) -> None:
        cmd = str(self._payload.get("cmd", "unknown"))
        try:
            resp = self._client.send_action(self._payload, timeout=self._timeout)
            msg = sanitize_plain_text(resp.get("message", "completed"))
            data = resp.get("data")
            self.action_succeeded.emit(cmd, msg, data if isinstance(data, dict) else {})
        except IpcClientError as exc:
            self.action_failed.emit(cmd, sanitize_plain_text(str(exc)))
        except Exception as exc:  # pragma: no cover - defensive guard
            self.action_failed.emit(cmd, sanitize_plain_text(f"unexpected action error: {exc}"))


class EventStreamWorker(QThread):
    """Background worker that maintains the live `subscribe_events` connection.

    Reconnects with exponential backoff and strictly subscribes BEFORE fetching the
    `list_events(500)` backfill on each connection so no events are missed in the gap.
    """

    connected = Signal(str)
    disconnected = Signal(str)
    backfill_received = Signal(list)
    event_received = Signal(dict)

    def __init__(
        self,
        client: ReadOnlyIpcClient,
        *,
        backfill_limit: int = 500,
        initial_backoff_sec: float = 1.0,
        max_backoff_sec: float = 5.0,
        read_timeout_sec: float = 0.25,
        parent: Optional[Any] = None,
    ) -> None:
        super().__init__(parent)
        self._client = client
        self._backfill_limit = max(1, min(500, int(backfill_limit)))
        self._initial_backoff = max(0.05, float(initial_backoff_sec))
        self._max_backoff = max(self._initial_backoff, float(max_backoff_sec))
        self._read_timeout = max(0.05, float(read_timeout_sec))
        self._stop_event = threading.Event()
        self._sock_lock = threading.Lock()
        self._active_sock: Optional[socket.socket] = None

    def stop(self) -> None:
        self._stop_event.set()
        with self._sock_lock:
            sock = self._active_sock
            self._active_sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def run(self) -> None:
        backoff = self._initial_backoff
        while not self._stop_event.is_set():
            sock: Optional[socket.socket] = None
            try:
                # Step 1: Subscribe FIRST so broadcast events emitted during backfill are buffered.
                sock, reader, msg = self._client.open_event_stream(
                    connect_timeout=min(self._client.timeout, 5.0),
                    read_timeout=self._read_timeout,
                )
                with self._sock_lock:
                    if self._stop_event.is_set():
                        break
                    self._active_sock = sock

                backoff = self._initial_backoff
                self.connected.emit(msg)

                # Step 2: Fetch recent events backfill AFTER subscribe is active.
                if not self._stop_event.is_set():
                    try:
                        backfill = self._client.list_events(limit=self._backfill_limit)
                        if not self._stop_event.is_set():
                            self.backfill_received.emit(backfill)
                    except IpcClientError:
                        # Non-fatal: live stream is already open and will continue delivering.
                        pass

                # Step 3: Drain live events until disconnect or stop().
                for ev in self._client.iter_stream_events(reader, self._stop_event):
                    if self._stop_event.is_set():
                        break
                    self.event_received.emit(ev)

            except IpcClientError as exc:
                if not self._stop_event.is_set():
                    self.disconnected.emit(sanitize_plain_text(str(exc)))
            except Exception as exc:  # pragma: no cover - defensive guard
                if not self._stop_event.is_set():
                    self.disconnected.emit(sanitize_plain_text(f"unexpected stream error: {exc}"))
            finally:
                with self._sock_lock:
                    if self._active_sock is sock:
                        self._active_sock = None
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

            if self._stop_event.is_set():
                break
            self._stop_event.wait(backoff)
            backoff = min(self._max_backoff, backoff * 2.0)


class PollerWorker(QThread):
    """Background worker polling Stages 1-9 read-only state and serving on-demand explains/plans."""

    report_received = Signal(dict)
    rules_stats_received = Signal(list)
    blocked_ips_received = Signal(list)
    suspended_trees_received = Signal(list)
    snapshots_received = Signal(dict)
    audit_status_received = Signal(dict)
    audit_hygiene_received = Signal(dict)
    db_status_received = Signal(dict)
    explain_received = Signal(str, dict)
    explain_failed = Signal(str, str)
    rollback_plan_received = Signal(str, dict)
    rollback_plan_failed = Signal(str, str)
    poll_error = Signal(str)

    def __init__(
        self,
        client: ReadOnlyIpcClient,
        *,
        poll_interval_ms: int = 3000,
        parent: Optional[Any] = None,
    ) -> None:
        super().__init__(parent)
        self._client = client
        self._poll_interval_sec = max(0.1, int(poll_interval_ms) / 1000.0)
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._explain_queue: "queue.Queue[str]" = queue.Queue(maxsize=64)
        self._rollback_queue: "queue.Queue[str]" = queue.Queue(maxsize=32)

    def request_explain(self, alert_id: str) -> None:
        if not alert_id:
            return
        try:
            self._explain_queue.put_nowait(alert_id)
        except queue.Full:
            try:
                self._explain_queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self._explain_queue.put_nowait(alert_id)
            except queue.Full:
                pass
        self._wake_event.set()

    def request_rollback_plan(self, snapshot_name: str) -> None:
        if not snapshot_name:
            return
        try:
            self._rollback_queue.put_nowait(snapshot_name)
        except queue.Full:
            try:
                self._rollback_queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self._rollback_queue.put_nowait(snapshot_name)
            except queue.Full:
                pass
        self._wake_event.set()

    def request_refresh(self) -> None:
        self._wake_event.set()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()

    def _drain_explains(self) -> None:
        while not self._stop_event.is_set():
            try:
                alert_id = self._explain_queue.get_nowait()
            except queue.Empty:
                break
            try:
                hit = self._client.explain_alert(alert_id)
                if not self._stop_event.is_set():
                    self.explain_received.emit(alert_id, hit)
            except IpcClientError as exc:
                if not self._stop_event.is_set():
                    self.explain_failed.emit(alert_id, sanitize_plain_text(str(exc)))

        while not self._stop_event.is_set():
            try:
                snap_name = self._rollback_queue.get_nowait()
            except queue.Empty:
                break
            try:
                plan = self._client.get_snapshot_rollback_plan(snap_name)
                if not self._stop_event.is_set():
                    self.rollback_plan_received.emit(snap_name, plan)
            except IpcClientError as exc:
                if not self._stop_event.is_set():
                    self.rollback_plan_failed.emit(snap_name, sanitize_plain_text(str(exc)))

    def _poll_optional(self, fn: Callable[[], Any], signal: Any) -> None:
        if self._stop_event.is_set():
            return
        try:
            val = fn()
            if not self._stop_event.is_set():
                signal.emit(val)
        except IpcClientError:
            # Optional subsystem (e.g., netd/btrfs offline): degrade gracefully without noise.
            pass

    def run(self) -> None:
        next_poll_at = 0.0
        while not self._stop_event.is_set():
            self._drain_explains()
            now = time.monotonic()
            if now >= next_poll_at and not self._stop_event.is_set():
                try:
                    report = self._client.get_report()
                    if not self._stop_event.is_set():
                        self.report_received.emit(report)
                except IpcClientError as exc:
                    if not self._stop_event.is_set():
                        self.poll_error.emit(sanitize_plain_text(str(exc)))

                if not self._stop_event.is_set():
                    try:
                        rules = self._client.get_rules_stats()
                        if not self._stop_event.is_set():
                            self.rules_stats_received.emit(rules)
                    except IpcClientError as exc:
                        if not self._stop_event.is_set():
                            self.poll_error.emit(sanitize_plain_text(str(exc)))

                self._poll_optional(self._client.list_blocked_ips, self.blocked_ips_received)
                self._poll_optional(self._client.list_suspended_trees, self.suspended_trees_received)
                self._poll_optional(self._client.list_snapshots, self.snapshots_received)
                self._poll_optional(self._client.get_audit_status, self.audit_status_received)
                self._poll_optional(self._client.get_audit_hygiene, self.audit_hygiene_received)
                self._poll_optional(self._client.get_db_status, self.db_status_received)

                next_poll_at = time.monotonic() + self._poll_interval_sec

            self._drain_explains()
            wait_sec = max(0.02, min(0.25, next_poll_at - time.monotonic()))
            self._wake_event.wait(wait_sec)
            self._wake_event.clear()


class DemoStreamWorker(QThread):
    """Offline synthetic stream worker used by `--demo` (zero socket/network/subprocess calls)."""

    connected = Signal(str)
    backfill_received = Signal(list)
    event_received = Signal(dict)

    def __init__(
        self,
        initial_events: List[Dict[str, Any]],
        next_event_fn: Callable[[], Dict[str, Any]],
        *,
        interval_ms: int = 2500,
        parent: Optional[Any] = None,
    ) -> None:
        super().__init__(parent)
        self._initial_events = list(initial_events)
        self._next_event_fn = next_event_fn
        self._interval_sec = max(0.1, int(interval_ms) / 1000.0)
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        self.connected.emit("demo mode (synthetic offline telemetry)")
        if not self._stop_event.is_set():
            self.backfill_received.emit(self._initial_events)
        while not self._stop_event.wait(self._interval_sec):
            if self._stop_event.is_set():
                break
            self.event_received.emit(self._next_event_fn())

"""Allowlisted, bounded-line Unix socket IPC client for `aegis-notify`.

Security invariants:
- Strictly allowlists ONLY:
  subscribe_events, status, tree_kill, tree_resume, quarantine_file, rules_explain.
- Rejects any other command (e.g. allow_add, quarantine_restore) BEFORE serializing.
- Caps incoming line length (1 MiB) and outgoing line length (64 KiB).
- Uses 70 s socket timeout for `tree_resume` (matching aegisd's 60 s Polkit prompt)
  and 10 s for all other single-shot IPC calls.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
from typing import Any, Callable, Dict, FrozenSet, Optional, Sequence

LOG = logging.getLogger("aegis_notify.ipc")

DEFAULT_SOCKET_PATH = "/run/aegis/aegis.sock"

# Strict client-side IPC allowlist for aegis-notify (Stage 5d).
ALLOWED_NOTIFY_CMDS: FrozenSet[str] = frozenset(
    {
        "subscribe_events",
        "status",
        "tree_kill",
        "tree_resume",
        "quarantine_file",
        "rules_explain",
    }
)

MAX_IPC_LINE_BYTES: int = 1024 * 1024  # 1 MiB incoming line cap
MAX_OUTGOING_LINE_BYTES: int = 65_536  # 64 KiB outgoing line cap (matches aegisd)
ACTION_TIMEOUT_SECS: float = 10.0
POLKIT_ACTION_TIMEOUT_SECS: float = 70.0  # > aegisd's 60 s interactive Polkit deadline

DEFAULT_RECONNECT_BACKOFF: Sequence[float] = (0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0)


class IpcClientError(Exception):
    """Base error for aegis-notify IPC failures."""


class IpcAllowlistError(IpcClientError):
    """Raised when a caller tries to send a command outside ALLOWED_NOTIFY_CMDS."""


class IpcLineTooLongError(IpcClientError):
    """Raised when an incoming IPC line exceeds MAX_IPC_LINE_BYTES."""


class BoundedLineReader:
    """Reads newline-delimited UTF-8 lines from a socket with a strict per-line byte cap."""

    def __init__(self, sock: socket.socket, max_line_bytes: int = MAX_IPC_LINE_BYTES) -> None:
        self._sock = sock
        self._max_line_bytes = max(64, int(max_line_bytes))
        self._buf = bytearray()

    def readline(self) -> Optional[str]:
        """Returns the next complete line (without newline), or None on clean EOF.

        May raise `socket.timeout` if the underlying socket has a timeout set so callers
        can check stop signals cooperatively.
        """
        while True:
            nl_idx = self._buf.find(b"\n")
            if nl_idx != -1:
                if nl_idx > self._max_line_bytes:
                    raise IpcLineTooLongError(
                        f"incoming IPC line exceeded {self._max_line_bytes} byte cap"
                    )
                raw = bytes(self._buf[:nl_idx])
                del self._buf[: nl_idx + 1]
                return raw.decode("utf-8", errors="replace")

            if len(self._buf) > self._max_line_bytes:
                raise IpcLineTooLongError(
                    f"incoming IPC line exceeded {self._max_line_bytes} byte cap"
                )

            chunk = self._sock.recv(16384)
            if not chunk:
                if not self._buf:
                    return None
                if len(self._buf) > self._max_line_bytes:
                    raise IpcLineTooLongError(
                        f"incoming IPC line exceeded {self._max_line_bytes} byte cap"
                    )
                raw = bytes(self._buf)
                self._buf.clear()
                return raw.decode("utf-8", errors="replace")
            self._buf.extend(chunk)


class NotifyIpcClient:
    """Allowlisted JSON-lines Unix socket client for `aegisd`."""

    def __init__(
        self,
        socket_path: str = DEFAULT_SOCKET_PATH,
        *,
        max_line_bytes: int = MAX_IPC_LINE_BYTES,
        action_timeout: float = ACTION_TIMEOUT_SECS,
        polkit_timeout: float = POLKIT_ACTION_TIMEOUT_SECS,
    ) -> None:
        self.socket_path = socket_path
        self.max_line_bytes = max(64, int(max_line_bytes))
        self.action_timeout = float(action_timeout)
        self.polkit_timeout = float(polkit_timeout)

    @staticmethod
    def validate_payload(payload: Dict[str, Any]) -> str:
        """Enforces the strict 6-command allowlist BEFORE any JSON serialization or socket open."""
        if not isinstance(payload, dict):
            raise IpcAllowlistError("IPC payload must be a dict")
        cmd = payload.get("cmd")
        if not isinstance(cmd, str) or cmd not in ALLOWED_NOTIFY_CMDS:
            raise IpcAllowlistError(
                f"command {cmd!r} is forbidden in aegis-notify IPC client"
            )
        return cmd

    def send_request(
        self,
        payload: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Validates, serializes, and sends one JSON-line request; returns parsed response dict."""
        cmd = self.validate_payload(payload)
        if cmd == "subscribe_events":
            raise IpcAllowlistError("use stream_events() for subscribe_events")

        effective_timeout = (
            float(timeout)
            if timeout is not None
            else (self.polkit_timeout if cmd == "tree_resume" else self.action_timeout)
        )

        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        if len(encoded) > MAX_OUTGOING_LINE_BYTES:
            raise IpcClientError(
                f"outgoing IPC request exceeded {MAX_OUTGOING_LINE_BYTES} byte cap"
            )

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(effective_timeout)
                sock.connect(self.socket_path)
                sock.sendall(encoded)
                reader = BoundedLineReader(sock, max_line_bytes=self.max_line_bytes)
                raw_line = reader.readline()
                if raw_line is None or not raw_line.strip():
                    raise IpcClientError("aegisd closed the connection without responding")
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    raise IpcClientError("aegisd returned a non-object JSON response")
                return parsed
        except IpcClientError:
            raise
        except json.JSONDecodeError as exc:
            raise IpcClientError(f"invalid JSON response from aegisd: {exc}") from exc
        except OSError as exc:
            raise IpcClientError(f"IPC socket error ({self.socket_path}): {exc}") from exc

    def get_status(self) -> Dict[str, Any]:
        return self.send_request({"cmd": "status"})

    def tree_kill(self, tree_id: int) -> Dict[str, Any]:
        return self.send_request({"cmd": "tree_kill", "tree_id": int(tree_id)})

    def tree_resume(self, tree_id: int) -> Dict[str, Any]:
        return self.send_request({"cmd": "tree_resume", "tree_id": int(tree_id)})

    def quarantine_file(
        self,
        path: str,
        reason: str,
        rule_or_alert_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "cmd": "quarantine_file",
            "path": path,
            "reason": reason,
        }
        if rule_or_alert_id:
            payload["rule_or_alert_id"] = rule_or_alert_id
        return self.send_request(payload)

    def rules_explain(self, alert_id: str) -> Dict[str, Any]:
        return self.send_request({"cmd": "rules_explain", "alert_id": alert_id})

    def stream_events(
        self,
        stop_event: threading.Event,
        on_event: Callable[[Dict[str, Any]], None],
        *,
        on_connect: Optional[Callable[[bool], None]] = None,
        backoff_schedule: Sequence[float] = DEFAULT_RECONNECT_BACKOFF,
        poll_timeout: float = 1.0,
    ) -> None:
        """Subscribes to live events with exponential reconnect backoff and zero historical replay."""
        attempt = 0
        req_bytes = (
            json.dumps({"cmd": "subscribe_events"}, separators=(",", ":")) + "\n"
        ).encode("utf-8")

        while not stop_event.is_set():
            sock: Optional[socket.socket] = None
            try:
                # Query daemon status briefly to refresh cached dry_run flag before subscribing.
                dry_run = True
                try:
                    status_resp = self.get_status()
                    if status_resp.get("status") == "ok":
                        dry_run = bool(status_resp.get("data", {}).get("dry_run", True))
                except IpcClientError:
                    pass

                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(self.action_timeout)
                sock.connect(self.socket_path)
                sock.sendall(req_bytes)

                reader = BoundedLineReader(sock, max_line_bytes=self.max_line_bytes)
                ack_line = reader.readline()
                if ack_line is None:
                    raise IpcClientError("connection closed before subscribe_events ack")
                ack = json.loads(ack_line)
                if not isinstance(ack, dict) or ack.get("status") != "ok":
                    msg = ack.get("message", "subscription rejected") if isinstance(ack, dict) else "invalid ack"
                    raise IpcClientError(f"subscribe_events rejected: {msg}")

                attempt = 0
                if on_connect is not None:
                    on_connect(dry_run)

                sock.settimeout(max(0.05, float(poll_timeout)))
                while not stop_event.is_set():
                    try:
                        line = reader.readline()
                    except socket.timeout:
                        continue
                    if line is None:
                        LOG.info("aegisd closed event stream; reconnecting")
                        break
                    if not line.strip():
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError as exc:
                        LOG.warning("ignoring malformed JSON event line: %s", exc)
                        continue
                    if isinstance(msg, dict) and msg.get("status") == "stream_event":
                        ev = msg.get("event")
                        if isinstance(ev, dict):
                            on_event(ev)
            except IpcLineTooLongError as exc:
                LOG.warning("event stream line exceeded cap (%s); reconnecting", exc)
            except (IpcClientError, OSError, json.JSONDecodeError) as exc:
                if not stop_event.is_set():
                    LOG.warning("event stream error (%s); will retry", exc)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

            if stop_event.is_set():
                break
            delay = backoff_schedule[min(attempt, len(backoff_schedule) - 1)]
            attempt += 1
            stop_event.wait(delay)

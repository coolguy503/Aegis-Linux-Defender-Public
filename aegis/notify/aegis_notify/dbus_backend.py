"""Freedesktop / KDE Plasma `org.freedesktop.Notifications` D-Bus backends.

Provides:
- `GioDbusNotificationBackend`: Persistent session `GDBusConnection` via `ctypes`
  bindings to system `libgio-2.0.so.0` / `libglib-2.0.so.0` / `libgobject-2.0.so.0`.
  Sends `Notify`/`CloseNotification` and receives unicast `ActionInvoked` and
  `NotificationClosed` signals over the SAME long-lived D-Bus connection so
  KDE Plasma 6 preserves action buttons and delivers clicks reliably.
- `GdbusNotificationBackend`: Legacy `/usr/bin/gdbus` subprocess fallback.
"""

from __future__ import annotations

import ctypes
import logging
import os
import re
import subprocess
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .sanitizer import gvariant_hints_dict, gvariant_quote_string, gvariant_string_array

LOG = logging.getLogger("aegis_notify.dbus")

DEFAULT_GDBUS_BIN = "/usr/bin/gdbus"
DEFAULT_STDBUF_BIN = "/usr/bin/stdbuf"
NOTIF_DEST = "org.freedesktop.Notifications"
NOTIF_PATH = "/org/freedesktop/Notifications"
NOTIF_IFACE = "org.freedesktop.Notifications"
GDBUS_CALL_TIMEOUT_SECS: float = 5.0
DEFAULT_MONITOR_BACKOFF: Sequence[float] = (0.5, 1.0, 2.0, 5.0, 10.0)

# GLib / GIO constants
G_BUS_TYPE_SESSION: int = 2
G_DBUS_CALL_FLAGS_NONE: int = 0
G_DBUS_SIGNAL_FLAGS_NONE: int = 0
G_SOURCE_REMOVE: int = 0
G_SOURCE_CONTINUE: int = 1
_NOTIFY_PARAMS_TYPE = b"(susssasa{sv}i)"
_NOTIFY_REPLY_TYPE = b"(u)"
_CLOSE_PARAMS_TYPE = b"(u)"

# Parses `(uint32 42,)` or `(42,)` returned by `gdbus call ... Notify`
_GDBUS_NOTIFY_RET_RE = re.compile(r"\(\s*(?:uint32\s+)?(\d+)\s*,?\s*\)")

# Parses `gdbus monitor` signal lines with optional `uint32 ` type prefixes:
#   /org/freedesktop/Notifications: org.freedesktop.Notifications.ActionInvoked (uint32 42, 'kill')
#   /org/freedesktop/Notifications: org.freedesktop.Notifications.ActionInvoked (42, 'kill')
_ACTION_INVOKED_RE = re.compile(
    r"org\.freedesktop\.Notifications\.ActionInvoked\s*\(\s*(?:uint32\s+)?(\d+)\s*,\s*'([^']*)'\s*\)"
)
_NOTIFICATION_CLOSED_RE = re.compile(
    r"org\.freedesktop\.Notifications\.NotificationClosed\s*\(\s*(?:uint32\s+)?(\d+)\s*,\s*(?:uint32\s+)?(\d+)\s*\)"
)


@dataclass
class NotificationSpec:
    """Normalized freedesktop notification payload passed to a NotificationBackend."""

    app_name: str = "Aegis"
    replaces_id: int = 0
    app_icon: str = "security-high"
    summary: str = ""
    body: str = ""
    actions: List[Tuple[str, str]] = field(default_factory=list)
    urgency: int = 1  # 0=low, 1=normal, 2=critical (D-Bus byte)
    resident: bool = False
    category: str = "security.alert"
    expire_timeout_ms: int = 10_000  # 0 = never expire


class NotificationBackendError(Exception):
    """Raised when sending or closing a D-Bus notification fails."""


class NotificationBackend(ABC):
    """Abstract interface for desktop notification delivery and action signal handling."""

    @abstractmethod
    def notify(self, spec: NotificationSpec) -> int:
        """Sends a notification and returns its server-assigned `uint32` notification ID."""

    @abstractmethod
    def close(self, notification_id: int) -> None:
        """Closes a notification by ID."""

    @abstractmethod
    def start_signal_listener(
        self,
        on_action: Callable[[int, str], None],
        on_closed: Callable[[int, int], None],
        stop_event: threading.Event,
    ) -> None:
        """Starts listening for `ActionInvoked` and `NotificationClosed` signals."""

    @abstractmethod
    def stop(self) -> None:
        """Stops any background listener cleanly."""


def parse_gdbus_notify_return(stdout: str) -> int:
    """Extracts the `uint32` notification ID from `gdbus call ... Notify` stdout."""
    match = _GDBUS_NOTIFY_RET_RE.search(stdout.strip())
    if not match:
        raise NotificationBackendError(
            f"unexpected gdbus Notify return output: {stdout.strip()!r}"
        )
    return int(match.group(1))


def parse_gdbus_monitor_line(line: str) -> Optional[Tuple[str, int, Any]]:
    """Parses one `gdbus monitor` stdout line into an ActionInvoked or NotificationClosed tuple.

    Accepts both typed (`uint32 42`) and untyped (`42`) `gdbus monitor` output formats.
    Returns:
      - `("ActionInvoked", notification_id, action_key)`
      - `("NotificationClosed", notification_id, reason_code)`
      - `None` for any unrelated line.
    """
    m_act = _ACTION_INVOKED_RE.search(line)
    if m_act:
        return ("ActionInvoked", int(m_act.group(1)), m_act.group(2))
    m_cls = _NOTIFICATION_CLOSED_RE.search(line)
    if m_cls:
        return ("NotificationClosed", int(m_cls.group(1)), int(m_cls.group(2)))
    return None


def build_notify_gvariant_text(spec: NotificationSpec) -> str:
    """Builds the GVariant text literal for `org.freedesktop.Notifications.Notify` `(susssasa{sv}i)`."""
    flat_actions: List[str] = []
    for key, label in spec.actions:
        flat_actions.append(key)
        flat_actions.append(label)

    hints: Dict[str, Tuple[str, Any]] = {
        "urgency": ("byte", spec.urgency),
        "resident": ("boolean", spec.resident),
        "category": ("string", spec.category),
        "desktop-entry": ("string", "aegis-ui"),
    }

    replaces_id = max(0, min(0xFFFFFFFF, int(spec.replaces_id)))
    expire_ms = max(-0x80000000, min(0x7FFFFFFF, int(spec.expire_timeout_ms)))
    return (
        f"({gvariant_quote_string(spec.app_name)}, "
        f"uint32 {replaces_id}, "
        f"{gvariant_quote_string(spec.app_icon)}, "
        f"{gvariant_quote_string(spec.summary)}, "
        f"{gvariant_quote_string(spec.body)}, "
        f"{gvariant_string_array(flat_actions)}, "
        f"{gvariant_hints_dict(hints)}, "
        f"int32 {expire_ms})"
    )


class _GError(ctypes.Structure):
    _fields_ = [
        ("domain", ctypes.c_uint32),
        ("code", ctypes.c_int),
        ("message", ctypes.c_char_p),
    ]


_GErrorPtr = ctypes.POINTER(_GError)

_GDBusSignalCallback = ctypes.CFUNCTYPE(
    None,
    ctypes.c_void_p,  # GDBusConnection *connection
    ctypes.c_char_p,  # const gchar *sender_name
    ctypes.c_char_p,  # const gchar *object_path
    ctypes.c_char_p,  # const gchar *interface_name
    ctypes.c_char_p,  # const gchar *signal_name
    ctypes.c_void_p,  # GVariant *parameters
    ctypes.c_void_p,  # gpointer user_data
)

_GSourceFunc = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)


class GioDbusBindings:
    """Typed `ctypes` wrapper around system `libgio-2.0.so.0`, `libglib-2.0.so.0`, `libgobject-2.0.so.0`."""

    def __init__(
        self,
        *,
        gio_lib: str = "libgio-2.0.so.0",
        glib_lib: str = "libglib-2.0.so.0",
        gobject_lib: str = "libgobject-2.0.so.0",
    ) -> None:
        try:
            self.gio = ctypes.CDLL(gio_lib)
            self.glib = ctypes.CDLL(glib_lib)
            self.gobject = ctypes.CDLL(gobject_lib)
        except OSError as exc:
            raise NotificationBackendError(
                f"failed to load GLib/GIO shared libraries: {exc}"
            ) from exc

        # GIO D-Bus bindings
        self.gio.g_bus_get_sync.argtypes = [
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.POINTER(_GErrorPtr),
        ]
        self.gio.g_bus_get_sync.restype = ctypes.c_void_p

        self.gio.g_dbus_connection_set_exit_on_close.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        self.gio.g_dbus_connection_set_exit_on_close.restype = None

        self.gio.g_dbus_connection_is_closed.argtypes = [ctypes.c_void_p]
        self.gio.g_dbus_connection_is_closed.restype = ctypes.c_int

        self.gio.g_dbus_connection_call_sync.argtypes = [
            ctypes.c_void_p,  # connection
            ctypes.c_char_p,  # bus_name
            ctypes.c_char_p,  # object_path
            ctypes.c_char_p,  # interface_name
            ctypes.c_char_p,  # method_name
            ctypes.c_void_p,  # parameters (GVariant*)
            ctypes.c_void_p,  # reply_type (const GVariantType*)
            ctypes.c_int,  # flags
            ctypes.c_int,  # timeout_msec
            ctypes.c_void_p,  # cancellable
            ctypes.POINTER(_GErrorPtr),  # error
        ]
        self.gio.g_dbus_connection_call_sync.restype = ctypes.c_void_p

        self.gio.g_dbus_connection_signal_subscribe.argtypes = [
            ctypes.c_void_p,  # connection
            ctypes.c_char_p,  # sender
            ctypes.c_char_p,  # interface_name
            ctypes.c_char_p,  # member
            ctypes.c_char_p,  # object_path
            ctypes.c_char_p,  # arg0
            ctypes.c_int,  # flags
            _GDBusSignalCallback,  # callback
            ctypes.c_void_p,  # user_data
            ctypes.c_void_p,  # user_data_free_func
        ]
        self.gio.g_dbus_connection_signal_subscribe.restype = ctypes.c_uint

        self.gio.g_dbus_connection_signal_unsubscribe.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
        ]
        self.gio.g_dbus_connection_signal_unsubscribe.restype = None

        # GLib GVariant / GError / GMainLoop / GSource bindings
        self.glib.g_variant_type_new.argtypes = [ctypes.c_char_p]
        self.glib.g_variant_type_new.restype = ctypes.c_void_p

        self.glib.g_variant_type_free.argtypes = [ctypes.c_void_p]
        self.glib.g_variant_type_free.restype = None

        self.glib.g_variant_parse.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.POINTER(_GErrorPtr),
        ]
        self.glib.g_variant_parse.restype = ctypes.c_void_p

        self.glib.g_variant_unref.argtypes = [ctypes.c_void_p]
        self.glib.g_variant_unref.restype = None

        self.glib.g_variant_n_children.argtypes = [ctypes.c_void_p]
        self.glib.g_variant_n_children.restype = ctypes.c_size_t

        self.glib.g_variant_get_child_value.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        self.glib.g_variant_get_child_value.restype = ctypes.c_void_p

        self.glib.g_variant_get_uint32.argtypes = [ctypes.c_void_p]
        self.glib.g_variant_get_uint32.restype = ctypes.c_uint32

        self.glib.g_variant_get_int32.argtypes = [ctypes.c_void_p]
        self.glib.g_variant_get_int32.restype = ctypes.c_int32

        self.glib.g_variant_get_string.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.glib.g_variant_get_string.restype = ctypes.c_char_p

        self.glib.g_variant_get_type_string.argtypes = [ctypes.c_void_p]
        self.glib.g_variant_get_type_string.restype = ctypes.c_char_p

        self.glib.g_error_free.argtypes = [_GErrorPtr]
        self.glib.g_error_free.restype = None

        self.glib.g_main_context_new.argtypes = []
        self.glib.g_main_context_new.restype = ctypes.c_void_p

        self.glib.g_main_context_unref.argtypes = [ctypes.c_void_p]
        self.glib.g_main_context_unref.restype = None

        self.glib.g_main_context_push_thread_default.argtypes = [ctypes.c_void_p]
        self.glib.g_main_context_push_thread_default.restype = None

        self.glib.g_main_context_pop_thread_default.argtypes = [ctypes.c_void_p]
        self.glib.g_main_context_pop_thread_default.restype = None

        self.glib.g_main_loop_new.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.glib.g_main_loop_new.restype = ctypes.c_void_p

        self.glib.g_main_loop_run.argtypes = [ctypes.c_void_p]
        self.glib.g_main_loop_run.restype = None

        self.glib.g_main_loop_quit.argtypes = [ctypes.c_void_p]
        self.glib.g_main_loop_quit.restype = None

        self.glib.g_main_loop_unref.argtypes = [ctypes.c_void_p]
        self.glib.g_main_loop_unref.restype = None

        self.glib.g_timeout_source_new.argtypes = [ctypes.c_uint]
        self.glib.g_timeout_source_new.restype = ctypes.c_void_p

        self.glib.g_source_set_callback.argtypes = [
            ctypes.c_void_p,
            _GSourceFunc,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self.glib.g_source_set_callback.restype = None

        self.glib.g_source_attach.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.glib.g_source_attach.restype = ctypes.c_uint

        self.glib.g_source_destroy.argtypes = [ctypes.c_void_p]
        self.glib.g_source_destroy.restype = None

        self.glib.g_source_unref.argtypes = [ctypes.c_void_p]
        self.glib.g_source_unref.restype = None

        # GObject refcounting
        self.gobject.g_object_ref.argtypes = [ctypes.c_void_p]
        self.gobject.g_object_ref.restype = ctypes.c_void_p

        self.gobject.g_object_unref.argtypes = [ctypes.c_void_p]
        self.gobject.g_object_unref.restype = None

    def _consume_gerror(self, err: _GErrorPtr, fallback: str) -> str:
        if not err:
            return fallback
        try:
            raw = err.contents.message
            if raw:
                return raw.decode("utf-8", errors="replace")
            return f"{fallback} (domain={err.contents.domain}, code={err.contents.code})"
        finally:
            self.glib.g_error_free(err)

    def parse_variant(self, type_sig: bytes, text: str) -> int:
        """Parses GVariant text into a newly-owned non-floating `GVariant*` (caller must unref)."""
        vtype = self.glib.g_variant_type_new(type_sig)
        if not vtype:
            raise NotificationBackendError(f"invalid GVariant type signature: {type_sig!r}")
        err = _GErrorPtr()
        try:
            variant = self.glib.g_variant_parse(
                vtype,
                text.encode("utf-8"),
                None,
                None,
                ctypes.byref(err),
            )
        finally:
            self.glib.g_variant_type_free(vtype)

        if not variant:
            msg = self._consume_gerror(err, "g_variant_parse failed")
            raise NotificationBackendError(f"g_variant_parse failed: {msg}")
        if err:
            self.glib.g_error_free(err)
        return int(variant)

    def variant_unref(self, variant: int) -> None:
        if variant:
            self.glib.g_variant_unref(variant)

    def object_ref(self, obj: int) -> int:
        return int(self.gobject.g_object_ref(obj))

    def object_unref(self, obj: int) -> None:
        if obj:
            self.gobject.g_object_unref(obj)

    def bus_get_sync_session(self) -> int:
        err = _GErrorPtr()
        conn = self.gio.g_bus_get_sync(G_BUS_TYPE_SESSION, None, ctypes.byref(err))
        if not conn:
            msg = self._consume_gerror(err, "g_bus_get_sync(SESSION) failed")
            raise NotificationBackendError(f"session D-Bus connect failed: {msg}")
        if err:
            self.glib.g_error_free(err)
        return int(conn)

    def connection_set_exit_on_close(self, conn: int, exit_on_close: bool) -> None:
        self.gio.g_dbus_connection_set_exit_on_close(conn, 1 if exit_on_close else 0)

    def connection_is_closed(self, conn: int) -> bool:
        return bool(self.gio.g_dbus_connection_is_closed(conn))

    def connection_call_sync(
        self,
        conn: int,
        *,
        bus_name: str,
        object_path: str,
        interface_name: str,
        method_name: str,
        parameters: int,
        reply_type_sig: Optional[bytes],
        timeout_msec: int,
    ) -> int:
        reply_type = self.glib.g_variant_type_new(reply_type_sig) if reply_type_sig else None
        err = _GErrorPtr()
        try:
            reply = self.gio.g_dbus_connection_call_sync(
                conn,
                bus_name.encode("utf-8"),
                object_path.encode("utf-8"),
                interface_name.encode("utf-8"),
                method_name.encode("utf-8"),
                parameters,
                reply_type,
                G_DBUS_CALL_FLAGS_NONE,
                int(timeout_msec),
                None,
                ctypes.byref(err),
            )
        finally:
            if reply_type:
                self.glib.g_variant_type_free(reply_type)

        if not reply:
            msg = self._consume_gerror(err, f"D-Bus {method_name} failed")
            raise NotificationBackendError(msg)
        if err:
            self.glib.g_error_free(err)
        return int(reply)

    def extract_uint32_tuple_first(self, variant: int) -> int:
        n = self.glib.g_variant_n_children(variant)
        if n < 1:
            raise NotificationBackendError("unexpected empty GVariant reply tuple")
        child = self.glib.g_variant_get_child_value(variant, 0)
        if not child:
            raise NotificationBackendError("failed to extract child 0 from GVariant reply")
        try:
            return int(self.glib.g_variant_get_uint32(child))
        finally:
            self.glib.g_variant_unref(child)

    def unpack_action_invoked(self, parameters: int) -> Optional[Tuple[int, str]]:
        if not parameters or self.glib.g_variant_n_children(parameters) < 2:
            return None
        c0 = self.glib.g_variant_get_child_value(parameters, 0)
        c1 = self.glib.g_variant_get_child_value(parameters, 1)
        try:
            if not c0 or not c1:
                return None
            nid = int(self.glib.g_variant_get_uint32(c0))
            raw_key = self.glib.g_variant_get_string(c1, None)
            action_key = raw_key.decode("utf-8", errors="replace") if raw_key else ""
            return (nid, action_key)
        finally:
            if c0:
                self.glib.g_variant_unref(c0)
            if c1:
                self.glib.g_variant_unref(c1)

    def unpack_notification_closed(self, parameters: int) -> Optional[Tuple[int, int]]:
        if not parameters or self.glib.g_variant_n_children(parameters) < 2:
            return None
        c0 = self.glib.g_variant_get_child_value(parameters, 0)
        c1 = self.glib.g_variant_get_child_value(parameters, 1)
        try:
            if not c0 or not c1:
                return None
            nid = int(self.glib.g_variant_get_uint32(c0))
            reason = int(self.glib.g_variant_get_uint32(c1))
            return (nid, reason)
        finally:
            if c0:
                self.glib.g_variant_unref(c0)
            if c1:
                self.glib.g_variant_unref(c1)


class GioDbusNotificationBackend(NotificationBackend):
    """Persistent session `GDBusConnection` backend via `libgio-2.0.so.0` + `libglib-2.0.so.0`.

    Sends `Notify` / `CloseNotification` and receives unicast `ActionInvoked` and
    `NotificationClosed` signals over the SAME persistent D-Bus connection.
    """

    def __init__(
        self,
        *,
        call_timeout: float = GDBUS_CALL_TIMEOUT_SECS,
        monitor_backoff: Sequence[float] = DEFAULT_MONITOR_BACKOFF,
        bindings: Optional[GioDbusBindings] = None,
    ) -> None:
        self.call_timeout = float(call_timeout)
        self.monitor_backoff = monitor_backoff
        self._lib = bindings or GioDbusBindings()
        self._conn_lock = threading.Lock()
        self._connect_lock = threading.Lock()
        self._conn: Optional[int] = None
        self._active_loop: Optional[int] = None
        self._monitor_thread: Optional[threading.Thread] = None

    def _get_or_connect(self) -> int:
        """Returns a newly-ref'd persistent `GDBusConnection*` (caller must `object_unref`)."""
        stale_conn: Optional[int] = None
        with self._conn_lock:
            if self._conn is not None:
                if not self._lib.connection_is_closed(self._conn):
                    return self._lib.object_ref(self._conn)
                stale_conn = self._conn
                self._conn = None
        if stale_conn is not None:
            self._lib.object_unref(stale_conn)

        with self._connect_lock:
            stale_conn2: Optional[int] = None
            with self._conn_lock:
                if self._conn is not None:
                    if not self._lib.connection_is_closed(self._conn):
                        return self._lib.object_ref(self._conn)
                    stale_conn2 = self._conn
                    self._conn = None
            if stale_conn2 is not None:
                self._lib.object_unref(stale_conn2)

            new_conn = self._lib.bus_get_sync_session()
            self._lib.connection_set_exit_on_close(new_conn, False)
            with self._conn_lock:
                self._conn = new_conn
                return self._lib.object_ref(new_conn)

    def _invalidate_if_closed(self, conn: int) -> None:
        if not self._lib.connection_is_closed(conn):
            return
        to_unref: Optional[int] = None
        with self._conn_lock:
            if self._conn == conn:
                to_unref = self._conn
                self._conn = None
        if to_unref is not None:
            self._lib.object_unref(to_unref)

    def notify(self, spec: NotificationSpec) -> int:
        text = build_notify_gvariant_text(spec)
        params = self._lib.parse_variant(_NOTIFY_PARAMS_TYPE, text)
        conn: Optional[int] = None
        reply: Optional[int] = None
        try:
            conn = self._get_or_connect()
            reply = self._lib.connection_call_sync(
                conn,
                bus_name=NOTIF_DEST,
                object_path=NOTIF_PATH,
                interface_name=NOTIF_IFACE,
                method_name="Notify",
                parameters=params,
                reply_type_sig=_NOTIFY_REPLY_TYPE,
                timeout_msec=max(100, int(self.call_timeout * 1000)),
            )
            return self._lib.extract_uint32_tuple_first(reply)
        except NotificationBackendError:
            if conn is not None:
                self._invalidate_if_closed(conn)
            raise
        finally:
            if reply is not None:
                self._lib.variant_unref(reply)
            self._lib.variant_unref(params)
            if conn is not None:
                self._lib.object_unref(conn)

    def close(self, notification_id: int) -> None:
        nid = max(0, min(0xFFFFFFFF, int(notification_id)))
        if nid == 0:
            return
        params = self._lib.parse_variant(_CLOSE_PARAMS_TYPE, f"(uint32 {nid},)")
        conn: Optional[int] = None
        reply: Optional[int] = None
        try:
            conn = self._get_or_connect()
            reply = self._lib.connection_call_sync(
                conn,
                bus_name=NOTIF_DEST,
                object_path=NOTIF_PATH,
                interface_name=NOTIF_IFACE,
                method_name="CloseNotification",
                parameters=params,
                reply_type_sig=None,
                timeout_msec=max(100, int(self.call_timeout * 1000)),
            )
        except NotificationBackendError as exc:
            if conn is not None:
                self._invalidate_if_closed(conn)
            LOG.warning("GIO CloseNotification(%d) failed: %s", nid, exc)
        finally:
            if reply is not None:
                self._lib.variant_unref(reply)
            self._lib.variant_unref(params)
            if conn is not None:
                self._lib.object_unref(conn)

    def start_signal_listener(
        self,
        on_action: Callable[[int, str], None],
        on_closed: Callable[[int, int], None],
        stop_event: threading.Event,
    ) -> None:
        def _loop() -> None:
            attempt = 0
            dest_b = NOTIF_DEST.encode("utf-8")
            iface_b = NOTIF_IFACE.encode("utf-8")
            path_b = NOTIF_PATH.encode("utf-8")

            while not stop_event.is_set():
                try:
                    conn = self._get_or_connect()
                except NotificationBackendError as exc:
                    if stop_event.is_set():
                        break
                    delay = self.monitor_backoff[min(attempt, len(self.monitor_backoff) - 1)]
                    attempt += 1
                    LOG.warning("session D-Bus unavailable (%s); retrying in %.1fs", exc, delay)
                    stop_event.wait(delay)
                    continue

                ctx = self._lib.glib.g_main_context_new()
                self._lib.glib.g_main_context_push_thread_default(ctx)
                loop = self._lib.glib.g_main_loop_new(ctx, 0)
                sub_action = 0
                sub_closed = 0
                timeout_src = 0

                def _on_signal(
                    _connection: int,
                    _sender: bytes,
                    _obj_path: bytes,
                    _iface: bytes,
                    signal_name: bytes,
                    parameters: int,
                    _user_data: int,
                ) -> None:
                    try:
                        if signal_name == b"ActionInvoked":
                            parsed = self._lib.unpack_action_invoked(parameters)
                            if parsed is not None:
                                on_action(parsed[0], parsed[1])
                        elif signal_name == b"NotificationClosed":
                            parsed_c = self._lib.unpack_notification_closed(parameters)
                            if parsed_c is not None:
                                on_closed(parsed_c[0], parsed_c[1])
                    except Exception:
                        LOG.exception("unhandled exception in GIO D-Bus signal callback")

                def _on_watchdog(_user_data: int) -> int:
                    try:
                        if stop_event.is_set() or self._lib.connection_is_closed(conn):
                            self._lib.glib.g_main_loop_quit(loop)
                            return G_SOURCE_REMOVE
                        return G_SOURCE_CONTINUE
                    except Exception:
                        self._lib.glib.g_main_loop_quit(loop)
                        return G_SOURCE_REMOVE

                # Keep strong Python references to C callbacks alive for the full loop lifetime.
                signal_cb = _GDBusSignalCallback(_on_signal)
                watchdog_cb = _GSourceFunc(_on_watchdog)

                try:
                    sub_action = self._lib.gio.g_dbus_connection_signal_subscribe(
                        conn,
                        dest_b,
                        iface_b,
                        b"ActionInvoked",
                        path_b,
                        None,
                        G_DBUS_SIGNAL_FLAGS_NONE,
                        signal_cb,
                        None,
                        None,
                    )
                    sub_closed = self._lib.gio.g_dbus_connection_signal_subscribe(
                        conn,
                        dest_b,
                        iface_b,
                        b"NotificationClosed",
                        path_b,
                        None,
                        G_DBUS_SIGNAL_FLAGS_NONE,
                        signal_cb,
                        None,
                        None,
                    )
                    timeout_src = self._lib.glib.g_timeout_source_new(250)
                    self._lib.glib.g_source_set_callback(timeout_src, watchdog_cb, None, None)
                    self._lib.glib.g_source_attach(timeout_src, ctx)

                    with self._conn_lock:
                        self._active_loop = loop

                    if not stop_event.is_set() and not self._lib.connection_is_closed(conn):
                        attempt = 0
                        LOG.info(
                            "connected persistent GIO D-Bus notification session (subs=%d,%d)",
                            sub_action,
                            sub_closed,
                        )
                        self._lib.glib.g_main_loop_run(loop)
                finally:
                    with self._conn_lock:
                        if self._active_loop == loop:
                            self._active_loop = None
                    if timeout_src:
                        self._lib.glib.g_source_destroy(timeout_src)
                        self._lib.glib.g_source_unref(timeout_src)
                    if sub_action:
                        self._lib.gio.g_dbus_connection_signal_unsubscribe(conn, sub_action)
                    if sub_closed:
                        self._lib.gio.g_dbus_connection_signal_unsubscribe(conn, sub_closed)
                    self._lib.glib.g_main_loop_unref(loop)
                    self._lib.glib.g_main_context_pop_thread_default(ctx)
                    self._lib.glib.g_main_context_unref(ctx)
                    self._invalidate_if_closed(conn)
                    self._lib.object_unref(conn)

                if stop_event.is_set():
                    break
                delay = self.monitor_backoff[min(attempt, len(self.monitor_backoff) - 1)]
                attempt += 1
                LOG.warning("session D-Bus connection closed; reconnecting in %.1fs", delay)
                stop_event.wait(delay)

        self._monitor_thread = threading.Thread(
            target=_loop, name="aegis-notify-gio-dbus", daemon=True
        )
        self._monitor_thread.start()

    def stop(self) -> None:
        with self._conn_lock:
            if self._active_loop is not None:
                self._lib.glib.g_main_loop_quit(self._active_loop)
        if self._monitor_thread is not None and self._monitor_thread.is_alive():
            self._monitor_thread.join(timeout=3.0)
        with self._conn_lock:
            conn = self._conn
            self._conn = None
        if conn is not None:
            self._lib.object_unref(conn)


def build_gdbus_notify_argv(spec: NotificationSpec, *, gdbus_bin: str = DEFAULT_GDBUS_BIN) -> List[str]:
    """Builds the exact fixed argv list for `gdbus call ... org.freedesktop.Notifications.Notify`."""
    flat_actions: List[str] = []
    for key, label in spec.actions:
        flat_actions.append(key)
        flat_actions.append(label)

    hints: Dict[str, Tuple[str, Any]] = {
        "urgency": ("byte", spec.urgency),
        "resident": ("boolean", spec.resident),
        "category": ("string", spec.category),
        "desktop-entry": ("string", "aegis-ui"),
    }

    return [
        gdbus_bin,
        "call",
        "--session",
        "--dest",
        NOTIF_DEST,
        "--object-path",
        NOTIF_PATH,
        "--method",
        f"{NOTIF_IFACE}.Notify",
        gvariant_quote_string(spec.app_name),
        f"uint32 {max(0, int(spec.replaces_id))}",
        gvariant_quote_string(spec.app_icon),
        gvariant_quote_string(spec.summary),
        gvariant_quote_string(spec.body),
        gvariant_string_array(flat_actions),
        gvariant_hints_dict(hints),
        f"int32 {int(spec.expire_timeout_ms)}",
    ]


def build_gdbus_monitor_argv(
    *,
    gdbus_bin: str = DEFAULT_GDBUS_BIN,
    stdbuf_bin: Optional[str] = DEFAULT_STDBUF_BIN,
) -> List[str]:
    """Builds fixed argv for `gdbus monitor`, wrapped in `stdbuf -oL` when available so
    glibc pipe block-buffering never traps `ActionInvoked` lines."""
    base_argv = [
        gdbus_bin,
        "monitor",
        "--session",
        "--dest",
        NOTIF_DEST,
        "--object-path",
        NOTIF_PATH,
    ]
    if stdbuf_bin and os.path.isfile(stdbuf_bin) and os.access(stdbuf_bin, os.X_OK):
        return [stdbuf_bin, "-oL", *base_argv]
    return base_argv


class GdbusNotificationBackend(NotificationBackend):
    """Concrete `org.freedesktop.Notifications` backend using `/usr/bin/gdbus` with fixed argv."""

    def __init__(
        self,
        *,
        gdbus_bin: str = DEFAULT_GDBUS_BIN,
        stdbuf_bin: Optional[str] = DEFAULT_STDBUF_BIN,
        call_timeout: float = GDBUS_CALL_TIMEOUT_SECS,
        monitor_backoff: Sequence[float] = DEFAULT_MONITOR_BACKOFF,
    ) -> None:
        self.gdbus_bin = gdbus_bin
        self.stdbuf_bin = stdbuf_bin
        self.call_timeout = float(call_timeout)
        self.monitor_backoff = monitor_backoff
        self._proc_lock = threading.Lock()
        self._monitor_proc: Optional[subprocess.Popen[str]] = None
        self._monitor_thread: Optional[threading.Thread] = None

    def notify(self, spec: NotificationSpec) -> int:
        argv = build_gdbus_notify_argv(spec, gdbus_bin=self.gdbus_bin)
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.call_timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise NotificationBackendError(f"gdbus Notify failed: {exc}") from exc

        if proc.returncode != 0:
            raise NotificationBackendError(
                f"gdbus Notify exited {proc.returncode}: {proc.stderr.strip()}"
            )
        return parse_gdbus_notify_return(proc.stdout)

    def close(self, notification_id: int) -> None:
        nid = max(0, int(notification_id))
        if nid == 0:
            return
        argv = [
            self.gdbus_bin,
            "call",
            "--session",
            "--dest",
            NOTIF_DEST,
            "--object-path",
            NOTIF_PATH,
            "--method",
            f"{NOTIF_IFACE}.CloseNotification",
            f"uint32 {nid}",
        ]
        try:
            subprocess.run(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.call_timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            LOG.warning("gdbus CloseNotification(%d) failed: %s", nid, exc)

    def start_signal_listener(
        self,
        on_action: Callable[[int, str], None],
        on_closed: Callable[[int, int], None],
        stop_event: threading.Event,
    ) -> None:
        def _loop() -> None:
            attempt = 0
            argv = build_gdbus_monitor_argv(
                gdbus_bin=self.gdbus_bin,
                stdbuf_bin=self.stdbuf_bin,
            )
            while not stop_event.is_set():
                proc: Optional[subprocess.Popen[str]] = None
                try:
                    proc = subprocess.Popen(
                        argv,
                        shell=False,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        bufsize=1,
                    )
                    with self._proc_lock:
                        self._monitor_proc = proc

                    assert proc.stdout is not None
                    for raw_line in proc.stdout:
                        if stop_event.is_set():
                            break
                        attempt = 0
                        parsed = parse_gdbus_monitor_line(raw_line)
                        if parsed is None:
                            continue
                        sig_name, nid, payload = parsed
                        if sig_name == "ActionInvoked":
                            try:
                                on_action(nid, str(payload))
                            except Exception:
                                LOG.exception("unhandled exception in on_action callback")
                        elif sig_name == "NotificationClosed":
                            try:
                                on_closed(nid, int(payload))
                            except Exception:
                                LOG.exception("unhandled exception in on_closed callback")
                except OSError as exc:
                    if not stop_event.is_set():
                        LOG.warning("gdbus monitor failed to start (%s); retrying", exc)
                finally:
                    with self._proc_lock:
                        if self._monitor_proc is proc:
                            self._monitor_proc = None
                    if proc is not None:
                        try:
                            if proc.stdout is not None:
                                proc.stdout.close()
                        except OSError:
                            pass
                        try:
                            if proc.poll() is None:
                                proc.terminate()
                                try:
                                    proc.wait(timeout=2.0)
                                except subprocess.TimeoutExpired:
                                    proc.kill()
                                    proc.wait(timeout=2.0)
                            else:
                                proc.wait(timeout=1.0)
                        except OSError:
                            pass

                if stop_event.is_set():
                    break
                delay = self.monitor_backoff[min(attempt, len(self.monitor_backoff) - 1)]
                attempt += 1
                LOG.info("gdbus monitor exited; restarting in %.1fs", delay)
                stop_event.wait(delay)

        self._monitor_thread = threading.Thread(
            target=_loop, name="aegis-notify-gdbus-monitor", daemon=True
        )
        self._monitor_thread.start()

    def stop(self) -> None:
        with self._proc_lock:
            proc = self._monitor_proc
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass
        if self._monitor_thread is not None and self._monitor_thread.is_alive():
            self._monitor_thread.join(timeout=3.0)

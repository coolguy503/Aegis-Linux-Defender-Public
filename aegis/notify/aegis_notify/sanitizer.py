"""Untrusted string sanitization, KDE markup escaping, GVariant encoding, and path validation."""

from __future__ import annotations

import html
import re
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
)

_NON_QUARANTINABLE_PREFIXES: Tuple[str, ...] = (
    "/memfd:",
    "/proc/",
    "/sys/",
    "/dev/",
)


def strip_ansi_and_controls(value: Any, *, max_len: int = 240) -> str:
    """Strips ANSI escape sequences and C0/DEL/C1 control characters and enforces a length cap."""
    if value is None:
        return ""
    text = str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    out: List[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\n", "\r", "\t"):
            out.append(" ")
        elif code < 0x20 or (0x7F <= code <= 0x9F):
            continue
        else:
            out.append(ch)
    cleaned = " ".join("".join(out).split())
    if max_len > 0 and len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        return cleaned[: max_len - 3] + "..."
    return cleaned


def escape_markup_field(value: Any, *, max_len: int = 240) -> str:
    """Sanitizes and XML/HTML-escapes an untrusted string for KDE Plasma notification bodies."""
    cleaned = strip_ansi_and_controls(value, max_len=max_len)
    return html.escape(cleaned, quote=True)


def sanitize_summary(value: Any, *, max_len: int = 160) -> str:
    """Sanitizes and escapes a notification title/summary with strict length cap."""
    cleaned = strip_ansi_and_controls(value, max_len=max_len)
    return html.escape(cleaned, quote=True)


def sanitize_body_lines(lines: Iterable[str], *, max_body_len: int = 600) -> str:
    """Joins already-escaped body lines and caps total length without splitting HTML entities."""
    joined = "\n".join(line for line in lines if line)
    if len(joined) <= max_body_len:
        return joined
    cutoff = max(0, max_body_len - 3)
    truncated = joined[:cutoff]
    # Avoid leaving an incomplete HTML entity (e.g. `&amp` or `&#x27`) at the tail.
    last_amp = truncated.rfind("&")
    last_semi = truncated.rfind(";")
    if last_amp != -1 and last_amp > last_semi and (len(truncated) - last_amp) <= 10:
        truncated = truncated[:last_amp]
    return truncated.rstrip() + "..."


def gvariant_quote_string(value: str) -> str:
    """Encodes a Python string into a safe GVariant single-quoted string literal for `gdbus call`."""
    safe = value.replace("\x00", "")
    escaped = (
        safe.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace("\r", "")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f"'{escaped}'"


def gvariant_string_array(items: Sequence[str]) -> str:
    """Encodes a list of strings as a typed GVariant `as` literal."""
    if not items:
        return "@as []"
    return "[" + ", ".join(gvariant_quote_string(item) for item in items) + "]"


def gvariant_hints_dict(hints: Mapping[str, Tuple[str, Any]]) -> str:
    """Encodes a freedesktop notification hints map as a strictly typed GVariant `a{sv}` literal.

    Each entry maps hint key -> (gvariant_type, value), where gvariant_type is one of:
    'byte', 'boolean', 'string', 'uint32', 'int32'.
    """
    if not hints:
        return "@a{sv} {}"
    parts: List[str] = []
    for key, (vtype, val) in hints.items():
        k_lit = gvariant_quote_string(str(key))
        if vtype == "byte":
            bval = max(0, min(255, int(val)))
            parts.append(f"{k_lit}: <byte {bval}>")
        elif vtype == "boolean":
            parts.append(f"{k_lit}: <{'true' if bool(val) else 'false'}>")
        elif vtype == "string":
            parts.append(f"{k_lit}: <{gvariant_quote_string(str(val))}>")
        elif vtype == "uint32":
            uval = max(0, min(0xFFFFFFFF, int(val)))
            parts.append(f"{k_lit}: <uint32 {uval}>")
        elif vtype == "int32":
            ival = max(-0x80000000, min(0x7FFFFFFF, int(val)))
            parts.append(f"{k_lit}: <int32 {ival}>")
        else:
            raise ValueError(f"unsupported GVariant hint type: {vtype!r}")
    return "{" + ", ".join(parts) + "}"


def validate_quarantine_target_path(raw_path: Any) -> Optional[str]:
    """Returns a validated absolute host file path eligible for a Quarantine button, or None.

    Rejects empty values, relative paths, control characters/NUL, memfd pseudo-paths,
    `(deleted)` binaries, and virtual kernel filesystems (`/proc/`, `/sys/`, `/dev/`).
    `aegisd` still enforces full RPM/allowlist/protected-path refusal on the daemon side.
    """
    if not isinstance(raw_path, str):
        return None
    path = raw_path.strip()
    if not path or not path.startswith("/"):
        return None
    if any(ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F) for ch in path):
        return None
    if path.endswith(" (deleted)") or "/memfd:" in path:
        return None
    for prefix in _NON_QUARANTINABLE_PREFIXES:
        if path.startswith(prefix):
            return None
    return path

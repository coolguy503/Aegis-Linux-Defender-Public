"""Aegis read-only PySide6 desktop dashboard package (UI-1).

Communicates exclusively over /run/aegis/aegis.sock using strictly read-only JSON-lines IPC.
Zero FFI, zero Polkit/subprocess/network calls, and strictly plain-text rendering everywhere.
"""

__all__ = ["__version__"]
__version__ = "0.4.5"

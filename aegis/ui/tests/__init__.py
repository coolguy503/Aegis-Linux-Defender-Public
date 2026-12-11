"""Offscreen unittest suite for `aegis-ui` (Phase B / UI-1)."""

import sys
from pathlib import Path

_UI_ROOT = str(Path(__file__).resolve().parents[1])
if _UI_ROOT not in sys.path:
    sys.path.insert(0, _UI_ROOT)

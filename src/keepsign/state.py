"""What keepsign remembers between runs: when each tool last failed to sign.

It lives in ``~/.local/state/keepsign`` (``$XDG_STATE_HOME`` is honoured,
and ``KEEPSIGN_STATE`` names the folder outright).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

# How long automatic runs leave a tool alone after it failed.
BACKOFF_SECONDS = 3600


def state_dir() -> Path:
    explicit = os.environ.get("KEEPSIGN_STATE")
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "state"
    return base / "keepsign"


def _failures_file() -> Path:
    return state_dir() / "failures.json"


def load_failures() -> dict[str, dict]:
    """``{tool label: {"path": file, "time": epoch seconds, "logged": bool}}``.
    A missing or unreadable file counts as no failures."""
    try:
        data = json.loads(_failures_file().read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_failures(failures: dict[str, dict]) -> None:
    path = _failures_file()
    if not failures and not path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(failures, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)

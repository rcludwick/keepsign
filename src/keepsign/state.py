"""What keepsign remembers between runs: when each tool last failed to sign.

It lives in ``~/.local/state/keepsign`` (``$XDG_STATE_HOME`` is honoured,
and ``KEEPSIGN_STATE`` names the folder outright).
"""

from __future__ import annotations

import json
import os
import tempfile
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


def _valid(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    t = entry.get("time")
    return isinstance(t, (int, float)) and not isinstance(t, bool)


def load_failures() -> dict[str, dict]:
    """``{tool label: {"path": file, "stamp": ..., "time": epoch seconds,
    "logged": bool}}``. A missing, unreadable or malformed file counts as no
    failures, and entries without a numeric "time" are dropped."""
    try:
        data = json.loads(_failures_file().read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and _valid(v)}


def save_failures(failures: dict[str, dict]) -> None:
    """Write the failures through a temp file in the same folder, then
    rename it into place, so a reader never sees half a file."""
    path = _failures_file()
    if not failures and not path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".failures-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(failures, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

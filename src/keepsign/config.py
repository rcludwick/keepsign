"""The config file: which certificate to sign with and which tools to sign.

It lives at ``~/.config/keepsign/config.toml`` (``$XDG_CONFIG_HOME`` is
honoured, and ``KEEPSIGN_CONFIG`` names the file outright). It is read with
``tomllib`` and written by the small writer below, since the format is only
two keys and a list of tables.
"""

from __future__ import annotations

import os
import stat
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_IDENTITY = "keepsign local signing"
DEFAULT_TIMEOUT = 20.0


class ConfigError(Exception):
    """The config file can't be read or says something keepsign can't use."""


@dataclass
class Tool:
    """One tool to keep signed: a bare ``name`` looked up on PATH, or an
    absolute ``path``. Exactly one of the two is set."""

    name: str | None = None
    path: str | None = None
    identifier: str | None = None

    @property
    def label(self) -> str:
        return self.name if self.name is not None else str(self.path)

    @property
    def pinned_identifier(self) -> str:
        """The identifier the tool is signed under. Unless the config sets one,
        it is the file name as written in the config (``uv`` for ``uv``,
        ``vfkit`` for ``.../vfkit``), not the name of the file a symlink
        points at, so a versioned file name can't change it."""
        if self.identifier:
            return self.identifier
        return self.name if self.name is not None else os.path.basename(str(self.path))


@dataclass
class Config:
    identity: str = DEFAULT_IDENTITY
    timeout: float = DEFAULT_TIMEOUT
    tools: list[Tool] = field(default_factory=list)


def identifier_problem(identifier: str) -> str | None:
    """Why ``identifier`` can't go into a code requirement
    (``identifier "<id>" and ...``), or None if it can."""
    if '"' in identifier or "\\" in identifier:
        return "contains a quote or a backslash"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in identifier):
        return "contains a control character"
    return None


def config_path() -> Path:
    explicit = os.environ.get("KEEPSIGN_CONFIG")
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".config"
    return base / "keepsign" / "config.toml"


def load(path: Path | None = None) -> Config:
    path = path or config_path()
    if not path.exists():
        return Config()
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"can't read {path}: {e}") from e

    cfg = Config()
    identity = data.get("identity", DEFAULT_IDENTITY)
    if not isinstance(identity, str) or not identity.strip():
        raise ConfigError(f"{path}: identity must be a non-empty string")
    cfg.identity = identity

    timeout = data.get("timeout", DEFAULT_TIMEOUT)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ConfigError(f"{path}: timeout must be a positive number of seconds")
    cfg.timeout = float(timeout)

    tools = data.get("tool", [])
    if not isinstance(tools, list):
        raise ConfigError(f"{path}: tool must be a list of tables ([[tool]])")
    for i, t in enumerate(tools, 1):
        if not isinstance(t, dict):
            raise ConfigError(f"{path}: tool #{i} must be a table")
        name, tpath, ident = t.get("name"), t.get("path"), t.get("identifier")
        if (name is None) == (tpath is None):
            raise ConfigError(f"{path}: tool #{i} needs exactly one of name or path")
        for key, value in (("name", name), ("path", tpath), ("identifier", ident)):
            if value is not None and (not isinstance(value, str) or not value):
                raise ConfigError(f"{path}: tool #{i}: {key} must be a non-empty string")
        if name is not None and "/" in name:
            raise ConfigError(f"{path}: tool #{i}: a name can't contain '/'; use path")
        if tpath is not None and not os.path.isabs(os.path.expanduser(tpath)):
            raise ConfigError(f"{path}: tool #{i}: path must be absolute")
        tool = Tool(name=name, path=tpath, identifier=ident)
        problem = identifier_problem(tool.pinned_identifier)
        if problem:
            raise ConfigError(f"{path}: tool #{i}: the identifier {tool.pinned_identifier!r} "
                              f"{problem}; set identifier to something plain, such as "
                              '"my-tool"')
        cfg.tools.append(tool)
    return cfg


def _quote(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def dumps(cfg: Config) -> str:
    timeout = int(cfg.timeout) if float(cfg.timeout).is_integer() else cfg.timeout
    lines = [
        "# keepsign config: https://github.com/rcludwick/keepsign",
        f"identity = {_quote(cfg.identity)}",
        f"timeout = {timeout}",
    ]
    for t in cfg.tools:
        lines += ["", "[[tool]]"]
        if t.name is not None:
            lines.append(f"name = {_quote(t.name)}")
        else:
            lines.append(f"path = {_quote(str(t.path))}")
        if t.identifier:
            lines.append(f"identifier = {_quote(t.identifier)}")
    return "\n".join(lines) + "\n"


def save(cfg: Config, path: Path | None = None) -> Path:
    """Write the config through a temp file and rename it into place,
    keeping the existing file's mode (0600 for a new file). Raises
    ConfigError when it can't be written."""
    path = path or config_path()
    # A symlinked config (say, from a dotfiles repo) is written through:
    # replace the file it points at, not the link.
    path = Path(os.path.realpath(path))
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        mode = 0o600
    except OSError as e:
        raise ConfigError(f"can't write {path}: {e}") from e
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(dumps(cfg))
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError as e:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise ConfigError(f"can't write {path}: {e}") from e
    return path

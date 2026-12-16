"""The launchd LaunchAgent that runs ``keepsign sign --quiet --auto`` by itself.

It runs when one of the folders holding a listed tool changes (a
``brew upgrade`` re-points a symlink in ``/opt/homebrew/bin``), and hourly
as a fallback.
"""

from __future__ import annotations

import os
import plistlib
import sys
import time
from pathlib import Path

from keepsign import config as config_mod
from keepsign.config import Config
from keepsign.signing import entry_path, run_bounded, Timeout

LABEL = "com.github.rcludwick.keepsign"
START_INTERVAL = 3600
THROTTLE_INTERVAL = 30
LAUNCHCTL_TIMEOUT = 30.0
# bootout returns before launchd has removed the job, and a bootstrap while
# it is still there fails with error 5. So keepsign waits (up to
# GONE_TIMEOUT) for `launchctl print` to stop finding it, then tries the
# bootstrap a few times.
GONE_TIMEOUT = 5.0
POLL_INTERVAL = 0.1
BOOTSTRAP_TRIES = 5
RETRY_SLEEP = 0.5


def launchctl_cmd() -> str:
    return os.environ.get("KEEPSIGN_LAUNCHCTL") or "/bin/launchctl"


def launch_agents_dir() -> Path:
    explicit = os.environ.get("KEEPSIGN_LAUNCH_AGENTS")
    if explicit:
        return Path(explicit).expanduser()
    return Path.home() / "Library" / "LaunchAgents"


def plist_path() -> Path:
    return launch_agents_dir() / f"{LABEL}.plist"


def log_path() -> Path:
    return Path.home() / "Library" / "Logs" / "keepsign.log"


def is_installed() -> bool:
    return plist_path().exists()


def program_arguments() -> list[str]:
    """How launchd should start keepsign: the absolute path of the
    ``keepsign`` script that is running now (symlinks kept, so a tool
    upgrade that re-points them is picked up), or this Python with
    ``-m keepsign`` when it was started that way."""
    argv0 = sys.argv[0] if sys.argv else ""
    if os.path.basename(argv0) == "keepsign":
        if os.sep not in argv0:
            from shutil import which
            argv0 = which(argv0) or argv0
        if os.path.isfile(argv0):
            return [os.path.abspath(argv0), "sign", "--quiet", "--auto"]
    return [os.path.abspath(sys.executable), "-m", "keepsign", "sign", "--quiet", "--auto"]


def venv_of(args: list[str]) -> str | None:
    """The virtual environment the recorded program runs from, or None."""
    if args[1:3] == ["-m", "keepsign"]:
        return sys.prefix if sys.prefix != sys.base_prefix else None
    folder = os.path.dirname(os.path.dirname(os.path.realpath(args[0])))
    return folder if os.path.isfile(os.path.join(folder, "pyvenv.cfg")) else None


def is_installed_tool(venv: str) -> bool:
    """True for keepsign's own environment made by ``uv tool install``
    (``.../tools/keepsign``) or pipx (``.../venvs/keepsign``)."""
    return (os.path.basename(venv) == "keepsign"
            and os.path.basename(os.path.dirname(venv)) in ("tools", "venvs"))


def environment_warnings(args: list[str]) -> list[str]:
    warnings = []
    active = os.environ.get("VIRTUAL_ENV")
    if active:
        warnings.append(
            f"VIRTUAL_ENV is set ({active}): the agent records this shell's PATH, venv "
            "included, so a tool listed by name may be found in that venv. Consider "
            "running install-agent again from a shell without a venv active")
    venv = venv_of(args)
    if venv and not is_installed_tool(venv):
        warnings.append(
            f"the agent will run keepsign from {venv}, a virtual environment that isn't "
            "keepsign's installed tool; if it is deleted or rebuilt, the agent stops "
            "working. Install keepsign with `uv tool install` or `pipx install` and run "
            "its install-agent instead")
    return warnings


def watch_paths(cfg: Config) -> tuple[list[str], list[str]]:
    """The folders to watch (each tool's symlink or file lives in one), in
    order and without repeats, and the labels of tools that couldn't be
    found."""
    paths: list[str] = []
    missing: list[str] = []
    for tool in cfg.tools:
        p = entry_path(tool)
        if p is None:
            missing.append(tool.label)
            continue
        for folder in (os.path.dirname(p), homebrew_opt(p)):
            if folder and folder not in paths:
                paths.append(folder)
    return paths, missing


def homebrew_opt(path: str) -> str | None:
    """Homebrew's ``<prefix>/opt`` folder, if ``path`` goes through one of its
    links (``/opt/homebrew/opt/podman/...``). An upgrade re-points that link,
    which changes ``<prefix>/opt`` rather than the tool's own folder."""
    parts = path.split(os.sep)
    for i in range(len(parts) - 2, 0, -1):
        if parts[i] == "opt":
            prefix = os.sep.join(parts[:i]) or os.sep
            opt = os.path.join(prefix, "opt")
            if os.path.isdir(os.path.join(prefix, "Cellar")) and os.path.isdir(opt):
                return opt
    return None


def build_plist(cfg: Config) -> tuple[dict, list[str]]:
    paths, missing = watch_paths(cfg)
    log = str(log_path())
    env = {
        # launchd starts jobs with a bare PATH; tools listed by name are
        # looked up on the PATH keepsign had when the agent was installed.
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
        "KEEPSIGN_CONFIG": str(config_mod.config_path().resolve()),
    }
    plist = {
        "Label": LABEL,
        "ProgramArguments": program_arguments(),
        "EnvironmentVariables": env,
        "WatchPaths": paths,
        "StartInterval": START_INTERVAL,
        "ThrottleInterval": THROTTLE_INTERVAL,
        "RunAtLoad": True,
        "ProcessType": "Background",
        "StandardOutPath": log,
        "StandardErrorPath": log,
    }
    return plist, missing


def _launchctl(*args: str) -> tuple[int, str]:
    try:
        r = run_bounded([launchctl_cmd(), *args], LAUNCHCTL_TIMEOUT, "launchctl")
    except Timeout as e:
        return 1, str(e)
    return r.returncode, (r.stderr or r.stdout).strip()


def is_loaded() -> bool:
    """True when launchd has the job (``launchctl print`` finds it)."""
    rc, _ = _launchctl("print", f"gui/{os.getuid()}/{LABEL}")
    return rc == 0


def wait_until_gone() -> bool:
    deadline = time.monotonic() + GONE_TIMEOUT
    while is_loaded():
        if time.monotonic() >= deadline:
            return False
        time.sleep(POLL_INTERVAL)
    return True


def install(cfg: Config) -> tuple[bool, list[str], list[str]]:
    """Write the plist and (re)load it. Returns (ok, messages, missing)."""
    plist, missing = build_plist(cfg)
    path = plist_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    log_path().parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        plistlib.dump(plist, f)
    os.replace(tmp, path)

    domain = f"gui/{os.getuid()}"
    _launchctl("bootout", f"{domain}/{LABEL}")  # not loaded yet is fine
    wait_until_gone()
    for attempt in range(BOOTSTRAP_TRIES):
        if attempt:
            time.sleep(RETRY_SLEEP)
        rc, msg = _launchctl("bootstrap", domain, str(path))
        if rc == 0:
            break
    messages = [f"wrote {path}"]
    if rc != 0:
        messages.append(f"launchctl bootstrap failed: {msg}" if msg else "launchctl bootstrap failed")
        return False, messages, missing
    messages.append(f"loaded {LABEL}; it logs to {plist['StandardOutPath']}")
    return True, messages, missing


def uninstall() -> list[str]:
    path = plist_path()
    domain = f"gui/{os.getuid()}"
    _launchctl("bootout", f"{domain}/{LABEL}")
    if path.exists():
        path.unlink()
        return [f"unloaded {LABEL} and removed {path}"]
    return [f"no agent installed ({path} doesn't exist)"]

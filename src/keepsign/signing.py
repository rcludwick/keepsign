"""Talking to codesign and security, and deciding what may be signed.

Every call to an outside command goes through :func:`run_bounded`, which
kills the command (and anything it started) after a time limit. A keychain
dialog that nobody answers can then never wedge the launchd job.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path

from keepsign.config import Tool

# Folders that hold Apple's own programs. keepsign never signs anything in
# them, --force or not.
PROTECTED_PREFIXES = ("/System", "/usr/bin", "/bin", "/sbin", "/usr/sbin", "/usr/libexec")

# The first four bytes of a Mach-O file (thin 32/64-bit, both byte orders,
# and universal "fat" files).
MACHO_MAGICS = {
    bytes.fromhex("feedface"), bytes.fromhex("cefaedfe"),
    bytes.fromhex("feedfacf"), bytes.fromhex("cffaedfe"),
    bytes.fromhex("cafebabe"), bytes.fromhex("bebafeca"),
    bytes.fromhex("cafebabf"), bytes.fromhex("bfbafeca"),
}

APPLE_LEAVES = (
    "Software Signing",
    "Apple Mac OS Application Signing",
    "Apple iPhone OS Application Signing",
)

PRESERVE = "--preserve-metadata=entitlements,flags,runtime"


def codesign_cmd() -> str:
    return os.environ.get("KEEPSIGN_CODESIGN") or "/usr/bin/codesign"


def security_cmd() -> str:
    return os.environ.get("KEEPSIGN_SECURITY") or "/usr/bin/security"


class Timeout(Exception):
    """A command ran past its time limit and was killed."""

    def __init__(self, what: str, seconds: float):
        super().__init__(f"{what} took over {seconds:g} s (a keychain dialog nobody answered?)")
        self.what = what
        self.seconds = seconds


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str


def run_bounded(argv: list[str], timeout: float, what: str | None = None, cwd: str | None = None) -> Result:
    """Run ``argv`` and return its exit code and output, or raise
    :class:`Timeout` after ``timeout`` seconds. The command runs in its own
    process group, and the whole group is killed on timeout, so a child that
    keeps the output pipes open can't hold us up either."""
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True, cwd=cwd,
        )
    except OSError as e:
        return Result(127, "", f"{argv[0]}: {e}")
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        raise Timeout(what or os.path.basename(argv[0]), timeout) from None
    return Result(proc.returncode, out, err)


# ---------------------------------------------------------------- identities

_IDENTITY_LINE = re.compile(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.*)"')


def find_identities_with_trust(name: str, timeout: float) -> list[tuple[str, bool]]:
    """Like :func:`find_identities`, with whether macOS trusts each one (it
    is listed again under "Valid identities only")."""
    r = run_bounded([security_cmd(), "find-identity", "-p", "codesigning"], timeout,
                    "security find-identity")
    found: dict[str, bool] = {}
    valid_section = False
    for line in r.stdout.splitlines():
        if "Valid identities only" in line:
            valid_section = True
            continue
        m = _IDENTITY_LINE.match(line)
        if m and m.group(2) == name:
            h = m.group(1).lower()
            found[h] = found.get(h, False) or valid_section
    return list(found.items())


def find_identities(name: str, timeout: float) -> list[str]:
    """The SHA-1s (lower case) of every code-signing identity in the keychain
    whose name is exactly ``name``, in the order security lists them, each
    once. ``find-identity`` runs without ``-v``, so an identity macOS doesn't
    trust yet still counts: codesign can sign with it."""
    return [h for h, _ in find_identities_with_trust(name, timeout)]


# ------------------------------------------------------------------ the files

class Refused(Exception):
    """keepsign won't sign this file; the message says why."""


def is_protected(path: str) -> bool:
    for prefix in PROTECTED_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def in_app_bundle(path: str) -> bool:
    return any(part.endswith(".app") for part in Path(path).parts[:-1]) or path.endswith(".app")


def in_framework(path: str) -> str | None:
    """The name of the ``*.framework`` folder ``path`` is inside, or None."""
    for part in Path(path).parts[:-1]:
        if part.endswith(".framework"):
            return part
    return None


def is_macho(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) in MACHO_MAGICS
    except OSError:
        return False


def entry_path(tool: Tool) -> str | None:
    """Where the tool is reached from: the PATH hit for a name, the path as
    written for a path. Symlinks are not followed here. None when a name
    isn't on PATH."""
    if tool.name is not None:
        return shutil.which(tool.name)
    return os.path.abspath(os.path.expanduser(str(tool.path)))


def check_location(path: str) -> None:
    """Raise :class:`Refused` if ``path`` is in a macOS folder or an app
    bundle. Needs only the path, not the file."""
    if is_protected(path):
        raise Refused(f"{path} belongs to macOS; keepsign never signs anything under "
                      + ", ".join(PROTECTED_PREFIXES))
    if in_app_bundle(path):
        raise Refused(f"{path} is inside an .app bundle; keepsign doesn't sign app bundles "
                      "(their nested code has to be signed inside out)")
    framework = in_framework(path)
    if framework:
        raise Refused(f"{path} is inside {framework}. A framework's programs are usually "
                      "stubs that start an app bundle inside it (Homebrew's Python starts "
                      "Python.framework/.../Python.app), and macOS gives the permission to "
                      "that bundle, which keepsign v0.1 doesn't sign. For Python, use a "
                      "uv-managed Python instead: it is a single file keepsign can sign")


def check_signable(given: str, real: str) -> None:
    """Raise :class:`Refused` unless ``real`` (the file ``given`` leads to)
    is something keepsign is willing to sign."""
    check_location(given)
    check_location(real)
    if not os.path.isfile(real):
        raise Refused(f"{real} is not a file")
    if not is_macho(real):
        raise Refused(f"{real} is not a Mach-O binary (a script?); macOS asks about the "
                      "program that runs it, so sign that program instead")


def resolve(tool: Tool) -> tuple[str, str]:
    """``(given, real)``: where the tool is reached from, and the file at the
    end of its symlinks. Raises FileNotFoundError when it isn't there."""
    given = entry_path(tool)
    if given is None:
        raise FileNotFoundError(f"{tool.name} is not on PATH")
    if not os.path.lexists(given):
        raise FileNotFoundError(f"{given} does not exist")
    real = os.path.realpath(given)
    if not os.path.exists(real):
        raise FileNotFoundError(f"{given} points at {real}, which does not exist")
    return given, real


# ------------------------------------------------------------- the signatures

@dataclass
class Signature:
    kind: str          # unsigned, ad-hoc, keepsign, certificate, Developer ID, Apple
    identifier: str | None
    leaf: str | None   # the leaf certificate's name, when there is one

    @property
    def vendor(self) -> bool:
        """Signed by Apple, or by a certificate Apple issued: its requirement is
        already stable, and re-signing would throw away notarization."""
        return self.kind in ("Developer ID", "Apple", "Apple-issued")

    def describe(self) -> str:
        if self.kind in ("certificate", "Developer ID", "Apple-issued") and self.leaf:
            return f"{self.kind} ({self.leaf})"
        return self.kind


def describe_signature(path: str, identity: str, timeout: float) -> Signature:
    """How ``path`` is signed now, from ``codesign -dv``."""
    r = run_bounded([codesign_cmd(), "-dv", "--verbose=2", path], timeout, "codesign -dv")
    text = r.stderr + r.stdout
    if "not signed at all" in text:
        return Signature("unsigned", None, None)
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields.setdefault(key.strip(), []).append(value.strip())
    identifier = (fields.get("Identifier") or [None])[0]
    authorities = fields.get("Authority", [])
    if not authorities:
        if r.returncode != 0:
            return Signature("unknown", identifier, None)
        return Signature("ad-hoc", identifier, None)
    leaf = authorities[0]
    if leaf == identity:
        return Signature("keepsign", identifier, leaf)
    if leaf.startswith("Developer ID Application"):
        return Signature("Developer ID", identifier, leaf)
    if leaf in APPLE_LEAVES:
        return Signature("Apple", identifier, leaf)
    if "Apple Root CA" in authorities:
        return Signature("Apple-issued", identifier, leaf)
    return Signature("certificate", identifier, leaf)


def requirement(identifier: str, sha1: str) -> str:
    return f'identifier "{identifier}" and certificate leaf = H"{sha1}"'


def is_signed_with(path: str, identifier: str, sha1: str, timeout: float) -> bool:
    """True when ``path`` is validly signed by the certificate ``sha1`` under
    ``identifier``: exactly the requirement macOS will remember."""
    r = run_bounded([codesign_cmd(), "--verify", "-R", "=" + requirement(identifier, sha1), path],
                    timeout, "codesign --verify")
    return r.returncode == 0


def sign(path: str, identifier: str, sha1: str, timeout: float) -> Result:
    """Sign ``path`` with ``sha1`` under ``identifier``, keeping the tool's
    entitlements, flags and hardened-runtime setting (but not its old
    requirements: a new designated requirement is the point). codesign writes
    a new file in its place, so a copy that is running is unaffected."""
    return run_bounded(
        [codesign_cmd(), "--force", "--sign", sha1, "--identifier", identifier, PRESERVE, path],
        timeout, "codesign --sign",
    )

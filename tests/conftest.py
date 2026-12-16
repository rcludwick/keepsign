"""Test fixtures: fake codesign, security, openssl and launchctl, a temp
home, config and LaunchAgents folder. Nothing here touches the real
keychain, launchd, ~/Library or any real binary."""

from __future__ import annotations

import os
import plistlib
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest

from keepsign import cli

SHA1 = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA1 = "fedcba9876543210fedcba9876543210fedcba98"
IDENTITY = "keepsign local signing"
MACHO = bytes.fromhex("cffaedfe") + b"\0" * 60  # a 64-bit Mach-O header, as far as keepsign looks

# codesign: a file's signature is kept beside it in <file>.sig as
# "<sha1> <identifier>" (no .sig: ad hoc, as the linker leaves it).
#   --verify -R =<req> f  passes when <req> is exactly the keepsign requirement for both
#   -dv --verbose=2 f     prints <file>.dv if there is one (a vendor signature),
#                         else describes the .sig or an ad-hoc signature
#   --force --sign H --identifier I ... f   writes "H I" to f.sig
# FAKE_CODESIGN_FAIL makes signing fail; FAKE_CODESIGN_SLEEP makes every call
# hang that long. Every call is logged to $FAKE_LOG as "codesign <args>".
CODESIGN = r"""#!/bin/bash
echo "codesign $*" >> "$FAKE_LOG"
[ -n "${FAKE_CODESIGN_SLEEP:-}" ] && exec sleep "$FAKE_CODESIGN_SLEEP"
f="${@: -1}"
case "$1" in
  --verify)
    if [ -s "$f.sig" ]; then
      read -r h i < "$f.sig"
      [ "$2" = -R ] && [ "$3" = "=identifier \"$i\" and certificate leaf = H\"$h\"" ] && exit 0
    fi
    echo "$f: test-requirement: code failed to satisfy specified code requirement(s)" >&2
    exit 3 ;;
  -dv)
    if [ -f "$f.dv" ]; then cat "$f.dv" >&2; exit 0; fi
    echo "Executable=$f" >&2
    if [ -s "$f.sig" ]; then
      read -r h i < "$f.sig"
      echo "Identifier=$i" >&2
      echo "Format=Mach-O thin (arm64)" >&2
      echo "CodeDirectory v=20400 size=100 flags=0x0(none) hashes=1+2 location=embedded" >&2
      echo "Signature size=1700" >&2
      echo "Authority=${FAKE_SIGNER:-keepsign local signing}" >&2
      echo "TeamIdentifier=not set" >&2
    else
      echo "Identifier=$(basename "$f")-55554944a1b2c3d4" >&2
      echo "Format=Mach-O thin (arm64)" >&2
      echo "CodeDirectory v=20400 size=100 flags=0x20002(adhoc,linker-signed) hashes=1+0 location=embedded" >&2
      echo "Signature=adhoc" >&2
      echo "TeamIdentifier=not set" >&2
    fi
    exit 0 ;;
  --force)
    [ -n "${FAKE_CODESIGN_FAIL:-}" ] && { echo "$f: errSecInternalComponent" >&2; exit 1; }
    i=""
    [ "$4" = --identifier ] && i="$5"
    echo "$3 $i" > "$f.sig"
    rm -f "$f.dv"
    exit 0 ;;
esac
echo "fake codesign: unexpected arguments: $*" >&2
exit 64
"""

# security: find-identity prints $FAKE_IDENTITIES (a file) or "0 identities";
# FAKE_SECURITY_SLEEP makes it hang; FAKE_SECURITY_FAIL=<verb> makes that
# verb fail. Every call is logged as "security <args>".
SECURITY = r"""#!/bin/bash
echo "security $*" >> "$FAKE_LOG"
[ -n "${FAKE_SECURITY_SLEEP:-}" ] && exec sleep "$FAKE_SECURITY_SLEEP"
[ "${FAKE_SECURITY_FAIL:-}" = "$1" ] && { echo "security: $1: failed" >&2; exit 1; }
if [ "$1" = find-identity ]; then
  if [ -n "${FAKE_IDENTITIES:-}" ] && [ -f "$FAKE_IDENTITIES" ]; then cat "$FAKE_IDENTITIES"
  else printf '\nPolicy: Code Signing\n  Matching identities\n     0 identities found\n\n  Valid identities only\n     0 valid identities found\n'
  fi
fi
exit 0
"""

# openssl: logs its arguments and working folder, writes whatever -out and
# -keyout name. FAKE_OPENSSL_FAIL=<verb> makes that verb fail.
OPENSSL = r"""#!/bin/bash
echo "openssl $*" >> "$FAKE_LOG"
echo "cwd $PWD" >> "$FAKE_LOG"
[ "${FAKE_OPENSSL_FAIL:-}" = "$1" ] && { echo "openssl: $1: failed" >&2; exit 1; }
prev=""
for a in "$@"; do
  if [ "$prev" = -out ] || [ "$prev" = -keyout ]; then echo fake > "$a"; fi
  prev="$a"
done
exit 0
"""

# launchctl: a job is loaded while the file $FAKE_LAUNCHD exists. bootout is
# asynchronous, as in launchd: with FAKE_BOOTOUT_LAG=N the job stays visible
# to the next N `print` calls (and bootstrap fails with error 5 meanwhile).
# FAKE_BOOTSTRAP_FAILS=N makes the first N bootstraps fail with error 5 anyway.
LAUNCHCTL = r"""#!/bin/bash
echo "launchctl $*" >> "$FAKE_LOG"
state="$FAKE_LAUNCHD"
case "$1" in
  print)
    if [ -f "$state" ]; then
      n=$(cat "$state")
      [ "$n" = loaded ] && { echo "$2 = { state = waiting }"; exit 0; }
      if [ "$n" -gt 0 ]; then echo $((n - 1)) > "$state"; echo "$2 = { state = exiting }"; exit 0; fi
      rm -f "$state"
    fi
    echo "Bad request." >&2; echo "Could not find service in domain for user gui" >&2; exit 113 ;;
  bootout)
    [ -f "$state" ] || { echo "Boot-out failed: 3: No such process" >&2; exit 3; }
    lag="${FAKE_BOOTOUT_LAG:-0}"
    if [ "$lag" = 0 ]; then rm -f "$state"; else echo "$lag" > "$state"; fi
    exit 0 ;;
  bootstrap)
    fails="${FAKE_BOOTSTRAP_FAILS:-0}"
    done_file="$state.bootstrap-fails"
    used=$(cat "$done_file" 2>/dev/null || echo 0)
    if [ -f "$state" ] || [ "$used" -lt "$fails" ]; then
      echo $((used + 1)) > "$done_file"
      echo "Bootstrap failed: 5: Input/output error" >&2; exit 5
    fi
    echo loaded > "$state"; exit 0 ;;
esac
exit 0
"""


def identities_text(*entries: tuple[str, str], untrusted: bool = False) -> str:
    """What `security find-identity -p codesigning` prints for these
    (sha1, name) identities: all of them under "Matching identities", and
    under "Valid identities only" those macOS trusts."""
    lines = ["", "Policy: Code Signing", "  Matching identities"]
    for n, (h, name) in enumerate(entries, 1):
        suffix = " (CSSMERR_TP_NOT_TRUSTED)" if untrusted else ""
        lines.append(f'  {n}) {h.upper()} "{name}"{suffix}')
    lines += [f"     {len(entries)} identities found", "", "  Valid identities only"]
    if not untrusted:
        for n, (h, name) in enumerate(entries, 1):
            lines.append(f'  {n}) {h.upper()} "{name}"')
    lines.append(f"     {0 if untrusted else len(entries)} valid identities found")
    return "\n".join(lines) + "\n"


@dataclass
class Env:
    root: Path
    home: Path
    bin: Path        # the fakes
    brew: Path       # a stand-in for /opt/homebrew
    log: Path
    config: Path
    agents: Path
    capsys: pytest.CaptureFixture
    monkeypatch: pytest.MonkeyPatch

    def run(self, *args: str, **env: str):
        for k, v in env.items():
            self.monkeypatch.setenv(k, v)
        self.capsys.readouterr()
        code = cli.main(list(args))
        out, err = self.capsys.readouterr()
        for k in env:
            self.monkeypatch.delenv(k)
        return code, out, err

    def calls(self, prefix: str = "") -> list[str]:
        if not self.log.exists():
            return []
        return [line for line in self.log.read_text().splitlines()
                if line.startswith(prefix) and not line.startswith("cwd ")]

    def clear_calls(self) -> None:
        self.log.write_text("")

    def identities(self, *entries: tuple[str, str], untrusted: bool = False) -> None:
        p = self.root / "identities.txt"
        p.write_text(identities_text(*entries, untrusted=untrusted))
        self.monkeypatch.setenv("FAKE_IDENTITIES", str(p))

    def keg(self, name: str, version: str = "1.0", link: bool = True, data: bytes = MACHO) -> tuple[Path, Path]:
        """A Homebrew-style install: the real file in Cellar/<name>/<version>/bin
        and a symlink to it in bin/. Returns (link, real)."""
        real = self.brew / "Cellar" / name / version / "bin" / name
        real.parent.mkdir(parents=True, exist_ok=True)
        real.write_bytes(data)
        real.chmod(0o755)
        lnk = self.brew / "bin" / name
        if link:
            if lnk.is_symlink() or lnk.exists():
                lnk.unlink()
            lnk.symlink_to(real)
        return lnk, real

    def plist(self) -> dict:
        with open(self.agents / "com.github.rcludwick.keepsign.plist", "rb") as f:
            return plistlib.load(f)


def _write(p: Path, body: str) -> None:
    p.write_text(body)
    p.chmod(0o755)


@pytest.fixture
def env(tmp_path, monkeypatch, capsys) -> Env:
    root = tmp_path
    home = root / "home"
    fakes = root / "fakes"
    brew = root / "brew"
    for d in (home, fakes, brew / "bin"):
        d.mkdir(parents=True)
    _write(fakes / "codesign", CODESIGN)
    _write(fakes / "security", SECURITY)
    _write(fakes / "openssl", OPENSSL)
    _write(fakes / "launchctl", LAUNCHCTL)
    log = root / "calls.log"
    e = Env(root=root, home=home, bin=fakes, brew=brew, log=log,
            config=root / "cfg" / "config.toml", agents=root / "LaunchAgents",
            capsys=capsys, monkeypatch=monkeypatch)

    for k in list(os.environ):
        if k.startswith(("KEEPSIGN_", "FAKE_")) or k in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "VIRTUAL_ENV"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{brew / 'bin'}:/usr/bin:/bin")
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.setenv("KEEPSIGN_CONFIG", str(e.config))
    monkeypatch.setenv("KEEPSIGN_LAUNCH_AGENTS", str(e.agents))
    monkeypatch.setenv("KEEPSIGN_CODESIGN", str(fakes / "codesign"))
    monkeypatch.setenv("KEEPSIGN_SECURITY", str(fakes / "security"))
    monkeypatch.setenv("KEEPSIGN_OPENSSL", str(fakes / "openssl"))
    monkeypatch.setenv("KEEPSIGN_LAUNCHCTL", str(fakes / "launchctl"))
    monkeypatch.setenv("KEEPSIGN_STATE", str(root / "state"))
    monkeypatch.setenv("FAKE_LAUNCHD", str(root / "launchd-loaded"))
    tmp = root / "tmp"
    tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp))
    return e


SEAMS = ("KEEPSIGN_CODESIGN", "KEEPSIGN_SECURITY", "KEEPSIGN_OPENSSL", "KEEPSIGN_LAUNCHCTL",
         "KEEPSIGN_LAUNCH_AGENTS", "KEEPSIGN_CONFIG", "KEEPSIGN_STATE")
REAL_COMMANDS = {"/usr/bin/codesign", "/usr/bin/security", "/usr/bin/openssl", "/bin/launchctl",
                 "codesign", "security", "launchctl"}


def seam_problems(tmp_root: Path) -> list[str]:
    """What is wrong with the test seams: each must be set and point inside
    the test's temp folder, and so must HOME."""
    problems = []
    for name in SEAMS + ("HOME",):
        value = os.environ.get(name)
        if not value:
            problems.append(f"{name} is not set")
        elif not Path(value).resolve().is_relative_to(tmp_root.resolve()):
            problems.append(f"{name}={value} is outside the test's temp folder")
    return problems


@pytest.fixture(autouse=True)
def guard_real_commands(tmp_path, monkeypatch):
    """Fail the test if keepsign tries to run a command while any seam isn't
    pointing at a fake (or names one of the real tools)."""
    import subprocess
    real_popen = subprocess.Popen

    class GuardedPopen(real_popen):
        def __init__(self, argv, *a, **kw):
            problems = seam_problems(tmp_path)
            if str(argv[0]) in REAL_COMMANDS:
                problems.append(f"it would run the real {argv[0]}")
            if problems:
                pytest.fail("refusing to run " + " ".join(map(str, argv)) + ": "
                            + "; ".join(problems), pytrace=False)
            super().__init__(argv, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", GuardedPopen)

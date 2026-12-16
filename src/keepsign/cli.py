"""The keepsign command line."""

from __future__ import annotations

import argparse
import contextlib
import os
import shlex
import stat
import sys
import time

from keepsign import __version__, agent, cert, state
from keepsign import config as config_mod
from keepsign.config import Config, ConfigError, Tool
from keepsign.signing import (
    Refused, Timeout, check_location, check_signable, describe_signature, find_identities,
    find_identities_with_trust, is_signed_with, resolve, sign,
)

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2


def err(msg: str) -> None:
    print(f"keepsign: {msg}", file=sys.stderr)


def delete_hint(sha1: str) -> str:
    return (f"security delete-identity -Z {shlex.quote(sha1)} "
            f"-t {shlex.quote(cert.login_keychain())}")


def no_identity_message(cfg: Config) -> str:
    return (f'no "{cfg.identity}" code-signing identity in the keychain; '
            "make one with `keepsign make-cert`")


def lookup_identity(cfg: Config) -> str | None:
    """The SHA-1 to sign with, or None (with a message) when there isn't one.
    Raises Timeout."""
    hashes = find_identities(cfg.identity, cfg.timeout)
    if not hashes:
        return None
    if len(hashes) > 1:
        err(f'{len(hashes)} identities are called "{cfg.identity}"; using {hashes[0]}. '
            f"Remove the extra ones with: " + "; ".join(delete_hint(h) for h in hashes[1:]))
    return hashes[0]


# ------------------------------------------------------------------ commands

def cmd_make_cert(args, cfg: Config) -> int:
    name = args.name or cfg.identity
    try:
        found = find_identities_with_trust(name, cfg.timeout)
    except Timeout as e:
        err(str(e))
        return EXIT_FAILED
    existing = [h for h, _ in found]
    untrusted = [h for h, trusted in found if not trusted]
    if untrusted and not args.force:
        err(f'a code-signing identity called "{name}" is in the keychain, but macOS '
            "doesn't trust it (an earlier make-cert probably stopped before the trust "
            f"step). Delete it first, then run `keepsign make-cert` again: "
            + "; ".join(delete_hint(h) for h in untrusted))
        return EXIT_FAILED
    if existing and not args.force:
        err(f'a code-signing identity called "{name}" is already in the keychain '
            f"({existing[0]}); keepsign will use it. --force makes another one with the "
            f"same name; to delete one instead: {delete_hint(existing[0])}")
        return EXIT_FAILED
    print(f'making a code-signing certificate called "{name}" in your login keychain')
    try:
        cert.make_cert(name, cfg.timeout)
    except (cert.CertError, Timeout) as e:
        err(str(e))
        err("nothing is left in the temp folder; if the import step succeeded, the "
            "identity is in the keychain (see `security find-identity -p codesigning`)")
        return EXIT_FAILED
    if name != cfg.identity:
        cfg.identity = name
        path = config_mod.save(cfg)
        print(f"set identity = \"{name}\" in {path}")
    print("done. Now run `keepsign sign` once by hand: if macOS asks whether codesign may "
          "use the key, click Always Allow, so the automatic runs never have to ask.")
    return EXIT_OK


def find_tool(cfg: Config, target: str) -> int | None:
    if "/" in target:
        want = os.path.abspath(os.path.expanduser(target))
        for i, t in enumerate(cfg.tools):
            if t.path is not None and os.path.abspath(os.path.expanduser(t.path)) == want:
                return i
    else:
        for i, t in enumerate(cfg.tools):
            if t.name == target:
                return i
    return None


def reinstall_agent_if_installed(cfg: Config) -> int:
    if not agent.is_installed():
        return EXIT_OK
    ok, messages, missing = agent.install(cfg)
    print("the agent is installed; updated it to watch the new list")
    for m in messages[1:]:
        print(m)
    for label in missing:
        err(f"{label} is not on PATH; its folder isn't watched")
    return EXIT_OK if ok else EXIT_FAILED


def cmd_add(args, cfg: Config) -> int:
    target = args.tool
    if "/" in target:
        tool = Tool(path=os.path.abspath(os.path.expanduser(target)), identifier=args.identifier)
    else:
        tool = Tool(name=target, identifier=args.identifier)
    if find_tool(cfg, target) is not None:
        print(f"{tool.label} is already listed")
        return EXIT_OK
    problem = config_mod.identifier_problem(tool.pinned_identifier)
    if problem:
        err(f"the identifier {tool.pinned_identifier!r} {problem}; choose a plain one with "
            "--identifier; nothing added")
        return EXIT_USAGE
    try:
        if tool.path is not None:
            check_location(tool.path)
        given, real = resolve(tool)
        check_signable(given, real)
    except FileNotFoundError as e:
        err(f"{e}; nothing added")
        return EXIT_USAGE
    except Refused as e:
        err(f"{e}; nothing added")
        return EXIT_USAGE
    cfg.tools.append(tool)
    path = config_mod.save(cfg)
    where = given if given == real else f"{given} -> {real}"
    print(f"added {tool.label} ({where}, identifier \"{tool.pinned_identifier}\") to {path}")
    print("run `keepsign sign` to sign it now")
    return reinstall_agent_if_installed(cfg)


def cmd_remove(args, cfg: Config) -> int:
    i = find_tool(cfg, args.tool)
    if i is None:
        err(f"{args.tool} is not listed (see `keepsign list`)")
        return EXIT_FAILED
    tool = cfg.tools.pop(i)
    path = config_mod.save(cfg)
    print(f"removed {tool.label} from {path}. It stays signed as it is; reinstalling it "
          "(for example `brew reinstall <formula>`) puts back its original signature.")
    return reinstall_agent_if_installed(cfg)


def cmd_list(args, cfg: Config) -> int:
    if not cfg.tools:
        print("no tools listed; add one with `keepsign add <name or path>`")
        return EXIT_OK
    for t in cfg.tools:
        extra = f'  (identifier "{t.identifier}")' if t.identifier else ""
        print(f"{t.label}{extra}")
    return EXIT_OK


def cmd_status(args, cfg: Config) -> int:
    print(f"config:   {config_mod.config_path()}")
    sha1 = None
    try:
        sha1 = lookup_identity(cfg)
        ident = f'"{cfg.identity}" ({sha1})' if sha1 else f'"{cfg.identity}" (not in the keychain; run `keepsign make-cert`)'
    except Timeout as e:
        ident = f'"{cfg.identity}" (unknown: {e})'
    print(f"identity: {ident}")
    if not agent.is_installed():
        agent_state = "not installed"
    elif agent.is_loaded():
        agent_state = f"installed and loaded ({agent.plist_path()})"
    else:
        agent_state = (f"installed but not loaded ({agent.plist_path()} exists, but launchd "
                       "doesn't have the job; run `keepsign install-agent` again)")
    print(f"agent:    {agent_state}")
    if not cfg.tools:
        print("\nno tools listed; add one with `keepsign add <name or path>`")
        return EXIT_OK
    for tool in cfg.tools:
        print()
        print(tool.label)
        try:
            given, real = resolve(tool)
        except FileNotFoundError as e:
            print(f"  needs signing: no ({e})")
            continue
        print(f"  path:          {real}" + (f"  (via {given})" if given != real else ""))
        try:
            check_signable(given, real)
        except Refused as e:
            print(f"  needs signing: refused: {e}")
            continue
        try:
            sig = describe_signature(real, cfg.identity, cfg.timeout)
            print(f"  signed:        {sig.describe()}")
            print(f"  identifier:    {sig.identifier or '-'}"
                  + (f'  (pinned: "{tool.pinned_identifier}")' if sig.identifier != tool.pinned_identifier else ""))
            if sha1 and is_signed_with(real, tool.pinned_identifier, sha1, cfg.timeout):
                needs = "no"
            elif sig.vendor:
                needs = f"no, skipped ({sig.kind} signatures are left alone unless `keepsign sign --force`)"
            elif not sha1:
                needs = "yes (once there is an identity)"
            else:
                needs = "yes"
        except Timeout as e:
            needs = f"unknown ({e})"
        print(f"  needs signing: {needs}")
    return EXIT_OK


def cmd_sign(args, cfg: Config) -> int:
    quiet = args.quiet

    def note(msg: str) -> None:  # only without --quiet
        if not quiet:
            print(msg)

    def change(msg: str) -> None:  # always; dated with --quiet, which is for the log
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}" if quiet else msg, flush=True)

    def fail(msg: str) -> None:
        if quiet:
            msg = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        print(f"keepsign: {msg}", file=sys.stderr, flush=True)

    if not cfg.tools:
        note("no tools listed; add one with `keepsign add <name or path>`")
        return EXIT_OK
    with contextlib.ExitStack() as stack:
        # Only an error from taking the lock (making the state folder, opening
        # the lock file) is the state folder's fault.
        try:
            have_lock = stack.enter_context(state.sign_lock())
        except OSError as e:
            fail(f"can't use the state folder {state.state_dir()}: {e}")
            return EXIT_FAILED
        if not have_lock:
            if args.auto:
                return EXIT_OK  # the run in progress covers it
            fail("another `keepsign sign` is running; try again when it has finished")
            return EXIT_FAILED
        try:
            return sign_pass(args, cfg, note, change, fail)
        except OSError as e:
            fail(str(e))
            return EXIT_FAILED


def file_stamp(path: str) -> list[int] | None:
    """What identifies this particular file: [mtime in ns, size]. An upgrade
    that overwrites the file in place changes it."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return [st.st_mtime_ns, st.st_size]


CSTEMP_MIN_AGE = 60  # seconds; a younger .cstemp may still be being written


def sign_pass(args, cfg: Config, note, change, fail) -> int:
    """One pass over the list; runs while holding the sign lock."""
    try:
        sha1 = lookup_identity(cfg)
    except Timeout as e:
        fail(f"{e}; nothing signed")
        return EXIT_FAILED
    if not sha1:
        fail(f"{no_identity_message(cfg)}; nothing signed")
        return EXIT_FAILED

    failures = state.load_failures()
    before = {k: dict(v) for k, v in failures.items()}
    listed = {t.label for t in cfg.tools}
    for label in [k for k in failures if k not in listed]:
        del failures[label]  # no longer in the config
    now = time.time()
    failed = False
    for tool in cfg.tools:
        ident = tool.pinned_identifier
        try:
            given, real = resolve(tool)
        except FileNotFoundError as e:
            note(f"{tool.label}: skipped ({e})")
            continue
        try:
            check_signable(given, real)
        except Refused as e:
            note(f"{tool.label}: skipped: {e}")
            continue

        # Automatic runs leave a tool alone for an hour after it failed
        # (unless the file has changed since), so a failure that touches a
        # watched folder can't wake the agent again and again. The minute's
        # margin lets the hourly run retry even if launchd fires it early.
        last = failures.get(tool.label)
        if (args.auto and last and last.get("path") == real
                and last.get("stamp") == file_stamp(real)
                and now - float(last["time"]) < state.BACKOFF_SECONDS - 60):
            if not last.get("logged"):
                until = time.strftime("%H:%M", time.localtime(float(last["time"]) + state.BACKOFF_SECONDS))
                failed_at = time.strftime("%H:%M", time.localtime(float(last["time"])))
                fail(f"{tool.label}: failed at {failed_at}; automatic runs skip it until {until} "
                     "(`keepsign sign` by hand tries at once)")
                last["logged"] = True
            continue

        def record_failure() -> None:
            failures[tool.label] = {"path": real, "stamp": file_stamp(real),
                                    "time": time.time(), "logged": False}

        try:
            if is_signed_with(real, ident, sha1, cfg.timeout):
                note(f'{tool.label}: {real} is already signed with "{cfg.identity}"')
                failures.pop(tool.label, None)
                continue
            sig = describe_signature(real, cfg.identity, cfg.timeout)
            if sig.vendor and not args.force:
                note(f"{tool.label}: skipped {real}: it carries a {sig.describe()} signature, "
                     "which already stays the same across upgrades (--force signs it anyway)")
                failures.pop(tool.label, None)
                continue
            # codesign writes the new copy to <file>.cstemp, and a run that was
            # cut off leaves it behind.
            leftover = real + ".cstemp"
            try:
                st = os.lstat(leftover)
            except FileNotFoundError:
                st = None
            except OSError as e:
                fail(f"{tool.label}: can't check {leftover}: {e}; {real} left as it is")
                failed = True
                record_failure()
                continue
            if st is not None:
                if not stat.S_ISREG(st.st_mode):
                    fail(f"{tool.label}: {leftover} isn't a regular file (a symlink?); "
                         f"remove it yourself if it's safe to. {real} left as it is")
                    failed = True
                    record_failure()
                    continue
                if time.time() - st.st_mtime < CSTEMP_MIN_AGE:
                    note(f"{tool.label}: skipped for now: {leftover} is less than a minute "
                         "old, so another codesign may be writing it")
                    continue
                try:
                    os.unlink(leftover)
                except OSError as e:
                    fail(f"{tool.label}: can't remove the leftover {leftover}: {e}; "
                         f"{real} left as it is")
                    failed = True
                    record_failure()
                    continue
                note(f"{tool.label}: removed a leftover {leftover}")
            r = sign(real, ident, sha1, cfg.timeout)
        except Timeout as e:
            fail(f"{tool.label}: {e}; {real} left as it is")
            failed = True
            record_failure()
            continue
        if r.returncode == 0:
            change(f'{tool.label}: signed {real} with "{cfg.identity}" as "{ident}" '
                   f"(was {sig.describe()}); macOS asks once more, then remembers")
            failures.pop(tool.label, None)
        else:
            detail = (r.stderr or r.stdout).strip()
            fail(f"{tool.label}: could not sign {real}" + (f": {detail}" if detail else ""))
            failed = True
            record_failure()
    if failures != before:
        try:
            state.save_failures(failures)
        except OSError as e:
            fail(f"can't save {state.state_dir()}: {e}")
    return EXIT_FAILED if failed else EXIT_OK


def cmd_install_agent(args, cfg: Config) -> int:
    for w in agent.environment_warnings(agent.program_arguments()):
        err(f"warning: {w}")
    ok, messages, missing = agent.install(cfg)
    for m in messages:
        print(m)
    for label in missing:
        err(f"{label} is not on PATH; its folder isn't watched (the hourly run still covers it)")
    if not cfg.tools:
        print("no tools are listed yet; `keepsign add` updates the agent as you add them")
    return EXIT_OK if ok else EXIT_FAILED


def cmd_uninstall_agent(args, cfg: Config) -> int:
    for m in agent.uninstall():
        print(m)
    return EXIT_OK


# -------------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="keepsign",
        description="Sign command-line tools with your own local certificate, so macOS "
                    "remembers its privacy answers for them across upgrades.",
    )
    p.add_argument("--version", action="version", version=f"keepsign {__version__}")
    sub = p.add_subparsers(dest="command", metavar="<command>", required=True)

    s = sub.add_parser("make-cert", help="make the signing certificate in your login keychain (once)")
    s.add_argument("--name", help="the certificate's name (default: the identity in the config, "
                                  '"keepsign local signing")')
    s.add_argument("--force", action="store_true",
                   help="make one even if an identity with that name exists")
    s.set_defaults(func=cmd_make_cert)

    s = sub.add_parser("add", help="add a tool to the list (a name on PATH, or a path)")
    s.add_argument("tool", help="a command name such as uv, or a path to a binary")
    s.add_argument("--identifier", help="the identifier to sign it under (default: its file name)")
    s.set_defaults(func=cmd_add)

    s = sub.add_parser("remove", help="take a tool off the list")
    s.add_argument("tool", help="the name or path as listed")
    s.set_defaults(func=cmd_remove)

    s = sub.add_parser("list", help="show the listed tools")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("status", help="show how each listed tool is signed now")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("sign", help="sign every listed tool that needs it")
    s.add_argument("--quiet", action="store_true", help="print only what changed and failures")
    s.add_argument("--force", action="store_true",
                   help="also sign tools that carry a Developer ID or Apple signature")
    s.add_argument("--auto", action="store_true",
                   help="for the launchd agent: skip a tool that failed less than an hour ago")
    s.set_defaults(func=cmd_sign)

    s = sub.add_parser("install-agent", help="re-sign automatically after upgrades (launchd)")
    s.set_defaults(func=cmd_install_agent)

    s = sub.add_parser("uninstall-agent", help="remove the launchd agent")
    s.set_defaults(func=cmd_uninstall_agent)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = config_mod.load()
    except ConfigError as e:
        err(str(e))
        return EXIT_USAGE
    try:
        return args.func(args, cfg)
    except ConfigError as e:  # saving the config failed
        err(str(e))
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())

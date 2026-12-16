"""Automatic runs back off from a tool that just failed.

A failed codesign can leave its temp file in a watched folder, which wakes
the agent again, which fails again: every 30 s (the ThrottleInterval) for
ever. So a run started by the agent (`sign --auto`) skips a tool that failed
less than an hour ago, and says so once. Runs by hand always try."""

import json
import os
import time

from keepsign import config, state
from keepsign.config import Config, Tool

from conftest import IDENTITY, SHA1


def setup(env):
    _, real = env.keg("uv")
    config.save(Config(tools=[Tool(name="uv")]))
    env.identities((SHA1, IDENTITY))
    return real


def sig_of(path) -> list[str]:
    return (path.parent / (path.name + ".sig")).read_text().split()


def signs(env) -> int:
    return sum(c.startswith("codesign --force") for c in env.calls("codesign"))


def test_a_failure_is_recorded_in_the_state_folder(env):
    real = setup(env)
    assert env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")[0] == 1
    data = json.loads((env.root / "state" / "failures.json").read_text())
    assert data["uv"]["path"] == str(real)
    assert time.time() - data["uv"]["time"] < 60


def test_auto_runs_skip_a_recent_failure_and_say_so_once(env):
    setup(env)
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    assert signs(env) == 1
    code, out, err = env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    assert code == 0 and signs(env) == 1
    assert "uv: failed at" in err and "automatic runs skip it until" in err
    code, out, err = env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    assert (code, out, err) == (0, "", "") and signs(env) == 1


def test_a_run_by_hand_always_tries(env):
    real = setup(env)
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    code, out, _ = env.run("sign")
    assert code == 0 and f"signed {real}" in out
    assert state.load_failures() == {}


def test_an_auto_run_tries_again_after_an_hour(env):
    real = setup(env)
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    failures = state.load_failures()
    failures["uv"]["time"] -= 3601
    state.save_failures(failures)
    code, out, _ = env.run("sign", "--quiet", "--auto")
    assert code == 0 and f"signed {real}" in out


def test_an_auto_run_tries_a_new_build_at_once(env):
    """The failure was for the old file; an upgrade brings a new one."""
    setup(env)
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    _, new = env.keg("uv", "1.1")
    code, out, _ = env.run("sign", "--quiet", "--auto")
    assert code == 0 and f"signed {new}" in out


def test_a_timeout_counts_as_a_failure(env):
    setup(env)
    config.save(Config(tools=[Tool(name="uv")], timeout=1))
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_SLEEP="30")
    assert "uv" in state.load_failures()
    env.clear_calls()
    assert env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_SLEEP="30")[0] == 0
    assert env.calls("codesign") == []


def old_file(path, age=120):
    path.write_bytes(b"half-written")
    t = time.time() - age
    os.utime(path, (t, t))


def test_a_stale_cstemp_is_removed_before_signing(env):
    real = setup(env)
    stale = real.parent / "uv.cstemp"
    old_file(stale)
    code, out, _ = env.run("sign")
    assert code == 0 and not stale.exists()
    assert "removed a leftover" in out
    assert sig_of(real) == [SHA1, "uv"]


def test_a_fresh_cstemp_is_left_alone_and_the_tool_waits(env):
    """Less than a minute old: some codesign may still be writing it."""
    real = setup(env)
    fresh = real.parent / "uv.cstemp"
    fresh.write_bytes(b"being written")
    code, out, _ = env.run("sign")
    assert code == 0 and fresh.exists()
    assert "is less than a minute old" in out
    assert signs(env) == 0


def test_a_cstemp_symlink_is_never_followed_or_removed(env):
    real = setup(env)
    _, ruff = env.keg("ruff")
    config.save(Config(tools=[Tool(name="uv"), Tool(name="ruff")]))
    victim = env.root / "victim"
    victim.write_text("keep me")
    link = real.parent / "uv.cstemp"
    link.symlink_to(victim)
    code, _, err = env.run("sign")
    assert code == 1 and "isn't a regular file" in err
    assert link.is_symlink() and victim.read_text() == "keep me"
    assert sig_of(ruff) == [SHA1, "ruff"]  # the run carried on
    assert "uv" in state.load_failures()


def test_a_cstemp_that_cant_be_removed_is_a_failure_not_a_crash(env, monkeypatch):
    real = setup(env)
    _, ruff = env.keg("ruff")
    config.save(Config(tools=[Tool(name="uv"), Tool(name="ruff")]))
    old_file(real.parent / "uv.cstemp")
    import keepsign.cli as cli_mod
    real_unlink = os.unlink

    def deny(p, *a, **kw):
        if str(p).endswith(".cstemp"):
            raise PermissionError(13, "Permission denied", str(p))
        return real_unlink(p, *a, **kw)

    monkeypatch.setattr(cli_mod.os, "unlink", deny)
    code, _, err = env.run("sign")
    assert code == 1 and "can't remove" in err and "Permission denied" in err
    assert sig_of(ruff) == [SHA1, "ruff"]
    assert "uv" in state.load_failures()


def hold_lock(env):
    import fcntl
    (env.root / "state").mkdir(exist_ok=True)
    f = open(env.root / "state" / "lock", "a")
    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return f


def test_a_second_run_by_hand_says_another_is_running(env):
    setup(env)
    held = hold_lock(env)
    try:
        code, _, err = env.run("sign")
    finally:
        held.close()
    assert code == 1 and "another `keepsign sign` is running" in err
    assert env.calls("codesign") == []


def test_a_second_auto_run_exits_quietly(env):
    setup(env)
    held = hold_lock(env)
    try:
        code, out, err = env.run("sign", "--quiet", "--auto")
    finally:
        held.close()
    assert (code, out, err) == (0, "", "")
    assert env.calls() == []


def test_the_lock_is_released_after_a_run(env):
    real = setup(env)
    env.run("sign", FAKE_CODESIGN_FAIL="1")
    hold_lock(env).close()  # would raise if the run still held it


def test_the_state_folder_follows_xdg_state_home(env, monkeypatch, tmp_path):
    monkeypatch.delenv("KEEPSIGN_STATE")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xs"))
    assert state.state_dir() == tmp_path / "xs" / "keepsign"
    monkeypatch.delenv("XDG_STATE_HOME")
    assert state.state_dir() == env.home / ".local" / "state" / "keepsign"


# ------------------------------------------------------------ the state file

def test_a_corrupt_failures_file_counts_as_empty(env):
    real = setup(env)
    f = env.root / "state" / "failures.json"
    f.parent.mkdir()
    for body in ("{not json", "[1, 2]", '"text"', ""):
        f.write_text(body)
        assert state.load_failures() == {}
    code, out, _ = env.run("sign", "--quiet", "--auto")
    assert code == 0 and f"signed {real}" in out


def test_bad_entries_are_dropped(env):
    f = env.root / "state" / "failures.json"
    f.parent.mkdir()
    f.write_text(json.dumps({
        "good": {"path": "/x", "time": 1.5},
        "int-time": {"time": 2},
        "no-time": {"path": "/x"},
        "text-time": {"time": "soon"},
        "bool-time": {"time": True},
        "not-a-dict": [1],
    }))
    assert sorted(state.load_failures()) == ["good", "int-time"]


def test_failures_are_written_atomically_beside_the_file(env, monkeypatch):
    import tempfile as tf
    made = []
    real_mkstemp = tf.mkstemp

    def spy(*a, **kw):
        fd, name = real_mkstemp(*a, **kw)
        made.append(name)
        return fd, name

    monkeypatch.setattr(state.tempfile, "mkstemp", spy)
    state.save_failures({"uv": {"path": "/x", "time": 1.0}})
    assert made and all(os.path.dirname(m) == str(env.root / "state") for m in made)
    assert not any(os.path.exists(m) for m in made)
    assert state.load_failures() == {"uv": {"path": "/x", "time": 1.0}}


# --------------------------------------------------------- what counts as new

def test_an_in_place_upgrade_is_tried_at_once(env):
    """Some installers overwrite the file where it is (same path, new file),
    so the path alone can't tell an upgrade apart."""
    real = setup(env)
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    real.write_bytes(real.read_bytes() + b"new build")
    code, out, _ = env.run("sign", "--quiet", "--auto")
    assert code == 0 and f"signed {real}" in out


def test_the_failure_entry_records_the_files_identity(env):
    real = setup(env)
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    st = real.stat()
    assert state.load_failures()["uv"]["stamp"] == [st.st_mtime_ns, st.st_size]


def test_the_hourly_run_firing_a_little_early_still_retries(env):
    """StartInterval can fire a few seconds short of the hour; that run must
    not be skipped, or the next try would come two hours after the failure."""
    real = setup(env)
    env.run("sign", "--quiet", "--auto", FAKE_CODESIGN_FAIL="1")
    failures = state.load_failures()
    failures["uv"]["time"] -= 3590
    state.save_failures(failures)
    code, out, _ = env.run("sign", "--quiet", "--auto")
    assert code == 0 and f"signed {real}" in out


def test_failures_for_tools_no_longer_listed_are_pruned(env):
    setup(env)
    state.save_failures({"gone": {"path": "/x", "time": time.time()},
                         "uv": {"path": "/y", "time": time.time()}})
    env.run("sign")
    assert "gone" not in state.load_failures()


def test_codesign_missing_isnt_blamed_on_the_state_folder(env):
    setup(env)
    code, _, err = env.run("sign", KEEPSIGN_CODESIGN=str(env.root / "no-such-codesign"))
    assert code == 1 and "no-such-codesign" in err
    assert "state folder" not in err


def test_an_os_error_during_the_pass_gets_its_own_message(env, monkeypatch):
    setup(env)
    import keepsign.cli as cli_mod

    def boom(*a, **kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(cli_mod, "sign_pass", boom)
    code, _, err = env.run("sign")
    assert code == 1 and "No space left on device" in err
    assert "state folder" not in err


def test_a_state_folder_that_cant_be_made_says_so(env, monkeypatch):
    setup(env)
    blocker = env.root / "state-file"
    blocker.write_text("")
    code, _, err = env.run("sign", KEEPSIGN_STATE=str(blocker / "sub"))
    assert code == 1 and "can't use the state folder" in err

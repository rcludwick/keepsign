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


def test_a_stale_cstemp_is_removed_before_signing(env):
    real = setup(env)
    stale = real.parent / "uv.cstemp"
    stale.write_bytes(b"half-written")
    code, out, _ = env.run("sign")
    assert code == 0 and not stale.exists()
    assert "removed a leftover" in out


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

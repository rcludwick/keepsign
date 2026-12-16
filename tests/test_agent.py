import os
import sys

from keepsign import agent, config
from keepsign.config import Config, Tool

from conftest import MACHO

LABEL = "com.github.rcludwick.keepsign"


def test_install_agent_writes_the_plist_and_loads_it(env):
    env.keg("uv")
    env.keg("ruff")
    other = env.root / "local" / "bin" / "tool"
    other.parent.mkdir(parents=True)
    other.write_bytes(MACHO)
    config.save(Config(tools=[Tool(name="uv"), Tool(name="ruff"), Tool(path=str(other))]))
    code, out, _ = env.run("install-agent")
    assert code == 0
    p = env.plist()
    assert p["Label"] == LABEL
    assert p["WatchPaths"] == [str(env.brew / "bin"), str(other.parent)]  # deduplicated
    assert p["StartInterval"] == 3600
    assert p["ThrottleInterval"] == 30
    args = p["ProgramArguments"]
    assert all(os.path.isabs(a) for a in args[:1])
    assert args[-3:] == ["sign", "--quiet", "--auto"]
    log = str(env.home / "Library" / "Logs" / "keepsign.log")
    assert p["StandardOutPath"] == p["StandardErrorPath"] == log
    assert p["EnvironmentVariables"]["KEEPSIGN_CONFIG"] == str(env.config.resolve())
    assert p["EnvironmentVariables"]["PATH"] == os.environ["PATH"]
    uid = os.getuid()
    assert env.calls("launchctl") == [
        f"launchctl bootout gui/{uid}/{LABEL}",
        f"launchctl print gui/{uid}/{LABEL}",
        f"launchctl bootstrap gui/{uid} {env.agents / (LABEL + '.plist')}",
    ]
    assert "loaded" in out


def test_program_arguments_use_the_keepsign_script(env, monkeypatch):
    script = env.root / "venv" / "bin" / "keepsign"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\n")
    monkeypatch.setattr(sys, "argv", [str(script), "install-agent"])
    assert agent.program_arguments() == [str(script), "sign", "--quiet", "--auto"]


def test_program_arguments_found_on_path(env, monkeypatch):
    script = env.brew / "bin" / "keepsign"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    monkeypatch.setattr(sys, "argv", ["keepsign", "install-agent"])
    assert agent.program_arguments() == [str(script), "sign", "--quiet", "--auto"]


def test_program_arguments_under_python_dash_m(env, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["/somewhere/keepsign/__main__.py"])
    args = agent.program_arguments()
    assert args == [os.path.abspath(sys.executable), "-m", "keepsign", "sign", "--quiet", "--auto"]
    assert os.path.isabs(args[0])


def test_a_tool_not_on_path_is_left_out_of_watch_paths(env):
    env.keg("uv")
    config.save(Config(tools=[Tool(name="uv"), Tool(name="nope")]))
    code, _, err = env.run("install-agent")
    assert code == 0 and "nope is not on PATH" in err
    assert env.plist()["WatchPaths"] == [str(env.brew / "bin")]


def test_uninstall_agent(env):
    env.run("install-agent")
    assert agent.is_installed()
    env.clear_calls()
    code, out, _ = env.run("uninstall-agent")
    assert code == 0 and "removed" in out
    assert not agent.is_installed()
    assert env.calls("launchctl")[0] == f"launchctl bootout gui/{os.getuid()}/{LABEL}"
    code, out, _ = env.run("uninstall-agent")
    assert code == 0 and "no agent installed" in out


def test_status_shows_the_agent(env):
    env.run("install-agent")
    _, out, _ = env.run("status")
    assert "agent:    installed and loaded" in out


def test_status_shows_an_agent_that_isnt_loaded(env):
    env.run("install-agent")
    (env.root / "launchd-loaded").unlink()  # launchd lost it, say after a failed bootstrap
    _, out, _ = env.run("status")
    assert "agent:    installed but not loaded" in out
    assert "keepsign install-agent" in out


def test_reinstall_waits_for_the_old_job_to_go(env, monkeypatch):
    """bootout returns before launchd has removed the job; a bootstrap straight
    after it fails with error 5, so keepsign waits until print can't find it."""
    monkeypatch.setattr(agent, "POLL_INTERVAL", 0.01)
    assert env.run("install-agent")[0] == 0
    env.clear_calls()
    code, out, _ = env.run("install-agent", FAKE_BOOTOUT_LAG="3")
    assert code == 0, out
    calls = [c.split()[1] for c in env.calls("launchctl")]
    assert calls == ["bootout", "print", "print", "print", "print", "bootstrap"]
    assert (env.root / "launchd-loaded").read_text().strip() == "loaded"


def test_bootstrap_is_retried(env, monkeypatch):
    monkeypatch.setattr(agent, "RETRY_SLEEP", 0)
    code, out, _ = env.run("install-agent", FAKE_BOOTSTRAP_FAILS="2")
    assert code == 0, out
    assert [c.split()[1] for c in env.calls("launchctl")].count("bootstrap") == 3


def test_bootstrap_gives_up_after_a_few_tries(env, monkeypatch):
    monkeypatch.setattr(agent, "RETRY_SLEEP", 0)
    code, out, _ = env.run("install-agent", FAKE_BOOTSTRAP_FAILS="99")
    assert code == 1 and "Input/output error" in out
    assert [c.split()[1] for c in env.calls("launchctl")].count("bootstrap") == agent.BOOTSTRAP_TRIES


def test_a_job_that_wont_go_away_doesnt_hang(env, monkeypatch):
    monkeypatch.setattr(agent, "POLL_INTERVAL", 0.01)
    monkeypatch.setattr(agent, "GONE_TIMEOUT", 0.2)
    monkeypatch.setattr(agent, "RETRY_SLEEP", 0)
    env.run("install-agent")
    code, out, _ = env.run("install-agent", FAKE_BOOTOUT_LAG="100000")
    assert code == 1 and "Input/output error" in out


def test_a_tool_reached_through_the_opt_links_also_watches_opt(env):
    """`brew upgrade podman` re-points /opt/homebrew/opt/podman, which changes
    /opt/homebrew/opt, not the folder the tool sits in."""
    vfkit = env.brew / "Cellar" / "podman" / "6.2.1" / "libexec" / "podman" / "vfkit"
    vfkit.parent.mkdir(parents=True)
    vfkit.write_bytes(MACHO)
    (env.brew / "opt").mkdir()
    (env.brew / "opt" / "podman").symlink_to(env.brew / "Cellar" / "podman" / "6.2.1")
    via_opt = env.brew / "opt" / "podman" / "libexec" / "podman" / "vfkit"
    env.keg("uv")
    config.save(Config(tools=[Tool(name="uv"), Tool(path=str(via_opt))]))
    assert env.run("install-agent")[0] == 0
    assert env.plist()["WatchPaths"] == [str(env.brew / "bin"), str(via_opt.parent), str(env.brew / "opt")]


def test_an_opt_folder_without_a_cellar_beside_it_isnt_watched(env):
    tool = env.root / "opt" / "thing" / "tool"
    tool.parent.mkdir(parents=True)
    tool.write_bytes(MACHO)
    config.save(Config(tools=[Tool(path=str(tool))]))
    env.run("install-agent")
    assert env.plist()["WatchPaths"] == [str(tool.parent)]


def make_venv_script(folder):
    script = folder / "bin" / "keepsign"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\n")
    (folder / "pyvenv.cfg").write_text("home = /x\n")
    return script


def test_install_agent_warns_when_virtual_env_is_set(env, monkeypatch):
    script = make_venv_script(env.root / "uv" / "tools" / "keepsign")
    monkeypatch.setattr(sys, "argv", [str(script), "install-agent"])
    code, _, err = env.run("install-agent", VIRTUAL_ENV=str(env.root / "proj" / ".venv"))
    assert code == 0
    assert "VIRTUAL_ENV is set" in err and "isn't keepsign's installed tool" not in err


def test_install_agent_warns_about_a_project_venv(env, monkeypatch):
    script = make_venv_script(env.root / "proj" / ".venv")
    monkeypatch.setattr(sys, "argv", [str(script), "install-agent"])
    code, _, err = env.run("install-agent")
    assert code == 0 and "isn't keepsign's installed tool" in err
    assert "uv tool install" in err


def test_install_agent_is_quiet_about_the_installed_tool(env, monkeypatch):
    for tool_dir in (env.root / "uv" / "tools" / "keepsign", env.root / "pipx" / "venvs" / "keepsign"):
        script = make_venv_script(tool_dir)
        link = env.brew / "bin" / "keepsign"
        if link.is_symlink():
            link.unlink()
        link.symlink_to(script)
        monkeypatch.setattr(sys, "argv", [str(link), "install-agent"])
        code, _, err = env.run("install-agent")
        assert code == 0 and "venv" not in err.lower() and "VIRTUAL_ENV" not in err

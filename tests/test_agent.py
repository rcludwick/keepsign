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
    assert args[-2:] == ["sign", "--quiet"]
    log = str(env.home / "Library" / "Logs" / "keepsign.log")
    assert p["StandardOutPath"] == p["StandardErrorPath"] == log
    assert p["EnvironmentVariables"]["KEEPSIGN_CONFIG"] == str(env.config.resolve())
    assert p["EnvironmentVariables"]["PATH"] == os.environ["PATH"]
    uid = os.getuid()
    assert env.calls("launchctl") == [
        f"launchctl bootout gui/{uid}/{LABEL}",
        f"launchctl bootstrap gui/{uid} {env.agents / (LABEL + '.plist')}",
    ]
    assert "loaded" in out


def test_program_arguments_use_the_keepsign_script(env, monkeypatch):
    script = env.root / "venv" / "bin" / "keepsign"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\n")
    monkeypatch.setattr(sys, "argv", [str(script), "install-agent"])
    assert agent.program_arguments() == [str(script), "sign", "--quiet"]


def test_program_arguments_found_on_path(env, monkeypatch):
    script = env.brew / "bin" / "keepsign"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    monkeypatch.setattr(sys, "argv", ["keepsign", "install-agent"])
    assert agent.program_arguments() == [str(script), "sign", "--quiet"]


def test_program_arguments_under_python_dash_m(env, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["/somewhere/keepsign/__main__.py"])
    args = agent.program_arguments()
    assert args == [os.path.abspath(sys.executable), "-m", "keepsign", "sign", "--quiet"]
    assert os.path.isabs(args[0])


def test_a_tool_not_on_path_is_left_out_of_watch_paths(env):
    env.keg("uv")
    config.save(Config(tools=[Tool(name="uv"), Tool(name="nope")]))
    code, _, err = env.run("install-agent")
    assert code == 0 and "nope is not on PATH" in err
    assert env.plist()["WatchPaths"] == [str(env.brew / "bin")]


def test_a_failed_bootstrap_is_reported(env):
    (env.bin / "launchctl").write_text(
        '#!/bin/bash\necho "launchctl $*" >> "$FAKE_LOG"\n'
        '[ "$1" = bootstrap ] && { echo "Bootstrap failed: 5: Input/output error" >&2; exit 5; }\nexit 0\n')
    code, out, _ = env.run("install-agent")
    assert code == 1 and "Input/output error" in out


def test_uninstall_agent(env):
    env.run("install-agent")
    assert agent.is_installed()
    env.clear_calls()
    code, out, _ = env.run("uninstall-agent")
    assert code == 0 and "removed" in out
    assert not agent.is_installed()
    assert env.calls("launchctl") == [f"launchctl bootout gui/{os.getuid()}/{LABEL}"]
    code, out, _ = env.run("uninstall-agent")
    assert code == 0 and "no agent installed" in out


def test_status_shows_the_agent(env):
    env.run("install-agent")
    _, out, _ = env.run("status")
    assert "agent:    installed" in out

from keepsign import config

from conftest import MACHO


def test_add_a_name_stores_the_bare_name(env):
    env.keg("uv")
    code, out, _ = env.run("add", "uv")
    assert code == 0, out
    assert config.load().tools[0].name == "uv"
    assert 'identifier "uv"' in out


def test_add_a_path_stores_the_absolute_path(env, monkeypatch):
    real = env.root / "opt" / "vfkit"
    real.parent.mkdir()
    real.write_bytes(MACHO)
    monkeypatch.chdir(env.root)
    code, _, _ = env.run("add", "opt/vfkit", "--identifier", "vfkit-podman")
    assert code == 0
    t = config.load().tools[0]
    assert (t.name, t.path, t.identifier) == (None, str(real), "vfkit-podman")


def test_add_twice_is_harmless(env):
    env.keg("uv")
    env.run("add", "uv")
    code, out, _ = env.run("add", "uv")
    assert code == 0 and "already listed" in out
    assert len(config.load().tools) == 1


def test_add_something_not_there(env):
    code, _, err = env.run("add", "nope")
    assert code == 2 and "not on PATH" in err
    code, _, err = env.run("add", str(env.root / "nope"))
    assert code == 2 and "does not exist" in err


def test_remove(env):
    env.keg("uv")
    env.keg("ruff")
    env.run("add", "uv")
    env.run("add", "ruff")
    code, out, _ = env.run("remove", "uv")
    assert code == 0 and "brew reinstall" in out
    assert [t.name for t in config.load().tools] == ["ruff"]
    code, _, err = env.run("remove", "uv")
    assert code == 1 and "not listed" in err


def test_list(env):
    code, out, _ = env.run("list")
    assert code == 0 and "no tools listed" in out
    env.keg("uv")
    env.run("add", "uv", "--identifier", "astral-uv")
    code, out, _ = env.run("list")
    assert out == 'uv  (identifier "astral-uv")\n'


def test_add_and_remove_update_an_installed_agent(env):
    env.keg("uv")
    real = env.root / "tools" / "vfkit"
    real.parent.mkdir()
    real.write_bytes(MACHO)
    env.run("add", "uv")
    assert env.run("install-agent")[0] == 0
    assert env.plist()["WatchPaths"] == [str(env.brew / "bin")]
    env.clear_calls()
    code, out, _ = env.run("add", str(real))
    assert code == 0 and "updated it" in out
    assert env.plist()["WatchPaths"] == [str(env.brew / "bin"), str(real.parent)]
    assert any(c.startswith("launchctl bootstrap") for c in env.calls("launchctl"))
    env.run("remove", "uv")
    assert env.plist()["WatchPaths"] == [str(real.parent)]


def test_add_leaves_launchd_alone_when_no_agent_is_installed(env):
    env.keg("uv")
    env.run("add", "uv")
    assert env.calls("launchctl") == []
    assert not env.agents.exists()

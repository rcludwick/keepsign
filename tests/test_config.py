import stat

import pytest

from keepsign import config
from keepsign.config import Config, ConfigError, Tool


def test_missing_file_gives_defaults(env):
    cfg = config.load()
    assert cfg.identity == "keepsign local signing"
    assert cfg.timeout == 20
    assert cfg.tools == []


def test_round_trip(env):
    cfg = Config(identity='odd "name" \\ with\ttab', timeout=7.5, tools=[
        Tool(name="uv"),
        Tool(path="/opt/example/libexec/vfkit", identifier="vfkit"),
        Tool(name="python3.13", identifier="python3"),
    ])
    path = config.save(cfg)
    assert path == env.config
    assert config.load() == cfg


def test_whole_number_timeout_is_written_as_an_integer(env):
    config.save(Config(timeout=20))
    assert "timeout = 20\n" in env.config.read_text()


def test_xdg_config_home_is_honoured(env, monkeypatch, tmp_path):
    monkeypatch.delenv("KEEPSIGN_CONFIG")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert config.config_path() == tmp_path / "xdg" / "keepsign" / "config.toml"
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert config.config_path() == env.home / ".config" / "keepsign" / "config.toml"


@pytest.mark.parametrize("body, message", [
    ('identity = ""\n', "identity"),
    ("timeout = 0\n", "timeout"),
    ("timeout = true\n", "timeout"),
    ('[[tool]]\nname = "uv"\npath = "/x/uv"\n', "exactly one"),
    ("[[tool]]\n", "exactly one"),
    ('[[tool]]\npath = "relative/uv"\n', "absolute"),
    ('[[tool]]\nname = "a/b"\n', "can't contain"),
    ("this is not toml\n", "can't read"),
])
def test_bad_config_is_reported(env, body, message):
    env.config.parent.mkdir(parents=True)
    env.config.write_text(body)
    with pytest.raises(ConfigError, match=message):
        config.load()
    code, _, err = env.run("list")
    assert code == 2 and message in err


def test_pinned_identifier_is_the_name_as_written():
    assert Tool(name="python3").pinned_identifier == "python3"
    assert Tool(path="/opt/x/bin/vfkit").pinned_identifier == "vfkit"
    assert Tool(name="uv", identifier="astral-uv").pinned_identifier == "astral-uv"


def test_the_guard_stops_a_command_without_fakes(env, monkeypatch):
    from keepsign.signing import run_bounded
    monkeypatch.delenv("KEEPSIGN_CODESIGN")
    with pytest.raises(pytest.fail.Exception, match="KEEPSIGN_CODESIGN is not set"):
        run_bounded([str(env.bin / "codesign"), "-dv", "x"], 5)
    monkeypatch.setenv("KEEPSIGN_CODESIGN", "/usr/bin/codesign")
    with pytest.raises(pytest.fail.Exception, match="outside the test's temp folder"):
        run_bounded([str(env.bin / "codesign"), "-dv", "x"], 5)


def test_the_guard_stops_a_test_without_the_env_fixture():
    from keepsign.signing import run_bounded
    with pytest.raises(pytest.fail.Exception, match="refusing to run"):
        run_bounded(["/usr/bin/true"], 5)


def test_saving_writes_through_a_symlinked_config(env):
    """A config kept in a dotfiles repo and linked into place stays a link."""
    target = env.root / "dotfiles" / "keepsign.toml"
    target.parent.mkdir()
    target.write_text('identity = "keepsign local signing"\n')
    env.config.parent.mkdir(parents=True)
    env.config.symlink_to(target)
    config.save(Config(tools=[Tool(name="uv")]))
    assert env.config.is_symlink()
    assert config.load(target).tools == [Tool(name="uv")]


@pytest.mark.parametrize("ident", ['a"b', "a\\\\b", "a\\u0001b", "a\\tb"])
def test_an_identifier_that_would_break_the_requirement_is_rejected(env, ident):
    env.config.parent.mkdir(parents=True)
    env.config.write_text(f'[[tool]]\nname = "uv"\nidentifier = "{ident}"\n')
    with pytest.raises(ConfigError, match="identifier"):
        config.load()


def test_a_name_used_as_the_identifier_is_checked_too(env):
    env.config.parent.mkdir(parents=True)
    env.config.write_text('[[tool]]\nname = "u\\"v"\n')
    with pytest.raises(ConfigError, match="identifier"):
        config.load()


def test_add_rejects_a_bad_identifier(env):
    env.keg("uv")
    code, _, err = env.run("add", "uv", "--identifier", 'u"v')
    assert code == 2 and "identifier" in err
    assert not env.config.exists()


def test_a_new_config_is_private(env):
    config.save(Config())
    assert stat.S_IMODE(env.config.stat().st_mode) == 0o600


def test_saving_keeps_the_files_mode(env):
    config.save(Config())
    env.config.chmod(0o644)
    config.save(Config(tools=[Tool(name="uv")]))
    assert stat.S_IMODE(env.config.stat().st_mode) == 0o644


def test_a_config_that_cant_be_written_is_a_clear_error(env):
    env.keg("uv")
    env.config.parent.mkdir(parents=True)
    env.config.parent.chmod(0o500)
    try:
        code, _, err = env.run("add", "uv")
    finally:
        env.config.parent.chmod(0o700)
    assert code == 2 and "can't write" in err and "Traceback" not in err

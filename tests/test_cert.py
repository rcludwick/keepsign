import os

from keepsign import config

from conftest import IDENTITY, SHA1


def tmp_dirs_used(env) -> list[str]:
    return [line[4:] for line in env.log.read_text().splitlines() if line.startswith("cwd ")]


def test_make_cert_runs_the_steps_in_a_temp_folder_and_cleans_up(env):
    code, out, err = env.run("make-cert")
    assert code == 0, err
    calls = env.calls()
    keychain = str(env.home / "Library" / "Keychains" / "login.keychain-db")
    assert calls[0] == "security find-identity -p codesigning"
    req = calls[1]
    assert req.startswith("openssl req -x509 -newkey rsa:2048 -nodes -days 3650")
    assert f"-subj /CN={IDENTITY}" in req and "-extensions ext" in req
    assert calls[2].startswith("openssl pkcs12 -export") and f"-name {IDENTITY}" in calls[2]
    assert calls[3].startswith("security import ") and f"-k {keychain}" in calls[3]
    assert calls[3].endswith("-T /usr/bin/codesign")
    assert calls[4].startswith("security add-trusted-cert -r trustRoot -p codeSign")
    # The throwaway password is the same in both steps.
    pw = calls[2].split("-passout pass:")[1].split()[0]
    assert f"-P {pw} " in calls[3]
    tmp = tmp_dirs_used(env)
    assert tmp and not os.path.exists(tmp[0])
    assert "keepsign sign" in out and "Always Allow" in out


def test_make_cert_writes_the_extensions_codesigning_needs(env, monkeypatch):
    from keepsign import cert
    assert "extendedKeyUsage = critical,codeSigning" in cert.OPENSSL_CONFIG
    assert "keyUsage = critical,digitalSignature" in cert.OPENSSL_CONFIG
    assert "basicConstraints = critical,CA:false" in cert.OPENSSL_CONFIG


def test_make_cert_refuses_an_existing_identity(env):
    env.identities((SHA1, IDENTITY))
    code, _, err = env.run("make-cert")
    assert code == 1 and "already in the keychain" in err and "--force" in err
    assert f"security delete-identity -Z {SHA1}" in err
    assert env.calls("openssl") == [] and len(env.calls("security")) == 1


def test_make_cert_on_an_untrusted_identity_says_to_delete_it_first(env):
    """An earlier make-cert that stopped before the trust step: --force would
    only add a second identity, so the advice is to delete this one."""
    env.identities((SHA1, IDENTITY), untrusted=True)
    code, _, err = env.run("make-cert")
    assert code == 1 and "doesn't trust" in err
    assert f"security delete-identity -Z {SHA1}" in err
    assert "--force" not in err
    assert env.calls("openssl") == []


def test_make_cert_force_makes_another(env):
    env.identities((SHA1, IDENTITY))
    code, _, _ = env.run("make-cert", "--force")
    assert code == 0
    assert any(c.startswith("openssl req") for c in env.calls())


def test_make_cert_cleans_up_when_a_step_fails(env):
    code, _, err = env.run("make-cert", FAKE_SECURITY_FAIL="import")
    assert code == 1 and "security import failed" in err
    assert not any(c.startswith("security add-trusted-cert") for c in env.calls())
    tmp = tmp_dirs_used(env)
    assert tmp and all(not os.path.exists(t) for t in tmp)
    assert os.listdir(env.root / "tmp") == []


def test_make_cert_cleans_up_when_openssl_fails(env):
    code, _, err = env.run("make-cert", FAKE_OPENSSL_FAIL="pkcs12")
    assert code == 1 and "openssl pkcs12 failed" in err
    assert os.listdir(env.root / "tmp") == []


def test_make_cert_with_a_name_records_it_in_the_config(env):
    code, out, _ = env.run("make-cert", "--name", "My Signing")
    assert code == 0
    assert config.load().identity == "My Signing"
    assert "-subj /CN=My Signing" in env.calls("openssl")[0]


def test_the_delete_hint_is_quoted_for_the_shell(env, monkeypatch):
    home = env.root / "my home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    env.identities((SHA1, IDENTITY))
    _, _, err = env.run("make-cert")
    keychain = home / "Library" / "Keychains" / "login.keychain-db"
    assert f"security delete-identity -Z {SHA1} -t '{keychain}'" in err

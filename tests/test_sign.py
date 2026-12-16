import time

import pytest

from keepsign import config
from keepsign.config import Config, Tool

from conftest import IDENTITY, MACHO, OTHER_SHA1, SHA1

DEVELOPER_ID = """Executable={f}
Identifier=com.example.tool
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=900 flags=0x10000(runtime) hashes=20+7 location=embedded
Signature size=9000
Authority=Developer ID Application: Example Corp (ABCDE12345)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=1 Jan 2026 at 10:00:00
TeamIdentifier=ABCDE12345
"""

APPLE = """Executable={f}
Identifier=com.apple.example
Format=Mach-O universal (x86_64 arm64e)
CodeDirectory v=20400 size=900 flags=0x0(none) hashes=20+7 location=embedded
Platform identifier=15
Signature size=4442
Authority=Software Signing
Authority=Apple Code Signing Certification Authority
Authority=Apple Root CA
TeamIdentifier=not set
"""


def listed(*tools: Tool, **kw) -> None:
    config.save(Config(tools=list(tools), **kw))


def sig_of(path) -> list[str]:
    return (path.parent / (path.name + ".sig")).read_text().split()


# ------------------------------------------------------------ identity lookup

def test_no_identity_signs_nothing_and_fails(env):
    env.keg("uv")
    listed(Tool(name="uv"))
    code, out, err = env.run("sign")
    assert code == 1
    assert 'no "keepsign local signing" code-signing identity' in err
    assert "make-cert" in err
    assert env.calls("codesign") == []


def test_other_identities_dont_count(env):
    env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, "Someone Else"), (OTHER_SHA1, "keepsign local signing 2"))
    code, _, err = env.run("sign")
    assert code == 1 and "no \"keepsign local signing\"" in err


def test_an_untrusted_identity_still_counts(env):
    _, real = env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY), untrusted=True)
    code, out, err = env.run("sign")
    assert code == 0, err
    assert sig_of(real) == [SHA1, "uv"]
    assert env.calls("security") == ["security find-identity -p codesigning"]


def test_the_identity_listed_twice_by_security_is_one_identity(env):
    """Without -v, security lists a trusted identity under both headings."""
    env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    code, _, err = env.run("sign")
    assert code == 0 and "identities are called" not in err


def test_duplicate_identities_use_the_first_and_say_how_to_delete_the_rest(env):
    _, real = env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY), (OTHER_SHA1, IDENTITY))
    code, _, err = env.run("sign")
    assert code == 0
    assert "2 identities are called" in err
    assert f"security delete-identity -Z {OTHER_SHA1}" in err
    assert sig_of(real) == [SHA1, "uv"]


def test_the_config_names_the_identity(env):
    _, real = env.keg("uv")
    listed(Tool(name="uv"), identity="My Signing")
    env.identities((OTHER_SHA1, IDENTITY), (SHA1, "My Signing"))
    assert env.run("sign")[0] == 0
    assert sig_of(real) == [SHA1, "uv"]


# -------------------------------------------------------------------- signing

def test_signs_the_real_file_behind_the_symlink(env):
    link, real = env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    code, out, err = env.run("sign")
    assert code == 0, err
    assert f"signed {real}" in out and "was ad-hoc" in out
    assert env.calls("codesign") == [
        f'codesign --verify -R =identifier "uv" and certificate leaf = H"{SHA1}" {real}',
        f"codesign -dv --verbose=2 {real}",
        f"codesign --force --sign {SHA1} --identifier uv "
        f"--preserve-metadata=entitlements,flags,runtime {real}",
    ]
    assert sig_of(real) == [SHA1, "uv"]
    assert not (link.parent / "uv.sig").exists()


def test_already_signed_is_skipped(env):
    _, real = env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    env.run("sign")
    env.clear_calls()
    code, out, _ = env.run("sign")
    assert code == 0 and "already signed" in out
    assert env.calls("codesign") == [
        f'codesign --verify -R =identifier "uv" and certificate leaf = H"{SHA1}" {real}']


def test_quiet_prints_nothing_when_nothing_changed(env):
    env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    env.run("sign")
    code, out, err = env.run("sign", "--quiet")
    assert (code, out, err) == (0, "", "")


def test_quiet_prints_what_changed_with_a_date(env):
    env.keg("uv")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    code, out, _ = env.run("sign", "--quiet")
    assert code == 0
    assert out.startswith(time.strftime("%Y-")) and "signed" in out


def test_resigns_a_binary_signed_without_the_pinned_identifier(env):
    """Signed with the certificate, but under a build's own identifier: macOS
    would ask again, so it is signed again under the pinned one."""
    _, real = env.keg("uv")
    (real.parent / "uv.sig").write_text(f"{SHA1} uv-55554944\n")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    code, out, _ = env.run("sign")
    assert code == 0 and "signed" in out and "was keepsign" in out
    assert env.calls("codesign")[-1].startswith(f"codesign --force --sign {SHA1} --identifier uv ")
    assert sig_of(real) == [SHA1, "uv"]


def test_resigns_after_an_upgrade_moves_the_symlink(env):
    link, old = env.keg("uv", "1.0")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    env.run("sign")
    _, new = env.keg("uv", "1.1")
    code, out, _ = env.run("sign")
    assert code == 0 and f"signed {new}" in out
    assert sig_of(new) == [SHA1, "uv"]


def test_identifier_from_the_config_is_used(env):
    _, real = env.keg("uv")
    listed(Tool(name="uv", identifier="astral-uv"))
    env.identities((SHA1, IDENTITY))
    env.run("sign")
    assert sig_of(real) == [SHA1, "astral-uv"]


def test_a_path_entry_is_signed(env):
    real = env.root / "opt" / "podman" / "libexec" / "vfkit"
    real.parent.mkdir(parents=True)
    real.write_bytes(MACHO)
    listed(Tool(path=str(real)))
    env.identities((SHA1, IDENTITY))
    assert env.run("sign")[0] == 0
    assert sig_of(real) == [SHA1, "vfkit"]
    assert "--preserve-metadata=entitlements,flags,runtime" in env.calls("codesign")[-1]


def test_a_codesign_failure_exits_1_and_goes_on(env):
    env.keg("uv")
    _, ruff = env.keg("ruff")
    listed(Tool(name="uv"), Tool(name="ruff"))
    env.identities((SHA1, IDENTITY))
    code, out, err = env.run("sign", FAKE_CODESIGN_FAIL="1")
    assert code == 1
    assert "uv: could not sign" in err and "ruff: could not sign" in err
    assert "errSecInternalComponent" in err


def test_a_missing_tool_is_skipped_not_failed(env):
    _, real = env.keg("uv")
    listed(Tool(name="not-installed"), Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    code, out, _ = env.run("sign")
    assert code == 0
    assert "not-installed: skipped (not-installed is not on PATH)" in out
    assert sig_of(real) == [SHA1, "uv"]


def test_an_empty_list_does_nothing(env):
    code, out, _ = env.run("sign")
    assert code == 0 and "no tools listed" in out
    assert env.calls() == []


# ------------------------------------------------------------------- timeouts

def test_a_hanging_codesign_is_cut_off(env):
    env.keg("uv")
    listed(Tool(name="uv"), timeout=1)
    env.identities((SHA1, IDENTITY))
    start = time.monotonic()
    code, _, err = env.run("sign", "--quiet", FAKE_CODESIGN_SLEEP="30")
    assert time.monotonic() - start < 10
    assert code == 1
    assert "codesign --verify took over 1 s" in err and "left as it is" in err


def test_a_hanging_security_is_cut_off(env):
    env.keg("uv")
    listed(Tool(name="uv"), timeout=1)
    start = time.monotonic()
    code, _, err = env.run("sign", FAKE_SECURITY_SLEEP="30")
    assert time.monotonic() - start < 10
    assert code == 1 and "security find-identity took over 1 s" in err
    assert env.calls("codesign") == []


def test_a_hanging_codesign_doesnt_hang_status(env):
    env.keg("uv")
    listed(Tool(name="uv"), timeout=1)
    env.identities((SHA1, IDENTITY))
    start = time.monotonic()
    code, out, _ = env.run("status", FAKE_CODESIGN_SLEEP="30")
    assert time.monotonic() - start < 10
    assert code == 0 and "needs signing: unknown (codesign -dv took over 1 s" in out


# ------------------------------------------------------------------- refusals

@pytest.mark.parametrize("where", ["/usr/bin/true", "/bin/ls", "/System/Library/x", "/usr/libexec/x",
                                   "/sbin/ping", "/usr/sbin/sshd"])
def test_add_refuses_macos_folders(env, where):
    code, _, err = env.run("add", where)
    assert code == 2 and "belongs to macOS" in err
    assert not env.config.exists()


def test_a_symlink_into_usr_bin_is_refused(env):
    lnk = env.brew / "bin" / "mytrue"
    lnk.symlink_to("/usr/bin/true")
    code, _, err = env.run("add", "mytrue")
    assert code == 2 and "/usr/bin/true belongs to macOS" in err


def test_sign_skips_a_refused_entry_written_by_hand(env):
    lnk = env.brew / "bin" / "mytrue"
    lnk.symlink_to("/usr/bin/true")
    listed(Tool(name="mytrue"))
    env.identities((SHA1, IDENTITY))
    code, out, _ = env.run("sign")
    assert code == 0 and "belongs to macOS" in out
    assert env.calls("codesign") == []


def test_app_bundles_are_refused(env):
    exe = env.root / "Example.app" / "Contents" / "MacOS" / "Example"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(MACHO)
    code, _, err = env.run("add", str(exe))
    assert code == 2 and ".app bundle" in err
    code, _, err = env.run("add", str(env.root / "Example.app"))
    assert code == 2 and ".app bundle" in err


def test_scripts_are_refused(env):
    env.keg("httpie", data=b"#!/usr/bin/env python3\nprint('hi')\n")
    code, _, err = env.run("add", "httpie")
    assert code == 2 and "not a Mach-O binary" in err


def test_protected_prefix_is_a_folder_boundary():
    from keepsign.signing import is_protected
    assert is_protected("/usr/bin/true") and is_protected("/bin")
    assert not is_protected("/usr/binaries/x") and not is_protected("/usr/local/bin/uv")
    assert not is_protected("/opt/homebrew/bin/uv")


@pytest.mark.parametrize("dv, kind", [(DEVELOPER_ID, "Developer ID"), (APPLE, "Apple")])
def test_vendor_signatures_are_skipped_unless_forced(env, dv, kind):
    _, real = env.keg("tool")
    (real.parent / "tool.dv").write_text(dv.format(f=real))
    listed(Tool(name="tool"))
    env.identities((SHA1, IDENTITY))
    code, out, _ = env.run("sign")
    assert code == 0 and f"skipped {real}: it carries a {kind}" in out
    assert not any(c.startswith("codesign --force") for c in env.calls("codesign"))
    code, out, _ = env.run("sign", "--force")
    assert code == 0 and f"signed {real}" in out
    assert sig_of(real) == [SHA1, "tool"]


def test_a_signature_from_another_local_certificate_is_replaced(env):
    _, real = env.keg("uv")
    (real.parent / "uv.sig").write_text(f"{OTHER_SHA1} uv\n")
    listed(Tool(name="uv"))
    env.identities((SHA1, IDENTITY))
    code, out, _ = env.run("sign", FAKE_SIGNER="Some Other Local Signing")
    assert code == 0 and "was certificate (Some Other Local Signing)" in out
    assert sig_of(real) == [SHA1, "uv"]


# --------------------------------------------------------------------- status

def test_status_shows_each_tool(env):
    link, real = env.keg("uv")
    _, ruff = env.keg("ruff")
    (ruff.parent / "ruff.sig").write_text(f"{SHA1} ruff\n")
    _, dev = env.keg("devtool")
    (dev.parent / "devtool.dv").write_text(DEVELOPER_ID.format(f=dev))
    listed(Tool(name="uv"), Tool(name="ruff"), Tool(name="devtool"), Tool(name="gone"))
    env.identities((SHA1, IDENTITY))
    code, out, _ = env.run("status")
    assert code == 0
    assert f'identity: "{IDENTITY}" ({SHA1})' in out
    assert "agent:    not installed" in out
    uv, ruff_s, dev_s, gone = out.split("\n\n")[1:]
    assert f"path:          {real}  (via {link})" in uv
    assert "signed:        ad-hoc" in uv
    assert 'identifier:    uv-55554944a1b2c3d4  (pinned: "uv")' in uv
    assert "needs signing: yes" in uv
    assert "signed:        keepsign" in ruff_s and "needs signing: no" in ruff_s
    assert "Developer ID (Developer ID Application: Example Corp (ABCDE12345))" in dev_s
    assert "needs signing: no, skipped" in dev_s
    assert "gone is not on PATH" in gone
    assert not any(c.startswith("codesign --force") for c in env.calls("codesign"))


def test_status_without_an_identity(env):
    env.keg("uv")
    listed(Tool(name="uv"))
    code, out, _ = env.run("status")
    assert code == 0 and "not in the keychain" in out
    assert "needs signing: yes (once there is an identity)" in out


def test_a_framework_python_is_refused(env):
    """Homebrew's python3 is a stub inside Python.framework that execs
    Python.app; signing the stub would change nothing."""
    stub = (env.brew / "Cellar" / "python@3.13" / "3.13.1" / "Frameworks" / "Python.framework"
            / "Versions" / "3.13" / "bin" / "python3.13")
    stub.parent.mkdir(parents=True)
    stub.write_bytes(MACHO)
    stub.chmod(0o755)
    (env.brew / "bin" / "python3").symlink_to(stub)
    code, _, err = env.run("add", "python3")
    assert code == 2
    assert "inside Python.framework" in err and "Python.app" in err and "uv-managed Python" in err
    assert not env.config.exists()

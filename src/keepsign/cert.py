"""make-cert: make the local code-signing certificate, once.

The key and certificate are made in a temp folder that is deleted
afterwards, failure or not; the only lasting copy is in the login keychain.
"""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path

from keepsign.signing import run_bounded, security_cmd

# The import and trust steps can show a password dialog, so they get longer
# than the usual limit; they still can't hang for ever.
INTERACTIVE_TIMEOUT = 300.0

OPENSSL_CONFIG = """\
[req]
distinguished_name = dn
[dn]
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
"""


def openssl_cmd() -> str:
    return os.environ.get("KEEPSIGN_OPENSSL") or "/usr/bin/openssl"


def login_keychain() -> str:
    return str(Path.home() / "Library" / "Keychains" / "login.keychain-db")


class CertError(Exception):
    pass


def _subject_value(name: str) -> str:
    # openssl -subj treats "/" and "," specially; escape them.
    return name.replace("\\", "\\\\").replace("/", "\\/").replace(",", "\\,")


def make_cert(name: str, timeout: float, say=print) -> None:
    """Create a self-signed code-signing certificate called ``name``, import
    it with its key into the login keychain (letting codesign use the key),
    and trust it for code signing. Raises CertError on the first step that
    fails."""
    keychain = login_keychain()
    password = secrets.token_hex(16)  # only protects the .p12 for a moment
    with tempfile.TemporaryDirectory(prefix="keepsign-") as tmp:
        cnf, key, crt, p12 = (os.path.join(tmp, n) for n in ("c.cnf", "k.pem", "c.pem", "id.p12"))
        with open(cnf, "w") as f:
            f.write(OPENSSL_CONFIG)
        os.chmod(tmp, 0o700)

        steps = [
            ("openssl req", [openssl_cmd(), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                             "-days", "3650", "-subj", f"/CN={_subject_value(name)}",
                             "-config", cnf, "-extensions", "ext", "-keyout", key, "-out", crt],
             timeout),
            ("openssl pkcs12", [openssl_cmd(), "pkcs12", "-export", "-inkey", key, "-in", crt,
                                "-name", name, "-passout", f"pass:{password}", "-out", p12],
             timeout),
            ("security import", [security_cmd(), "import", p12, "-k", keychain, "-P", password,
                                 "-T", "/usr/bin/codesign"],
             INTERACTIVE_TIMEOUT),
            ("security add-trusted-cert", [security_cmd(), "add-trusted-cert", "-r", "trustRoot",
                                           "-p", "codeSign", "-k", keychain, crt],
             INTERACTIVE_TIMEOUT),
        ]
        for what, argv, limit in steps:
            if what == "security add-trusted-cert":
                say("trusting it for code signing; macOS asks for your login password")
            r = run_bounded(argv, limit, what, cwd=tmp)
            if r.returncode != 0:
                detail = (r.stderr or r.stdout).strip()
                raise CertError(f"{what} failed" + (f": {detail}" if detail else ""))

"""Exercise native trust changes in disposable GitHub-hosted CI runners only."""

from __future__ import annotations

import datetime as dt
import os
import plistlib
import shlex
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid
from contextlib import contextmanager
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO = Path(__file__).resolve().parents[2]
PACKAGE = "issue14374-native-probe"
INDEX_PATH = f"/simple/{PACKAGE}/"
PAGE = b'<a href="issue14374_native_probe-1.0-py3-none-any.whl">probe</a>'


def run(*args: str, timeout: int = 90) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL, timeout=timeout)


def make_certificates(directory: Path, tag: str) -> tuple[Path, Path, Path, Path, str]:
    now = dt.datetime.now(dt.timezone.utc)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, tag)])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])

    def builder(subject: x509.Name, issuer: x509.Name, key):
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(hours=2))
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
            )
        )

    root = (
        builder(root_name, root_name, root_key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            True,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            False,
        )
        .sign(root_key, hashes.SHA256())
    )
    leaf = (
        builder(leaf_name, root_name, leaf_key)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.KeyUsage(True, False, True, False, False, False, False, False, False),
            True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            False,
        )
        .sign(root_key, hashes.SHA256())
    )
    root_pem, root_der = directory / "root.crt", directory / "root.cer"
    leaf_pem, leaf_key_pem = directory / "leaf.pem", directory / "leaf-key.pem"
    root_pem.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    root_der.write_bytes(root.public_bytes(serialization.Encoding.DER))
    leaf_pem.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    leaf_key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    # Never persist the CA private key.
    return root_pem, root_der, leaf_pem, leaf_key_pem, root.fingerprint(hashes.SHA1()).hex().upper()


class IndexHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path != INDEX_PATH:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(PAGE)


def install_root(pem: Path, der: Path, tag: str) -> None:
    if sys.platform.startswith("linux"):
        target = f"/usr/local/share/ca-certificates/{tag}.crt"
        run("sudo", "-n", "install", "-m", "0644", str(pem), target)
        run("sudo", "-n", "update-ca-certificates")
    elif sys.platform == "win32":
        run("certutil.exe", "-f", "-addstore", "Root", str(der))
    else:
        raise RuntimeError(f"Unsupported platform: {sys.platform}")


def remove_root(tag: str, thumbprint: str) -> None:
    if sys.platform.startswith("linux"):
        run("sudo", "-n", "rm", "-f", f"/usr/local/share/ca-certificates/{tag}.crt")
        run("sudo", "-n", "update-ca-certificates", "--fresh")
    elif sys.platform == "win32":
        run("certutil.exe", "-delstore", "Root", thumbprint)


def macos_user_keychains() -> list[str]:
    result = subprocess.run(
        ["security", "list-keychains", "-d", "user"],
        check=True, capture_output=True, text=True, timeout=20,
    )
    return shlex.split(result.stdout)


def macos_user_trust(path: Path) -> dict:
    path.unlink(missing_ok=True)
    result = subprocess.run(
        ["security", "trust-settings-export", str(path)],
        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=20,
    )
    if result.returncode:
        message = result.stdout + result.stderr
        if "no trust settings" in message.lower():
            return {}
        raise RuntimeError(f"Cannot export macOS user trust settings: {message}")
    settings = plistlib.loads(path.read_bytes())
    if not isinstance(settings, dict) or not isinstance(settings.get("trustList"), dict):
        raise RuntimeError("Unexpected macOS user trust settings format")
    return settings["trustList"]


def keychain_password_command(action: str, password: str, keychain: Path) -> None:
    # Do not print the random, disposable keychain password.
    try:
        result = subprocess.run(
            ["security", action, "-p", password, str(keychain)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{action}: temporary keychain operation timed out") from None
    if result.returncode:
        raise RuntimeError(f"{action}: temporary keychain operation failed")


@contextmanager
def macos_user_root(der: Path, thumbprint: str) -> Iterator[None]:
    # Keep the admin trust domain and authorization database untouched.
    # User-domain trust changes may require a GUI authentication prompt.
    # In that case fail explicitly rather than bypassing authorization.
    keychain = der.with_name("preview-user.keychain-db")
    snapshot = der.with_name("user-trust-settings.plist")
    original_keychains = macos_user_keychains()
    original_trust = macos_user_trust(snapshot)
    password = uuid.uuid4().hex
    created = False

    try:
        keychain_password_command("create-keychain", password, keychain)
        created = True
        keychain_password_command("unlock-keychain", password, keychain)
        run("security", "list-keychains", "-d", "user", "-s",
            str(keychain), *original_keychains, timeout=20)
        print("Registering test CA in the macOS user trust domain", flush=True)
        run(
            "security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl",
            "-k", str(keychain), str(der), timeout=30,
        )
        registered = macos_user_trust(snapshot)
        if not any(k.upper() == thumbprint for k in registered):
            raise AssertionError("Test CA is missing from the user trust domain")
        if {k: v for k, v in registered.items() if k.upper() != thumbprint} != original_trust:
            raise AssertionError("Unrelated user trust settings changed")
        yield
    finally:
        if created or keychain.exists():
            try:
                current = macos_user_trust(snapshot)
                if any(k.upper() == thumbprint for k in current):
                    # -t removes the corresponding user trust settings as well.
                    run(
                        "security", "delete-certificate", "-t", "-Z", thumbprint,
                        str(keychain), timeout=30,
                    )
                if macos_user_trust(snapshot) != original_trust:
                    raise AssertionError("User trust settings were not restored")
            finally:
                # Restore the search list even if trust removal fails.
                try:
                    run(
                        "security", "list-keychains", "-d", "user", "-s",
                        *original_keychains, timeout=20,
                    )
                finally:
                    run("security", "delete-keychain", str(keychain), timeout=20)
            if macos_user_keychains() != original_keychains or keychain.exists():
                raise AssertionError("Temporary keychain cleanup incomplete")
            print("PASS macOS: original user trust and keychain search list restored", flush=True)


@contextmanager
def temporary_native_root(pem: Path, der: Path, tag: str, thumbprint: str) -> Iterator[None]:
    if sys.platform == "darwin":
        with macos_user_root(der, thumbprint):
            yield
    else:
        try:
            install_root(pem, der, tag)
            yield
        finally:
            remove_root(tag, thumbprint)


def clean_env() -> dict[str, str]:
    env = {
        k: v for k, v in os.environ.items()
        if not k.upper().startswith("PIP_")
        and not k.upper().endswith("_PROXY")
        and k.upper() not in {
            "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
            "PYTHONPATH", "PYTHONHOME", "PYTHONOPTIMIZE",
        }
    }
    env.update(PYTHONPATH=str(REPO / "src"), PIP_CONFIG_FILE=os.devnull, NO_PROXY="*")
    return env


def probe(url: str, expected: str, mode: str, root_pem: str) -> None:
    # Fresh subprocess and a fresh SSL context for every observation.
    import pip
    from pip._internal.commands import create_command
    from pip._internal.exceptions import SSLVerificationError

    if not Path(pip.__file__).resolve().is_relative_to(REPO / "src"):
        raise RuntimeError(f"Wrong pip source: {pip.__file__}")
    flags = {
        "native": ["--use-feature=truststore-only"],
        "explicit": ["--use-feature=truststore-only", "--cert", root_pem],
        "legacy": ["--use-deprecated=legacy-certs"],
    }[mode]
    command = create_command("download")
    options, _ = command.parse_args(["--no-cache-dir", "--retries", "0", *flags, PACKAGE])
    with command._build_session(options) as session:
        session.trust_env = False
        try:
            response = session.get(url, timeout=8)
        except SSLVerificationError as exc:
            if expected != "reject":
                raise
            print(f"PASS {mode}: certificate rejected ({exc})", flush=True)
        else:
            if expected != "accept" or response.status_code != 200 or response.content != PAGE:
                raise AssertionError(
                    f"Expected {expected}, got HTTP {response.status_code} ({mode})"
                )
            print(f"PASS {mode}: certificate accepted (HTTP 200)", flush=True)


def check(label: str, url: str, root: Path, *, mode: str, expected: str) -> None:
    print(f"=== {label} ===", flush=True)
    env = clean_env()
    subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--probe", url, expected, mode, str(root)],
        cwd=REPO, env=env, check=True, timeout=60,
    )
    if mode != "native":
        return
    # Verify actual pip CLI behavior in addition to the typed TLS exception above.
    index = url.removesuffix(f"{PACKAGE}/")
    proc = subprocess.run(
        [
            sys.executable, "-m", "pip", "--isolated", "index", "versions", PACKAGE,
            "--use-feature=truststore-only", "--index-url", index, "--no-cache-dir",
            "--disable-pip-version-check", "--retries", "0", "--timeout", "8",
        ],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=60,
    )
    print(proc.stdout + proc.stderr, flush=True)
    if expected == "accept":
        if proc.returncode != 0 or "Available versions: 1.0" not in proc.stdout:
            raise AssertionError("CLI did not find the local package over verified TLS")
    elif proc.returncode == 0:
        raise AssertionError("CLI unexpectedly trusted an unregistered CA")
    print(f"PASS CLI: {expected}", flush=True)


def main() -> None:
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or os.environ.get("GITHUB_REPOSITORY") != "sskcomjp/pip"
        or os.environ.get("GITHUB_REF") != "refs/heads/issue-14374-truststore-preview"
    ):
        raise RuntimeError("Refusing to modify trust outside the disposable preview CI runner")

    tag = f"pip-issue14374-{uuid.uuid4().hex}"
    with tempfile.TemporaryDirectory(prefix="pip-native-ca-") as tmp:
        root, der, cert, key, fingerprint = make_certificates(Path(tmp), tag)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Send the root as part of the peer chain as well. This prevents a
        # stale trust record from being hidden by a missing issuer certificate.
        chain = Path(tmp) / "chain.pem"
        chain.write_bytes(cert.read_bytes() + root.read_bytes())
        context.load_cert_chain(chain, key)
        with ThreadingHTTPServer(("127.0.0.1", 0), IndexHandler) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f"https://localhost:{server.server_port}{INDEX_PATH}"
            try:
                check("01 Before OS CA registration", url, root, mode="native", expected="reject")
                check("02 Explicit CA positive control", url, root, mode="explicit", expected="accept")
                with temporary_native_root(root, der, tag, fingerprint):
                    check("03 After OS CA registration", url, root, mode="native", expected="accept")
                    check("04 Certifi-only negative control", url, root, mode="legacy", expected="reject")
                check("05 After OS CA removal", url, root, mode="native", expected="reject")
            finally:
                server.shutdown()
                thread.join(timeout=10)
    print("PASS: native CA registration, verification and removal", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--probe"]:
        probe(*sys.argv[2:])
    else:
        main()

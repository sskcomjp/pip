"""Exercise native trust changes in disposable GitHub-hosted CI runners only."""

from __future__ import annotations

import datetime as dt
import os
import plistlib
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid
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


def run(*args: str) -> None:
    print("+", " ".join(args), flush=True)
    subprocess.run(args, check=True, timeout=90)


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
    elif sys.platform == "darwin":
        run(
            "sudo", "-n", "security", "add-trusted-cert", "-d", "-r", "trustRoot",
            "-k", "/Library/Keychains/System.keychain", str(der),
        )
    else:
        raise RuntimeError(f"Unsupported platform: {sys.platform}")


def remove_root(der: Path, tag: str, thumbprint: str) -> None:
    if sys.platform.startswith("linux"):
        run("sudo", "-n", "rm", "-f", f"/usr/local/share/ca-certificates/{tag}.crt")
        run("sudo", "-n", "update-ca-certificates", "--fresh")
    elif sys.platform == "win32":
        run("certutil.exe", "-delstore", "Root", thumbprint)
    elif sys.platform == "darwin":
        remove_macos_root(der, thumbprint)


def read_macos_admin_trust_settings(path: Path) -> dict:
    # An empty admin domain can be reported as errSecNoTrustSettings.
    if path.exists():
        path.unlink()
    result = subprocess.run(
        ["sudo", "-n", "security", "trust-settings-export", "-d", str(path)],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode:
        message = result.stdout + result.stderr
        if "no trust settings" in message.lower():
            return {"trustVersion": 1, "trustList": {}}
        raise RuntimeError(f"Cannot read macOS admin trust settings: {message}")
    # The export is root-owned and may be mode 0600. Read it with sudo
    # rather than relaxing permissions on system trust settings.
    exported = subprocess.run(
        ["sudo", "-n", "/bin/cat", str(path)],
        check=True, capture_output=True, timeout=30,
    )
    settings = plistlib.loads(exported.stdout)
    if not isinstance(settings, dict) or not isinstance(settings.get("trustList"), dict):
        raise RuntimeError("Unexpected macOS admin trust settings format")
    return settings


def remove_macos_root(der: Path, thumbprint: str) -> None:
    # remove-trusted-cert can hang on hosted runners (actions/runner-images#12116).
    # Delete only our unique certificate by fingerprint, without changing
    # authorization settings or touching any unrelated certificates.
    keychain = "/Library/Keychains/System.keychain"
    snapshot = der.with_name("admin-trust-settings.plist")
    before = read_macos_admin_trust_settings(snapshot)
    original = before["trustList"]
    expected = {k: v for k, v in original.items() if k.upper() != thumbprint}
    run("sudo", "-n", "security", "delete-certificate", "-Z", thumbprint, keychain)

    after = read_macos_admin_trust_settings(snapshot)
    remaining = after["trustList"]
    # Some versions retain the admin trust record after deleting the keychain
    # item. Remove just that fingerprint from a fresh export, preserving all
    # other entries. Never suppress an import or verification failure.
    if any(k.upper() == thumbprint for k in remaining):
        filtered = {k: v for k, v in remaining.items() if k.upper() != thumbprint}
        if filtered != expected:
            raise RuntimeError("Unrelated admin trust settings changed")
        after["trustList"] = filtered
        # Keep the filtered import separate from the root-owned export.
        filtered_snapshot = der.with_name("filtered-admin-trust-settings.plist")
        with os.fdopen(
            os.open(filtered_snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
            "wb",
        ) as stream:
            stream.write(plistlib.dumps(after))
        run(
            "sudo", "-n", "security", "trust-settings-import", "-d",
            str(filtered_snapshot),
        )
        remaining = read_macos_admin_trust_settings(snapshot)["trustList"]
    if remaining != expected:
        raise AssertionError("Admin trust settings were not restored")

    certs = subprocess.run(
        ["security", "find-certificate", "-a", "-Z", keychain],
        check=True, capture_output=True, text=True, timeout=30,
    )
    if thumbprint in certs.stdout.upper():
        raise AssertionError("Test certificate remains in System.keychain")
    print("PASS macOS: certificate and admin trust record removed", flush=True)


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
                try:
                    install_root(root, der, tag)
                    check("03 After OS CA registration", url, root, mode="native", expected="accept")
                    check("04 Certifi-only negative control", url, root, mode="legacy", expected="reject")
                finally:
                    remove_root(der, tag, fingerprint)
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

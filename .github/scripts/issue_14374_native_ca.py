"""Exercise native trust changes in disposable GitHub-hosted CI runners only.

Linux/Windows remove the root. macOS explicitly denies the unique test root;
the denied record is intentionally left for disposable VM teardown.
"""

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


def macos_admin_trust(path: Path) -> dict:
    path.unlink(missing_ok=True)
    result = subprocess.run(
        ["sudo", "-n", "security", "trust-settings-export", "-d", str(path)],
        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30,
    )
    if result.returncode:
        message = result.stdout + result.stderr
        if "no trust settings" in message.lower():
            return {}
        raise RuntimeError(f"Cannot export macOS admin trust settings: {message}")
    exported = subprocess.run(
        ["sudo", "-n", "/bin/cat", str(path)],
        check=True, capture_output=True, timeout=30,
    )
    settings = plistlib.loads(exported.stdout)
    if not isinstance(settings, dict) or not isinstance(settings.get("trustList"), dict):
        raise RuntimeError("Unexpected macOS admin trust settings format")
    return settings["trustList"]


def set_macos_root_trust(der: Path, result: str) -> None:
    if result not in {"trustRoot", "deny"}:
        raise ValueError(f"Unexpected trust result: {result}")
    # Use the admin-domain add command that succeeded in earlier CI runs.
    # Do not modify authorizationdb, import a whole trust store, or touch
    # any pre-existing certificate.
    run(
        "sudo", "-n", "security", "add-trusted-cert", "-d", "-r", result,
        "-k", "/Library/Keychains/System.keychain", str(der), timeout=45,
    )


def verify_macos_root_trust(
    snapshot: Path, original: dict, thumbprint: str, *, denied: bool
) -> None:
    current = macos_admin_trust(snapshot)
    record = next((v for k, v in current.items() if k.upper() == thumbprint), None)
    if record is None:
        raise AssertionError("Unique test CA has no admin trust record")
    if {k: v for k, v in current.items() if k.upper() != thumbprint} != original:
        raise AssertionError("Unrelated admin trust settings changed")

    # Apple's TrustSettingsSchema.h: trustSettings is an array of constraints;
    # SecTrustSettingsResultTrustRoot = 1 (also the default), Deny = 3.
    constraints = record.get("trustSettings", [])
    results = [entry.get("kSecTrustSettingsResult", 1) for entry in constraints]
    if denied:
        if results != [3]:
            raise AssertionError(f"Expected explicit deny in OS settings, got {results}")
    elif results not in ([], [1]):
        raise AssertionError(f"Expected root trust in OS settings, got {results}")
    # Verify the root remains present: deny is not the same as deletion.
    found = subprocess.run(
        ["security", "find-certificate", "-a", "-Z", "/Library/Keychains/System.keychain"],
        check=True, capture_output=True, text=True, timeout=30,
    )
    if thumbprint not in found.stdout.upper():
        raise AssertionError("Test certificate missing from System.keychain")
    print(f"PASS macOS admin trust: {'deny' if denied else 'trustRoot'}", flush=True)


def check_macos_trust_transition(url: str, pem: Path, der: Path, thumbprint: str) -> None:
    snapshot = der.with_name("admin-trust-settings.plist")
    original = macos_admin_trust(snapshot)
    if any(k.upper() == thumbprint for k in original):
        raise AssertionError("Unexpected existing trust record for unique CA")
    # Keep the root private key ephemeral and all HTTPS on loopback.
    # A fresh GitHub-hosted VM is destroyed at job end. Do not attempt the
    # previously hanging remove-trusted-cert or trust-settings-import.
    set_macos_root_trust(der, "trustRoot")
    try:
        verify_macos_root_trust(snapshot, original, thumbprint, denied=False)
        check("03 After OS CA registration", url, pem, mode="native", expected="accept")
        check("04 Certifi-only negative control", url, pem, mode="legacy", expected="reject")
    finally:
        set_macos_root_trust(der, "deny")
    verify_macos_root_trust(snapshot, original, thumbprint, denied=True)
    check("05 After OS explicitly distrusts CA", url, pem, mode="native", expected="reject")
    print("PASS macOS: trustRoot -> deny; physical removal not tested", flush=True)
    print("Unique denied test CA remains only until disposable VM teardown", flush=True)


def macos_certificate_present(thumbprint: str) -> bool:
    result = subprocess.run(
        ["security", "find-certificate", "-a", "-Z",
         "/Library/Keychains/System.keychain"],
        check=True, capture_output=True, text=True, timeout=30,
    )
    return thumbprint in result.stdout.upper()


def delete_macos_certificate(thumbprint: str) -> None:
    if macos_certificate_present(thumbprint):
        run("sudo", "-n", "security", "delete-certificate", "-Z", thumbprint,
            "/Library/Keychains/System.keychain", timeout=30)
    if macos_certificate_present(thumbprint):
        raise AssertionError("Test CA still physically present")
    print("PASS: test CA absent from System.keychain", flush=True)


def apple_verify_chain(leaf: Path, root: Path, *, label: str) -> str:
    """Evaluate the same chain with Apple's CLI, independent of pip.

    Supply the root as an untrusted chain element (-c), not a custom
    trust anchor (-r). Use SSL server policy and the system trust store.
    """
    args = [
        "/usr/bin/security", "verify-cert", "-c", str(leaf), "-c", str(root),
        "-p", "ssl", "-n", "localhost", "-L",
    ]
    print(f"=== Apple native verification: {label} ===", flush=True)
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        env={**os.environ, "LC_ALL": "C"},
    )
    output = result.stdout + result.stderr
    print(output, flush=True)
    if result.returncode == 0:
        decision = "accept"
    elif result.returncode == 1 and (
        "verification failed" in output.lower()
        or "not trusted" in output.lower()
        or "unable to build chain" in output.lower()
        or "invalid certificate" in output.lower()
        or "certificate chain" in output.lower()
        or "cssmerr_tp_not_trusted" in output.lower()
        or "sectrustevaluate result: ksectrustresultdeny" in output.lower()
    ):
        decision = "reject"
    else:
        raise RuntimeError(
            f"Native verifier did not return a recognizable trust decision "
            f"(exit {result.returncode}): {output}"
        )
    print(f"APPLE_DECISION {label}: {decision}", flush=True)
    return decision


def check_macos_physical_removal(
    url: str, pem: Path, der: Path, thumbprint: str, *, mode: str
) -> None:
    snapshot = der.with_name("admin-trust-settings.plist")
    original = macos_admin_trust(snapshot)
    if any(k.upper() == thumbprint for k in original) or macos_certificate_present(thumbprint):
        raise AssertionError("Unique test CA already present")
    # Use DER for both certificates so the independent verifier receives exactly
    # the same chain sent by the local TLS server.
    leaf_der = der.with_name("leaf.cer")
    leaf_der.write_bytes(
        x509.load_pem_x509_certificate(der.with_name("leaf.pem").read_bytes())
        .public_bytes(serialization.Encoding.DER)
    )
    if apple_verify_chain(leaf_der, der, label="unregistered") != "reject":
        raise AssertionError("Apple baseline did not reject the unregistered CA")

    def remaining_settings() -> dict:
        current = macos_admin_trust(snapshot)
        if {k: v for k, v in current.items() if k.upper() != thumbprint} != original:
            raise AssertionError("Unrelated admin trust settings changed")
        return {k: v for k, v in current.items() if k.upper() == thumbprint}

    set_macos_root_trust(der, "trustRoot")
    try:
        verify_macos_root_trust(snapshot, original, thumbprint, denied=False)
        if apple_verify_chain(leaf_der, der, label="registered") != "accept":
            raise AssertionError("Apple baseline did not accept the registered CA")
        check("Deletion: trusted CA positive control", url, pem,
              mode="native", expected="accept")
        if mode == "physical-removal":
            # First try the supported admin trust removal operation. It has
            # hung on prior hosted images. A failure is logged, not treated as
            # success; the subsequent assertions independently check both
            # certificate presence and whether any trust record remains.
            try:
                run("sudo", "-n", "security", "remove-trusted-cert",
                    "-d", str(der), timeout=20)
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
                print(f"Admin trust removal command failed: {exc}", flush=True)
            delete_macos_certificate(thumbprint)
            residual = remaining_settings()
            print(f"Admin trust record remains: {bool(residual)}", flush=True)
            native_decision = apple_verify_chain(
                leaf_der, der, label="after-physical-removal"
            )
            # Keep the diagnosis distinct from the strict physical-removal goal.
            # Matching Apple is not a pass if the OS still trusts the CA.
            try:
                check("Deletion: compare pip TLS with Apple's native decision",
                      url, pem, mode="native", expected=native_decision)
            except subprocess.CalledProcessError:
                print("DIAGNOSIS: pip disagrees with Apple native verification", flush=True)
                raise
            print(f"DIAGNOSIS: pip agrees with Apple ({native_decision}); "
                  f"residual trust record={bool(residual)}", flush=True)
            if residual or native_decision != "reject":
                raise AssertionError(
                    "Physical CA removal did not fully revoke OS trust"
                )
            print("PASS: physical CA removal, no residual trust record, TLS rejected", flush=True)
        elif mode == "deny-then-delete":
            # Separate fallback evidence; do not conflate explicit denial with
            # successful removal of the admin trust record.
            set_macos_root_trust(der, "deny")
            verify_macos_root_trust(snapshot, original, thumbprint, denied=True)
            if apple_verify_chain(leaf_der, der, label="explicit-deny") != "reject":
                raise AssertionError("Apple did not honor explicit denial")
            check("Deletion fallback: explicit deny", url, pem,
                  mode="native", expected="reject")
            delete_macos_certificate(thumbprint)
            residual = remaining_settings()
            if apple_verify_chain(leaf_der, der, label="deny-then-delete") != "reject":
                raise AssertionError("Apple did not honor denial after physical removal")
            check("Deletion fallback: TLS after deny plus physical removal",
                  url, pem, mode="native", expected="reject")
            print(f"Residual denied admin record: {bool(residual)}", flush=True)
            print("PASS: deny plus physical removal; not proof of record deletion", flush=True)
        else:
            raise ValueError(f"Unknown deletion mode: {mode}")
    finally:
        # On failure, never leave our unique root trusted. No global policy
        # changes, no edits to unrelated CA entries, no whole-store import.
        residual = remaining_settings()
        if residual or macos_certificate_present(thumbprint):
            if mode == "physical-removal":
                set_macos_root_trust(der, "deny")
                delete_macos_certificate(thumbprint)
            elif macos_certificate_present(thumbprint):
                set_macos_root_trust(der, "deny")
                delete_macos_certificate(thumbprint)
            remaining_settings()


@contextmanager
def temporary_native_root(pem: Path, der: Path, tag: str, thumbprint: str) -> Iterator[None]:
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
    if mode in {"bundle-default", "bundle-mixed", "empty-system-default", "empty-system-mixed"}:
        # Simulate a CA shipped with certifi but not trusted by the OS.
        from pip._vendor import certifi, requests

        certifi.where = lambda: root_pem
        requests.adapters.DEFAULT_CA_BUNDLE_PATH = root_pem
    flags = {
        "native": [],
        "explicit": ["--cert", root_pem],
        "legacy": ["--use-deprecated=legacy-certs"],
        "bundle-default": [],
        "bundle-mixed": ["--use-deprecated=legacy-mixed-certs"],
        "empty-system-default": [],
        "empty-system-mixed": ["--use-deprecated=legacy-mixed-certs"],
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
    if mode.startswith("empty-system-"):
        # Isolate OpenSSL defaults without deleting the runner's real CA store.
        empty_file = root.with_name("empty-ca-bundle.pem")
        empty_dir = root.with_name("empty-ca-directory")
        empty_file.touch()
        empty_dir.mkdir(exist_ok=True)
        env.update(SSL_CERT_FILE=str(empty_file), SSL_CERT_DIR=str(empty_dir))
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
            "--index-url", index, "--no-cache-dir",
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


def main(*, deletion_mode: str | None = None) -> None:
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or os.environ.get("GITHUB_REPOSITORY") != "sskcomjp/pip"
        or os.environ.get("GITHUB_REF") != "refs/heads/issue-14374-macos-diagnostics"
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
                check("02a Bundled CA rejected by default", url, root, mode="bundle-default", expected="reject")
                check("02b Mixed fallback accepts bundled CA", url, root, mode="bundle-mixed", expected="accept")
                if sys.platform.startswith("linux"):
                    check("02c Empty system store fails closed", url, root, mode="empty-system-default", expected="reject")
                    check("02d Explicit mixed mode with empty store", url, root, mode="empty-system-mixed", expected="accept")
                if sys.platform == "darwin":
                    if deletion_mode:
                        check_macos_physical_removal(
                            url, root, der, fingerprint, mode=deletion_mode,
                        )
                    else:
                        check_macos_trust_transition(url, root, der, fingerprint)
                else:
                    with temporary_native_root(root, der, tag, fingerprint):
                        check("03 After OS CA registration", url, root, mode="native", expected="accept")
                        check("04 Certifi-only negative control", url, root, mode="legacy", expected="reject")
                    check("05 After OS CA removal", url, root, mode="native", expected="reject")
            finally:
                server.shutdown()
                thread.join(timeout=10)
    print("PASS: native CA registration and trust rejection", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--probe"]:
        probe(*sys.argv[2:])
    elif sys.argv[1:] in (["--physical-removal"], ["--deny-then-delete"]):
        main(deletion_mode=sys.argv[1][2:])
    else:
        main()

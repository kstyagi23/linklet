import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import stat
import struct
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .errors import Problem
from .settings import Settings

PASSWORDS = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def timestamp(value: float) -> str:
    return datetime.fromtimestamp(value, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def random_token() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


def password_matches(encoded: str, password: str) -> bool:
    try:
        return PASSWORDS.verify(encoded, password)
    except (VerificationError, InvalidHashError):
        return False


def protect(path: Path, *, directory: bool = False) -> None:
    if os.name == "nt":
        # Development Windows state is never accepted as production secret storage.
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    else:
        os.chmod(path, 0o700 if directory else 0o600)


def write_secret(path: Path, content: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(content)
    protect(path)


def initialize_secrets(directory: Path, *, listener_hostname: str | None = None) -> None:
    if directory.is_symlink():
        raise ValueError("Secret initialization refuses a symbolic-link directory")
    hosts = [listener_hostname] if listener_hostname else ["localhost", "127.0.0.1", "::1"]
    alternative_names = []
    for hostname in hosts:
        try:
            alternative_names.append(x509.IPAddress(ipaddress.ip_address(hostname)))
        except ValueError:
            if len(hostname) > 253 or not all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                for part in hostname.split(".")
            ):
                raise ValueError("Listener hostname must be a literal IP or DNS hostname")
            alternative_names.append(x509.DNSName(hostname.lower()))
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    protect(directory, directory=True)
    names = ["signing.pem", "ca-key.pem", "ca.pem", "mfa.key", "listener-key.pem", "listener.pem"]
    if any((directory / name).exists() for name in names):
        raise ValueError("Secret initialization refuses to replace existing key material")
    now = datetime.now(UTC)
    ca_key = ed25519.Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Linklet Worker CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(ca_key, None)
    )
    listener_key = ed25519.Ed25519PrivateKey.generate()
    listener = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca.subject)
        .public_key(listener_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(alternative_names),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, None)
    )
    encoding = serialization.Encoding.PEM
    private_format = serialization.PrivateFormat.PKCS8
    encryption = serialization.NoEncryption()
    write_secret(
        directory / "signing.pem",
        ed25519.Ed25519PrivateKey.generate().private_bytes(encoding, private_format, encryption),
    )
    write_secret(
        directory / "ca-key.pem", ca_key.private_bytes(encoding, private_format, encryption)
    )
    write_secret(directory / "ca.pem", ca.public_bytes(encoding))
    write_secret(directory / "mfa.key", os.urandom(32))
    write_secret(
        directory / "listener-key.pem",
        listener_key.private_bytes(encoding, private_format, encryption),
    )
    write_secret(directory / "listener.pem", listener.public_bytes(encoding))


class KeyStore:
    def __init__(self, settings: Settings):
        if settings.state_dir.is_symlink():
            raise ValueError("Secret directory must not be a symbolic link")
        self.directory = settings.state_dir.resolve()
        if settings.environment == "production" and os.name == "nt":
            raise ValueError("Production secret ACL verification requires a POSIX service host")
        required = ["signing.pem", "ca-key.pem", "ca.pem", "mfa.key"]
        if self.directory.is_symlink():
            raise ValueError("Secret directory must not be a symbolic link")
        if settings.environment == "production":
            self.check_permissions(self.directory, directory=True)
        for name in required:
            path = self.directory / name
            if not path.is_file() or path.is_symlink():
                raise ValueError("Required protected secret material is missing")
            if settings.environment == "production":
                self.check_permissions(path)
        self.signing_key = serialization.load_pem_private_key(
            (self.directory / "signing.pem").read_bytes(), None
        )
        self.ca_key = serialization.load_pem_private_key(
            (self.directory / "ca-key.pem").read_bytes(), None
        )
        if not isinstance(self.signing_key, ed25519.Ed25519PrivateKey) or not isinstance(
            self.ca_key, ed25519.Ed25519PrivateKey
        ):
            raise ValueError("Signing and worker CA keys must be Ed25519")
        self.ca_pem = (self.directory / "ca.pem").read_text(encoding="ascii")
        self.ca = x509.load_pem_x509_certificate(self.ca_pem.encode("ascii"))
        if self.ca.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ) != self.ca_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ):
            raise ValueError("Worker CA certificate does not match its protected key")
        if not self.ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError("Worker CA certificate is not a CA")
        if self.ca.not_valid_after_utc <= datetime.now(UTC):
            raise ValueError("Worker CA certificate has expired")
        self.sealing_key = (self.directory / "mfa.key").read_bytes()
        if len(self.sealing_key) != 32:
            raise ValueError("MFA encryption key must contain 32 random bytes")
        self.public_key = self.signing_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.key_id = hashlib.sha256(self.public_key).hexdigest()

    @staticmethod
    def check_permissions(path: Path, *, directory: bool = False) -> None:
        if os.name == "nt":
            raise ValueError("Production secret ACL verification requires a POSIX service host")
        metadata = path.stat()
        if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) & 0o077:
            raise ValueError("Secrets must be service-owned without group or other permissions")
        if directory and not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("Secret storage must be a protected directory")

    def seal(self, value: str) -> str:
        nonce = os.urandom(12)
        return base64.b64encode(
            nonce + AESGCM(self.sealing_key).encrypt(nonce, value.encode(), b"linklet:secrets:v1")
        ).decode()

    def unseal(self, value: str) -> str:
        encoded = base64.b64decode(value, validate=True)
        return (
            AESGCM(self.sealing_key)
            .decrypt(encoded[:12], encoded[12:], b"linklet:secrets:v1")
            .decode()
        )

    def sign_plan(self, plan: dict) -> dict:
        return {
            "plan": plan,
            "signature": base64.b64encode(self.signing_key.sign(canonical(plan))).decode(),
            "key_id": self.key_id,
        }

    def parse_csr(self, pem: str) -> x509.CertificateSigningRequest:
        try:
            csr = x509.load_pem_x509_csr(pem.encode("ascii"))
            key = csr.public_key()
            acceptable = (
                isinstance(key, ed25519.Ed25519PublicKey)
                or isinstance(key, rsa.RSAPublicKey)
                and key.key_size >= 2048
                or isinstance(key, ec.EllipticCurvePublicKey)
                and isinstance(key.curve, (ec.SECP256R1, ec.SECP384R1))
            )
            if not csr.is_signature_valid or not acceptable:
                raise ValueError("Unsupported CSR")
            return csr
        except (ValueError, TypeError, UnicodeError) as error:
            raise Problem(
                422, "invalid_csr", "A valid signed CSR with an approved public key is required."
            ) from error

    def issue_worker_certificate(
        self,
        csr: x509.CertificateSigningRequest,
        organization_id: str,
        worker_id: str,
        seconds: int,
    ) -> tuple[str, str, float]:
        now = datetime.now(UTC)
        expires = min(now + timedelta(seconds=seconds), self.ca.not_valid_after_utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, worker_id)]))
            .issuer_name(self.ca.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(seconds=30))
            .not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.UniformResourceIdentifier(
                            f"urn:linklet:worker:{organization_id}:{worker_id}"
                        )
                    ]
                ),
                critical=False,
            )
            .sign(self.ca_key, None)
        )
        return (
            cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            cert.fingerprint(hashes.SHA256()).hex(),
            cert.not_valid_after_utc.timestamp(),
        )


def totp(seed: str, step: int) -> str:
    key = base64.b32decode(seed, casefold=False)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{number:06d}"


def verify_totp(seed: str, code: str, last_step: int, now: float | None = None) -> int:
    step = int((time.time() if now is None else now) // 30)
    for candidate in (step, step - 1, step + 1):
        if candidate > last_step and hmac.compare_digest(totp(seed, candidate), code):
            return candidate
    raise Problem(401, "invalid_totp", "A current unused authenticator code is required.")

"""Browser-compatible HTTPS material, separate from worker and signing identity."""

import ipaddress
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .crypto import KeyStore, protect, write_secret
from .settings import Settings

BROWSER_TLS_DIRECTORY = "browser-tls"
_FILES = ("ca-key.pem", "ca.pem", "listener-key.pem", "listener.pem")


def _names(hostnames: list[str]) -> list:
    names = []
    for hostname in hostnames:
        try:
            address = ipaddress.ip_address(hostname)
            if address.is_unspecified:
                continue
            name = x509.IPAddress(address)
        except ValueError:
            if len(hostname) > 253 or not all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                for part in hostname.split(".")
            ):
                raise ValueError("Browser TLS hostname must be a valid IP or DNS name") from None
            name = x509.DNSName(hostname.lower())
        if name not in names:
            names.append(name)
    if not names:
        raise ValueError("Browser TLS requires at least one usable hostname")
    return names


def _public(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _compatible(key) -> bool:
    return (
        isinstance(key, ec.EllipticCurvePrivateKey)
        and isinstance(key.curve, (ec.SECP256R1, ec.SECP384R1))
        or isinstance(key, rsa.RSAPrivateKey)
        and key.key_size >= 2048
    )


def _sync_directory(directory: Path) -> None:
    if os.name != "nt":
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _leaf(key, ca, ca_key, names, now):
    return (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Linklet browser listener")])
        )
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(min(now + timedelta(days=365), ca.not_valid_after_utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                True,
                False,
                isinstance(key, rsa.RSAPrivateKey),
                False,
                False,
                False,
                False,
                False,
                False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )


def ensure_browser_tls(settings: Settings, hostnames: list[str]) -> bool:
    """Preserve all existing identity; create or renew only the browser TLS group."""
    keys = KeyStore(settings)
    directory = keys.directory / BROWSER_TLS_DIRECTORY
    names = _names(hostnames)
    now = datetime.now(UTC)
    created = False
    if directory.is_symlink():
        raise ValueError("Browser TLS storage must not be a symbolic link")
    if not directory.exists():
        ca_key = ec.generate_private_key(ec.SECP256R1())
        key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Linklet local browser CA")])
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
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
            )
            .sign(ca_key, hashes.SHA256())
        )
        leaf = _leaf(key, ca, ca_key, names, now)
        encoding = serialization.Encoding.PEM
        private_format = serialization.PrivateFormat.PKCS8
        encryption = serialization.NoEncryption()
        # Publish the complete group, never overwrite an existing CA/key group.
        with tempfile.TemporaryDirectory(prefix="browser-tls-", dir=keys.directory) as temporary:
            staged = Path(temporary) / "bundle"
            staged.mkdir(mode=0o700)
            protect(staged, directory=True)
            content = {
                "ca-key.pem": ca_key.private_bytes(encoding, private_format, encryption),
                "ca.pem": ca.public_bytes(encoding),
                "listener-key.pem": key.private_bytes(encoding, private_format, encryption),
                "listener.pem": leaf.public_bytes(encoding),
            }
            for name, value in content.items():
                write_secret(staged / name, value)
                with (staged / name).open("r+b") as stream:
                    os.fsync(stream.fileno())
            if directory.exists() or directory.is_symlink():
                raise ValueError(
                    "Browser TLS storage appeared concurrently; it was not overwritten"
                )
            _sync_directory(staged)
            os.rename(staged, directory)
            _sync_directory(keys.directory)
        created = True
    if not directory.is_dir() or any(
        not (directory / name).is_file() or (directory / name).is_symlink() for name in _FILES
    ):
        raise ValueError("Browser TLS material is partial or unsafe; existing files were preserved")
    if os.name != "nt":
        KeyStore.check_permissions(directory, directory=True)
        for name in _FILES:
            KeyStore.check_permissions(directory / name)
    ca_key = serialization.load_pem_private_key((directory / "ca-key.pem").read_bytes(), None)
    key = serialization.load_pem_private_key((directory / "listener-key.pem").read_bytes(), None)
    ca = x509.load_pem_x509_certificate((directory / "ca.pem").read_bytes())
    leaf = x509.load_pem_x509_certificate((directory / "listener.pem").read_bytes())
    if not _compatible(ca_key) or not _compatible(key):
        raise ValueError(
            "Browser TLS requires an ECDSA or strong RSA key; identity was not replaced"
        )
    for private, certificate in ((ca_key, ca), (key, leaf)):
        if _public(private) != certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ):
            raise ValueError("Browser TLS certificate and protected key do not match")
    ca.verify_directly_issued_by(ca)
    leaf.verify_directly_issued_by(ca)
    if (
        not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        or not ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
        or not ca.not_valid_before_utc <= now < ca.not_valid_after_utc
        or leaf.not_valid_before_utc > now
        or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        or ExtendedKeyUsageOID.SERVER_AUTH
        not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    ):
        raise ValueError("Browser TLS CA or server certificate is invalid")
    original = list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    desired = original + [name for name in names if name not in original]
    if desired == original and leaf.not_valid_after_utc > now + timedelta(days=1):
        return created
    renewed = _leaf(key, ca, ca_key, desired, now)
    descriptor, temporary = tempfile.mkstemp(prefix="listener-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(renewed.public_bytes(serialization.Encoding.PEM))
            output.flush()
            os.fsync(output.fileno())
        protect(Path(temporary))
        os.replace(temporary, directory / "listener.pem")
        _sync_directory(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return True

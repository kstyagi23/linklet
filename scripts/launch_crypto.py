"""Extend only the worker listener leaf certificate, preserving existing CA/keys."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from linklet_control.browser_tls import ensure_browser_tls
from linklet_control.crypto import KeyStore, protect
from linklet_control.settings import Settings


def ensure_listener(settings: Settings, hostnames: list[str]) -> bool:
    keys = KeyStore(settings)
    certificate_path = keys.directory / "listener.pem"
    private_path = keys.directory / "listener-key.pem"
    if certificate_path.is_symlink() or private_path.is_symlink():
        raise ValueError("Listener material must not be a symbolic link")
    if settings.environment == "production":
        keys.check_permissions(private_path)
    private = serialization.load_pem_private_key(private_path.read_bytes(), None)
    certificate = x509.load_pem_x509_certificate(certificate_path.read_bytes())
    if private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise ValueError("Listener certificate and protected key do not match")
    names = list(
        certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    )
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
                raise ValueError(
                    "Listener hostname must be a valid literal IP or DNS name"
                )
            name = x509.DNSName(hostname.lower())
        if name not in names:
            names.append(name)
    now = datetime.now(UTC)
    original = list(
        certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    )
    if names == original and certificate.not_valid_after_utc > now + timedelta(days=1):
        return False
    renewed = (
        x509.CertificateBuilder()
        .subject_name(certificate.subject)
        .issuer_name(keys.ca.subject)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(min(now + timedelta(days=365), keys.ca.not_valid_after_utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(keys.ca_key, None)
    )
    descriptor, temporary = tempfile.mkstemp(
        prefix="listener-", suffix=".tmp", dir=keys.directory
    )
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(renewed.public_bytes(serialization.Encoding.PEM))
            output.flush()
            os.fsync(output.fileno())
        protect(temporary)
        os.replace(temporary, certificate_path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", action="append", default=[])
    parser.add_argument("--browser-tls", action="store_true")
    args = parser.parse_args()
    settings = Settings()
    changed = ensure_listener(settings, args.hostname)
    browser_changed = (
        ensure_browser_tls(settings, args.hostname) if args.browser_tls else False
    )
    print(
        json.dumps(
            {
                "listener_certificate_updated": changed,
                "ca_preserved": True,
                "private_keys_preserved": True,
                "browser_tls_updated": browser_changed,
            }
        )
    )


if __name__ == "__main__":
    main()

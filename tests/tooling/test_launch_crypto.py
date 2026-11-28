"""Listener SAN updates preserve the authoritative CA and all private keys."""

import importlib.util
from pathlib import Path

import pytest
from cryptography import x509
from linklet_control.crypto import initialize_secrets
from linklet_control.settings import Settings

ROOT = Path(__file__).resolve().parents[2]


def crypto():
    spec = importlib.util.spec_from_file_location(
        "linklet_launch_crypto_tests", ROOT / "scripts/launch_crypto.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_listener_host_additions_are_idempotent_and_preserve_keys(tmp_path):
    initialize_secrets(tmp_path)
    settings = Settings(
        environment="development", database_url="sqlite:///:memory:", state_dir=tmp_path
    )
    preserved = {
        name: (tmp_path / name).read_bytes()
        for name in (
            "ca.pem",
            "ca-key.pem",
            "signing.pem",
            "listener-key.pem",
            "mfa.key",
        )
    }
    module = crypto()
    assert module.ensure_listener(settings, ["host.docker.internal", "127.0.0.1"])
    assert not module.ensure_listener(settings, ["host.docker.internal", "127.0.0.1"])
    assert all(
        (tmp_path / name).read_bytes() == data for name, data in preserved.items()
    )
    certificate = x509.load_pem_x509_certificate(
        (tmp_path / "listener.pem").read_bytes()
    )
    names = certificate.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value
    assert "host.docker.internal" in names.get_values_for_type(x509.DNSName)
    assert "localhost" in names.get_values_for_type(x509.DNSName)


def test_invalid_tls_hostname_does_not_replace_existing_leaf(tmp_path):
    initialize_secrets(tmp_path)
    settings = Settings(
        environment="development", database_url="sqlite:///:memory:", state_dir=tmp_path
    )
    original = (tmp_path / "listener.pem").read_bytes()
    with pytest.raises(ValueError):
        crypto().ensure_listener(settings, ["invalid/hostname"])
    assert (tmp_path / "listener.pem").read_bytes() == original

"""Browser TLS compatibility must not replace worker/signing identity."""

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from linklet_control.browser_tls import ensure_browser_tls
from linklet_control.crypto import initialize_secrets
from linklet_control.settings import Settings


@pytest.fixture
def state(tmp_path):
    directory = tmp_path / "console"
    initialize_secrets(directory)
    settings = Settings(
        environment="development",
        database_url="sqlite:///:memory:",
        state_dir=directory,
    )
    existing = {path.name: path.read_bytes() for path in directory.iterdir()}
    return directory, settings, existing


def assert_identity_preserved(directory, existing):
    assert all(
        (directory / name).read_bytes() == value for name, value in existing.items()
    )


def test_browser_ca_and_leaf_are_ecdsa_without_replacing_worker_or_signing_keys(state):
    directory, settings, existing = state
    assert ensure_browser_tls(
        settings, ["127.0.0.1", "host.docker.internal", "192.168.50.2"]
    )
    browser = directory / "browser-tls"
    for name in ("ca.pem", "listener.pem"):
        certificate = x509.load_pem_x509_certificate((browser / name).read_bytes())
        assert isinstance(certificate.public_key(), ec.EllipticCurvePublicKey)
        assert isinstance(certificate.public_key().curve, ec.SECP256R1)
        assert certificate.signature_hash_algorithm.name == "sha256"
    assert_identity_preserved(directory, existing)
    first = {path.name: path.read_bytes() for path in browser.iterdir()}
    assert not ensure_browser_tls(
        settings, ["127.0.0.1", "host.docker.internal", "192.168.50.2"]
    )
    assert all((browser / name).read_bytes() == value for name, value in first.items())
    assert_identity_preserved(directory, existing)


def test_browser_san_updates_renew_only_the_leaf_certificate(state):
    directory, settings, existing = state
    ensure_browser_tls(settings, ["127.0.0.1"])
    browser = directory / "browser-tls"
    first = {path.name: path.read_bytes() for path in browser.iterdir()}
    assert ensure_browser_tls(settings, ["127.0.0.1", "console.example.com"])
    assert (browser / "listener.pem").read_bytes() != first["listener.pem"]
    for name in ("ca.pem", "ca-key.pem", "listener-key.pem"):
        assert (browser / name).read_bytes() == first[name]
    assert_identity_preserved(directory, existing)


def test_partial_browser_material_is_not_overwritten_or_adopted(state):
    directory, settings, existing = state
    browser = directory / "browser-tls"
    browser.mkdir(mode=0o700)
    (browser / "ca.pem").write_bytes(b"PUBLIC_TEST_USER_OWNED_CA")
    with pytest.raises(ValueError, match="partial or unsafe"):
        ensure_browser_tls(settings, ["127.0.0.1"])
    assert (browser / "ca.pem").read_bytes() == b"PUBLIC_TEST_USER_OWNED_CA"
    assert list(browser.iterdir()) == [browser / "ca.pem"]
    assert_identity_preserved(directory, existing)


@pytest.mark.parametrize(
    "hostname", ["bad/host", "bad\nhost", "host..example", "0.0.0.0"]
)
def test_invalid_browser_hostnames_do_not_create_any_new_identity(state, hostname):
    directory, settings, existing = state
    with pytest.raises(ValueError):
        ensure_browser_tls(settings, [hostname])
    assert not (directory / "browser-tls").exists()
    assert_identity_preserved(directory, existing)


def test_mismatched_browser_key_fails_without_replacing_credentials(state, tmp_path):
    directory, settings, existing = state
    ensure_browser_tls(settings, ["127.0.0.1"])
    other = tmp_path / "other"
    initialize_secrets(other)
    other_settings = Settings(
        environment="development", database_url="sqlite:///:memory:", state_dir=other
    )
    ensure_browser_tls(other_settings, ["127.0.0.1"])
    path = directory / "browser-tls/listener-key.pem"
    replacement = (other / "browser-tls/listener-key.pem").read_bytes()
    path.write_bytes(replacement)
    with pytest.raises(ValueError, match="do not match"):
        ensure_browser_tls(settings, ["127.0.0.1"])
    assert path.read_bytes() == replacement
    assert_identity_preserved(directory, existing)

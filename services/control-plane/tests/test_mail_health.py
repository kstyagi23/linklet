import smtplib
import ssl
import time

from conftest import PASSWORD
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from linklet_control.models import MailMessage


def queued_mail(env):
    env.request(
        "POST",
        "/auth/register",
        body={
            "email": "smtp-recipient@example.com",
            "display_name": "Mail recipient",
            "password": PASSWORD,
        },
        headers={},
        expected=202,
    )
    token = env.request("GET", "/admin/mail-outbox")["items"][0]["token"]
    env.runtime.settings.environment = "production"
    env.runtime.settings.smtp_host = "smtp.example.com"
    env.runtime.settings.smtp_from = "noreply@example.com"
    env.runtime.settings.smtp_username = "test-relay-account"
    env.runtime.settings.smtp_password = SecretStr("SMTP test secret not logged")
    return token


def test_smtp_verification_uses_verified_tls_without_live_sql_transaction(env, monkeypatch):
    token = queued_mail(env)
    sent = []

    class SMTP:
        def __init__(self, hostname, port, **options):
            assert env.runtime.db.engine.pool.checkedout() == 0
            assert hostname == "smtp.example.com" and options["timeout"] == 10

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def starttls(self, *, context):
            assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname

        def login(self, username, password):
            assert username == "test-relay-account"
            assert password == "SMTP test secret not logged"

        def send_message(self, message):
            assert env.runtime.db.engine.pool.checkedout() == 0
            sent.append(message)

    monkeypatch.setattr(smtplib, "SMTP", SMTP)
    env.runtime.deliver_mail()
    assert len(sent) == 1
    assert token in sent[0].get_content() and PASSWORD not in sent[0].get_content()
    assert sent[0]["To"] == "smtp-recipient@example.com"
    with env.runtime.db.sessions() as session:
        message = session.scalar(select(MailMessage))
        assert message.attempts == 1 and message.sent_at is not None
        assert message.encrypted_token == "" and message.claimed_until is None
    # Unit-test production behavior independently of production host/DB provisioning.
    client = TestClient(
        env.client.app, base_url="https://api.example.com", client=("127.0.0.1", 12345)
    )
    try:
        assert client.get("/api/v1/admin/mail-outbox", headers=env.headers).status_code == 404
        verified = client.post("/api/v1/auth/verify-email", json={"token": token})
        assert verified.status_code == 200 and verified.json()["membership_status"] == "pending"
    finally:
        client.close()


def test_smtp_failure_is_sanitized_and_backed_off_without_duplicate_immediate_retry(
    env, monkeypatch, caplog
):
    token = queued_mail(env)

    class BrokenSMTP:
        def __init__(self, *_args, **_kwargs):
            assert env.runtime.db.engine.pool.checkedout() == 0
            raise smtplib.SMTPException("SMTP test secret not logged")

    monkeypatch.setattr(smtplib, "SMTP", BrokenSMTP)
    env.runtime.deliver_mail()
    with env.runtime.db.sessions() as session:
        message = session.scalar(select(MailMessage))
        assert message.attempts == 1 and message.sent_at is None
        assert message.claimed_until > time.time()
        assert env.runtime.keys.unseal(message.encrypted_token) == token
    assert "SMTP test secret not logged" not in caplog.text
    assert token not in caplog.text and "smtp_delivery_failed" in caplog.text


def test_readiness_requires_versioned_migrations_not_just_some_existing_tables(env):
    assert env.client.get("/readyz").status_code == 200
    with env.runtime.db.engine.begin() as connection:
        connection.exec_driver_sql("UPDATE alembic_version SET version_num='20261127_0001'")
    readiness = env.client.get("/readyz")
    assert readiness.status_code == 503
    assert readiness.json()["code"] == "migrations_required"

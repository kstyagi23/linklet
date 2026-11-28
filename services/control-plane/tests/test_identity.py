import time

import pytest
from conftest import PASSWORD
from sqlalchemy import select

from linklet_control.crypto import token_hash, totp
from linklet_control.models import AuthSession, EmailVerification, User


def test_register_verification_and_separate_membership_approval(env):
    fields = {"email": "New.Member@EXAMPLE.com", "password": PASSWORD, "display_name": "New member"}
    assert env.request("POST", "/auth/register", body=fields, headers={}, expected=202) == {
        "status": "verification_pending"
    }
    env.login("new.member@example.com", expected=403)
    user = next(
        item
        for item in env.request("GET", "/admin/users")["items"]
        if item["email"] == "new.member@example.com"
    )
    env.request("PATCH", "/admin/users/" + user["id"], body={"status": "approved"}, expected=409)
    outbox = env.request("GET", "/admin/mail-outbox")["items"]
    token = next(item["token"] for item in outbox if item["recipient"] == "new.member@example.com")
    with env.runtime.db.sessions() as session:
        verification = session.scalar(
            select(EmailVerification).where(EmailVerification.user_id == user["user_id"])
        )
        assert verification.token_hash == token_hash(token)
        assert token not in verification.token_hash
    env.request("POST", "/auth/verify-email", body={"token": token}, headers={})
    env.request("POST", "/auth/verify-email", body={"token": token}, headers={}, expected=401)
    auth = env.login("new.member@example.com")
    headers = {"Authorization": "Bearer " + auth["access_token"]}
    me = env.request("GET", "/me", headers=headers)
    assert me["memberships"][0]["status"] == "pending"
    env.request("GET", "/devices", headers=headers, expected=403)
    env.request("PATCH", "/admin/users/" + user["id"], body={"status": "approved"})
    assert env.request("GET", "/devices", headers=headers) == {"items": []}
    assert env.request("GET", "/me", headers=headers)["role"] == "member"
    for path in ("users", "resources", "workers", "audit-events", "overview", "mail-outbox"):
        env.request("GET", "/admin/" + path, headers=headers, expected=403)
    env.request("PATCH", "/admin/users/" + user["id"], body={"status": "denied"})
    env.request("GET", "/me", headers=headers, expected=403)


def test_register_existing_email_does_not_replace_password_or_leak_identity(env):
    response = env.request(
        "POST",
        "/auth/register",
        body={
            "email": env.owner["email"],
            "password": "Different secure password!",
            "display_name": "Attacker",
        },
        headers={},
        expected=202,
    )
    assert response == {"status": "verification_pending"}
    assert env.login(env.owner["email"])["user"]["display_name"] == "Test user"
    env.login(env.owner["email"], password="Different secure password!", expected=401)


def test_expired_verification_does_not_verify_or_consume(env):
    env.request(
        "POST",
        "/auth/register",
        body={"email": "expired@example.com", "password": PASSWORD, "display_name": "Expired"},
        headers={},
        expected=202,
    )
    token = env.request("GET", "/admin/mail-outbox")["items"][0]["token"]
    with env.runtime.db.sessions.begin() as session:
        verification = session.scalar(
            select(EmailVerification).where(EmailVerification.token_hash == token_hash(token))
        )
        verification.expires_at = time.time() - 1
    env.request("POST", "/auth/verify-email", body={"token": token}, headers={}, expected=401)
    with env.runtime.db.sessions() as session:
        verification = session.scalar(
            select(EmailVerification).where(EmailVerification.token_hash == token_hash(token))
        )
        assert verification.consumed_at is None
        assert session.get(User, verification.user_id).email_verified_at is None


def test_refresh_rotation_revokes_access_and_replay_revokes_entire_family(env):
    auth = env.login(env.owner["email"])
    old_headers = {"Authorization": "Bearer " + auth["access_token"]}
    new = env.request(
        "POST", "/auth/refresh", body={"refresh_token": auth["refresh_token"]}, headers={}
    )
    new_headers = {"Authorization": "Bearer " + new["access_token"]}
    env.request("GET", "/me", headers=old_headers, expected=401)
    env.request("GET", "/me", headers=new_headers)
    replay = env.request(
        "POST",
        "/auth/refresh",
        body={"refresh_token": auth["refresh_token"]},
        headers={},
        expected=401,
    )
    assert replay["error"]["code"] == "refresh_replay"
    env.request("GET", "/me", headers=new_headers, expected=401)
    env.request(
        "POST",
        "/auth/refresh",
        body={"refresh_token": new["refresh_token"]},
        headers={},
        expected=401,
    )
    with env.runtime.db.sessions() as session:
        tokens = list(session.scalars(select(AuthSession)))
        assert all(auth["access_token"] != token.access_hash for token in tokens)
        assert all(auth["refresh_token"] != token.refresh_hash for token in tokens)


def test_expired_access_refresh_and_logout(env):
    auth = env.login(env.owner["email"])
    headers = {"Authorization": "Bearer " + auth["access_token"]}
    with env.runtime.db.sessions.begin() as session:
        record = session.scalar(
            select(AuthSession).where(AuthSession.access_hash == token_hash(auth["access_token"]))
        )
        record.access_expires_at = time.time() - 1
        record.refresh_expires_at = time.time() - 1
    env.request("GET", "/me", headers=headers, expected=401)
    env.request(
        "POST",
        "/auth/refresh",
        body={"refresh_token": auth["refresh_token"]},
        headers={},
        expected=401,
    )
    active = env.login(env.owner["email"])
    env.request("POST", "/auth/logout", body={"refresh_token": active["refresh_token"]}, headers={})
    env.request("POST", "/auth/logout", body={"refresh_token": active["refresh_token"]}, headers={})
    env.request(
        "GET", "/me", headers={"Authorization": "Bearer " + active["access_token"]}, expected=401
    )


def test_totp_enrollment_encrypted_seed_confirmation_and_replay(env):
    env.runtime.settings.require_admin_mfa = True
    blocked = env.request("GET", "/admin/users", expected=403)
    assert blocked["error"]["code"] == "mfa_setup_required"
    setup = env.request("POST", "/auth/mfa/setup")
    with env.runtime.db.sessions() as session:
        user = session.get(User, env.owner["user_id"])
        assert user.totp_seed is None
        assert setup["secret"] not in user.totp_pending_seed
        assert env.runtime.keys.unseal(user.totp_pending_seed) == setup["secret"]
    env.request("POST", "/auth/mfa/enable", body={"totp_code": "bad"}, expected=422)
    step = int(time.time() // 30)
    env.request("POST", "/auth/mfa/enable", body={"totp_code": totp(setup["secret"], step)})
    env.request("GET", "/me", expected=401)
    env.login(env.owner["email"], expected=401)
    env.login(env.owner["email"], totp_code=totp(setup["secret"], step), expected=401)
    authenticated = env.login(env.owner["email"], totp_code=totp(setup["secret"], step + 1))
    assert authenticated["user"]["mfa_enabled"]
    env.request(
        "GET", "/admin/users", headers={"Authorization": "Bearer " + authenticated["access_token"]}
    )
    env.login(env.owner["email"], totp_code=totp(setup["secret"], step + 1), expected=401)


@pytest.mark.parametrize(
    "body",
    [
        {"email": "owner@example.com", "password": PASSWORD, "admin": True},
        {"email": "owner@example.com", "password": PASSWORD, "totp_code": "x"},
        {"email": "not-email", "password": PASSWORD},
    ],
)
def test_strict_inputs_and_sanitized_validation(env, body):
    response = env.client.post("/api/v1/auth/login", json=body)
    assert response.status_code == 422
    assert PASSWORD not in response.text
    assert "input" not in response.json()["error"]


def test_role_enforcement_last_owner_and_admin_outbox(env):
    auditor = env.user(role="auditor")
    env.request("GET", "/admin/users", headers=auditor["headers"])
    env.request(
        "POST", "/admin/groups", body={"name": "Denied"}, headers=auditor["headers"], expected=403
    )
    env.request("GET", "/admin/mail-outbox", headers=auditor["headers"], expected=403)
    operator = env.user(role="operator", email="operator@example.com")
    env.request(
        "POST",
        "/admin/groups",
        body={"name": "Operators"},
        headers=operator["headers"],
        expected=201,
    )
    env.request(
        "POST",
        "/admin/worker-registration-tokens",
        body={"name": "Denied"},
        headers=operator["headers"],
        expected=403,
    )
    env.request(
        "PATCH",
        "/admin/users/" + auditor["membership_id"],
        body={"status": "approved"},
        headers=operator["headers"],
        expected=403,
    )
    env.request(
        "PATCH",
        "/admin/users/" + env.owner["membership_id"],
        body={"role": "auditor"},
        expected=409,
    )
    administrator = env.user(role="admin", email="administrator@example.com")
    env.request(
        "PATCH",
        "/admin/users/" + operator["membership_id"],
        body={"role": "owner"},
        headers=administrator["headers"],
        expected=403,
    )


def test_authentication_rate_limit_and_bearer_required(env):
    env.request("GET", "/me", headers={}, expected=401)
    for _ in range(10):
        env.login("missing@example.com", expected=401)
    env.login("missing@example.com", expected=429)

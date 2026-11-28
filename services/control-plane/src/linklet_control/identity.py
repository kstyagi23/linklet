import base64
import hashlib
import os
import time
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Body, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, object_session

from .crypto import PASSWORDS, password_matches, random_token, timestamp, token_hash, verify_totp
from .db import identifier, lock_organization
from .errors import Problem, forbidden
from .models import (
    AuthSession,
    EmailVerification,
    MailMessage,
    Membership,
    Organization,
    RateLimit,
    User,
)
from .records import audit, user_public
from .schemas import Empty, Login, Me, RefreshInput, Register, SessionResult, TokenInput, TOTPInput

router = APIRouter(prefix="/api/v1", tags=["identity"])
bearer = HTTPBearer(auto_error=False)


def database(request: Request):
    with request.app.state.runtime.db.sessions.begin() as session:
        yield session


DB = Annotated[Session, Depends(database)]


@dataclass
class Principal:
    user: User
    membership: Membership
    session: AuthSession

    @property
    def organization_id(self) -> str:
        return self.membership.organization_id


def authenticated(
    request: Request,
    session: DB,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Principal:
    now = time.time()
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or len(credentials.credentials) > 512
    ):
        raise Problem(401, "authentication_required", "A valid bearer session is required.")
    auth = session.scalar(
        select(AuthSession).where(AuthSession.access_hash == token_hash(credentials.credentials))
    )
    if (
        auth is None
        or auth.revoked_at is not None
        or auth.rotated_at is not None
        or auth.access_expires_at <= now
    ):
        raise Problem(401, "session_expired", "A valid bearer session is required.")
    user = session.get(User, auth.user_id)
    membership = session.scalar(
        select(Membership).where(
            Membership.user_id == auth.user_id, Membership.organization_id == auth.organization_id
        )
    )
    if (
        user is None
        or membership is None
        or user.email_verified_at is None
        or membership.status in {"denied", "suspended"}
    ):
        raise forbidden()
    principal = Principal(user, membership, auth)

    def reauthorize():
        if (
            auth.revoked_at is not None
            or auth.rotated_at is not None
            or auth.access_expires_at <= time.time()
        ):
            raise Problem(401, "session_expired", "A valid bearer session is required.")
        if user.email_verified_at is None or membership.status in {"denied", "suspended"}:
            raise forbidden()

    session.info["principal"] = principal
    session.info["reauthorize"] = reauthorize
    return principal


Auth = Annotated[Principal, Depends(authenticated)]


def approved(principal: Auth) -> Principal:
    if principal.membership.status != "approved":
        raise Problem(403, "membership_pending", "Organization approval is required.")
    session = object_session(principal.session)
    prior = session.info["reauthorize"]

    def reauthorize():
        prior()
        if principal.membership.status != "approved":
            raise Problem(403, "membership_pending", "Organization approval is required.")

    session.info["reauthorize"] = reauthorize
    return principal


Approved = Annotated[Principal, Depends(approved)]


def require_role(principal: Principal, request: Request, allowed: set[str]) -> None:
    if principal.membership.role not in allowed:
        raise forbidden()
    if principal.membership.role in {"owner", "admin"}:
        if principal.user.totp_seed is not None and not principal.session.mfa_authenticated:
            raise Problem(403, "mfa_required", "Administrator MFA authentication is required.")
        if (
            request.app.state.runtime.settings.require_admin_mfa
            and principal.user.totp_seed is None
        ):
            raise Problem(403, "mfa_setup_required", "Administrator MFA enrollment is required.")
    session = object_session(principal.session)
    prior = session.info["reauthorize"]

    def reauthorize():
        prior()
        if principal.membership.role not in allowed:
            raise forbidden()
        if principal.membership.role in {"owner", "admin"}:
            if principal.user.totp_seed is not None and not principal.session.mfa_authenticated:
                raise Problem(403, "mfa_required", "Administrator MFA authentication is required.")
            if (
                request.app.state.runtime.settings.require_admin_mfa
                and principal.user.totp_seed is None
            ):
                raise Problem(
                    403, "mfa_setup_required", "Administrator MFA enrollment is required."
                )

    session.info["reauthorize"] = reauthorize


def admin_reader(request: Request, principal: Approved) -> Principal:
    require_role(principal, request, {"owner", "admin", "operator", "auditor"})
    return principal


def admin_writer(request: Request, principal: Approved) -> Principal:
    require_role(principal, request, {"owner", "admin", "operator"})
    return principal


def administrator(request: Request, principal: Approved) -> Principal:
    require_role(principal, request, {"owner", "admin"})
    return principal


Reader = Annotated[Principal, Depends(admin_reader)]
Writer = Annotated[Principal, Depends(admin_writer)]
Administrator = Annotated[Principal, Depends(administrator)]


def throttle(request: Request, operation: str, value: str, maximum: int = 10) -> None:
    now = time.time()
    address = request.client.host if request.client else "local"
    key = hashlib.sha256(f"{operation}:{address}:{value}".encode()).hexdigest()
    # This separate transaction retains failed attempts, including across API processes.
    for attempt in range(2):
        try:
            with request.app.state.runtime.db.sessions.begin() as session:
                bucket = session.scalar(
                    select(RateLimit).where(RateLimit.id == key).with_for_update()
                )
                if bucket is None:
                    bucket = RateLimit(id=key, window_start=now, attempts=1)
                    session.add(bucket)
                elif bucket.window_start + 60 <= now:
                    bucket.window_start = now
                    bucket.attempts = 1
                else:
                    bucket.attempts += 1
                limited = bucket.attempts > maximum
            if limited:
                raise Problem(429, "rate_limited", "Please retry after the authentication window.")
            return
        except IntegrityError:
            if attempt:
                raise Problem(
                    503, "authentication_busy", "Authentication is temporarily unavailable."
                ) from None


def issue_session(
    session: Session,
    runtime,
    user: User,
    membership: Membership,
    *,
    family_id: str | None = None,
    mfa: bool = False,
) -> dict:
    now = time.time()
    access, refresh = random_token(), random_token()
    session.add(
        AuthSession(
            organization_id=membership.organization_id,
            user_id=user.id,
            family_id=family_id or identifier(),
            access_hash=token_hash(access),
            refresh_hash=token_hash(refresh),
            access_expires_at=now + runtime.settings.access_token_seconds,
            refresh_expires_at=now + runtime.settings.refresh_token_seconds,
            mfa_authenticated=mfa,
        )
    )
    return {
        "access_token": access,
        "refresh_token": refresh,
        "expires_in": runtime.settings.access_token_seconds,
        "user": user_public(user),
        "mfa_setup_required": bool(
            runtime.settings.require_admin_mfa
            and membership.role in {"owner", "admin"}
            and user.totp_seed is None
        ),
    }


@router.post("/auth/register", status_code=202)
def register(body: Register, request: Request, session: DB):
    throttle(request, "register", str(body.email), 5)
    runtime = request.app.state.runtime
    if session.scalar(select(User.id).where(User.email == str(body.email))) is not None:
        return {"status": "verification_pending"}
    organization_id = runtime.settings.registration_organization_id
    if organization_id is None and runtime.settings.environment == "development":
        organizations = list(session.scalars(select(Organization.id).limit(2)))
        organization_id = organizations[0] if len(organizations) == 1 else None
    if organization_id is None or session.get(Organization, organization_id) is None:
        raise Problem(
            503, "registration_unavailable", "Organization registration is not configured."
        )
    lock_organization(session, organization_id)
    user = User(
        email=str(body.email),
        display_name=body.display_name,
        password_hash=PASSWORDS.hash(body.password),
        home_organization_id=organization_id,
    )
    session.add(user)
    session.flush()
    session.add(
        Membership(
            organization_id=organization_id, user_id=user.id, role="member", status="pending"
        )
    )
    session.flush()
    token = random_token()
    expires = time.time() + runtime.settings.verification_token_seconds
    session.add(
        EmailVerification(
            organization_id=organization_id,
            user_id=user.id,
            token_hash=token_hash(token),
            expires_at=expires,
        )
    )
    session.add(
        MailMessage(
            organization_id=organization_id,
            recipient=user.email,
            encrypted_token=runtime.keys.seal(token),
            expires_at=expires,
        )
    )
    audit(session, organization_id, "user.registered", "user", user.id, user_id=user.id)
    return {"status": "verification_pending"}


@router.post("/auth/verify-email")
def verify_email(body: TokenInput, request: Request, session: DB):
    throttle(request, "verify", "token", 20)
    now = time.time()
    verification = session.scalar(
        select(EmailVerification).where(EmailVerification.token_hash == token_hash(body.token))
    )
    if verification is None:
        raise Problem(
            401, "invalid_verification_token", "This verification token is invalid or expired."
        )
    lock_organization(session, verification.organization_id)
    now = time.time()
    consumed = session.execute(
        update(EmailVerification)
        .where(
            EmailVerification.id == verification.id,
            EmailVerification.consumed_at.is_(None),
            EmailVerification.expires_at > now,
        )
        .values(consumed_at=now)
    )
    if consumed.rowcount != 1:
        raise Problem(
            401, "invalid_verification_token", "This verification token is invalid or expired."
        )
    user = session.get(User, verification.user_id)
    user.email_verified_at = now
    audit(
        session,
        verification.organization_id,
        "user.email_verified",
        "user",
        user.id,
        user_id=user.id,
    )
    return {"status": "email_verified", "membership_status": "pending"}


@router.post("/auth/login", response_model=SessionResult)
def login(body: Login, request: Request, session: DB):
    throttle(request, "login", str(body.email))
    runtime = request.app.state.runtime
    user = session.scalar(select(User).where(User.email == str(body.email)))
    encoded = runtime.dummy_password_hash if user is None else user.password_hash
    if not password_matches(encoded, body.password) or user is None:
        raise Problem(401, "invalid_credentials", "The supplied credentials are invalid.")
    lock_organization(session, user.home_organization_id)
    session.refresh(user)
    if user.email_verified_at is None:
        raise Problem(403, "email_verification_required", "Email verification is required.")
    membership = session.scalar(
        select(Membership).where(
            Membership.user_id == user.id, Membership.organization_id == user.home_organization_id
        )
    )
    if membership is None or membership.status in {"denied", "suspended"}:
        raise forbidden()
    mfa = False
    if user.totp_seed is not None:
        if body.totp_code is None:
            raise Problem(401, "mfa_required", "An authenticator code is required.")
        user.totp_last_step = verify_totp(
            runtime.keys.unseal(user.totp_seed), body.totp_code, user.totp_last_step
        )
        mfa = True
    if PASSWORDS.check_needs_rehash(user.password_hash):
        user.password_hash = PASSWORDS.hash(body.password)
    result = issue_session(session, runtime, user, membership, mfa=mfa)
    audit(session, membership.organization_id, "session.login", "user", user.id, user_id=user.id)
    return result


@router.post("/auth/refresh", response_model=SessionResult)
def refresh(body: RefreshInput, request: Request, session: DB):
    throttle(request, "refresh", "token", 60)
    runtime = request.app.state.runtime
    now = time.time()
    auth = session.scalar(
        select(AuthSession).where(AuthSession.refresh_hash == token_hash(body.refresh_token))
    )
    if auth is None:
        raise Problem(401, "invalid_refresh_token", "The refresh session is invalid or expired.")
    lock_organization(session, auth.organization_id)
    session.refresh(auth)
    now = time.time()
    if auth.rotated_at is not None:
        session.execute(
            update(AuthSession)
            .where(AuthSession.family_id == auth.family_id)
            .values(revoked_at=now)
        )
        audit(
            session,
            auth.organization_id,
            "session.refresh_replay",
            "user",
            auth.user_id,
            user_id=auth.user_id,
        )
        session.commit()
        raise Problem(401, "refresh_replay", "The refresh session has been revoked.")
    if auth.revoked_at is not None or auth.refresh_expires_at <= now:
        raise Problem(401, "invalid_refresh_token", "The refresh session is invalid or expired.")
    consumed = session.execute(
        update(AuthSession)
        .where(
            AuthSession.id == auth.id,
            AuthSession.rotated_at.is_(None),
            AuthSession.revoked_at.is_(None),
            AuthSession.refresh_expires_at > now,
        )
        .values(rotated_at=now)
    )
    if consumed.rowcount != 1:
        raise Problem(401, "invalid_refresh_token", "The refresh session is invalid or expired.")
    user = session.get(User, auth.user_id)
    membership = session.scalar(
        select(Membership).where(
            Membership.user_id == auth.user_id, Membership.organization_id == auth.organization_id
        )
    )
    if (
        user.email_verified_at is None
        or membership is None
        or membership.status in {"denied", "suspended"}
    ):
        raise forbidden()
    if user.totp_seed is not None and not auth.mfa_authenticated:
        raise Problem(401, "mfa_required", "A new MFA login is required.")
    return issue_session(
        session, runtime, user, membership, family_id=auth.family_id, mfa=auth.mfa_authenticated
    )


@router.post("/auth/logout")
def logout(body: RefreshInput, request: Request, session: DB):
    throttle(request, "logout", "token", 60)
    auth = session.scalar(
        select(AuthSession).where(AuthSession.refresh_hash == token_hash(body.refresh_token))
    )
    if auth is not None:
        lock_organization(session, auth.organization_id)
        session.execute(
            update(AuthSession)
            .where(AuthSession.family_id == auth.family_id)
            .values(revoked_at=time.time())
        )
        audit(
            session,
            auth.organization_id,
            "session.logout",
            "user",
            auth.user_id,
            user_id=auth.user_id,
        )
    return {"status": "logged_out"}


@router.get("/me", response_model=Me)
def me(principal: Auth, session: DB):
    memberships = session.scalars(select(Membership).where(Membership.user_id == principal.user.id))
    return {
        "user": user_public(principal.user),
        "memberships": [
            {
                "id": item.id,
                "organization_id": item.organization_id,
                "role": item.role,
                "status": item.status,
            }
            for item in memberships
        ],
        "organization_id": principal.organization_id,
        "role": principal.membership.role,
    }


@router.post("/auth/mfa/setup")
def setup_mfa(
    request: Request, principal: Auth, session: DB, body: Empty = Body(default_factory=Empty)
):
    lock_organization(session, principal.organization_id)
    user = principal.user
    session.refresh(user)
    if user.totp_seed is not None:
        raise Problem(409, "mfa_already_enabled", "MFA is already enabled.")
    seed = base64.b32encode(os.urandom(20)).decode()
    user.totp_pending_seed = request.app.state.runtime.keys.seal(seed)
    user.totp_pending_expires_at = time.time() + 300
    return {
        "secret": seed,
        "otpauth_uri": f"otpauth://totp/Linklet:{quote(user.email)}?secret={seed}&issuer=Linklet&algorithm=SHA1&digits=6&period=30",
        "expires_at": timestamp(user.totp_pending_expires_at),
    }


@router.post("/auth/mfa/enable")
def enable_mfa(body: TOTPInput, request: Request, principal: Auth, session: DB):
    throttle(request, "mfa", principal.user.id)
    lock_organization(session, principal.organization_id)
    user = principal.user
    session.refresh(user)
    if user.totp_pending_seed is None or user.totp_pending_expires_at <= time.time():
        raise Problem(409, "mfa_setup_expired", "Start a new MFA enrollment.")
    step = verify_totp(
        request.app.state.runtime.keys.unseal(user.totp_pending_seed), body.totp_code, -1
    )
    user.totp_seed = user.totp_pending_seed
    user.totp_pending_seed = None
    user.totp_pending_expires_at = None
    user.totp_last_step = step
    # Enrollment does not turn a stolen non-MFA session into an administrator session.
    session.execute(
        update(AuthSession).where(AuthSession.user_id == user.id).values(revoked_at=time.time())
    )
    audit(session, principal.organization_id, "user.mfa_enabled", "user", user.id, user_id=user.id)
    return {"status": "mfa_enabled", "new_login_required": True}

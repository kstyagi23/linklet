import base64
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import quote
from uuid import UUID

from pydantic import EmailStr, Field, ValidationError, field_validator
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from .admin import validate_vpn_networks
from .admin_policy import password_model
from .crypto import PASSWORDS, password_matches, random_token, timestamp, token_hash
from .db import lock_organization
from .errors import Problem
from .launcher_files import validate_mfa_output, write_mfa_output
from .models import (
    VPN,
    AuthSession,
    LauncherDefaultAdmin,
    LauncherRegistry,
    LauncherWorker,
    Membership,
    Organization,
    User,
    Worker,
    WorkerCredential,
    WorkerRegistrationToken,
)
from .planner import invalidate_plans, reconcile_workers
from .records import audit, tenant_object
from .runtime import Runtime
from .schemas import GroupCreate, Name, Strict, VPNCreate
from .settings import Settings


class LauncherAdminInput(Strict):
    email: EmailStr | None = None
    organization_id: UUID | None = None
    organization_name: Name | None = None
    display_name: Name | None = None
    enable_mfa: bool = False
    mfa_output: Path | None = None

    @field_validator("email")
    @classmethod
    def email_case(cls, value):
        return str(value).casefold() if value is not None else None

    @field_validator("organization_name")
    @classmethod
    def organization_label(cls, value):
        return GroupCreate(name=value).name if value is not None else None


class LauncherSelection(Strict):
    organization_id: UUID | None = None
    instance_id: UUID | None = None


class LauncherWorkerInput(Strict):
    organization_id: UUID
    instance_id: UUID
    name: Name


class LauncherGatewayInput(LauncherWorkerInput):
    worker_id: UUID
    endpoint: str
    interface_name: str
    listen_port: Annotated[int, Field(ge=1, le=65535)]
    server_address: str


def launcher_input(model, **values):
    try:
        return model(**values)
    except ValidationError as error:
        fields = sorted(
            {
                str(issue["loc"][0])
                for issue in error.errors(include_input=False, include_context=False)
                if issue["loc"]
            }
        )
        raise Problem(
            422,
            "launcher_validation_failed",
            "Launcher arguments are invalid; use valid emails, UUIDs, trimmed names and supported gateway metadata.",
            {"fields": fields},
        ) from None


@contextmanager
def _runtime(settings):
    runtime = Runtime(settings)
    try:
        runtime.db.require_current_schema()
        yield runtime
    except IntegrityError:
        raise Problem(
            409,
            "launcher_conflict",
            "Managed setup conflicts with existing account or gateway ownership; no state was replaced.",
        ) from None
    finally:
        runtime.db.engine.dispose()


def _lock_registry(session):
    registry = session.scalar(
        select(LauncherRegistry).where(LauncherRegistry.id == 1).with_for_update()
    )
    if registry is None:
        raise Problem(
            409,
            "launcher_registry_missing",
            "Apply the launcher migration before managing defaults.",
        )
    registry.lock_version += 1
    session.flush()


def _organizations(session):
    result = []
    for organization in session.scalars(select(Organization).order_by(Organization.id)):
        count = len(
            list(
                session.scalars(
                    select(Membership.id).where(
                        Membership.organization_id == organization.id,
                        Membership.role == "owner",
                        Membership.status == "approved",
                    )
                )
            )
        )
        result.append(
            {
                "organization_id": organization.id,
                "name": organization.name,
                "approved_owner_count": count,
            }
        )
    return result


def _organization(session, organization_id, *, allow_empty=False):
    if organization_id is not None:
        organization = session.get(Organization, str(organization_id))
        if organization is None:
            raise Problem(
                404, "launcher_organization_not_found", "The selected organization does not exist."
            )
        return organization
    organizations = list(session.scalars(select(Organization).limit(2)))
    if len(organizations) > 1:
        raise Problem(
            422,
            "launcher_organization_required",
            "More than one organization exists; select --organization-id explicitly.",
            {"fields": ["organization_id"], "organizations": _organizations(session)},
        )
    if not organizations and not allow_empty:
        raise Problem(
            422,
            "launcher_setup_required",
            "Create a managed administrator before configuring a local worker.",
            {"needs_admin": True, "fields": ["email", "password"]},
        )
    return organizations[0] if organizations else None


def _admin_public(session, marker):
    if marker is None:
        return None
    user = session.get(User, marker.user_id)
    membership = session.scalar(
        select(Membership)
        .where(
            Membership.user_id == marker.user_id,
            Membership.organization_id == marker.organization_id,
        )
        .execution_options(populate_existing=True)
    )
    if user is None or membership is None:
        raise Problem(
            409, "launcher_admin_binding_invalid", "The managed administrator binding is invalid."
        )
    return {
        "organization_id": marker.organization_id,
        "user_id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "mfa_enabled": user.totp_seed is not None,
        "mfa_setup_file": marker.mfa_setup_file,
        "role": membership.role,
        "status": membership.status,
    }


def _managed_owner(session, organization_id):
    marker = session.get(LauncherDefaultAdmin, organization_id)
    public = _admin_public(session, marker)
    if public is None:
        raise Problem(
            422,
            "launcher_admin_required",
            "Run launcher-admin for the selected organization before issuing local-worker credentials.",
            {"needs_admin": True},
        )
    user = session.get(User, marker.user_id)
    if (
        public["role"] != "owner"
        or public["status"] != "approved"
        or user.email_verified_at is None
        or user.home_organization_id != organization_id
    ):
        raise Problem(
            409,
            "launcher_admin_binding_invalid",
            "The managed account must remain a verified approved owner of its home organization; no role or membership was implicitly restored.",
        )
    return marker, user


def launcher_status(settings: Settings, selection: LauncherSelection) -> dict:
    with _runtime(settings) as runtime, runtime.db.sessions() as session:
        organizations = _organizations(session)
        organization = (
            session.get(Organization, str(selection.organization_id))
            if selection.organization_id
            else session.get(Organization, organizations[0]["organization_id"])
            if len(organizations) == 1
            else None
        )
        if selection.organization_id and organization is None:
            raise Problem(
                404, "launcher_organization_not_found", "The selected organization does not exist."
            )
        if selection.instance_id is not None:
            instance = session.scalar(
                select(LauncherWorker).where(
                    LauncherWorker.instance_id == str(selection.instance_id)
                )
            )
            if (
                instance is not None
                and organization is not None
                and instance.organization_id != organization.id
            ):
                raise Problem(
                    409,
                    "launcher_instance_mismatch",
                    "The launcher instance belongs to a different organization.",
                )
        marker = session.get(LauncherDefaultAdmin, organization.id) if organization else None
        public = _admin_public(session, marker)
        usable = public is not None and public["role"] == "owner" and public["status"] == "approved"
        if usable:
            user = session.get(User, marker.user_id)
            usable = (
                user.email_verified_at is not None and user.home_organization_id == organization.id
            )
        adoptable = (
            list(
                session.scalars(
                    select(User.id)
                    .join(Membership, Membership.user_id == User.id)
                    .where(
                        Membership.organization_id == organization.id,
                        Membership.role == "owner",
                        Membership.status == "approved",
                        User.email_verified_at.is_not(None),
                        User.home_organization_id == organization.id,
                    )
                )
            )
            if organization is not None and marker is None
            else []
        )
        return {
            "organization_id": organization.id if organization else None,
            "instance_id": str(selection.instance_id) if selection.instance_id else None,
            "default_admin": public,
            "needs_admin": not usable and not adoptable,
            "needs_adoption": bool(adoptable),
            "needs_owner_selection": len(adoptable) > 1,
            "organizations": organizations,
        }


def launcher_admin(
    settings: Settings,
    body: LauncherAdminInput,
    *,
    password: str | None = None,
    insecure_password: bool = False,
) -> dict:
    model = password_model(settings, insecure_password)
    written = None
    try:
        with _runtime(settings) as runtime, runtime.db.sessions.begin() as session:
            _lock_registry(session)
            organization = _organization(session, body.organization_id, allow_empty=True)
            marker = session.get(LauncherDefaultAdmin, organization.id) if organization else None
            user = session.get(User, marker.user_id) if marker else None
            if marker:
                _managed_owner(session, organization.id)
            elif organization:
                owners = list(
                    session.scalars(
                        select(User)
                        .join(Membership, Membership.user_id == User.id)
                        .where(
                            Membership.organization_id == organization.id,
                            Membership.role == "owner",
                            Membership.status == "approved",
                            User.email_verified_at.is_not(None),
                        )
                    )
                )
                matching = (
                    next((owner for owner in owners if owner.email == body.email), None)
                    if body.email
                    else None
                )
                if matching:
                    user = matching
                elif len(owners) == 1:
                    user = owners[0]
                elif len(owners) > 1:
                    raise Problem(
                        409,
                        "launcher_owner_selection_required",
                        "Several approved owners exist; first adopt one by specifying its current email, then explicitly replace the managed email.",
                        {"fields": ["email"]},
                    )
            if user is not None and user.home_organization_id != organization.id:
                raise Problem(
                    409,
                    "launcher_owner_home_mismatch",
                    "The selected owner belongs to a different login home organization; it was not moved.",
                )
            email = str(body.email) if body.email else user.email if user else None
            missing = (["email"] if email is None else []) + (
                ["password"] if user is None and password is None else []
            )
            if missing:
                raise Problem(
                    422,
                    "launcher_setup_required",
                    "Set an administrator email and provide its password privately through LINKLET_LAUNCH_ADMIN_PASSWORD or the hidden prompt.",
                    {"needs_admin": True, "fields": missing},
                )
            conflict = session.scalar(select(User.id).where(User.email == email))
            if conflict is not None and (user is None or conflict != user.id):
                raise Problem(
                    409,
                    "launcher_email_conflict",
                    "This email belongs to a different account; no account was replaced.",
                )
            display = body.display_name or (user.display_name if user else "Default Administrator")
            if password is not None:
                try:
                    model(email=email, password=password, display_name=display)
                except ValidationError:
                    minimum = model.model_json_schema()["properties"]["password"]["minLength"]
                    raise Problem(
                        422,
                        "launcher_validation_failed",
                        f"Administrator password must contain {minimum}-128 characters.",
                        {"fields": ["password"]},
                    ) from None
            created = user is None
            adopted = marker is None and user is not None
            related = (
                set(
                    session.scalars(
                        select(Membership.organization_id).where(Membership.user_id == user.id)
                    )
                )
                if user
                else set()
            )
            if organization is not None:
                related.add(organization.id)
            for organization_id in sorted(related):
                lock_organization(session, organization_id)
            if user is not None:
                session.refresh(user)
                if marker:
                    _managed_owner(session, organization.id)
                else:
                    membership = session.scalar(
                        select(Membership)
                        .where(
                            Membership.organization_id == organization.id,
                            Membership.user_id == user.id,
                        )
                        .execution_options(populate_existing=True)
                    )
                    if (
                        membership is None
                        or membership.role != "owner"
                        or membership.status != "approved"
                        or user.email_verified_at is None
                        or user.home_organization_id != organization.id
                    ):
                        raise Problem(
                            409,
                            "launcher_owner_changed",
                            "The candidate is no longer a verified approved owner; it was not adopted or promoted.",
                        )
            if organization is None:
                organization = Organization(name=body.organization_name or "Linklet")
                session.add(organization)
                session.flush()
            changes = []
            if user is None:
                user = User(
                    email=email,
                    display_name=display,
                    password_hash=PASSWORDS.hash(password),
                    email_verified_at=time.time(),
                    home_organization_id=organization.id,
                )
                session.add(user)
                session.flush()
                session.add(
                    Membership(
                        organization_id=organization.id,
                        user_id=user.id,
                        role="owner",
                        status="approved",
                    )
                )
                session.flush()
                changes.extend(["email", "password", "owner"])
            else:
                if user.email != email:
                    user.email = email
                    changes.append("email")
                if password is not None and not password_matches(user.password_hash, password):
                    user.password_hash = PASSWORDS.hash(password)
                    changes.append("password")
                if body.display_name is not None and user.display_name != body.display_name:
                    user.display_name = body.display_name
                    changes.append("display_name")
            if body.organization_name is not None and organization.name != body.organization_name:
                organization.name = body.organization_name
                changes.append("organization_name")
            if marker is None:
                marker = LauncherDefaultAdmin(organization_id=organization.id, user_id=user.id)
                session.add(marker)
            enable = (
                body.enable_mfa
                or settings.environment == "production"
                or settings.require_admin_mfa
            )
            if body.mfa_output is not None and not enable and user.totp_seed is None:
                raise Problem(
                    422,
                    "launcher_mfa_enable_required",
                    "Use --enable-mfa with a new MFA setup output file.",
                )
            if enable and user.totp_seed is None:
                target = validate_mfa_output(
                    body.mfa_output
                    or runtime.keys.directory
                    / f"launcher-mfa-{user.id}-{UUID(bytes=os.urandom(16))}.json"
                )
                seed = base64.b32encode(os.urandom(20)).decode()
                user.totp_seed = runtime.keys.seal(seed)
                user.totp_pending_seed = None
                user.totp_pending_expires_at = None
                user.totp_last_step = -1
                marker.mfa_setup_file = str(target)
                changes.append("mfa_enabled")
                session.flush()
                setup = {
                    "schema_version": 1,
                    "issuer": "Linklet",
                    "email": email,
                    "secret": seed,
                    "otpauth_uri": f"otpauth://totp/Linklet:{quote(email)}?secret={seed}&issuer=Linklet&algorithm=SHA1&digits=6&period=30",
                }
                write_mfa_output(
                    target,
                    (json.dumps(setup, ensure_ascii=True, sort_keys=True) + "\n").encode("ascii"),
                )
                written = target
            security_change = any(
                field in changes for field in ("email", "password", "mfa_enabled")
            )
            if security_change and not created:
                session.execute(
                    update(AuthSession)
                    .where(AuthSession.user_id == user.id)
                    .values(revoked_at=time.time())
                )
                for organization_id in sorted(related):
                    invalidate_plans(
                        session, runtime, organization_id, "credentials_changed", user_id=user.id
                    )
            if created or adopted or changes:
                marker.updated_at = time.time()
                audit(
                    session,
                    organization.id,
                    "launcher.admin_created"
                    if created
                    else "launcher.admin_adopted"
                    if adopted
                    else "launcher.admin_updated",
                    "user",
                    user.id,
                    user_id=user.id,
                    data={"fields_changed": changes},
                )
            session.flush()
            return {
                "organization_id": organization.id,
                "user_id": user.id,
                "email": user.email,
                "mfa_enabled": user.totp_seed is not None,
                "mfa_setup_file": marker.mfa_setup_file,
                "created": created,
                "updated": bool(adopted or changes) and not created,
            }
    except BaseException:
        if written is not None:
            written.unlink(missing_ok=True)
        raise


def _instance(session, organization_id, instance_id):
    marker = session.scalar(
        select(LauncherWorker).where(LauncherWorker.instance_id == str(instance_id))
    )
    if marker is not None and marker.organization_id != str(organization_id):
        raise Problem(
            409,
            "launcher_instance_mismatch",
            "The local-worker instance belongs to a different organization.",
        )
    return marker


def launcher_worker_token(settings: Settings, body: LauncherWorkerInput) -> dict:
    with _runtime(settings) as runtime, runtime.db.sessions.begin() as session:
        _lock_registry(session)
        organization = _organization(session, body.organization_id)
        lock_organization(session, organization.id)
        _admin, owner = _managed_owner(session, organization.id)
        marker = _instance(session, organization.id, body.instance_id)
        if marker is not None and marker.worker_id is not None:
            raise Problem(
                409,
                "launcher_managed_worker_exists",
                "This instance already owns a worker; reuse its protected credentials instead of enrolling a replacement.",
            )
        created = marker is None
        if marker is None:
            marker = LauncherWorker(
                organization_id=organization.id, instance_id=str(body.instance_id), name=body.name
            )
            session.add(marker)
        if marker.registration_token_id:
            previous = tenant_object(
                session, WorkerRegistrationToken, marker.registration_token_id, organization.id
            )
            previous.consumed_at = previous.consumed_at or time.time()
        token = random_token()
        expires = time.time() + 600
        registration = WorkerRegistrationToken(
            organization_id=organization.id,
            name=body.name,
            token_hash=token_hash(token),
            expires_at=expires,
            issued_by=owner.id,
        )
        session.add(registration)
        session.flush()
        marker.registration_token_id = registration.id
        marker.name = body.name
        audit(
            session,
            organization.id,
            "launcher.worker_token_issued",
            "worker_registration_token",
            registration.id,
            user_id=owner.id,
            data={"instance_id": str(body.instance_id)},
        )
        session.flush()
        return {
            "organization_id": organization.id,
            "instance_id": str(body.instance_id),
            "name": body.name,
            "token": token,
            "expires_at": timestamp(expires),
            "created": created,
            "updated": not created,
        }


def _worker_public(session, organization_id, instance_id, marker):
    worker = (
        tenant_object(session, Worker, marker.worker_id, organization_id)
        if marker and marker.worker_id
        else None
    )
    vpn = (
        tenant_object(session, VPN, marker.vpn_id, organization_id)
        if marker and marker.vpn_id
        else None
    )
    pending = marker is not None and worker is None
    status = (
        "not_configured" if marker is None else "enrollment_pending" if pending else worker.status
    )
    control = status
    connected = False
    if worker is not None:
        credentials = list(
            session.scalars(
                select(WorkerCredential).where(
                    WorkerCredential.organization_id == organization_id,
                    WorkerCredential.worker_id == worker.id,
                    WorkerCredential.status.in_(["active", "pending"]),
                    WorkerCredential.revoked_at.is_(None),
                    WorkerCredential.expires_at > time.time(),
                )
            )
        )
        control = (
            "worker_revoked"
            if worker.status == "revoked"
            else "credential_expired"
            if not credentials
            else "worker_error"
            if worker.error_code
            else "gateway_not_configured"
            if vpn is None
            else "awaiting_applied"
            if worker.applied_revision < worker.desired_revision
            else "applied"
        )
        connected = bool(
            worker.status == "active"
            and credentials
            and worker.last_seen_at is not None
            and worker.last_seen_at + 60 > time.time()
        )
    elif marker and marker.registration_token_id:
        token = tenant_object(
            session, WorkerRegistrationToken, marker.registration_token_id, organization_id
        )
        if token.expires_at <= time.time() or token.consumed_at is not None:
            control = "enrollment_token_expired"
    return {
        "organization_id": organization_id,
        "instance_id": str(instance_id),
        "worker_id": worker.id if worker else None,
        "vpn_id": vpn.id if vpn else None,
        "name": vpn.name if vpn else marker.name if marker else None,
        "status": status,
        "control_status": control,
        "control_connected": connected,
        "enrollment_pending": pending,
        "desired_revision": worker.desired_revision if worker else 0,
        "applied_revision": worker.applied_revision if worker else 0,
        "public_key_ready": bool(
            vpn and vpn.public_key_confirmed and vpn.server_public_key and worker.status == "active"
        ),
        "server_public_key": vpn.server_public_key if vpn else None,
        "endpoint": vpn.endpoint if vpn else None,
        "interface_name": vpn.interface_name if vpn else None,
        "listen_port": vpn.listen_port if vpn else None,
        "server_address": vpn.server_address if vpn else None,
        "error_code": worker.error_code if worker else None,
        "last_seen_at": timestamp(worker.last_seen_at)
        if worker and worker.last_seen_at is not None
        else None,
        "reachability": "unchecked",
    }


def launcher_worker_status(settings: Settings, selection: LauncherSelection) -> dict:
    if selection.organization_id is None or selection.instance_id is None:
        raise Problem(
            422,
            "launcher_worker_selection_required",
            "Specify both --organization-id and --instance-id for local-worker status.",
        )
    with _runtime(settings) as runtime, runtime.db.sessions() as session:
        organization = _organization(session, selection.organization_id)
        marker = _instance(session, organization.id, selection.instance_id)
        return _worker_public(session, organization.id, selection.instance_id, marker)


def launcher_worker_gateway(settings: Settings, body: LauncherGatewayInput) -> dict:
    try:
        metadata = VPNCreate(
            name=body.name,
            worker_id=body.worker_id,
            country_code="ZZ",
            city="Local",
            endpoint=body.endpoint,
            interface_name=body.interface_name,
            listen_port=body.listen_port,
            server_address=body.server_address,
        )
    except ValidationError:
        raise Problem(
            422,
            "launcher_validation_failed",
            "Gateway metadata must use a valid endpoint, llwg interface, explicit UDP listen port and IPv4 /32 server address.",
        ) from None
    with _runtime(settings) as runtime, runtime.db.sessions.begin() as session:
        _lock_registry(session)
        organization = _organization(session, body.organization_id)
        lock_organization(session, organization.id)
        _admin, owner = _managed_owner(session, organization.id)
        marker = _instance(session, organization.id, body.instance_id)
        if marker is None or marker.worker_id != str(body.worker_id):
            raise Problem(
                409,
                "launcher_worker_mismatch",
                "Only the worker enrolled through this instance's managed token can own its gateway.",
            )
        worker = tenant_object(session, Worker, marker.worker_id, organization.id)
        if worker.status != "active":
            raise Problem(
                409,
                "launcher_worker_revoked",
                "A revoked worker cannot be reactivated by launcher setup.",
            )
        vpn = tenant_object(session, VPN, marker.vpn_id, organization.id) if marker.vpn_id else None
        if vpn is not None and (vpn.worker_id != worker.id or vpn.status != "active"):
            raise Problem(
                409,
                "launcher_gateway_binding_invalid",
                "The managed gateway is inactive or has mismatched ownership; it was not restored.",
            )
        values = metadata.model_dump(mode="json", exclude={"server_public_key"})
        validate_vpn_networks(
            session, runtime, organization.id, metadata.server_address, metadata.endpoint
        )
        for other in session.scalars(select(VPN).where(VPN.organization_id == organization.id)):
            if vpn is not None and other.id == vpn.id:
                continue
            if other.server_address == metadata.server_address or (
                other.worker_id == worker.id
                and (
                    other.interface_name == metadata.interface_name
                    or other.listen_port == metadata.listen_port
                )
            ):
                raise Problem(
                    409,
                    "launcher_gateway_conflict",
                    "The interface, port or server address belongs to another gateway; it was not adopted or replaced.",
                )
        created = vpn is None
        changed = created or any(getattr(vpn, key) != value for key, value in values.items())
        network_changed = not created and any(
            getattr(vpn, key) != values[key]
            for key in ("endpoint", "interface_name", "listen_port", "server_address")
        )
        if vpn is None:
            vpn = VPN(organization_id=organization.id, **values)
            session.add(vpn)
            session.flush()
            marker.vpn_id = vpn.id
        else:
            if vpn.interface_name != metadata.interface_name:
                vpn.public_key_confirmed = False
                vpn.server_public_key = None
            for key, value in values.items():
                setattr(vpn, key, value)
        if network_changed:
            invalidate_plans(
                session, runtime, organization.id, "gateway_configuration_changed", vpn_id=vpn.id
            )
        elif created:
            reconcile_workers(session, runtime, organization.id)
        if changed:
            audit(
                session,
                organization.id,
                "launcher.gateway_created" if created else "launcher.gateway_updated",
                "vpn",
                vpn.id,
                user_id=owner.id,
                data={"instance_id": str(body.instance_id)},
            )
        session.flush()
        return {
            **_worker_public(session, organization.id, body.instance_id, marker),
            "created": created,
            "updated": changed and not created,
        }

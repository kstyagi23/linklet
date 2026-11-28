import time
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from .crypto import timestamp
from .errors import missing
from .models import (
    AuditEvent,
    Configuration,
    ConfigurationResource,
    ConnectionPlan,
    Device,
    Group,
    GroupMember,
    User,
    Worker,
)

PRIVATE_COLUMNS = {
    "password_hash",
    "totp_seed",
    "totp_pending_seed",
    "totp_pending_expires_at",
    "totp_last_step",
    "access_hash",
    "refresh_hash",
    "token_hash",
    "encrypted_token",
    "desired_state",
    "semantic_hash",
    "subject_user_id",
    "subject_group_id",
    "subject_device_id",
    "lock_version",
    "last_offered_lease_until",
    "traffic_sample",
}
TIME_COLUMNS = {
    "created_at",
    "last_seen_at",
    "valid_from",
    "valid_until",
    "expires_at",
    "enforcement_deadline",
    "email_verified_at",
    "revoked_at",
    "consumed_at",
    "sent_at",
}


def public_record(record) -> dict:
    result = {}
    for column in record.__table__.columns:
        if column.name in PRIVATE_COLUMNS:
            continue
        value = getattr(record, column.name)
        result[column.name] = (
            timestamp(value) if value is not None and column.name in TIME_COLUMNS else value
        )
    return result


def user_public(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "email_verified": user.email_verified_at is not None,
        "mfa_enabled": user.totp_seed is not None,
    }


def tenant_object(session: Session, model, object_id: str, organization_id: str):
    record = session.scalar(
        select(model).where(model.id == object_id, model.organization_id == organization_id)
    )
    if record is None:
        raise missing()
    return record


def plan_gateway_ids(plan: ConnectionPlan) -> dict[str, str]:
    gateways = plan.candidate.get("gateways", []) if isinstance(plan.candidate, dict) else []
    if not isinstance(gateways, list):
        return {}
    result = {}
    for gateway in gateways[:64]:
        if not isinstance(gateway, dict):
            continue
        vpn_id, worker_id = gateway.get("vpn_id"), gateway.get("worker_id")
        if not all(isinstance(item, str) and len(item) == 36 for item in (vpn_id, worker_id)):
            continue
        try:
            result[str(UUID(vpn_id))] = str(UUID(worker_id))
        except ValueError:
            continue
    return result


def traffic_plan_current(plan: ConnectionPlan, now: float) -> bool:
    return (
        plan.status == "ready"
        and plan.is_safe
        and plan.lease_until > now
        and (plan.grant_deadline is None or plan.grant_deadline > now)
    )


def clear_plan_traffic(session: Session, plan: ConnectionPlan) -> None:
    device = session.scalar(
        select(Device).where(
            Device.id == plan.device_id, Device.organization_id == plan.organization_id
        )
    )
    if (
        device is not None
        and isinstance(device.traffic_sample, dict)
        and device.traffic_sample.get("plan_id") == plan.id
    ):
        device.traffic_sample = None


def catalog_record(session: Session, record) -> dict:
    result = public_record(record)
    if isinstance(record, Worker) and record.status == "revoked":
        result["reconciliation_status"] = (
            "lease_expiry_pending"
            if record.enforcement_deadline is not None and record.enforcement_deadline > time.time()
            else "leases_expired"
        )
    if isinstance(record, Group):
        result["user_ids"] = sorted(
            session.scalars(
                select(GroupMember.user_id).where(
                    GroupMember.organization_id == record.organization_id,
                    GroupMember.group_id == record.id,
                )
            )
        )
    if isinstance(record, Configuration):
        result["resource_ids"] = sorted(
            session.scalars(
                select(ConfigurationResource.resource_id).where(
                    ConfigurationResource.organization_id == record.organization_id,
                    ConfigurationResource.configuration_id == record.id,
                )
            )
        )
    return result


def audit(
    session: Session,
    organization_id: str,
    action: str,
    object_type: str,
    object_id: str | None,
    *,
    user_id: str | None = None,
    worker_id: str | None = None,
    data: dict | None = None,
) -> None:
    session.add(
        AuditEvent(
            organization_id=organization_id,
            action=action,
            object_type=object_type,
            object_id=object_id,
            actor_user_id=user_id,
            actor_worker_id=worker_id,
            data=data or {},
        )
    )

import time
import uuid
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def new_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class Identity:
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class Tenant(Identity):
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id"), index=True
    )


def tenant_key() -> UniqueConstraint:
    return UniqueConstraint("id", "organization_id")


def tenant_reference(column: str, target: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        [column, "organization_id"], [f"{target}.id", f"{target}.organization_id"]
    )


class Organization(Identity, Base):
    __tablename__ = "organizations"
    name: Mapped[str] = mapped_column(String(80))
    client_pool: Mapped[str] = mapped_column(String(18), default="100.96.0.0/16")
    policy_revision: Mapped[int] = mapped_column(Integer, default=1)
    lock_version: Mapped[int] = mapped_column(Integer, default=0)


class User(Identity, Base):
    __tablename__ = "users"
    email: Mapped[str] = mapped_column(String(254), unique=True)
    display_name: Mapped[str] = mapped_column(String(80))
    password_hash: Mapped[str] = mapped_column(Text)
    email_verified_at: Mapped[float | None] = mapped_column(Float)
    home_organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id"))
    totp_seed: Mapped[str | None] = mapped_column(Text)
    totp_pending_seed: Mapped[str | None] = mapped_column(Text)
    totp_pending_expires_at: Mapped[float | None] = mapped_column(Float)
    totp_last_step: Mapped[int] = mapped_column(Integer, default=-1)


class Membership(Tenant, Base):
    __tablename__ = "memberships"
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    role: Mapped[str] = mapped_column(String(16), default="member")
    status: Mapped[str] = mapped_column(String(16), default="pending")
    __table_args__ = (
        tenant_key(),
        UniqueConstraint("user_id", "organization_id"),
        CheckConstraint("role IN ('owner','admin','operator','auditor','member')"),
        CheckConstraint("status IN ('pending','approved','denied','suspended')"),
    )


class AuthSession(Tenant, Base):
    __tablename__ = "auth_sessions"
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    family_id: Mapped[str] = mapped_column(String(36), index=True)
    access_hash: Mapped[str] = mapped_column(String(64), unique=True)
    refresh_hash: Mapped[str] = mapped_column(String(64), unique=True)
    access_expires_at: Mapped[float] = mapped_column(Float)
    refresh_expires_at: Mapped[float] = mapped_column(Float)
    mfa_authenticated: Mapped[bool] = mapped_column(Boolean, default=False)
    rotated_at: Mapped[float | None] = mapped_column(Float)
    revoked_at: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (
        tenant_key(),
        ForeignKeyConstraint(
            ["user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
        ),
    )


class EmailVerification(Tenant, Base):
    __tablename__ = "email_verifications"
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[float] = mapped_column(Float)
    consumed_at: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (
        tenant_key(),
        ForeignKeyConstraint(
            ["user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
            name="fk_verification_membership",
        ),
    )


class MailMessage(Tenant, Base):
    __tablename__ = "mail_messages"
    recipient: Mapped[str] = mapped_column(String(254))
    encrypted_token: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[float] = mapped_column(Float)
    sent_at: Mapped[float | None] = mapped_column(Float)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    claimed_until: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (tenant_key(),)


class RateLimit(Base):
    __tablename__ = "rate_limits"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_start: Mapped[float] = mapped_column(Float)
    attempts: Mapped[int] = mapped_column(Integer)


class Device(Tenant, Base):
    __tablename__ = "devices"
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    name: Mapped[str] = mapped_column(String(80))
    platform: Mapped[str] = mapped_column(String(16))
    public_key: Mapped[str] = mapped_column(String(44))
    os_version: Mapped[str | None] = mapped_column(String(80))
    client_version: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    tunnel_address: Mapped[str | None] = mapped_column(String(18))
    selection_revision: Mapped[int] = mapped_column(Integer, default=0)
    last_seen_at: Mapped[float | None] = mapped_column(Float)
    diagnostic_state: Mapped[str | None] = mapped_column(String(32))
    traffic_sample: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    __table_args__ = (
        tenant_key(),
        UniqueConstraint("organization_id", "public_key"),
        ForeignKeyConstraint(
            ["user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
        ),
        CheckConstraint("status IN ('pending','approved','revoked')"),
        CheckConstraint("platform IN ('windows','linux','macos')"),
    )


class DeviceKey(Tenant, Base):
    __tablename__ = "device_keys"
    device_id: Mapped[str] = mapped_column(String(36))
    public_key: Mapped[str] = mapped_column(String(44))
    revoked_at: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (
        tenant_key(),
        tenant_reference("device_id", "devices"),
        UniqueConstraint("organization_id", "public_key"),
    )


class IPAllocation(Tenant, Base):
    __tablename__ = "ip_allocations"
    device_id: Mapped[str] = mapped_column(String(36))
    address: Mapped[str] = mapped_column(String(18))
    __table_args__ = (
        tenant_key(),
        tenant_reference("device_id", "devices"),
        UniqueConstraint("organization_id", "address"),
        UniqueConstraint("organization_id", "device_id"),
    )


class Worker(Tenant, Base):
    __tablename__ = "workers"
    name: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(16), default="active")
    desired_revision: Mapped[int] = mapped_column(Integer, default=0)
    applied_revision: Mapped[int] = mapped_column(Integer, default=0)
    desired_state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    semantic_hash: Mapped[str] = mapped_column(String(64), default="")
    last_seen_at: Mapped[float | None] = mapped_column(Float)
    version: Mapped[str | None] = mapped_column(String(80))
    capabilities: Mapped[list[str]] = mapped_column(JSON, default=list)
    error_code: Mapped[str | None] = mapped_column(String(64))
    last_offered_lease_until: Mapped[float | None] = mapped_column(Float)
    enforcement_deadline: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (
        tenant_key(),
        CheckConstraint("status IN ('active','revoked')"),
        CheckConstraint("applied_revision >= 0 AND desired_revision >= applied_revision"),
    )


class WorkerCredential(Tenant, Base):
    __tablename__ = "worker_credentials"
    worker_id: Mapped[str] = mapped_column(String(36))
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    certificate_pem: Mapped[str] = mapped_column(Text)
    csr_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="active")
    expires_at: Mapped[float] = mapped_column(Float)
    predecessor_id: Mapped[str | None] = mapped_column(String(36))
    transition_expires_at: Mapped[float | None] = mapped_column(Float)
    revoked_at: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (
        tenant_key(),
        tenant_reference("worker_id", "workers"),
        tenant_reference("predecessor_id", "worker_credentials"),
        CheckConstraint("status IN ('active','pending','revoked')"),
    )


class WorkerRegistrationToken(Tenant, Base):
    __tablename__ = "worker_registration_tokens"
    name: Mapped[str] = mapped_column(String(80))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[float] = mapped_column(Float)
    consumed_at: Mapped[float | None] = mapped_column(Float)
    issued_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    __table_args__ = (
        tenant_key(),
        ForeignKeyConstraint(
            ["issued_by", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
            name="fk_worker_token_membership",
        ),
    )


class Group(Tenant, Base):
    __tablename__ = "groups"
    name: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(16), default="active")
    __table_args__ = (tenant_key(), UniqueConstraint("organization_id", "name"))


class GroupMember(Tenant, Base):
    __tablename__ = "group_members"
    group_id: Mapped[str] = mapped_column(String(36))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    __table_args__ = (
        tenant_key(),
        tenant_reference("group_id", "groups"),
        ForeignKeyConstraint(
            ["user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
        ),
        UniqueConstraint("organization_id", "group_id", "user_id"),
    )


class VPN(Tenant, Base):
    __tablename__ = "vpns"
    name: Mapped[str] = mapped_column(String(80))
    worker_id: Mapped[str] = mapped_column(String(36))
    country_code: Mapped[str] = mapped_column(String(2))
    city: Mapped[str] = mapped_column(String(80))
    endpoint: Mapped[str] = mapped_column(String(259))
    interface_name: Mapped[str] = mapped_column(String(15))
    listen_port: Mapped[int] = mapped_column(Integer)
    server_address: Mapped[str] = mapped_column(String(18))
    server_public_key: Mapped[str | None] = mapped_column(String(44))
    public_key_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="active")
    __table_args__ = (
        tenant_key(),
        tenant_reference("worker_id", "workers"),
        UniqueConstraint("organization_id", "worker_id", "interface_name"),
        UniqueConstraint("organization_id", "worker_id", "listen_port"),
        UniqueConstraint("organization_id", "server_address"),
        UniqueConstraint("organization_id", "server_public_key"),
        Index("uq_vpn_launcher_worker", "id", "worker_id", "organization_id", unique=True),
        CheckConstraint("listen_port BETWEEN 1 AND 65535"),
    )


class Configuration(Tenant, Base):
    __tablename__ = "configurations"
    name: Mapped[str] = mapped_column(String(80))
    vpn_id: Mapped[str] = mapped_column(String(36))
    status: Mapped[str] = mapped_column(String(16), default="active")
    __table_args__ = (
        tenant_key(),
        tenant_reference("vpn_id", "vpns"),
        UniqueConstraint("id", "vpn_id", "organization_id"),
    )


class Resource(Tenant, Base):
    __tablename__ = "resources"
    name: Mapped[str] = mapped_column(String(80))
    vpn_id: Mapped[str] = mapped_column(String(36))
    destination: Mapped[str] = mapped_column(String(18))
    protocol: Mapped[str] = mapped_column(String(4))
    port_from: Mapped[int | None] = mapped_column(Integer)
    port_to: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="active")
    __table_args__ = (
        tenant_key(),
        tenant_reference("vpn_id", "vpns"),
        UniqueConstraint("id", "vpn_id", "organization_id"),
        CheckConstraint("protocol IN ('tcp','udp','icmp')"),
        CheckConstraint(
            "(protocol = 'icmp' AND port_from IS NULL AND port_to IS NULL) OR "
            "(protocol IN ('tcp','udp') AND port_from IS NOT NULL AND port_to IS NOT NULL AND port_from BETWEEN 1 AND 65535 "
            "AND port_to BETWEEN port_from AND 65535)"
        ),
    )


class ConfigurationResource(Tenant, Base):
    __tablename__ = "configuration_resources"
    configuration_id: Mapped[str] = mapped_column(String(36))
    resource_id: Mapped[str] = mapped_column(String(36))
    vpn_id: Mapped[str] = mapped_column(String(36))
    __table_args__ = (
        tenant_key(),
        ForeignKeyConstraint(
            ["configuration_id", "vpn_id", "organization_id"],
            ["configurations.id", "configurations.vpn_id", "configurations.organization_id"],
        ),
        ForeignKeyConstraint(
            ["resource_id", "vpn_id", "organization_id"],
            ["resources.id", "resources.vpn_id", "resources.organization_id"],
        ),
        UniqueConstraint("organization_id", "configuration_id", "resource_id"),
    )


class Subject:
    subject_type: Mapped[str] = mapped_column(String(8))
    subject_id: Mapped[str] = mapped_column(String(36))
    subject_user_id: Mapped[str | None] = mapped_column(String(36))
    subject_group_id: Mapped[str | None] = mapped_column(String(36))
    subject_device_id: Mapped[str | None] = mapped_column(String(36))


def subject_constraints() -> tuple:
    return (
        ForeignKeyConstraint(
            ["subject_user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
        ),
        tenant_reference("subject_group_id", "groups"),
        tenant_reference("subject_device_id", "devices"),
        CheckConstraint(
            "(subject_type = 'user' AND subject_user_id = subject_id AND "
            "subject_user_id IS NOT NULL AND subject_group_id IS NULL AND subject_device_id IS NULL) OR "
            "(subject_type = 'group' AND subject_group_id = subject_id AND "
            "subject_group_id IS NOT NULL AND subject_user_id IS NULL AND subject_device_id IS NULL) OR "
            "(subject_type = 'device' AND subject_device_id = subject_id AND "
            "subject_device_id IS NOT NULL AND subject_user_id IS NULL AND subject_group_id IS NULL)"
        ),
    )


class Grant(Subject, Tenant, Base):
    __tablename__ = "grants"
    configuration_id: Mapped[str] = mapped_column(String(36))
    valid_from: Mapped[float | None] = mapped_column(Float)
    valid_until: Mapped[float | None] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(16), default="active")
    __table_args__ = (
        tenant_key(),
        tenant_reference("configuration_id", "configurations"),
        *subject_constraints(),
        CheckConstraint("valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from"),
    )


class Policy(Subject, Tenant, Base):
    __tablename__ = "policies"
    resource_id: Mapped[str] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(5))
    protocol: Mapped[str] = mapped_column(String(4))
    port_from: Mapped[int | None] = mapped_column(Integer)
    port_to: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="active")
    __table_args__ = (
        tenant_key(),
        tenant_reference("resource_id", "resources"),
        *subject_constraints(),
        CheckConstraint("action IN ('allow','deny')"),
        CheckConstraint(
            "(protocol = 'icmp' AND port_from IS NULL AND port_to IS NULL) OR "
            "(protocol IN ('tcp','udp') AND port_from IS NOT NULL AND port_to IS NOT NULL AND port_from BETWEEN 1 AND 65535 "
            "AND port_to BETWEEN port_from AND 65535)"
        ),
    )


class ConnectionPlan(Tenant, Base):
    __tablename__ = "connection_plans"
    device_id: Mapped[str] = mapped_column(String(36))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    revision: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), default="provisioning")
    selected_configurations: Mapped[list[str]] = mapped_column(JSON)
    local_subnets: Mapped[list[str]] = mapped_column(JSON)
    candidate: Mapped[dict[str, Any]] = mapped_column(JSON)
    previous_plan_id: Mapped[str | None] = mapped_column(String(36))
    worker_requirements: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    rollback_requirements: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    grant_deadline: Mapped[float | None] = mapped_column(Float)
    lease_until: Mapped[float] = mapped_column(Float)
    provisioning_deadline: Mapped[float] = mapped_column(Float)
    enforcement_deadline: Mapped[float | None] = mapped_column(Float)
    error_code: Mapped[str | None] = mapped_column(String(64))
    is_safe: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (
        tenant_key(),
        tenant_reference("device_id", "devices"),
        tenant_reference("previous_plan_id", "connection_plans"),
        ForeignKeyConstraint(
            ["user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
        ),
        UniqueConstraint("organization_id", "device_id", "revision"),
        Index("ix_connection_plans_active", "organization_id", "device_id", "status"),
    )


class WorkerSnapshot(Tenant, Base):
    __tablename__ = "worker_snapshots"
    worker_id: Mapped[str] = mapped_column(String(36))
    revision: Mapped[int] = mapped_column(Integer)
    semantic_hash: Mapped[str] = mapped_column(String(64))
    state: Mapped[dict[str, Any]] = mapped_column(JSON)
    delivered_at: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (
        tenant_key(),
        tenant_reference("worker_id", "workers"),
        UniqueConstraint("organization_id", "worker_id", "revision"),
    )


class AuditEvent(Tenant, Base):
    __tablename__ = "audit_events"
    actor_user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id"))
    actor_worker_id: Mapped[str | None] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(64))
    object_type: Mapped[str] = mapped_column(String(32))
    object_id: Mapped[str | None] = mapped_column(String(36))
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    __table_args__ = (
        tenant_key(),
        tenant_reference("actor_worker_id", "workers"),
        ForeignKeyConstraint(
            ["actor_user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
            name="fk_audit_actor_membership",
        ),
    )


class LauncherRegistry(Base):
    __tablename__ = "launcher_registry"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    lock_version: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (CheckConstraint("id = 1", name="ck_launcher_registry_singleton"),)


class LauncherDefaultAdmin(Base):
    __tablename__ = "launcher_default_admins"
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    mfa_setup_file: Mapped[str | None] = mapped_column(Text)
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
            name="fk_launcher_admin_membership",
        ),
    )


class LauncherWorker(Tenant, Base):
    __tablename__ = "launcher_workers"
    instance_id: Mapped[str] = mapped_column(String(36), unique=True)
    name: Mapped[str] = mapped_column(String(80))
    worker_id: Mapped[str | None] = mapped_column(String(36), unique=True)
    vpn_id: Mapped[str | None] = mapped_column(String(36), unique=True)
    registration_token_id: Mapped[str | None] = mapped_column(String(36), unique=True)
    __table_args__ = (
        tenant_key(),
        tenant_reference("worker_id", "workers"),
        tenant_reference("registration_token_id", "worker_registration_tokens"),
        ForeignKeyConstraint(
            ["vpn_id", "worker_id", "organization_id"],
            ["vpns.id", "vpns.worker_id", "vpns.organization_id"],
            name="fk_launcher_gateway_worker",
        ),
        CheckConstraint(
            "vpn_id IS NULL OR worker_id IS NOT NULL", name="ck_launcher_gateway_requires_worker"
        ),
    )

import ipaddress
import time
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import ValidationError
from sqlalchemy import delete, func, or_, select, update

from .crypto import random_token, timestamp, token_hash
from .db import lock_organization
from .errors import Problem, forbidden, missing
from .identity import DB, Administrator, Reader, Writer
from .models import (
    VPN,
    AuditEvent,
    Configuration,
    ConfigurationResource,
    ConnectionPlan,
    Device,
    DeviceKey,
    Grant,
    Group,
    GroupMember,
    IPAllocation,
    MailMessage,
    Membership,
    Organization,
    Policy,
    Resource,
    User,
    Worker,
    WorkerCredential,
    WorkerRegistrationToken,
)
from .planner import invalidate_plans, reconcile_workers
from .records import (
    audit,
    catalog_record,
    public_record,
    tenant_object,
    traffic_plan_current,
    user_public,
)
from .schemas import (
    MAX_ACTIVITY_DEVICES,
    MAX_ACTIVITY_PLANS,
    MAX_ACTIVITY_VPNS,
    MAX_TRAFFIC_PEERS,
    AdminUser,
    AuditPublic,
    ConfigurationCreate,
    ConfigurationPatch,
    ConfigurationPublic,
    DevicePatch,
    DevicePublic,
    GrantCreate,
    GrantPatch,
    GrantPublic,
    GroupCreate,
    GroupPatch,
    GroupPublic,
    Items,
    KeyRotate,
    MembershipPatch,
    NetworkActivity,
    PolicyCreate,
    PolicyPatch,
    PolicyPublic,
    ResourceCreate,
    ResourcePatch,
    ResourcePublic,
    TrafficSampleWithReceivedAt,
    VPNCreate,
    VPNPatch,
    VPNPublic,
    WorkerPatch,
    WorkerPublic,
    WorkerTokenCreate,
    WorkerTokenResult,
)

router = APIRouter(prefix="/api/v1/admin", tags=["administration"])
LIMIT = Annotated[int, Query(ge=1, le=1000)]
ACTIVITY_LIMIT = Annotated[int, Query(ge=1, le=MAX_ACTIVITY_DEVICES)]


def change(session, request, principal, record, action: str, *, access: bool = False):
    if access:
        organization = session.get(Organization, principal.organization_id)
        organization.policy_revision += 1
        session.flush()
        invalidate_plans(session, request.app.state.runtime, principal.organization_id)
    audit(
        session,
        principal.organization_id,
        action,
        record.__tablename__,
        record.id,
        user_id=principal.user.id,
    )
    session.flush()
    return catalog_record(session, record)


def allocate(session, device: Device) -> None:
    if device.tunnel_address:
        return
    pool = ipaddress.ip_network(session.get(Organization, device.organization_id).client_pool)
    allocated = set(
        session.scalars(
            select(IPAllocation.address).where(
                IPAllocation.organization_id == device.organization_id
            )
        )
    )
    for address in pool.hosts():
        # Keep the first address reserved for future organization tooling.
        if address == pool.network_address + 1:
            continue
        candidate = f"{address}/32"
        if candidate not in allocated:
            device.tunnel_address = candidate
            session.add(
                IPAllocation(
                    organization_id=device.organization_id, device_id=device.id, address=candidate
                )
            )
            return
    raise Problem(
        409, "address_pool_exhausted", "The organization client address pool is exhausted."
    )


def rotate_device(session, request, principal, device: Device, key: str) -> dict:
    if device.status != "approved":
        raise Problem(
            409, "device_not_approved", "Only approved devices can rotate their identity."
        )
    if device.public_key == key:
        raise Problem(409, "key_unchanged", "Rotation requires a new locally generated public key.")
    if session.scalar(
        select(DeviceKey.id).where(
            DeviceKey.organization_id == principal.organization_id, DeviceKey.public_key == key
        )
    ):
        raise Problem(409, "key_unavailable", "This public identity cannot be reused.")
    session.execute(
        update(DeviceKey)
        .where(
            DeviceKey.organization_id == principal.organization_id,
            DeviceKey.device_id == device.id,
            DeviceKey.revoked_at.is_(None),
        )
        .values(revoked_at=time.time())
    )
    device.public_key = key
    device.traffic_sample = None
    session.add(
        DeviceKey(organization_id=principal.organization_id, device_id=device.id, public_key=key)
    )
    return change(session, request, principal, device, "device.key_rotated", access=True)


def subject_values(session, organization_id: str, body) -> dict:
    object_id = str(body.subject_id)
    if body.subject_type == "user":
        if (
            session.scalar(
                select(Membership.id).where(
                    Membership.organization_id == organization_id, Membership.user_id == object_id
                )
            )
            is None
        ):
            raise missing()
    else:
        tenant_object(
            session, Group if body.subject_type == "group" else Device, object_id, organization_id
        )
    return {
        "subject_type": body.subject_type,
        "subject_id": object_id,
        "subject_user_id": object_id if body.subject_type == "user" else None,
        "subject_group_id": object_id if body.subject_type == "group" else None,
        "subject_device_id": object_id if body.subject_type == "device" else None,
    }


def validate_vpn_networks(
    session, runtime, organization_id: str, server_address: str, endpoint: str
) -> None:
    organization = session.get(Organization, organization_id)
    forbidden_networks = [
        ipaddress.ip_network(organization.client_pool),
        *(ipaddress.ip_network(item) for item in runtime.settings.management_networks),
    ]
    addresses = [ipaddress.ip_network(server_address)]
    try:
        addresses.append(ipaddress.ip_network(endpoint.rsplit(":", 1)[0]))
    except ValueError:
        pass
    resources = list(
        session.scalars(
            select(Resource.destination).where(
                Resource.organization_id == organization_id, Resource.status == "active"
            )
        )
    )
    forbidden_networks.extend(ipaddress.ip_network(item) for item in resources)
    if any(address.overlaps(network) for address in addresses for network in forbidden_networks):
        raise Problem(
            422,
            "gateway_network_overlap",
            "Gateway metadata overlaps a reserved or managed resource network.",
        )


def validate_resource_network(session, runtime, organization_id: str, destination: str) -> None:
    organization = session.get(Organization, organization_id)
    routes = [("resource", destination)]
    from .planner import network_conflicts

    gateways = list(
        session.scalars(
            select(VPN).where(VPN.organization_id == organization_id, VPN.status == "active")
        )
    )
    if network_conflicts(runtime, organization, routes, [], gateways):
        raise Problem(
            422,
            "reserved_network_overlap",
            "Resources cannot overlap client, gateway, or management networks.",
        )


def replace_resources(session, configuration: Configuration, resource_ids: list[UUID]) -> None:
    resource_ids = sorted(set(str(item) for item in resource_ids))
    for resource_id in resource_ids:
        resource = tenant_object(session, Resource, resource_id, configuration.organization_id)
        if resource.vpn_id != configuration.vpn_id or resource.status != "active":
            raise Problem(
                422,
                "resource_vpn_mismatch",
                "All resources must be active in the configuration's VPN.",
            )
    session.execute(
        delete(ConfigurationResource).where(
            ConfigurationResource.organization_id == configuration.organization_id,
            ConfigurationResource.configuration_id == configuration.id,
        )
    )
    session.add_all(
        ConfigurationResource(
            organization_id=configuration.organization_id,
            configuration_id=configuration.id,
            resource_id=resource_id,
            vpn_id=configuration.vpn_id,
        )
        for resource_id in resource_ids
    )


@router.get("/users", response_model=Items[AdminUser])
def users(principal: Reader, session: DB, limit: LIMIT = 1000):
    rows = session.execute(
        select(Membership, User)
        .join(User, Membership.user_id == User.id)
        .where(Membership.organization_id == principal.organization_id)
        .order_by(Membership.created_at, Membership.id)
        .limit(limit)
    )
    return {
        "items": [
            {
                **public_record(membership),
                **{key: value for key, value in user_public(user).items() if key != "id"},
            }
            for membership, user in rows
        ]
    }


@router.patch("/users/{object_id}", response_model=AdminUser)
def patch_user(
    object_id: UUID, body: MembershipPatch, request: Request, principal: Administrator, session: DB
):
    lock_organization(session, principal.organization_id)
    membership = tenant_object(session, Membership, str(object_id), principal.organization_id)
    user = session.get(User, membership.user_id)
    if body.role is not None and principal.membership.role != "owner":
        raise forbidden()
    if membership.role == "owner" and principal.membership.role != "owner":
        raise forbidden()
    if body.status == "approved" and user.email_verified_at is None:
        raise Problem(
            409, "email_verification_required", "Membership approval requires verified email."
        )
    if membership.role == "owner" and (
        body.role not in (None, "owner") or body.status in {"denied", "suspended"}
    ):
        owners = session.scalar(
            select(func.count())
            .select_from(Membership)
            .where(
                Membership.organization_id == principal.organization_id,
                Membership.role == "owner",
                Membership.status == "approved",
            )
        )
        if owners <= 1:
            raise Problem(
                409, "last_owner", "The last approved organization owner cannot be removed."
            )
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(membership, field, value)
    result = change(session, request, principal, membership, "membership.updated", access=True)
    return {**result, **{key: value for key, value in user_public(user).items() if key != "id"}}


@router.post("/groups", response_model=GroupPublic, status_code=201)
def create_group(body: GroupCreate, request: Request, principal: Writer, session: DB):
    lock_organization(session, principal.organization_id)
    group = Group(organization_id=principal.organization_id, name=body.name)
    session.add(group)
    session.flush()
    return change(session, request, principal, group, "group.created")


@router.patch("/groups/{object_id}", response_model=GroupPublic)
def patch_group(
    object_id: UUID, body: GroupPatch, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    group = tenant_object(session, Group, str(object_id), principal.organization_id)
    if body.user_ids is not None:
        user_ids = sorted(set(str(item) for item in body.user_ids))
        for user_id in user_ids:
            if (
                session.scalar(
                    select(Membership.id).where(
                        Membership.organization_id == principal.organization_id,
                        Membership.user_id == user_id,
                    )
                )
                is None
            ):
                raise missing()
        session.execute(
            delete(GroupMember).where(
                GroupMember.organization_id == principal.organization_id,
                GroupMember.group_id == group.id,
            )
        )
        session.add_all(
            GroupMember(
                organization_id=principal.organization_id, group_id=group.id, user_id=user_id
            )
            for user_id in user_ids
        )
    if body.name is not None:
        group.name = body.name
    if body.status is not None:
        group.status = body.status
    return change(
        session,
        request,
        principal,
        group,
        "group.updated",
        access="user_ids" in body.model_fields_set or "status" in body.model_fields_set,
    )


@router.patch("/devices/{object_id}", response_model=DevicePublic)
def patch_device(
    object_id: UUID, body: DevicePatch, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    device = tenant_object(session, Device, str(object_id), principal.organization_id)
    if device.status == "revoked" and body.status == "approved":
        raise Problem(
            409, "device_revoked", "A revoked identity must be re-enrolled with a new key."
        )
    if body.status == "approved":
        membership = session.scalar(
            select(Membership).where(
                Membership.organization_id == principal.organization_id,
                Membership.user_id == device.user_id,
            )
        )
        if membership.status != "approved":
            raise Problem(
                409, "membership_pending", "The device owner must have approved membership."
            )
        allocate(session, device)
    if body.name is not None:
        device.name = body.name
    if body.status is not None:
        device.status = body.status
    if body.status == "revoked":
        device.traffic_sample = None
        session.execute(
            update(DeviceKey)
            .where(
                DeviceKey.organization_id == principal.organization_id,
                DeviceKey.device_id == device.id,
                DeviceKey.revoked_at.is_(None),
            )
            .values(revoked_at=time.time())
        )
    return change(
        session, request, principal, device, "device.updated", access=body.status is not None
    )


@router.post("/devices/{object_id}/rotate-key", response_model=DevicePublic)
def admin_rotate_key(
    object_id: UUID, body: KeyRotate, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    return rotate_device(
        session,
        request,
        principal,
        tenant_object(session, Device, str(object_id), principal.organization_id),
        body.public_key,
    )


@router.post("/worker-registration-tokens", response_model=WorkerTokenResult, status_code=201)
def worker_token(body: WorkerTokenCreate, request: Request, principal: Administrator, session: DB):
    lock_organization(session, principal.organization_id)
    token = random_token()
    expires = time.time() + body.ttl_seconds
    record = WorkerRegistrationToken(
        organization_id=principal.organization_id,
        name=body.name,
        token_hash=token_hash(token),
        expires_at=expires,
        issued_by=principal.user.id,
    )
    session.add(record)
    session.flush()
    audit(
        session,
        principal.organization_id,
        "worker.token_issued",
        "worker_registration_token",
        record.id,
        user_id=principal.user.id,
    )
    return {
        "token": token,
        "expires_at": timestamp(expires),
        "organization_id": principal.organization_id,
    }


@router.patch("/workers/{object_id}", response_model=WorkerPublic)
def patch_worker(
    object_id: UUID, body: WorkerPatch, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    worker = tenant_object(session, Worker, str(object_id), principal.organization_id)
    if body.name is not None:
        worker.name = body.name
    if body.status == "revoked":
        worker.status = "revoked"
        worker.enforcement_deadline = worker.last_offered_lease_until
        session.execute(
            update(WorkerCredential)
            .where(
                WorkerCredential.organization_id == principal.organization_id,
                WorkerCredential.worker_id == worker.id,
            )
            .values(status="revoked", revoked_at=time.time())
        )
    result = change(
        session, request, principal, worker, "worker.updated", access=body.status is not None
    )
    return result


@router.post("/vpns", response_model=VPNPublic, status_code=201)
def create_vpn(body: VPNCreate, request: Request, principal: Writer, session: DB):
    lock_organization(session, principal.organization_id)
    worker = tenant_object(session, Worker, str(body.worker_id), principal.organization_id)
    if worker.status != "active":
        raise missing()
    validate_vpn_networks(
        session,
        request.app.state.runtime,
        principal.organization_id,
        body.server_address,
        body.endpoint,
    )
    data = body.model_dump(mode="json")
    vpn = VPN(organization_id=principal.organization_id, **data)
    session.add(vpn)
    session.flush()
    reconcile_workers(session, request.app.state.runtime, principal.organization_id)
    return change(session, request, principal, vpn, "vpn.created")


@router.patch("/vpns/{object_id}", response_model=VPNPublic)
def patch_vpn(object_id: UUID, body: VPNPatch, request: Request, principal: Writer, session: DB):
    lock_organization(session, principal.organization_id)
    vpn = tenant_object(session, VPN, str(object_id), principal.organization_id)
    if body.endpoint is not None:
        validate_vpn_networks(
            session,
            request.app.state.runtime,
            principal.organization_id,
            vpn.server_address,
            body.endpoint,
        )
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(vpn, field, value)
    return change(
        session,
        request,
        principal,
        vpn,
        "vpn.updated",
        access="endpoint" in body.model_fields_set or "status" in body.model_fields_set,
    )


@router.post("/resources", response_model=ResourcePublic, status_code=201)
def create_resource(body: ResourceCreate, request: Request, principal: Writer, session: DB):
    lock_organization(session, principal.organization_id)
    vpn = tenant_object(session, VPN, str(body.vpn_id), principal.organization_id)
    if vpn.status != "active":
        raise missing()
    validate_resource_network(
        session, request.app.state.runtime, principal.organization_id, body.destination
    )
    resource = Resource(organization_id=principal.organization_id, **body.model_dump(mode="json"))
    session.add(resource)
    session.flush()
    return change(session, request, principal, resource, "resource.created")


@router.patch("/resources/{object_id}", response_model=ResourcePublic)
def patch_resource(
    object_id: UUID, body: ResourcePatch, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    resource = tenant_object(session, Resource, str(object_id), principal.organization_id)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(resource, field, value)
    return change(
        session,
        request,
        principal,
        resource,
        "resource.updated",
        access="status" in body.model_fields_set,
    )


@router.post("/configurations", response_model=ConfigurationPublic, status_code=201)
def create_configuration(
    body: ConfigurationCreate, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    vpn = tenant_object(session, VPN, str(body.vpn_id), principal.organization_id)
    if vpn.status != "active":
        raise missing()
    configuration = Configuration(
        organization_id=principal.organization_id, name=body.name, vpn_id=vpn.id
    )
    session.add(configuration)
    session.flush()
    replace_resources(session, configuration, body.resource_ids)
    return change(session, request, principal, configuration, "configuration.created")


@router.patch("/configurations/{object_id}", response_model=ConfigurationPublic)
def patch_configuration(
    object_id: UUID, body: ConfigurationPatch, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    configuration = tenant_object(session, Configuration, str(object_id), principal.organization_id)
    if body.resource_ids is not None:
        replace_resources(session, configuration, body.resource_ids)
    for field, value in body.model_dump(exclude_unset=True, exclude={"resource_ids"}).items():
        setattr(configuration, field, value)
    return change(
        session,
        request,
        principal,
        configuration,
        "configuration.updated",
        access="resource_ids" in body.model_fields_set or "status" in body.model_fields_set,
    )


@router.post("/grants", response_model=GrantPublic, status_code=201)
def create_grant(body: GrantCreate, request: Request, principal: Writer, session: DB):
    lock_organization(session, principal.organization_id)
    configuration = tenant_object(
        session, Configuration, str(body.configuration_id), principal.organization_id
    )
    if configuration.status != "active":
        raise missing()
    if body.valid_until is not None and body.valid_until.timestamp() <= time.time():
        raise Problem(422, "grant_expired", "New grants must not already be expired.")
    grant = Grant(
        organization_id=principal.organization_id,
        configuration_id=configuration.id,
        valid_from=body.valid_from.timestamp() if body.valid_from else None,
        valid_until=body.valid_until.timestamp() if body.valid_until else None,
        **subject_values(session, principal.organization_id, body),
    )
    session.add(grant)
    session.flush()
    return change(session, request, principal, grant, "grant.created", access=True)


@router.patch("/grants/{object_id}", response_model=GrantPublic)
def patch_grant(
    object_id: UUID, body: GrantPatch, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    grant = tenant_object(session, Grant, str(object_id), principal.organization_id)
    grant.status = body.status
    return change(session, request, principal, grant, "grant.revoked", access=True)


@router.post("/policies", response_model=PolicyPublic, status_code=201)
def create_policy(body: PolicyCreate, request: Request, principal: Writer, session: DB):
    lock_organization(session, principal.organization_id)
    resource = tenant_object(session, Resource, str(body.resource_id), principal.organization_id)
    if resource.status != "active":
        raise Problem(409, "resource_disabled", "New policies require an active resource parent.")
    if body.protocol != resource.protocol or (
        body.protocol != "icmp"
        and (body.port_from < resource.port_from or body.port_to > resource.port_to)
    ):
        raise Problem(
            422,
            "policy_scope_invalid",
            "Policy scope must be contained in its resource protocol and port range.",
        )
    policy = Policy(
        organization_id=principal.organization_id,
        resource_id=resource.id,
        action=body.action,
        protocol=body.protocol,
        port_from=body.port_from,
        port_to=body.port_to,
        **subject_values(session, principal.organization_id, body),
    )
    session.add(policy)
    session.flush()
    return change(session, request, principal, policy, "policy.created", access=True)


@router.patch("/policies/{object_id}", response_model=PolicyPublic)
def patch_policy(
    object_id: UUID, body: PolicyPatch, request: Request, principal: Writer, session: DB
):
    lock_organization(session, principal.organization_id)
    policy = tenant_object(session, Policy, str(object_id), principal.organization_id)
    if (
        body.status == "active"
        and tenant_object(session, Resource, policy.resource_id, principal.organization_id).status
        != "active"
    ):
        raise Problem(
            409, "resource_disabled", "Policy reactivation requires an active resource parent."
        )
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(policy, field, value)
    return change(session, request, principal, policy, "policy.updated", access=True)


@router.get("/audit-events", response_model=Items[AuditPublic])
def audit_events(principal: Reader, session: DB, limit: LIMIT = 1000):
    records = session.scalars(
        select(AuditEvent)
        .where(AuditEvent.organization_id == principal.organization_id)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id)
        .limit(limit)
    )
    return {"items": [public_record(record) for record in records]}


@router.get("/overview")
def overview(request: Request, principal: Reader, session: DB):
    models = {
        "users": Membership,
        "groups": Group,
        "devices": Device,
        "workers": Worker,
        "vpns": VPN,
        "configurations": Configuration,
        "resources": Resource,
        "grants": Grant,
        "policies": Policy,
    }
    counts = {
        name: session.scalar(
            select(func.count())
            .select_from(model)
            .where(model.organization_id == principal.organization_id)
        )
        for name, model in models.items()
    }
    return {
        "counts": counts,
        "pending_memberships": session.scalar(
            select(func.count())
            .select_from(Membership)
            .where(
                Membership.organization_id == principal.organization_id,
                Membership.status == "pending",
            )
        ),
        "pending_devices": session.scalar(
            select(func.count())
            .select_from(Device)
            .where(Device.organization_id == principal.organization_id, Device.status == "pending")
        ),
        "workers_pending": session.scalar(
            select(func.count())
            .select_from(Worker)
            .where(
                Worker.organization_id == principal.organization_id,
                Worker.desired_revision > Worker.applied_revision,
            )
        ),
        "plans_pending": session.scalar(
            select(func.count())
            .select_from(ConnectionPlan)
            .where(
                ConnectionPlan.organization_id == principal.organization_id,
                ConnectionPlan.status.in_(
                    ["provisioning", "rollback_pending", "revocation_pending", "disconnecting"]
                ),
            )
        ),
        "reachability": "unchecked",
    }


@router.get("/network-activity", response_model=NetworkActivity)
def network_activity(principal: Reader, session: DB, limit: ACTIVITY_LIMIT = 100):
    now = time.time()
    organization_id = principal.organization_id
    device_rows = list(
        session.execute(
            select(Device, Membership.status, User.email_verified_at)
            .join(
                Membership,
                (Membership.user_id == Device.user_id)
                & (Membership.organization_id == Device.organization_id),
            )
            .join(User, User.id == Device.user_id)
            .where(Device.organization_id == organization_id)
            .order_by(Device.last_seen_at.desc().nulls_last(), Device.created_at.desc(), Device.id)
            .limit(limit + 1)
        )
    )
    truncated = len(device_rows) > limit
    device_rows = device_rows[:limit]
    device_ids = [device.id for device, _, _ in device_rows]
    scope = (
        ConnectionPlan.organization_id == organization_id,
        ConnectionPlan.device_id.in_(device_ids),
    )
    latest = (
        select(ConnectionPlan.device_id, func.max(ConnectionPlan.revision).label("revision"))
        .where(*scope)
        .group_by(ConnectionPlan.device_id)
        .subquery()
    )
    safe = (
        select(ConnectionPlan.device_id, func.max(ConnectionPlan.revision).label("revision"))
        .where(
            *scope,
            ConnectionPlan.status == "ready",
            ConnectionPlan.is_safe.is_(True),
            ConnectionPlan.lease_until > now,
            or_(ConnectionPlan.grant_deadline.is_(None), ConnectionPlan.grant_deadline > now),
        )
        .group_by(ConnectionPlan.device_id)
        .subquery()
    )
    gateway_columns = [
        expression.label(f"{field}_{index}")
        for index in range(MAX_TRAFFIC_PEERS)
        for field, expression in (
            ("vpn", ConnectionPlan.candidate["gateways"][index]["vpn_id"].as_string()),
            ("worker", ConnectionPlan.candidate["gateways"][index]["worker_id"].as_string()),
        )
    ]
    plans = list(
        session.execute(
            select(
                ConnectionPlan.id,
                ConnectionPlan.device_id,
                ConnectionPlan.user_id,
                ConnectionPlan.revision,
                ConnectionPlan.status,
                ConnectionPlan.is_safe,
                ConnectionPlan.lease_until,
                ConnectionPlan.grant_deadline,
                ConnectionPlan.selected_configurations,
                ConnectionPlan.previous_plan_id,
                ConnectionPlan.candidate["gateways"][MAX_TRAFFIC_PEERS]["vpn_id"]
                .as_string()
                .is_not(None)
                .label("gateway_overflow"),
                *gateway_columns,
            )
            .join(latest, ConnectionPlan.device_id == latest.c.device_id)
            .outerjoin(safe, ConnectionPlan.device_id == safe.c.device_id)
            .join(
                Device,
                (Device.id == ConnectionPlan.device_id)
                & (Device.organization_id == ConnectionPlan.organization_id)
                & (Device.user_id == ConnectionPlan.user_id),
            )
            .where(
                *scope,
                or_(
                    ConnectionPlan.revision == latest.c.revision,
                    ConnectionPlan.revision == safe.c.revision,
                ),
            )
            .order_by(ConnectionPlan.device_id, ConnectionPlan.revision.desc())
            .limit(MAX_ACTIVITY_PLANS)
        )
    )
    gateway_ids = {}
    selections = {}
    for plan in plans:
        truncated |= plan.gateway_overflow
        gateway_ids[plan.id] = {}
        for index in range(MAX_TRAFFIC_PEERS):
            vpn_id, worker_id = getattr(plan, f"vpn_{index}"), getattr(plan, f"worker_{index}")
            if all(isinstance(item, str) and len(item) == 36 for item in (vpn_id, worker_id)):
                try:
                    gateway_ids[plan.id][str(UUID(vpn_id))] = str(UUID(worker_id))
                except ValueError:
                    continue
        selected = plan.selected_configurations
        selected = selected if isinstance(selected, list) else []
        truncated |= len(selected) > 64
        selections[plan.id] = []
        for item in selected[:64]:
            if isinstance(item, str) and len(item) == 36:
                try:
                    selections[plan.id].append(str(UUID(item)))
                except ValueError:
                    continue
    vpn_ids = {vpn_id for references in gateway_ids.values() for vpn_id in references}
    vpn_rows = list(
        session.execute(
            select(
                VPN.id,
                VPN.name,
                VPN.worker_id,
                VPN.status,
                VPN.country_code,
                VPN.city,
                Worker.status.label("worker_status"),
            )
            .join(Worker, Worker.id == VPN.worker_id)
            .where(
                VPN.organization_id == organization_id,
                Worker.organization_id == organization_id,
                VPN.id.in_(vpn_ids),
            )
            .order_by(VPN.id)
            .limit(MAX_ACTIVITY_VPNS + 1)
        )
    )
    truncated |= len(vpn_rows) > MAX_ACTIVITY_VPNS
    vpn_rows = vpn_rows[:MAX_ACTIVITY_VPNS]
    vpns = {vpn.id: vpn for vpn in vpn_rows}
    configuration_ids = set().union(*(set(items) for items in selections.values()))
    configurations = set(
        session.scalars(
            select(Configuration.id).where(
                Configuration.organization_id == organization_id,
                Configuration.id.in_(configuration_ids),
            )
        )
    )
    public_plans = []
    included = {plan.id: plan for plan in plans}
    for plan in plans:
        previous = included.get(plan.previous_plan_id)
        references = gateway_ids[plan.id]
        public_plans.append(
            {
                "id": plan.id,
                "device_id": plan.device_id,
                "revision": plan.revision,
                "status": plan.status,
                "is_safe": plan.is_safe,
                "lease_until": timestamp(plan.lease_until)
                if plan.lease_until is not None
                else None,
                "selected_configurations": sorted(set(selections[plan.id]) & configurations),
                "vpn_ids": sorted(
                    vpn_id
                    for vpn_id, worker_id in references.items()
                    if vpn_id in vpns and vpns[vpn_id].worker_id == worker_id
                ),
                "previous_plan_id": (
                    previous.id
                    if previous is not None and previous.device_id == plan.device_id
                    else None
                ),
            }
        )
    public_plan_ids = {plan["id"]: set(plan["vpn_ids"]) for plan in public_plans}
    public_devices = []
    for device, membership_status, verified_at in device_rows:
        traffic = None
        try:
            sample = TrafficSampleWithReceivedAt.model_validate(device.traffic_sample)
        except ValidationError:
            sample = None
        if sample is not None:
            plan = included.get(str(sample.plan_id))
            peers = {str(peer.vpn_id) for peer in sample.peers}
            if (
                device.status == "approved"
                and membership_status == "approved"
                and verified_at is not None
                and device.diagnostic_state
                not in {"simulation", "disconnected", "authorization_expired"}
                and sample.recent_at(now)
                and plan is not None
                and plan.device_id == device.id
                and plan.user_id == device.user_id
                and traffic_plan_current(plan, now)
                and peers <= public_plan_ids[plan.id]
                and all(
                    vpns[vpn_id].status == "active" and vpns[vpn_id].worker_status == "active"
                    for vpn_id in peers
                )
            ):
                traffic = sample
        public_devices.append(
            {
                "id": device.id,
                "name": device.name,
                "platform": device.platform,
                "status": device.status,
                "last_seen_at": timestamp(device.last_seen_at)
                if device.last_seen_at is not None
                else None,
                "reported_state": device.diagnostic_state,
                "traffic": traffic,
            }
        )
    return {
        "schema_version": 1,
        "generated_at": timestamp(now),
        "poll_after_seconds": 10,
        "traffic_source": "device_wireguard",
        "reachability": "unchecked",
        "truncated": truncated,
        "devices": public_devices,
        "vpns": [
            {
                field: getattr(vpn, field)
                for field in ("id", "name", "worker_id", "status", "country_code", "city")
            }
            for vpn in vpn_rows
        ],
        "plans": public_plans,
    }


@router.get("/mail-outbox")
def outbox(request: Request, principal: Administrator, session: DB):
    runtime = request.app.state.runtime
    if runtime.settings.environment != "development":
        raise missing()
    rows = session.scalars(
        select(MailMessage)
        .where(
            MailMessage.organization_id == principal.organization_id,
            MailMessage.expires_at > time.time(),
        )
        .order_by(MailMessage.created_at.desc())
        .limit(100)
    )
    return {
        "items": [
            {
                "id": row.id,
                "recipient": row.recipient,
                "token": runtime.keys.unseal(row.encrypted_token),
                "expires_at": timestamp(row.expires_at),
            }
            for row in rows
            if row.encrypted_token
        ]
    }


def collection(model, output):
    def handler(principal: Reader, session: DB, limit: LIMIT = 1000):
        rows = session.scalars(
            select(model)
            .where(model.organization_id == principal.organization_id)
            .order_by(model.created_at, model.id)
            .limit(limit)
        )
        return {"items": [catalog_record(session, row) for row in rows]}

    router.add_api_route(
        f"/{model.__tablename__.replace('_', '-')}",
        handler,
        methods=["GET"],
        response_model=Items[output],
        name=f"list_{model.__tablename__}",
    )


for _model, _output in [
    (Group, GroupPublic),
    (Device, DevicePublic),
    (Worker, WorkerPublic),
    (VPN, VPNPublic),
    (Configuration, ConfigurationPublic),
    (Resource, ResourcePublic),
    (Grant, GrantPublic),
    (Policy, PolicyPublic),
]:
    collection(_model, _output)


def soft_delete(model, output):
    def handler(object_id: UUID, request: Request, principal: Writer, session: DB):
        lock_organization(session, principal.organization_id)
        record = tenant_object(session, model, str(object_id), principal.organization_id)
        record.status = "revoked" if model is Grant else "disabled"
        return change(
            session, request, principal, record, f"{model.__tablename__}.disabled", access=True
        )

    router.add_api_route(
        f"/{model.__tablename__}/{{object_id}}",
        handler,
        methods=["DELETE"],
        response_model=output,
        name=f"delete_{model.__tablename__}",
    )


for _model, _output in [
    (Group, GroupPublic),
    (VPN, VPNPublic),
    (Configuration, ConfigurationPublic),
    (Resource, ResourcePublic),
    (Grant, GrantPublic),
    (Policy, PolicyPublic),
]:
    soft_delete(_model, _output)

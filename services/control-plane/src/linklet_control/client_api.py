import time
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Body, Request
from pydantic import ValidationError
from sqlalchemy import select

from .admin import rotate_device
from .db import lock_organization
from .errors import Problem, missing
from .identity import DB, Approved
from .models import (
    VPN,
    Configuration,
    ConfigurationResource,
    ConnectionPlan,
    Device,
    DeviceKey,
    Resource,
    Worker,
)
from .planner import active_grants, compile_selection, create_plan, maintenance, plan_result
from .records import audit, plan_gateway_ids, public_record, tenant_object, traffic_plan_current
from .schemas import (
    AuthorizedCatalog,
    ClientHeartbeat,
    DeviceCreate,
    DevicePublic,
    Empty,
    Items,
    KeyRotate,
    PlanCreate,
    PlanResult,
    Selection,
    TrafficSampleWithReceivedAt,
    ValidationResult,
)

router = APIRouter(prefix="/api/v1", tags=["desktop clients"])


def owned_device(session, principal, device_id: str, *, approval: bool = False) -> Device:
    device = tenant_object(session, Device, device_id, principal.organization_id)
    if device.user_id != principal.user.id:
        raise missing()
    if approval and device.status != "approved":
        raise Problem(403, "device_approval_required", "Device approval is required.")
    return device


@router.post("/devices", response_model=DevicePublic, status_code=201)
def enroll_device(body: DeviceCreate, request: Request, principal: Approved, session: DB):
    lock_organization(session, principal.organization_id)
    if session.scalar(
        select(DeviceKey.id).where(
            DeviceKey.organization_id == principal.organization_id,
            DeviceKey.public_key == body.public_key,
        )
    ):
        raise Problem(409, "key_unavailable", "This public identity cannot be reused.")
    device = Device(
        organization_id=principal.organization_id, user_id=principal.user.id, **body.model_dump()
    )
    session.add(device)
    session.flush()
    session.add(
        DeviceKey(
            organization_id=principal.organization_id,
            device_id=device.id,
            public_key=device.public_key,
        )
    )
    audit(
        session,
        principal.organization_id,
        "device.enrolled",
        "device",
        device.id,
        user_id=principal.user.id,
    )
    return public_record(device)


@router.get("/devices", response_model=Items[DevicePublic])
def devices(principal: Approved, session: DB):
    rows = session.scalars(
        select(Device)
        .where(
            Device.organization_id == principal.organization_id, Device.user_id == principal.user.id
        )
        .order_by(Device.created_at, Device.id)
        .limit(1000)
    )
    return {"items": [public_record(device) for device in rows]}


@router.post("/devices/{device_id}/rotate-key", response_model=DevicePublic)
def rotate_key(
    device_id: UUID, body: KeyRotate, request: Request, principal: Approved, session: DB
):
    lock_organization(session, principal.organization_id)
    return rotate_device(
        session,
        request,
        principal,
        owned_device(session, principal, str(device_id)),
        body.public_key,
    )


@router.get("/catalog", response_model=AuthorizedCatalog)
def catalog(device_id: UUID, request: Request, principal: Approved, session: DB):
    device = owned_device(session, principal, str(device_id), approval=True)
    granted = {
        grant.configuration_id
        for grant in active_grants(
            session, principal.organization_id, principal.user.id, device.id, time.time()
        )
    }
    vpns = {}
    for configuration in session.scalars(
        select(Configuration)
        .where(
            Configuration.organization_id == principal.organization_id,
            Configuration.status == "active",
            Configuration.id.in_(granted),
        )
        .order_by(Configuration.id)
    ):
        vpn = tenant_object(session, VPN, configuration.vpn_id, principal.organization_id)
        worker = tenant_object(session, Worker, vpn.worker_id, principal.organization_id)
        if vpn.status != "active" or worker.status != "active":
            continue
        resources = list(
            session.scalars(
                select(Resource)
                .join(ConfigurationResource, Resource.id == ConfigurationResource.resource_id)
                .where(
                    ConfigurationResource.organization_id == principal.organization_id,
                    ConfigurationResource.configuration_id == configuration.id,
                    Resource.organization_id == principal.organization_id,
                    Resource.status == "active",
                )
                .order_by(Resource.id)
            )
        )
        if not resources:
            continue
        entry = vpns.setdefault(
            vpn.id,
            {
                "id": vpn.id,
                "name": vpn.name,
                "country_code": vpn.country_code,
                "city": vpn.city,
                "configurations": [],
            },
        )
        entry["configurations"].append(
            {
                "id": configuration.id,
                "name": configuration.name,
                "resources": [
                    {
                        "id": resource.id,
                        "name": resource.name,
                        "destination": resource.destination,
                        "protocol": resource.protocol,
                        "port_from": resource.port_from,
                        "port_to": resource.port_to,
                    }
                    for resource in resources
                ],
            }
        )
    return {"vpns": [vpns[key] for key in sorted(vpns)]}


@router.post("/connection-plans/validate", response_model=ValidationResult)
def validate_selection(body: Selection, request: Request, principal: Approved, session: DB):
    device = owned_device(session, principal, str(body.device_id), approval=True)
    compiled = compile_selection(
        session,
        request.app.state.runtime,
        device,
        [str(item) for item in body.selected_configurations],
        body.local_subnets,
    )
    return {
        "valid": not compiled.conflicts,
        "candidate": compiled.candidate if not compiled.conflicts else None,
        "conflicts": compiled.conflicts,
    }


@router.post("/connection-plans", response_model=PlanResult, status_code=201)
def select_configurations(body: PlanCreate, request: Request, principal: Approved, session: DB):
    lock_organization(session, principal.organization_id)
    device = owned_device(session, principal, str(body.device_id), approval=True)
    # Complete pure validation precedes maintenance writes, even for an invalid selection.
    compiled = compile_selection(
        session,
        request.app.state.runtime,
        device,
        [str(item) for item in body.selected_configurations],
        body.local_subnets,
    )
    if compiled.conflicts:
        raise Problem(
            409,
            "selection_conflict",
            "The selection cannot be applied atomically.",
            {"conflicts": compiled.conflicts},
        )
    plan = create_plan(session, request.app.state.runtime, device, body)
    return plan_result(session, request.app.state.runtime, plan)


@router.get("/connection-plans/{plan_id}", response_model=PlanResult)
def get_plan(plan_id: UUID, request: Request, principal: Approved, session: DB):
    lock_organization(session, principal.organization_id)
    plan = tenant_object(session, ConnectionPlan, str(plan_id), principal.organization_id)
    if plan.user_id != principal.user.id:
        raise missing()
    return plan_result(session, request.app.state.runtime, plan, renew=True)


@router.post("/connection-plans/{plan_id}/disconnect", response_model=PlanResult)
def disconnect(
    plan_id: UUID,
    request: Request,
    principal: Approved,
    session: DB,
    body: Empty = Body(default_factory=Empty),
):
    lock_organization(session, principal.organization_id)
    plan = tenant_object(session, ConnectionPlan, str(plan_id), principal.organization_id)
    if plan.user_id != principal.user.id:
        raise missing()
    runtime = request.app.state.runtime
    maintenance(session, runtime, principal.organization_id)
    device = owned_device(session, principal, plan.device_id)
    active = list(
        session.scalars(
            select(ConnectionPlan).where(
                ConnectionPlan.organization_id == principal.organization_id,
                ConnectionPlan.device_id == device.id,
                ConnectionPlan.status.in_(
                    [
                        "ready",
                        "provisioning",
                        "rollback_pending",
                        "revocation_pending",
                        "disconnecting",
                    ]
                ),
            )
        )
    )
    if not active:
        return plan_result(session, runtime, plan)
    from .planner import reconcile_workers, worker_ids

    affected = set().union(
        *(
            worker_ids(item) | set(item.worker_requirements) | set(item.rollback_requirements)
            for item in active
        )
    )
    deadline = max(item.lease_until for item in active)
    for item in active:
        item.is_safe = False
        item.status = "superseded"
    device.traffic_sample = None
    plan.status = "disconnecting"
    plan.error_code = None
    plan.enforcement_deadline = deadline
    revisions = reconcile_workers(session, runtime, principal.organization_id, force=affected)
    plan.worker_requirements = {worker_id: revisions[worker_id] for worker_id in affected}
    audit(
        session,
        principal.organization_id,
        "plan.disconnect_requested",
        "connection_plan",
        plan.id,
        user_id=principal.user.id,
    )
    return plan_result(session, runtime, plan)


@router.post("/heartbeats")
def client_heartbeat(body: ClientHeartbeat, principal: Approved, session: DB):
    lock_organization(session, principal.organization_id)
    device = owned_device(session, principal, str(body.device_id), approval=True)
    plan = None
    if body.plan_id is not None:
        plan = tenant_object(session, ConnectionPlan, str(body.plan_id), principal.organization_id)
        if plan.device_id != device.id or plan.user_id != principal.user.id:
            raise missing()
    now = time.time()
    observation = None
    if body.traffic is not None:
        traffic = body.traffic
        gateway_ids = plan_gateway_ids(plan)
        peer_ids = {str(peer.vpn_id) for peer in traffic.peers}
        vpns = list(
            session.execute(
                select(VPN.id, VPN.worker_id, VPN.status, Worker.status.label("worker_status"))
                .join(Worker, Worker.id == VPN.worker_id)
                .where(
                    VPN.organization_id == principal.organization_id,
                    Worker.organization_id == principal.organization_id,
                    VPN.id.in_(peer_ids),
                )
            )
        )
        if {vpn.id for vpn in vpns} != peer_ids or any(
            gateway_ids.get(vpn.id) != vpn.worker_id for vpn in vpns
        ):
            raise missing()
        if not traffic.recent_at(now):
            raise Problem(
                422,
                "invalid_traffic_sample",
                "Traffic observation is outside the bounded reporting window.",
            )
        if (
            traffic_plan_current(plan, now)
            and body.state not in {"simulation", "disconnected", "authorization_expired"}
            and all(vpn.status == "active" and vpn.worker_status == "active" for vpn in vpns)
        ):
            observation = TrafficSampleWithReceivedAt(
                **traffic.model_dump(), received_at=datetime.fromtimestamp(now, UTC)
            ).model_dump(mode="json")
            try:
                previous = TrafficSampleWithReceivedAt.model_validate(device.traffic_sample)
            except ValidationError:
                previous = None
            if (
                previous is not None
                and previous.plan_id == traffic.plan_id
                and previous.counter_epoch == traffic.counter_epoch
                and previous.sample_tick_ms >= traffic.sample_tick_ms
            ):
                # Retransmission is not a new measurement or a freshness renewal.
                observation = previous.model_dump(mode="json") if previous.recent_at(now) else None
    device.last_seen_at = now
    device.diagnostic_state = body.state
    device.traffic_sample = observation
    return {"accepted": True, "reachability": "unchecked"}

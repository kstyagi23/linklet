import copy
import hashlib
import ipaddress
import math
import time
from dataclasses import dataclass

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .crypto import canonical, timestamp
from .errors import Problem, missing
from .models import (
    VPN,
    Configuration,
    ConfigurationResource,
    ConnectionPlan,
    Device,
    Grant,
    Group,
    GroupMember,
    Membership,
    Organization,
    Policy,
    Resource,
    Worker,
    WorkerSnapshot,
)
from .records import audit, clear_plan_traffic, tenant_object
from .schemas import ResourceCreate


@dataclass
class Compiled:
    candidate: dict
    grant_deadline: float | None
    conflicts: list[dict]


def subjects(session: Session, organization_id: str, user_id: str, device_id: str):
    groups = list(
        session.scalars(
            select(GroupMember.group_id)
            .join(Group, Group.id == GroupMember.group_id)
            .where(
                GroupMember.organization_id == organization_id,
                GroupMember.user_id == user_id,
                Group.status == "active",
                Group.organization_id == organization_id,
            )
        )
    )
    return or_(
        (Grant.subject_type == "user") & (Grant.subject_id == user_id),
        (Grant.subject_type == "device") & (Grant.subject_id == device_id),
        (Grant.subject_type == "group") & Grant.subject_id.in_(groups),
    ), groups


def active_grants(
    session: Session, organization_id: str, user_id: str, device_id: str, now: float
) -> list[Grant]:
    condition, _groups = subjects(session, organization_id, user_id, device_id)
    return list(
        session.scalars(
            select(Grant).where(
                Grant.organization_id == organization_id,
                Grant.status == "active",
                condition,
                or_(Grant.valid_from.is_(None), Grant.valid_from <= now),
                or_(Grant.valid_until.is_(None), Grant.valid_until > now),
            )
        )
    )


def acl(
    resource: Resource,
    *,
    action: str = "allow",
    destination: str | None = None,
    policy: Policy | None = None,
) -> dict:
    return {
        "destination": destination or resource.destination,
        "protocol": policy.protocol if policy else resource.protocol,
        "port_from": policy.port_from if policy else resource.port_from,
        "port_to": policy.port_to if policy else resource.port_to,
        "action": action,
    }


def network_conflicts(
    runtime,
    organization: Organization,
    routes: list[tuple[str, str]],
    local_subnets: list[str],
    vpns: list[VPN],
) -> list[dict]:
    conflicts = []
    pool = ipaddress.ip_network(organization.client_pool)
    reserved = [
        pool,
        *(ipaddress.ip_network(item) for item in runtime.settings.management_networks),
    ]
    for vpn in vpns:
        reserved.append(ipaddress.ip_network(vpn.server_address))
        try:
            reserved.append(ipaddress.ip_network(vpn.endpoint.rsplit(":", 1)[0]))
        except ValueError:
            pass
    for index, (vpn_id, route) in enumerate(routes):
        parsed = ipaddress.ip_network(route)
        if any(parsed.overlaps(item) for item in reserved):
            conflicts.append(
                {"code": "reserved_network_overlap", "vpn_ids": [vpn_id], "destinations": [route]}
            )
        if any(parsed.overlaps(ipaddress.ip_network(item)) for item in local_subnets):
            conflicts.append(
                {"code": "local_subnet_overlap", "vpn_ids": [vpn_id], "destinations": [route]}
            )
        for other_vpn, other_route in routes[index + 1 :]:
            if other_vpn != vpn_id and parsed.overlaps(ipaddress.ip_network(other_route)):
                conflicts.append(
                    {
                        "code": "cross_vpn_overlap",
                        "vpn_ids": sorted([vpn_id, other_vpn]),
                        "destinations": sorted([route, other_route]),
                    }
                )
    return sorted({canonical(item): item for item in conflicts}.values(), key=canonical)


def compile_selection(
    session: Session,
    runtime,
    device: Device,
    selected: list[str],
    local_subnets: list[str],
    now: float | None = None,
) -> Compiled:
    now = time.time() if now is None else now
    organization = session.get(Organization, device.organization_id)
    membership = session.scalar(
        select(Membership).where(
            Membership.organization_id == device.organization_id,
            Membership.user_id == device.user_id,
        )
    )
    if (
        membership is None
        or membership.status != "approved"
        or device.status != "approved"
        or not device.tunnel_address
    ):
        raise missing()
    selected = sorted(set(selected))
    grants = active_grants(session, device.organization_id, device.user_id, device.id, now)
    configurations = []
    deadlines = []
    # Authorize every UUID before exposing any topology/conflict details.
    for configuration_id in selected:
        configuration = tenant_object(
            session, Configuration, configuration_id, device.organization_id
        )
        relevant = [item for item in grants if item.configuration_id == configuration_id]
        if configuration.status != "active" or not relevant:
            raise missing()
        deadline = (
            None
            if any(item.valid_until is None for item in relevant)
            else max(item.valid_until for item in relevant)
        )
        if deadline is not None:
            deadlines.append(deadline)
        configurations.append(configuration)
    groups = list(
        session.scalars(
            select(GroupMember.group_id).where(
                GroupMember.organization_id == device.organization_id,
                GroupMember.user_id == device.user_id,
            )
        )
    )
    policies = list(
        session.scalars(
            select(Policy).where(
                Policy.organization_id == device.organization_id,
                Policy.status == "active",
                or_(
                    (Policy.subject_type == "user") & (Policy.subject_id == device.user_id),
                    (Policy.subject_type == "device") & (Policy.subject_id == device.id),
                    (Policy.subject_type == "group") & Policy.subject_id.in_(groups),
                ),
            )
        )
    )
    resources_by_vpn: dict[str, dict[str, Resource]] = {}
    vpn_records = {}
    conflicts = []
    for configuration in configurations:
        vpn = tenant_object(session, VPN, configuration.vpn_id, device.organization_id)
        worker = tenant_object(session, Worker, vpn.worker_id, device.organization_id)
        if vpn.status != "active" or worker.status != "active":
            raise missing()
        vpn_records[vpn.id] = vpn
        if not vpn.public_key_confirmed or not vpn.server_public_key:
            conflicts.append(
                {"code": "worker_key_unavailable", "vpn_ids": [vpn.id], "destinations": []}
            )
        resources = list(
            session.scalars(
                select(Resource)
                .join(ConfigurationResource, Resource.id == ConfigurationResource.resource_id)
                .where(
                    ConfigurationResource.organization_id == device.organization_id,
                    ConfigurationResource.configuration_id == configuration.id,
                    Resource.organization_id == device.organization_id,
                    Resource.status == "active",
                )
            )
        )
        if not resources:
            raise missing()
        for resource in resources:
            if resource.vpn_id != vpn.id:
                raise Problem(
                    409, "invalid_catalog", "The catalog contains invalid gateway metadata."
                )
            try:
                if ResourceCreate.private_destination(resource.destination) != resource.destination:
                    raise ValueError("Noncanonical catalog network")
            except ValueError as error:
                raise Problem(
                    409, "invalid_catalog", "The catalog contains unsupported resource metadata."
                ) from error
            resources_by_vpn.setdefault(vpn.id, {})[resource.id] = resource
    gateways = []
    route_pairs = []
    for vpn_id in sorted(resources_by_vpn):
        vpn = vpn_records[vpn_id]
        resources = list(resources_by_vpn[vpn_id].values())
        routes = sorted({resource.destination for resource in resources})
        rules = [acl(resource) for resource in resources]
        for policy in policies:
            if policy.action != "deny":
                continue
            denied = tenant_object(session, Resource, policy.resource_id, device.organization_id)
            # Disabling a positive resource must not erase an independent active deny's scope.
            if denied.vpn_id != vpn_id:
                continue
            denied_network = ipaddress.ip_network(denied.destination)
            for route in routes:
                allowed_network = ipaddress.ip_network(route)
                if allowed_network.overlaps(denied_network):
                    intersection = (
                        denied_network
                        if denied_network.subnet_of(allowed_network)
                        else allowed_network
                    )
                    rules.append(
                        acl(denied, action="deny", destination=str(intersection), policy=policy)
                    )
        rules = list({canonical(rule): rule for rule in rules}.values())
        rules.sort(key=lambda rule: (0 if rule["action"] == "deny" else 1, canonical(rule)))
        gateways.append(
            {
                "vpn_id": vpn.id,
                "worker_id": vpn.worker_id,
                "endpoint": vpn.endpoint,
                "server_public_key": vpn.server_public_key or "",
                "routes": routes,
                "dns": [],
                "resources": rules,
            }
        )
        route_pairs.extend((vpn.id, route) for route in routes)
    all_vpns = list(
        session.scalars(
            select(VPN).where(VPN.organization_id == device.organization_id, VPN.status == "active")
        )
    )
    conflicts.extend(network_conflicts(runtime, organization, route_pairs, local_subnets, all_vpns))
    candidate = {
        "device_id": device.id,
        "device_public_key": device.public_key,
        "client_tunnel_address": device.tunnel_address,
        "selected_configurations": selected,
        "gateways": gateways,
        "policy_revision": organization.policy_revision,
    }
    return Compiled(
        candidate,
        min(deadlines) if deadlines else None,
        sorted({canonical(item): item for item in conflicts}.values(), key=canonical),
    )


def worker_ids(plan: ConnectionPlan | None) -> set[str]:
    if plan is None:
        return set()
    return {gateway["worker_id"] for gateway in plan.candidate.get("gateways", [])}


def lease(runtime, deadline: float | None, now: float) -> float:
    return float(
        math.floor(
            min(
                now + runtime.settings.plan_lease_seconds,
                deadline if deadline is not None else math.inf,
            )
        )
    )


def semantic_state(state: dict) -> dict:
    result = copy.deepcopy(state)
    for gateway in result.get("gateways", []):
        for peer in gateway["peers"]:
            peer.pop("_lease_until", None)
    return result


def reconcile_workers(
    session: Session, runtime, organization_id: str, *, force: set[str] | None = None
) -> dict[str, int]:
    force = force or set()
    now = time.time()
    plans = list(
        session.scalars(
            select(ConnectionPlan)
            .where(
                ConnectionPlan.organization_id == organization_id,
                ConnectionPlan.status.in_(["ready", "provisioning"]),
                ConnectionPlan.lease_until > now,
            )
            .order_by(ConnectionPlan.revision.desc())
        )
    )
    effective: dict[str, ConnectionPlan] = {}
    for plan in plans:
        if plan.status == "provisioning":
            effective[plan.device_id] = plan
        elif plan.is_safe and plan.device_id not in effective:
            effective[plan.device_id] = plan
    vpn_records = list(
        session.scalars(
            select(VPN)
            .where(VPN.organization_id == organization_id, VPN.status == "active")
            .order_by(VPN.id)
        )
    )
    revisions = {}
    for worker in session.scalars(
        select(Worker).where(Worker.organization_id == organization_id).order_by(Worker.id)
    ):
        gateways = []
        if worker.status == "active":
            for vpn in vpn_records:
                if vpn.worker_id != worker.id:
                    continue
                peers = []
                for plan in effective.values():
                    for gateway in plan.candidate["gateways"]:
                        if gateway["vpn_id"] == vpn.id:
                            peers.append(
                                {
                                    "device_id": plan.device_id,
                                    "public_key": plan.candidate["device_public_key"],
                                    "allowed_ips": [plan.candidate["client_tunnel_address"]],
                                    "resources": gateway["resources"],
                                    "_lease_until": min(
                                        plan.lease_until, lease(runtime, plan.grant_deadline, now)
                                    ),
                                }
                            )
                gateways.append(
                    {
                        "vpn_id": vpn.id,
                        "interface_name": vpn.interface_name,
                        "listen_port": vpn.listen_port,
                        "server_address": vpn.server_address,
                        "peers": sorted(peers, key=lambda peer: peer["device_id"]),
                    }
                )
        state = {"gateways": gateways}
        digest = hashlib.sha256(canonical(semantic_state(state))).hexdigest()
        # A changed peer lease needs a distinct ACK revision, but is not a semantic ACL change.
        if digest != worker.semantic_hash or state != worker.desired_state or worker.id in force:
            worker.desired_revision += 1
            worker.semantic_hash = digest
            session.add(
                WorkerSnapshot(
                    organization_id=organization_id,
                    worker_id=worker.id,
                    revision=worker.desired_revision,
                    semantic_hash=digest,
                    state=state,
                )
            )
        worker.desired_state = state
        revisions[worker.id] = worker.desired_revision
    session.flush()
    return revisions


def desired_snapshot(worker: Worker, runtime, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    expiry = lease(runtime, None, now)
    gateways = copy.deepcopy(worker.desired_state.get("gateways", []))
    for gateway in gateways:
        live_peers = []
        for peer in gateway["peers"]:
            deadline = peer.pop("_lease_until")
            if deadline > now:
                peer["expires_at"] = timestamp(min(expiry, deadline))
                live_peers.append(peer)
        gateway["peers"] = live_peers
    return {
        "schema_version": 1,
        "organization_id": worker.organization_id,
        "worker_id": worker.id,
        "revision": worker.desired_revision,
        "issued_at": timestamp(now),
        "expires_at": timestamp(expiry),
        "gateways": gateways,
    }


def acknowledged(session: Session, organization_id: str, requirements: dict[str, int]) -> bool:
    for worker_id, revision in requirements.items():
        worker = tenant_object(session, Worker, worker_id, organization_id)
        if (
            worker.status != "active"
            or worker.applied_revision < revision
            or worker.error_code is not None
            or worker.last_seen_at is None
            or worker.last_seen_at + 60 <= time.time()
        ):
            return False
    return True


def applied_lease_horizon(session: Session, plan: ConnectionPlan) -> float | None:
    horizons = [plan.lease_until]
    for gateway in plan.candidate["gateways"]:
        worker = tenant_object(session, Worker, gateway["worker_id"], plan.organization_id)
        snapshot = session.scalar(
            select(WorkerSnapshot).where(
                WorkerSnapshot.organization_id == plan.organization_id,
                WorkerSnapshot.worker_id == worker.id,
                WorkerSnapshot.revision == worker.applied_revision,
                WorkerSnapshot.delivered_at.is_not(None),
            )
        )
        if snapshot is None:
            return None
        matching = next(
            (item for item in snapshot.state["gateways"] if item["vpn_id"] == gateway["vpn_id"]),
            None,
        )
        peer = (
            next((item for item in matching["peers"] if item["device_id"] == plan.device_id), None)
            if matching
            else None
        )
        if (
            peer is None
            or peer["public_key"] != plan.candidate["device_public_key"]
            or peer["allowed_ips"] != [plan.candidate["client_tunnel_address"]]
            or canonical(peer["resources"]) != canonical(gateway["resources"])
        ):
            return None
        horizons.append(peer["_lease_until"])
    return min(horizons)


def rollback(session: Session, runtime, plan: ConnectionPlan, error_code: str) -> None:
    plan.status = "rollback_pending"
    plan.is_safe = False
    plan.error_code = error_code
    plan.enforcement_deadline = plan.lease_until
    affected = set(plan.worker_requirements) | worker_ids(plan)
    previous = session.get(ConnectionPlan, plan.previous_plan_id) if plan.previous_plan_id else None
    if previous is not None and previous.is_safe and previous.lease_until > time.time():
        affected |= worker_ids(previous)
        plan.enforcement_deadline = max(plan.enforcement_deadline, previous.lease_until)
    revisions = reconcile_workers(session, runtime, plan.organization_id, force=affected)
    plan.rollback_requirements = {worker_id: revisions[worker_id] for worker_id in affected}
    if previous is not None and previous.is_safe:
        previous.worker_requirements = dict(plan.rollback_requirements)
    audit(
        session,
        plan.organization_id,
        "plan.rollback_requested",
        "connection_plan",
        plan.id,
        user_id=plan.user_id,
        data={"code": error_code, "required_revisions": plan.rollback_requirements},
    )


def invalidate_plans(
    session: Session,
    runtime,
    organization_id: str,
    code: str = "authorization_changed",
    *,
    user_id: str | None = None,
    vpn_id: str | None = None,
) -> None:
    active = list(
        session.scalars(
            select(ConnectionPlan).where(
                ConnectionPlan.organization_id == organization_id,
                ConnectionPlan.status.in_(["ready", "provisioning", "rollback_pending"]),
            )
        )
    )
    if user_id is not None:
        active = [plan for plan in active if plan.user_id == user_id]
    if vpn_id is not None:
        active = [
            plan
            for plan in active
            if any(gateway["vpn_id"] == vpn_id for gateway in plan.candidate.get("gateways", []))
        ]
    affected = set()
    for plan in active:
        plan.status = "revocation_pending"
        plan.is_safe = False
        clear_plan_traffic(session, plan)
        plan.error_code = code
        plan.enforcement_deadline = plan.lease_until
        affected |= (
            worker_ids(plan) | set(plan.worker_requirements) | set(plan.rollback_requirements)
        )
    revisions = reconcile_workers(session, runtime, organization_id, force=affected)
    for plan in active:
        plan.worker_requirements = {
            worker_id: revisions[worker_id]
            for worker_id in worker_ids(plan)
            | set(plan.worker_requirements)
            | set(plan.rollback_requirements)
        }


def maintenance(session: Session, runtime, organization_id: str) -> None:
    now = time.time()
    plans = list(
        session.scalars(
            select(ConnectionPlan).where(
                ConnectionPlan.organization_id == organization_id,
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
    expired = []
    for plan in plans:
        if plan.status == "provisioning" and plan.provisioning_deadline <= now:
            rollback(session, runtime, plan, "provisioning_timeout")
        elif plan.status in {"ready", "provisioning"}:
            authorized = plan.lease_until > now
            if authorized:
                device = session.get(Device, plan.device_id)
                try:
                    current = compile_selection(
                        session,
                        runtime,
                        device,
                        plan.selected_configurations,
                        plan.local_subnets,
                        now,
                    )
                    authorized = not current.conflicts and canonical(
                        current.candidate
                    ) == canonical(plan.candidate)
                except Problem:
                    authorized = False
            if not authorized:
                plan.status = "revocation_pending"
                plan.is_safe = False
                clear_plan_traffic(session, plan)
                plan.error_code = (
                    "authorization_expired" if plan.lease_until <= now else "authorization_changed"
                )
                plan.enforcement_deadline = plan.lease_until
                expired.append(plan)
    revisions = reconcile_workers(
        session,
        runtime,
        organization_id,
        force=set().union(*(worker_ids(plan) for plan in expired)),
    )
    for plan in expired:
        affected = worker_ids(plan) | set(plan.worker_requirements)
        plan.worker_requirements = {worker_id: revisions[worker_id] for worker_id in affected}
    for plan in plans:
        if plan.status == "provisioning" and acknowledged(
            session, organization_id, plan.worker_requirements
        ):
            plan.status = "ready"
            plan.is_safe = True
            if plan.previous_plan_id:
                previous = session.get(ConnectionPlan, plan.previous_plan_id)
                previous.is_safe = False
                previous.status = "superseded"
                clear_plan_traffic(session, previous)
            audit(
                session,
                organization_id,
                "plan.ready",
                "connection_plan",
                plan.id,
                user_id=plan.user_id,
            )
        elif plan.status == "rollback_pending":
            if acknowledged(session, organization_id, plan.rollback_requirements):
                plan.status = "failed"
            elif plan.enforcement_deadline is not None and plan.enforcement_deadline <= now:
                plan.status = "failed"
                plan.error_code = "rollback_lease_expired"
        elif plan.status in {"revocation_pending", "disconnecting"}:
            if acknowledged(session, organization_id, plan.worker_requirements) or (
                plan.enforcement_deadline is not None and plan.enforcement_deadline <= now
            ):
                plan.status = "disconnected" if plan.status == "disconnecting" else "revoked"


def create_plan(session: Session, runtime, device: Device, body) -> ConnectionPlan:
    maintenance(session, runtime, device.organization_id)
    if body.selection_revision is not None and body.selection_revision != device.selection_revision:
        raise Problem(409, "selection_revision_conflict", "The selection revision is stale.")
    pending = session.scalar(
        select(ConnectionPlan.id).where(
            ConnectionPlan.organization_id == device.organization_id,
            ConnectionPlan.device_id == device.id,
            ConnectionPlan.status.in_(["provisioning", "rollback_pending", "disconnecting"]),
        )
    )
    if pending is not None:
        raise Problem(409, "selection_pending", "The previous selection is still reconciling.")
    selected = [str(item) for item in body.selected_configurations]
    compiled = compile_selection(session, runtime, device, selected, body.local_subnets)
    if compiled.conflicts:
        raise Problem(
            409,
            "selection_conflict",
            "The selection cannot be applied atomically.",
            {"conflicts": compiled.conflicts},
        )
    previous = session.scalar(
        select(ConnectionPlan)
        .where(
            ConnectionPlan.organization_id == device.organization_id,
            ConnectionPlan.device_id == device.id,
            ConnectionPlan.is_safe.is_(True),
            ConnectionPlan.status == "ready",
        )
        .order_by(ConnectionPlan.revision.desc())
    )
    now = time.time()
    device.selection_revision += 1
    plan = ConnectionPlan(
        organization_id=device.organization_id,
        device_id=device.id,
        user_id=device.user_id,
        revision=device.selection_revision,
        status="provisioning" if selected else "disconnecting",
        selected_configurations=selected,
        local_subnets=body.local_subnets,
        candidate=compiled.candidate,
        previous_plan_id=previous.id if previous else None,
        grant_deadline=compiled.grant_deadline,
        lease_until=lease(runtime, compiled.grant_deadline, now),
        provisioning_deadline=now + runtime.settings.provisioning_timeout_seconds,
    )
    session.add(plan)
    session.flush()
    affected = worker_ids(plan) | worker_ids(previous)
    if not selected:
        prior = list(
            session.scalars(
                select(ConnectionPlan).where(
                    ConnectionPlan.organization_id == device.organization_id,
                    ConnectionPlan.device_id == device.id,
                    ConnectionPlan.id != plan.id,
                    ConnectionPlan.status.in_(["ready", "revocation_pending"]),
                )
            )
        )
        plan.enforcement_deadline = max((item.lease_until for item in prior), default=now)
        for item in prior:
            affected |= worker_ids(item) | set(item.worker_requirements)
            item.is_safe = False
            item.status = "superseded"
        device.traffic_sample = None
    revisions = reconcile_workers(
        session, runtime, device.organization_id, force=affected if not selected else None
    )
    plan.worker_requirements = {worker_id: revisions[worker_id] for worker_id in affected}
    audit(
        session,
        device.organization_id,
        "plan.requested" if selected else "plan.disconnect_requested",
        "connection_plan",
        plan.id,
        user_id=device.user_id,
        data={"revision": plan.revision},
    )
    maintenance(session, runtime, device.organization_id)
    return plan


def plan_result(session: Session, runtime, plan: ConnectionPlan, *, renew: bool = False) -> dict:
    maintenance(session, runtime, plan.organization_id)
    signed = None
    status = plan.status
    error_code = "rollback_pending" if status == "rollback_pending" else plan.error_code
    if status == "ready":
        competing = session.scalar(
            select(ConnectionPlan.id).where(
                ConnectionPlan.organization_id == plan.organization_id,
                ConnectionPlan.device_id == plan.device_id,
                ConnectionPlan.id != plan.id,
                ConnectionPlan.status.in_(["provisioning", "rollback_pending"]),
            )
        )
        if competing:
            status, error_code = "provisioning", "selection_pending"
        elif not acknowledged(session, plan.organization_id, plan.worker_requirements):
            status, error_code = "worker_unavailable", "worker_unavailable"
        elif renew:
            device = session.get(Device, plan.device_id)
            compiled = compile_selection(
                session, runtime, device, plan.selected_configurations, plan.local_subnets
            )
            if compiled.conflicts or canonical(compiled.candidate) != canonical(plan.candidate):
                invalidate_plans(session, runtime, plan.organization_id)
                status, error_code = plan.status, plan.error_code
            else:
                plan.grant_deadline = compiled.grant_deadline
                plan.lease_until = lease(runtime, compiled.grant_deadline, time.time())
                reconcile_workers(session, runtime, plan.organization_id)
        horizon = applied_lease_horizon(session, plan) if status == "ready" else None
        if status == "ready" and (horizon is None or horizon <= time.time()):
            status, error_code = "worker_unavailable", "worker_lease_pending"
        if status == "ready" and horizon is not None:
            signed = runtime.keys.sign_plan(
                {
                    "schema_version": 1,
                    "plan_id": plan.id,
                    "organization_id": plan.organization_id,
                    "revision": plan.revision,
                    **plan.candidate,
                    "expires_at": timestamp(
                        min(horizon, lease(runtime, plan.grant_deadline, time.time()))
                    ),
                }
            )
    messages = {
        "rollback_pending": "Provisioning failed; remote rollback is still pending.",
        "selection_pending": "A newer selection is still reconciling.",
        "worker_unavailable": "A required worker has not acknowledged a current safe state.",
        "worker_lease_pending": "A required worker has not acknowledged the renewed peer lease.",
        "provisioning_timeout": "Provisioning timed out; rollback has been acknowledged.",
        "provisioning_failed": "Provisioning failed; rollback has been acknowledged.",
        "rollback_lease_expired": "Remote rollback was not acknowledged; prior authorization leases expired.",
        "authorization_changed": "Authorization changed; deprovisioning is required.",
        "authorization_expired": "The authorization lease has expired.",
    }
    return {
        "id": plan.id,
        "revision": plan.revision,
        "status": status,
        "error": {
            "code": error_code,
            "message": messages.get(error_code, "The operation is not available."),
        }
        if error_code
        else None,
        "signed_plan": signed,
        "previous_plan_id": plan.previous_plan_id,
        "enforcement_deadline": timestamp(plan.enforcement_deadline)
        if plan.enforcement_deadline is not None
        else None,
    }

import copy
import hashlib
import json
import time
from datetime import UTC, datetime
from uuid import uuid4

import aiohttp
import pytest
from conftest import acknowledge, seed_user, wg_key
from pydantic import ValidationError
from sqlalchemy import event, func, inspect, select
from test_planner import select_plan

from alembic import command
from linklet_control import admin, client_api, planner
from linklet_control.cli import migrate
from linklet_control.db import migration_config
from linklet_control.models import (
    VPN,
    AuthSession,
    Base,
    Configuration,
    ConnectionPlan,
    Device,
    Membership,
    Organization,
    User,
    Worker,
)
from linklet_control.schemas import ClientHeartbeat, TrafficSample, TrafficSampleWithReceivedAt


def utc(value):
    return datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")


def add_plan(
    session, device, vpns, configurations, *, revision=1, status="ready", safe=True, previous=None
):
    plan = ConnectionPlan(
        organization_id=device.organization_id,
        device_id=device.id,
        user_id=device.user_id,
        revision=revision,
        status=status,
        is_safe=safe,
        selected_configurations=[configuration.id for configuration in configurations],
        local_subnets=["192.168.123.0/24"],
        candidate={
            "device_id": device.id,
            "device_public_key": device.public_key,
            "client_tunnel_address": "100.96.0.2/32",
            "selected_configurations": [configuration.id for configuration in configurations],
            "policy_revision": 1,
            "gateways": [
                {
                    "vpn_id": vpn.id,
                    "worker_id": vpn.worker_id,
                    "endpoint": vpn.endpoint,
                    "server_public_key": "RAW_GATEWAY_KEY_MUST_NOT_LEAK",
                    "routes": ["10.77.0.0/16"],
                    "resources": [
                        {"destination": "10.77.0.0/16", "protocol": "tcp", "port_from": 443}
                    ],
                }
                for vpn in vpns
            ],
        },
        previous_plan_id=previous.id if previous is not None else None,
        lease_until=time.time() + 120,
        provisioning_deadline=time.time() + 60,
    )
    session.add(plan)
    session.flush()
    return plan


def seed_activity(env, *, user=None, gateways=1, revision=1):
    user = user or env.owner
    with env.runtime.db.sessions.begin() as session:
        worker = Worker(organization_id=user["organization_id"], name="Private worker")
        session.add(worker)
        session.flush()
        device = Device(
            organization_id=user["organization_id"],
            user_id=user["user_id"],
            name="Measured desktop",
            platform="windows",
            public_key=wg_key(),
            status="approved",
        )
        session.add(device)
        session.flush()
        offset = session.scalar(
            select(func.count())
            .select_from(VPN)
            .where(VPN.organization_id == user["organization_id"])
        )
        vpns, configurations = [], []
        for index in range(gateways):
            vpn = VPN(
                organization_id=user["organization_id"],
                worker_id=worker.id,
                name=f"Gateway {index}",
                country_code="US",
                city="Test city",
                endpoint=f"PRIVATE_ENDPOINT_{index}.example.com:{51820 + index}",
                interface_name=f"llwg{index}",
                listen_port=51820 + index,
                server_address=f"10.253.{(index + offset) // 254}.{(index + offset) % 254 + 1}/32",
            )
            session.add(vpn)
            session.flush()
            configuration = Configuration(
                organization_id=user["organization_id"], name="Private profile", vpn_id=vpn.id
            )
            session.add(configuration)
            session.flush()
            vpns.append(vpn)
            configurations.append(configuration)
        plan = add_plan(session, device, vpns, configurations, revision=revision)
    return {
        "device": device,
        "plan": plan,
        "worker": worker,
        "vpns": vpns,
        "configurations": configurations,
    }


def traffic_for(activity, *, now=None, tick=1000, epoch=None):
    now = time.time() if now is None else now
    return {
        "schema_version": 1,
        "plan_id": activity["plan"].id,
        "counter_epoch": epoch or str(uuid4()),
        "sampled_at": utc(now),
        "sample_tick_ms": tick,
        "peers": [
            {
                "vpn_id": vpn.id,
                "last_handshake_at": utc(now - 2) if index == 0 else None,
                "rx_bytes": "18446744073709551615" if index == 0 else "0",
                "tx_bytes": "9007199254740993" if index == 0 else "0",
            }
            for index, vpn in enumerate(activity["vpns"])
        ],
    }


def heartbeat_for(activity, traffic, *, state="connected"):
    return {
        "device_id": activity["device"].id,
        "plan_id": activity["plan"].id,
        "state": state,
        "traffic": traffic,
    }


def stored_sample(env, activity):
    with env.runtime.db.sessions() as session:
        return copy.deepcopy(session.get(Device, activity["device"].id).traffic_sample)


def database_state(env):
    with env.runtime.db.engine.connect() as connection:
        return {
            table.name: hashlib.sha256(
                json.dumps(
                    [
                        dict(row)
                        for row in connection.execute(
                            select(table).order_by(*table.primary_key.columns)
                        ).mappings()
                    ],
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            for table in Base.metadata.sorted_tables
        }


def test_heartbeat_persists_exact_latest_decimal_observation_without_authorizing(env):
    activity = seed_activity(env, gateways=2)
    now = time.time()
    traffic = traffic_for(activity, now=now, tick=9007199254740991)
    before = database_state(env)
    with env.runtime.db.sessions() as session:
        old_lock = session.get(Organization, env.owner["organization_id"]).lock_version
    assert env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic)) == {
        "accepted": True,
        "reachability": "unchecked",
    }
    observed = stored_sample(env, activity)
    assert set(observed) == set(traffic) | {"received_at"}
    assert observed == {**traffic, "received_at": observed["received_at"]}
    assert datetime.fromisoformat(observed["received_at"]).timestamp() >= now
    TrafficSampleWithReceivedAt.model_validate(observed)
    after = database_state(env)
    assert {name for name in before if before[name] != after[name]} == {"devices", "organizations"}
    with env.runtime.db.sessions() as session:
        assert session.get(Organization, env.owner["organization_id"]).lock_version == old_lock + 1
        device = session.get(Device, activity["device"].id)
        assert device.last_seen_at >= now
        assert device.diagnostic_state == "connected"
    projected = env.request("GET", "/admin/network-activity")
    assert projected["devices"][0]["traffic"] == observed
    assert projected["reachability"] == "unchecked"
    assert projected["traffic_source"] == "device_wireguard"
    assert projected["devices"][0]["traffic"]["peers"][1]["last_handshake_at"] is None
    assert projected["devices"][0]["traffic"]["peers"][1]["rx_bytes"] == "0"
    for path in ("/devices", "/admin/devices"):
        assert "traffic_sample" not in env.request("GET", path)["items"][0]


def test_counter_epoch_and_ticks_do_not_invent_rates_or_refresh_replays(env, monkeypatch):
    activity = seed_activity(env)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    first = traffic_for(activity, now=now, tick=100)
    env.request("POST", "/heartbeats", body=heartbeat_for(activity, first))
    original = stored_sample(env, activity)
    monkeypatch.setattr(time, "time", lambda: now + 1)
    for tick in (99, 100):
        replay = {**first, "sampled_at": utc(now + 1), "sample_tick_ms": tick}
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, replay))
        assert stored_sample(env, activity) == original
    newer = {**first, "sampled_at": utc(now + 1), "sample_tick_ms": 101}
    env.request("POST", "/heartbeats", body=heartbeat_for(activity, newer))
    assert stored_sample(env, activity)["sample_tick_ms"] == 101
    reset = traffic_for(activity, now=now + 1, tick=0)
    reset["peers"][0]["rx_bytes"] = "1"
    env.request("POST", "/heartbeats", body=heartbeat_for(activity, reset))
    assert stored_sample(env, activity)["counter_epoch"] == reset["counter_epoch"]
    assert stored_sample(env, activity)["peers"][0]["rx_bytes"] == "1"
    graph = env.request("GET", "/admin/network-activity")
    assert "rates" not in graph and "rx_bytes_per_second" not in graph["devices"][0]["traffic"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("schema_version", True),
        ("schema_version", "1"),
        ("schema_version", 1.0),
        ("counter_epoch", "not-a-lifetime-uuid"),
        ("counter_epoch", "x" * 200),
        ("counter_epoch", 1),
        ("sample_tick_ms", -1),
        ("sample_tick_ms", 9007199254740992),
        ("sample_tick_ms", True),
        ("sample_tick_ms", 1.0),
        ("sample_tick_ms", "1"),
        ("sampled_at", "2026-11-28T09:00:00"),
        ("sampled_at", "2026-11-28T10:00:00+01:00"),
        ("sampled_at", "2026-11-28 09:00:00Z"),
        ("sampled_at", "2026-11-28T09:00:00.1234567890Z"),
        ("sampled_at", "1969-12-31T23:59:59Z"),
        ("sampled_at", 1795856400),
    ],
)
def test_traffic_schema_strict_scalar_bounds(field, value):
    base = {
        "schema_version": 1,
        "plan_id": str(uuid4()),
        "counter_epoch": str(uuid4()),
        "sampled_at": "2026-11-28T09:00:00Z",
        "sample_tick_ms": 0,
        "peers": [],
    }
    with pytest.raises(ValidationError):
        TrafficSample.model_validate({**base, field: value})


@pytest.mark.parametrize(
    "value",
    [
        "00",
        "01",
        "+1",
        "-1",
        "1.0",
        "1e4",
        " 1",
        "1\n",
        "18446744073709551616",
        "999999999999999999999",
        123,
        True,
        None,
    ],
)
def test_traffic_totals_are_exact_unsigned_u64_decimal_strings(value):
    sample = {
        "schema_version": 1,
        "plan_id": str(uuid4()),
        "counter_epoch": str(uuid4()),
        "sampled_at": "2026-11-28T09:00:00Z",
        "sample_tick_ms": 0,
        "peers": [
            {"vpn_id": str(uuid4()), "last_handshake_at": None, "rx_bytes": value, "tx_bytes": "0"}
        ],
    }
    with pytest.raises(ValidationError):
        TrafficSample.model_validate(sample)


def test_heartbeat_traffic_shape_peer_cap_parent_match_and_no_attacker_persistence(env):
    activity = seed_activity(env)
    traffic = traffic_for(activity)
    env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic))
    original = stored_sample(env, activity)
    body = heartbeat_for(activity, traffic)
    cases = [
        {**body, "plan_id": str(uuid4())},
        {**body, "plan_id": None},
        {**body, "traffic": {**traffic, "received_at": utc(time.time())}},
        {**body, "traffic": {**traffic, "PRIVATE_RAW_PLAN": "DO_NOT_ECHO_ATTACKER_PAYLOAD"}},
        {**body, "traffic": {**traffic, "peers": traffic["peers"] * 2}},
        {
            **body,
            "traffic": {
                **traffic,
                "peers": [{**traffic["peers"][0], "vpn_id": str(uuid4())} for _ in range(17)],
            },
        },
        {
            **body,
            "traffic": {
                **traffic,
                "peers": [{**traffic["peers"][0], "endpoint": "DO_NOT_ECHO_ATTACKER_PAYLOAD"}],
            },
        },
        {
            **body,
            "traffic": {
                **traffic,
                "peers": [{**traffic["peers"][0], "last_handshake_at": utc(time.time() + 60)}],
            },
        },
    ]
    for invalid in cases:
        before = database_state(env)
        result = env.request("POST", "/heartbeats", body=invalid, expected=422)
        assert result["error"]["code"] == "invalid_request"
        assert "DO_NOT_ECHO_ATTACKER_PAYLOAD" not in json.dumps(result)
        assert "PRIVATE_RAW_PLAN" not in json.dumps(result)
        assert stored_sample(env, activity) == original
        assert database_state(env) == before
    valid = {
        **traffic,
        "peers": [
            {**traffic["peers"][0], "vpn_id": str(uuid4()), "last_handshake_at": None}
            for _ in range(16)
        ],
    }
    assert len(TrafficSample.model_validate(valid).peers) == 16


def test_sample_and_handshake_clock_bounds_are_enforced_without_writes(env, monkeypatch):
    activity = seed_activity(env)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    for offset in (-30, 5):
        sample = traffic_for(activity, now=now + offset)
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, sample))
        assert stored_sample(env, activity) is not None
    for offset in (-30.001, 5.001):
        sample = traffic_for(activity, now=now + offset)
        before = database_state(env)
        result = env.request(
            "POST", "/heartbeats", body=heartbeat_for(activity, sample), expected=422
        )
        assert result["error"]["code"] == "invalid_traffic_sample"
        assert database_state(env) == before
    sample = traffic_for(activity, now=now + 4)
    sample["peers"][0]["last_handshake_at"] = utc(now + 5.001)
    before = database_state(env)
    env.request("POST", "/heartbeats", body=heartbeat_for(activity, sample), expected=422)
    assert database_state(env) == before


def test_omission_legacy_aggregate_fields_and_simulation_remain_null_measurements(env):
    activity = seed_activity(env)
    for state in ("simulation", "disconnected", "authorization_expired"):
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
        env.request(
            "POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity), state=state)
        )
        assert stored_sample(env, activity) is None
        graph = env.request("GET", "/admin/network-activity")
        assert graph["devices"][0]["traffic"] is None
        assert graph["devices"][0]["reported_state"] == state
    for absent in ({}, {"traffic": None}):
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
        env.request(
            "POST",
            "/heartbeats",
            body={
                "device_id": activity["device"].id,
                "plan_id": activity["plan"].id,
                "state": "connected",
                "last_handshake_at": utc(time.time()),
                "bytes_sent": 123,
                "bytes_received": 456,
                **absent,
            },
        )
        assert stored_sample(env, activity) is None
        assert env.request("GET", "/admin/network-activity")["devices"][0]["traffic"] is None
    env.request(
        "POST", "/heartbeats", body=heartbeat_for(activity, {**traffic_for(activity), "peers": []})
    )
    assert stored_sample(env, activity)["peers"] == []


def test_expired_unsafe_and_nonready_plan_reports_are_ignored_not_renewed(env):
    activity = seed_activity(env)
    for invalid in (
        {"lease_until": time.time() - 1},
        {"grant_deadline": time.time() - 1},
        {"is_safe": False},
        *(
            {"status": status}
            for status in (
                "provisioning",
                "rollback_pending",
                "revocation_pending",
                "superseded",
                "failed",
                "disconnecting",
            )
        ),
    ):
        with env.runtime.db.sessions.begin() as session:
            plan = session.get(ConnectionPlan, activity["plan"].id)
            plan.status, plan.is_safe, plan.lease_until, plan.grant_deadline = (
                "ready",
                True,
                time.time() + 120,
                None,
            )
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
        assert stored_sample(env, activity) is not None
        with env.runtime.db.sessions.begin() as session:
            plan = session.get(ConnectionPlan, activity["plan"].id)
            for field, value in invalid.items():
                setattr(plan, field, value)
        before = database_state(env)
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
        after = database_state(env)
        assert {name for name in before if before[name] != after[name]} <= {
            "devices",
            "organizations",
        }
        assert stored_sample(env, activity) is None
        assert env.request("GET", "/admin/network-activity")["devices"][0]["traffic"] is None


def test_traffic_rejects_foreign_devices_plans_and_json_gateway_ids_generically(env):
    own = seed_activity(env)
    member = env.user()
    sibling = seed_activity(env, user=member)
    tenant = seed_user(env.runtime, email="foreign@example.com")
    foreign = seed_activity(env, user=tenant)
    traffic = traffic_for(own)
    env.request("POST", "/heartbeats", body=heartbeat_for(own, traffic))
    cases = [
        (heartbeat_for(foreign, traffic_for(foreign)), None),
        (heartbeat_for(own, traffic), member["headers"]),
        (
            {
                **heartbeat_for(own, traffic),
                "plan_id": foreign["plan"].id,
                "traffic": {**traffic, "plan_id": foreign["plan"].id},
            },
            None,
        ),
        (
            {
                **heartbeat_for(own, traffic),
                "plan_id": sibling["plan"].id,
                "traffic": {**traffic, "plan_id": sibling["plan"].id},
            },
            None,
        ),
    ]
    for vpn_id in (foreign["vpns"][0].id, sibling["vpns"][0].id, str(uuid4())):
        cases.append(
            (
                heartbeat_for(
                    own, {**traffic, "peers": [{**traffic["peers"][0], "vpn_id": vpn_id}]}
                ),
                None,
            )
        )
    for body, headers in cases:
        before = database_state(env)
        error = env.request("POST", "/heartbeats", body=body, headers=headers, expected=404)
        assert set(error["error"]) == {"code", "message"}
        assert not any(
            item in json.dumps(error)
            for item in (foreign["plan"].id, foreign["vpns"][0].id, sibling["device"].id)
        )
        assert database_state(env) == before
    with env.runtime.db.sessions.begin() as session:
        plan = session.get(ConnectionPlan, own["plan"].id)
        candidate = copy.deepcopy(plan.candidate)
        candidate["gateways"].append(
            {"vpn_id": foreign["vpns"][0].id, "worker_id": foreign["worker"].id}
        )
        plan.candidate = candidate
    payload = heartbeat_for(
        own, {**traffic, "peers": [{**traffic["peers"][0], "vpn_id": foreign["vpns"][0].id}]}
    )
    before = database_state(env)
    env.request("POST", "/heartbeats", body=payload, expected=404)
    assert database_state(env) == before
    with env.runtime.db.sessions.begin() as session:
        plan = session.get(ConnectionPlan, own["plan"].id)
        candidate = copy.deepcopy(plan.candidate)
        candidate["gateways"][0]["worker_id"] = foreign["worker"].id
        plan.candidate = candidate
    env.request("POST", "/heartbeats", body=heartbeat_for(own, traffic), expected=404)


def test_heartbeat_keeps_device_and_membership_approval_boundaries(env):
    pending = env.device(approve=False)
    env.request(
        "POST", "/heartbeats", body={"device_id": pending["id"], "state": "connected"}, expected=403
    )
    env.request("PATCH", "/admin/devices/" + pending["id"], body={"status": "revoked"})
    env.request(
        "POST", "/heartbeats", body={"device_id": pending["id"], "state": "connected"}, expected=403
    )
    member = env.user(status="pending")
    activity = seed_activity(env, user=member)
    env.request(
        "POST",
        "/heartbeats",
        body=heartbeat_for(activity, traffic_for(activity)),
        headers=member["headers"],
        expected=403,
    )
    assert stored_sample(env, activity) is None


def test_reader_roles_approval_mfa_and_session_boundaries(env):
    assert env.request("GET", "/admin/network-activity")["devices"] == []
    env.request("GET", "/admin/network-activity", headers={}, expected=401)
    for role in ("admin", "operator", "auditor", "member"):
        user = env.user(role=role, email=f"{role}@example.com")
        env.request(
            "GET",
            "/admin/network-activity",
            headers=user["headers"],
            expected=403 if role == "member" else 200,
        )
        if role == "auditor":
            env.request(
                "POST",
                "/admin/groups",
                body={"name": "Forbidden"},
                headers=user["headers"],
                expected=403,
            )
    pending = env.user(role="auditor", email="pending@example.com", status="pending")
    env.request("GET", "/admin/network-activity", headers=pending["headers"], expected=403)
    env.runtime.settings.require_admin_mfa = True
    assert (
        env.request("GET", "/admin/network-activity", expected=403)["error"]["code"]
        == "mfa_setup_required"
    )
    env.runtime.settings.require_admin_mfa = False
    with env.runtime.db.sessions.begin() as session:
        session.get(User, env.owner["user_id"]).totp_seed = env.runtime.keys.seal(
            "JBSWY3DPEHPK3PXP"
        )
    assert (
        env.request("GET", "/admin/network-activity", expected=403)["error"]["code"]
        == "mfa_required"
    )
    with env.runtime.db.sessions.begin() as session:
        auth = session.scalar(
            select(AuthSession).where(AuthSession.user_id == env.owner["user_id"])
        )
        auth.mfa_authenticated = True
    env.request("GET", "/admin/network-activity")
    with env.runtime.db.sessions.begin() as session:
        session.get(User, env.owner["user_id"]).email_verified_at = None
    env.request("GET", "/admin/network-activity", expected=403)
    with env.runtime.db.sessions.begin() as session:
        session.get(User, env.owner["user_id"]).email_verified_at = time.time()
        session.get(Membership, env.owner["membership_id"]).status = "suspended"
    env.request("GET", "/admin/network-activity", expected=403)
    with env.runtime.db.sessions.begin() as session:
        session.get(Membership, env.owner["membership_id"]).status = "approved"
        session.scalar(
            select(AuthSession).where(AuthSession.user_id == env.owner["user_id"])
        ).access_expires_at = time.time() - 1
    env.request("GET", "/admin/network-activity", expected=401)


def test_projection_is_allowlisted_read_only_and_retains_prior_safe_pending_semantics(
    env, monkeypatch
):
    activity = seed_activity(env, revision=2)
    with env.runtime.db.sessions.begin() as session:
        add_plan(
            session,
            activity["device"],
            activity["vpns"],
            activity["configurations"],
            status="failed",
            safe=False,
        )
        pending = add_plan(
            session,
            activity["device"],
            activity["vpns"],
            activity["configurations"],
            revision=3,
            status="rollback_pending",
            safe=False,
            previous=activity["plan"],
        )
    unmeasured = seed_activity(env)
    for state in ("conflict", "worker_unavailable", "degraded"):
        env.request(
            "POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity), state=state)
        )
        assert stored_sample(env, activity) is not None
    before = database_state(env)

    def forbidden_call(*args, **kwargs):
        pytest.fail("A network-activity GET must not invoke mutation or maintenance helpers")

    for module, names in (
        (admin, ("lock_organization", "audit", "reconcile_workers", "invalidate_plans")),
        (client_api, ("lock_organization", "plan_result", "maintenance")),
        (planner, ("maintenance", "plan_result", "reconcile_workers")),
    ):
        for name in names:
            monkeypatch.setattr(module, name, forbidden_call)
    statements = []

    def only_reads(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement)
        assert statement.lstrip().upper().startswith("SELECT")
        assert "FOR UPDATE" not in statement.upper()

    event.listen(env.runtime.db.engine, "before_cursor_execute", only_reads)
    try:
        graph = env.request("GET", "/admin/network-activity")
        assert len(statements) <= 10
        env.request("GET", "/admin/network-activity")
    finally:
        event.remove(env.runtime.db.engine, "before_cursor_execute", only_reads)
    assert database_state(env) == before
    assert set(graph) == {
        "schema_version",
        "generated_at",
        "poll_after_seconds",
        "traffic_source",
        "reachability",
        "truncated",
        "devices",
        "vpns",
        "plans",
    }
    assert graph["poll_after_seconds"] == 10 and graph["schema_version"] == 1
    assert datetime.fromisoformat(graph["generated_at"]).utcoffset().total_seconds() == 0
    assert not graph["truncated"]
    for device in graph["devices"]:
        assert set(device) == {
            "id",
            "name",
            "platform",
            "status",
            "last_seen_at",
            "reported_state",
            "traffic",
        }
    for vpn in graph["vpns"]:
        assert set(vpn) == {"id", "name", "worker_id", "status", "country_code", "city"}
    for plan in graph["plans"]:
        assert set(plan) == {
            "id",
            "device_id",
            "revision",
            "status",
            "is_safe",
            "lease_until",
            "selected_configurations",
            "vpn_ids",
            "previous_plan_id",
        }
    plans = {plan["id"]: plan for plan in graph["plans"]}
    assert plans[pending.id]["status"] == "rollback_pending" and not plans[pending.id]["is_safe"]
    assert plans[pending.id]["previous_plan_id"] == activity["plan"].id
    assert plans[activity["plan"].id]["status"] == "ready" and plans[activity["plan"].id]["is_safe"]
    devices = {device["id"]: device for device in graph["devices"]}
    assert devices[activity["device"].id]["traffic"]["plan_id"] == activity["plan"].id
    assert devices[unmeasured["device"].id]["traffic"] is None
    assert devices[unmeasured["device"].id]["last_seen_at"] is None
    assert devices[unmeasured["device"].id]["reported_state"] is None
    text = json.dumps(graph)
    for secret in (
        "RAW_GATEWAY_KEY",
        "PRIVATE_ENDPOINT",
        "192.168.123.0",
        "10.77.0.0",
        activity["device"].public_key,
    ):
        assert secret not in text
    for field in (
        "candidate",
        "public_key",
        "server_public_key",
        "endpoint",
        "local_subnets",
        "resources",
        "access_token",
        "snapshots",
    ):
        assert f'"{field}"' not in text


def test_projection_filters_tenant_json_and_same_device_sample_bindings(env):
    own, sibling = seed_activity(env), seed_activity(env)
    tenant = seed_user(env.runtime, email="foreign@example.com")
    foreign = seed_activity(env, user=tenant)
    with env.runtime.db.sessions.begin() as session:
        plan = session.get(ConnectionPlan, own["plan"].id)
        candidate = copy.deepcopy(plan.candidate)
        candidate["gateways"].append(
            {"vpn_id": foreign["vpns"][0].id, "worker_id": foreign["worker"].id}
        )
        plan.candidate = candidate
        plan.selected_configurations = [
            own["configurations"][0].id,
            foreign["configurations"][0].id,
            "invalid-id",
            {"private": "payload"},
        ]
        plan.previous_plan_id = sibling["plan"].id
        session.get(Device, own["device"].id).traffic_sample = {
            **traffic_for(sibling),
            "received_at": utc(time.time()),
        }
    graph = env.request("GET", "/admin/network-activity")
    assert {device["id"] for device in graph["devices"]} == {own["device"].id, sibling["device"].id}
    plan = next(plan for plan in graph["plans"] if plan["id"] == own["plan"].id)
    assert plan["vpn_ids"] == [own["vpns"][0].id]
    assert plan["selected_configurations"] == [own["configurations"][0].id]
    assert plan["previous_plan_id"] is None
    assert (
        next(device for device in graph["devices"] if device["id"] == own["device"].id)["traffic"]
        is None
    )
    assert foreign["vpns"][0].id not in json.dumps(graph)
    auth = env.login(tenant["email"])
    other = env.request(
        "GET",
        "/admin/network-activity",
        headers={"Authorization": "Bearer " + auth["access_token"]},
    )
    assert {device["id"] for device in other["devices"]} == {foreign["device"].id}
    assert own["plan"].id not in json.dumps(other)


def test_stale_expired_and_malformed_observations_are_null_without_read_cleanup(env, monkeypatch):
    member = env.user()
    activity = seed_activity(env, user=member)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    original = {**traffic_for(activity, now=now), "received_at": utc(now)}
    samples = [
        None,
        {},
        {**original, "sampled_at": utc(now - 31)},
        {**original, "received_at": utc(now - 31)},
        {**original, "received_at": utc(now + 1)},
        {**original, "sampled_at": utc(now + 6)},
        {**original, "private_key": "DO_NOT_EXPOSE"},
        {**original, "peers": [{**original["peers"][0], "rx_bytes": "18446744073709551616"}]},
    ]
    for sample in samples:
        with env.runtime.db.sessions.begin() as session:
            session.get(Device, activity["device"].id).traffic_sample = sample
        before = database_state(env)
        graph = env.request("GET", "/admin/network-activity")
        assert graph["devices"][0]["traffic"] is None
        assert database_state(env) == before
        assert "DO_NOT_EXPOSE" not in json.dumps(graph)
    for model, object_id, field, value in (
        (ConnectionPlan, activity["plan"].id, "lease_until", now - 1),
        (ConnectionPlan, activity["plan"].id, "is_safe", False),
        (Device, activity["device"].id, "status", "revoked"),
        (Membership, member["membership_id"], "status", "suspended"),
    ):
        with env.runtime.db.sessions.begin() as session:
            device = session.get(Device, activity["device"].id)
            device.traffic_sample = original
            row = session.get(model, object_id)
            previous = getattr(row, field)
            setattr(row, field, value)
        before = database_state(env)
        assert env.request("GET", "/admin/network-activity")["devices"][0]["traffic"] is None
        assert database_state(env) == before
        with env.runtime.db.sessions.begin() as session:
            setattr(session.get(model, object_id), field, previous)


def test_latest_request_and_latest_unexpired_safe_are_selected_independently(env):
    activity = seed_activity(env)
    with env.runtime.db.sessions.begin() as session:
        expired = add_plan(
            session, activity["device"], activity["vpns"], activity["configurations"], revision=2
        )
        expired.lease_until = time.time() - 1
        latest = add_plan(
            session,
            activity["device"],
            activity["vpns"],
            activity["configurations"],
            revision=3,
            status="provisioning",
            safe=False,
            previous=expired,
        )
    graph = env.request("GET", "/admin/network-activity")
    assert {plan["id"] for plan in graph["plans"]} == {activity["plan"].id, latest.id}
    assert (
        next(plan for plan in graph["plans"] if plan["id"] == latest.id)["previous_plan_id"] is None
    )
    with env.runtime.db.sessions.begin() as session:
        session.get(ConnectionPlan, activity["plan"].id).lease_until = time.time() - 1
    graph = env.request("GET", "/admin/network-activity")
    assert [plan["id"] for plan in graph["plans"]] == [latest.id]
    assert graph["devices"][0]["traffic"] is None


def test_projection_device_and_plan_limits_are_explicit_and_queries_are_bounded(env):
    activity = seed_activity(env)
    with env.runtime.db.sessions.begin() as session:
        for index in range(205):
            device = (
                activity["device"]
                if index == 0
                else Device(
                    organization_id=env.owner["organization_id"],
                    user_id=env.owner["user_id"],
                    name=f"Desktop {index}",
                    platform="linux",
                    public_key=wg_key(),
                    status="approved",
                )
            )
            if index != 0:
                session.add(device)
                session.flush()
                add_plan(session, device, activity["vpns"], activity["configurations"])
            add_plan(
                session,
                device,
                activity["vpns"],
                activity["configurations"],
                revision=0,
                status="failed",
                safe=False,
            )
            add_plan(
                session,
                device,
                activity["vpns"],
                activity["configurations"],
                revision=2,
                status="provisioning",
                safe=False,
            )
    for query, expected in (("", 100), ("?limit=1", 1), ("?limit=200", 200)):
        queries = []

        def count_query(connection, cursor, statement, parameters, context, executemany):
            queries.append(statement)

        event.listen(env.runtime.db.engine, "before_cursor_execute", count_query)
        try:
            graph = env.request("GET", "/admin/network-activity" + query)
        finally:
            event.remove(env.runtime.db.engine, "before_cursor_execute", count_query)
        assert len(queries) <= 10
        assert graph["truncated"]
        assert len(graph["devices"]) == expected
        assert len(graph["plans"]) == expected * 2 <= 400
        assert all(
            plan["device_id"] in {device["id"] for device in graph["devices"]}
            for plan in graph["plans"]
        )
        assert all(plan["revision"] in {1, 2} for plan in graph["plans"])
    for limit in (0, -1, 201, 1000, "2.5"):
        env.request("GET", f"/admin/network-activity?limit={limit}", expected=422)


def test_vpn_budget_is_bounded_reference_closed_and_never_projects_partial_traffic(env):
    activity = seed_activity(env, gateways=528)
    with env.runtime.db.sessions.begin() as session:
        first_plan = session.get(ConnectionPlan, activity["plan"].id)
        session.delete(first_plan)
        session.flush()
        for index in range(33):
            device = (
                activity["device"]
                if index == 0
                else Device(
                    organization_id=env.owner["organization_id"],
                    user_id=env.owner["user_id"],
                    name=f"Desktop {index}",
                    platform="linux",
                    public_key=wg_key(),
                    status="approved",
                )
            )
            if index != 0:
                session.add(device)
                session.flush()
            vpns = activity["vpns"][index * 16 : (index + 1) * 16]
            configurations = activity["configurations"][index * 16 : (index + 1) * 16]
            plan = add_plan(session, device, vpns, configurations)
            device = session.get(Device, device.id)
            device.diagnostic_state = "connected"
            device.traffic_sample = {
                **traffic_for({"plan": plan, "vpns": vpns}),
                "received_at": utc(time.time()),
            }
    graph = env.request("GET", "/admin/network-activity")
    assert graph["truncated"] and len(graph["vpns"]) == 512
    assert len(graph["devices"]) == len(graph["plans"]) == 33
    vpns = {vpn["id"] for vpn in graph["vpns"]}
    plans = {plan["id"]: plan for plan in graph["plans"]}
    assert all(
        set(plan["vpn_ids"]) <= vpns and len(plan["vpn_ids"]) <= 16 for plan in plans.values()
    )
    for device in graph["devices"]:
        sample = device["traffic"]
        if sample is not None:
            assert {peer["vpn_id"] for peer in sample["peers"]} <= set(
                plans[sample["plan_id"]]["vpn_ids"]
            )
    assert any(device["traffic"] is None for device in graph["devices"])


def test_key_rotation_and_revocation_clear_observations_on_existing_mutation_paths(env):
    activity = seed_activity(env)
    env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
    env.request(
        "POST", "/devices/" + activity["device"].id + "/rotate-key", body={"public_key": wg_key()}
    )
    assert stored_sample(env, activity) is None
    second = seed_activity(env)
    env.request("POST", "/heartbeats", body=heartbeat_for(second, traffic_for(second)))
    env.request("PATCH", "/admin/devices/" + second["device"].id, body={"status": "revoked"})
    assert stored_sample(env, second) is None


async def test_actual_plan_ack_pending_supersession_and_disconnect_traffic_lifecycle(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    old = env.configuration(vpn, [env.resource(vpn)])
    changed = env.configuration(vpn, [env.resource(vpn, destination="10.51.0.0/16")])
    env.grant(old)
    env.grant(changed)
    device = env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        requested = select_plan(env, device, [old])
        with env.runtime.db.sessions() as session:
            activity = {
                "device": session.get(Device, device["id"]),
                "plan": session.get(ConnectionPlan, requested["id"]),
                "vpns": [session.get(VPN, vpn["id"])],
            }
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
        assert stored_sample(env, activity) is None
        await acknowledge(env, client, listener, worker)
        assert env.request("GET", "/connection-plans/" + requested["id"])["status"] == "ready"
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
        assert stored_sample(env, activity) is not None
        pending = select_plan(env, device, [changed], revision=1)
        assert stored_sample(env, activity) is not None
        env.request(
            "POST",
            "/heartbeats",
            body=heartbeat_for(activity, traffic_for(activity), state="degraded"),
        )
        graph = env.request("GET", "/admin/network-activity")
        assert {plan["id"] for plan in graph["plans"]} == {requested["id"], pending["id"]}
        assert graph["devices"][0]["traffic"]["plan_id"] == requested["id"]
        await acknowledge(env, client, listener, worker)
        assert stored_sample(env, activity) is None
        with env.runtime.db.sessions() as session:
            activity["plan"] = session.get(ConnectionPlan, pending["id"])
        env.request("POST", "/heartbeats", body=heartbeat_for(activity, traffic_for(activity)))
        assert stored_sample(env, activity) is not None
        env.request("POST", "/connection-plans/" + pending["id"] + "/disconnect")
        assert stored_sample(env, activity) is None
        assert env.request("GET", "/admin/network-activity")["devices"][0]["traffic"] is None


def test_device_observation_migration_preserves_existing_rows_and_backfills_null(env):
    activity = seed_activity(env)
    env.runtime.db.engine.dispose()
    config = migration_config(env.runtime.settings)
    command.downgrade(config, "20261127_0004")
    with env.runtime.db.engine.connect() as connection:
        assert "traffic_sample" not in {
            column["name"] for column in inspect(connection).get_columns("devices")
        }
    with pytest.raises(ValueError, match="migrations"):
        env.runtime.db.require_current_schema()
    migrate(env.runtime.settings)
    env.runtime.db.require_current_schema()
    with env.runtime.db.sessions() as session:
        device = session.get(Device, activity["device"].id)
        assert device.name == activity["device"].name
        assert device.traffic_sample is None


def test_client_heartbeat_traffic_omission_is_still_valid():
    heartbeat = ClientHeartbeat.model_validate({"device_id": str(uuid4()), "state": "simulation"})
    assert heartbeat.traffic is None and heartbeat.plan_id is None

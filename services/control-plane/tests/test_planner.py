import base64
import copy
import time
from datetime import datetime

import aiohttp
import pytest
from conftest import acknowledge
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import func, select

from linklet_control.crypto import canonical, timestamp
from linklet_control.models import ConnectionPlan, Device, Worker, WorkerSnapshot
from linklet_control.schemas import DesiredSnapshot, SignedPlan


def select_plan(
    env, device, configurations, *, headers=None, local_subnets=None, expected=201, revision=None
):
    body = {
        "device_id": device["id"],
        "selected_configurations": [configuration["id"] for configuration in configurations],
        "local_subnets": local_subnets or [],
    }
    if revision is not None:
        body["selection_revision"] = revision
    return env.request("POST", "/connection-plans", body=body, headers=headers, expected=expected)


def verify(env, signed):
    SignedPlan.model_validate(signed)
    metadata = env.request("GET", "/meta", headers={})
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(metadata["plan_signing_public_key"]))
    key.verify(base64.b64decode(signed["signature"]), canonical(signed["plan"]))
    assert signed["key_id"] == metadata["key_id"]
    assert set(signed["plan"]) == {
        "schema_version",
        "plan_id",
        "organization_id",
        "revision",
        "device_id",
        "device_public_key",
        "client_tunnel_address",
        "expires_at",
        "selected_configurations",
        "gateways",
        "policy_revision",
    }
    assert "name" not in str(signed["plan"]) and "private_key" not in str(signed)


def semantic_snapshot(snapshot):
    result = copy.deepcopy(snapshot)
    result.pop("issued_at")
    result.pop("expires_at")
    result.pop("revision")
    for gateway in result["gateways"]:
        for peer in gateway["peers"]:
            peer.pop("expires_at")
    return canonical(result)


async def test_signed_plan_released_only_after_all_workers_apply_and_bound_expiry(env, listener):
    first, second = env.worker(name="First"), env.worker(name="Second")
    vpn_a, vpn_b = env.vpn(first), env.vpn(second, index=2)
    config_a = env.configuration(vpn_a, [env.resource(vpn_a)])
    config_b = env.configuration(
        vpn_b, [env.resource(vpn_b, destination="10.51.0.0/16", protocol="udp", ports=(53, 53))]
    )
    deadline = time.time() + 25
    env.grant(config_a, valid_until=timestamp(deadline))
    env.grant(config_b)
    device = env.device()
    async with (
        aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(first["certificate_pem"], first["key"]))
        ) as a,
        aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(second["certificate_pem"], second["key"]))
        ) as b,
    ):
        await acknowledge(env, a, listener, first)
        await acknowledge(env, b, listener, second)
        pending = select_plan(env, device, [config_a, config_b], revision=0)
        assert pending["status"] == "provisioning" and pending["signed_plan"] is None
        first_snapshot = await acknowledge(env, a, listener, first)
        assert env.request("GET", "/connection-plans/" + pending["id"])["signed_plan"] is None
        second_snapshot = await acknowledge(env, b, listener, second)
        ready = env.request("GET", "/connection-plans/" + pending["id"])
        assert ready["status"] == "ready"
        verify(env, ready["signed_plan"])
        plan = ready["signed_plan"]["plan"]
        assert plan["client_tunnel_address"] == device["tunnel_address"]
        assert len(plan["gateways"]) == 2
        assert datetime.fromisoformat(plan["expires_at"]).timestamp() <= deadline
        assert 0 < datetime.fromisoformat(plan["expires_at"]).timestamp() - time.time() <= 60
        for snapshot in (first_snapshot, second_snapshot):
            DesiredSnapshot.model_validate(snapshot)
            peer = snapshot["gateways"][0]["peers"][0]
            assert peer["allowed_ips"] == [device["tunnel_address"]]
            assert all(route not in peer["allowed_ips"] for route in plan["gateways"][0]["routes"])
            assert datetime.fromisoformat(peer["expires_at"]).timestamp() <= deadline
        altered = copy.deepcopy(plan)
        altered["client_tunnel_address"] = "100.96.0.200/32"
        with pytest.raises(InvalidSignature):
            Ed25519PublicKey.from_public_bytes(env.runtime.keys.public_key).verify(
                base64.b64decode(ready["signed_plan"]["signature"]), canonical(altered)
            )


async def test_same_vpn_merge_dedup_and_group_explicit_deny_overrides_base_allow(env, listener):
    member = env.user()
    worker = env.worker()
    vpn = env.vpn(worker)
    broad = env.resource(vpn, destination="10.50.0.0/16", ports=(80, 443))
    narrow = env.resource(vpn, destination="10.50.3.12/24", ports=(80, 443))
    config_a, config_b = env.configuration(vpn, [broad]), env.configuration(vpn, [broad, narrow])
    group = env.request("POST", "/admin/groups", body={"name": "Engineering"}, expected=201)
    env.request(
        "PATCH",
        "/admin/groups/" + group["id"],
        body={"user_ids": [member["user_id"], member["user_id"]]},
    )
    env.grant(config_a, subject_type="group", subject_id=group["id"])
    env.grant(config_b, subject_id=member["user_id"])
    env.request(
        "POST",
        "/admin/policies",
        body={
            "subject_type": "group",
            "subject_id": group["id"],
            "resource_id": narrow["id"],
            "action": "deny",
            "protocol": "tcp",
            "port_from": 443,
            "port_to": 443,
        },
        expected=201,
    )
    device = env.device(headers=member["headers"])
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        catalog = env.request(
            "GET", "/catalog?device_id=" + device["id"], headers=member["headers"]
        )
        assert len(catalog["vpns"][0]["configurations"]) == 2
        result = env.request(
            "POST",
            "/connection-plans/validate",
            body={
                "device_id": device["id"],
                "selected_configurations": [config_a["id"], config_a["id"], config_b["id"]],
                "local_subnets": [],
            },
            headers=member["headers"],
        )
        assert result["valid"]
        gateway = result["candidate"]["gateways"][0]
        assert gateway["routes"] == ["10.50.0.0/16", "10.50.3.0/24"]
        assert gateway["resources"][0] == {
            "destination": "10.50.3.0/24",
            "protocol": "tcp",
            "port_from": 443,
            "port_to": 443,
            "action": "deny",
        }
        assert (
            len(
                [
                    rule
                    for rule in gateway["resources"]
                    if rule["destination"] == broad["destination"] and rule["action"] == "allow"
                ]
            )
            == 1
        )
        plan = select_plan(env, device, [config_a, config_b], headers=member["headers"])
        snapshot = await acknowledge(env, client, listener, worker)
        assert snapshot["gateways"][0]["peers"][0]["resources"][0]["action"] == "deny"
        assert (
            env.request("GET", "/connection-plans/" + plan["id"], headers=member["headers"])[
                "status"
            ]
            == "ready"
        )
        env.request("PATCH", "/admin/groups/" + group["id"], body={"user_ids": []})
        denied = env.request("GET", "/connection-plans/" + plan["id"], headers=member["headers"])
        assert denied["status"] == "revocation_pending" and denied["signed_plan"] is None
        snapshot = await acknowledge(env, client, listener, worker)
        assert snapshot["gateways"][0]["peers"] == []
        assert (
            env.request("GET", "/connection-plans/" + plan["id"], headers=member["headers"])[
                "status"
            ]
            == "revoked"
        )
        env.request(
            "POST",
            "/connection-plans/validate",
            body={
                "device_id": device["id"],
                "selected_configurations": [config_a["id"]],
                "local_subnets": [],
            },
            headers=member["headers"],
            expected=404,
        )


async def test_atomic_cross_vpn_and_local_conflicts_do_not_create_plans_or_snapshots(env, listener):
    first, second = env.worker(name="First"), env.worker(name="Second")
    vpn_a, vpn_b = env.vpn(first), env.vpn(second, index=2)
    config_a = env.configuration(vpn_a, [env.resource(vpn_a, destination="10.50.0.0/16")])
    config_b = env.configuration(vpn_b, [env.resource(vpn_b, destination="10.50.1.0/24")])
    env.grant(config_a)
    env.grant(config_b)
    device = env.device()
    async with (
        aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(first["certificate_pem"], first["key"]))
        ) as a,
        aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(second["certificate_pem"], second["key"]))
        ) as b,
    ):
        await acknowledge(env, a, listener, first)
        await acknowledge(env, b, listener, second)
        with env.runtime.db.sessions() as session:
            count = session.scalar(select(func.count()).select_from(WorkerSnapshot))
            revisions = {
                worker.id: worker.desired_revision for worker in session.scalars(select(Worker))
            }
        selection = {
            "device_id": device["id"],
            "selected_configurations": [config_a["id"], config_b["id"]],
            "local_subnets": [],
        }
        validated = env.request("POST", "/connection-plans/validate", body=selection)
        assert not validated["valid"] and validated["conflicts"][0]["code"] == "cross_vpn_overlap"
        conflict = select_plan(env, device, [config_a, config_b], expected=409)
        assert conflict["error"]["conflicts"][0]["code"] == "cross_vpn_overlap"
        select_plan(env, device, [config_a], local_subnets=["10.50.17.9/24"], expected=409)
        for unknown in (
            {"dns": []},
            {"full_tunnel": True},
            {"private_key": "must never be accepted"},
        ):
            env.request("POST", "/connection-plans", body={**selection, **unknown}, expected=422)
        env.request(
            "POST",
            "/connection-plans",
            body={**selection, "local_subnets": ["::1/128"]},
            expected=422,
        )
        with env.runtime.db.sessions() as session:
            assert session.scalar(select(func.count()).select_from(ConnectionPlan)) == 0
            assert session.scalar(select(func.count()).select_from(WorkerSnapshot)) == count
            assert {
                worker.id: worker.desired_revision for worker in session.scalars(select(Worker))
            } == revisions
            assert session.get(Device, device["id"]).selection_revision == 0


async def test_default_deny_and_no_unauthorized_conflict_information(env, listener):
    member = env.user()
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    device = env.device(headers=member["headers"])
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        assert env.request(
            "GET", "/catalog?device_id=" + device["id"], headers=member["headers"]
        ) == {"vpns": []}
        error = env.request(
            "POST",
            "/connection-plans/validate",
            body={
                "device_id": device["id"],
                "selected_configurations": [configuration["id"]],
                "local_subnets": ["10.50.0.0/16"],
            },
            headers=member["headers"],
            expected=404,
        )
        assert set(error["error"]) == {"code", "message"}
        assert "10.50" not in str(error) and vpn["id"] not in str(error)
        env.grant(configuration, subject_type="device", subject_id=device["id"])
        assert env.request("GET", "/catalog?device_id=" + device["id"], headers=member["headers"])[
            "vpns"
        ]


async def test_worker_public_key_must_be_reported_before_plan_provisioning(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    env.grant(configuration)
    device = env.device()
    invalid = env.request(
        "POST",
        "/connection-plans/validate",
        body={
            "device_id": device["id"],
            "selected_configurations": [configuration["id"]],
            "local_subnets": [],
        },
    )
    assert invalid["conflicts"][0]["code"] == "worker_key_unavailable"
    select_plan(env, device, [configuration], expected=409)
    with env.runtime.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(ConnectionPlan)) == 0


@pytest.mark.parametrize("failure", ["reported_failure", "timeout"])
async def test_partial_provisioning_failure_emits_higher_rollback_and_retains_previous_safe(
    env, listener, failure
):
    first, second = env.worker(name="First"), env.worker(name="Second")
    vpn_a, vpn_b = env.vpn(first), env.vpn(second, index=2)
    old = env.configuration(vpn_a, [env.resource(vpn_a)])
    changed = env.configuration(
        vpn_a, [env.resource(vpn_a, destination="10.52.0.0/24", protocol="udp", ports=(1200, 1200))]
    )
    remote = env.configuration(vpn_b, [env.resource(vpn_b, destination="10.51.0.0/16")])
    for configuration in (old, changed, remote):
        env.grant(configuration)
    device = env.device()
    async with (
        aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(first["certificate_pem"], first["key"]))
        ) as a,
        aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(second["certificate_pem"], second["key"]))
        ) as b,
    ):
        await acknowledge(env, a, listener, first)
        await acknowledge(env, b, listener, second)
        previous = select_plan(env, device, [old])
        await acknowledge(env, a, listener, first)
        assert env.request("GET", "/connection-plans/" + previous["id"])["status"] == "ready"
        candidate = select_plan(env, device, [changed, remote], revision=1)
        assert candidate["signed_plan"] is None
        await acknowledge(env, a, listener, first)
        with env.runtime.db.sessions() as session:
            requested = dict(session.get(ConnectionPlan, candidate["id"]).worker_requirements)
        if failure == "reported_failure":
            await acknowledge(env, b, listener, second, error_code="apply_failed")
        else:
            with env.runtime.db.sessions.begin() as session:
                session.get(ConnectionPlan, candidate["id"]).provisioning_deadline = time.time() - 1
        result = env.request("GET", "/connection-plans/" + candidate["id"])
        assert result["status"] == "rollback_pending"
        assert result["error"]["code"] == "rollback_pending" and result["signed_plan"] is None
        with env.runtime.db.sessions() as session:
            plan = session.get(ConnectionPlan, candidate["id"])
            assert all(
                plan.rollback_requirements[worker_id] > revision
                for worker_id, revision in requested.items()
            )
            assert session.get(ConnectionPlan, previous["id"]).is_safe
            if failure == "reported_failure":
                assert (
                    session.get(Worker, second["worker_id"]).applied_revision
                    < requested[second["worker_id"]]
                )
        restored = await acknowledge(env, a, listener, first)
        assert restored["gateways"][0]["peers"][0]["resources"][0]["destination"] == "10.50.0.0/16"
        assert (
            env.request("GET", "/connection-plans/" + candidate["id"])["status"]
            == "rollback_pending"
        )
        empty = await acknowledge(env, b, listener, second)
        assert empty["gateways"][0]["peers"] == []
        failed = env.request("GET", "/connection-plans/" + candidate["id"])
        assert failed["status"] == "failed" and failed["signed_plan"] is None
        assert failed["error"]["code"] == (
            "provisioning_failed" if failure == "reported_failure" else "provisioning_timeout"
        )
        safe = env.request("GET", "/connection-plans/" + previous["id"])
        assert safe["status"] == "ready"
        verify(env, safe["signed_plan"])
        assert safe["signed_plan"]["plan"]["selected_configurations"] == [old["id"]]


async def test_global_worker_revisions_multiple_devices_and_owned_disconnect(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    env.grant(configuration)
    first, second = env.device(), env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        baseline = await acknowledge(env, client, listener, worker)
        plan_a = select_plan(env, first, [configuration])
        state_a = await acknowledge(env, client, listener, worker)
        plan_b = select_plan(env, second, [configuration])
        state_b = await acknowledge(env, client, listener, worker)
        assert baseline["revision"] < state_a["revision"] < state_b["revision"]
        assert len(state_b["gateways"][0]["peers"]) == 2
        assert len({peer["allowed_ips"][0] for peer in state_b["gateways"][0]["peers"]}) == 2
        other = env.user()
        env.request(
            "GET", "/connection-plans/" + plan_a["id"], headers=other["headers"], expected=404
        )
        env.request(
            "POST",
            "/connection-plans/" + plan_a["id"] + "/disconnect",
            headers=other["headers"],
            expected=404,
        )
        removed = env.request("POST", "/connection-plans/" + plan_a["id"] + "/disconnect")
        assert removed["status"] == "disconnecting" and removed["signed_plan"] is None
        state_c = await acknowledge(env, client, listener, worker)
        assert state_c["revision"] > state_b["revision"]
        assert [peer["device_id"] for peer in state_c["gateways"][0]["peers"]] == [second["id"]]
        assert env.request("GET", "/connection-plans/" + plan_a["id"])["status"] == "disconnected"
        assert env.request("GET", "/connection-plans/" + plan_b["id"])["status"] == "ready"
        empty = select_plan(env, second, [])
        assert empty["status"] == "disconnecting" and empty["signed_plan"] is None
        final = await acknowledge(env, client, listener, worker)
        assert final["gateways"][0]["peers"] == []
        assert env.request("GET", "/connection-plans/" + empty["id"])["status"] == "disconnected"


async def test_renewal_new_ack_revision_same_semantic_hash_and_expiry_reauthorization(
    env, listener, monkeypatch
):
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    env.grant(configuration)
    device = env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        plan = select_plan(env, device, [configuration])
        state = await acknowledge(env, client, listener, worker)
        ready = env.request("GET", "/connection-plans/" + plan["id"])
        with env.runtime.db.sessions() as session:
            original_hash = session.get(Worker, worker["worker_id"]).semantic_hash
        actual_now = time.time()
        monkeypatch.setattr(time, "time", lambda: actual_now + 10)
        renewed = env.request("GET", "/connection-plans/" + plan["id"])
        assert renewed["revision"] == ready["revision"]
        assert (
            renewed["signed_plan"]["plan"]["expires_at"]
            == ready["signed_plan"]["plan"]["expires_at"]
        )
        renewed_state = await acknowledge(env, client, listener, worker)
        assert renewed_state["revision"] > state["revision"]
        assert semantic_snapshot(renewed_state) == semantic_snapshot(state)
        assert (
            renewed_state["gateways"][0]["peers"][0]["expires_at"]
            > state["gateways"][0]["peers"][0]["expires_at"]
        )
        with env.runtime.db.sessions() as session:
            assert session.get(Worker, worker["worker_id"]).semantic_hash == original_hash
        fresh = env.request("GET", "/connection-plans/" + plan["id"])
        assert (
            fresh["signed_plan"]["plan"]["expires_at"]
            == renewed_state["gateways"][0]["peers"][0]["expires_at"]
        )
        monkeypatch.setattr(time, "time", lambda: actual_now + 80)
        expired = env.request("GET", "/connection-plans/" + plan["id"])
        assert expired["status"] == "revoked" and expired["signed_plan"] is None
        expired_state = await acknowledge(env, client, listener, worker)
        assert expired_state["revision"] > state["revision"]
        assert expired_state["gateways"][0]["peers"] == []


async def test_grant_revocation_removes_peers_pending_until_ack_and_denies_renewal(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    grant = env.grant(configuration)
    device = env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        plan = select_plan(env, device, [configuration])
        state = await acknowledge(env, client, listener, worker)
        env.request("PATCH", "/admin/grants/" + grant["id"], body={"status": "revoked"})
        revoked = env.request("GET", "/connection-plans/" + plan["id"])
        assert revoked["status"] == "revocation_pending" and revoked["signed_plan"] is None
        new_state = await acknowledge(env, client, listener, worker)
        assert new_state["revision"] > state["revision"] and new_state["gateways"][0]["peers"] == []
        assert env.request("GET", "/connection-plans/" + plan["id"])["status"] == "revoked"
        select_plan(env, device, [configuration], expected=404)
        assert env.request("GET", "/catalog?device_id=" + device["id"]) == {"vpns": []}


async def test_expired_and_future_grants_default_deny(env, listener, monkeypatch):
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    now = time.time()
    grant = env.grant(
        configuration, valid_from=timestamp(now + 30), valid_until=timestamp(now + 45)
    )
    device = env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        select_plan(env, device, [configuration], expected=404)
        monkeypatch.setattr(time, "time", lambda: now + 31)
        plan = select_plan(env, device, [configuration])
        state = await acknowledge(env, client, listener, worker)
        ready = env.request("GET", "/connection-plans/" + plan["id"])
        assert ready["signed_plan"]["plan"]["expires_at"] == grant["valid_until"]
        assert state["gateways"][0]["peers"][0]["expires_at"] == grant["valid_until"]
        monkeypatch.setattr(time, "time", lambda: now + 46)
        assert env.request("GET", "/connection-plans/" + plan["id"])["signed_plan"] is None
        select_plan(env, device, [configuration], expected=404)


async def test_stale_selection_revision_and_worker_revocation_not_claimed_enforced(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    env.grant(configuration)
    device = env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        plan = select_plan(env, device, [configuration], revision=0)
        await acknowledge(env, client, listener, worker)
        select_plan(env, device, [configuration], revision=0, expected=409)
        revoked = env.request(
            "PATCH", "/admin/workers/" + worker["worker_id"], body={"status": "revoked"}
        )
        assert revoked["reconciliation_status"] == "lease_expiry_pending"
        assert revoked["enforcement_deadline"] is not None
        listing = env.request("GET", "/admin/workers")["items"][0]
        assert listing["reconciliation_status"] == "lease_expiry_pending"
        assert listing["enforcement_deadline"] == revoked["enforcement_deadline"]
        result = env.request("GET", "/connection-plans/" + plan["id"])
        assert result["status"] == "revocation_pending" and result["signed_plan"] is None
        async with client.get(listener + "/worker/v1/desired-state") as response:
            assert response.status == 403


@pytest.mark.parametrize("disable_method", ["PATCH", "DELETE"])
async def test_disabling_resource_retains_independent_active_deny(env, listener, disable_method):
    worker = env.worker()
    vpn = env.vpn(worker)
    broad = env.resource(vpn)
    narrow = env.resource(vpn, destination="10.50.1.0/24")
    configuration = env.configuration(vpn, [broad])
    env.grant(configuration)
    policy = env.request(
        "POST",
        "/admin/policies",
        body={
            "subject_type": "user",
            "subject_id": env.owner["user_id"],
            "resource_id": narrow["id"],
            "action": "deny",
            "protocol": "tcp",
            "port_from": 443,
            "port_to": 443,
        },
        expected=201,
    )
    device = env.device()
    env.request(
        disable_method,
        "/admin/resources/" + narrow["id"],
        body={"status": "disabled"} if disable_method == "PATCH" else None,
    )
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        selected = select_plan(env, device, [configuration])
        snapshot = await acknowledge(env, client, listener, worker)
        ready = env.request("GET", "/connection-plans/" + selected["id"])
        rules = ready["signed_plan"]["plan"]["gateways"][0]["resources"]
        assert rules[0] == {
            "destination": "10.50.1.0/24",
            "protocol": "tcp",
            "port_from": 443,
            "port_to": 443,
            "action": "deny",
        }
        assert snapshot["gateways"][0]["peers"][0]["resources"][0] == rules[0]
        env.request(
            "POST",
            "/admin/policies",
            body={
                "subject_type": "user",
                "subject_id": env.owner["user_id"],
                "resource_id": narrow["id"],
                "action": "allow",
                "protocol": "tcp",
                "port_from": 443,
                "port_to": 443,
            },
            expected=409,
        )
        env.request("PATCH", "/admin/policies/" + policy["id"], body={"status": "disabled"})
        env.request(
            "PATCH", "/admin/policies/" + policy["id"], body={"status": "active"}, expected=409
        )


async def test_disabling_group_does_not_erase_its_deny_on_independent_user_grant(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    resource = env.resource(vpn)
    configuration = env.configuration(vpn, [resource])
    env.grant(configuration)
    group = env.request("POST", "/admin/groups", body={"name": "Restricted"}, expected=201)
    env.request("PATCH", "/admin/groups/" + group["id"], body={"user_ids": [env.owner["user_id"]]})
    env.request(
        "POST",
        "/admin/policies",
        body={
            "subject_type": "group",
            "subject_id": group["id"],
            "resource_id": resource["id"],
            "action": "deny",
            "protocol": "tcp",
            "port_from": 443,
            "port_to": 443,
        },
        expected=201,
    )
    env.request("PATCH", "/admin/groups/" + group["id"], body={"status": "disabled"})
    device = env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        validated = env.request(
            "POST",
            "/connection-plans/validate",
            body={
                "device_id": device["id"],
                "selected_configurations": [configuration["id"]],
                "local_subnets": [],
            },
        )
        assert validated["candidate"]["gateways"][0]["resources"][0]["action"] == "deny"


async def test_adjacent_same_vpn_resources_keep_exact_deduplicated_routes(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    left, right = (
        env.resource(vpn, destination="10.50.0.0/24"),
        env.resource(vpn, destination="10.50.1.0/24"),
    )
    configuration = env.configuration(vpn, [left, right, left])
    env.grant(configuration)
    device = env.device()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        validated = env.request(
            "POST",
            "/connection-plans/validate",
            body={
                "device_id": device["id"],
                "selected_configurations": [configuration["id"]],
                "local_subnets": [],
            },
        )
        gateway = validated["candidate"]["gateways"][0]
        assert gateway["routes"] == ["10.50.0.0/24", "10.50.1.0/24"]
        assert set(gateway["routes"]) == {
            rule["destination"] for rule in gateway["resources"] if rule["action"] == "allow"
        }

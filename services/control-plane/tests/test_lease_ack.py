import time

import aiohttp
from conftest import acknowledge
from sqlalchemy import select
from test_planner import select_plan

from linklet_control.models import Worker, WorkerSnapshot


async def test_heartbeat_cannot_ack_a_revision_that_was_never_delivered(env, listener):
    worker = env.worker()
    vpn = env.vpn(worker)
    with env.runtime.db.sessions() as session:
        revision = session.get(Worker, worker["worker_id"]).desired_revision
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        body = {
            "worker_id": worker["worker_id"],
            "version": "0.1.0",
            "capabilities": [],
            "applied_revision": revision,
            "gateway_status": [{"vpn_id": vpn["id"], "public_key": env.gateway_keys[vpn["id"]]}],
        }
        async with client.post(listener + "/worker/v1/heartbeat", json=body) as response:
            assert response.status == 409
            assert (await response.json())["error"]["code"] == "snapshot_not_delivered"
        with env.runtime.db.sessions() as session:
            assert session.get(Worker, worker["worker_id"]).applied_revision == 0
            assert (
                session.scalar(
                    select(WorkerSnapshot).where(
                        WorkerSnapshot.worker_id == worker["worker_id"],
                        WorkerSnapshot.revision == revision,
                    )
                ).delivered_at
                is None
            )
        await acknowledge(env, client, listener, worker)


async def test_multigateway_renewal_capped_to_slowest_acknowledged_peer_horizon(
    env, listener, monkeypatch
):
    first, second = env.worker(name="First"), env.worker(name="Second")
    vpn_a, vpn_b = env.vpn(first), env.vpn(second, index=2)
    config_a = env.configuration(vpn_a, [env.resource(vpn_a)])
    config_b = env.configuration(vpn_b, [env.resource(vpn_b, destination="10.51.0.0/16")])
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
        plan = select_plan(env, device, [config_a, config_b])
        await acknowledge(env, a, listener, first)
        initial = await acknowledge(env, b, listener, second)
        old_expiry = initial["gateways"][0]["peers"][0]["expires_at"]
        now = time.time()
        monkeypatch.setattr(time, "time", lambda: now + 10)
        pending = env.request("GET", "/connection-plans/" + plan["id"])
        assert pending["signed_plan"]["plan"]["expires_at"] == old_expiry
        await acknowledge(env, a, listener, first)
        assert (
            env.request("GET", "/connection-plans/" + plan["id"])["signed_plan"]["plan"][
                "expires_at"
            ]
            == old_expiry
        )
        monkeypatch.setattr(time, "time", lambda: now + 50)
        await acknowledge(env, b, listener, second, applied_revision=initial["revision"])
        monkeypatch.setattr(time, "time", lambda: now + 61)
        unavailable = env.request("GET", "/connection-plans/" + plan["id"])
        assert unavailable["signed_plan"] is None
        assert unavailable["error"]["code"] == "worker_lease_pending"
        renewed_b = await acknowledge(env, b, listener, second)
        # A's previously renewed horizon is the remaining limiting ACK until it also refreshes.
        bounded = env.request("GET", "/connection-plans/" + plan["id"])
        assert (
            bounded["signed_plan"]["plan"]["expires_at"]
            < renewed_b["gateways"][0]["peers"][0]["expires_at"]
        )
        renewed_a = await acknowledge(env, a, listener, first)
        final = env.request("GET", "/connection-plans/" + plan["id"])
        assert (
            final["signed_plan"]["plan"]["expires_at"]
            == renewed_a["gateways"][0]["peers"][0]["expires_at"]
        )

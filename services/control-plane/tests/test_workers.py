import asyncio
import hashlib
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import aiohttp
import pytest
from conftest import acknowledge, csr, wg_key
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from sqlalchemy import func, select

from linklet_control.models import Worker, WorkerCredential, WorkerRegistrationToken
from linklet_control.schemas import DesiredSnapshot


def test_enrollment_csr_identity_single_use_and_no_token_disclosure(env):
    token = env.request(
        "POST", "/admin/worker-registration-tokens", body={"name": "Fixed worker"}, expected=201
    )
    key, request = csr()
    invalid = env.request(
        "POST",
        "/workers/enroll",
        body={
            "registration_token": token["token"],
            "name": "Fixed worker",
            "csr_pem": "not a csr" * 10,
        },
        headers={},
        expected=422,
    )
    assert invalid["error"]["code"] == "invalid_csr"
    env.request(
        "POST",
        "/workers/enroll",
        body={
            "registration_token": token["token"],
            "name": "Supplied other name",
            "csr_pem": request,
        },
        headers={},
        expected=422,
    )
    worker = env.request(
        "POST",
        "/workers/enroll",
        body={"registration_token": token["token"], "name": "Fixed worker", "csr_pem": request},
        headers={},
        expected=201,
    )
    certificate = x509.load_pem_x509_certificate(worker["certificate_pem"].encode())
    assert (
        certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        == worker["worker_id"]
    )
    uri = certificate.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.UniformResourceIdentifier)[0]
    assert uri == f"urn:linklet:worker:{env.owner['organization_id']}:{worker['worker_id']}"
    assert certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    env.request(
        "POST",
        "/workers/enroll",
        body={"registration_token": token["token"], "name": "Fixed worker", "csr_pem": request},
        headers={},
        expected=401,
    )
    with env.runtime.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(Worker)) == 1
        stored = session.scalar(select(WorkerRegistrationToken))
        assert stored.token_hash == hashlib.sha256(token["token"].encode()).hexdigest()
    assert token["token"] not in str(env.request("GET", "/admin/workers"))
    assert token["token"] not in str(env.request("GET", "/admin/audit-events"))


def test_expired_enrollment_token_is_not_consumed(env):
    token = env.request(
        "POST", "/admin/worker-registration-tokens", body={"name": "Expired"}, expected=201
    )
    with env.runtime.db.sessions.begin() as session:
        session.scalar(select(WorkerRegistrationToken)).expires_at = time.time() - 1
    _key, request = csr()
    env.request(
        "POST",
        "/workers/enroll",
        body={"registration_token": token["token"], "name": "Expired", "csr_pem": request},
        headers={},
        expected=401,
    )
    with env.runtime.db.sessions() as session:
        assert session.scalar(select(WorkerRegistrationToken)).consumed_at is None
        assert session.scalar(select(func.count()).select_from(Worker)) == 0


def test_concurrent_enrollment_consumes_token_atomically(env):
    token = env.request(
        "POST", "/admin/worker-registration-tokens", body={"name": "Once"}, expected=201
    )
    requests = [csr()[1], csr()[1]]

    def enroll(request):
        return env.client.post(
            "/api/v1/workers/enroll",
            json={"registration_token": token["token"], "name": "Once", "csr_pem": request},
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(enroll, requests)) == [201, 401]
    with env.runtime.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(Worker)) == 1


async def test_genuine_tls_missing_certificate_and_forwarded_headers_cannot_authenticate(
    env, listener
):
    worker = env.worker()
    context = ssl.create_default_context(cadata=env.runtime.keys.ca_pem)
    with pytest.raises((aiohttp.ClientConnectionError, ssl.SSLError, asyncio.TimeoutError)):
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context)) as client:
            async with client.get(
                listener + "/worker/v1/desired-state",
                headers={
                    "X-SSL-Client-Cert": quote(worker["certificate_pem"]),
                    "X-Worker-Id": worker["worker_id"],
                },
            ):
                pass


async def test_valid_ca_but_unregistered_exact_fingerprint_is_rejected(env, listener):
    worker = env.worker()
    key, request = csr()
    certificate, _fingerprint, _expires = env.runtime.keys.issue_worker_certificate(
        env.runtime.keys.parse_csr(request), worker["organization_id"], worker["worker_id"], 3600
    )
    context = env.tls(certificate, key)
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context)) as client:
        async with client.get(
            listener + "/worker/v1/desired-state",
            headers={"X-SSL-Client-Cert": quote(worker["certificate_pem"])},
        ) as response:
            assert response.status == 403


async def test_tls_heartbeat_full_snapshot_and_revocation_checked_on_existing_connection(
    env, listener
):
    worker = env.worker()
    vpn = env.vpn(worker)
    context = env.tls(worker["certificate_pem"], worker["key"])
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context)) as client:
        snapshot = await acknowledge(env, client, listener, worker)
        DesiredSnapshot.model_validate(snapshot)
        assert snapshot["organization_id"] == env.owner["organization_id"]
        assert snapshot["worker_id"] == worker["worker_id"]
        assert snapshot["gateways"][0]["vpn_id"] == vpn["id"]
        assert snapshot["gateways"][0]["peers"] == []
        inventory = env.request("GET", "/admin/workers")["items"][0]
        assert (
            inventory["desired_revision"] == inventory["applied_revision"] == snapshot["revision"]
        )
        assert "reachable" not in inventory
        assert (
            env.request("GET", "/admin/vpns")["items"][0]["server_public_key"]
            == env.gateway_keys[vpn["id"]]
        )
        env.request("PATCH", "/admin/workers/" + worker["worker_id"], body={"status": "revoked"})
        async with client.get(listener + "/worker/v1/desired-state") as response:
            assert response.status == 403
        async with client.post(
            listener + "/worker/v1/heartbeat",
            json={
                "worker_id": worker["worker_id"],
                "version": "0.1.0",
                "capabilities": [],
                "applied_revision": snapshot["revision"],
                "gateway_status": [],
            },
        ) as response:
            assert response.status == 403


async def test_worker_identity_gateway_ownership_stale_revision_and_unknown_fields(env, listener):
    first, second = env.worker(name="First"), env.worker(name="Second")
    owned, other = env.vpn(first), env.vpn(second, index=2)
    context = env.tls(first["certificate_pem"], first["key"])
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context)) as client:
        snapshot = await acknowledge(env, client, listener, first)
        body = {
            "worker_id": first["worker_id"],
            "version": "0.1.0",
            "capabilities": [],
            "applied_revision": snapshot["revision"],
            "gateway_status": [
                {"vpn_id": owned["id"], "public_key": env.gateway_keys[owned["id"]]}
            ],
        }
        for changed, expected in [
            ({"worker_id": second["worker_id"]}, 403),
            ({"gateway_status": [{"vpn_id": other["id"], "public_key": wg_key()}]}, 403),
            ({"applied_revision": snapshot["revision"] - 1}, 409),
            ({"applied_revision": snapshot["revision"] + 1}, 409),
            ({"gateway_status": []}, 409),
            ({"arbitrary_shell": "id"}, 422),
            ({"error_code": "password in diagnostic"}, 422),
        ]:
            async with client.post(
                listener + "/worker/v1/heartbeat", json={**body, **changed}
            ) as response:
                assert response.status == expected, await response.text()
        with env.runtime.db.sessions() as session:
            assert session.get(Worker, first["worker_id"]).applied_revision == snapshot["revision"]
            assert session.get(Worker, second["worker_id"]).applied_revision == 0


async def test_database_expired_credential_rejected_even_with_valid_tls_leaf(env, listener):
    worker = env.worker()
    with env.runtime.db.sessions.begin() as session:
        session.scalar(select(WorkerCredential)).expires_at = time.time() - 1
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        async with client.get(listener + "/worker/v1/desired-state") as response:
            assert response.status == 403


async def test_certificate_rotation_retry_activation_and_old_revocation(env, listener):
    worker = env.worker()
    new_key, new_csr = csr()
    old_context = env.tls(worker["certificate_pem"], worker["key"])
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=old_context)) as old:
        async with old.post(listener + "/worker/v1/rotate", json={"csr_pem": new_csr}) as response:
            assert response.status == 200
            first = await response.json()
        # A response lost before persistence can be recovered by the exact CSR on the old identity.
        async with old.post(listener + "/worker/v1/rotate", json={"csr_pem": new_csr}) as response:
            assert response.status == 200
            assert await response.json() == first
        async with old.post(listener + "/worker/v1/rotate", json={"csr_pem": csr()[1]}) as response:
            assert response.status == 409
        async with old.get(listener + "/worker/v1/desired-state") as response:
            assert response.status == 200
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(first["certificate_pem"], new_key))
        ) as new:
            async with new.get(listener + "/worker/v1/desired-state") as response:
                assert response.status == 200
            async with old.get(listener + "/worker/v1/desired-state") as response:
                assert response.status == 403
            async with new.get(listener + "/worker/v1/desired-state") as response:
                assert response.status == 200
    with env.runtime.db.sessions() as session:
        credentials = list(
            session.scalars(select(WorkerCredential).order_by(WorkerCredential.created_at))
        )
        assert [credential.status for credential in credentials] == ["revoked", "active"]


async def test_unconfirmed_rotation_timeout_cancels_pending_without_bricking_original(
    env, listener
):
    worker = env.worker()
    key, request = csr()
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as old:
        async with old.post(listener + "/worker/v1/rotate", json={"csr_pem": request}) as response:
            first = await response.json()
        with env.runtime.db.sessions.begin() as session:
            pending = session.scalar(
                select(WorkerCredential).where(WorkerCredential.status == "pending")
            )
            pending.transition_expires_at = time.time() - 1
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(first["certificate_pem"], key))
        ) as canceled:
            async with canceled.get(listener + "/worker/v1/desired-state") as response:
                assert response.status == 403
        async with old.post(listener + "/worker/v1/rotate", json={"csr_pem": request}) as response:
            assert response.status == 200
            assert (await response.json())["certificate_pem"] != first["certificate_pem"]
        async with old.get(listener + "/worker/v1/desired-state") as response:
            assert response.status == 200


async def test_node_simulation_diagnostic_is_safe_but_never_acknowledges_provisioning(
    env, listener
):
    worker = env.worker()
    env.vpn(worker)
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        response = await acknowledge(
            env,
            client,
            listener,
            worker,
            applied_revision=0,
            error_code="simulation",
            extra={"gateway_status": [], "capabilities": ["simulation"]},
        )
        assert response["revision"] > 0
    inventory = env.request("GET", "/admin/workers")["items"][0]
    assert inventory["applied_revision"] == 0
    assert inventory["error_code"] == "simulation"

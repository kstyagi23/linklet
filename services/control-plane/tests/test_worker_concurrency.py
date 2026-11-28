import asyncio
import json
import os
import threading
import time
import uuid
from urllib.parse import urlsplit

import aiohttp
import pytest
from aiohttp import web
from conftest import PASSWORD, Environment, seed_user
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from linklet_control.api import create_app
from linklet_control.cli import migrate
from linklet_control.crypto import initialize_secrets
from linklet_control.db import lock_organization
from linklet_control.models import Organization, Worker
from linklet_control.runtime import Runtime
from linklet_control.settings import Settings
from linklet_control.workers import tls_context, worker_app


async def slow_body_case(env, listener):
    worker = env.worker()
    context = env.tls(worker["certificate_pem"], worker["key"])
    origin = urlsplit(listener)
    reader, writer = await asyncio.open_connection(
        origin.hostname, origin.port, ssl=context, server_hostname=origin.hostname
    )
    body = json.dumps(
        {
            "worker_id": worker["worker_id"],
            "version": "0.1.0",
            "capabilities": [],
            "applied_revision": 0,
            "gateway_status": [],
        }
    ).encode()
    headers = f"POST /worker/v1/heartbeat HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
    try:
        writer.write(headers + body[:1])
        await writer.drain()
        await asyncio.sleep(0.05)
        started = time.monotonic()
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=context), timeout=aiohttp.ClientTimeout(total=1)
        ) as client:
            async with client.get(listener + "/worker/v1/desired-state") as response:
                assert response.status == 200, await response.text()
        assert time.monotonic() - started < 1
        with env.runtime.db.sessions() as session:
            assert session.get(Worker, worker["worker_id"]).last_seen_at is None
        writer.write(body[1:])
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=2)
        assert response.startswith(b"HTTP/1.1 200"), response
    finally:
        writer.close()
        await writer.wait_closed()


async def test_real_mtls_partial_body_does_not_take_tenant_lock_or_block_other_request(
    env, listener
):
    await slow_body_case(env, listener)


async def test_real_mtls_body_read_timeout_has_no_database_mutation(env, listener):
    env.runtime.settings.worker_body_timeout_seconds = 0.15
    worker = env.worker()
    context = env.tls(worker["certificate_pem"], worker["key"])
    origin = urlsplit(listener)
    reader, writer = await asyncio.open_connection(
        origin.hostname, origin.port, ssl=context, server_hostname=origin.hostname
    )
    with env.runtime.db.sessions() as session:
        old_version = session.get(Organization, worker["organization_id"]).lock_version
    try:
        writer.write(
            b"POST /worker/v1/heartbeat HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{"
        )
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=1)
        assert response.startswith(b"HTTP/1.1 408"), response
        assert b"request_body_timeout" in response
        with env.runtime.db.sessions() as session:
            assert session.get(Organization, worker["organization_id"]).lock_version == old_version
            assert session.get(Worker, worker["worker_id"]).last_seen_at is None
    finally:
        writer.close()
        await writer.wait_closed()


async def lock_wait_case(env, listener):
    worker = env.worker()
    other_owner = seed_user(env.runtime, email="other-tenant@example.com")
    owner_auth = env.login(other_owner["email"])
    other_headers = {"Authorization": "Bearer " + owner_auth["access_token"]}
    other_token = env.request(
        "POST",
        "/admin/worker-registration-tokens",
        body={"name": "Other tenant"},
        headers=other_headers,
        expected=201,
    )
    from conftest import csr

    other_key, request = csr()
    other = env.request(
        "POST",
        "/workers/enroll",
        body={
            "name": "Other tenant",
            "registration_token": other_token["token"],
            "csr_pem": request,
        },
        headers={},
        expected=201,
    )
    locked, release = threading.Event(), threading.Event()

    def hold_lock():
        with env.runtime.db.sessions.begin() as session:
            lock_organization(session, worker["organization_id"])
            locked.set()
            if not release.wait(timeout=5):
                raise RuntimeError("Test lock was not released")

    holder = asyncio.create_task(asyncio.to_thread(hold_lock))
    assert await asyncio.to_thread(locked.wait, 2)
    blocked = None
    try:
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"])),
            timeout=aiohttp.ClientTimeout(total=3),
        ) as client:
            blocked = asyncio.create_task(client.get(listener + "/worker/v1/desired-state"))
            await asyncio.sleep(0.05)
            # A ticker must continue while SQL is waiting in a thread, not on this event loop.
            ticks = []
            for _ in range(3):
                await asyncio.sleep(0.02)
                ticks.append(time.monotonic())
            assert ticks[-1] - ticks[0] < 0.2
            if env.runtime.db.engine.dialect.name == "postgresql":
                async with aiohttp.ClientSession(
                    connector=aiohttp.TCPConnector(
                        ssl=env.tls(other["certificate_pem"], other_key)
                    ),
                    timeout=aiohttp.ClientTimeout(total=1),
                ) as independent:
                    async with independent.get(listener + "/worker/v1/desired-state") as response:
                        assert response.status == 200
            response = await blocked
            async with response:
                assert response.status == 503
                assert (await response.json())["error"]["code"] == "database_busy"
    finally:
        release.set()
        await holder
        if blocked is not None and not blocked.done():
            blocked.cancel()


async def test_sqlite_busy_timeout_wait_does_not_block_aiohttp_event_loop(env, listener):
    await lock_wait_case(env, listener)


@pytest.mark.skipif(
    not os.environ.get("LINKLET_TEST_DATABASE_URL"),
    reason="Parent-managed isolated PostgreSQL URL is required",
)
async def test_postgresql_mtls_slow_body_and_lock_timeouts(tmp_path):
    url = make_url(os.environ["LINKLET_TEST_DATABASE_URL"])
    assert url.drivername == "postgresql+psycopg"
    assert url.database == "linklet_test", (
        "Only the parent-managed isolated test database is accepted"
    )
    schema = "linklet_worker_regression_" + uuid.uuid4().hex
    administration = create_engine(url)
    with administration.begin() as connection:
        connection.execute(CreateSchema(schema))
    scoped = url.update_query_dict({"options": f"-c search_path={schema}"})
    state = tmp_path / "secrets"
    initialize_secrets(state)
    settings = Settings(
        environment="development",
        database_url=scoped.render_as_string(hide_password=False),
        state_dir=state,
        database_lock_timeout_ms=300,
        database_statement_timeout_ms=1000,
    )
    runtime = Runtime(settings)
    runner = None
    client = None
    try:
        migrate(settings)
        with runtime.db.engine.connect() as connection:
            assert connection.scalar(text("SHOW lock_timeout")) == "300ms"
            assert connection.scalar(text("SHOW statement_timeout")) == "1s"
        owner = seed_user(runtime)
        client = TestClient(create_app(runtime=runtime), client=("127.0.0.1", 49152))
        auth = client.post(
            "/api/v1/auth/login", json={"email": owner["email"], "password": PASSWORD}
        )
        assert auth.status_code == 200, auth.text
        env = Environment(
            runtime,
            client,
            owner,
            {"Authorization": "Bearer " + auth.json()["access_token"]},
            tmp_path,
        )
        runner = web.AppRunner(worker_app(runtime), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls_context(runtime))
        await site.start()
        listener = f"https://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        await slow_body_case(env, listener)
        await lock_wait_case(env, listener)
    finally:
        if runner is not None:
            await runner.cleanup()
        if client is not None:
            client.close()
        runtime.db.engine.dispose()
        with administration.begin() as connection:
            connection.execute(DropSchema(schema, cascade=True))
        administration.dispose()

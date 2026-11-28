"""Real PostgreSQL migration and cross-runtime transaction acceptance."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from linklet_control.api import create_app
from linklet_control.cli import bootstrap, migrate
from linklet_control.crypto import initialize_secrets
from linklet_control.settings import Settings
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url


@pytest.fixture
def postgres_settings(tmp_path):
    source = os.environ.get("LINKLET_TEST_DATABASE_URL")
    if not source:
        pytest.skip("Real PostgreSQL acceptance requires LINKLET_TEST_DATABASE_URL")
    url = make_url(source)
    if url.get_backend_name() != "postgresql" or url.database != "linklet_test":
        pytest.fail(
            "Only the explicitly isolated linklet_test PostgreSQL database is accepted"
        )
    schema = "linklet_accept_" + uuid.uuid4().hex
    engine = create_engine(url, isolation_level="AUTOCOMMIT")
    with engine.connect() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    query = dict(url.query)
    query["options"] = f"-csearch_path={schema}"
    scoped_url = url.set(query=query).render_as_string(hide_password=False)
    settings = Settings(
        environment="development",
        database_url=scoped_url,
        state_dir=tmp_path / "keys",
        worker_listener_enabled=False,
        provisioning_timeout_seconds=5,
    )
    initialize_secrets(settings.state_dir)
    migrate(settings)
    try:
        yield settings
    finally:
        with engine.connect() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        engine.dispose()


@pytest.fixture
def postgres_apps(postgres_settings):
    bootstrap(
        postgres_settings,
        "owner@example.com",
        "postgres-test-password-unique",
        "Test Owner",
        "Postgres Acceptance",
    )
    first = create_app(postgres_settings)
    second = create_app(postgres_settings)
    with ExitStack() as stack:
        a = stack.enter_context(
            TestClient(
                first, base_url="https://console.test", client=("127.0.0.1", 49152)
            )
        )
        b = stack.enter_context(
            TestClient(
                second, base_url="https://console.test", client=("127.0.0.1", 49153)
            )
        )
        auth = a.post(
            "/api/v1/auth/login",
            json={
                "email": "owner@example.com",
                "password": "postgres-test-password-unique",
            },
        )
        assert auth.status_code == 200
        token = auth.json()["access_token"]
        a.headers["Authorization"] = f"Bearer {token}"
        b.headers["Authorization"] = f"Bearer {token}"
        yield a, b, auth.json()


def test_versioned_schema_on_postgresql(postgres_settings):
    engine = create_engine(postgres_settings.database_url.get_secret_value())
    try:
        inspector = inspect(engine)
        tables = inspector.get_table_names()
        assert {
            "organizations",
            "users",
            "devices",
            "workers",
            "grants",
            "connection_plans",
            "audit_events",
            "alembic_version",
        }.issubset(tables)
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar()
        columns = {
            column["name"]
            for table in tables
            for column in inspector.get_columns(table)
        }
        assert "private_key" not in columns
    finally:
        engine.dispose()


def test_refresh_token_is_single_use_across_runtimes(postgres_apps):
    a, b, auth = postgres_apps
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(
            pool.map(
                lambda client: (
                    client.post(
                        "/api/v1/auth/refresh",
                        json={"refresh_token": auth["refresh_token"]},
                    ).status_code
                ),
                (a, b),
            )
        )
    assert sorted(outcomes) == [200, 401]


def test_enrollment_token_consumption_is_atomic_across_runtimes(postgres_apps):
    a, b, _ = postgres_apps
    issued = a.post(
        "/api/v1/admin/worker-registration-tokens", json={"name": "Postgres Node"}
    )
    assert issued.status_code in (200, 201)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local-test-csr")])
        )
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    payload = {
        "registration_token": issued.json()["token"],
        "name": "Postgres Node",
        "csr_pem": csr,
    }
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(
            pool.map(
                lambda client: (
                    client.post("/api/v1/workers/enroll", json=payload).status_code
                ),
                (a, b),
            )
        )
    assert len([status for status in outcomes if 200 <= status < 300]) == 1
    assert len([status for status in outcomes if status >= 400]) == 1


def test_approved_member_is_not_an_administrator_on_postgresql(postgres_apps):
    a, _, _ = postgres_apps
    registered = a.post(
        "/api/v1/auth/register",
        json={
            "email": "member@example.com",
            "password": "postgres-test-password-unique",
            "display_name": "Test Member",
        },
    )
    assert registered.status_code in (200, 201, 202)
    mail = a.get("/api/v1/admin/mail-outbox")
    assert mail.status_code == 200
    token = next(
        item["token"]
        for item in mail.json()["items"]
        if item["recipient"] == "member@example.com"
    )
    assert a.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 200
    members = a.get("/api/v1/admin/users").json()["items"]
    member = next(row for row in members if row["email"] == "member@example.com")
    approved = a.patch(
        f"/api/v1/admin/users/{member['id']}", json={"status": "approved"}
    )
    assert approved.status_code == 200
    login = a.post(
        "/api/v1/auth/login",
        json={
            "email": "member@example.com",
            "password": "postgres-test-password-unique",
        },
    )
    assert login.status_code == 200
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    assert a.get("/api/v1/me", headers=headers).json()["role"] == "member"
    for collection in ("users", "workers", "resources", "audit-events"):
        assert a.get("/api/v1/admin/" + collection, headers=headers).status_code == 403


def test_tenant_group_inventory_and_mutation_are_scoped_on_postgresql(
    postgres_apps, postgres_settings
):
    a, _, _ = postgres_apps
    first = a.post("/api/v1/admin/groups", json={"name": "First Tenant Group"})
    assert first.status_code == 201
    bootstrap(
        postgres_settings,
        "second-owner@example.com",
        "postgres-test-password-unique",
        "Second Owner",
        "Second Tenant",
    )
    login = a.post(
        "/api/v1/auth/login",
        json={
            "email": "second-owner@example.com",
            "password": "postgres-test-password-unique",
        },
    )
    assert login.status_code == 200
    second_headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    second = a.post(
        "/api/v1/admin/groups",
        json={"name": "Second Tenant Group"},
        headers=second_headers,
    )
    assert second.status_code == 201
    second_id = second.json()["id"]
    inventory = a.get("/api/v1/admin/groups").json()["items"]
    assert first.json()["id"] in {row["id"] for row in inventory}
    assert second_id not in {row["id"] for row in inventory}
    assert (
        a.patch(
            f"/api/v1/admin/groups/{second_id}", json={"status": "disabled"}
        ).status_code
        == 404
    )
    other_inventory = a.get("/api/v1/admin/groups", headers=second_headers).json()[
        "items"
    ]
    assert (
        next(row for row in other_inventory if row["id"] == second_id)["status"]
        == "active"
    )

import importlib.metadata
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

import pytest
from conftest import PASSWORD, csr
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import inspect, select, text

from alembic import command
from alembic.script import ScriptDirectory
from linklet_control.api import create_app
from linklet_control.cli import bootstrap, migrate, migration_config
from linklet_control.crypto import initialize_secrets, password_matches, write_secret
from linklet_control.db import Database
from linklet_control.models import Base, Membership, User
from linklet_control.settings import Settings


def executable(directory=None):
    directory = directory or Path(sys.executable).parent
    return directory / ("linklet-console.exe" if os.name == "nt" else "linklet-console")


def environment(directory):
    return {
        **{
            key: value
            for key, value in os.environ.items()
            if not key.startswith("LINKLET_") and key not in {"PYTHONPATH", "INSECURE_PASS"}
        },
        "LINKLET_ENV": "development",
        "LINKLET_DATABASE_URL": f"sqlite:///{directory / 'cli.sqlite3'}",
        "LINKLET_STATE_DIR": str(directory / "secrets"),
    }


def execute(program, args, directory, variables):
    return subprocess.run(
        [str(program), *args],
        cwd=directory,
        env=variables,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )


def free_port():
    with socket.socket() as socket_:
        socket_.bind(("127.0.0.1", 0))
        return socket_.getsockname()[1]


def http(url, *, body=None, headers=None, context=None):
    encoded = None if body is None else json.dumps(body).encode()
    request = Request(
        url, data=encoded, headers={"Content-Type": "application/json", **(headers or {})}
    )
    with urlopen(request, context=context, timeout=2) as response:
        return json.loads(response.read())


@pytest.mark.parametrize(
    "values",
    [
        {"environment": "production", "database_url": "sqlite:///unsafe.sqlite3"},
        {
            "environment": "production",
            "database_url": "postgresql+psycopg://user:secret@db/linklet",
        },
        {"environment": "development", "database_url": "postgresql://user:secret@db/linklet"},
        {
            "environment": "development",
            "database_url": "sqlite:///safe.sqlite3",
            "worker_url": "http://localhost:8443",
        },
        {
            "environment": "development",
            "database_url": "sqlite:///safe.sqlite3",
            "worker_url": "https://localhost:bad",
        },
        {
            "environment": "development",
            "database_url": "sqlite:///safe.sqlite3",
            "cors_origins": ["*"],
        },
    ],
)
def test_settings_reject_unsafe_fallback_and_transport(values, tmp_path):
    with pytest.raises(ValidationError):
        Settings(state_dir=tmp_path, **values)


def test_required_config_and_environment_alias(monkeypatch, tmp_path):
    for key in tuple(os.environ):
        if key.startswith("LINKLET_"):
            monkeypatch.delenv(key)
    with pytest.raises(ValidationError):
        Settings()
    monkeypatch.setenv("LINKLET_ENV", "development")
    monkeypatch.setenv("LINKLET_DATABASE_URL", "sqlite:///explicit.sqlite3")
    monkeypatch.setenv("LINKLET_STATE_DIR", str(tmp_path))
    assert Settings().environment == "development"
    production = Settings(
        environment="production",
        database_url="postgresql+psycopg://owner:secret@db/linklet",
        state_dir=tmp_path,
        smtp_host="smtp.example.com",
        smtp_from="noreply@example.com",
    )
    assert production.require_admin_mfa
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            database_url="postgresql+psycopg://owner:secret@db/linklet",
            state_dir=tmp_path,
            smtp_host="smtp.example.com",
            smtp_from="noreply@example.com",
            require_admin_mfa=False,
        )


def test_missing_secret_material_fails_startup_without_generating_keys(tmp_path):
    settings = Settings(
        environment="development", database_url="sqlite:///:memory:", state_dir=tmp_path
    )
    with pytest.raises(ValueError, match="secret material"):
        create_app(settings)
    assert not list(tmp_path.iterdir())


def test_alembic_migration_matches_orm_and_tenant_actor_constraints(tmp_path):
    state = tmp_path / "state"
    initialize_secrets(state)
    settings = Settings(
        environment="development",
        database_url=f"sqlite:///{tmp_path / 'migrated.sqlite3'}",
        state_dir=state,
    )
    migrate(settings)
    config = migration_config(settings)
    command.check(config)
    database = Database(settings)
    with database.engine.connect() as connection:
        assert (
            connection.execute(text("select version_num from alembic_version")).scalar()
            == ScriptDirectory.from_config(config).get_current_head()
        )
        assert set(inspect(connection).get_table_names()) == set(Base.metadata.tables) | {
            "alembic_version"
        }
        traffic = next(
            column
            for column in inspect(connection).get_columns("devices")
            if column["name"] == "traffic_sample"
        )
        assert traffic["nullable"]
        assert not connection.execute(text("PRAGMA foreign_key_check")).all()
        for table, name in [
            ("email_verifications", "fk_verification_membership"),
            ("worker_registration_tokens", "fk_worker_token_membership"),
            ("audit_events", "fk_audit_actor_membership"),
        ]:
            assert name in {
                constraint["name"] for constraint in inspect(connection).get_foreign_keys(table)
            }
    owner = bootstrap(settings, "bootstrap@example.com", PASSWORD, "Owner", "Organization")
    with database.sessions() as session:
        user = session.get(User, owner["user_id"])
        assert PASSWORD not in user.password_hash
        assert user.email_verified_at is not None
        assert (
            session.scalar(select(Membership).where(Membership.user_id == user.id)).role == "owner"
        )
    database.engine.dispose()


def test_postgresql_offline_ddl_compiles_all_migrations_without_fallback(tmp_path):
    settings = Settings(
        environment="production",
        database_url="postgresql+psycopg://owner:DO_NOT_LOG_PASSWORD@db/linklet",
        state_dir=tmp_path,
        smtp_host="smtp.example.com",
        smtp_from="noreply@example.com",
    )
    config = migration_config(settings)
    output = io.StringIO()
    config.output_buffer = output
    command.upgrade(config, "head", sql=True)
    sql = output.getvalue()
    assert "CREATE TABLE connection_plans" in sql
    assert "fk_audit_actor_membership" in sql
    assert "ALTER TABLE devices ADD COLUMN traffic_sample JSON" in sql
    assert "DO_NOT_LOG_PASSWORD" not in sql
    assert "sqlite" not in sql.lower()


def test_installed_cli_real_http_and_worker_tls_run_without_default_credentials(tmp_path):
    variables = environment(tmp_path)
    program = executable()
    assert program.is_file()
    initialized = execute(program, ["init-dev"], tmp_path, variables)
    assert initialized.returncode == 0, initialized.stderr
    assert json.loads(initialized.stdout)["users_created"] == 0
    public_ca = tmp_path / "public-ca.pem"
    exported = execute(
        program, ["export-worker-ca", "--output", str(public_ca)], tmp_path, variables
    )
    assert exported.returncode == 0, exported.stderr
    assert public_ca.read_text().startswith("-----BEGIN CERTIFICATE-----")
    assert "PRIVATE KEY" not in public_ca.read_text()
    migrated = execute(program, ["migrate"], tmp_path, variables)
    assert migrated.returncode == 0, migrated.stderr
    no_password = execute(
        program,
        [
            "bootstrap",
            "--email",
            "boot@example.com",
            "--display-name",
            "Owner",
            "--organization-name",
            "Organization",
        ],
        tmp_path,
        variables,
    )
    assert no_password.returncode == 2
    variables["LINKLET_BOOTSTRAP_PASSWORD"] = PASSWORD
    bootstrapped = execute(
        program,
        [
            "bootstrap",
            "--email",
            "boot@example.com",
            "--display-name",
            "Owner",
            "--organization-name",
            "Organization",
        ],
        tmp_path,
        variables,
    )
    assert bootstrapped.returncode == 0, bootstrapped.stderr
    assert PASSWORD not in bootstrapped.stdout + bootstrapped.stderr
    api_port, worker_port = free_port(), free_port()
    while api_port == worker_port:
        worker_port = free_port()
    variables.update(
        LINKLET_HOST="127.0.0.1",
        LINKLET_PORT=str(api_port),
        LINKLET_WORKER_PORT=str(worker_port),
        LINKLET_WORKER_URL=f"https://127.0.0.1:{worker_port}",
    )
    variables.pop("LINKLET_BOOTSTRAP_PASSWORD")
    process = subprocess.Popen(
        [str(program), "serve"],
        cwd=tmp_path,
        env=variables,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    url = f"http://127.0.0.1:{api_port}"
    try:
        ready = None
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            try:
                ready = http(url + "/readyz")
                break
            except (OSError, URLError):
                time.sleep(0.05)
        assert ready and ready["worker_listener"] == "listening"
        assert http(url + "/livez")["status"] == "alive"
        auth = http(
            url + "/api/v1/auth/login", body={"email": "boot@example.com", "password": PASSWORD}
        )
        headers = {"Authorization": "Bearer " + auth["access_token"]}
        meta = http(url + "/api/v1/meta")
        assert meta["worker_url"] == f"https://127.0.0.1:{worker_port}"
        token = http(
            url + "/api/v1/admin/worker-registration-tokens",
            body={"name": "Real transport node"},
            headers=headers,
        )
        key, request = csr()
        worker = http(
            url + "/api/v1/workers/enroll",
            body={
                "registration_token": token["token"],
                "name": "Real transport node",
                "csr_pem": request,
            },
        )
        certificate, private = tmp_path / "worker.pem", tmp_path / "worker.key"
        write_secret(certificate, worker["certificate_pem"].encode())
        from cryptography.hazmat.primitives import serialization

        write_secret(
            private,
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        context = ssl.create_default_context(cadata=worker["ca_certificate_pem"])
        context.load_cert_chain(str(certificate), str(private))
        snapshot = http(meta["worker_url"] + "/worker/v1/desired-state", context=context)
        assert snapshot["worker_id"] == worker["worker_id"] and snapshot["gateways"] == []
        acknowledged = http(
            meta["worker_url"] + "/worker/v1/heartbeat",
            context=context,
            body={
                "worker_id": worker["worker_id"],
                "version": "test-cli",
                "capabilities": ["simulation"],
                "applied_revision": snapshot["revision"],
                "gateway_status": [],
            },
        )
        assert acknowledged["revision"] == snapshot["revision"]
        assert "/api/v1/connection-plans" in http(url + "/openapi.json")["paths"]
        with pytest.raises((URLError, OSError)):
            http(
                meta["worker_url"] + "/worker/v1/desired-state",
                context=ssl.create_default_context(cadata=worker["ca_certificate_pem"]),
            )
    finally:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True, timeout=10
            )
        else:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=10)
        assert PASSWORD not in stdout + stderr


def test_cli_production_http_and_sqlite_rejected_without_secret_logging(tmp_path):
    variables = environment(tmp_path)
    variables.update(
        LINKLET_ENV="production",
        LINKLET_DATABASE_URL="postgresql+psycopg://user:SECRET_NOT_LOGGED@db/linklet",
        LINKLET_SMTP_HOST="smtp.example.com",
        LINKLET_SMTP_FROM="noreply@example.com",
    )
    rejected = execute(executable(), ["serve", "--host", "0.0.0.0"], tmp_path, variables)
    assert rejected.returncode == 2
    assert "SECRET_NOT_LOGGED" not in rejected.stdout + rejected.stderr
    variables["LINKLET_DATABASE_URL"] = "sqlite:///must-not-exist.sqlite3"
    rejected = execute(executable(), ["init-dev"], tmp_path, variables)
    assert rejected.returncode == 2
    assert not (tmp_path / "must-not-exist.sqlite3").exists()


@pytest.mark.parametrize("password", ["SHORTSECRET", "LONG_SECRET_" * 11])
def test_bootstrap_reports_password_requirements_without_disclosing_input(tmp_path, password):
    variables = environment(tmp_path)
    program = executable()
    assert execute(program, ["init-dev"], tmp_path, variables).returncode == 0
    assert execute(program, ["migrate"], tmp_path, variables).returncode == 0
    variables["LINKLET_BOOTSTRAP_PASSWORD"] = password
    result = execute(
        program,
        [
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
        tmp_path,
        variables,
    )
    assert result.returncode == 2
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "bootstrap_validation_failed"
    assert error["fields"] == {"password": "Password must contain 12-128 characters."}
    assert password not in result.stdout + result.stderr
    assert "input" not in error and "ctx" not in error
    database = Database(
        Settings(
            environment="development",
            database_url=variables["LINKLET_DATABASE_URL"],
            state_dir=Path(variables["LINKLET_STATE_DIR"]),
        )
    )
    with database.sessions() as session:
        assert session.scalar(select(User.id)) is None
    database.engine.dispose()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("email", "invalid-email"),
        ("display-name", " Local Admin"),
        ("organization-name", " Development"),
    ],
)
def test_bootstrap_reports_safe_nonpassword_validation_fields(tmp_path, field, value):
    variables = environment(tmp_path)
    variables["LINKLET_BOOTSTRAP_PASSWORD"] = "UNLOGGED_OWNER_PASSWORD"
    args = {
        "email": "admin@example.com",
        "display-name": "Local Admin",
        "organization-name": "Development",
    }
    args[field] = value
    result = execute(
        executable(),
        ["bootstrap", *[part for key, item in args.items() for part in ("--" + key, item)]],
        tmp_path,
        variables,
    )
    assert result.returncode == 2
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "bootstrap_validation_failed"
    assert field.replace("-", "_") in error["fields"]
    assert variables["LINKLET_BOOTSTRAP_PASSWORD"] not in result.stdout + result.stderr
    assert value not in result.stderr


@pytest.mark.parametrize("length", [12, 128])
def test_bootstrap_accepts_password_length_boundaries_and_never_overwrites_owner(tmp_path, length):
    variables = environment(tmp_path)
    program = executable()
    assert execute(program, ["init-dev"], tmp_path, variables).returncode == 0
    assert execute(program, ["migrate"], tmp_path, variables).returncode == 0
    variables["LINKLET_BOOTSTRAP_PASSWORD"] = "A" * length
    args = [
        "bootstrap",
        "--email",
        "admin@example.com",
        "--display-name",
        "Local Admin",
        "--organization-name",
        "Development",
    ]
    created = execute(program, args, tmp_path, variables)
    assert created.returncode == 0
    owner = json.loads(created.stdout)
    variables["LINKLET_BOOTSTRAP_PASSWORD"] = "DIFFERENT_UNLOGGED_PASSWORD"
    repeated = execute(program, args, tmp_path, variables)
    assert repeated.returncode == 2
    assert json.loads(repeated.stderr)["error"]["code"] == "bootstrap_user_exists"
    assert variables["LINKLET_BOOTSTRAP_PASSWORD"] not in repeated.stdout + repeated.stderr
    database = Database(
        Settings(
            environment="development",
            database_url=variables["LINKLET_DATABASE_URL"],
            state_dir=Path(variables["LINKLET_STATE_DIR"]),
        )
    )
    with database.sessions() as session:
        assert list(session.scalars(select(User.id))) == [owner["user_id"]]
        assert password_matches(session.get(User, owner["user_id"]).password_hash, "A" * length)
    database.engine.dispose()


def test_bootstrap_missing_password_is_actionable_without_a_traceback(tmp_path):
    result = execute(
        executable(),
        [
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
        tmp_path,
        environment(tmp_path),
    )
    assert result.returncode == 2
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "bootstrap_password_required"
    assert "interactive terminal" in error["message"]
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize(
    ("flag", "password", "expected_prompt"),
    [
        (None, "SHORTSECRET", "New owner password (12-128 characters): "),
        ("1", "", "New owner password (1-128 characters; INSECURE_PASS enabled): "),
    ],
)
def test_interactive_bootstrap_prompt_describes_password_policy(
    tmp_path, monkeypatch, capsys, flag, password, expected_prompt
):
    from linklet_control import cli

    for key, value in environment(tmp_path).items():
        if key.startswith("LINKLET_"):
            monkeypatch.setenv(key, value)
    monkeypatch.delenv("LINKLET_BOOTSTRAP_PASSWORD", raising=False)
    monkeypatch.delenv("INSECURE_PASS", raising=False)
    if flag is not None:
        monkeypatch.setenv("INSECURE_PASS", flag)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "linklet-console",
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    prompts = []

    def password_prompt(prompt):
        prompts.append(prompt)
        return password

    monkeypatch.setattr(cli.getpass, "getpass", password_prompt)
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 2
    assert prompts == [expected_prompt]
    captured = capsys.readouterr()
    if password:
        assert password not in captured.err


@pytest.mark.parametrize("value", ["true", "1", "TRUE", " true "])
def test_insecure_pass_explicit_development_override_allows_short_password_and_login(
    tmp_path, value
):
    variables = environment(tmp_path)
    program = executable()
    assert execute(program, ["init-dev"], tmp_path, variables).returncode == 0
    assert execute(program, ["migrate"], tmp_path, variables).returncode == 0
    variables.update(INSECURE_PASS=value, LINKLET_BOOTSTRAP_PASSWORD="abc")
    result = execute(
        program,
        [
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
        tmp_path,
        variables,
    )
    assert result.returncode == 0
    assert json.loads(result.stdout)["insecure_password_override"] is True
    assert variables["LINKLET_BOOTSTRAP_PASSWORD"] not in result.stdout + result.stderr
    variables["LINKLET_BOOTSTRAP_PASSWORD"] = "different"
    repeated = execute(
        program,
        [
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
        tmp_path,
        variables,
    )
    assert repeated.returncode == 2
    assert json.loads(repeated.stderr)["error"]["code"] == "bootstrap_user_exists"
    assert variables["LINKLET_BOOTSTRAP_PASSWORD"] not in repeated.stdout + repeated.stderr
    settings = Settings(
        environment="development",
        database_url=variables["LINKLET_DATABASE_URL"],
        state_dir=Path(variables["LINKLET_STATE_DIR"]),
    )
    with TestClient(create_app(settings), client=("127.0.0.1", 12345)) as client:
        logged_in = client.post(
            "/api/v1/auth/login", json={"email": "admin@example.com", "password": "abc"}
        )
        assert logged_in.status_code == 200
        assert logged_in.json()["access_token"]
        registered = client.post(
            "/api/v1/auth/register",
            json={"email": "other@example.com", "password": "abc", "display_name": "Other User"},
        )
        assert registered.status_code == 422


@pytest.mark.parametrize("value", [None, "false", "0", "yes", "2"])
def test_insecure_pass_unset_false_or_unknown_values_keep_normal_password_policy(tmp_path, value):
    variables = environment(tmp_path)
    variables["LINKLET_BOOTSTRAP_PASSWORD"] = "SHORTSECRET"
    if value is not None:
        variables["INSECURE_PASS"] = value
    result = execute(
        executable(),
        [
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
        tmp_path,
        variables,
    )
    assert result.returncode == 2
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "bootstrap_validation_failed"
    assert error["fields"]["password"] == "Password must contain 12-128 characters."
    assert variables["LINKLET_BOOTSTRAP_PASSWORD"] not in result.stdout + result.stderr


@pytest.mark.parametrize("password", ["", "LONG_SECRET_" * 11])
def test_insecure_pass_keeps_nonempty_and_login_length_limits(tmp_path, password):
    variables = environment(tmp_path)
    variables.update(INSECURE_PASS="true", LINKLET_BOOTSTRAP_PASSWORD=password)
    result = execute(
        executable(),
        [
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
        tmp_path,
        variables,
    )
    assert result.returncode == 2
    assert (
        json.loads(result.stderr)["error"]["fields"]["password"]
        == "Password must contain 1-128 characters."
    )
    if password:
        assert password not in result.stdout + result.stderr


def test_insecure_pass_is_rejected_in_production_before_reading_password_or_database(tmp_path):
    variables = environment(tmp_path)
    variables.update(
        LINKLET_ENV="production",
        LINKLET_DATABASE_URL="postgresql+psycopg://user:SECRET_NOT_LOGGED@db/linklet",
        LINKLET_SMTP_HOST="smtp.example.com",
        LINKLET_SMTP_FROM="noreply@example.com",
        INSECURE_PASS="1",
        LINKLET_BOOTSTRAP_PASSWORD="abc",
    )
    result = execute(
        executable(),
        [
            "bootstrap",
            "--email",
            "admin@example.com",
            "--display-name",
            "Local Admin",
            "--organization-name",
            "Development",
        ],
        tmp_path,
        variables,
    )
    assert result.returncode == 2
    assert json.loads(result.stderr)["error"]["code"] == "insecure_password_override_forbidden"
    assert "SECRET_NOT_LOGGED" not in result.stdout + result.stderr
    assert variables["LINKLET_BOOTSTRAP_PASSWORD"] not in result.stdout + result.stderr
    assert not Path(variables["LINKLET_STATE_DIR"]).exists()


def test_direct_bootstrap_cannot_bypass_production_password_guard(tmp_path):
    from linklet_control.errors import Problem

    settings = Settings(
        environment="production",
        database_url="postgresql+psycopg://user:secret@db/linklet",
        state_dir=tmp_path / "keys",
        smtp_host="smtp.example.com",
        smtp_from="noreply@example.com",
    )
    with pytest.raises(Problem) as error:
        bootstrap(
            settings, "admin@example.com", "abc", "Owner", "Organization", insecure_password=True
        )
    assert error.value.code == "insecure_password_override_forbidden"
    assert not settings.state_dir.exists()


def test_insecure_pass_never_relaxes_public_registration_schema(monkeypatch):
    from linklet_control.schemas import Register

    monkeypatch.setenv("INSECURE_PASS", "true")
    with pytest.raises(ValidationError):
        Register(email="user@example.com", password="abc", display_name="User")


def test_packaged_wheel_installed_cli_in_isolated_environment(tmp_path):
    project = Path(__file__).resolve().parents[1]
    build = subprocess.run(
        ["uv", "build", "--wheel", "--out-dir", str(tmp_path / "wheels"), str(project)],
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert build.returncode == 0, build.stderr
    wheel = next((tmp_path / "wheels").glob("*.whl"))
    created = subprocess.run(
        ["uv", "venv", "--python", sys.executable, str(tmp_path / "installed")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert created.returncode == 0, created.stderr
    scripts = tmp_path / "installed" / ("Scripts" if os.name == "nt" else "bin")
    constraints = "\n".join(
        f"{distribution.metadata['Name']}=={distribution.version}"
        for distribution in importlib.metadata.distributions()
        if distribution.metadata["Name"] != "linklet-control-plane"
    )
    installed = subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "--constraint",
            "-",
            "--python",
            str(scripts / ("python.exe" if os.name == "nt" else "python")),
            str(wheel),
        ],
        input=constraints,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert installed.returncode == 0, installed.stderr
    variables = environment(tmp_path)
    for args in (
        ["init-dev"],
        ["migrate"],
        ["export-openapi", "--output", str(tmp_path / "openapi.json")],
    ):
        command_ = execute(executable(scripts), args, tmp_path, variables)
        assert command_.returncode == 0, command_.stderr
    schema = json.loads((tmp_path / "openapi.json").read_text())
    assert "/api/v1/workers/enroll" in schema["paths"]
    assert schema["components"]["schemas"]["WorkerEnroll"]["additionalProperties"] is False


def test_http_transport_body_limits_and_explicit_cors(env):
    hostile = TestClient(env.client.app, client=("203.0.113.2", 12345))
    assert hostile.get("/api/v1/meta").status_code == 403
    response = env.client.post("/api/v1/auth/login", content=b"x" * 65537)
    assert response.status_code == 413
    response = env.client.get("/api/v1/meta", headers={"Origin": "https://untrusted.example.com"})
    assert "Access-Control-Allow-Origin" not in response.headers
    env.runtime.settings.environment = "production"
    assert env.client.get("/livez").status_code == 400


async def test_chunked_api_body_rejected_before_eof_and_without_authentication(env):
    import asyncio

    consumed = []
    sent = []

    async def receive():
        consumed.append(len(consumed))
        return {"type": "http.request", "body": b"x" * 32768, "more_body": True}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/auth/login",
        "raw_path": b"/api/v1/auth/login",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json"), (b"transfer-encoding", b"chunked")],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8080),
    }
    await asyncio.wait_for(env.client.app(scope, receive, send), timeout=1)
    assert sent[0]["status"] == 413
    assert consumed == [0, 1, 2]
    assert (b"connection", b"close") in sent[0]["headers"]


async def test_api_body_deadline_rejects_incomplete_stream_without_database_work(env):
    import asyncio

    env.runtime.settings.api_body_timeout_seconds = 0.1
    sent = []
    received = False

    async def receive():
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": b"{", "more_body": True}
        await asyncio.Event().wait()

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/auth/login",
        "raw_path": b"/api/v1/auth/login",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json"), (b"transfer-encoding", b"chunked")],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8080),
    }
    await asyncio.wait_for(env.client.app(scope, receive, send), timeout=1)
    assert sent[0]["status"] == 408
    assert b"request_body_timeout" in sent[1]["body"]

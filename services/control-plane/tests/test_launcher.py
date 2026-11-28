import json
import os
from pathlib import Path
from uuid import uuid4

import aiohttp
import pytest
from conftest import PASSWORD, acknowledge, csr, seed_user
from sqlalchemy import func, inspect, select
from sqlalchemy.exc import IntegrityError
from test_cli_settings import environment, executable, execute
from test_planner import select_plan

from alembic import command
from linklet_control.cli import bootstrap, migrate
from linklet_control.crypto import initialize_secrets, password_matches
from linklet_control.db import migration_config
from linklet_control.errors import Problem
from linklet_control.launcher import (
    LauncherAdminInput,
    LauncherGatewayInput,
    LauncherSelection,
    LauncherWorkerInput,
    launcher_admin,
    launcher_status,
    launcher_worker_gateway,
    launcher_worker_status,
    launcher_worker_token,
)
from linklet_control.launcher_files import validate_mfa_output, write_mfa_output
from linklet_control.models import (
    VPN,
    AuditEvent,
    Configuration,
    ConnectionPlan,
    Device,
    Grant,
    LauncherDefaultAdmin,
    LauncherRegistry,
    LauncherWorker,
    Membership,
    Organization,
    Resource,
    User,
    WorkerCredential,
    WorkerRegistrationToken,
)
from linklet_control.runtime import Runtime
from linklet_control.settings import Settings


@pytest.fixture
def fresh(tmp_path):
    state = tmp_path / "secrets"
    initialize_secrets(state)
    settings = Settings(
        environment="development",
        database_url=f"sqlite:///{tmp_path / 'launcher.sqlite3'}",
        state_dir=state,
    )
    migrate(settings)
    runtime = Runtime(settings)
    yield runtime
    runtime.db.engine.dispose()


def manage(env, **arguments):
    return launcher_admin(env.runtime.settings, LauncherAdminInput(**arguments))


def worker_arguments(env, **arguments):
    return LauncherWorkerInput(
        organization_id=env.owner["organization_id"],
        instance_id=arguments.pop("instance_id", uuid4()),
        name=arguments.pop("name", "Local Node"),
        **arguments,
    )


def managed_worker(env):
    manage(env)
    arguments = worker_arguments(env)
    issued = launcher_worker_token(env.runtime.settings, arguments)
    key, request = csr()
    enrolled = env.request(
        "POST",
        "/workers/enroll",
        headers={},
        body={"registration_token": issued["token"], "name": issued["name"], "csr_pem": request},
        expected=201,
    )
    return arguments, {**enrolled, "key": key}


def gateway_arguments(worker, selection, **overrides):
    return LauncherGatewayInput(
        organization_id=selection.organization_id,
        instance_id=selection.instance_id,
        worker_id=worker["worker_id"],
        name="Local Gateway",
        endpoint=overrides.pop("endpoint", "local-node.example.com:51820"),
        interface_name=overrides.pop("interface_name", "llwg0"),
        listen_port=overrides.pop("listen_port", 51820),
        server_address=overrides.pop("server_address", "10.254.0.10/32"),
        **overrides,
    )


def test_fresh_setup_requires_explicit_credentials_and_no_mutation(fresh):
    status = launcher_status(fresh.settings, LauncherSelection())
    assert (
        status["needs_admin"] and status["default_admin"] is None and status["organizations"] == []
    )
    with pytest.raises(Problem) as missing:
        launcher_admin(fresh.settings, LauncherAdminInput(email="owner@example.com"))
    assert missing.value.code == "launcher_setup_required"
    assert missing.value.details["fields"] == ["password"]
    with fresh.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(Organization)) == 0
        assert session.scalar(select(func.count()).select_from(User)) == 0
        assert session.get(LauncherRegistry, 1).lock_version == 0


def test_default_creation_and_same_password_noop_preserve_ids_hash_and_audit(fresh):
    arguments = LauncherAdminInput(
        email="Owner@EXAMPLE.com", organization_name="Org", display_name="Owner"
    )
    created = launcher_admin(fresh.settings, arguments, password=PASSWORD)
    assert created["created"] and not created["updated"] and created["email"] == "owner@example.com"
    with fresh.db.sessions() as session:
        encoded = session.get(User, created["user_id"]).password_hash
        events = session.scalar(select(func.count()).select_from(AuditEvent))
    same = launcher_admin(fresh.settings, arguments, password=PASSWORD)
    assert (
        same["organization_id"] == created["organization_id"]
        and same["user_id"] == created["user_id"]
    )
    assert not same["created"] and not same["updated"]
    with fresh.db.sessions() as session:
        assert session.get(User, created["user_id"]).password_hash == encoded
        assert session.scalar(select(func.count()).select_from(AuditEvent)) == events
    public = launcher_status(fresh.settings, LauncherSelection())
    assert not public["needs_admin"] and public["default_admin"]["user_id"] == created["user_id"]
    assert PASSWORD not in json.dumps(public)


def test_adopt_single_owner_without_password_does_not_revoke_existing_session(env):
    with env.runtime.db.sessions() as session:
        encoded = session.get(User, env.owner["user_id"]).password_hash
    result = manage(env)
    assert not result["created"] and result["updated"]
    assert result["user_id"] == env.owner["user_id"]
    env.request("GET", "/me")
    with env.runtime.db.sessions() as session:
        assert session.get(User, result["user_id"]).password_hash == encoded
        assert (
            session.get(LauncherDefaultAdmin, env.owner["organization_id"]).user_id
            == env.owner["user_id"]
        )


def test_explicit_managed_email_replacement_preserves_other_accounts_devices_and_grants(env):
    manage(env)
    device = env.device()
    other = env.user(role="owner", email="other-owner@example.com")
    with env.runtime.db.sessions() as session:
        encoded = session.get(User, env.owner["user_id"]).password_hash
    changed = manage(
        env,
        email="replacement@example.com",
        display_name="Renamed",
        organization_name="Updated Org",
    )
    assert (
        changed["updated"]
        and changed["user_id"] == env.owner["user_id"]
        and changed["organization_id"] == env.owner["organization_id"]
    )
    with env.runtime.db.sessions() as session:
        user = session.get(User, changed["user_id"])
        assert user.password_hash == encoded and user.display_name == "Renamed"
        assert session.get(User, other["user_id"]).email == "other-owner@example.com"
        assert session.get(Device, device["id"]).tunnel_address == device["tunnel_address"]
        assert session.scalar(select(func.count()).select_from(User)) == 2
    env.request("GET", "/me", expected=401)
    env.login("replacement@example.com")
    env.login("owner@example.com", expected=401)


def test_different_user_email_conflict_is_atomic(env):
    manage(env)
    other = env.user(email="taken@example.com")
    with env.runtime.db.sessions() as session:
        encoded = session.get(User, env.owner["user_id"]).password_hash
        count = session.scalar(select(func.count()).select_from(AuditEvent))
    with pytest.raises(Problem) as conflict:
        launcher_admin(
            env.runtime.settings,
            LauncherAdminInput(email=other["email"], display_name="Must Not Change"),
            password="New valid password 42!",
        )
    assert conflict.value.code == "launcher_email_conflict"
    with env.runtime.db.sessions() as session:
        owner = session.get(User, env.owner["user_id"])
        assert (
            owner.email == "owner@example.com"
            and owner.display_name == "Test user"
            and owner.password_hash == encoded
        )
        assert session.scalar(select(func.count()).select_from(AuditEvent)) == count
    env.request("GET", "/me")


def test_multiowner_first_adoption_requires_match_and_multi_tenant_requires_selection(env):
    other = env.user(role="owner", email="second-owner@example.com")
    with pytest.raises(Problem) as ambiguous:
        manage(env, email="new-address@example.com")
    assert ambiguous.value.code == "launcher_owner_selection_required"
    adopted = manage(env, email=other["email"])
    assert adopted["user_id"] == other["user_id"]
    replacement = manage(env, email="new-address@example.com")
    assert replacement["user_id"] == other["user_id"]
    foreign = seed_user(env.runtime, email="foreign@example.com")
    with pytest.raises(Problem) as multiple:
        manage(env)
    assert multiple.value.code == "launcher_organization_required"
    status = launcher_status(env.runtime.settings, LauncherSelection())
    assert status["organization_id"] is None and len(status["organizations"]) == 2
    selected = manage(env, organization_id=foreign["organization_id"])
    assert (
        selected["user_id"] == foreign["user_id"]
        and selected["organization_id"] == foreign["organization_id"]
    )


def test_managed_owner_demotion_is_not_implicitly_restored(env):
    manage(env)
    with env.runtime.db.sessions.begin() as session:
        session.get(Membership, env.owner["membership_id"]).role = "member"
    assert launcher_status(env.runtime.settings, LauncherSelection())["needs_admin"]
    with pytest.raises(Problem) as invalid:
        manage(env, email="must-not-change@example.com")
    assert invalid.value.code == "launcher_admin_binding_invalid"
    with env.runtime.db.sessions() as session:
        assert session.get(User, env.owner["user_id"]).email == "owner@example.com"
        assert session.get(Membership, env.owner["membership_id"]).role == "member"


def test_mfa_output_is_private_encrypted_and_not_reissued_on_noop(fresh):
    target = fresh.keys.directory / "setup.json"
    arguments = LauncherAdminInput(email="owner@example.com", enable_mfa=True, mfa_output=target)
    created = launcher_admin(fresh.settings, arguments, password=PASSWORD)
    contents = json.loads(target.read_text())
    assert contents["secret"] not in json.dumps(created)
    assert PASSWORD not in target.read_text()
    assert target.stat().st_mode & 0o077 == 0 if os.name != "nt" else True
    with fresh.db.sessions() as session:
        encrypted = session.get(User, created["user_id"]).totp_seed
        assert contents["secret"] not in encrypted
        assert fresh.keys.unseal(encrypted) == contents["secret"]
    rerun = launcher_admin(fresh.settings, arguments, password=PASSWORD)
    assert not rerun["updated"] and not rerun["created"]
    assert json.loads(target.read_text()) == contents
    with fresh.db.sessions() as session:
        assert session.get(User, created["user_id"]).totp_seed == encrypted
    new_path = fresh.keys.directory / "must-not-reexport.json"
    launcher_admin(fresh.settings, LauncherAdminInput(enable_mfa=True, mfa_output=new_path))
    assert not new_path.exists()


def test_existing_enabled_mfa_is_preserved_on_adoption_and_password_change(fresh):
    output = fresh.keys.directory / "bootstrap-seed"
    owner = bootstrap(
        fresh.settings, "owner@example.com", PASSWORD, "Owner", "Org", mfa_output=output
    )
    with fresh.db.sessions() as session:
        original = session.get(User, owner["user_id"]).totp_seed
    adopted = launcher_admin(
        fresh.settings, LauncherAdminInput(enable_mfa=True), password="Replacement password 42!"
    )
    assert adopted["mfa_enabled"] and adopted["mfa_setup_file"] is None
    with fresh.db.sessions() as session:
        assert session.get(User, owner["user_id"]).totp_seed == original


@pytest.mark.parametrize("password", ["", "x", "x" * 129])
def test_strong_password_invalid_source_leaves_fresh_database_empty(fresh, password):
    with pytest.raises(Problem):
        launcher_admin(
            fresh.settings, LauncherAdminInput(email="owner@example.com"), password=password
        )
    with fresh.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(User)) == 0
        assert session.scalar(select(func.count()).select_from(Organization)) == 0


def test_insecure_override_development_only_and_bootstrap_remains_no_overwrite(fresh):
    owner = launcher_admin(
        fresh.settings,
        LauncherAdminInput(email="owner@example.com"),
        password="x",
        insecure_password=True,
    )
    with fresh.db.sessions() as session:
        assert password_matches(session.get(User, owner["user_id"]).password_hash, "x")
    with pytest.raises(Problem) as existing:
        bootstrap(
            fresh.settings,
            "owner@example.com",
            "different",
            "Other",
            "Other",
            insecure_password=True,
        )
    assert existing.value.code == "bootstrap_user_exists"
    production = Settings(
        environment="production",
        database_url="postgresql+psycopg://user@db/linklet",
        state_dir=fresh.keys.directory,
        smtp_host="smtp.example.com",
        smtp_from="mail@example.com",
    )
    with pytest.raises(Problem) as blocked:
        launcher_admin(
            production,
            LauncherAdminInput(email="owner@example.com"),
            password="x",
            insecure_password=True,
        )
    assert blocked.value.code == "insecure_password_override_forbidden"


def test_invalid_output_and_late_failure_do_not_partially_mutate(fresh, monkeypatch):
    existing = fresh.keys.directory / "existing"
    existing.write_text("do not overwrite")
    with pytest.raises(Problem):
        launcher_admin(
            fresh.settings,
            LauncherAdminInput(email="owner@example.com", enable_mfa=True, mfa_output=existing),
            password=PASSWORD,
        )
    assert existing.read_text() == "do not overwrite"
    target = fresh.keys.directory / "rollback.json"

    def failing_audit(*_args, **_kwargs):
        raise RuntimeError("Late test failure")

    monkeypatch.setattr("linklet_control.launcher.audit", failing_audit)
    with pytest.raises(RuntimeError):
        launcher_admin(
            fresh.settings,
            LauncherAdminInput(email="owner@example.com", enable_mfa=True, mfa_output=target),
            password=PASSWORD,
        )
    assert not target.exists()
    with fresh.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(User)) == 0
        assert session.scalar(select(func.count()).select_from(LauncherDefaultAdmin)) == 0


async def test_password_change_revokes_sessions_and_only_affected_peers(env, listener):
    manage(env)
    other = env.user()
    worker = env.worker()
    vpn = env.vpn(worker)
    configuration = env.configuration(vpn, [env.resource(vpn)])
    env.grant(configuration)
    env.grant(configuration, subject_id=other["user_id"])
    owner_device = env.device()
    other_device = env.device(headers=other["headers"])
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=env.tls(worker["certificate_pem"], worker["key"]))
    ) as client:
        await acknowledge(env, client, listener, worker)
        owner_plan = select_plan(env, owner_device, [configuration])
        await acknowledge(env, client, listener, worker)
        other_plan = select_plan(env, other_device, [configuration], headers=other["headers"])
        snapshot = await acknowledge(env, client, listener, worker)
        with env.runtime.db.sessions() as session:
            policy_revision = session.get(
                Organization, env.owner["organization_id"]
            ).policy_revision
        changed = launcher_admin(
            env.runtime.settings, LauncherAdminInput(), password="Replacement password 42!"
        )
        assert changed["updated"]
        env.request("GET", "/me", expected=401)
        env.request("GET", "/me", headers=other["headers"])
        with env.runtime.db.sessions() as session:
            assert session.get(ConnectionPlan, owner_plan["id"]).status == "revocation_pending"
            assert session.get(ConnectionPlan, other_plan["id"]).status == "ready"
            assert (
                session.get(Organization, env.owner["organization_id"]).policy_revision
                == policy_revision
            )
            assert session.scalar(select(func.count()).select_from(Grant)) == 2
        remaining = await acknowledge(env, client, listener, worker)
        assert remaining["revision"] > snapshot["revision"]
        assert [peer["device_id"] for peer in remaining["gateways"][0]["peers"]] == [
            other_device["id"]
        ]
        env.login(env.owner["email"], password="Replacement password 42!")


def test_worker_tokens_are_single_use_hashed_and_atomically_bound_to_instance(env):
    manage(env)
    arguments = worker_arguments(env)
    first = launcher_worker_token(env.runtime.settings, arguments)
    second = launcher_worker_token(env.runtime.settings, arguments)
    key, request = csr()
    env.request(
        "POST",
        "/workers/enroll",
        headers={},
        body={"registration_token": first["token"], "name": first["name"], "csr_pem": request},
        expected=401,
    )
    worker = env.request(
        "POST",
        "/workers/enroll",
        headers={},
        body={"registration_token": second["token"], "name": second["name"], "csr_pem": request},
        expected=201,
    )
    state = launcher_worker_status(
        env.runtime.settings,
        LauncherSelection(
            organization_id=arguments.organization_id, instance_id=arguments.instance_id
        ),
    )
    assert state["worker_id"] == worker["worker_id"] and not state["public_key_ready"]
    assert first["token"] not in json.dumps(state) and second["token"] not in json.dumps(state)
    with env.runtime.db.sessions() as session:
        marker = session.scalar(select(LauncherWorker))
        assert marker.worker_id == worker["worker_id"]
        assert all(
            token.token_hash not in (first["token"], second["token"])
            for token in session.scalars(select(WorkerRegistrationToken))
        )
    with pytest.raises(Problem) as already:
        launcher_worker_token(env.runtime.settings, arguments)
    assert already.value.code == "launcher_managed_worker_exists"


def test_gateway_creation_update_is_idempotent_and_never_opens_resources(env):
    selection, worker = managed_worker(env)
    arguments = gateway_arguments(worker, selection)
    gateway = launcher_worker_gateway(env.runtime.settings, arguments)
    assert gateway["created"] and not gateway["updated"] and not gateway["public_key_ready"]
    repeated = launcher_worker_gateway(env.runtime.settings, arguments)
    assert (
        not repeated["created"]
        and not repeated["updated"]
        and repeated["vpn_id"] == gateway["vpn_id"]
    )
    assert repeated["desired_revision"] == gateway["desired_revision"]
    changed = launcher_worker_gateway(
        env.runtime.settings,
        gateway_arguments(
            worker, selection, endpoint="updated-node.example.com:51821", listen_port=51821
        ),
    )
    assert changed["updated"] and changed["vpn_id"] == gateway["vpn_id"]
    assert changed["desired_revision"] > gateway["desired_revision"]
    with env.runtime.db.sessions() as session:
        for model in (Configuration, Resource, Grant):
            assert session.scalar(select(func.count()).select_from(model)) == 0
        assert session.scalar(select(func.count()).select_from(WorkerCredential)) == 1


def test_worker_instance_and_foreign_gateway_conflicts_never_adopt_other_state(env):
    selection, worker = managed_worker(env)
    other = env.worker(name="Unmanaged")
    with pytest.raises(Problem) as mismatch:
        launcher_worker_gateway(env.runtime.settings, gateway_arguments(other, selection))
    assert mismatch.value.code == "launcher_worker_mismatch"
    foreign = seed_user(env.runtime, email="foreign@example.com")
    launcher_admin(
        env.runtime.settings, LauncherAdminInput(organization_id=foreign["organization_id"])
    )
    with pytest.raises(Problem) as instance:
        launcher_worker_token(
            env.runtime.settings,
            LauncherWorkerInput(
                organization_id=foreign["organization_id"],
                instance_id=selection.instance_id,
                name="Must Not Move",
            ),
        )
    assert instance.value.code == "launcher_instance_mismatch"
    with env.runtime.db.sessions.begin() as session:
        session.add(
            VPN(
                organization_id=env.owner["organization_id"],
                worker_id=worker["worker_id"],
                name="Unmanaged gateway",
                country_code="ZZ",
                city="Local",
                endpoint="elsewhere.example.com:51820",
                interface_name="llwg0",
                listen_port=51820,
                server_address="10.254.0.11/32",
            )
        )
    with pytest.raises(Problem) as conflict:
        launcher_worker_gateway(env.runtime.settings, gateway_arguments(worker, selection))
    assert conflict.value.code == "launcher_gateway_conflict"
    with env.runtime.db.sessions() as session:
        marker = session.scalar(select(LauncherWorker))
        assert marker.vpn_id is None and marker.organization_id == env.owner["organization_id"]
        assert session.scalar(select(VPN.name)) == "Unmanaged gateway"


@pytest.mark.parametrize(
    "bad",
    [
        {"server_address": "100.96.0.8/32"},
        {"server_address": "::1/128"},
        {"endpoint": "127.0.0.1:51820"},
        {"interface_name": "eth0"},
    ],
)
def test_invalid_gateway_metadata_does_not_create_any_partial_vpn(env, bad):
    selection, worker = managed_worker(env)
    with pytest.raises(Problem):
        launcher_worker_gateway(env.runtime.settings, gateway_arguments(worker, selection, **bad))
    with env.runtime.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(VPN)) == 0
        assert session.scalar(select(LauncherWorker)).vpn_id is None


def test_new_launcher_cli_accepts_only_environment_password_and_public_status(tmp_path):
    variables = environment(tmp_path)
    program = executable()
    for args in (["init-dev"], ["migrate"]):
        output = execute(program, args, tmp_path, variables)
        assert output.returncode == 0, output.stderr
    missing = execute(
        program, ["launcher-admin", "--email", "launch@example.com"], tmp_path, variables
    )
    assert (
        missing.returncode == 2
        and json.loads(missing.stderr)["error"]["code"] == "launcher_setup_required"
    )
    variables["LINKLET_LAUNCH_ADMIN_PASSWORD"] = PASSWORD
    created = execute(
        program,
        ["launcher-admin", "--email", "launch@example.com", "--enable-mfa"],
        tmp_path,
        variables,
    )
    assert created.returncode == 0, created.stderr
    root = json.loads(created.stdout)
    assert PASSWORD not in created.stdout + created.stderr
    assert root["mfa_enabled"] and Path(root["mfa_setup_file"]).is_file()
    secret = json.loads(Path(root["mfa_setup_file"]).read_text())["secret"]
    second = execute(
        program,
        ["launcher-admin", "--email", "launch@example.com", "--enable-mfa"],
        tmp_path,
        variables,
    )
    assert second.returncode == 0 and not json.loads(second.stdout)["updated"]
    status = execute(program, ["launcher-status"], tmp_path, variables)
    assert status.returncode == 0 and not json.loads(status.stdout)["needs_admin"]
    assert (
        secret not in status.stdout + status.stderr
        and PASSWORD not in status.stdout + status.stderr
    )
    refused = execute(program, ["launcher-admin", "--password", PASSWORD], tmp_path, variables)
    assert refused.returncode == 2 and PASSWORD not in refused.stdout + refused.stderr


def test_launcher_database_binding_constraints_and_migration_drift(env):
    manage(env)
    foreign = seed_user(env.runtime, email="foreign@example.com")
    with pytest.raises(IntegrityError), env.runtime.db.sessions.begin() as session:
        session.add(
            LauncherDefaultAdmin(
                organization_id=foreign["organization_id"], user_id=env.owner["user_id"]
            )
        )
        session.flush()
    config = migration_config(env.runtime.settings)
    command.check(config)
    with env.runtime.db.engine.connect() as connection:
        assert {"launcher_registry", "launcher_default_admins", "launcher_workers"}.issubset(
            inspect(connection).get_table_names()
        )


def test_one_time_mfa_file_is_private_at_creation_and_never_overwritten(tmp_path):
    if os.name != "nt":
        os.chmod(tmp_path, 0o700)
    target = validate_mfa_output(tmp_path / "mfa.json")
    write_mfa_output(target, b'{"secret":"one-time-test-seed"}\n')
    assert target.read_bytes() == b'{"secret":"one-time-test-seed"}\n'
    with pytest.raises(Problem):
        validate_mfa_output(target)
    with pytest.raises(OSError):
        write_mfa_output(target, b"must not overwrite")
    assert target.read_bytes() == b'{"secret":"one-time-test-seed"}\n'
    if os.name != "nt":
        assert target.stat().st_mode & 0o077 == 0


def test_installed_worker_cli_uses_normal_csr_and_only_owns_its_gateway(env):
    variables = environment(env.directory)
    variables["LINKLET_DATABASE_URL"] = env.runtime.settings.database_url.get_secret_value()
    variables["LINKLET_STATE_DIR"] = str(env.runtime.settings.state_dir)
    program = executable()
    adoption = execute(program, ["launcher-admin"], env.directory, variables)
    assert adoption.returncode == 0, adoption.stderr
    instance = str(uuid4())
    selection = ["--organization-id", env.owner["organization_id"], "--instance-id", instance]
    issued = execute(
        program,
        ["launcher-worker-token", *selection, "--name", "CLI Node"],
        env.directory,
        variables,
    )
    assert issued.returncode == 0, issued.stderr
    token = json.loads(issued.stdout)
    key, request = csr()
    enrolled = env.request(
        "POST",
        "/workers/enroll",
        headers={},
        body={"registration_token": token["token"], "name": token["name"], "csr_pem": request},
        expected=201,
    )
    arguments = [
        "launcher-worker-gateway",
        *selection,
        "--worker-id",
        enrolled["worker_id"],
        "--name",
        "CLI Gateway",
        "--endpoint",
        "cli-node.example.com:51820",
        "--interface-name",
        "llwg0",
        "--listen-port",
        "51820",
        "--server-address",
        "10.254.0.10/32",
    ]
    configured = execute(program, arguments, env.directory, variables)
    assert configured.returncode == 0, configured.stderr
    gateway = json.loads(configured.stdout)
    repeated = execute(program, arguments, env.directory, variables)
    assert repeated.returncode == 0 and not json.loads(repeated.stdout)["updated"]
    state = execute(program, ["launcher-worker-status", *selection], env.directory, variables)
    assert state.returncode == 0, state.stderr
    public = json.loads(state.stdout)
    assert public["worker_id"] == enrolled["worker_id"] and public["vpn_id"] == gateway["vpn_id"]
    assert public["control_connected"] is False and public["public_key_ready"] is False
    assert token["token"] not in state.stdout + state.stderr
    assert "PRIVATE KEY" not in configured.stdout + state.stdout

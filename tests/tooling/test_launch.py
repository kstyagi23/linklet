"""Launcher validation/supervision tests with no installers, servers, or VPNs."""

import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


def launcher():
    spec = importlib.util.spec_from_file_location(
        "linklet_launch_tests", ROOT / "scripts/launch.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def arguments(module, *values):
    return module.parser().parse_args(["--environment", "development", *values])


def test_launcher_defaults_and_quoted_password_argument():
    module = launcher()
    args = arguments(module, "--default-admin-password", "spaces --host are not flags")
    result = module.validate(args)
    assert result["host"] == "127.0.0.1"
    assert result["public_url"] == "http://127.0.0.1:5173"
    assert result["backend_url"] == "http://127.0.0.1:8080"
    assert result["worker_url"] == "https://127.0.0.1:8443"
    assert args.default_admin_password == "spaces --host are not flags"


def test_launcher_host_applies_to_all_servers_and_ipv6_urls():
    module = launcher()
    args = arguments(
        module,
        "--host",
        "::1",
        "--server-port",
        "8091",
        "--dashboard-port",
        "5179",
        "--worker-port",
        "8449",
    )
    result = module.validate(args)
    assert result["host"] == "::1"
    assert result["public_url"] == "http://[::1]:5179"
    assert result["backend_url"] == "http://[::1]:8091"
    assert result["worker_url"] == "https://[::1]:8449"


@pytest.mark.parametrize(
    "values,code",
    [
        (["--server-port", "5173"], "port_collision"),
        (["--host", "0.0.0.0"], "public_host_required"),
        (["--host", "not-an-ip"], "invalid_host"),
        (["--tls-cert", "certificate.pem"], "invalid_tls"),
        (["--worker-url", "http://localhost:8443"], "invalid_worker_url"),
        (["--wg-dry-run"], "wg_required"),
        (["--startup-timeout", "4"], "invalid_timeout"),
    ],
)
def test_invalid_launcher_settings_fail_before_dependencies(values, code):
    module = launcher()
    with pytest.raises(module.LaunchError) as error:
        module.validate(arguments(module, *values))
    assert error.value.code == code


def test_docker_worker_uses_tls_and_reachable_host_urls():
    module = launcher()
    with pytest.raises(module.LaunchError, match="non-loopback"):
        module.validate(arguments(module, "--wg", "--wg-backend", "docker"))
    result = module.validate(
        arguments(
            module,
            "--host",
            "0.0.0.0",
            "--public-host",
            "localhost",
            "--wg",
            "--wg-backend",
            "docker",
        )
    )
    assert result["tls"]
    assert result["backend_url"] == "https://127.0.0.1:8080"
    assert result["server_url"] == "https://host.docker.internal:8080"
    assert result["worker_url"] == "https://host.docker.internal:8443"
    assert result["public_api_url"] == "https://localhost:8080"


def test_http_gateway_has_only_fixed_loopback_target_and_no_launcher_credentials():
    module = launcher()
    calls = []
    supervisor = SimpleNamespace(
        spawn=lambda command, env: calls.append((command, env))
    )
    module.spawn_http_gateway(
        supervisor,
        sys.executable,
        "0.0.0.0",
        8080,
        "127.0.0.1",
        18080,
        "https://console.example.com:8080",
        {
            "PATH": "/trusted",
            "LINKLET_DATABASE_URL": "sqlite:///private",
            "LINKLET_LAUNCH_ADMIN_PASSWORD": "PUBLIC_TEST_PASSWORD",
            "CUSTOM_ADMIN_PASSWORD": "PUBLIC_TEST_PASSWORD",
            "INSECURE_PASS": "true",
        },
    )
    command, env = calls[0]
    assert command[command.index("--upstream-host") + 1] == "127.0.0.1"
    assert command[command.index("--upstream-port") + 1] == "18080"
    assert (
        command[command.index("--https-origin") + 1]
        == "https://console.example.com:8080"
    )
    assert env == {"PATH": "/trusted"}
    assert "PUBLIC_TEST_PASSWORD" not in " ".join(command)


def test_local_tls_upstream_ports_are_distinct_from_all_public_and_worker_ports():
    module = launcher()
    excluded = {5173, 8080, 8443}
    first = module.loopback_port("127.0.0.1", excluded)
    second = module.loopback_port("127.0.0.1", excluded)
    assert first != second
    assert first not in {5173, 8080, 8443}
    assert second not in {5173, 8080, 8443}
    assert first in excluded and second in excluded


def test_port_collision_does_not_stop_existing_socket():
    module = launcher()
    with socket.socket() as existing:
        existing.bind(("127.0.0.1", 0))
        existing.listen()
        port = existing.getsockname()[1]
        with pytest.raises(module.LaunchError) as error:
            module.check_ports("127.0.0.1", [port])
        assert error.value.code == "port_unavailable"
        assert existing.getsockname()[1] == port


def test_launcher_lock_and_instance_are_idempotent(tmp_path):
    module = launcher()
    first = module.LaunchLock(tmp_path)
    try:
        with pytest.raises(module.LaunchError) as error:
            module.LaunchLock(tmp_path)
        assert error.value.code == "launcher_already_running"
        value = module.instance(tmp_path)
        assert module.instance(tmp_path) == value
    finally:
        first.close()
    next_lock = module.LaunchLock(tmp_path)
    next_lock.close()


def test_corrupt_instance_is_not_silently_overwritten(tmp_path):
    module = launcher()
    path = tmp_path / "launcher-instance.json"
    path.write_text('{"instance_id":"invalid"}', encoding="utf-8")
    with pytest.raises(module.LaunchError):
        module.instance(tmp_path)
    assert path.read_text(encoding="utf-8") == '{"instance_id":"invalid"}'


def test_password_env_and_file_sources_do_not_echo_value(tmp_path, monkeypatch, capsys):
    module = launcher()
    monkeypatch.setenv("LAUNCH_SECRET_TEST", "owner test secret")
    assert (
        module.admin_password(
            arguments(module, "--default-admin-password-env", "LAUNCH_SECRET_TEST")
        )
        == "owner test secret"
    )
    path = tmp_path / "private-password"
    path.write_text("owner test secret\n", encoding="utf-8")
    os.chmod(path, 0o600)
    assert (
        module.admin_password(
            arguments(module, "--default-admin-password-file", str(path))
        )
        == "owner test secret"
    )
    assert "owner test secret" not in capsys.readouterr().out
    with pytest.raises(module.LaunchError):
        module.admin_password(
            arguments(module, "--default-admin-password-env", "MISSING_LAUNCH_SECRET")
        )


def test_check_only_never_creates_state_or_calls_backend(tmp_path, monkeypatch, capsys):
    module = launcher()
    state = tmp_path / "must-not-exist"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "launch.py",
            "--environment",
            "development",
            "--check-only",
            "--state-dir",
            str(state),
        ],
    )
    monkeypatch.setattr(module, "check_ports", lambda *_: None)
    dependencies = SimpleNamespace(
        prepare_dependencies=lambda options, runner: {
            "python": sys.executable,
            "conda_active": True,
        }
    )
    monkeypatch.setitem(sys.modules, "dependencies", dependencies)
    monkeypatch.setattr(
        module,
        "console",
        lambda *_: pytest.fail("Check-only called a mutating backend command"),
    )
    assert module.main() == 0
    assert not state.exists()
    output = json.loads(capsys.readouterr().out)
    assert output["mutations"] is False


def test_setup_only_does_not_spawn_servers_or_send_password_in_argv(
    tmp_path, monkeypatch, capsys
):
    module = launcher()
    state = tmp_path / "state"
    password = "not-a-real-owner-password"
    monkeypatch.setenv("PASSWORD_SOURCE_TEST", password)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "launch.py",
            "--environment",
            "development",
            "--api-only",
            "--setup-only",
            "--state-dir",
            str(state),
            "--default-admin-email",
            "owner@example.com",
            "--default-admin-password-env",
            "PASSWORD_SOURCE_TEST",
        ],
    )
    monkeypatch.setattr(module, "check_ports", lambda *_: None)
    dependencies = SimpleNamespace(
        prepare_dependencies=lambda options, runner: {
            "python": sys.executable,
            "conda_active": False,
            "env": dict(os.environ),
        }
    )
    monkeypatch.setitem(sys.modules, "dependencies", dependencies)
    calls = []

    def console(_python, args, env):
        calls.append((args, dict(env)))
        if args[0] == "launcher-status":
            return {"needs_admin": False}
        if args[0] == "launcher-admin":
            return {
                "organization_id": "00000000-0000-4000-8000-000000000001",
                "email": "owner@example.com",
                "mfa_enabled": False,
            }
        return {"status": "success"}

    monkeypatch.setattr(module, "console", console)
    monkeypatch.setattr(
        module,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "{}", ""),
    )
    monkeypatch.setattr(
        module.Supervisor,
        "spawn",
        lambda *_args, **_kwargs: pytest.fail("Setup-only spawned a server"),
    )
    assert module.main() == 0
    admin = next(entry for entry in calls if entry[0][0] == "launcher-admin")
    assert admin[1]["LINKLET_LAUNCH_ADMIN_PASSWORD"] == password
    assert "--organization-name" not in admin[0]
    assert "--display-name" not in admin[0]
    assert all(password not in " ".join(args) for args, _ in calls)
    assert password not in capsys.readouterr().out

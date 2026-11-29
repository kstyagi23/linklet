"""Actual offline launcher setup against a fresh private development database."""

import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
    urlopen,
)

import pytest
from linklet_control.crypto import password_matches
from linklet_control.db import Database
from linklet_control.models import User
from linklet_control.settings import Settings
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[2]


def available_ports():
    values = []
    for _ in range(3):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            values.append(listener.getsockname()[1])
    assert len(set(values)) == 3
    return values


def launch_setup(tmp_path, email, password, *, mfa=False):
    ports = available_ports()
    state = tmp_path / "console"
    database_url = f"sqlite:///{(tmp_path / 'console.db').as_posix()}"
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("LINKLET_")
        and key not in {"CONDA_PREFIX", "INSECURE_PASS"}
    }
    env["LAUNCH_INTEGRATION_PASSWORD"] = password
    command = [
        sys.executable,
        str(ROOT / "scripts/launch.py"),
        "--environment",
        "development",
        "--api-only",
        "--setup-only",
        "--no-install",
        "--state-dir",
        str(state),
        "--database-url",
        database_url,
        "--server-port",
        str(ports[0]),
        "--dashboard-port",
        str(ports[1]),
        "--worker-port",
        str(ports[2]),
        "--default-admin-email",
        email,
        "--default-admin-password-env",
        "LAUNCH_INTEGRATION_PASSWORD",
    ]
    if mfa:
        command.append("--enable-mfa")
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert result.returncode == 0, (
        "Isolated launcher setup failed; no secret process output was printed"
    )
    assert password not in result.stdout + result.stderr
    output = json.loads(result.stdout.strip().splitlines()[-1])
    assert output["status"] == "setup_complete" and output["servers_started"] is False
    return output, Settings(
        environment="development", database_url=database_url, state_dir=state
    )


def test_actual_launcher_initializes_and_updates_only_managed_admin_idempotently(
    tmp_path,
):
    first, settings = launch_setup(
        tmp_path, "first-owner@example.com", "launcher-first-password"
    )
    database = Database(settings)
    with database.sessions() as session:
        owner = session.scalar(select(User))
        owner_id = owner.id
        original_hash = owner.password_hash
        assert password_matches(original_hash, "launcher-first-password")
    repeated, _ = launch_setup(
        tmp_path, "first-owner@example.com", "launcher-first-password"
    )
    assert repeated["organization_id"] == first["organization_id"]
    with database.sessions() as session:
        assert session.get(User, owner_id).password_hash == original_hash
    replaced, _ = launch_setup(
        tmp_path, "new-owner@example.com", "launcher-changed-password", mfa=True
    )
    assert replaced["organization_id"] == first["organization_id"]
    assert replaced["mfa_enabled"] is True
    with database.sessions() as session:
        users = list(session.scalars(select(User)))
        assert len(users) == 1 and users[0].id == owner_id
        assert users[0].email == "new-owner@example.com"
        assert password_matches(users[0].password_hash, "launcher-changed-password")
        seed = users[0].totp_seed
    final, _ = launch_setup(
        tmp_path, "new-owner@example.com", "launcher-changed-password", mfa=True
    )
    with database.sessions() as session:
        assert session.get(User, owner_id).totp_seed == seed
    assert final["mfa_setup_file"] == replaced["mfa_setup_file"]
    database.engine.dispose()


def test_actual_launcher_starts_dashboard_api_on_custom_ports_and_proxy_login(tmp_path):
    _, settings = launch_setup(
        tmp_path, "live-owner@example.com", "launcher-live-password"
    )
    server_port, dashboard_port, worker_port = available_ports()
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("LINKLET_")
        and key not in {"CONDA_PREFIX", "INSECURE_PASS"}
    }
    command = [
        sys.executable,
        str(ROOT / "scripts/launch.py"),
        "--environment",
        "development",
        "--no-install",
        "--state-dir",
        str(settings.state_dir),
        "--database-url",
        settings.database_url.get_secret_value(),
        "--server-port",
        str(server_port),
        "--dashboard-port",
        str(dashboard_port),
        "--worker-port",
        str(worker_port),
    ]
    output = (tmp_path / "live-launch.log").open("wb")
    process = subprocess.Popen(
        command, cwd=ROOT, env=env, stdout=output, stderr=subprocess.STDOUT
    )
    url = f"http://127.0.0.1:{dashboard_port}"
    deadline = time.monotonic() + 60
    try:
        while time.monotonic() < deadline:
            assert process.poll() is None, (
                "Live isolated launcher exited; diagnostic log retained privately"
            )
            try:
                with urlopen(url + "/api/v1/meta", timeout=2) as response:
                    assert (
                        json.loads(response.read())["worker_url"]
                        == f"https://127.0.0.1:{worker_port}"
                    )
                break
            except (OSError, URLError):
                time.sleep(0.2)
        else:
            raise AssertionError("Live isolated launcher did not become ready")
        with urlopen(url, timeout=3) as response:
            assert response.status == 200 and b"<html" in response.read().lower()
        request = Request(
            url + "/api/v1/auth/login",
            data=json.dumps(
                {
                    "email": "live-owner@example.com",
                    "password": "launcher-live-password",
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urlopen(request, timeout=3) as response:
            assert json.loads(response.read())["access_token"]
    finally:
        if process.poll() is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                process.terminate()
        process.wait(timeout=20)
        output.close()


def test_actual_tls_launcher_accepts_http_redirects_and_browser_compatible_https(
    tmp_path,
):
    _, settings = launch_setup(
        tmp_path, "tls-owner@example.com", "launcher-browser-tls-password"
    )
    server_port, dashboard_port, worker_port = available_ports()
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("LINKLET_")
        and key not in {"CONDA_PREFIX", "INSECURE_PASS"}
    }
    command = [
        sys.executable,
        str(ROOT / "scripts/launch.py"),
        "--environment",
        "development",
        "--self-signed",
        "--no-install",
        "--state-dir",
        str(settings.state_dir),
        "--database-url",
        settings.database_url.get_secret_value(),
        "--server-port",
        str(server_port),
        "--dashboard-port",
        str(dashboard_port),
        "--worker-port",
        str(worker_port),
    ]
    output = (tmp_path / "tls-launch.log").open("wb")
    process = subprocess.Popen(
        command, cwd=ROOT, env=env, stdout=output, stderr=subprocess.STDOUT
    )
    dashboard_url = f"https://127.0.0.1:{dashboard_port}"
    api_url = f"https://127.0.0.1:{server_port}"
    try:
        ca = settings.state_dir / "browser-tls/ca.pem"
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            assert process.poll() is None, (
                "Isolated TLS launcher exited; log retained privately"
            )
            if ca.exists():
                context = ssl.create_default_context(cafile=str(ca))
                # This ECDSA-only TLS 1.2 path cannot negotiate the old Ed25519 listener.
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.maximum_version = ssl.TLSVersion.TLSv1_2
                context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
                opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
                try:
                    with opener.open(
                        dashboard_url + "/api/v1/meta", timeout=2
                    ) as response:
                        assert response.status == 200
                    break
                except (OSError, URLError):
                    pass
            time.sleep(0.2)
        else:
            raise AssertionError("Isolated TLS launcher did not become ready")

        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        http = build_opener(ProxyHandler({}), NoRedirect())
        for secure_url in (dashboard_url + "/", api_url + "/readyz"):
            with pytest.raises(HTTPError) as redirected:
                http.open(secure_url.replace("https:", "http:", 1), timeout=3)
            assert redirected.value.code == 308
            assert redirected.value.headers["Location"] == secure_url
            with opener.open(secure_url, timeout=3) as response:
                assert response.status == 200
        request = Request(
            dashboard_url + "/api/v1/auth/login",
            data=json.dumps(
                {
                    "email": "tls-owner@example.com",
                    "password": "launcher-browser-tls-password",
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
        )
        with opener.open(request, timeout=3) as response:
            assert json.loads(response.read())["access_token"]
    finally:
        if process.poll() is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                process.terminate()
        process.wait(timeout=20)
        output.close()

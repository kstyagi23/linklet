"""Exercise real local Console/Node/Connect protocols without activating a VPN.

All identities and data are isolated test fixtures. Node and optional Connect
run in explicit simulation. This is not privileged packet-level acceptance.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def free_port(excluded: set[int]) -> int:
    while True:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        if port not in excluded:
            return port


def http(
    base: str,
    method: str,
    path: str,
    data: dict | None = None,
    token: str | None = None,
    *,
    context: ssl.SSLContext | None = None,
) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(
        base + path,
        method=method,
        headers=headers,
        data=json.dumps(data).encode() if data is not None else None,
    )
    try:
        with urlopen(request, timeout=8, context=context) as response:
            return response.status, json.loads(response.read())
    except HTTPError as error:
        return error.code, json.loads(error.read())


def must(
    base: str,
    method: str,
    path: str,
    data: dict | None = None,
    token: str | None = None,
    **kwargs,
) -> dict:
    status, value = http(base, method, path, data, token, **kwargs)
    if not 200 <= status < 300:
        code = value.get("error", {}).get("code", "request_failed")
        raise RuntimeError(f"{method} {path} failed (HTTP {status}, {code})")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--desktop",
        action="store_true",
        help="Also run the real Rust Connect service in dry-run mode",
    )
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Verify real Console authentication in Chromium",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="Keep isolated test files for private local diagnostics",
    )
    args = parser.parse_args()
    suffix = ".exe" if os.name == "nt" else ""
    node = ROOT / "target/debug" / ("linklet-node" + suffix)
    connect = ROOT / "target/debug" / ("linklet-connect-service" + suffix)
    if not node.is_file() or (args.desktop and not connect.is_file()):
        parser.error("Run cargo build -p linklet-node -p linklet-connect first")
    if args.desktop:
        with socket.socket() as listener:
            try:
                listener.bind(("127.0.0.1", 43129))
            except OSError:
                parser.error(
                    "IPC port 43129 is already in use; no existing service will be stopped"
                )
    if args.browser:
        for browser_port in (5173, 1420):
            with socket.socket() as listener:
                try:
                    listener.bind(("127.0.0.1", browser_port))
                except OSError:
                    parser.error(
                        f"Browser test port {browser_port} is in use; no existing Vite server will be reused"
                    )

    approved_temp = Path(tempfile.gettempdir()) / "kilo"
    temp = Path(
        tempfile.mkdtemp(
            prefix="linklet-smoke-",
            dir=approved_temp if approved_temp.is_dir() else None,
        )
    )
    api_port = free_port({43129})
    worker_port = free_port({43129, api_port})
    api = f"http://127.0.0.1:{api_port}"
    worker = f"https://localhost:{worker_port}"
    email = "owner@example.com"
    member_email = "member@example.com"
    password = secrets.token_urlsafe(24)
    env = os.environ.copy()
    env.update(
        {
            "LINKLET_ENV": "development",
            "LINKLET_STATE_DIR": str(temp / "console"),
            "LINKLET_DATABASE_URL": f"sqlite:///{(temp / 'console/console.db').as_posix()}",
            "LINKLET_HOST": "127.0.0.1",
            "LINKLET_PORT": str(api_port),
            "LINKLET_WORKER_HOST": "127.0.0.1",
            "LINKLET_WORKER_PORT": str(worker_port),
            "LINKLET_WORKER_URL": worker,
            "LINKLET_CORS_ORIGINS": '["http://127.0.0.1:5173","http://localhost:5173"]',
            "LINKLET_BOOTSTRAP_PASSWORD": password,
            "NODE_TLS_REJECT_UNAUTHORIZED": "1",
        }
    )
    processes: list[subprocess.Popen] = []
    logfiles = []
    cli = [sys.executable, "-m", "linklet_control.cli"]

    def run(
        command: list[str], *, stdin: str | None = None
    ) -> subprocess.CompletedProcess:
        result = subprocess.run(
            command,
            input=stdin,
            text=True,
            capture_output=True,
            cwd=ROOT,
            env=env,
            timeout=45,
            check=False,
        )
        if result.returncode:
            # Error payloads can contain sensitive local state; retain them privately, not stdout.
            (temp / "command-failure.log").write_text(
                result.stdout + result.stderr, encoding="utf-8"
            )
            raise RuntimeError(
                f"A test component failed with exit status {result.returncode}; inspect isolated diagnostics"
            )
        return result

    def start(command: list[str], name: str) -> subprocess.Popen:
        output = (temp / f"{name}.log").open("wb")
        logfiles.append(output)
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        processes.append(process)
        return process

    def wait_for(check, *, timeout: float = 35) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(process.poll() is not None for process in processes):
                raise RuntimeError(
                    "A test component exited before the protocol checks finished"
                )
            try:
                if check():
                    return
            except (OSError, URLError, json.JSONDecodeError):
                pass
            time.sleep(0.25)
        raise RuntimeError("Timed out waiting for a local test component")

    try:
        run([*cli, "init-dev"])
        run([*cli, "migrate"])
        run(
            [
                *cli,
                "bootstrap",
                "--email",
                email,
                "--display-name",
                "Smoke Owner",
                "--organization-name",
                "Smoke Organization",
            ]
        )
        env.pop("LINKLET_BOOTSTRAP_PASSWORD", None)
        start([*cli, "serve"], "console")
        wait_for(lambda: http(api, "GET", "/api/v1/meta")[0] == 200)
        meta = must(api, "GET", "/api/v1/meta")
        owner = must(
            api, "POST", "/api/v1/auth/login", {"email": email, "password": password}
        )["access_token"]
        enrollment = must(
            api,
            "POST",
            "/api/v1/admin/worker-registration-tokens",
            {"name": "Smoke Node"},
            owner,
        )
        enrolled = run(
            [
                str(node),
                "enroll",
                "--control-plane-url",
                api,
                "--name",
                "Smoke Node",
                "--state-dir",
                str(temp / "node"),
                "--token-stdin",
                "--insecure-loopback-dev",
            ],
            stdin=enrollment["token"],
        )
        worker_id = json.loads(enrolled.stdout)["worker_id"]
        start(
            [
                str(node),
                "run",
                "--state-dir",
                str(temp / "node"),
                "--dry-run",
                "--heartbeat-seconds",
                "5",
            ],
            "node",
        )

        def observed_worker() -> dict | None:
            records = must(api, "GET", "/api/v1/admin/workers", token=owner)["items"]
            return next(
                (
                    row
                    for row in records
                    if row["id"] == worker_id and row.get("last_seen_at")
                ),
                None,
            )

        wait_for(observed_worker)
        assert observed_worker()["applied_revision"] == 0
        print(
            "PASS: Rust-generated CSR enrollment and genuine outbound mutual TLS; simulation acknowledges no networking"
        )

        must(
            api,
            "POST",
            "/api/v1/auth/register",
            {
                "email": member_email,
                "password": password,
                "display_name": "Smoke Member",
            },
        )
        outbox = must(api, "GET", "/api/v1/admin/mail-outbox", token=owner)["items"]
        verification = next(
            item["token"] for item in outbox if item["recipient"] == member_email
        )
        must(api, "POST", "/api/v1/auth/verify-email", {"token": verification})
        members = must(api, "GET", "/api/v1/admin/users", token=owner)["items"]
        membership = next(row for row in members if row["email"] == member_email)
        must(
            api,
            "PATCH",
            f"/api/v1/admin/users/{membership['id']}",
            {"status": "approved"},
            owner,
        )
        member = must(
            api,
            "POST",
            "/api/v1/auth/login",
            {"email": member_email, "password": password},
        )["access_token"]
        me = must(api, "GET", "/api/v1/me", token=member)
        assert me["role"] == "member"
        for collection in ("users", "resources", "workers", "audit-events"):
            assert (
                http(api, "GET", "/api/v1/admin/" + collection, token=member)[0] == 403
            )
        print(
            "PASS: verified, approved ordinary membership has no administrative inventory access"
        )

        ipc = "https://127.0.0.1:43129"
        ipc_token = None
        ipc_context = None
        if args.desktop:
            pin = temp / "plan-public-key.b64"
            pin.write_text(meta["plan_signing_public_key"] + "\n", encoding="ascii")
            ipc_file = temp / "ipc" / "ipc.token"
            start(
                [
                    str(connect),
                    "run",
                    "--dry-run",
                    "--server-url",
                    api,
                    "--insecure-loopback",
                    "--signing-public-key-file",
                    str(pin),
                    "--signing-key-id",
                    meta["key_id"],
                    "--state-dir",
                    str(temp / "connect"),
                    "--ipc-token-file",
                    str(ipc_file),
                ],
                "connect",
            )
            wait_for(
                lambda: (
                    ipc_file.is_file() and (ipc_file.parent / "ipc-ca.pem").is_file()
                )
            )
            ipc_token = ipc_file.read_text(encoding="ascii").strip()
            ipc_context = ssl.create_default_context(
                cafile=str(ipc_file.parent / "ipc-ca.pem")
            )
            assert http(ipc, "GET", "/ipc/v1/status", context=ipc_context)[0] == 401
            must(
                ipc,
                "POST",
                "/ipc/v1/login",
                {"email": member_email, "password": password},
                ipc_token,
                context=ipc_context,
            )
            status = must(
                ipc,
                "POST",
                "/ipc/v1/enroll",
                {"name": "Smoke Desktop"},
                ipc_token,
                context=ipc_context,
            )
            device_id = status["device"]["id"]
        else:
            device_id = must(
                api,
                "POST",
                "/api/v1/devices",
                {
                    "name": "Smoke Desktop",
                    "platform": "windows" if os.name == "nt" else "linux",
                    "public_key": base64.b64encode(bytes([3]) * 32).decode(),
                },
                member,
            )["id"]
        must(
            api,
            "PATCH",
            f"/api/v1/admin/devices/{device_id}",
            {"status": "approved"},
            owner,
        )
        assert (
            must(api, "GET", f"/api/v1/catalog?device_id={device_id}", token=member)[
                "vpns"
            ]
            == []
        )

        vpn = must(
            api,
            "POST",
            "/api/v1/admin/vpns",
            {
                "name": "Smoke Gateway",
                "worker_id": worker_id,
                "country_code": "DE",
                "city": "Frankfurt",
                "endpoint": "gateway.example.com:51820",
                "interface_name": "llwgsmoke",
                "listen_port": 51820,
                "server_address": "10.254.0.1/32",
                "server_public_key": base64.b64encode(bytes([4]) * 32).decode(),
            },
            owner,
        )
        resource = must(
            api,
            "POST",
            "/api/v1/admin/resources",
            {
                "name": "Smoke HTTPS",
                "vpn_id": vpn["id"],
                "destination": "10.50.0.0/16",
                "protocol": "tcp",
                "port_from": 443,
                "port_to": 443,
            },
            owner,
        )
        profile = must(
            api,
            "POST",
            "/api/v1/admin/configurations",
            {
                "name": "Smoke Access",
                "vpn_id": vpn["id"],
                "resource_ids": [resource["id"]],
            },
            owner,
        )
        grant = must(
            api,
            "POST",
            "/api/v1/admin/grants",
            {
                "subject_type": "user",
                "subject_id": me["user"]["id"],
                "configuration_id": profile["id"],
            },
            owner,
        )
        catalog = must(
            api, "GET", f"/api/v1/catalog?device_id={device_id}", token=member
        )
        assert catalog["vpns"][0]["configurations"][0]["id"] == profile["id"]
        assert "private_key" not in json.dumps(catalog)
        print(
            "PASS: public-key enrollment, manual device approval, scoped resource/profile/grant catalog"
        )

        if args.desktop:
            local_catalog = must(
                ipc, "GET", "/ipc/v1/catalog", token=ipc_token, context=ipc_context
            )
            assert local_catalog["vpns"][0]["configurations"][0]["id"] == profile["id"]
            status = must(
                ipc,
                "POST",
                "/ipc/v1/select",
                {"selected_configurations": [profile["id"]]},
                ipc_token,
                context=ipc_context,
            )
            assert status["simulation"] is True and status["state"] != "connected"
            print(
                "PASS: real Rust Connect HTTPS IPC/login/key enrollment/catalog; dry-run never reports connected"
            )
        else:
            code, candidate = http(
                api,
                "POST",
                "/api/v1/connection-plans",
                {
                    "device_id": device_id,
                    "selected_configurations": [profile["id"]],
                    "local_subnets": ["192.168.1.0/24"],
                },
                member,
            )
            assert code >= 400 or candidate.get("signed_plan") is None
            assert candidate.get("status") not in ("connected", "ready")
        assert observed_worker()["applied_revision"] == 0
        must(
            api,
            "PATCH",
            f"/api/v1/admin/grants/{grant['id']}",
            {"status": "revoked"},
            owner,
        )
        assert (
            must(api, "GET", f"/api/v1/catalog?device_id={device_id}", token=member)[
                "vpns"
            ]
            == []
        )
        print(
            "PASS: unavailable/simulated workers cannot authorize an active plan; revocation removes catalog access"
        )
        if args.browser:
            npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
            if not npm:
                raise RuntimeError("npm is required for the explicit browser smoke")
            env["VITE_CONTROL_PLANE_URL"] = api
            env["LINKLET_E2E_EMAIL"] = email
            env["LINKLET_E2E_PASSWORD"] = password
            env.pop("LINKLET_E2E_TOTP", None)
            env.setdefault(
                "PLAYWRIGHT_BROWSERS_PATH", str(approved_temp / "linklet-playwright")
            )
            result = run(
                [
                    npm,
                    "run",
                    "test:ui",
                    "--",
                    "--grep",
                    "Console authenticated real API smoke",
                ]
            )
            print(result.stdout)
            print(
                "PASS: real Chromium Console login, overview, worker inventory, and logout"
            )
        print(
            "Local protocol smoke passed. No WireGuard interface, route, firewall, or native service was installed."
        )
        return 0
    except (
        AssertionError,
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        StopIteration,
        subprocess.SubprocessError,
    ) as error:
        # Never echo process output, API tokens, certificate keys, or request payloads.
        print(
            f"Protocol smoke failed: {type(error).__name__}: {error}", file=sys.stderr
        )
        print(f"Isolated private diagnostics: {temp}", file=sys.stderr)
        args.keep = True
        return 1
    finally:
        for process in reversed(processes):
            if process.poll() is not None:
                continue
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                try:
                    os.killpg(process.pid, signal.SIGINT)
                except ProcessLookupError:
                    pass
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for output in logfiles:
            output.close()
        if args.keep:
            print(
                f"Isolated test files retained at {temp}; they are not the normal development database."
            )
        else:
            shutil.rmtree(temp)


if __name__ == "__main__":
    raise SystemExit(main())

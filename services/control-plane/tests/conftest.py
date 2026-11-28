import base64
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from linklet_control.api import create_app
from linklet_control.cli import migrate
from linklet_control.crypto import PASSWORDS, initialize_secrets, write_secret
from linklet_control.models import Membership, Organization, User
from linklet_control.runtime import Runtime
from linklet_control.settings import Settings
from linklet_control.workers import tls_context, worker_app

PASSWORD = "Vault test password 7! correct"


def wg_key():
    return base64.b64encode(
        x25519.X25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode()


def csr():
    key = ec.generate_private_key(ec.SECP256R1())
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted supplied name")])
        )
        .sign(key, hashes.SHA256())
    )
    return key, request.public_bytes(serialization.Encoding.PEM).decode()


def seed_user(
    runtime,
    *,
    organization_id=None,
    email="owner@example.com",
    role="owner",
    status="approved",
    verified=True,
):
    with runtime.db.sessions.begin() as session:
        if organization_id is None:
            organization = Organization(name="Test organization")
            session.add(organization)
            session.flush()
            organization_id = organization.id
        user = User(
            email=email,
            display_name="Test user",
            password_hash=PASSWORDS.hash(PASSWORD),
            email_verified_at=time.time() if verified else None,
            home_organization_id=organization_id,
        )
        session.add(user)
        session.flush()
        membership = Membership(
            organization_id=organization_id, user_id=user.id, role=role, status=status
        )
        session.add(membership)
        session.flush()
        return {
            "user_id": user.id,
            "membership_id": membership.id,
            "organization_id": organization_id,
            "email": email,
        }


@dataclass
class Environment:
    runtime: Runtime
    client: TestClient
    owner: dict
    headers: dict
    directory: Path
    gateway_keys: dict = field(default_factory=dict)

    def request(self, method, path, *, body=None, headers=None, expected=200):
        response = self.client.request(
            method,
            "/api/v1" + path,
            json=body,
            headers=self.headers if headers is None else headers,
        )
        assert response.status_code == expected, response.text
        return response.json()

    def login(self, email, *, password=PASSWORD, totp_code=None, expected=200):
        body = {"email": email, "password": password}
        if totp_code is not None:
            body["totp_code"] = totp_code
        return self.request("POST", "/auth/login", body=body, headers={}, expected=expected)

    def user(self, *, role="member", email="member@example.com", status="approved"):
        user = seed_user(
            self.runtime,
            organization_id=self.owner["organization_id"],
            email=email,
            role=role,
            status=status,
        )
        auth = self.login(email)
        user["headers"] = {"Authorization": "Bearer " + auth["access_token"]}
        user["auth"] = auth
        return user

    def device(self, *, headers=None, approve=True):
        device = self.request(
            "POST",
            "/devices",
            body={"name": "Desktop", "platform": "windows", "public_key": wg_key()},
            headers=headers,
            expected=201,
        )
        if approve:
            device = self.request(
                "PATCH", "/admin/devices/" + device["id"], body={"status": "approved"}
            )
        return device

    def worker(self, *, name="Node"):
        issued = self.request(
            "POST", "/admin/worker-registration-tokens", body={"name": name}, expected=201
        )
        key, request = csr()
        enrolled = self.request(
            "POST",
            "/workers/enroll",
            body={"registration_token": issued["token"], "name": name, "csr_pem": request},
            headers={},
            expected=201,
        )
        return {**enrolled, "key": key, "csr_pem": request, "registration_token": issued["token"]}

    def vpn(self, worker, *, index=1):
        vpn = self.request(
            "POST",
            "/admin/vpns",
            body={
                "name": f"VPN {index}",
                "worker_id": worker["worker_id"],
                "country_code": "us",
                "city": "Test city",
                "endpoint": f"gateway{index}.example.com:{51820 + index}",
                "interface_name": f"llwg{index}",
                "listen_port": 51820 + index,
                "server_address": f"10.254.0.{index}/32",
            },
            expected=201,
        )
        self.gateway_keys[vpn["id"]] = wg_key()
        return vpn

    def resource(self, vpn, *, destination="10.50.0.0/16", protocol="tcp", ports=(443, 443)):
        return self.request(
            "POST",
            "/admin/resources",
            body={
                "name": "Resource",
                "vpn_id": vpn["id"],
                "destination": destination,
                "protocol": protocol,
                "port_from": ports[0] if protocol != "icmp" else None,
                "port_to": ports[1] if protocol != "icmp" else None,
            },
            expected=201,
        )

    def configuration(self, vpn, resources):
        return self.request(
            "POST",
            "/admin/configurations",
            body={
                "name": "Profile",
                "vpn_id": vpn["id"],
                "resource_ids": [resource["id"] for resource in resources],
            },
            expected=201,
        )

    def grant(self, configuration, *, subject_type="user", subject_id=None, **interval):
        return self.request(
            "POST",
            "/admin/grants",
            body={
                "subject_type": subject_type,
                "subject_id": subject_id or self.owner["user_id"],
                "configuration_id": configuration["id"],
                **interval,
            },
            expected=201,
        )

    def tls(self, certificate_pem, key):
        number = len(list(self.directory.glob("test-credential-*.pem")))
        cert_file, key_file = (
            self.directory / f"test-credential-{number}.pem",
            self.directory / f"test-credential-{number}.key",
        )
        write_secret(cert_file, certificate_pem.encode())
        write_secret(
            key_file,
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        context = ssl.create_default_context(cadata=self.runtime.keys.ca_pem)
        context.load_cert_chain(str(cert_file), str(key_file))
        return context


@pytest.fixture
def env(tmp_path):
    state = tmp_path / "secrets"
    initialize_secrets(state)
    settings = Settings(
        environment="development",
        database_url=f"sqlite:///{tmp_path / 'test.sqlite3'}",
        state_dir=state,
    )
    runtime = Runtime(settings)
    migrate(settings)
    owner = seed_user(runtime)
    app = create_app(runtime=runtime)
    client = TestClient(app, client=("127.0.0.1", 49152))
    logged = client.post("/api/v1/auth/login", json={"email": owner["email"], "password": PASSWORD})
    assert logged.status_code == 200, logged.text
    yield Environment(
        runtime,
        client,
        owner,
        {"Authorization": "Bearer " + logged.json()["access_token"]},
        tmp_path,
    )
    client.close()
    runtime.db.engine.dispose()


@pytest.fixture
async def listener(env):
    runner = web.AppRunner(worker_app(env.runtime), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls_context(env.runtime))
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    yield f"https://127.0.0.1:{port}"
    await runner.cleanup()


async def acknowledge(
    env, client, url, worker, *, error_code=None, applied_revision=None, extra=None
):
    async with client.get(url + "/worker/v1/desired-state") as response:
        assert response.status == 200, await response.text()
        snapshot = await response.json()
    body = {
        "worker_id": worker["worker_id"],
        "version": "0.1.0",
        "capabilities": ["wireguard", "ipv4"],
        "applied_revision": snapshot["revision"] if applied_revision is None else applied_revision,
        "gateway_status": [
            {"vpn_id": gateway["vpn_id"], "public_key": env.gateway_keys[gateway["vpn_id"]]}
            for gateway in snapshot["gateways"]
        ],
    }
    if error_code:
        body["error_code"] = error_code
    if extra:
        body.update(extra)
    async with client.post(url + "/worker/v1/heartbeat", json=body) as response:
        assert response.status == 200, await response.text()
        return await response.json()

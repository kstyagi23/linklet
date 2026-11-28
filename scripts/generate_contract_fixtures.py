"""Generate public cross-language protocol vectors using a known test signing seed.

The fixed seed is deliberately public test data, never a deployment credential.
Only public keys, networking examples, and signatures are written to fixtures.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "packages" / "contracts" / "fixtures"


def canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def build_vectors() -> dict[str, object]:
    organization = "00000000-0000-4000-8000-000000000001"
    worker = "00000000-0000-4000-8000-000000000002"
    vpn = "00000000-0000-4000-8000-000000000003"
    device = "00000000-0000-4000-8000-000000000004"
    configuration = "00000000-0000-4000-8000-000000000005"
    plan_id = "00000000-0000-4000-8000-000000000006"
    device_public_key = base64.b64encode(bytes([3]) * 32).decode("ascii")
    server_public_key = base64.b64encode(bytes([4]) * 32).decode("ascii")
    expiry = "2030-01-01T12:01:00Z"
    resource = {
        "destination": "10.50.0.0/16",
        "protocol": "tcp",
        "port_from": 443,
        "port_to": 443,
        "action": "allow",
    }
    snapshot = {
        "schema_version": 1,
        "organization_id": organization,
        "worker_id": worker,
        "revision": 7,
        "issued_at": "2030-01-01T12:00:00Z",
        "expires_at": expiry,
        "gateways": [
            {
                "vpn_id": vpn,
                "interface_name": "llwg0",
                "listen_port": 51820,
                "server_address": "10.254.0.1/32",
                "peers": [
                    {
                        "device_id": device,
                        "public_key": device_public_key,
                        "allowed_ips": ["100.96.0.2/32"],
                        "expires_at": expiry,
                        "resources": [resource],
                    }
                ],
            }
        ],
    }
    plan = {
        "schema_version": 1,
        "plan_id": plan_id,
        "organization_id": organization,
        "revision": 7,
        "device_id": device,
        "device_public_key": device_public_key,
        "client_tunnel_address": "100.96.0.2/32",
        "expires_at": expiry,
        "selected_configurations": [configuration],
        "gateways": [
            {
                "vpn_id": vpn,
                "worker_id": worker,
                "endpoint": "gateway.example.com:51820",
                "server_public_key": server_public_key,
                "routes": ["10.50.0.0/16"],
                "dns": [],
                "resources": [resource],
            }
        ],
        "policy_revision": 11,
    }
    signing = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = signing.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = hashlib.sha256(public).hexdigest()[:16]
    signed = {
        "plan": plan,
        "signature": base64.b64encode(signing.sign(canonical(plan))).decode("ascii"),
        "key_id": key_id,
    }
    trust = {
        "public_key": base64.b64encode(public).decode("ascii"),
        "key_id": key_id,
        "device_id": device,
        "device_public_key": device_public_key,
        "organization_id": organization,
        "worker_id": worker,
        "test_now": "2030-01-01T12:00:15Z",
    }
    return {
        "worker-state.json": snapshot,
        "signed-plan.json": signed,
        "trust.json": trust,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check generated files without modifying them",
    )
    args = parser.parse_args()
    if not args.check:
        OUTPUT.mkdir(parents=True, exist_ok=True)
    for filename, data in build_vectors().items():
        content = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        path = OUTPUT / filename
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                print(f"Contract fixture is out of date: {filename}")
                return 1
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
    print("Public contract fixtures are reproducible.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

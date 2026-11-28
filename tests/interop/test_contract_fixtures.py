"""Check the Python side of the public Rust/Python signature corpus."""

import base64
import copy
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "packages" / "contracts" / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def test_reference_signature_and_identity() -> None:
    signed = load("signed-plan.json")
    trust = load("trust.json")
    public = Ed25519PublicKey.from_public_bytes(base64.b64decode(trust["public_key"]))
    public.verify(base64.b64decode(signed["signature"]), canonical(signed["plan"]))
    assert signed["key_id"] == trust["key_id"]
    assert signed["plan"]["device_id"] == trust["device_id"]
    assert signed["plan"]["device_public_key"] == trust["device_public_key"]


def test_mutated_network_plan_signature_fails() -> None:
    signed = load("signed-plan.json")
    trust = load("trust.json")
    mutated = copy.deepcopy(signed["plan"])
    mutated["gateways"][0]["routes"].append("0.0.0.0/0")
    public = Ed25519PublicKey.from_public_bytes(base64.b64decode(trust["public_key"]))
    with pytest.raises(InvalidSignature):
        public.verify(base64.b64decode(signed["signature"]), canonical(mutated))


def test_server_source_prefix_is_not_client_destination() -> None:
    snapshot = load("worker-state.json")
    plan = load("signed-plan.json")["plan"]
    peer = snapshot["gateways"][0]["peers"][0]
    assert peer["allowed_ips"] == [plan["client_tunnel_address"]]
    assert peer["allowed_ips"] != plan["gateways"][0]["routes"]


def test_vectors_match_generator() -> None:
    spec = importlib.util.spec_from_file_location(
        "linklet_vectors", ROOT / "scripts" / "generate_contract_fixtures.py"
    )
    assert spec and spec.loader
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    for name, expected in generator.build_vectors().items():
        assert load(name) == expected


def test_schema_accepts_both_structural_protocols() -> None:
    schema = json.loads(
        (FIXTURES.parent / "protocol-v1.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    validator.validate(load("worker-state.json"))
    validator.validate(load("signed-plan.json"))


def test_schema_rejects_shell_operation_and_private_key() -> None:
    schema = json.loads(
        (FIXTURES.parent / "protocol-v1.schema.json").read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(schema)
    snapshot = load("worker-state.json")
    snapshot["operation"] = "RUN_SHELL"
    assert not validator.is_valid(snapshot)
    signed = load("signed-plan.json")
    signed["plan"]["private_key"] = "not-a-permitted-field"
    assert not validator.is_valid(signed)


def test_schema_rejects_implicit_all_ports() -> None:
    schema = json.loads(
        (FIXTURES.parent / "protocol-v1.schema.json").read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(schema)
    snapshot = load("worker-state.json")
    rule = snapshot["gateways"][0]["peers"][0]["resources"][0]
    rule["port_from"] = None
    rule["port_to"] = None
    assert not validator.is_valid(snapshot)

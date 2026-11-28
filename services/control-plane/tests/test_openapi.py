import json
from pathlib import Path

import jsonschema
import pytest

from linklet_control.schemas import ResourceCreate


def test_generated_openapi_matches_running_http_contract(env):
    generated = json.loads(
        (Path(__file__).resolve().parents[1] / "openapi.json").read_text(encoding="utf-8")
    )
    response = env.client.get("/openapi.json")
    assert response.status_code == 200
    assert generated == response.json()
    assert generated["openapi"].startswith("3.1.")
    paths = generated["paths"]
    for path in (
        "/api/v1/me",
        "/api/v1/devices",
        "/api/v1/catalog",
        "/api/v1/connection-plans",
        "/api/v1/admin/users",
        "/api/v1/admin/workers",
        "/api/v1/admin/network-activity",
        "/api/v1/auth/mfa/setup",
    ):
        operation = next(value for key, value in paths[path].items() if key in {"get", "post"})
        assert operation["security"] == [{"HTTPBearer": []}]
    assert "/worker/v1/heartbeat" not in paths
    assert generated["components"]["schemas"]["Register"]["properties"]["password"]["writeOnly"]
    assert (
        generated["components"]["schemas"]["VPNCreate"]["properties"]["interface_name"]["pattern"]
        == "^llwg[A-Za-z0-9_]{1,11}$"
    )


def test_openapi_scope_expresses_explicit_tcp_udp_ports_and_icmp_nulls():
    schema = ResourceCreate.model_json_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    base = {
        "name": "Resource",
        "vpn_id": "550e8400-e29b-41d4-a716-446655440000",
        "destination": "10.50.0.0/16",
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({**base, "protocol": "tcp"}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({**base, "protocol": "udp", "port_from": None, "port_to": None}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({**base, "protocol": "icmp", "port_from": 443, "port_to": 443}, schema)
    jsonschema.validate({**base, "protocol": "icmp", "port_from": None, "port_to": None}, schema)
    jsonschema.validate({**base, "protocol": "tcp", "port_from": 443, "port_to": 443}, schema)


def test_schema_has_no_private_client_keys_or_forwarded_certificate_worker_routes(env):
    schema = env.client.get("/openapi.json").json()
    for name, model in schema["components"]["schemas"].items():
        assert "private_key" not in model.get("properties", {}), name
    assert "/api/v1/workers/enroll" in schema["paths"]
    assert all("/worker/v1/" not in path for path in schema["paths"])


def test_network_activity_and_traffic_contract_are_bounded_allowlists(env):
    schema = env.client.get("/openapi.json").json()
    models = schema["components"]["schemas"]
    operation = schema["paths"]["/api/v1/admin/network-activity"]["get"]
    limit = next(parameter for parameter in operation["parameters"] if parameter["name"] == "limit")
    assert limit["schema"]["default"] == 100
    assert limit["schema"]["maximum"] == 200
    assert models["NetworkActivity"]["properties"]["devices"]["maxItems"] == 200
    assert models["NetworkActivity"]["properties"]["plans"]["maxItems"] == 400
    assert models["NetworkActivity"]["properties"]["vpns"]["maxItems"] == 512
    assert "traffic" in models["ClientHeartbeat"]["properties"]
    assert "traffic" not in models["ClientHeartbeat"]["required"]
    assert models["TrafficSample"]["properties"]["peers"]["maxItems"] == 16
    assert models["TrafficSample"]["properties"]["sample_tick_ms"]["maximum"] == 9007199254740991
    for name in (
        "NetworkActivity",
        "NetworkActivityDevice",
        "NetworkActivityVPN",
        "NetworkActivityPlan",
        "TrafficSample",
        "TrafficSampleWithReceivedAt",
        "TrafficPeerSample",
    ):
        assert models[name]["additionalProperties"] is False
        assert not set(models[name]["properties"]) & {
            "public_key",
            "server_public_key",
            "endpoint",
            "candidate",
            "local_subnets",
            "worker_requirements",
            "raw_plan",
            "signature",
            "token",
            "snapshots",
            "resources",
        }
    assert models["TrafficPeerSample"]["properties"]["rx_bytes"]["type"] == "string"
    assert models["TrafficPeerSample"]["properties"]["tx_bytes"]["type"] == "string"

import pytest
from conftest import seed_user, wg_key
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from linklet_control.models import ConfigurationResource, Grant, Resource


def test_tenant_lists_and_idor_fail_without_topology_details(env):
    owner_device = env.device()
    worker = env.worker()
    vpn = env.vpn(worker)
    resource = env.resource(vpn)
    configuration = env.configuration(vpn, [resource])
    grant = env.grant(configuration)
    group = env.request("POST", "/admin/groups", body={"name": "Private"}, expected=201)
    foreign = seed_user(env.runtime, email="foreign@example.com")
    auth = env.login(foreign["email"])
    headers = {"Authorization": "Bearer " + auth["access_token"]}
    assert len(env.request("GET", "/admin/users", headers=headers)["items"]) == 1
    for path in [
        "devices",
        "workers",
        "vpns",
        "configurations",
        "resources",
        "grants",
        "policies",
        "groups",
        "audit-events",
    ]:
        items = env.request("GET", "/admin/" + path, headers=headers)["items"]
        assert all(item["organization_id"] == foreign["organization_id"] for item in items)
    for path, object_id, patch in [
        ("devices", owner_device["id"], {"status": "revoked"}),
        ("workers", worker["worker_id"], {"status": "revoked"}),
        ("vpns", vpn["id"], {"status": "disabled"}),
        ("configurations", configuration["id"], {"name": "Stolen"}),
        ("resources", resource["id"], {"name": "Stolen"}),
        ("grants", grant["id"], {"status": "revoked"}),
        ("groups", group["id"], {"user_ids": [foreign["user_id"]]}),
    ]:
        result = env.request(
            "PATCH", f"/admin/{path}/{object_id}", body=patch, headers=headers, expected=404
        )
        assert set(result["error"]) == {"code", "message"}
    env.request("GET", "/catalog?device_id=" + owner_device["id"], headers=headers, expected=404)
    env.request(
        "POST",
        "/connection-plans/validate",
        body={
            "device_id": owner_device["id"],
            "selected_configurations": [configuration["id"]],
            "local_subnets": [],
        },
        headers=headers,
        expected=404,
    )
    env.request(
        "POST",
        "/admin/grants",
        body={
            "subject_type": "user",
            "subject_id": foreign["user_id"],
            "configuration_id": configuration["id"],
        },
        headers=headers,
        expected=404,
    )
    env.request(
        "PATCH",
        "/admin/groups/" + group["id"],
        body={"user_ids": [foreign["user_id"]]},
        expected=404,
    )
    env.request(
        "POST",
        "/admin/grants",
        body={
            "subject_type": "user",
            "subject_id": foreign["user_id"],
            "configuration_id": configuration["id"],
        },
        expected=404,
    )


def test_same_tenant_device_owner_idor_and_key_revocation(env):
    member = env.user()
    device = env.device(headers=member["headers"])
    assert device["tunnel_address"].startswith("100.96.") and device["tunnel_address"].endswith(
        "/32"
    )
    env.request("GET", "/catalog?device_id=" + device["id"], expected=404)
    env.request(
        "POST",
        "/devices/" + device["id"] + "/rotate-key",
        body={"public_key": wg_key()},
        expected=404,
    )
    new_key = wg_key()
    rotated = env.request(
        "POST",
        "/devices/" + device["id"] + "/rotate-key",
        body={"public_key": new_key},
        headers=member["headers"],
    )
    assert rotated["public_key"] == new_key
    assert rotated["tunnel_address"] == device["tunnel_address"]
    env.request(
        "POST",
        "/devices/" + device["id"] + "/rotate-key",
        body={"public_key": device["public_key"]},
        headers=member["headers"],
        expected=409,
    )
    env.request("PATCH", "/admin/devices/" + device["id"], body={"status": "revoked"})
    env.request(
        "PATCH", "/admin/devices/" + device["id"], body={"status": "approved"}, expected=409
    )
    env.request(
        "POST",
        "/devices",
        body={"name": "Replay", "platform": "windows", "public_key": new_key},
        headers=member["headers"],
        expected=409,
    )
    reenrolled = env.device(headers=member["headers"])
    assert reenrolled["tunnel_address"] != device["tunnel_address"]


@pytest.mark.parametrize(
    "destination",
    [
        "::1/128",
        "2001:db8::/32",
        "private.example.com",
        "0.0.0.0/0",
        "100.96.3.0/24",
        "10.254.0.1/32",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "1.1.1.1",
        "192.0.2.0/24",
    ],
)
def test_resource_unsupported_features_and_reserved_networks(env, destination):
    vpn = env.vpn(env.worker())
    env.request(
        "POST",
        "/admin/resources",
        body={
            "name": "Unsafe",
            "vpn_id": vpn["id"],
            "destination": destination,
            "protocol": "tcp",
            "port_from": 443,
            "port_to": 443,
        },
        expected=422,
    )
    assert env.request("GET", "/admin/resources")["items"] == []


@pytest.mark.parametrize(
    "scope",
    [
        {"protocol": "tcp"},
        {"protocol": "udp", "port_from": 2, "port_to": 1},
        {"protocol": "icmp", "port_from": 80, "port_to": 80},
        {"protocol": "sctp", "port_from": 80, "port_to": 80},
        {"protocol": "tcp", "port_from": 0, "port_to": 80},
        {"protocol": "tcp", "port_from": 80, "port_to": 65536},
    ],
)
def test_ports_and_protocols_are_explicit(env, scope):
    vpn = env.vpn(env.worker())
    env.request(
        "POST",
        "/admin/resources",
        body={"name": "Unsafe", "vpn_id": vpn["id"], "destination": "10.50.0.0/16", **scope},
        expected=422,
    )


def test_resource_normalization_configuration_atomic_replace_and_policy_scope(env):
    first_vpn = env.vpn(env.worker())
    second_vpn = env.vpn(env.worker(name="Second"), index=2)
    resource = env.resource(first_vpn, destination="10.50.7.9/24", ports=(80, 443))
    assert resource["destination"] == "10.50.7.0/24"
    foreign_resource = env.resource(second_vpn, destination="10.51.0.9", protocol="icmp")
    assert foreign_resource["destination"] == "10.51.0.9/32"
    configuration = env.configuration(first_vpn, [resource])
    env.request(
        "PATCH",
        "/admin/configurations/" + configuration["id"],
        body={"name": "Must not change", "resource_ids": [foreign_resource["id"]]},
        expected=422,
    )
    stored = env.request("GET", "/admin/configurations")["items"][0]
    assert stored["name"] == "Profile" and stored["resource_ids"] == [resource["id"]]
    env.request(
        "POST",
        "/admin/policies",
        body={
            "subject_type": "user",
            "subject_id": env.owner["user_id"],
            "resource_id": resource["id"],
            "action": "deny",
            "protocol": "tcp",
            "port_from": 1,
            "port_to": 443,
        },
        expected=422,
    )
    env.request(
        "POST",
        "/admin/policies",
        body={
            "subject_type": "user",
            "subject_id": env.owner["user_id"],
            "resource_id": resource["id"],
            "action": "deny",
            "protocol": "udp",
            "port_from": 80,
            "port_to": 80,
        },
        expected=422,
    )
    env.request("DELETE", "/admin/resources/" + resource["id"])
    assert env.request("GET", "/admin/resources")["items"][0]["status"] == "disabled"


@pytest.mark.parametrize(
    "patch", [{}, {"name": None}, {"public_key": "unsupported"}, {"status": "active"}]
)
def test_patch_does_not_silently_accept_invalid_device_state(env, patch):
    device = env.device()
    env.request("PATCH", "/admin/devices/" + device["id"], body=patch, expected=422)


def test_db_tenant_and_same_vpn_constraints_are_enforced(env):
    first = env.vpn(env.worker())
    resource = env.resource(first)
    configuration = env.configuration(first, [resource])
    second = env.vpn(env.worker(name="Second"), index=2)
    other = env.resource(second, destination="10.51.0.0/16")
    tenant = seed_user(env.runtime, email="foreign@example.com")
    with pytest.raises(IntegrityError), env.runtime.db.sessions.begin() as session:
        session.add(
            Resource(
                organization_id=tenant["organization_id"],
                vpn_id=first["id"],
                name="Cross tenant",
                destination="10.52.0.0/16",
                protocol="icmp",
            )
        )
        session.flush()
    with pytest.raises(IntegrityError), env.runtime.db.sessions.begin() as session:
        session.add(
            ConfigurationResource(
                organization_id=env.owner["organization_id"],
                configuration_id=configuration["id"],
                resource_id=other["id"],
                vpn_id=first["id"],
            )
        )
        session.flush()
    with pytest.raises(IntegrityError), env.runtime.db.sessions.begin() as session:
        session.add(
            Grant(
                organization_id=env.owner["organization_id"],
                configuration_id=configuration["id"],
                subject_type="user",
                subject_id=tenant["user_id"],
                subject_user_id=tenant["user_id"],
            )
        )
        session.flush()
    with pytest.raises(IntegrityError), env.runtime.db.sessions.begin() as session:
        session.add(
            Resource(
                organization_id=env.owner["organization_id"],
                vpn_id=first["id"],
                name="Invalid ports",
                destination="10.52.0.0/16",
                protocol="tcp",
                port_from=None,
                port_to=None,
            )
        )
        session.flush()
    with env.runtime.db.sessions() as session:
        assert len(list(session.scalars(select(Resource)))) == 2

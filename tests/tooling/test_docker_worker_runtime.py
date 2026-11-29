"""Opt-in real Docker probes; disposable network namespaces, no host state mounts."""

import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
OWNER = (
    "Linklet Node v1 organization=11111111-1111-4111-8111-111111111111 "
    "worker=33333333-3333-4333-8333-333333333333"
)


@pytest.fixture(scope="module")
def docker_runtime():
    if os.environ.get("LINKLET_RUN_DOCKER_TESTS") != "1":
        pytest.skip(
            "Opt in with LINKLET_RUN_DOCKER_TESTS=1 and LINKLET_TEST_NODE_IMAGE."
        )
    image = os.environ.get("LINKLET_TEST_NODE_IMAGE", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        pytest.fail(
            "LINKLET_TEST_NODE_IMAGE must be a locally built immutable image ID."
        )
    docker = shutil.which("docker")
    if not docker:
        pytest.fail("A working local Docker Linux engine is required.")
    spec = importlib.util.spec_from_file_location(
        "docker_runtime_local_worker", ROOT / "scripts/local_worker.py"
    )
    assert spec and spec.loader
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    ctx = {
        "root": ROOT,
        "runner": subprocess.run,
        "process_env": {
            key: value
            for key, value in os.environ.items()
            if key.upper() in worker._HOST_ENV
        },
        "docker": docker,
        "image": image,
        "instance": "22222222-2222-4222-8222-222222222222",
        "organization": "11111111-1111-4111-8111-111111111111",
    }
    endpoint = (
        None
        if ctx["process_env"].get("DOCKER_CONTEXT")
        else ctx["process_env"].get("DOCKER_HOST")
    )
    if not endpoint:
        endpoint = worker._json(
            worker._docker(
                ctx, "context", "inspect", "--format", "{{json .Endpoints.docker}}"
            )
        ).get("Host")
    if not isinstance(endpoint, str) or not (
        (
            endpoint.startswith("unix:///")
            and "?" not in endpoint
            and "#" not in endpoint
        )
        or (
            platform.system() == "Windows"
            and re.fullmatch(r"npipe:/{2,}\./pipe/[^?#]+", endpoint)
        )
    ):
        pytest.fail("Runtime tests never use remote Docker engines.")
    info = worker._json(worker._docker(ctx, "info", "--format", "{{json .}}"))
    if info.get("OSType") != "linux":
        pytest.fail("Runtime tests require a Linux Docker engine.")
    worker._docker(ctx, "image", "inspect", image, "--format", "{{.Id}}")
    return worker, ctx


def nft_metadata(worker, ctx, rules, table):
    script = f"""set -eu
/usr/sbin/nft --check --file - <<'LINKLET_RULES'
{rules}LINKLET_RULES
/usr/sbin/nft --file - <<'LINKLET_RULES'
{rules}LINKLET_RULES
/usr/sbin/nft -j list table inet {table}
"""
    result = worker._docker_probe(ctx, "/bin/sh", input=script, stage="nftables")
    return worker._json(result)


def test_real_nftables_probe_syntax_and_json_ownership_metadata(docker_runtime):
    worker, ctx = docker_runtime
    rules = worker._NFT_CHECK.replace("{\n", '{\n    comment "' + OWNER + '"\n', 1)
    metadata = nft_metadata(worker, ctx, rules, "linklet_launcher_probe")
    assert any(
        entry.get("table", {}).get("comment") == OWNER for entry in metadata["nftables"]
    )


def test_real_rendered_firewall_preserves_exclusive_creation_ownership(docker_runtime):
    worker, ctx = docker_runtime
    now = datetime.now(UTC).replace(microsecond=0)
    snapshot = {
        "schema_version": 1,
        "organization_id": ctx["organization"],
        "worker_id": "33333333-3333-4333-8333-333333333333",
        "revision": 1,
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
        "gateways": [],
    }
    rendered = worker._json(
        worker._docker_probe(
            ctx,
            "/usr/local/bin/linklet-node",
            "render",
            "--snapshot",
            "/dev/stdin",
            "--organization-id",
            snapshot["organization_id"],
            "--worker-id",
            snapshot["worker_id"],
            input=json.dumps(snapshot),
        )
    )
    metadata = nft_metadata(worker, ctx, rendered["nft_batch"], "linklet")
    assert any(
        entry.get("table", {}).get("comment") == OWNER for entry in metadata["nftables"]
    )


def test_real_wireguard_interface_details_and_inherited_source_mark(docker_runtime):
    worker, ctx = docker_runtime
    result = worker._docker_probe(
        ctx,
        "/bin/sh",
        input=(
            "set -eu\n"
            "/usr/sbin/ip link add dev llwgprobe type wireguard\n"
            "/usr/sbin/ip -j -d link show dev llwgprobe\n"
            "/usr/sbin/sysctl -n net.ipv4.conf.llwgprobe.src_valid_mark\n"
        ),
        stage="kernel",
    )
    links, source_mark = result.stdout.splitlines()
    assert json.loads(links)[0]["linkinfo"]["info_kind"] == "wireguard"
    assert source_mark == "1"

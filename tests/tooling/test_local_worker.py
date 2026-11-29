"""All worker/Docker/sudo/installer operations are mocked; no host VPN is activated."""

import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ORG = "11111111-1111-4111-8111-111111111111"
INSTANCE = "22222222-2222-4222-8222-222222222222"
WORKER = "33333333-3333-4333-8333-333333333333"
VPN = "44444444-4444-4444-8444-444444444444"
TOKEN = "PUBLIC_TEST_ONE_USE_ENROLLMENT_TOKEN"
KEY = base64.b64encode(bytes([1]) * 32).decode()
DOCKER = "C:/trusted/docker.exe"
PYTHON = "C:/trusted/python.exe"
IMAGE = "sha256:" + "a" * 64


def load_worker():
    spec = importlib.util.spec_from_file_location(
        "local_worker", ROOT / "scripts/local_worker.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Runner:
    def __init__(self, root, worker):
        self.root = root
        self.module = worker
        self.calls = []
        self.worker_id = None
        self.vpn_id = None
        self.identity = False
        self.expiry = "2099-01-01T00:00:00Z"
        self.extra_identity = {}
        self.volume_exists = False
        self.volume_foreign = False
        self.owner_override = None
        self.inspection_failure = False
        self.enrollment_failure = False
        self.lose_identity = False
        self.gateway_failure = False
        self.gateway_extra = {}
        self.backend_extra = {}
        self.nft_owner = None
        self.links = [{"ifname": "eth0", "flags": ["UP"]}]
        self.routes = [{"dst": "default", "dev": "eth0"}]
        self.forwarding = "1"
        self.systemd_running = True
        self.kernel_wireguard = True
        self.nft_check_failure = False
        self.linux_engine = True
        self.image_tools = True
        self.tls_valid = True
        self.permission = True
        self.timeout_enrollment = False
        self.wrapped_timeout = False
        self.leftover_container = None
        self.leftover_foreign = False
        self.copied_digest = None
        self.control_status = "disconnected"
        self.public_key = None
        self.applied_revision = 0
        self.last_seen = None
        self.listen_ports = "llwg0\t51820\n"
        self.endpoint = "192.168.50.2:51820"
        self.interface = "llwg0"
        self.port = 51820
        self.address = "10.254.0.1/32"

    def result(self, argv, value=None, *, code=0, stderr=""):
        output = value if isinstance(value, str) else json.dumps(value or {})
        return subprocess.CompletedProcess(argv, code, output, stderr)

    def status(self):
        return {
            "organization_id": ORG,
            "instance_id": INSTANCE,
            "worker_id": self.worker_id,
            "vpn_id": self.vpn_id,
            "name": "Local Gateway",
            "endpoint": self.endpoint,
            "interface_name": self.interface,
            "listen_port": self.port,
            "server_address": self.address,
            "created": False,
            "updated": False,
            "public_key_ready": self.public_key is not None,
            "server_public_key": self.public_key,
            "desired_revision": 1 if self.vpn_id else 0,
            "applied_revision": self.applied_revision,
            "control_status": self.control_status,
            "control_connected": self.control_status == "connected",
            "status": "active" if self.worker_id else None,
            "last_seen_at": datetime.fromtimestamp(self.last_seen, UTC)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
            if self.last_seen is not None
            else None,
            "error_code": None,
            "enrollment_pending": False,
            **self.backend_extra,
        }

    def ready(self):
        self.control_status = "connected"
        self.public_key = KEY
        self.applied_revision = 1
        self.last_seen = datetime.now(UTC).timestamp() + 1

    def __call__(self, argv, **kwargs):
        assert set(kwargs) == {
            "cwd",
            "env",
            "input",
            "text",
            "capture_output",
            "timeout",
            "check",
        }
        assert kwargs["cwd"] == str(self.root)
        assert kwargs["text"] and kwargs["capture_output"] and not kwargs["check"]
        assert kwargs["timeout"] > 0
        self.calls.append((list(argv), dict(kwargs)))
        if "linklet_control.cli" in argv:
            operation = argv[argv.index("linklet_control.cli") + 1]
            assert kwargs["input"] is None
            if operation == "launcher-worker-status":
                return self.result(argv, self.status())
            if operation == "launcher-worker-token":
                assert self.worker_id is None
                return self.result(
                    argv,
                    {
                        "organization_id": ORG,
                        "instance_id": INSTANCE,
                        "name": "Local Node",
                        "token": TOKEN,
                        "expires_at": self.expiry,
                        "created": True,
                        "updated": False,
                    },
                )
            if operation == "launcher-worker-gateway":
                if self.gateway_failure:
                    return self.result(
                        argv,
                        code=2,
                        stderr=json.dumps(
                            {
                                "error": {
                                    "code": "gateway_validation_failed",
                                    "message": TOKEN,
                                }
                            }
                        ),
                    )
                assert self.worker_id == argv[argv.index("--worker-id") + 1]
                self.vpn_id = VPN
                self.endpoint = argv[argv.index("--endpoint") + 1]
                self.interface = argv[argv.index("--interface-name") + 1]
                self.port = int(argv[argv.index("--listen-port") + 1])
                self.address = argv[argv.index("--server-address") + 1]
                return self.result(argv, {**self.status(), **self.gateway_extra})
            pytest.fail(f"Unexpected backend operation {operation}")
        if "-c" in argv:
            assert argv[argv.index("-c") + 1] == self.module._TLS_CHECK
            return self.result(
                argv,
                {"worker_tls_valid": self.tls_valid, "api_tls_valid": self.tls_valid},
            )
        if argv[0] == DOCKER:
            operation = argv[1]
            if not self.permission:
                return self.result(argv, code=1, stderr="permission denied " + TOKEN)
            if operation == "context":
                host = (
                    "npipe:////./pipe/dockerDesktopLinuxEngine"
                    if self.module.platform.system() == "Windows"
                    else "unix:///var/run/docker.sock"
                )
                return self.result(argv, {"Host": host, "SkipTLSVerify": False})
            if operation == "container":
                if not self.leftover_container:
                    return self.result(argv, code=1, stderr="No such object")
                labels = {
                    self.module._INSTANCE_LABEL: INSTANCE,
                    self.module._ORGANIZATION_LABEL: VPN
                    if self.leftover_foreign
                    else ORG,
                }
                return self.result(
                    argv,
                    {
                        "Id": "b" * 64,
                        "Name": "/" + self.leftover_container,
                        "Config": {"Labels": labels},
                    },
                )
            if operation == "stop":
                assert argv[-1] == "b" * 64
                self.leftover_container = None
                return self.result(argv, argv[-1])
            if operation == "info":
                return self.result(
                    argv, {"OSType": "linux" if self.linux_engine else "windows"}
                )
            if operation == "build":
                return self.result(argv, "mocked image build")
            if operation == "image":
                return self.result(argv, IMAGE + "\n")
            if operation == "volume":
                if argv[2] == "create":
                    self.volume_exists = True
                    return self.result(argv, argv[-1])
                if not self.volume_exists:
                    return self.result(argv, code=1, stderr="no such volume")
                volume = argv[3]
                labels = (
                    {}
                    if self.volume_foreign
                    else {
                        self.module._INSTANCE_LABEL: INSTANCE,
                        self.module._ORGANIZATION_LABEL: ORG,
                    }
                )
                return self.result(argv, {"Name": volume, "Labels": labels})
            assert operation == "run"
            if "--entrypoint" in argv:
                tool = argv[argv.index("--entrypoint") + 1]
                if tool.endswith("/ip") and "add" in argv:
                    return self.result(
                        argv,
                        "",
                        code=0 if self.kernel_wireguard else 1,
                        stderr="Operation not supported",
                    )
                if tool.endswith("/ip"):
                    return self.result(argv, self.links)
                if tool.endswith("/sysctl"):
                    return self.result(argv, self.forwarding + "\n")
                if tool.endswith("/nft"):
                    assert kwargs["input"] == self.module._NFT_CHECK
                    return self.result(
                        argv,
                        "",
                        code=1 if self.nft_check_failure else 0,
                        stderr="syntax error " + TOKEN
                        if self.nft_check_failure
                        else "",
                    )
                pytest.fail(f"Unexpected Docker probe {tool}")
            if argv[-1] == "diagnose":
                return self.result(
                    argv,
                    {
                        "supported": True,
                        "tools_available": self.image_tools,
                        "native_verified": False,
                        "applied_revision": 0,
                    },
                )
            if "enroll" in argv and self.timeout_enrollment:
                self.leftover_container = argv[argv.index("--name") + 1]
                if self.wrapped_timeout:
                    raise RuntimeError("PUBLIC_TEST_PARENT_RUN_TIMEOUT " + TOKEN)
                raise subprocess.TimeoutExpired(argv, 45, output=TOKEN, stderr=TOKEN)
            return self.node(argv, kwargs)
        tool = next(
            (
                value
                for value in argv
                if value.startswith("/usr/bin/") and value != "/usr/bin/sudo"
            ),
            "",
        )
        if tool.endswith("/id"):
            return self.result(argv, "0\n")
        if tool.endswith("/systemctl"):
            return self.result(argv, "260\n", code=0 if self.systemd_running else 1)
        if tool.endswith("/unshare"):
            assert "--net" in argv
            return self.result(argv, "", code=0 if self.kernel_wireguard else 1)
        if tool.endswith("/stat"):
            path = argv[-1]
            if path.endswith("/linklet-node"):
                if self.copied_digest is None:
                    return self.result(argv, code=1, stderr="No such file or directory")
                return self.result(argv, "0 755 1 regular file\n")
            owner = (
                1000
                if self.owner_override and path.startswith(self.owner_override)
                else 0
            )
            private = (
                path == "/run/linklet-node-enforcement"
                or "/var/lib/linklet-launcher/" in path
            )
            return self.result(
                argv, f"{owner} {'700' if private else '755'} 2 directory\n"
            )
        if tool.endswith("/install"):
            if "-T" in argv:
                source = Path(argv[argv.index("--", argv.index(tool) + 1) + 1])
                self.copied_digest = hashlib.sha256(source.read_bytes()).hexdigest()
            return self.result(argv, "")
        if tool.endswith("/sha256sum"):
            return self.result(argv, self.copied_digest + "  " + argv[-1] + "\n")
        if tool.endswith("/nft"):
            entries = []
            if self.nft_owner:
                entries = [
                    {
                        "table": {
                            "family": "inet",
                            "name": "linklet",
                            "comment": self.nft_owner,
                        }
                    }
                ]
            return self.result(argv, {"nftables": entries})
        if tool.endswith("/wg"):
            assert argv[-3:] == ["show", "all", "listen-port"]
            return self.result(argv, self.listen_ports)
        if tool.endswith("/ip"):
            return self.result(argv, self.routes if "route" in argv else self.links)
        if tool.endswith("/sysctl"):
            if "-w" in argv:
                self.forwarding = "1"
            return self.result(argv, self.forwarding + "\n")
        if "build" in argv and "linklet-node" in argv:
            return self.result(argv, "mocked trusted build")
        return self.node(argv, kwargs)

    def node(self, argv, kwargs):
        if "inspect" in argv:
            if self.inspection_failure:
                return self.result(
                    argv, code=1, stderr="invalid_worker_certificate " + TOKEN
                )
            metadata = {
                "worker_id": self.worker_id if self.identity else None,
                "organization_id": ORG if self.identity else None,
                "certificate_expires_at": self.expiry if self.identity else None,
                **self.extra_identity,
            }
            return self.result(argv, metadata)
        if "enroll" in argv:
            assert kwargs["input"] == TOKEN + "\n"
            assert "--token-stdin" in argv and TOKEN not in argv
            if self.enrollment_failure:
                return self.result(argv, TOKEN, code=1, stderr="PRIVATE KEY " + TOKEN)
            self.worker_id = WORKER
            self.identity = not self.lose_identity
            return self.result(
                argv, {"enrolled": True, "worker_id": WORKER, "organization_id": ORG}
            )
        pytest.fail("Unexpected external operation: " + repr(argv))

    def operations(self, operation):
        return [argv for argv, _ in self.calls if operation in argv]


@pytest.fixture
def setup(tmp_path, monkeypatch):
    worker = load_worker()
    root = tmp_path / "repository"
    (root / "target/release").mkdir(parents=True)
    (root / "target/release/linklet-node").write_bytes(b"PUBLIC_TEST_FAKE_NODE_BINARY")
    (root / "target/release/linklet-node.exe").write_bytes(
        b"PUBLIC_TEST_FAKE_NODE_BINARY"
    )
    state = tmp_path / "console"
    state.mkdir()
    ca = state / "ca.pem"
    ca.write_text(
        "-----BEGIN CERTIFICATE-----\nPUBLIC_TEST_CA\n-----END CERTIFICATE-----\n",
        encoding="ascii",
    )
    (state / "listener.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nPUBLIC_TEST_LISTENER\n-----END CERTIFICATE-----\n",
        encoding="ascii",
    )
    options = {
        "root_dir": str(root),
        "state_dir": str(state),
        "instance_id": INSTANCE,
        "organization_id": ORG,
        "environment": "development",
        "worker_backend": "auto",
        "server_url": "https://127.0.0.1:8080",
        "worker_url": "https://host.docker.internal:8443",
        "api_ca": str(ca),
        "worker_ca": str(ca),
        "wg_endpoint": "192.168.50.2:51820",
        "wg_listen_port": 51820,
        "wg_interface": "llwg0",
        "wg_server_address": "10.254.0.1/32",
        "cargo_path": "C:/trusted/cargo.exe",
        "docker_path": DOCKER,
    }
    env = {
        "PATH": "C:/trusted",
        "LINKLET_ENV": "development",
        "LINKLET_DATABASE_URL": "sqlite:///PUBLIC_TEST_DATABASE",
        "LINKLET_BOOTSTRAP_PASSWORD": "PUBLIC_TEST_PASSWORD",
        "LINKLET_LAUNCHER_PASSWORD": "PUBLIC_TEST_PASSWORD",
        "LINKLET_LAUNCH_ADMIN_PASSWORD": "PUBLIC_TEST_PASSWORD",
        "LINKLET_REGISTRATION_TOKEN": TOKEN,
        "INSECURE_PASS": "true",
        "NODE_TLS_REJECT_UNAUTHORIZED": "0",
        "RUSTUP_TOOLCHAIN": "PUBLIC_TEST_TOOLCHAIN",
    }
    monkeypatch.setattr(worker.platform, "system", lambda: "Windows")
    monkeypatch.setattr(worker.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(worker, "_trusted_tool", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(worker, "_check_udp_port", lambda _: None)
    monkeypatch.setattr(worker.shutil, "which", lambda *_, **__: None)

    def forbidden(*_, **__):
        pytest.fail(
            "A real subprocess was invoked instead of the supplied mocked runner"
        )

    monkeypatch.setattr(worker.subprocess, "run", forbidden)
    return worker, options, env, Runner(root, worker)


def prepare(setup):
    worker, options, env, runner = setup
    return worker.prepare_local_worker(options, env, PYTHON, runner)


def native(setup, monkeypatch):
    worker, options, _, _ = setup
    monkeypatch.setattr(worker.platform, "system", lambda: "Linux")
    options["worker_url"] = "https://localhost:8443"


@pytest.mark.parametrize("system", ["Windows", "Darwin", "Linux"])
def test_docker_foreground_bridge_tls_production_and_owned_stop(
    setup, monkeypatch, system
):
    worker, options, _, runner = setup
    monkeypatch.setattr(worker.platform, "system", lambda: system)
    options["worker_backend"] = "docker"
    result = prepare(setup)
    command = result["command"]
    assert command[:3] == [DOCKER, "run", "--rm"]
    assert "--network=bridge" in command and "--cap-add=NET_ADMIN" in command
    assert "--publish" in command and "51820:51820/udp" in command
    assert "--sysctl" in command and "net.ipv4.ip_forward=1" in command
    assert "net.ipv4.conf.default.src_valid_mark=1" in command
    assert (
        "--detach" not in command
        and "-d" not in command
        and "--privileged" not in command
    )
    assert "--dry-run" not in command and "host" not in command
    assert command[command.index("--egress-interface") + 1] == "eth0"
    assert result["stop_command"] == [
        DOCKER,
        "stop",
        "--time",
        "20",
        result["container_name"],
    ]
    assert result["container_name"].startswith("linklet-worker-")
    assert command[command.index("run", command.index(IMAGE) + 1) + 1] == "--state-dir"
    assert (
        result["worker_id"] == WORKER
        and result["vpn_id"] == VPN
        and result["desired_revision"] == 1
    )
    assert (
        not result["ready"] and not result["provisioned"] and not result["simulation"]
    )
    assert not runner.operations("build") or all(
        argv[0] == DOCKER for argv in runner.operations("build")
    )
    enrollment = runner.operations("enroll")[0]
    assert (
        enrollment[enrollment.index("--control-plane-url") + 1]
        == "https://host.docker.internal:8080"
    )
    assert (
        "--enrollment-ca" in enrollment and "--insecure-loopback-dev" not in enrollment
    )
    mounts = [arg for arg in enrollment if arg.startswith("type=bind")]
    assert (
        len(mounts) == 1 and "ca.pem" in mounts[0] and mounts[0].endswith(",readonly")
    )
    assert ("--add-host" in command) == (system == "Linux")


def test_native_root_only_worker_build_unprivileged_unique_unit(setup, monkeypatch):
    native(setup, monkeypatch)
    result = prepare(setup)
    command = result["command"]
    assert command[:4] == ["/usr/bin/sudo", "-n", "--", "/usr/bin/systemd-run"]
    assert (
        "--wait" in command and "--pipe" in command and "--service-type=exec" in command
    )
    assert result["unit_name"] in command and result["unit_name"].endswith(".service")
    assert result["stop_command"] == [
        "/usr/bin/sudo",
        "-n",
        "--",
        "/usr/bin/systemctl",
        "stop",
        result["unit_name"],
    ]
    assert f"/usr/local/libexec/linklet-launcher/{INSTANCE}/linklet-node" in command
    assert f"/var/lib/linklet-launcher/{INSTANCE}/node" in command
    assert "--dry-run" not in command and not result["simulation"]
    _, _, _, runner = setup
    cargo = runner.operations("build")[0]
    assert cargo[0] == "C:/trusted/cargo.exe" and "/usr/bin/sudo" not in cargo
    assert "--target-dir" in cargo
    assert all(argv[0] == PYTHON for argv in runner.operations("linklet_control.cli"))
    assert not runner.operations("-w")


def test_token_only_stdin_never_argv_child_env_or_console_output(setup, capsys):
    result = prepare(setup)
    _, _, _, runner = setup
    secret_calls = [
        (argv, kwargs)
        for argv, kwargs in runner.calls
        if kwargs["input"] == TOKEN + "\n"
    ]
    assert len(secret_calls) == 1 and "enroll" in secret_calls[0][0]
    for argv, kwargs in runner.calls:
        assert TOKEN not in " ".join(argv)
        assert "LINKLET_REGISTRATION_TOKEN" not in kwargs["env"]
        assert "LINKLET_BOOTSTRAP_PASSWORD" not in kwargs["env"]
        assert "LINKLET_LAUNCHER_PASSWORD" not in kwargs["env"]
        assert "LINKLET_LAUNCH_ADMIN_PASSWORD" not in kwargs["env"]
    assert TOKEN not in repr(result)
    assert "LINKLET_DATABASE_URL" not in result["env"]
    assert result["env"]["NODE_TLS_REJECT_UNAUTHORIZED"] == "1"
    assert result["env"]["RUSTUP_TOOLCHAIN"] == "PUBLIC_TEST_TOOLCHAIN"
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("backend", ["native", "docker"])
def test_repeated_startup_reuses_identity_one_owned_gateway(
    setup, monkeypatch, backend
):
    _, options, _, runner = setup
    options["worker_backend"] = backend
    if backend == "native":
        native(setup, monkeypatch)
    first = prepare(setup)
    second = prepare(setup)
    assert first["worker_id"] == second["worker_id"] == WORKER
    assert first["vpn_id"] == second["vpn_id"] == VPN
    assert first["desired_revision"] == second["desired_revision"] == 1
    assert (
        len(runner.operations("launcher-worker-token"))
        == len(runner.operations("enroll"))
        == 1
    )
    assert len(runner.operations("launcher-worker-gateway")) == 2
    assert first["stop_command"] != second["stop_command"]
    assert not runner.operations("rm")
    if backend == "docker":
        assert first["state_volume"] == second["state_volume"]
        assert (
            len(
                [
                    argv
                    for argv, _ in runner.calls
                    if argv[:3] == [DOCKER, "volume", "create"]
                ]
            )
            == 1
        )
    gateway = runner.operations("launcher-worker-gateway")[0]
    assert not any(
        word in " ".join(gateway)
        for word in ["resource", "peer", "grant", "configuration", "private_key"]
    )
    assert "--country-code" not in gateway


def test_partial_enrollment_gateway_failure_resumes_without_duplicate(setup):
    worker, _, _, runner = setup
    runner.gateway_failure = True
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "gateway_validation_failed" and TOKEN not in str(
        error.value
    )
    assert runner.identity and runner.worker_id == WORKER and runner.vpn_id is None
    runner.gateway_failure = False
    assert prepare(setup)["worker_id"] == WORKER
    assert len(runner.operations("launcher-worker-token")) == 1


@pytest.mark.parametrize("lost_after_enroll", [False, True])
def test_managed_missing_credentials_fail_closed_without_reenrollment(
    setup, lost_after_enroll
):
    worker, _, _, runner = setup
    if lost_after_enroll:
        runner.lose_identity = True
    else:
        runner.worker_id = WORKER
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "managed_worker_identity_missing"
    assert len(runner.operations("launcher-worker-token")) == int(lost_after_enroll)
    assert len(runner.operations("enroll")) == int(lost_after_enroll)
    assert not runner.operations("launcher-worker-gateway")
    assert not runner.operations("rm")


def test_pending_unconsumed_enrollment_can_retry_same_instance(setup):
    _, _, _, runner = setup
    runner.backend_extra = {"enrollment_pending": True}
    assert prepare(setup)["worker_id"] == WORKER
    assert len(runner.operations("enroll")) == 1


@pytest.mark.parametrize("failure", ["expired", "corrupt", "foreign", "extra_secret"])
def test_credential_failures_never_reset_or_echo_state(setup, failure, capsys):
    worker, _, _, runner = setup
    runner.worker_id = WORKER
    runner.identity = True
    if failure == "expired":
        runner.expiry = "2001-01-01T00:00:00Z"
    elif failure == "corrupt":
        runner.inspection_failure = True
    elif failure == "foreign":
        runner.extra_identity = {"organization_id": VPN}
    else:
        runner.extra_identity = {"private_key_pem": TOKEN}
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert TOKEN not in str(error.value)
    assert not runner.operations("launcher-worker-token") and not runner.operations(
        "enroll"
    )
    assert not runner.operations("rm")
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "key,value,code",
    [
        ("wg_listen_port", 0, "invalid_wg_port"),
        ("wg_listen_port", 65536, "invalid_wg_port"),
        ("wg_listen_port", True, "invalid_wg_port"),
        ("wg_interface", "wg0", "invalid_wg_interface"),
        ("wg_interface", "llwg123456789012", "invalid_wg_interface"),
        ("wg_server_address", "10.254.0.1/24", "invalid_wg_server_address"),
        ("wg_server_address", "100.96.0.1/32", "invalid_wg_server_address"),
        ("wg_server_address", "::1/128", "invalid_wg_server_address"),
        ("wg_endpoint", "127.0.0.1:51820", "invalid_wg_endpoint"),
        ("wg_endpoint", "gateway.example.com:0", "invalid_wg_endpoint"),
        ("wg_endpoint", "token@gateway.example.com:51820", "invalid_wg_endpoint"),
        ("egress_interface", "eth0; echo secret", "invalid_egress_interface"),
        ("egress_interface", "llwg0", "invalid_egress_interface"),
        ("wg_country_code", "US;echo", "invalid_worker_options"),
    ],
)
def test_invalid_options_fail_before_any_external_operation(setup, key, value, code):
    worker, options, _, runner = setup
    options[key] = value
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == code and not runner.calls


@pytest.mark.parametrize(
    "url,environment,allowed",
    [
        ("http://127.0.0.1:8080", "development", True),
        ("http://localhost:8080", "development", False),
        ("http://192.168.50.2:8080", "development", False),
        ("http://127.0.0.1:8080", "production", False),
        ("https://user:secret@example.com", "development", False),
        ("https://localhost:8080/path", "development", False),
    ],
)
def test_native_enrollment_http_only_explicit_numeric_loopback(
    setup, monkeypatch, url, environment, allowed
):
    native(setup, monkeypatch)
    worker, options, _, runner = setup
    options.update(server_url=url, environment=environment)
    if not allowed:
        with pytest.raises(worker.LocalWorkerError) as error:
            prepare(setup)
        assert error.value.code == "invalid_worker_url" and not runner.calls
        return
    prepare(setup)
    assert "--insecure-loopback-dev" in runner.operations("enroll")[0]


def test_native_foreign_rootnode_table_untouched_even_with_forwarding_consent(
    setup, monkeypatch
):
    native(setup, monkeypatch)
    worker, options, _, runner = setup
    options["enable_forwarding"] = True
    runner.nft_owner = f"Linklet Node v1 organization={VPN} worker={WORKER}"
    runner.forwarding = "0"
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "foreign_node_scope"
    assert not runner.operations("build") and not runner.operations("install")
    assert not runner.operations("-w") and not runner.operations(
        "launcher-worker-token"
    )
    assert not any("delete" in argv or "flush" in argv for argv, _ in runner.calls)


def test_native_existing_owned_scope_reuses_identity_and_namespace_lock_path(
    setup, monkeypatch
):
    native(setup, monkeypatch)
    _, _, _, runner = setup
    runner.worker_id = WORKER
    runner.identity = True
    runner.nft_owner = f"Linklet Node v1 organization={ORG} worker={WORKER}"
    runner.links.append(
        {"ifname": "llwg0", "flags": ["UP"], "linkinfo": {"info_kind": "wireguard"}}
    )
    assert prepare(setup)["worker_id"] == WORKER
    assert any("/run/linklet-node-enforcement" in argv for argv, _ in runner.calls)
    assert not runner.operations("launcher-worker-token")
    assert not runner.operations("delete") and not runner.operations("flush")


@pytest.mark.parametrize(
    "failure",
    ["foreign_iface", "ambiguous_route", "tunnel_egress", "down_egress", "user_state"],
)
def test_native_interface_egress_and_state_fail_closed(setup, monkeypatch, failure):
    native(setup, monkeypatch)
    worker, options, _, runner = setup
    if failure == "foreign_iface":
        runner.links.append({"ifname": "llwg0", "flags": ["UP"]})
    elif failure == "ambiguous_route":
        runner.routes.append({"dst": "default", "dev": "eth1"})
    elif failure == "tunnel_egress":
        runner.links[0]["linkinfo"] = {"info_kind": "wireguard"}
    elif failure == "down_egress":
        runner.links[0]["flags"] = []
    else:
        options["worker_state_dir"] = "/home/alice/node"
        runner.owner_override = "/home/alice"
    with pytest.raises(worker.LocalWorkerError):
        prepare(setup)
    assert not runner.operations("enroll") and not runner.operations("-w")


@pytest.mark.parametrize(
    "enabled,consent", [(False, False), (False, True), (True, False)]
)
def test_native_forwarding_only_explicit_scoped_write(
    setup, monkeypatch, enabled, consent
):
    native(setup, monkeypatch)
    worker, options, _, runner = setup
    runner.forwarding = "1" if enabled else "0"
    options["enable_forwarding"] = consent
    if not enabled and not consent:
        with pytest.raises(worker.LocalWorkerError) as error:
            prepare(setup)
        assert error.value.code == "ipv4_forwarding_disabled" and not runner.operations(
            "-w"
        )
        return
    result = prepare(setup)
    assert len(runner.operations("-w")) == int(not enabled and consent)
    if not enabled:
        assert "current native network namespace" in result["warnings"][0]
        assert "remains enabled" in result["warnings"][0]


def test_native_dependency_plan_does_not_install_or_elevate_dashboard(
    setup, monkeypatch
):
    native(setup, monkeypatch)
    worker, options, _, runner = setup
    options["no_install"] = True
    missing = {"wg", "nft", "sysctl"}
    monkeypatch.setattr(
        worker,
        "_trusted_tool",
        lambda name: None if name in missing else "/usr/bin/" + name,
    )
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "worker_system_packages_required"
    assert error.value.needed_system_packages == [
        "nftables",
        "procps",
        "wireguard-tools",
    ]
    assert (
        error.value.as_dict()["needed_system_packages"]
        == error.value.needed_system_packages
    )
    assert not runner.operations("sudo")
    assert all(argv[0] == PYTHON for argv, _ in runner.calls)


def test_native_non_systemd_runtime_is_actionable(setup, monkeypatch):
    native(setup, monkeypatch)
    worker, _, _, runner = setup
    runner.systemd_running = False
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "native_worker_runtime_unavailable" and "docker" in str(
        error.value
    )
    assert not runner.operations("enroll")


@pytest.mark.parametrize("backend", ["native", "docker"])
def test_nftables_probe_delimits_rule_and_nested_chain(setup, monkeypatch, backend):
    _, options, _, runner = setup
    options["worker_backend"] = backend
    if backend == "native":
        native(setup, monkeypatch)
    prepare(setup)
    checks = [
        kwargs["input"]
        for argv, kwargs in runner.calls
        if "--check" in argv and "--file" in argv
    ]
    assert checks == [
        """table inet linklet_launcher_probe {
    chain probe {
        counter
    }
}
"""
    ]


def test_docker_nftables_failure_is_specific_and_does_not_echo_output(setup, capsys):
    worker, _, _, runner = setup
    runner.nft_check_failure = True
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "docker_nftables_preflight_failed"
    assert "probe syntax" in str(error.value) and TOKEN not in str(error.value)
    assert not runner.operations("launcher-worker-token")
    assert not runner.operations("enroll") and not runner.operations("stop")
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "failure,code",
    [
        ("windows_engine", "docker_linux_engine_required"),
        ("permission", "docker_permission_denied"),
        ("kernel", "docker_kernel_wireguard_unavailable"),
        ("image_tools", "node_image_tools_missing"),
        ("tls_san", "docker_tls_hostname_mismatch"),
        ("foreign_volume", "foreign_worker_volume"),
        ("http", "docker_enrollment_tls_required"),
        ("worker_loopback", "docker_worker_url_unreachable"),
        ("host_network", "docker_host_network_unsupported"),
        ("host_state", "docker_state_override_unsupported"),
    ],
)
def test_docker_structured_preflight_failures_preserve_foreign_scope(
    setup, failure, code, capsys
):
    worker, options, _, runner = setup
    if failure == "windows_engine":
        runner.linux_engine = False
    elif failure == "permission":
        runner.permission = False
    elif failure == "kernel":
        runner.kernel_wireguard = False
    elif failure == "image_tools":
        runner.image_tools = False
    elif failure == "tls_san":
        runner.tls_valid = False
    elif failure == "foreign_volume":
        runner.volume_exists = runner.volume_foreign = True
    elif failure == "http":
        options["server_url"] = "http://127.0.0.1:8080"
    elif failure == "worker_loopback":
        options["worker_url"] = "https://localhost:8443"
    elif failure == "host_network":
        options["docker_network"] = "host"
    else:
        options["worker_state_dir"] = "C:/user/node"
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == code and TOKEN not in str(error.value)
    assert not runner.operations("enroll") and not runner.operations(
        "launcher-worker-token"
    )
    assert not runner.operations("rm") and not runner.operations("stop")
    assert capsys.readouterr() == ("", "")


def test_missing_docker_does_not_install_start_reboot_or_accept_license(setup):
    worker, options, _, runner = setup
    options["docker_path"] = None
    options["yes"] = True
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "docker_required"
    assert all(argv[0] == PYTHON for argv, _ in runner.calls)
    assert not runner.operations("enroll")


@pytest.mark.parametrize("backend", ["native", "docker"])
def test_explicit_simulation_never_ready_even_with_old_backend_ack(
    setup, monkeypatch, backend
):
    worker, options, env, runner = setup
    options.update(worker_backend=backend, wg_dry_run=True)
    if backend == "native":
        native(setup, monkeypatch)
    result = prepare(setup)
    assert result["simulation"] and not result["provisioned"] and not result["ready"]
    assert "--dry-run" in result["command"]
    assert (
        "--cap-add=NET_ADMIN" not in result["command"]
        and "--publish" not in result["command"]
    )
    assert not runner.operations("--entrypoint") and not runner.operations("--net")
    runner.ready()
    checked = worker.wait_local_worker(result, options, env, PYTHON, runner)
    assert not checked["ready"] and not checked["status"]["provisioned"]
    assert checked["status"]["simulation"]


@pytest.mark.parametrize(
    "missing", ["control", "revision", "public_key", "error", "freshness"]
)
def test_readiness_needs_fresh_control_current_ack_and_actual_public_key(
    setup, missing
):
    worker, options, env, runner = setup
    result = prepare(setup)
    runner.ready()
    if missing == "control":
        runner.control_status = "disconnected"
    elif missing == "revision":
        runner.applied_revision = 0
    elif missing == "public_key":
        runner.public_key = base64.b64encode(bytes(32)).decode()
    elif missing == "error":
        runner.backend_extra["error_code"] = "network_tool_failed"
    else:
        runner.last_seen = result["ready_after"] - 1
    checked = worker.wait_local_worker(result, options, env, PYTHON, runner)
    assert not checked["ready"] and not checked["status"]["provisioned"]


def test_ready_result_public_only_and_single_backend_status_call(setup):
    worker, options, env, runner = setup
    result = prepare(setup)
    runner.ready()
    runner.backend_extra.update(
        private_key_pem=TOKEN, certificate_pem=TOKEN, token=TOKEN, error_message=TOKEN
    )
    before = len(runner.calls)
    checked = worker.wait_local_worker(result, options, env, PYTHON, runner)
    assert len(runner.calls) == before + 1
    assert checked["ready"] and checked["expected_revision"] == 1
    assert checked["status"]["server_public_key"] == KEY
    assert checked["status"]["fresh_heartbeat"]
    assert TOKEN not in repr(checked) and "pem" not in repr(checked)


def test_enrollment_failure_output_and_exception_sanitized(setup, capsys):
    worker, _, _, runner = setup
    runner.enrollment_failure = True
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "worker_enrollment_failed"
    assert TOKEN not in str(error.value) and "PRIVATE KEY" not in str(error.value)
    assert not runner.operations("launcher-worker-gateway")
    assert capsys.readouterr() == ("", "")


def test_runner_exception_never_propagates_secret_text(setup, capsys):
    worker, options, env, _ = setup

    def broken(*_, **__):
        raise subprocess.CalledProcessError(2, [TOKEN], output=TOKEN, stderr=TOKEN)

    with pytest.raises(worker.LocalWorkerError) as error:
        worker.prepare_local_worker(options, env, PYTHON, broken)
    assert error.value.code == "worker_command_unavailable" and TOKEN not in str(
        error.value
    )
    assert error.value.__suppress_context__
    assert capsys.readouterr() == ("", "")


def test_public_ca_rejects_private_key_before_enrollment(setup):
    worker, options, _, runner = setup
    Path(options["api_ca"]).write_text(
        "-----BEGIN PRIVATE KEY-----\n" + TOKEN, encoding="ascii"
    )
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "worker_ca_required" and not runner.operations("enroll")


def test_check_only_has_no_build_volume_creation_enrollment_or_network_mutation(setup):
    _, options, _, runner = setup
    options["check_only"] = True
    result = prepare(setup)
    assert result["check_only"] and not result["command"] and not result["provisioned"]
    assert len(runner.calls) == 3
    assert runner.calls[0][0][3] == "launcher-worker-status"
    assert runner.calls[1][0][1] == "context"
    assert runner.calls[2][0][1] == "info"


def test_port_preflight_failure_never_stops_existing_vpn(setup, monkeypatch):
    worker, _, _, runner = setup

    def busy(_):
        raise worker.LocalWorkerError("wg_port_unavailable", "PUBLIC_TEST_PORT_BUSY")

    monkeypatch.setattr(worker, "_check_udp_port", busy)
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "wg_port_unavailable"
    assert not runner.operations("stop") and not runner.operations("enroll")


def test_tls_public_san_and_ca_validation_rejects_wrong_pin_without_pem_output(
    setup, monkeypatch, capsys, tmp_path
):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.x509.oid import NameOID

    worker, _, _, _ = setup
    now = datetime.now(UTC)
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Public test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, None)
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ed25519.Ed25519PrivateKey.generate().public_key())
        .serial_number(2)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("host.docker.internal")]),
            critical=False,
        )
        .sign(key, None)
    )
    ca_path, leaf_path = tmp_path / "public-ca.pem", tmp_path / "public-listener.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    leaf_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "check",
            str(leaf_path),
            str(ca_path),
            "host.docker.internal",
            str(leaf_path),
            str(ca_path),
            "localhost",
            "127.0.0.1",
            "8080",
        ],
    )
    exec(worker._TLS_CHECK, {})  # noqa: S102 - execute the fixed, trusted probe under mocked sockets
    output = capsys.readouterr()
    assert json.loads(output.out) == {"worker_tls_valid": True, "api_tls_valid": False}
    assert "BEGIN" not in output.out and not output.err


def test_inspection_duplicate_fields_are_rejected_without_echoing_secret(setup):
    worker, _, _, _ = setup
    response = subprocess.CompletedProcess(
        [],
        0,
        '{"worker_id":null,"worker_id":"'
        + TOKEN
        + '","organization_id":null,"certificate_expires_at":null}',
        "",
    )
    with pytest.raises(worker.LocalWorkerError) as error:
        worker._metadata(response, ORG)
    assert TOKEN not in str(error.value)


@pytest.mark.parametrize("foreign", [False, True])
def test_timed_out_enrollment_stops_only_exact_owned_container_id(
    setup, foreign, capsys
):
    worker, _, _, runner = setup
    runner.timeout_enrollment = True
    runner.leftover_foreign = foreign
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "worker_command_unavailable" and TOKEN not in str(
        error.value
    )
    stops = runner.operations("stop")
    assert len(stops) == int(not foreign)
    if stops:
        assert stops[0] == [DOCKER, "stop", "--time", "5", "b" * 64]
    assert not runner.operations("rm") and not runner.operations(
        "launcher-worker-gateway"
    )
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "endpoint",
    [
        "ssh://operator@other-machine",
        "tcp://192.168.50.4:2376",
        "npipe:////other-machine/pipe/docker_engine",
    ],
)
def test_remote_docker_engine_never_receives_enrollment_token(setup, endpoint):
    worker, _, env, runner = setup
    env["DOCKER_HOST"] = endpoint
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "docker_local_engine_required"
    assert not any(argv[0] == DOCKER for argv, _ in runner.calls)
    assert not runner.operations("launcher-worker-token")


def test_custom_secret_env_source_is_removed_from_build_worker_and_backend(setup):
    _, options, env, runner = setup
    options["secret_env_names"] = ["DOCKER_CONFIG", "CUSTOM_ADMIN_PASSWORD"]
    env.update(DOCKER_CONFIG=TOKEN, CUSTOM_ADMIN_PASSWORD=TOKEN)
    result = prepare(setup)
    assert "DOCKER_CONFIG" not in result["env"]
    assert all(
        "DOCKER_CONFIG" not in kwargs["env"]
        and "CUSTOM_ADMIN_PASSWORD" not in kwargs["env"]
        for _, kwargs in runner.calls
    )


def test_parent_run_wrapped_timeout_still_cleans_only_owned_container(setup):
    worker, _, _, runner = setup
    runner.timeout_enrollment = runner.wrapped_timeout = True
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "worker_command_unavailable" and TOKEN not in str(
        error.value
    )
    assert runner.operations("stop") == [[DOCKER, "stop", "--time", "5", "b" * 64]]


def test_native_owned_scope_does_not_hide_foreign_listen_port(setup, monkeypatch):
    native(setup, monkeypatch)
    worker, _, _, runner = setup
    runner.worker_id, runner.identity = WORKER, True
    runner.nft_owner = f"Linklet Node v1 organization={ORG} worker={WORKER}"
    runner.listen_ports = "unrelated0\t51820\n"
    with pytest.raises(worker.LocalWorkerError) as error:
        prepare(setup)
    assert error.value.code == "wg_port_unavailable"
    assert not runner.operations("enroll") and not runner.operations("stop")
    assert not any(
        "dump" in argv or "delete" in argv or "flush" in argv
        for argv, _ in runner.calls
    )


def test_distinct_api_leaf_and_optional_system_roots_do_not_disable_tls(setup):
    _, options, _, runner = setup
    certificate = Path(options["state_dir"]) / "separate-api.pem"
    certificate.write_text(
        "-----BEGIN CERTIFICATE-----\nPUBLIC_TEST_SEPARATE_API\n-----END CERTIFICATE-----\n",
        encoding="ascii",
    )
    options.update(api_ca=None, api_certificate=str(certificate))
    result = prepare(setup)
    checked = next(argv for argv, _ in runner.calls if "-c" in argv)
    assert checked[6] == str(certificate.resolve()) and checked[7] == ""
    enrollment = runner.operations("enroll")[0]
    assert (
        "--enrollment-ca" not in enrollment
        and "--insecure-loopback-dev" not in enrollment
    )
    assert not any(argument.startswith("type=bind") for argument in enrollment)
    assert (
        result["command"][result["command"].index("--worker-url") + 1]
        == options["worker_url"]
    )


def test_saved_identity_reuses_new_runtime_worker_origin_without_enrollment(setup):
    _, options, _, runner = setup
    runner.worker_id, runner.identity = WORKER, True
    options["worker_url"] = "https://host.docker.internal:9443"
    result = prepare(setup)
    command = result["command"]
    assert command[command.index("--worker-url") + 1] == options["worker_url"]
    assert result["worker_id"] == WORKER and not runner.operations("enroll")
    assert not runner.operations("launcher-worker-token")

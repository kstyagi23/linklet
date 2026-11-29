"""Opt-in local Linux Node preparation; every external operation uses the caller's runner."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath


class LocalWorkerError(RuntimeError):
    """A safe preflight failure, optionally requesting parent-owned package installation."""

    def __init__(
        self, code: str, message: str, needed_system_packages: list[str] | None = None
    ):
        self.code = code
        self.message = message
        self.needed_system_packages = list(needed_system_packages or [])
        super().__init__(f"{code}: {message}")

    def as_dict(self) -> dict:
        return {
            "error": {"code": self.code, "message": self.message},
            "needed_system_packages": self.needed_system_packages,
        }


_IDENTITY_FIELDS = {"worker_id", "organization_id", "certificate_expires_at"}
_INSTANCE_LABEL = "com.linklet.launcher.instance-id"
_ORGANIZATION_LABEL = "com.linklet.launcher.organization-id"
_NODE_STATE = "/var/lib/linklet-node"
# Newlines terminate both the rule and the nested chain declaration in nft syntax.
_NFT_CHECK = """table inet linklet_launcher_probe {
    chain probe {
        counter
    }
}
"""
_HOST_ENV = {
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
    "XDG_RUNTIME_DIR",
    "SSH_AUTH_SOCK",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
}
_TLS_CHECK = """import ipaddress,json,socket,ssl,sys
from datetime import UTC,datetime
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID
def valid(leaf_path,ca_path,hostname):
    try:
        leaf=x509.load_pem_x509_certificate(Path(leaf_path).read_bytes())
        ca=x509.load_pem_x509_certificate(Path(ca_path).read_bytes())
        leaf.verify_directly_issued_by(ca)
        now=datetime.now(UTC)
        if not (leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc
                and ca.not_valid_before_utc <= now < ca.not_valid_after_utc):
            return False
        if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False
        try:
            if ExtendedKeyUsageOID.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
                return False
        except x509.ExtensionNotFound:
            pass
        names=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        try:
            return ipaddress.ip_address(hostname) in names.get_values_for_type(x509.IPAddress)
        except ValueError:
            return hostname.lower() in [name.lower() for name in names.get_values_for_type(x509.DNSName)]
    except Exception:
        return False
def valid_api():
    try:
        leaf=x509.load_pem_x509_certificate(Path(sys.argv[4]).read_bytes())
        names=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        hostname=sys.argv[6]
        try:
            match=ipaddress.ip_address(hostname) in names.get_values_for_type(x509.IPAddress)
        except ValueError:
            match=hostname.lower() in [name.lower() for name in names.get_values_for_type(x509.DNSName)]
        if not match:
            return False
        context=ssl.create_default_context(cafile=sys.argv[5] or None)
        with socket.create_connection((sys.argv[7],int(sys.argv[8])),timeout=5) as connection:
            with context.wrap_socket(connection,server_hostname=hostname) as tls:
                return tls.getpeercert(binary_form=True)==leaf.public_bytes(Encoding.DER)
    except Exception:
        return False
print(json.dumps({"worker_tls_valid":valid(sys.argv[1],sys.argv[2],sys.argv[3]),
                  "api_tls_valid":valid_api()}))
"""


def _invoke(ctx: dict, argv: list[str], *, input: str | None = None, timeout: int = 30):
    try:
        return ctx["runner"](
            argv,
            cwd=str(ctx["root"]),
            env=ctx["process_env"],
            input=input,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, RuntimeError):
        # Exceptions and process output may contain credentials. Never attach either.
        _cleanup_failed_container(ctx, argv)
        raise LocalWorkerError(
            "worker_command_unavailable",
            "A worker preparation command could not run or timed out. Check the requested runtime and permissions.",
        ) from None


def _checked(ctx: dict, argv: list[str], code: str, message: str, **kwargs):
    result = _invoke(ctx, argv, **kwargs)
    if result.returncode:
        _cleanup_failed_container(ctx, argv)
        raise LocalWorkerError(code, message) from None
    return result


def _json(result, code: str = "invalid_worker_response") -> dict | list:
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError
            value[key] = item
        return value

    try:
        if not isinstance(result.stdout, str) or len(result.stdout) > 65536:
            raise ValueError
        value = json.loads(result.stdout, object_pairs_hook=unique)
        if not isinstance(value, (dict, list)):
            raise TypeError
        return value
    except (ValueError, TypeError):
        raise LocalWorkerError(
            code, "A worker preparation command returned invalid public metadata."
        ) from None


def _uuid(value, field: str) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise LocalWorkerError(
            "invalid_worker_options", f"{field} must be a UUID."
        ) from None


def _origin(value, environment: str, *, worker: bool = False) -> str:
    from urllib.parse import urlsplit

    try:
        url = urlsplit(value)
        if (
            not url.hostname
            or url.username is not None
            or url.password is not None
            or url.path not in ("", "/")
            or url.query
            or url.fragment
            or (url.port is not None and not 1 <= url.port <= 65535)
            or any(ord(character) < 33 or ord(character) > 126 for character in value)
        ):
            raise ValueError
        if url.scheme == "https":
            return value.rstrip("/")
        address = ipaddress.ip_address(url.hostname)
        if (
            worker
            or url.scheme != "http"
            or environment != "development"
            or not address.is_loopback
        ):
            raise ValueError
        return value.rstrip("/")
    except (ValueError, TypeError, AttributeError):
        raise LocalWorkerError(
            "invalid_worker_url",
            "Worker control requires HTTPS. Enrollment HTTP is allowed only for an explicit numeric-loopback development origin, without credentials or URL suffixes.",
        ) from None


def _endpoint(value: str) -> str:
    from urllib.parse import urlsplit

    try:
        if (
            not isinstance(value, str)
            or len(value) > 320
            or any(ord(c) < 33 or ord(c) > 126 for c in value)
        ):
            raise ValueError
        parsed = urlsplit("//" + value)
        if (
            not parsed.hostname
            or parsed.port is None
            or not 1 <= parsed.port <= 65535
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            if not re.fullmatch(
                r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?",
                parsed.hostname,
            ):
                raise ValueError from None
            if any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                for label in parsed.hostname.split(".")
            ):
                raise ValueError from None
            if parsed.hostname.lower() in {"localhost", "host.docker.internal"}:
                raise ValueError from None
        else:
            if (
                address.is_loopback
                or address.is_unspecified
                or address.is_multicast
                or address.is_link_local
                or address.is_reserved
            ):
                raise ValueError
        return value
    except (ValueError, TypeError):
        raise LocalWorkerError(
            "invalid_wg_endpoint",
            "Provide --wg-endpoint as a reachable LAN/public hostname or IP and UDP port; loopback, management-only, and malformed endpoints are not usable gateways.",
        ) from None


def _egress(value: str | None) -> str | None:
    if value is not None and (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", value)
        or value == "lo"
        or value.startswith("llwg")
    ):
        raise LocalWorkerError(
            "invalid_egress_interface",
            "Choose a real non-tunnel egress interface, at most 15 characters and without shell syntax.",
        )
    return value


def _options(options: dict, env: dict[str, str], console_python: str, runner) -> dict:
    system = platform.system()
    if system not in {"Linux", "Windows", "Darwin"}:
        raise LocalWorkerError(
            "unsupported_worker_platform",
            "Local Node supports native Linux or a Linux Docker engine on Windows/macOS/Linux.",
        )
    backend = options.get("worker_backend", "auto")
    if backend == "auto":
        backend = "native" if system == "Linux" else "docker"
    dry_run = options.get("wg_dry_run", False)
    if not isinstance(dry_run, bool) or backend not in {"native", "docker"}:
        raise LocalWorkerError(
            "invalid_worker_options",
            "Select worker_backend auto, native, or docker and an explicit boolean wg_dry_run.",
        )
    if backend == "native" and system != "Linux" and not dry_run:
        raise LocalWorkerError(
            "native_worker_requires_linux",
            "Native production Node requires Linux; Windows/macOS must use --wg-backend docker with a Linux engine.",
        )
    environment = options.get("environment", env.get("LINKLET_ENV"))
    if environment not in {"development", "production"}:
        raise LocalWorkerError(
            "invalid_worker_options",
            "Choose an explicit development or production environment.",
        )
    try:
        root = Path(options["root_dir"]).resolve(strict=True)
        if not root.is_dir():
            raise ValueError
        state = Path(options["state_dir"])
        if not state.is_absolute():
            raise ValueError
    except (KeyError, TypeError, ValueError, OSError):
        raise LocalWorkerError(
            "invalid_worker_options",
            "root_dir must exist and state_dir must be an absolute backend state directory.",
        ) from None
    port = options.get("wg_listen_port", 51820)
    if type(port) is not int or not 1 <= port <= 65535:
        raise LocalWorkerError(
            "invalid_wg_port", "WireGuard listen port must be an integer in 1..65535."
        )
    interface = options.get("wg_interface", "llwg0")
    if not isinstance(interface, str) or not re.fullmatch(
        r"llwg[A-Za-z0-9_]{1,11}", interface
    ):
        raise LocalWorkerError(
            "invalid_wg_interface",
            "WireGuard interface must match llwg[A-Za-z0-9_]{1,11} and fit Linux's 15-character limit.",
        )
    try:
        address = ipaddress.ip_interface(
            options.get("wg_server_address", "10.254.0.1/32")
        )
        if (
            address.version != 4
            or address.network.prefixlen != 32
            or address.ip.is_loopback
            or address.ip.is_unspecified
            or address.ip.is_multicast
            or address.ip.is_link_local
            or address.ip.is_reserved
            or address.ip in ipaddress.ip_network("100.96.0.0/16")
        ):
            raise ValueError
    except (ValueError, TypeError):
        raise LocalWorkerError(
            "invalid_wg_server_address",
            "Use an IPv4 /32 outside the client pool and reserved/management addresses; the backend also checks resource collisions.",
        ) from None
    forwarding = options.get("forwarding_mode") or "snat"
    if forwarding not in {"routed", "snat"}:
        raise LocalWorkerError(
            "invalid_forwarding_mode", "Choose routed or explicit SNAT forwarding."
        )
    instance = _uuid(options.get("instance_id"), "instance_id")
    organization = _uuid(options.get("organization_id"), "organization_id")
    country = options.get("wg_country_code")
    if country is not None and (
        not isinstance(country, str) or not re.fullmatch(r"[A-Z]{2}", country)
    ):
        raise LocalWorkerError(
            "invalid_worker_options",
            "wg_country_code must be an explicit two-letter uppercase country code; absent geography is not guessed.",
        )
    secret_names = {
        "LINKLET_BOOTSTRAP_PASSWORD",
        "LINKLET_LAUNCHER_PASSWORD",
        "LINKLET_LAUNCH_ADMIN_PASSWORD",
        "INSECURE_PASS",
        *(name.upper() for name in options.get("secret_env_names", [])),
    }
    process_env = {
        key: value
        for key, value in env.items()
        if key.upper() in _HOST_ENV and key.upper() not in secret_names
    }
    process_env.update(
        {"LANG": "C", "LC_ALL": "C", "NODE_TLS_REJECT_UNAUTHORIZED": "1"}
    )
    backend_env = dict(env)
    for key in list(backend_env):
        if key.upper() in secret_names or "TOKEN" in key.upper():
            backend_env.pop(key)
    backend_env.update({"LINKLET_ENV": environment, "LINKLET_STATE_DIR": str(state)})
    return {
        "root": root,
        "state": state,
        "options": options,
        "runner": runner,
        "process_env": process_env,
        "backend_env": backend_env,
        "console_python": console_python,
        "system": system,
        "backend": backend,
        "instance": instance,
        "organization": organization,
        "dry_run": dry_run,
        "server_url": _origin(options.get("server_url"), environment),
        "worker_url": _origin(options.get("worker_url"), environment, worker=True),
        "endpoint": _endpoint(options.get("wg_endpoint")),
        "port": port,
        "interface": interface,
        "server_address": str(address),
        "forwarding": forwarding,
        "egress": _egress(options.get("egress_interface")),
        "warnings": [],
        "name": "Local Node " + uuid.UUID(instance).hex[:12],
        "gateway_name": "Local Gateway " + uuid.UUID(instance).hex[:12],
    }


def _backend(ctx: dict, operation: str, *args: str) -> dict:
    backend_ctx = {**ctx, "process_env": ctx["backend_env"]}
    result = _invoke(
        backend_ctx,
        [
            ctx["console_python"],
            "-m",
            "linklet_control.cli",
            operation,
            "--organization-id",
            ctx["organization"],
            "--instance-id",
            ctx["instance"],
            *args,
        ],
    )
    if result.returncode:
        code = "worker_backend_rejected"
        # Keep only a bounded machine code, never the CLI's free text or token output.
        try:
            error = json.loads(result.stderr)["error"]["code"]
            if isinstance(error, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,79}", error):
                code = error
        except (ValueError, TypeError, KeyError):
            pass
        raise LocalWorkerError(
            code,
            "The backend rejected launcher worker ownership or configuration. Preserve existing identity/state and resolve the reported code before retrying.",
        ) from None
    value = _json(result, "invalid_backend_response")
    if (
        not isinstance(value, dict)
        or value.get("organization_id") != ctx["organization"]
        or value.get("instance_id") != ctx["instance"]
    ):
        raise LocalWorkerError(
            "worker_ownership_mismatch",
            "Backend public metadata belongs to another organization or launcher instance; it was not adopted.",
        )
    return value


def _metadata(result, organization: str) -> dict:
    value = _json(result)
    if not isinstance(value, dict) or set(value) != _IDENTITY_FIELDS:
        raise LocalWorkerError(
            "invalid_worker_inspection",
            "Node inspect must return exactly the three public identity fields, without credentials.",
        )
    if all(value[field] is None for field in _IDENTITY_FIELDS):
        return value
    if value["organization_id"] != organization:
        raise LocalWorkerError(
            "worker_ownership_mismatch",
            "Protected Node identity belongs to another organization; no identity or firewall scope was reset.",
        )
    _uuid(value["worker_id"], "inspected worker_id")
    try:
        expiry = datetime.fromisoformat(value["certificate_expires_at"])
        if expiry.tzinfo is None:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise LocalWorkerError(
            "invalid_worker_credentials",
            "Protected Node certificate metadata is incomplete. Restore/rotate the managed identity explicitly; do not delete its private state.",
        ) from None
    if expiry <= datetime.now(UTC):
        raise LocalWorkerError(
            "worker_certificate_expired",
            "The existing managed Node certificate has expired. Use explicit administrator credential recovery; automatic enrollment never resets the private identity or network table.",
        )
    return value


def _public_ca(path) -> str:
    try:
        candidate = Path(path)
        if (
            not candidate.is_absolute()
            or candidate.is_symlink()
            or not candidate.is_file()
        ):
            raise ValueError
        with candidate.open("rb") as stream:
            contents = stream.read(65537)
        if (
            len(contents) > 65536
            or b"PRIVATE KEY" in contents
            or b"-----BEGIN CERTIFICATE-----" not in contents
        ):
            raise ValueError
        return str(candidate.resolve(strict=True))
    except (OSError, TypeError, ValueError):
        raise LocalWorkerError(
            "worker_ca_required",
            "Provide a bounded public CA certificate file, never a private key or private state directory.",
        ) from None


def _check_udp_port(port: int) -> None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("0.0.0.0", port))
    except OSError:
        raise LocalWorkerError(
            "wg_port_unavailable",
            "The requested host UDP port is occupied, excluded, or denied. Choose --wg-listen-port/--wg-endpoint explicitly; no existing VPN was stopped.",
        ) from None


def _trusted_tool(name: str) -> str | None:
    for directory in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        candidate = Path(directory) / name
        try:
            path = candidate.resolve(strict=True)
            metadata = path.stat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != 0
                or metadata.st_mode & 0o022
                or not metadata.st_mode & 0o111
            ):
                continue
            if any(
                parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022
                for parent in path.parents
            ):
                continue
            return str(path)
        except OSError:
            continue
    return None


def _native_tools(ctx: dict) -> None:
    tools = {}
    packages = set()
    families = {
        "wg": "wireguard-tools",
        "ip": "iproute2",
        "nft": "nftables",
        "sysctl": "procps",
        "unshare": "util-linux",
        "systemd-run": "systemd",
        "systemctl": "systemd",
        "install": None,
        "stat": None,
        "id": None,
        "sha256sum": None,
    }
    for name, package in families.items():
        path = _trusted_tool(name)
        if path is None:
            if package is None:
                raise LocalWorkerError(
                    "native_worker_tools_untrusted",
                    "The standard native installation/verification tools are missing or not root-controlled. Repair the trusted host tools administratively; no alternate executable was elevated.",
                )
            packages.add(package)
        else:
            tools[name] = path
    if packages:
        raise LocalWorkerError(
            "worker_system_packages_required",
            "Native Node needs root-controlled Linux networking/lifecycle tools. The parent may install these requested packages, or use --wg-backend docker.",
            sorted(packages),
        )
    ctx["tools"] = tools
    if os.geteuid() == 0:
        privilege = []
    else:
        sudo = _trusted_tool("sudo")
        if sudo is None:
            raise LocalWorkerError(
                "worker_privilege_required",
                "Native worker/install operations need trusted typed sudo; install/authorize it administratively, keep the dashboard unprivileged, and elevate only worker operations.",
            )
        privilege = [sudo, "-n", "--"]
    ctx["privilege"] = privilege
    result = _checked(
        ctx,
        privilege + [tools["id"], "-u"],
        "worker_privilege_required",
        "Authorize native worker operations with sudo -v in a terminal, then retry as the ordinary dashboard user. No password is read from token stdin.",
    )
    if result.stdout.strip() != "0":
        raise LocalWorkerError(
            "worker_privilege_required",
            "Native production Node must execute as root, not a pretend unprivileged firewall adapter.",
        )
    _checked(
        ctx,
        [tools["systemctl"], "show", "--property=Version", "--value"],
        "native_worker_runtime_unavailable",
        "Native supervised Node requires a running systemd manager. Use --wg-backend docker on non-systemd Linux.",
    )
    _checked(
        ctx,
        privilege
        + [
            tools["unshare"],
            "--net",
            "--",
            tools["ip"],
            "link",
            "add",
            "dev",
            "llwgprobe",
            "type",
            "wireguard",
        ],
        "kernel_wireguard_unavailable",
        "Kernel WireGuard/NET_ADMIN could not be verified in an isolated network namespace. Install/load the official Linux kernel support; no host tunnel was created.",
    )
    _checked(
        ctx,
        privilege
        + [tools["unshare"], "--net", "--", tools["nft"], "--check", "--file", "-"],
        "nftables_permission_required",
        "The native worker cannot validate nftables in an isolated namespace; check Linux nftables and root/network capabilities.",
        input=_NFT_CHECK,
    )


def _native_stat(ctx: dict, path: str) -> tuple[int, int, int, str] | None:
    result = _invoke(
        ctx,
        ctx["privilege"] + [ctx["tools"]["stat"], "--format=%u %a %h %F", "--", path],
    )
    if result.returncode:
        if "no such file" in (result.stderr or "").lower():
            return None
        raise LocalWorkerError(
            "protected_worker_state_unavailable",
            "Cannot inspect root-controlled worker paths. Check worker sudo permissions; no state permissions were weakened.",
        )
    try:
        owner, mode, links, kind = result.stdout.strip().split(" ", 3)
        return int(owner), int(mode, 8), int(links), kind
    except (ValueError, AttributeError):
        raise LocalWorkerError(
            "protected_worker_state_unavailable",
            "Root path inspection returned invalid metadata.",
        ) from None


def _native_directory(ctx: dict, path: str, mode: int) -> None:
    parsed = PurePosixPath(path)
    if (
        not parsed.is_absolute()
        or ".." in parsed.parts
        or str(parsed) != path
        or path == "/"
    ):
        raise LocalWorkerError(
            "unsafe_worker_state_path",
            "Native worker paths must be canonical absolute Linux paths below root-controlled directories, not the repository/user profile.",
        )
    for directory in (*reversed(parsed.parents), parsed):
        metadata = _native_stat(ctx, str(directory))
        if metadata is None:
            _checked(
                ctx,
                ctx["privilege"]
                + [
                    ctx["tools"]["install"],
                    "-d",
                    f"--mode={mode:o}",
                    "--owner=0",
                    "--group=0",
                    "--",
                    str(directory),
                ],
                "worker_install_failed",
                "Could not create a protected native worker directory; no user-owned path was adopted.",
            )
            metadata = _native_stat(ctx, str(directory))
        if (
            metadata is None
            or metadata[0] != 0
            or metadata[1] & 0o022
            or metadata[3] != "directory"
        ):
            raise LocalWorkerError(
                "unsafe_worker_state_path",
                "Native state/binary/lock ancestors must be root-owned, nonsymlink directories without group/world write access.",
            )
        if directory == parsed and metadata[1] & ~mode:
            raise LocalWorkerError(
                "unsafe_worker_state_path",
                "An existing native worker directory has overly broad permissions; it was not silently repaired or replaced.",
            )


def _build_native(ctx: dict) -> str:
    cargo = ctx["options"].get("cargo_path") or shutil.which(
        "cargo", path=ctx["process_env"].get("PATH")
    )
    if not cargo:
        raise LocalWorkerError(
            "cargo_required",
            "The parent must provide the Rust/Cargo toolchain to build the trusted local Node binary.",
        )
    _checked(
        ctx,
        [
            str(cargo),
            "build",
            "--release",
            "--locked",
            "-p",
            "linklet-node",
            "--target-dir",
            str(ctx["root"] / "target"),
        ],
        "node_build_failed",
        "The trusted repository Node binary did not build. Fix the build before requesting privileged worker operations.",
        timeout=1200,
    )
    binary = (
        ctx["root"]
        / "target"
        / "release"
        / ("linklet-node.exe" if ctx["system"] == "Windows" else "linklet-node")
    )
    if binary.is_symlink() or not binary.is_file():
        raise LocalWorkerError(
            "node_binary_missing",
            "Cargo did not produce the expected repository Node binary; arbitrary executable overrides are not accepted.",
        )
    if ctx["dry_run"]:
        return str(binary)
    state = (
        ctx["options"].get("worker_state_dir")
        or f"/var/lib/linklet-launcher/{ctx['instance']}/node"
    )
    if not isinstance(state, (str, os.PathLike)):
        raise LocalWorkerError(
            "unsafe_worker_state_path",
            "Native worker_state_dir must be an absolute protected Linux path.",
        )
    ctx["node_state"] = str(state)
    destination = f"/usr/local/libexec/linklet-launcher/{ctx['instance']}/linklet-node"
    _native_directory(ctx, str(PurePosixPath(destination).parent), 0o755)
    _native_directory(ctx, ctx["node_state"], 0o700)
    _native_directory(ctx, "/run/linklet-node-enforcement", 0o700)
    existing = _native_stat(ctx, destination)
    if existing is not None and (
        existing[0] != 0
        or existing[1] & 0o022
        or existing[2] != 1
        or existing[3] != "regular file"
    ):
        raise LocalWorkerError(
            "unsafe_worker_binary",
            "The existing worker binary is not a single root-controlled file; it was not overwritten.",
        )
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    _checked(
        ctx,
        ctx["privilege"]
        + [
            ctx["tools"]["install"],
            "-T",
            "--mode=0755",
            "--owner=0",
            "--group=0",
            "--",
            str(binary),
            destination,
        ],
        "worker_install_failed",
        "Could not copy the trusted build to a root-controlled worker-only location.",
    )
    copied = _native_stat(ctx, destination)
    verified = _checked(
        ctx,
        ctx["privilege"] + [ctx["tools"]["sha256sum"], "--", destination],
        "unsafe_worker_binary",
        "The protected Node copy could not be verified.",
    )
    checksum = verified.stdout.split()
    if (
        copied is None
        or copied[0] != 0
        or copied[1] & 0o022
        or copied[2] != 1
        or copied[3] != "regular file"
        or not checksum
        or checksum[0] != digest
    ):
        raise LocalWorkerError(
            "unsafe_worker_binary",
            "The protected Node copy differs from the trusted build or its permissions are unsafe; it was not executed.",
        )
    return destination


def _native_scope(ctx: dict, worker_id: str | None) -> None:
    tools = ctx["tools"]
    table_list = _json(
        _checked(
            ctx,
            ctx["privilege"] + [tools["nft"], "-j", "list", "tables"],
            "nftables_permission_required",
            "Cannot read the native nftables ownership inventory; no firewall changes were attempted.",
        )
    )
    entries = table_list.get("nftables") if isinstance(table_list, dict) else None
    if not isinstance(entries, list):
        raise LocalWorkerError(
            "invalid_network_inventory",
            "nftables returned an invalid ownership inventory.",
        )
    exists = any(
        entry.get("table", {}).get("family") == "inet"
        and entry.get("table", {}).get("name") == "linklet"
        for entry in entries
        if isinstance(entry, dict)
    )
    if exists:
        tables = _json(
            _checked(
                ctx,
                ctx["privilege"]
                + [tools["nft"], "-j", "list", "table", "inet", "linklet"],
                "nftables_permission_required",
                "Cannot verify the existing Node table ownership.",
            )
        )
        expected = (
            f"Linklet Node v1 organization={ctx['organization']} worker={worker_id}"
        )
        if (
            worker_id is None
            or not isinstance(tables, dict)
            or not any(
                entry.get("table", {}).get("comment") == expected
                and entry.get("table", {}).get("family") == "inet"
                and entry.get("table", {}).get("name") == "linklet"
                for entry in tables.get("nftables", [])
                if isinstance(entry, dict)
            )
        ):
            raise LocalWorkerError(
                "foreign_node_scope",
                "An existing RootNode/foreign nftables owner controls this network namespace. It remains untouched; select Docker bridge isolation or another administered namespace.",
            )
    links = _json(
        _checked(
            ctx,
            [tools["ip"], "-j", "-d", "link", "show"],
            "invalid_network_inventory",
            "Cannot inspect native interface ownership and egress.",
        )
    )
    if not isinstance(links, list):
        raise LocalWorkerError(
            "invalid_network_inventory", "ip returned an invalid interface inventory."
        )
    if (
        any(
            link.get("ifname") == ctx["interface"]
            for link in links
            if isinstance(link, dict)
        )
        and not exists
    ):
        raise LocalWorkerError(
            "foreign_wg_interface",
            "The requested interface already exists without this Node's scoped ownership. It was not deleted or adopted.",
        )
    egress = ctx["egress"]
    if ctx["forwarding"] == "snat" and egress is None:
        routes = _json(
            _checked(
                ctx,
                [tools["ip"], "-j", "-4", "route", "show", "default"],
                "egress_interface_required",
                "Could not detect a unique native egress. Set --wg-egress-interface explicitly.",
            )
        )
        if not isinstance(routes, list):
            raise LocalWorkerError(
                "egress_interface_required",
                "Native default-route metadata is invalid; set --wg-egress-interface explicitly.",
            )
        candidates = {
            route.get("dev")
            for route in routes
            if isinstance(route, dict)
            and route.get("dst", "default") == "default"
            and isinstance(route.get("dev"), str)
        }
        if len(candidates) != 1:
            raise LocalWorkerError(
                "egress_interface_required",
                "Native SNAT needs one valid detected egress, or explicit --wg-egress-interface; ambiguous defaults were not guessed.",
            )
        egress = _egress(candidates.pop())
    if egress is not None:
        matching = [
            link
            for link in links
            if isinstance(link, dict) and link.get("ifname") == egress
        ]
        if (
            len(matching) != 1
            or "UP" not in matching[0].get("flags", [])
            or matching[0].get("linkinfo", {}).get("info_kind") == "wireguard"
        ):
            raise LocalWorkerError(
                "invalid_egress_interface",
                "The selected native egress does not exist, is down, or is another WireGuard tunnel; no SNAT rules were applied.",
            )
    ctx["egress"] = egress
    forwarding = _checked(
        ctx,
        ctx["privilege"] + [tools["sysctl"], "-n", "net.ipv4.ip_forward"],
        "forwarding_unavailable",
        "This Linux namespace does not expose supported IPv4 forwarding; it was not modified.",
    )
    if forwarding.stdout.strip() not in {"0", "1"}:
        raise LocalWorkerError(
            "forwarding_unavailable",
            "IPv4 forwarding returned an unsupported value; it was not modified.",
        )
    ctx["forwarding_enabled"] = forwarding.stdout.strip() == "1"
    if (
        not ctx["forwarding_enabled"]
        and ctx["options"].get("enable_forwarding") is not True
    ):
        raise LocalWorkerError(
            "ipv4_forwarding_disabled",
            "IPv4 forwarding is disabled in the native worker namespace. Configure it administratively or explicitly use --enable-forwarding; no host sysctl was silently changed.",
        )
    owned_port = False
    if exists:
        ports = _checked(
            ctx,
            ctx["privilege"] + [tools["wg"], "show", "all", "listen-port"],
            "invalid_network_inventory",
            "Cannot inspect public WireGuard listen-port ownership; private-key dumps are never used.",
        )
        try:
            for line in ports.stdout.splitlines():
                name, number = line.split()
                number = int(number)
                if not 0 <= number <= 65535:
                    raise ValueError
                if number == ctx["port"]:
                    if name != ctx["interface"]:
                        raise LocalWorkerError(
                            "wg_port_unavailable",
                            "Another WireGuard interface owns the requested UDP port. Choose a different gateway port; the existing interface was not stopped.",
                        )
                    owned_port = True
        except ValueError:
            raise LocalWorkerError(
                "invalid_network_inventory",
                "WireGuard returned invalid public listen-port metadata.",
            ) from None
    if not owned_port:
        _check_udp_port(ctx["port"])


def _cleanup_failed_container(ctx: dict, argv: list[str]) -> None:
    if argv[:2] != [ctx.get("docker"), "run"] or "--name" not in argv:
        return
    name = argv[argv.index("--name") + 1]
    if not re.fullmatch(
        r"linklet-(?:probe|diagnose|inspect|enroll)-[0-9a-f]{32}", name
    ):
        return
    kwargs = {
        "cwd": str(ctx["root"]),
        "env": ctx["process_env"],
        "input": None,
        "text": True,
        "capture_output": True,
        "timeout": 10,
        "check": False,
    }
    try:
        result = ctx["runner"](
            [ctx["docker"], "container", "inspect", name, "--format", "{{json .}}"],
            **kwargs,
        )
        if result.returncode:
            return
        metadata = _json(result)
        if not isinstance(metadata, dict):
            return
        labels = metadata.get("Config", {}).get("Labels")
        identifier = metadata.get("Id")
        if (
            metadata.get("Name") != "/" + name
            or not isinstance(labels, dict)
            or labels.get(_INSTANCE_LABEL) != ctx["instance"]
            or labels.get(_ORGANIZATION_LABEL) != ctx["organization"]
            or not isinstance(identifier, str)
            or not re.fullmatch(r"[0-9a-f]{64}", identifier)
        ):
            return
        # Stop the immutable ID, not a name that another container could subsequently use.
        ctx["runner"]([ctx["docker"], "stop", "--time", "5", identifier], **kwargs)
    except (OSError, subprocess.SubprocessError, RuntimeError, AttributeError):
        pass


def _docker_failure(result, stage: str) -> LocalWorkerError:
    error = (result.stderr or "").lower()
    if "permission denied" in error or "access is denied" in error:
        return LocalWorkerError(
            "docker_permission_denied",
            "Access to the Docker daemon was denied. Authorize the ordinary launcher user explicitly; do not elevate the dashboard or weaken daemon socket permissions.",
        )
    if "operation not permitted" in error or "cap_net_admin" in error:
        return LocalWorkerError(
            "docker_net_admin_required",
            "The Linux Docker runtime must permit NET_ADMIN and kernel WireGuard/nftables in an isolated container; --privileged is not used.",
        )
    if stage == "kernel":
        return LocalWorkerError(
            "docker_kernel_wireguard_unavailable",
            "The Docker Linux host/VM kernel lacks usable WireGuard. Enable supported kernel/runtime capabilities explicitly; wireguard-go or a Windows firewall is not substituted.",
        )
    if stage == "nftables":
        return LocalWorkerError(
            "docker_nftables_preflight_failed",
            "The isolated nftables rules check failed. Verify the launcher probe syntax and Linux runtime nftables support; no host firewall rules were changed.",
        )
    if stage == "egress":
        return LocalWorkerError(
            "invalid_egress_interface",
            "The selected egress does not exist inside the Docker bridge container. Choose its real interface, normally eth0, rather than a host interface name.",
        )
    return LocalWorkerError(
        "docker_runtime_unavailable",
        "Docker could not complete the requested worker operation. Start a supported Linux engine and resolve runtime/virtualization permissions; no license acceptance or reboot was attempted.",
    )


def _docker(
    ctx: dict,
    *args: str,
    input: str | None = None,
    timeout: int = 30,
    stage: str = "runtime",
):
    result = _invoke(ctx, [ctx["docker"], *args], input=input, timeout=timeout)
    if result.returncode:
        _cleanup_failed_container(ctx, [ctx["docker"], *args])
        raise _docker_failure(result, stage) from None
    return result


def _docker_probe(
    ctx: dict,
    tool: str,
    *args: str,
    input: str | None = None,
    network: str = "none",
    stage: str = "runtime",
):
    argv = [
        "run",
        "--rm",
        "--name",
        "linklet-probe-" + uuid.uuid4().hex,
        "--network",
        network,
        "--cap-drop=ALL",
        "--cap-add=NET_ADMIN",
        "--security-opt=no-new-privileges:true",
        "--read-only",
        "--sysctl",
        "net.ipv4.ip_forward=1",
        "--sysctl",
        "net.ipv4.conf.default.src_valid_mark=1",
        "--label",
        f"{_INSTANCE_LABEL}={ctx['instance']}",
        "--label",
        f"{_ORGANIZATION_LABEL}={ctx['organization']}",
    ]
    if input is not None:
        argv.append("--interactive")
    return _docker(
        ctx, *argv, "--entrypoint", tool, ctx["image"], *args, input=input, stage=stage
    )


def _prepare_docker(ctx: dict) -> list[str]:
    from urllib.parse import urlsplit, urlunsplit

    docker = ctx["options"].get("docker_path") or shutil.which(
        "docker", path=ctx["process_env"].get("PATH")
    )
    if not docker:
        raise LocalWorkerError(
            "docker_required",
            "The parent must install/provide Docker with an operational Linux engine. Virtualization/license acceptance/reboot require explicit user action.",
        )
    ctx["docker"] = str(docker)
    endpoint = ctx["process_env"].get("DOCKER_HOST")
    if not endpoint:
        connection = _json(
            _docker(ctx, "context", "inspect", "--format", "{{json .Endpoints.docker}}")
        )
        endpoint = connection.get("Host") if isinstance(connection, dict) else None
    if not isinstance(endpoint, str) or not (
        (
            endpoint.startswith("unix:///")
            and "?" not in endpoint
            and "#" not in endpoint
        )
        or (
            ctx["system"] == "Windows"
            and re.fullmatch(r"npipe:/{2,}\./pipe/[^?#]+", endpoint)
        )
    ):
        raise LocalWorkerError(
            "docker_local_engine_required",
            "Same-machine Node requires a local Docker Unix socket or local Windows named pipe. Select Docker Desktop/Colima/local Linux context; remote SSH/TCP engines are not silently used.",
        )
    info = _json(_docker(ctx, "info", "--format", "{{json .}}"))
    if not isinstance(info, dict) or info.get("OSType") != "linux":
        raise LocalWorkerError(
            "docker_linux_engine_required",
            "Switch Docker to a Linux engine. A Windows container/firewall cannot run the Linux Node protocol.",
        )
    if ctx["options"].get("docker_network", "bridge") != "bridge":
        raise LocalWorkerError(
            "docker_host_network_unsupported",
            "This launcher uses bridge isolation and UDP mapping only. Host-network containers need separately administered exact shared per-netns locks and are not silently launched.",
        )
    if ctx["options"].get("worker_state_dir"):
        raise LocalWorkerError(
            "docker_state_override_unsupported",
            "Docker Node identity uses a protected Linux named volume, not a user/NTFS host-directory bind. Omit worker_state_dir for Docker; preserve the existing labelled volume.",
        )
    server = urlsplit(ctx["server_url"])
    worker = urlsplit(ctx["worker_url"])
    if server.scheme != "https":
        raise LocalWorkerError(
            "docker_enrollment_tls_required",
            "Bridge Docker enrollment needs HTTPS with the host's public SAN/CA; numeric-loopback development HTTP cannot be rewritten or bypassed.",
        )
    loopbacks = {"localhost", "127.0.0.1", "::1"}
    if server.hostname in loopbacks:
        ctx["server_url"] = urlunsplit(
            ("https", "host.docker.internal:" + str(server.port or 443), "", "", "")
        )
    if worker.hostname in loopbacks:
        raise LocalWorkerError(
            "docker_worker_url_unreachable",
            "Configure backend worker_url as HTTPS host.docker.internal for local bridge Docker and include that public certificate SAN. Enrolled credentials are never rewritten.",
        )
    if ctx["system"] != "Linux" and worker.hostname != "host.docker.internal":
        raise LocalWorkerError(
            "docker_worker_url_unreachable",
            "Same-machine Windows/macOS Docker workers require the backend's HTTPS host.docker.internal worker origin and matching public SAN/CA.",
        )
    if ctx["options"].get("check_only"):
        return []
    ctx["api_ca"] = (
        _public_ca(ctx["options"]["api_ca"]) if ctx["options"].get("api_ca") else None
    )
    worker_ca = _public_ca(ctx["options"].get("worker_ca"))
    server = urlsplit(ctx["server_url"])
    certificate = _public_ca(ctx["state"] / "listener.pem")
    api_certificate = _public_ca(ctx["options"].get("api_certificate") or certificate)
    verified = _json(
        _checked(
            ctx,
            [
                ctx["console_python"],
                "-c",
                _TLS_CHECK,
                certificate,
                worker_ca,
                worker.hostname,
                api_certificate,
                ctx["api_ca"] or "",
                server.hostname,
                ctx["options"].get("connect_host") or "127.0.0.1",
                str(server.port or 443),
            ],
            "docker_tls_preflight_failed",
            "Could not validate the backend's public listener certificate against the requested CA and Docker hostname.",
        )
    )
    if verified != {"worker_tls_valid": True, "api_tls_valid": True}:
        raise LocalWorkerError(
            "docker_tls_hostname_mismatch",
            "The worker certificate must match its pinned CA/SAN. API HTTPS must validate its actual separate certificate, CA/system roots and Docker DNS/IP SAN. Preserve CA/Node identity; configure the public leaf/CA explicitly, never --insecure.",
        )
    tag = "linklet-node-launcher:" + uuid.UUID(ctx["instance"]).hex
    _docker(
        ctx,
        "build",
        "--file",
        "deploy/docker/node.Dockerfile",
        "--tag",
        tag,
        ".",
        timeout=1800,
    )
    image = _docker(ctx, "image", "inspect", tag, "--format", "{{.Id}}")
    digest = image.stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise LocalWorkerError(
            "untrusted_node_image",
            "Docker did not return an immutable digest for the repository-built Node image.",
        )
    ctx["image"] = digest
    diagnose = _json(
        _docker(
            ctx,
            "run",
            "--rm",
            "--name",
            "linklet-diagnose-" + uuid.uuid4().hex,
            "--label",
            f"{_INSTANCE_LABEL}={ctx['instance']}",
            "--label",
            f"{_ORGANIZATION_LABEL}={ctx['organization']}",
            "--network=none",
            "--cap-drop=ALL",
            ctx["image"],
            "diagnose",
        )
    )
    if (
        not isinstance(diagnose, dict)
        or diagnose.get("supported") is not True
        or diagnose.get("tools_available") is not True
    ):
        raise LocalWorkerError(
            "node_image_tools_missing",
            "Rebuild the Linux Node image with wireguard-tools, iproute2, nftables, and procps/sysctl; an incomplete image is not a provisioned worker.",
        )
    if not ctx["dry_run"]:
        _docker_probe(
            ctx,
            "/usr/sbin/ip",
            "link",
            "add",
            "dev",
            "llwgprobe",
            "type",
            "wireguard",
            stage="kernel",
        )
        _docker_probe(
            ctx,
            "/usr/sbin/nft",
            "--check",
            "--file",
            "-",
            input=_NFT_CHECK,
            stage="nftables",
        )
        forwarding = _docker_probe(ctx, "/usr/sbin/sysctl", "-n", "net.ipv4.ip_forward")
        if forwarding.stdout.strip() != "1":
            raise LocalWorkerError(
                "docker_forwarding_unavailable",
                "Docker must support IPv4 forwarding scoped to the container network namespace; no host-global sysctl fallback is used.",
            )
        ctx["egress"] = ctx["egress"] or (
            "eth0" if ctx["forwarding"] == "snat" else None
        )
        if ctx["egress"]:
            links = _json(
                _docker_probe(
                    ctx,
                    "/usr/sbin/ip",
                    "-j",
                    "-d",
                    "link",
                    "show",
                    "dev",
                    ctx["egress"],
                    network="bridge",
                    stage="egress",
                )
            )
            if (
                not isinstance(links, list)
                or len(links) != 1
                or links[0].get("ifname") != ctx["egress"]
                or "UP" not in links[0].get("flags", [])
                or links[0].get("linkinfo", {}).get("info_kind") == "wireguard"
            ):
                raise LocalWorkerError(
                    "invalid_egress_interface",
                    "Docker SNAT egress must exist inside the bridge container, normally eth0; host interface names were not guessed or used.",
                )
        _check_udp_port(ctx["port"])
    elif ctx["forwarding"] == "snat":
        ctx["egress"] = ctx["egress"] or "eth0"
    volume = "linklet-node-" + uuid.UUID(ctx["instance"]).hex
    ownership = _invoke(
        ctx, [ctx["docker"], "volume", "inspect", volume, "--format", "{{json .}}"]
    )
    labels = {
        _INSTANCE_LABEL: ctx["instance"],
        _ORGANIZATION_LABEL: ctx["organization"],
    }
    if ownership.returncode:
        if "no such volume" not in (ownership.stderr or "").lower():
            raise _docker_failure(ownership, "runtime")
        _docker(
            ctx,
            "volume",
            "create",
            "--label",
            f"{_INSTANCE_LABEL}={ctx['instance']}",
            "--label",
            f"{_ORGANIZATION_LABEL}={ctx['organization']}",
            volume,
        )
        ownership = _docker(ctx, "volume", "inspect", volume, "--format", "{{json .}}")
    owned = _json(ownership)
    if (
        not isinstance(owned, dict)
        or owned.get("Name") != volume
        or any(
            owned.get("Labels", {}).get(key) != value for key, value in labels.items()
        )
    ):
        raise LocalWorkerError(
            "foreign_worker_volume",
            "The existing Docker Node volume lacks this exact instance/organization ownership. It was not adopted, removed, or re-labelled.",
        )
    ctx["state_volume"] = volume
    ctx["node_state"] = _NODE_STATE
    common = [
        ctx["docker"],
        "run",
        "--rm",
        "--network=bridge",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--read-only",
        "--user=0:0",
        "--label",
        f"{_INSTANCE_LABEL}={ctx['instance']}",
        "--label",
        f"{_ORGANIZATION_LABEL}={ctx['organization']}",
        "--mount",
        f"type=volume,source={volume},target={_NODE_STATE}",
        "--tmpfs",
        "/run/linklet-node-enforcement:rw,mode=0700",
        "--tmpfs",
        "/tmp:rw,mode=0700",
    ]
    if ctx["system"] == "Linux":
        common += ["--add-host", "host.docker.internal:host-gateway"]
    return common


def prepare_local_worker(
    options: dict, env: dict[str, str], console_python: str, runner
) -> dict:
    """Prepare, but do not start, the optional Node. Tokens cross stdin only.

    Missing packages raise LocalWorkerError. The parent installs explicitly requested
    tools through its run helper and retries once; this module never runs an installer.
    """
    ctx = _options(options, env, console_python, runner)
    ownership = _backend(ctx, "launcher-worker-status")
    expected_worker = ownership.get("worker_id")
    if expected_worker is not None:
        expected_worker = _uuid(expected_worker, "backend worker_id")
    if (
        ownership.get("status") == "revoked"
        or ownership.get("control_status") == "worker_revoked"
    ):
        raise LocalWorkerError(
            "managed_worker_revoked",
            "The managed worker is revoked; preserve its private identity and use explicit administrator recovery, not automatic replacement enrollment.",
        )
    if ownership.get("control_status") == "credential_expired":
        raise LocalWorkerError(
            "worker_certificate_expired",
            "The backend's managed worker credential has expired. Preserve private identity/network state and perform explicit administrator recovery, never automatic replacement enrollment.",
        )
    if ctx["backend"] == "native":
        if not ctx["dry_run"]:
            _native_tools(ctx)
            _native_scope(ctx, expected_worker)
        if options.get("check_only"):
            return {
                "command": [],
                "env": ctx["process_env"],
                "stop_command": None,
                "worker_id": expected_worker,
                "vpn_id": ownership.get("vpn_id"),
                "desired_revision": ownership.get("desired_revision", 0),
                "ready": False,
                "provisioned": False,
                "check_only": True,
            }
        binary = _build_native(ctx)
        if ctx["dry_run"]:
            state = Path(
                options.get("worker_state_dir")
                or (ctx["state"].parent / ("node-simulation-" + ctx["instance"]))
            )
            if not state.is_absolute():
                raise LocalWorkerError(
                    "unsafe_worker_state_path",
                    "Simulation state must use an absolute current-user protected directory.",
                )
            ctx["node_state"] = str(state)
            if ctx["forwarding"] == "snat" and ctx["egress"] is None:
                ctx["egress"] = "simulation0"
                ctx["warnings"].append(
                    "Simulation egress is a placeholder only; no interface, forwarding, or VPN is provisioned."
                )
        node = ([] if ctx["dry_run"] else ctx["privilege"]) + [binary]
    else:
        common = _prepare_docker(ctx)
        if options.get("check_only"):
            return {
                "command": [],
                "env": ctx["process_env"],
                "stop_command": None,
                "worker_id": expected_worker,
                "vpn_id": ownership.get("vpn_id"),
                "desired_revision": ownership.get("desired_revision", 0),
                "ready": False,
                "provisioned": False,
                "check_only": True,
            }
        node = common + ["--name", "linklet-inspect-" + uuid.uuid4().hex, ctx["image"]]
    inspected = _checked(
        ctx,
        node + ["inspect", "--state-dir", ctx["node_state"]],
        "invalid_worker_credentials",
        "Node could not inspect the existing protected identity. Resolve expired/corrupt/inaccessible state or a live ownership lock explicitly; no identity was reset.",
    )
    metadata = _metadata(inspected, ctx["organization"])
    worker_id = metadata["worker_id"]
    if worker_id != expected_worker:
        raise LocalWorkerError(
            "managed_worker_identity_missing"
            if worker_id is None
            else "worker_ownership_mismatch",
            "Backend ownership and protected Node identity do not agree. Restore the managed credentials/metadata explicitly; a replacement worker/token was not created.",
        )
    if worker_id is None:
        token_result = _backend(ctx, "launcher-worker-token", "--name", ctx["name"])
        token = token_result.get("token")
        if (
            not isinstance(token, str)
            or not 16 <= len(token) <= 512
            or any(not 33 <= ord(character) <= 126 for character in token)
        ):
            raise LocalWorkerError(
                "invalid_enrollment_token",
                "The backend did not provide a bounded one-use enrollment token; no Node enrollment was attempted.",
            )
        enrollment = [
            "enroll",
            "--control-plane-url",
            ctx["server_url"],
            "--name",
            ctx["name"],
            "--state-dir",
            ctx["node_state"],
            "--token-stdin",
        ]
        if ctx["backend"] == "docker":
            # The public pin may be user-owned mode 0600; only this single read-only
            # file is exposed. Runtime Node receives NET_ADMIN, not this read capability.
            enrollment_node = common + [
                "--name",
                "linklet-enroll-" + uuid.uuid4().hex,
                "--interactive",
            ]
            if ctx["api_ca"]:
                enrollment_node += [
                    "--cap-add=DAC_READ_SEARCH",
                    "--mount",
                    f"type=bind,source={ctx['api_ca']},target=/run/linklet-api-ca.pem,readonly",
                ]
                enrollment += ["--enrollment-ca", "/run/linklet-api-ca.pem"]
            enrollment_node.append(ctx["image"])
        else:
            enrollment_node = node
            if options.get("api_ca"):
                enrollment += ["--enrollment-ca", _public_ca(options["api_ca"])]
            if ctx["server_url"].startswith("http:"):
                enrollment.append("--insecure-loopback-dev")
        try:
            _checked(
                ctx,
                enrollment_node + enrollment,
                "worker_enrollment_failed",
                "Node enrollment failed or was ambiguous. Check routing, API TLS SAN/CA (Docker has its own system roots), and token lifecycle. Preserve pending/managed identity; never delete state to retry.",
                input=token + "\n",
                timeout=45,
            )
        finally:
            token = None
            token_result.clear()
        # Inspect the persisted credential rather than trusting enrollment stdout.
        metadata = _metadata(
            _checked(
                ctx,
                node + ["inspect", "--state-dir", ctx["node_state"]],
                "invalid_worker_credentials",
                "Enrollment did not leave inspectable protected credentials. Preserve the state and recover explicitly.",
            ),
            ctx["organization"],
        )
        worker_id = metadata["worker_id"]
        if worker_id is None:
            raise LocalWorkerError(
                "managed_worker_identity_missing",
                "Enrollment returned without a persisted identity; no duplicate enrollment or private-state reset was attempted.",
            )
        confirmed = _backend(ctx, "launcher-worker-status")
        if confirmed.get("worker_id") != worker_id:
            raise LocalWorkerError(
                "worker_ownership_mismatch",
                "The enrolled worker was not atomically bound to this backend instance/organization; it was not adopted.",
            )
    gateway_args = [
        "--worker-id",
        worker_id,
        "--name",
        ctx["gateway_name"],
        "--endpoint",
        ctx["endpoint"],
        "--interface-name",
        ctx["interface"],
        "--listen-port",
        str(ctx["port"]),
        "--server-address",
        ctx["server_address"],
    ]
    if options.get("wg_country_code"):
        ctx["warnings"].append(
            "Local gateway geography remains unverified (ZZ/Local); no country claim is applied by the worker launcher."
        )
    gateway = _backend(ctx, "launcher-worker-gateway", *gateway_args)
    vpn_id = _uuid(gateway.get("vpn_id"), "backend vpn_id")
    revision = gateway.get("desired_revision")
    if (
        gateway.get("worker_id") != worker_id
        or type(revision) is not int
        or revision < 1
        or gateway.get("endpoint") != ctx["endpoint"]
        or gateway.get("interface_name") != ctx["interface"]
        or gateway.get("listen_port") != ctx["port"]
        or gateway.get("server_address") != ctx["server_address"]
    ):
        raise LocalWorkerError(
            "invalid_gateway_metadata",
            "The backend did not return this owned worker/VPN and a positive desired revision.",
        )
    run_args = [
        "run",
        "--state-dir",
        ctx["node_state"],
        "--worker-url",
        ctx["worker_url"],
        "--forwarding-mode",
        ctx["forwarding"],
        "--heartbeat-seconds",
        "5",
    ]
    if ctx["egress"]:
        run_args += ["--egress-interface", ctx["egress"]]
    stop_command = None
    extra = {}
    if ctx["dry_run"]:
        run_args.append("--dry-run")
    if ctx["backend"] == "docker":
        container = "linklet-worker-" + uuid.uuid4().hex
        command = common + [
            "--name",
            container,
            "--stop-signal=SIGINT",
            "--stop-timeout=20",
        ]
        if not ctx["dry_run"]:
            command += [
                "--cap-add=NET_ADMIN",
                "--sysctl",
                "net.ipv4.ip_forward=1",
                "--sysctl",
                "net.ipv4.conf.default.src_valid_mark=1",
                "--publish",
                f"{ctx['port']}:{ctx['port']}/udp",
            ]
        command += [ctx["image"], *run_args]
        stop_command = [ctx["docker"], "stop", "--time", "20", container]
        extra = {"container_name": container, "state_volume": ctx["state_volume"]}
    elif ctx["dry_run"]:
        command = node + run_args
    else:
        if not ctx["forwarding_enabled"]:
            _checked(
                ctx,
                ctx["privilege"]
                + [ctx["tools"]["sysctl"], "-w", "net.ipv4.ip_forward=1"],
                "forwarding_enable_failed",
                "The explicitly requested native IPv4 forwarding change failed; no unsupported/global fallback was attempted.",
            )
            enabled = _checked(
                ctx,
                ctx["privilege"]
                + [ctx["tools"]["sysctl"], "-n", "net.ipv4.ip_forward"],
                "forwarding_enable_failed",
                "The explicit native namespace forwarding change was issued but could not be verified. It is not silently rolled back; inspect net.ipv4.ip_forward administratively.",
            )
            if enabled.stdout.strip() != "1":
                raise LocalWorkerError(
                    "forwarding_enable_failed",
                    "The native namespace did not acknowledge IPv4 forwarding; Node was not started and the explicit change was not silently rolled back.",
                )
            ctx["warnings"].append(
                "Explicit --enable-forwarding changed net.ipv4.ip_forward=1 in the current native network namespace. This non-persistent setting remains enabled on shutdown; no foreign sysctl settings are restored or overwritten."
            )
        unit = "linklet-worker-" + uuid.uuid4().hex + ".service"
        command = ctx["privilege"] + [
            ctx["tools"]["systemd-run"],
            "--collect",
            "--wait",
            "--pipe",
            "--service-type=exec",
            "--unit",
            unit,
            "--property=KillSignal=SIGINT",
            "--property=TimeoutStopSec=20",
            "--",
            binary,
            *run_args,
        ]
        stop_command = ctx["privilege"] + [ctx["tools"]["systemctl"], "stop", unit]
        extra = {"unit_name": unit}
    return {
        "command": command,
        "env": ctx["process_env"],
        "stop_command": stop_command,
        "worker_id": worker_id,
        "vpn_id": vpn_id,
        "desired_revision": revision,
        "backend": ctx["backend"],
        "simulation": ctx["dry_run"],
        "provisioned": False,
        "ready": False,
        "node_state_dir": ctx["node_state"],
        "warnings": ctx["warnings"],
        **extra,
        "ready_after": datetime.now(UTC).timestamp(),
    }


def wait_local_worker(
    prepared: dict, options: dict, env: dict[str, str], console_python: str, runner
) -> dict:
    """One safe readiness check; the parent's supervisor owns deadlines/process polling."""
    ctx = _options(options, env, console_python, runner)
    value = _backend(ctx, "launcher-worker-status")
    if (
        value.get("worker_id") != prepared["worker_id"]
        or value.get("vpn_id") != prepared["vpn_id"]
    ):
        raise LocalWorkerError(
            "worker_ownership_mismatch",
            "Worker readiness metadata no longer matches the prepared owned worker/VPN.",
        )
    revision = value.get("desired_revision")
    applied = value.get("applied_revision")
    public_key = value.get("server_public_key")
    valid_key = False
    if isinstance(public_key, str) and len(public_key) == 44:
        try:
            key = base64.b64decode(public_key, validate=True)
            valid_key = (
                len(key) == 32
                and key != bytes(32)
                and base64.b64encode(key).decode() == public_key
            )
        except ValueError:
            pass
    try:
        seen_at = datetime.fromisoformat(value["last_seen_at"])
        last_seen = seen_at.timestamp() if seen_at.tzinfo is not None else None
    except (KeyError, ValueError, TypeError, AttributeError):
        last_seen = None
    fresh = (
        last_seen is not None
        and prepared["ready_after"] <= last_seen <= datetime.now(UTC).timestamp() + 5
    )
    ready = (
        not prepared.get("simulation", False)
        and not ctx["dry_run"]
        and type(revision) is int
        and type(applied) is int
        and applied == revision
        and applied >= prepared["desired_revision"]
        and value.get("control_connected") is True
        and value.get("public_key_ready") is True
        and valid_key
        and value.get("error_code") is None
        and value.get("status") != "revoked"
        and fresh
    )
    status = {
        "worker_id": prepared["worker_id"],
        "vpn_id": prepared["vpn_id"],
        "desired_revision": revision if type(revision) is int else 0,
        "applied_revision": applied if type(applied) is int else 0,
        "control_connected": value.get("control_connected") is True,
        "fresh_heartbeat": fresh,
        "public_key_ready": valid_key and value.get("public_key_ready") is True,
        "simulation": prepared.get("simulation", False) or ctx["dry_run"],
        "provisioned": ready,
    }
    if valid_key:
        status["server_public_key"] = public_key
    if isinstance(value.get("error_code"), str) and re.fullmatch(
        r"[a-z][a-z0-9_]{0,79}", value["error_code"]
    ):
        status["error_code"] = value["error_code"]
    return {
        "ready": ready,
        "expected_revision": prepared["desired_revision"],
        "status": status,
    }

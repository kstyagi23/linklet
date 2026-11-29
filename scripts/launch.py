"""Conda-aware, supervised Linklet Console launcher used by launch.sh/launch.ps1."""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
import uuid
import webbrowser
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
SECRET_NAMES = {
    "LINKLET_BOOTSTRAP_PASSWORD",
    "LINKLET_LAUNCH_ADMIN_PASSWORD",
    "INSECURE_PASS",
}


class LaunchError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def port(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Ports must be integers in 1-65535") from None
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("Ports must be integers in 1-65535")
    return number


def parser():
    result = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    result.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind API, worker TLS listener, and dashboard to this IP/localhost",
    )
    result.add_argument(
        "--server-port", type=port, default=8080, help="Control-plane API port"
    )
    result.add_argument("--dashboard-port", type=port, default=5173)
    result.add_argument(
        "--worker-port",
        type=port,
        default=8443,
        help="Separate mandatory-mTLS Node management port",
    )
    result.add_argument(
        "--environment",
        choices=["development", "production"],
        default=os.environ.get("LINKLET_ENV", "development"),
    )
    result.add_argument(
        "--public-host",
        help="Hostname/IP for browser TLS; required for wildcard binding",
    )
    result.add_argument(
        "--public-url",
        help="Advertised dashboard HTTP(S) origin, including external port if needed",
    )
    result.add_argument(
        "--worker-url", help="Advertised HTTPS management origin reachable from Node"
    )
    result.add_argument("--state-dir", type=Path, default=ROOT / ".linklet" / "console")
    result.add_argument(
        "--database-url",
        help="PostgreSQL URL for production; prefer LINKLET_DATABASE_URL to avoid shell history",
    )
    result.add_argument(
        "--organization-id",
        help="Select organization explicitly when more than one exists",
    )
    result.add_argument(
        "--organization-name",
        help="Name for a new organization or explicit managed-organization update",
    )
    result.add_argument(
        "--default-admin-email",
        help="Create/update only the managed default owner; preserve unrelated accounts",
    )
    result.add_argument(
        "--default-admin-name",
        help="Name for a new owner or explicit managed-owner update",
    )
    passwords = result.add_mutually_exclusive_group()
    passwords.add_argument(
        "--default-admin-password",
        help="Default owner password; prefer password-env or the hidden prompt",
    )
    passwords.add_argument(
        "--default-admin-password-env",
        help="Read the owner password from this environment variable",
    )
    passwords.add_argument(
        "--default-admin-password-file",
        type=Path,
        help="Read from a protected UTF-8 file",
    )
    result.add_argument(
        "--enable-mfa",
        action="store_true",
        help="Require admin MFA and provision the default owner's seed once",
    )
    result.add_argument(
        "--mfa-output",
        type=Path,
        help="Protected new one-time MFA setup file (never print the seed)",
    )
    result.add_argument(
        "--tls-cert", type=Path, help="API/dashboard certificate; required with tls-key"
    )
    result.add_argument("--tls-key", type=Path)
    result.add_argument(
        "--self-signed",
        action="store_true",
        help="Explicitly use the local browser CA for HTTPS; clients must trust its public certificate",
    )
    result.add_argument(
        "--api-ca",
        type=Path,
        help="Additional trusted API CA for local HTTPS proxy/enrollment",
    )
    result.add_argument("--smtp-host")
    result.add_argument("--smtp-from")
    result.add_argument("--smtp-port", type=port)
    result.add_argument("--python", help="Explicit backend Python executable")
    result.add_argument(
        "--ignore-conda",
        action="store_true",
        help="Keep Python packages in the project venv instead of the active Conda prefix",
    )
    result.add_argument(
        "--upgrade-conda",
        action="store_true",
        help="Explicitly permit upgrading an incompatible active Conda Python",
    )
    result.add_argument(
        "--no-install", action="store_true", help="Verify existing dependencies only"
    )
    result.add_argument(
        "--no-system-install",
        action="store_true",
        help="Do not invoke OS package managers/elevation",
    )
    result.add_argument(
        "--yes",
        action="store_true",
        help="Authorize noninteractive dependency installers/agreements where supported",
    )
    result.add_argument(
        "--check-only",
        action="store_true",
        help="Read-only configuration/dependency/port preflight; do not install or provision",
    )
    result.add_argument(
        "--setup-only",
        action="store_true",
        help="Install/provision; stop any temporary enrollment server afterward",
    )
    result.add_argument(
        "--api-only",
        action="store_true",
        help="Skip dashboard dependencies/build/server",
    )
    result.add_argument("--open-browser", action="store_true")
    result.add_argument("--startup-timeout", type=int, default=60)
    result.add_argument(
        "--wg",
        action="store_true",
        help="Install/enroll/start one real local WireGuard Node and gateway, without granting peers",
    )
    result.add_argument(
        "--wg-backend",
        dest="worker_backend",
        choices=["auto", "native", "docker"],
        default="auto",
    )
    result.add_argument("--wg-state-dir", dest="worker_state_dir", type=Path)
    result.add_argument(
        "--wg-endpoint",
        help="Reachable WireGuard hostname/IP:UDP port; required for NAT/public deployments",
    )
    result.add_argument(
        "--wg-port", "--wg-listen-port", dest="wg_listen_port", type=port, default=51820
    )
    result.add_argument("--wg-interface", default="llwg0")
    result.add_argument("--wg-server-address", default="10.254.0.1/32")
    result.add_argument(
        "--wg-country-code",
        default="ZZ",
        help="Admin location label; ZZ means unknown, not a verified internet exit",
    )
    result.add_argument(
        "--wg-forwarding-mode",
        dest="forwarding_mode",
        choices=["routed", "snat"],
        default="routed",
    )
    result.add_argument("--wg-egress-interface", dest="egress_interface")
    result.add_argument(
        "--enable-forwarding",
        action="store_true",
        help="Explicitly authorize enabling host IPv4 forwarding for a native gateway",
    )
    result.add_argument(
        "--wg-dry-run",
        action="store_true",
        help="Explicit control-channel simulation only; never label it active WireGuard",
    )
    return result


def origin(scheme: str, hostname: str, number: int) -> str:
    host = f"[{hostname}]" if ":" in hostname else hostname
    return f"{scheme}://{host}:{number}"


def validate(args) -> dict:
    if args.state_dir.is_symlink():
        raise LaunchError(
            "unsafe_state_directory", "--state-dir must not be a symbolic link"
        )
    try:
        address = ipaddress.ip_address(
            "127.0.0.1" if args.host == "localhost" else args.host
        )
    except ValueError:
        raise LaunchError(
            "invalid_host", "--host must be a literal IP address or localhost"
        ) from None
    if args.environment not in {"development", "production"}:
        raise LaunchError(
            "invalid_environment", "--environment must be development or production"
        )
    if not 5 <= args.startup_timeout <= 600:
        raise LaunchError("invalid_timeout", "--startup-timeout must be 5-600 seconds")
    ports = [args.server_port, args.worker_port] + (
        [] if args.api_only else [args.dashboard_port]
    )
    if len(set(ports)) != len(ports):
        raise LaunchError(
            "port_collision",
            "Server, dashboard, and worker-management ports must be distinct",
        )
    if bool(args.tls_cert) != bool(args.tls_key):
        raise LaunchError("invalid_tls", "Supply both --tls-cert and --tls-key")
    if address.is_unspecified and not (args.public_host or args.public_url):
        raise LaunchError(
            "public_host_required",
            "Wildcard --host requires --public-host or --public-url for correct URLs and TLS names",
        )
    if args.environment == "production":
        if os.name == "nt":
            raise LaunchError(
                "production_host_unsupported",
                "Native production Console requires POSIX protected storage. Use the documented Linux/container production deployment on Windows",
            )
        if not (args.tls_cert or args.self_signed):
            raise LaunchError(
                "production_tls_required",
                "Production requires --tls-cert/--tls-key, or explicit --self-signed with an administered trust chain",
            )
        if not (
            args.database_url or os.environ.get("LINKLET_DATABASE_URL", "")
        ).startswith("postgresql+psycopg://"):
            raise LaunchError(
                "production_database_required",
                "Production requires an explicit PostgreSQL+psycopg URL via --database-url or LINKLET_DATABASE_URL",
            )
        if not (args.smtp_host or os.environ.get("LINKLET_SMTP_HOST")) or not (
            args.smtp_from or os.environ.get("LINKLET_SMTP_FROM")
        ):
            raise LaunchError(
                "production_smtp_required",
                "Configure production SMTP host/from using flags or LINKLET_SMTP_HOST/LINKLET_SMTP_FROM",
            )
    backend = args.worker_backend
    if backend == "auto":
        backend = "native" if sys.platform.startswith("linux") else "docker"
    if args.wg and backend == "native" and not sys.platform.startswith("linux"):
        raise LaunchError(
            "native_worker_unsupported",
            "Native WireGuard enforcement Node requires Linux; select --wg-backend docker on this platform",
        )
    if args.wg and backend == "docker" and address.is_loopback:
        raise LaunchError(
            "docker_host_unreachable",
            "Docker Node needs a non-loopback host listener; use --host 0.0.0.0 --public-host localhost (HTTPS is automatic)",
        )
    tls = bool(
        args.tls_cert
        or args.self_signed
        or args.environment == "production"
        or not address.is_loopback
    )
    if args.public_url:
        public = urlsplit(args.public_url)
        if (
            public.scheme not in {"http", "https"}
            or not public.hostname
            or public.username
            or public.password
            or public.path not in {"", "/"}
            or public.query
            or public.fragment
        ):
            raise LaunchError(
                "invalid_public_url",
                "--public-url must be an HTTP(S) origin without credentials or a path",
            )
        if (public.scheme == "https") != tls:
            raise LaunchError(
                "public_url_tls_mismatch",
                "--public-url scheme must match configured dashboard TLS",
            )
        public_host, public_url = public.hostname, args.public_url.rstrip("/")
    else:
        public_host = args.public_host or str(address)
        public_url = origin(
            "https" if tls else "http", public_host, args.dashboard_port
        )
    if not public_host or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", public_host):
        raise LaunchError(
            "invalid_public_host", "--public-host must be a DNS name or literal IP"
        )
    if args.public_host and args.public_url and args.public_host != public_host:
        raise LaunchError(
            "public_host_mismatch", "--public-host must match --public-url"
        )
    connect_host = (
        "::1"
        if address.version == 6 and address.is_unspecified
        else "127.0.0.1"
        if address.is_unspecified
        else str(address)
    )
    worker_host = (
        "host.docker.internal" if args.wg and backend == "docker" else connect_host
    )
    worker_url = args.worker_url or origin("https", worker_host, args.worker_port)
    parsed_worker = urlsplit(worker_url)
    if (
        parsed_worker.scheme != "https"
        or not parsed_worker.hostname
        or parsed_worker.username
        or parsed_worker.password
        or parsed_worker.path not in {"", "/"}
        or parsed_worker.query
        or parsed_worker.fragment
    ):
        raise LaunchError(
            "invalid_worker_url",
            "--worker-url must be a reachable HTTPS origin without credentials",
        )
    if args.wg_dry_run and not args.wg:
        raise LaunchError("wg_required", "--wg-dry-run requires --wg")
    return {
        "root_dir": ROOT,
        "state_dir": args.state_dir.expanduser().resolve(),
        "host": str(address),
        "connect_host": connect_host,
        "public_host": public_host,
        "public_url": public_url,
        "public_api_url": origin(
            "https" if tls else "http", public_host, args.server_port
        ),
        "tls": tls,
        "worker_backend": backend,
        "worker_url": worker_url,
        "backend_url": origin(
            "https" if tls else "http", connect_host, args.server_port
        ),
        "server_url": origin("https", worker_host, args.server_port)
        if args.wg and backend == "docker"
        else origin("https" if tls else "http", connect_host, args.server_port),
    }


def check_ports(host: str, numbers: list[int]):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for number in numbers:
        with socket.socket(family) as listener:
            try:
                listener.bind((host, number))
            except OSError:
                raise LaunchError(
                    "port_unavailable",
                    f"Port {number} is unavailable on the selected host; no existing process will be stopped",
                ) from None


def loopback_port(host: str, excluded: set[int]) -> int:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for _ in range(20):
        with socket.socket(family) as listener:
            listener.bind((host, 0))
            number = listener.getsockname()[1]
        if number not in excluded:
            excluded.add(number)
            return number
    raise LaunchError(
        "port_unavailable", "Could not reserve a distinct local TLS upstream port"
    )


def spawn_http_gateway(
    supervisor, python, host, number, upstream_host, upstream_port, public_origin, env
):
    public_env = {
        name: value
        for name, value in env.items()
        if not name.upper().startswith("LINKLET_")
        and name.upper() != "INSECURE_PASS"
        and not re.search(
            r"PASSWORD|TOKEN|SECRET|CREDENTIAL|(?:^|_)KEY(?:$|_)", name, re.I
        )
    }
    supervisor.spawn(
        [
            python,
            str(ROOT / "scripts/http_gateway.py"),
            "--host",
            host,
            "--port",
            str(number),
            "--upstream-host",
            upstream_host,
            "--upstream-port",
            str(upstream_port),
            "--https-origin",
            public_origin,
        ],
        public_env,
    )


def run(
    command,
    *,
    cwd=None,
    env=None,
    input=None,
    text=True,
    capture_output=False,
    timeout=600,
    check=False,
):
    try:
        return subprocess.run(
            command,
            cwd=cwd or ROOT,
            env=env,
            input=input,
            text=text,
            capture_output=capture_output,
            timeout=timeout,
            check=check,
        )
    except (OSError, subprocess.SubprocessError):
        raise LaunchError(
            "dependency_command_failed",
            "A required subprocess could not run or exceeded its timeout; no credentials were logged",
        ) from None


def console(python: str, arguments: list[str], env: dict[str, str]) -> dict:
    result = run(
        [python, "-m", "linklet_control.cli", *arguments],
        env=env,
        capture_output=True,
        timeout=90,
    )
    stream = result.stdout if result.returncode == 0 else result.stderr
    try:
        body = json.loads(stream)
    except (ValueError, TypeError):
        raise LaunchError(
            "control_plane_setup_failed",
            "Control-plane setup failed without a structured response; check database availability and initialized startup material",
        ) from None
    if result.returncode:
        error = body.get("error", {})
        raise LaunchError(
            error.get("code", "control_plane_setup_failed"),
            error.get("message", "Control-plane setup failed safely"),
        )
    return body


class LaunchLock:
    def __init__(self, state: Path):
        state.mkdir(parents=True, exist_ok=True, mode=0o700)
        if state.is_symlink():
            raise LaunchError(
                "unsafe_state_directory", "Launcher state must not be a symbolic link"
            )
        descriptor = os.open(state / ".launch.lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.file = os.fdopen(descriptor, "r+b")
        try:
            if os.name == "nt":
                import msvcrt

                self.file.seek(0)
                if self.file.read(1) == b"":
                    self.file.write(b"0")
                    self.file.flush()
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file.close()
            raise LaunchError(
                "launcher_already_running",
                "This state directory is already supervised by another launcher",
            ) from None

    def close(self):
        self.file.close()


class Supervisor:
    def __init__(self):
        self.children = []
        self.stopped = False

    def spawn(self, command, env, *, stop_command=None):
        try:
            process = subprocess.Popen(
                command,
                cwd=ROOT,
                env=env,
                start_new_session=os.name != "nt",
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
                if os.name == "nt"
                else 0,
            )
        except OSError:
            raise LaunchError(
                "server_start_failed",
                "A required server could not start; owned processes will be stopped",
            ) from None
        self.children.append((process, stop_command, env))
        return process

    def check(self):
        if self.stopped:
            raise LaunchError("launch_interrupted", "Launcher was stopped")
        if any(process.poll() is not None for process, _, _ in self.children):
            raise LaunchError(
                "server_exited",
                "A launched server exited; the other owned processes are being stopped",
            )

    def wait_http(self, url: str, ca: Path | None, timeout: int):
        context = ssl.create_default_context(cafile=str(ca)) if ca else None
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.check()
            try:
                with opener.open(url, timeout=2) as response:
                    if response.status == 200:
                        return
            except (OSError, URLError, TimeoutError):
                pass
            time.sleep(0.2)
        raise LaunchError(
            "startup_timeout",
            "A launched service did not become healthy within the configured startup timeout",
        )

    def close(self):
        for process, stop, env in reversed(self.children):
            if stop:
                try:
                    stopped = run(stop, env=env, capture_output=True, timeout=40)
                    if stopped.returncode:
                        print(
                            "Owned worker stop command failed; its authorization leases remain bounded.",
                            file=sys.stderr,
                        )
                except LaunchError:
                    print(
                        "Owned worker stop command failed; continuing cleanup of other owned servers.",
                        file=sys.stderr,
                    )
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
                except (ProcessLookupError, PermissionError):
                    pass
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                    process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    print(
                        "An owned privileged process did not exit; check the local worker supervisor.",
                        file=sys.stderr,
                    )


def admin_password(args) -> str | None:
    if args.default_admin_password is not None:
        print(
            "Password argv is visible to shell history/process inspection; prefer --default-admin-password-env or a hidden prompt.",
            file=sys.stderr,
        )
        return args.default_admin_password
    if args.default_admin_password_env:
        if (
            not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.default_admin_password_env)
            or args.default_admin_password_env not in os.environ
        ):
            raise LaunchError(
                "admin_password_env_missing",
                "The selected admin password environment variable is missing or invalid",
            )
        return os.environ[args.default_admin_password_env]
    if args.default_admin_password_file:
        path = args.default_admin_password_file.expanduser()
        metadata = path.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_size > 1024
        ):
            raise LaunchError(
                "unsafe_password_file",
                "Admin password file must be a small regular protected UTF-8 file",
            )
        if os.name != "nt" and (
            metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077
        ):
            raise LaunchError(
                "unsafe_password_file", "Admin password file must be owner-only"
            )
        return path.read_text(encoding="utf-8").rstrip("\r\n")
    return os.environ.get("LINKLET_LAUNCH_ADMIN_PASSWORD")


def instance(state: Path) -> str:
    path = state / "launcher-instance.json"
    if path.exists():
        if path.is_symlink():
            raise LaunchError(
                "unsafe_launcher_instance",
                "Launcher instance metadata must not be a symbolic link",
            )
        try:
            return str(
                uuid.UUID(json.loads(path.read_text(encoding="utf-8"))["instance_id"])
            )
        except (ValueError, KeyError, TypeError):
            raise LaunchError(
                "invalid_launcher_instance",
                "Launcher instance metadata is malformed; it was not overwritten",
            ) from None
    value = str(uuid.uuid4())
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump({"instance_id": value}, output)
    return value


def main() -> int:
    args = parser().parse_args()
    supervisor = Supervisor()
    lock = None
    try:
        options = validate(args)
        check_ports(
            options["host"],
            [args.server_port, args.worker_port]
            + ([] if args.api_only else [args.dashboard_port]),
        )
        from dependencies import prepare_dependencies

        dependency_options = {
            key: getattr(args, key)
            for key in (
                "environment",
                "ignore_conda",
                "python",
                "no_install",
                "no_system_install",
                "yes",
                "check_only",
                "wg",
                "api_only",
                "upgrade_conda",
            )
        }
        dependency_options.update(
            root_dir=ROOT,
            worker_backend=options["worker_backend"],
            tool_dir=ROOT / ".linklet" / "tools",
        )
        dependency_options["secret_env_names"] = sorted(
            SECRET_NAMES
            | (
                {args.default_admin_password_env}
                if args.default_admin_password_env
                else set()
            )
        )
        dependencies = prepare_dependencies(dependency_options, run)
        python = dependencies["python"]
        if args.check_only:
            print(
                json.dumps(
                    {
                        "status": "checks_passed",
                        "environment": args.environment,
                        "conda_active": dependencies["conda_active"],
                        "host": options["host"],
                        "server_port": args.server_port,
                        "dashboard_port": args.dashboard_port,
                        "worker_port": args.worker_port,
                        "wg_backend": options["worker_backend"] if args.wg else None,
                        "mutations": False,
                    }
                )
            )
            return 0
        env = dict(dependencies["env"])
        env.update(
            {
                name: value
                for name, value in os.environ.items()
                if name.startswith("LINKLET_") and name not in SECRET_NAMES
            }
        )
        state = options["state_dir"]
        lock = LaunchLock(state)
        env.update(
            LINKLET_ENV=args.environment,
            LINKLET_STATE_DIR=str(state),
            LINKLET_DATABASE_URL=args.database_url
            or os.environ.get("LINKLET_DATABASE_URL")
            or f"sqlite:///{(state / 'console.db').as_posix()}",
            LINKLET_HOST=options["host"],
            LINKLET_PORT=str(args.server_port),
            LINKLET_WORKER_HOST=options["host"],
            LINKLET_WORKER_PORT=str(args.worker_port),
            LINKLET_WORKER_URL=options["worker_url"],
            LINKLET_CORS_ORIGINS=json.dumps([options["public_url"]]),
            NODE_TLS_REJECT_UNAUTHORIZED="1",
        )
        for name in ("host", "from", "port"):
            value = getattr(args, "smtp_" + name)
            if value is not None:
                env["LINKLET_SMTP_" + name.upper()] = str(value)
        if args.enable_mfa or args.environment == "production":
            env["LINKLET_REQUIRE_ADMIN_MFA"] = "true"
        secrets = [
            state / name
            for name in (
                "signing.pem",
                "ca-key.pem",
                "ca.pem",
                "mfa.key",
                "listener-key.pem",
                "listener.pem",
            )
        ]
        if any(path.exists() for path in secrets) and not all(
            path.is_file() and not path.is_symlink() for path in secrets
        ):
            raise LaunchError(
                "partial_startup_material",
                "Startup keys are incomplete or unsafe; no existing key was replaced",
            )
        if not any(path.exists() for path in secrets):
            initialize = (
                ["init-dev"]
                if args.environment == "development"
                else [
                    "init-secrets",
                    "--worker-hostname",
                    urlsplit(options["worker_url"]).hostname,
                ]
            )
            console(python, initialize, env)
        hostnames = {
            options["public_host"],
            options["connect_host"],
            urlsplit(options["worker_url"]).hostname,
        }
        if args.wg and options["worker_backend"] == "docker":
            hostnames.add("host.docker.internal")
        result = run(
            [
                python,
                str(ROOT / "scripts/launch_crypto.py"),
                *[part for name in sorted(hostnames) for part in ("--hostname", name)],
                *(["--browser-tls"] if options["tls"] and not args.tls_cert else []),
            ],
            env=env,
            capture_output=True,
            timeout=30,
        )
        if result.returncode:
            raise LaunchError(
                "listener_tls_invalid",
                "Protected listener TLS could not be validated/configured; existing CA and private keys were preserved",
            )
        console(python, ["migrate"], env)
        selection = (
            ["--organization-id", args.organization_id] if args.organization_id else []
        )
        status = console(python, ["launcher-status", *selection], env)
        email = args.default_admin_email
        password = admin_password(args)
        if status.get("needs_admin"):
            if not email and sys.stdin.isatty():
                email = input("Default admin email: ").strip()
            if password is None and sys.stdin.isatty() and sys.stderr.isatty():
                insecure = os.environ.get("INSECURE_PASS", "").strip().casefold() in {
                    "true",
                    "1",
                }
                password = getpass.getpass(
                    "Default admin password (1-128 characters; INSECURE_PASS enabled): "
                    if insecure
                    else "Default admin password (12-128 characters): "
                )
            if not email or password is None:
                raise LaunchError(
                    "launcher_setup_required",
                    "First launch requires --default-admin-email and a password flag/environment variable or interactive hidden prompt",
                )
        admin_args = ["launcher-admin", *selection]
        if args.organization_name is not None:
            admin_args.extend(["--organization-name", args.organization_name])
        elif not status.get("organizations") and status.get("needs_admin"):
            admin_args.extend(["--organization-name", "Development"])
        if args.default_admin_name is not None:
            admin_args.extend(["--display-name", args.default_admin_name])
        elif status.get("needs_admin"):
            admin_args.extend(["--display-name", "Local Admin"])
        if email:
            admin_args.extend(["--email", email])
        if args.enable_mfa or args.environment == "production":
            admin_args.append("--enable-mfa")
        if args.mfa_output:
            admin_args.extend(
                ["--mfa-output", str(args.mfa_output.expanduser().resolve())]
            )
        admin_env = dict(env)
        if "INSECURE_PASS" in os.environ:
            admin_env["INSECURE_PASS"] = os.environ["INSECURE_PASS"]
        if password is not None:
            admin_env["LINKLET_LAUNCH_ADMIN_PASSWORD"] = password
        admin = console(python, admin_args, admin_env)
        for name in SECRET_NAMES:
            env.pop(name, None)
        if args.default_admin_password_env:
            env.pop(args.default_admin_password_env, None)
        options.update(
            {
                key: getattr(args, key)
                for key in (
                    "environment",
                    "wg_listen_port",
                    "wg_server_address",
                    "wg_interface",
                    "wg_country_code",
                    "forwarding_mode",
                    "egress_interface",
                    "no_install",
                    "no_system_install",
                    "yes",
                    "enable_forwarding",
                    "wg_dry_run",
                    "wg_endpoint",
                    "worker_state_dir",
                )
            }
        )
        options.update(
            instance_id=instance(state),
            organization_id=admin["organization_id"],
            cargo_path=dependencies.get("cargo_path"),
            docker_path=dependencies.get("docker_path"),
        )
        tls_directory = (
            state / "browser-tls" if options["tls"] and not args.tls_cert else state
        )
        certificate = (
            args.tls_cert.expanduser().resolve()
            if args.tls_cert
            else tls_directory / "listener.pem"
        )
        key = (
            args.tls_key.expanduser().resolve()
            if args.tls_key
            else tls_directory / "listener-key.pem"
        )
        api_ca = (
            args.api_ca.expanduser().resolve()
            if args.api_ca
            else tls_directory / "ca.pem"
            if not args.tls_cert
            else None
        )
        options.update(
            api_ca=api_ca, api_certificate=certificate, worker_ca=state / "ca.pem"
        )
        if not args.api_only:
            from dependencies import npm_command

            build_env = {
                name: value
                for name, value in env.items()
                if not name.startswith("LINKLET_") and name != "INSECURE_PASS"
            }
            build_env["VITE_CONTROL_PLANE_URL"] = "/"
            built = run(
                [
                    *npm_command(dependencies["node"], dependencies["npm"]),
                    "run",
                    "build",
                    "--workspace",
                    "@linklet/console",
                ],
                env=build_env,
                timeout=180,
            )
            if built.returncode:
                raise LaunchError(
                    "dashboard_build_failed",
                    "Dashboard build failed; no servers were started",
                )
        if args.setup_only and not args.wg:
            print(
                json.dumps(
                    {
                        "status": "setup_complete",
                        "admin_email": admin["email"],
                        "organization_id": admin["organization_id"],
                        "mfa_enabled": admin["mfa_enabled"],
                        "mfa_setup_file": admin.get("mfa_setup_file"),
                        "servers_started": False,
                    }
                )
            )
            return 0
        signal.signal(signal.SIGINT, lambda *_: setattr(supervisor, "stopped", True))
        signal.signal(signal.SIGTERM, lambda *_: setattr(supervisor, "stopped", True))
        loopback_host = "::1" if ":" in options["host"] else "127.0.0.1"
        reserved_ports = {args.server_port, args.dashboard_port, args.worker_port}
        api_port = (
            loopback_port(loopback_host, reserved_ports)
            if options["tls"]
            else args.server_port
        )
        server_args = [
            "serve",
            "--host",
            loopback_host if options["tls"] else options["host"],
            "--port",
            str(api_port),
        ]
        if options["tls"]:
            server_args.extend(["--tls-cert", str(certificate), "--tls-key", str(key)])
        supervisor.spawn([python, "-m", "linklet_control.cli", *server_args], env)
        if options["tls"]:
            spawn_http_gateway(
                supervisor,
                python,
                options["host"],
                args.server_port,
                loopback_host,
                api_port,
                options["public_api_url"],
                env,
            )
        supervisor.wait_http(
            options["backend_url"] + "/readyz",
            api_ca if options["tls"] else None,
            args.startup_timeout,
        )
        if args.wg:
            from local_worker import (
                LocalWorkerError,
                prepare_local_worker,
                wait_local_worker,
            )

            try:
                worker = prepare_local_worker(options, env, python, run)
            except LocalWorkerError as error:
                if (
                    not getattr(error, "needed_system_packages", None)
                    or args.no_install
                    or args.no_system_install
                ):
                    raise
                from dependencies import ensure_system_packages

                ensure_system_packages(
                    error.needed_system_packages, dependency_options, run
                )
                worker = prepare_local_worker(options, env, python, run)
            if not args.setup_only:
                worker["ready_after"] = time.time()
                supervisor.spawn(
                    worker["command"],
                    worker["env"],
                    stop_command=worker.get("stop_command"),
                )
                deadline = time.monotonic() + args.startup_timeout
                while time.monotonic() < deadline:
                    supervisor.check()
                    observed = wait_local_worker(worker, options, env, python, run)
                    health = observed["status"]
                    if (
                        args.wg_dry_run
                        and health.get("control_connected")
                        and health.get("fresh_heartbeat")
                    ):
                        print(
                            "WireGuard control simulation only; no native peer/interface activation was acknowledged."
                        )
                        break
                    if observed["ready"]:
                        break
                    time.sleep(0.5)
                else:
                    raise LaunchError(
                        "worker_startup_timeout",
                        "Local Node did not acknowledge the gateway; the dashboard will not report it ready",
                    )
        if args.setup_only:
            print(
                json.dumps(
                    {
                        "status": "setup_complete",
                        "admin_email": admin["email"],
                        "mfa_setup_file": admin.get("mfa_setup_file"),
                        "worker_enrolled": args.wg,
                        "servers_started": False,
                    }
                )
            )
            return 0
        if not args.api_only:
            dashboard_port = (
                loopback_port(loopback_host, reserved_ports)
                if options["tls"]
                else args.dashboard_port
            )
            dashboard_args = [
                python,
                str(ROOT / "scripts/dashboard_server.py"),
                "--host",
                loopback_host if options["tls"] else options["host"],
                "--port",
                str(dashboard_port),
                "--root",
                str(ROOT / "apps/console/dist"),
                "--backend",
                options["backend_url"],
            ]
            if options["tls"]:
                dashboard_args.extend(
                    ["--tls-cert", str(certificate), "--tls-key", str(key)]
                )
                if api_ca:
                    dashboard_args.extend(["--backend-ca", str(api_ca)])
            frontend_env = {
                name: value
                for name, value in env.items()
                if not name.startswith("LINKLET_") and name != "INSECURE_PASS"
            }
            supervisor.spawn(dashboard_args, frontend_env)
            if options["tls"]:
                spawn_http_gateway(
                    supervisor,
                    python,
                    options["host"],
                    args.dashboard_port,
                    loopback_host,
                    dashboard_port,
                    options["public_url"],
                    env,
                )
            supervisor.wait_http(
                origin(
                    "https" if options["tls"] else "http",
                    options["connect_host"],
                    args.dashboard_port,
                )
                + "/",
                api_ca if options["tls"] else None,
                args.startup_timeout,
            )
        if not args.api_only:
            print(f"Linklet Console: {options['public_url']}")
        print(
            f"API: {options['public_api_url']} | worker mTLS: {options['worker_url']}"
        )
        ports = [args.server_port] + ([] if args.api_only else [args.dashboard_port])
        if options["tls"]:
            print(
                f"HTTP on TCP ports {', '.join(map(str, ports))} redirects to HTTPS on the same ports."
            )
        if not ipaddress.ip_address(options["host"]).is_loopback:
            print(
                f"External access is NOT verified. Allow TCP {', '.join(map(str, ports))} in host/cloud firewalls for intended clients."
            )
            if args.wg:
                print(
                    f"Remote WireGuard clients also require UDP {args.wg_listen_port}."
                )
        print(
            f"Default admin: {admin['email']} | MFA: {'enabled' if admin['mfa_enabled'] else 'disabled'}"
        )
        if admin.get("mfa_setup_file"):
            print(
                f"One-time protected MFA setup: {admin['mfa_setup_file']} (no seed printed)"
            )
        if options["tls"] and not args.tls_cert:
            print(
                f"HTTPS uses the local browser CA; clients must trust its PUBLIC certificate: {api_ca}"
            )
        print("Ctrl+C stops only the processes owned by this launcher.", flush=True)
        if args.open_browser and not args.api_only:
            webbrowser.open(options["public_url"])
        while not supervisor.stopped:
            supervisor.check()
            time.sleep(0.5)
        return 0
    except (LaunchError, OSError, ValueError, RuntimeError) as error:
        code = getattr(error, "code", "launch_failed")
        message = (
            str(error)
            if hasattr(error, "code")
            else "Launch failed safely; no credentials or subprocess output were logged"
        )
        if code == "launch_interrupted":
            return 0
        print(
            json.dumps({"error": {"code": code, "message": message}}), file=sys.stderr
        )
        return 1
    finally:
        supervisor.close()
        if lock is not None:
            lock.close()


if __name__ == "__main__":
    raise SystemExit(main())

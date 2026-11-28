import argparse
import base64
import getpass
import ipaddress
import json
import logging
import os
import sys
import time
from pathlib import Path
from uuid import UUID

import uvicorn
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from alembic import command

from .admin_policy import _InsecureBootstrap
from .admin_policy import password_model as _bootstrap_model
from .api import create_app
from .crypto import PASSWORDS, KeyStore, initialize_secrets, write_secret
from .db import migration_config
from .errors import Problem
from .launcher import (
    LauncherAdminInput,
    LauncherGatewayInput,
    LauncherSelection,
    LauncherWorkerInput,
    launcher_admin,
    launcher_input,
    launcher_status,
    launcher_worker_gateway,
    launcher_worker_status,
    launcher_worker_token,
)
from .models import Membership, Organization, User
from .records import audit
from .runtime import Runtime
from .schemas import GroupCreate, Register
from .settings import Settings


def migrate(settings: Settings) -> None:
    command.upgrade(migration_config(settings), "head")


def bootstrap(
    settings: Settings,
    email: str,
    password: str,
    display_name: str,
    organization_name: str,
    *,
    mfa_output: Path | None = None,
    insecure_password: bool = False,
) -> dict:
    fields = _bootstrap_model(settings, insecure_password)(
        email=email, password=password, display_name=display_name
    )
    name = GroupCreate(name=organization_name).name
    runtime = Runtime(settings)
    with runtime.db.sessions.begin() as session:
        if session.scalar(select(User.id).where(User.email == str(fields.email))) is not None:
            raise Problem(
                409,
                "bootstrap_user_exists",
                "An account with this email already exists. Sign in with it; bootstrap never replaces an existing account or password.",
            )
        organization = Organization(name=name)
        session.add(organization)
        session.flush()
        user = User(
            email=str(fields.email),
            display_name=fields.display_name,
            password_hash=PASSWORDS.hash(fields.password),
            email_verified_at=time.time(),
            home_organization_id=organization.id,
        )
        if mfa_output is not None:
            if not mfa_output.parent.is_dir() or mfa_output.exists():
                raise Problem(
                    422,
                    "bootstrap_mfa_output_invalid",
                    "MFA output must be a new file in an existing protected directory.",
                )
            if settings.environment == "production":
                runtime.keys.check_permissions(mfa_output.parent, directory=True)
            seed = base64.b32encode(os.urandom(20)).decode()
            user.totp_seed = runtime.keys.seal(seed)
            write_secret(mfa_output, (seed + "\n").encode("ascii"))
        session.add(user)
        session.flush()
        session.add(
            Membership(
                organization_id=organization.id, user_id=user.id, role="owner", status="approved"
            )
        )
        session.flush()
        audit(
            session,
            organization.id,
            "organization.bootstrapped",
            "organization",
            organization.id,
            user_id=user.id,
        )
        result = {
            "organization_id": organization.id,
            "user_id": user.id,
            "mfa_provisioned": user.totp_seed is not None,
        }
        if insecure_password:
            result["insecure_password_override"] = True
    runtime.db.engine.dispose()
    return result


class _SafeParser(argparse.ArgumentParser):
    def error(self, _message):
        print(
            json.dumps(
                {
                    "error": {
                        "code": "cli_arguments_invalid",
                        "message": "Invalid or unsupported command arguments. Use --help; passwords are accepted only through the named environment variable or hidden prompt.",
                    }
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(2)


def parser() -> argparse.ArgumentParser:
    result = _SafeParser(prog="linklet-console")
    result.add_argument("--environment", choices=["development", "production"])
    result.add_argument("--database-url")
    result.add_argument("--state-dir", type=Path)
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "init-dev", help="Initialize localhost development secrets without default users"
    )
    secrets = commands.add_parser(
        "init-secrets", help="Initialize protected signing/CA and worker listener keys"
    )
    secrets.add_argument(
        "--worker-hostname", help="DNS/IP SAN for the separate worker HTTPS listener"
    )
    commands.add_parser("migrate", help="Apply versioned Alembic migrations")
    owner = commands.add_parser(
        "bootstrap",
        help="Create a new organization and verified owner",
        description="Create a new owner. Development-only INSECURE_PASS=true or 1 permits nonempty passwords shorter than 12 characters (maximum 128).",
    )
    owner.add_argument("--email", required=True)
    owner.add_argument("--display-name", required=True)
    owner.add_argument("--organization-name", required=True)
    owner.add_argument("--mfa-output", type=Path)
    serve = commands.add_parser(
        "serve", help="Run the user API and a separate mandatory-mTLS worker listener"
    )
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    serve.add_argument("--tls-cert", type=Path)
    serve.add_argument("--tls-key", type=Path)
    serve.add_argument("--no-worker-listener", action="store_true")
    export = commands.add_parser(
        "export-openapi", help="Export the generated FastAPI integration contract"
    )
    export.add_argument("--output", type=Path, required=True)
    ca_export = commands.add_parser(
        "export-worker-ca", help="Export only the public worker CA certificate"
    )
    ca_export.add_argument("--output", type=Path, required=True)
    status = commands.add_parser(
        "launcher-status", help="Read public offline launcher setup status"
    )
    status.add_argument("--organization-id", type=UUID)
    status.add_argument("--instance-id", type=UUID)
    managed = commands.add_parser(
        "launcher-admin",
        help="Create, adopt or explicitly update one managed default owner offline",
    )
    managed.add_argument("--email")
    managed.add_argument("--organization-id", type=UUID)
    managed.add_argument("--organization-name")
    managed.add_argument("--display-name")
    managed.add_argument("--enable-mfa", action="store_true")
    managed.add_argument("--mfa-output", type=Path)
    token = commands.add_parser(
        "launcher-worker-token", help="Issue a single-use local worker enrollment token offline"
    )
    gateway = commands.add_parser(
        "launcher-worker-gateway", help="Manage only this launcher's owned local-worker gateway"
    )
    worker_status = commands.add_parser(
        "launcher-worker-status", help="Read public local-worker ownership and control status"
    )
    for subcommand in (token, gateway, worker_status):
        subcommand.add_argument("--organization-id", type=UUID, required=True)
        subcommand.add_argument("--instance-id", type=UUID, required=True)
    for subcommand in (token, gateway):
        subcommand.add_argument("--name", required=True)
    gateway.add_argument("--worker-id", type=UUID, required=True)
    gateway.add_argument("--endpoint", required=True)
    gateway.add_argument("--interface-name", default="llwg0")
    gateway.add_argument("--listen-port", type=int, required=True)
    gateway.add_argument("--server-address", required=True)
    return result


def main() -> None:
    arguments = parser().parse_args()
    values = {
        key: value
        for key, value in {
            "environment": arguments.environment,
            "database_url": arguments.database_url,
            "state_dir": arguments.state_dir,
        }.items()
        if value is not None
    }
    try:
        settings = Settings(**values)
        if arguments.command in {"init-dev", "init-secrets"}:
            if arguments.command == "init-dev" and settings.environment != "development":
                raise ValueError("init-dev requires explicit development mode")
            if settings.environment == "production" and (
                os.name == "nt" or not arguments.worker_hostname
            ):
                raise ValueError(
                    "Production requires POSIX protected storage and an explicit worker listener hostname"
                )
            hostname = getattr(arguments, "worker_hostname", None)
            initialize_secrets(settings.state_dir, listener_hostname=hostname)
            print(
                json.dumps(
                    {
                        "status": "secrets_initialized",
                        "listener_certificate": "configured_hostname"
                        if hostname
                        else "localhost_only",
                        "users_created": 0,
                    }
                )
            )
        elif arguments.command == "migrate":
            migrate(settings)
            print(json.dumps({"status": "migrated"}))
        elif arguments.command == "bootstrap":
            insecure_password = os.environ.get("INSECURE_PASS", "").strip().casefold() in {
                "true",
                "1",
            }
            password_rules = _bootstrap_model(settings, insecure_password).model_json_schema()[
                "properties"
            ]["password"]
            override_label = "; INSECURE_PASS enabled" if insecure_password else ""
            password = os.environ.pop("LINKLET_BOOTSTRAP_PASSWORD", None)
            if password is None and sys.stdin.isatty() and sys.stderr.isatty():
                password = getpass.getpass(
                    f"New owner password ({password_rules['minLength']}-{password_rules['maxLength']} characters{override_label}): "
                )
            if password is None:
                raise Problem(
                    422,
                    "bootstrap_password_required",
                    "Run bootstrap in an interactive terminal for a hidden password prompt, or set LINKLET_BOOTSTRAP_PASSWORD for this command.",
                )
            print(
                json.dumps(
                    bootstrap(
                        settings,
                        arguments.email,
                        password,
                        arguments.display_name,
                        arguments.organization_name,
                        mfa_output=arguments.mfa_output,
                        insecure_password=insecure_password,
                    )
                )
            )
        elif arguments.command == "export-openapi":
            app = create_app(settings)
            if not arguments.output.parent.is_dir():
                raise ValueError("OpenAPI output requires an existing parent directory")
            arguments.output.write_text(
                json.dumps(app.openapi(), sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )
            app.state.runtime.db.engine.dispose()
            print(json.dumps({"status": "openapi_exported"}))
        elif arguments.command == "export-worker-ca":
            public_ca = KeyStore(settings).ca_pem.encode("ascii")
            if not arguments.output.parent.is_dir() or arguments.output.is_symlink():
                raise ValueError(
                    "Public CA output requires an existing parent and no symbolic link"
                )
            if arguments.output.exists():
                if arguments.output.read_bytes() != public_ca:
                    raise ValueError(
                        "Public CA export refuses to replace a different existing trust pin"
                    )
            else:
                descriptor = os.open(arguments.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(descriptor, "wb") as output:
                    output.write(public_ca)
            print(json.dumps({"status": "worker_ca_exported"}))
        elif arguments.command == "launcher-status":
            print(
                json.dumps(
                    launcher_status(
                        settings,
                        launcher_input(
                            LauncherSelection,
                            organization_id=arguments.organization_id,
                            instance_id=arguments.instance_id,
                        ),
                    )
                )
            )
        elif arguments.command == "launcher-admin":
            body = launcher_input(
                LauncherAdminInput,
                email=arguments.email,
                organization_id=arguments.organization_id,
                organization_name=arguments.organization_name,
                display_name=arguments.display_name,
                enable_mfa=arguments.enable_mfa,
                mfa_output=arguments.mfa_output,
            )
            password = os.environ.pop("LINKLET_LAUNCH_ADMIN_PASSWORD", None)
            insecure_password = os.environ.get("INSECURE_PASS", "").strip().casefold() in {
                "true",
                "1",
            }
            try:
                output = launcher_admin(
                    settings, body, password=password, insecure_password=insecure_password
                )
            except Problem as error:
                if (
                    error.code != "launcher_setup_required"
                    or "password" not in error.details.get("fields", [])
                    or password is not None
                    or not (sys.stdin.isatty() and sys.stderr.isatty())
                ):
                    raise
                rules = _bootstrap_model(settings, insecure_password).model_json_schema()[
                    "properties"
                ]["password"]
                password = getpass.getpass(
                    f"Managed administrator password ({rules['minLength']}-{rules['maxLength']} characters): "
                )
                output = launcher_admin(
                    settings, body, password=password, insecure_password=insecure_password
                )
            print(json.dumps(output))
        elif arguments.command == "launcher-worker-token":
            body = launcher_input(
                LauncherWorkerInput,
                organization_id=arguments.organization_id,
                instance_id=arguments.instance_id,
                name=arguments.name,
            )
            print(json.dumps(launcher_worker_token(settings, body)))
        elif arguments.command == "launcher-worker-gateway":
            body = launcher_input(
                LauncherGatewayInput,
                organization_id=arguments.organization_id,
                instance_id=arguments.instance_id,
                worker_id=arguments.worker_id,
                name=arguments.name,
                endpoint=arguments.endpoint,
                interface_name=arguments.interface_name,
                listen_port=arguments.listen_port,
                server_address=arguments.server_address,
            )
            print(json.dumps(launcher_worker_gateway(settings, body)))
        elif arguments.command == "launcher-worker-status":
            print(
                json.dumps(
                    launcher_worker_status(
                        settings,
                        launcher_input(
                            LauncherSelection,
                            organization_id=arguments.organization_id,
                            instance_id=arguments.instance_id,
                        ),
                    )
                )
            )
        elif arguments.command == "serve":
            host, port = arguments.host or settings.host, arguments.port or settings.port
            if bool(arguments.tls_cert) != bool(arguments.tls_key):
                raise ValueError("Both API TLS certificate and key are required")
            if settings.environment == "production" and arguments.tls_key is not None:
                if arguments.tls_key.is_symlink() or arguments.tls_cert.is_symlink():
                    raise ValueError("Production API TLS material must not be symbolic links")
                KeyStore.check_permissions(arguments.tls_key)
            if arguments.tls_cert is None:
                if (
                    settings.environment != "development"
                    or not ipaddress.ip_address(host).is_loopback
                ):
                    raise ValueError("HTTP is restricted to explicit loopback development")
            settings.worker_listener_enabled = not arguments.no_worker_listener
            logging.basicConfig(level=logging.INFO, format="%(message)s")
            uvicorn.run(
                create_app(settings),
                host=host,
                port=port,
                access_log=False,
                proxy_headers=False,
                ssl_certfile=str(arguments.tls_cert) if arguments.tls_cert else None,
                ssl_keyfile=str(arguments.tls_key) if arguments.tls_key else None,
            )
    except (Problem, ValidationError, ValueError, OSError, SQLAlchemyError) as error:
        logging.getLogger("linklet").debug(
            "Startup validation rejected configuration", exc_info=False
        )
        body = {
            "error": {
                "code": "startup_configuration_invalid",
                "message": "Configuration or protected startup material is invalid; no unsafe fallback was selected.",
            }
        }
        if isinstance(error, Problem):
            body = error.body()
        elif (
            isinstance(error, ValidationError)
            and arguments.command == "bootstrap"
            and error.title in {"Register", "_InsecureBootstrap", "GroupCreate"}
        ):
            model = _InsecureBootstrap if error.title == "_InsecureBootstrap" else Register
            password_rules = model.model_json_schema()["properties"]["password"]
            hints = {
                "password": f"Password must contain {password_rules['minLength']}-{password_rules['maxLength']} characters.",
                "email": "Enter a valid owner email address.",
                "display_name": "Display name must contain 1-80 characters, be trimmed, and contain no control characters.",
                "organization_name": "Organization name must contain 1-80 characters, be trimmed, and contain no control characters.",
            }
            fields = {}
            for issue in error.errors(
                include_input=False, include_context=False, include_url=False
            ):
                location = issue["loc"]
                field = (
                    "organization_name"
                    if location == ("name",)
                    else location[0]
                    if location
                    else None
                )
                if field in hints:
                    fields[field] = hints[field]
            body = {
                "error": {
                    "code": "bootstrap_validation_failed",
                    "message": "Owner details are invalid. " + " ".join(fields.values()),
                    "fields": fields,
                }
            }
        print(
            json.dumps(body),
            file=sys.stderr,
        )
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()

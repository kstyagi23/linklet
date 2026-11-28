import asyncio
import hashlib
import ipaddress
import logging
import ssl
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Request
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .crypto import token_hash
from .db import lock_organization
from .errors import Problem, forbidden
from .identity import DB, throttle
from .models import (
    VPN,
    ConnectionPlan,
    LauncherWorker,
    Organization,
    Worker,
    WorkerCredential,
    WorkerRegistrationToken,
    WorkerSnapshot,
)
from .planner import desired_snapshot, invalidate_plans, maintenance, reconcile_workers, rollback
from .records import audit
from .runtime import Runtime
from .schemas import Empty, WorkerEnroll, WorkerEnrollResult, WorkerHeartbeat, WorkerRotate

router = APIRouter(prefix="/api/v1/workers", tags=["worker enrollment"])
logger = logging.getLogger("linklet")
RUNTIME = web.AppKey("runtime", Runtime)
PEER_CERTIFICATE = web.RequestKey("peer_certificate", bytes)


def csr_digest(csr) -> str:
    return hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()


@router.post("/enroll", response_model=WorkerEnrollResult, status_code=201)
def enroll(body: WorkerEnroll, request: Request, session: DB):
    throttle(request, "worker_enrollment", "token", 20)
    runtime = request.app.state.runtime
    csr = runtime.keys.parse_csr(body.csr_pem)
    now = time.time()
    token = session.scalar(
        select(WorkerRegistrationToken).where(
            WorkerRegistrationToken.token_hash == token_hash(body.registration_token)
        )
    )
    if token is None:
        raise Problem(
            401,
            "invalid_registration_token",
            "The worker registration token is invalid or expired.",
        )
    lock_organization(session, token.organization_id)
    now = time.time()
    if token.name != body.name:
        raise Problem(
            422, "registration_name_mismatch", "The worker name must match its registration token."
        )
    consumed = session.execute(
        update(WorkerRegistrationToken)
        .where(
            WorkerRegistrationToken.id == token.id,
            WorkerRegistrationToken.consumed_at.is_(None),
            WorkerRegistrationToken.expires_at > now,
        )
        .values(consumed_at=now)
    )
    if consumed.rowcount != 1:
        raise Problem(
            401,
            "invalid_registration_token",
            "The worker registration token is invalid or expired.",
        )
    worker = Worker(organization_id=token.organization_id, name=token.name)
    session.add(worker)
    session.flush()
    managed = session.scalar(
        select(LauncherWorker)
        .where(
            LauncherWorker.organization_id == token.organization_id,
            LauncherWorker.registration_token_id == token.id,
        )
        .with_for_update()
    )
    if managed is not None:
        if managed.worker_id is not None or managed.name != token.name:
            raise Problem(
                409,
                "launcher_enrollment_binding_invalid",
                "The managed worker enrollment binding is not available.",
            )
        managed.worker_id = worker.id
    pem, fingerprint, expires = runtime.keys.issue_worker_certificate(
        csr, worker.organization_id, worker.id, runtime.settings.worker_certificate_seconds
    )
    session.add(
        WorkerCredential(
            organization_id=worker.organization_id,
            worker_id=worker.id,
            fingerprint=fingerprint,
            certificate_pem=pem,
            csr_hash=csr_digest(csr),
            expires_at=expires,
        )
    )
    reconcile_workers(session, runtime, worker.organization_id)
    audit(
        session, worker.organization_id, "worker.enrolled", "worker", worker.id, worker_id=worker.id
    )
    return {
        "worker_id": worker.id,
        "organization_id": worker.organization_id,
        "certificate_pem": pem,
        "ca_certificate_pem": runtime.keys.ca_pem,
        "worker_url": runtime.settings.worker_url,
    }


def authorize_certificate(session, runtime, der: bytes):
    fingerprint = hashlib.sha256(der).hexdigest()
    credential = session.scalar(
        select(WorkerCredential).where(WorkerCredential.fingerprint == fingerprint)
    )
    if credential is None:
        raise forbidden()
    lock_organization(session, credential.organization_id)
    session.refresh(credential)
    worker = session.get(Worker, credential.worker_id)
    now = time.time()
    if (
        worker is None
        or worker.organization_id != credential.organization_id
        or worker.status != "active"
        or credential.status == "revoked"
        or credential.revoked_at is not None
        or credential.expires_at <= now
    ):
        raise forbidden()
    if credential.status == "pending":
        predecessor = session.get(WorkerCredential, credential.predecessor_id)
        if (
            credential.transition_expires_at is None
            or credential.transition_expires_at <= now
            or predecessor is None
            or predecessor.status != "active"
            or predecessor.revoked_at is not None
        ):
            raise forbidden()
        credential.status = "active"
        credential.transition_expires_at = None
        predecessor.status = "revoked"
        predecessor.revoked_at = now
        predecessor.transition_expires_at = None
        audit(
            session,
            worker.organization_id,
            "worker.certificate_rotated",
            "worker",
            worker.id,
            worker_id=worker.id,
        )
    return worker, credential


@web.middleware
async def mutual_tls(request: web.Request, handler):
    tls = request.transport.get_extra_info("ssl_object") if request.transport else None
    certificate = tls.getpeercert(binary_form=True) if tls is not None else None
    if not certificate:
        return web.json_response(
            Problem(
                401, "client_certificate_required", "A verified worker TLS certificate is required."
            ).body(),
            status=401,
        )
    try:
        request[PEER_CERTIFICATE] = certificate
        return await handler(request)
    except Problem as error:
        response = web.json_response(error.body(), status=error.status)
        if error.status == 408:
            response.force_close()
        return response
    except ValidationError:
        return web.json_response(
            Problem(
                422,
                "invalid_request",
                "The worker request does not match the strict protocol schema.",
            ).body(),
            status=422,
        )
    except web.HTTPException as error:
        return web.json_response(
            Problem(
                error.status, "invalid_request", "The worker operation is not available."
            ).body(),
            status=error.status,
        )
    except SQLAlchemyError:
        logger.warning('{"event":"worker_database_busy"}')
        return web.json_response(
            Problem(
                503, "database_busy", "Worker database state is temporarily unavailable."
            ).body(),
            status=503,
        )
    except Exception:
        logger.error('{"event":"worker_request_failed"}')
        return web.json_response(
            Problem(
                503, "worker_request_failed", "Worker reconciliation is temporarily unavailable."
            ).body(),
            status=503,
        )


async def json_body(request, schema, *, allow_empty=False):
    if request.content_length is not None and request.content_length > 65536:
        raise Problem(413, "request_too_large", "The worker input size is bounded.")
    if request.headers.get("Content-Encoding", "identity") != "identity":
        raise Problem(
            415, "unsupported_encoding", "Compressed worker request bodies are not supported."
        )
    try:
        async with asyncio.timeout(request.app[RUNTIME].settings.worker_body_timeout_seconds):
            payload = await request.read()
    except TimeoutError as error:
        raise Problem(
            408,
            "request_body_timeout",
            "The complete worker request body was not received in time.",
        ) from error
    except (ValueError, UnicodeError) as error:
        raise Problem(
            422, "invalid_request", "A strict JSON worker request is required."
        ) from error
    if not payload and allow_empty:
        return schema()
    return schema.model_validate_json(payload)


def worker_transaction(runtime, certificate, operation, body=None):
    prepared = runtime.keys.parse_csr(body.csr_pem) if operation is rotate_credential else body
    # The complete transaction is thread-owned; no socket/body await can retain a tenant lock.
    with runtime.db.sessions.begin() as session:
        worker, credential = authorize_certificate(session, runtime, certificate)
        return operation(session, runtime, worker, credential, prepared)


async def heartbeat(request: web.Request):
    body = await json_body(request, WorkerHeartbeat)
    runtime = request.app[RUNTIME]
    result = await asyncio.to_thread(
        worker_transaction, runtime, request[PEER_CERTIFICATE], apply_heartbeat, body
    )
    return web.json_response(result)


def apply_heartbeat(session: Session, runtime, worker, credential, body):
    if str(body.worker_id) != worker.id:
        raise forbidden()
    seen = set()
    changed_key = False
    for status in body.gateway_status:
        vpn_id = str(status.vpn_id)
        if vpn_id in seen:
            raise Problem(
                422, "duplicate_gateway_status", "Each gateway may be reported only once."
            )
        seen.add(vpn_id)
        vpn = session.scalar(
            select(VPN).where(
                VPN.id == vpn_id,
                VPN.organization_id == worker.organization_id,
                VPN.worker_id == worker.id,
            )
        )
        if vpn is None:
            raise forbidden()
        collision = session.scalar(
            select(VPN.id).where(
                VPN.organization_id == worker.organization_id,
                VPN.id != vpn_id,
                VPN.server_public_key == status.public_key,
            )
        )
        if collision is not None:
            raise Problem(409, "gateway_key_conflict", "Gateway identities must be distinct.")
        if status.error_code is None:
            changed_key |= bool(
                vpn.public_key_confirmed and vpn.server_public_key != status.public_key
            )
            vpn.server_public_key = status.public_key
            vpn.public_key_confirmed = True
    if changed_key:
        session.get(Organization, worker.organization_id).policy_revision += 1
        session.flush()
        invalidate_plans(session, runtime, worker.organization_id, "gateway_key_changed")
    maintenance(session, runtime, worker.organization_id)
    if (
        body.applied_revision < worker.applied_revision
        or body.applied_revision > worker.desired_revision
    ):
        raise Problem(
            409,
            "invalid_applied_revision",
            "The applied revision is stale or ahead of desired state.",
        )
    error_code = body.error_code or next(
        (status.error_code for status in body.gateway_status if status.error_code), None
    )
    worker.last_seen_at = time.time()
    worker.version = body.version
    worker.capabilities = sorted(set(body.capabilities))
    worker.error_code = error_code
    if error_code:
        pending = list(
            session.scalars(
                select(ConnectionPlan).where(
                    ConnectionPlan.organization_id == worker.organization_id,
                    ConnectionPlan.status == "provisioning",
                )
            )
        )
        for plan in pending:
            if worker.id in plan.worker_requirements:
                rollback(session, runtime, plan, "provisioning_failed")
    else:
        applied = session.scalar(
            select(WorkerSnapshot).where(
                WorkerSnapshot.organization_id == worker.organization_id,
                WorkerSnapshot.worker_id == worker.id,
                WorkerSnapshot.revision == body.applied_revision,
            )
        )
        if body.applied_revision > 0:
            if applied is None or applied.delivered_at is None:
                raise Problem(
                    409,
                    "snapshot_not_delivered",
                    "An applied revision must acknowledge a delivered snapshot.",
                )
            expected = {gateway["vpn_id"] for gateway in applied.state["gateways"]}
            if not expected.issubset(seen):
                raise Problem(
                    409,
                    "incomplete_gateway_status",
                    "A full applied revision requires every desired gateway status.",
                )
        worker.applied_revision = body.applied_revision
    maintenance(session, runtime, worker.organization_id)
    return offer_snapshot(session, worker, runtime)


def offer_snapshot(session, worker, runtime):
    snapshot = session.scalar(
        select(WorkerSnapshot).where(
            WorkerSnapshot.organization_id == worker.organization_id,
            WorkerSnapshot.worker_id == worker.id,
            WorkerSnapshot.revision == worker.desired_revision,
        )
    )
    if snapshot is None:
        raise Problem(
            503, "snapshot_unavailable", "The worker snapshot is temporarily unavailable."
        )
    now = time.time()
    snapshot.delivered_at = snapshot.delivered_at or now
    horizon = max(
        (
            peer["_lease_until"]
            for gateway in snapshot.state["gateways"]
            for peer in gateway["peers"]
        ),
        default=now,
    )
    worker.last_offered_lease_until = max(
        worker.last_offered_lease_until or now,
        min(horizon, now + runtime.settings.plan_lease_seconds),
    )
    return desired_snapshot(worker, runtime)


async def desired_state(request: web.Request):
    await json_body(request, Empty, allow_empty=True)
    runtime = request.app[RUNTIME]
    result = await asyncio.to_thread(
        worker_transaction, runtime, request[PEER_CERTIFICATE], fetch_desired
    )
    return web.json_response(result)


def fetch_desired(session: Session, runtime, worker, credential, body):
    maintenance(session, runtime, worker.organization_id)
    return offer_snapshot(session, worker, runtime)


async def rotate(request: web.Request):
    body = await json_body(request, WorkerRotate)
    runtime = request.app[RUNTIME]
    result = await asyncio.to_thread(
        worker_transaction, runtime, request[PEER_CERTIFICATE], rotate_credential, body
    )
    return web.json_response(result)


def rotate_credential(session: Session, runtime, worker, credential, csr):
    digest = csr_digest(csr)
    pending = session.scalar(
        select(WorkerCredential).where(
            WorkerCredential.organization_id == worker.organization_id,
            WorkerCredential.worker_id == worker.id,
            WorkerCredential.predecessor_id == credential.id,
            WorkerCredential.status == "pending",
        )
    )
    now = time.time()
    if pending is not None and pending.transition_expires_at > now:
        if pending.csr_hash != digest:
            raise Problem(
                409,
                "rotation_pending",
                "Retry the exact pending CSR before starting another rotation.",
            )
        return {"certificate_pem": pending.certificate_pem}
    if pending is not None:
        # A timed-out unconfirmed replacement is canceled, not a reason to brick the original identity.
        pending.status = "revoked"
        pending.revoked_at = now
    pem, fingerprint, expires = runtime.keys.issue_worker_certificate(
        csr, worker.organization_id, worker.id, runtime.settings.worker_certificate_seconds
    )
    credential.transition_expires_at = now + runtime.settings.rotation_retry_seconds
    session.add(
        WorkerCredential(
            organization_id=worker.organization_id,
            worker_id=worker.id,
            fingerprint=fingerprint,
            certificate_pem=pem,
            csr_hash=digest,
            status="pending",
            expires_at=expires,
            predecessor_id=credential.id,
            transition_expires_at=credential.transition_expires_at,
        )
    )
    audit(
        session,
        worker.organization_id,
        "worker.rotation_requested",
        "worker",
        worker.id,
        worker_id=worker.id,
    )
    return {"certificate_pem": pem}


def tls_context(runtime) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        context.options |= ssl.OP_NO_RENEGOTIATION
    directory = runtime.keys.directory
    for filename in ("listener.pem", "listener-key.pem"):
        path = directory / filename
        if path.is_symlink() or not path.is_file():
            raise ValueError("Worker listener requires its own protected TLS certificate and key")
        if runtime.settings.environment == "production":
            runtime.keys.check_permissions(path)
    leaf = x509.load_pem_x509_certificate((directory / "listener.pem").read_bytes())
    now = datetime.now(UTC)
    if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
        raise ValueError("Worker listener TLS certificate is not currently valid")
    leaf.verify_directly_issued_by(runtime.keys.ca)
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    hostname = urlsplit(runtime.settings.worker_url).hostname
    try:
        matches = ipaddress.ip_address(hostname) in names.get_values_for_type(x509.IPAddress)
    except ValueError:
        matches = hostname.casefold() in {
            name.casefold() for name in names.get_values_for_type(x509.DNSName)
        }
    if not matches:
        raise ValueError("Worker listener certificate SAN must match the configured worker URL")
    context.load_cert_chain(str(directory / "listener.pem"), str(directory / "listener-key.pem"))
    context.load_verify_locations(cadata=runtime.keys.ca_pem)
    return context


def worker_app(runtime) -> web.Application:
    app = web.Application(
        middlewares=[mutual_tls], client_max_size=65536, handler_args={"lingering_time": 0}
    )
    app[RUNTIME] = runtime
    app.router.add_post("/worker/v1/heartbeat", heartbeat)
    app.router.add_get("/worker/v1/desired-state", desired_state)
    app.router.add_post("/worker/v1/rotate", rotate)
    return app


async def start_listener(runtime) -> web.AppRunner:
    runner = web.AppRunner(worker_app(runtime), access_log=None, shutdown_timeout=5)
    await runner.setup()
    site = web.TCPSite(
        runner,
        runtime.settings.worker_host,
        runtime.settings.worker_port,
        ssl_context=tls_context(runtime),
    )
    await site.start()
    return runner

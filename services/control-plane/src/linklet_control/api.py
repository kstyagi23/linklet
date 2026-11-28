import asyncio
import base64
import ipaddress
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from starlette.exceptions import HTTPException

from . import __version__
from .admin import router as admin_router
from .client_api import router as client_router
from .errors import Problem
from .identity import router as identity_router
from .runtime import Runtime
from .schemas import Meta
from .settings import Settings
from .workers import router as enrollment_router
from .workers import start_listener

logger = logging.getLogger("linklet")


def create_app(settings: Settings | None = None, *, runtime: Runtime | None = None) -> FastAPI:
    runtime = runtime or Runtime(settings or Settings())

    @asynccontextmanager
    async def lifespan(_app):
        await asyncio.to_thread(runtime.db.require_current_schema)
        stop = asyncio.Event()
        runner = None
        if runtime.settings.worker_listener_enabled:
            runner = await start_listener(runtime)
            runtime.worker_running = True
        task = asyncio.create_task(runtime.periodic(stop))
        try:
            yield
        finally:
            stop.set()
            await task
            if runner is not None:
                await runner.cleanup()
                runtime.worker_running = False
            runtime.db.engine.dispose()

    app = FastAPI(
        title="Linklet Console API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if runtime.settings.environment == "development" else None,
        redoc_url=None,
        openapi_url="/openapi.json",
    )
    app.state.runtime = runtime
    if runtime.settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=runtime.settings.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type"],
        )

    @app.middleware("http")
    async def safe_transport(request: Request, call_next):
        request_id = str(uuid.uuid4())
        started = time.monotonic()
        if runtime.settings.environment == "production" and request.url.scheme != "https":
            return JSONResponse(
                Problem(400, "https_required", "Production API requests require HTTPS.").body(),
                status_code=400,
            )
        if runtime.settings.environment == "development" and request.url.scheme == "http":
            try:
                loopback = bool(
                    request.client and ipaddress.ip_address(request.client.host).is_loopback
                )
            except ValueError:
                loopback = False
            if not loopback:
                return JSONResponse(
                    Problem(
                        403,
                        "development_loopback_required",
                        "Development HTTP is restricted to loopback.",
                    ).body(),
                    status_code=403,
                )
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > 65536):
            return JSONResponse(
                Problem(
                    413, "request_too_large", "The request exceeds the bounded API input size."
                ).body(),
                status_code=413,
            )
        body = bytearray()
        try:
            async with asyncio.timeout(runtime.settings.api_body_timeout_seconds):
                async for chunk in request.stream():
                    if len(body) + len(chunk) > 65536:
                        return JSONResponse(
                            Problem(
                                413,
                                "request_too_large",
                                "The request exceeds the bounded API input size.",
                            ).body(),
                            status_code=413,
                            headers={"Connection": "close"},
                        )
                    body.extend(chunk)
        except TimeoutError:
            return JSONResponse(
                Problem(
                    408,
                    "request_body_timeout",
                    "The complete API request body was not received in time.",
                ).body(),
                status_code=408,
                headers={"Connection": "close"},
            )
        # Starlette's cached receive passes these bounded bytes to FastAPI's JSON parser.
        request._body = bytes(body)
        try:
            response = await call_next(request)
        except Exception:
            logger.error('{"event":"api_request_failed"}')
            response = JSONResponse(
                Problem(
                    500, "request_failed", "The API operation is temporarily unavailable."
                ).body(),
                status_code=500,
            )
        response.headers["X-Request-Id"] = request_id
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        logger.info(
            json.dumps(
                {
                    "event": "api_request",
                    "request_id": request_id,
                    "status": response.status_code,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                },
                separators=(",", ":"),
            )
        )
        return response

    @app.exception_handler(Problem)
    async def problem(_request, error):
        return JSONResponse(error.body(), status_code=error.status)

    @app.exception_handler(RequestValidationError)
    async def validation(_request, error):
        # Do not echo validation inputs, passwords, certificates, or token values.
        fields = sorted(
            {
                "body.unknown_field"
                if item["type"] == "extra_forbidden"
                else ".".join(str(part) for part in item["loc"])
                for item in error.errors()
            }
        )
        return JSONResponse(
            Problem(
                422,
                "invalid_request",
                "The request does not match the strict API schema.",
                {"fields": fields},
            ).body(),
            status_code=422,
        )

    @app.exception_handler(IntegrityError)
    async def integrity(_request, _error):
        return JSONResponse(
            Problem(
                409,
                "object_conflict",
                "The requested state violates a uniqueness or tenant constraint.",
            ).body(),
            status_code=409,
        )

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request, _error):
        logger.error('{"event":"database_request_failed"}')
        return JSONResponse(
            Problem(
                503, "database_unavailable", "The database operation is temporarily unavailable."
            ).body(),
            status_code=503,
        )

    @app.exception_handler(HTTPException)
    async def http_error(_request, error):
        return JSONResponse(
            Problem(
                error.status_code,
                "not_found" if error.status_code == 404 else "invalid_request",
                "The requested operation is not available.",
            ).body(),
            status_code=error.status_code,
        )

    app.include_router(identity_router)
    app.include_router(client_router)
    app.include_router(admin_router)
    app.include_router(enrollment_router)

    @app.get("/api/v1/meta", response_model=Meta, tags=["service"])
    def meta():
        return {
            "product": "Linklet",
            "schema_version": 1,
            "plan_signing_public_key": base64.b64encode(runtime.keys.public_key).decode(),
            "key_id": runtime.keys.key_id,
            "worker_url": runtime.settings.worker_url,
        }

    @app.get("/livez", tags=["service"])
    def liveness():
        return {"status": "alive"}

    @app.get("/readyz", tags=["service"])
    def readiness():
        try:
            runtime.db.require_current_schema()
            return {
                "status": "ready",
                "database": "ok",
                "worker_listener": "listening"
                if runtime.worker_running
                else "separate_or_disabled",
            }
        except SQLAlchemyError:
            return JSONResponse(
                {"status": "not_ready", "code": "database_unavailable"}, status_code=503
            )
        except ValueError:
            return JSONResponse(
                {"status": "not_ready", "code": "migrations_required"}, status_code=503
            )

    return app


def asgi() -> FastAPI:
    """ASGI factory; a production proxy must preserve HTTPS through trusted ASGI settings."""
    return create_app()

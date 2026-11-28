import ipaddress
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LINKLET_", extra="ignore")

    environment: Literal["production", "development"] = Field(
        default="production", validation_alias=AliasChoices("LINKLET_ENV", "environment")
    )
    database_url: SecretStr
    state_dir: Path
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    worker_host: str = "127.0.0.1"
    worker_port: int = Field(default=8443, ge=1, le=65535)
    worker_url: str = "https://localhost:8443"
    worker_listener_enabled: bool = False
    worker_body_timeout_seconds: float = Field(default=5, ge=0.1, le=15)
    api_body_timeout_seconds: float = Field(default=5, ge=0.1, le=15)
    database_lock_timeout_ms: int = Field(default=1500, ge=50, le=10000)
    database_statement_timeout_ms: int = Field(default=5000, ge=100, le=30000)
    database_connect_timeout_seconds: int = Field(default=5, ge=1, le=30)
    database_pool_timeout_seconds: int = Field(default=5, ge=1, le=30)
    cors_origins: list[str] = Field(default_factory=list)
    registration_organization_id: str | None = None
    access_token_seconds: int = Field(default=600, ge=30, le=900)
    refresh_token_seconds: int = Field(default=86400 * 7, ge=600, le=86400 * 30)
    verification_token_seconds: int = Field(default=1800, ge=60, le=86400)
    plan_lease_seconds: int = Field(default=60, ge=5, le=60)
    provisioning_timeout_seconds: int = Field(default=15, ge=1, le=45)
    rotation_retry_seconds: int = Field(default=120, ge=30, le=300)
    worker_certificate_seconds: int = Field(default=86400, ge=600, le=86400 * 7)
    require_admin_mfa: bool | None = None
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str | None = None
    smtp_ssl: bool = False
    management_networks: list[str] = Field(
        default_factory=lambda: [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ]
    )

    @model_validator(mode="after")
    def safety(self) -> "Settings":
        url = self.database_url.get_secret_value()
        if url.startswith("sqlite"):
            if self.environment != "development":
                raise ValueError("SQLite is permitted only in explicit development mode")
            if not url.startswith(("sqlite:///", "sqlite+pysqlite:///")):
                raise ValueError("Use an explicit SQLite database path")
        elif not url.startswith("postgresql+psycopg://"):
            raise ValueError("PostgreSQL must use the postgresql+psycopg driver")
        if self.database_statement_timeout_ms < self.database_lock_timeout_ms:
            raise ValueError("Statement timeout must be at least the nonzero lock timeout")
        parsed = urlsplit(self.worker_url)
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("worker_url requires a valid TCP port")
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
        ):
            raise ValueError("worker_url must be an HTTPS origin without credentials")
        self.worker_url = self.worker_url.rstrip("/")
        if self.require_admin_mfa is None:
            self.require_admin_mfa = self.environment == "production"
        if self.environment == "production":
            if not self.require_admin_mfa:
                raise ValueError("Production administrator MFA cannot be disabled")
            if not self.smtp_host or not self.smtp_from:
                raise ValueError("Production email verification requires SMTP")
        for network in self.management_networks:
            if ipaddress.ip_network(network).version != 4:
                raise ValueError("Management network metadata must be canonical IPv4")
        for origin in self.cors_origins:
            parsed_origin = urlsplit(origin)
            if (
                origin == "*"
                or not parsed_origin.hostname
                or parsed_origin.path
                or parsed_origin.query
                or parsed_origin.fragment
                or parsed_origin.username
                or parsed_origin.password
            ):
                raise ValueError("CORS requires explicit trusted origins")
            if parsed_origin.scheme != "https" and not (
                self.environment == "development"
                and parsed_origin.scheme == "http"
                and parsed_origin.hostname in {"localhost", "127.0.0.1", "::1"}
            ):
                raise ValueError("Production CORS origins must be HTTPS")
        return self

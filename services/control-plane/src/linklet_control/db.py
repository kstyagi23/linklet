import uuid
from collections.abc import Iterator
from pathlib import Path

from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from .models import Organization
from .settings import Settings


def identifier() -> str:
    return str(uuid.uuid4())


def migration_config(settings: Settings) -> Config:
    source = Path(__file__).resolve().parents[2] / "alembic.ini"
    if not source.is_file():
        source = Path(__file__).resolve().parent / "migrations" / "alembic.ini"
    config = Config(str(source))
    config.attributes["settings"] = settings
    return config


def engine_options(settings: Settings) -> dict:
    url = settings.database_url.get_secret_value()
    options = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        options["connect_args"] = {
            "check_same_thread": False,
            "timeout": settings.database_lock_timeout_ms / 1000,
        }
        if url.endswith(":memory:"):
            options["poolclass"] = StaticPool
    else:
        existing = make_url(url).query.get("options", "")
        if not isinstance(existing, str):
            raise ValueError("Database connection options must be a single value")
        options["pool_timeout"] = settings.database_pool_timeout_seconds
        options["connect_args"] = {
            "connect_timeout": settings.database_connect_timeout_seconds,
            "options": (
                f"{existing} -c lock_timeout={settings.database_lock_timeout_ms} "
                f"-c statement_timeout={settings.database_statement_timeout_ms} "
                f"-c idle_in_transaction_session_timeout={settings.database_statement_timeout_ms}"
            ).strip(),
        }
    return options


class Database:
    def __init__(self, settings: Settings):
        self.settings = settings
        url = settings.database_url.get_secret_value()
        options = engine_options(settings)
        self.engine = create_engine(url, **options)
        if url.startswith("sqlite"):

            @event.listens_for(self.engine, "connect")
            def sqlite_constraints(connection, _record):
                connection.execute("PRAGMA foreign_keys=ON")

        self.sessions = sessionmaker(self.engine, expire_on_commit=False)

    def require_current_schema(self):
        expected = set(ScriptDirectory.from_config(migration_config(self.settings)).get_heads())
        with self.engine.connect() as connection:
            current = set(MigrationContext.configure(connection).get_current_heads())
            if not expected or current != expected:
                raise ValueError("Apply all versioned migrations before serving requests")
            connection.execute(select(Organization.id).limit(1))

    def session(self) -> Iterator[Session]:
        with self.sessions.begin() as session:
            yield session


def lock_organization(session: Session, organization_id: str) -> Organization:
    organization = session.scalar(
        select(Organization).where(Organization.id == organization_id).with_for_update()
    )
    if organization is None:
        raise RuntimeError("Organization state is unavailable")
    # The write also serializes explicit SQLite development transactions.
    organization.lock_version += 1
    session.flush()
    principal = session.info.get("principal")
    if principal is not None and principal.organization_id == organization_id:
        for record in (principal.user, principal.membership, principal.session):
            session.refresh(record)
        session.info["reauthorize"]()
    return organization

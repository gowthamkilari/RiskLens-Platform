"""Database helpers shared by the services that use PostgreSQL."""
import logging
import os
import time

from sqlalchemy import MetaData, create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

log = logging.getLogger(__name__)

SCHEMA_LOCK_ID = 7_340_001


def make_engine(url: str) -> Engine:
    kwargs: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        from sqlalchemy.pool import StaticPool
        kwargs["connect_args"] = {"check_same_thread": False}
        kwargs["poolclass"] = StaticPool
    else:
        kwargs["pool_size"] = int(os.getenv("DB_POOL_SIZE", "5"))
        kwargs["max_overflow"] = int(os.getenv("DB_MAX_OVERFLOW", "10"))
        kwargs["pool_recycle"] = 1800
    return create_engine(url, **kwargs)


def wait_for_db(engine: Engine, attempts: int = 30, delay: float = 2.0) -> None:
    for attempt in range(1, attempts + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except Exception as exc:  # noqa: BLE001 - any driver error means "not ready"
            log.warning("database not ready (attempt %s/%s): %s", attempt, attempts, exc)
            time.sleep(delay)
    raise RuntimeError("database did not become available in time")


def init_schema(engine: Engine, metadata: MetaData, extra_ddl: list[str] | None = None) -> None:
    """Create tables once, even when several workers start at the same moment."""
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            conn.execute(text(f"SELECT pg_advisory_xact_lock({SCHEMA_LOCK_ID})"))
        metadata.create_all(conn)
        if engine.dialect.name == "postgresql":
            for statement in extra_ddl or []:
                conn.execute(text(statement))


class Database:
    def __init__(self, url: str):
        self.engine = make_engine(url)
        self.session_factory = sessionmaker(self.engine, expire_on_commit=False)

    def session_dependency(self):
        def get_session():
            with self.session_factory() as session:
                yield session
        return get_session

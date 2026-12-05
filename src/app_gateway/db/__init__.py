from collections.abc import Callable, Coroutine
from functools import wraps
from pathlib import Path
from sqlite3 import LEGACY_TRANSACTION_CONTROL
from typing import Any, Concatenate, Literal

from anyio import CapacityLimiter, to_thread
from sqlalchemy import Connection, create_engine
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.event import listens_for
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import ConnectionPoolEntry

from app_gateway.settings import DATA_DIR

POLICY_DATABASE = DATA_DIR / "policy.db"
SESSION_DATABASE = DATA_DIR / "session.db"


_READ_TOKENS = 10
_WRITE_TOKENS = 1


def _async_with_session[**P, R](
    limiter: CapacityLimiter,
    session: sessionmaker[Session],
    fn: Callable[Concatenate[Session, P], R],
) -> Callable[P, Coroutine[Any, Any, R]]:
    @wraps(fn)
    async def run_sync(*args: P.args, **kwargs: P.kwargs) -> R:
        def run_with_session() -> R:
            with session.begin() as sess:
                return fn(sess, *args, **kwargs)

        return await to_thread.run_sync(run_with_session, limiter=limiter)

    return run_sync


class Database:
    def __init__(
        self,
        path: Path,
        synchronous: Literal["FULL", "NORMAL"] = "FULL",
    ) -> None:
        self._synchronous = synchronous

        read_engine = create_engine(
            f"sqlite:///file:{path}?uri=true&mode=ro",
            pool_size=_READ_TOKENS,
            max_overflow=0,
            connect_args={
                "check_same_thread": False,
                "autocommit": False,
            },
        )

        write_engine = create_engine(
            f"sqlite:///file:{path}?uri=true",
            pool_size=_WRITE_TOKENS,
            max_overflow=0,
            connect_args={
                "isolation_level": None,
                "check_same_thread": False,
                "autocommit": LEGACY_TRANSACTION_CONTROL,
            },
        )
        listens_for(write_engine, "connect")(self._do_connect_write)
        listens_for(write_engine, "begin")(self._do_begin_write)

        self.read_limiter = CapacityLimiter(_READ_TOKENS)
        self.write_limiter = CapacityLimiter(_WRITE_TOKENS)

        self.read_session = sessionmaker(read_engine)
        self.write_session = sessionmaker(write_engine)

    def _do_connect_write(
        self,
        dbapi_connection: DBAPIConnection,
        connection_record: ConnectionPoolEntry,  # ruff: ignore[unused-function-argument]
    ) -> None:
        dbapi_connection.execute("PRAGMA journal_mode=WAL")
        dbapi_connection.execute(f"PRAGMA synchronous={self._synchronous}")
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    def _do_begin_write(self, conn: Connection) -> None:
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    def read[**P, R](
        self,
        fn: Callable[Concatenate[Session, P], R],
    ) -> Callable[P, Coroutine[Any, Any, R]]:
        return _async_with_session(self.read_limiter, self.read_session, fn)

    def write[**P, R](
        self,
        fn: Callable[Concatenate[Session, P], R],
    ) -> Callable[P, Coroutine[Any, Any, R]]:
        return _async_with_session(self.write_limiter, self.write_session, fn)


policy_db = Database(POLICY_DATABASE)
session_db = Database(SESSION_DATABASE, synchronous="NORMAL")

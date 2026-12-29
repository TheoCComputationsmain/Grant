"""Small SQLite/Neon Postgres adapter for Grant.

The app intentionally uses one very small query dialect (SQLite-style ``?``
parameters). When ``DATABASE_URL``, ``NEON_DATABASE_URL`` or
``GRANT_NEON_DATABASE_URL`` is present, this module translates those queries to
psycopg's ``%s`` style and applies the durable schema in ``migrations/``.
Without a DSN, behavior is unchanged for local development: a new SQLite
connection per call. Production refuses to boot on that ephemeral fallback
unless ``GRANT_ALLOW_SQLITE_IN_PROD=true`` is explicitly set.
"""
from __future__ import annotations

import os
import re
import sqlite3
import time
from collections import deque
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Lock
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[1]
SQLITE_PATH = Path(os.environ.get("GRANT_DB", ROOT / "grant.db"))
MIGRATIONS_DIR = ROOT / "migrations"
SCHEMA_PATH = MIGRATIONS_DIR / "001_neon_schema.sql"

_DSN = (
    os.environ.get("DATABASE_URL")
    or os.environ.get("NEON_DATABASE_URL")
    or os.environ.get("GRANT_NEON_DATABASE_URL")
    or ""
).strip()
_DB_LOCK = Lock()
_POOL_LOCK = Lock()
_POOL: deque[Any] = deque()
_POOL_MAX = max(0, min(32, int(os.environ.get("GRANT_DB_POOL_SIZE", "4") or "4")))
_RETRY_ATTEMPTS = max(1, min(6, int(os.environ.get("GRANT_DB_RETRIES", "3") or "3")))
_RETRY_BASE_DELAY = max(0.01, min(0.5, float(os.environ.get("GRANT_DB_RETRY_DELAY", "0.05") or "0.05")))
_CONNECT_TIMEOUT = max(1, min(30, int(os.environ.get("GRANT_DB_CONNECT_TIMEOUT", "5") or "5")))

_DB_TIMEOUT_SECONDS = max(0.2, min(10.0, float(os.environ.get("GRANT_DB_TIMEOUT_SECONDS", "1.5") or "1.5")))
_DB_CIRCUIT_COOLDOWN = max(5, min(300, int(os.environ.get("GRANT_DB_CIRCUIT_COOLDOWN_SECONDS", "60") or "60")))
_DB_CIRCUIT_LOCK = Lock()
_DB_CIRCUIT_OPEN_UNTIL = 0.0
_DB_LAST_ERROR = ""
_DB_LAST_OK_TS = 0.0


class DBUnavailable(RuntimeError):
    """Raised when Postgres is suspended/unreachable and circuit breaker is open."""


def db_available() -> bool:
    if not postgres_enabled():
        return True
    with _DB_CIRCUIT_LOCK:
        return time.monotonic() >= _DB_CIRCUIT_OPEN_UNTIL


def mark_db_failure(exc: Exception | None = None) -> None:
    global _DB_CIRCUIT_OPEN_UNTIL, _DB_LAST_ERROR
    if not postgres_enabled():
        return
    msg = type(exc).__name__ if exc is not None else "db_error"
    with _DB_CIRCUIT_LOCK:
        _DB_LAST_ERROR = msg[:120]
        _DB_CIRCUIT_OPEN_UNTIL = max(_DB_CIRCUIT_OPEN_UNTIL, time.monotonic() + _DB_CIRCUIT_COOLDOWN)


def mark_db_success() -> None:
    global _DB_CIRCUIT_OPEN_UNTIL, _DB_LAST_ERROR, _DB_LAST_OK_TS
    if not postgres_enabled():
        return
    with _DB_CIRCUIT_LOCK:
        _DB_CIRCUIT_OPEN_UNTIL = 0.0
        _DB_LAST_ERROR = ""
        _DB_LAST_OK_TS = time.monotonic()


def db_status() -> dict[str, Any]:
    if not postgres_enabled():
        return {"mode": "sqlite", "available": True}
    with _DB_CIRCUIT_LOCK:
        open_until = _DB_CIRCUIT_OPEN_UNTIL
        last_error = _DB_LAST_ERROR
        last_ok = _DB_LAST_OK_TS
    now = time.monotonic()
    return {
        "mode": "postgres",
        "available": now >= open_until,
        "circuit_open": now < open_until,
        "cooldown_seconds": _DB_CIRCUIT_COOLDOWN,
        "last_error_type": last_error or None,
        "last_ok_age_s": int(now - last_ok) if last_ok else None,
    }

_APP_ENV = os.environ.get("GRANT_APP_ENV", "development").strip().lower()
# Vercel sets VERCEL=1 automatically; never depend on a manually configured
# GRANT_APP_ENV to keep the ephemeral SQLite fallback out of production.
_IS_VERCEL = os.environ.get("VERCEL", "").strip() == "1"
_ALLOW_SQLITE_IN_PROD = os.environ.get(
    "GRANT_ALLOW_SQLITE_IN_PROD", ""
).strip().lower() in {"1", "true", "yes"}


def postgres_enabled() -> bool:
    return bool(_DSN)


def require_production_store() -> None:
    """Fail fast instead of silently serving ephemeral SQLite in production."""
    production = _APP_ENV == "production" or _IS_VERCEL
    if production and not _DSN and not _ALLOW_SQLITE_IN_PROD:
        raise RuntimeError(
            "DATABASE_URL is required in production. Set a Neon Postgres DSN "
            "or explicitly set GRANT_ALLOW_SQLITE_IN_PROD=true."
        )


def schema_sql() -> str:
    """Apply every migration, in order, on Neon. All files are idempotent."""
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(MIGRATIONS_DIR.glob("*.sql"))
    )


def _translate(sql: str) -> str:
    query = sql.replace("?", "%s")
    if re.search(r"INSERT\s+OR\s+IGNORE", query, re.IGNORECASE):
        query = re.sub(r"INSERT\s+OR\s+IGNORE", "INSERT", query, count=1, flags=re.IGNORECASE)
        stripped = query.rstrip().rstrip(";").rstrip()
        if not re.search(r"ON\s+CONFLICT", stripped, re.IGNORECASE):
            query = stripped + " ON CONFLICT DO NOTHING"
    return query


class Cursor:
    """psycopg cursor adapter exposing the sqlite3 methods Grant uses."""

    def __init__(self, cursor: Any) -> None:
        self._cursor = cursor

    def _run(self, fn: Any, *args: Any) -> Any:
        try:
            return fn(*args)
        except Exception as exc:
            if is_db_down_error(exc):
                mark_db_failure(exc)
                raise DBUnavailable(f"database unavailable: {type(exc).__name__}") from exc
            raise

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> "Cursor":
        query = _translate(sql)
        # A schema bootstrap contains several statements; passing an empty
        # parameter tuple can force server-side preparation in psycopg.
        if params:
            self._run(self._cursor.execute, query, params)
        else:
            self._run(self._cursor.execute, query)
        return self

    def executemany(self, sql: str, seq: Any) -> "Cursor":
        self._run(self._cursor.executemany, _translate(sql), seq)
        return self

    def fetchone(self) -> dict[str, Any] | None:
        row = self._cursor.fetchone()
        return dict(row) if row is not None else None

    def fetchall(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self._cursor.fetchall()]

    @property
    def rowcount(self) -> int:
        return int(self._cursor.rowcount)

    @property
    def description(self) -> Any:
        return self._cursor.description


def _is_transient(exc: Exception) -> bool:
    """Neon cold starts surface as OperationalError / InterfaceError."""
    name = type(exc).__name__
    return name in {"OperationalError", "InterfaceError", "DBUnavailable"}


def is_db_down_error(exc: Exception | None) -> bool:
    """True for circuit-open / DB-connectivity failures that should degrade, not 500."""
    if exc is None:
        return False
    if isinstance(exc, DBUnavailable):
        return True
    return _is_transient(exc)


def _pool_get() -> Any | None:
    with _POOL_LOCK:
        if not _POOL:
            return None
        raw = _POOL.popleft()
    try:
        if bool(getattr(raw, "closed", False)) or bool(getattr(raw, "broken", False)):
            try:
                raw.close()
            except Exception:
                pass
            return None
    except Exception:
        return None
    return raw


def _pool_put(raw: Any) -> bool:
    try:
        if bool(getattr(raw, "closed", False)) or bool(getattr(raw, "broken", False)):
            return False
    except Exception:
        return False
    with _POOL_LOCK:
        if len(_POOL) >= _POOL_MAX:
            return False
        _POOL.append(raw)
    return True


def _connect_postgres(psycopg: Any, dict_row: Any) -> Any:
    """Connect with bounded exponential backoff for transient Neon wake-ups."""
    last: Exception | None = None
    timeout = max(1, min(_CONNECT_TIMEOUT, int(float(_DB_TIMEOUT_SECONDS) + 0.999)))
    for attempt in range(_RETRY_ATTEMPTS):
        try:
            raw = psycopg.connect(_DSN, row_factory=dict_row, connect_timeout=timeout)
            mark_db_success()
            return raw
        except Exception as exc:
            last = exc
            mark_db_failure(exc)
            transient = _is_transient(exc)
            if not transient or attempt == _RETRY_ATTEMPTS - 1:
                # Normalize connectivity/pool errors to DBUnavailable so callers
                # (routes/middleware/post-response hooks) can degrade cleanly
                # instead of leaking an ASGI traceback.
                if transient or isinstance(exc, (OSError, TimeoutError)):
                    raise DBUnavailable(f"database unavailable: {type(exc).__name__}") from exc
                raise
            time.sleep(_RETRY_BASE_DELAY * (2 ** attempt))
    assert last is not None  # pragma: no cover - loop always raises or returns
    raise DBUnavailable(f"database unavailable: {type(last).__name__}") from last


class Connection:
    """psycopg connection adapter exposing ``conn.execute`` like sqlite3."""

    def __init__(self, connection: Any, *, pooled: bool = False) -> None:
        self._connection = connection
        self._pooled = pooled

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Cursor:
        return Cursor(self._connection.cursor()).execute(sql, params)

    def executemany(self, sql: str, seq: Any) -> Cursor:
        return Cursor(self._connection.cursor()).executemany(sql, seq)

    def commit(self) -> None:
        self._connection.commit()

    def rollback(self) -> None:
        self._connection.rollback()

    def close(self) -> None:
        if self._pooled and _pool_put(self._connection):
            return
        try:
            self._connection.close()
        except Exception:
            pass

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()
        self.close()


def connection():
    if postgres_enabled():
        if not db_available():
            raise DBUnavailable("database circuit open")
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:  # pragma: no cover - dependency declared in requirements
            raise RuntimeError("psycopg is required when a Neon DATABASE_URL is configured") from exc
        try:
            raw = _pool_get()
            if raw is None:
                raw = _connect_postgres(psycopg, dict_row)
                return Connection(raw)
            mark_db_success()
            return Connection(raw, pooled=True)
        except DBUnavailable:
            raise
        except Exception as exc:
            mark_db_failure(exc)
            if is_db_down_error(exc) or isinstance(exc, (OSError, TimeoutError)):
                raise DBUnavailable(f"database unavailable: {type(exc).__name__}") from exc
            raise
    SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
    sqlite_timeout = max(0.05, min(30.0, float(os.environ.get("GRANT_SQLITE_TIMEOUT_SECONDS", "10") or "10")))
    conn = sqlite3.connect(str(SQLITE_PATH), timeout=sqlite_timeout)
    conn.row_factory = sqlite3.Row
    # Enable WAL outside any transaction (SQLite journal_mode cannot change inside BEGIN)
    # and set a bounded busy_timeout on every local connection for concurrent origin workers.
    try:
        conn.execute(f"PRAGMA busy_timeout={max(200, int(sqlite_timeout * 1000))}")
        if os.environ.get("GRANT_DISABLE_SQLITE_WAL", "").strip() != "1":
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    except Exception:
        pass
    return conn


@contextmanager
def transaction() -> Iterator[Any]:
    if postgres_enabled():
        conn = connection()
        try:
            yield conn
            conn.commit()
        except DBUnavailable:
            conn.rollback()
            raise
        except Exception as exc:
            conn.rollback()
            if is_db_down_error(exc) or isinstance(exc, (OSError, TimeoutError)):
                mark_db_failure(exc)
                raise DBUnavailable(f"database unavailable: {type(exc).__name__}") from exc
            raise
        finally:
            conn.close()
        return
    with _DB_LOCK, closing(connection()) as conn:
        try:
            yield conn
            conn.commit()
        except DBUnavailable:
            conn.rollback()
            raise
        except Exception as exc:
            conn.rollback()
            msg = str(exc).lower()
            if isinstance(exc, sqlite3.OperationalError) and any(s in msg for s in ("locked", "busy", "unable to open", "readonly", "disk i/o")):
                mark_db_failure(exc)
                raise DBUnavailable(f"database unavailable: {type(exc).__name__}") from exc
            if isinstance(exc, (OSError, TimeoutError)):
                mark_db_failure(exc)
                raise DBUnavailable(f"database unavailable: {type(exc).__name__}") from exc
            raise


def pool_stats() -> dict[str, int]:
    """Pool health for /health/ready; never exposes the DSN or credentials."""
    with _POOL_LOCK:
        idle = len(_POOL)
    return {"max": _POOL_MAX, "idle": idle, "retries": _RETRY_ATTEMPTS}


def ensure_column(conn: Any, table: str, column: str, declaration: str) -> None:
    """Portable column backfill for small schema additions."""
    if postgres_enabled():
        row = conn.execute(
            "SELECT 1 FROM information_schema.columns "
            "WHERE table_name = ? AND column_name = ? LIMIT 1",
            (table, column),
        ).fetchone()
        if not row:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
        return
    names = {str(row["name"]) for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in names:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

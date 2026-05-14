"""
Database session layer — abstracts SQLite (dev) and TimescaleDB/PostgreSQL (prod).

Usage
-----
    from src.db.session import get_engine, SessionLocal

    # Write a session event (time-series)
    with SessionLocal() as s:
        s.insert_session_event(event_row)

    # Query recent alerts
    with SessionLocal() as s:
        rows = s.query_alerts(limit=50)

The underlying connection is selected by the ``DATABASE_URL`` environment
variable, or the ``alerts_db`` / ``session_db`` values in config/pipeline.yaml.

    sqlite:///humanentropy.db         → SQLite (default, development)
    postgresql://user:pw@host/dbname  → PostgreSQL / TimescaleDB (production)
    timescaledb://user:pw@host/dbname → alias for postgresql://

Connection pooling for Postgres is handled via psycopg2 (or psycopg3 if
available).  SQLite connections are per-thread (check_same_thread=False with
WAL mode).

Schema
------
The canonical schema lives in src/db/migrations/001_initial.sql.  On first
connection this module will run CREATE TABLE IF NOT EXISTS statements so that
development environments work without running migrations manually.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional


# ---------------------------------------------------------------------------
# URL resolution
# ---------------------------------------------------------------------------

_DEFAULT_URL = "sqlite:///humanentropy.db"


def _resolve_url() -> str:
    url = os.environ.get("DATABASE_URL") or os.environ.get("HE_ALERTS_DB")
    if url:
        # timescaledb:// is an alias for postgresql://
        return url.replace("timescaledb://", "postgresql://", 1)
    return _DEFAULT_URL


def _is_sqlite(url: str) -> bool:
    return url.startswith("sqlite")


def _sqlite_path(url: str) -> str:
    # sqlite:///path → path (relative); sqlite:////abs → /abs
    return url[len("sqlite:///"):]


# ---------------------------------------------------------------------------
# SQLite backend
# ---------------------------------------------------------------------------

class _SQLiteBackend:
    """Thread-safe SQLite backend with WAL mode."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._local = threading.local()
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(self.path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            self._local.conn = conn
        return self._local.conn

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        return self._connect().execute(sql, params)

    def executemany(self, sql: str, rows) -> None:
        self._connect().executemany(sql, rows)

    def commit(self) -> None:
        self._connect().commit()

    def close(self) -> None:
        if hasattr(self._local, "conn") and self._local.conn:
            self._local.conn.close()
            self._local.conn = None

    def _ensure_schema(self) -> None:
        conn = self._connect()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id     TEXT    NOT NULL,
                layer       INTEGER NOT NULL,
                confidence  REAL,
                features    TEXT,
                metadata    TEXT,
                reason      TEXT,
                timestamp   REAL    NOT NULL DEFAULT (unixepoch('now')),
                reviewed    INTEGER NOT NULL DEFAULT 0,
                review_label TEXT
            );

            CREATE TABLE IF NOT EXISTS session_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id     TEXT    NOT NULL,
                src_ip      TEXT,
                dst_ip      TEXT,
                dst_port    INTEGER,
                proto       INTEGER,
                bytes_sent  INTEGER DEFAULT 0,
                packets     INTEGER DEFAULT 0,
                start_ts    REAL,
                end_ts      REAL,
                asn         TEXT,
                asn_name    TEXT,
                segment     TEXT,
                extra       TEXT
            );

            CREATE TABLE IF NOT EXISTS emit_cooldowns (
                layer   INTEGER NOT NULL,
                flow_id TEXT    NOT NULL,
                last_ts REAL    NOT NULL,
                PRIMARY KEY (layer, flow_id)
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                type        TEXT    NOT NULL,
                status      TEXT    NOT NULL DEFAULT 'pending',
                created_at  REAL    NOT NULL DEFAULT (unixepoch('now')),
                started_at  REAL,
                finished_at REAL,
                log         TEXT,
                result      TEXT
            );

            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL UNIQUE,
                password    TEXT    NOT NULL,
                role        TEXT    NOT NULL DEFAULT 'viewer',
                created_at  REAL    NOT NULL DEFAULT (unixepoch('now'))
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp  ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_flow_id    ON alerts(flow_id);
            CREATE INDEX IF NOT EXISTS idx_session_dst_ip    ON session_events(dst_ip);
            CREATE INDEX IF NOT EXISTS idx_session_end_ts    ON session_events(end_ts);
        """)
        conn.commit()


# ---------------------------------------------------------------------------
# PostgreSQL / TimescaleDB backend
# ---------------------------------------------------------------------------

class _PostgresBackend:
    """psycopg2-based Postgres backend.  Lazy-imports psycopg2 so that
    the module loads cleanly in SQLite environments."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._pool = None
        self._lock = threading.Lock()
        self._connect()
        self._ensure_schema()

    def _connect(self) -> None:
        try:
            import psycopg2
            import psycopg2.extras
            import psycopg2.pool
            self._psycopg2 = psycopg2
            self._pool = psycopg2.pool.ThreadedConnectionPool(
                minconn=1, maxconn=10, dsn=self.url
            )
        except ImportError:
            raise ImportError(
                "psycopg2 is required for PostgreSQL/TimescaleDB support. "
                "Install it with: pip install psycopg2-binary"
            )

    def _get_conn(self):
        return self._pool.getconn()

    def _put_conn(self, conn) -> None:
        self._pool.putconn(conn)

    @contextmanager
    def _cursor(self):
        conn = self._get_conn()
        try:
            with conn.cursor(
                cursor_factory=self._psycopg2.extras.RealDictCursor
            ) as cur:
                yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            self._put_conn(conn)

    def execute(self, sql: str, params: tuple = ()):
        conn = self._get_conn()
        try:
            cur = conn.cursor(
                cursor_factory=self._psycopg2.extras.RealDictCursor
            )
            cur.execute(sql, params)
            conn.commit()
            return cur
        except Exception:
            conn.rollback()
            raise
        finally:
            self._put_conn(conn)

    def executemany(self, sql: str, rows) -> None:
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            cur.executemany(sql, rows)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            self._put_conn(conn)

    def commit(self) -> None:
        pass  # auto-committed per execute

    def close(self) -> None:
        if self._pool:
            self._pool.closeall()

    def _ensure_schema(self) -> None:
        migration = Path(__file__).parent / "migrations" / "001_initial.sql"
        if migration.exists():
            sql = migration.read_text()
            with self._cursor() as cur:
                cur.execute(sql)
            return

        # Fallback — minimal schema without TimescaleDB hypertable
        with self._cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id          BIGSERIAL PRIMARY KEY,
                    flow_id     TEXT    NOT NULL,
                    layer       INTEGER NOT NULL,
                    confidence  DOUBLE PRECISION,
                    features    JSONB,
                    metadata    JSONB,
                    reason      TEXT,
                    timestamp   DOUBLE PRECISION NOT NULL DEFAULT extract(epoch FROM now()),
                    reviewed    INTEGER NOT NULL DEFAULT 0,
                    review_label TEXT
                );

                CREATE TABLE IF NOT EXISTS session_events (
                    id          BIGSERIAL,
                    flow_id     TEXT    NOT NULL,
                    src_ip      INET,
                    dst_ip      INET,
                    dst_port    INTEGER,
                    proto       INTEGER,
                    bytes_sent  BIGINT  DEFAULT 0,
                    packets     BIGINT  DEFAULT 0,
                    start_ts    DOUBLE PRECISION,
                    end_ts      DOUBLE PRECISION NOT NULL,
                    asn         TEXT,
                    asn_name    TEXT,
                    segment     TEXT,
                    extra       JSONB,
                    PRIMARY KEY (id, end_ts)
                );

                CREATE TABLE IF NOT EXISTS emit_cooldowns (
                    layer   INTEGER NOT NULL,
                    flow_id TEXT    NOT NULL,
                    last_ts DOUBLE PRECISION NOT NULL,
                    PRIMARY KEY (layer, flow_id)
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    id          BIGSERIAL PRIMARY KEY,
                    type        TEXT    NOT NULL,
                    status      TEXT    NOT NULL DEFAULT 'pending',
                    created_at  DOUBLE PRECISION NOT NULL DEFAULT extract(epoch FROM now()),
                    started_at  DOUBLE PRECISION,
                    finished_at DOUBLE PRECISION,
                    log         TEXT,
                    result      TEXT
                );

                CREATE TABLE IF NOT EXISTS users (
                    id          BIGSERIAL PRIMARY KEY,
                    username    TEXT    NOT NULL UNIQUE,
                    password    TEXT    NOT NULL,
                    role        TEXT    NOT NULL DEFAULT 'viewer',
                    created_at  DOUBLE PRECISION NOT NULL DEFAULT extract(epoch FROM now())
                );
            """)


# ---------------------------------------------------------------------------
# Public session wrapper
# ---------------------------------------------------------------------------

class _Session:
    """
    Thin wrapper around a backend that exposes typed query helpers.

    Use as a context manager — the backend connection is returned to the pool
    (Postgres) or left open (SQLite, per-thread) on __exit__.
    """

    def __init__(self, backend) -> None:
        self._b = backend

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass   # SQLite: connection stays open; Postgres: pooled

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    def insert_alert(self, alert: dict) -> int:
        """Insert an alert and return its new id."""
        features_s = json.dumps(alert.get("features") or {})
        metadata_s = json.dumps(alert.get("metadata") or {})
        reason = (
            alert.get("reason")
            or (alert.get("metadata") or {}).get("reason")
            or ""
        )
        cur = self._b.execute(
            """
            INSERT INTO alerts (flow_id, layer, confidence, features,
                                metadata, reason, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(alert.get("flow") or alert.get("flow_id") or ""),
                int(alert.get("layer", 0)),
                float(alert.get("confidence") or 0.0),
                features_s,
                metadata_s,
                reason,
                float(alert.get("timestamp") or time.time()),
            ),
        )
        self._b.commit()
        return cur.lastrowid

    def query_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        min_confidence: float = 0.0,
        layer: Optional[int] = None,
    ) -> list[dict]:
        sql = "SELECT * FROM alerts WHERE confidence >= ?"
        params: list = [min_confidence]
        if layer is not None:
            sql += " AND layer = ?"
            params.append(layer)
        sql += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        cur = self._b.execute(sql, tuple(params))
        return [dict(r) for r in cur.fetchall()]

    def count_alerts(self) -> int:
        cur = self._b.execute("SELECT COUNT(*) FROM alerts")
        row = cur.fetchone()
        return int(row[0]) if row else 0

    # ------------------------------------------------------------------
    # Session events (time-series)
    # ------------------------------------------------------------------

    def insert_session_event(self, ev: dict) -> None:
        extra_s = json.dumps(ev.get("extra") or {})
        self._b.execute(
            """
            INSERT INTO session_events
                (flow_id, src_ip, dst_ip, dst_port, proto,
                 bytes_sent, packets, start_ts, end_ts,
                 asn, asn_name, segment, extra)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(ev.get("flow_id") or ""),
                str(ev.get("src_ip") or ""),
                str(ev.get("dst_ip") or ""),
                int(ev.get("dst_port") or 0),
                int(ev.get("proto") or 0),
                int(ev.get("bytes_sent") or 0),
                int(ev.get("packets") or 0),
                float(ev.get("start_ts") or 0.0),
                float(ev.get("end_ts") or time.time()),
                str(ev.get("asn") or ""),
                str(ev.get("asn_name") or ""),
                str(ev.get("segment") or ""),
                extra_s,
            ),
        )
        self._b.commit()

    def query_session_events(
        self,
        dst_ip: Optional[str] = None,
        lookback_hours: float = 168.0,
        limit: int = 1000,
    ) -> list[dict]:
        since = time.time() - lookback_hours * 3600
        if dst_ip:
            cur = self._b.execute(
                "SELECT * FROM session_events WHERE dst_ip = ? AND end_ts >= ? "
                "ORDER BY end_ts DESC LIMIT ?",
                (dst_ip, since, limit),
            )
        else:
            cur = self._b.execute(
                "SELECT * FROM session_events WHERE end_ts >= ? "
                "ORDER BY end_ts DESC LIMIT ?",
                (since, limit),
            )
        return [dict(r) for r in cur.fetchall()]

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    def close(self) -> None:
        self._b.close()


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_backend: Any = None
_backend_lock = threading.Lock()


def get_engine(url: Optional[str] = None) -> Any:
    """Return (or create) the module-level backend singleton."""
    global _backend
    if _backend is not None:
        return _backend
    with _backend_lock:
        if _backend is not None:
            return _backend
        resolved = url or _resolve_url()
        if _is_sqlite(resolved):
            _backend = _SQLiteBackend(_sqlite_path(resolved))
        else:
            _backend = _PostgresBackend(resolved)
        print(
            json.dumps({"info": "db_connected", "backend":
                        "sqlite" if _is_sqlite(resolved) else "postgres",
                        "url": resolved.split("@")[-1]}),   # strip credentials
            file=sys.stderr, flush=True,
        )
        return _backend


class SessionLocal:
    """Context manager that wraps the shared backend in a _Session."""

    def __init__(self, url: Optional[str] = None) -> None:
        self._url = url

    def __enter__(self) -> _Session:
        return _Session(get_engine(self._url))

    def __exit__(self, *_) -> None:
        pass

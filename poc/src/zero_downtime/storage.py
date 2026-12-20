"""Storage abstraction for the zero-downtime migration engine.

Two interchangeable adapters implement the same contract:

* :class:`SQLiteStorage`   — WAL-mode SQLite, runs locally/CI with no external DB.
                             One connection per thread (``threading.local``) plus a
                             bounded retry loop on ``database is locked``.
* :class:`PostgresStorage` — PostgreSQL 16 via ``psycopg`` (v3, preferred) or
                             ``psycopg2`` (optional import; only required when a
                             DSN is used). One autocommit connection per thread.

Schema (identical on both backends)::

    qm_records(record_id PK, legacy_envelope, pqc_envelope, plaintext_sha256,
               pqc_epoch, version, updated_at)
    qm_meta(key PK, value)          -- "epoch" -> JSON epoch metadata

Row-level operations are single atomic statements so that concurrent workload
writers, backfill workers and readers can interleave without lost updates:

* Workload writes upsert both/one envelope columns atomically (``upsert_*``).
* Backfill writes PQC only when the column is still NULL
  (``set_pqc_if_missing``), so a concurrent dual-write always wins cleanly.
* ``list_legacy_only_after`` walks rows in ``record_id`` order for the
  resumable checkpoint cursor.
* ``list_records_after`` walks every row (covered or not) up to an upper bound,
  so the backfill worker can deterministically visit every record that existed
  when S2 began even when a concurrent dual-write has already added its PQC copy.
"""
from __future__ import annotations

import datetime as dt
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TypeVar

T = TypeVar("T")

EPOCH_META_KEY = "epoch"

_RECORD_COLUMNS = (
    "record_id",
    "legacy_envelope",
    "pqc_envelope",
    "plaintext_sha256",
    "pqc_epoch",
    "version",
    "updated_at",
)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class StorageError(Exception):
    """Raised when a storage backend cannot be used or a DB error occurs."""


@dataclass
class RecordRow:
    record_id: str
    legacy_envelope: str | None
    pqc_envelope: str | None
    plaintext_sha256: str
    pqc_epoch: str | None
    version: int
    updated_at: str

    @classmethod
    def from_tuple(cls, row: tuple[Any, ...]) -> "RecordRow":
        return cls(
            record_id=str(row[0]),
            legacy_envelope=row[1],
            pqc_envelope=row[2],
            plaintext_sha256=str(row[3]),
            pqc_epoch=row[4],
            version=int(row[5]),
            updated_at=str(row[6]),
        )

    @property
    def has_legacy(self) -> bool:
        return bool(self.legacy_envelope)

    @property
    def has_pqc(self) -> bool:
        return bool(self.pqc_envelope)


class StorageAdapter(ABC):
    """Common storage contract used by :class:`ZeroDowntimeEngine`."""

    backend: str = "abstract"

    # ---- lifecycle --------------------------------------------------------
    @abstractmethod
    def init_schema(self) -> None: ...

    @abstractmethod
    def reset(self) -> None:
        """Drop and recreate all tables (used by ``engine.initialize``)."""

    @abstractmethod
    def close(self) -> None: ...

    # ---- record writes (atomic single statements) -------------------------
    @abstractmethod
    def insert_record(
        self,
        record_id: str,
        legacy_envelope: str | None,
        pqc_envelope: str | None,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None: ...

    @abstractmethod
    def upsert_legacy_record(self, record_id: str, legacy_envelope: str, plaintext_sha256: str) -> None:
        """S0 write path: legacy only; clears any dormant PQC copy."""

    @abstractmethod
    def upsert_dual_record(
        self,
        record_id: str,
        legacy_envelope: str,
        pqc_envelope: str,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        """S1/S2/(S3 unsealed) dual-write path: both envelopes refreshed atomically."""

    @abstractmethod
    def upsert_pqc_record(
        self,
        record_id: str,
        pqc_envelope: str,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        """Sealed-S3/S4 write path: PQC envelope only (legacy column left dormant)."""

    @abstractmethod
    def set_pqc_if_missing(
        self,
        record_id: str,
        pqc_envelope: str,
        pqc_epoch: str | None,
        expected_plaintext_sha256: str,
    ) -> bool:
        """Backfill update: sets PQC only if still NULL and the hash still matches.

        Returns True iff the row was updated by this call.
        """

    # ---- record reads -----------------------------------------------------
    @abstractmethod
    def get_record(self, record_id: str) -> RecordRow | None: ...

    @abstractmethod
    def list_records(self) -> list[RecordRow]: ...

    @abstractmethod
    def list_legacy_only_after(self, after_record_id: str | None, limit: int) -> list[RecordRow]:
        """Rows with legacy copy but no PQC copy, ordered by record_id, > cursor."""

    @abstractmethod
    def list_records_after(
        self,
        after_record_id: str | None,
        limit: int,
        up_to_record_id: str | None = None,
    ) -> list[RecordRow]:
        """All rows in record_id order strictly after cursor (and <= upper bound when set)."""

    @abstractmethod
    def max_record_id(self) -> str | None:
        """Highest record_id currently stored, or None if the table is empty."""

    @abstractmethod
    def count_records(self) -> int: ...

    @abstractmethod
    def count_with_legacy(self) -> int: ...

    @abstractmethod
    def count_with_pqc(self) -> int: ...

    @abstractmethod
    def count_legacy_only(self) -> int: ...

    # ---- epoch metadata ---------------------------------------------------
    @abstractmethod
    def save_epoch(self, epoch_json: str) -> None: ...

    @abstractmethod
    def load_epoch(self) -> str | None: ...

    def counts(self) -> dict[str, int]:
        return {
            "total_records": self.count_records(),
            "legacy_copy_rows": self.count_with_legacy(),
            "pqc_copy_rows": self.count_with_pqc(),
            "legacy_only_rows": self.count_legacy_only(),
        }


# ---------------------------------------------------------------------------
# SQLite WAL adapter
# ---------------------------------------------------------------------------
class SQLiteStorage(StorageAdapter):
    """SQLite WAL adapter for local/CI execution of the full engine."""

    backend = "sqlite-wal"

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 15000, max_retries: int = 80):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.busy_timeout_ms = busy_timeout_ms
        self.max_retries = max_retries
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._closed = False
        self.init_schema()

    # ---- connections ------------------------------------------------------
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(
                str(self.path),
                timeout=self.busy_timeout_ms / 1000.0,
                isolation_level=None,  # autocommit; every statement is atomic
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout = {int(self.busy_timeout_ms)}")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA temp_store = MEMORY")
            self._local.conn = conn
            with self._conns_lock:
                self._conns.append(conn)
        return conn

    def _run(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute ``fn`` on this thread's connection, retrying on lock contention."""
        last_exc: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                return fn(self._conn())
            except sqlite3.OperationalError as exc:  # noqa: PERF203
                msg = str(exc).lower()
                if "locked" not in msg and "busy" not in msg:
                    raise StorageError(f"sqlite error: {exc}") from exc
                last_exc = exc
                time.sleep(min(0.2, 0.004 * (attempt + 1)) + (attempt % 3) * 0.001)
        raise StorageError(f"sqlite busy after {self.max_retries} retries: {last_exc}")

    # ---- lifecycle --------------------------------------------------------
    def init_schema(self) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA wal_autocheckpoint = 256")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS qm_records (
                    record_id TEXT PRIMARY KEY,
                    legacy_envelope TEXT,
                    pqc_envelope TEXT,
                    plaintext_sha256 TEXT NOT NULL,
                    pqc_epoch TEXT,
                    version INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_qm_records_legacy_only "
                "ON qm_records(record_id) WHERE pqc_envelope IS NULL"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS qm_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )

        self._run(_op)

    def reset(self) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute("DROP TABLE IF EXISTS qm_records")
            conn.execute("DROP TABLE IF EXISTS qm_meta")

        self._run(_op)
        self.init_schema()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self._conns_lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass
        self._local = threading.local()

    # ---- writes -----------------------------------------------------------
    def insert_record(
        self,
        record_id: str,
        legacy_envelope: str | None,
        pqc_envelope: str | None,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        now = _utc_now()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256, "
                "pqc_epoch, version, updated_at) VALUES (?,?,?,?,?,1,?)",
                (record_id, legacy_envelope, pqc_envelope, plaintext_sha256, pqc_epoch, now),
            )

        try:
            self._run(_op)
        except sqlite3.IntegrityError as exc:
            raise StorageError(f"duplicate record_id: {record_id}") from exc

    def upsert_legacy_record(self, record_id: str, legacy_envelope: str, plaintext_sha256: str) -> None:
        now = _utc_now()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256,
                                       pqc_epoch, version, updated_at)
                VALUES (?, ?, NULL, ?, NULL, 1, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    legacy_envelope = excluded.legacy_envelope,
                    pqc_envelope = NULL,
                    pqc_epoch = NULL,
                    plaintext_sha256 = excluded.plaintext_sha256,
                    version = qm_records.version + 1,
                    updated_at = excluded.updated_at
                """,
                (record_id, legacy_envelope, plaintext_sha256, now),
            )

        self._run(_op)

    def upsert_dual_record(
        self,
        record_id: str,
        legacy_envelope: str,
        pqc_envelope: str,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        now = _utc_now()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256,
                                       pqc_epoch, version, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    legacy_envelope = excluded.legacy_envelope,
                    pqc_envelope = excluded.pqc_envelope,
                    plaintext_sha256 = excluded.plaintext_sha256,
                    pqc_epoch = excluded.pqc_epoch,
                    version = qm_records.version + 1,
                    updated_at = excluded.updated_at
                """,
                (record_id, legacy_envelope, pqc_envelope, plaintext_sha256, pqc_epoch, now),
            )

        self._run(_op)

    def upsert_pqc_record(
        self,
        record_id: str,
        pqc_envelope: str,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        now = _utc_now()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256,
                                       pqc_epoch, version, updated_at)
                VALUES (?, NULL, ?, ?, ?, 1, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    pqc_envelope = excluded.pqc_envelope,
                    plaintext_sha256 = excluded.plaintext_sha256,
                    pqc_epoch = excluded.pqc_epoch,
                    version = qm_records.version + 1,
                    updated_at = excluded.updated_at
                """,
                (record_id, pqc_envelope, plaintext_sha256, pqc_epoch, now),
            )

        self._run(_op)

    def set_pqc_if_missing(
        self,
        record_id: str,
        pqc_envelope: str,
        pqc_epoch: str | None,
        expected_plaintext_sha256: str,
    ) -> bool:
        now = _utc_now()

        def _op(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                "UPDATE qm_records SET pqc_envelope = ?, pqc_epoch = ?, "
                "version = version + 1, updated_at = ? "
                "WHERE record_id = ? AND pqc_envelope IS NULL AND plaintext_sha256 = ?",
                (pqc_envelope, pqc_epoch, now, record_id, expected_plaintext_sha256),
            )
            return cur.rowcount == 1

        return self._run(_op)

    # ---- reads ------------------------------------------------------------
    @staticmethod
    def _select_clause() -> str:
        return "SELECT " + ", ".join(_RECORD_COLUMNS) + " FROM qm_records"

    def get_record(self, record_id: str) -> RecordRow | None:
        def _op(conn: sqlite3.Connection) -> RecordRow | None:
            row = conn.execute(
                self._select_clause() + " WHERE record_id = ?", (record_id,)
            ).fetchone()
            return RecordRow.from_tuple(tuple(row)) if row is not None else None

        return self._run(_op)

    def list_records(self) -> list[RecordRow]:
        def _op(conn: sqlite3.Connection) -> list[RecordRow]:
            rows = conn.execute(self._select_clause() + " ORDER BY record_id").fetchall()
            return [RecordRow.from_tuple(tuple(r)) for r in rows]

        return self._run(_op)

    def list_legacy_only_after(self, after_record_id: str | None, limit: int) -> list[RecordRow]:
        def _op(conn: sqlite3.Connection) -> list[RecordRow]:
            if after_record_id is None:
                rows = conn.execute(
                    self._select_clause()
                    + " WHERE legacy_envelope IS NOT NULL AND pqc_envelope IS NULL "
                    "ORDER BY record_id LIMIT ?",
                    (int(limit),),
                ).fetchall()
            else:
                rows = conn.execute(
                    self._select_clause()
                    + " WHERE legacy_envelope IS NOT NULL AND pqc_envelope IS NULL "
                    "AND record_id > ? ORDER BY record_id LIMIT ?",
                    (after_record_id, int(limit)),
                ).fetchall()
            return [RecordRow.from_tuple(tuple(r)) for r in rows]

        return self._run(_op)

    def list_records_after(
        self,
        after_record_id: str | None,
        limit: int,
        up_to_record_id: str | None = None,
    ) -> list[RecordRow]:
        def _op(conn: sqlite3.Connection) -> list[RecordRow]:
            sql = self._select_clause() + " WHERE 1 = 1"
            params: list[Any] = []
            if after_record_id is not None:
                sql += " AND record_id > ?"
                params.append(after_record_id)
            if up_to_record_id is not None:
                sql += " AND record_id <= ?"
                params.append(up_to_record_id)
            sql += " ORDER BY record_id LIMIT ?"
            params.append(int(limit))
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [RecordRow.from_tuple(tuple(r)) for r in rows]

        return self._run(_op)

    def max_record_id(self) -> str | None:
        def _op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT record_id FROM qm_records ORDER BY record_id DESC LIMIT 1"
            ).fetchone()
            return str(row[0]) if row is not None else None

        return self._run(_op)

    def _count_where(self, where: str) -> int:
        def _op(conn: sqlite3.Connection) -> int:
            row = conn.execute(f"SELECT COUNT(*) FROM qm_records WHERE {where}").fetchone()
            return int(row[0])

        return self._run(_op)

    def count_records(self) -> int:
        return self._count_where("1 = 1")

    def count_with_legacy(self) -> int:
        return self._count_where("legacy_envelope IS NOT NULL")

    def count_with_pqc(self) -> int:
        return self._count_where("pqc_envelope IS NOT NULL")

    def count_legacy_only(self) -> int:
        return self._count_where("legacy_envelope IS NOT NULL AND pqc_envelope IS NULL")

    # ---- epoch metadata ---------------------------------------------------
    def save_epoch(self, epoch_json: str) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO qm_meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (EPOCH_META_KEY, epoch_json),
            )

        self._run(_op)

    def load_epoch(self) -> str | None:
        def _op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT value FROM qm_meta WHERE key = ?", (EPOCH_META_KEY,)
            ).fetchone()
            return str(row[0]) if row is not None else None

        return self._run(_op)


# ---------------------------------------------------------------------------
# PostgreSQL adapter (optional psycopg / psycopg2)
# ---------------------------------------------------------------------------
class PostgresStorage(StorageAdapter):
    """PostgreSQL 16 adapter used for the full E1~E3 experiments (Docker)."""

    backend = "postgresql"

    def __init__(self, dsn: str, *, connect_timeout_s: int = 10):
        self.dsn = dsn
        self.connect_timeout_s = connect_timeout_s
        self._driver, self._module = self._load_driver()
        self._local = threading.local()
        self._conns: list[Any] = []
        self._conns_lock = threading.Lock()
        self._closed = False
        self.init_schema()

    @staticmethod
    def _load_driver() -> tuple[str, Any]:
        try:
            import psycopg  # type: ignore

            return "psycopg", psycopg
        except ImportError:
            pass
        try:
            import psycopg2  # type: ignore

            return "psycopg2", psycopg2
        except ImportError as exc:
            raise StorageError(
                "PostgreSQL DSN requested but neither 'psycopg' nor 'psycopg2' is installed. "
                "Install with: pip install 'psycopg[binary]' (or drop --dsn to use SQLite WAL)."
            ) from exc

    def _conn(self) -> Any:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            try:
                if self._driver == "psycopg":
                    conn = self._module.connect(
                        self.dsn,
                        autocommit=True,
                        connect_timeout=self.connect_timeout_s,
                    )
                else:
                    conn = self._module.connect(
                        self.dsn, connect_timeout=self.connect_timeout_s
                    )
                    conn.autocommit = True
            except Exception as exc:  # noqa: BLE001
                raise StorageError(f"PostgreSQL connection failed: {exc}") from exc
            self._local.conn = conn
            with self._conns_lock:
                self._conns.append(conn)
        return conn

    def _query(self, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        try:
            conn = self._conn()
            with conn.cursor() as cur:
                cur.execute(sql, params)
                if cur.description is not None:
                    return [tuple(r) for r in cur.fetchall()]
                return []
        except StorageError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise StorageError(f"PostgreSQL statement failed: {type(exc).__name__}: {exc}") from exc

    def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        try:
            conn = self._conn()
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return int(cur.rowcount) if cur.rowcount is not None else 0
        except StorageError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise StorageError(f"PostgreSQL statement failed: {type(exc).__name__}: {exc}") from exc

    # ---- lifecycle --------------------------------------------------------
    def init_schema(self) -> None:
        self._exec(
            """
            CREATE TABLE IF NOT EXISTS qm_records (
                record_id TEXT PRIMARY KEY,
                legacy_envelope TEXT,
                pqc_envelope TEXT,
                plaintext_sha256 TEXT NOT NULL,
                pqc_epoch TEXT,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            )
            """
        )
        self._exec(
            "CREATE INDEX IF NOT EXISTS idx_qm_records_legacy_only "
            "ON qm_records(record_id) WHERE pqc_envelope IS NULL"
        )
        self._exec(
            "CREATE TABLE IF NOT EXISTS qm_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )

    def reset(self) -> None:
        self._exec("DROP TABLE IF EXISTS qm_records")
        self._exec("DROP TABLE IF EXISTS qm_meta")
        self.init_schema()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self._conns_lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass
        self._local = threading.local()

    # ---- writes -----------------------------------------------------------
    def insert_record(
        self,
        record_id: str,
        legacy_envelope: str | None,
        pqc_envelope: str | None,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        self._exec(
            "INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256, "
            "pqc_epoch, version, updated_at) VALUES (%s,%s,%s,%s,%s,1,%s)",
            (record_id, legacy_envelope, pqc_envelope, plaintext_sha256, pqc_epoch, _utc_now()),
        )

    def upsert_legacy_record(self, record_id: str, legacy_envelope: str, plaintext_sha256: str) -> None:
        self._exec(
            """
            INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256,
                                   pqc_epoch, version, updated_at)
            VALUES (%s, %s, NULL, %s, NULL, 1, %s)
            ON CONFLICT (record_id) DO UPDATE SET
                legacy_envelope = EXCLUDED.legacy_envelope,
                pqc_envelope = NULL,
                pqc_epoch = NULL,
                plaintext_sha256 = EXCLUDED.plaintext_sha256,
                version = qm_records.version + 1,
                updated_at = EXCLUDED.updated_at
            """,
            (record_id, legacy_envelope, plaintext_sha256, _utc_now()),
        )

    def upsert_dual_record(
        self,
        record_id: str,
        legacy_envelope: str,
        pqc_envelope: str,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        self._exec(
            """
            INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256,
                                   pqc_epoch, version, updated_at)
            VALUES (%s, %s, %s, %s, %s, 1, %s)
            ON CONFLICT (record_id) DO UPDATE SET
                legacy_envelope = EXCLUDED.legacy_envelope,
                pqc_envelope = EXCLUDED.pqc_envelope,
                plaintext_sha256 = EXCLUDED.plaintext_sha256,
                pqc_epoch = EXCLUDED.pqc_epoch,
                version = qm_records.version + 1,
                updated_at = EXCLUDED.updated_at
            """,
            (record_id, legacy_envelope, pqc_envelope, plaintext_sha256, pqc_epoch, _utc_now()),
        )

    def upsert_pqc_record(
        self,
        record_id: str,
        pqc_envelope: str,
        plaintext_sha256: str,
        pqc_epoch: str | None = None,
    ) -> None:
        self._exec(
            """
            INSERT INTO qm_records(record_id, legacy_envelope, pqc_envelope, plaintext_sha256,
                                   pqc_epoch, version, updated_at)
            VALUES (%s, NULL, %s, %s, %s, 1, %s)
            ON CONFLICT (record_id) DO UPDATE SET
                pqc_envelope = EXCLUDED.pqc_envelope,
                plaintext_sha256 = EXCLUDED.plaintext_sha256,
                pqc_epoch = EXCLUDED.pqc_epoch,
                version = qm_records.version + 1,
                updated_at = EXCLUDED.updated_at
            """,
            (record_id, pqc_envelope, plaintext_sha256, pqc_epoch, _utc_now()),
        )

    def set_pqc_if_missing(
        self,
        record_id: str,
        pqc_envelope: str,
        pqc_epoch: str | None,
        expected_plaintext_sha256: str,
    ) -> bool:
        rowcount = self._exec(
            "UPDATE qm_records SET pqc_envelope = %s, pqc_epoch = %s, "
            "version = version + 1, updated_at = %s "
            "WHERE record_id = %s AND pqc_envelope IS NULL AND plaintext_sha256 = %s",
            (pqc_envelope, pqc_epoch, _utc_now(), record_id, expected_plaintext_sha256),
        )
        return rowcount == 1

    # ---- reads ------------------------------------------------------------
    @staticmethod
    def _select_clause() -> str:
        return "SELECT " + ", ".join(_RECORD_COLUMNS) + " FROM qm_records"

    def get_record(self, record_id: str) -> RecordRow | None:
        rows = self._query(self._select_clause() + " WHERE record_id = %s", (record_id,))
        return RecordRow.from_tuple(rows[0]) if rows else None

    def list_records(self) -> list[RecordRow]:
        rows = self._query(self._select_clause() + " ORDER BY record_id")
        return [RecordRow.from_tuple(r) for r in rows]

    def list_legacy_only_after(self, after_record_id: str | None, limit: int) -> list[RecordRow]:
        if after_record_id is None:
            rows = self._query(
                self._select_clause()
                + " WHERE legacy_envelope IS NOT NULL AND pqc_envelope IS NULL "
                "ORDER BY record_id LIMIT %s",
                (int(limit),),
            )
        else:
            rows = self._query(
                self._select_clause()
                + " WHERE legacy_envelope IS NOT NULL AND pqc_envelope IS NULL "
                "AND record_id > %s ORDER BY record_id LIMIT %s",
                (after_record_id, int(limit)),
            )
        return [RecordRow.from_tuple(r) for r in rows]

    def list_records_after(
        self,
        after_record_id: str | None,
        limit: int,
        up_to_record_id: str | None = None,
    ) -> list[RecordRow]:
        sql = self._select_clause() + " WHERE TRUE"
        params: list[Any] = []
        if after_record_id is not None:
            sql += " AND record_id > %s"
            params.append(after_record_id)
        if up_to_record_id is not None:
            sql += " AND record_id <= %s"
            params.append(up_to_record_id)
        sql += " ORDER BY record_id LIMIT %s"
        params.append(int(limit))
        rows = self._query(sql, tuple(params))
        return [RecordRow.from_tuple(r) for r in rows]

    def max_record_id(self) -> str | None:
        rows = self._query("SELECT record_id FROM qm_records ORDER BY record_id DESC LIMIT 1")
        return str(rows[0][0]) if rows else None

    def _count_where(self, where: str) -> int:
        rows = self._query(f"SELECT COUNT(*) FROM qm_records WHERE {where}")
        return int(rows[0][0]) if rows else 0

    def count_records(self) -> int:
        return self._count_where("TRUE")

    def count_with_legacy(self) -> int:
        return self._count_where("legacy_envelope IS NOT NULL")

    def count_with_pqc(self) -> int:
        return self._count_where("pqc_envelope IS NOT NULL")

    def count_legacy_only(self) -> int:
        return self._count_where("legacy_envelope IS NOT NULL AND pqc_envelope IS NULL")

    # ---- epoch metadata ---------------------------------------------------
    def save_epoch(self, epoch_json: str) -> None:
        self._exec(
            "INSERT INTO qm_meta(key, value) VALUES (%s, %s) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            (EPOCH_META_KEY, epoch_json),
        )

    def load_epoch(self) -> str | None:
        rows = self._query("SELECT value FROM qm_meta WHERE key = %s", (EPOCH_META_KEY,))
        return str(rows[0][0]) if rows else None


def make_storage(
    dsn: str | None = None, *, sqlite_path: str | Path | None = None
) -> StorageAdapter:
    """Build a storage adapter from ``--dsn`` (PostgreSQL) or a SQLite path."""
    if dsn:
        return PostgresStorage(dsn)
    if sqlite_path is None:
        raise StorageError("either a PostgreSQL dsn or a sqlite_path is required")
    return SQLiteStorage(sqlite_path)


__all__ = [
    "StorageAdapter",
    "StorageError",
    "RecordRow",
    "SQLiteStorage",
    "PostgresStorage",
    "make_storage",
    "EPOCH_META_KEY",
]

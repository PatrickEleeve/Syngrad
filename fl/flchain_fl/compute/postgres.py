"""PostgreSQL durable backend with serialized transactional ownership.

Install psycopg 3 and pass a PostgreSQL DSN. A transaction-scoped advisory lock
serializes ALL writers for this prototype; this is intentionally conservative,
not a claim of horizontally scalable scheduling. PostgreSQL uniqueness remains
a second line of defense. Each process must use its own connection. Outbox
consumers may redeliver after a crash and must deduplicate stable event IDs.
"""

from contextlib import contextmanager
import hashlib
from pathlib import Path
from .control import SQLiteControlPlane
from .job import integer


class _Row(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


class _Cursor:
    def __init__(self, cursor):
        self.cursor = cursor

    def fetchone(self):
        row = self.cursor.fetchone()
        return None if row is None else _Row(row)

    def __iter__(self):
        return (_Row(row) for row in self.cursor)


class _Connection:
    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=()):
        return _Cursor(self.conn.execute(sql.replace("?", "%s"), params))

    def executemany(self, sql, params):
        with self.conn.cursor() as cursor:
            cursor.executemany(sql.replace("?", "%s"), params)

    def close(self):
        self.conn.close()


class PostgreSQLControlPlane(SQLiteControlPlane):
    def __init__(
        self,
        dsn,
        *,
        clock,
        authorization_reader,
        max_finality_age=30,
        verification_reader=None,
        require_inventory=True,
        connect_timeout=10,
        statement_timeout_ms=30000,
        lock_timeout_ms=10000,
    ):
        try:
            import psycopg
            from psycopg.conninfo import conninfo_to_dict
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError("PostgreSQL backend requires psycopg>=3") from exc
        integer(max_finality_age, "max_finality_age", 1)
        integer(connect_timeout, "connect_timeout", 1)
        integer(statement_timeout_ms, "statement_timeout_ms", 1)
        integer(lock_timeout_ms, "lock_timeout_ms", 1)
        self.require_inventory = require_inventory
        self.clock = clock
        self.authorization_reader = authorization_reader
        self.verification_reader = verification_reader
        self.max_finality_age = max_finality_age
        parsed = conninfo_to_dict(dsn)
        existing_options = parsed.get("options", "")
        extra_options = []
        if "statement_timeout" not in existing_options:
            extra_options.append(f"-c statement_timeout={statement_timeout_ms}")
        if "lock_timeout" not in existing_options:
            extra_options.append(f"-c lock_timeout={lock_timeout_ms}")
        merged_options = " ".join(
            part for part in (existing_options, *extra_options) if part
        )
        connect_kwargs = {
            "autocommit": True,
            "row_factory": dict_row,
            "connect_timeout": connect_timeout,
        }
        if merged_options:
            connect_kwargs["options"] = merged_options
        conn = psycopg.connect(dsn, **connect_kwargs)
        self.db = _Connection(conn)
        try:
            scope_row = self.db.execute(
                "SELECT current_database(), current_schema()"
            ).fetchone()
            scope = f"FLCHAIN_COMPUTE_PG_LOCK_V1:{scope_row[0]}:{scope_row[1]}".encode()
            self._advisory_lock_key = int.from_bytes(
                hashlib.blake2b(scope, digest_size=8).digest(),
                "big",
                signed=True,
            )
            with self._tx():
                for statement in (
                    Path(__file__).with_name("postgres_schema.sql").read_text().split(";")
                ):
                    if statement.strip():
                        self.db.execute(statement)
                if [
                    row[0] for row in self.db.execute("SELECT version FROM compute_schema")
                ] != [1]:
                    raise RuntimeError("unsupported compute database schema version")
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def _tx(self):
        with self.db.conn.transaction():
            self.db.execute(
                "SELECT pg_advisory_xact_lock(?)", (self._advisory_lock_key,)
            )
            yield

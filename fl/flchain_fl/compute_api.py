"""Injected-port reference Compute API, with a stdlib WSGI transport.

This module does not implement production identity, wallet custody, TLS, rate
limits or deployment policy. Authenticate must verify the actual caller at a
trusted boundary and supply tenant + permissions. Never use body tenant claims
or an unverified forwarded header as that boundary. Settlement ports must be
bound to the authorized caller's signer, not a shared privileged wallet.
"""

from dataclasses import dataclass, replace
import hashlib
import json
import os
import sqlite3
import stat
import threading
import time
from .compute.job import JobSpec
from .compute.control import Conflict
from .compute_protocol import ComputeReceipt, fixed_bytes, uint, reservation_id


def namespaced_id(tenant, kind, identifier):
    if not all(isinstance(x, str) and x for x in (tenant, kind, identifier)):
        raise ValueError("nonempty identifiers required")
    encoded = b"FLCHAIN_COMPUTE_API_V1" + b"".join(
        len(x.encode()).to_bytes(4, "little") + x.encode()
        for x in (tenant, kind, identifier)
    )
    return "0x" + hashlib.sha256(encoded).hexdigest()


def chain_unit_id(tenant, public_job_id, logical_unit_id, generation):
    """Gen1 wire-compatible key; later generations never reuse chain storage."""
    uint(generation, 32, "generation")
    if generation < 1:
        raise ValueError("generation must be positive")
    if generation == 1:
        return namespaced_id(tenant, "unit", logical_unit_id)
    identity = json.dumps(
        [public_job_id, logical_unit_id, generation],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return namespaced_id(tenant, "unit-generation-v2", identity)


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject: str
    permissions: frozenset[str]

    def require(self, permission):
        if not self.tenant_id or not self.subject or permission not in self.permissions:
            raise PermissionError("caller lacks permission")


@dataclass(frozen=True)
class Quote:
    tenant_id: str
    job_id: str
    unit_id: str
    terms: dict
    execution: dict | None = None


def admission_event(quote):
    generation = quote.terms["generation"]
    job = namespaced_id(quote.tenant_id, "job", quote.job_id)
    unit = chain_unit_id(quote.tenant_id, quote.job_id, quote.unit_id, generation)
    identity = {
        "job_id": job,
        "unit_id": quote.unit_id,
        "reservation_id": "0x" + reservation_id(job, unit, generation).hex(),
        "generation": generation,
        "chain_unit_id": unit,
        "quote_hash": quote.terms["quote_hash"],
    }
    event_id = (
        "sha256:"
        + hashlib.sha256(
            (
                "FLCHAIN_COMPUTE_ADMISSION_V1"
                + json.dumps(identity, sort_keys=True, separators=(",", ":"))
            ).encode()
        ).hexdigest()
    )
    return {
        **identity,
        "version": 1,
        "event_id": event_id,
        "public_job_id": quote.job_id,
        "tenant_id": quote.tenant_id,
        "input_manifest_hash": quote.terms["input_manifest_hash"],
        **{
            k: (quote.execution or {}).get(k)
            for k in ("island_id", "island_hash", "submit_until")
        },
    }


class IdempotencyJournal:
    """Durable reference journal; a crashed mutation requires reconciliation.

    A pending entry reconciles only an exact finalized state match and never
    authorizes another broadcast. Production needs wallet outbox management,
    safe non-inclusion handling and PostgreSQL HA.
    """

    def __init__(self, path):
        if str(path) != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(os.fspath(path))), exist_ok=True)
            fd = os.open(
                os.fspath(path),
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                0o600,
            )
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("journal must be an ordinary regular file")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        self.db = sqlite3.connect(
            path, isolation_level=None, check_same_thread=False, timeout=10
        )
        self.lock = threading.Lock()
        self.db.execute("PRAGMA busy_timeout=10000")
        if str(path) != ":memory:":
            deadline = time.monotonic() + 10.0
            delay = 0.005
            while True:
                try:
                    self.db.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError:
                    if time.monotonic() >= deadline:
                        self.db.close()
                        raise
                    time.sleep(delay)
                    delay = min(delay * 2, 0.1)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_requests(tenant TEXT,route TEXT,key TEXT,fingerprint TEXT,response TEXT,PRIMARY KEY(tenant,route,key))"
        )
        if "request_payload" not in {
            row[1] for row in self.db.execute("PRAGMA table_info(api_requests)")
        }:
            self.db.execute("ALTER TABLE api_requests ADD COLUMN request_payload TEXT")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_quotes(tenant TEXT,key TEXT,payload TEXT,PRIMARY KEY(tenant,key))"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_legacy_quotes(tenant TEXT,key TEXT,payload TEXT,PRIMARY KEY(tenant,key))"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_unit_contracts(tenant TEXT,job_id TEXT,unit_id TEXT,generation INTEGER,chain_unit_id TEXT,quote_id TEXT,quote_hash TEXT,reservation_id TEXT,derivation INTEGER,PRIMARY KEY(tenant,job_id,unit_id,generation))"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_admission_claims(tenant TEXT,job_id TEXT,unit_id TEXT,token TEXT,request_key TEXT,fingerprint TEXT,phase TEXT,PRIMARY KEY(tenant,job_id,unit_id))"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_admissions(event_id TEXT PRIMARY KEY,payload TEXT NOT NULL,ready INTEGER NOT NULL DEFAULT 0,acked INTEGER NOT NULL DEFAULT 0)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_request_claims(tenant TEXT,route TEXT,key TEXT,fingerprint TEXT,token TEXT,phase TEXT,PRIMARY KEY(tenant,route,key))"
        )
        if "delivery_visits" not in {
            row[1] for row in self.db.execute("PRAGMA table_info(api_admissions)")
        }:
            self.db.execute(
                "ALTER TABLE api_admissions ADD COLUMN delivery_visits INTEGER NOT NULL DEFAULT 0"
            )
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                schema = self.db.execute(
                    "SELECT value FROM api_meta WHERE key='unit_schema'"
                ).fetchone()
                if schema is None:
                    self.db.execute(
                        "INSERT INTO api_legacy_quotes SELECT * FROM api_quotes"
                    )
                    self.db.execute("INSERT INTO api_meta VALUES('unit_schema','2')")
                elif schema[0] != "2":
                    raise ValueError("unsupported API unit registry schema")
                self.db.execute("COMMIT")
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def legacy_quotes(self):
        with self.lock:
            return [
                json.loads(row[0])
                for row in self.db.execute(
                    "SELECT payload FROM api_legacy_quotes ORDER BY tenant,key"
                )
            ]

    def legacy_contracts(self, tenant, job_id, unit_id=None):
        with self.lock:
            requested = set()
            for row in self.db.execute(
                "SELECT request_payload FROM api_requests WHERE tenant=? AND route='/v1/quotes/accept'",
                (tenant,),
            ):
                if row[0]:
                    requested.add(json.loads(row[0]).get("quote_id"))
        records = []
        for item in self.legacy_quotes():
            if (
                item["tenant_id"] != tenant
                or item["job_id"] != job_id
                or (unit_id is not None and item["unit_id"] != unit_id)
            ):
                continue
            generation = item["terms"].get("generation")
            if type(generation) is not int or not 1 <= generation < 2**32:
                continue
            key = namespaced_id(tenant, "unit", item["unit_id"])
            records.append(
                {
                    "tenant_id": tenant,
                    "job_id": job_id,
                    "unit_id": item["unit_id"],
                    "generation": generation,
                    "chain_unit_id": key,
                    "quote_id": item["quote_id"],
                    "quote_hash": item["terms"]["quote_hash"],
                    "derivation": 1,
                    "requested": item["quote_id"] in requested,
                    "migration_required": generation > 1,
                }
            )
        return records

    def is_legacy_quote(self, tenant, quote_id):
        with self.lock:
            return (
                self.db.execute(
                    "SELECT 1 FROM api_legacy_quotes WHERE tenant=? AND key=?",
                    (tenant, quote_id),
                ).fetchone()
                is not None
            )

    def register_contract(self, quote, quote_id):
        generation = quote.terms["generation"]
        unit = chain_unit_id(quote.tenant_id, quote.job_id, quote.unit_id, generation)
        job = namespaced_id(quote.tenant_id, "job", quote.job_id)
        record = (
            quote.tenant_id,
            quote.job_id,
            quote.unit_id,
            generation,
            unit,
            quote_id,
            quote.terms["quote_hash"],
            "0x" + reservation_id(job, unit, generation).hex(),
            1 if generation == 1 else 2,
        )
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                old = self.db.execute(
                    "SELECT * FROM api_unit_contracts WHERE tenant=? AND job_id=? AND unit_id=? AND generation=?",
                    record[:4],
                ).fetchone()
                if old and tuple(old) != record:
                    raise Conflict(
                        "generation already binds another immutable quote/chain unit"
                    )
                self.db.execute(
                    "INSERT OR IGNORE INTO api_unit_contracts VALUES(?,?,?,?,?,?,?,?,?)",
                    record,
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return dict(
            zip(
                (
                    "tenant_id",
                    "job_id",
                    "unit_id",
                    "generation",
                    "chain_unit_id",
                    "quote_id",
                    "quote_hash",
                    "reservation_id",
                    "derivation",
                ),
                record,
            )
        )

    def recover_admissions(self):
        """Backfill only proven completed old journal entries from retained metadata.

        Never consult a mutable external quote reader and never send a chain call.
        Missing legacy metadata remains an operator reconciliation requirement.
        """
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for tenant, payload in self.db.execute(
                    "SELECT tenant,request_payload FROM api_requests WHERE route='/v1/quotes/accept' AND response IS NOT NULL"
                ).fetchall():
                    if not payload:
                        continue
                    body = json.loads(payload)
                    row = self.db.execute(
                        "SELECT payload FROM api_quotes WHERE tenant=? AND key=?",
                        (tenant, body.get("quote_id")),
                    ).fetchone()
                    if not row:
                        continue
                    item = json.loads(row[0])
                    contract = self.db.execute(
                        "SELECT quote_hash FROM api_unit_contracts WHERE tenant=? AND job_id=? AND unit_id=? AND generation=?",
                        (
                            tenant,
                            item["job_id"],
                            item["unit_id"],
                            item["terms"]["generation"],
                        ),
                    ).fetchone()
                    if not contract or contract[0] != item["terms"]["quote_hash"]:
                        continue
                    quote = Quote(
                        tenant,
                        item["job_id"],
                        item["unit_id"],
                        item["terms"],
                        {
                            k: item.get(k)
                            for k in ("island_id", "island_hash", "submit_until")
                        },
                    )
                    event = admission_event(quote)
                    self.db.execute(
                        "INSERT OR IGNORE INTO api_admissions(event_id,payload,ready) VALUES(?,?,1)",
                        (
                            event["event_id"],
                            json.dumps(
                                event,
                                sort_keys=True,
                                separators=(",", ":"),
                                allow_nan=False,
                            ),
                        ),
                    )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def pending_admissions(self, limit=128):
        if type(limit) is not int or not 1 <= limit <= 1024:
            raise ValueError("invalid admission delivery limit")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                rows = self.db.execute(
                    "SELECT event_id,payload FROM api_admissions WHERE ready=1 AND acked=0 ORDER BY delivery_visits,rowid LIMIT ?",
                    (limit,),
                ).fetchall()
                # Rotate the batch durably before handing it to a possibly
                # crashing consumer. Delivery remains at-least-once, not leased.
                self.db.executemany(
                    "UPDATE api_admissions SET delivery_visits=delivery_visits+1 WHERE event_id=?",
                    [(row[0],) for row in rows],
                )
                result = [
                    {"event_id": row[0], "payload": json.loads(row[1])} for row in rows
                ]
                self.db.execute("COMMIT")
                return result
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def note_admission_retry(self, event_id):
        with self.lock:
            self.db.execute(
                "UPDATE api_admissions SET delivery_visits=delivery_visits+1 WHERE event_id=? AND acked=0",
                (event_id,),
            )

    def acknowledge_admission(self, event_id):
        with self.lock:
            self.db.execute(
                "UPDATE api_admissions SET acked=1 WHERE event_id=? AND ready=1",
                (event_id,),
            )

    def admit_contract(
        self, quote, quote_id, key, body, validate, action, reconcile, event_payload
    ):
        """Claim one logical unit before external reads; unknown sends never retry.

        No API lock is held across chain/control calls. A checking claim may be
        replaced only by its exact request; its token fences stale validators.
        """
        import uuid

        if not isinstance(key, str) or not key.strip():
            raise ValueError("client_request_id required")
        payload = json.dumps(
            body, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        fingerprint = hashlib.sha256(payload.encode()).hexdigest()
        scope = (quote.tenant_id, quote.job_id, quote.unit_id)
        generation = quote.terms["generation"]
        unit = chain_unit_id(*scope, generation)
        record = (
            *scope,
            generation,
            unit,
            quote_id,
            quote.terms["quote_hash"],
            event_payload["reservation_id"],
            1 if generation == 1 else 2,
        )
        legacy = self.legacy_contracts(*scope)
        route = "/v1/quotes/accept"
        token = uuid.uuid4().hex
        existing = False
        checked_history = None
        recovery_only = False

        def transaction(fn):
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    result = fn()
                    self.db.execute("COMMIT")
                    return result
                except BaseException:
                    self.db.execute("ROLLBACK")
                    raise

        def claim():
            nonlocal existing, checked_history, token, recovery_only
            old = self.db.execute(
                "SELECT fingerprint,response FROM api_requests WHERE tenant=? AND route=? AND key=?",
                (scope[0], route, key),
            ).fetchone()
            if old and old[0] != fingerprint:
                raise Conflict("idempotency key has different payload")
            if old and old[1] is not None:
                return json.loads(old[1])
            recovery_only = old is not None
            identity = self.db.execute(
                "SELECT fingerprint,token,phase FROM api_request_claims WHERE tenant=? AND route=? AND key=?",
                (scope[0], route, key),
            ).fetchone()
            if identity and identity[0] != fingerprint:
                raise Conflict("idempotency key has different payload")
            if identity and identity[2] == "broadcast_intent":
                # A retry only reconciles; it must not revoke the in-flight
                # sender's right to durably record its exact response.
                token = identity[1]
                recovery_only = True
            self.db.execute(
                "INSERT OR REPLACE INTO api_request_claims VALUES(?,?,?,?,?,?)",
                (
                    scope[0],
                    route,
                    key,
                    fingerprint,
                    token,
                    "broadcast_intent" if recovery_only else "checking",
                ),
            )
            rows = list(
                self.db.execute(
                    "SELECT * FROM api_unit_contracts WHERE tenant=? AND job_id=? AND unit_id=?",
                    scope,
                )
            )
            checked_history = sorted(rows)
            same = next((r for r in rows if r[3] == generation), None)
            if same and tuple(same) != record:
                raise Conflict(
                    "generation already binds another immutable quote/chain unit"
                )
            existing = same is not None
            current = self.db.execute(
                "SELECT token,request_key,fingerprint,phase FROM api_admission_claims WHERE tenant=? AND job_id=? AND unit_id=?",
                scope,
            ).fetchone()
            if current and current[3] in ("checking", "broadcast_intent"):
                if current[1] != key or current[2] != fingerprint:
                    raise Conflict("logical unit has an unresolved admission")
                if current[3] == "broadcast_intent":
                    existing = True
                    return None
            maximum = max(
                [r[3] for r in rows]
                + [r["generation"] for r in legacy if r["requested"]]
                + [0]
            )
            if not existing and generation <= maximum:
                raise Conflict("generation must exceed all adopted generations")
            # Legacy pending intents must also fence new admissions.
            for pending in self.db.execute(
                "SELECT request_payload FROM api_requests WHERE tenant=? AND route=? AND response IS NULL",
                (scope[0], route),
            ):
                if (
                    pending[0]
                    and json.loads(pending[0]).get("quote_id") in {r[5] for r in rows}
                    and not existing
                ):
                    raise Conflict("logical unit has an unresolved legacy admission")
            if existing:
                return None  # Read-only adopted replay never changes the logical claim.
            self.db.execute(
                "INSERT OR REPLACE INTO api_admission_claims VALUES(?,?,?,?,?,?,?)",
                (*scope, token, key, fingerprint, "checking"),
            )
            return None

        def reject_owned_claims():
            self.db.execute(
                "UPDATE api_admission_claims SET phase='rejected' WHERE tenant=? AND job_id=? AND unit_id=? AND token=? AND phase='checking'",
                (*scope, token),
            )
            self.db.execute(
                "UPDATE api_request_claims SET phase='rejected' WHERE tenant=? AND route=? AND key=? AND token=? AND phase='checking'",
                (scope[0], route, key, token),
            )

        cached = transaction(claim)
        if cached is not None:
            return cached
        if not existing:
            try:
                validate()
            except BaseException:
                transaction(reject_owned_claims)
                raise

        def register():
            identity = self.db.execute(
                "SELECT fingerprint,token FROM api_request_claims WHERE tenant=? AND route=? AND key=?",
                (scope[0], route, key),
            ).fetchone()
            if identity != (fingerprint, token):
                raise Conflict("idempotency request ownership superseded")
            request = self.db.execute(
                "SELECT fingerprint,response FROM api_requests WHERE tenant=? AND route=? AND key=?",
                (scope[0], route, key),
            ).fetchone()
            if request and request[0] != fingerprint:
                raise Conflict("idempotency key has different payload")
            if request and request[1] is not None:
                # A matching concurrent completion is authoritative. Our
                # unregistered logical intent must not remain wedged.
                reject_owned_claims()
                self.db.execute(
                    "UPDATE api_request_claims SET phase='complete' WHERE tenant=? AND route=? AND key=? AND fingerprint=? AND token=?",
                    (scope[0], route, key, fingerprint, token),
                )
                return json.loads(request[1])
            if not existing:
                current = self.db.execute(
                    "SELECT token,phase FROM api_admission_claims WHERE tenant=? AND job_id=? AND unit_id=?",
                    scope,
                ).fetchone()
                if current != (token, "checking"):
                    raise Conflict("admission validation superseded")
                current_history = sorted(
                    self.db.execute(
                        "SELECT * FROM api_unit_contracts WHERE tenant=? AND job_id=? AND unit_id=?",
                        scope,
                    ).fetchall()
                )
                if current_history != checked_history:
                    raise Conflict(
                        "adopted history changed during admission validation"
                    )
                self.db.execute(
                    "INSERT INTO api_unit_contracts VALUES(?,?,?,?,?,?,?,?,?)", record
                )
            retained = {
                "tenant_id": quote.tenant_id,
                "job_id": quote.job_id,
                "unit_id": quote.unit_id,
                "quote_id": quote_id,
                "terms": quote.terms,
                **(quote.execution or {}),
            }
            retained_json = json.dumps(
                retained, sort_keys=True, separators=(",", ":"), allow_nan=False
            )
            prior_quote = self.db.execute(
                "SELECT payload FROM api_quotes WHERE tenant=? AND key=?",
                (scope[0], quote_id),
            ).fetchone()
            if prior_quote and any(
                json.loads(prior_quote[0]).get(k) != v for k, v in retained.items()
            ):
                raise Conflict("immutable quote metadata changed")
            self.db.execute(
                "INSERT OR IGNORE INTO api_quotes VALUES(?,?,?)",
                (scope[0], quote_id, retained_json),
            )
            if request is None:
                self.db.execute(
                    "INSERT INTO api_requests VALUES(?,?,?,?,NULL,?)",
                    (scope[0], route, key, fingerprint, payload),
                )
            encoded = json.dumps(
                event_payload, sort_keys=True, separators=(",", ":"), allow_nan=False
            )
            old = self.db.execute(
                "SELECT payload FROM api_admissions WHERE event_id=?",
                (event_payload["event_id"],),
            ).fetchone()
            if old and old[0] != encoded:
                raise Conflict("immutable admission metadata changed")
            self.db.execute(
                "INSERT OR IGNORE INTO api_admissions(event_id,payload) VALUES(?,?)",
                (event_payload["event_id"], encoded),
            )
            if not existing:
                self.db.execute(
                    "UPDATE api_admission_claims SET phase='broadcast_intent' WHERE tenant=? AND job_id=? AND unit_id=? AND token=?",
                    (*scope, token),
                )

            self.db.execute(
                "UPDATE api_request_claims SET phase='broadcast_intent' WHERE tenant=? AND route=? AND key=? AND fingerprint=? AND token=?",
                (scope[0], route, key, fingerprint, token),
            )

        try:
            registered_response = transaction(register)
        except BaseException:
            transaction(reject_owned_claims)
            raise
        if registered_response is not None:
            return registered_response
        result = reconcile() if existing or recovery_only else action()
        if result is None:
            raise Conflict(
                "mutation outcome unknown; no exact finalized match; no rebroadcast"
            )

        def complete():
            request = self.db.execute(
                "SELECT fingerprint,response FROM api_requests WHERE tenant=? AND route=? AND key=?",
                (scope[0], route, key),
            ).fetchone()
            if not request or request[0] != fingerprint:
                raise Conflict("idempotency request binding changed")
            if request[1] is not None:
                return json.loads(request[1])
            identity = self.db.execute(
                "SELECT fingerprint,token FROM api_request_claims WHERE tenant=? AND route=? AND key=?",
                (scope[0], route, key),
            ).fetchone()
            if identity != (fingerprint, token):
                raise Conflict(
                    "idempotency request ownership superseded; reconcile before retry"
                )
            changed = self.db.execute(
                "UPDATE api_requests SET response=? WHERE tenant=? AND route=? AND key=? AND fingerprint=? AND response IS NULL",
                (
                    json.dumps(result, sort_keys=True, allow_nan=False),
                    scope[0],
                    route,
                    key,
                    fingerprint,
                ),
            ).rowcount
            if changed != 1:
                raise Conflict("idempotency completion superseded")
            self.db.execute(
                "UPDATE api_request_claims SET phase='complete' WHERE tenant=? AND route=? AND key=? AND token=?",
                (scope[0], route, key, token),
            )
            self.db.execute(
                "UPDATE api_admissions SET ready=1 WHERE event_id=?",
                (event_payload["event_id"],),
            )
            self.db.execute(
                "UPDATE api_admission_claims SET phase='complete' WHERE tenant=? AND job_id=? AND unit_id=? AND request_key=? AND fingerprint=?",
                (*scope, key, fingerprint),
            )

            return result

        return transaction(complete)

    def contracts(self, tenant, job_id, unit_id=None):
        query = "SELECT * FROM api_unit_contracts WHERE tenant=? AND job_id=?"
        params = [tenant, job_id]
        if unit_id is not None:
            query += " AND unit_id=?"
            params.append(unit_id)
        columns = (
            "tenant_id",
            "job_id",
            "unit_id",
            "generation",
            "chain_unit_id",
            "quote_id",
            "quote_hash",
            "reservation_id",
            "derivation",
        )
        with self.lock:
            return [
                dict(zip(columns, row))
                for row in self.db.execute(
                    query + " ORDER BY unit_id,generation", params
                )
            ]

    def retain_quote(self, item):
        """Retain immutable adopted quote bindings across operator-file changes."""
        payload = json.dumps(
            item, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                old = self.db.execute(
                    "SELECT payload FROM api_quotes WHERE tenant=? AND key=?",
                    (item["tenant_id"], item["quote_id"]),
                ).fetchone()
                if old and old[0] != payload:
                    raise Conflict("immutable quote metadata changed")
                self.db.execute(
                    "INSERT OR IGNORE INTO api_quotes VALUES(?,?,?)",
                    (item["tenant_id"], item["quote_id"], payload),
                )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def retained_quotes(self):
        with self.lock:
            return [
                json.loads(row[0])
                for row in self.db.execute(
                    "SELECT payload FROM api_quotes ORDER BY tenant,key"
                )
            ]

    def retained_quote(self, tenant, quote_id):
        with self.lock:
            row = self.db.execute(
                "SELECT payload FROM api_quotes WHERE tenant=? AND key=?",
                (tenant, quote_id),
            ).fetchone()
        return json.loads(row[0]) if row is not None else None

    @staticmethod
    def _tenant_scope(tenant, subject=None):
        if subject is None:
            return tenant
        return json.dumps([tenant, subject], separators=(",", ":"), ensure_ascii=True)

    def close(self):
        self.db.close()

    def cached_response(self, tenant, route, key, body, *, subject=None):
        scope = self._tenant_scope(tenant, subject)
        payload = json.dumps(
            body, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        fingerprint = hashlib.sha256(payload.encode()).hexdigest()
        with self.lock:
            row = self.db.execute(
                "SELECT fingerprint,response FROM api_requests WHERE tenant=? AND route=? AND key=?",
                (scope, route, key),
            ).fetchone()
        if row is None:
            return None
        if row[0] != fingerprint:
            raise Conflict("idempotency key has different payload")
        return json.loads(row[1]) if row[1] is not None else None

    def request_for_reconciliation(self, tenant, route, key, *, subject=None):
        with self.lock:
            row = None
            if subject is not None:
                row = self.db.execute(
                    "SELECT request_payload FROM api_requests WHERE tenant=? AND route=? AND key=?",
                    (self._tenant_scope(tenant, subject), route, key),
                ).fetchone()
            if row is None:
                row = self.db.execute(
                    "SELECT request_payload FROM api_requests WHERE tenant=? AND route=? AND key=?",
                    (tenant, route, key),
                ).fetchone()
            if row is None and subject is None:
                matches = []
                for stored_tenant, request_payload in self.db.execute(
                    "SELECT tenant,request_payload FROM api_requests WHERE route=? AND key=?",
                    (route, key),
                ):
                    if request_payload is None:
                        continue
                    try:
                        parsed = json.loads(stored_tenant)
                    except ValueError:
                        continue
                    if (
                        isinstance(parsed, list)
                        and len(parsed) == 2
                        and parsed[0] == tenant
                    ):
                        matches.append(request_payload)
                if len(matches) == 1:
                    row = (matches[0],)
        if not row or row[0] is None:
            raise KeyError("no durable original request; manual investigation required")
        return json.loads(row[0])

    def execute(
        self, tenant, route, key, body, action, reconcile=None, *, subject=None
    ):
        if not isinstance(key, str) or not key.strip():
            raise ValueError("client_request_id required")
        scope = self._tenant_scope(tenant, subject)
        payload = json.dumps(
            body, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        fingerprint = hashlib.sha256(payload.encode()).hexdigest()
        pending = False
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                old = self.db.execute(
                    "SELECT fingerprint,response FROM api_requests WHERE tenant=? AND route=? AND key=?",
                    (scope, route, key),
                ).fetchone()
                if old:
                    if old[0] != fingerprint:
                        raise Conflict("idempotency key has different payload")
                    pending = old[1] is None
                    result = None if pending else json.loads(old[1])
                else:
                    self.db.execute(
                        "INSERT INTO api_requests(tenant,route,key,fingerprint,response,request_payload) VALUES(?,?,?,?,NULL,?)",
                        (scope, route, key, fingerprint, payload),
                    )
                    result = None
                self.db.execute("COMMIT")
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise
        if result is not None:
            return result
        if pending:
            result = reconcile() if reconcile else None
            if result is None:
                raise Conflict(
                    "mutation outcome unknown; no exact finalized match; no rebroadcast"
                )
        else:
            result = action()
        encoded = json.dumps(result, sort_keys=True, allow_nan=False)
        with self.lock:
            self.db.execute(
                "UPDATE api_requests SET response=? WHERE tenant=? AND route=? AND key=? AND response IS NULL",
                (encoded, scope, route, key),
            )
        return result


class ComputeAPI:
    def __init__(
        self,
        *,
        control,
        authenticate,
        settlement_for,
        quote_reader,
        journal,
        genesis_hash=None,
        signature_verifier=None,
        trusted_proxy_headers=False,
        strict_receipt_validation=None,
    ):
        self.control = control
        self.authenticate = authenticate
        self.settlement_for = settlement_for
        self.quote_reader = quote_reader
        self.journal = journal
        self.genesis_hash = (
            None
            if genesis_hash is None
            else fixed_bytes(genesis_hash, 32, "genesis_hash")
        )
        self.signature_verifier = signature_verifier
        self.trusted_proxy_headers = bool(trusted_proxy_headers)
        self.strict_receipt_validation = (
            bool(self.genesis_hash is not None or self.signature_verifier is not None)
            if strict_receipt_validation is None
            else bool(strict_receipt_validation)
        )

    def flush_admissions(self):
        self.journal.recover_admissions()
        receiver = getattr(self.control, "receive_admission", None)
        if receiver is None:
            return
        for event in self.journal.pending_admissions():
            try:
                receiver(event["event_id"], event["payload"])
                self.journal.acknowledge_admission(event["event_id"])
            except Exception:
                self.journal.note_admission_retry(event["event_id"])
                # Delivery is independent of the already committed chain intent.
                # The durable bounded pump retries without rebroadcasting.
                continue

    def _job(self, principal, public_id):
        internal = namespaced_id(principal.tenant_id, "job", public_id)
        job = self.control.get_job(internal)
        if job["tenant"] != principal.tenant_id:
            raise PermissionError("tenant mismatch")
        return internal, job

    @staticmethod
    def _finalized_job(chain, job_id, units=(), require_customer=True):
        snapshot = chain.snapshot(job_id, units)
        ledger = snapshot.get("ledger")
        if snapshot.get("finalized") is not True or not ledger:
            return None
        if require_customer and not chain.is_customer(ledger):
            raise PermissionError(
                "finalized job customer differs from authorized wallet"
            )
        return snapshot

    @staticmethod
    def _reconciled_submission(snapshot):
        return {
            "transaction_hash": None,
            "finalized": True,
            "reconciled": True,
            "block_hash": snapshot["block_hash"],
        }

    def handle(self, method, path, headers, body=None):
        """Return (HTTP status, JSON object); all ports are explicitly injected."""
        try:
            principal = self.authenticate(headers)
            if not isinstance(principal, Principal):
                return 401, {"error": "authentication required"}
            principal.require("compute:read" if method == "GET" else "compute:write")
            body = {} if body is None else body
            if not isinstance(body, dict):
                raise ValueError("JSON object required")
            chain = self.settlement_for(principal)
            parts = path.strip("/").split("/")
            if method == "POST" and path == "/v1/jobs":
                spec = JobSpec.from_dict(body["spec"])
                if spec.tenant_id != principal.tenant_id:
                    raise PermissionError("tenant mismatch")
                internal = namespaced_id(principal.tenant_id, "job", spec.job_id)
                bound_spec = replace(spec, job_id=internal)

                def create():
                    self.control.submit_job(bound_spec, body["client_request_id"])
                    spec_hash = "0x" + bound_spec.spec_hash.removeprefix("sha256:")
                    tx = chain.create_job(
                        internal, spec_hash, bound_spec.budget_raw
                    ).to_dict()
                    return {
                        "job_id": spec.job_id,
                        "chain_job_id": internal,
                        "finalized": False,
                        "funding_submission": tx,
                    }

                def reconcile_create():
                    observed = self._finalized_job(chain, internal)
                    if observed is None:
                        return None
                    ledger = observed["ledger"]
                    if (
                        fixed_bytes(ledger["spec_hash"], 32, "spec_hash")
                        != bytes.fromhex(bound_spec.spec_hash[7:])
                        or ledger["deposited"] != bound_spec.budget_raw
                    ):
                        raise Conflict(
                            "finalized job differs from immutable create request"
                        )
                    self.control.submit_job(bound_spec, body["client_request_id"])
                    return {
                        "job_id": spec.job_id,
                        "chain_job_id": internal,
                        "finalized": True,
                        "funding_submission": self._reconciled_submission(observed),
                    }

                return 202, self.journal.execute(
                    principal.tenant_id,
                    path,
                    body["client_request_id"],
                    body,
                    create,
                    reconcile_create,
                    subject=principal.subject,
                )
            if len(parts) >= 3 and parts[:2] == ["v1", "jobs"]:
                job_id, job = self._job(principal, parts[2])
                if len(parts) == 3 and method == "GET":
                    contracts = self.journal.contracts(principal.tenant_id, parts[2])
                    legacy = self.journal.legacy_contracts(
                        principal.tenant_id, parts[2]
                    )
                    keys = {r["chain_unit_id"] for r in contracts + legacy}
                    # Gen1 existed before the registry; keep its chain history
                    # visible even when an old quote book needs operator repair.
                    keys.update(
                        chain_unit_id(principal.tenant_id, parts[2], u["unit_id"], 1)
                        for u in job["units"]
                    )
                    snapshot = chain.snapshot(job_id, sorted(keys))
                    units = []
                    for local in job["units"]:
                        auth = json.loads(local["auth"]) if local.get("auth") else None
                        current = next(
                            (
                                r
                                for r in contracts
                                if auth
                                and r["reservation_id"] == auth["reservation_id"]
                                and r["generation"] == auth["generation"]
                            ),
                            None,
                        )
                        units.append(
                            {
                                **local,
                                "current_contract": current,
                                "contract_history": [
                                    r
                                    for r in contracts
                                    if r["unit_id"] == local["unit_id"]
                                ],
                            }
                        )
                    return 200, {
                        "job_id": parts[2],
                        "state": job["state"],
                        "units": units,
                        "contracts": contracts,
                        "legacy_quotes": legacy,
                        "settlement": snapshot,
                    }
                if len(parts) == 4 and parts[3] == "cancel" and method == "POST":

                    def cancel():
                        self.control.cancel_job(job_id)
                        tx = chain.cancel(job_id).to_dict()
                        observed = chain.snapshot(job_id)
                        ledger = observed.get("ledger")
                        return {
                            "state": "draining",
                            "submission": tx,
                            "refundable_raw": ledger.get("available")
                            if ledger
                            else None,
                            "settlement": observed,
                        }

                    def reconcile_cancel():
                        observed = self._finalized_job(chain, job_id)
                        if (
                            observed is None
                            or observed["ledger"].get("cancelled") is not True
                        ):
                            return None
                        self.control.cancel_job(job_id)
                        return {
                            "state": "draining",
                            "submission": self._reconciled_submission(observed),
                            "refundable_raw": observed["ledger"]["available"],
                            "settlement": observed,
                        }

                    return 200, self.journal.execute(
                        principal.tenant_id,
                        path,
                        body["client_request_id"],
                        body,
                        cancel,
                        reconcile_cancel,
                        subject=principal.subject,
                    )
            if method == "POST" and path == "/v1/quotes/accept":
                job_id, job = self._job(principal, body["job_id"])
                cached = self.journal.cached_response(
                    principal.tenant_id, path, body["client_request_id"], body
                )
                if cached is not None:
                    self.flush_admissions()
                    return 202, cached
                retained = next(
                    (
                        item
                        for item in self.journal.retained_quotes()
                        if item["tenant_id"] == principal.tenant_id
                        and item["quote_id"] == body["quote_id"]
                    ),
                    None,
                )
                quote = (
                    Quote(
                        retained["tenant_id"],
                        retained["job_id"],
                        retained["unit_id"],
                        retained["terms"],
                        {
                            k: retained.get(k)
                            for k in ("island_id", "island_hash", "submit_until")
                        }
                        if any(
                            k in retained
                            for k in ("island_id", "island_hash", "submit_until")
                        )
                        else None,
                    )
                    if retained
                    else self.quote_reader(principal.tenant_id, body["quote_id"])
                )
                if not isinstance(quote, Quote) or (quote.tenant_id, quote.job_id) != (
                    principal.tenant_id,
                    body["job_id"],
                ):
                    raise PermissionError("quote binding mismatch")
                if quote.unit_id not in {unit["unit_id"] for unit in job["units"]}:
                    raise PermissionError("quote unit not in job")
                generation = quote.terms["generation"]
                unit_id = chain_unit_id(
                    principal.tenant_id, quote.job_id, quote.unit_id, generation
                )
                if generation > 1 and self.journal.is_legacy_quote(
                    principal.tenant_id, body["quote_id"]
                ):
                    raise Conflict(
                        "pre-v2 generation>1 quote is quarantined; reconcile legacy key and regenerate quote, never reinterpret journal"
                    )

                def validate_admission():
                    _, fresh_job = self._job(principal, body["job_id"])
                    known = self.journal.contracts(
                        principal.tenant_id, quote.job_id, quote.unit_id
                    )
                    previous = list(known) + [
                        r
                        for r in self.journal.legacy_contracts(
                            principal.tenant_id, quote.job_id, quote.unit_id
                        )
                        if r["requested"]
                        and not any(k["quote_id"] == r["quote_id"] for k in known)
                    ]
                    local = next(
                        u for u in fresh_job["units"] if u["unit_id"] == quote.unit_id
                    )
                    auth = json.loads(local["auth"]) if local.get("auth") else None
                    if local.get("output"):
                        raise Conflict(
                            "submitted fixed-price output cannot be rerun under this logical unit"
                        )
                    if auth:
                        raise Conflict(
                            "control authorization must drain before a different binding"
                        )
                    if previous:
                        observed = self._finalized_job(
                            chain, job_id, [r["chain_unit_id"] for r in previous]
                        )
                        if observed is None:
                            raise Conflict("prior generation finality unavailable")
                        for prior in previous:
                            value = observed.get("units", {}).get(
                                prior["chain_unit_id"]
                            )
                            if (
                                not value
                                or value.get("state") not in ("Paid", "Refunded")
                                or value["terms"]["generation"] != prior["generation"]
                                or value["terms"]["quote_hash"] != prior["quote_hash"]
                            ):
                                raise Conflict(
                                    "prior binding retains or may retain payment rights"
                                )

                def reserve():
                    return {
                        "submission": chain.reserve(
                            job_id, unit_id, quote.terms
                        ).to_dict(),
                        "provider_acceptance_required": True,
                        "role_approvals_required": True,
                        "chain_unit_id": unit_id,
                        "generation": generation,
                    }

                def reconcile_reserve():
                    from .compute_protocol import contract_scale_bytes

                    observed = self._finalized_job(chain, job_id, [unit_id])
                    if observed is None:
                        return None
                    unit = observed.get("units", {}).get(unit_id)
                    if not unit:
                        return None
                    actual = dict(unit["terms"])
                    if isinstance(actual.get("signing_key"), list):
                        actual["signing_key"] = bytes(actual["signing_key"])
                    if contract_scale_bytes(actual) != contract_scale_bytes(
                        quote.terms
                    ):
                        raise Conflict(
                            "finalized reservation differs from exact adopted quote"
                        )
                    return {
                        "submission": self._reconciled_submission(observed),
                        "provider_acceptance_required": unit["state"] == "Offered",
                        "role_approvals_required": unit["state"] == "Offered",
                        "chain_unit_id": unit_id,
                        "generation": generation,
                    }

                event = admission_event(quote)
                result = self.journal.admit_contract(
                    quote,
                    body["quote_id"],
                    body["client_request_id"],
                    body,
                    validate_admission,
                    reserve,
                    reconcile_reserve,
                    event,
                )
                self.flush_admissions()
                return 202, result
            if method == "POST" and path == "/v1/receipts":
                job_id, job = self._job(principal, body["job_id"])
                receipt = ComputeReceipt.from_dict(body["receipt"])
                if receipt.job_id != fixed_bytes(job_id, 32, "job_id"):
                    raise PermissionError("receipt job binding mismatch")
                if receipt.usage_counter != 0:
                    raise ValueError("fixed-price v1 requires usage_counter=0")
                if self.genesis_hash is not None and receipt.genesis_hash != self.genesis_hash:
                    raise ValueError("receipt genesis_hash mismatch")
                contracts = self.journal.contracts(principal.tenant_id, body["job_id"])
                match = [
                    r
                    for r in contracts
                    if fixed_bytes(r["chain_unit_id"], 32, "chain unit")
                    == receipt.unit_id
                    and r["generation"] == receipt.generation
                    and fixed_bytes(r["quote_hash"], 32, "quote hash")
                    == receipt.quote_hash
                    and fixed_bytes(r["reservation_id"], 32, "reservation")
                    == receipt.reservation_id
                ]
                if len(match) != 1 or match[0]["unit_id"] not in {
                    u["unit_id"] for u in job["units"]
                }:
                    raise PermissionError(
                        "receipt does not belong to a registered immutable generation"
                    )
                signature = fixed_bytes(body["provider_signature"], 64, "signature")
                # Validate contract terms and sr25519 signature BEFORE touching
                # IdempotencyJournal so forged/invalid inputs never poison receipt_id.
                retained = self.journal.retained_quote(
                    principal.tenant_id, match[0]["quote_id"]
                )
                if self.strict_receipt_validation and retained is not None:
                    terms = retained.get("terms") or {}
                    if "price" in terms and receipt.charge_raw != terms["price"]:
                        raise ValueError("receipt charge_raw does not match contract price")
                    if "signing_key" in terms:
                        raw_key = terms["signing_key"]
                        expected_key = fixed_bytes(
                            bytes(raw_key) if isinstance(raw_key, list) else raw_key,
                            32,
                            "signing_key",
                        )
                        if receipt.provider_key != expected_key:
                            raise PermissionError(
                                "receipt provider_key differs from contract signing_key"
                            )
                if self.signature_verifier is not None:
                    if not receipt.verify_signature(signature, self.signature_verifier):
                        raise PermissionError("invalid provider receipt signature")

                def submit():
                    return {
                        "receipt_id": receipt.receipt_id,
                        "submission": chain.submit_receipt(
                            receipt, signature
                        ).to_dict(),
                    }

                def reconcile_receipt():
                    unit_id = "0x" + receipt.unit_id.hex()
                    observed = self._finalized_job(
                        chain, job_id, [unit_id], require_customer=False
                    )
                    if observed is None:
                        return None
                    unit = observed.get("units", {}).get(unit_id)
                    if not unit or unit.get("receipt_hash") != receipt.receipt_id:
                        return None
                    return {
                        "receipt_id": receipt.receipt_id,
                        "submission": self._reconciled_submission(observed),
                    }

                return 202, self.journal.execute(
                    principal.tenant_id,
                    path,
                    receipt.receipt_id,
                    body,
                    submit,
                    reconcile_receipt,
                    subject=principal.subject,
                )
            return 404, {"error": "route not found"}
        except PermissionError:
            return 403, {"error": "caller not authorized"}
        except KeyError:
            return 404, {"error": "resource or required field missing"}
        except Conflict as error:
            return 409, {"error": str(error)}
        except (ValueError, TypeError) as error:
            return 400, {"error": str(error)}
        except Exception:
            return 503, {"error": "dependency unavailable; reconcile before retry"}

    def __call__(self, environ, start_response):
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
            if not 0 <= length <= 1_048_576:
                raise ValueError("request too large")
            raw = environ["wsgi.input"].read(length)
            body = json.loads(raw) if raw else None
            headers = {
                key[5:].replace("_", "-").lower(): value
                for key, value in environ.items()
                if key.startswith("HTTP_")
                and (
                    self.trusted_proxy_headers
                    or key.upper() != "HTTP_TLS_PEER_SHA256"
                )
            }
            status, response = self.handle(
                environ["REQUEST_METHOD"], environ["PATH_INFO"], headers, body
            )
        except (ValueError, UnicodeError):
            status, response = 400, {"error": "invalid JSON request"}
        payload = json.dumps(response, allow_nan=False).encode()
        reasons = {
            200: "OK",
            202: "Accepted",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            409: "Conflict",
            503: "Service Unavailable",
        }
        start_response(
            f"{status} {reasons[status]}",
            [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(payload))),
            ],
        )
        return [payload]


def serve_mtls(
    api,
    *,
    host,
    port,
    cert_file,
    key_file,
    ca_file,
    max_concurrency=16,
    request_timeout=15.0,
):
    """Bounded private pilot HTTPS server. Auth uses only verified TLS peers.

    Bounded concurrent threads, backlog 8, total request deadline, 1MiB bodies,
    2MiB responses. Caller headers never enter the authentication callback.
    No access-body logs.
    """
    import ssl
    from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

    if type(max_concurrency) is not int or not 1 <= max_concurrency <= 256:
        raise ValueError("max_concurrency must be an integer in [1, 256]")
    if (
        isinstance(request_timeout, bool)
        or not isinstance(request_timeout, (int, float))
        or request_timeout <= 0
    ):
        raise ValueError("positive request_timeout required")
    read_chunk = 65536

    class Handler(BaseHTTPRequestHandler):
        def _remaining_timeout(self):
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request deadline exceeded")
            return remaining

        def setup(self):
            self._deadline = time.monotonic() + float(request_timeout)
            self.request.settimeout(self._remaining_timeout())
            self.request.do_handshake()
            super().setup()

        def log_message(self, *args):
            pass

        def do_GET(self):
            self._dispatch()

        def do_POST(self):
            self._dispatch()

        def _dispatch(self):
            try:
                self.connection.settimeout(self._remaining_timeout())
                if (
                    self.headers.get("Transfer-Encoding")
                    or sum(len(k) + len(v) for k, v in self.headers.items()) > 16384
                ):
                    raise ValueError("excessive headers")
                lengths = self.headers.get_all("Content-Length") or []
                if len(lengths) > 1:
                    raise ValueError("duplicate Content-Length")
                size = int(lengths[0]) if lengths else 0
                limit = (
                    api.request_limit(self.path)
                    if hasattr(api, "request_limit")
                    else 1_048_576
                )
                if not 0 <= size <= limit:
                    raise ValueError("body too large")
                chunks = []
                remaining = size
                while remaining:
                    self.connection.settimeout(self._remaining_timeout())
                    part = self.rfile.read(min(read_chunk, remaining))
                    if not part:
                        raise ValueError("incomplete body")
                    chunks.append(part)
                    remaining -= len(part)
                raw = b"".join(chunks)
                if len(raw) != size:
                    raise ValueError("incomplete body")
                body = json.loads(raw) if raw else None
                cert = self.connection.getpeercert(binary_form=True)
                if not cert:
                    status, result = (
                        401,
                        {"error": "verified client certificate required"},
                    )
                else:
                    status, result = api.handle(
                        self.command,
                        self.path,
                        {"tls-peer-sha256": hashlib.sha256(cert).hexdigest()},
                        body,
                    )
                payload = json.dumps(result, allow_nan=False).encode()
                if len(payload) > 2_097_152:
                    status, payload = (
                        503,
                        b'{"error":"response exceeds pilot service limit"}',
                    )
            except TimeoutError:
                self.close_connection = True
                return
            except (ValueError, UnicodeError):
                status, payload = 400, b'{"error":"invalid request"}'
            except Exception:
                status, payload = (
                    503,
                    b'{"error":"dependency unavailable; reconcile before retry"}',
                )
            try:
                self.connection.settimeout(self._remaining_timeout())
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
            except (OSError, TimeoutError):
                pass
            self.close_connection = True

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    context.load_cert_chain(cert_file, key_file)
    context.load_verify_locations(cafile=ca_file)
    context.verify_mode = ssl.CERT_REQUIRED

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 8

        def __init__(self, server_address, handler_cls):
            self._slots = threading.BoundedSemaphore(max_concurrency)
            super().__init__(server_address, handler_cls)

        def get_request(self):
            sock, address = super().get_request()
            sock.settimeout(float(request_timeout))
            try:
                return (
                    context.wrap_socket(
                        sock, server_side=True, do_handshake_on_connect=False
                    ),
                    address,
                )
            except BaseException:
                sock.close()
                raise

        def process_request(self, request, client_address):
            if not self._slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._slots.release()

        def handle_error(self, request, client_address):
            pass

    return Server((host, port), Handler)


def configured_api(config):
    """Actual RPC/wallet/control ports; immutable operator-provisioned quotes.

    Owner-only wallet files, one custodial pilot wallet per certificate principal.
    Quote IDs equal the canonical hash; changed terms cannot reuse an accepted ID.
    PostgreSQL is optional; SQLite is for single-process local reference use.
    """
    import time
    from pathlib import Path
    from flchain_fl._substrate import SubstrateInterface, Keypair
    from .compute.control import SQLiteControlPlane
    from .compute_chain import (
        ComputeSettlementClient,
        AuthorizationBinding,
        FinalizedAuthorizationReader,
    )
    from .compute_protocol import canonical_quote_hash, verify_sr25519
    from .compute_rpc import enable_read_reconnect

    def secret(path):
        import os, stat

        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as source:
            info = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise ValueError(
                    "wallet/DSN files must be owned by service user and owner-only regular files"
                )
            return source.read().strip()

    substrate = enable_read_reconnect(SubstrateInterface(url=config["rpc_url"]))
    genesis = substrate.get_block_hash(0)
    if fixed_bytes(genesis, 32, "genesis") != fixed_bytes(
        config["genesis_hash"], 32, "configured genesis"
    ):
        raise ValueError("RPC genesis differs from configured network")
    from .chain_client import SubstrateRPCClient

    version = substrate.get_block_runtime_version(substrate.get_chain_finalised_head())[
        "specVersion"
    ]
    if (
        not SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION
        <= version
        <= SubstrateRPCClient.MAX_SUPPORTED_SPEC_VERSION
    ):
        raise ValueError("unsupported runtime spec version")
    identities = {}
    wallets = {}
    for identity in config["identities"]:
        fingerprint = identity["certificate_sha256"].lower()
        if (
            len(fingerprint) != 64
            or any(c not in "0123456789abcdef" for c in fingerprint)
            or fingerprint in identities
        ):
            raise ValueError("invalid or duplicate certificate fingerprint")
        principal = Principal(
            identity["tenant_id"],
            identity["subject"],
            frozenset(identity["permissions"]),
        )
        if principal.subject in wallets:
            raise ValueError("wallet subjects must be unique")
        wallets[principal.subject] = ComputeSettlementClient(
            substrate, Keypair.create_from_uri(secret(identity["key_uri_file"]))
        )
        identities[fingerprint] = principal
    journal = IdempotencyJournal(config["journal_db"])
    provisioned = json.loads(Path(config["quotes_file"]).read_text())
    for item in provisioned:
        job = namespaced_id(item["tenant_id"], "job", item["job_id"])
        unit = chain_unit_id(
            item["tenant_id"],
            item["job_id"],
            item["unit_id"],
            item["terms"]["generation"],
        )
        expected = canonical_quote_hash(genesis, job, unit, item["terms"])
        legacy = (
            journal.is_legacy_quote(item["tenant_id"], item["quote_id"])
            and item["terms"]["generation"] > 1
        )
        if legacy:
            expected = canonical_quote_hash(
                genesis,
                job,
                namespaced_id(item["tenant_id"], "unit", item["unit_id"]),
                item["terms"],
            )
        if item["quote_id"] != expected or item["terms"]["quote_hash"] != expected:
            raise ValueError(
                "quote differs from immutable network-bound canonical hash"
            )
        journal.retain_quote(item)
    indexed = {}
    for item in journal.retained_quotes():
        job = namespaced_id(item["tenant_id"], "job", item["job_id"])
        unit = chain_unit_id(
            item["tenant_id"],
            item["job_id"],
            item["unit_id"],
            item["terms"]["generation"],
        )
        expected = canonical_quote_hash(genesis, job, unit, item["terms"])
        legacy = (
            journal.is_legacy_quote(item["tenant_id"], item["quote_id"])
            and item["terms"]["generation"] > 1
        )
        if legacy:
            expected = canonical_quote_hash(
                genesis,
                job,
                namespaced_id(item["tenant_id"], "unit", item["unit_id"]),
                item["terms"],
            )
        if item["quote_id"] != expected or item["terms"]["quote_hash"] != expected:
            raise ValueError(
                "quote differs from immutable network-bound canonical hash"
            )
        key = (item["tenant_id"], item["quote_id"])
        if key in indexed:
            raise ValueError("duplicate quote ID")
        indexed[key] = json.dumps(item, sort_keys=True)
    # Migrate only provable gen1 legacy contracts. Later legacy generations
    # were signed for the old reused key and require explicit operator repair.
    final = substrate.get_chain_finalised_head()
    for item in journal.legacy_quotes():
        if item["terms"].get("generation") != 1:
            continue
        job = namespaced_id(item["tenant_id"], "job", item["job_id"])
        unit = chain_unit_id(item["tenant_id"], item["job_id"], item["unit_id"], 1)
        observed = substrate.query(
            "ComputeSettlement", "Units", params=[job, unit], block_hash=final
        )
        observed = observed.value if hasattr(observed, "value") else observed
        if (
            observed
            and observed["terms"]["generation"] == 1
            and observed["terms"]["quote_hash"] == item["terms"]["quote_hash"]
        ):
            journal.register_contract(
                Quote(
                    item["tenant_id"], item["job_id"], item["unit_id"], item["terms"]
                ),
                item["quote_id"],
            )

    def quote_reader(tenant, quote_id):
        item = next(
            i
            for i in journal.retained_quotes()
            if (i["tenant_id"], i["quote_id"]) == (tenant, quote_id)
        )
        return Quote(
            item["tenant_id"],
            item["job_id"],
            item["unit_id"],
            item["terms"],
            {k: item.get(k) for k in ("island_id", "island_hash", "submit_until")}
            if all(
                item.get(k) is not None
                for k in ("island_id", "island_hash", "submit_until")
            )
            else None,
        )

    holder = {}

    def binding_reader(requested):
        for item in journal.retained_quotes():
            terms = item["terms"]
            records = journal.contracts(
                item["tenant_id"], item["job_id"], item["unit_id"]
            )
            record = next(
                (
                    r
                    for r in records
                    if r["reservation_id"] == requested
                    and r["quote_id"] == item["quote_id"]
                ),
                None,
            )
            if record is None:
                continue
            job = namespaced_id(item["tenant_id"], "job", item["job_id"])
            unit = record["chain_unit_id"]
            row = (
                holder["control"]
                .db.execute("SELECT spec FROM jobs WHERE job_id=?", (job,))
                .fetchone()
            )
            if not row:
                raise KeyError("job not locally adopted")
            return AuthorizationBinding(
                JobSpec.from_dict(json.loads(row[0])),
                item["unit_id"],
                unit,
                terms["generation"],
                terms["quote_hash"],
                terms["input_manifest_hash"],
                item["island_id"],
                item["island_hash"],
                item["submit_until"],
            )
        raise KeyError("unknown reservation")

    reader = FinalizedAuthorizationReader(
        substrate, binding_reader=binding_reader, clock=lambda: int(time.time())
    )
    if config.get("postgres_dsn_file"):
        from .compute.postgres import PostgreSQLControlPlane

        control = PostgreSQLControlPlane(
            secret(config["postgres_dsn_file"]),
            clock=lambda: int(time.time()),
            authorization_reader=reader,
        )
    else:
        control = SQLiteControlPlane(
            config["state_db"],
            clock=lambda: int(time.time()),
            authorization_reader=reader,
        )
    holder["control"] = control
    api = ComputeAPI(
        control=control,
        authenticate=lambda headers: identities.get(headers.get("tls-peer-sha256")),
        settlement_for=lambda principal: wallets[principal.subject],
        quote_reader=quote_reader,
        journal=journal,
        genesis_hash=genesis,
        signature_verifier=verify_sr25519,
    )
    api.rpc = substrate
    api.flush_admissions()
    return api


def main():
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(
        description="Private compute pilot API with required mutual TLS"
    )
    parser.add_argument("--config", required=True)
    parser.add_argument(
        "--reconcile-route",
        choices=["/v1/jobs", "/v1/quotes/accept", "/v1/receipts"],
        help="Reconcile a durable original POST; never broadcasts pending operations",
    )
    parser.add_argument(
        "--reconcile-cancel-job", help="Public job ID for a pending cancel"
    )
    parser.add_argument(
        "--request-key", help="Original client_request_id, or stable receipt_id"
    )
    parser.add_argument(
        "--certificate-sha256",
        help="Select the pinned certificate principal from operator config",
    )
    args = parser.parse_args()
    try:
        config = json.loads(Path(args.config).read_text())
        api = configured_api(config)
    except Exception:
        parser.error(
            "configuration or dependency initialization failed; check private config and chain connection"
        )
    if args.reconcile_route or args.reconcile_cancel_job:
        try:
            principal = api.authenticate({"tls-peer-sha256": args.certificate_sha256})
            if not isinstance(principal, Principal) or not args.request_key:
                parser.error(
                    "reconciliation requires configured certificate fingerprint and original request key"
                )
            route = (
                args.reconcile_route
                or "/v1/jobs/" + args.reconcile_cancel_job + "/cancel"
            )
            body = api.journal.request_for_reconciliation(
                principal.tenant_id,
                route,
                args.request_key,
                subject=principal.subject,
            )
            status, result = api.handle(
                "POST", route, {"tls-peer-sha256": args.certificate_sha256}, body
            )
            print(json.dumps({"status": status, "result": result}, sort_keys=True))
        finally:
            api.control.close()
            api.journal.close()
            api.rpc.close()
        return
    server = serve_mtls(
        api,
        host=config.get("host", "127.0.0.1"),
        port=config.get("port", 8443),
        cert_file=config["tls_cert_file"],
        key_file=config["tls_key_file"],
        ca_file=config["tls_ca_file"],
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        api.control.close()
        api.journal.close()
        api.rpc.close()


if __name__ == "__main__":
    main()

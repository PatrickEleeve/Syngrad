"""Durable SQLite reference backend for local testing, NOT production HA.

Production requires a PostgreSQL implementation with row locking and real
multi-process/failover acceptance tests. This backend serializes writers using
BEGIN IMMEDIATE. Every state change and its outbox event commit together.
Authorization observations must come from a trusted finalized-chain adapter;
constructing a FinalizedAuthorization is not itself cryptographic proof.
"""

from contextlib import contextmanager
from dataclasses import asdict
import json
import hashlib
import sqlite3
from .job import JobSpec, digest, identifier, integer
from .scheduler import FinalizedAuthorization


class Conflict(RuntimeError):
    pass


class SQLiteControlPlane:
    def __init__(
        self,
        path,
        *,
        clock,
        authorization_reader,
        max_finality_age=30,
        verification_reader=None,
    ):
        self.clock = clock
        self.authorization_reader = authorization_reader
        self.verification_reader = verification_reader
        integer(max_finality_age, "max_finality_age", 1)
        self.max_finality_age = max_finality_age
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS compute_schema(version INTEGER NOT NULL PRIMARY KEY);
        INSERT OR IGNORE INTO compute_schema VALUES(1);
        CREATE TABLE IF NOT EXISTS coordinator(id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT, epoch INTEGER NOT NULL, expires INTEGER NOT NULL);
        INSERT OR IGNORE INTO coordinator VALUES(1,'',0,0);
        CREATE TABLE IF NOT EXISTS jobs(job_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,request_id TEXT NOT NULL,spec TEXT NOT NULL,state TEXT NOT NULL,UNIQUE(tenant,request_id));
        CREATE TABLE IF NOT EXISTS units(job_id TEXT NOT NULL REFERENCES jobs(job_id),unit_id TEXT NOT NULL,auth TEXT,attempt INTEGER NOT NULL DEFAULT 0,lease_until INTEGER NOT NULL DEFAULT 0,epoch INTEGER NOT NULL DEFAULT 0,output TEXT,execution TEXT NOT NULL DEFAULT 'queued',artifact TEXT NOT NULL DEFAULT 'missing',verification TEXT NOT NULL DEFAULT 'pending',settlement TEXT NOT NULL DEFAULT 'unfunded',spent_raw TEXT NOT NULL DEFAULT '0',PRIMARY KEY(job_id,unit_id));
        CREATE TABLE IF NOT EXISTS finality_tip(id INTEGER PRIMARY KEY CHECK(id=1),height BIGINT NOT NULL,block_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS finality_observations(block_hash TEXT PRIMARY KEY,first_seen BIGINT NOT NULL);
        CREATE TABLE IF NOT EXISTS reservations(reservation_id TEXT NOT NULL,generation INTEGER NOT NULL,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,PRIMARY KEY(reservation_id,generation));
        CREATE TABLE IF NOT EXISTS service_terminal_cleanups(reservation_id TEXT NOT NULL,generation BIGINT NOT NULL,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending',visits BIGINT NOT NULL DEFAULT 0,last_error TEXT,PRIMARY KEY(reservation_id,generation));
        CREATE INDEX IF NOT EXISTS service_terminal_cleanup_pending ON service_terminal_cleanups(state,visits,reservation_id);
        CREATE TABLE IF NOT EXISTS service_admissions(event_id TEXT PRIMARY KEY,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,reservation_id TEXT NOT NULL,generation BIGINT NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending',visits BIGINT NOT NULL DEFAULT 0,last_error TEXT,UNIQUE(job_id,unit_id,reservation_id,generation));
        CREATE INDEX IF NOT EXISTS service_admissions_scope ON service_admissions(job_id,unit_id,generation);
        CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT,event TEXT NOT NULL,payload TEXT NOT NULL,delivered INTEGER NOT NULL DEFAULT 0);
        """)
        if [
            row[0] for row in self.db.execute("SELECT version FROM compute_schema")
        ] != [1]:
            raise RuntimeError("unsupported compute database schema version")

    def close(self):
        self.db.close()

    @contextmanager
    def _tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if getattr(self.db, "in_transaction", True):
                self.db.execute("ROLLBACK")
            raise

    def _event(self, event, **payload):
        self.db.execute(
            "INSERT INTO outbox(event,payload) VALUES(?,?)",
            (event, json.dumps(payload, sort_keys=True)),
        )

    def _fence(self, owner, epoch):
        row = self.db.execute("SELECT * FROM coordinator WHERE id=1").fetchone()
        if (
            row["owner"] != owner
            or row["epoch"] != epoch
            or row["expires"] <= self.clock()
        ):
            raise PermissionError("stale coordinator lease")

    def _maybe_fence(self, owner, epoch):
        if owner is None and epoch is None:
            return
        if owner is None or epoch is None:
            raise ValueError("owner and epoch must be specified together")
        self._fence(owner, epoch)

    def _has_table(self, name):
        if hasattr(self.db, "conn"):
            return (
                self.db.execute(
                    "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?",
                    (name,),
                ).fetchone()
                is not None
            )
        return (
            self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (name,),
            ).fetchone()
            is not None
        )

    def _unit(self, job_id, unit_id):
        row = self.db.execute(
            "SELECT * FROM units WHERE job_id=? AND unit_id=?", (job_id, unit_id)
        ).fetchone()
        if row is None:
            raise KeyError((job_id, unit_id))
        return row

    def acquire_coordinator(self, owner, ttl):
        identifier(owner, "owner")
        integer(ttl, "ttl", 1)
        with self._tx():
            row = self.db.execute("SELECT * FROM coordinator WHERE id=1").fetchone()
            now = self.clock()
            if row["expires"] > now and row["owner"] != owner:
                raise Conflict("coordinator already leased")
            epoch = (
                row["epoch"]
                if row["owner"] == owner and row["expires"] > now
                else row["epoch"] + 1
            )
            self.db.execute(
                "UPDATE coordinator SET owner=?,epoch=?,expires=? WHERE id=1",
                (owner, epoch, now + ttl),
            )
            return epoch

    def submit_job(
        self, spec: JobSpec, client_request_id, *, owner=None, epoch=None
    ):
        if not isinstance(spec, JobSpec):
            raise ValueError("typed JobSpec required")
        identifier(client_request_id, "client_request_id")
        encoded = spec.storage_json()
        with self._tx():
            self._maybe_fence(owner, epoch)
            previous = self.db.execute(
                "SELECT job_id,spec FROM jobs WHERE tenant=? AND request_id=?",
                (spec.tenant_id, client_request_id),
            ).fetchone()
            if previous:
                if previous["spec"] != encoded:
                    raise Conflict("idempotency key has different payload")
                return previous["job_id"]
            if self.db.execute(
                "SELECT job_id FROM jobs WHERE job_id=?", (spec.job_id,)
            ).fetchone():
                raise Conflict("job ID already exists with another request")
            self.db.execute(
                "INSERT INTO jobs VALUES(?,?,?,?,?)",
                (spec.job_id, spec.tenant_id, client_request_id, encoded, "active"),
            )
            self.db.executemany(
                "INSERT INTO units(job_id,unit_id) VALUES(?,?)",
                [(spec.job_id, t.task_id) for t in spec.tasks],
            )
            self._event("job_submitted", job_id=spec.job_id)
            return spec.job_id

    def receive_admission(self, event_id, payload, *, owner=None, epoch=None):
        """Persist an API adoption hint, never manufacture chain authorization.

        Callers may retry after either database commits. A delivered API event
        remains pending here until a worker verifies the exact finalized contract.
        """
        from ..compute_api import chain_unit_id as derive_chain_unit_id, namespaced_id
        from ..compute_protocol import reservation_id as derive_reservation_id

        fields = {
            "version",
            "event_id",
            "job_id",
            "public_job_id",
            "tenant_id",
            "unit_id",
            "reservation_id",
            "generation",
            "chain_unit_id",
            "quote_hash",
            "input_manifest_hash",
            "island_id",
            "island_hash",
            "submit_until",
        }
        if (
            not isinstance(payload, dict)
            or set(payload) != fields
            or payload["version"] != 1
            or payload["event_id"] != event_id
        ):
            raise ValueError("invalid admission event")
        for name in (
            "event_id",
            "job_id",
            "public_job_id",
            "tenant_id",
            "unit_id",
            "reservation_id",
            "chain_unit_id",
            "quote_hash",
            "input_manifest_hash",
        ):
            identifier(payload[name], name)
        integer(payload["generation"], "generation", 1)
        if payload["generation"] >= 2**32:
            raise ValueError("invalid admission generation")
        execution = (
            payload["island_id"],
            payload["island_hash"],
            payload["submit_until"],
        )
        if any(v is not None for v in execution):
            identifier(execution[0], "island_id")
            identifier(execution[1], "island_hash")
            integer(execution[2], "submit_until", 1)
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        if len(encoded.encode()) > 1024 * 1024:
            raise ValueError("admission event exceeds bound")
        fingerprint = hashlib.sha256(encoded.encode()).hexdigest()
        with self._tx():
            self._maybe_fence(owner, epoch)
            self._unit(payload["job_id"], payload["unit_id"])
            job = self.db.execute(
                "SELECT tenant FROM jobs WHERE job_id=?", (payload["job_id"],)
            ).fetchone()
            if job[0] != payload["tenant_id"]:
                raise PermissionError("admission tenant mismatch")
            old = self.db.execute(
                "SELECT fingerprint FROM service_admissions WHERE event_id=?",
                (event_id,),
            ).fetchone()
            if old:
                if old[0] != fingerprint:
                    raise Conflict("immutable admission event changed")
                return
            same_generation = self.db.execute(
                "SELECT reservation_id FROM service_admissions WHERE job_id=? AND unit_id=? AND generation=?",
                (payload["job_id"], payload["unit_id"], payload["generation"]),
            ).fetchone()
            if same_generation and same_generation[0] != payload["reservation_id"]:
                raise Conflict("generation already has another immutable admission")
            current = self._unit(payload["job_id"], payload["unit_id"])
            if current["auth"]:
                active = json.loads(current["auth"])
                if (
                    active["generation"] == payload["generation"]
                    and active["reservation_id"] != payload["reservation_id"]
                ):
                    raise Conflict(
                        "generation differs from existing control authorization"
                    )
                if payload["generation"] < active["generation"]:
                    raise Conflict(
                        "admission generation precedes active control authorization"
                    )
            if current["output"]:
                raise Conflict(
                    "submitted fixed-price output cannot accept new admission"
                )
            same = self.db.execute(
                "SELECT fingerprint FROM service_admissions WHERE job_id=? AND unit_id=? AND reservation_id=? AND generation=?",
                (
                    payload["job_id"],
                    payload["unit_id"],
                    payload["reservation_id"],
                    payload["generation"],
                ),
            ).fetchone()
            if same:
                raise Conflict("reservation already has another admission event")
            # Verify cryptographic identity derivations before accepting new admission.
            expected_job = namespaced_id(
                payload["tenant_id"], "job", payload["public_job_id"]
            )
            expected_chain_unit = derive_chain_unit_id(
                payload["tenant_id"],
                payload["public_job_id"],
                payload["unit_id"],
                payload["generation"],
            )
            if (
                payload["job_id"] != expected_job
                or payload["chain_unit_id"] != expected_chain_unit
            ):
                raise ValueError("admission job_id or chain_unit_id derivation mismatch")
            expected_rid = (
                "0x"
                + derive_reservation_id(
                    payload["job_id"],
                    payload["chain_unit_id"],
                    payload["generation"],
                ).hex()
            )
            if payload["reservation_id"] != expected_rid:
                raise ValueError("admission reservation_id derivation mismatch")
            identity = {
                "job_id": payload["job_id"],
                "unit_id": payload["unit_id"],
                "reservation_id": payload["reservation_id"],
                "generation": payload["generation"],
                "chain_unit_id": payload["chain_unit_id"],
                "quote_hash": payload["quote_hash"],
            }
            expected_event_id = (
                "sha256:"
                + hashlib.sha256(
                    (
                        "FLCHAIN_COMPUTE_ADMISSION_V1"
                        + json.dumps(identity, sort_keys=True, separators=(",", ":"))
                    ).encode()
                ).hexdigest()
            )
            if event_id != expected_event_id:
                raise ValueError("admission event_id derivation mismatch")
            max_adm = self.db.execute(
                "SELECT MAX(generation) FROM service_admissions WHERE job_id=? AND unit_id=?",
                (payload["job_id"], payload["unit_id"]),
            ).fetchone()[0]
            if max_adm is not None and payload["generation"] < max_adm:
                raise Conflict("admission generation precedes existing admission")
            max_res = self.db.execute(
                "SELECT MAX(generation) FROM reservations WHERE job_id=? AND unit_id=?",
                (payload["job_id"], payload["unit_id"]),
            ).fetchone()[0]
            if max_res is not None:
                if payload["generation"] < max_res:
                    raise Conflict(
                        "admission generation precedes historical reservation"
                    )
                if payload["generation"] == max_res:
                    prior_res = self.db.execute(
                        "SELECT reservation_id FROM reservations WHERE job_id=? AND unit_id=? AND generation=?",
                        (payload["job_id"], payload["unit_id"], max_res),
                    ).fetchone()
                    if prior_res and prior_res[0] != payload["reservation_id"]:
                        raise Conflict(
                            "admission generation conflicts with historical reservation"
                        )
            self.db.execute(
                "INSERT INTO service_admissions(event_id,job_id,unit_id,reservation_id,generation,payload,fingerprint) VALUES(?,?,?,?,?,?,?)",
                (
                    event_id,
                    payload["job_id"],
                    payload["unit_id"],
                    payload["reservation_id"],
                    payload["generation"],
                    encoded,
                    fingerprint,
                ),
            )
            self._event(
                "binding_adopted",
                job_id=payload["job_id"],
                unit_id=payload["unit_id"],
                event_id=event_id,
            )

    def authorize_unit(self, owner, epoch, job_id, unit_id, reservation_id):
        # Read chain before opening DB transaction. No network I/O under DB lock.
        auth = self.authorization_reader(reservation_id)
        if (
            not isinstance(auth, FinalizedAuthorization)
            or auth.reservation_id != reservation_id
        ):
            raise PermissionError("unverifiable chain authorization")
        auth.require_executable(self.clock(), self.max_finality_age)
        with self._tx():
            self._fence(owner, epoch)
            self._observe_finality(auth)
            row = self._unit(job_id, unit_id)
            job = self.db.execute(
                "SELECT * FROM jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if job["state"] != "active":
                raise Conflict("job draining")
            if (
                getattr(self, "require_inventory", False)
                and getattr(self, "resource_manager", None) is None
            ):
                raise PermissionError(
                    "production scheduling requires durable inventory"
                )
            if getattr(self, "resource_manager", None) is not None:
                self.resource_manager.require_valid(job_id, unit_id, auth)
            spec = json.loads(job["spec"])
            if (
                spec["allowed_islands"]
                and auth.island_id not in spec["allowed_islands"]
            ):
                raise PermissionError("island not allowed")
            if (auth.job_id, auth.unit_id, auth.job_spec_hash) != (
                job_id,
                unit_id,
                "sha256:"
                + __import__("hashlib").sha256(job["spec"].encode()).hexdigest(),
            ):
                raise PermissionError(
                    "reservation does not bind this job specification and unit"
                )
            target = self.db.execute(
                "SELECT reservation_id,generation FROM service_admissions WHERE job_id=? AND unit_id=? ORDER BY generation DESC LIMIT 1",
                (job_id, unit_id),
            ).fetchone()
            if target and (
                auth.generation < target[1]
                or (auth.generation == target[1] and auth.reservation_id != target[0])
            ):
                raise Conflict("newer immutable admission supersedes authorization")
            if row["auth"]:
                old = json.loads(row["auth"])
                if (
                    old["reservation_id"] == auth.reservation_id
                    and old["generation"] == auth.generation
                ):
                    return
                raise Conflict("existing authorization must drain before replacement")
            if row["output"]:
                raise Conflict(
                    "submitted fixed-price output cannot be rerun under this unit"
                )
            existing = self.db.execute(
                "SELECT job_id,unit_id FROM reservations WHERE reservation_id=? AND generation=?",
                (auth.reservation_id, auth.generation),
            ).fetchone()
            if existing:
                raise Conflict("reservation already assigned")
            max_gen = self.db.execute(
                "SELECT MAX(generation) FROM reservations WHERE job_id=? AND unit_id=?",
                (job_id, unit_id),
            ).fetchone()[0]
            if max_gen is not None and auth.generation <= max_gen:
                raise Conflict(
                    "generation must strictly exceed previous unit generations"
                )
            committed = sum(
                int(r["spent_raw"])
                + (json.loads(r["auth"])["maximum_raw"] if r["auth"] else 0)
                for r in self.db.execute(
                    "SELECT auth,spent_raw FROM units WHERE job_id=?", (job_id,)
                )
            )
            if committed + auth.maximum_raw > spec["budget_raw"]:
                raise Conflict("job budget exceeded")
            self.db.execute(
                "INSERT INTO reservations VALUES(?,?,?,?)",
                (auth.reservation_id, auth.generation, job_id, unit_id),
            )
            self.db.execute(
                "UPDATE units SET auth=?,settlement='authorized' WHERE job_id=? AND unit_id=?",
                (json.dumps(asdict(auth), sort_keys=True), job_id, unit_id),
            )
            self._event(
                "unit_authorized",
                job_id=job_id,
                unit_id=unit_id,
                reservation_id=reservation_id,
            )

    def start_attempt(self, owner, epoch, job_id, unit_id, ttl):
        integer(ttl, "ttl", 1)
        self.refresh_authorization(owner, epoch, job_id, unit_id)
        with self._tx():
            self._fence(owner, epoch)
            row = self._unit(job_id, unit_id)
            if not row["auth"] or row["output"]:
                raise Conflict("unit is not executable")
            auth = FinalizedAuthorization(**json.loads(row["auth"]))
            auth.require_executable(self.clock(), self.max_finality_age)
            resource_expires = auth.submit_until
            if (
                getattr(self, "require_inventory", False)
                and getattr(self, "resource_manager", None) is None
            ):
                raise PermissionError(
                    "production scheduling requires durable inventory"
                )
            if getattr(self, "resource_manager", None) is not None:
                resource_expires = self.resource_manager.require_valid(
                    job_id, unit_id, auth
                )
            spec = json.loads(
                self.db.execute(
                    "SELECT spec FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()[0]
            )
            deps = next(
                t["dependencies"] for t in spec["tasks"] if t["task_id"] == unit_id
            )
            if any(
                self._unit(job_id, dep)["verification"] != "accepted" for dep in deps
            ):
                raise Conflict("dependencies not accepted")
            if row["lease_until"] > self.clock():
                raise Conflict("attempt lease still active")
            attempt = row["attempt"] + 1
            until = min(self.clock() + ttl, auth.submit_until, resource_expires)
            self.db.execute(
                "UPDATE units SET attempt=?,lease_until=?,epoch=?,execution='running' WHERE job_id=? AND unit_id=?",
                (attempt, until, epoch, job_id, unit_id),
            )
            self._event(
                "attempt_started",
                job_id=job_id,
                unit_id=unit_id,
                attempt=attempt,
                epoch=epoch,
                generation=auth.generation,
                lease_until=until,
            )
            return attempt

    def publish_output(
        self, owner, epoch, job_id, unit_id, attempt, generation, output_manifest_hash
    ):
        digest(output_manifest_hash)
        with self._tx():
            self._fence(owner, epoch)
            row = self._unit(job_id, unit_id)
            auth = json.loads(row["auth"]) if row["auth"] else {}
            if (
                row["epoch"] != epoch
                or row["attempt"] != attempt
                or auth.get("generation") != generation
            ):
                raise PermissionError("stale attempt or reservation generation")
            if row["output"]:
                if row["output"] == output_manifest_hash:
                    return
                raise Conflict("authoritative output is immutable")
            if row["lease_until"] <= self.clock():
                raise PermissionError("attempt lease expired")
            self.db.execute(
                "UPDATE units SET output=?,execution='completed',artifact='published' WHERE job_id=? AND unit_id=?",
                (output_manifest_hash, job_id, unit_id),
            )
            self._event(
                "output_published",
                job_id=job_id,
                unit_id=unit_id,
                output=output_manifest_hash,
            )

    def cancel_job(self, job_id, *, owner=None, epoch=None):
        with self._tx():
            self._maybe_fence(owner, epoch)
            row = self.db.execute(
                "SELECT state FROM jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if row is None:
                raise KeyError(job_id)
            if row[0] == "active":
                now = self.clock()
                pending = self.db.execute(
                    "SELECT 1 FROM units WHERE job_id=? AND (auth IS NOT NULL OR lease_until>?)",
                    (job_id, now),
                ).fetchone()
                pending_lease = (
                    self.db.execute(
                        "SELECT 1 FROM resource_leases WHERE job_id=? AND released=0 AND expires>?",
                        (job_id, now),
                    ).fetchone()
                    is not None
                    if self._has_table("resource_leases")
                    else False
                )
                state = "draining" if (pending or pending_lease) else "closed"
                self.db.execute(
                    "UPDATE jobs SET state=? WHERE job_id=?", (state, job_id)
                )
                self._event("job_draining", job_id=job_id)
        return self.get_job(job_id)

    def get_job(self, job_id):
        row = self.db.execute(
            "SELECT job_id,tenant,state FROM jobs WHERE job_id=?", (job_id,)
        ).fetchone()
        if row is None:
            raise KeyError(job_id)
        return {
            **dict(row),
            "units": [
                dict(r)
                for r in self.db.execute(
                    "SELECT * FROM units WHERE job_id=? ORDER BY unit_id", (job_id,)
                )
            ],
        }

    def pending_events(self):
        return [
            dict(row)
            for row in self.db.execute(
                "SELECT * FROM outbox WHERE delivered=0 ORDER BY id"
            )
        ]

    def acknowledge_event(self, event_id, *, owner=None, epoch=None):
        # Delivery is at-least-once; consumers must deduplicate by this stable ID.
        with self._tx():
            self._maybe_fence(owner, epoch)
            self.db.execute("UPDATE outbox SET delivered=1 WHERE id=?", (event_id,))

    def refresh_authorization(self, owner, epoch, job_id, unit_id):
        """Refresh a finalized observation without altering the locked contract."""
        row = self._unit(job_id, unit_id)
        if not row["auth"]:
            raise Conflict("unit has no authorization")
        old = FinalizedAuthorization(**json.loads(row["auth"]))
        fresh = self.authorization_reader(old.reservation_id)
        if not isinstance(fresh, FinalizedAuthorization):
            raise PermissionError("unverifiable chain authorization")
        fresh.require_executable(self.clock(), self.max_finality_age)
        stable = (
            "reservation_id",
            "generation",
            "provider_id",
            "island_id",
            "quote_hash",
            "maximum_raw",
            "submit_until",
            "job_id",
            "unit_id",
            "job_spec_hash",
            "chain_submit_until",
        )
        if any(getattr(old, k) != getattr(fresh, k) for k in stable):
            raise Conflict("locked authorization changed")
        with self._tx():
            self._fence(owner, epoch)
            self._observe_finality(fresh)
            current = self._unit(job_id, unit_id)
            if current["auth"] != row["auth"]:
                raise Conflict("authorization changed concurrently")
            self.db.execute(
                "UPDATE units SET auth=? WHERE job_id=? AND unit_id=?",
                (json.dumps(asdict(fresh), sort_keys=True), job_id, unit_id),
            )

    def drain_unit(
        self,
        owner,
        epoch,
        job_id,
        unit_id,
        *,
        expected_reservation_id=None,
        expected_generation=None,
    ):
        """Release only after finalized proof all previous payment rights ended.

        A closed submission window alone is insufficient: validation, challenge
        and claimable rights must all be extinguished by the chain state.
        """
        row = self._unit(job_id, unit_id)
        if not row["auth"]:
            return
        old = FinalizedAuthorization(**json.loads(row["auth"]))
        if (
            expected_reservation_id is not None
            and old.reservation_id != expected_reservation_id
        ) or (
            expected_generation is not None and old.generation != expected_generation
        ):
            raise Conflict("terminal cleanup cannot drain another authorization scope")
        final = self.authorization_reader(old.reservation_id)
        if not isinstance(final, FinalizedAuthorization):
            raise PermissionError("unverifiable final chain state")
        final.require_fresh(self.clock(), self.max_finality_age)
        stable = (
            "reservation_id",
            "generation",
            "provider_id",
            "job_id",
            "unit_id",
            "job_spec_hash",
            "maximum_raw",
            "quote_hash",
            "chain_submit_until",
        )
        if any(getattr(old, k) != getattr(final, k) for k in stable):
            raise Conflict("chain reservation binding changed")
        if (
            not final.terminal
            or final.accepts_receipts
            or final.pending_payment
            or not final.payment_rights_extinguished
        ):
            raise Conflict("reservation retains payment rights")
        if final.settled_charge_raw > old.maximum_raw:
            raise Conflict("chain charge exceeds locked budget")
        with self._tx():
            self._fence(owner, epoch)
            self._observe_finality(final)
            current = self._unit(job_id, unit_id)
            if current["auth"] != row["auth"]:
                raise Conflict("authorization changed concurrently")
            spent = int(current["spent_raw"]) + final.settled_charge_raw
            self.db.execute(
                "UPDATE units SET auth=NULL,spent_raw=?,settlement='closed',lease_until=0,execution=CASE WHEN output IS NULL THEN 'queued' ELSE execution END WHERE job_id=? AND unit_id=?",
                (str(spent), job_id, unit_id),
            )
            self._event(
                "unit_drained",
                job_id=job_id,
                unit_id=unit_id,
                reservation_id=old.reservation_id,
                generation=old.generation,
            )
            pending = self.db.execute(
                "SELECT auth FROM units WHERE job_id=? AND auth IS NOT NULL", (job_id,)
            ).fetchone()
            if not pending:
                self.db.execute(
                    "UPDATE jobs SET state='closed' WHERE job_id=? AND state='draining'",
                    (job_id,),
                )

    def verify_output(self, owner, epoch, job_id, unit_id, *, observation=None):
        """Apply a trusted verification service observation; never infer PASS."""
        from .scheduler import VerificationObservation

        if observation is None:
            if self.verification_reader is None:
                raise PermissionError("verification service unavailable")
            observation = self.verification_reader(job_id, unit_id)
        if not isinstance(observation, VerificationObservation):
            raise PermissionError("unverifiable acceptance report")
        with self._tx():
            self._fence(owner, epoch)
            row = self._unit(job_id, unit_id)
            spec = json.loads(
                self.db.execute(
                    "SELECT spec FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()[0]
            )
            if (
                observation.job_id,
                observation.unit_id,
                observation.output_manifest_hash,
                observation.policy_id,
            ) != (job_id, unit_id, row["output"], spec["verification_policy_id"]):
                raise PermissionError("verification report binding mismatch")
            if row["verification"] in ("accepted", "rejected"):
                if row["verification"] == observation.decision:
                    return
                raise Conflict("terminal acceptance decision is immutable")
            self.db.execute(
                "UPDATE units SET verification=? WHERE job_id=? AND unit_id=?",
                (observation.decision, job_id, unit_id),
            )
            self._event(
                "output_verified",
                job_id=job_id,
                unit_id=unit_id,
                decision=observation.decision,
                report_digest=observation.report_digest,
            )

    def _observe_finality(self, auth):
        """A repeated RPC response cannot renew a frozen finalized head."""
        auth.require_fresh(self.clock(), self.max_finality_age)
        tip = self.db.execute(
            "SELECT height,block_hash FROM finality_tip WHERE id=1"
        ).fetchone()
        if tip is not None:
            if auth.finalized_head < tip["height"] or (
                auth.finalized_head == tip["height"]
                and auth.finalized_block_hash != tip["block_hash"]
            ):
                raise PermissionError("finalized head regressed or conflicts")
            if auth.finalized_head > tip["height"]:
                self.db.execute(
                    "UPDATE finality_tip SET height=?,block_hash=? WHERE id=1",
                    (auth.finalized_head, auth.finalized_block_hash),
                )
        else:
            self.db.execute(
                "INSERT INTO finality_tip VALUES(1,?,?)",
                (auth.finalized_head, auth.finalized_block_hash),
            )
        row = self.db.execute(
            "SELECT first_seen FROM finality_observations WHERE block_hash=?",
            (auth.finalized_block_hash,),
        ).fetchone()
        if row is None:
            first_seen = min(auth.observed_at, self.clock())
            self.db.execute(
                "INSERT INTO finality_observations VALUES(?,?)",
                (auth.finalized_block_hash, first_seen),
            )
            return first_seen
        if self.clock() - row[0] > self.max_finality_age:
            raise PermissionError("chain finalized head has stopped advancing")
        return row[0]

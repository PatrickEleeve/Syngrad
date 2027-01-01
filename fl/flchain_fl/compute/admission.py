"""Finalized chain-backed admission plus bounded audited local service slots.

Call refresh outside scheduling transactions. __call__ only reads a bounded
cache; it never calls RPC under the global writer lock. Audited service capacity
is operator evidence, not a cryptographic claim that a verifier ran work.
"""

from dataclasses import asdict, dataclass
import json
from .inventory import AdmissionObservation
from .job import digest, integer
from .control import Conflict


@dataclass(frozen=True)
class ServiceCapacity:
    account: str
    role: str
    slots: int
    minimum_bond_raw: int
    audit_evidence_hash: str
    valid_until: int

    def __post_init__(self):
        from ..compute_protocol import account_id_bytes

        object.__setattr__(self, "account", "0x" + account_id_bytes(self.account).hex())
        if self.role not in ("verifier", "arbitrator"):
            raise ValueError("unknown capacity role")
        integer(self.slots, "slots", 1)
        integer(self.minimum_bond_raw, "minimum_bond_raw", 1)
        integer(self.valid_until, "valid_until", 1)
        digest(self.audit_evidence_hash)


class FinalizedAdmissionCache:
    def __init__(self, control, substrate, *, binding_reader, clock, max_age=30):
        integer(max_age, "max_age", 1)
        self.control, self.substrate = control, substrate
        self.binding_reader, self.clock, self.max_age = binding_reader, clock, max_age
        with control._tx():
            control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_capacity(account TEXT NOT NULL,role TEXT NOT NULL,config TEXT NOT NULL,PRIMARY KEY(account,role))"
            )
            control.db.execute(
                "CREATE TABLE IF NOT EXISTS service_slots(reservation_id TEXT NOT NULL,account TEXT NOT NULL,role TEXT NOT NULL,expires BIGINT NOT NULL,PRIMARY KEY(reservation_id,role))"
            )
            control.db.execute(
                "CREATE TABLE IF NOT EXISTS admission_cache(reservation_id TEXT PRIMARY KEY,observation TEXT NOT NULL,expires BIGINT NOT NULL)"
            )

    def register_service(self, owner, epoch, capacity):
        if not isinstance(capacity, ServiceCapacity):
            raise ValueError("typed audited service capacity required")
        with self.control._tx():
            self.control._fence(owner, epoch)
            live = self.control.db.execute(
                "SELECT COUNT(*) FROM service_slots WHERE account=? AND role=?",
                (capacity.account, capacity.role),
            ).fetchone()[0]
            if live > capacity.slots:
                raise Conflict(
                    "capacity reduction would invalidate existing obligations"
                )
            self.control.db.execute(
                "INSERT INTO service_capacity VALUES(?,?,?) ON CONFLICT(account,role) DO UPDATE SET config=excluded.config",
                (
                    capacity.account,
                    capacity.role,
                    json.dumps(asdict(capacity), sort_keys=True),
                ),
            )

    def refresh(self, reservation_id):
        from ..compute_chain import AuthorizationBinding, hex32, uint
        from ..compute_protocol import account_id_bytes

        binding = self.binding_reader(reservation_id)
        if (
            not isinstance(binding, AuthorizationBinding)
            or binding.reservation_id != reservation_id
        ):
            raise PermissionError("unknown immutable reservation binding")
        if binding.unit_id not in {task.task_id for task in binding.spec.tasks}:
            raise PermissionError("unit not in immutable job DAG")
        block = self.substrate.get_chain_finalised_head()
        if not block:
            raise ConnectionError("finalized chain unavailable")
        height = uint(self.substrate.get_block_number(block), 64, "finalized height")

        def query(name, params):
            value = self.substrate.query(
                "ComputeSettlement", name, params=params, block_hash=block
            )
            return value.value if hasattr(value, "value") else value

        ledger = query("Jobs", [hex32(binding.spec.job_id)])
        unit = query(
            "Units", [hex32(binding.spec.job_id), hex32(binding.chain_unit_id)]
        )
        if not isinstance(ledger, dict) or not isinstance(unit, dict):
            raise PermissionError("finalized funded unit required")
        terms = unit["terms"]
        if (
            unit["state"] != "Reserved"
            or hex32(ledger["spec_hash"])
            != "0x" + binding.spec.spec_hash.removeprefix("sha256:")
            or hex32(terms["quote_hash"]) != hex32(binding.quote_hash)
            or terms["generation"] != binding.generation
            or height > terms["submit_by"]
            or ledger["locked"] < terms["price"]
        ):
            raise PermissionError("finalized funded accepted quote required")
        if "service" in terms and terms["service"] != "Compute":
            raise PermissionError("finalized contract service must be Compute")
        if (
            "image_digest" in terms
            and hex32(terms["image_digest"])
            != "0x" + binding.spec.image_digest.removeprefix("sha256:")
        ):
            raise PermissionError("finalized contract image_digest mismatch")
        if (
            "input_manifest_hash" in terms
            and hex32(terms["input_manifest_hash"])
            != hex32(binding.input_manifest_hash)
        ):
            raise PermissionError("finalized contract input_manifest_hash mismatch")
        profile = query("Providers", [terms["provider"]])
        if (
            not isinstance(profile, (list, tuple))
            or len(profile) != 4
            or hex32(profile[0]) != hex32(terms["signing_key"])
            or profile[1] != terms["beneficiary"]
            or hex32(profile[3]) != hex32(binding.island_hash)
        ):
            raise PermissionError("registered provider identity mismatch")
        liability = uint(
            query("Liabilities", [terms["provider"]]), 128, "provider liability"
        )
        bond = uint(query("Bonds", [terms["provider"]]), 128, "provider bond")
        gamma = self.substrate.get_constant(
            "ComputeSettlement", "Gamma", block_hash=block
        )
        gamma = uint(gamma.value if hasattr(gamma, "value") else gamma, 32, "Gamma")
        if (
            gamma > 1_000_000
            or liability < terms["liability"]
            or bond < liability + (liability * gamma + 999_999) // 1_000_000
        ):
            raise PermissionError(
                "provider liability lacks finalized collateral coverage"
            )
        services = []
        for role, account, role_id in (
            ("verifier", terms["verifier"], 2),
            ("arbitrator", terms["arbitrator"], 3),
        ):
            if query("Roles", [account]) != role_id:
                raise PermissionError("finalized service role mismatch")
            service_bond = uint(query("Bonds", [account]), 128, "service bond")
            service_liability = uint(
                query("Liabilities", [account]), 128, "service liability"
            )
            unit_liability = uint(
                unit.get(
                    "verifier_liability"
                    if role == "verifier"
                    else "arbitrator_liability",
                    0,
                ),
                128,
                "unit validation liability",
            )
            if (
                unit_liability == 0
                or service_liability < unit_liability
                or service_bond
                < service_liability + (service_liability * gamma + 999_999) // 1_000_000
            ):
                raise PermissionError(
                    "validation role lacks finalized reserved collateral coverage"
                )
            services.append(
                (role, "0x" + account_id_bytes(account).hex(), service_bond)
            )
        now = self.clock()
        timestamp = self.substrate.query(
            "Timestamp", "Now", params=[], block_hash=block
        )
        timestamp = timestamp.value if hasattr(timestamp, "value") else timestamp
        chain_time = uint(timestamp, 64, "finalized timestamp") // 1000
        if chain_time == 0 or chain_time > now + 5:
            raise PermissionError("unverifiable finalized block timestamp")
        observed_at = min(now, chain_time)
        with self.control._tx():
            # Persist head advancement checks before caching admission.
            from .scheduler import FinalizedAuthorization

            check = FinalizedAuthorization(
                reservation_id,
                binding.generation,
                terms["provider"],
                binding.island_id,
                hex32(terms["quote_hash"]),
                terms["price"],
                binding.submit_until,
                str(block),
                observed_at,
                True,
                binding.spec.job_id,
                binding.unit_id,
                binding.spec.spec_hash,
                terms["submit_by"],
                height,
            )
            first_seen = self.control._observe_finality(check)
            if first_seen is None:
                seen_row = self.control.db.execute(
                    "SELECT first_seen FROM finality_observations WHERE block_hash=?",
                    (str(block),),
                ).fetchone()
                first_seen = seen_row[0] if seen_row is not None else observed_at
            effective_observed_at = min(observed_at, first_seen)
            expires = min(effective_observed_at + self.max_age, binding.submit_until)
            resource_until = binding.submit_until
            configs = []
            for role, account, service_bond in services:
                row = self.control.db.execute(
                    "SELECT config FROM service_capacity WHERE account=? AND role=?",
                    (account, role),
                ).fetchone()
                if row is None:
                    raise PermissionError(
                        "audited verifier/arbitrator capacity not configured"
                    )
                config = ServiceCapacity(**json.loads(row[0]))
                if config.valid_until <= now or service_bond < config.minimum_bond_raw:
                    raise PermissionError(
                        "audited service capacity expired or undercollateralized"
                    )
                # Slots survive freshness expiry until their explicit service obligation cutoff.
                count = self.control.db.execute(
                    "SELECT COUNT(*) FROM service_slots WHERE account=? AND role=? AND reservation_id<>?",
                    (account, role, reservation_id),
                ).fetchone()[0]
                if count >= config.slots:
                    raise Conflict("audited verifier/arbitrator capacity exhausted")
                configs.append((role, account, config))
                expires = min(expires, config.valid_until)
                resource_until = min(resource_until, config.valid_until)
            if expires <= now:
                raise PermissionError("admission cutoff expired")
            for role, account, config in configs:
                old = self.control.db.execute(
                    "SELECT account FROM service_slots WHERE reservation_id=? AND role=?",
                    (reservation_id, role),
                ).fetchone()
                if old is not None and old[0] != account:
                    raise Conflict("locked service identity changed")
                self.control.db.execute(
                    "INSERT INTO service_slots VALUES(?,?,?,?) ON CONFLICT(reservation_id,role) DO UPDATE SET expires=excluded.expires",
                    (
                        reservation_id,
                        account,
                        role,
                        min(binding.submit_until, config.valid_until),
                    ),
                )
            observation = AdmissionObservation(
                reservation_id,
                binding.spec.job_id,
                binding.unit_id,
                terms["provider"],
                terms["price"],
                hex32(terms["quote_hash"]),
                effective_observed_at,
                expires,
                True,
                True,
                True,
                True,
                True,
                resource_until=resource_until,
            )
            self.control.db.execute(
                "INSERT INTO admission_cache VALUES(?,?,?) ON CONFLICT(reservation_id) DO UPDATE SET observation=excluded.observation,expires=excluded.expires",
                (
                    reservation_id,
                    json.dumps(asdict(observation), sort_keys=True),
                    expires,
                ),
            )
            return observation

    def __call__(self, reservation_id):
        row = self.control.db.execute(
            "SELECT observation,expires FROM admission_cache WHERE reservation_id=?",
            (reservation_id,),
        ).fetchone()
        if row is None or row["expires"] <= self.clock():
            raise PermissionError(
                "refresh finalized admission outside scheduling transaction"
            )
        return AdmissionObservation(**json.loads(row["observation"]))

    def release_terminal(self, reservation_id):
        """Service slots remain occupied through verification/dispute/claim rights."""
        from ..compute_chain import FinalizedAuthorizationReader

        auth = FinalizedAuthorizationReader(
            self.substrate, binding_reader=self.binding_reader, clock=self.clock
        )(reservation_id)
        if (
            not auth.terminal
            or auth.pending_payment
            or auth.accepts_receipts
            or not auth.payment_rights_extinguished
        ):
            raise Conflict("service obligations retain payment or dispute rights")
        with self.control._tx():
            self.control._observe_finality(auth)
            self.control.db.execute(
                "DELETE FROM service_slots WHERE reservation_id=?", (reservation_id,)
            )
            self.control.db.execute(
                "DELETE FROM admission_cache WHERE reservation_id=?", (reservation_id,)
            )

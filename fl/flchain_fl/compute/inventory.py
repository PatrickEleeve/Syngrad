"""Durable, all-or-none island gang reservation under the control DB fence.

Inventory and admission observations are supplied by authenticated operators,
not hardware attestation. The same conservative DB writer lock used for jobs
serializes inventory capacity allocation in both reference backends.
"""

from dataclasses import asdict, dataclass
import json
from ..compute_plan import ComputeNode, ComputeRequest, plan_placement
from .job import identifier, integer
from .control import Conflict


@dataclass(frozen=True)
class NodeProfile:
    node_id: str
    island_id: str
    provider_id: str
    architecture: str
    cpus: int
    ram_mib: int
    gpu_count: int
    gpu_model: str
    gpu_memory_mib: int
    region: str
    trust_level: int
    verification_policies: tuple[str, ...]
    data_scopes: tuple[str, ...]
    image_digests: tuple[str, ...]
    measured_at: int
    measurement_ttl: int
    fabric: str = ""
    topology_measured_at: int = 0
    topology_ttl: int = 0
    ready: bool = True
    trust_policies: tuple[str, ...] = ("identified",)
    capability_source: str = "operator-declared"
    measurement_evidence_hash: str = ""

    def __post_init__(self):
        for name in ("node_id", "island_id", "provider_id", "architecture", "region"):
            identifier(getattr(self, name), name)
        for name in ("cpus", "ram_mib", "measurement_ttl"):
            integer(getattr(self, name), name, 1)
        for name in (
            "gpu_count",
            "gpu_memory_mib",
            "trust_level",
            "measured_at",
            "topology_measured_at",
            "topology_ttl",
        ):
            integer(getattr(self, name), name)
        if bool(self.gpu_count) != bool(self.gpu_memory_mib) or (
            self.gpu_count and not self.gpu_model
        ):
            raise ValueError("GPU requires model and per-device memory")
        for name in (
            "verification_policies",
            "data_scopes",
            "image_digests",
            "trust_policies",
        ):
            if type(getattr(self, name)) is not tuple:
                raise ValueError(f"{name} must be immutable tuple")
        if type(self.ready) is not bool:
            raise ValueError("ready must be boolean")


@dataclass(frozen=True)
class GangRequest:
    job_id: str
    unit_id: str
    reservation_id: str
    provider_id: str
    island_id: str
    architecture: str
    replicas: int
    cpus_per_replica: int
    ram_mib_per_replica: int
    gpus_per_replica: int
    gpu_model: str
    gpu_memory_mib: int
    region: str
    minimum_trust: int
    verification_policy: str
    data_scope: str
    image_digest: str
    maximum_raw: int
    deadline: int
    tightly_coupled: bool = True
    trust_policy: str = "identified"

    def __post_init__(self):
        for name in (
            "job_id",
            "unit_id",
            "reservation_id",
            "provider_id",
            "island_id",
            "architecture",
            "region",
            "verification_policy",
            "data_scope",
            "image_digest",
        ):
            identifier(getattr(self, name), name)
        integer(self.minimum_trust, "minimum_trust")
        integer(self.maximum_raw, "maximum_raw")
        integer(self.deadline, "deadline", 1)
        self.compute_request()

    def compute_request(self):
        return ComputeRequest(
            self.replicas,
            self.cpus_per_replica,
            self.ram_mib_per_replica,
            self.gpus_per_replica,
            self.gpu_memory_mib,
            self.gpu_model,
            self.tightly_coupled,
        )


@dataclass(frozen=True)
class AdmissionObservation:
    """Trusted funds/liability/verifier admission service result, not self-report."""

    reservation_id: str
    job_id: str
    unit_id: str
    provider_id: str
    quote_maximum_raw: int
    quote_hash: str
    observed_at: int
    expires_at: int
    funded: bool
    liability_reserved: bool
    verifier_capacity_reserved: bool
    dispute_capacity_reserved: bool
    quote_accepted: bool
    # Capacity reservation cutoff, independent of snapshot freshness. Zero
    # preserves the older observation's conservative expires_at behavior.
    resource_until: int = 0

    def __post_init__(self):
        for name in (
            "reservation_id",
            "job_id",
            "unit_id",
            "provider_id",
            "quote_hash",
        ):
            identifier(getattr(self, name), name)
        for name in ("quote_maximum_raw", "observed_at", "expires_at"):
            integer(getattr(self, name), name)
        integer(self.resource_until, "resource_until")
        if self.resource_until and self.resource_until < self.expires_at:
            raise ValueError("resource cutoff precedes admission expiry")
        for name in (
            "funded",
            "liability_reserved",
            "verifier_capacity_reserved",
            "dispute_capacity_reserved",
            "quote_accepted",
        ):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be boolean")


class DurableInventory:
    def __init__(self, control, *, admission_reader, admission_max_age=30):
        integer(admission_max_age, "admission_max_age", 1)
        self.control = control
        self.admission_reader = admission_reader
        self.admission_max_age = admission_max_age
        with control._tx():
            control.db.execute(
                "CREATE TABLE IF NOT EXISTS compute_inventory(node_id TEXT PRIMARY KEY,profile TEXT NOT NULL)"
            )
            control.db.execute(
                "CREATE TABLE IF NOT EXISTS resource_leases(reservation_id TEXT PRIMARY KEY,job_id TEXT NOT NULL,unit_id TEXT NOT NULL,request TEXT NOT NULL,admission TEXT NOT NULL,assignments TEXT NOT NULL,expires BIGINT NOT NULL,released INTEGER NOT NULL DEFAULT 0)"
            )
        control.resource_manager = self

    def register_node(self, owner, epoch, profile):
        if not isinstance(profile, NodeProfile):
            raise ValueError("typed NodeProfile required")
        with self.control._tx():
            self.control._fence(owner, epoch)
            # Changing capacity under a live allocation would overbook or move it.
            # Refreshing measurement timestamps/evidence without altering capacity
            # or policy is allowed so long-running leases do not deadlock on TTL.
            leases = self.control.db.execute(
                "SELECT assignments FROM resource_leases WHERE released=0 AND expires>?",
                (self.control.clock(),),
            )
            if any(profile.node_id in json.loads(row[0]) for row in leases):
                existing = self.control.db.execute(
                    "SELECT profile FROM compute_inventory WHERE node_id=?",
                    (profile.node_id,),
                ).fetchone()
                if existing is None:
                    raise Conflict("node has active resource leases")
                old = json.loads(existing[0])
                new = asdict(profile)
                # Normalize tuple fields to lists for comparison against JSON.
                for key in (
                    "verification_policies",
                    "data_scopes",
                    "image_digests",
                    "trust_policies",
                ):
                    new[key] = list(new[key])
                refreshable = {
                    "measured_at",
                    "measurement_ttl",
                    "topology_measured_at",
                    "topology_ttl",
                    "measurement_evidence_hash",
                }
                if (
                    any(
                        new.get(k) != old.get(k)
                        for k in set(old) | set(new)
                        if k not in refreshable
                    )
                    or new["measured_at"] < old["measured_at"]
                    or new["topology_measured_at"] < old["topology_measured_at"]
                ):
                    raise Conflict("node has active resource leases")
            self.control.db.execute(
                "INSERT INTO compute_inventory VALUES(?,?) ON CONFLICT(node_id) DO UPDATE SET profile=excluded.profile",
                (profile.node_id, json.dumps(asdict(profile), sort_keys=True)),
            )

    def _admission(self, request):
        observation = self.admission_reader(request.reservation_id)
        now = self.control.clock()
        if not isinstance(observation, AdmissionObservation):
            raise PermissionError("trusted admission observation required")
        if (
            observation.reservation_id,
            observation.job_id,
            observation.unit_id,
            observation.provider_id,
            observation.quote_maximum_raw,
        ) != (
            request.reservation_id,
            request.job_id,
            request.unit_id,
            request.provider_id,
            request.maximum_raw,
        ):
            raise PermissionError("admission contract binding mismatch")
        if (
            observation.observed_at > now
            or now - observation.observed_at > self.admission_max_age
            or observation.expires_at <= now
            or any(
                getattr(observation, key) is not True
                for key in (
                    "funded",
                    "liability_reserved",
                    "verifier_capacity_reserved",
                    "dispute_capacity_reserved",
                    "quote_accepted",
                )
            )
        ):
            raise PermissionError(
                "funding, quote, liability and verification admission required"
            )
        return observation

    def reserve_gang(self, owner, epoch, request, ttl):
        if not isinstance(request, GangRequest):
            raise ValueError("typed gang request required")
        integer(ttl, "ttl", 1)
        encoded = json.dumps(asdict(request), sort_keys=True)
        with self.control._tx():
            self.control._fence(owner, epoch)
            admission = self._admission(request)
            now = self.control.clock()
            if request.deadline <= now:
                raise Conflict("contract deadline passed")
            unit = self.control._unit(request.job_id, request.unit_id)
            spec = json.loads(
                self.control.db.execute(
                    "SELECT spec FROM jobs WHERE job_id=?", (request.job_id,)
                ).fetchone()[0]
            )
            profile = spec["resource_profile"]
            if (
                request.image_digest != spec["image_digest"]
                or request.verification_policy != spec["verification_policy_id"]
                or request.architecture != profile["architecture"]
                or request.trust_policy != spec["trust_policy"]
                or (
                    spec["allowed_islands"]
                    and request.island_id not in spec["allowed_islands"]
                )
                or request.cpus_per_replica < profile["cpus"]
                or request.ram_mib_per_replica < profile["ram_mib"]
                or request.gpus_per_replica < profile["gpu_count"]
                or request.gpu_memory_mib < profile["gpu_memory_mib"]
            ):
                raise PermissionError(
                    "gang differs from job resource, image or verification contract"
                )
            if unit["output"]:
                raise Conflict("fixed-price output already submitted")
            committed = 0
            authorized_ids = set()
            for u in self.control.db.execute(
                "SELECT auth,spent_raw FROM units WHERE job_id=?", (request.job_id,)
            ):
                committed += int(u["spent_raw"])
                if u["auth"]:
                    a = json.loads(u["auth"])
                    authorized_ids.add(a["reservation_id"])
                    committed += a["maximum_raw"]
            for lease in self.control.db.execute(
                "SELECT reservation_id,request FROM resource_leases WHERE job_id=? AND released=0 AND expires>?",
                (request.job_id, now),
            ):
                if (
                    lease["reservation_id"] != request.reservation_id
                    and lease["reservation_id"] not in authorized_ids
                ):
                    committed += json.loads(lease["request"])["maximum_raw"]
            if (
                request.reservation_id not in authorized_ids
                and committed + request.maximum_raw > spec["budget_raw"]
            ):
                raise Conflict("gang would exceed job budget")
            job = self.control.db.execute(
                "SELECT state FROM jobs WHERE job_id=?", (request.job_id,)
            ).fetchone()
            old = self.control.db.execute(
                "SELECT * FROM resource_leases WHERE reservation_id=?",
                (request.reservation_id,),
            ).fetchone()
            if job[0] != "active" and old is None:
                raise Conflict("job draining; new gang forbidden")
            if old:
                if old["request"] != encoded:
                    raise Conflict("resource contract is immutable")
                if old["released"] == 0 and old["expires"] > now:
                    return json.loads(old["assignments"])
            used = {}
            for lease in self.control.db.execute(
                "SELECT request,assignments FROM resource_leases WHERE released=0 AND expires>?",
                (now,),
            ):
                shape = json.loads(lease["request"])
                for node_id, replicas in json.loads(lease["assignments"]).items():
                    current = used.setdefault(node_id, [0, 0, 0])
                    for index, key in enumerate(
                        ("cpus_per_replica", "ram_mib_per_replica", "gpus_per_replica")
                    ):
                        current[index] += replicas * shape[key]
            nodes = []
            for row in self.control.db.execute("SELECT profile FROM compute_inventory"):
                profile = json.loads(row[0])
                if not self._eligible(profile, request, now):
                    continue
                cpus, ram, gpus = used.get(profile["node_id"], (0, 0, 0))
                nodes.append(
                    ComputeNode(
                        profile["node_id"],
                        max(0, profile["cpus"] - cpus),
                        max(0, profile["ram_mib"] - ram),
                        max(0, profile["gpu_count"] - gpus),
                        profile["gpu_memory_mib"],
                        profile["gpu_model"],
                        profile["fabric"]
                        if profile["topology_measured_at"]
                        <= now
                        < profile["topology_measured_at"] + profile["topology_ttl"]
                        else "",
                        profile["ready"],
                    )
                )
            placements = plan_placement(request.compute_request(), nodes)
            assignments = {p.node_id: p.replicas for p in placements}
            expires = min(
                now + ttl,
                request.deadline,
                admission.resource_until or admission.expires_at,
            )
            self.control.db.execute(
                "INSERT INTO resource_leases VALUES(?,?,?,?,?,?,?,0) ON CONFLICT(reservation_id) DO UPDATE SET admission=excluded.admission,assignments=excluded.assignments,expires=excluded.expires,released=0",
                (
                    request.reservation_id,
                    request.job_id,
                    request.unit_id,
                    encoded,
                    json.dumps(asdict(admission), sort_keys=True),
                    json.dumps(assignments, sort_keys=True),
                    expires,
                ),
            )
            self.control._event(
                "gang_reserved",
                reservation_id=request.reservation_id,
                assignments=assignments,
                expires=expires,
            )
            return assignments

    def _eligible(self, p, r, now):
        return (
            p["ready"]
            and p["island_id"] == r.island_id
            and p["provider_id"] == r.provider_id
            and p["architecture"] == r.architecture
            and p["region"] == r.region
            and p["trust_level"] >= r.minimum_trust
            and r.trust_policy in p["trust_policies"]
            and r.verification_policy in p["verification_policies"]
            and r.data_scope in p["data_scopes"]
            and r.image_digest in p["image_digests"]
            and p["measured_at"] <= now < p["measured_at"] + p["measurement_ttl"]
        )

    def require_valid(self, job_id, unit_id, auth):
        """Called inside the caller's transaction after finalized authorization."""
        row = self.control.db.execute(
            "SELECT * FROM resource_leases WHERE reservation_id=?",
            (auth.reservation_id,),
        ).fetchone()
        if row is None or row["released"] or row["expires"] <= self.control.clock():
            raise Conflict("gang lease expired; re-reserve under the same contract")
        request = GangRequest(**json.loads(row["request"]))
        if (job_id, unit_id, auth.provider_id, auth.island_id, auth.maximum_raw) != (
            request.job_id,
            request.unit_id,
            request.provider_id,
            request.island_id,
            request.maximum_raw,
        ):
            raise PermissionError("finalized authorization differs from gang contract")
        admission = self._admission(request)
        if admission.quote_hash != auth.quote_hash:
            raise PermissionError("finalized quote differs from reserved quote")
        assignment_nodes = json.loads(row["assignments"])
        fabric = None
        for node_id in assignment_nodes:
            p = self.control.db.execute(
                "SELECT profile FROM compute_inventory WHERE node_id=?", (node_id,)
            ).fetchone()
            if p is None or not self._eligible(
                json.loads(p[0]), request, self.control.clock()
            ):
                raise Conflict("resource measurements no longer satisfy contract")
            profile = json.loads(p[0])
            if request.tightly_coupled and len(assignment_nodes) > 1:
                now = self.control.clock()
                if (
                    not profile["fabric"]
                    or not profile["topology_measured_at"]
                    <= now
                    < profile["topology_measured_at"] + profile["topology_ttl"]
                    or (fabric is not None and fabric != profile["fabric"])
                ):
                    raise Conflict("gang topology measurement expired or differs")
                fabric = profile["fabric"]
        return row["expires"]

    def release_gang(self, owner, epoch, reservation_id):
        with self.control._tx():
            self.control._fence(owner, epoch)
            lease = self.control.db.execute(
                "SELECT * FROM resource_leases WHERE reservation_id=?",
                (reservation_id,),
            ).fetchone()
            if lease is None:
                raise KeyError(reservation_id)
            unit = self.control._unit(lease["job_id"], lease["unit_id"])
            active = json.loads(unit["auth"]) if unit["auth"] else None
            # A newer generation's execution cannot own or block this old
            # reservation lease. Its independent lease remains untouched.
            same_scope = active is None or active["reservation_id"] == reservation_id
            if (
                same_scope
                and unit["execution"] == "running"
                and unit["lease_until"] > self.control.clock()
            ):
                raise Conflict(
                    "running execution must stop or expire before resource release"
                )
            self.control.db.execute(
                "UPDATE resource_leases SET released=1 WHERE reservation_id=?",
                (reservation_id,),
            )
            self.control._event("gang_released", reservation_id=reservation_id)

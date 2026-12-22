"""Versioned general compute contracts; independent of the legacy FL protocol."""

from dataclasses import asdict, dataclass
import hashlib
import json
import re


def integer(value, name, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")


def identifier(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required")


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("expected sha256 content digest")


@dataclass(frozen=True)
class LogicalTask:
    task_id: str
    dependencies: tuple[str, ...] = ()

    def __post_init__(self):
        identifier(self.task_id, "task_id")
        if type(self.dependencies) is not tuple or any(
            not isinstance(x, str) or not x for x in self.dependencies
        ):
            raise ValueError("dependencies must be a tuple of task IDs")
        if len(set(self.dependencies)) != len(self.dependencies):
            raise ValueError("duplicate dependency")


@dataclass(frozen=True)
class ResourceProfile:
    cpus: int
    ram_mib: int
    gpu_count: int = 0
    gpu_memory_mib: int = 0
    architecture: str = "amd64"

    def __post_init__(self):
        integer(self.cpus, "cpus", 1)
        integer(self.ram_mib, "ram_mib", 1)
        integer(self.gpu_count, "gpu_count")
        integer(self.gpu_memory_mib, "gpu_memory_mib")
        identifier(self.architecture, "architecture")
        if bool(self.gpu_count) != bool(self.gpu_memory_mib):
            raise ValueError(
                "GPU count and per-device memory must be specified together"
            )


@dataclass(frozen=True)
class JobSpec:
    job_id: str
    tenant_id: str
    tasks: tuple[LogicalTask, ...]
    verification_policy_id: str
    image_digest: str
    inputs: tuple[str, ...]
    outputs_schema: str
    resource_profile: ResourceProfile
    allowed_islands: tuple[str, ...]
    trust_policy: str
    budget_raw: int
    cancel_policy_id: str
    deadline_policy_id: str
    version: int = 1
    asset: str = "Native(CMP)"
    decimals: int = 12

    def __post_init__(self):
        if (
            type(self.version) is not int
            or self.version != 1
            or self.asset != "Native(CMP)"
            or type(self.decimals) is not int
            or self.decimals != 12
        ):
            raise ValueError("unsupported contract version or asset")
        for name in (
            "job_id",
            "tenant_id",
            "verification_policy_id",
            "outputs_schema",
            "trust_policy",
            "cancel_policy_id",
            "deadline_policy_id",
        ):
            identifier(getattr(self, name), name)
        integer(self.budget_raw, "budget_raw", 1)
        if self.budget_raw >= 2**128:
            raise ValueError("budget exceeds chain Balance")
        digest(self.image_digest)
        if not isinstance(self.resource_profile, ResourceProfile):
            raise ValueError("resource_profile must be typed")
        for name in ("tasks", "inputs", "allowed_islands"):
            if type(getattr(self, name)) is not tuple:
                raise ValueError(f"{name} must be immutable tuple")
        for value in self.inputs:
            digest(value)
        for value in self.allowed_islands:
            identifier(value, "island")
        if not self.tasks or any(not isinstance(t, LogicalTask) for t in self.tasks):
            raise ValueError("tasks must contain LogicalTask")
        graph = {t.task_id: t.dependencies for t in self.tasks}
        if len(graph) != len(self.tasks):
            raise ValueError("duplicate task")
        remaining = {node: set(deps) for node, deps in graph.items()}
        if any(dep not in graph for deps in graph.values() for dep in deps):
            raise ValueError("unknown dependency")
        while remaining:
            ready = {node for node, deps in remaining.items() if not deps}
            if not ready:
                raise ValueError("cyclic DAG")
            remaining = {
                node: deps - ready
                for node, deps in remaining.items()
                if node not in ready
            }

    @property
    def dag_hash(self):
        return (
            "sha256:"
            + hashlib.sha256(
                json.dumps(
                    [asdict(t) for t in self.tasks],
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
            ).hexdigest()
        )

    def storage_json(self):
        """Deterministic storage, NOT a cross-language signature encoding."""
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    @property
    def spec_hash(self):
        return "sha256:" + hashlib.sha256(self.storage_json().encode()).hexdigest()

    @classmethod
    def from_dict(cls, value):
        if not isinstance(value, dict):
            raise ValueError("JobSpec must be an object")
        try:
            data = dict(value)
            for name in ("inputs", "allowed_islands", "tasks"):
                if not isinstance(data.get(name), (list, tuple)):
                    raise ValueError(f"{name} must be an array")
            data["resource_profile"] = ResourceProfile(**data["resource_profile"])
            tasks = data["tasks"]
            if not isinstance(tasks, (list, tuple)) or any(
                not isinstance(t, dict) or set(t) - {"task_id", "dependencies"}
                for t in tasks
            ):
                raise ValueError("invalid LogicalTask schema")
            if any(
                not isinstance(t.get("dependencies", ()), (list, tuple)) for t in tasks
            ):
                raise ValueError("dependencies must be an array")
            data["tasks"] = tuple(
                LogicalTask(t["task_id"], tuple(t.get("dependencies", ())))
                for t in tasks
            )
            data["inputs"] = tuple(data["inputs"])
            data["allowed_islands"] = tuple(data["allowed_islands"])
            return cls(**data)
        except (KeyError, TypeError) as exc:
            raise ValueError("invalid JobSpec schema") from exc

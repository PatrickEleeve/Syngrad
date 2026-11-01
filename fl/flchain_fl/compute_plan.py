"""Offline gang placement planning over operator-supplied available resources.

This does not reserve resources, launch processes, attest hardware or settle
rewards. A live scheduler must atomically lease and revalidate this plan.
"""

from __future__ import annotations

from dataclasses import dataclass


def _integer(value, name, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")


@dataclass(frozen=True)
class ComputeNode:
    node_id: str
    cpus: int
    ram_mib: int
    gpu_count: int = 0
    gpu_memory_mib: int = 0
    accelerator: str = ""
    fabric: str = ""
    ready: bool = True

    def __post_init__(self):
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("node_id is required")
        for name in ("cpus", "ram_mib", "gpu_count", "gpu_memory_mib"):
            _integer(getattr(self, name), name)
        for name in ("accelerator", "fabric"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be a string")
        if type(self.ready) is not bool:
            raise ValueError("ready must be boolean")
        if self.gpu_count and (not self.accelerator.strip() or not self.gpu_memory_mib):
            raise ValueError("GPU capacity requires accelerator and per-device memory")


@dataclass(frozen=True)
class ComputeRequest:
    replicas: int
    cpus_per_replica: int
    ram_mib_per_replica: int
    gpus_per_replica: int = 0
    gpu_memory_mib: int = 0
    accelerator: str = ""
    tightly_coupled: bool = True

    def __post_init__(self):
        for name in ("replicas", "cpus_per_replica", "ram_mib_per_replica"):
            _integer(getattr(self, name), name, 1)
        for name in ("gpus_per_replica", "gpu_memory_mib"):
            _integer(getattr(self, name), name)
        if not isinstance(self.accelerator, str):
            raise ValueError("accelerator must be a string")
        if type(self.tightly_coupled) is not bool:
            raise ValueError("tightly_coupled must be boolean")
        if self.gpus_per_replica and (
            not self.accelerator.strip() or not self.gpu_memory_mib
        ):
            raise ValueError(
                "GPU jobs require an accelerator type and per-device memory"
            )
        if not self.gpus_per_replica and (self.gpu_memory_mib or self.accelerator):
            raise ValueError("CPU jobs cannot request GPU properties")


@dataclass(frozen=True)
class Assignment:
    node_id: str
    replicas: int


class InsufficientCapacity(ValueError):
    pass


def plan_placement(
    request: ComputeRequest, nodes: list[ComputeNode]
) -> tuple[Assignment, ...]:
    """Place all replicas or fail. Input quantities must be FREE capacity.

    A replica stays on one node. Tight jobs span nodes only within the same
    nonempty operator-verified fabric label; unknown topology is not assumed
    suitable for synchronous training. Labels alone are not network attestation.
    """
    ordered = sorted(nodes, key=lambda node: node.node_id)
    if len({node.node_id for node in ordered}) != len(ordered):
        raise ValueError("duplicate node_id")

    def capacity(node):
        if not node.ready:
            return 0
        count = min(
            node.cpus // request.cpus_per_replica,
            node.ram_mib // request.ram_mib_per_replica,
        )
        if request.gpus_per_replica:
            if (
                node.accelerator != request.accelerator
                or node.gpu_memory_mib < request.gpu_memory_mib
            ):
                return 0
            count = min(count, node.gpu_count // request.gpus_per_replica)
        return count

    if request.tightly_coupled:
        # Prefer one host; otherwise require a known common fabric.
        groups = [[node] for node in ordered]
        fabrics = sorted({node.fabric for node in ordered if node.fabric.strip()})
        groups.extend(
            [[node for node in ordered if node.fabric == fabric] for fabric in fabrics]
        )
    else:
        groups = [ordered]
    for group in groups:
        remaining = request.replicas
        result = []
        for node in group:
            count = min(remaining, capacity(node))
            if count:
                result.append(Assignment(node.node_id, count))
                remaining -= count
            if not remaining:
                return tuple(result)
    raise InsufficientCapacity(
        "cannot place every replica with the requested resources/topology"
    )

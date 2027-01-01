"""Operator-owned communication budgets; never training correctness evidence.

FL exchanges complete local updates, whereas DDP synchronizes each step. Link
speed alone is not a universal admission condition. Measurements and budgets
must be supplied by the trusted scheduler, not copied from client metadata.
"""

import hashlib
import json
import math
from dataclasses import dataclass

MODES = frozenset({"federated-sync", "federated-async", "ddp"})


def finite(value, name, *, minimum=0):
    if type(value) not in (int, float) or not math.isfinite(value) or value < minimum:
        raise ValueError(f"{name} must be finite and >= {minimum}")
    return value


def integer(value, name, *, minimum=0, maximum=2**63 - 1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def workload_digest(config):
    return hashlib.sha256(
        json.dumps(
            config, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def require_aggregation_mode(mode, *, production):
    if mode not in {"federated-sync", "federated-async"}:
        raise ValueError(
            "explicit federated aggregation mode required; DDP is a separate executor"
        )
    if production and mode == "federated-async":
        raise PermissionError(
            "asynchronous model aggregation has no chain settlement profile; use the local experimental engine"
        )


@dataclass(frozen=True)
class CommunicationBudget:
    mode: str
    upload_bytes: int
    download_bytes: int
    exchanges: int
    compute_seconds: float
    deadline: int
    reserve_seconds: float = 5.0
    safety_factor: float = 2.0
    workload_sha256: str = ""

    def assess(
        self,
        *,
        upload_mbps,
        download_mbps,
        rtt_ms,
        measured_at,
        measurement_ttl,
        now,
        lease_until=None,
    ):
        if self.mode not in MODES:
            raise ValueError("unknown training communication mode")
        for name in ["upload_bytes", "download_bytes", "exchanges", "deadline"]:
            integer(getattr(self, name), name)
        for value, name in [
            (now, "now"),
            (measured_at, "measured_at"),
            (measurement_ttl, "measurement_ttl"),
        ]:
            integer(value, name)
        if (
            measurement_ttl == 0
            or measured_at > now
            or now >= measured_at + measurement_ttl
        ):
            raise PermissionError("network measurement expired or future-dated")
        for value, name in [
            (upload_mbps, "upload_mbps"),
            (download_mbps, "download_mbps"),
        ]:
            finite(value, name)
            if value == 0:
                raise ValueError("positive measured bandwidth required")
        finite(rtt_ms, "rtt_ms")
        finite(self.compute_seconds, "compute_seconds")
        finite(self.reserve_seconds, "reserve_seconds")
        finite(self.safety_factor, "safety_factor", minimum=1)
        until = self.deadline
        if lease_until is not None:
            integer(lease_until, "lease_until")
            until = min(until, lease_until)
        transfer = (
            8 * self.upload_bytes / (upload_mbps * 1e6)
            + 8 * self.download_bytes / (download_mbps * 1e6)
            + self.exchanges * rtt_ms / 1000
        )
        required = (
            self.compute_seconds + self.safety_factor * transfer + self.reserve_seconds
        )
        finite(required, "estimated duration")
        available = until - now
        if required >= available:
            raise PermissionError(
                f"{self.mode} communication/compute budget needs {required:.3f}s; only {available:.3f}s available"
            )
        return {
            "mode": self.mode,
            "status": "ADMITTED_ESTIMATE_ONLY",
            "transfer_seconds": transfer,
            "required_seconds": required,
            "available_seconds": available,
            "warning": "communication dominates compute"
            if transfer > self.compute_seconds
            else None,
        }

    def validate_ddp(self, config):
        if self.mode != "ddp" or self.workload_sha256 != workload_digest(config):
            raise PermissionError(
                "DDP budget must bind the exact funded workload; FL budgets cannot authorize gang training"
            )
        if config["distributed"]["parallelism"] != "ddp":
            raise PermissionError(
                "deadline budget is not calibrated for FSDP; use its existing performance profile"
            )
        m = config["model"]
        w = integer(m["width"], "model.width", minimum=1)
        layers = integer(m["layers"], "model.layers", minimum=1)
        context = integer(m["context"], "model.context", minimum=1)
        world_size = integer(
            config["distributed"]["world_size"], "distributed.world_size", minimum=2
        )
        steps = integer(config["training"]["steps"], "training.steps", minimum=1)
        for name in ["upload_bytes", "download_bytes", "exchanges"]:
            integer(getattr(self, name), name)
        # Exact ByteLM parameter count; test against the actual model. Float32.
        parameters = (512 + context) * w + layers * (12 * w * w + 13 * w) + 2 * w
        peers = world_size - 1
        # Deliberately conservative full-gradient peer exchange, initialization,
        # plus model+momentum checkpoint. No compression/overlap credit.
        minimum_bytes = 4 * parameters * (2 * peers * (steps + 1) + 2)
        minimum_exchanges = 2 * peers * (steps + 1) * (12 * layers + 5)
        if (
            min(self.upload_bytes, self.download_bytes) < minimum_bytes
            or self.exchanges < minimum_exchanges
        ):
            raise PermissionError(
                "DDP communication estimate understates workload-derived minimum"
            )

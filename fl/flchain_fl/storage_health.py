"""Health probes for the checkpoint and data-availability stores."""

from __future__ import annotations

import argparse
import os
import time
from typing import Any, Callable

from .ipfs_client import IPFSClient, LocalFileStorage
from .object_store import build_object_store
from .ops_report import OpsReportWriter

__all__ = [
    "main",
    "probe_configured_stores",
    "run_health_loop",
    "write_health_snapshot",
]


def _healthy(store: Any) -> bool:
    healthcheck = getattr(store, "healthcheck", None)
    if callable(healthcheck):
        return bool(healthcheck())
    try:
        store.list_keys("")
        return True
    except Exception:
        return False


def probe_configured_stores(env: dict[str, str] | None = None) -> dict[str, bool]:
    """Probe configured stores and return ``role:backend -> available``.

    An explicitly requested IPFS backend is reported unavailable when the
    client falls back to local storage; this keeps a production IPFS outage
    visible instead of silently presenting the fallback as healthy IPFS. Role
    prefixes keep a local DA store from overwriting a local checkpoint store.
    """

    environ = env if env is not None else dict(os.environ)
    availability: dict[str, bool] = {}

    object_backend = environ.get("FLCHAIN_OBJECT_STORE", "").strip().lower()
    if object_backend not in {"", "none", "disabled", "0"}:
        try:
            store = build_object_store(environ)
            if store is not None:
                name = str(getattr(store, "backend_name", object_backend))
                availability[f"storage-health:object-store:{name}"] = _healthy(store)
        except Exception:
            availability[f"storage-health:object-store:{object_backend}"] = False

    checkpoint_backend = environ.get("CHECKPOINT_BACKEND", "auto").strip().lower()
    checkpoint_path = environ.get("CHECKPOINT_PATH", "/tmp/flchain_checkpoints")
    if checkpoint_backend == "local":
        try:
            availability["storage-health:checkpoint:local"] = _healthy(
                LocalFileStorage(checkpoint_path)
            )
        except Exception:
            availability["storage-health:checkpoint:local"] = False
    elif checkpoint_backend in {"ipfs", "auto"}:
        try:
            client = IPFSClient(
                api_url=environ.get("IPFS_API_URL", "/ip4/127.0.0.1/tcp/5001"),
                fallback_path=checkpoint_path,
                allow_fallback=(checkpoint_backend != "ipfs"),
            )
            if checkpoint_backend == "ipfs" and not client.is_ipfs:
                availability["storage-health:checkpoint:ipfs"] = False
            else:
                availability[f"storage-health:checkpoint:{client.backend_name}"] = (
                    _healthy(client)
                )
        except Exception:
            availability["storage-health:checkpoint:ipfs"] = False
    return availability


def write_health_snapshot(
    writer: OpsReportWriter,
    env: dict[str, str] | None = None,
) -> dict[str, bool]:
    """Probe configured stores and merge their state into the ops report."""

    availability = probe_configured_stores(env)
    for backend, available in availability.items():
        writer.set_mapping_value("object_store_available", backend, int(available))
    return availability


def run_health_loop(
    writer: OpsReportWriter,
    *,
    watch: bool = False,
    interval: float = 30.0,
    env: dict[str, str] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, bool]:
    """Write one health snapshot, or continue until the process is stopped."""

    if interval <= 0:
        raise ValueError("interval must be positive")
    while True:
        availability = write_health_snapshot(writer, env)
        if not watch:
            return availability
        sleeper(interval)


def main(
    argv: list[str] | None = None,
    *,
    env: dict[str, str] | None = None,
) -> int:
    """Console entry point for one-shot and sidecar health probes."""

    parser = argparse.ArgumentParser(
        description="Write S3/IPFS/local health into the shared M8 ops report."
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="continue probing instead of writing one snapshot",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=30.0,
        help="seconds between probes in watch mode (default: 30)",
    )
    args = parser.parse_args(argv)
    if args.interval <= 0:
        parser.error("--interval must be positive")

    writer = OpsReportWriter.from_env("storage-health", env)
    if not writer.enabled:
        parser.error("FLCHAIN_OPS_REPORT_PATH must be set")

    run_health_loop(
        writer,
        watch=args.watch,
        interval=args.interval,
        env=env,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through console script
    raise SystemExit(main())

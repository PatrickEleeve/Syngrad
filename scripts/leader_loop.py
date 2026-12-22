#!/usr/bin/env python3
"""Round-leader daemon for the bonded aggregator (V2 production loop).

Runs next to the aggregator with the BONDED aggregator's key
(``CHAIN_SIGNER_URI``). Every pass it drives the leader-only transitions
of each configured task's aggregation round (``flchain_fl.leader``):
close_commits once the aggregator's gRPC round is aggregated, finalize the
seed, close the workers' spec-12 openings (grace window, laggards
dropped), publish the round DA objects (v2 checkpoint) and
propose_aggregate with the real ``da_manifest_hash``. Attestation belongs
to the verifier sidecars, cranking/settlement to the operator loop —
together the three daemons close the V2 loop without ``run_experiment``.

Environment:

  CHAIN_RPC_URL                    ws://node:9944
  CHAIN_SIGNER_URI                 bonded aggregator suri (required)
  TASK_ID / LEADER_TASK_IDS        task ids (comma separated)
  AGGREGATOR_URL                   the aggregator's own gRPC endpoint
  AGGREGATOR_AUTH_TOKEN            optional gRPC auth token
  LEADER_INTERVAL_SECONDS          pass interval (default 5)
  LEADER_OPENINGS_GRACE_SECONDS    openings grace window (default 60)
  LEADER_CHECKPOINT_MODEL          checkpoint model family
                                   (default WORKER_MODEL, then "demo-v2")
  FLCHAIN_DEPLOYMENT_MODE          production (default), local, or devnet;
                                   only non-production allows a missing DA store
  FLCHAIN_OBJECT_STORE=s3|local    DA store (required in production)

Reuses the operator/verifier loop skeleton: reconnect on websocket death,
idempotent passes, deterministic chain rejections tolerated.
"""

from __future__ import annotations

import json
import os
import time
import traceback

from flchain_fl.chain_client import SubstrateRPCClient
from flchain_fl.config import normalize_deployment_mode
from flchain_fl.leader import RoundLeader

RPC_URL = os.getenv("CHAIN_RPC_URL", "ws://node:9944")
TASK_IDS = [
    int(raw)
    for raw in os.getenv("LEADER_TASK_IDS", os.getenv("TASK_ID", "0")).split(",")
    if raw.strip()
]
INTERVAL = float(os.getenv("LEADER_INTERVAL_SECONDS", "5"))
OPENINGS_GRACE = float(os.getenv("LEADER_OPENINGS_GRACE_SECONDS", "60"))
# Per-shard rounds phase 3: one leader instance per (task, shard).
SHARDS = [int(raw) for raw in os.getenv("LEADER_SHARDS", "0").split(",") if raw.strip()]
CHECKPOINT_MODEL = (
    os.getenv("LEADER_CHECKPOINT_MODEL", "").strip()
    or os.getenv("WORKER_MODEL", "").strip()
    or "demo-v2"
)
AGGREGATOR_URL = os.getenv("AGGREGATOR_URL", "aggregator:8080")
# Default to the production posture (mirroring verifier_loop.py): only an
# explicit FLCHAIN_DEPLOYMENT_MODE=local/devnet allows starting without a
# working DA object store.
DEPLOYMENT_MODE = normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "production"))

#: Deterministic chain rejections that are expected in normal operation
#: (races with our own previous pass, another leader's slot, settled rounds).
_TOLERATED_MARKERS = (
    "PhaseMismatch",
    "NotRoundLeader",
    "DeadlineNotReached",
    "IntervalNotElapsed",
    "OpeningMissing",
    "DuplicateProposal",
)


class AggregatorAnchor:
    """gRPC adapter giving RoundLeader its aggregator's anchor + snapshot."""

    def __init__(self, url: str) -> None:
        from flchain_fl.worker import AggregatorClient

        self._worker_id = "leader-loop"
        self._client = AggregatorClient(
            url,
            tls_ca_cert_path=os.getenv("AGGREGATOR_CA_CERT_PATH"),
            auth_token=os.getenv("AGGREGATOR_AUTH_TOKEN"),
            worker_protocol_state=False,
        )
        self._client.wait_until_ready(timeout=30)

    def get_round_anchor(self, task_id: int, epoch: int):
        return self._client.get_round_anchor(
            worker_id=self._worker_id, task_id=task_id, epoch=epoch
        )

    def get_global_model(self, task_id: int) -> tuple[int, list[float]]:
        return self._client.fetch_global_model(
            worker_id=self._worker_id, task_id=task_id
        )


def _is_transport_error(exc: BaseException) -> bool:
    """True when *exc* indicates a broken WS/gRPC connection that needs reconnect."""
    if isinstance(exc, (OSError, ConnectionError, TimeoutError)):
        return True
    cls_name = type(exc).__name__.lower()
    mod_name = type(exc).__module__.lower()
    if "grpc" in mod_name or "websocket" in mod_name or "websocket" in cls_name:
        return True
    message = str(exc).lower()
    return any(
        marker in message
        for marker in (
            "connection closed",
            "connection reset",
            "broken pipe",
            "statuscode.unavailable",
            "channel closed",
            "socket is already closed",
            "eof",
        )
    )


def build_leaders() -> dict[tuple[int, int], RoundLeader]:
    from flchain_fl.object_store import build_object_store

    if DEPLOYMENT_MODE == "production" and os.getenv("CHAIN_ALLOW_DEV_KEYS", "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        raise RuntimeError(
            "CHAIN_ALLOW_DEV_KEYS=1 is forbidden in FLCHAIN_DEPLOYMENT_MODE=production"
        )
    signer_uri = os.getenv("CHAIN_SIGNER_URI")
    if not signer_uri:
        raise SystemExit(
            "CHAIN_SIGNER_URI is required (the bonded aggregator's key); "
            "set it before starting the leader loop"
        )
    chain = SubstrateRPCClient(
        RPC_URL,
        signer_uri=signer_uri,
        auto_seal=False,
    )
    anchor = AggregatorAnchor(AGGREGATOR_URL)
    store = None
    try:
        store = build_object_store()
    except Exception as exc:  # noqa: BLE001 - dev may deliberately run without DA
        if DEPLOYMENT_MODE == "production":
            raise RuntimeError(
                "production leader requires a working FLCHAIN_OBJECT_STORE"
            ) from exc
        print(f"leader: object store disabled: {exc}", flush=True)
    if DEPLOYMENT_MODE == "production" and store is None:
        raise RuntimeError(
            "production leader requires FLCHAIN_OBJECT_STORE=s3 (or an "
            "explicitly managed shared backend); refusing a zero DA manifest"
        )
    return {
        (task_id, shard): RoundLeader(
            chain,
            task_id,
            anchor=anchor,
            store=store,
            checkpoint_model=CHECKPOINT_MODEL,
            openings_grace_seconds=OPENINGS_GRACE,
            shard_index=shard,
        )
        for task_id in TASK_IDS
        for shard in SHARDS
    }


def _build_leaders_with_retry() -> dict[tuple[int, int], RoundLeader]:
    while True:
        try:
            return build_leaders()
        except OSError as exc:
            # Startup dependency (node / aggregator not ready yet) — keep
            # retrying instead of dying on first boot. Config errors
            # (SystemExit for a missing CHAIN_SIGNER_URI, RuntimeError for a
            # rejected dev key) are not caught here and fail fast.
            print(
                f"leader startup dependency unavailable: {exc}; "
                f"retrying in {INTERVAL}s",
                flush=True,
            )
            time.sleep(INTERVAL)


def main() -> None:
    leaders = _build_leaders_with_retry()
    print(
        f"leader loop: rpc={RPC_URL} aggregator={AGGREGATOR_URL} "
        f"tasks={TASK_IDS} interval={INTERVAL}s model={CHECKPOINT_MODEL}",
        flush=True,
    )
    while True:
        try:
            for (task_id, _shard), leader in leaders.items():
                try:
                    event = leader.run_once()
                    if event is not None:
                        print(json.dumps(event), flush=True)
                except Exception as exc:
                    message = str(exc)
                    if any(marker in message for marker in _TOLERATED_MARKERS):
                        continue
                    if _is_transport_error(exc):
                        raise
                    traceback.print_exc()
        except Exception:
            traceback.print_exc()
            # A node or aggregator restart leaves the websocket / gRPC channel
            # permanently broken; rebuild the clients and leaders holding them.
            try:
                leaders = build_leaders()
                print("leader clients reconnected", flush=True)
            except Exception:
                traceback.print_exc()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()

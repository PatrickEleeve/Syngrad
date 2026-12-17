#!/usr/bin/env python3
"""Operator loop: verify selected DP reveals and settle epochs continuously.

FL-PoW schedules probabilistic audits on the manifest-defined fraction of
submissions (25% in the current production profile); if nobody
resolves them the pending queue hits its on-chain bound and every further
submission fails with TooManyPendingAudits (observed in practice: the FL
layer froze at epoch 57 while the chain kept finalizing happily). Rewards
similarly only move when epochs are settled, and settling prunes old
verified commitments before *their* bound fills up.

Since spec 11 this loop is also the permissionless driver of the Aggregation
pallet's round state machine for V2 tasks: `crank_round` every pass (opens
round 1, times out stalled attempts — rotating the leader — and opens the
next round after the cadence interval), plus the `finalize_unattested` dev
bridge and `settle_round` bookkeeping. Per-shard rounds (phase 5): the
V2 driver runs once per shard in ``OPERATOR_SHARDS`` (comma separated,
default the legacy shard 0). V1 tasks keep the legacy fl-pow
`advance_task_epoch` crank. Before either profile's normal driver, a task-level
crank rescues entirely empty epochs after the on-chain grace period (spec 46).
``OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS`` (default 20) bounds retries, including
ambiguous submissions; all eligibility reads use one finalized snapshot.

Set ``OPERATOR_UNATTESTED_FINALIZE=0`` whenever verifier sidecars run —
the dev bridge would otherwise race the attestation committee and finalize
rounds before any vote lands. Default: on in local/dev mode (legacy
single-daemon behaviour), off in ``FLCHAIN_DEPLOYMENT_MODE=production`` —
which is also the default when the variable is unset, so a devnet run must
opt in explicitly.

Run one instance per devnet (any machine), e.g. in the worker image:

  docker run -d --name flchain-operator --restart unless-stopped \
      --network docker_default -v <repo>/fl:/app/fl:ro \
      -v <repo>/scripts/auditor_settle_loop.py:/app/loop.py:ro \
      -e PYTHONPATH=/app/fl -e CHAIN_ALLOW_DEV_KEYS=1 \
      -e FLCHAIN_DEPLOYMENT_MODE=devnet \
      --entrypoint python docker-worker /app/loop.py

Workers publish DP reveal material only after the corresponding commitment is
present in ``PendingAudits``. Production uses the role-scoped remote s3 or gcs reveal
repository; an explicitly acknowledged single-host rehearsal may retain the
local directory repository. Missing or unavailable reveal infrastructure does
not create a worker verdict. A local-only unverified bypass exists for
emergency development use, but is explicit and rejected in production.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import time
import traceback
from pathlib import Path

from flchain_fl.audit_object_store import (
    AuditRevealStoreRole,
    S3AuditRevealStore,
    build_audit_reveal_store,
)
from flchain_fl.audit_object_store_gcs import GCSAuditRevealStore
from flchain_fl.audit_transport import AuditRevealStore, AuditRevealStoreError
from flchain_fl.chain_client import SubstrateRPCClient, _validate_signer_uri
from flchain_fl.config import normalize_deployment_mode
from flchain_fl.settlement import PASS_SCORE_BPS, AuditorDaemon, SettlementDriver

RPC_URL = os.getenv("CHAIN_RPC_URL", "ws://node:9944")
TASK_ID = int(os.getenv("TASK_ID", "0"))
INTERVAL = float(os.getenv("OPERATOR_INTERVAL_SECONDS", "30"))
# Per-shard rounds (phase 5): shards whose round state machines this
# operator cranks/settles (comma separated; default the legacy shard 0).
OPERATOR_SHARDS = [
    int(raw) for raw in os.getenv("OPERATOR_SHARDS", "0").split(",") if raw.strip()
]
SETTLE_LAG = 1  # settle epochs strictly older than (current - SETTLE_LAG)
# Default to the production posture (mirroring verifier_loop.py): only an
# explicit FLCHAIN_DEPLOYMENT_MODE=local/devnet opts back into the
# single-daemon dev behaviour (UNATTESTED_FINALIZE, RESOLVE_AUDITS and the
# //Alice,//Bob,//Charlie committee URIs below).
DEPLOYMENT_MODE = normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "production"))
REVEAL_BACKEND = os.getenv("FLCHAIN_AUDIT_REVEAL_STORE", "").strip().lower()
REVEAL_DIRECTORY = os.getenv("FLCHAIN_DP_AUDIT_REVEAL_DIR")
MIN_DP_SIGMA_QUANTIZED = int(os.getenv("MIN_DP_SIGMA_QUANTIZED", "0"))
AUDIT_REVEAL_GRACE_BLOCKS = int(os.getenv("AUDIT_REVEAL_GRACE_BLOCKS", "20"))
AUDIT_COMMITTEE_RETRY_BLOCKS = int(os.getenv("AUDIT_COMMITTEE_RETRY_BLOCKS", "50"))
SETTLE_BATCHES_PER_TICK = int(os.getenv("OPERATOR_SETTLE_BATCHES_PER_TICK", "2"))
MATURE_BATCHES_PER_TICK = int(os.getenv("OPERATOR_MATURE_BATCHES_PER_TICK", "2"))
MATURE_ITEMS_PER_BATCH = int(os.getenv("OPERATOR_MATURE_ITEMS_PER_BATCH", "32"))
EMPTY_EPOCH_RETRY_BLOCKS = int(os.getenv("OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS", "20"))
AUDIT_CLEANUP_STATE = os.getenv(
    "OPERATOR_AUDIT_CLEANUP_STATE",
    "/var/lib/flchain-ops/audit-reveal-cleanup.json"
    if REVEAL_BACKEND or REVEAL_DIRECTORY
    else "",
)
_CLEANUP_SCHEMA = "flchain-audit-reveal-cleanup-v1"
_MAX_CLEANUP_STATE_BYTES = 4 * 1024 * 1024
_MAX_CLEANUP_ENTRIES = 4096


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


SINGLE_HOST_REHEARSAL = _env_flag("FLCHAIN_SINGLE_HOST_REHEARSAL", False)


# Attesting -> Finalized via the `finalize_unattested` DEV BRIDGE. With the
# verifier sidecars attesting for real (and the leader daemon proposing),
# this operator call would race the committee and finalize rounds BEFORE any
# vote lands — so it must be off wherever verifiers run. Default: on for
# local/dev (legacy single-daemon behaviour), off in production mode (where
# the chain's genesis `allow_unattested_finalize=false` rejects it anyway).
UNATTESTED_FINALIZE = _env_flag(
    "OPERATOR_UNATTESTED_FINALIZE", DEPLOYMENT_MODE != "production"
)


ALLOW_UNVERIFIED_AUDITS = _env_flag("OPERATOR_ALLOW_UNVERIFIED_AUDITS", False)
# The legacy single-operator resolver consumes (deletes) a reveal after one
# read. A production audit committee has multiple independent verifier
# readers, all of which must `peek` the same selected reveal. Therefore the
# operator is only an audit *closer* in production; explicit local/dev runs
# may retain the historical one-reader resolver.
RESOLVE_AUDITS = _env_flag("OPERATOR_RESOLVE_AUDITS", DEPLOYMENT_MODE != "production")
# Audit verdicts are a committee threshold vote (ceil(2c/3) of the DPoS
# delegates). On the dev/devnet chains the operator holds the well-known
# delegate keys and casts all votes itself; a production operator only
# controls its own delegate key and relies on the other validators' loops.
COMMITTEE_URIS = [
    uri.strip()
    for uri in os.getenv("OPERATOR_COMMITTEE_URIS", "//Alice,//Bob,//Charlie").split(
        ","
    )
    if uri.strip()
]


def build_chain() -> SubstrateRPCClient:
    # OPERATOR_SIGNER_URI gives the operator its own key so it never shares
    # a nonce sequence with a worker (see docs/SOAK_M1_RESULTS.md §7.5);
    # CHAIN_SIGNER_URI stays as the fallback for existing deployments.
    signer_uri = os.getenv("OPERATOR_SIGNER_URI") or os.getenv("CHAIN_SIGNER_URI")
    # Compose and the live-smoke harness intentionally export an empty value
    # for permissionless operators.  Treat that the same as an absent key;
    # passing ``""`` to SubstrateRPCClient makes it look like a configured,
    # but invalid, signer and prevents the operator from starting.
    sudo_uri = os.getenv("CHAIN_SUDO_URI") or None
    if DEPLOYMENT_MODE == "production":
        # Never fall back to the well-known dev keys in production: a bare
        # `//Alice` signer would cast committee votes with a public key.
        if not signer_uri:
            raise RuntimeError(
                "OPERATOR_SIGNER_URI (or CHAIN_SIGNER_URI) is required in "
                "production; refusing to fall back to the well-known dev key"
            )
        signer_env = (
            "OPERATOR_SIGNER_URI"
            if os.getenv("OPERATOR_SIGNER_URI")
            else "CHAIN_SIGNER_URI"
        )
        _validate_signer_uri(signer_env, signer_uri)
        # Audit voting, settlement, prune, and round cranks are permissionless
        # signed calls. Do not require the cold Root key in the auditor
        # container (Codex P1). If an operator optionally sets CHAIN_SUDO_URI,
        # still reject a well-known dev seed.
        if sudo_uri:
            _validate_signer_uri("CHAIN_SUDO_URI", sudo_uri)
    return SubstrateRPCClient(
        RPC_URL,
        signer_uri=signer_uri or "//Alice",
        sudo_uri=sudo_uri,
        auto_seal=False,
    )


AuditRevealRepository = AuditRevealStore | S3AuditRevealStore | GCSAuditRevealStore


def _build_operator_audit_reveal_store(
    chain,
    *,
    role: AuditRevealStoreRole,
    deployment_mode: str,
    environ: dict[str, str] | None = None,
) -> AuditRevealRepository | None:
    """Build a role-scoped operator repository pinned to chain genesis."""
    store_env = dict(os.environ if environ is None else environ)
    mode = deployment_mode.strip().lower()
    configured_mode = store_env.get("FLCHAIN_DEPLOYMENT_MODE", "").strip().lower()
    if configured_mode and configured_mode != mode:
        raise RuntimeError(
            "audit reveal deployment mode differs from FLCHAIN_DEPLOYMENT_MODE"
        )
    store_env["FLCHAIN_DEPLOYMENT_MODE"] = mode
    production = mode == "production"
    backend = store_env.get("FLCHAIN_AUDIT_REVEAL_STORE", "").strip().lower()
    directory = store_env.get("FLCHAIN_DP_AUDIT_REVEAL_DIR", "").strip()
    rehearsal = store_env.get("FLCHAIN_SINGLE_HOST_REHEARSAL", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }

    if not backend:
        if production:
            raise RuntimeError(
                "production operators require FLCHAIN_AUDIT_REVEAL_STORE=s3 or gcs; "
                "local storage requires both FLCHAIN_AUDIT_REVEAL_STORE=local "
                "and FLCHAIN_SINGLE_HOST_REHEARSAL=1"
            )
        if not directory:
            return None
        store_env["FLCHAIN_AUDIT_REVEAL_STORE"] = "local"
        backend = "local"

    if (
        production
        and backend not in {"s3", "gcs"}
        and not (backend == "local" and rehearsal)
    ):
        raise RuntimeError(
            "production operators require the remote s3 or gcs audit reveal store; "
            "FLCHAIN_AUDIT_REVEAL_STORE=local is allowed only with "
            "FLCHAIN_SINGLE_HOST_REHEARSAL=1"
        )

    genesis_reader = getattr(chain, "get_genesis_hash", None)
    if not callable(genesis_reader):
        raise RuntimeError(  # noqa: TRY004 - capability/configuration error
            "chain client cannot pin the audit reveal genesis hash"
        )
    try:
        genesis_hash = genesis_reader()
    except Exception as exc:
        raise RuntimeError("could not read the connected chain genesis hash") from exc

    return build_audit_reveal_store(
        store_env,
        role=role,
        genesis_hash=genesis_hash,
    )


def validate_audit_transport_config(
    *,
    deployment_mode: str,
    reveal_directory: str | None,
    reveal_backend: str | None = None,
    single_host_rehearsal: bool = False,
    allow_unverified_audits: bool,
    resolve_audits: bool = False,
    committee_uris: list[str] | None = None,
    cleanup_state_path: str | None = None,
) -> None:
    """Reject unsafe audit-loop settings before any vote is cast."""
    if deployment_mode.strip().lower() != "production":
        return
    if allow_unverified_audits:
        raise RuntimeError(
            "OPERATOR_ALLOW_UNVERIFIED_AUDITS is forbidden in production"
        )
    if resolve_audits:
        raise RuntimeError(
            "OPERATOR_RESOLVE_AUDITS is forbidden in production: the legacy "
            "resolver consumes the shared reveal needed by verifier committees"
        )
    backend = str(reveal_backend or "").strip().lower()
    if backend not in {"s3", "gcs"} and not (backend == "local" and single_host_rehearsal):
        raise RuntimeError(
            "production audit cleanup requires FLCHAIN_AUDIT_REVEAL_STORE=s3 or gcs; "
            "local is allowed only with FLCHAIN_SINGLE_HOST_REHEARSAL=1"
        )
    if backend == "local" and not reveal_directory:
        raise RuntimeError(
            "FLCHAIN_DP_AUDIT_REVEAL_DIR is required for a local rehearsal"
        )
    if not cleanup_state_path:
        raise RuntimeError("OPERATOR_AUDIT_CLEANUP_STATE is required in production")
    # The `//Alice,//Bob,//Charlie` default is the local/dev committee and
    # must never reach production: those keys are public.
    for uri in committee_uris or []:
        _validate_signer_uri("OPERATOR_COMMITTEE_URIS", uri)


class _SinglePendingAuditChain:
    """Delegate all calls except expose exactly one pending audit to a daemon."""

    def __init__(self, chain, entry: dict) -> None:
        self._chain = chain
        self._entry = dict(entry)

    def list_pending_audits(self, task_id: int) -> list[dict]:
        if int(self._entry.get("task_id", task_id)) != int(task_id):
            return []
        return [dict(self._entry)]

    def __getattr__(self, name: str):
        return getattr(self._chain, name)


def drain_pending_audits(
    chain,
    *,
    task_id: int,
    reveal_store: AuditRevealStore | None,
    committee_uris: list[str] | None,
    min_dp_sigma_quantized: int = 0,
    allow_unverified_audits: bool = False,
    reveal_grace_blocks: int = 20,
) -> tuple[int, int, int]:
    """Resolve available verified reveals; return ``(resolved, skipped, bypassed)``.

    Entries are handled individually so one missing worker reveal cannot make
    ``AuditorDaemon`` fail unrelated workers.  If an RPC vote fails after a
    reveal is consumed, the reveal is atomically put back for a later retry.
    """
    resolved = 0
    skipped = 0
    bypassed = 0
    for raw_entry in chain.list_pending_audits(task_id):
        entry = dict(raw_entry)
        key = (
            str(entry["worker"]),
            int(task_id),
            int(entry["epoch"]),
            int(entry["shard_index"]),
        )
        reveal = None
        if reveal_store is not None:
            try:
                reveal = reveal_store.consume(*key)
            except AuditRevealStoreError as exc:
                skipped += 1
                print(
                    f"audit reveal rejected: epoch={key[2]} worker={key[0]} "
                    f"error={exc}",
                    flush=True,
                )
                continue

        if reveal is None:
            if allow_unverified_audits:
                chain.resolve_audit(
                    task_id=task_id,
                    worker=key[0],
                    epoch=key[2],
                    shard_index=key[3],
                    passed=True,
                    audit_score_bps=PASS_SCORE_BPS,
                    committee_uris=committee_uris or None,
                )
                bypassed += 1
                print(
                    f"UNVERIFIED DEV AUDIT BYPASS: epoch={key[2]} worker={key[0]}",
                    flush=True,
                )
            else:
                requested_at = entry.get("requested_at")
                # The pallet always sets requested_at when scheduling an audit,
                # but if it is ever absent (older storage shape) do not skip
                # the entry forever — treat it as past its deadline and let the
                # failed-reveal path resolve it.
                if requested_at is None:
                    expired = True
                elif hasattr(chain, "get_block_number"):
                    expired = int(chain.get_block_number()) >= int(requested_at) + max(
                        1, int(reveal_grace_blocks)
                    )
                else:
                    expired = False
                if expired:
                    daemon = AuditorDaemon(
                        _SinglePendingAuditChain(chain, entry),
                        min_dp_sigma_quantized=min_dp_sigma_quantized,
                        committee_uris=committee_uris,
                    )
                    outcomes = daemon.resolve_pending(task_id, {})
                    resolved += len(outcomes)
                    print(
                        f"audit failed after reveal deadline: epoch={key[2]} "
                        f"worker={key[0]}",
                        flush=True,
                    )
                else:
                    skipped += 1
                    print(
                        f"audit awaiting selected reveal: epoch={key[2]} worker={key[0]}",
                        flush=True,
                    )
            continue

        daemon = AuditorDaemon(
            _SinglePendingAuditChain(chain, entry),
            min_dp_sigma_quantized=min_dp_sigma_quantized,
            committee_uris=committee_uris,
        )
        try:
            outcomes = daemon.resolve_pending(task_id, {key: reveal})
        except Exception:
            # Preserve the one-shot reveal if voting/RPC failed. Duplicate
            # committee votes are ignored by the chain client on retry.
            if reveal_store is not None:
                reveal_store.publish(*key, reveal)
            raise
        for outcome in outcomes:
            resolved += 1
            print(
                f"audit resolved: epoch={outcome.epoch} worker={outcome.worker} "
                f"passed={outcome.passed} reason={outcome.reason}",
                flush=True,
            )
    return resolved, skipped, bypassed


def _cleanup_entry_id(entry: dict) -> tuple[str, int, int, int]:
    return (
        str(entry["worker"]),
        int(entry["task_id"]),
        int(entry["epoch"]),
        int(entry["shard_index"]),
    )


def _load_cleanup_entries(path_value: str) -> list[dict]:
    path = Path(path_value)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return []
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RuntimeError("audit cleanup state must be a regular file")
    if info.st_size > _MAX_CLEANUP_STATE_BYTES:
        raise RuntimeError("audit cleanup state exceeds size limit")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema") != _CLEANUP_SCHEMA:
        raise RuntimeError("unsupported audit cleanup state schema")
    raw_entries = payload.get("entries")
    if not isinstance(raw_entries, list) or len(raw_entries) > _MAX_CLEANUP_ENTRIES:
        raise RuntimeError("audit cleanup state entries are malformed")
    entries: list[dict] = []
    for raw in raw_entries:
        if not isinstance(raw, dict):
            raise RuntimeError("audit cleanup entry is malformed")
        try:
            entry = {
                "worker": str(raw["worker"]),
                "task_id": int(raw["task_id"]),
                "epoch": int(raw["epoch"]),
                "shard_index": int(raw["shard_index"]),
                "audit_key": str(raw["audit_key"]),
                "retry_after_block": int(raw.get("retry_after_block", 0)),
            }
            if len(bytes.fromhex(entry["audit_key"])) != 32:
                raise ValueError("audit key length")
            if entry["retry_after_block"] < 0:
                raise ValueError("negative retry block")
            _cleanup_entry_id(entry)
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimeError("audit cleanup entry is malformed") from exc
        entries.append(entry)
    return entries


def _save_cleanup_entries(path_value: str, entries: list[dict]) -> None:
    if len(entries) > _MAX_CLEANUP_ENTRIES:
        raise RuntimeError("audit cleanup queue is full")
    path = Path(path_value)
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    encoded = json.dumps(
        {"schema": _CLEANUP_SCHEMA, "entries": entries},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(encoded) > _MAX_CLEANUP_STATE_BYTES:
        raise RuntimeError("audit cleanup state exceeds size limit")
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=".audit-cleanup-", suffix=".tmp"
    )
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
        if os.name == "posix":
            os.chmod(path, 0o600)
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def _schedule_reveal_cleanup(path_value: str, entry: dict) -> None:
    entries = _load_cleanup_entries(path_value)
    identity = _cleanup_entry_id(entry)
    if all(_cleanup_entry_id(existing) != identity for existing in entries):
        entries.append(dict(entry))
        _save_cleanup_entries(path_value, entries)


def _committee_retry_due(
    path_value: str,
    identity: tuple[str, int, int, int],
    now: int,
) -> bool:
    """Return whether the durable call-18 cooldown has elapsed."""
    for entry in _load_cleanup_entries(path_value):
        if _cleanup_entry_id(entry) == identity:
            return int(now) >= int(entry.get("retry_after_block", 0))
    return True


def _defer_committee_retry(
    path_value: str,
    identity: tuple[str, int, int, int],
    retry_after_block: int,
) -> None:
    """Write-ahead the next call-18 attempt so response loss cannot spin."""
    entries = _load_cleanup_entries(path_value)
    found = False
    for entry in entries:
        if _cleanup_entry_id(entry) == identity:
            entry["retry_after_block"] = int(retry_after_block)
            found = True
            break
    if not found:
        raise RuntimeError("audit retry state is missing its cleanup identity")
    _save_cleanup_entries(path_value, entries)


def prune_terminal_audit_reveals(
    chain,
    *,
    reveal_store: AuditRevealStore,
    cleanup_state_path: str,
) -> tuple[int, int]:
    """Delete reveals only after every vote/challenge reader is finished.

    The queue is persisted *before* `close_audit_vote`, closing the crash
    window where the pending audit disappears before the janitor remembers
    its key. A determinate base close deliberately remains in `PendingAudits`
    while its verdict is provisional, so settled state takes precedence over
    that queue: once the deadline expires, this janitor drives call 15 to
    finalize before deleting the reveal. An open challenge retains it until
    adjudication. An inconclusive base close has no challengeable verdict and
    is terminal as soon as `PendingAudits` disappears.
    """
    entries = _load_cleanup_entries(cleanup_state_path)
    if not entries:
        return (0, 0)
    now = int(chain.get_block_number())
    pending_by_task: dict[int, set[tuple[str, int, int, int]]] = {}
    retained: list[dict] = []
    deleted = 0
    for entry in entries:
        identity = _cleanup_entry_id(entry)
        task_id = identity[1]
        if task_id not in pending_by_task:
            pending_by_task[task_id] = {
                (
                    str(raw["worker"]),
                    task_id,
                    int(raw["epoch"]),
                    int(raw["shard_index"]),
                )
                for raw in chain.list_pending_audits(task_id)
            }
        key = bytes.fromhex(entry["audit_key"])
        settled = chain.settled_audit_vote(key)
        challenge_open = chain.audit_challenge_open(key)
        if settled is not None:
            deadline = int(settled["challenge_deadline"])
            if challenge_open or now < deadline:
                retained.append(entry)
                continue
            try:
                chain.prune_settled_audit_votes(
                    task_id, identity[0], identity[2], identity[3]
                )
            except Exception as exc:  # noqa: BLE001 - idempotent RPC race
                if "AuditNotFound" in str(exc):
                    # Another caller may have finalized between these RPC
                    # reads, or an upgrade node may expose the maps at
                    # slightly different snapshots. If our cached pending
                    # view still says the audit is live, retain one cycle and
                    # require a fresh observation before deleting evidence.
                    if identity in pending_by_task[task_id]:
                        retained.append(entry)
                        continue
                else:
                    retained.append(entry)
                    continue
        elif challenge_open:
            # Defensive: current runtime keeps SettledAuditVotes while a
            # challenge exists, but never delete evidence if those maps are
            # observed out of sync during an upgrade/RPC race.
            retained.append(entry)
            continue
        elif identity in pending_by_task[task_id]:
            # An unsettled base audit is still live. This check intentionally
            # follows the settled branch: provisional verdicts also remain in
            # PendingAudits until call 15 applies the sole worker-facing
            # result, and treating pending as authoritative first would
            # deadlock that finalization forever.
            retained.append(entry)
            continue

        try:
            reveal_store.delete(*identity)
        except (OSError, AuditRevealStoreError):
            # Retention, missing version identity, checksum/KMS metadata drift,
            # and remote availability are all typed store failures. None makes
            # terminal evidence safe to forget, and one bad entry must not
            # prevent the rest of the bounded queue from being examined.
            retained.append(entry)
            continue
        deleted += 1

    _save_cleanup_entries(cleanup_state_path, retained)
    return deleted, len(retained)


def close_elapsed_audit_votes(
    chain,
    *,
    task_id: int,
    cleanup_state_path: str | None = None,
    retry_backoff_blocks: int = 50,
) -> tuple[int, int]:
    """Permissionlessly tally elapsed committee votes without reading reveals.

    The selected reveal belongs to the verifier committee and is intentionally
    left untouched. This operator only closes vote windows after their on-chain
    deadline, which keeps queue progress independent of any one verifier while
    preserving the mailbox for every sampled member.
    """
    from flchain_fl.audit_committee import audit_key

    now = int(chain.get_block_number())
    closed = 0
    waiting = 0
    for raw_entry in chain.list_pending_audits(task_id):
        entry = dict(raw_entry)
        worker = str(entry["worker"])
        epoch = int(entry["epoch"])
        shard_index = int(entry["shard_index"])
        try:
            key = audit_key(
                int(task_id),
                bytes(chain.account_pubkey(worker)),
                epoch,
                shard_index,
            )
            if cleanup_state_path:
                # Register every still-pending reveal on first observation,
                # not only immediately before this process closes it. Closing
                # is permissionless: another operator can win that race and
                # remove PendingAudits before our next poll. Persisting while
                # the audit is open leaves the janitor enough identity to
                # honor the settled vote/challenge lifecycle afterwards.
                _schedule_reveal_cleanup(
                    cleanup_state_path,
                    {
                        "worker": worker,
                        "task_id": int(task_id),
                        "epoch": epoch,
                        "shard_index": shard_index,
                        "audit_key": key.hex(),
                    },
                )
            deadline = chain.audit_vote_deadline(key)
            if deadline is None:
                # A determinate base vote clears its live deadline/committee
                # but deliberately remains pending throughout the challenge
                # window. That is not a failed initial draw. Let the cleanup
                # janitor drive call 15 (or an open challenge) instead of
                # submitting call 18 and trying to reopen the base lifecycle.
                settled_reader = getattr(chain, "settled_audit_vote", None)
                if callable(settled_reader) and settled_reader(key) is not None:
                    waiting += 1
                    continue
                identity = (worker, int(task_id), epoch, shard_index)
                if cleanup_state_path and not _committee_retry_due(
                    cleanup_state_path, identity, now
                ):
                    waiting += 1
                    continue
                # A delayed selection whose verifier pool was temporarily
                # short remains pending and reward-escrowed. Spec 33 call 18
                # lets any signed operator retry the draw after availability
                # recovers; a failed draw is still a successful extrinsic and
                # retains the pending audit for a later pass.
                if cleanup_state_path:
                    # Write the cooldown before submitting. If the RPC
                    # response is lost after inclusion, a restart still waits
                    # instead of paying for the same successful/unavailable
                    # retry on every poll.
                    _defer_committee_retry(
                        cleanup_state_path,
                        identity,
                        now + max(1, int(retry_backoff_blocks)),
                    )
                chain.retry_audit_committee(int(task_id), worker, epoch, shard_index)
                waiting += 1
                continue
            if now < int(deadline):
                waiting += 1
                continue
            chain.close_audit_vote(int(task_id), worker, epoch, shard_index)
            closed += 1
        except Exception as exc:  # noqa: BLE001 - one audit must not block others
            if any(marker in str(exc) for marker in ("AuditVoteOpen", "AuditNotFound")):
                waiting += 1
                continue
            waiting += 1
            print(
                f"audit vote close deferred: epoch={epoch} worker={worker} error={exc}",
                flush=True,
            )
    return closed, waiting


def close_elapsed_audit_challenges(chain, *, task_id: int) -> tuple[int, int]:
    """Permissionlessly adjudicate elapsed second-opinion committees."""
    from flchain_fl.audit_committee import audit_key, challenge_key

    now = int(chain.get_block_number())
    closed = 0
    waiting = 0
    for raw_entry in chain.list_open_audit_challenges(task_id):
        entry = dict(raw_entry)
        worker = str(entry["worker"])
        epoch = int(entry["epoch"])
        shard_index = int(entry["shard_index"])
        try:
            base = audit_key(
                int(task_id),
                bytes(chain.account_pubkey(worker)),
                epoch,
                shard_index,
            )
            deadline = chain.audit_vote_deadline(challenge_key(base))
            if deadline is None or now < int(deadline):
                waiting += 1
                continue
            chain.close_audit_challenge(int(task_id), worker, epoch, shard_index)
            closed += 1
        except Exception as exc:  # noqa: BLE001 - isolate independent challenges
            if any(marker in str(exc) for marker in ("AuditVoteOpen", "AuditNotFound")):
                waiting += 1
                continue
            waiting += 1
            print(
                f"audit challenge close deferred: epoch={epoch} worker={worker} "
                f"error={exc}",
                flush=True,
            )
    return closed, waiting


def _build_chain_with_retry() -> SubstrateRPCClient:
    while True:
        try:
            return build_chain()
        except OSError as exc:
            # Startup dependency (node not up yet) — keep retrying instead of
            # dying on first boot. Config errors (RuntimeError/SystemExit) are
            # not caught here and fail fast.
            print(
                f"operator startup dependency unavailable: {exc}; "
                f"retrying in {INTERVAL}s",
                flush=True,
            )
            time.sleep(INTERVAL)


def discover_settlement_frontier(
    chain,
    *,
    task_id: int,
    current_epoch: int,
    settle_lag: int,
    configured_start: int | None = None,
) -> int:
    """Resume from the newest contiguous on-chain task settlement marker.

    Walking backwards from the latest eligible epoch makes the normal restart
    path O(1): a caught-up operator sees that marker immediately. An explicit
    ``OPERATOR_START_EPOCH`` remains available for repairing an unusual gap.
    """
    if configured_start is not None:
        return max(0, int(configured_start))
    latest_eligible = max(0, int(current_epoch) - max(0, int(settle_lag)) - 1)
    settled_reader = getattr(chain, "is_task_epoch_settled", None)
    if not callable(settled_reader):
        return 0
    cursor = latest_eligible
    while cursor > 0 and not settled_reader(int(task_id), cursor):
        cursor -= 1
    return cursor


class HistoryPruner:
    """Reclaim at most one old commitment page and one result buffer per tick."""

    def __init__(self, task_id: int):
        self.task_id = task_id
        self._last_attempt = None

    def run_once(self, chain):
        head = chain._get_finalized_head_hash()

        def read(module, storage, params=None):
            return chain._query_value(module, storage, params, block_hash=head)

        key = [self.task_id]
        task = read("TaskRegistry", "Tasks", key)
        if not task:
            return
        epoch = EmptyEpochCrank._uint(task["epoch"], "epoch")
        retention = EmptyEpochCrank._uint(chain._constant(
            "FlPow", "PruneRetentionEpochs", default=0, required=True, block_hash=head
        ), "retention")
        if not retention:
            raise ConnectionError("missing commitment retention window")
        before = epoch - retention
        if before <= 1:
            return
        block = EmptyEpochCrank._uint(read("System", "Number"), "block")
        if self._last_attempt is not None:
            old_epoch, last_block = self._last_attempt
            if old_epoch == epoch and block < last_block + 20:
                return
        self._last_attempt = epoch, block
        archived = read("FlPow", "ArchivedCommitmentEpochs", key)
        eligible = any(int(e) < before for e in archived)
        if not eligible:
            # Empty epochs may leave an old page in the hot slot.
            hot = read("FlPow", "VerifiedCommitments", key)
            eligible = any(int(row["epoch"]) < before for row in hot)
        if eligible:
            chain.prune_verified_commitments(self.task_id, before_epoch=before)
        results = read("FlPow", "AuditResults", key)
        if any(int(row["epoch"]) < before for row in results):
            chain.prune_audit_results(self.task_id, before_epoch=before)


class EmptyEpochCrank:
    """Preflight the signed empty-epoch rescue once per task, not per shard."""

    def __init__(self, chain, *, task_id: int, retry_blocks: int) -> None:
        if retry_blocks < 1:
            raise ValueError("OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS must be >= 1")
        self.chain = chain
        self.task_id = task_id
        self.retry_blocks = retry_blocks
        self._last_attempt: tuple[int, int, int] | None = None

    @staticmethod
    def _uint(value, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConnectionError(f"empty-epoch snapshot has invalid {field}")
        return value

    def run_once(self) -> bool:
        head = self.chain._get_finalized_head_hash()

        def query(pallet, storage, params=None):
            return self.chain._query_value(pallet, storage, params, block_hash=head)

        task = query("TaskRegistry", "Tasks", [self.task_id])
        if task is None:
            return False
        if not isinstance(task, dict):
            raise ConnectionError("empty-epoch snapshot has an invalid task")
        status = task.get("status")
        if status != "Assigned" and status != {"Assigned": None}:
            return False
        epoch = self._uint(task.get("epoch"), "epoch")
        started = query("TaskRegistry", "TaskEpochStartedAt", [self.task_id])
        if started is None:
            return False
        started = self._uint(started, "epoch start")
        block = self._uint(query("System", "Number"), "block number")
        grace = self._uint(
            self.chain._constant(
                "FlPow",
                "EmptyEpochGraceBlocks",
                default=0,
                required=True,
                block_hash=head,
            ),
            "grace period",
        )
        if grace < 1 or started > block:
            raise ConnectionError("empty-epoch snapshot has an invalid grace window")
        if block < started + grace:
            return False
        if self._last_attempt is not None:
            last_epoch, last_start, last_block = self._last_attempt
            if (epoch, started) == (last_epoch, last_start):
                if block < last_block + self.retry_blocks:
                    return False
        if query("TaskRegistry", "TaskCompletionRequests", [self.task_id]) is not None:
            return False
        # Only current work blocks rescue. The runtime never archives the
        # current epoch, and performs the same check again at dispatch.
        commitments = query("FlPow", "VerifiedCommitments", [self.task_id])
        if not isinstance(commitments, list):
            raise ConnectionError("empty-epoch snapshot has invalid commitments")
        for record in commitments:
            if not isinstance(record, dict):
                raise ConnectionError("empty-epoch snapshot has an invalid commitment")
            if self._uint(record.get("epoch"), "commitment epoch") == epoch:
                return False

        # Record before submission: an RPC timeout is not proof of non-inclusion.
        self._last_attempt = epoch, started, block
        try:
            self.chain.skip_empty_task_epoch(self.task_id)
        except Exception as exc:
            # A competing worker/operator or a completion request may have
            # changed best-head state since the finalized preflight.
            if any(
                marker in str(exc)
                for marker in (
                    "EpochNotEmpty",
                    "EpochGraceNotElapsed",
                    "EpochStartUnknown",
                    "TaskCompletionPending",
                    "TaskNotAssigned",
                    "TaskNotFound",
                )
            ):
                return False
            raise
        print(
            f"empty-epoch rescue: task={self.task_id} snapshot_epoch={epoch}",
            flush=True,
        )
        return True


class RewardMaturityCrank:
    """Bounded, state-aware driver for the permissionless maturity call.

    A signed no-op still costs a fee.  The driver therefore submits only when
    the FIFO cursor points at a due entry (or a consumed hole that the runtime
    must skip).  If a successful extrinsic does not advance the cursor, that
    exact cursor/next/pending frontier is quarantined across ticks until chain
    state changes, preventing an operator from paying for the same no-op
    forever.
    """

    def __init__(self, chain, *, max_batches: int, max_items: int) -> None:
        if int(max_batches) < 1:
            raise ValueError("max_batches must be >= 1")
        if int(max_items) < 1:
            raise ValueError("max_items must be >= 1")
        self.chain = chain
        self.max_batches = int(max_batches)
        self.max_items = int(max_items)
        self._stalled_frontier: tuple[int, int, str] | None = None

    def _frontier(self) -> tuple[int, int, dict | None]:
        cursor = int(self.chain.get_reward_maturity_cursor())
        next_reward_id = int(self.chain.get_next_reward_id())
        pending = (
            self.chain.get_pending_reward(cursor) if cursor < next_reward_id else None
        )
        return cursor, next_reward_id, pending

    @staticmethod
    def _fingerprint(
        frontier: tuple[int, int, dict | None],
    ) -> tuple[int, int, str]:
        cursor, next_reward_id, pending = frontier
        return (
            cursor,
            next_reward_id,
            json.dumps(pending, sort_keys=True, separators=(",", ":"), default=str),
        )

    def _is_due(self, frontier: tuple[int, int, dict | None]) -> bool:
        cursor, next_reward_id, pending = frontier
        if cursor >= next_reward_id:
            return False
        # A hole can arise after an entry has already been consumed; the
        # runtime crank is responsible for advancing across it.
        if pending is None:
            return True
        unlock_at = pending.get("unlock_at", pending.get("unlockAt"))
        if unlock_at is None:
            raise RuntimeError(
                "Rewards.PendingRewards cursor entry is missing unlock_at"
            )
        return int(self.chain.get_block_number()) >= int(unlock_at)

    def run_once(self) -> int:
        """Submit at most ``max_batches`` due cranks; return calls submitted."""
        submitted = 0
        for _ in range(self.max_batches):
            frontier = self._frontier()
            fingerprint = self._fingerprint(frontier)
            if fingerprint == self._stalled_frontier:
                break
            if not self._is_due(frontier):
                self._stalled_frontier = None
                break

            before_cursor = frontier[0]
            self.chain.mature_rewards(max_items=self.max_items)
            submitted += 1
            after = self._frontier()
            if after[0] <= before_cursor:
                self._stalled_frontier = self._fingerprint(after)
                break
            self._stalled_frontier = None
        return submitted


def round_crank_due(chain, task_id: int, shard: int) -> bool:
    """Avoid paying for a no-op on every poll of a live round.

    This is a transaction scheduling hint only. The pallet rechecks the
    attempt, deadlines and final verdicts. Every read uses one finalized head.
    """
    state = chain.get_finalized_round(task_id, shard_index=shard)
    if not state or state["phase"] not in {
        "Open",
        "CommitClosed",
        "SeedFinalized",
        "OpeningsVerified",
        "AggregateProposed",
        "Attesting",
    }:
        return True  # entry point for a new round or attempt
    head = state["finalized_head"]

    def read(pallet, name, params=None):
        return chain._query_value(pallet, name, params, block_hash=head)

    # An extrinsic submitted now will land after this finalized block.
    if read("System", "Number") >= state["phase_deadline"]:
        return True
    if state["phase"] != "SeedFinalized" or not chain.get_round_audit_pending(
        task_id, shard_index=shard, block_hash=head
    ):
        return False
    scope = [task_id, shard]
    if read("Aggregation", "AnomalyRequestRetries", scope):
        return True
    participants = read("Aggregation", "RoundParticipants", scope)
    if not participants:
        raise ConnectionError("replay hold has no finalized participant list")
    epoch = read("TaskRegistry", "Tasks", [task_id])["epoch"]
    passed = set()
    for row in read("FlPow", "AuditResults", [task_id]):
        if (
            row["task_id"] != task_id
            or row["epoch"] != epoch
            or row["shard_index"] != shard
            or row["worker"] not in participants
        ):
            continue
        if row["passed"] is False:
            return True  # crank the abort, never authorize a fold here
        if row["passed"] is True:
            passed.add(row["worker"])
    return passed == set(participants)


def main() -> None:
    if AUDIT_COMMITTEE_RETRY_BLOCKS < 1:
        raise RuntimeError("AUDIT_COMMITTEE_RETRY_BLOCKS must be >= 1")
    if SETTLE_BATCHES_PER_TICK < 1:
        raise RuntimeError("OPERATOR_SETTLE_BATCHES_PER_TICK must be >= 1")
    if MATURE_BATCHES_PER_TICK < 1:
        raise RuntimeError("OPERATOR_MATURE_BATCHES_PER_TICK must be >= 1")
    if MATURE_ITEMS_PER_BATCH < 1:
        raise RuntimeError("OPERATOR_MATURE_ITEMS_PER_BATCH must be >= 1")
    if EMPTY_EPOCH_RETRY_BLOCKS < 1:
        raise RuntimeError("OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS must be >= 1")
    validate_audit_transport_config(
        deployment_mode=DEPLOYMENT_MODE,
        reveal_directory=REVEAL_DIRECTORY,
        reveal_backend=REVEAL_BACKEND,
        single_host_rehearsal=SINGLE_HOST_REHEARSAL,
        allow_unverified_audits=ALLOW_UNVERIFIED_AUDITS,
        resolve_audits=RESOLVE_AUDITS,
        committee_uris=COMMITTEE_URIS,
        cleanup_state_path=AUDIT_CLEANUP_STATE or None,
    )
    chain = _build_chain_with_retry()
    driver = SettlementDriver(chain)
    maturity_crank = RewardMaturityCrank(
        chain,
        max_batches=MATURE_BATCHES_PER_TICK,
        max_items=MATURE_ITEMS_PER_BATCH,
    )
    history = HistoryPruner(TASK_ID)
    empty_epoch_crank = EmptyEpochCrank(
        chain, task_id=TASK_ID, retry_blocks=EMPTY_EPOCH_RETRY_BLOCKS
    )
    if RESOLVE_AUDITS and REVEAL_BACKEND == "s3":
        raise RuntimeError(
            "the legacy one-reader audit resolver cannot consume the remote "
            "S3 repository; set OPERATOR_RESOLVE_AUDITS=0 and run verifier "
            "committee sidecars"
        )
    resolver_store = (
        _build_operator_audit_reveal_store(
            chain,
            role=AuditRevealStoreRole.READER,
            deployment_mode=DEPLOYMENT_MODE,
        )
        if RESOLVE_AUDITS
        else None
    )
    janitor_store = (
        _build_operator_audit_reveal_store(
            chain,
            role=AuditRevealStoreRole.JANITOR,
            deployment_mode=DEPLOYMENT_MODE,
        )
        if AUDIT_CLEANUP_STATE
        else None
    )
    if AUDIT_CLEANUP_STATE and janitor_store is None:
        raise RuntimeError(
            "OPERATOR_AUDIT_CLEANUP_STATE requires a configured audit reveal store"
        )
    configured_start_raw = os.getenv("OPERATOR_START_EPOCH")
    configured_start = (
        int(configured_start_raw) if configured_start_raw is not None else None
    )
    last_settled = discover_settlement_frontier(
        chain,
        task_id=TASK_ID,
        current_epoch=chain.get_task_epoch(TASK_ID),
        settle_lag=SETTLE_LAG,
        configured_start=configured_start,
    )

    print(
        f"operator loop: rpc={RPC_URL} task={TASK_ID} interval={INTERVAL}s "
        f"unattested_finalize={int(UNATTESTED_FINALIZE)} "
        f"legacy_audit_resolver={int(RESOLVE_AUDITS)}",
        flush=True,
    )
    while True:
        try:
            # Reward settlement can be halted or too recent for pruning.
            # Maintain the page window independently and yield to audit work.
            try:
                history.run_once(chain)
            except Exception:
                traceback.print_exc()

            try:
                empty_epoch_crank.run_once()
            except Exception:
                traceback.print_exc()

            # 0b. Drive round/epoch progress, split by verification profile
            # (spec 11):
            #
            # * V2 tasks: the Aggregation pallet is the epoch driver — a
            #   Finalized round advances task.epoch. The operator runs the
            #   PERMISSIONLESS side of the state machine every pass:
            #   `crank_round` (open round 1 / time out a stalled attempt,
            #   rotating the leader / open the next round after the cadence
            #   interval), plus `finalize_unattested` (dev bridge) and
            #   `settle_round` bookkeeping. The leader-only transitions
            #   (close_commits/finalize_seed/propose_aggregate) belong to the
            #   bonded aggregator — scripts/leader_loop.py, not this loop.
            # * V1 tasks: keep the legacy fl-pow `advance_task_epoch` crank
            #   (gated on-chain on >=1 verified commitment for the epoch).
            try:
                profile = chain.get_task_verification_profile(TASK_ID)
            except Exception:
                profile = None
                traceback.print_exc()
            if profile == "V2Sketch":
                # Per-shard rounds (phase 5): the permissionless side of the
                # state machine runs once per configured shard
                # (OPERATOR_SHARDS, default the legacy shard 0).
                for shard in OPERATOR_SHARDS:
                    try:
                        if round_crank_due(chain, TASK_ID, shard):
                            chain.crank_round(TASK_ID, shard_index=shard)
                            state = chain.get_round(TASK_ID, shard_index=shard) or {}
                            print(
                                f"crank_round[shard {shard}]: round={state.get('round_id')} "
                                f"attempt={state.get('attempt')} phase={state.get('phase')}",
                                flush=True,
                            )
                    except Exception as exc:
                        # Deterministic "nothing to do" outcomes are expected on
                        # most passes; anything else is worth logging.
                        message = str(exc)
                        if not any(
                            marker in message
                            for marker in (
                                "DeadlineNotReached",
                                "IntervalNotElapsed",
                                "TaskNotAssignable",
                                "TaskNotFound",
                                "NoAggregators",
                            )
                        ):
                            traceback.print_exc()
                    try:
                        state = chain.get_round(TASK_ID, shard_index=shard)
                        if state and state.get("phase") == "Attesting":
                            # With OPERATOR_UNATTESTED_FINALIZE=0 the round stays
                            # Attesting until the verifier committee's quorum
                            # finalizes (or challenges) it — the dev bridge would
                            # race and preempt the vote.
                            if UNATTESTED_FINALIZE:
                                chain.finalize_unattested(TASK_ID, shard_index=shard)
                                print(
                                    f"round {state['round_id']} (shard {shard}) "
                                    "finalized (unattested dev bridge)",
                                    flush=True,
                                )
                        elif state and state.get("phase") == "Finalized":
                            chain.settle_round(
                                TASK_ID, int(state["round_id"]), shard_index=shard
                            )
                            print(
                                f"round {state['round_id']} (shard {shard}) settled",
                                flush=True,
                            )
                    except Exception:
                        traceback.print_exc()
            elif profile == "V1Norm":
                try:
                    cur = chain.get_task_epoch(TASK_ID)
                    if any(
                        int(dict(x).get("epoch", -1)) == cur
                        for x in chain.list_commitments(TASK_ID)
                    ):
                        chain.advance_task_epoch(TASK_ID)
                        new = chain.get_task_epoch(TASK_ID)
                        if new != cur:
                            print(f"advanced epoch {cur} -> {new}", flush=True)
                except Exception:
                    traceback.print_exc()

            # 1. Production leaves the shared selected reveal untouched for
            # every sampled verifier and only closes elapsed committee votes.
            # The destructive one-reader resolver remains explicit dev-only.
            try:
                if RESOLVE_AUDITS:
                    # Dev/local deployments still need the same recoverable
                    # committee bootstrap as production. This pass retries a
                    # missing draw (and closes an already elapsed window)
                    # before the legacy single-reader resolver attempts to
                    # cast votes.
                    close_elapsed_audit_votes(
                        chain,
                        task_id=TASK_ID,
                        cleanup_state_path=AUDIT_CLEANUP_STATE or None,
                        retry_backoff_blocks=AUDIT_COMMITTEE_RETRY_BLOCKS,
                    )
                    drain_pending_audits(
                        chain,
                        task_id=TASK_ID,
                        reveal_store=resolver_store,
                        committee_uris=COMMITTEE_URIS,
                        min_dp_sigma_quantized=MIN_DP_SIGMA_QUANTIZED,
                        allow_unverified_audits=ALLOW_UNVERIFIED_AUDITS,
                        reveal_grace_blocks=AUDIT_REVEAL_GRACE_BLOCKS,
                    )
                else:
                    close_elapsed_audit_votes(
                        chain,
                        task_id=TASK_ID,
                        cleanup_state_path=AUDIT_CLEANUP_STATE or None,
                        retry_backoff_blocks=AUDIT_COMMITTEE_RETRY_BLOCKS,
                    )
                    close_elapsed_audit_challenges(chain, task_id=TASK_ID)
                    if janitor_store is not None and AUDIT_CLEANUP_STATE:
                        deleted, retained = prune_terminal_audit_reveals(
                            chain,
                            reveal_store=janitor_store,
                            cleanup_state_path=AUDIT_CLEANUP_STATE,
                        )
                        if deleted:
                            print(
                                "audit reveal cleanup: "
                                f"deleted={deleted} retained={retained}",
                                flush=True,
                            )
            except Exception:
                traceback.print_exc()

            # 1b. Mature only a due FIFO prefix.  This is deliberately a
            # separate bounded crank from epoch settlement: settled rewards
            # cross a post-settlement block boundary before becoming
            # claimable, and a premature signed call would waste a fee.
            try:
                matured_batches = maturity_crank.run_once()
                if matured_batches:
                    print(
                        "reward maturity: submitted "
                        f"{matured_batches} bounded batch(es)",
                        flush=True,
                    )
            except Exception:
                traceback.print_exc()

            # 2. Record contributions + settle every fully-elapsed epoch.
            current = chain.get_task_epoch(TASK_ID)
            pending_epochs = {
                int(dict(entry)["epoch"])
                for entry in chain.list_pending_audits(TASK_ID)
            }
            for past in range(
                last_settled + 1, max(current - SETTLE_LAG, last_settled)
            ):
                try:
                    if chain.is_task_epoch_settled(TASK_ID, past):
                        last_settled = past
                        continue
                    if past in pending_epochs:
                        print(
                            f"settlement deferred: epoch {past} has unresolved audit work",
                            flush=True,
                        )
                        break
                    recorded = driver.record_contributions(TASK_ID, past)
                    snapshot = driver.settle(
                        past,
                        task_id=TASK_ID,
                        max_batches=SETTLE_BATCHES_PER_TICK,
                    )
                    if not snapshot.complete:
                        print(
                            f"settlement yielded: epoch {past} submitted "
                            f"{snapshot.batches_submitted} bounded batch(es)",
                            flush=True,
                        )
                        break
                    print(
                        f"settled epoch {past} (contributions={recorded})", flush=True
                    )
                    last_settled = past
                except Exception:
                    traceback.print_exc()
                    # Do not advance past a failed / still-open epoch: later
                    # tasks' recipients would never be revisited (Codex P1).
                    break
        except Exception:
            traceback.print_exc()
            # A node restart leaves the websocket permanently broken; rebuild
            # the client (and the driver holding it) so the next pass works.
            try:
                new_chain = build_chain()
                new_resolver_store = (
                    _build_operator_audit_reveal_store(
                        new_chain,
                        role=AuditRevealStoreRole.READER,
                        deployment_mode=DEPLOYMENT_MODE,
                    )
                    if RESOLVE_AUDITS
                    else None
                )
                new_janitor_store = (
                    _build_operator_audit_reveal_store(
                        new_chain,
                        role=AuditRevealStoreRole.JANITOR,
                        deployment_mode=DEPLOYMENT_MODE,
                    )
                    if AUDIT_CLEANUP_STATE
                    else None
                )
                new_driver = SettlementDriver(new_chain)
                new_maturity_crank = RewardMaturityCrank(
                    new_chain,
                    max_batches=MATURE_BATCHES_PER_TICK,
                    max_items=MATURE_ITEMS_PER_BATCH,
                )
                # Publish the replacement set atomically only after the
                # repository has been pinned to the replacement chain's
                # genesis. A failed reconfiguration leaves the old set intact
                # and the next pass retries the full reconnect.
                chain = new_chain
                resolver_store = new_resolver_store
                janitor_store = new_janitor_store
                driver = new_driver
                maturity_crank = new_maturity_crank
                empty_epoch_crank.chain = new_chain
                print("rpc client reconnected", flush=True)
            except Exception:
                traceback.print_exc()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()

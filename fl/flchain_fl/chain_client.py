from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import logging
import os
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, ClassVar
from urllib.parse import urlsplit

from ._encoding import int_to_bytes as _int_to_bytes
from ._encoding import mapping_get as _mapping_get
from .config import normalize_deployment_mode
from .receipts import (
    COMPLETION_RECEIPT_INDEX,
    COMPLETION_RECEIPT_PROTOCOL_VERSIONS,
)
from .round_commitment import CommitmentBundle

logger = logging.getLogger(__name__)

PUBLIC_DEV_KEY_URIS = frozenset(
    {"//Alice", "//Bob", "//Charlie", "//Dave", "//Eve", "//Ferdie"}
)

# AccountId32 encoding of `PalletId(*b"fl/rewar").into_account_truncating()`:
# `TypeId("modl") || SCALE(PalletId) || SCALE(()) || trailing zeroes`.
# The protocol manifest and a dedicated test lock this public account identity
# to the runtime source so monitoring cannot silently query the wrong pot.
REWARD_POT_ACCOUNT_ID_HEX = "0x" + (b"modl" + b"fl/rewar" + bytes(20)).hex()


def _commitment_is_verified(
    commitments: list[Any],
    *,
    worker_id: str,
    epoch: int,
    shard_index: int = 0,
    identities: set[str] | None = None,
) -> bool:
    """Whether ``list_commitments`` contains a matching verified record."""
    aliases = {str(worker_id or "")}
    if identities:
        aliases.update(str(item) for item in identities if item)
    aliases.discard("")
    if not aliases:
        return False
    for raw in commitments or []:
        record = dict(raw) if not isinstance(raw, dict) else raw
        if int(record.get("epoch", -1)) != int(epoch):
            continue
        if int(record.get("shard_index", 0)) != int(shard_index):
            continue
        account = str(record.get("worker") or record.get("worker_id") or "")
        if account in aliases:
            return True
    return False


def _account_identity_bytes(account: Any) -> bytes:
    """Canonical public-key bytes for a runtime account identity.

    Substrate storage may expose an ``AccountId32`` as raw bytes, a 0x-prefixed
    hex string, or an SS58 address.  Data-plane registration carries the raw
    public key, so payload commitments must join on bytes rather than on the
    display form (whose SS58 prefix is not part of the identity).  Plain names
    remain supported for the in-memory test backend.
    """

    if isinstance(account, (bytes, bytearray, memoryview)):
        return bytes(account)
    text = str(account or "")
    if text.startswith("0x") and len(text) == 66:
        # A 0x-prefixed 64-hex string is unambiguously meant to be a raw
        # public key — never reinterpret a malformed one as a name.
        return bytes.fromhex(text[2:])
    try:
        from flchain_fl._substrate.utils.ss58 import ss58_decode

        return bytes.fromhex(ss58_decode(text))
    except ImportError:
        return text.encode()
    except Exception:  # noqa: BLE001 - decode failed
        if _looks_like_ss58(text):
            raise ValueError(f"malformed SS58 address: {text!r}")
        # Plain in-memory identity names (local-mode doubles), not accounts.
        return text.encode()


_SS58_ALPHABET = frozenset("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")


def _looks_like_ss58(text: str) -> bool:
    """Heuristic: could this string have been intended as an SS58 address?

    A 32-byte account in SS58 renders as ~47-48 base58 chars. If a string in
    that shape fails to decode, silently re-encoding it as UTF-8 would mint a
    DIFFERENT identity — comparisons could then appear to succeed while
    enforcing nothing. Fail closed instead.
    """
    return 44 <= len(text) <= 56 and all(c in _SS58_ALPHABET for c in text)


def _find_vector_commitment(
    commitments: list[Any],
    *,
    worker_identity: bytes,
    epoch: int,
    shard_index: int,
) -> dict[str, Any] | None:
    """Return one exact verified vector commitment, or ``None``.

    ``VerifiedCommitments`` is already the pallet's post-verification storage;
    this helper only performs the exact scope/identity join needed by the
    aggregator before it accepts off-chain payload bytes.
    """

    expected = bytes(worker_identity)
    if not expected:
        return None
    matched: dict[str, Any] | None = None
    for raw in commitments or []:
        record = dict(raw) if not isinstance(raw, dict) else dict(raw)
        if int(record.get("epoch", -1)) != int(epoch):
            continue
        if int(record.get("shard_index", 0)) != int(shard_index):
            continue
        account = record.get("worker", record.get("worker_id", ""))
        if _account_identity_bytes(account) != expected:
            continue
        # More than one matching entry would violate the pallet's uniqueness
        # key.  Refuse ambiguity rather than selecting one by list order.
        if matched is not None:
            raise RuntimeError(
                "multiple verified commitments exist for one worker/task/epoch/shard"
            )
        matched = record
    return matched


def _validate_signer_uri(label: str, value: str) -> None:
    if not value:
        raise RuntimeError(f"{label} is required for Substrate RPC signing")
    # ANY bare `//path` URI is derived from the well-known PUBLIC substrate
    # dev phrase — not just the six named accounts. `//Alice//stash`,
    # `//prod-signer` and friends are equally public, and the old
    # exact-match list waved them through into production.
    is_dev_derivation = value.startswith("//") or value in PUBLIC_DEV_KEY_URIS
    if is_dev_derivation and os.getenv("CHAIN_ALLOW_DEV_KEYS", "0") != "1":
        raise RuntimeError(
            f"{label} is a public dev-phrase derivation ({value!r}); production "
            "signers must use a mnemonic/seed URI. Set CHAIN_ALLOW_DEV_KEYS=1 "
            "only for local tests"
        )


def _warn_if_plaintext_rpc_endpoint(rpc_url: str) -> None:
    """Warn when production mode reaches the node over plaintext ``ws://``.

    A cleartext endpoint gives the endpoint operator full censorship power
    over this client's extrinsics — for example starving a
    ``reveal_audit_vote`` until the chain applies the missed-reveal slash
    (``MissedRevealSlashBps``). This stays a warning, never an error: local
    development legitimately runs ``ws://``.
    """
    mode = normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local"))
    if mode != "production":
        return
    try:
        parsed = urlsplit(str(rpc_url))
    except ValueError:
        return
    if parsed.scheme != "ws":
        return
    host = (parsed.hostname or "").strip().lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    logger.warning(
        "FLCHAIN_DEPLOYMENT_MODE=production with a plaintext ws:// RPC endpoint "
        "%s: the endpoint operator can observe and censor this client's "
        "extrinsics (e.g. starving reveal_audit_vote until MissedRevealSlashBps "
        "applies); prefer wss:// or a trusted network path",
        rpc_url,
    )


@dataclass(slots=True)
class TaskRecord:
    task_id: int
    model_hash: str
    submissions: list[dict[str, Any]] = field(default_factory=list)
    epoch: int = 1
    num_shards: int = 1


@dataclass(frozen=True, slots=True)
class AuditPruneSnapshot:
    """Audit work and retirement guards from one finalized chain state."""

    task_epoch: int
    pending_audits: tuple[dict[str, Any], ...]
    selection_pending: frozenset[tuple[int, str]]
    finalized_block_hash: str


class AuditRevealContextError(RuntimeError):
    """A finalized audit-reveal context exists but cannot be verified."""


@dataclass(frozen=True, slots=True)
class AuditExecutionPolicy:
    """Immutable, exact chain policy bound into a protocol-v5 reveal."""

    epsilon_quantized: int
    epsilon_scale: int
    min_reexecuted_steps: int
    model_runtime_fingerprint: bytes
    calibration_manifest_hash: bytes

    def __post_init__(self) -> None:
        if not 0 < int(self.epsilon_quantized) <= 0xFFFF_FFFF_FFFF_FFFF:
            raise ValueError("epsilon_quantized must be a positive u64")
        if not 0 <= int(self.epsilon_scale) <= 18:
            raise ValueError("epsilon_scale must be in the range 0..18")
        if not 0 < int(self.min_reexecuted_steps) <= 0xFFFF:
            raise ValueError("min_reexecuted_steps must be a positive u16")
        object.__setattr__(self, "epsilon_quantized", int(self.epsilon_quantized))
        object.__setattr__(self, "epsilon_scale", int(self.epsilon_scale))
        object.__setattr__(self, "min_reexecuted_steps", int(self.min_reexecuted_steps))
        object.__setattr__(
            self,
            "model_runtime_fingerprint",
            _strict_hash32_bytes(
                self.model_runtime_fingerprint,
                field="model_runtime_fingerprint",
            ),
        )
        object.__setattr__(
            self,
            "calibration_manifest_hash",
            _strict_hash32_bytes(
                self.calibration_manifest_hash,
                field="calibration_manifest_hash",
            ),
        )
        if not any(self.model_runtime_fingerprint):
            raise ValueError("model_runtime_fingerprint must be non-zero")
        if not any(self.calibration_manifest_hash):
            raise ValueError("calibration_manifest_hash must be non-zero")

    @property
    def epsilon(self) -> float:
        return self.epsilon_quantized / float(10**self.epsilon_scale)


@dataclass(frozen=True, slots=True)
class AuditRevealContext:
    """Immutable protocol-v5 reveal bindings from one finalized chain state."""

    finalized_block_hash: str
    genesis_hash: bytes
    task_id: int
    worker_account: bytes
    epoch: int
    shard_index: int
    audit_key: bytes
    beacon: bytes
    num_leaves: int
    selected_steps: tuple[int, ...]
    audit_policy_id: int
    audit_policy: AuditExecutionPolicy
    update_root: bytes
    masked_payload_hash: bytes
    transcript_root: bytes
    training_commitment: bytes
    payload_root: bytes | None
    reveal_digest: bytes | None
    protocol_version: int | None = None

    def __post_init__(self) -> None:
        # The envelope codec owns the version this context must carry. Track
        # it instead of pinning a literal: spec 37/41/43 bumped
        # ``audit_reveal_v5.FL_PROTOCOL_VERSION`` while a literal ``5`` stayed
        # here and silently broke every real reveal until found in audit.
        from .audit_reveal_v5 import (
            FL_PROTOCOL_VERSION as _AUDIT_REVEAL_FL_PROTOCOL_VERSION,
        )

        if self.protocol_version is not None and int(self.protocol_version) != (
            _AUDIT_REVEAL_FL_PROTOCOL_VERSION
        ):
            raise ValueError(
                "audit-reveal context protocol_version must be "
                f"{_AUDIT_REVEAL_FL_PROTOCOL_VERSION}"
            )
        if not isinstance(self.audit_policy, AuditExecutionPolicy):
            raise TypeError("audit_policy must be an AuditExecutionPolicy")
        object.__setattr__(self, "protocol_version", _AUDIT_REVEAL_FL_PROTOCOL_VERSION)
        object.__setattr__(self, "task_id", int(self.task_id))
        object.__setattr__(self, "epoch", int(self.epoch))
        object.__setattr__(self, "shard_index", int(self.shard_index))
        object.__setattr__(self, "audit_policy_id", int(self.audit_policy_id))
        if not 0 <= self.task_id <= 0xFFFF_FFFF_FFFF_FFFF:
            raise ValueError("task_id must fit u64")
        if not 0 <= self.epoch <= 0xFFFF_FFFF:
            raise ValueError("epoch must fit u32")
        if not 0 <= self.shard_index <= 0xFFFF:
            raise ValueError("shard_index must fit u16")
        if not 0 <= self.audit_policy_id <= 0xFFFF_FFFF:
            raise ValueError("audit_policy_id must fit u32")
        for name in (
            "genesis_hash",
            "worker_account",
            "audit_key",
            "beacon",
            "update_root",
            "masked_payload_hash",
            "transcript_root",
            "training_commitment",
        ):
            object.__setattr__(
                self,
                name,
                _strict_hash32_bytes(getattr(self, name), field=name),
            )
        for name in ("payload_root", "reveal_digest"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(
                    self,
                    name,
                    _strict_hash32_bytes(value, field=name),
                )
        if self.reveal_digest is not None and not any(self.reveal_digest):
            raise ValueError("reveal_digest must be non-zero")
        for name in (
            "genesis_hash",
            "worker_account",
            "audit_key",
            "update_root",
            "transcript_root",
            "training_commitment",
        ):
            if not any(getattr(self, name)):
                raise ValueError(f"{name} must be non-zero")
        if self.payload_root is not None and not any(self.payload_root):
            raise ValueError("payload_root must be non-zero when present")
        object.__setattr__(self, "num_leaves", int(self.num_leaves))
        if self.num_leaves <= 0:
            raise ValueError("num_leaves must be positive")
        selected = tuple(int(step) for step in self.selected_steps)
        if (
            not selected
            or selected != tuple(sorted(set(selected)))
            or any(step < 0 or step >= self.num_leaves for step in selected)
        ):
            raise ValueError(
                "selected_steps must be distinct, sorted transcript indices"
            )
        if len(selected) < self.audit_policy.min_reexecuted_steps:
            raise ValueError("selected_steps do not satisfy the audit policy")
        object.__setattr__(self, "selected_steps", selected)


#: Phases of the on-chain aggregation-round state machine mirrored by the
#: in-memory client (chain/pallets/aggregation, spec 11).
_LIVE_ROUND_PHASES = (
    "Open",
    "CommitClosed",
    "SeedFinalized",
    "OpeningsVerified",
    "Attesting",
)
_TERMINAL_ROUND_PHASES = ("Finalized", "Settled", "Closed")


class InMemoryChainClient:
    #: Leader identity used for the single in-memory bonded aggregator.
    IN_MEMORY_LEADER = "in-memory"

    def __init__(self) -> None:
        self.tasks: dict[int, TaskRecord] = {}
        #: task_id -> pending audit requests (mirrors FlPow.PendingAudits).
        self.pending_audits: dict[int, list[dict[str, Any]]] = {}
        # Delayed selections not yet resolved, keyed like
        # PendingSelectionsByEpochWorker. Tests may populate this explicitly;
        # zero is the normal in-memory default once selection has resolved.
        self.pending_selection_counts: dict[tuple[int, str], int] = {}
        # Task parameter-set tag that V2 commitments must carry (the
        # in-memory twin of ``SketchConfig::params_id``).
        self.task_params_ids: dict[int, bytes] = {}
        self.aggregator_bonded = False
        # Aggregation pallet mirror, keyed PER SHARD (per-shard rounds
        # phase 3, docs/PER_SHARD_ROUNDS.md — the executable spec for the
        # phase-4 pallet keying): live round state per (task, shard),
        # terminal outcomes per (task, shard, round), canonical checkpoint
        # per (task, shard). Legacy single-shard flows are shard 0.
        self.rounds: dict[tuple[int, int], dict[str, Any]] = {}
        self.round_outcomes: dict[tuple[int, int, int], dict[str, Any]] = {}
        # Twin of `Aggregation.FinalizedEpochRounds`: (task, epoch) ->
        # [(shard, round_id), ...], written when the epoch barrier completes.
        self.finalized_epoch_rounds: dict[tuple[int, int], list[tuple[int, int]]] = {}
        self._epoch_shard_rounds: dict[tuple[int, int], dict[int, int]] = {}
        self.canonical_checkpoints: dict[tuple[int, int], dict[str, Any]] = {}
        # Epoch barrier, keyed by (task_id, training_epoch) like the
        # spec-23 pallet: shards that OPENED a round this task epoch, and
        # shards whose round has FINALIZED. The task epoch advances only when
        # every active shard finalized, and the finalizing shard set carries
        # forward into the next epoch.
        self.epoch_active_shards: dict[tuple[int, int], set[int]] = {}
        self.epoch_shard_progress: dict[tuple[int, int], set[int]] = {}
        # M4 mirror: aggregator endpoint registry and attestation votes.
        self.aggregator_endpoints: dict[str, str] = {}
        #: Size of the mirrored attestation committee (quorum = ceil(2c/3)).
        self.committee_size = 1
        self.attestation_votes: dict[tuple[int, int], dict[str, bool]] = {}
        # (task, shard, round) -> {reporter: loss_delta_milli} (spec 14).
        self.round_loss_reports: dict[tuple[int, int, int], dict[str, int]] = {}
        # (task, shard, round) -> pinned validation_set_hash (spec 14).
        self.round_loss_validation: dict[tuple[int, int, int], bytes] = {}
        # Local mirror of the immutable VRF registry used by the DP audit
        # beacon/proof path. Production stores these in FlPow.
        self.vrf_public_keys: dict[str, bytes] = {}
        # S2 mirror: (task, worker) -> dataset commitment, with the same
        # supersede-with-depth-1 semantics as
        # `TaskRegistry.WorkerDatasetCommitments`.
        self.dataset_commitments: dict[tuple[int, str], dict[str, Any]] = {}
        # FL-002 mirror: audit execution policy epsilon keyed by audit scope.
        # Production reads this from FlPow.AuditPolicySnapshots; the in-memory
        # twin exposes the same method so verifier tests can prove two
        # sidecars with different local environment variables converge on one
        # chain value.
        self.audit_policy_epsilons: dict[tuple[int, str, int, int], float] = {}
        self.audit_policy_fingerprints: dict[tuple[int, str, int, int], bytes] = {}
        self.audit_policy_ids: dict[tuple[int, str, int, int], int] = {}
        # Protocol-v5 audit-reveal bindings. ``audit_beacons`` uses the same
        # human-readable scope key as the policy mirrors; reveal digests use
        # the chain-equivalent audit key so the read/write API exercises the
        # same immutable uniqueness boundary as the pallet.
        self.audit_beacons: dict[
            tuple[int, str, int, int] | bytes, tuple[bytes, int]
        ] = {}
        self.audit_reveal_digests: dict[bytes, bytes] = {}
        self._audit_reveal_digest_lock = threading.Lock()
        self.audited_steps_per_round = 5
        self.genesis_hash = hashlib.blake2b(
            b"FLCHAIN-IN-MEMORY-GENESIS-V1", digest_size=32
        ).digest()
        # Optional authoritative assignment mirror used by the payload data
        # plane.  ``None``/missing means a lightweight unit-test task did not
        # model scheduler state; an explicit (possibly empty) list is a real
        # verdict and must be enforced by callers.
        self.task_assignments: dict[int, list[dict[str, Any]]] = {}

    def create_task(
        self,
        task_id: int,
        model_hash: str,
        *,
        task_profile: str = "HorizontalAdapterFL",
        params_id: bytes | str | None = None,
        num_shards: int = 1,
        **_: Any,
    ) -> None:
        if (
            isinstance(num_shards, bool)
            or not isinstance(num_shards, int)
            or num_shards < 1
        ):
            raise ValueError("num_shards must be a positive integer")
        self.tasks.setdefault(
            task_id,
            TaskRecord(task_id=task_id, model_hash=model_hash, num_shards=num_shards),
        )
        self.task_params_ids.setdefault(
            int(task_id),
            _hash32_bytes(params_id)
            if params_id is not None
            else default_task_params_id(task_id, model_hash),
        )
        # Spec 15 mirror: record the data-plane profile per task.
        self.task_profiles = getattr(self, "task_profiles", {})
        self.task_profiles[int(task_id)] = _task_profile_value(task_profile)

    def get_task_profile(self, task_id: int) -> str:
        """Spec 15 data-plane profile ("HorizontalAdapterFL" default)."""
        return getattr(self, "task_profiles", {}).get(
            int(task_id), "HorizontalAdapterFL"
        )

    def get_task_params_id(self, task_id: int) -> bytes | None:
        """Return the params id commitments must carry for ``task_id``."""
        return self.task_params_ids.get(int(task_id))

    def bootstrap_demo_state(
        self,
        *,
        task_id: int,
        model_hash: str,
        vrf_public_key: bytes | None = None,
        crt_primes: tuple[int, ...] | list[int] | None = None,
        **_: Any,
    ) -> None:
        num_shards = len(tuple(crt_primes)) if crt_primes is not None else 1
        self.create_task(task_id, model_hash, num_shards=num_shards)
        if vrf_public_key is not None:
            worker = str(_.get("worker_id") or "")
            existing = self.vrf_public_keys.get(worker)
            if existing is not None and existing != bytes(vrf_public_key):
                raise ValueError("VRF key is immutable once registered")
            self.vrf_public_keys[worker] = bytes(vrf_public_key)

    def register_worker(self, worker_id: str, **_: Any) -> None:
        return None

    def commit_task_dataset(
        self,
        task_id: int,
        data_root: bytes | str,
        n_records: int,
        *,
        worker_id: str = "",
    ) -> str:
        """S2 mirror of `TaskRegistry::commit_task_dataset`.

        Effective from the task's NEXT epoch and immutable for that
        ``(task, worker)``. An exact retry is idempotent; changed data must use
        a new task, matching the pallet rule that keeps audit/challenge evidence
        available for the full task lifetime.
        """
        if not int(n_records) or not any(_hash32_bytes(data_root)):
            raise ValueError("dataset commitment must be non-empty")
        key = (int(task_id), str(worker_id))
        task = self.tasks.get(int(task_id))
        epoch = int(getattr(task, "epoch", 0) or 0)
        existing = self.dataset_commitments.get(key)
        if existing is not None:
            if bytes(existing["data_root"]) == bytes(_hash32_bytes(data_root)) and int(
                existing["n_records"]
            ) == int(n_records):
                return "in-memory"
            raise ValueError(
                "dataset commitment is immutable for this task; changed data "
                "requires a new task"
            )
        self.dataset_commitments[key] = {
            "data_root": bytes(_hash32_bytes(data_root)),
            "n_records": int(n_records),
            "effective_from_epoch": epoch + 1,
            "committed_at": 0,
            "previous": None,
        }
        return "in-memory"

    def get_dataset_commitment(
        self, task_id: int, account: str | None = None
    ) -> dict[str, Any] | None:
        return self.dataset_commitments.get((int(task_id), str(account or "")))

    def dataset_commitment_at(
        self, task_id: int, epoch: int, account: str | None = None
    ) -> tuple[bytes, int] | None:
        """The commitment in force at `epoch`, or `None` = UNAUDITABLE.

        `None` must be scored as a failed audit, never a pass: a worker with
        no pre-commitment can fabricate a dataset after being selected.
        """
        entry = self.get_dataset_commitment(task_id, account)
        if not entry:
            return None
        if int(epoch) >= int(entry["effective_from_epoch"]):
            return entry["data_root"], entry["n_records"]
        previous = entry.get("previous")
        if previous and int(epoch) >= int(previous["effective_from_epoch"]):
            return previous["data_root"], previous["n_records"]
        return None

    def audit_execution_policy(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> dict[str, Any] | None:
        """FL-002: the full chain audit-execution policy for this scope."""
        scope = (int(task_id), str(worker), int(epoch), int(shard_index))
        epsilon = self.audit_policy_epsilons.get(scope)
        if epsilon is None:
            return None
        return {
            "policy_id": self.audit_policy_ids.get(scope, 0),
            "epsilon": epsilon,
            "min_reexecuted_steps": 3,
            "model_runtime_fingerprint": self.audit_policy_fingerprints.get(
                scope, b"\x01" * 32
            ),
            "calibration_manifest_hash": b"\x02" * 32,
        }

    def audit_beacon_for(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> bytes | None:
        """In-memory twin of the pinned audit beacon read."""
        stored = self.audit_beacons.get(
            (int(task_id), str(worker), int(epoch), int(shard_index))
        )
        if stored is None:
            return None
        beacon, _num_leaves = _decode_audit_beacon(stored)
        return beacon

    def update_binding_context(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> dict[str, Any] | None:
        """In-memory twin: beacon + committed update facts for one audit.

        Tests set ``update_binding_params[task_id]`` to
        ``{"quantization_bits": .., "num_shards": ..}``; without it the
        binding is unavailable, exactly like a chain that cannot supply it.
        """
        params = getattr(self, "update_binding_params", {}).get(int(task_id))
        beacon = self.audit_beacon_for(task_id, worker, epoch, shard_index)
        if params is None or beacon is None:
            return None
        for payload in self.list_commitments(int(task_id)):
            if (
                int(payload.get("epoch", -1)) == int(epoch)
                and int(payload.get("shard_index", -1)) == int(shard_index)
                and str(payload.get("worker", payload.get("worker_id", "")))
                == str(worker)
            ):
                meta = payload.get("vector_meta")
                if meta is None:
                    return {"has_update": False}
                if "vector_len" not in meta or payload.get("update_root") is None:
                    return None
                return {
                    "has_update": True,
                    "beacon": beacon,
                    "update_root": bytes(payload["update_root"]),
                    "vector_len": int(meta["vector_len"]),
                    "quantization_bits": int(params["quantization_bits"]),
                    "num_shards": int(params["num_shards"]),
                }
        return None

    def get_finalized_epoch_rounds(
        self, task_id: int, epoch: int
    ) -> list[tuple[int, int]] | None:
        """In-memory twin of `Aggregation.FinalizedEpochRounds`."""
        rounds = self.finalized_epoch_rounds.get((int(task_id), int(epoch)))
        return None if rounds is None else list(rounds)

    def task_audit_policy(self, task_id: int) -> dict[str, Any] | None:
        """In-memory twin of the task-level audit policy lookup."""
        return getattr(self, "task_audit_policies", {}).get(int(task_id))

    def set_worker_runtime_fingerprints(
        self, fingerprints: Any, *, worker_id: str = ""
    ) -> str:
        """In-memory twin of `TaskRegistry::set_worker_runtime_fingerprints`."""
        declared = normalize_runtime_fingerprints(fingerprints)
        store = self.__dict__.setdefault("worker_runtime_fingerprints", {})
        store[str(worker_id)] = declared
        return "in-memory"

    def set_verifier_runtime_fingerprints(
        self, fingerprints: Any, *, verifier_id: str = ""
    ) -> str:
        """In-memory twin of `TaskRegistry::set_verifier_runtime_fingerprints`."""
        declared = normalize_runtime_fingerprints(fingerprints)
        store = self.__dict__.setdefault("verifier_runtime_fingerprints", {})
        store[str(verifier_id)] = declared
        return "in-memory"

    def is_pooled_verifier(self, account: str | None = None) -> bool:
        """In-memory twin of `TaskRegistry.VerifierList` membership."""
        return str(account or "") in self.__dict__.get("verifier_pool", set())

    def audit_execution_policy_epsilon(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> float | None:
        """FL-002: the on-chain audit-execution policy ε for this audit scope.

        Returns ``None`` when no policy snapshot exists; the verifier then
        abstains or uses the protocol quantization floor, never a local env
        default.
        """
        policy = self.audit_execution_policy(task_id, worker, epoch, shard_index)
        return policy["epsilon"] if policy else None

    def get_audit_reveal_context(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> AuditRevealContext | None:
        """Return an immutable in-memory twin of one finalized v5 context.

        Missing beacon, policy, or commitment data is unverifiable and
        therefore returns ``None``. Existing-but-malformed data raises
        :class:`AuditRevealContextError`; neither outcome is a PASS verdict.
        """
        scope = (int(task_id), str(worker), int(epoch), int(shard_index))
        if int(task_id) not in self.tasks:
            return None
        worker_account = _in_memory_account_id32(worker)
        audit_key = _audit_key_bytes(
            int(task_id), worker_account, int(epoch), int(shard_index)
        )
        stored_beacon = self.audit_beacons.get(scope)
        if stored_beacon is None:
            stored_beacon = self.audit_beacons.get(audit_key)
        epsilon = self.audit_policy_epsilons.get(scope)
        if stored_beacon is None or epsilon is None:
            return None
        try:
            commitment = _find_audit_reveal_commitment(
                self.list_commitments(int(task_id)),
                worker=worker,
                worker_account=worker_account,
                epoch=int(epoch),
                shard_index=int(shard_index),
            )
            if commitment is None:
                return None
            beacon, num_leaves = _decode_audit_beacon(stored_beacon)
            policy_id = int(self.audit_policy_ids.get(scope, 0))
            epsilon_scale = 6
            policy = AuditExecutionPolicy(
                epsilon_quantized=round(float(epsilon) * 10**epsilon_scale),
                epsilon_scale=epsilon_scale,
                min_reexecuted_steps=3,
                model_runtime_fingerprint=self.audit_policy_fingerprints.get(
                    scope, b"\x01" * 32
                ),
                calibration_manifest_hash=b"\x02" * 32,
            )
            return _build_audit_reveal_context(
                finalized_block_hash="in-memory",
                genesis_hash=self.get_genesis_hash(),
                task_id=int(task_id),
                worker_account=worker_account,
                epoch=int(epoch),
                shard_index=int(shard_index),
                audit_key=audit_key,
                beacon=beacon,
                num_leaves=num_leaves,
                audited_steps_per_round=int(self.audited_steps_per_round),
                audit_policy_id=policy_id,
                audit_policy=policy,
                commitment=commitment,
                reveal_digest=self.audit_reveal_digests.get(audit_key),
            )
        except AuditRevealContextError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise AuditRevealContextError(
                "in-memory audit-reveal context is malformed"
            ) from exc

    def get_audit_reveal_digest(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> bytes | None:
        worker_account = _in_memory_account_id32(worker)
        key = _audit_key_bytes(task_id, worker_account, epoch, shard_index)
        digest = self.audit_reveal_digests.get(key)
        if digest is None:
            return None
        try:
            return _strict_nonzero_hash32_bytes(digest, field="reveal_digest")
        except (TypeError, ValueError) as exc:
            raise AuditRevealContextError(
                "in-memory audit reveal digest is malformed"
            ) from exc

    def commit_audit_reveal_digest(
        self,
        task_id: int,
        worker: str,
        epoch: int,
        shard_index: int,
        reveal_digest: bytes | str,
    ) -> str:
        """Write one non-zero digest; exact retries are idempotent."""
        digest = _strict_nonzero_hash32_bytes(reveal_digest, field="reveal_digest")
        worker_account = _in_memory_account_id32(worker)
        key = _audit_key_bytes(task_id, worker_account, epoch, shard_index)
        with self._audit_reveal_digest_lock:
            existing = self.audit_reveal_digests.get(key)
            if existing is not None:
                if bytes(existing) == digest:
                    return "in-memory"
                raise ValueError(
                    "AuditRevealDigestConflict: audit reveal digest is immutable"
                )
            self.audit_reveal_digests[key] = digest
        return "in-memory"

    def proof_worker_bytes(self, worker_id: str | None = None) -> bytes:
        return (worker_id or "").encode()

    def audit_worker_identity(self, worker_id: str | None = None) -> str:
        """Identity used by in-memory ``PendingAudits`` entries."""
        return str(worker_id or "")

    def get_genesis_hash(self) -> bytes:
        """Stable namespace root for protocol-v5 reveal storage."""
        return bytes(self.genesis_hash)

    def submit_commitment(self, task_id: int, payload: dict[str, Any]) -> int:
        if task_id not in self.tasks:
            raise KeyError(f"task {task_id} is not registered")
        # Mirror the pallet's SubmittedCommitments uniqueness key
        # (who, task, epoch, shard): fl-pow rejects a second commitment with
        # DuplicateCommitment (0x22), and in-memory runs must surface the
        # same failure so daemon logic (round-resume cache, epoch parking)
        # is exercised without a live chain.
        worker_id = str(payload.get("worker_id", ""))
        epoch = int(payload.get("epoch", -1))
        shard_index = int(payload.get("shard_index", 0))
        for existing in self.tasks[task_id].submissions:
            if (
                str(existing.get("worker_id", "")) == worker_id
                and int(existing.get("epoch", -1)) == epoch
                and int(existing.get("shard_index", 0)) == shard_index
            ):
                raise ValueError(
                    "DuplicateCommitment: worker already submitted for this "
                    "(task, epoch, shard)"
                )
        self.tasks[task_id].submissions.append(payload)
        return len(self.tasks[task_id].submissions) - 1

    def list_commitments(self, task_id: int) -> list[dict[str, Any]]:
        if task_id not in self.tasks:
            return []
        return list(self.tasks[task_id].submissions)

    def get_vector_commitment(
        self,
        task_id: int,
        worker_identity: bytes,
        epoch: int,
        shard_index: int = 0,
    ) -> dict[str, Any] | None:
        """Exact in-memory twin of the production payload-root lookup."""

        return _find_vector_commitment(
            self.list_commitments(int(task_id)),
            worker_identity=bytes(worker_identity),
            epoch=int(epoch),
            shard_index=int(shard_index),
        )

    def get_task_shard_workers(
        self, task_id: int, shard_index: int
    ) -> set[bytes] | None:
        """Authoritative assignees for a shard when the test modeled them.

        Returning ``None`` is deliberately distinct from an empty set: the
        former lets small unit tests exercise the documented local fallback,
        while the latter proves the scheduler assigned nobody and therefore
        admits no payload preparation.
        """

        assignments = self.task_assignments.get(int(task_id))
        if assignments is None:
            return None
        return {
            _account_identity_bytes(entry.get("worker_id", entry.get("worker", "")))
            for entry in assignments
            if int(entry.get("shard_index", 0)) == int(shard_index)
            and _account_identity_bytes(entry.get("worker_id", entry.get("worker", "")))
        }

    def is_commitment_verified(
        self,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int = 0,
    ) -> bool:
        """Read stored commitment status; this does not bind an off-chain payload."""
        return _commitment_is_verified(
            self.list_commitments(int(task_id)),
            worker_id=worker_id,
            epoch=epoch,
            shard_index=shard_index,
        )

    def list_pending_audits(self, task_id: int) -> list[dict[str, Any]]:
        """Pending probabilistic-audit requests for a task.

        Mirrors `SubstrateRPCClient.list_pending_audits`. The worker's
        selected-audit reveal path calls this unconditionally, so its
        absence turned every in-memory reveal pass into an AttributeError —
        for a path the worker's own comments claim the in-memory backend
        supports. Tests populate ``pending_audits`` directly."""
        return list(self.pending_audits.get(int(task_id), []))

    def get_audit_prune_snapshot(
        self,
        task_id: int,
        epoch_workers: set[tuple[int, str]],
    ) -> AuditPruneSnapshot:
        """Copy the in-memory audit state as the finalized-snapshot twin."""
        task_id = int(task_id)
        if task_id not in self.tasks:
            raise KeyError(f"task {task_id} is not registered")
        normalized = {(int(epoch), str(worker)) for epoch, worker in epoch_workers}
        return AuditPruneSnapshot(
            task_epoch=int(self.tasks[task_id].epoch),
            pending_audits=tuple(
                dict(entry) for entry in self.pending_audits.get(task_id, [])
            ),
            selection_pending=frozenset(
                (epoch, worker)
                for epoch, worker in normalized
                if int(self.pending_selection_counts.get((epoch, worker), 0)) > 0
            ),
            finalized_block_hash="in-memory",
        )

    def audit_selection_pending(self, epoch: int, worker: str) -> bool:
        return int(self.pending_selection_counts.get((int(epoch), str(worker)), 0)) > 0

    def get_task_epoch(self, task_id: int) -> int:
        if task_id not in self.tasks:
            raise KeyError(f"task {task_id} is not registered")
        return self.tasks[task_id].epoch

    def advance_task_epoch(self, task_id: int) -> str:
        if task_id not in self.tasks:
            raise KeyError(f"task {task_id} is not registered")
        self.tasks[task_id].epoch += 1
        return "advanced"

    def skip_empty_task_epoch(self, task_id: int) -> str:
        """Spec 46 mirror: rescue an entirely empty epoch.

        The in-memory client has no block clock, so the grace-period gate
        cannot be modeled here; the verified-commitment emptiness gate is
        (mirroring ``EpochNotEmpty``)."""
        task = self._require_task(task_id)
        current = int(task.epoch)
        if any(
            int(dict(record).get("epoch", -1)) == current
            for record in self.list_commitments(task_id)
        ):
            raise ValueError(f"task {task_id} epoch {current} is not empty")
        barrier_key = (int(task_id), current)
        if (
            self.epoch_shard_progress.get(barrier_key)
            or barrier_key in self.finalized_epoch_rounds
        ):
            raise ValueError("epoch barrier has recorded progress")
        for shard_index in range(task.num_shards):
            state = self.rounds.get((int(task_id), shard_index))
            if state is None or state["phase"] not in _LIVE_ROUND_PHASES:
                continue
            state["phase"] = "Closed"
            self.round_outcomes[(int(task_id), shard_index, int(state["round_id"]))] = {
                **state,
                "shard_index": shard_index,
                "task_epoch": current,
            }
        self.epoch_active_shards.pop(barrier_key, None)
        self.epoch_shard_progress.pop(barrier_key, None)
        self._epoch_shard_rounds.pop(barrier_key, None)
        task.epoch += 1
        return "skipped"

    def get_task_verification_profile(self, task_id: int) -> str:
        del task_id
        return "V1Norm"

    def bond_aggregator(self, endpoint: str | bytes | None = None) -> str:
        if self.aggregator_bonded:
            raise ValueError("aggregator is already bonded")
        self.aggregator_bonded = True
        if endpoint is not None:
            self.set_aggregator_endpoint(endpoint)
        return "bonded"

    def set_aggregator_endpoint(self, endpoint: str | bytes) -> str:
        if not self.aggregator_bonded:
            raise PermissionError("aggregator is not bonded")
        decoded = (
            endpoint.decode()
            if isinstance(endpoint, (bytes, bytearray))
            else str(endpoint)
        )
        if len(decoded.encode()) > 128:
            raise ValueError("endpoint exceeds the 128-byte bound")
        self.aggregator_endpoints[self.IN_MEMORY_LEADER] = decoded
        return "endpoint_set"

    def get_aggregator_endpoint(self, account: str | None = None) -> str | None:
        return self.aggregator_endpoints.get(account or self.IN_MEMORY_LEADER)

    # === Aggregation-round state machine (mirrors the on-chain pallet) ===

    def _require_task(self, task_id: int) -> TaskRecord:
        if task_id not in self.tasks:
            raise KeyError(f"task {task_id} is not registered")
        return self.tasks[task_id]

    def _round_in_phase(
        self, task_id: int, expected: str, *, shard_index: int = 0
    ) -> dict[str, Any]:
        """Leader-transition gate: bonded aggregator + exact current phase."""
        if not self.aggregator_bonded:
            raise PermissionError("aggregator is not bonded")
        self._require_task(task_id)
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is None:
            raise ValueError(f"no round exists for task {task_id} shard {shard_index}")
        if state["phase"] != expected:
            raise ValueError(
                f"phase mismatch for task {task_id}: expected {expected}, "
                f"round is {state['phase']}"
            )
        return state

    def crank_round(self, task_id: int, *, shard_index: int = 0) -> str:
        """Permissionless crank: open round 1 or the next round.

        The in-memory client has no block clock, so the timeout branch does
        not exist here; cranking a live round is a deterministic no-op error
        (mirroring the chain's ``DeadlineNotReached``)."""
        self._require_task(task_id)
        if not self.aggregator_bonded:
            raise PermissionError("no bonded aggregators")
        key = (int(task_id), int(shard_index))
        state = self.rounds.get(key)
        task = self._require_task(task_id)
        if not 0 <= int(shard_index) < task.num_shards:
            raise ValueError("unknown shard")
        if state is None:
            round_id = 1
        elif state["phase"] in _LIVE_ROUND_PHASES:
            raise ValueError("deadline not reached: round is still live")
        else:
            # Spec 23: a shard that already finalized the current epoch must
            # wait for its siblings before opening the next round.
            if self._epoch_barrier_pending(int(task_id), int(shard_index)):
                raise ValueError(
                    "epoch barrier pending: sibling shards must finalize first"
                )
            round_id = int(state["round_id"]) + 1
        self.attestation_votes.pop(key, None)
        # This backend has no scheduler/bond/proof admission. Declared model
        # shards model assigned membership; runtime tests must establish cohort
        # eligibility. Freeze unopened siblings too, as the real barrier does.
        active = self.epoch_active_shards.setdefault((int(task_id), task.epoch), set())
        for shard in range(task.num_shards):
            sibling = self.rounds.get((int(task_id), shard))
            outcome = (
                self.round_outcomes.get((int(task_id), shard, int(sibling["round_id"])))
                if sibling
                else None
            )
            if (
                outcome is None
                or outcome.get("task_epoch") != task.epoch
                or shard == int(shard_index)
            ):
                active.add(shard)
        self.rounds[key] = {
            "round_id": round_id,
            "attempt": 1,
            "phase": "Open",
            "leader": self.IN_MEMORY_LEADER,
            "seed": None,
            "proposal": None,
        }
        return "opened"

    def close_commits(self, task_id: int, *, shard_index: int = 0) -> str:
        state = self._round_in_phase(task_id, "Open", shard_index=shard_index)
        epoch = self._require_task(task_id).epoch
        if not any(
            int(record.get("epoch", -1)) == epoch
            and int(record.get("shard_index", 0)) == int(shard_index)
            for record in self.list_commitments(task_id)
        ):
            raise ValueError("ShardWithoutCommitments")
        state["phase"] = "CommitClosed"
        return "commits_closed"

    def finalize_seed(self, task_id: int, *, shard_index: int = 0) -> str:
        state = self._round_in_phase(task_id, "CommitClosed", shard_index=shard_index)
        state["seed"] = hashlib.sha256(
            f"in-memory-seed:{task_id}:{shard_index}:"
            f"{state['round_id']}:{state['attempt']}".encode()
        ).digest()
        state["phase"] = "SeedFinalized"
        return "seed_finalized"

    def submit_openings(
        self,
        task_id: int,
        openings: list[dict[str, Any]],
        *,
        worker_id: str = "in-memory-worker",
        shard_index: int = 0,
    ) -> str:
        """In-memory mirror of the spec-12 V2.1 `submit_openings` extrinsic.

        The in-memory client has no fl-pow commitment registry, so Merkle
        verification is not replayed here; it records the opening set while
        the round is `SeedFinalized` (phase gating mirrors the chain)."""
        state = self._round_in_phase(task_id, "SeedFinalized", shard_index=shard_index)
        recorded = state.setdefault("openings", {})
        if worker_id in recorded:
            raise ValueError(f"duplicate opening for worker {worker_id}")
        recorded[worker_id] = [dict(entry) for entry in openings]
        return "openings_submitted"

    def close_openings(
        self, task_id: int, dropped: list[str] | None = None, *, shard_index: int = 0
    ) -> str:
        """In-memory mirror of `close_openings`:
        `SeedFinalized -> OpeningsVerified` with a frozen participant set."""
        state = self._round_in_phase(task_id, "SeedFinalized", shard_index=shard_index)
        openings = state.get("openings", {})
        dropped = list(dropped or [])
        for worker_id in dropped:
            if worker_id in openings:
                raise ValueError(
                    f"cannot drop worker {worker_id} with a verified opening"
                )
        state["participants"] = sorted(openings)
        state["phase"] = "OpeningsVerified"
        return "openings_verified"

    def set_round_excluded(
        self, task_id: int, accounts: list[str], *, shard_index: int = 0
    ) -> None:
        """Test hook: stand in for S6a's on-chain robust statistic.

        The real exclusion is computed inside `close_openings` by the
        aggregation pallet's median/MAD pass over the opened coordinates.
        Reimplementing that here would be a SECOND implementation of a
        consensus rule that could drift from the Rust one, so the in-memory
        double takes the verdict as an input instead — it exercises the
        data-plane REACTION to an exclusion, never the decision itself."""
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is None:
            raise ValueError(f"no round exists for task {task_id}")
        state["excluded"] = [str(account) for account in accounts]

    def get_round_excluded(self, task_id: int, *, shard_index: int = 0) -> list[str]:
        """Accounts S6a flagged for the shard's current round. `[]` covers
        both ABSENT (cohort too small to score) and EMPTY (nobody flagged)."""
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is None:
            return []
        return list(state.get("excluded", []))

    def get_round_audit_pending(
        self, task_id: int, *, shard_index: int = 0, block_hash: str | None = None
    ) -> bool:
        state = self.rounds.get((int(task_id), int(shard_index)))
        return bool(state and state.get("audit_pending"))

    def get_round_exclusion_verdict(
        self,
        task_id: int,
        *,
        shard_index: int = 0,
        block_hash: str | None = None,
    ) -> tuple[bool, list[str]]:
        """``(scored, accounts)``: ``scored=False`` means S6a did not run
        for this round (``RoundExcluded`` absent). ``block_hash`` is accepted
        for interface parity; the in-memory chain has a single head."""
        del block_hash
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is None or "excluded" not in state:
            return False, []
        return True, list(state["excluded"])

    def propose_aggregate(
        self,
        task_id: int,
        *,
        participant_root: bytes,
        transcript_root: bytes,
        aggregate_sketch_hash: bytes,
        checkpoint_cid: bytes | str = b"",
        da_manifest_hash: bytes = b"\x00" * 32,
        shard_index: int = 0,
    ) -> str:
        # V2.1 rounds propose from OpeningsVerified; the legacy V2.0 skip
        # proposes straight from SeedFinalized (mirrors the chain, which
        # additionally gates the skip on commitment metadata).
        if not self.aggregator_bonded:
            raise PermissionError("aggregator is not bonded")
        self._require_task(task_id)
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is None:
            raise ValueError(f"no round exists for task {task_id}")
        if state["phase"] not in ("SeedFinalized", "OpeningsVerified"):
            raise ValueError(
                f"phase mismatch for task {task_id}: expected SeedFinalized or "
                f"OpeningsVerified, round is {state['phase']}"
            )
        cid = (
            checkpoint_cid.encode()
            if isinstance(checkpoint_cid, str)
            else bytes(checkpoint_cid)
        )
        state["proposal"] = {
            "participant_root": bytes(participant_root),
            "transcript_root": bytes(transcript_root),
            "aggregate_sketch_hash": bytes(aggregate_sketch_hash),
            "checkpoint_cid": cid,
            "da_manifest_hash": bytes(da_manifest_hash),
        }
        state["phase"] = "Attesting"
        return "proposed"

    def finalize_unattested(self, task_id: int, *, shard_index: int = 0) -> str:
        """LEGACY dev bridge: Attesting -> Finalized (permissionless on dev
        chains; M4 committee attestation is the real path).

        Sets the canonical checkpoint pointer (its ONLY writer), archives the
        round outcome, and advances the task training epoch (V2 path)."""
        return self._finalize_current_round(task_id, shard_index=shard_index)

    def _finalize_current_round(self, task_id: int, *, shard_index: int = 0) -> str:
        task = self._require_task(task_id)
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is None:
            raise ValueError(f"no round exists for task {task_id}")
        if state["phase"] != "Attesting" or state["proposal"] is None:
            raise ValueError(
                f"phase mismatch for task {task_id}: expected Attesting, "
                f"round is {state['phase']}"
            )
        # The epoch this round aggregated (pre-advance) — the mapping the
        # rewards round-finalized settlement gate reads on-chain.
        task_epoch = task.epoch
        state["phase"] = "Finalized"
        self.canonical_checkpoints[(int(task_id), int(shard_index))] = {
            "round_id": int(state["round_id"]),
            "checkpoint_cid": state["proposal"]["checkpoint_cid"],
        }
        outcome: dict[str, Any] = {
            "round_id": int(state["round_id"]),
            "shard_index": int(shard_index),
            "attempt": int(state["attempt"]),
            "leader": state["leader"],
            "phase": "Finalized",
            "proposal": dict(state["proposal"]),
            "task_epoch": task_epoch,
        }
        # Spec 14: fold any loss reports cast during Attesting (median).
        key = (int(task_id), int(shard_index), int(state["round_id"]))
        reports = self.round_loss_reports.get(key)
        if reports:
            values = sorted(reports.values())
            outcome["loss_report"] = (
                values[(len(values) - 1) // 2],
                self.round_loss_validation.get(key, b"\x00" * 32),
            )
        self.round_outcomes[key] = outcome
        # Epoch barrier (spec 23, keyed by (task, epoch)): the task epoch
        # advances only once EVERY shard that opened a round this epoch has
        # finalized, and the completed shard set carries forward as the NEXT
        # epoch's expectation. Single-shard flows (only shard 0 active)
        # advance immediately — the pre-spec-23 behaviour.
        barrier_key = (int(task_id), task_epoch)
        active = self.epoch_active_shards.get(barrier_key, {int(shard_index)})
        progress = self.epoch_shard_progress.setdefault(barrier_key, set())
        progress.add(int(shard_index))
        rounds = self._epoch_shard_rounds.setdefault(barrier_key, {})
        rounds[int(shard_index)] = int(state["round_id"])
        if active <= progress:
            self.finalized_epoch_rounds[barrier_key] = sorted(rounds.items())
            self._epoch_shard_rounds.pop(barrier_key, None)
            task.epoch += 1
            self.epoch_active_shards.pop(barrier_key, None)
            self.epoch_shard_progress.pop(barrier_key, None)
            self.epoch_active_shards[(int(task_id), task.epoch)] = set(progress)
        return "finalized"

    def _epoch_barrier_pending(self, task_id: int, shard_index: int) -> bool:
        """Whether ``shard_index`` is held back by the all-shards barrier.

        Mirrors ``flchain_aggregation::Pallet::epoch_barrier_pending`` for
        the in-memory client: true when this shard already finalized the
        current training epoch while at least one active sibling has not.
        """
        task = self._require_task(task_id)
        key = (int(task_id), task.epoch)
        progress = self.epoch_shard_progress.get(key, set())
        if int(shard_index) not in progress:
            return False
        active = self.epoch_active_shards.get(key, set())
        return any(shard not in progress for shard in active)

    # === M4 mirror: attestation, participants, endpoint discovery =========

    def get_round_participants(
        self, task_id: int, *, shard_index: int = 0
    ) -> list[str]:
        state = self.rounds.get((int(task_id), int(shard_index))) or {}
        return list(state.get("participants") or [])

    def get_finalized_threshold_unmask_plan(
        self,
        task_id: int,
        *,
        shard_index: int = 0,
        round_id: int,
        attempt: int,
        finality_reference: bytes | None = None,
    ) -> dict[str, Any] | None:
        """In-memory finalized-state mirror for the v6 release plan.

        The in-memory backend has no block tree, so its deterministic plan
        digest is the reference.  Supplying a different reference is an
        unverifiable historical query and therefore fails closed.
        """

        state = self.rounds.get((int(task_id), int(shard_index))) or {}
        if (
            int(state.get("round_id", -1)) != int(round_id)
            or int(state.get("attempt", -1)) != int(attempt)
            or state.get("phase")
            not in ("OpeningsVerified", "Attesting", "Finalized", "Settled")
        ):
            return None
        survivors = sorted(str(value) for value in (state.get("participants") or []))
        if not survivors:
            return None
        encoded = json.dumps(
            {
                "task_id": int(task_id),
                "shard_index": int(shard_index),
                "round_id": int(round_id),
                "attempt": int(attempt),
                "survivors": survivors,
                "finalized": "in-memory",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        reference = hashlib.sha256(
            b"FLCHAIN-THRESHOLD-PLAN-FINALITY-V1\x00" + encoded
        ).digest()
        if finality_reference is not None:
            requested = _strict_hash32_bytes(
                finality_reference, field="threshold plan finality reference"
            )
            if requested != reference:
                raise ConnectionError(
                    "threshold plan finality reference is not available in the "
                    "in-memory finalized state"
                )
        return {
            "survivors": survivors,
            "finality_reference": reference,
        }

    def get_round_openings(
        self, task_id: int, *, shard_index: int = 0
    ) -> dict[str, dict[str, Any]]:
        state = self.rounds.get((int(task_id), int(shard_index))) or {}
        openings = state.get("openings") or {}
        return {
            worker_id: {
                "round_id": int(state.get("round_id", 0)),
                "attempt": int(state.get("attempt", 0)),
                "sketch": [int(entry.get("value", 0)) for entry in entries],
            }
            for worker_id, entries in openings.items()
        }

    def get_round_context_hash(self, task_id: int, shard_id: int = 0) -> bytes:
        """Synthetic (deterministic) analogue of the aggregation pallet's
        `RoundContext::hash` — same role, NOT byte-compatible with the real
        chain (the in-memory client has no task/model context to bind).
        Present so the spec-12 opening path (`ChainOpeningsSubmitter`,
        `run_experiment` dry-run) exercises against the in-memory client."""
        state = self.rounds.get((int(task_id), int(shard_id)))
        if state is None:
            raise LookupError(f"no aggregation round exists for task {task_id}")
        return hashlib.sha256(
            f"in-memory-round-ctx:{int(task_id)}:{int(shard_id)}:"
            f"{state['round_id']}:{state['attempt']}".encode()
        ).digest()

    def get_proposal_binding_hash(self, task_id: int, shard_id: int = 0) -> bytes:
        """In-memory analogue of the chain's canonical proposal binding
        hash (same domain + layout, with a synthetic round-context hash)."""
        from .receipts import blake2_256, proposal_binding_hash

        state = self.rounds.get((int(task_id), int(shard_id)))
        if state is None or not state.get("proposal"):
            raise LookupError(f"no proposal stored for task {task_id}")
        proposal = state["proposal"]
        ctx_hash = blake2_256(
            f"in-memory-ctx:{task_id}:{state['round_id']}:{state['attempt']}".encode()
        )
        return proposal_binding_hash(
            ctx_hash,
            bytes(proposal["participant_root"]),
            bytes(proposal["transcript_root"]),
            bytes(proposal["aggregate_sketch_hash"]),
            bytes(proposal["checkpoint_cid"]),
            bytes(proposal["da_manifest_hash"]),
        )

    def attest_round(
        self,
        task_id: int,
        proposal_hash: bytes,
        approve: bool,
        *,
        voter: str = "in-memory-verifier",
        shard_index: int = 0,
    ) -> str:
        """Mirror of `Aggregation.attest_round`: votes bind to the current
        proposal hash; ceil(2 * committee_size / 3) approvals finalize,
        the same quorum of rejections challenges the attempt."""
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is None:
            raise ValueError(f"no round exists for task {task_id}")
        if state["phase"] != "Attesting":
            raise ValueError(f"phase mismatch: round is {state['phase']}")
        expected = self.get_proposal_binding_hash(task_id, shard_id=shard_index)
        if bytes(proposal_hash) != expected:
            raise ValueError("proposal hash mismatch (stale or swapped proposal)")
        votes = self.attestation_votes.setdefault((int(task_id), int(shard_index)), {})
        if voter in votes:
            raise ValueError(f"duplicate attestation vote from {voter}")
        votes[voter] = bool(approve)

        threshold = max(1, -(-2 * max(1, int(self.committee_size)) // 3))
        approvals = sum(1 for vote in votes.values() if vote)
        rejections = len(votes) - approvals
        if approvals >= threshold:
            self.attestation_votes.pop((int(task_id), int(shard_index)), None)
            return self._finalize_current_round(task_id, shard_index=shard_index)
        if rejections >= threshold:
            self.attestation_votes.pop((int(task_id), int(shard_index)), None)
            state["phase"] = "Challenged"
            return "challenged"
        return "voted"

    def report_round_loss(
        self,
        task_id: int,
        round_id: int,
        loss_delta_milli: int,
        validation_set_hash: bytes,
        *,
        reporter: str = "in-memory-verifier",
        shard_index: int = 0,
    ) -> str:
        """Mirror of `Aggregation.report_round_loss` (spec 14): accepted
        while the round is Attesting or its outcome Finalized; one report
        per reporter; the first report pins the validation-set hash; the
        median lands in the outcome's ``loss_report``."""
        key = (int(task_id), int(shard_index), int(round_id))
        state = self.rounds.get((int(task_id), int(shard_index)))
        outcome = self.round_outcomes.get(key)
        live_attesting = (
            state is not None
            and int(state.get("round_id", 0)) == int(round_id)
            and state.get("phase") == "Attesting"
        )
        finalized = outcome is not None and outcome.get("phase") == "Finalized"
        if not (live_attesting or finalized):
            raise ValueError(f"loss-report window closed for round {round_id}")

        pinned = self.round_loss_validation.get(key)
        vset = bytes(validation_set_hash)
        if pinned is not None and pinned != vset:
            raise ValueError("validation set hash mismatch")
        self.round_loss_validation[key] = vset

        reports = self.round_loss_reports.setdefault(key, {})
        if reporter in reports:
            raise ValueError(f"duplicate loss report from {reporter}")
        reports[reporter] = int(loss_delta_milli)

        values = sorted(reports.values())
        median = values[(len(values) - 1) // 2]
        if finalized:
            outcome["loss_report"] = (median, vset)
        return "reported"

    def settle_round(self, task_id: int, round_id: int, *, shard_index: int = 0) -> str:
        self._require_task(task_id)
        outcome = self.round_outcomes.get(
            (int(task_id), int(shard_index), int(round_id))
        )
        if outcome is None:
            raise KeyError(f"no round outcome for task {task_id} round {round_id}")
        if outcome["phase"] != "Finalized":
            raise ValueError(
                f"round {round_id} is not Finalized (got {outcome['phase']})"
            )
        outcome["phase"] = "Settled"
        state = self.rounds.get((int(task_id), int(shard_index)))
        if state is not None and int(state["round_id"]) == int(round_id):
            state["phase"] = "Settled"
        return "settled"

    def get_round(self, task_id: int, *, shard_index: int = 0) -> dict[str, Any] | None:
        state = self.rounds.get((int(task_id), int(shard_index)))
        return dict(state) if state is not None else None

    def get_finalized_round(
        self, task_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        """Deterministic in-memory mirror of a finalized round read."""

        return self.get_round(int(task_id), shard_index=int(shard_index))

    def get_finalized_task_epoch(self, task_id: int) -> int:
        """Deterministic in-memory mirror of a finalized task-epoch read."""

        return self.get_task_epoch(int(task_id))

    def get_finalized_receipt_authority(
        self,
        task_id: int,
        *,
        shard_index: int = 0,
        round_id: int | None = None,
    ) -> dict[str, Any] | None:
        """Atomic in-memory receipt authority for one task/shard/round.

        A finished last-shard round advances ``Tasks.epoch``. Its receipts
        still belong to the epoch archived in ``RoundOutcomes``, so prefer
        the matching immutable outcome over the now-current task epoch. When
        ``round_id`` names a prior round, validate and return that immutable
        outcome; omitted means the current ``Rounds`` entry.
        """

        state = self.get_finalized_round(int(task_id), shard_index=int(shard_index))
        if round_id is not None and (
            type(round_id) is not int or not 0 <= round_id < 2**32
        ):
            raise ValueError("receipt round_id must be a u32")
        if state is None and round_id is None:
            return None
        current_round = state.get("round_id") if isinstance(state, dict) else None
        target_round = current_round if round_id is None else round_id
        if type(target_round) is not int or not 0 <= target_round < 2**32:
            raise ConnectionError("finalized receipt round is malformed")

        if state is None or target_round != current_round:
            outcome = self.get_finalized_round_outcome(
                int(task_id), target_round, shard_index=int(shard_index)
            )
            return _validated_archived_receipt_authority(
                outcome,
                round_id=target_round,
                shard_index=int(shard_index),
                finalized_head=None,
            )

        attempt = state.get("attempt")
        phase = state.get("phase")
        leader = state.get("leader")
        if type(attempt) is not int or not 0 <= attempt < 2**32 or leader is None:
            raise ConnectionError("finalized receipt authority is malformed")
        if phase in {
            "Open",
            "CommitClosed",
            "SeedFinalized",
            "OpeningsVerified",
            "AggregateProposed",
            "Attesting",
        }:
            task_epoch = self.get_finalized_task_epoch(int(task_id))
            source = "live"
        elif phase in {"Finalized", "Settled"}:
            outcome = self.get_finalized_round_outcome(
                int(task_id), target_round, shard_index=int(shard_index)
            )
            archived = _validated_archived_receipt_authority(
                outcome,
                round_id=target_round,
                shard_index=int(shard_index),
                finalized_head=None,
            )
            if (
                archived["attempt"] != attempt
                or archived["leader"] != leader
                or archived["phase"] != phase
            ):
                raise ConnectionError(
                    "terminal receipt authority contradicts its round outcome"
                )
            task_epoch = archived["task_epoch"]
            source = "terminal"
        else:
            raise ConnectionError("receipt authority round phase is not eligible")
        if type(task_epoch) is not int or not 0 <= task_epoch < 2**32:
            raise ConnectionError("finalized receipt task epoch is malformed")
        return {
            **state,
            "round_id": target_round,
            "shard_index": int(shard_index),
            "task_epoch": task_epoch,
            "authority_source": source,
        }

    def get_round_outcome(
        self, task_id: int, round_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        """Archived outcome for a finished `(task, shard, round)`."""
        outcome = self.round_outcomes.get(
            (int(task_id), int(shard_index), int(round_id))
        )
        return dict(outcome) if outcome is not None else None

    def get_finalized_round_outcome(
        self, task_id: int, round_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        """Deterministic in-memory mirror of a finalized outcome read."""

        return self.get_round_outcome(
            int(task_id), int(round_id), shard_index=int(shard_index)
        )

    def get_dp_noise_beacon(self, task_id: int) -> tuple[int, bytes]:
        """Synthetic non-zero chain beacon for in-memory worker tests.

        Stable across calls, like production's immutable-key delayed beacon
        (`VrfKeyBeaconBlock`): the PoTT round seed and the DP entropy of one
        round are both derived from it, and an auditor requires them to agree.
        Per-round freshness comes from the epoch/shard mixed into each seed.
        """
        self._require_task(task_id)
        material = f"in-memory-dp-beacon:{int(task_id)}".encode()
        return 0, hashlib.sha256(material).digest()

    def validate_dp_noise_beacon(
        self,
        worker: str,
        block_number: int,
        block_hash: bytes,
        submitted_at: int,
    ) -> bool:
        del worker, block_number, submitted_at
        return isinstance(block_hash, bytes) and len(block_hash) == 32

    def verify_dp_vrf(
        self,
        worker: str,
        *,
        task_id: int,
        epoch: int,
        shard_index: int,
        chain_beacon: bytes,
        pre_output: bytes,
        proof: bytes,
        expected_output: bytes,
    ) -> bool:
        """Verify the deterministic local-only VRF fallback.

        The production Substrate client below requires the Rust sr25519 VRF
        verifier. This HMAC construction exists solely so the wheel-free unit
        test job can exercise the complete audit protocol.
        """
        key = self.vrf_public_keys.get(str(worker))
        if key is None:
            return False
        message = (
            b"FLCHAIN-DP-VRF-FALLBACK-V1"
            + int(task_id).to_bytes(8, "little")
            + int(epoch).to_bytes(4, "little")
            + int(shard_index).to_bytes(2, "little")
            + bytes(chain_beacon)
        )
        signature = hashlib.pbkdf2_hmac("sha256", message, key, 1, dklen=32)
        output = hashlib.sha256(b"FLCHAIN-DP-VRF-OUTPUT-V1" + signature).digest()
        expected_proof = signature + hashlib.sha256(signature).digest()
        return (
            bytes(pre_output) == output
            and bytes(proof) == expected_proof
            and bytes(expected_output) == output
        )

    def get_canonical_checkpoint(
        self, task_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        checkpoint = self.canonical_checkpoints.get((int(task_id), int(shard_index)))
        return dict(checkpoint) if checkpoint is not None else None

    def wait_until_ready(self, timeout: float = 0.0, interval: float = 0.0) -> bool:
        del timeout, interval
        return True


# === Socket-layer resilience for the Substrate websocket ===
# Without an explicit read timeout, a half-open TCP connection (exactly what a
# degraded single-peer node produces) leaves any chain RPC blocked forever
# inside a C-level socket ``recv()``. The call never returns AND never raises,
# so ``_retry_rpc``'s ``while True`` never advances and every outer polling
# deadline is unreachable — the observed silent worker freeze. A finite recv
# timeout converts that hang into a raised ``WebSocketTimeoutException`` that
# ``_retry_rpc`` can catch, reconnect, and retry (recovering in-process, no
# container restart). Override the recv timeout with ``CHAIN_WS_TIMEOUT_SECONDS``.
_DEFAULT_WS_TIMEOUT_SECONDS = 30.0
# TCP keepalive so a dead peer is also detected at the transport layer between
# application reads. Best-effort: only the options the platform exposes are
# applied (Linux has all three; the worker image is Linux).
_WS_KEEPALIVE_IDLE_SECONDS = 30
_WS_KEEPALIVE_INTERVAL_SECONDS = 10
_WS_KEEPALIVE_PROBES = 3

# Exception class names (matched anywhere in the MRO) that mean "the websocket
# is stale and must be rebuilt before retrying". Matching by name avoids
# importing websocket-client here — it is only a dependency of the optional
# substrate backend — while still catching ``WebSocketTimeoutException`` /
# ``WebSocketConnectionClosedException`` raised from deep inside
# substrate-interface.
_STALE_CONNECTION_EXC_NAMES = frozenset(
    {
        "WebSocketTimeoutException",
        "WebSocketConnectionClosedException",
        "WebSocketException",
        "WebSocketBadStatusException",
        "WebSocketPayloadException",
        "ConnectionClosed",
    }
)


def _is_stale_connection_error(exc: BaseException) -> bool:
    """Whether ``exc`` (or a cause/context in its chain) means the websocket is
    dead and the client must reconnect before retrying.

    Covers both the OS/socket layer (``ConnectionError``, ``BrokenPipeError``,
    ``TimeoutError``/``socket.timeout``, and generic ``OSError`` from a
    half-open socket) and websocket-client's own exception hierarchy (matched
    by class name so this module need not import websocket-client).
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        # ``OSError`` subsumes ConnectionError/BrokenPipeError/TimeoutError and
        # ``socket.timeout``; on the RPC path any OS-level socket error is a
        # transport failure worth reconnecting for.
        if isinstance(current, (OSError, EOFError)):
            return True
        for klass in type(current).__mro__:
            if klass.__name__ in _STALE_CONNECTION_EXC_NAMES:
                return True
        current = current.__cause__ or current.__context__
    return False


class _ExtrinsicDispatchFailure(ConnectionError):
    """An extrinsic was found in a block and its dispatch failed.

    This is intentionally distinct from an RPC ``ConnectionError``: callers
    may retry a transient block/event lookup, but an executed dispatch failure
    must be surfaced immediately and must never become an inclusion timeout.
    """

    def __init__(
        self,
        message: str,
        *,
        module_index: int | None = None,
        error_index: int | None = None,
        error_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.module_index = module_index
        self.error_index = error_index
        self.error_name = error_name


class SubstrateRPCClient:
    """Client for interacting with a Substrate-based FLChain node via JSON-RPC."""

    def __init__(
        self,
        rpc_url: str = "ws://127.0.0.1:9944",
        *,
        signer_uri: str | None = None,
        sudo_uri: str | None = None,
        auto_seal: bool = True,
        max_retries: int = 3,
        initial_backoff_seconds: float = 0.25,
        backoff_multiplier: float = 2.0,
        max_backoff_seconds: float = 2.0,
        batch_relay: Callable[[dict[str, Any]], str | None] | None = None,
    ) -> None:
        # Optional bounded-time transport. Its reply is never evidence of finality.
        self.batch_relay = batch_relay
        if signer_uri is None:
            raise RuntimeError(
                "CHAIN_SIGNER_URI must be passed explicitly for SubstrateRPCClient"
            )
        if sudo_uri is not None:
            effective_sudo_uri = sudo_uri
        elif os.getenv("CHAIN_ALLOW_DEV_KEYS", "0") == "1":
            # Dev-mode fallback ONLY: the dev phrase is public, so a devnet may
            # reuse the signer key as Root. Never in production — the worker key
            # would silently become the Sudo/Root authority for
            # update_worker_record.
            effective_sudo_uri = signer_uri
            print(
                "WARNING: CHAIN_SUDO_URI not configured; dev mode "
                "(CHAIN_ALLOW_DEV_KEYS=1) falls back to the worker signer key — "
                "that key is now the Sudo/Root authority.",
                flush=True,
            )
        else:
            # No explicit sudo key and not dev mode: STILL allow the client to
            # start. Most clients (leader, verifier, monitor, worker) never
            # issue Root calls, so demanding CHAIN_SUDO_URI at construction
            # would block them in production (Codex P1). The requirement is
            # enforced lazily when a Root-wrapped call is actually attempted —
            # see `_require_sudo`.
            effective_sudo_uri = None
        _validate_signer_uri("CHAIN_SIGNER_URI", signer_uri)
        if effective_sudo_uri is not None:
            _validate_signer_uri("CHAIN_SUDO_URI", effective_sudo_uri)

        try:
            from flchain_fl._substrate import (  # type: ignore[import-untyped]
                Keypair,
                SubstrateInterface,
            )
        except ImportError as exc:
            raise ImportError(
                "The 'substrate' extra is required for SubstrateRPCClient. "
                "Install it with: pip install './fl[substrate]'"
            ) from exc

        self._rpc_url = rpc_url
        _warn_if_plaintext_rpc_endpoint(rpc_url)
        self._auto_seal = auto_seal
        self._task_parameter_count = 7_000_000_000
        self._default_worker_stats = {
            "avg_norm_quantized": 0,
            "std_norm_quantized": 1_000_000_000,
        }
        self._max_retries = max(0, max_retries)
        self._initial_backoff_seconds = max(0.0, initial_backoff_seconds)
        self._backoff_multiplier = max(1.0, backoff_multiplier)
        self._max_backoff_seconds = max(0.0, max_backoff_seconds)
        self._sleep = time.sleep

        self._nonce_lock = threading.Lock()
        self._cached_nonces: dict[str, int] = {}
        # Serializes connection swaps so concurrent ``_retry_rpc`` callers do
        # not close each other's freshly rebuilt socket (LOW-1).
        self._connection_lock = threading.Lock()

        # Keep the interface class + ws options so a wedged connection can be
        # rebuilt in-process by ``_reconnect`` (see ``_retry_rpc``) without
        # waiting for a container restart.
        self._substrate_interface_cls = SubstrateInterface
        self._ws_options = self._build_ws_options()

        try:
            self._substrate = self._connect_substrate()
            self._signer = Keypair.create_from_uri(signer_uri)
            self._sudo_signer = (
                Keypair.create_from_uri(effective_sudo_uri)
                if effective_sudo_uri is not None
                else None
            )
        except Exception as exc:
            raise ConnectionError(
                f"Failed to connect to Substrate node at {rpc_url}: {exc}"
            ) from exc

        # Capability check: refuse to run against runtimes older than this
        # client understands instead of failing later with opaque call/codec
        # errors. Override via CHAIN_MIN_SPEC_VERSION (0 disables, dev only).
        self._check_runtime_capability()

    #: Oldest runtime spec_version this client supports. Spec 39 removes the
    #: unproven public norm from admission and audit selection; accepting an
    #: older runtime would reintroduce a security decision based on
    #: worker-selected telemetry.
    #: Spec 40 stopped verifying the VSS NIZKs on chain (ADR 0047); an older
    #: runtime spent ~1.25 s of block execution per commitment.
    #: Spec 42 (ADR 0050) adds the runtime-fingerprint declaration calls that
    #: workers and verifiers must make before the chain schedules them.
    #: Spec 43 carries FL protocol 8 (PoTT v4, ADR 0052); spec 42 binds
    #: protocol 7 into every round context and receipt.
    #: Spec 44 carries FL protocol 9 (ADR 0055): the VSS fields and
    #: ``set_public_params`` are gone, so the submission layout differs from
    #: spec 43 and an older runtime cannot decode this client's commitments.
    #: Spec 46 adds FlPow call 20 ``skip_empty_task_epoch`` — the
    #: permissionless empty-epoch rescue for the RequireTranscript
    #: first-epoch deadlock — and the additive ``TaskEpochStartedAt`` map.
    #: Spec 47 makes a missing ``commit_audit_reveal`` digest an
    #: attributable worker miss (``MissedAuditReveals``, reliability, a
    #: small bond slash) instead of a free inconclusive audit (ADR 0058);
    #: storage/events/one constant only — no call or wire change.
    #: Spec 48 caps ``num_samples`` at ``num_leaves * MaxBatchSizePerStep``
    #: (256) whenever the commitment carries the PoTT binding (ADR 0059) —
    #: admission semantics change only, no storage/SCALE/call change.
    #: Spec 49 bootstraps finalized V2 preparation from an assigned cohort
    #: and atomically retires empty rounds on epoch rescue (ADR 0060).
    #: Runtime and clients must upgrade together; FL protocol remains 10.
    #: Spec 53 hardens admission, collateral retries and reward quality (ADR 0087).
    #: Spec 54 adds the on-chain governance reward kill switch (ADR 0088). Unknown
    #: reward-switch state must never authorize a reward-bearing task.
    #: Spec 55 prices storage access, sets weights from benchmarks and
    #: replaces the 64-per-block audit-selection bucket with a metered queue
    #: (ADR 0092). No call, event-field or client-read storage change; a new
    #: ``AuditQueueCongested`` error is appended.
    #: Spec 56 indexes bonded verifiers by runtime fingerprint so committee
    #: draws read one entry instead of the whole pool (ADR 0093). Same calls,
    #: events and client-read storage; committees are drawn identically.
    #: Spec 57 adds ``submit_commitment_batch`` (call 21, ADR 0094): a leader
    #: submits up to 32 worker-signed commitments in one transaction. The
    #: single ``submit_commitment`` path is unchanged; four errors and one
    #: event are appended.
    #: Spec 58 retains epoch pages under an archive directory (ADR 0095).
    #: Spec 59 enforces global worker occupancy and gates its backfill.
    MIN_SUPPORTED_SPEC_VERSION = 59
    #: Newer runtimes may change DP-policy bounds or commitment semantics.
    #: Refuse unknown versions until this client has been reviewed against
    #: their capability manifest.
    MAX_SUPPORTED_SPEC_VERSION = 59

    def _check_runtime_capability(self) -> None:
        mode = normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local"))
        configured_min = os.getenv("CHAIN_MIN_SPEC_VERSION")
        try:
            min_spec = int(
                configured_min
                if configured_min is not None
                else self.MIN_SUPPORTED_SPEC_VERSION
            )
        except ValueError as exc:
            raise ConnectionError("CHAIN_MIN_SPEC_VERSION must be an integer") from exc
        if mode == "production" and configured_min is not None:
            raise ConnectionError(
                "CHAIN_MIN_SPEC_VERSION override is forbidden in production"
            )
        if min_spec <= 0:
            return
        try:
            response = self._retry_rpc(
                "state_getRuntimeVersion",
                lambda: self._substrate.rpc_request("state_getRuntimeVersion", []),
            )
            result = response.get("result") if isinstance(response, dict) else None
            spec_version = int((result or {}).get("specVersion", 0))
        except Exception as exc:
            raise ConnectionError(f"Could not read runtime version: {exc}") from exc
        if spec_version < min_spec:
            raise ConnectionError(
                f"Runtime spec_version {spec_version} is older than the minimum "
                f"supported {min_spec}; upgrade the node or pin an older client "
                "(set CHAIN_MIN_SPEC_VERSION=0 to bypass in dev)."
            )
        if spec_version > self.MAX_SUPPORTED_SPEC_VERSION:
            raise ConnectionError(
                f"Runtime spec_version {spec_version} is newer than the maximum "
                f"supported {self.MAX_SUPPORTED_SPEC_VERSION}; upgrade this client "
                "after reviewing the runtime capability manifest "
                "(set CHAIN_MIN_SPEC_VERSION=0 to bypass in dev)."
            )

    @property
    def account_id(self) -> str:
        return self._signer.ss58_address

    def proof_worker_bytes(self, worker_id: str | None = None) -> bytes:
        del worker_id
        return bytes(self._signer.public_key)

    def audit_worker_identity(self, worker_id: str | None = None) -> str:
        """Use the same SS58 representation as decoded PendingAudits.

        The keypair defaults to prefix 42, while the metadata can specify
        another prefix (including zero). The exact worker string keys the
        durable reveal, signed envelope, and shared mailbox. Pick it before
        training and never re-sign an existing envelope under an alias.
        """
        from flchain_fl._substrate.utils.ss58 import ss58_encode

        del worker_id
        # Each client pins one signer and one exact runtime version.
        if not hasattr(self, "_audit_signer_address"):
            prefix = self._constant("System", "SS58Prefix", default=0, required=True)
            self._audit_signer_address = ss58_encode(
                self.proof_worker_bytes(), ss58_format=prefix
            )
        return self._audit_signer_address

    def get_genesis_hash(self) -> bytes:
        """Return the chain genesis hash as exactly 32 raw bytes."""
        try:
            value = self._retry_rpc(
                "get_block_hash", lambda: self._substrate.get_block_hash(0)
            )
            return _strict_hash32_bytes(value, field="genesis_hash")
        except (TypeError, ValueError) as exc:
            raise ConnectionError("genesis block hash is malformed") from exc

    def sign_audit_reveal(self, message: bytes) -> bytes:
        """Authenticate a selected reveal as this worker's chain account."""
        return bytes(self._signer.sign(bytes(message)))

    def verify_audit_reveal_signature(
        self, worker: str, message: bytes, signature: bytes
    ) -> bool:
        """Verify a reveal envelope against the worker account stored on-chain."""
        from flchain_fl._substrate import (  # type: ignore[import-untyped]
            Keypair,
            KeypairType,
        )

        public_key = self.account_pubkey(worker)
        return bool(
            Keypair(
                public_key=public_key,
                crypto_type=KeypairType.SR25519,
                ss58_format=42,
            ).verify(bytes(message), bytes(signature))
        )

    def is_connected(self) -> bool:
        try:
            self._substrate.get_chain_head()
            return True
        except Exception:
            return False

    def wait_until_ready(self, timeout: float = 60.0, interval: float = 1.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.is_connected():
                return True
            time.sleep(interval)
        raise TimeoutError(f"Timed out waiting for Substrate RPC at {self._rpc_url}")

    def seal_block(
        self, *, create_empty: bool = False, finalize: bool = True
    ) -> dict[str, Any]:
        try:
            response = self._retry_rpc(
                "engine_createBlock",
                lambda: self._substrate.rpc_request(
                    "engine_createBlock",
                    [create_empty, finalize, None],
                ),
            )
            if "result" not in response:
                raise ValueError(response.get("error"))
            return response["result"]
        except Exception as exc:
            raise ConnectionError(f"engine_createBlock RPC failed: {exc}") from exc

    def create_task(
        self,
        task_id: int,
        model_hash: str,
        *,
        model_name: str | None = None,
        crt_primes: tuple[int, ...] | list[int] | None = None,
        threshold: int | None = None,
        min_train_steps: int = 50,
        epoch: int = 1,
        parameter_count: int | None = None,
        verification_profile: str = "V2Sketch",
        params_id: bytes | str | None = None,
        quantization_bits: int = 24,
        max_l2_norm: float = 10.0,
        sketch_dim: int = 128,
        opened_coords_per_round: int = 128,
        min_worker_stake: int = 1_000,
        reward_budget: int = 10_000,
        task_profile: str = "HorizontalAdapterFL",
        expected_round_cost: int = 0,
        privacy_tier: str = "SpotCheck",
    ) -> str:
        existing = self._query_value("TaskRegistry", "Tasks", [task_id])
        if existing is not None:
            return "exists"

        if int(reward_budget) != 0 and self.rewards_halted():
            raise ValueError(
                "On-chain rewards are halted or unavailable; "
                "new tasks require reward_budget=0 until governance resumes rewards"
            )

        next_task_id = self._query_value("TaskRegistry", "NextTaskId")
        if next_task_id != task_id:
            raise ConnectionError(
                f"TaskRegistry next task id is {next_task_id}, but worker is configured for task {task_id}"
            )

        crt_primes = tuple(crt_primes or (59, 61, 67, 71))
        parameter_count = (
            self._task_parameter_count
            if parameter_count is None
            else int(parameter_count)
        )
        if parameter_count <= 0:
            raise ValueError("parameter_count must be positive")
        profile = _verification_profile_value(verification_profile)
        sketch_config = None
        if profile == "V2Sketch":
            params_id_bytes = (
                _hash32_bytes(params_id)
                if params_id is not None
                else default_task_params_id(task_id, model_hash)
            )
            max_l2_norm_quantized = int(
                float(max_l2_norm) * (1 << int(quantization_bits))
            )
            sketch_config = {
                "quantization_bits": int(quantization_bits),
                "max_l2_norm_quantized": max_l2_norm_quantized,
                "sketch_dim": int(sketch_dim),
                "opened_coords_per_round": int(opened_coords_per_round),
                "params_id": list(params_id_bytes),
                "min_worker_stake": int(min_worker_stake),
            }
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="create_task",
            call_params={
                "params": {
                    "epoch": epoch,
                    "model_name": _bounded_vec(
                        list((model_name or model_hash).encode())
                    ),
                    "parameter_count": parameter_count,
                    "num_shards": len(crt_primes),
                    "model_hash": _normalize_hash32(model_hash),
                    "min_train_steps": min_train_steps,
                    "crt_primes": _bounded_vec(list(crt_primes)),
                    "verification_profile": profile,
                    "sketch_config": sketch_config,
                    # Spec 15 (M6): data-plane profile. ModelParallelExperimental
                    # carries a SEPARATE privacy claim (activations cross
                    # nodes) — see docs/THREAT_MODEL.md.
                    "task_profile": _task_profile_value(task_profile),
                    # S8: declared compute cost of one honest round, in bond
                    # units. `0` means unpriced and is accepted only where
                    # genesis sets AllowUnpricedTasks (dev/testnet); a
                    # production node REJECTS it. Every field of
                    # CreateTaskParams must be present — compose_call builds
                    # the SCALE struct positionally and a missing trailing
                    # field is an encode error, not a defaulted one.
                    "expected_round_cost": int(expected_round_cost),
                    # S7: only SpotCheck (T1) is accepted on chain today.
                    "privacy_tier": str(privacy_tier),
                },
                # Escrowed from the creator (signed origin); worker rewards
                # for this task are drawn from it on-chain.
                "reward_budget": int(reward_budget),
            },
        )
        # Task creation is a funded, permissionless signed call (no Root).
        return self._submit_call(call, keypair=self._signer)

    def assign_task(self, task_id: int) -> str:
        existing = self._query_value("TaskRegistry", "TaskAssignments", [task_id]) or []
        if existing:
            return "exists"

        # Use the permissionless bounded assignment crank instead of the
        # creator-only `assign_task` extrinsic, so any worker/operator can
        # push a pending task through the deterministic scheduler without
        # being the task's creator (no NotTaskOwner races at startup).
        task = self._query_value("TaskRegistry", "Tasks", [task_id])
        if task is None:
            raise ConnectionError(f"task {task_id} does not exist on-chain")
        epoch = int(_mapping_get(task, "epoch"))
        page_size = self._constant(
            "TaskRegistry", "MaxTasksPerAssignmentCall", default=0, required=True
        )
        capacity = self._constant(
            "TaskRegistry", "MaxPendingTasksPerEpoch", default=0, required=True
        )
        if (page_size, capacity) != (8, 64):
            raise ConnectionError("invalid spec 59 assignment limits")
        # One bounded pass. A hash confirms crank inclusion only. The target
        # may remain pending until more compatible workers register.
        last_hash = None
        queue = self._query_value("TaskRegistry", "PendingTasksByEpoch", [epoch])
        for _ in range((capacity + page_size - 1) // page_size):
            if queue is None:
                raise ConnectionError("assignment queue unavailable")
            if task_id not in queue:
                if self._query_value("TaskRegistry", "TaskAssignments", [task_id]):
                    return last_hash or "exists"
                raise ConnectionError(f"task {task_id} is outside the assignment queue")
            position = queue.index(task_id)
            call = self._substrate.compose_call(
                call_module="TaskRegistry",
                call_function="auto_assign_epoch_tasks",
                call_params={"epoch": epoch, "max_tasks": page_size},
            )
            last_hash = self._submit_call(call, keypair=self._signer)
            if position < page_size:
                return last_hash
            # Do not pay repeatedly when no active workers can move the queue.
            after = self._query_value("TaskRegistry", "PendingTasksByEpoch", [epoch])
            if after == queue:
                return last_hash
            queue = after
        raise ConnectionError("assignment queue moved during the bounded pass")

    def request_task_completion(self, task_id: int) -> str:
        """Announce the creator-authorized, two-phase shutdown of a task.

        The request immediately closes commitment admission and snapshots the
        task epoch to drain.  The runtime enforces the cooldown and does not
        refund escrow until aggregation, audit, and reward work is empty.
        """
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="request_task_completion",
            call_params={"task_id": int(task_id)},
        )
        return self._submit_call(call, keypair=self._signer)

    def complete_task(self, task_id: int) -> str:
        """Permissionlessly finalize a requested task once every guard passes."""
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="complete_task",
            call_params={"task_id": int(task_id)},
        )
        return self._submit_call(call, keypair=self._signer)

    def get_task_completion_request(self, task_id: int) -> dict[str, int] | None:
        """Return the task's shutdown snapshot, or ``None`` if still open."""
        result = self._query_value(
            "TaskRegistry", "TaskCompletionRequests", [int(task_id)]
        )
        if result is None:
            return None
        if not isinstance(result, dict):
            raise ConnectionError(
                "TaskRegistry.TaskCompletionRequests returned an unexpected "
                "non-object value"
            )
        try:
            return {
                "requested_at": int(_mapping_get(result, "requested_at")),
                "complete_after": int(_mapping_get(result, "complete_after")),
                "drain_epoch": int(_mapping_get(result, "drain_epoch")),
            }
        except (KeyError, TypeError, ValueError) as exc:
            raise ConnectionError(
                "TaskRegistry.TaskCompletionRequests returned malformed data"
            ) from exc

    def get_task_params_id(self, task_id: int) -> bytes | None:
        """Return the params id V2 commitments must carry for ``task_id``.

        Since spec 44 (ADR 0055) this is the task's
        ``SketchConfig::params_id``, an opaque tag. ``None`` for a V1 task.
        """
        sketch = self.get_task_sketch_config(task_id)
        if sketch is None:
            return None
        return bytes(sketch["params_id"])

    def get_task_num_shards(self, task_id: int) -> int:
        """Return the finalized task's ``num_shards``.

        The worker's local config only carries a default; assignment
        validation and shard slicing must use the task's own count.
        """
        task = self._query_value(
            "TaskRegistry",
            "Tasks",
            [task_id],
            block_hash=self._get_finalized_head_hash(),
        )
        if not isinstance(task, dict):
            raise ConnectionError(f"task {task_id} not found on chain")
        try:
            # TrainingTaskData keeps the count on its nested ModelSpecData.
            num_shards = int(task["model"]["num_shards"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ConnectionError(f"task {task_id} has an invalid num_shards") from exc
        if not 0 < num_shards < 1 << 16:
            raise ConnectionError(f"task {task_id} has an invalid num_shards")
        return num_shards

    def update_worker_record(
        self,
        *,
        worker_account: str | None = None,
        avg_norm_quantized: int = 0,
        std_norm_quantized: int = 1_000_000_000,
    ) -> str:
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="update_worker_record",
            call_params={
                "worker": worker_account or self.account_id,
                "avg_norm_quantized": avg_norm_quantized,
                "std_norm_quantized": std_norm_quantized,
            },
        )
        return self._submit_call(call, keypair=self._require_sudo(), sudo=True)

    def bootstrap_demo_state(
        self,
        *,
        task_id: int,
        model_hash: str,
        crt_primes: tuple[int, ...] | list[int],
        min_train_steps: int = 50,
        worker_id: str | None = None,
        vrf_public_key: bytes | None = None,
        **_: Any,
    ) -> None:
        self.register_worker(worker_id or self.account_id)

        self.create_task(
            task_id,
            model_hash,
            crt_primes=tuple(crt_primes),
            min_train_steps=min_train_steps,
        )
        self.assign_task(task_id)

        worker_record = self._query_value("FlPow", "WorkerRecords", [self.account_id])
        if worker_record is None:
            self.update_worker_record(
                worker_account=self.account_id,
                avg_norm_quantized=self._default_worker_stats["avg_norm_quantized"],
                std_norm_quantized=self._default_worker_stats["std_norm_quantized"],
            )

        if vrf_public_key is not None:
            self.register_vrf_key(vrf_public_key)

    def register_worker(
        self,
        worker_id: str,
        *,
        gpu_memory_gb: int = 16,
        bandwidth_mbps: int = 1_000,
        reliability_bps: int = 9_500,
        max_concurrent_shards: int = 1,
    ) -> str:
        del worker_id
        existing = self._query_value(
            "TaskRegistry", "WorkerCapabilities", [self.account_id]
        )
        if existing is not None:
            return "exists"

        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="register_worker",
            call_params={
                "gpu_memory_gb": gpu_memory_gb,
                "bandwidth_mbps": bandwidth_mbps,
                "reliability_bps": reliability_bps,
                "max_concurrent_shards": max_concurrent_shards,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def register_vrf_key(self, vrf_public_key: bytes | list[int]) -> str:
        """Register (or update) the caller's VRF public key on-chain."""
        if isinstance(vrf_public_key, bytes):
            key_list = list(vrf_public_key)
        else:
            key_list = list(vrf_public_key)
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="register_vrf_key",
            call_params={
                "vrf_public_key": key_list,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def set_worker_runtime_fingerprints(self, fingerprints: Any) -> str:
        """ADR 0050: declare the runtime fingerprints this worker trains under.

        Replaces any earlier declaration. The chain only schedules a task on
        workers whose declaration holds the task policy's fingerprint, and it
        clears the declaration when the worker deactivates or deregisters.
        """
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="set_worker_runtime_fingerprints",
            call_params={
                # Metadata exposes BoundedVec as a one-field composite.
                "fingerprints": _bounded_vec(
                    [list(raw) for raw in normalize_runtime_fingerprints(fingerprints)]
                ),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def set_verifier_runtime_fingerprints(self, fingerprints: Any) -> str:
        """ADR 0050: declare the runtime fingerprints this verifier replays.

        Requires pool membership (`bond_verifier`). Audit and challenge
        committees only draw verifiers whose declaration holds the audit's
        policy fingerprint; unbonding clears it.
        """
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="set_verifier_runtime_fingerprints",
            call_params={
                # Metadata exposes BoundedVec as a one-field composite.
                "fingerprints": _bounded_vec(
                    [list(raw) for raw in normalize_runtime_fingerprints(fingerprints)]
                ),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def is_pooled_verifier(self, account: str | None = None) -> bool:
        """Whether `account` (default: the signer) is in `VerifierList`."""
        target = self.account_pubkey(account)
        pool = self._query_value("TaskRegistry", "VerifierList", []) or []
        for entry in pool:
            try:
                if self.account_pubkey(str(entry)) == target:
                    return True
            except Exception:  # noqa: BLE001 - malformed entry is not a match
                continue
        return False

    def _batch_context(self) -> tuple[int, bytes]:
        version = int(
            self._substrate.get_constant("Aggregation", "FlProtocolVersion").value
        )
        if version != 14:
            raise RuntimeError("batch signatures require FL protocol 14")
        return version, self.get_genesis_hash()

    def _batch_digest(
        self, commitment: dict[str, Any], context: tuple[int, bytes]
    ) -> bytes:
        """Hash one SCALE tuple. The single call has only the commitment argument."""
        version, genesis = context
        if len(genesis) != 32 or version != 14:
            raise ValueError("invalid batch signature context")
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="submit_commitment",
            call_params={"commitment": commitment},
        )
        # Skip the pallet and call selectors. Both byte slices have SCALE
        # compact lengths. No outer Vec prefix is part of this new domain.
        body = bytes(call.data.data)[2:]
        worker = _account_identity_bytes(commitment["worker"])
        if len(worker) != 32 or body[:32] != worker:
            raise ValueError("unexpected AccountId32 encoding")
        domain = b"FLCHAIN-BATCH-LEAF-V1"
        preimage = (
            bytes([len(domain) << 2])
            + domain
            + version.to_bytes(4, "little")
            + bytes([32 << 2])
            + genesis
            + body
        )
        return hashlib.blake2b(preimage, digest_size=32).digest()

    @staticmethod
    def _batch_fields(commitment: dict[str, Any]) -> dict[str, Any]:
        return {
            **commitment,
            "submitted_at": 0,
            "vrf_output": {"pre_output": [0] * 32, "proof": [0] * 64},
        }

    def require_batch_vrf(self, vrf_public_key: bytes) -> None:
        """Check this signer's finalized single-submit key before batching."""
        record = self._query_value(
            "FlPow",
            "WorkerRecords",
            [self.account_id],
            block_hash=self._get_finalized_head_hash(),
        )
        registered = (record or {}).get("vrf_public_key")
        if (
            registered is None
            or len(vrf_public_key) != 32
            or not any(vrf_public_key)
            or _strict_hash32_bytes(registered, field="vrf_public_key")
            != vrf_public_key
        ):
            raise ValueError("single-submit VRF key missing or mismatched")

    def sign_commitment_leaf(
        self, task_id: int, payload: dict[str, Any], *, vrf_public_key: bytes
    ) -> dict[str, Any]:
        """Sign a leaf only when this worker also has its own single-submit key."""
        self.require_batch_vrf(vrf_public_key)
        commitment = self._batch_fields(self._commitment_payload(task_id, payload))
        digest = self._batch_digest(commitment, self._batch_context())
        signature = bytes(self._signer.sign(digest))
        leaf = {
            "commitment": commitment,
            "signature": {"Sr25519": "0x" + signature.hex()},
        }
        self._verify_batch_signature(leaf, digest)
        return leaf

    @staticmethod
    def _verify_batch_signature(leaf: dict[str, Any], digest: bytes) -> None:
        import sr25519

        signature = leaf["signature"]
        if set(signature) != {"Sr25519"}:
            raise ValueError("batch signatures must use sr25519")
        raw = bytes.fromhex(signature["Sr25519"].removeprefix("0x"))
        worker = _account_identity_bytes(leaf["commitment"]["worker"])
        if len(raw) != 64 or not sr25519.verify(raw, digest, worker):
            raise ValueError("invalid batch leaf signature")

    def submit_commitment_batch(self, leaves: list[dict[str, Any]]) -> str:
        """Submit signed leaves as an assigned leader. Workers confirm independently."""
        if not 1 <= len(leaves) <= 32:
            raise ValueError("a batch requires 1 to 32 leaves")
        first = leaves[0]["commitment"]
        task_id, epoch = int(first["task_id"]), int(first["epoch"])
        context = self._batch_context()
        seen = set()
        for leaf in leaves:
            item = leaf["commitment"]
            if (item["task_id"], item["epoch"]) != (
                task_id,
                epoch,
            ) or item != self._batch_fields(item):
                raise ValueError("noncanonical or mixed-scope batch leaf")
            key = (_account_identity_bytes(item["worker"]), int(item["shard_index"]))
            if key in seen:
                raise ValueError("duplicate batch leaf")
            seen.add(key)
            self._verify_batch_signature(leaf, self._batch_digest(item, context))
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="submit_commitment_batch",
            # Metadata exposes BoundedVec<SignedLeaf> as a one-field composite.
            # This wraps the encoder input, without adding a second SCALE length.
            call_params={
                "task_id": task_id,
                "epoch": epoch,
                "leaves": _bounded_vec(leaves),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def _batch_fallback_state(
        self,
        task_id: int,
        *,
        worker_identity: bytes,
        epoch: int,
        shard_index: int,
        vrf_public_key: bytes,
    ) -> dict[str, Any] | None:
        """Return an existing record or prove this owner may try a single.

        Relay timeout, decoded VRF retries and process recovery all need
        the same finalized snapshot. A missing page alone is insufficient.
        """
        head = self._get_finalized_head_hash()
        record = _find_vector_commitment(
            self.list_commitments(task_id, block_hash=head, epoch=epoch),
            worker_identity=worker_identity,
            epoch=epoch,
            shard_index=shard_index,
        )
        if record is not None:
            return record

        def read(module, item, params):
            return self._query_value(module, item, params, block_hash=head)

        task = read("TaskRegistry", "Tasks", [task_id])
        roster = read("TaskRegistry", "TaskAssignments", [task_id])
        worker = read("FlPow", "WorkerRecords", [self.account_id])
        seen = read(
            "FlPow",
            "SubmittedCommitments",
            [self.account_id, task_id, epoch, shard_index],
        )
        if (
            seen is not False
            or not task
            or task["status"] != "Assigned"
            or type(task["epoch"]) is not int
            or task["epoch"] != epoch
            or not roster
            or sum(
                type(a["task_id"]) is int
                and a["task_id"] == task_id
                and type(a["shard_index"]) is int
                and a["shard_index"] == shard_index
                and _account_identity_bytes(a["worker_id"]) == worker_identity
                for a in roster
            )
            != 1
            or not worker
            or len(vrf_public_key) != 32
            or not any(vrf_public_key)
            or _strict_hash32_bytes(worker["vrf_public_key"], field="vrf_public_key")
            != vrf_public_key
        ):
            raise ConnectionError("cannot establish single-submit eligibility")
        return None

    def reconcile_batch_leaf(
        self,
        leaf: dict[str, Any],
        *,
        task_id: int,
        epoch: int,
        shard_index: int,
        record: dict[str, Any] | None,
        vrf_public_key: bytes,
        prepare_retry: Callable[[], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Recover one durable worker intent, never sign a leaf on its behalf.

        Verify the original signature under this chain's domain even if the
        relay has disappeared. Only an explicit owner retry may construct a
        fresh single-submit proof. All business fields stay fixed.
        """
        signed = leaf["commitment"]
        identity = bytes(self._signer.public_key)
        if (
            signed != self._batch_fields(signed)
            or _account_identity_bytes(signed["worker"]) != identity
            or (signed["task_id"], signed["epoch"], signed["shard_index"])
            != (task_id, epoch, shard_index)
        ):
            raise ValueError("signed batch identity or scope mismatch")
        context = self._batch_context()
        expected = self._batch_digest(signed, context)
        self._verify_batch_signature(leaf, expected)
        scope = dict(worker_identity=identity, epoch=epoch, shard_index=shard_index)
        if record is None:
            if prepare_retry is None:
                raise ConnectionError("no finalized record for the signed batch")
            record = self._batch_fallback_state(
                task_id, vrf_public_key=vrf_public_key, **scope
            )
            if record is None:
                proof = _encode_vrf_output(prepare_retry())
                call = self._substrate.compose_call(
                    call_module="FlPow",
                    call_function="submit_commitment",
                    call_params={"commitment": dict(signed, vrf_output=proof)},
                )
                try:
                    self._submit_call(call, keypair=self._signer)
                except ConnectionError:
                    # A concurrent relay may have won. Never use a dispatch
                    # rejection, or a pool acknowledgment, as a receipt.
                    record = self.get_vector_commitment(task_id, **scope)
                    if record is None:
                        raise
                else:
                    record = self._wait_for_finalized_vector_commitment(
                        task_id, **scope
                    )
        if (
            record is None
            or self._batch_digest(self._batch_fields(record), context) != expected
        ):
            raise RuntimeError("finalized commitment differs from signed intent")
        return record

    def _submit_via_batch(
        self,
        task_id: int,
        payload: dict[str, Any],
        vrf_public_key: bytes,
        *,
        relay: bool,
    ) -> str:
        """Reconcile against finalized bytes before fallback or authorizing upload."""
        original = self._commitment_payload(task_id, payload)
        context = self._batch_context()
        expected = self._batch_digest(self._batch_fields(original), context)
        scope = {
            "worker_identity": bytes(self._signer.public_key),
            "epoch": int(original["epoch"]),
            "shard_index": int(original["shard_index"]),
        }

        def matches(record: dict[str, Any] | None) -> bool:
            if record is None:
                return False
            if self._batch_digest(self._batch_fields(record), context) != expected:
                raise RuntimeError("finalized commitment differs from signed intent")
            return True

        if matches(self.get_vector_commitment(task_id, **scope)):
            return "recovered-finalized"
        if relay:
            leaf = self.sign_commitment_leaf(
                task_id, payload, vrf_public_key=vrf_public_key
            )
            persist = payload.get("persist_batch_leaf")
            if persist is not None:
                # A disk error precedes relay handoff and must not trigger
                # the transport-timeout fallback below.
                persist(leaf)
            try:
                outcome = self.batch_relay(leaf)
            except OSError:
                outcome = None
            if outcome:
                try:
                    record = self._wait_for_finalized_vector_commitment(
                        task_id, **scope
                    )
                except ConnectionError:
                    record = None
                if matches(record):
                    return "batch-finalized"

        # A lost response does not imply rejection. Keep the durable intent
        # parked if the finalized state cannot confirm eligibility.
        if matches(
            self._batch_fallback_state(task_id, vrf_public_key=vrf_public_key, **scope)
        ):
            return "recovered-finalized"

        # Only this worker can sign its single submission. A stale VRF is
        # re-signed by the worker's existing bounded retry loop.
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="submit_commitment",
            call_params={"commitment": original},
        )
        try:
            tx = self._submit_call(call, keypair=self._signer)
        except ConnectionError:
            if matches(self.get_vector_commitment(task_id, **scope)):
                return "recovered-finalized"
            raise
        if not matches(self._wait_for_finalized_vector_commitment(task_id, **scope)):
            raise ConnectionError("missing finalized commitment")
        return tx

    def submit_commitment(self, task_id: int, payload: dict[str, Any]) -> str:
        if getattr(self, "batch_relay", None) is not None:
            return self._submit_via_batch(
                task_id,
                payload,
                bytes(payload["batch_vrf_public_key"]),
                relay=bool(payload.get("offer_to_batch", True)),
            )
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="submit_commitment",
            call_params={
                "commitment": self._commitment_payload(task_id, payload),
            },
        )
        extrinsic_hash = self._submit_call(call, keypair=self._signer)
        # Inclusion is not authorization for the off-chain payload plane: a
        # best-head commitment can still be reorged away. Do not let the worker
        # start uploading until the exact uniqueness key is visible through the
        # same GRANDPA-finalized resolver used by the aggregator. Failure here
        # is infrastructure/ambiguity and leaves the worker submission journal
        # in its retry/reconcile path; it is never evidence of worker failure.
        self._wait_for_finalized_vector_commitment(
            int(task_id),
            worker_identity=bytes(self._signer.public_key),
            epoch=int(payload["epoch"]),
            shard_index=int(payload.get("shard_index", 0)),
        )
        return extrinsic_hash

    def list_commitments(
        self, task_id: int, *, block_hash: str | None = None, epoch: int | None = None
    ) -> list[dict[str, Any]]:
        """Read retained history or a single epoch at one finalized head."""
        head = block_hash or self._get_finalized_head_hash()
        hot = self._query_value(
            "FlPow", "VerifiedCommitments", [task_id], block_hash=head
        )
        archived = self._query_value(
            "FlPow", "ArchivedCommitmentEpochs", [task_id], block_hash=head
        )
        if hot is None or archived is None:
            raise ConnectionError("commitment storage unavailable")
        epochs = [int(epoch) for epoch in archived]
        if len(set(epochs)) != len(epochs) or any(
            int(row["epoch"]) in epochs for row in hot
        ):
            raise ConnectionError("overlapping commitment epochs")
        entries = []
        for old_epoch in sorted(epochs):
            if epoch is not None and old_epoch != epoch:
                continue
            page = self._query_value(
                "FlPow", "ArchivedCommitmentPages", [task_id, old_epoch], block_hash=head
            )
            if not page or any(int(row["epoch"]) != old_epoch for row in page):
                raise ConnectionError(
                    f"inconsistent commitment page {task_id}/{old_epoch}"
                )
            entries.extend(page)
        entries.extend(
            row for row in hot if epoch is None or int(row["epoch"]) == epoch
        )
        return entries

    def get_vector_commitment(
        self,
        task_id: int,
        worker_identity: bytes,
        epoch: int,
        shard_index: int = 0,
    ) -> dict[str, Any] | None:
        """Read the exact finalized commitment that authorizes payload bytes.

        One GRANDPA-finalized head is resolved first and passed to every storage
        read for this lookup. The aggregator calls this before persisting or
        signing a chunk. RPC/finality failures propagate as infrastructure
        errors; callers must abstain/retry, never reinterpret an unavailable
        lookup as a bad worker.
        """

        finalized_hash = self._get_finalized_head_hash()
        return _find_vector_commitment(
            self.list_commitments(int(task_id), block_hash=finalized_hash, epoch=int(epoch)),
            worker_identity=bytes(worker_identity),
            epoch=int(epoch),
            shard_index=int(shard_index),
        )

    def _wait_for_finalized_vector_commitment(
        self,
        task_id: int,
        *,
        worker_identity: bytes,
        epoch: int,
        shard_index: int,
        timeout: float = 30.0,
        interval: float = 0.5,
    ) -> dict[str, Any]:
        """Wait until this submission is visible at a GRANDPA-finalized head.

        Unknown/unreadable/ambiguous state is not a worker verdict. It remains
        temporarily unverifiable until a later finalized snapshot can resolve
        the exact pallet uniqueness key.
        """

        deadline = time.monotonic() + max(0.0, float(timeout))
        last_error: Exception | None = None
        while True:
            try:
                record = self.get_vector_commitment(
                    int(task_id),
                    bytes(worker_identity),
                    int(epoch),
                    int(shard_index),
                )
                if record is not None:
                    return record
            except Exception as exc:  # noqa: BLE001 - ambiguity is infrastructure
                last_error = exc

            if time.monotonic() >= deadline:
                detail = f": {last_error}" if last_error is not None else ""
                raise ConnectionError(
                    "submitted payload commitment is not yet verifiable at a "
                    f"GRANDPA-finalized head{detail}"
                ) from last_error
            self._sleep(max(0.0, float(interval)))

    def get_task_shard_workers(self, task_id: int, shard_index: int) -> set[bytes]:
        """Return scheduler assignees from one GRANDPA-finalized snapshot."""

        finalized_hash = self._get_finalized_head_hash()
        assignments = (
            self._query_value(
                "TaskRegistry",
                "TaskAssignments",
                [int(task_id)],
                block_hash=finalized_hash,
            )
            or []
        )
        return {
            _account_identity_bytes(record.get("worker_id", record.get("worker", "")))
            for raw in assignments
            for record in [dict(raw) if not isinstance(raw, dict) else raw]
            if int(record.get("shard_index", 0)) == int(shard_index)
            and _account_identity_bytes(
                record.get("worker_id", record.get("worker", ""))
            )
        }

    def is_commitment_verified(
        self,
        worker_id: str,
        task_id: int,
        epoch: int,
        shard_index: int = 0,
    ) -> bool:
        """Read stored commitment status; this does not bind an off-chain payload."""
        identities = {str(worker_id or "")}
        resolver = getattr(self, "_resolve_account_id", None)
        if callable(resolver) and worker_id:
            try:
                identities.add(str(resolver(worker_id)))
            except Exception:  # noqa: BLE001 - unknown identity just fails closed
                pass
        return _commitment_is_verified(
            self.list_commitments(int(task_id), epoch=int(epoch)),
            worker_id=worker_id,
            epoch=epoch,
            shard_index=shard_index,
            identities=identities,
        )

    def get_task_epoch(self, task_id: int) -> int:
        """Return the task's current on-chain training epoch."""
        task = self._query_value("TaskRegistry", "Tasks", [task_id])
        if task is None:
            raise ConnectionError(f"task {task_id} not found on chain")
        return int(task.get("epoch", 0)) if isinstance(task, dict) else 0

    def get_current_difficulty_k(self) -> int:
        """FL-PoW adaptive difficulty: the current minimum training steps k."""
        return int(self._query_value("FlPow", "CurrentDifficultyK", []) or 0)

    def get_assigned_shards(self, task_id: int, worker_id: str) -> list[int]:
        """Shard indices assigned on-chain to this worker's signer account.

        Compares by public key so ss58 prefix differences between the runtime
        and the client never cause a false mismatch.
        """
        from flchain_fl._substrate.utils.ss58 import ss58_decode

        own_pubkey = self._resolve_account_id(worker_id)
        if isinstance(own_pubkey, str):
            own_hex = own_pubkey.removeprefix("0x").lower()
            if len(own_hex) != 64:  # ss58 address, not raw hex pubkey
                own_hex = ss58_decode(own_pubkey).lower()
        else:
            own_hex = bytes(own_pubkey).hex()
        assignments = (
            self._query_value("TaskRegistry", "TaskAssignments", [task_id]) or []
        )
        shards: list[int] = []
        for entry in assignments:
            record = dict(entry)
            assignee = str(record.get("worker_id", ""))
            try:
                assignee_hex = (
                    assignee.removeprefix("0x").lower()
                    if assignee.startswith("0x")
                    else ss58_decode(assignee).lower()
                )
            except Exception:  # noqa: BLE001 - malformed entry: skip
                continue
            if assignee_hex == own_hex:
                shards.append(int(record.get("shard_index", 0)))
        return sorted(set(shards))

    def advance_task_epoch(self, task_id: int) -> str:
        """Crank the task to its next epoch.

        Permissionless: the chain itself gates the call on the current epoch
        having at least one verified commitment."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="advance_task_epoch",
            call_params={"task_id": task_id},
        )
        return self._submit_call(call, keypair=self._signer)

    def skip_empty_task_epoch(self, task_id: int) -> str:
        """Spec 46: rescue an entirely empty task epoch.

        Permissionless: the chain gates the call on the task being assigned,
        accepting new work, having zero verified commitments in the current
        epoch, and the epoch's start block being older than
        ``EmptyEpochGraceBlocks``. This is the only progression path for an
        epoch no worker can submit into (e.g. a RequireTranscript task's
        initial epoch, whose dataset commitments only activate at epoch+1).
        """
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="skip_empty_task_epoch",
            call_params={"task_id": task_id},
        )
        return self._submit_call(call, keypair=self._signer)

    def bond_aggregator(self, endpoint: str | bytes | None = None) -> str:
        """Reserve the aggregator bond, joining the ordered `AggregatorList`
        the Aggregation pallet elects round leaders from (signed).

        Spec 13 (M4): optionally advertises this aggregator's gRPC
        ``endpoint`` (e.g. ``host:port``, max 128 bytes) for on-chain leader
        endpoint discovery."""
        endpoint_bytes = endpoint.encode() if isinstance(endpoint, str) else endpoint
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="bond_aggregator",
            call_params={
                "endpoint": list(endpoint_bytes)
                if endpoint_bytes is not None
                else None,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def commit_task_dataset(
        self, task_id: int, data_root: bytes | str, n_records: int
    ) -> str:
        """S2: pre-commit the Merkle root of this worker's local dataset shard
        (docs/FLPOW_SECURITY.md S2).

        Takes effect at the task's NEXT epoch, so it can never retroactively
        cover a round already being audited. Requires the signer to be a live
        registered worker AND present in the task's assignments — this repo has
        no "join task" step, the scheduler attaches workers. The commitment is
        immutable for the task lifetime; changed data requires a new task so an
        open audit or fraud challenge never loses its historical root.
        """
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="commit_task_dataset",
            call_params={
                "task_id": int(task_id),
                "data_root": list(_hash32_bytes(data_root)),
                "n_records": int(n_records),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def get_dataset_commitment(
        self, task_id: int, account: str | None = None, *, block_hash: str | None = None
    ) -> dict[str, Any] | None:
        """The live or snapshot-pinned S2 dataset commitment for `(task, account)`, or `None`.

        `None` means the worker is UNAUDITABLE for this task, not that it
        passes: without a pre-commitment a selected worker can fabricate a
        dataset after selection, which is the attack S2 exists to close.
        """
        target = self._resolve_account_id(account) if account else self.account_id
        stored = self._query_value(
            "TaskRegistry", "WorkerDatasetCommitments", [int(task_id), target],
            block_hash=block_hash,
        )
        if not stored:
            return None
        entry = stored if isinstance(stored, dict) else dict(stored)
        if block_hash is not None:
            for key in ("effective_from_epoch", "n_records"):
                if type(entry.get(key)) is not int or entry[key] <= 0:
                    raise ConnectionError(f"invalid finalized dataset {key}")
        previous = entry.get("previous")
        return {
            "data_root": bytes(_hash32_bytes(entry["data_root"])),
            "n_records": int(entry["n_records"]),
            "effective_from_epoch": int(entry["effective_from_epoch"]),
            "committed_at": int(entry.get("committed_at", 0)),
            "previous": (
                {
                    "data_root": bytes(_hash32_bytes(previous["data_root"])),
                    "n_records": int(previous["n_records"]),
                    "effective_from_epoch": int(previous["effective_from_epoch"]),
                }
                if previous
                else None
            ),
        }

    def set_aggregator_endpoint(self, endpoint: str | bytes) -> str:
        """Advertise (or update) the signer's aggregator endpoint on-chain
        (spec 13 / M4 endpoint discovery). Requires an existing bond."""
        endpoint_bytes = (
            endpoint.encode() if isinstance(endpoint, str) else bytes(endpoint)
        )
        call = self._substrate.compose_call(
            call_module="TaskRegistry",
            call_function="set_aggregator_endpoint",
            call_params={"endpoint": list(endpoint_bytes)},
        )
        return self._submit_call(call, keypair=self._signer)

    def get_aggregator_endpoint(self, account: str | None = None) -> str | None:
        """The advertised gRPC endpoint of a bonded aggregator (``None``
        when the account never advertised one). ``account`` defaults to the
        current round leader lookup callers pass in; SS58 or hex pubkey."""
        target = self._resolve_account_id(account) if account else self.account_id
        stored = self._query_value("TaskRegistry", "AggregatorEndpoints", [target])
        if stored is None:
            return None
        if isinstance(stored, str):
            raw = stored.removeprefix("0x")
            try:
                return bytes.fromhex(raw).decode("utf-8", "replace")
            except ValueError:
                return stored
        return bytes(bytearray(int(b) & 0xFF for b in stored)).decode(
            "utf-8", "replace"
        )

    # === Aggregation pallet: on-chain round state machine (spec 11) ===
    # Replaces the removed TaskRegistry `record_round` / `rotate_aggregator` /
    # `RoundRecords` surface. Round anchoring is now:
    #   crank_round (permissionless open/timeout/next-round driver)
    #     -> close_commits -> finalize_seed -> propose_aggregate (leader-only)
    #     -> finalize_unattested (dev bridge) -> settle_round (bookkeeping).

    def _compose_round_call(
        self, call_function: str, shard_index: int, call_params: dict[str, Any]
    ) -> Any:
        """Compose a round-scoped Aggregation call (per-shard rounds,
        spec 21): shard 0 uses the legacy task-scoped call (the same
        on-chain code path), non-zero shards use the ``*_shard`` variant
        with an explicit ``shard_index`` argument."""
        if int(shard_index) != 0:
            call_function = f"{call_function}_shard"
            call_params = {**call_params, "shard_index": int(shard_index)}
        return self._substrate.compose_call(
            call_module="Aggregation",
            call_function=call_function,
            call_params=call_params,
        )

    def crank_round(self, task_id: int, *, shard_index: int = 0) -> str:
        """Permissionless round crank: opens Round 1 for an Assigned V2 task,
        times out a stalled attempt (rotating the leader via a new attempt),
        or opens the next round after the per-task cadence interval. Scoped
        to one `(task, shard)` round since spec 21 (``shard_index=0`` is the
        legacy task-scoped round).

        Fails deterministically (`DeadlineNotReached` / `IntervalNotElapsed`)
        when there is nothing to do — callers should treat those as no-ops."""
        call = self._compose_round_call(
            "crank_round", shard_index, {"task_id": task_id}
        )
        return self._submit_call(call, keypair=self._signer)

    def close_commits(self, task_id: int, *, shard_index: int = 0) -> str:
        """Round-leader transition `Open -> CommitClosed` (signed leader)."""
        call = self._compose_round_call(
            "close_commits", shard_index, {"task_id": task_id}
        )
        return self._submit_call(call, keypair=self._signer)

    def finalize_seed(self, task_id: int, *, shard_index: int = 0) -> str:
        """Round-leader transition `CommitClosed -> SeedFinalized` (the round
        randomness is derived on-chain; read it back via ``get_round``)."""
        call = self._compose_round_call(
            "finalize_seed", shard_index, {"task_id": task_id}
        )
        return self._submit_call(call, keypair=self._signer)

    def propose_aggregate(
        self,
        task_id: int,
        *,
        participant_root: bytes,
        transcript_root: bytes,
        aggregate_sketch_hash: bytes,
        checkpoint_cid: bytes | str = b"",
        da_manifest_hash: bytes = b"\x00" * 32,
        shard_index: int = 0,
    ) -> str:
        """Round-leader transition to `Attesting`: anchor the aggregate
        proposal (supersedes the removed ``record_round``).

        Spec 12 / M3: for V2.1 rounds this must be called from
        ``OpeningsVerified`` (after ``close_openings``) and the chain checks
        ``aggregate_sketch_hash`` against the wrapping-i128 sum of the
        participants' verified opening contributions
        (``flchain_fl.sketch.aggregate_sketch_hash``); a mismatch archives
        the attempt as ``Challenged`` and rotates the leader. Legacy V2.0
        rounds (commitments without vector metadata) still propose straight
        from ``SeedFinalized``."""
        cid = (
            checkpoint_cid.encode()
            if isinstance(checkpoint_cid, str)
            else bytes(checkpoint_cid)
        )
        call = self._compose_round_call(
            "propose_aggregate",
            shard_index,
            {
                "task_id": task_id,
                "participant_root": list(_normalize_hash32(participant_root)),
                "transcript_root": list(_normalize_hash32(transcript_root)),
                "aggregate_sketch_hash": list(_normalize_hash32(aggregate_sketch_hash)),
                "checkpoint_cid": list(cid),
                "da_manifest_hash": list(_normalize_hash32(da_manifest_hash)),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def finalize_unattested(self, task_id: int, *, shard_index: int = 0) -> str:
        """TEMPORARY dev bridge `Attesting -> Finalized` (any signed account;
        only on chains whose genesis sets ``allow_unattested_finalize``).
        Finalization updates the canonical checkpoint pointer and advances
        the epoch barrier (task epoch advances when EVERY active shard has
        finalized — immediately for single-shard tasks)."""
        call = self._compose_round_call(
            "finalize_unattested", shard_index, {"task_id": task_id}
        )
        return self._submit_call(call, keypair=self._signer)

    def settle_round(self, task_id: int, round_id: int, *, shard_index: int = 0) -> str:
        """Permissionless bookkeeping `Finalized -> Settled` for one round."""
        call = self._compose_round_call(
            "settle_round", shard_index, {"task_id": task_id, "round_id": round_id}
        )
        return self._submit_call(call, keypair=self._signer)

    # === M4 (spec 13): attestation, challenges, endpoint discovery ========

    def attest_round(
        self, task_id: int, proposal_hash: bytes, approve: bool, *, shard_index: int = 0
    ) -> str:
        """Committee attestation vote on the current round proposal
        (`Aggregation.attest_round`, spec 13). The signer must be an active
        DPoS delegate; ``proposal_hash`` must equal the chain's canonical
        binding hash (`get_proposal_binding_hash`) or the vote is rejected
        (`ProposalHashMismatch`). ceil(2c/3) approvals finalize the round;
        the same quorum of rejections challenges it (leader slashed)."""
        call = self._compose_round_call(
            "attest_round",
            shard_index,
            {
                "task_id": task_id,
                "proposal_hash": list(_normalize_hash32(proposal_hash)),
                "approve": bool(approve),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def submit_round_challenge(
        self, task_id: int, evidence: dict[str, Any], *, shard_index: int = 0
    ) -> str:
        """Submit objective leader-misbehaviour evidence (spec 13).

        ``evidence`` is the SCALE enum payload, one of::

            {"ConflictingProposal": {
                "alternative_proposal_hash": bytes32, "signature": bytes64}}
            {"SelectiveOmission": {
                "worker": ss58, "scope": 0|1, "index": int,
                "payload_hash": bytes32, "signature": bytes64}}
            {"SelectiveOmissionV3": {
                "worker": ss58, "protocol_version": 6,
                "payload_root": bytes32, "chunk_index": u32::MAX,
                "chunk_hash": bytes32, "signature": bytes64}}
        """
        params: dict[str, Any] = {}
        if "SelectiveOmissionV3" in evidence and set(evidence) != {
            "SelectiveOmissionV3"
        }:
            raise ValueError(
                "protocol-6 completion evidence must contain exactly one enum variant"
            )
        if "ConflictingProposal" in evidence:
            payload = evidence["ConflictingProposal"]
            params = {
                "ConflictingProposal": {
                    "alternative_proposal_hash": list(
                        _normalize_hash32(payload["alternative_proposal_hash"])
                    ),
                    "signature": list(bytes(payload["signature"])),
                }
            }
        elif "SelectiveOmission" in evidence:
            payload = evidence["SelectiveOmission"]
            params = {
                "SelectiveOmission": {
                    "worker": self._resolve_account_id(str(payload["worker"])),
                    "scope": int(payload["scope"]),
                    "index": int(payload["index"]),
                    "payload_hash": list(_normalize_hash32(payload["payload_hash"])),
                    "signature": list(bytes(payload["signature"])),
                }
            }
        elif "SelectiveOmissionV3" in evidence:
            payload = evidence["SelectiveOmissionV3"]
            if not isinstance(payload, dict):
                raise TypeError("SelectiveOmissionV3 payload must be a dict")
            expected_fields = {
                "worker",
                "protocol_version",
                "payload_root",
                "chunk_index",
                "chunk_hash",
                "signature",
            }
            if set(payload) != expected_fields:
                missing = sorted(expected_fields - set(payload))
                extra = sorted(set(payload) - expected_fields)
                raise ValueError(
                    "SelectiveOmissionV3 payload fields are not canonical: "
                    f"missing={missing}, extra={extra}"
                )
            worker = payload["worker"]
            if not isinstance(worker, str) or not worker:
                raise TypeError("SelectiveOmissionV3 worker must be a non-empty string")
            protocol_version = payload["protocol_version"]
            if isinstance(protocol_version, bool) or not isinstance(
                protocol_version, int
            ):
                raise TypeError("SelectiveOmissionV3 protocol_version must be an int")
            if protocol_version not in COMPLETION_RECEIPT_PROTOCOL_VERSIONS:
                raise ValueError(
                    "SelectiveOmissionV3 protocol_version must be a protocol-6, "
                    "-7 or -8 completion-receipt version"
                )
            chunk_index = payload["chunk_index"]
            if isinstance(chunk_index, bool) or not isinstance(chunk_index, int):
                raise TypeError("SelectiveOmissionV3 chunk_index must be an int")
            if chunk_index != COMPLETION_RECEIPT_INDEX:
                raise ValueError(
                    "SelectiveOmissionV3 chunk_index must be the completion-receipt "
                    "sentinel u32::MAX"
                )

            def exact_bytes(field: str, length: int) -> bytes:
                value = payload[field]
                if not isinstance(value, (bytes, bytearray, memoryview)):
                    raise TypeError(f"SelectiveOmissionV3 {field} must be bytes-like")
                raw = bytes(value)
                if len(raw) != length:
                    raise ValueError(
                        f"SelectiveOmissionV3 {field} must be exactly {length} bytes"
                    )
                return raw

            payload_root = exact_bytes("payload_root", 32)
            chunk_hash = exact_bytes("chunk_hash", 32)
            signature = exact_bytes("signature", 64)
            params = {
                "SelectiveOmissionV3": {
                    "worker": self._resolve_account_id(worker),
                    "protocol_version": protocol_version,
                    "payload_root": list(payload_root),
                    "chunk_index": chunk_index,
                    "chunk_hash": list(chunk_hash),
                    "signature": list(signature),
                }
            }
        else:
            raise ValueError(f"unknown challenge evidence: {sorted(evidence)}")
        call = self._compose_round_call(
            "submit_round_challenge",
            shard_index,
            {"task_id": task_id, "evidence": params},
        )
        return self._submit_call(call, keypair=self._signer)

    def report_round_loss(
        self,
        task_id: int,
        round_id: int,
        loss_delta_milli: int,
        validation_set_hash: bytes,
        *,
        shard_index: int = 0,
    ) -> str:
        """Committee loss-delta report for a round (`Aggregation.
        report_round_loss`, spec 14). The signer must be an attestation-
        committee member; accepted while the round is `Attesting` or
        `Finalized` (pre-`Settled`). The first report pins
        ``validation_set_hash`` for the round; the committee MEDIAN lands in
        the round outcome and feeds the rewards performance term (clipped to
        ±MaxLossDeltaMilli on-chain). Positive delta = validation loss went
        down."""
        call = self._compose_round_call(
            "report_round_loss",
            shard_index,
            {
                "task_id": task_id,
                "round_id": round_id,
                "loss_delta_milli": int(loss_delta_milli),
                "validation_set_hash": list(_normalize_hash32(validation_set_hash)),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def get_round_participants(
        self, task_id: int, *, shard_index: int = 0
    ) -> list[str]:
        """The frozen participant set of the shard's current round attempt
        (`Aggregation.RoundParticipants`, written by `close_openings`).
        Empty before `OpeningsVerified` (and for legacy V2.0 rounds)."""
        stored = self._query_value(
            "Aggregation", "RoundParticipants", [task_id, int(shard_index)]
        )
        return [str(account) for account in (stored or [])]

    def get_finalized_threshold_unmask_plan(
        self,
        task_id: int,
        *,
        shard_index: int = 0,
        round_id: int,
        attempt: int,
        finality_reference: bytes | None = None,
    ) -> dict[str, Any] | None:
        """Read one immutable release plan from a GRANDPA-finalized state.

        Best-head participant queries are not release authorization: a reorg
        could otherwise make holders expose a different secret class for the
        same dealer. Both the round phase and participant set are read at one
        exact finalized block.  The first query returns that block hash as
        ``finality_reference``. A historical query may supply the reference;
        it is accepted only after the node proves that hash is the canonical
        block at its height and no newer than the current finalized head.
        """

        finalized_hash = self._threshold_plan_snapshot_hash(finality_reference)
        state = self._query_value(
            "Aggregation",
            "Rounds",
            [int(task_id), int(shard_index)],
            block_hash=finalized_hash,
        )
        if state is None:
            return None
        record = dict(state)
        phase = _round_phase_value(record.get("phase"))
        if (
            int(record.get("round_id", -1)) != int(round_id)
            or int(record.get("attempt", -1)) != int(attempt)
            or phase not in ("OpeningsVerified", "Attesting", "Finalized", "Settled")
        ):
            return None
        stored = self._query_value(
            "Aggregation",
            "RoundParticipants",
            [int(task_id), int(shard_index)],
            block_hash=finalized_hash,
        )
        survivors = sorted(str(account) for account in (stored or []))
        if not survivors:
            return None
        return {
            "survivors": survivors,
            "finality_reference": _strict_hash32_bytes(
                finalized_hash, field="threshold plan finalized block"
            ),
        }

    def _threshold_plan_snapshot_hash(self, finality_reference: bytes | None) -> str:
        """Resolve and verify the finalized block used for plan reads.

        A supplied historical reference is authorized only when it is the
        canonical block at its height and that height is within the current
        GRANDPA-finalized prefix. Any missing or malformed RPC evidence is a
        hard error, never an implicit authorization from best-head state.
        """

        current_hash = self._get_finalized_head_hash()
        current_bytes = _strict_hash32_bytes(
            current_hash, field="current GRANDPA finalized head"
        )
        if finality_reference is None:
            return "0x" + current_bytes.hex()

        requested_bytes = _strict_hash32_bytes(
            finality_reference, field="threshold plan finality reference"
        )
        requested_hash = "0x" + requested_bytes.hex()
        if requested_bytes == current_bytes:
            return requested_hash

        try:
            current_number_raw = self._retry_rpc(
                "get finalized block number",
                lambda: self._substrate.get_block_number(current_hash),
            )
            requested_number_raw = self._retry_rpc(
                "get threshold plan reference block number",
                lambda: self._substrate.get_block_number(requested_hash),
            )
            if current_number_raw is None or requested_number_raw is None:
                raise LookupError("node returned no block number")
            current_number = int(
                getattr(current_number_raw, "value", current_number_raw)
            )
            requested_number = int(
                getattr(requested_number_raw, "value", requested_number_raw)
            )
            if current_number < 0 or requested_number < 0:
                raise ValueError("node returned a negative block number")
            if requested_number > current_number:
                raise LookupError(
                    "reference is newer than the current GRANDPA finalized head"
                )
            canonical_raw = self._retry_rpc(
                "get canonical threshold plan reference block",
                lambda: self._substrate.get_block_hash(requested_number),
            )
            canonical = _strict_hash32_bytes(
                canonical_raw, field="canonical threshold plan reference block"
            )
        except Exception as exc:
            raise ConnectionError(
                "threshold plan finality reference could not be verified against "
                "the current GRANDPA-finalized chain"
            ) from exc
        if canonical != requested_bytes:
            raise ConnectionError(
                "threshold plan finality reference is not a canonical ancestor "
                "of the current GRANDPA-finalized head"
            )
        return requested_hash

    def get_round_excluded(self, task_id: int, *, shard_index: int = 0) -> list[str]:
        """Accounts the S6a robust statistic flagged for the shard's current
        round (`Aggregation.RoundExcluded`), written by `close_openings`.

        ABSENT and EMPTY mean different things and this returns `[]` for
        both — callers that need the distinction must check the round phase.
        An absent entry means the cohort was too small to score (median/MAD
        are not estimators on 2-4 samples), NOT that everyone is clean."""
        stored = self._query_value(
            "Aggregation", "RoundExcluded", [task_id, int(shard_index)]
        )
        return [str(account) for account in (stored or [])]

    def get_round_audit_pending(
        self, task_id: int, *, shard_index: int = 0, block_hash: str | None = None
    ) -> bool:
        """Whether the frozen cohort still needs conclusive replay verdicts."""
        pending = self._query_value(
            "Aggregation", "RoundAuditPending", [int(task_id), int(shard_index)],
            block_hash=block_hash,
        )
        if type(pending) is not bool:
            raise ConnectionError("round audit gate unavailable")
        return pending

    def get_round_exclusion_verdict(
        self,
        task_id: int,
        *,
        shard_index: int = 0,
        block_hash: str | None = None,
    ) -> tuple[bool, list[str]]:
        """``(scored, accounts)`` from ``Aggregation.RoundExcluded``, read at
        ``block_hash`` when given (the receipt authority's finalized head).

        Unlike `get_round_excluded` this keeps ABSENT (``scored=False``: the
        cohort was too small or ragged, S6a did not run) apart from EMPTY
        (``scored=True`` with no accounts: S6a ran and flagged nobody)."""
        stored = self._query_value(
            "Aggregation",
            "RoundExcluded",
            [int(task_id), int(shard_index)],
            block_hash=block_hash,
        )
        if stored is None:
            return False, []
        return True, [str(account) for account in stored]

    def get_round_openings(
        self, task_id: int, *, shard_index: int = 0
    ) -> dict[str, dict[str, Any]]:
        """All verified V2.1 opening records of the shard's current round
        attempt: worker account -> {round_id, attempt, shard_index,
        vector_len, sketch: [int, ...]} (`Aggregation.RoundOpenings`)."""

        def _query():
            return self._substrate.query_map(
                module="Aggregation",
                storage_function="RoundOpenings",
                params=[task_id, int(shard_index)],
            )

        result = self._retry_rpc("query_map RoundOpenings", _query)
        openings: dict[str, dict[str, Any]] = {}
        for key, value in result:
            record = value.value if hasattr(value, "value") else value
            record = dict(record)
            record["sketch"] = [int(entry) for entry in record.get("sketch", [])]
            account = key.value if hasattr(key, "value") else key
            openings[str(account)] = record
        return openings

    def get_proposal_binding_hash(self, task_id: int, shard_id: int = 0) -> bytes:
        """Recompute the chain's canonical proposal binding hash for the
        task's CURRENT round attempt (byte-for-byte
        `flchain_aggregation::Pallet::proposal_binding_hash`; see
        `flchain_fl.receipts.proposal_binding_hash`). Raises ``LookupError``
        when the round has no stored proposal."""
        from .receipts import proposal_binding_hash

        state = self.get_round(task_id, shard_index=shard_id)
        if state is None or not state.get("proposal"):
            raise LookupError(f"no proposal stored for task {task_id} shard {shard_id}")
        proposal = dict(state["proposal"])
        ctx_hash = self.get_round_context_hash(task_id, shard_id)
        cid = proposal.get("checkpoint_cid") or b""
        if isinstance(cid, str):
            raw = cid.removeprefix("0x")
            try:
                cid = bytes.fromhex(raw)
            except ValueError:
                cid = cid.encode()
        else:
            cid = bytes(bytearray(int(b) & 0xFF for b in cid))
        return proposal_binding_hash(
            ctx_hash,
            bytes(_normalize_hash32(proposal["participant_root"])),
            bytes(_normalize_hash32(proposal["transcript_root"])),
            bytes(_normalize_hash32(proposal["aggregate_sketch_hash"])),
            cid,
            bytes(_normalize_hash32(proposal["da_manifest_hash"])),
        )

    def submit_openings(
        self,
        task_id: int,
        openings: list[dict[str, Any]],
        *,
        shard_index: int = 0,
    ) -> str:
        """Worker-signed V2.1 coordinate openings (spec 12 / M3), while the
        shard's round is ``SeedFinalized``.

        ``openings`` is an ordered list (derivation order — entry ``k`` opens
        derived coordinate ``k``) of dicts::

            {"value": int (signed i128),
             "salt": bytes,
             "siblings": [bytes32, ...]}  # bottom-up Merkle path

        The chain derives the opened coordinate indices itself from
        ``sha256(OPENING_SEED_DOMAIN ‖ round_seed ‖ RoundContext.hash(round's
        shard))`` (see ``flchain_fl.sketch.derive_opening_seed``), so the
        indices are never submitted."""

        def _params(wrap_bounded: bool) -> dict[str, Any]:
            # The runtime's scale-info renders the openings BoundedVec (and
            # the per-entry salt/siblings BoundedVecs) as 1-field composite
            # wrappers that scalecodec does NOT special-case — each needs
            # one extra list nesting (found live against the dev runtime).
            # Older metadata accepts the plain form, hence the fallback.
            entries = [
                {
                    "value": int(entry["value"]),
                    "salt": (
                        [list(bytes(entry["salt"]))]
                        if wrap_bounded
                        else list(bytes(entry["salt"]))
                    ),
                    "siblings": (
                        [[list(_normalize_hash32(n)) for n in entry["siblings"]]]
                        if wrap_bounded
                        else [list(_normalize_hash32(n)) for n in entry["siblings"]]
                    ),
                }
                for entry in openings
            ]
            return {
                "task_id": task_id,
                "openings": [entries] if wrap_bounded else entries,
            }

        try:
            call = self._compose_round_call(
                "submit_openings", shard_index, _params(True)
            )
        except (ValueError, TypeError, NotImplementedError):
            # Older metadata: plain encoding. Only encoding-class failures fall
            # back — a dead connection or a bug in `_params` must surface, not
            # be masked by the alternative encoding.
            call = self._compose_round_call(
                "submit_openings", shard_index, _params(False)
            )
        return self._submit_call(call, keypair=self._signer)

    def close_openings(
        self, task_id: int, dropped: list[str] | None = None, *, shard_index: int = 0
    ) -> str:
        """Round-leader transition ``SeedFinalized -> OpeningsVerified``
        (spec 12 / M3): freezes the participant set. Every verified V2.1
        commitment of the epoch FOR THIS SHARD must have a verified opening
        or appear in ``dropped`` (SS58 addresses); a worker with a verified
        opening cannot be dropped."""
        call = self._compose_round_call(
            "close_openings",
            shard_index,
            {"task_id": task_id, "dropped": list(dropped or [])},
        )
        return self._submit_call(call, keypair=self._signer)

    def set_round_interval(self, task_id: int, interval_blocks: int) -> str:
        """Set the task's round cadence (task creator or Root only)."""
        call = self._substrate.compose_call(
            call_module="Aggregation",
            call_function="set_round_interval",
            call_params={"task_id": task_id, "interval_blocks": int(interval_blocks)},
        )
        return self._submit_call(call, keypair=self._signer)

    def get_round(self, task_id: int, *, shard_index: int = 0) -> dict[str, Any] | None:
        """Live round state for a `(task, shard)` (``Aggregation.Rounds``,
        shard-keyed since spec 21): dict with
        ``round_id``/``attempt``/``phase`` (string)/``leader``/``opened_at``/
        ``phase_deadline``/``ended_at``/``seed``/``proposal``. ``None`` when
        no round has been opened yet."""
        state = self._query_value("Aggregation", "Rounds", [task_id, int(shard_index)])
        if state is None:
            return None
        record = dict(state)
        record["phase"] = _round_phase_value(record.get("phase"))
        return record

    def get_finalized_round(
        self, task_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        """Round state pinned to one GRANDPA-finalized head."""

        finalized_hash = self._get_finalized_head_hash()
        state = self._query_value(
            "Aggregation",
            "Rounds",
            [int(task_id), int(shard_index)],
            block_hash=finalized_hash,
        )
        if state is None:
            return None
        record = dict(state)
        record["phase"] = _round_phase_value(record.get("phase"))
        record["finalized_head"] = finalized_hash
        return record

    def get_finalized_task_epoch(self, task_id: int) -> int:
        """Task epoch pinned to one GRANDPA-finalized head."""

        finalized_hash = self._get_finalized_head_hash()
        task = self._query_value(
            "TaskRegistry",
            "Tasks",
            [int(task_id)],
            block_hash=finalized_hash,
        )
        if not isinstance(task, dict):
            raise ConnectionError(f"task {task_id} is unavailable at finalized head")
        epoch = task.get("epoch")
        if type(epoch) is not int or epoch < 0 or epoch > (1 << 32) - 1:
            raise ConnectionError("finalized task epoch is malformed")
        return epoch

    def get_finalized_receipt_authority(
        self,
        task_id: int,
        *,
        shard_index: int = 0,
        round_id: int | None = None,
    ) -> dict[str, Any] | None:
        """Round/attempt/task-epoch authority pinned to one finalized head.

        The aggregation pallet advances ``Tasks.epoch`` when the last shard
        finalizes. For that finished round, the receipt epoch is therefore
        read from its immutable outcome at the same head; a live round uses
        the task's current epoch. ``round_id`` may select an older immutable
        Finalized/Settled outcome without opening a second-head read window.
        """

        if round_id is not None and (
            type(round_id) is not int or not 0 <= round_id < 2**32
        ):
            raise ValueError("receipt round_id must be a u32")
        finalized_hash = self._get_finalized_head_hash()
        state = self._query_value(
            "Aggregation",
            "Rounds",
            [int(task_id), int(shard_index)],
            block_hash=finalized_hash,
        )
        if state is None and round_id is None:
            return None
        record = dict(state) if isinstance(state, dict) else None
        if record is not None:
            record["phase"] = _round_phase_value(record.get("phase"))
        current_round = record.get("round_id") if record is not None else None
        target_round = current_round if round_id is None else round_id
        if type(target_round) is not int or not 0 <= target_round < 2**32:
            raise ConnectionError("finalized receipt round is malformed")

        if record is None or target_round != current_round:
            outcome = self._query_value(
                "Aggregation",
                "RoundOutcomes",
                [int(task_id), int(shard_index), target_round],
                block_hash=finalized_hash,
            )
            return _validated_archived_receipt_authority(
                outcome,
                round_id=target_round,
                shard_index=int(shard_index),
                finalized_head=finalized_hash,
            )

        attempt = record.get("attempt")
        phase = record.get("phase")
        leader = record.get("leader")
        if type(attempt) is not int or not 0 <= attempt < 2**32 or leader is None:
            raise ConnectionError("finalized receipt authority is malformed")
        if phase in {
            "Open",
            "CommitClosed",
            "SeedFinalized",
            "OpeningsVerified",
            "AggregateProposed",
            "Attesting",
        }:
            task = self._query_value(
                "TaskRegistry",
                "Tasks",
                [int(task_id)],
                block_hash=finalized_hash,
            )
            if not isinstance(task, dict):
                raise ConnectionError(
                    f"task {task_id} is unavailable at finalized head"
                )
            task_epoch = task.get("epoch")
            source = "live"
        elif phase in {"Finalized", "Settled"}:
            outcome = self._query_value(
                "Aggregation",
                "RoundOutcomes",
                [int(task_id), int(shard_index), target_round],
                block_hash=finalized_hash,
            )
            archived = _validated_archived_receipt_authority(
                outcome,
                round_id=target_round,
                shard_index=int(shard_index),
                finalized_head=finalized_hash,
            )
            if (
                archived["attempt"] != attempt
                or archived["leader"] != leader
                or archived["phase"] != phase
            ):
                raise ConnectionError(
                    "terminal receipt authority contradicts its round outcome"
                )
            task_epoch = archived["task_epoch"]
            source = "terminal"
        else:
            raise ConnectionError("receipt authority round phase is not eligible")
        if type(task_epoch) is not int or not 0 <= task_epoch < 2**32:
            raise ConnectionError("finalized receipt task epoch is malformed")
        return {
            **record,
            "round_id": target_round,
            "shard_index": int(shard_index),
            "task_epoch": task_epoch,
            "authority_source": source,
            "finalized_head": finalized_hash,
        }

    def get_round_outcome(
        self, task_id: int, round_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        """Archived ``Aggregation.RoundOutcomes`` for a finished round."""
        outcome = self._query_value(
            "Aggregation",
            "RoundOutcomes",
            [int(task_id), int(shard_index), int(round_id)],
        )
        if outcome is None:
            return None
        record = dict(outcome)
        record["phase"] = _round_phase_value(record.get("phase"))
        return record

    def get_finalized_round_outcome(
        self, task_id: int, round_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        """Archived outcome pinned to one GRANDPA-finalized head."""

        finalized_hash = self._get_finalized_head_hash()
        outcome = self._query_value(
            "Aggregation",
            "RoundOutcomes",
            [int(task_id), int(shard_index), int(round_id)],
            block_hash=finalized_hash,
        )
        if outcome is None:
            return None
        record = dict(outcome)
        record["phase"] = _round_phase_value(record.get("phase"))
        record["finalized_head"] = finalized_hash
        return record

    def get_round_context_hash(self, task_id: int, shard_id: int = 0) -> bytes:
        """Reconstruct the aggregation pallet's `RoundContext::hash` for the
        task's CURRENT round attempt (spec 12 / M3).

        Byte-for-byte mirror of
        `flchain_aggregation::Pallet::round_context(task_id, shard_id).hash()`
        — see `flchain_fl.round_context`. Since spec 21 ``shard_id`` selects
        that shard's OWN round (the V2.1 opening-coordinate seed of a shard
        round folds its shard-bound context)."""
        from .round_context import RoundContext

        state = self.get_round(task_id, shard_index=shard_id)
        if state is None:
            raise LookupError(
                f"no aggregation round exists for task {task_id} shard {shard_id}"
            )
        task = self._query_value("TaskRegistry", "Tasks", [task_id])
        if task is None:
            raise LookupError(f"task {task_id} not found on chain")
        task = dict(task)
        sketch_config = task.get("sketch_config") or {}
        params_id = (
            bytes(_normalize_hash32(sketch_config["params_id"]))
            if sketch_config.get("params_id") is not None
            else b"\x00" * 32
        )
        genesis_hex = self._retry_rpc(
            "get_block_hash", lambda: self._substrate.get_block_hash(0)
        )
        protocol_version = int(
            self._substrate.get_constant("Aggregation", "FlProtocolVersion").value
        )
        ctx = RoundContext(
            protocol_version=protocol_version,
            genesis_hash=bytes.fromhex(str(genesis_hex).replace("0x", "")),
            task_id=int(task_id),
            round_id=int(state["round_id"]),
            attempt=int(state["attempt"]),
            shard_id=int(shard_id),
            model_hash=bytes(_normalize_hash32(task["model_hash"])),
            params_id=params_id,
            verification_profile=_verification_profile_value(
                _round_phase_value(task.get("verification_profile", "V2Sketch"))
            ),
        )
        return ctx.hash()

    def get_canonical_checkpoint(
        self, task_id: int, *, shard_index: int = 0
    ) -> dict[str, Any] | None:
        """Canonical checkpoint pointer of one shard (updated ONLY on round
        Finalized; shard-keyed since spec 21):
        ``{"round_id": int, "checkpoint_cid": ...}`` or ``None``."""
        result = self._query_value(
            "Aggregation", "CanonicalCheckpoint", [task_id, int(shard_index)]
        )
        if result is None:
            return None
        if isinstance(result, (list, tuple)) and len(result) == 2:
            return {"round_id": int(result[0]), "checkpoint_cid": result[1]}
        return dict(result) if isinstance(result, dict) else {"value": result}

    def get_finalized_epoch_rounds(
        self, task_id: int, epoch: int
    ) -> list[tuple[int, int]] | None:
        """`Aggregation.FinalizedEpochRounds[(task, epoch)]` at the finalized head.

        ``[(shard_index, round_id), ...]`` for the rounds whose all-shards
        barrier completed `epoch`; ``None`` when the key was never written
        (V2 epochs advance ONLY through that barrier, so `epoch` then
        precedes the task's first epoch). An empty list means the entries
        were pruned with their rounds.
        """
        finalized_hash = self._get_finalized_head_hash()
        result = self._query_value(
            "Aggregation",
            "FinalizedEpochRounds",
            [int(task_id), int(epoch)],
            block_hash=finalized_hash,
        )
        if result is None:
            return None
        rounds: list[tuple[int, int]] = []
        for entry in result:
            if isinstance(entry, dict):
                shard, round_id = entry.get("col0"), entry.get("col1")
            else:
                shard, round_id = entry
            rounds.append((int(shard), int(round_id)))
        return rounds

    def list_pending_audits(self, task_id: int) -> list[dict[str, Any]]:
        """Pending probabilistic-audit requests for a task."""
        result = self._query_value("FlPow", "PendingAudits", [task_id])
        return [dict(entry) for entry in (result or [])]

    def get_audit_prune_snapshot(
        self,
        task_id: int,
        epoch_workers: set[tuple[int, str]],
    ) -> AuditPruneSnapshot:
        """Read publish/prune state at one GRANDPA-finalized block hash.

        Pinning all three storage families to the same immutable state avoids
        both cross-head TOCTOU and best-head reorgs. A caller must treat any
        exception as unknown and retain its private opening.
        """
        finalized_hash = self._get_finalized_head_hash()
        task = self._query_value(
            "TaskRegistry",
            "Tasks",
            [int(task_id)],
            block_hash=finalized_hash,
        )
        if task is None:
            raise ConnectionError(f"task {task_id} not found at finalized head")
        task_epoch = int(task.get("epoch", 0)) if isinstance(task, dict) else 0
        raw_pending = self._query_value(
            "FlPow",
            "PendingAudits",
            [int(task_id)],
            block_hash=finalized_hash,
        )
        normalized = {(int(epoch), str(worker)) for epoch, worker in epoch_workers}
        selection_pending: set[tuple[int, str]] = set()
        for epoch, worker in sorted(normalized):
            raw = self._query_value(
                "FlPow",
                "PendingSelectionsByEpochWorker",
                [epoch, self._resolve_account_id(worker)],
                block_hash=finalized_hash,
            )
            if int(raw or 0) > 0:
                selection_pending.add((epoch, worker))
        return AuditPruneSnapshot(
            task_epoch=task_epoch,
            pending_audits=tuple(dict(entry) for entry in (raw_pending or [])),
            selection_pending=frozenset(selection_pending),
            finalized_block_hash=finalized_hash,
        )

    def list_open_audit_challenges(self, task_id: int) -> list[dict[str, Any]]:
        """Enumerable second-opinion work for challenge committees."""
        result = self._query_value("FlPow", "OpenAuditChallenges", [task_id])
        return [dict(entry) for entry in (result or [])]

    def get_audit_reveal_context(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> AuditRevealContext | None:
        """Read every protocol-v5 reveal binding at one finalized head.

        ``None`` means the immutable replay context is not complete at that
        head. RPC/finality failures remain :class:`ConnectionError`, while an
        existing but malformed context raises :class:`AuditRevealContextError`.
        Callers must abstain/retry in either case; neither is a PASS verdict.
        """
        finalized_hash = self._get_finalized_head_hash()
        worker_account = _strict_hash32_bytes(
            self.account_pubkey(worker), field="worker_account"
        )
        key = _audit_key_bytes(task_id, worker_account, epoch, shard_index)
        storage_key = "0x" + key.hex()

        raw_beacon = self._query_value(
            "FlPow",
            "AuditBeacons",
            [storage_key],
            block_hash=finalized_hash,
        )
        if raw_beacon is None:
            return None
        raw_policy_id = self._query_value(
            "FlPow",
            "AuditPolicySnapshots",
            [storage_key],
            block_hash=finalized_hash,
        )
        if raw_policy_id is None:
            return None
        raw_policy = self._query_value(
            "FlPow",
            "AuditPolicies",
            [raw_policy_id],
            block_hash=finalized_hash,
        )
        if raw_policy is None:
            return None
        commitments = self.list_commitments(int(task_id), block_hash=finalized_hash, epoch=int(epoch))
        raw_digest = self._query_value(
            "FlPow",
            "AuditRevealDigests",
            [storage_key],
            block_hash=finalized_hash,
        )
        try:
            commitment = _find_audit_reveal_commitment(
                commitments,
                worker=worker,
                worker_account=worker_account,
                epoch=int(epoch),
                shard_index=int(shard_index),
            )
            if commitment is None:
                return None
            beacon, num_leaves = _decode_audit_beacon(raw_beacon)
            policy = _decode_audit_execution_policy(raw_policy)
            if policy is None:
                return None
            genesis_hash = self.get_genesis_hash()
            digest = (
                _strict_nonzero_hash32_bytes(raw_digest, field="reveal_digest")
                if raw_digest is not None
                else None
            )
            return _build_audit_reveal_context(
                finalized_block_hash=finalized_hash,
                genesis_hash=genesis_hash,
                task_id=int(task_id),
                worker_account=worker_account,
                epoch=int(epoch),
                shard_index=int(shard_index),
                audit_key=key,
                beacon=beacon,
                num_leaves=num_leaves,
                audited_steps_per_round=int(
                    self._constant(
                        "FlPow",
                        "AuditedStepsPerRound",
                        default=5,
                        block_hash=finalized_hash,
                        required=True,
                    )
                ),
                audit_policy_id=int(raw_policy_id),
                audit_policy=policy,
                commitment=commitment,
                reveal_digest=digest,
            )
        except AuditRevealContextError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise AuditRevealContextError(
                "finalized audit-reveal context is malformed"
            ) from exc

    def get_audit_reveal_digest(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> bytes | None:
        """Read the expected reveal digest at one GRANDPA-finalized head."""
        finalized_hash = self._get_finalized_head_hash()
        worker_account = _strict_hash32_bytes(
            self.account_pubkey(worker), field="worker_account"
        )
        key = _audit_key_bytes(task_id, worker_account, epoch, shard_index)
        raw = self._query_value(
            "FlPow",
            "AuditRevealDigests",
            ["0x" + key.hex()],
            block_hash=finalized_hash,
        )
        if raw is None:
            return None
        try:
            return _strict_nonzero_hash32_bytes(raw, field="reveal_digest")
        except (TypeError, ValueError) as exc:
            raise AuditRevealContextError(
                "finalized audit reveal digest is malformed"
            ) from exc

    def commit_audit_reveal_digest(
        self,
        task_id: int,
        worker: str,
        epoch: int,
        shard_index: int,
        reveal_digest: bytes | str,
    ) -> str:
        """Commit the exact signed protocol-v5 reveal envelope digest."""
        digest = _strict_nonzero_hash32_bytes(reveal_digest, field="reveal_digest")
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="commit_audit_reveal",
            call_params={
                "task_id": int(task_id),
                "worker": self._resolve_account_id(worker),
                "epoch": int(epoch),
                "shard_index": int(shard_index),
                "reveal_digest": list(digest),
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def audit_steps_for(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> list[int] | None:
        """P2b: the transcript steps this audit probes, per the CHAIN.

        `None` = the audit cannot be scoped: the delayed beacon has not
        resolved, or the commitment carried no PoTT binding. The tri-state
        auditor treats that as INCONCLUSIVE and abstains; it is never PASS.

        Derived from the pinned beacon rather than recomputed from live
        entropy: `AuditEntropy` keeps moving, and a verifier deriving
        different steps than the worker revealed against would reject honest
        reveals.
        """
        from .pott import derive_audit_steps

        key = self._audit_key(task_id, worker, epoch, shard_index)
        stored = self._query_value("FlPow", "AuditBeacons", ["0x" + key.hex()])
        if not stored:
            return None
        beacon, num_leaves = (
            (stored[0], stored[1])
            if not isinstance(stored, dict)
            else (
                stored["col0"],
                stored["col1"],
            )
        )
        num_leaves = int(num_leaves)
        if num_leaves <= 0:
            return None
        count = int(self._constant("FlPow", "AuditedStepsPerRound", default=5))
        return derive_audit_steps(bytes(_hash32_bytes(beacon)), num_leaves, count)

    def audit_beacon_for(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> bytes | None:
        """The pinned delayed beacon of one audit (`FlPow.AuditBeacons`).

        The same value `audit_steps_for` derives steps from; ADR 0045 also
        derives the bound update coordinates from it.
        """
        key = self._audit_key(task_id, worker, epoch, shard_index)
        stored = self._query_value("FlPow", "AuditBeacons", ["0x" + key.hex()])
        if not stored:
            return None
        beacon, _num_leaves = _decode_audit_beacon(stored)
        return beacon

    def update_binding_context(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> dict[str, Any] | None:
        """Chain facts an audit needs to bind the update to the transcript.

        Everything comes from one finalized state: the audit beacon and the
        commitment's `update_root` (via the v5 reveal context), the
        committed `vector_meta.vector_len`, and the task's quantization bits
        and shard count. `None` = not available; the auditor abstains.
        """
        context = self.get_audit_reveal_context(task_id, worker, epoch, shard_index)
        if context is None:
            return None
        commitment = _find_audit_reveal_commitment(
            self.list_commitments(
                int(task_id), block_hash=context.finalized_block_hash, epoch=int(epoch)
            ),
            worker=worker,
            worker_account=context.worker_account,
            epoch=int(epoch),
            shard_index=int(shard_index),
        )
        if commitment is None:
            return None
        vector_meta = _field_value(commitment, "vector_meta", "vectorMeta")
        if vector_meta is None:
            # A norm-only (V1) commitment: there is no update to bind.
            return {"has_update": False}
        task = self._query_value(
            "TaskRegistry",
            "Tasks",
            [int(task_id)],
            block_hash=context.finalized_block_hash,
        )
        if not isinstance(task, dict):
            return None
        sketch = task.get("sketch_config")
        if isinstance(sketch, dict) and set(sketch) == {"Some"}:
            sketch = sketch["Some"]
        if not isinstance(sketch, dict):
            return None
        return {
            "has_update": True,
            "beacon": bytes(context.beacon),
            "update_root": bytes(context.update_root),
            "vector_len": int(_field_value(vector_meta, "vector_len", "vectorLen")),
            "quantization_bits": int(sketch["quantization_bits"]),
            "num_shards": len(list(_mapping_get(task, "crt_primes"))),
        }

    def audit_execution_policy(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> dict[str, Any] | None:
        """FL-002: full chain audit-execution policy for one audit scope.

        Reads ``FlPow.AuditPolicySnapshots`` then ``FlPow.AuditPolicies``.
        Returns ``None`` while the chain has no policy snapshot."""
        key = self._audit_key(task_id, worker, epoch, shard_index)
        policy_id = self._query_value(
            "FlPow", "AuditPolicySnapshots", ["0x" + key.hex()]
        )
        if policy_id is None:
            return None
        return self._read_audit_policy(policy_id)

    def task_audit_policy(self, task_id: int) -> dict[str, Any] | None:
        """The audit-execution policy that WILL govern `task_id`'s audits.

        `TaskAuditPolicies[task]`, else the genesis `DefaultAuditPolicy` —
        the same resolution the pallet snapshots at audit selection. A worker
        reads it before training so it can refuse to run a profile the chain
        has not calibrated (the audit would otherwise FAIL it).
        """
        policy_id = self._query_value("FlPow", "TaskAuditPolicies", [int(task_id)])
        if policy_id is None:
            policy_id = self._query_value("FlPow", "DefaultAuditPolicy", [])
        if policy_id is None:
            return None
        return self._read_audit_policy(policy_id)

    def _read_audit_policy(self, policy_id: Any) -> dict[str, Any] | None:
        policy = self._query_value("FlPow", "AuditPolicies", [policy_id])
        if not policy:
            return None
        record = (
            dict(policy)
            if isinstance(policy, dict)
            else {
                "epsilon_quantized": getattr(policy, "epsilon_quantized", None),
                "epsilon_scale": getattr(policy, "epsilon_scale", None),
                "min_reexecuted_steps": getattr(policy, "min_reexecuted_steps", None),
                "model_runtime_fingerprint": getattr(
                    policy, "model_runtime_fingerprint", None
                ),
                "calibration_manifest_hash": getattr(
                    policy, "calibration_manifest_hash", None
                ),
            }
        )

        def field(snake: str, camel: str):
            return record.get(snake, record.get(camel))

        epsilon_quantized = field("epsilon_quantized", "epsilonQuantized")
        epsilon_scale = field("epsilon_scale", "epsilonScale")
        model_fingerprint = field(
            "model_runtime_fingerprint", "modelRuntimeFingerprint"
        )
        calibration_hash = field("calibration_manifest_hash", "calibrationManifestHash")
        if (
            epsilon_quantized is None
            or epsilon_scale is None
            or model_fingerprint is None
            or calibration_hash is None
        ):
            return None
        scale = int(epsilon_scale)
        epsilon = int(epsilon_quantized) / float(10**scale) if scale >= 0 else None
        if epsilon is None:
            return None
        return {
            "policy_id": int(policy_id),
            "epsilon": epsilon,
            "min_reexecuted_steps": int(
                field("min_reexecuted_steps", "minReexecutedSteps") or 0
            ),
            "model_runtime_fingerprint": _strict_hash32_bytes(
                model_fingerprint, field="model_runtime_fingerprint"
            ),
            "calibration_manifest_hash": _strict_hash32_bytes(
                calibration_hash, field="calibration_manifest_hash"
            ),
        }

    def audit_execution_policy_epsilon(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> float | None:
        """FL-002: chain audit-execution policy ε for one audit scope."""
        policy = self.audit_execution_policy(task_id, worker, epoch, shard_index)
        return policy["epsilon"] if policy else None

    def get_commitment_transcript_meta(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> dict[str, Any] | None:
        """The on-chain PoTT binding for one commitment, or `None`.

        The auditor recomputes `training_commitment` against the chain's
        `data_root` and compares it here, which is what turns the opaque hash
        into a real binding on which dataset was trained.
        """
        target = self._resolve_account_id(worker) if worker else self.account_id
        entries = self.list_commitments(int(task_id), epoch=int(epoch))
        for entry in entries:
            record = entry if isinstance(entry, dict) else dict(entry)
            if (
                int(record.get("epoch", -1)) != int(epoch)
                or int(record.get("shard_index", -1)) != int(shard_index)
                or str(record.get("worker", "")) != str(target)
            ):
                continue
            meta = record.get("transcript_meta")
            if not meta:
                return None
            return {
                "training_commitment": bytes(
                    _hash32_bytes(meta["training_commitment"])
                ),
                "transcript_root": bytes(_hash32_bytes(meta["transcript_root"])),
                "num_leaves": int(meta["num_leaves"]),
                "scale_log2": int(meta["scale_log2"]),
            }
        return None

    def account_pubkey(self, worker: str | None = None) -> bytes:
        """The 32-byte public key behind an SS58 address or hex account id.

        `audit_key` hashes the raw pubkey (the pallet's `AccountId` SCALE
        encoding), so an SS58 string would produce a different digest and
        every committee lookup would miss.
        """
        target = self._resolve_account_id(worker)
        if target.startswith("0x"):
            return bytes.fromhex(target[2:])
        from flchain_fl._substrate import Keypair  # type: ignore[import-untyped]

        return bytes(Keypair(ss58_address=target).public_key)

    def _audit_key(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> bytes:
        from .audit_committee import audit_key

        return audit_key(
            int(task_id),
            self.account_pubkey(worker),
            int(epoch),
            int(shard_index),
        )

    def _constant(
        self,
        pallet: str,
        name: str,
        *,
        default: int,
        block_hash: str | None = None,
        required: bool = False,
    ) -> int:
        try:
            value = (
                self._substrate.get_constant(pallet, name)
                if block_hash is None
                else self._substrate.get_constant(pallet, name, block_hash=block_hash)
            )
        except Exception as exc:  # noqa: BLE001 - optional legacy fallback
            if required:
                raise ConnectionError(
                    f"Constant query failed for {pallet}.{name}: {exc}"
                ) from exc
            return default
        raw = getattr(value, "value", value)
        if raw is None:
            if required:
                raise ConnectionError(f"Constant {pallet}.{name} is unavailable")
            return default
        return int(raw)

    def _committee_keypairs(self, committee_uris: list[str] | None):
        if committee_uris:
            from flchain_fl._substrate import Keypair  # type: ignore[import-untyped]

            return [Keypair.create_from_uri(uri) for uri in committee_uris]
        return [self._signer]

    @staticmethod
    def _keypair_public_bytes(keypair: Any) -> bytes:
        public = getattr(keypair, "public_key", None)
        if public is None:
            raise ValueError("signing keypair does not expose public_key")
        return bytes(public)

    @staticmethod
    def _audit_vote_nonce(keypair: Any, key: bytes) -> bytes:
        # Deterministic per (secret key, audit): a retry after a transient RPC
        # failure recomputes the same commitment and can still reveal it.
        private = getattr(keypair, "private_key", None)
        secret = (
            bytes(private)
            if private
            else SubstrateRPCClient._keypair_public_bytes(keypair)
        )
        return hashlib.blake2b(
            b"FLCHAIN-AUDIT-VOTE-NONCE-V1" + secret + bytes(key), digest_size=32
        ).digest()

    def _account_pubkey_bytes(self, account: Any) -> bytes:
        if isinstance(account, (bytes, bytearray, memoryview)):
            return bytes(account)
        return self.account_pubkey(str(account))

    def audit_committee(self, key: bytes) -> list[str]:
        """Accounts sampled onto this audit's P1 committee (empty = bootstrap)."""
        raw = self._query_value("FlPow", "AuditCommittees", ["0x" + key.hex()])
        members: list[str] = []
        for entry in raw or []:
            if isinstance(entry, (bytes, bytearray, memoryview)):
                members.append("0x" + bytes(entry).hex())
            else:
                members.append(str(entry))
        return members

    def audit_vote_deadline(self, key: bytes) -> int | None:
        """The chain deadline at which this audit's reveal phase closes."""
        raw = self._query_value("FlPow", "AuditVoteDeadlines", ["0x" + key.hex()])
        return int(raw) if raw is not None else None

    def audit_vote_commit_deadline(self, key: bytes) -> int | None:
        """The chain deadline at which this audit's commit phase closes.

        Spec 33 keeps this in a distinct storage item so the existing
        ``AuditVoteDeadlines`` SCALE value remains the reveal deadline.
        Missing storage is a protocol mismatch, never permission to collapse
        commit and reveal into one copyable phase.
        """
        raw = self._query_value("FlPow", "AuditVoteCommitDeadlines", ["0x" + key.hex()])
        return int(raw) if raw is not None else None

    def audit_vote_commit(self, key: bytes) -> bytes | None:
        """This signer's exact on-chain commitment under an audit vote key.

        A ``DuplicateAuditVote`` dispatch error proves only that *some*
        commitment already exists for this verifier and key. Recovery may
        treat it as acknowledgement of the locally retained nonce only when
        these bytes match exactly.
        """
        raw = self._query_value(
            "FlPow",
            "AuditVoteCommits",
            ["0x" + bytes(key).hex(), self._resolve_account_id(None)],
        )
        if raw is None:
            return None
        return _strict_hash32_bytes(raw, field="FlPow.AuditVoteCommits")

    def audit_selection_pending(self, epoch: int, worker: str) -> bool:
        """Whether delayed audit selection still needs this worker's opening."""
        raw = self._query_value(
            "FlPow",
            "PendingSelectionsByEpochWorker",
            [int(epoch), self._resolve_account_id(worker)],
        )
        return int(raw or 0) > 0

    def audit_challenge_attempt(self, key: bytes) -> int:
        """Current bounded challenge attempt for a base audit key."""
        raw = self._query_value("FlPow", "AuditChallengeAttempts", ["0x" + key.hex()])
        return int(raw or 0)

    def settled_audit_vote(self, key: bytes) -> dict[str, Any] | None:
        """Retained verdict metadata needed to honor the challenge window."""
        raw = self._query_value("FlPow", "SettledAuditVotes", ["0x" + key.hex()])
        if raw is None:
            return None
        if isinstance(raw, dict):
            verdict = raw.get("verdict", raw.get("0"))
            deadline = raw.get("challenge_deadline", raw.get("2"))
            if verdict is None or deadline is None:
                values = list(raw.values())
                if len(values) >= 3:
                    verdict, deadline = values[0], values[2]
        else:
            values = list(raw)
            if len(values) < 3:
                raise ValueError("SettledAuditVotes returned a malformed tuple")
            verdict, deadline = values[0], values[2]
        if not isinstance(verdict, bool) or type(deadline) is not int or deadline <= 0:
            raise ValueError("SettledAuditVotes returned an invalid verdict/deadline")
        return {"verdict": verdict, "challenge_deadline": deadline}

    def audit_challenge_open(self, key: bytes) -> bool:
        """Whether a second committee still needs the original reveal."""
        raw = self._query_value("FlPow", "AuditChallenges", ["0x" + key.hex()])
        return raw is not None

    def commit_audit_vote(
        self,
        task_id: int,
        worker: str,
        epoch: int,
        shard_index: int,
        commitment: bytes,
        *,
        keypair: Any | None = None,
    ) -> str:
        """Commit to a verdict for one sampled audit committee seat."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="commit_audit_vote",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
                "commitment": list(_hash32_bytes(commitment)),
            },
        )
        return self._submit_call(call, keypair=keypair or self._signer)

    def reveal_audit_vote(
        self,
        task_id: int,
        worker: str,
        epoch: int,
        shard_index: int,
        passed: bool,
        audit_score_bps: int,
        evidence_hash: bytes | str | None,
        nonce: bytes,
        *,
        keypair: Any | None = None,
    ) -> str:
        """Reveal a previously committed audit verdict."""
        evidence: list[int] | None = None
        if evidence_hash is not None:
            evidence = list(_hash32_bytes(evidence_hash))
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="reveal_audit_vote",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
                "passed": bool(passed),
                "audit_score_bps": int(audit_score_bps),
                "evidence_hash": evidence,
                "nonce": list(_hash32_bytes(nonce)),
            },
        )
        return self._submit_call(call, keypair=keypair or self._signer)

    def commit_audit_challenge_vote(
        self,
        task_id: int,
        worker: str,
        epoch: int,
        shard_index: int,
        commitment: bytes,
        *,
        keypair: Any | None = None,
    ) -> str:
        """Commit under the challenge key for an open second opinion."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="commit_audit_challenge_vote",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
                "commitment": list(_hash32_bytes(commitment)),
            },
        )
        return self._submit_call(call, keypair=keypair or self._signer)

    def reveal_audit_challenge_vote(
        self,
        task_id: int,
        worker: str,
        epoch: int,
        shard_index: int,
        passed: bool,
        audit_score_bps: int,
        evidence_hash: bytes | str | None,
        nonce: bytes,
        *,
        keypair: Any | None = None,
    ) -> str:
        """Reveal a previously committed challenge-committee verdict."""
        evidence: list[int] | None = None
        if evidence_hash is not None:
            evidence = list(_hash32_bytes(evidence_hash))
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="reveal_audit_challenge_vote",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
                "passed": bool(passed),
                "audit_score_bps": int(audit_score_bps),
                "evidence_hash": evidence,
                "nonce": list(_hash32_bytes(nonce)),
            },
        )
        return self._submit_call(call, keypair=keypair or self._signer)

    def close_audit_vote(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> str:
        """Permissionless tally once this audit's commit/reveal window closed."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="close_audit_vote",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def retry_audit_committee(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> str:
        """Retry a missing committee, or close it INCONCLUSIVE after its fixed timeout.

        Runtime spec 33 keeps an audit pending when its delayed selection
        cannot draw the minimum committee. Call 18 may be submitted by any
        signed account after the immutable beacon/policy bindings exist; it
        cannot re-roll a committee whose voting window has already opened.
        """
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="retry_audit_committee",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def close_audit_challenge(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> str:
        """Permissionlessly adjudicate an elapsed challenge committee vote."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="close_audit_challenge",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def prune_settled_audit_votes(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> str:
        """Permissionlessly prune verdict votes after their challenge window."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="prune_settled_audit_votes",
            call_params={
                "task_id": task_id,
                "worker": self._resolve_account_id(worker),
                "epoch": epoch,
                "shard_index": shard_index,
            },
        )
        return self._submit_call(call, keypair=self._signer)

    def resolve_audit(
        self,
        *,
        task_id: int,
        worker: str,
        epoch: int,
        shard_index: int,
        passed: bool,
        audit_score_bps: int,
        committee_uris: list[str] | None = None,
        evidence_hash: bytes | str | None = None,
    ) -> str:
        """Cast committee vote(s) on a pending audit.

        Spec 33 has disjoint on-chain commit and reveal phases. Each call does
        only the action admitted by the current block, then permissionlessly
        closes/tallies after the reveal deadline. Missing committee/deadline
        state is a coverage failure and remains pending; the retired plaintext
        ``vote_audit`` path is never used.
        """
        key = self._audit_key(task_id, worker, epoch, shard_index)
        reveal_deadline = self.audit_vote_deadline(key)
        commit_deadline = self.audit_vote_commit_deadline(key)
        committee = self.audit_committee(key)
        if reveal_deadline is None or commit_deadline is None:
            raise RuntimeError(
                "AuditCommitteeUnavailable: spec 33 requires both commit and "
                "reveal deadlines; audit remains pending"
            )
        if commit_deadline >= reveal_deadline:
            raise RuntimeError(
                "AuditVotePhaseInvalid: commit deadline must precede reveal deadline"
            )
        if not committee:
            raise RuntimeError(
                "AuditCommitteeUnavailable: no sampled committee; audit remains pending"
            )

        from .audit_committee import vote_commitment

        evidence = _hash32_bytes(evidence_hash) if evidence_hash is not None else None
        policy = self.audit_execution_policy(task_id, worker, epoch, shard_index)
        if not policy:
            raise RuntimeError(
                "AuditPolicyNotFound: v2 commit-reveal requires an immutable "
                "on-chain audit policy snapshot"
            )
        policy_id = int(policy["policy_id"])
        keypairs = self._committee_keypairs(committee_uris)
        result = ""
        last_error: Exception | None = None
        submitted = 0
        now = self.get_block_number()
        for keypair in keypairs:
            voter_pubkey = self._keypair_public_bytes(keypair)
            if voter_pubkey not in {
                self._account_pubkey_bytes(member) for member in committee
            }:
                continue
            nonce = self._audit_vote_nonce(keypair, key)
            if now < commit_deadline:
                commitment = vote_commitment(
                    voter_pubkey,
                    key,
                    policy_id,
                    passed,
                    int(audit_score_bps),
                    evidence,
                    nonce,
                )
                try:
                    result = self.commit_audit_vote(
                        task_id,
                        worker,
                        epoch,
                        shard_index,
                        commitment,
                        keypair=keypair,
                    )
                    submitted += 1
                except Exception as exc:
                    message = str(exc)
                    if "DuplicateAuditVote" in message:
                        submitted += 1
                    elif "AuditVoteClosed" in message or "AuditNotFound" in message:
                        last_error = exc
                        continue
                    else:
                        raise
            elif now < reveal_deadline:
                try:
                    result = self.reveal_audit_vote(
                        task_id,
                        worker,
                        epoch,
                        shard_index,
                        passed,
                        audit_score_bps,
                        evidence_hash,
                        nonce,
                        keypair=keypair,
                    )
                    submitted += 1
                except Exception as exc:
                    message = str(exc)
                    if not any(
                        marker in message
                        for marker in (
                            "DuplicateAuditVote",
                            "AuditVoteNotCommitted",
                            "AuditVoteClosed",
                            "AuditNotFound",
                        )
                    ):
                        raise
                    last_error = exc

        if not result and last_error is not None and submitted == 0:
            raise last_error

        # Close is permissionless and idempotent after the reveal phase.
        try:
            if now >= reveal_deadline:
                result = self.close_audit_vote(task_id, worker, epoch, shard_index)
        except Exception as exc:
            message = str(exc)
            if not any(
                marker in message for marker in ("AuditVoteOpen", "AuditNotFound")
            ):
                raise
        return result

    # ``record_epoch_contribution`` / ``record_epoch_audit_failure`` were
    # removed: contributions and audit failures are derived on-chain from
    # fl-pow's verified facts (FlPowObserver wiring); no Root injection path
    # exists any more.

    def settle_epoch_rewards_batch(
        self, *, epoch: int, max_recipients: int = 16
    ) -> str:
        """Settle an epoch: rewards, reputation, and slashes.

        Permissionless crank — any signed account may drive settlement."""
        call = self._substrate.compose_call(
            call_module="Rewards",
            call_function="settle_epoch_rewards_batch",
            call_params={"epoch": epoch, "max_recipients": max_recipients},
        )
        return self._submit_call(call, keypair=self._signer)

    def mature_rewards(self, max_items: int = 32) -> str:
        """Move a bounded FIFO prefix of due rewards into claimable balances.

        This is a permissionless maintenance crank.  Callers should inspect
        ``MaturityCursor``, ``NextRewardId`` and the pending item at the cursor
        before submitting it; otherwise an early/no-op call still pays a fee.
        """
        max_items = int(max_items)
        if not 1 <= max_items <= 0xFFFF_FFFF:
            raise ValueError("max_items must be between 1 and u32::MAX")
        call = self._substrate.compose_call(
            call_module="Rewards",
            call_function="mature_rewards",
            call_params={"max_items": max_items},
        )
        return self._submit_call(call, keypair=self._signer)

    def claim_rewards(self, amount: int) -> str:
        """Claim ``amount`` from the caller's claimable reward balance."""
        amount = int(amount)
        if not 1 <= amount <= ((1 << 128) - 1):
            raise ValueError("amount must be between 1 and u128::MAX")
        call = self._substrate.compose_call(
            call_module="Rewards",
            call_function="claim_rewards",
            call_params={"amount": amount},
        )
        return self._submit_call(call, keypair=self._signer)

    def is_epoch_settled(self, epoch: int) -> bool:
        """True when the rewards pallet has marked ``epoch`` fully settled.

        The settlement driver drains the pallet's GLOBAL ``EpochContributions``
        map, so a multi-task epoch has more recipients than any single task's
        commitment list — this query lets the driver keep going until the epoch
        is actually drained (Codex P1)."""
        try:
            return bool(self._query_value("Rewards", "SettledEpochs", [int(epoch)]))
        except Exception:  # noqa: BLE001 - read-only; assume not settled on error
            return False

    def is_task_epoch_settled(self, task_id: int, epoch: int) -> bool:
        """True once this task's contribution state for ``epoch`` was drained.

        Unlike the global high-water mark, this storage remains correct when
        independent tasks reuse the same training-epoch number. Operators use
        it to resume from the on-chain frontier after a restart instead of
        replaying every historical epoch from zero. The read is pinned to one
        GRANDPA-finalized head so private threshold material is never erased
        on the strength of a reversible best-head observation.
        """
        finalized_hash = self._get_finalized_head_hash()
        settled = self._query_value(
            "Rewards",
            "TaskSettledEpochs",
            [int(task_id), int(epoch)],
            block_hash=finalized_hash,
        )
        if not isinstance(settled, bool):
            raise ConnectionError(
                "finalized task settlement storage is not a SCALE boolean"
            )
        return settled

    def prune_verified_commitments(self, task_id: int, *, before_epoch: int) -> str:
        """Reclaim verified-commitment buffer slots (signed, retention-gated).

        Permissionless once ``before_epoch`` is older than the on-chain
        retention window; fails with ``RetentionNotElapsed`` otherwise."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="prune_verified_commitments",
            call_params={"task_id": task_id, "before_epoch": before_epoch},
        )
        return self._submit_call(call, keypair=self._signer)

    def prune_audit_results(self, task_id: int, *, before_epoch: int) -> str:
        """Reclaim audit-result buffer slots (signed, retention-gated)."""
        call = self._substrate.compose_call(
            call_module="FlPow",
            call_function="prune_audit_results",
            call_params={"task_id": task_id, "before_epoch": before_epoch},
        )
        return self._submit_call(call, keypair=self._signer)

    def get_aggregator_list(self) -> list[str]:
        """Ordered bonded-aggregator registry used for leader election."""
        result = self._query_value("TaskRegistry", "AggregatorList") or []
        return [str(entry) for entry in result]

    # ``rotate_aggregator`` was removed in spec 11: leader rotation is now the
    # Aggregation pallet's timeout crank (``crank_round`` bumps the attempt,
    # which deterministically rotates the leader).

    def get_slash_count(self, worker_id: str) -> int:
        result = self._query_value(
            "Rewards", "SlashCount", [self._resolve_account_id(worker_id)]
        )
        return int(result or 0)

    def get_block_number(self) -> int:
        """Best block number (soak-test collector)."""
        head = self._substrate.get_chain_head()
        block = self._substrate.get_block_number(head)
        return int(block or 0)

    def get_block_number_at(self, block_hash: str) -> int:
        """Resolve an exact header without falling back to the best chain."""
        if not isinstance(block_hash, str):
            raise ValueError("expected a block hash")
        head = "0x" + _strict_hash32_bytes(block_hash, field="block hash").hex()
        number = self._retry_rpc(
            "get pinned block number",
            lambda: self._substrate.get_block_number(head),
        )
        if type(number) is not int or not 0 <= number < 2**64:
            raise ConnectionError("invalid pinned block number")
        return number

    def get_finalized_block_number(self) -> int:
        """Latest GRANDPA-finalized block number (soak-test collector)."""
        response = self._retry_rpc(
            "chain_getFinalizedHead",
            lambda: self._substrate.rpc_request("chain_getFinalizedHead", []),
        )
        finalized_hash = response.get("result") if isinstance(response, dict) else None
        if not finalized_hash:
            return 0
        block = self._substrate.get_block_number(finalized_hash)
        return int(block or 0)

    def _get_finalized_head_hash(self) -> str:
        """Return one strictly decoded GRANDPA-finalized block hash."""
        response = self._retry_rpc(
            "chain_getFinalizedHead",
            lambda: self._substrate.rpc_request("chain_getFinalizedHead", []),
        )
        value = response.get("result") if isinstance(response, dict) else response
        if value is None:
            raise ConnectionError("chain_getFinalizedHead returned no block hash")
        try:
            block_hash = _strict_hash32_bytes(value, field="GRANDPA finalized head")
        except (TypeError, ValueError) as exc:
            raise ConnectionError(
                "chain_getFinalizedHead returned an invalid block hash"
            ) from exc
        return "0x" + block_hash.hex()

    def get_dp_noise_beacon(self, task_id: int) -> tuple[int, bytes]:
        """Return the immutable-key delayed, finalized DP beacon.

        The target is fixed to ``VrfKeyRegisteredAt[signer] +
        AuditEntropyDelayBlocks``. The worker key is therefore committed before
        the future block hash exists, eliminating the former choice among any
        recent finalized block. ``task_id`` is mixed into the VRF/seed domains.
        """
        del task_id
        beacon_block = self._query_value(
            "FlPow", "VrfKeyBeaconBlock", [self.account_id]
        )
        if beacon_block is None:
            raise ConnectionError("worker VRF key beacon block is missing")
        beacon_block = int(beacon_block)
        deadline = time.monotonic() + float(
            os.getenv("FLCHAIN_DP_BEACON_WAIT_SECONDS", "120")
        )
        while self.get_finalized_block_number() < beacon_block:
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"DP beacon block {beacon_block} was not finalized before timeout"
                )
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
        beacon_hash = self._retry_rpc(
            "get_block_hash", lambda: self._substrate.get_block_hash(beacon_block)
        )
        return beacon_block, _strict_hash32_bytes(
            beacon_hash, field="delayed finalized DP beacon"
        )

    def validate_dp_noise_beacon(
        self,
        worker: str,
        block_number: int,
        block_hash: bytes,
        submitted_at: int,
    ) -> bool:
        """Check the exact immutable-key delayed canonical beacon."""
        block_number = int(block_number)
        submitted_at = int(submitted_at)
        if block_number < 0 or block_number > submitted_at:
            return False
        account = self._resolve_account_id(worker)
        expected_block = self._query_value("FlPow", "VrfKeyBeaconBlock", [account])
        if expected_block is None:
            return False
        if block_number != int(expected_block):
            return False
        finalized = self.get_finalized_block_number()
        if block_number > finalized:
            return False
        expected = self._retry_rpc(
            "get_block_hash",
            lambda: self._substrate.get_block_hash(block_number),
        )
        try:
            expected_hash = _strict_hash32_bytes(
                expected, field="canonical beacon hash"
            )
        except ValueError:
            return False
        return expected_hash == bytes(block_hash)

    def verify_dp_vrf(
        self,
        worker: str,
        *,
        task_id: int,
        epoch: int,
        shard_index: int,
        chain_beacon: bytes,
        pre_output: bytes,
        proof: bytes,
        expected_output: bytes,
    ) -> bool:
        """Verify DP entropy under the worker's immutable on-chain VRF key."""
        record = self._query_value(
            "FlPow", "WorkerRecords", [self._resolve_account_id(worker)]
        )
        if not isinstance(record, dict) or record.get("vrf_public_key") is None:
            return False
        public_key = _strict_hash32_bytes(
            record["vrf_public_key"], field="registered VRF public key"
        )
        try:
            import flchain_privacy as rust_privacy
        except ImportError as exc:
            # Missing bindings are a deployment error, not a verification
            # failure: silently returning False would slash every honest worker
            # whose reveal cannot be checked.
            raise ImportError(
                "flchain_privacy bindings are required to verify DP VRF outputs "
                "(verify_dp_vrf); install the compiled extension"
            ) from exc
        try:
            output = rust_privacy.verify_sr25519_vrf(
                public_key,
                int(task_id),
                int(epoch),
                int(shard_index),
                bytes(chain_beacon),
                bytes(pre_output),
                bytes(proof),
            )
        except ValueError:
            # Genuinely malformed proof/input from the worker.
            return False
        except (AttributeError, TypeError, RuntimeError) as exc:
            # Stale/incompatible flchain_privacy or an internal verifier
            # crash is a deployment fault. Returning False would make the
            # auditor vote fail and slash an honest worker (Codex P1).
            raise RuntimeError(
                "DP VRF verifier is unavailable or incompatible; "
                "defer the audit instead of treating this as a bad proof: "
                f"{exc}"
            ) from exc
        return output is not None and bytes(output) == bytes(expected_output)

    def get_peer_count(self) -> int:
        """Connected peer count from system_health (soak-test collector)."""
        response = self._retry_rpc(
            "system_health",
            lambda: self._substrate.rpc_request("system_health", []),
        )
        result = response.get("result") if isinstance(response, dict) else None
        if not isinstance(result, dict):
            return 0
        return int(result.get("peers", 0))

    def get_reserved_balance(self, worker_id: str) -> int:
        """Total reserved (bonded) balance — decreases when a slash burns bond."""
        account = self._query_value(
            "System", "Account", [self._resolve_account_id(worker_id)]
        )
        if not isinstance(account, dict):
            return 0
        data = account.get("data", {})
        return int(data.get("reserved", 0)) if isinstance(data, dict) else 0

    def get_task_verification_profile(self, task_id: int) -> str:
        """Return the on-chain task's verification profile ("V1Norm"/"V2Sketch")."""
        task = self._query_value("TaskRegistry", "Tasks", [task_id])
        if task is None:
            raise ConnectionError(f"task {task_id} not found on chain")
        profile = task.get("verification_profile") if isinstance(task, dict) else None
        if isinstance(profile, dict):  # SCALE enum decoded as {"Variant": None}
            profile = next(iter(profile.keys()), None)
        return _verification_profile_value(profile)

    def get_task_sketch_config(self, task_id: int) -> dict[str, Any] | None:
        """Return the authoritative V2 sketch policy from a finalized task."""
        finalized_hash = self._get_finalized_head_hash()
        task = self._query_value(
            "TaskRegistry", "Tasks", [task_id], block_hash=finalized_hash
        )
        if task is None:
            raise ConnectionError(f"task {task_id} not found on chain")
        if not isinstance(task, dict):
            raise ConnectionError(f"task {task_id} has an invalid on-chain record")
        profile = task.get("verification_profile")
        if isinstance(profile, dict):
            profile = next(iter(profile.keys()), None)
        if _verification_profile_value(profile) != "V2Sketch":
            return None
        sketch = task.get("sketch_config")
        if isinstance(sketch, dict) and set(sketch) == {"Some"}:
            sketch = sketch["Some"]
        if not isinstance(sketch, dict):
            raise ConnectionError(f"task {task_id} is missing its V2 sketch config")
        required = (
            "quantization_bits",
            "max_l2_norm_quantized",
            "sketch_dim",
            "opened_coords_per_round",
            "params_id",
            "min_worker_stake",
        )
        missing = [name for name in required if name not in sketch]
        if missing:
            raise ConnectionError(
                f"task {task_id} sketch config is missing: {', '.join(missing)}"
            )
        try:
            return {
                "quantization_bits": int(sketch["quantization_bits"]),
                "max_l2_norm_quantized": int(sketch["max_l2_norm_quantized"]),
                "sketch_dim": int(sketch["sketch_dim"]),
                "opened_coords_per_round": int(sketch["opened_coords_per_round"]),
                "params_id": _strict_nonzero_hash32_bytes(
                    sketch["params_id"], field="task sketch params_id"
                ),
                "min_worker_stake": int(sketch["min_worker_stake"]),
            }
        except (OverflowError, TypeError, ValueError) as exc:
            raise ConnectionError(
                f"task {task_id} has an invalid V2 sketch config"
            ) from exc

    def get_task_profile(self, task_id: int) -> str:
        """Spec 15 data-plane profile of the on-chain task
        ("HorizontalAdapterFL" / "ModelParallelExperimental")."""
        task = self._query_value("TaskRegistry", "Tasks", [task_id])
        if task is None:
            raise ConnectionError(f"task {task_id} does not exist on-chain")
        profile = task.get("task_profile") if isinstance(task, dict) else None
        if profile is None:
            return "HorizontalAdapterFL"
        return _task_profile_value(profile)

    def get_worker_record(self, worker_id: str) -> dict[str, Any] | None:
        result = self._query_value(
            "FlPow",
            "WorkerRecords",
            [self._resolve_account_id(worker_id)],
        )
        return dict(result) if result is not None else None

    def get_claimable_reward_balance(self, worker_id: str | None = None) -> int:
        """Reward units immediately claimable by ``worker_id`` (or the signer)."""
        result = self._query_value(
            "Rewards",
            "ClaimableRewards",
            [self._resolve_account_id(worker_id)],
        )
        return int(result or 0)

    def get_pending_reward_balance(self, worker_id: str | None = None) -> int:
        """Reward units waiting behind the on-chain maturity boundary."""
        result = self._query_value(
            "Rewards",
            "PendingRewardBalances",
            [self._resolve_account_id(worker_id)],
        )
        return int(result or 0)

    def get_reward_balance(self, worker_id: str | None = None) -> int:
        """Compatibility alias for :meth:`get_claimable_reward_balance`.

        Before runtime spec 34 this represented an internal reward ledger.
        It now deliberately excludes pending rewards so callers never display
        funds that cannot yet be claimed as available.
        """
        return self.get_claimable_reward_balance(worker_id)

    def get_reward_maturity_cursor(self) -> int:
        """ID of the next FIFO reward entry considered by the maturity crank."""
        return int(self._query_value("Rewards", "MaturityCursor") or 0)

    def get_next_reward_id(self) -> int:
        """Exclusive upper bound of allocated pending reward IDs."""
        return int(self._query_value("Rewards", "NextRewardId") or 0)

    def get_pending_reward(self, reward_id: int) -> dict[str, Any] | None:
        """Return one pending FIFO entry, or ``None`` for a consumed hole."""
        reward_id = int(reward_id)
        if not 0 <= reward_id <= 0xFFFF_FFFF_FFFF_FFFF:
            raise ValueError("reward_id must be between 0 and u64::MAX")
        result = self._query_value("Rewards", "PendingRewards", [reward_id])
        if result is None:
            return None
        if not isinstance(result, dict):
            raise ConnectionError(
                "Rewards.PendingRewards returned an unexpected non-object value"
            )
        return dict(result)

    def get_reward_liabilities(self) -> dict[str, int]:
        """Return the two backed liability classes and their exact sum."""
        epoch_pool = int(self._query_value("Rewards", "TotalEpochPoolLiability") or 0)
        reward = int(self._query_value("Rewards", "TotalRewardLiability") or 0)
        return {
            "epoch_pool": epoch_pool,
            "pending_and_claimable": reward,
            "total": epoch_pool + reward,
        }

    def get_reward_pot_balance(self) -> int:
        """Free balance of the spec-34 Rewards sovereign account."""
        account = (
            self._query_value("System", "Account", [REWARD_POT_ACCOUNT_ID_HEX]) or {}
        )
        if not isinstance(account, dict):
            raise ConnectionError("System.Account returned a non-object reward pot")
        data = account.get("data") or account.get("Data") or {}
        if not isinstance(data, dict):
            raise ConnectionError("reward pot System.Account.data is not an object")
        return int(data.get("free", data.get("Free", 0)) or 0)

    def get_reward_accounting_totals(self) -> dict[str, int]:
        """Cumulative on-chain claim and explicit reward-burn counters."""
        return {
            "claimed": int(self._query_value("Rewards", "TotalRewardsClaimed") or 0),
            "burned": int(self._query_value("Rewards", "TotalRewardsBurned") or 0),
        }

    def get_reputation(self, worker_id: str) -> int:
        result = self._query_value(
            "Rewards",
            "ReputationScores",
            [self._resolve_account_id(worker_id)],
        )
        return int(result or 0)

    def get_delegates(self) -> dict[str, Any]:
        delegate_ids = list(self._query_value("Dpos", "ActiveDelegates") or [])
        delegates = []
        for delegate_id in delegate_ids:
            candidate = self._query_value("Dpos", "Candidates", [delegate_id]) or {}
            delegates.append(
                {
                    "delegate_id": delegate_id,
                    "stake": int(candidate.get("stake", 0)),
                    "reputation": int(candidate.get("reputation", 0)),
                }
            )
        return {
            "delegates": delegates,
            "election_round": int(self._query_value("Dpos", "ElectionRound") or 0),
        }

    def _commitment_payload(
        self, task_id: int, payload: dict[str, Any]
    ) -> dict[str, Any]:
        bundle = payload.get("bundle")
        if not isinstance(bundle, CommitmentBundle):
            raise TypeError(
                "Substrate submission requires payload['bundle'] to be a CommitmentBundle"
            )

        return {
            "worker": self.account_id,
            "task_id": task_id,
            "shard_index": int(payload["shard_index"]),
            "epoch": int(payload["epoch"]),
            "num_samples": int(payload["num_samples"]),
            "num_steps": int(payload["num_steps"]),
            "dp_sigma_quantized": int(
                payload.get(
                    "dp_sigma_quantized", getattr(bundle, "dp_sigma_quantized", 0)
                )
            ),
            "dp_noise_commitment": _hex_or_hash32(payload["dp_noise_commitment"]),
            "vrf_output": _encode_vrf_output(payload["vrf_output"]),
            "submitted_at": int(payload.get("submitted_at", 0)),
            "model_hash": _normalize_hash32(payload["model_hash"]),
            "verification_profile": _verification_profile_value(
                payload.get("verification_profile", "V1Norm")
            ),
            "update_root": _hex_or_hash32(payload.get("update_root", b"\x00" * 32)),
            "masked_payload_hash": _hex_or_hash32(
                payload.get("masked_payload_hash", b"\x00" * 32)
            ),
            "params_id": list(_hash32_bytes(payload.get("params_id", b"\x00" * 32))),
            "vector_meta": _encode_vector_meta(payload.get("vector_meta")),
            "dp_policy": _encode_dp_policy(payload.get("dp_policy")),
            "transcript_meta": _encode_transcript_meta(
                payload.get("transcript_meta"),
                num_steps=int(payload["num_steps"]),
                num_samples=int(payload["num_samples"]),
            ),
        }

    def _require_sudo(self) -> Any:
        """Return the Root/sudo signing keypair, raising if none was configured.

        Root-wrapped calls (``update_worker_record``,
        …) must never silently fall back to the worker signer key in
        production — that would make the worker key the chain's Root
        authority. The requirement is enforced HERE, lazily, so clients that
        never make Root calls (leader, verifier, monitor, worker) can start
        without a ``CHAIN_SUDO_URI`` (Codex P1).
        """
        if self._sudo_signer is None:
            raise RuntimeError(
                "This call requires the Sudo/Root key, but CHAIN_SUDO_URI was "
                "not configured (and CHAIN_ALLOW_DEV_KEYS is off). Set "
                "CHAIN_SUDO_URI to an operator key, or CHAIN_ALLOW_DEV_KEYS=1 "
                "for local tests only."
            )
        return self._sudo_signer

    def _submit_call(self, call: Any, *, keypair: Any, sudo: bool = False) -> str:
        """Submit a call, retrying WITH A FRESH NONCE on failures where the
        extrinsic never executed (inclusion timeout, temporary ban, stale
        nonce). With several daemons sharing a signer (dev chains sign
        operator/leader/verifier with one key), a same-nonce competitor can
        replace our transaction in the pool — the locally cached nonce is
        then stale and only a rebuilt extrinsic can land. Deterministic
        dispatch failures (the extrinsic EXECUTED and was rejected) are
        never retried."""
        attempts = max(1, int(self._max_retries) + 1)
        last_exc: Exception | None = None
        for _ in range(attempts):
            try:
                return self._submit_call_once(call, keypair=keypair, sudo=sudo)
            except InclusionTimeout as exc:
                last_exc = exc
                # Ambiguous: ask the node's transaction pool. Our extrinsic
                # still pending means it is alive and WILL execute —
                # resubmitting would run the call twice (a duplicate
                # commitment, a second task, a second bond).
                if self._extrinsic_still_pending(exc.extrinsic_hash) is not False:
                    raise
                # Gone from the pool is NOT proof it never executed: it may
                # have been included between the final inclusion poll and the
                # timeout, then left the pool. Confirm it is absent from recent
                # blocks before rebuilding. An unreadable scan (or a found
                # extrinsic) is the dangerous case — refuse to resubmit.
                try:
                    head = self._retry_rpc(
                        "get_chain_head", lambda: self._substrate.get_chain_head()
                    )
                    executed = self._scan_back_for_extrinsic(
                        head=head,
                        stop_at="",
                        extrinsic_hash=exc.extrinsic_hash,
                    )
                except _ExtrinsicDispatchFailure:
                    # The timeout reconciliation found the exact extrinsic in
                    # a finalized block and decoded its executed rejection.
                    # Preserve that evidence for narrowly scoped callers such
                    # as the VRF inclusion-context retry.
                    raise
                except Exception:  # noqa: BLE001 - unknown chain state is not "safe to resubmit"
                    executed = True
                if executed:
                    raise
            except ConnectionError as exc:
                last_exc = exc
                if not _submission_retryable(exc):
                    raise
        assert last_exc is not None  # attempts >= 1
        raise last_exc

    def _extrinsic_still_pending(self, extrinsic_hash: str) -> bool | None:
        """Is ``extrinsic_hash`` still in the node's transaction pool?

        ``True`` = alive (never resubmit), ``False`` = gone from the pool,
        ``None`` = could not tell (treated as alive by callers). ``False``
        alone is NOT enough to rebuild safely — the extrinsic may already have
        been included (see ``_submit_call``'s block scan)."""
        try:
            pending = self._retry_rpc(
                "author_pendingExtrinsics",
                lambda: self._substrate.rpc_request("author_pendingExtrinsics", []),
            )
        except Exception:  # noqa: BLE001 - unknown pool state is not "gone"
            return None
        result = (pending or {}).get("result")
        if result is None:
            return None
        target = _normalize_extrinsic_hash(extrinsic_hash)
        for raw in result:
            if isinstance(raw, (bytes, bytearray, memoryview)):
                data = bytes(raw)
            else:
                text = str(raw)
                try:
                    data = bytes.fromhex(text[2:] if text.startswith("0x") else text)
                except ValueError:
                    continue
            if "0x" + hashlib.blake2b(data, digest_size=32).hexdigest() == target:
                return True
        return False

    def _submit_call_once(self, call: Any, *, keypair: Any, sudo: bool = False) -> str:
        signing_keypair = keypair
        try:
            previous_head = self._retry_rpc(
                "get_chain_head",
                lambda: self._substrate.get_chain_head(),
            )
            extrinsic_call = call
            if sudo:
                extrinsic_call = self._substrate.compose_call(
                    call_module="Sudo",
                    call_function="sudo",
                    call_params={"call": call.value},
                )
                signing_keypair = self._require_sudo()

            with self._nonce_lock:
                addr = signing_keypair.ss58_address
                if addr not in self._cached_nonces:
                    self._cached_nonces[addr] = self._retry_rpc(
                        "get_account_nonce",
                        lambda: self._substrate.get_account_nonce(addr),
                    )
                nonce = self._cached_nonces[addr]
                self._cached_nonces[addr] = nonce + 1

            extrinsic = self._substrate.create_signed_extrinsic(
                call=extrinsic_call,
                keypair=signing_keypair,
                nonce=nonce,
                # Mortal era (spec 45): an immortal extrinsic that is dropped
                # from the pool but kept alive elsewhere can resurface blocks
                # later and re-execute — for non-idempotent calls that is a
                # replay. `period` counts from the finalized head; substrate
                # -interface fills in `current` itself. 128 blocks ≈ 6.4 min
                # at 3 s: long enough to ride out congestion, short enough
                # that a resurrected tx cannot replay a later epoch.
                era={"period": _EXTRINSIC_MORTALITY_PERIOD},
            )
            receipt = self._retry_rpc(
                "submit_extrinsic",
                lambda: self._substrate.submit_extrinsic(
                    extrinsic,
                    wait_for_inclusion=False,
                ),
                # Deterministic pool rejections (temporarily banned / priority
                # too low / outdated) are NOT transport failures: let them
                # propagate immediately so ``_submit_call`` can rebuild the
                # extrinsic with a fresh nonce instead of burning RPC retries.
                should_retry=_is_stale_connection_error,
            )
            if self._auto_seal:
                self.seal_block()
                self._assert_block_success(
                    self._retry_rpc(
                        "get_chain_head", lambda: self._substrate.get_chain_head()
                    ),
                    str(receipt.extrinsic_hash),
                )
            else:
                self._wait_for_block_inclusion(
                    str(receipt.extrinsic_hash),
                    previous_head=previous_head,
                )
            return str(receipt.extrinsic_hash)
        except Exception as exc:
            # Reset nonce cache so the next attempt re-fetches from chain.
            with self._nonce_lock:
                self._cached_nonces.pop(signing_keypair.ss58_address, None)
            # The extrinsic definitely executed and rolled back. Preserve its
            # structured pallet/error identity so a higher-level caller may
            # apply a narrowly scoped recovery rule (currently only a freshly
            # signed VRF-context retry). Wrapping it as a generic connection
            # error discards that evidence and previously left workers parked
            # with an undecodable ``{'Module': ...}`` message.
            if isinstance(exc, _ExtrinsicDispatchFailure):
                raise
            message = f"Extrinsic submission failed: {exc}"
            if _INCLUSION_TIMEOUT_MARKER in str(exc).lower():
                # Carry the hash: only the pool can say whether resubmitting
                # this call is safe (see `_submit_call`).
                raise InclusionTimeout(
                    message, getattr(exc, "extrinsic_hash", "") or _timed_out_hash(exc)
                ) from exc
            raise ConnectionError(message) from exc

    def _assert_block_success(self, block_hash: str, extrinsic_hash: str) -> None:
        """Assert OUR extrinsic dispatched successfully in ``block_hash``.

        The extrinsic is located BY HASH in the block body and only ITS
        events are checked. The previous implementation assumed the newest
        extrinsic in the block was ours (fine for a single sequential
        driver) — with several daemons submitting concurrently, a foreign
        failing extrinsic later in the same block (e.g. the operator's
        deterministic ``crank_round`` rejection) was misattributed to our
        successful call. Raises ``LookupError`` when the extrinsic is not
        in this block (callers keep scanning subsequent blocks)."""
        # Raw RPC + local blake2b-256 of each raw extrinsic (the Substrate
        # extrinsic-hash definition): version-proof, no metadata decode of
        # foreign extrinsics.
        block = self._retry_rpc(
            "chain_getBlock",
            lambda: self._substrate.rpc_request("chain_getBlock", [block_hash]),
        )
        extrinsic_idx = _find_extrinsic_index(block, extrinsic_hash)
        if extrinsic_idx is None:
            raise LookupError(
                f"Extrinsic {extrinsic_hash} not observed in block {block_hash} yet"
            )

        events = [
            event.value
            for event in self._retry_rpc(
                "get_events",
                lambda: self._substrate.get_events(block_hash),
            )
        ]
        block_events = [
            event
            for event in events
            if event.get("phase") == "ApplyExtrinsic"
            and int(event.get("extrinsic_idx", -1)) == extrinsic_idx
        ]
        if not block_events:
            # The extrinsic is in the block but its events are not readable
            # yet — treat as not-observed so the caller retries.
            raise LookupError(
                f"Events for extrinsic {extrinsic_hash} not observed in "
                f"block {block_hash} yet"
            )

        for event in block_events:
            if (
                event.get("module_id") == "System"
                and event.get("event_id") == "ExtrinsicFailed"
            ):
                attributes = event.get("attributes", {})
                dispatch_error = _dispatch_item(attributes, "dispatch_error")
                if dispatch_error is _DISPATCH_MISSING:
                    raw_attributes = _dispatch_unwrap(attributes)
                    dispatch_error = (
                        raw_attributes[0]
                        if isinstance(raw_attributes, (list, tuple)) and raw_attributes
                        else None
                    )
                details = _module_dispatch_error_details(
                    self._substrate, dispatch_error
                )
                raise _ExtrinsicDispatchFailure(
                    f"Extrinsic {extrinsic_hash} failed in block {block_hash}: "
                    f"{_describe_dispatch_error(self._substrate, dispatch_error)}",
                    module_index=details[0] if details is not None else None,
                    error_index=details[1] if details is not None else None,
                    error_name=details[2] if details is not None else None,
                )

            if event.get("module_id") == "Sudo" and event.get("event_id") in {
                "Sudid",
                "SudoAsDone",
            }:
                attributes = event.get("attributes", {})
                sudo_result = _dispatch_item(attributes, "sudo_result")
                if sudo_result is _DISPATCH_MISSING:
                    raw_attributes = _dispatch_unwrap(attributes)
                    sudo_result = (
                        raw_attributes[0]
                        if isinstance(raw_attributes, (list, tuple)) and raw_attributes
                        else None
                    )
                dispatch_error = _dispatch_item(sudo_result, "Err")
                if dispatch_error is not _DISPATCH_MISSING:
                    details = _module_dispatch_error_details(
                        self._substrate, dispatch_error
                    )
                    raise _ExtrinsicDispatchFailure(
                        f"Sudo call for extrinsic {extrinsic_hash} failed in block {block_hash}: "
                        f"{_describe_dispatch_error(self._substrate, dispatch_error)}",
                        module_index=details[0] if details is not None else None,
                        error_index=details[1] if details is not None else None,
                        error_name=details[2] if details is not None else None,
                    )

    def _wait_for_block_inclusion(
        self,
        extrinsic_hash: str,
        *,
        previous_head: str,
        timeout: float = 30.0,
        interval: float = 0.5,
    ) -> None:
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            block_hash = self._retry_rpc(
                "get_chain_head",
                lambda: self._substrate.get_chain_head(),
            )
            # Walk BACK from the head to the pre-submission head, checking
            # every block on the way. Polling the instantaneous head alone
            # missed the including block whenever two blocks were produced
            # within one poll interval (or the node was mid-reorg) — the
            # extrinsic had executed, but this call raised TimeoutError and
            # the caller resubmitted it.
            if block_hash != previous_head:
                try:
                    if self._scan_back_for_extrinsic(
                        head=block_hash,
                        stop_at=previous_head,
                        extrinsic_hash=extrinsic_hash,
                    ):
                        return
                except _ExtrinsicDispatchFailure:
                    raise
                except ConnectionError:
                    pass  # transient RPC trouble — keep scanning
            time.sleep(interval)

        raise TimeoutError(
            f"Timed out waiting for extrinsic {extrinsic_hash} inclusion"
        )

    def _scan_back_for_extrinsic(
        self,
        *,
        head: str,
        stop_at: str,
        extrinsic_hash: str,
        max_blocks: int = 64,
    ) -> bool:
        """Walk parents from ``head`` down to (excluding) ``stop_at`` looking
        for ``extrinsic_hash``. Returns True when the extrinsic was found and
        dispatched successfully; a failed dispatch raises, as it does in
        `_assert_block_success`. Bounded so a long stall cannot turn into an
        unbounded RPC walk."""
        cursor = head
        for _ in range(max_blocks):
            if not cursor or cursor == stop_at:
                return False
            try:
                self._assert_block_success(cursor, extrinsic_hash)
                return True
            except LookupError:
                pass  # not in this block — keep walking back
            block = self._retry_rpc(
                "chain_getBlock",
                lambda block_hash=cursor: self._substrate.rpc_request(
                    "chain_getBlock", [block_hash]
                ),
            )
            parent = None
            try:
                parent = block["result"]["block"]["header"]["parentHash"]
            except (KeyError, TypeError, IndexError):
                return False
            cursor = parent
        return False

    def rewards_halted(self) -> bool:
        """Fail closed: only an explicit on-chain boolean false enables rewards.

        Missing, malformed or unreadable storage is treated as halted. The
        runtime remains authoritative if governance changes after this query.
        """
        try:
            return self._query_value("ComputeGovernance", "RewardsHalted") is not False
        except ConnectionError:
            return True

    def _query_value(
        self,
        module: str,
        storage_function: str,
        params: list[Any] | None = None,
        *,
        block_hash: str | None = None,
    ) -> Any:
        query_kwargs: dict[str, Any] = {
            "module": module,
            "storage_function": storage_function,
            "params": params or [],
        }
        if block_hash is not None:
            query_kwargs["block_hash"] = block_hash
        try:
            result = self._retry_rpc(
                f"{module}.{storage_function}",
                lambda: self._substrate.query(**query_kwargs),
            )
            return getattr(result, "value", result)
        except Exception as exc:
            raise ConnectionError(
                f"Storage query failed for {module}.{storage_function}: {exc}"
            ) from exc

    def _resolve_account_id(self, worker_id: str | None) -> str:
        # ``None`` is the documented convenience for "the caller's own account".
        if worker_id is None:
            return self.account_id
        # A 0x-prefixed account id or a full-length SS58 address is used as-is.
        if worker_id.startswith("0x") or len(worker_id) >= 32:
            return worker_id
        # A Substrate dev derivation path (``//Alice``) resolves to its
        # well-known SS58 address — a pure public-key derivation, no secret is
        # exposed. This lets read-only tooling (the soak collector sums rewards
        # over ``--workers //Alice //Bob //Charlie``) target dev accounts by
        # URI; without it those queries raised and the collector silently
        # reported reward_total=0 for the whole run.
        if worker_id.startswith("//"):
            from flchain_fl._substrate import Keypair  # type: ignore[import-untyped]

            return Keypair.create_from_uri(worker_id).ss58_address
        # Anything else (e.g. a human-readable label like "worker-0") cannot be
        # resolved to an on-chain account. Silently substituting ``self.account_id``
        # here would query/operate on the caller's OWN account instead of the
        # intended target, so fail loudly instead.
        raise ValueError(
            f"cannot resolve worker_id {worker_id!r} to an account id: "
            "pass an explicit 0x-prefixed account id or SS58 address "
            "(use worker_id=None to target your own account)"
        )

    def _build_ws_options(self) -> dict[str, Any]:
        """Websocket options that bound a wedged connection at the socket layer.

        substrate-interface forwards these into ``websocket.create_connection``
        (websocket-client). ``timeout`` becomes the socket's read timeout, so a
        ``recv()`` that would otherwise block forever on a half-open link raises
        ``WebSocketTimeoutException`` after this many seconds — the raise that
        lets ``_retry_rpc`` reconnect. ``sockopt`` enables TCP keepalive so a
        dead peer is also detected between reads.
        """
        timeout = float(
            os.getenv("CHAIN_WS_TIMEOUT_SECONDS", str(_DEFAULT_WS_TIMEOUT_SECONDS))
        )
        sockopt: list[tuple[int, int, int]] = []
        so_keepalive = getattr(socket, "SO_KEEPALIVE", None)
        if so_keepalive is not None:
            sockopt.append((socket.SOL_SOCKET, so_keepalive, 1))
        ipproto_tcp = getattr(socket, "IPPROTO_TCP", 6)
        for opt_name, opt_value in (
            ("TCP_KEEPIDLE", _WS_KEEPALIVE_IDLE_SECONDS),
            ("TCP_KEEPINTVL", _WS_KEEPALIVE_INTERVAL_SECONDS),
            ("TCP_KEEPCNT", _WS_KEEPALIVE_PROBES),
        ):
            opt = getattr(socket, opt_name, None)
            if opt is not None:
                sockopt.append((ipproto_tcp, opt, opt_value))
        options: dict[str, Any] = {}
        if timeout > 0:
            options["timeout"] = timeout
        if sockopt:
            options["sockopt"] = sockopt
        return options

    def _connect_substrate(self):
        """Build a fresh ``SubstrateInterface`` with the resilience ws options.

        Falls back to a bare connection if the installed substrate-interface
        predates the ``ws_options`` keyword (pyproject pins only ``>=1.0``); the
        worker's RoundWatchdog remains the backstop in that unlikely case.
        """
        try:
            return self._substrate_interface_cls(
                url=self._rpc_url, ws_options=self._ws_options
            )
        except TypeError:
            return self._substrate_interface_cls(url=self._rpc_url)

    def _reconnect(self) -> None:
        """Tear down the wedged websocket and rebuild the connection.

        Retrying on the SAME half-open socket would just time out (or re-raise)
        again; a fresh ``SubstrateInterface`` re-runs the handshake so the next
        ``_retry_rpc`` attempt has a live connection.

        Serialized by ``_connection_lock`` so concurrent ``_retry_rpc`` callers
        cannot close each other's freshly rebuilt socket (LOW-1).
        """
        with self._connection_lock:
            old = getattr(self, "_substrate", None)
            if old is not None:
                close = getattr(old, "close", None)
                if callable(close):
                    try:
                        close()
                    except Exception:  # noqa: BLE001 - a dead socket may fail to close
                        pass
            self._substrate = self._connect_substrate()

    def _retry_rpc(
        self,
        operation: str,
        invoke,
        *,
        should_retry: Callable[[BaseException], bool] | None = None,
    ):
        attempt = 0
        delay = self._initial_backoff_seconds
        while True:
            try:
                return invoke()
            except Exception as exc:
                if attempt >= self._max_retries:
                    raise
                attempt += 1
                # ``should_retry`` lets a caller exclude deterministic semantic
                # failures from the retry loop (e.g. a pool rejection on the
                # submit_extrinsic write path) — only transport-class errors
                # are worth re-attempting there.
                if should_retry is not None and not should_retry(exc):
                    raise
                # A stale/half-open websocket never heals on its own: rebuild the
                # connection before retrying so the next attempt runs against a
                # fresh socket instead of re-blocking on (or re-raising from) the
                # dead one. Non-connection failures retry on the same client, as
                # before.
                if _is_stale_connection_error(exc):
                    try:
                        self._reconnect()
                    except Exception:  # noqa: BLE001 - retried on the next loop
                        pass
                if delay > 0:
                    self._sleep(delay)
                delay = min(
                    self._max_backoff_seconds,
                    delay * self._backoff_multiplier
                    if delay > 0
                    else self._initial_backoff_seconds,
                )


def _u8_list(value: Any) -> list[int]:
    if isinstance(value, int):
        raw = _int_to_bytes(value)
    elif isinstance(value, str) and value.startswith("0x"):
        raw = bytes.fromhex(value[2:])
    elif isinstance(value, str):
        raw = value.encode()
    else:
        raw = bytes(value)
    return list(raw)


def _bounded_vec(value: Any) -> list[Any]:
    if isinstance(value, list):
        inner = value
    else:
        inner = list(value)
    return [inner]


def _hash32_bytes(value: str | bytes | bytearray | memoryview) -> bytes:
    if isinstance(value, str):
        if value.startswith("0x"):
            raw = bytes.fromhex(value[2:])
        elif all(c in "0123456789abcdef" for c in value.lower()) and len(value) == 64:
            raw = bytes.fromhex(value)
        else:
            raw = value.encode()
    else:
        raw = bytes(value)
    if len(raw) != 32:
        raw = hashlib.sha256(raw).digest()
    return raw


#: ADR 0050: `flchain_task_registry::MAX_RUNTIME_FINGERPRINTS`.
MAX_RUNTIME_FINGERPRINTS = 8


def normalize_runtime_fingerprints(values: Any) -> list[bytes]:
    """Validate a runtime-fingerprint declaration the way the pallet does.

    Each entry is exactly 32 non-zero bytes, entries are distinct, and there
    are at most `MAX_RUNTIME_FINGERPRINTS`. Rejecting locally gives a daemon a
    clear startup error instead of an opaque dispatch failure.
    """
    result: list[bytes] = []
    for value in values:
        raw = _strict_hash32_bytes(value, field="runtime fingerprint")
        if not any(raw):
            raise ValueError("runtime fingerprint must be non-zero")
        if raw in result:
            raise ValueError("runtime fingerprints must be distinct")
        result.append(raw)
    if len(result) > MAX_RUNTIME_FINGERPRINTS:
        raise ValueError(
            f"at most {MAX_RUNTIME_FINGERPRINTS} runtime fingerprints may be declared"
        )
    return result


def _strict_hash32_bytes(value: Any, *, field: str) -> bytes:
    """Decode a fixed 32-byte SCALE/hash value without lossy normalization."""
    if isinstance(value, str):
        encoded = value[2:] if value.startswith("0x") else value
        try:
            raw = bytes.fromhex(encoded)
        except ValueError as exc:
            raise ValueError(f"{field} must be 32-byte hex") from exc
    else:
        try:
            raw = bytes(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field} must be exactly 32 bytes") from exc
    if len(raw) != 32:
        raise ValueError(f"{field} must be exactly 32 bytes")
    return raw


def _strict_nonzero_hash32_bytes(value: Any, *, field: str) -> bytes:
    raw = _strict_hash32_bytes(value, field=field)
    if not any(raw):
        raise ValueError(f"{field} must be non-zero")
    return raw


def _field_value(value: Any, *names: str) -> Any:
    """Read the first available field from decoded SCALE dicts or objects."""
    if isinstance(value, dict):
        for name in names:
            if name in value:
                return value[name]
        return None
    for name in names:
        if hasattr(value, name):
            return getattr(value, name)
    return None


def _decode_audit_execution_policy(value: Any) -> AuditExecutionPolicy | None:
    if isinstance(value, AuditExecutionPolicy):
        return value
    epsilon_quantized = _field_value(value, "epsilon_quantized", "epsilonQuantized")
    epsilon_scale = _field_value(value, "epsilon_scale", "epsilonScale")
    min_steps = _field_value(value, "min_reexecuted_steps", "minReexecutedSteps")
    runtime_fingerprint = _field_value(
        value, "model_runtime_fingerprint", "modelRuntimeFingerprint"
    )
    calibration_hash = _field_value(
        value, "calibration_manifest_hash", "calibrationManifestHash"
    )
    if any(
        item is None
        for item in (
            epsilon_quantized,
            epsilon_scale,
            min_steps,
            runtime_fingerprint,
            calibration_hash,
        )
    ):
        return None
    return AuditExecutionPolicy(
        epsilon_quantized=int(epsilon_quantized),
        epsilon_scale=int(epsilon_scale),
        min_reexecuted_steps=int(min_steps),
        model_runtime_fingerprint=_strict_hash32_bytes(
            runtime_fingerprint, field="model_runtime_fingerprint"
        ),
        calibration_manifest_hash=_strict_hash32_bytes(
            calibration_hash, field="calibration_manifest_hash"
        ),
    )


def _decode_audit_beacon(value: Any) -> tuple[bytes, int]:
    if isinstance(value, (list, tuple)) and len(value) == 2:
        raw_beacon, raw_num_leaves = value
    else:
        raw_beacon = _field_value(value, "beacon", "col0")
        raw_num_leaves = _field_value(value, "num_leaves", "numLeaves", "col1")
    if raw_beacon is None or raw_num_leaves is None:
        raise AuditRevealContextError("audit beacon has an unexpected shape")
    beacon = _strict_hash32_bytes(raw_beacon, field="beacon")
    num_leaves = int(raw_num_leaves)
    if num_leaves <= 0:
        raise AuditRevealContextError("audit beacon num_leaves must be positive")
    return beacon, num_leaves


def _in_memory_account_id32(worker: Any) -> bytes:
    """Stable AccountId32 twin for plain in-memory worker labels."""
    raw = _account_identity_bytes(worker)
    if len(raw) == 32:
        return raw
    return hashlib.blake2b(
        b"FLCHAIN-IN-MEMORY-ACCOUNT-V1\x00" + len(raw).to_bytes(4, "little") + raw,
        digest_size=32,
    ).digest()


def _audit_key_bytes(
    task_id: int, worker_account: bytes, epoch: int, shard_index: int
) -> bytes:
    from .audit_committee import audit_key

    return audit_key(
        int(task_id),
        _strict_hash32_bytes(worker_account, field="worker_account"),
        int(epoch),
        int(shard_index),
    )


def _find_audit_reveal_commitment(
    commitments: list[Any],
    *,
    worker: Any,
    worker_account: bytes,
    epoch: int,
    shard_index: int,
) -> dict[str, Any] | None:
    """Find the one commitment whose immutable fields bind a reveal."""
    expected_account = bytes(worker_account)
    expected_label = str(worker)
    matched: dict[str, Any] | None = None
    for raw in commitments or []:
        record = dict(raw)
        if int(record.get("epoch", -1)) != int(epoch):
            continue
        if int(record.get("shard_index", 0)) != int(shard_index):
            continue
        account = record.get("worker", record.get("worker_id", ""))
        if (
            _account_identity_bytes(account) != expected_account
            and str(account) != expected_label
        ):
            continue
        if matched is not None:
            raise AuditRevealContextError(
                "multiple verified commitments exist for one audit scope"
            )
        matched = record
    return matched


def _build_audit_reveal_context(
    *,
    finalized_block_hash: str,
    genesis_hash: bytes,
    task_id: int,
    worker_account: bytes,
    epoch: int,
    shard_index: int,
    audit_key: bytes,
    beacon: bytes,
    num_leaves: int,
    audited_steps_per_round: int,
    audit_policy_id: int,
    audit_policy: AuditExecutionPolicy,
    commitment: dict[str, Any],
    reveal_digest: bytes | None,
) -> AuditRevealContext | None:
    """Build a context only when every required chain binding is present."""
    transcript_meta = _field_value(commitment, "transcript_meta", "transcriptMeta")
    update_root = _field_value(commitment, "update_root", "updateRoot")
    masked_payload_hash = _field_value(
        commitment, "masked_payload_hash", "maskedPayloadHash"
    )
    if transcript_meta is None or update_root is None or masked_payload_hash is None:
        return None
    training_commitment = _field_value(
        transcript_meta, "training_commitment", "trainingCommitment"
    )
    transcript_root = _field_value(transcript_meta, "transcript_root", "transcriptRoot")
    transcript_num_leaves = _field_value(transcript_meta, "num_leaves", "numLeaves")
    if (
        training_commitment is None
        or transcript_root is None
        or transcript_num_leaves is None
    ):
        return None
    if int(transcript_num_leaves) != int(num_leaves):
        raise AuditRevealContextError(
            "audit beacon and commitment disagree on num_leaves"
        )

    vector_meta = _field_value(commitment, "vector_meta", "vectorMeta")
    payload_root = (
        _field_value(vector_meta, "payload_root", "payloadRoot")
        if vector_meta is not None
        else None
    )
    count = int(audited_steps_per_round)
    if count <= 0:
        raise AuditRevealContextError(
            "AuditedStepsPerRound must be positive for a reveal context"
        )
    from .pott import derive_audit_steps

    selected_steps = tuple(derive_audit_steps(bytes(beacon), int(num_leaves), count))
    return AuditRevealContext(
        finalized_block_hash=str(finalized_block_hash),
        genesis_hash=genesis_hash,
        task_id=int(task_id),
        worker_account=worker_account,
        epoch=int(epoch),
        shard_index=int(shard_index),
        audit_key=audit_key,
        beacon=beacon,
        num_leaves=int(num_leaves),
        selected_steps=selected_steps,
        audit_policy_id=int(audit_policy_id),
        audit_policy=audit_policy,
        update_root=update_root,
        masked_payload_hash=masked_payload_hash,
        transcript_root=transcript_root,
        training_commitment=training_commitment,
        payload_root=payload_root,
        reveal_digest=reveal_digest,
    )


#: Domain tag for the default V2 task parameter-set id (spec 44).
TASK_PARAMS_ID_DOMAIN = b"FLCHAIN-TASK-PARAMS-V1"


def default_task_params_id(task_id: int, model_hash: Any) -> bytes:
    """Default ``SketchConfig::params_id`` when the creator supplies none.

    Since spec 44 (ADR 0055) the id is an opaque, non-zero task parameter-set
    tag bound into commitments and ``RoundContext``. It is no longer derived
    from RSA public parameters.
    """
    return hashlib.blake2b(
        TASK_PARAMS_ID_DOMAIN
        + int(task_id).to_bytes(8, "big")
        + bytes(_normalize_hash32(model_hash)),
        digest_size=32,
    ).digest()


def _round_phase_value(value: Any) -> str:
    """Normalize a SCALE-decoded ``RoundPhase`` enum to its variant name.

    substrate-interface may decode a fieldless enum variant as the plain
    string ``"Open"`` or as ``{"Open": None}``."""
    if isinstance(value, dict):
        return str(next(iter(value.keys()), ""))
    return str(value)


def _validated_archived_receipt_authority(
    outcome: object,
    *,
    round_id: int,
    shard_index: int,
    finalized_head: str | None,
) -> dict[str, Any]:
    """Validate one immutable Finalized/Settled receipt authority record."""

    if not isinstance(outcome, dict):
        raise ConnectionError("archived receipt authority outcome is unavailable")
    record = dict(outcome)
    record["phase"] = _round_phase_value(record.get("phase"))
    outcome_round = record.get("round_id")
    outcome_shard = record.get("shard_index")
    outcome_attempt = record.get("attempt")
    outcome_epoch = record.get("task_epoch")
    if (
        type(outcome_round) is not int
        or outcome_round != round_id
        or type(outcome_shard) is not int
        or outcome_shard != shard_index
        or type(outcome_attempt) is not int
        or not 0 <= outcome_attempt < 2**32
        or type(outcome_epoch) is not int
        or not 0 <= outcome_epoch < 2**32
        or record.get("leader") is None
        or record["phase"] not in {"Finalized", "Settled"}
    ):
        raise ConnectionError("archived receipt authority outcome is malformed")
    authority = {
        **record,
        "authority_source": "archived",
    }
    if finalized_head is not None:
        authority["finalized_head"] = finalized_head
    return authority


def _task_profile_value(value: Any) -> str:
    """Normalize a spec-15 TaskProfile spelling to the canonical variant name."""
    if isinstance(value, dict):  # SCALE enum decoded as {"Variant": None}
        value = next(iter(value.keys()), "")
    normalized = str(value).replace("_", "").replace("-", "").upper()
    if normalized in {"", "HORIZONTALADAPTERFL", "HORIZONTAL", "ADAPTER"}:
        return "HorizontalAdapterFL"
    if normalized in {"MODELPARALLELEXPERIMENTAL", "MODELPARALLEL", "EXPERIMENTAL"}:
        return "ModelParallelExperimental"
    raise ValueError(f"unknown task profile: {value}")


def _verification_profile_value(value: Any) -> str:
    raw = str(value)
    normalized = raw.upper().replace("VERIFICATION_PROFILE_", "")
    if normalized in {"V1", "V1_NORM", "V1NORM"}:
        return "V1Norm"
    if normalized in {"V2", "V2_SKETCH", "V2SKETCH"}:
        return "V2Sketch"
    raise ValueError(f"unknown verification profile: {value}")


#: Failure signatures where the extrinsic NEVER EXECUTED, so rebuilding it
#: with a fresh nonce is safe: pool replacement / stale local nonce cache
#: (inclusion timeout, outdated, priority) and identical-bytes resubmission
#: bans. A dispatch failure ("failed in block", sudo Err) means the call
#: RAN and was rejected — retrying would re-execute it.
# Failures where the extrinsic PROVABLY never executed: the pool rejected it
# outright, so rebuilding with a fresh nonce is safe.
#
# An inclusion TIMEOUT is deliberately absent here — it is ambiguous and
# handled separately in `_submit_call`. Timing out only means we stopped
# looking: a same-nonce competitor may have replaced our transaction (retry
# is then the only way to land, the live-found case this retry exists for),
# or the chain may simply be slow and our still-pending immortal extrinsic
# about to execute (retry then DOUBLE-executes a non-idempotent call).
# `_extrinsic_still_pending` asks the node's transaction pool which it is.
_RETRYABLE_SUBMISSION_MARKERS = (
    "temporarily banned",
    "priority is too low",
    "transaction is outdated",
)

_INCLUSION_TIMEOUT_MARKER = "timed out waiting for extrinsic"

# Mortality window for every signed extrinsic this client submits (see the
# `era=` argument at the single create_signed_extrinsic call site).
_EXTRINSIC_MORTALITY_PERIOD = 128


def _timed_out_hash(exc: Exception) -> str:
    """Best-effort extrinsic hash out of a TimeoutError message
    ("Timed out waiting for extrinsic 0x... inclusion")."""
    for token in str(exc).split():
        if token.startswith("0x"):
            return token
    return ""


class InclusionTimeout(ConnectionError):
    """Inclusion wait expired. Carries the submitted extrinsic hash so the
    caller can ask the pool whether resubmitting is safe."""

    def __init__(self, message: str, extrinsic_hash: str) -> None:
        super().__init__(message)
        self.extrinsic_hash = extrinsic_hash


def _submission_retryable(exc: Exception) -> bool:
    text = str(exc).lower()
    if "failed in block" in text or "sudo call for extrinsic" in text:
        return False
    return any(marker in text for marker in _RETRYABLE_SUBMISSION_MARKERS)


_DISPATCH_MISSING = object()


def _dispatch_unwrap(value: Any) -> Any:
    """Normalize SCALE wrappers and bounded textual event values.

    substrate-interface/scalecodec versions have exposed ``DispatchError`` as
    plain dictionaries, mapping-like SCALE objects, ``.value`` wrappers, and
    Python-literal strings. Event data is small and chain-bounded; the length
    guard keeps the literal fallback from accepting an unbounded payload.
    """

    current = value
    for _ in range(4):
        wrapped = getattr(current, "value", _DISPATCH_MISSING)
        if wrapped is not _DISPATCH_MISSING and wrapped is not current:
            current = wrapped
            continue
        if isinstance(current, str):
            text = current.strip()
            if len(text) <= 4096 and text.startswith(("{", "[", "(")):
                try:
                    parsed = ast.literal_eval(text)
                except (SyntaxError, ValueError):
                    pass
                else:
                    if parsed is not current:
                        current = parsed
                        continue
        break
    return current


def _dispatch_item(value: Any, key: str) -> Any:
    current = _dispatch_unwrap(value)
    if isinstance(current, dict):
        return current.get(key, _DISPATCH_MISSING)
    getter = getattr(current, "get", None)
    if callable(getter):
        try:
            return getter(key, _DISPATCH_MISSING)
        except TypeError:
            try:
                return getter(key)
            except (KeyError, TypeError):
                pass
    try:
        return current[key]
    except (KeyError, TypeError, IndexError):
        return getattr(current, key, _DISPATCH_MISSING)


def _dispatch_u8(value: Any, *, encoded_lengths: tuple[int, ...] = (1, 4)) -> int:
    current = _dispatch_unwrap(value)
    if isinstance(current, bool):
        raise ValueError("boolean is not a dispatch-error byte")
    if isinstance(current, int):
        result = current
    elif isinstance(current, str):
        text = current.strip()
        if text.lower().startswith("0x"):
            try:
                encoded = bytes.fromhex(text[2:])
            except ValueError as exc:
                raise ValueError("malformed dispatch-error hex") from exc
            if len(encoded) not in encoded_lengths:
                raise ValueError("unexpected dispatch-error byte width")
            result = encoded[0]
        else:
            result = int(text, 10)
    elif isinstance(current, (bytes, bytearray, memoryview, list, tuple)):
        try:
            encoded = bytes(current)
        except (TypeError, ValueError) as exc:
            raise ValueError("malformed dispatch-error byte sequence") from exc
        if len(encoded) not in encoded_lengths:
            raise ValueError("unexpected dispatch-error byte width")
        result = encoded[0]
    else:
        result = int(current)
    if not 0 <= result <= 255:
        raise ValueError("dispatch-error byte is outside u8 range")
    return result


def _module_dispatch_error_details(
    substrate: Any, dispatch_error: Any
) -> tuple[int, int, str | None] | None:
    """Return ``(pallet index, error index, metadata name)`` when available."""

    try:
        module = _dispatch_item(dispatch_error, "Module")
        if module is _DISPATCH_MISSING:
            raw_dispatch = _dispatch_unwrap(dispatch_error)
            if (
                isinstance(raw_dispatch, (list, tuple))
                and len(raw_dispatch) == 2
                and raw_dispatch[0] == "Module"
            ):
                module = raw_dispatch[1]
            else:
                return None
        module = _dispatch_unwrap(module)
        if isinstance(module, (list, tuple)):
            if len(module) != 2:
                return None
            raw_module_index, raw_error = module[0], module[1]
        else:
            raw_module_index = _dispatch_item(module, "index")
            raw_error = _dispatch_item(module, "error")
            if raw_module_index is _DISPATCH_MISSING or raw_error is _DISPATCH_MISSING:
                return None
        module_index = _dispatch_u8(raw_module_index, encoded_lengths=(1,))
        error_index = _dispatch_u8(raw_error)
    except Exception:  # noqa: BLE001 - malformed decoder objects must not mask dispatch failure
        return None

    name: str | None = None
    try:
        meta = substrate.metadata.get_module_error(
            module_index=module_index, error_index=error_index
        )
        raw_name = _dispatch_item(meta, "name")
        if raw_name is not _DISPATCH_MISSING and raw_name:
            name = str(raw_name)
    except Exception:  # noqa: BLE001 - indices remain useful without metadata
        pass
    return module_index, error_index, name


def _describe_dispatch_error(substrate: Any, dispatch_error: Any) -> str:
    """Render a dispatch error with a bounded, metadata-decoded identity.

    The structured identity comes first so bounded daemon logs retain the
    actionable pallet/error code even when a SCALE wrapper has a verbose repr.
    Any malformed or unknown shape remains undecoded and is never assigned a
    guessed error name.
    """

    details = _module_dispatch_error_details(substrate, dispatch_error)
    if details is None:
        return str(dispatch_error)
    module_index, error_index, name = details
    summary = f"Module(index={module_index}, error={error_index}"
    if name:
        summary += f", name={name}"
    return f"{summary}); raw={dispatch_error}"


def _normalize_extrinsic_hash(value: Any) -> str:
    """Lowercase 0x-prefixed hex of an extrinsic hash (str or bytes form)."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "0x" + bytes(value).hex()
    text = str(value).lower()
    return text if text.startswith("0x") else "0x" + text


def _find_extrinsic_index(block_rpc: Any, extrinsic_hash: str) -> int | None:
    """Index of ``extrinsic_hash`` within a raw ``chain_getBlock`` result.

    Each raw extrinsic hex is hashed locally (blake2b-256 over the encoded
    bytes — the Substrate extrinsic-hash definition, the same value
    ``submit_extrinsic`` receipts report) and compared; ``None`` when the
    hash is not in the block."""
    target = _normalize_extrinsic_hash(extrinsic_hash)
    result = (block_rpc or {}).get("result") or {}
    extrinsics = ((result.get("block") or {}).get("extrinsics")) or []
    for index, raw in enumerate(extrinsics):
        # substrate-interface post-processes chain_getBlock: depending on
        # version the raw extrinsic arrives as a list of byte ints, bytes,
        # or the wire-format hex string.
        if isinstance(raw, (bytes, bytearray, memoryview)):
            data = bytes(raw)
        elif isinstance(raw, (list, tuple)):
            try:
                data = bytes(int(b) & 0xFF for b in raw)
            except (TypeError, ValueError):
                continue
        else:
            text = str(raw)
            try:
                data = bytes.fromhex(text[2:] if text.startswith("0x") else text)
            except ValueError:
                continue
        digest = "0x" + hashlib.blake2b(data, digest_size=32).hexdigest()
        if digest == target:
            return index
    return None


def _normalize_hash32(value: str | bytes | bytearray | memoryview) -> list[int]:
    # String hex handling is kept identical to ``_hash32_bytes``: a ``0x``
    # prefix OR a bare 64-hex string decodes directly; anything else hashes.
    if isinstance(value, str):
        if value.startswith("0x"):
            raw = bytes.fromhex(value[2:])
        elif all(c in "0123456789abcdef" for c in value.lower()) and len(value) == 64:
            raw = bytes.fromhex(value)
        else:
            raw = hashlib.sha256(value.encode()).digest()
    else:
        raw = bytes(value)
    if len(raw) != 32:
        raw = hashlib.sha256(raw).digest()
    return list(raw)


def _encode_vrf_output(value: Any) -> dict[str, Any]:
    """Encode a VRF pre-output+proof dict for on-chain submission.

    Strict: ``pre_output`` must be exactly 32 bytes and ``proof`` exactly
    64 bytes (hex strings) — the on-chain ``VrfOutput`` layout. Mismatched
    lengths raise rather than silently padding/truncating, so a corrupted
    VRF proof can never slip through as a valid-looking zero-padded one.
    """
    if isinstance(value, dict) and "proof" in value:
        pre_output_hex = value.get("pre_output") or value.get("output")
        if pre_output_hex is None:
            raise ValueError("vrf_output dict must contain pre_output or output")
        pre_output_bytes = bytes.fromhex(pre_output_hex)
        proof_bytes = bytes.fromhex(value["proof"])
        if len(pre_output_bytes) != 32:
            raise ValueError(
                f"vrf_output pre_output must be exactly 32 bytes, got {len(pre_output_bytes)}"
            )
        if len(proof_bytes) != 64:
            raise ValueError(
                f"vrf_output proof must be exactly 64 bytes, got {len(proof_bytes)}"
            )
        return {
            "pre_output": list(pre_output_bytes),
            "proof": list(proof_bytes),
        }
    raise ValueError(
        "vrf_output must be a dict with a 32-byte 'pre_output' and a 64-byte 'proof'"
    )


def _hex_or_hash32(value: str | bytes | bytearray | memoryview) -> list[int]:
    if (
        isinstance(value, str)
        and all(c in "0123456789abcdef" for c in value.lower())
        and len(value) == 64
    ):
        return list(bytes.fromhex(value))
    return _normalize_hash32(value)


#: V2.1 quantization-scheme version (must match
#: `flchain_fl_pow::V21_QUANTIZATION_VERSION` on-chain).
V21_QUANTIZATION_VERSION = 1


def _encode_vector_meta(meta: dict[str, Any] | None) -> dict[str, Any] | None:
    """Encode the optional V2.1 `vector_meta` commitment field (spec 12).

    ``None`` keeps legacy V2.0 semantics (no on-chain openings)."""
    if meta is None:
        return None
    payload_root = meta.get("payload_root")
    return {
        "vector_len": int(meta["vector_len"]),
        "chunk_count": int(meta["chunk_count"]),
        "quantization_version": int(
            meta.get("quantization_version", V21_QUANTIZATION_VERSION)
        ),
        "payload_root": (
            list(_hash32_bytes(payload_root)) if payload_root is not None else None
        ),
    }


def _encode_dp_policy(policy: Any) -> dict[str, Any] | None:
    """Encode the optional M7 committed DP policy (spec 16).

    Accepts a ``flchain_fl.dp.DpPolicy`` or a plain dict; ``None``
    keeps the legacy attestation semantics."""
    if policy is None:
        return None
    if hasattr(policy, "as_dict"):
        policy = policy.as_dict()
    return {
        "sample_rate_milli": int(policy["sample_rate_milli"]),
        "clip_norm_quantized": int(policy["clip_norm_quantized"]),
        "accountant_id": int(policy["accountant_id"]),
    }


def _encode_transcript_meta(
    meta: dict[str, Any] | None,
    *,
    num_steps: int,
    num_samples: int | None = None,
) -> dict[str, Any] | None:
    """Encode the optional P2a PoTT binding (docs/FLPOW_SECURITY.md S1).

    ``None`` = a pre-PoTT commitment, which the chain accepts only while
    ``RequireTranscript`` is off — and which no audit can spot-check.

    `num_leaves` is taken from the caller's recorded transcript, not from
    `num_steps`, and disagreement raises here rather than at the chain. The
    pallet rejects a mismatch anyway; failing locally turns a wasted round
    into an actionable error at the place that can explain it.

    Spec 48 (ADR 0059): when `num_samples` is provided and the binding is
    present, the claim is additionally capped by
    ``num_leaves * MAX_AUDIT_RECORDS_PER_ROUND`` — the same per-step batch
    ceiling the chain's ``MaxBatchSizePerStep`` constant fixes. Without the
    binding the chain applies no step budget, so neither does this mirror.
    """
    if meta is None:
        return None
    num_leaves = int(meta["num_leaves"])
    if num_leaves != num_steps:
        raise ValueError(
            f"transcript has {num_leaves} leaves but the commitment declares "
            f"{num_steps} steps; the chain derives audited step indices modulo "
            "the leaf count, so these must agree"
        )
    if num_samples is not None:
        from .pott import MAX_AUDIT_RECORDS_PER_ROUND

        if num_samples > num_leaves * MAX_AUDIT_RECORDS_PER_ROUND:
            raise ValueError(
                f"commitment declares {num_samples} samples over "
                f"{num_leaves} committed steps, but the chain's "
                f"MaxBatchSizePerStep budget "
                f"({MAX_AUDIT_RECORDS_PER_ROUND}, the audit reveal record "
                "budget) caps a defensible round at "
                f"{num_leaves * MAX_AUDIT_RECORDS_PER_ROUND} — the runtime "
                "rejects this as NumSamplesExceedsStepBudget"
            )
    return {
        "training_commitment": list(_hash32_bytes(meta["training_commitment"])),
        "transcript_root": list(_hash32_bytes(meta["transcript_root"])),
        "num_leaves": num_leaves,
        "scale_log2": int(meta["scale_log2"]),
    }


class ShardScopedChain:
    """Proxy that scopes round calls to one shard (per-shard rounds phase 3).

    Daemons (RoundLeader / RoundVerifier / operator loops) construct one
    instance per ``(task, shard)`` and keep their call sites unchanged: the
    proxy injects the shard keyword into every round-scoped method. Both the
    in-memory client and (since spec 21 / per-shard rounds phase 4) the real
    ``SubstrateRPCClient`` accept the shard keywords; shard 0 may stay
    unwrapped (the raw client's defaults already target shard 0).
    """

    #: method name -> keyword the shard is passed as.
    _SHARD_KWARG: ClassVar[dict[str, str]] = {
        "crank_round": "shard_index",
        "close_commits": "shard_index",
        "finalize_seed": "shard_index",
        "submit_openings": "shard_index",
        "close_openings": "shard_index",
        "propose_aggregate": "shard_index",
        "finalize_unattested": "shard_index",
        "settle_round": "shard_index",
        "attest_round": "shard_index",
        "submit_round_challenge": "shard_index",
        "report_round_loss": "shard_index",
        "get_round": "shard_index",
        "get_round_outcome": "shard_index",
        "get_round_participants": "shard_index",
        "get_round_openings": "shard_index",
        "get_round_audit_pending": "shard_index",
        "get_canonical_checkpoint": "shard_index",
        "get_round_context_hash": "shard_id",
        "get_proposal_binding_hash": "shard_id",
    }

    def __init__(self, chain: Any, shard_index: int) -> None:
        self._chain = chain
        self._shard_index = int(shard_index)

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._chain, name)
        kwarg = self._SHARD_KWARG.get(name)
        if kwarg is None or not callable(attr):
            return attr

        import functools

        return functools.partial(attr, **{kwarg: self._shard_index})

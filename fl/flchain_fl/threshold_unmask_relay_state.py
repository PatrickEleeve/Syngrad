"""Durable aggregator state for the protocol-v6 threshold-unmask relay.

The aggregator is an opaque ciphertext relay until a finalized dropout plan
authorizes plaintext share reveals.  Losing its frozen roster, durable holder
ACKs, release plan, or already reconstructed secrets on restart can either
wedge the round or permit an inconsistent second release decision.  This
module persists that complete security state as canonical, hashed JSON using
an atomic fsync/rename/fsync sequence.

The file contains reconstructed secrets and therefore requires an owner-only
directory (0700) and file (0600).  It is deliberately separate from the model
checkpoint state.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import stat
import tempfile
import threading
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .threshold_unmask import (
    SecretKind,
    UnmaskRoundContext,
    canonical_cohort_hash,
    canonical_context_hash,
    envelope_from_relay_bytes,
    minimum_release_survivors,
)

try:  # pragma: no cover - Windows does not expose fcntl
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


RELAY_STATE_SCHEMA = "flchain-threshold-unmask-relay-state-v1"
RELAY_STATE_VERSION = 1
DEFAULT_MAX_RELAY_STATE_BYTES = 128 * 1024 * 1024
MAX_CONTEXTS = 4096
MAX_COHORT_SIZE = 255
MAX_ENVELOPE_BYTES = 8192

_STATE_HASH_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-RELAY-STATE-V1\x00"
_COHORT_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-COHORT-V1\x00"
_PLAN_DOMAIN = b"FLCHAIN-THRESHOLD-UNMASK-PLAN-V1\x00"
_LOCAL_ACCOUNT_DOMAIN = b"FLCHAIN-LOCAL-ACCOUNT32\x00"
_SELF_MASK_COMMITMENT_DOMAIN = b"FLCHAIN-SELF-MASK-COMMITMENT-V1\x00"
_PROTOCOL_VERSION = 8


class ThresholdUnmaskRelayStateError(RuntimeError):
    """The relay restart state is unavailable, unsafe, or inconsistent."""


@dataclass(frozen=True, slots=True)
class ThresholdUnmaskRelaySnapshot:
    generation: int
    contexts: dict[int, dict[str, Any]]


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ThresholdUnmaskRelayStateError(
            "threshold-unmask relay state is not canonical JSON"
        ) from exc


def _b64(value: bytes) -> str:
    return base64.b64encode(bytes(value)).decode("ascii")


def _unb64(value: Any, field: str, *, length: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise ThresholdUnmaskRelayStateError(f"{field} must be base64 text")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as exc:
        raise ThresholdUnmaskRelayStateError(f"{field} is not valid base64") from exc
    if _b64(decoded) != value:
        raise ThresholdUnmaskRelayStateError(f"{field} is not canonical base64")
    if length is not None and len(decoded) != length:
        raise ThresholdUnmaskRelayStateError(f"{field} must be exactly {length} bytes")
    return decoded


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ThresholdUnmaskRelayStateError(
            f"{field} must be a non-empty canonical string"
        )
    encoded = value.encode("utf-8")
    if len(encoded) > 128 or "\x00" in value:
        raise ThresholdUnmaskRelayStateError(f"{field} is invalid")
    return value


def _uint(value: Any, field: str, bits: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ThresholdUnmaskRelayStateError(f"{field} must be an unsigned integer")
    if value < 0 or value >= 1 << bits:
        raise ThresholdUnmaskRelayStateError(f"{field} does not fit u{bits}")
    return value


def _put_part(out: bytearray, value: bytes) -> None:
    exact = bytes(value)
    out.extend(len(exact).to_bytes(8, "big"))
    out.extend(exact)


def _cohort_hash(state: Mapping[str, Any]) -> bytes:
    task_id, epoch, shard, chain_round, attempt = state["round_key"]
    out = bytearray(_COHORT_DOMAIN)
    out.extend(_PROTOCOL_VERSION.to_bytes(4, "big"))
    _put_part(out, state["genesis_hash"])
    out.extend(int(task_id).to_bytes(8, "big"))
    out.extend(int(epoch).to_bytes(4, "big"))
    out.extend(int(shard).to_bytes(2, "big"))
    out.extend(int(chain_round).to_bytes(4, "big"))
    out.extend(int(attempt).to_bytes(4, "big"))
    out.extend(int(state["threshold"]).to_bytes(1, "big"))
    participants = state["participants"]
    out.extend(len(participants).to_bytes(2, "big"))
    for participant in participants:
        _put_part(out, participant["worker_id"].encode("utf-8"))
        out.extend(int(participant["holder_id"]).to_bytes(1, "big"))
        for field in (
            "dh_public_key",
            "identity_public_key",
            "relay_public_key",
            "chain_pubkey",
            "self_mask_commitment",
        ):
            _put_part(out, participant[field])
    return hashlib.sha256(out).digest()


def _context_id(cohort_hash: bytes) -> int:
    return (
        int.from_bytes(cohort_hash[:8], "big")
        or int.from_bytes(cohort_hash[8:16], "big")
        or 1
    )


def _plan_hash(
    state: Mapping[str, Any],
    survivors: set[str],
    dropped: set[str],
    finality_reference: bytes,
    release_chain_round_id: int,
    release_attempt: int,
) -> bytes:
    out = bytearray(_PLAN_DOMAIN)
    out.extend(_PROTOCOL_VERSION.to_bytes(4, "big"))
    out.extend(int(state["context_id"]).to_bytes(8, "big"))
    _put_part(out, state["cohort_hash"])
    for label, members in ((b"survivors", survivors), (b"dropped", dropped)):
        _put_part(out, label)
        out.extend(len(members).to_bytes(2, "big"))
        for worker_id in sorted(members):
            _put_part(out, worker_id.encode("utf-8"))
    out.extend(int(release_chain_round_id).to_bytes(4, "big"))
    out.extend(int(release_attempt).to_bytes(4, "big"))
    _put_part(out, finality_reference)
    return hashlib.sha256(out).digest()


def _account32(value: bytes) -> bytes:
    raw = bytes(value)
    return (
        raw if len(raw) == 32 else hashlib.sha256(_LOCAL_ACCOUNT_DOMAIN + raw).digest()
    )


def _transport_context(state: Mapping[str, Any]) -> UnmaskRoundContext:
    task_id, epoch, shard, chain_round, attempt = state["round_key"]
    return UnmaskRoundContext(
        protocol_version=_PROTOCOL_VERSION,
        genesis_hash=state["genesis_hash"],
        task_id=int(task_id),
        epoch=int(epoch),
        shard_id=int(shard),
        chain_round=int(chain_round),
        attempt=int(attempt),
        cohort=tuple(participant["worker_id"] for participant in state["participants"]),
    )


def _validate_runtime_context(state: Any) -> dict[str, Any]:
    if not isinstance(state, dict):
        raise ThresholdUnmaskRelayStateError("relay context must be a mapping")
    round_key = state.get("round_key")
    if not isinstance(round_key, tuple) or len(round_key) != 5:
        raise ThresholdUnmaskRelayStateError("relay round_key is malformed")
    task_id = _uint(round_key[0], "task_id", 64)
    epoch = _uint(round_key[1], "epoch", 32)
    shard = _uint(round_key[2], "shard_index", 16)
    chain_round = _uint(round_key[3], "chain_round_id", 32)
    attempt = _uint(round_key[4], "attempt", 32)
    state["round_key"] = (task_id, epoch, shard, chain_round, attempt)
    context_id = _uint(state.get("context_id"), "context_id", 64)
    genesis_hash = state.get("genesis_hash")
    if not isinstance(genesis_hash, bytes) or len(genesis_hash) != 32:
        raise ThresholdUnmaskRelayStateError("relay genesis_hash must be 32 bytes")

    participants = state.get("participants")
    if (
        not isinstance(participants, list)
        or not 3 <= len(participants) <= MAX_COHORT_SIZE
    ):
        raise ThresholdUnmaskRelayStateError("relay participant roster size is invalid")
    normalized_participants: list[dict[str, Any]] = []
    for index, participant in enumerate(participants, start=1):
        if not isinstance(participant, dict):
            raise ThresholdUnmaskRelayStateError("relay participant is malformed")
        worker_id = _text(participant.get("worker_id"), "participant worker_id")
        holder_id = _uint(participant.get("holder_id"), "holder_id", 8)
        if holder_id != index:
            raise ThresholdUnmaskRelayStateError(
                "relay holder ids must follow canonical cohort order"
            )
        normalized = {"worker_id": worker_id, "holder_id": holder_id}
        for field in ("dh_public_key", "identity_public_key", "relay_public_key"):
            value = participant.get(field)
            if not isinstance(value, bytes) or len(value) != 32:
                raise ThresholdUnmaskRelayStateError(
                    f"relay participant {field} must be 32 bytes"
                )
            if not any(value):
                raise ThresholdUnmaskRelayStateError(
                    f"relay participant {field} must not be all-zero"
                )
            normalized[field] = value
        chain_pubkey = participant.get("chain_pubkey")
        if not isinstance(chain_pubkey, bytes) or len(chain_pubkey) not in (0, 32):
            raise ThresholdUnmaskRelayStateError(
                "relay participant chain_pubkey must be empty or 32 bytes"
            )
        normalized["chain_pubkey"] = chain_pubkey
        key_binding_signature = participant.get("key_binding_signature")
        expected_signature_length = 64 if len(chain_pubkey) == 32 else 0
        if (
            not isinstance(key_binding_signature, bytes)
            or len(key_binding_signature) != expected_signature_length
        ):
            raise ThresholdUnmaskRelayStateError(
                "relay participant key binding signature has an invalid length"
            )
        normalized["key_binding_signature"] = key_binding_signature
        self_mask_commitment = participant.get("self_mask_commitment")
        if (
            not isinstance(self_mask_commitment, bytes)
            or len(self_mask_commitment) != 32
        ):
            raise ThresholdUnmaskRelayStateError(
                "relay participant self-mask commitment must be 32 bytes"
            )
        normalized["self_mask_commitment"] = self_mask_commitment
        normalized_participants.append(normalized)
    worker_ids = [participant["worker_id"] for participant in normalized_participants]
    if worker_ids != sorted(worker_ids) or len(set(worker_ids)) != len(worker_ids):
        raise ThresholdUnmaskRelayStateError(
            "relay participants must be unique and canonically ordered"
        )
    state["participants"] = normalized_participants
    participants_by_id = {
        participant["worker_id"]: participant for participant in normalized_participants
    }
    supplied_by_id = state.get("participants_by_id")
    if supplied_by_id is not None and supplied_by_id != participants_by_id:
        raise ThresholdUnmaskRelayStateError(
            "relay participant index disagrees with the roster"
        )
    state["participants_by_id"] = participants_by_id
    threshold = _uint(state.get("threshold"), "threshold", 8)
    if threshold < 2 or threshold >= len(participants):
        raise ThresholdUnmaskRelayStateError("relay threshold is invalid")
    state["threshold"] = threshold
    cohort_hash = state.get("cohort_hash")
    if not isinstance(cohort_hash, bytes) or len(cohort_hash) != 32:
        raise ThresholdUnmaskRelayStateError("relay cohort_hash must be 32 bytes")
    if not hmac.compare_digest(cohort_hash, _cohort_hash(state)):
        raise ThresholdUnmaskRelayStateError("relay cohort hash mismatch")
    if context_id != _context_id(cohort_hash):
        raise ThresholdUnmaskRelayStateError("relay context id mismatch")
    state["context_id"] = context_id

    envelopes = state.get("envelopes", {})
    if not isinstance(envelopes, dict):
        raise ThresholdUnmaskRelayStateError("relay envelopes must be a mapping")
    normalized_envelopes: dict[tuple[str, str, int], dict[str, Any]] = {}
    transport_context = _transport_context(state)
    for key, record in envelopes.items():
        if not isinstance(key, tuple) or len(key) != 3 or not isinstance(record, dict):
            raise ThresholdUnmaskRelayStateError("relay envelope entry is malformed")
        dealer = _text(key[0], "envelope dealer")
        holder = _text(key[1], "envelope holder")
        kind = _uint(key[2], "envelope secret_kind", 8)
        if (
            dealer == holder
            or dealer not in participants_by_id
            or holder not in participants_by_id
        ):
            raise ThresholdUnmaskRelayStateError(
                "relay envelope participants are invalid"
            )
        if kind not in (1, 2):
            raise ThresholdUnmaskRelayStateError(
                "relay envelope secret kind is invalid"
            )
        expected_fields = {
            "dealer_worker_id",
            "holder_worker_id",
            "holder_id",
            "secret_kind",
            "nonce",
            "ciphertext",
            "envelope_hash",
        }
        if set(record) != expected_fields:
            raise ThresholdUnmaskRelayStateError("relay envelope fields are malformed")
        if record["dealer_worker_id"] != dealer or record["holder_worker_id"] != holder:
            raise ThresholdUnmaskRelayStateError(
                "relay envelope key disagrees with its record"
            )
        holder_number = _uint(record["holder_id"], "envelope holder_id", 8)
        if holder_number != participants_by_id[holder]["holder_id"]:
            raise ThresholdUnmaskRelayStateError("relay envelope holder id mismatch")
        if int(record["secret_kind"]) != kind:
            raise ThresholdUnmaskRelayStateError("relay envelope secret kind mismatch")
        nonce = record["nonce"]
        ciphertext = record["ciphertext"]
        envelope_hash = record["envelope_hash"]
        if not isinstance(nonce, bytes) or len(nonce) != 12:
            raise ThresholdUnmaskRelayStateError("relay envelope nonce is malformed")
        if (
            not isinstance(ciphertext, bytes)
            or not 1 <= len(ciphertext) <= MAX_ENVELOPE_BYTES
        ):
            raise ThresholdUnmaskRelayStateError("relay ciphertext length is invalid")
        if not isinstance(envelope_hash, bytes) or len(envelope_hash) != 32:
            raise ThresholdUnmaskRelayStateError("relay envelope hash is malformed")
        try:
            parsed = envelope_from_relay_bytes(
                ciphertext,
                expected_hash=envelope_hash,
                expected_nonce=nonce,
            )
        except Exception as exc:
            raise ThresholdUnmaskRelayStateError(
                "relay ciphertext is not a valid canonical envelope"
            ) from exc
        expected_kind = (
            SecretKind.PAIRWISE_MASK_KEY if kind == 1 else SecretKind.SELF_MASK_SEED
        )
        if (
            parsed.dealer_id != dealer
            or parsed.holder_id != holder
            or parsed.holder_share_id != holder_number
            or parsed.secret_kind is not expected_kind
            or parsed.threshold != threshold
            or not hmac.compare_digest(
                parsed.context_hash, canonical_context_hash(transport_context)
            )
            or not hmac.compare_digest(
                parsed.cohort_hash, canonical_cohort_hash(transport_context)
            )
            or not hmac.compare_digest(parsed.plan_hash, cohort_hash)
            or not hmac.compare_digest(
                parsed.dealer_relay_public_key,
                participants_by_id[dealer]["relay_public_key"],
            )
            or not hmac.compare_digest(
                parsed.holder_relay_public_key,
                participants_by_id[holder]["relay_public_key"],
            )
        ):
            raise ThresholdUnmaskRelayStateError(
                "relay canonical envelope disagrees with the frozen context"
            )
        normalized_envelopes[(dealer, holder, kind)] = {
            "dealer_worker_id": dealer,
            "holder_worker_id": holder,
            "holder_id": holder_number,
            "secret_kind": kind,
            "nonce": nonce,
            "ciphertext": ciphertext,
            "envelope_hash": envelope_hash,
        }
    state["envelopes"] = normalized_envelopes

    persisted = state.get("persisted")
    if not isinstance(persisted, dict) or set(persisted) != set(participants_by_id):
        raise ThresholdUnmaskRelayStateError(
            "relay persisted-ACK roster must equal the frozen cohort"
        )
    normalized_persisted: dict[str, set[bytes]] = {}
    for holder, hashes in persisted.items():
        if not isinstance(hashes, set):
            raise ThresholdUnmaskRelayStateError("relay ACK set is malformed")
        expected_inbox = {
            record["envelope_hash"]
            for (
                _dealer,
                envelope_holder,
                _kind,
            ), record in normalized_envelopes.items()
            if envelope_holder == holder
        }
        if any(not isinstance(value, bytes) or len(value) != 32 for value in hashes):
            raise ThresholdUnmaskRelayStateError("relay ACK hash is malformed")
        if not hashes <= expected_inbox:
            raise ThresholdUnmaskRelayStateError(
                "relay ACK references a foreign envelope"
            )
        normalized_persisted[holder] = set(hashes)
    state["persisted"] = normalized_persisted

    plan = state.get("plan")
    if plan is not None:
        if not isinstance(plan, dict) or set(plan) != {
            "survivors",
            "dropped",
            "finality_reference",
            "plan_hash",
            "release_chain_round_id",
            "release_attempt",
        }:
            raise ThresholdUnmaskRelayStateError("relay release plan is malformed")
        survivors = plan["survivors"]
        dropped = plan["dropped"]
        if not isinstance(survivors, set) or not isinstance(dropped, set):
            raise ThresholdUnmaskRelayStateError(
                "relay release plan sets are malformed"
            )
        cohort = set(participants_by_id)
        if survivors & dropped or survivors | dropped != cohort or not survivors:
            raise ThresholdUnmaskRelayStateError(
                "relay release plan does not partition the cohort"
            )
        required_survivors = minimum_release_survivors(len(cohort), threshold)
        if len(survivors) < required_survivors:
            raise ThresholdUnmaskRelayStateError(
                "relay release plan cannot tolerate one post-plan survivor outage"
            )
        finality = plan["finality_reference"]
        plan_digest = plan["plan_hash"]
        release_chain_round_id = _uint(
            plan["release_chain_round_id"], "plan release_chain_round_id", 32
        )
        release_attempt = _uint(
            plan["release_attempt"], "plan release_attempt", 32
        )
        if not isinstance(finality, bytes) or len(finality) != 32:
            raise ThresholdUnmaskRelayStateError(
                "relay finality reference is malformed"
            )
        if not isinstance(plan_digest, bytes) or len(plan_digest) != 32:
            raise ThresholdUnmaskRelayStateError("relay plan hash is malformed")
        if not hmac.compare_digest(
            plan_digest,
            _plan_hash(
                state,
                survivors,
                dropped,
                finality,
                release_chain_round_id,
                release_attempt,
            ),
        ):
            raise ThresholdUnmaskRelayStateError("relay plan hash mismatch")
        state["plan"] = {
            "survivors": set(survivors),
            "dropped": set(dropped),
            "finality_reference": finality,
            "plan_hash": plan_digest,
            "release_chain_round_id": release_chain_round_id,
            "release_attempt": release_attempt,
        }
        required_envelopes = {
            (dealer, holder, kind)
            for dealer in participants_by_id
            for holder in participants_by_id
            if dealer != holder
            for kind in (1, 2)
        }
        if set(normalized_envelopes) != required_envelopes:
            raise ThresholdUnmaskRelayStateError(
                "relay release plan exists before the full envelope barrier"
            )
        if any(
            normalized_persisted[holder]
            != {
                record["envelope_hash"]
                for (
                    _dealer,
                    envelope_holder,
                    _kind,
                ), record in normalized_envelopes.items()
                if envelope_holder == holder
            }
            for holder in participants_by_id
        ):
            raise ThresholdUnmaskRelayStateError(
                "relay release plan exists before the durable ACK barrier"
            )

    reveals = state.get("reveals", {})
    direct = state.get("direct_self_seeds", {})
    recovered_pairwise = state.get("recovered_pairwise", {})
    recovered_self = state.get("recovered_self", {})
    if not all(
        isinstance(value, dict)
        for value in (reveals, direct, recovered_pairwise, recovered_self)
    ):
        raise ThresholdUnmaskRelayStateError("relay reveal/recovery maps are malformed")
    if plan is None and any((reveals, direct, recovered_pairwise, recovered_self)):
        raise ThresholdUnmaskRelayStateError(
            "relay secrets exist without an immutable release plan"
        )

    normalized_reveals: dict[tuple[str, int, int], dict[str, Any]] = {}
    for key, record in reveals.items():
        if not isinstance(key, tuple) or len(key) != 3 or not isinstance(record, dict):
            raise ThresholdUnmaskRelayStateError("relay reveal entry is malformed")
        dealer = _text(key[0], "reveal dealer")
        kind = _uint(key[1], "reveal secret_kind", 8)
        holder_number = _uint(key[2], "reveal holder_id", 8)
        if dealer not in participants_by_id or kind not in (1, 2):
            raise ThresholdUnmaskRelayStateError("relay reveal key is invalid")
        if plan is not None:
            expected_kind = 1 if dealer in plan["dropped"] else 2
            if kind != expected_kind:
                raise ThresholdUnmaskRelayStateError(
                    "relay reveal is not authorized by the immutable plan"
                )
        if set(record) != {"holder", "share", "signature", "envelope_hash"}:
            raise ThresholdUnmaskRelayStateError("relay reveal fields are malformed")
        holder = record["holder"]
        if not isinstance(holder, dict) or set(holder) != {
            "worker_id",
            "account",
            "holder_id",
        }:
            raise ThresholdUnmaskRelayStateError("relay reveal holder is malformed")
        holder_worker = _text(holder["worker_id"], "reveal holder worker_id")
        if holder_worker not in participants_by_id:
            raise ThresholdUnmaskRelayStateError(
                "relay reveal holder is outside the cohort"
            )
        if plan is not None and holder_worker not in plan["survivors"]:
            raise ThresholdUnmaskRelayStateError(
                "relay reveal holder is not a survivor"
            )
        if holder_number != participants_by_id[holder_worker]["holder_id"]:
            raise ThresholdUnmaskRelayStateError("relay reveal holder id mismatch")
        if holder["holder_id"] != holder_number or holder["account"] != _account32(
            participants_by_id[holder_worker]["chain_pubkey"]
        ):
            raise ThresholdUnmaskRelayStateError("relay reveal holder binding mismatch")
        share = record["share"]
        signature = record["signature"]
        envelope_hash = record["envelope_hash"]
        if not isinstance(share, bytes) or len(share) != 32:
            raise ThresholdUnmaskRelayStateError("relay revealed share is malformed")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise ThresholdUnmaskRelayStateError("relay dealer signature is malformed")
        if not isinstance(envelope_hash, bytes) or len(envelope_hash) != 32:
            raise ThresholdUnmaskRelayStateError(
                "relay reveal envelope hash is malformed"
            )
        envelope = normalized_envelopes.get((dealer, holder_worker, kind))
        if envelope is None or envelope["envelope_hash"] != envelope_hash:
            raise ThresholdUnmaskRelayStateError(
                "relay reveal is not bound to its distributed envelope"
            )
        if envelope_hash not in normalized_persisted[holder_worker]:
            raise ThresholdUnmaskRelayStateError(
                "relay reveal envelope lacks a durable holder ACK"
            )
        normalized_reveals[(dealer, kind, holder_number)] = {
            "holder": {
                "worker_id": holder_worker,
                "account": bytes(holder["account"]),
                "holder_id": holder_number,
            },
            "share": share,
            "signature": signature,
            "envelope_hash": envelope_hash,
        }
    state["reveals"] = normalized_reveals

    def secret_map(
        values: dict[str, Any],
        *,
        field: str,
        authorized: set[str],
    ) -> dict[str, bytes]:
        if set(values) - authorized:
            raise ThresholdUnmaskRelayStateError(
                f"relay {field} contains an unauthorized dealer"
            )
        normalized: dict[str, bytes] = {}
        for worker_id, secret in values.items():
            _text(worker_id, f"{field} worker_id")
            if not isinstance(secret, bytes) or len(secret) != 32:
                raise ThresholdUnmaskRelayStateError(
                    f"relay {field} secret must be 32 bytes"
                )
            normalized[worker_id] = secret
        return normalized

    survivors = set() if plan is None else set(plan["survivors"])
    dropped = set() if plan is None else set(plan["dropped"])
    normalized_direct = secret_map(
        direct, field="direct self seeds", authorized=survivors
    )
    normalized_pairwise = secret_map(
        recovered_pairwise, field="recovered pairwise keys", authorized=dropped
    )
    normalized_self = secret_map(
        recovered_self, field="recovered self seeds", authorized=survivors
    )
    for worker_id, seed in normalized_self.items():
        expected_commitment = hashlib.sha256(
            _SELF_MASK_COMMITMENT_DOMAIN + seed
        ).digest()
        if not hmac.compare_digest(
            expected_commitment,
            participants_by_id[worker_id]["self_mask_commitment"],
        ):
            raise ThresholdUnmaskRelayStateError(
                "relay recovered self seed does not match its frozen commitment"
            )
    for worker_id, secret in normalized_direct.items():
        if normalized_self.get(worker_id) != secret:
            raise ThresholdUnmaskRelayStateError(
                "relay direct self seed is missing from recovered self seeds"
            )
    for worker_id, private_key in normalized_pairwise.items():
        pairwise_records = sum(
            1
            for dealer, kind, _holder_id in normalized_reveals
            if dealer == worker_id and kind == 1
        )
        if pairwise_records < threshold:
            raise ThresholdUnmaskRelayStateError(
                "relay pairwise key was reconstructed below threshold"
            )
        try:
            public_key = (
                X25519PrivateKey.from_private_bytes(private_key)
                .public_key()
                .public_bytes(Encoding.Raw, PublicFormat.Raw)
            )
        except ValueError as exc:
            raise ThresholdUnmaskRelayStateError(
                "relay reconstructed pairwise key is invalid"
            ) from exc
        if not hmac.compare_digest(
            public_key, participants_by_id[worker_id]["dh_public_key"]
        ):
            raise ThresholdUnmaskRelayStateError(
                "relay reconstructed pairwise key does not match its frozen public key"
            )
    for worker_id in normalized_self:
        if worker_id in normalized_direct:
            continue
        self_records = sum(
            1
            for dealer, kind, _holder_id in normalized_reveals
            if dealer == worker_id and kind == 2
        )
        if self_records < threshold:
            raise ThresholdUnmaskRelayStateError(
                "relay self seed was reconstructed below threshold"
            )
    state["direct_self_seeds"] = normalized_direct
    state["recovered_pairwise"] = normalized_pairwise
    state["recovered_self"] = normalized_self
    complete = state.get("recovery_complete", False)
    if not isinstance(complete, bool):
        raise ThresholdUnmaskRelayStateError(
            "relay recovery completion marker must be a boolean"
        )
    expected_complete = bool(plan is not None) and (
        set(normalized_pairwise) == dropped and set(normalized_self) == survivors
    )
    if complete != expected_complete:
        raise ThresholdUnmaskRelayStateError(
            "relay recovery completion marker disagrees with recovered secrets"
        )
    state["recovery_complete"] = complete
    return state


def _encode_context(raw_state: Mapping[str, Any]) -> dict[str, Any]:
    # Copy the security fields so validation never mutates live service state.
    state = {
        "round_key": tuple(raw_state["round_key"]),
        "context_id": raw_state["context_id"],
        "genesis_hash": bytes(raw_state["genesis_hash"]),
        "participants": [dict(item) for item in raw_state["participants"]],
        "participants_by_id": {
            worker_id: dict(item)
            for worker_id, item in raw_state["participants_by_id"].items()
        },
        "threshold": raw_state["threshold"],
        "cohort_hash": bytes(raw_state["cohort_hash"]),
        "envelopes": {
            tuple(key): dict(record)
            for key, record in raw_state.get("envelopes", {}).items()
        },
        "persisted": {
            worker_id: set(hashes)
            for worker_id, hashes in raw_state.get("persisted", {}).items()
        },
        "plan": None,
        "reveals": {
            tuple(key): {
                **dict(record),
                "holder": dict(record["holder"]),
            }
            for key, record in raw_state.get("reveals", {}).items()
        },
        "direct_self_seeds": dict(raw_state.get("direct_self_seeds", {})),
        "recovered_pairwise": dict(raw_state.get("recovered_pairwise", {})),
        "recovered_self": dict(raw_state.get("recovered_self", {})),
        "recovery_complete": raw_state.get("recovery_complete", False),
    }
    if raw_state.get("plan") is not None:
        plan = raw_state["plan"]
        state["plan"] = {
            "survivors": set(plan["survivors"]),
            "dropped": set(plan["dropped"]),
            "finality_reference": bytes(plan["finality_reference"]),
            "plan_hash": bytes(plan["plan_hash"]),
            "release_chain_round_id": int(plan["release_chain_round_id"]),
            "release_attempt": int(plan["release_attempt"]),
        }
    _validate_runtime_context(state)
    task_id, epoch, shard, chain_round, attempt = state["round_key"]
    encoded_envelopes = []
    for key, record in sorted(state["envelopes"].items()):
        encoded_envelopes.append(
            {
                "dealer_worker_id": key[0],
                "holder_worker_id": key[1],
                "holder_id": record["holder_id"],
                "secret_kind": key[2],
                "nonce": _b64(record["nonce"]),
                "ciphertext": _b64(record["ciphertext"]),
                "envelope_hash": _b64(record["envelope_hash"]),
            }
        )
    encoded_reveals = []
    for (dealer, kind, holder_id), record in sorted(state["reveals"].items()):
        encoded_reveals.append(
            {
                "dealer_worker_id": dealer,
                "secret_kind": kind,
                "holder_id": holder_id,
                "holder_worker_id": record["holder"]["worker_id"],
                "holder_account": _b64(record["holder"]["account"]),
                "share": _b64(record["share"]),
                "signature": _b64(record["signature"]),
                "envelope_hash": _b64(record["envelope_hash"]),
            }
        )
    plan = state["plan"]
    return {
        "round": {
            "task_id": task_id,
            "epoch": epoch,
            "shard_index": shard,
            "chain_round_id": chain_round,
            "attempt": attempt,
        },
        "context_id": state["context_id"],
        "genesis_hash": _b64(state["genesis_hash"]),
        "participants": [
            {
                "worker_id": participant["worker_id"],
                "holder_id": participant["holder_id"],
                "dh_public_key": _b64(participant["dh_public_key"]),
                "identity_public_key": _b64(participant["identity_public_key"]),
                "relay_public_key": _b64(participant["relay_public_key"]),
                "chain_pubkey": _b64(participant["chain_pubkey"]),
                "key_binding_signature": _b64(participant["key_binding_signature"]),
                "self_mask_commitment": _b64(participant["self_mask_commitment"]),
            }
            for participant in state["participants"]
        ],
        "threshold": state["threshold"],
        "cohort_hash": _b64(state["cohort_hash"]),
        "envelopes": encoded_envelopes,
        "persisted": [
            {
                "worker_id": worker_id,
                "envelope_hashes": sorted(_b64(value) for value in hashes),
            }
            for worker_id, hashes in sorted(state["persisted"].items())
        ],
        "plan": None
        if plan is None
        else {
            "survivors": sorted(plan["survivors"]),
            "dropped": sorted(plan["dropped"]),
            "finality_reference": _b64(plan["finality_reference"]),
            "plan_hash": _b64(plan["plan_hash"]),
            "release_chain_round_id": int(plan["release_chain_round_id"]),
            "release_attempt": int(plan["release_attempt"]),
        },
        "reveals": encoded_reveals,
        "direct_self_seeds": {
            worker_id: _b64(value)
            for worker_id, value in sorted(state["direct_self_seeds"].items())
        },
        "recovered_pairwise": {
            worker_id: _b64(value)
            for worker_id, value in sorted(state["recovered_pairwise"].items())
        },
        "recovered_self": {
            worker_id: _b64(value)
            for worker_id, value in sorted(state["recovered_self"].items())
        },
        "recovery_complete": state["recovery_complete"],
    }


def _decode_context(encoded: Any) -> dict[str, Any]:
    expected = {
        "round",
        "context_id",
        "genesis_hash",
        "participants",
        "threshold",
        "cohort_hash",
        "envelopes",
        "persisted",
        "plan",
        "reveals",
        "direct_self_seeds",
        "recovered_pairwise",
        "recovered_self",
        "recovery_complete",
    }
    if not isinstance(encoded, dict) or set(encoded) != expected:
        raise ThresholdUnmaskRelayStateError("encoded relay context is malformed")
    round_data = encoded["round"]
    if not isinstance(round_data, dict) or set(round_data) != {
        "task_id",
        "epoch",
        "shard_index",
        "chain_round_id",
        "attempt",
    }:
        raise ThresholdUnmaskRelayStateError("encoded relay round is malformed")
    encoded_participants = encoded["participants"]
    if not isinstance(encoded_participants, list):
        raise ThresholdUnmaskRelayStateError("encoded relay participants are malformed")
    participants = []
    for participant in encoded_participants:
        if not isinstance(participant, dict) or set(participant) != {
            "worker_id",
            "holder_id",
            "dh_public_key",
            "identity_public_key",
            "relay_public_key",
            "chain_pubkey",
            "key_binding_signature",
            "self_mask_commitment",
        }:
            raise ThresholdUnmaskRelayStateError(
                "encoded relay participant is malformed"
            )
        participants.append(
            {
                "worker_id": participant["worker_id"],
                "holder_id": participant["holder_id"],
                "dh_public_key": _unb64(
                    participant["dh_public_key"], "participant dh key", length=32
                ),
                "identity_public_key": _unb64(
                    participant["identity_public_key"],
                    "participant identity key",
                    length=32,
                ),
                "relay_public_key": _unb64(
                    participant["relay_public_key"],
                    "participant relay key",
                    length=32,
                ),
                "chain_pubkey": _unb64(
                    participant["chain_pubkey"], "participant chain key"
                ),
                "key_binding_signature": _unb64(
                    participant["key_binding_signature"],
                    "participant key binding signature",
                ),
                "self_mask_commitment": _unb64(
                    participant["self_mask_commitment"],
                    "participant self-mask commitment",
                    length=32,
                ),
            }
        )
    participants_by_id = {item["worker_id"]: item for item in participants}
    envelopes: dict[tuple[str, str, int], dict[str, Any]] = {}
    if not isinstance(encoded["envelopes"], list):
        raise ThresholdUnmaskRelayStateError("encoded relay envelopes are malformed")
    for envelope in encoded["envelopes"]:
        if not isinstance(envelope, dict) or set(envelope) != {
            "dealer_worker_id",
            "holder_worker_id",
            "holder_id",
            "secret_kind",
            "nonce",
            "ciphertext",
            "envelope_hash",
        }:
            raise ThresholdUnmaskRelayStateError("encoded relay envelope is malformed")
        key = (
            envelope["dealer_worker_id"],
            envelope["holder_worker_id"],
            envelope["secret_kind"],
        )
        if key in envelopes:
            raise ThresholdUnmaskRelayStateError("encoded relay envelope is duplicated")
        envelopes[key] = {
            "dealer_worker_id": envelope["dealer_worker_id"],
            "holder_worker_id": envelope["holder_worker_id"],
            "holder_id": envelope["holder_id"],
            "secret_kind": envelope["secret_kind"],
            "nonce": _unb64(envelope["nonce"], "envelope nonce", length=12),
            "ciphertext": _unb64(envelope["ciphertext"], "envelope ciphertext"),
            "envelope_hash": _unb64(
                envelope["envelope_hash"], "envelope hash", length=32
            ),
        }
    persisted: dict[str, set[bytes]] = {}
    if not isinstance(encoded["persisted"], list):
        raise ThresholdUnmaskRelayStateError("encoded relay ACKs are malformed")
    for ack in encoded["persisted"]:
        if not isinstance(ack, dict) or set(ack) != {"worker_id", "envelope_hashes"}:
            raise ThresholdUnmaskRelayStateError("encoded relay ACK entry is malformed")
        worker_id = ack["worker_id"]
        if worker_id in persisted or not isinstance(ack["envelope_hashes"], list):
            raise ThresholdUnmaskRelayStateError(
                "encoded relay ACK entry is duplicated"
            )
        hashes = [
            _unb64(value, "ACK envelope hash", length=32)
            for value in ack["envelope_hashes"]
        ]
        if len(hashes) != len(set(hashes)):
            raise ThresholdUnmaskRelayStateError("encoded relay ACK hash is duplicated")
        persisted[worker_id] = set(hashes)
    plan = encoded["plan"]
    decoded_plan = None
    if plan is not None:
        if not isinstance(plan, dict) or set(plan) != {
            "survivors",
            "dropped",
            "finality_reference",
            "plan_hash",
            "release_chain_round_id",
            "release_attempt",
        }:
            raise ThresholdUnmaskRelayStateError("encoded relay plan is malformed")
        if not isinstance(plan["survivors"], list) or not isinstance(
            plan["dropped"], list
        ):
            raise ThresholdUnmaskRelayStateError(
                "encoded relay plan sets are malformed"
            )
        if len(plan["survivors"]) != len(set(plan["survivors"])) or len(
            plan["dropped"]
        ) != len(set(plan["dropped"])):
            raise ThresholdUnmaskRelayStateError(
                "encoded relay plan member is duplicated"
            )
        decoded_plan = {
            "survivors": set(plan["survivors"]),
            "dropped": set(plan["dropped"]),
            "finality_reference": _unb64(
                plan["finality_reference"], "plan finality reference"
            ),
            "plan_hash": _unb64(plan["plan_hash"], "plan hash", length=32),
            "release_chain_round_id": plan["release_chain_round_id"],
            "release_attempt": plan["release_attempt"],
        }
    reveals: dict[tuple[str, int, int], dict[str, Any]] = {}
    if not isinstance(encoded["reveals"], list):
        raise ThresholdUnmaskRelayStateError("encoded relay reveals are malformed")
    for reveal in encoded["reveals"]:
        if not isinstance(reveal, dict) or set(reveal) != {
            "dealer_worker_id",
            "secret_kind",
            "holder_id",
            "holder_worker_id",
            "holder_account",
            "share",
            "signature",
            "envelope_hash",
        }:
            raise ThresholdUnmaskRelayStateError("encoded relay reveal is malformed")
        key = (
            reveal["dealer_worker_id"],
            reveal["secret_kind"],
            reveal["holder_id"],
        )
        if key in reveals:
            raise ThresholdUnmaskRelayStateError("encoded relay reveal is duplicated")
        reveals[key] = {
            "holder": {
                "worker_id": reveal["holder_worker_id"],
                "account": _unb64(
                    reveal["holder_account"], "reveal holder account", length=32
                ),
                "holder_id": reveal["holder_id"],
            },
            "share": _unb64(reveal["share"], "revealed share", length=32),
            "signature": _unb64(reveal["signature"], "reveal signature", length=64),
            "envelope_hash": _unb64(
                reveal["envelope_hash"], "reveal envelope hash", length=32
            ),
        }

    def decode_secret_map(value: Any, field: str) -> dict[str, bytes]:
        if not isinstance(value, dict):
            raise ThresholdUnmaskRelayStateError(f"encoded {field} is malformed")
        return {
            worker_id: _unb64(secret, field, length=32)
            for worker_id, secret in value.items()
        }

    state = {
        "round_key": (
            round_data["task_id"],
            round_data["epoch"],
            round_data["shard_index"],
            round_data["chain_round_id"],
            round_data["attempt"],
        ),
        "context_id": encoded["context_id"],
        "genesis_hash": _unb64(encoded["genesis_hash"], "genesis hash", length=32),
        "participants": participants,
        "participants_by_id": participants_by_id,
        "threshold": encoded["threshold"],
        "cohort_hash": _unb64(encoded["cohort_hash"], "cohort hash", length=32),
        "envelopes": envelopes,
        "persisted": persisted,
        "plan": decoded_plan,
        "reveals": reveals,
        "direct_self_seeds": decode_secret_map(
            encoded["direct_self_seeds"], "direct self seeds"
        ),
        "recovered_pairwise": decode_secret_map(
            encoded["recovered_pairwise"], "recovered pairwise keys"
        ),
        "recovered_self": decode_secret_map(
            encoded["recovered_self"], "recovered self seeds"
        ),
        "recovery_complete": encoded["recovery_complete"],
    }
    return _validate_runtime_context(state)


class ThresholdUnmaskRelayStateStore:
    """Atomic single-writer restart state for the aggregator relay."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        max_bytes: int = DEFAULT_MAX_RELAY_STATE_BYTES,
    ) -> None:
        raw = os.fspath(path)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("threshold-unmask relay state path must not be empty")
        self.path = Path(raw).absolute()
        self.directory = self.path.parent
        self.lock_path = self.directory / f".{self.path.name}.lock"
        self.max_bytes = int(max_bytes)
        if self.max_bytes <= 0:
            raise ValueError("threshold-unmask relay state max_bytes must be positive")
        if os.path.lexists(self.directory):
            if self.directory.is_symlink():
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state directory must not be a symlink"
                )
        else:
            try:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=False)
            except OSError as exc:
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state directory could not be created"
                ) from exc
        self._thread_lock = threading.RLock()
        self._loaded = False
        self._generation = 0
        self._payload_hash = b""
        self._validate_directory()
        if os.path.lexists(self.path):
            self._validate_file(self.path)

    def load_or_initialize(self) -> ThresholdUnmaskRelaySnapshot:
        with self._exclusive():
            if not os.path.lexists(self.path):
                document = self._document(generation=0, contexts=[])
                self._write_document(document, validate=False)
            document, snapshot = self._read_document_with_snapshot()
            self._loaded = True
            self._generation = snapshot.generation
            self._payload_hash = self._contexts_hash(document["contexts"])
            return snapshot

    def save(self, contexts: Mapping[int, Mapping[str, Any]]) -> bool:
        if not self._loaded:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state must be loaded before saving"
            )
        if not isinstance(contexts, Mapping) or len(contexts) > MAX_CONTEXTS:
            raise ThresholdUnmaskRelayStateError(
                "relay context table exceeds its limit"
            )
        encoded_contexts = []
        seen_rounds: set[tuple[int, int, int, int, int]] = set()
        seen_contributions: set[tuple[int, int, int]] = set()
        for supplied_context_id, state in sorted(contexts.items()):
            encoded = _encode_context(state)
            if int(supplied_context_id) != int(encoded["context_id"]):
                raise ThresholdUnmaskRelayStateError(
                    "relay context table key disagrees with the frozen context"
                )
            round_data = encoded["round"]
            round_key = (
                round_data["task_id"],
                round_data["epoch"],
                round_data["shard_index"],
                round_data["chain_round_id"],
                round_data["attempt"],
            )
            if round_key in seen_rounds:
                raise ThresholdUnmaskRelayStateError(
                    "relay round context is duplicated"
                )
            seen_rounds.add(round_key)
            contribution_key = tuple(int(value) for value in round_key[:3])
            if contribution_key in seen_contributions:
                raise ThresholdUnmaskRelayStateError(
                    "relay contribution context is duplicated"
                )
            seen_contributions.add(contribution_key)
            encoded_contexts.append(encoded)
        encoded_contexts.sort(key=lambda item: item["context_id"])
        payload_hash = self._contexts_hash(encoded_contexts)
        with self._exclusive():
            if not os.path.lexists(self.path):
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state disappeared after startup"
                )
            current = self._read_document()
            if (
                int(current["generation"]) != self._generation
                or self._contexts_hash(current["contexts"]) != self._payload_hash
            ):
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state changed concurrently"
                )
            if hmac.compare_digest(payload_hash, self._payload_hash):
                return False
            generation = self._generation + 1
            document = self._document(
                generation=generation,
                contexts=encoded_contexts,
            )
            self._write_document(document, validate=False)
            self._generation = generation
            self._payload_hash = payload_hash
            return True

    @staticmethod
    def _contexts_hash(contexts: Any) -> bytes:
        return hashlib.sha256(_canonical_json(contexts)).digest()

    @staticmethod
    def _document(*, generation: int, contexts: list[dict[str, Any]]) -> dict[str, Any]:
        payload = {
            "schema": RELAY_STATE_SCHEMA,
            "version": RELAY_STATE_VERSION,
            "generation": generation,
            "contexts": contexts,
        }
        state_hash = hashlib.sha256(
            _STATE_HASH_DOMAIN + _canonical_json(payload)
        ).hexdigest()
        return {**payload, "state_hash": state_hash}

    def _decode_document(self, document: Any) -> ThresholdUnmaskRelaySnapshot:
        expected = {"schema", "version", "generation", "contexts", "state_hash"}
        if not isinstance(document, dict) or set(document) != expected:
            raise ThresholdUnmaskRelayStateError("relay state document is malformed")
        if (
            document["schema"] != RELAY_STATE_SCHEMA
            or document["version"] != RELAY_STATE_VERSION
        ):
            raise ThresholdUnmaskRelayStateError("relay state schema is unsupported")
        generation = _uint(document["generation"], "relay generation", 64)
        contexts = document["contexts"]
        if not isinstance(contexts, list) or len(contexts) > MAX_CONTEXTS:
            raise ThresholdUnmaskRelayStateError(
                "relay state context list is malformed"
            )
        payload = {
            key: document[key]
            for key in ("schema", "version", "generation", "contexts")
        }
        expected_hash = hashlib.sha256(
            _STATE_HASH_DOMAIN + _canonical_json(payload)
        ).hexdigest()
        if not isinstance(document["state_hash"], str) or not hmac.compare_digest(
            document["state_hash"], expected_hash
        ):
            raise ThresholdUnmaskRelayStateError("relay state hash mismatch")
        restored: dict[int, dict[str, Any]] = {}
        rounds: set[tuple[int, int, int, int, int]] = set()
        contributions: set[tuple[int, int, int]] = set()
        for encoded in contexts:
            state = _decode_context(encoded)
            context_id = int(state["context_id"])
            contribution_key = tuple(
                int(value) for value in state["round_key"][:3]
            )
            if (
                context_id in restored
                or state["round_key"] in rounds
                or contribution_key in contributions
            ):
                raise ThresholdUnmaskRelayStateError(
                    "relay state context is duplicated"
                )
            restored[context_id] = state
            rounds.add(state["round_key"])
            contributions.add(contribution_key)
        return ThresholdUnmaskRelaySnapshot(generation=generation, contexts=restored)

    def _read_document_with_snapshot(
        self,
    ) -> tuple[dict[str, Any], ThresholdUnmaskRelaySnapshot]:
        self._validate_directory()
        self._validate_file(self.path)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                encoded = handle.read(self.max_bytes + 1)
        except OSError as exc:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state could not be read"
            ) from exc
        if len(encoded) > self.max_bytes:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state exceeds its byte limit"
            )
        try:
            document = json.loads(encoded.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state is corrupt"
            ) from exc
        if _canonical_json(document) != encoded:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state is not canonical JSON"
            )
        # Validate the hash and every nested context before returning a live
        # document to generation/concurrency checks.
        snapshot = self._decode_document(document)
        return document, snapshot

    def _read_document(self) -> dict[str, Any]:
        document, _snapshot = self._read_document_with_snapshot()
        return document

    def _write_document(
        self, document: dict[str, Any], *, validate: bool = True
    ) -> None:
        if validate:
            self._decode_document(document)
        encoded = _canonical_json(document)
        if len(encoded) > self.max_bytes:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state exceeds its byte limit"
            )
        self._validate_directory()
        if os.path.lexists(self.path):
            self._validate_file(self.path)
        descriptor = -1
        temporary_name: str | None = None
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                dir=self.directory,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
            )
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                written = handle.write(encoded)
                if written != len(encoded):
                    raise OSError("short threshold-unmask relay state write")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, self.path)
            temporary_name = None
            if os.name == "posix":
                os.chmod(self.path, 0o600)
            self._validate_file(self.path)
            self._fsync_directory()
        except ThresholdUnmaskRelayStateError:
            raise
        except OSError as exc:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state could not be saved"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name)
                except FileNotFoundError:
                    pass

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        with self._thread_lock:
            self._validate_directory()
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = -1
            try:
                descriptor = os.open(self.lock_path, flags, 0o600)
                if hasattr(os, "fchmod"):
                    os.fchmod(descriptor, 0o600)
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode):
                    raise ThresholdUnmaskRelayStateError(
                        "threshold-unmask relay lock must be a regular file"
                    )
                if fcntl is not None:
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                yield
            except ThresholdUnmaskRelayStateError:
                raise
            except OSError as exc:
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state lock is unavailable"
                ) from exc
            finally:
                if descriptor >= 0:
                    if fcntl is not None:
                        try:
                            fcntl.flock(descriptor, fcntl.LOCK_UN)
                        except OSError:
                            pass
                    os.close(descriptor)

    def _validate_directory(self) -> None:
        if self.directory.is_symlink():
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state directory must not be a symlink"
            )
        try:
            info = self.directory.stat()
        except OSError as exc:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state directory is unavailable"
            ) from exc
        if not stat.S_ISDIR(info.st_mode):
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state parent must be a directory"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state directory must have mode 0700"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state directory must be aggregator-owned"
                )

    @staticmethod
    def _validate_file(path: Path) -> None:
        if path.is_symlink():
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state file must not be a symlink"
            )
        try:
            info = path.stat()
        except OSError as exc:
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state file is unavailable"
            ) from exc
        if not stat.S_ISREG(info.st_mode):
            raise ThresholdUnmaskRelayStateError(
                "threshold-unmask relay state file must be regular"
            )
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state file must have mode 0600"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise ThresholdUnmaskRelayStateError(
                    "threshold-unmask relay state file must be aggregator-owned"
                )

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        descriptor = os.open(self.directory, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


__all__ = [
    "DEFAULT_MAX_RELAY_STATE_BYTES",
    "RELAY_STATE_SCHEMA",
    "RELAY_STATE_VERSION",
    "ThresholdUnmaskRelaySnapshot",
    "ThresholdUnmaskRelayStateError",
    "ThresholdUnmaskRelayStateStore",
]

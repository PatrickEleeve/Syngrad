"""Committee-member side of the P1 commit–reveal audit vote.

One instance per verifier. For every audit this account was SAMPLED onto
(`FlPow.AuditCommittees`, drawn from the bonded verifier pool — not from the
block producers), it commits a hidden verdict and later reveals it:

    commit_audit_vote(H(voter ‖ audit_key ‖ passed ‖ score ‖ evidence ‖ nonce))
    reveal_audit_vote(passed, score, evidence_hash, nonce)

Why commit–reveal at all: the plaintext path let a later voter read an
earlier one's verdict off-chain and copy it, so the ceil(2c/3) threshold
assumed an independence it did not have.

Two properties this module exists to get right, both of which the naive
implementation gets wrong and both of which SLASH AN HONEST WORKER when
wrong:

* **Never `consume` the reveal.** `AuditRevealStore.consume` unlinks. With a
  committee of seven, the first poller deletes the mailbox entry and the
  other six see nothing and vote FAIL — six spurious failures clear the
  threshold. This module uses `peek`.
* **Never commit early.** A worker publishes its reveal only after seeing
  itself in `PendingAudits`, so "no reveal yet" is the NORMAL state for the
  first blocks of an audit. Committing FAIL then is irrevocable — that is
  precisely what a commitment is. This module withholds its commitment
  until the reveal arrives or the grace window expires.

Import policy: standard library + the dependency-light `audit_transport`
sibling only, so this unit-tests without substrate-interface. The chain
client is injected.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .transcript_audit import AuditVerdict, evidence_hash

__all__ = [
    "AuditCommitteeVoter",
    "AuditVoteStateError",
    "DpEnvelopeEvaluator",
    "PendingVote",
    "audit_key",
    "challenge_key",
    "vote_commitment",
]

_MAX_AUDIT_VOTE_STATE_BYTES = 2 * 1024 * 1024


class AuditVoteStateError(RuntimeError):
    """Durable verifier vote state is missing, corrupt, or unsafe."""


def _normalize_error_token(exc: BaseException) -> str:
    """Fold pallet/RPC error text into a compact alphanumeric token."""
    return "".join(
        character for character in str(exc).casefold() if character.isalnum()
    )


#: Mirrors `flchain_fl_pow::audit_key` (blake2b-256 over a SCALE-ish tuple).
AUDIT_KEY_DOMAIN = b"FLCHAIN-AUDIT-KEY-V1"
CHALLENGE_KEY_DOMAIN = b"FLCHAIN-AUDIT-CHALLENGE-V1"
#: Mirrors `flchain_fl_pow::audit_vote_commitment`.
VOTE_COMMIT_DOMAIN = b"FLCHAIN-AUDIT-VOTE-COMMIT-V2"
#: Evidence domains are off-chain hashes committed by the voter. They keep a
#: DP-envelope failure distinct from a PoTT finding and bind a combined
#: verdict to the exact two component outcomes.
DP_EVIDENCE_DOMAIN = b"FLCHAIN-DP-AUDIT-EVIDENCE-V1\x00"
COMBINED_EVIDENCE_DOMAIN = b"FLCHAIN-COMBINED-AUDIT-EVIDENCE-V1\x00"


def _component_evidence(domain: bytes, policy_id: int, reason: str) -> bytes:
    payload = (
        bytes(domain) + _u32(policy_id) + str(reason).encode("utf-8", errors="replace")
    )
    return hashlib.blake2b(payload, digest_size=32).digest()


def _combined_evidence(
    policy_id: int,
    first: tuple[bool, int, bytes | None, AuditVerdict, int],
    second: tuple[bool, int, bytes | None, AuditVerdict, int],
) -> bytes:
    payload = bytearray(COMBINED_EVIDENCE_DOMAIN)
    payload.extend(_u32(policy_id))
    for result in (first, second):
        verdict = result[3].value.encode("ascii")
        evidence = bytes(result[2]) if result[2] is not None else b""
        payload.extend(len(verdict).to_bytes(1, "little"))
        payload.extend(verdict)
        payload.extend(len(evidence).to_bytes(1, "little"))
        payload.extend(evidence)
    return hashlib.blake2b(bytes(payload), digest_size=32).digest()


def _u32(value: int) -> bytes:
    return int(value).to_bytes(4, "little", signed=False)


def _u64(value: int) -> bytes:
    return int(value).to_bytes(8, "little", signed=False)


def _u16(value: int) -> bytes:
    return int(value).to_bytes(2, "little", signed=False)


def _scale_bytes(value: bytes) -> bytes:
    """SCALE encode a byte slice (compact length + raw bytes)."""
    raw = bytes(value)
    length = len(raw)
    if length < 1 << 6:
        prefix = bytes([length << 2])
    elif length < 1 << 14:
        prefix = ((length << 2) | 1).to_bytes(2, "little")
    elif length < 1 << 30:
        prefix = ((length << 2) | 2).to_bytes(4, "little")
    else:
        raise ValueError("SCALE byte sequence is too large")
    return prefix + raw


def audit_key(
    task_id: int, worker_pubkey: bytes, epoch: int, shard_index: int
) -> bytes:
    """The chain's identifier for one audit (see `fl-pow::audit_key`)."""
    worker = bytes(worker_pubkey)
    if len(worker) != 32:
        raise ValueError("worker_pubkey must be exactly 32 bytes")
    # Exact SCALE encoding of Rust's
    # `(domain.as_slice(), task_id, AccountId32, epoch, shard_index)`.
    payload = (
        _scale_bytes(AUDIT_KEY_DOMAIN)
        + _u64(task_id)
        + worker
        + _u32(epoch)
        + _u16(shard_index)
    )
    # Rust currently calls `.encode().using_encoded(blake2_256)`: the tuple
    # becomes a SCALE `Vec<u8>` and is SCALE-encoded once more for hashing.
    # Preserve that public byte contract exactly (the golden vector below
    # prevents either language from silently "simplifying" one layer).
    return hashlib.blake2b(_scale_bytes(payload), digest_size=32).digest()


def challenge_key(base_audit_key: bytes) -> bytes:
    """The chain's isolated vote key for a second-opinion committee."""
    base = bytes(base_audit_key)
    if len(base) != 32:
        raise ValueError("base audit key must be exactly 32 bytes")
    payload = _scale_bytes(CHALLENGE_KEY_DOMAIN) + base
    # Mirrors Rust's `(domain.as_slice(), audit).encode().using_encoded(...)`.
    return hashlib.blake2b(_scale_bytes(payload), digest_size=32).digest()


def vote_commitment(
    voter_pubkey: bytes,
    key: bytes,
    policy_id: int,
    passed: bool,
    audit_score_bps: int,
    evidence_hash: bytes | None,
    nonce: bytes,
) -> bytes:
    """The value committed on-chain before the verdict is revealed."""
    voter = bytes(voter_pubkey)
    audit = bytes(key)
    nonce_bytes = bytes(nonce)
    if len(voter) != 32 or len(audit) != 32 or len(nonce_bytes) != 32:
        raise ValueError("voter, audit key and nonce must each be 32 bytes")
    # Exact SCALE encoding of the Rust tuple in `audit_vote_commitment`.
    payload = (
        _scale_bytes(VOTE_COMMIT_DOMAIN)
        + voter
        + audit
        + _u32(policy_id)
        + (b"\x01" if passed else b"\x00")
        + _u16(audit_score_bps)
        + (b"\x01" + bytes(evidence_hash) if evidence_hash else b"\x00")
        + nonce_bytes
    )
    return hashlib.blake2b(_scale_bytes(payload), digest_size=32).digest()


@dataclass(slots=True)
class PendingVote:
    """A verdict this verifier committed to and still owes a reveal for."""

    task_id: int
    worker: str
    epoch: int
    shard_index: int
    policy_id: int
    passed: bool
    audit_score_bps: int
    evidence_hash: bytes | None
    nonce: bytes
    #: True when this commitment belongs under `challenge_key(base)` and must
    #: use the dedicated public challenge commit/reveal calls.
    challenge: bool = False
    # Challenge vote storage reuses the same challenge key across bounded
    # retries. Persist the attempt so a reopened commit phase can be detected
    # before reveal time and receive a fresh nonce/commitment.
    challenge_attempt: int = 0
    committed_at: int = 0
    # True once the commit extrinsic is actually in (or a deterministic
    # duplicate proved it already was). A vote persisted but not yet
    # committed is re-submitted during the commit phase. If submission became
    # ambiguous, `commit_may_be_on_chain` authorizes a reveal-phase probe with
    # the same nonce; the chain is the only authoritative inclusion source.
    committed: bool = False
    # True after state is durably written immediately BEFORE a commit RPC.
    # A crash or lost response can leave the extrinsic included while
    # `committed` is still false. During the commit phase we safely retry the
    # identical commitment; once reveal opens we must try the original nonce
    # instead of deleting it and risking a missed-reveal slash.
    commit_may_be_on_chain: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "worker": self.worker,
            "epoch": self.epoch,
            "shard_index": self.shard_index,
            "policy_id": self.policy_id,
            "passed": self.passed,
            "audit_score_bps": self.audit_score_bps,
            "evidence_hash": self.evidence_hash.hex() if self.evidence_hash else None,
            "nonce": self.nonce.hex(),
            "challenge": self.challenge,
            "challenge_attempt": self.challenge_attempt,
            "committed_at": self.committed_at,
            "committed": self.committed,
            "commit_may_be_on_chain": self.commit_may_be_on_chain,
        }

    @classmethod
    def from_json(cls, obj: dict[str, Any]) -> PendingVote:
        evidence = obj.get("evidence_hash")
        # Records from the pre-ambiguity schema either predate pre-persistence
        # (`committed` absent => definitely committed) or may have been saved
        # immediately before a commit whose response was lost (`False`). Err
        # toward revealing the latter: an explicit on-chain NotCommitted is
        # safe, whereas deleting a real commitment causes a verifier slash.
        committed = bool(obj["committed"]) if "committed" in obj else True
        return cls(
            task_id=int(obj["task_id"]),
            worker=str(obj["worker"]),
            epoch=int(obj["epoch"]),
            shard_index=int(obj["shard_index"]),
            policy_id=int(obj.get("policy_id", -1)),
            passed=bool(obj["passed"]),
            audit_score_bps=int(obj["audit_score_bps"]),
            evidence_hash=bytes.fromhex(evidence) if evidence else None,
            nonce=bytes.fromhex(obj["nonce"]),
            challenge=bool(obj.get("challenge", False)),
            challenge_attempt=int(obj.get("challenge_attempt", 0)),
            committed_at=int(obj.get("committed_at", 0)),
            # Legacy records omit `committed` and were written only after
            # `commit_audit_vote` succeeded. Default those to True so a
            # rolling upgrade does not re-submit (and then drop on
            # AuditVoteClosed) a vote the chain already has (Codex P1).
            # Newly pre-persisted records always write the key as False.
            committed=committed,
            commit_may_be_on_chain=(
                bool(obj["commit_may_be_on_chain"])
                if "commit_may_be_on_chain" in obj
                else not committed
            ),
        )


@dataclass(frozen=True, slots=True)
class AuditVoteWindow:
    """Normalized spec-33 commit and reveal phase boundaries."""

    commit_deadline: int
    reveal_deadline: int


class DpEnvelopeEvaluator:
    """Tri-state verifier for the DP half of a selected audit reveal.

    The PoTT transcript proves that selected training steps can be replayed,
    but it does not authenticate the separately committed DP seed/sigma. This
    evaluator mirrors the old operator's DP checks without submitting a vote:
    it pins the reveal to the canonical delayed beacon, verifies the worker's
    registered-key VRF proof, and opens the on-chain DP commitment.

    A cryptographic or commitment mismatch is ``FAIL``. Missing chain state,
    an unavailable verifier implementation, or an RPC failure is
    ``INCONCLUSIVE`` so infrastructure never becomes a worker failure.
    """

    def __init__(self, chain: Any) -> None:
        self._chain = chain

    def evaluate(
        self,
        *,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        reveal: Any,
    ) -> tuple[bool, int, bytes | None, AuditVerdict, int]:
        policy_id = self._policy_id(worker, task_id, epoch, shard_index)
        if policy_id is None:
            return self._inconclusive("audit policy snapshot is unavailable")
        if reveal is None:
            return self._inconclusive(
                "authenticated DP reveal is unavailable", policy_id=policy_id
            )

        try:
            commitments = self._chain.list_commitments(int(task_id))
        except Exception:  # noqa: BLE001 - RPC/storage failure is not worker FAIL
            return self._inconclusive(
                "verified commitment storage is unavailable", policy_id=policy_id
            )
        try:
            commitment = next(
                (
                    item
                    for item in (commitments or [])
                    if str(item.get("worker", item.get("worker_id", ""))) == str(worker)
                    and int(item.get("epoch", -1)) == int(epoch)
                    and int(item.get("shard_index", -1)) == int(shard_index)
                ),
                None,
            )
        except (AttributeError, TypeError, ValueError, OverflowError):
            return self._inconclusive(
                "verified commitment storage is malformed", policy_id=policy_id
            )
        if commitment is None:
            # PendingAudits should retain the corresponding verified
            # commitment. An inconsistent/pruned RPC view cannot establish
            # worker misconduct, so abstain.
            return self._inconclusive(
                "matching verified commitment is unavailable", policy_id=policy_id
            )

        try:
            material = {
                name: (
                    reveal[name]
                    if isinstance(reveal, Mapping)
                    else getattr(reveal, name)
                )
                for name in (
                    "dp_noise_seed",
                    "dp_sigma",
                    "local_entropy",
                    "chain_beacon",
                    "beacon_block",
                    "dp_vrf_pre_output",
                    "dp_vrf_proof",
                )
            }
        except (KeyError, TypeError, AttributeError):
            # A reveal reaching this evaluator has already passed worker
            # signature verification. Missing required DP material is
            # therefore an attributable malformed reveal.
            return self._fail("authenticated DP reveal is malformed", policy_id)

        validate_beacon = getattr(self._chain, "validate_dp_noise_beacon", None)
        if not callable(validate_beacon):
            return self._inconclusive(
                "canonical DP beacon verifier is unavailable", policy_id=policy_id
            )
        try:
            submitted_at = int(commitment["submitted_at"])
            beacon_ok = bool(
                validate_beacon(
                    worker,
                    int(material["beacon_block"]),
                    bytes(material["chain_beacon"]),
                    submitted_at,
                )
            )
        except KeyError:
            return self._inconclusive(
                "verified commitment is missing submitted_at", policy_id=policy_id
            )
        except Exception:  # noqa: BLE001 - RPC/finality lookup failure
            return self._inconclusive(
                "canonical DP beacon could not be verified", policy_id=policy_id
            )
        if not beacon_ok:
            return self._fail(
                "DP reveal uses a stale or non-canonical chain beacon", policy_id
            )

        verify_vrf = getattr(self._chain, "verify_dp_vrf", None)
        if not callable(verify_vrf):
            return self._inconclusive(
                "registered-key DP VRF verifier is unavailable", policy_id=policy_id
            )
        try:
            vrf_ok = bool(
                verify_vrf(
                    worker,
                    task_id=int(task_id),
                    epoch=int(epoch),
                    shard_index=int(shard_index),
                    chain_beacon=bytes(material["chain_beacon"]),
                    pre_output=bytes(material["dp_vrf_pre_output"]),
                    proof=bytes(material["dp_vrf_proof"]),
                    expected_output=bytes(material["local_entropy"]),
                )
            )
        except Exception:  # noqa: BLE001 - unavailable crypto/RPC means abstain
            return self._inconclusive(
                "registered-key DP VRF proof could not be verified",
                policy_id=policy_id,
            )
        if not vrf_ok:
            return self._fail(
                "DP reveal has an invalid registered-key VRF proof", policy_id
            )

        try:
            from .dp_audit import audit_dp_attestation
            from .settlement import _as_dp_policy
        except (ImportError, RuntimeError):
            return self._inconclusive(
                "DP attestation verifier is unavailable", policy_id=policy_id
            )

        try:
            raw_commitment = commitment["dp_noise_commitment"]
            if isinstance(raw_commitment, str):
                raw_commitment = raw_commitment.removeprefix("0x")
                bytes.fromhex(raw_commitment)
            else:
                raw_commitment = bytes(raw_commitment)
            dp_sigma_quantized = int(commitment["dp_sigma_quantized"])
            dp_policy = _as_dp_policy(commitment.get("dp_policy"))
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            # Chain commitment schema/RPC decoding failure is infrastructure,
            # never attributable worker misbehavior.
            return self._inconclusive(
                f"verified commitment schema is malformed: {exc}",
                policy_id=policy_id,
            )

        try:
            result = audit_dp_attestation(
                dp_noise_seed=bytes(material["dp_noise_seed"]),
                dp_sigma=float(material["dp_sigma"]),
                dp_noise_commitment=raw_commitment,
                dp_sigma_quantized=dp_sigma_quantized,
                # The runtime already gates the committed quantized sigma
                # against its authoritative minimum/maximum. Here we verify
                # that the revealed float opens that exact committed value.
                min_dp_sigma_quantized=0,
                dp_policy=dp_policy,
                local_entropy=bytes(material["local_entropy"]),
                chain_beacon=bytes(material["chain_beacon"]),
                task_id=int(task_id),
                epoch=int(epoch),
                shard_index=int(shard_index),
            )
        except (TypeError, ValueError, OverflowError) as exc:
            # All chain fields were fetched and decoded cleanly and the
            # envelope was authenticated. An invalid preimage/encoding is
            # attributable to that reveal rather than the transport.
            return self._fail(f"malformed DP attestation: {exc}", policy_id)
        except (ImportError, RuntimeError):
            return self._inconclusive(
                "DP attestation verifier is unavailable", policy_id=policy_id
            )
        if not result.passed:
            return self._fail(result.reason, policy_id)
        return (True, 10_000, None, AuditVerdict.PASS, policy_id)

    def _policy_id(
        self, worker: str, task_id: int, epoch: int, shard_index: int
    ) -> int | None:
        reader = getattr(self._chain, "audit_execution_policy", None)
        if not callable(reader):
            return None
        try:
            policy = reader(task_id, worker, epoch, shard_index)
            policy_id = int((policy or {})["policy_id"])
        except Exception:  # noqa: BLE001 - policy RPC/decoding failure means abstain
            return None
        return policy_id if policy_id >= 0 else None

    @staticmethod
    def _fail(
        reason: str, policy_id: int
    ) -> tuple[bool, int, bytes, AuditVerdict, int]:
        return (
            False,
            0,
            _component_evidence(DP_EVIDENCE_DOMAIN, policy_id, reason),
            AuditVerdict.FAIL,
            policy_id,
        )

    @staticmethod
    def _inconclusive(
        reason: str, *, policy_id: int = -1
    ) -> tuple[bool, int, bytes | None, AuditVerdict, int]:
        evidence = (
            _component_evidence(DP_EVIDENCE_DOMAIN, policy_id, reason)
            if policy_id >= 0
            else None
        )
        return (False, 0, evidence, AuditVerdict.INCONCLUSIVE, policy_id)


class AuditCommitteeVoter:
    """Drives one verifier's commit–reveal participation, one pass at a time.

    ``chain`` provides original and open-challenge work lists, committee and
    deadline reads, and the distinct base/challenge commit-reveal calls;
    ``account_pubkey`` canonicalizes worker, voter, and SS58 committee IDs.

    A committed-but-unrevealed vote is SLASHED on-chain (it is
    indistinguishable from withholding), so pending commitments are persisted
    to disk and replayed after a restart.
    """

    def __init__(
        self,
        chain: Any,
        *,
        account_pubkey: bytes,
        reveal_store: Any = None,
        evaluator: Any = None,
        auditor: Any = None,
        state_path: str | None = None,
        require_persistent_state: bool = False,
        grace_blocks: int = 20,
    ) -> None:
        self._chain = chain
        self._pubkey = bytes(account_pubkey)
        self._reveal_store = reveal_store
        self._evaluator = evaluator
        #: P2b `TranscriptAuditor`. Without it this verifier cannot tell real
        #: training from a well-formed fabrication — see `_evaluate`.
        self._auditor = auditor
        self._grace_blocks = max(0, int(grace_blocks))
        raw_state_path = state_path or os.getenv("FLCHAIN_AUDIT_VOTE_STATE", "")
        if require_persistent_state and not str(raw_state_path).strip():
            raise AuditVoteStateError(
                "production audit voting requires FLCHAIN_AUDIT_VOTE_STATE"
            )
        self._state_path = (
            str(Path(raw_state_path).absolute()) if str(raw_state_path).strip() else ""
        )
        self._pending: dict[str, PendingVote] = {}
        if self._state_path:
            self._prepare_state_directory()
        self._load_state()
        if self._state_path and not os.path.exists(self._state_path):
            # Materialize and fsync the empty journal before the first vote so
            # a later missing file is never confused with a clean first boot.
            self._save_state()

    # -- persistence -----------------------------------------------------

    def _prepare_state_directory(self) -> None:
        path = Path(self._state_path)
        directory = path.parent
        if path.is_symlink() or directory.is_symlink():
            raise AuditVoteStateError("audit vote state path must not use a symlink")
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = directory.stat()
        except OSError as exc:
            raise AuditVoteStateError(
                "audit vote state directory is unavailable"
            ) from exc
        if not stat.S_ISDIR(info.st_mode):
            raise AuditVoteStateError(
                "audit vote state parent must be a directory"
            )
        if os.name == "posix":
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise AuditVoteStateError(
                    "audit vote state directory must be owned by the verifier"
                )
            # The packaged ops directory historically used 0750. Tighten it
            # before any nonce is written; every bundled sidecar uses the same
            # service uid, so owner-only access remains compatible.
            try:
                os.chmod(directory, 0o700)
            except OSError as exc:
                raise AuditVoteStateError(
                    "audit vote state directory cannot be made private"
                ) from exc

    def _validate_state_file(self) -> None:
        path = Path(self._state_path)
        if path.is_symlink():
            raise AuditVoteStateError("audit vote state file must not be a symlink")
        try:
            info = path.stat()
        except OSError as exc:
            raise AuditVoteStateError("audit vote state file is unavailable") from exc
        if not stat.S_ISREG(info.st_mode):
            raise AuditVoteStateError("audit vote state path must be a regular file")
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise AuditVoteStateError(
                    "audit vote state file must be private (0600)"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise AuditVoteStateError(
                    "audit vote state file must be owned by the verifier"
                )

    def _fsync_state_directory(self) -> None:
        if os.name != "posix":
            return
        directory = str(Path(self._state_path).parent)
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        descriptor = os.open(directory, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _load_state(self) -> None:
        if not self._state_path or not os.path.exists(self._state_path):
            return
        self._validate_state_file()
        try:
            with open(self._state_path, "rb") as handle:
                encoded = handle.read(_MAX_AUDIT_VOTE_STATE_BYTES + 1)
            if len(encoded) > _MAX_AUDIT_VOTE_STATE_BYTES:
                raise AuditVoteStateError("audit vote state exceeds the byte limit")
            raw = json.loads(encoded.decode("utf-8"))
        except AuditVoteStateError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            # Silently treating a corrupt journal as empty generates a fresh
            # nonce for an already-on-chain commitment. The reveal then
            # mismatches and the honest verifier is slashed.
            raise AuditVoteStateError("audit vote state could not be read") from exc
        if not isinstance(raw, dict) or set(raw) != {"pending"}:
            raise AuditVoteStateError("audit vote state is malformed")
        pending = raw["pending"]
        if not isinstance(pending, dict):
            raise AuditVoteStateError("audit vote pending state must be a mapping")
        for key_hex, entry in pending.items():
            try:
                key = bytes.fromhex(str(key_hex))
                if len(key) != 32 or not isinstance(entry, dict):
                    raise ValueError("invalid pending vote key or entry")
                vote = PendingVote.from_json(entry)
                # FL protocol v2/testnet reset: a v1 persisted vote did not
                # bind policy_id and cannot be safely re-committed/revealed.
                if (
                    vote.policy_id < 0
                    or not vote.worker
                    or not 0 <= vote.task_id < 2**64
                    or not 0 <= vote.epoch < 2**32
                    or not 0 <= vote.shard_index < 2**16
                    or not 0 <= vote.audit_score_bps <= 10_000
                    or len(vote.nonce) != 32
                    or (
                        vote.evidence_hash is not None
                        and len(vote.evidence_hash) != 32
                    )
                ):
                    raise ValueError("pending vote fields are out of range")
                self._pending[key.hex()] = vote
            except (TypeError, ValueError, OverflowError, KeyError) as exc:
                raise AuditVoteStateError(
                    "audit vote state contains an unsafe pending vote"
                ) from exc

    def _save_state(self) -> None:
        if not self._state_path:
            return
        payload = {
            "pending": {key: vote.to_json() for key, vote in self._pending.items()}
        }
        try:
            encoded = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as exc:
            raise AuditVoteStateError("audit vote state cannot be encoded") from exc
        if len(encoded) > _MAX_AUDIT_VOTE_STATE_BYTES:
            raise AuditVoteStateError("audit vote state exceeds the byte limit")

        self._prepare_state_directory()
        if os.path.exists(self._state_path):
            self._validate_state_file()
        descriptor, temporary_name = tempfile.mkstemp(
            dir=Path(self._state_path).parent,
            prefix=".audit-votes-",
            suffix=".tmp",
        )
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, self._state_path)
            if os.name == "posix":
                os.chmod(self._state_path, 0o600)
            # fsyncing only the file does not make the rename durable. A host
            # power loss after the commit RPC could otherwise erase the nonce
            # journal and expose this verifier to MissedRevealSlashBps.
            self._fsync_state_directory()
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass

    # -- the pass --------------------------------------------------------

    def run_once(self, task_id: int) -> list[dict[str, Any]]:
        """One idempotent pass over original and challenge committee work."""
        events: list[dict[str, Any]] = []
        now = int(self._chain.get_block_number())
        first_error: Exception | None = None

        base_loaded = False
        work: list[tuple[dict[str, Any], bool]] = []
        try:
            work.extend(
                (dict(entry), False)
                for entry in self._chain.list_pending_audits(task_id)
            )
            base_loaded = True
        except AuditVoteStateError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate list failure from challenges
            first_error = exc

        challenges_loaded = False
        challenge_reader = getattr(self._chain, "list_open_audit_challenges", None)
        if callable(challenge_reader):
            try:
                work.extend(
                    (dict(entry), True) for entry in challenge_reader(task_id)
                )
                challenges_loaded = True
            except AuditVoteStateError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate challenge list failure
                if first_error is None:
                    first_error = exc

        resolved_work: list[
            tuple[dict[str, Any], bool, str, int, int, bytes, bytes, str]
        ] = []
        live_keys: set[str] = set()
        for entry, is_challenge in work:
            worker = str(entry.get("worker", ""))
            epoch = int(entry.get("epoch", 0))
            shard_index = int(entry.get("shard_index", 0))
            worker_pubkey = self._worker_pubkey(worker)
            if worker_pubkey is None:
                # MED-6: cannot resolve the canonical pubkey — skip with a
                # warning rather than guess an encoding that derives the
                # wrong audit_key.
                events.append(
                    {
                        "event": "audit_vote_skipped",
                        "audit_key": None,
                        "worker": worker,
                        "reason": "cannot_resolve_worker_pubkey",
                    }
                )
                continue
            base_key = audit_key(task_id, worker_pubkey, epoch, shard_index)
            key = challenge_key(base_key) if is_challenge else base_key
            key_hex = key.hex()
            live_keys.add(key_hex)
            resolved_work.append(
                (
                    entry,
                    is_challenge,
                    worker,
                    epoch,
                    shard_index,
                    base_key,
                    key,
                    key_hex,
                )
            )

        # Process already-pending commitments/reveals BEFORE evaluating new
        # audits so urgent reveals are never starved behind slow evaluations or
        # transient RPC faults on unrelated audits.
        resolved_work.sort(key=lambda item: (0 if item[7] in self._pending else 1))

        for (
            _entry,
            is_challenge,
            worker,
            epoch,
            shard_index,
            base_key,
            key,
            key_hex,
        ) in resolved_work:
            try:
                # Only vote on committees we were actually sampled onto.
                committee = self._chain.audit_committee(key) or []
                if not committee:
                    events.append(
                        {
                            "event": "audit_vote_abstained",
                            "audit_key": key_hex,
                            "challenge": is_challenge,
                            "worker": worker,
                            "reason": "audit_committee_unavailable",
                        }
                    )
                    continue
                if not self._committee_contains_me(committee):
                    continue

                window, window_error = self._vote_window(key)
                if window is None:
                    events.append(
                        {
                            "event": "audit_vote_abstained",
                            "audit_key": key_hex,
                            "challenge": is_challenge,
                            "worker": worker,
                            "reason": window_error,
                        }
                    )
                    continue

                pending = self._pending.get(key_hex)
                if is_challenge:
                    challenge_attempt, attempt_error = self._challenge_attempt(base_key)
                    if challenge_attempt is None:
                        # The attempt counter keys the pre-counter-state adoption
                        # and the nonce rotation below. Using a fabricated 0 for
                        # "unreadable" could rotate a live nonce or bind a commit
                        # to the wrong attempt, so an unknown attempt abstains
                        # the whole entry; the durable pending vote survives for
                        # the next pass.
                        events.append(
                            {
                                "event": "audit_vote_abstained",
                                "audit_key": key_hex,
                                "challenge": True,
                                "worker": worker,
                                "reason": attempt_error,
                            }
                        )
                        continue
                else:
                    challenge_attempt = 0
                if (
                    pending is not None
                    and pending.challenge
                    and pending.challenge_attempt == 0
                    and challenge_attempt == 1
                ):
                    # State written before the attempt counter was persisted can
                    # only be adopted unambiguously for the first live attempt.
                    # Preserve its already-committed nonce instead of rotating it
                    # and falsely treating DuplicateAuditVote as the new commit.
                    pending.challenge_attempt = challenge_attempt
                    self._pending[key_hex] = pending
                    self._save_state()
                if (
                    pending is not None
                    and pending.challenge
                    and pending.challenge_attempt > 0
                    and challenge_attempt > max(0, pending.challenge_attempt)
                    and now < window.commit_deadline
                ):
                    # A reopened challenge reuses the key after clearing its old
                    # commits. Rotate the now-public nonce before recommitting in
                    # the new attempt's commit phase.
                    pending.challenge_attempt = challenge_attempt
                    pending.committed = False
                    pending.commit_may_be_on_chain = False
                    pending.nonce = secrets.token_bytes(32)
                    pending.committed_at = now
                    self._pending[key_hex] = pending
                    self._save_state()

                if pending is not None:
                    if now >= window.reveal_deadline:
                        self._pending.pop(key_hex, None)
                        self._save_state()
                        events.append(
                            {
                                "event": "audit_vote_dropped",
                                "audit_key": key_hex,
                                "challenge": pending.challenge,
                                "reason": "reveal_window_closed",
                            }
                        )
                    elif not pending.committed:
                        if now >= window.commit_deadline:
                            if pending.commit_may_be_on_chain:
                                # The submit response may have been lost after
                                # inclusion. Reveal with the durably retained
                                # nonce; the pallet can authoritatively distinguish
                                # an included commit from AuditVoteNotCommitted.
                                events.append(self._reveal(key_hex, pending))
                            else:
                                self._pending.pop(key_hex, None)
                                self._save_state()
                                events.append(
                                    {
                                        "event": "audit_vote_dropped",
                                        "audit_key": key_hex,
                                        "challenge": pending.challenge,
                                        "reason": "commit_phase_missed",
                                    }
                                )
                        else:
                            events.append(self._commit(key_hex, pending))
                    elif now < window.commit_deadline:
                        events.append(
                            {
                                "event": "audit_vote_reveal_deferred",
                                "audit_key": key_hex,
                                "challenge": pending.challenge,
                                "reason": "commit_phase_open",
                                "commit_deadline": window.commit_deadline,
                            }
                        )
                    else:
                        events.append(self._reveal(key_hex, pending))
                    continue

                if now >= window.reveal_deadline:
                    continue
                if now >= window.commit_deadline:
                    events.append(
                        {
                            "event": "audit_vote_abstained",
                            "audit_key": key_hex,
                            "challenge": is_challenge,
                            "worker": worker,
                            "reason": "commit_phase_missed",
                        }
                    )
                    continue

                reveal = self._peek_reveal(worker, task_id, epoch, shard_index)
                grace_expires = window.commit_deadline - self._grace_blocks
                if reveal is None and now < grace_expires:
                    # NORMAL early state: the worker publishes only after seeing
                    # itself in PendingAudits. Committing FAIL here would seal a
                    # verdict the reveal is about to refute — and a commitment is
                    # by construction irrevocable.
                    events.append(
                        {
                            "event": "audit_vote_deferred",
                            "audit_key": key_hex,
                            "challenge": is_challenge,
                            "reason": "awaiting_worker_reveal",
                            "grace_expires_at": grace_expires,
                        }
                    )
                    continue

                if self._evaluator is None and self._auditor is None:
                    # MED-7: without an evaluator or TranscriptAuditor this
                    # verifier cannot tell real training from a fabrication.
                    # Abstain rather than rubber-stamp a PASS or slash an honest
                    # worker with an unsubstantiated FAIL.
                    events.append(
                        {
                            "event": "audit_vote_abstained",
                            "audit_key": key_hex,
                            "challenge": is_challenge,
                            "worker": worker,
                            "reason": "no_auditor_configured",
                        }
                    )
                    continue

                passed, score_bps, evidence, verdict, policy_id = self._evaluate(
                    worker, task_id, epoch, shard_index, reveal
                )
                if verdict is AuditVerdict.INCONCLUSIVE:
                    # FL-002: inability to determine is an abstention, never a
                    # worker FAIL and never a rubber-stamped PASS.
                    events.append(
                        {
                            "event": "audit_vote_abstained",
                            "audit_key": key_hex,
                            "challenge": is_challenge,
                            "worker": worker,
                            "reason": "audit_inconclusive",
                            "evidence": evidence.hex() if evidence else None,
                        }
                    )
                    continue
                events.append(
                    self._commit(
                        key_hex,
                        PendingVote(
                            task_id=task_id,
                            worker=worker,
                            epoch=epoch,
                            shard_index=shard_index,
                            policy_id=policy_id,
                            passed=passed,
                            audit_score_bps=score_bps,
                            evidence_hash=evidence,
                            nonce=secrets.token_bytes(32),
                            challenge=is_challenge,
                            challenge_attempt=challenge_attempt,
                            committed_at=now,
                        ),
                    )
                )
            except AuditVoteStateError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate per-audit RPC faults
                if first_error is None:
                    first_error = exc
                events.append(
                    {
                        "event": "audit_vote_error",
                        "audit_key": key_hex,
                        "challenge": is_challenge,
                        "worker": worker,
                        "error": str(exc),
                    }
                )

        # Prune pending votes whose audit vanished from active work once the
        # chain confirms the reveal deadline is absent (closed/removed) or has
        # elapsed, preventing unbounded state-file growth toward the 2 MiB cap.
        reveal_reader = getattr(self._chain, "audit_vote_deadline", None)
        pruned_any = False
        for key_hex, pending in list(self._pending.items()):
            if pending.task_id != task_id or key_hex in live_keys:
                continue
            if pending.challenge and not challenges_loaded:
                continue
            if not pending.challenge and not base_loaded:
                continue
            if not pending.committed and not pending.commit_may_be_on_chain:
                self._pending.pop(key_hex, None)
                pruned_any = True
                events.append(
                    {
                        "event": "audit_vote_dropped",
                        "audit_key": key_hex,
                        "challenge": pending.challenge,
                        "reason": "audit_closed_or_expired",
                    }
                )
                continue
            if not callable(reveal_reader):
                continue
            try:
                reveal_deadline = reveal_reader(bytes.fromhex(key_hex))
            except Exception:  # noqa: BLE001 - keep pending nonce on transient read error
                continue
            if reveal_deadline is None or now >= int(reveal_deadline):
                self._pending.pop(key_hex, None)
                pruned_any = True
                events.append(
                    {
                        "event": "audit_vote_dropped",
                        "audit_key": key_hex,
                        "challenge": pending.challenge,
                        "reason": "audit_closed_or_expired",
                    }
                )
        if pruned_any:
            self._save_state()

        if first_error is not None:
            raise first_error
        return events

    def _vote_window(self, key: bytes) -> tuple[AuditVoteWindow | None, str]:
        """Read both spec-33 phase deadlines without a fail-open fallback."""
        commit_reader = getattr(self._chain, "audit_vote_commit_deadline", None)
        reveal_reader = getattr(self._chain, "audit_vote_deadline", None)
        if not callable(commit_reader) or not callable(reveal_reader):
            return None, "audit_vote_phase_rpc_unavailable"
        try:
            commit_deadline = commit_reader(key)
            reveal_deadline = reveal_reader(key)
        except Exception:  # noqa: BLE001 - infrastructure gap means abstain
            return None, "audit_vote_phase_rpc_unavailable"
        if commit_deadline is None or reveal_deadline is None:
            return None, "audit_vote_phase_deadline_unavailable"
        try:
            window = AuditVoteWindow(
                commit_deadline=int(commit_deadline),
                reveal_deadline=int(reveal_deadline),
            )
        except (TypeError, ValueError, OverflowError):
            return None, "audit_vote_phase_deadline_malformed"
        if window.commit_deadline < 0 or window.commit_deadline >= window.reveal_deadline:
            return None, "audit_vote_phase_deadline_malformed"
        return window, ""

    def _challenge_attempt(self, base_key: bytes) -> tuple[int | None, str]:
        """The live challenge attempt, or ``(None, reason)`` when unreadable.

        A genuine 0 is a real state — the base audit's first challenge. A
        missing reader, RPC failure or malformed value must NOT collapse into
        that same 0: the caller rotates nonces and adopts pre-counter state
        on the exact attempt, and acting on a fabricated 0 would bind this
        verifier's commit to the wrong attempt.
        """
        reader = getattr(self._chain, "audit_challenge_attempt", None)
        if not callable(reader):
            return None, "audit_challenge_attempt_rpc_unavailable"
        try:
            attempt = reader(base_key)
        except Exception:  # noqa: BLE001 - infrastructure gap means abstain
            return None, "audit_challenge_attempt_rpc_unavailable"
        if attempt is None:
            return None, "audit_challenge_attempt_unavailable"
        try:
            attempt = int(attempt)
        except (TypeError, ValueError, OverflowError):
            return None, "audit_challenge_attempt_malformed"
        if attempt < 0:
            return None, "audit_challenge_attempt_malformed"
        return attempt, ""

    # -- steps -----------------------------------------------------------

    def _commit(self, key_hex: str, vote: PendingVote) -> dict[str, Any]:
        commitment = vote_commitment(
            self._pubkey,
            bytes.fromhex(key_hex),
            vote.policy_id,
            vote.passed,
            vote.audit_score_bps,
            vote.evidence_hash,
            vote.nonce,
        )
        # Persist BEFORE the extrinsic (MED-5): a crash between the extrinsic
        # and the write would leave a commitment we can never reveal, which
        # the chain slashes. A DETERMINISTIC duplicate (already committed in
        # an earlier pass) keeps the pending entry — the vote still owes a
        # reveal — while a non-deterministic failure is re-raised so the
        # caller can back off.
        vote.commit_may_be_on_chain = True
        self._pending[key_hex] = vote
        self._save_state()
        try:
            commit = (
                self._chain.commit_audit_challenge_vote
                if vote.challenge
                else self._chain.commit_audit_vote
            )
            commit(
                vote.task_id,
                vote.worker,
                vote.epoch,
                vote.shard_index,
                commitment,
            )
        except Exception as exc:  # noqa: BLE001
            message = _normalize_error_token(exc)
            if "duplicateauditvote" in message:
                # Duplicate means only that this verifier already owns the
                # `(vote_key, voter)` slot. If the durable nonce journal was
                # lost, a newly generated commitment also gets Duplicate but
                # can never reveal the bytes already on chain. Confirm the
                # exact value before treating the retry as acknowledged.
                reader = getattr(self._chain, "audit_vote_commit", None)
                if not callable(reader):
                    raise AuditVoteStateError(
                        "cannot verify duplicate audit commitment bytes"
                    ) from exc
                try:
                    on_chain = reader(bytes.fromhex(key_hex))
                    on_chain = bytes(on_chain) if on_chain is not None else None
                except Exception as read_exc:
                    raise AuditVoteStateError(
                        "cannot read duplicate audit commitment bytes"
                    ) from read_exc
                if on_chain != commitment:
                    raise AuditVoteStateError(
                        "duplicate audit commitment does not match durable nonce state"
                    ) from exc
            elif any(
                marker in message for marker in ("auditvoteclosed", "auditnotfound")
            ):
                # Window gone or audit missing: the pallet did NOT insert a
                # commit. Drop the pending vote so the next pass does not
                # reveal and abort the rest of the batch (Codex P2).
                self._pending.pop(key_hex, None)
                self._save_state()
                return {
                    "event": "audit_vote_dropped",
                    "audit_key": key_hex,
                    "reason": "commit_window_closed",
                }
            else:
                # A transport error cannot tell us whether inclusion happened.
                # Keep the durably marked ambiguous entry: retry the identical
                # commit while that phase is open, or probe by revealing the
                # original nonce after the phase boundary.
                raise
        # The extrinsic is in (or a deterministic duplicate says it already
        # was) — only now is the vote safe to reveal.
        vote.committed = True
        vote.commit_may_be_on_chain = False
        self._save_state()
        return {
            "event": "audit_vote_committed",
            "audit_key": key_hex,
            "challenge": vote.challenge,
            "passed": vote.passed,
        }

    def _reveal(self, key_hex: str, vote: PendingVote) -> dict[str, Any]:
        try:
            reveal = (
                self._chain.reveal_audit_challenge_vote
                if vote.challenge
                else self._chain.reveal_audit_vote
            )
            reveal(
                vote.task_id,
                vote.worker,
                vote.epoch,
                vote.shard_index,
                vote.passed,
                vote.audit_score_bps,
                vote.evidence_hash,
                vote.nonce,
            )
        except Exception as exc:  # noqa: BLE001
            # Metadata-decoded RPC errors appear as CamelCase in the normal
            # client, but proxies/test harnesses commonly render the same
            # pallet error with spaces, underscores or hyphens. Compare a
            # compact token so all of those forms take the same deterministic
            # recovery path.
            message = _normalize_error_token(exc)
            if "auditvotenotcommitted" in message:
                # An inconclusive challenge close clears its challenge-domain
                # commits but deliberately permits a later retry under the same
                # challenge key. A verifier that was offline across close/reopen
                # can therefore retain `committed=True` for a commit that no
                # longer exists on-chain. The failed reveal extrinsic disclosed
                # the old nonce, so NEVER reuse it for the new commitment: reset
                # the phase and persist a fresh nonce before returning.
                vote.committed = False
                vote.commit_may_be_on_chain = False
                vote.nonce = secrets.token_bytes(32)
                self._pending[key_hex] = vote
                self._save_state()
                return {
                    "event": "audit_vote_recommit_required",
                    "audit_key": key_hex,
                    "challenge": vote.challenge,
                    "reason": "on_chain_commit_missing",
                }
            # Deterministic rejections mean the vote is already recorded or
            # the window is gone; either way retrying every pass is pointless.
            if not any(
                marker in message
                for marker in ("duplicateauditvote", "auditvoteclosed", "auditnotfound")
            ):
                raise
        self._pending.pop(key_hex, None)
        self._save_state()
        return {
            "event": "audit_vote_revealed",
            "audit_key": key_hex,
            "challenge": vote.challenge,
        }

    def _evaluate(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        reveal: Any,
    ) -> tuple[bool, int, bytes | None, AuditVerdict, int]:
        """Decide the verdict.

        With a `TranscriptAuditor` injected (P2b), this re-executes a
        beacon-selected slice of the worker's claimed trajectory — the point
        at which a verdict stops being "a reveal showed up" and starts being
        evidence.

        Without a tri-state auditor and an immutable chain policy snapshot,
        no protocol-valid verdict can be formed. ``run_once`` abstains rather
        than reporting either a rubber-stamped PASS or an infrastructure FAIL.
        """
        evaluated_outcome = None
        if self._evaluator is not None:
            evaluated = self._evaluator.evaluate(
                worker=worker,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                reveal=reveal,
            )
            if len(evaluated) == 5:
                passed, score_bps, evidence, verdict, policy_id = evaluated
                evaluated_outcome = (
                    bool(passed),
                    int(score_bps),
                    evidence,
                    verdict,
                    int(policy_id),
                )
            else:
                # Legacy evaluators do not bind a chain policy. Even a truthy
                # result cannot contribute a protocol-valid PASS.
                evidence = evaluated[2] if len(evaluated) >= 3 else None
                evaluated_outcome = (
                    False,
                    0,
                    evidence,
                    AuditVerdict.INCONCLUSIVE,
                    -1,
                )

        transcript_outcome = None
        if self._auditor is not None:
            steps = self._audited_steps(worker, task_id, epoch, shard_index)
            result = self._auditor.audit(
                worker=worker,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                steps=steps,
                reveal=reveal,
            )
            verdict = getattr(result, "verdict", None)
            if verdict is None:
                verdict = (
                    AuditVerdict.INCONCLUSIVE if result.passed else AuditVerdict.FAIL
                )

            policy_id = getattr(result, "policy_id", None)
            if policy_id is None:
                policy = self._audit_policy(worker, task_id, epoch, shard_index)
                policy_id = policy.get("policy_id") if policy else None
            if policy_id is None:
                transcript_outcome = (
                    False,
                    0,
                    None,
                    AuditVerdict.INCONCLUSIVE,
                    -1,
                )
            else:
                expected = len(steps or [])
                pass_is_substantiated = (
                    verdict is AuditVerdict.PASS
                    and expected > 0
                    and int(getattr(result, "expected_steps", expected)) == expected
                    and int(getattr(result, "steps_checked", -1)) == expected
                    and int(getattr(result, "steps_reexecuted", -1)) == expected
                )
                if verdict is AuditVerdict.PASS and not pass_is_substantiated:
                    verdict = AuditVerdict.INCONCLUSIVE

                findings = getattr(result, "findings", None)
                evidence = (
                    evidence_hash(findings, int(policy_id))
                    if findings is not None
                    else result.evidence
                )
                passed = verdict is AuditVerdict.PASS
                score = (
                    int(result.score_bps)
                    if passed or verdict is AuditVerdict.FAIL
                    else 0
                )
                transcript_outcome = (
                    passed,
                    score,
                    evidence,
                    verdict,
                    int(policy_id),
                )

        if evaluated_outcome is not None and transcript_outcome is not None:
            return self._combine_outcomes(evaluated_outcome, transcript_outcome)
        if evaluated_outcome is not None:
            return evaluated_outcome
        if transcript_outcome is not None:
            return transcript_outcome
        return (False, 0, None, AuditVerdict.INCONCLUSIVE, -1)

    @staticmethod
    def _combine_outcomes(
        first: tuple[bool, int, bytes | None, AuditVerdict, int],
        second: tuple[bool, int, bytes | None, AuditVerdict, int],
    ) -> tuple[bool, int, bytes | None, AuditVerdict, int]:
        """Conjoin DP and PoTT without turning uncertainty into worker FAIL.

        A deterministic violation in either component is sufficient for FAIL.
        Otherwise any inconclusive component forces abstention; PASS requires
        both independent checks to pass. Both votes must bind the same
        immutable on-chain policy snapshot.
        """
        policy_ids = {outcome[4] for outcome in (first, second) if outcome[4] >= 0}
        if len(policy_ids) != 1:
            return (False, 0, None, AuditVerdict.INCONCLUSIVE, -1)
        policy_id = policy_ids.pop()
        verdicts = {first[3], second[3]}
        if AuditVerdict.FAIL in verdicts:
            verdict = AuditVerdict.FAIL
        elif verdicts == {AuditVerdict.PASS}:
            verdict = AuditVerdict.PASS
        else:
            verdict = AuditVerdict.INCONCLUSIVE
        if verdict is AuditVerdict.INCONCLUSIVE:
            return (
                False,
                0,
                _combined_evidence(policy_id, first, second),
                verdict,
                policy_id,
            )
        if verdict is AuditVerdict.PASS:
            return (True, min(first[1], second[1]), None, verdict, policy_id)
        return (
            False,
            0,
            _combined_evidence(policy_id, first, second),
            verdict,
            policy_id,
        )

    def _audit_policy(
        self, worker: str, task_id: int, epoch: int, shard_index: int
    ) -> dict[str, Any] | None:
        reader = getattr(self._chain, "audit_execution_policy", None)
        if not callable(reader):
            return None
        try:
            return reader(task_id, worker, epoch, shard_index)
        except Exception:  # noqa: BLE001 - policy RPC failure means abstain
            return None

    def _audited_steps(
        self, worker: str, task_id: int, epoch: int, shard_index: int
    ) -> list[int] | None:
        """Which transcript steps the CHAIN selected for this audit.

        `None` means the chain could not scope the audit — no pinned beacon,
        or no PoTT binding on the commitment. The tri-state auditor treats
        that as INCONCLUSIVE, so the voter abstains instead of slashing an
        honest worker for a chain-side gap.

        Deliberately read from the chain rather than derived locally: the
        worker built its reveal against these same indices, and a verifier
        that recomputed them from moving entropy would reject honest reveals.
        """
        reader = getattr(self._chain, "audit_steps_for", None)
        if not callable(reader):
            return None
        try:
            steps = reader(task_id, worker, epoch, shard_index)
        except Exception:  # noqa: BLE001
            return None
        return list(steps) if steps is not None else None

    def _peek_reveal(
        self, worker: str, task_id: int, epoch: int, shard_index: int
    ) -> Any:
        if self._reveal_store is None:
            return None
        # peek, NEVER consume: see the module docstring.
        try:
            context_reader = getattr(self._chain, "get_audit_reveal_context", None)
            if callable(context_reader):
                # FL protocol V5: read every replay binding and the expected
                # envelope digest from one GRANDPA-finalized snapshot. The
                # raw transport is not trusted to choose either the bytes or
                # their interpretation.
                context = context_reader(task_id, worker, epoch, shard_index)
                expected_digest = getattr(context, "reveal_digest", None)
                encoded_reader = getattr(self._reveal_store, "peek_encoded", None)
                verifier = getattr(
                    self._chain, "verify_audit_reveal_signature", None
                )
                if (
                    context is None
                    or expected_digest is None
                    or not callable(encoded_reader)
                    or not callable(verifier)
                ):
                    return None
                encoded = encoded_reader(worker, task_id, epoch, shard_index)
                if encoded is None:
                    return None
                from .audit_reveal_v5 import decode_audit_reveal_envelope_v5

                return decode_audit_reveal_envelope_v5(
                    encoded,
                    worker,
                    task_id,
                    epoch,
                    shard_index,
                    context=context,
                    expected_digest=expected_digest,
                    verifier=verifier,
                )
            # Legacy unverified peek: only meaningful for the in-memory chain
            # double, which lacks `get_audit_reveal_context`. On a real chain
            # deployment this path trusts the transport's bytes blindly — in
            # production there is no excuse for accepting them: abstain.
            from .config import normalize_deployment_mode

            if (
                normalize_deployment_mode(
                    os.getenv("FLCHAIN_DEPLOYMENT_MODE", "production")
                )
                != "local"
            ):
                return None
            return self._reveal_store.peek(worker, task_id, epoch, shard_index)
        except Exception:  # noqa: BLE001 - tamper/transport failure means abstain
            # A bad mailbox signature or malformed file can be caused by a
            # compromised transport writer. It is not evidence that the
            # worker trained dishonestly, so the tri-state path treats it as
            # an unavailable reveal and returns INCONCLUSIVE.
            return None

    def _committee_contains_me(self, committee: list[Any]) -> bool:
        """Compare committee accounts by canonical public key, not display form.

        Substrate RPC may decode AccountId as SS58 while unit/golden paths use
        raw bytes or hex. Comparing the strings would silently make a sampled
        production verifier skip every vote.
        """
        resolver = getattr(self._chain, "account_pubkey", None)
        for member in committee:
            if isinstance(member, (bytes, bytearray, memoryview)):
                candidate = bytes(member)
            else:
                text = str(member)
                encoded = text[2:] if text.startswith("0x") else text
                try:
                    candidate = bytes.fromhex(encoded)
                except ValueError:
                    if not callable(resolver):
                        continue
                    try:
                        candidate = bytes(resolver(text))
                    except Exception:  # noqa: BLE001 - malformed member entry
                        continue
            if candidate == self._pubkey:
                return True
        return False

    def _worker_pubkey(self, worker: str) -> bytes | None:
        """The canonical on-chain worker public key.

        Prefers the chain's ``account_pubkey`` resolver; falls back to hex
        parsing of the worker identity string. Returns ``None`` when the key
        cannot be resolved — the caller must skip that audit rather than
        guess an encoding (a guessed key derives the wrong ``audit_key``, so
        the verifier would not recognize itself on the committee).
        """
        resolver = getattr(self._chain, "account_pubkey", None)
        if callable(resolver):
            try:
                return bytes(resolver(worker))
            except Exception:  # noqa: BLE001 - a bad resolver must not wedge
                pass
        try:
            return bytes.fromhex(worker[2:] if worker.startswith("0x") else worker)
        except ValueError:
            return None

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
from dataclasses import dataclass, field
from typing import Any

__all__ = ["AuditCommitteeVoter", "PendingVote", "audit_key", "vote_commitment"]

#: Mirrors `flchain_fl_pow::audit_key` (blake2b-256 over a SCALE-ish tuple).
AUDIT_KEY_DOMAIN = b"FLCHAIN-AUDIT-KEY-V1"
#: Mirrors `flchain_fl_pow::audit_vote_commitment`.
VOTE_COMMIT_DOMAIN = b"FLCHAIN-AUDIT-VOTE-COMMIT-V1"


def _u32(value: int) -> bytes:
    return int(value).to_bytes(4, "little", signed=False)


def _u64(value: int) -> bytes:
    return int(value).to_bytes(8, "little", signed=False)


def _u16(value: int) -> bytes:
    return int(value).to_bytes(2, "little", signed=False)


def audit_key(
    task_id: int, worker_pubkey: bytes, epoch: int, shard_index: int
) -> bytes:
    """The chain's identifier for one audit (see `fl-pow::audit_key`)."""
    payload = (
        AUDIT_KEY_DOMAIN
        + bytes(worker_pubkey)
        + _u64(task_id)
        + _u32(epoch)
        + _u16(shard_index)
    )
    return hashlib.blake2b(payload, digest_size=32).digest()


def vote_commitment(
    voter_pubkey: bytes,
    key: bytes,
    passed: bool,
    audit_score_bps: int,
    evidence_hash: bytes | None,
    nonce: bytes,
) -> bytes:
    """The value committed on-chain before the verdict is revealed."""
    payload = (
        VOTE_COMMIT_DOMAIN
        + bytes(voter_pubkey)
        + bytes(key)
        + (b"\x01" if passed else b"\x00")
        + _u16(audit_score_bps)
        + (b"\x01" + bytes(evidence_hash) if evidence_hash else b"\x00")
        + bytes(nonce)
    )
    return hashlib.blake2b(payload, digest_size=32).digest()


@dataclass(slots=True)
class PendingVote:
    """A verdict this verifier committed to and still owes a reveal for."""

    task_id: int
    worker: str
    epoch: int
    shard_index: int
    passed: bool
    audit_score_bps: int
    evidence_hash: bytes | None
    nonce: bytes
    committed_at: int = 0
    # True once the commit extrinsic is actually in (or a deterministic
    # duplicate proved it already was). A vote persisted but not yet
    # committed must be RE-COMMITTED on the next pass, never revealed —
    # revealing a vote the chain never saw is itself slashable (Codex P1).
    committed: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "worker": self.worker,
            "epoch": self.epoch,
            "shard_index": self.shard_index,
            "passed": self.passed,
            "audit_score_bps": self.audit_score_bps,
            "evidence_hash": self.evidence_hash.hex() if self.evidence_hash else None,
            "nonce": self.nonce.hex(),
            "committed_at": self.committed_at,
            "committed": self.committed,
        }

    @classmethod
    def from_json(cls, obj: dict[str, Any]) -> "PendingVote":
        evidence = obj.get("evidence_hash")
        return cls(
            task_id=int(obj["task_id"]),
            worker=str(obj["worker"]),
            epoch=int(obj["epoch"]),
            shard_index=int(obj["shard_index"]),
            passed=bool(obj["passed"]),
            audit_score_bps=int(obj["audit_score_bps"]),
            evidence_hash=bytes.fromhex(evidence) if evidence else None,
            nonce=bytes.fromhex(obj["nonce"]),
            committed_at=int(obj.get("committed_at", 0)),
            # Legacy records omit `committed` and were written only after
            # `commit_audit_vote` succeeded. Default those to True so a
            # rolling upgrade does not re-submit (and then drop on
            # AuditVoteClosed) a vote the chain already has (Codex P1).
            # Newly pre-persisted records always write the key as False.
            committed=(
                bool(obj["committed"]) if "committed" in obj else True
            ),
        )


class AuditCommitteeVoter:
    """Drives one verifier's commit–reveal participation, one pass at a time.

    ``chain`` must provide ``list_pending_audits``, ``audit_committee``,
    ``audit_vote_deadline``, ``commit_audit_vote``, ``reveal_audit_vote`` and
    ``close_audit_vote``; ``account_pubkey`` identifies this verifier.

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
        self._state_path = state_path or os.getenv("FLCHAIN_AUDIT_VOTE_STATE", "")
        self._pending: dict[str, PendingVote] = {}
        self._load_state()

    # -- persistence -----------------------------------------------------

    def _load_state(self) -> None:
        if not self._state_path or not os.path.exists(self._state_path):
            return
        try:
            with open(self._state_path, "rb") as handle:
                raw = json.loads(handle.read().decode("utf-8"))
        except Exception:  # noqa: BLE001 - a corrupt file must not wedge the daemon
            return
        for key_hex, entry in (raw.get("pending") or {}).items():
            try:
                self._pending[key_hex] = PendingVote.from_json(entry)
            except Exception:  # noqa: BLE001
                continue

    def _save_state(self) -> None:
        if not self._state_path:
            return
        payload = {
            "pending": {key: vote.to_json() for key, vote in self._pending.items()}
        }
        tmp = f"{self._state_path}.tmp"
        with open(tmp, "wb") as handle:
            handle.write(json.dumps(payload, sort_keys=True).encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._state_path)

    # -- the pass --------------------------------------------------------

    def run_once(self, task_id: int) -> list[dict[str, Any]]:
        """One idempotent pass over this task's pending audits."""
        events: list[dict[str, Any]] = []
        now = int(self._chain.get_block_number())

        for entry in self._chain.list_pending_audits(task_id):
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
            key = audit_key(task_id, worker_pubkey, epoch, shard_index)
            key_hex = key.hex()

            # Only vote on committees we were actually sampled onto.
            committee = self._chain.audit_committee(key) or []
            if committee and self._pubkey.hex() not in {
                bytes(m).hex() if isinstance(m, (bytes, bytearray)) else str(m)
                for m in committee
            }:
                continue

            deadline = self._chain.audit_vote_deadline(key)
            if deadline is None:
                continue

            # Reveal first: an unrevealed commitment is slashable. But only
            # reveal a vote whose commit actually landed — a persisted-but-
            # never-submitted vote (transient error on an earlier pass) is
            # re-committed instead, so we never reveal a vote the chain has
            # no commitment for (Codex P1).
            pending = self._pending.get(key_hex)
            if pending is not None:
                if pending.committed:
                    events.append(self._reveal(key_hex, pending))
                else:
                    events.append(self._commit(key_hex, pending))
                continue

            if now >= int(deadline):
                # Window closed without us committing — nothing to do but let
                # the permissionless close tally what arrived.
                continue

            reveal = self._peek_reveal(worker, task_id, epoch, shard_index)
            grace_expires = int(deadline) - self._grace_blocks
            if reveal is None and now < grace_expires:
                # NORMAL early state: the worker publishes only after seeing
                # itself in PendingAudits. Committing FAIL here would seal a
                # verdict the reveal is about to refute — and a commitment is
                # by construction irrevocable.
                events.append(
                    {
                        "event": "audit_vote_deferred",
                        "audit_key": key_hex,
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
                        "worker": worker,
                        "reason": "no_auditor_configured",
                    }
                )
                continue

            passed, score_bps, evidence = self._evaluate(
                worker, task_id, epoch, shard_index, reveal
            )
            events.append(
                self._commit(
                    key_hex,
                    PendingVote(
                        task_id=task_id,
                        worker=worker,
                        epoch=epoch,
                        shard_index=shard_index,
                        passed=passed,
                        audit_score_bps=score_bps,
                        evidence_hash=evidence,
                        nonce=secrets.token_bytes(32),
                        committed_at=now,
                    ),
                )
            )
        return events

    # -- steps -----------------------------------------------------------

    def _commit(self, key_hex: str, vote: PendingVote) -> dict[str, Any]:
        commitment = vote_commitment(
            self._pubkey,
            bytes.fromhex(key_hex),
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
        self._pending[key_hex] = vote
        self._save_state()
        try:
            self._chain.commit_audit_vote(
                vote.task_id, vote.worker, vote.epoch, vote.shard_index, commitment
            )
        except Exception as exc:  # noqa: BLE001
            message = str(exc).lower()
            if "duplicateauditvote" in message:
                # Only a duplicate proves the chain already has this commit.
                pass
            elif any(
                marker in message
                for marker in ("auditvoteclosed", "auditnotfound")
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
                # Transient RPC/transport error before inclusion: keep the
                # pending entry UNCOMMITTED so the next pass re-attempts the
                # commit instead of revealing a vote the chain never saw.
                raise
        # The extrinsic is in (or a deterministic duplicate says it already
        # was) — only now is the vote safe to reveal.
        vote.committed = True
        self._save_state()
        return {
            "event": "audit_vote_committed",
            "audit_key": key_hex,
            "passed": vote.passed,
        }

    def _reveal(self, key_hex: str, vote: PendingVote) -> dict[str, Any]:
        try:
            self._chain.reveal_audit_vote(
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
            message = str(exc).lower()
            # Deterministic rejections mean the vote is already recorded or
            # the window is gone; either way retrying every pass is pointless.
            if not any(
                marker in message
                for marker in ("duplicateauditvote", "auditvoteclosed", "auditnotfound")
            ):
                raise
        self._pending.pop(key_hex, None)
        self._save_state()
        return {"event": "audit_vote_revealed", "audit_key": key_hex}

    def _evaluate(
        self,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        reveal: Any,
    ) -> tuple[bool, int, bytes | None]:
        """Decide the verdict.

        With a `TranscriptAuditor` injected (P2b), this re-executes a
        beacon-selected slice of the worker's claimed trajectory — the point
        at which a verdict stops being "a reveal showed up" and starts being
        evidence.

        Without one, the fallback accepts any present reveal. That fallback
        CANNOT distinguish real training from a well-formed fabrication, so a
        chain relying on it has no compute-integrity guarantee. ``run_once``
        abstains before reaching here when no evaluator/auditor is injected;
        this last-resort therefore FAILS CLOSED rather than ever reporting a
        rubber-stamped pass.
        """
        if self._evaluator is not None:
            return self._evaluator.evaluate(
                worker=worker,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                reveal=reveal,
            )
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
            return (result.passed, result.score_bps, result.evidence)
        return (False, 0, None)

    def _audited_steps(
        self, worker: str, task_id: int, epoch: int, shard_index: int
    ) -> list[int] | None:
        """Which transcript steps the CHAIN selected for this audit.

        `None` means the chain could not scope the audit — no pinned beacon,
        or no PoTT binding on the commitment. The auditor treats that as a
        failure, which is the correct reading: an unauditable round is not a
        clean one.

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
        return self._reveal_store.peek(worker, task_id, epoch, shard_index)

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

"""Verifier-side transcript audit — P2b of docs/FLPOW_SECURITY.md S1.

This is the module that makes an audit *mean* something. Before it, the
verdict was a committee vote over "did a reveal show up"; here a committee
member re-executes a random slice of the worker's claimed trajectory and can
tell real training from a well-formed fabrication.

Checks, in the order they run (cheap and structural first, re-execution
last — a fabrication usually dies before the expensive step):

0. `data_root` is read from the CHAIN (`WorkerDatasetCommitments`), never
   from the reveal, and `training_commitment` is recomputed against it. This
   is what makes the S1↔S2 link a binding rather than an existence check:
   `training_commitment` is an opaque hash, so the pallet itself cannot see
   which `data_root` went into it.
1. `H(θ_{i-1})`, `H(opt_{i-1})` and `H(θ_i)` rebuild the COMMITTED transcript
   leaf, and the leaf opens against `transcript_root`. Exact, not tolerant:
   this is what binds the worker to the states it is about to be judged on.
2. every revealed record opens against `data_root`;
3. the batch indices equal `PRF(seed, i)` under the committed `batch_size`;
4. one optimizer step is re-executed from `θ_{i-1}` and
   `‖θ_i^recomputed − θ_i‖_∞ ≤ ε`.

**Why check 4 is tolerant and check 1 is not.** Floating-point reassociation
makes bit-exact reproduction impossible across hardware, so the recomputation
is compared with a tolerance. The *claimed* state is still pinned exactly by
its hash — the adversary's freedom is therefore ε per coordinate per audited
step, not "whatever it can talk its way into". ε must sit well below the
per-step update magnitude AND above one quantization unit `2^-scale_log2`
(below that the state hash cannot see a perturbation at all, so a tighter ε
would only produce false positives).

**A missing or unparseable reveal is a FAILURE, never a pass.** So is an
audit the chain cannot scope (no pinned beacon, no PoTT binding). The whole
point of P2b is that "we could not check" and "we checked and it was fine"
stop being the same outcome.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Sequence

from .pott import (
    DEFAULT_SCALE_LOG2,
    MAX_AUDIT_RECORDS_PER_ROUND,
    dataset_leaf,
    derive_batch_indices,
    hyper_hash,
    state_hash,
    training_commitment,
    transcript_leaf,
    verify_merkle_path,
)

__all__ = [
    "MAX_AUDIT_RECORDS_PER_ROUND",
    "AuditFinding",
    "TranscriptAuditor",
    "TranscriptAuditResult",
    "default_epsilon",
    "evidence_hash",
]

#: Failure categories, ordered by how early they are detected. Carried in the
#: evidence hash so a slashed worker can see WHICH check it failed without
#: the chain storing the payload.
FINDING_NO_REVEAL = "no_reveal"
FINDING_MALFORMED = "malformed_reveal"
FINDING_COMMITMENT_MISMATCH = "training_commitment_mismatch"
FINDING_NO_DATASET_COMMITMENT = "no_dataset_commitment"
FINDING_LEAF_MISMATCH = "transcript_leaf_mismatch"
FINDING_LEAF_PATH_INVALID = "transcript_path_invalid"
FINDING_MODEL_ROOT_MISMATCH = "model_root_mismatch"
FINDING_RECORD_PATH_INVALID = "record_path_invalid"
FINDING_BATCH_MISMATCH = "batch_indices_mismatch"
FINDING_STEP_MISMATCH = "reexecution_mismatch"
FINDING_MISSING_STEP = "missing_audited_step"
FINDING_NOT_REEXECUTABLE = "not_reexecutable"
FINDING_REVEAL_TOO_LARGE = "reveal_exceeds_privacy_budget"




def default_epsilon(scale_log2: int = DEFAULT_SCALE_LOG2) -> float:
    """Tolerance floor for check 4.

    Anything below one quantization unit is invisible to the state hash, so a
    tighter ε cannot catch more cheating — it can only reject honest workers
    whose hardware reassociates differently. The 8x margin is a starting
    point, NOT a calibrated value: docs/FLPOW_SECURITY.md makes measuring the
    honest false-positive rate on target hardware an exit criterion.
    """
    return 8.0 * (2.0 ** -int(scale_log2))


def evidence_hash(findings: Sequence["AuditFinding"]) -> bytes | None:
    """Digest of what failed, committed with the vote.

    `None` when nothing failed. The chain stores only this hash: the reveal
    itself may contain training records, which must not land on a public
    ledger just because an audit ran.
    """
    if not findings:
        return None
    payload = json.dumps(
        [{"step": f.step, "kind": f.kind, "detail": f.detail} for f in findings],
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(b"flchain-pott-evidence-v1" + payload).digest()


@dataclass(slots=True)
class AuditFinding:
    kind: str
    step: int = -1
    detail: str = ""


@dataclass(slots=True)
class TranscriptAuditResult:
    passed: bool
    #: 0..10_000. Full marks only when every audited step re-executed within
    #: tolerance; a partial pass is not a thing — one bad step is a bad round.
    score_bps: int
    findings: list[AuditFinding] = field(default_factory=list)
    steps_checked: int = 0
    steps_reexecuted: int = 0
    #: Largest observed `‖θ_recomputed − θ_claimed‖_∞`, for ε calibration.
    max_deviation: float = 0.0

    @property
    def evidence(self) -> bytes | None:
        return evidence_hash(self.findings)


class TranscriptAuditor:
    """Audits one worker's round against its on-chain PoTT commitment.

    `chain` must expose `get_dataset_commitment` (or `dataset_commitment_at`)
    and `get_commitment_transcript_meta`; `reexecutor` is an optional
    single-step re-execution backend (see `TorchStepReexecutor`). Without a
    re-executor, checks 0–3 still run and a round that passes them is scored
    as *structurally* sound but NOT re-executed — reported explicitly rather
    than counted as a full pass.
    """

    def __init__(
        self,
        chain: Any,
        *,
        reexecutor: Any = None,
        epsilon: float | None = None,
    ) -> None:
        self._chain = chain
        self._reexecutor = reexecutor
        self._epsilon = epsilon

    def audit(
        self,
        *,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        steps: Sequence[int] | None,
        reveal: Any,
    ) -> TranscriptAuditResult:
        findings: list[AuditFinding] = []

        if reveal is None:
            return TranscriptAuditResult(
                False, 0, [AuditFinding(FINDING_NO_REVEAL)]
            )
        if steps is None:
            # The chain could not scope this audit — no pinned beacon, or the
            # commitment carried no PoTT binding. Unauditable is a failure.
            return TranscriptAuditResult(
                False,
                0,
                [AuditFinding(FINDING_NOT_REEXECUTABLE, detail="no audited steps on chain")],
            )

        payload = reveal if isinstance(reveal, dict) else getattr(reveal, "__dict__", None)
        if isinstance(payload, dict) and "transcript" in payload:
            # The worker publishes ONE reveal envelope carrying both the DP
            # material (M7) and the transcript opening (P2b); unwrap ours.
            payload = payload.get("transcript")
        if not isinstance(payload, dict) or "steps" not in payload:
            return TranscriptAuditResult(
                False, 0, [AuditFinding(FINDING_MALFORMED)]
            )

        try:
            scale_log2 = int(payload.get("scale_log2", DEFAULT_SCALE_LOG2))
            seed = bytes.fromhex(payload["seed"])
            model_root = bytes.fromhex(payload["model_root"])
            transcript_root = bytes.fromhex(payload["transcript_root"])
            salt = bytes.fromhex(payload["dataset_salt"])
            hyper_params = dict(payload["hyper_params"])
            revealed = {int(entry["index"]): entry for entry in payload["steps"]}
            disclosed = sum(len(entry.get("batch") or []) for entry in payload["steps"])
        except (KeyError, TypeError, ValueError) as exc:
            return TranscriptAuditResult(
                False, 0, [AuditFinding(FINDING_MALFORMED, detail=str(exc)[:120])]
            )

        # --- check 0a: the reveal stays inside the T1 privacy budget ------
        # Checked BEFORE anything else that consumes the batch: a reveal that
        # over-discloses has already leaked, and the only remaining lever is
        # to make it count as a failed audit rather than a free one.
        if disclosed > MAX_AUDIT_RECORDS_PER_ROUND:
            findings.append(
                AuditFinding(
                    FINDING_REVEAL_TOO_LARGE,
                    detail=f"{disclosed} > {MAX_AUDIT_RECORDS_PER_ROUND}",
                )
            )
            return TranscriptAuditResult(False, 0, findings)

        # --- check 0: the dataset commitment comes from the CHAIN --------
        committed = self._chain_data_root(task_id, worker, epoch)
        if committed is None:
            findings.append(AuditFinding(FINDING_NO_DATASET_COMMITMENT))
            return TranscriptAuditResult(False, 0, findings)
        data_root, committed_records = committed

        on_chain = self._chain_transcript_meta(task_id, worker, epoch, shard_index)
        try:
            expected_commitment = training_commitment(
                data_root=data_root,
                model_root=model_root,
                hyper=hyper_hash(**hyper_params),
                seed=seed,
            )
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            # A malformed hyper-parameter preimage (missing knob, unhashable
            # value) must fail the audit cleanly, never crash the committee.
            findings.append(AuditFinding(FINDING_MALFORMED, detail=str(exc)[:120]))
            return TranscriptAuditResult(False, 0, findings)
        if on_chain is not None:
            if bytes(on_chain.get("training_commitment", b"")) != expected_commitment:
                # Either the worker trained on a dataset other than the one it
                # pre-committed, or it lied about a hyperparameter in the
                # reveal. Both land here, and both are fatal.
                findings.append(AuditFinding(FINDING_COMMITMENT_MISMATCH))
                return TranscriptAuditResult(False, 0, findings)
            if bytes(on_chain.get("transcript_root", b"")) != transcript_root:
                findings.append(
                    AuditFinding(
                        FINDING_COMMITMENT_MISMATCH, detail="transcript_root"
                    )
                )
                return TranscriptAuditResult(False, 0, findings)

        batch_size = int(hyper_params.get("batch_size", 0))
        checked = 0
        reexecuted = 0
        max_deviation = 0.0
        epsilon = self._epsilon if self._epsilon is not None else default_epsilon(scale_log2)

        for step in steps:
            step = int(step)
            entry = revealed.get(step)
            if entry is None:
                # A worker that reveals only the steps it can defend is
                # cheating in the most direct way available to it.
                findings.append(AuditFinding(FINDING_MISSING_STEP, step=step))
                continue
            checked += 1

            # --- check 1: the revealed states rebuild the COMMITTED leaf --
            try:
                state_before_hash = state_hash(
                    entry["state_before"], scale_log2=scale_log2
                )
                leaf = transcript_leaf(
                    step,
                    state_before_hash,
                    state_hash(entry["optimizer_before"], scale_log2=scale_log2),
                    state_hash(entry["state_after"], scale_log2=scale_log2),
                    int(entry["grad_norm_quantized"]),
                )
                path = [bytes.fromhex(node) for node in entry["leaf_path"]]
            except (KeyError, TypeError, ValueError, OverflowError) as exc:
                # OverflowError: a negative/oversized grad_norm_quantized
                # cannot be encoded into the 16-byte leaf field; treat it as
                # malformed rather than crashing the whole committee.
                findings.append(
                    AuditFinding(FINDING_MALFORMED, step=step, detail=str(exc)[:120])
                )
                continue
            if step == 0 and state_before_hash != model_root:
                # LOW-13: step 0 must depart from the committed model_root. A
                # transcript that starts from anything else was fabricated.
                findings.append(
                    AuditFinding(FINDING_MODEL_ROOT_MISMATCH, step=step)
                )
                continue
            if not verify_merkle_path(leaf, step, path, transcript_root):
                # The states do not belong to the committed trajectory at all.
                findings.append(AuditFinding(FINDING_LEAF_PATH_INVALID, step=step))
                continue

            # --- check 2: records open against the chain's data_root ------
            batch = entry.get("batch") or []
            record_ok = True
            for opened in batch:
                try:
                    record_leaf = dataset_leaf(opened["record"], salt=salt)
                    record_path = [bytes.fromhex(node) for node in opened["path"]]
                    record_index = int(opened["index"])
                except (KeyError, TypeError, ValueError, OverflowError):
                    record_ok = False
                    break
                if not verify_merkle_path(record_leaf, record_index, record_path, data_root):
                    record_ok = False
                    break
            if not record_ok:
                findings.append(AuditFinding(FINDING_RECORD_PATH_INVALID, step=step))
                continue

            # --- check 3: the batch is PRF(seed, i), not one it chose -----
            # MED-9: the PRF's dataset size is the CHAIN's committed n_records,
            # never the reveal's self-reported one — otherwise a worker that
            # inflated its committed dataset could force a cheaper batch.
            expected_indices = derive_batch_indices(seed, step, batch_size, committed_records)
            if [int(opened["index"]) for opened in batch] != expected_indices:
                findings.append(AuditFinding(FINDING_BATCH_MISMATCH, step=step))
                continue

            # --- check 4: re-execute one step, compare with tolerance -----
            if self._reexecutor is None:
                continue
            try:
                recomputed = self._reexecutor.step(
                    state_before=entry["state_before"],
                    optimizer_before=entry["optimizer_before"],
                    batch=[opened["record"] for opened in batch],
                    hyper_params=hyper_params,
                )
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    AuditFinding(
                        FINDING_NOT_REEXECUTABLE, step=step, detail=str(exc)[:120]
                    )
                )
                continue
            if recomputed is None:
                findings.append(AuditFinding(FINDING_NOT_REEXECUTABLE, step=step))
                continue
            deviation = _max_abs_difference(recomputed, entry["state_after"])
            max_deviation = max(max_deviation, deviation)
            reexecuted += 1
            if deviation > epsilon:
                findings.append(
                    AuditFinding(
                        FINDING_STEP_MISMATCH,
                        step=step,
                        detail=f"linf={deviation:.3e}>eps={epsilon:.3e}",
                    )
                )

        passed = not findings and checked == len(list(steps)) and checked > 0
        # A round that cleared the structural checks but was never
        # re-executed is NOT a full pass: report it at a reduced score so the
        # difference between "checked" and "could not check" stays visible.
        score = 10_000 if passed and reexecuted == checked else (5_000 if passed else 0)
        return TranscriptAuditResult(
            passed=passed,
            score_bps=score,
            findings=findings,
            steps_checked=checked,
            steps_reexecuted=reexecuted,
            max_deviation=max_deviation,
        )

    # -- chain reads -----------------------------------------------------

    def _chain_data_root(
        self, task_id: int, worker: str, epoch: int
    ) -> tuple[bytes, int] | None:
        """`data_root` in force at `epoch`, from the chain. Never the payload."""
        at_epoch = getattr(self._chain, "dataset_commitment_at", None)
        if callable(at_epoch):
            try:
                return at_epoch(task_id, epoch, worker)
            except Exception:  # noqa: BLE001
                return None
        reader = getattr(self._chain, "get_dataset_commitment", None)
        if not callable(reader):
            return None
        try:
            entry = reader(task_id, worker)
        except Exception:  # noqa: BLE001
            return None
        if not entry:
            return None
        if int(epoch) >= int(entry.get("effective_from_epoch", 0)):
            return bytes(entry["data_root"]), int(entry.get("n_records", 0))
        previous = entry.get("previous")
        if previous and int(epoch) >= int(previous.get("effective_from_epoch", 0)):
            return bytes(previous["data_root"]), int(previous.get("n_records", 0))
        return None

    def _chain_transcript_meta(
        self, task_id: int, worker: str, epoch: int, shard_index: int
    ) -> dict[str, Any] | None:
        reader = getattr(self._chain, "get_commitment_transcript_meta", None)
        if not callable(reader):
            return None
        try:
            return reader(task_id, worker, epoch, shard_index)
        except Exception:  # noqa: BLE001
            return None


def _max_abs_difference(left: Sequence[float], right: Sequence[float]) -> float:
    """`‖left − right‖_∞`, treating a length mismatch as infinitely far.

    A different parameter count is not a near miss — it is a different model.
    """
    if len(left) != len(right):
        return float("inf")
    return max((abs(float(a) - float(b)) for a, b in zip(left, right)), default=0.0)

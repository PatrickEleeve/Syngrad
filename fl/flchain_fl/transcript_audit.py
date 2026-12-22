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

Two context checks bracket them (ADR 0042):

* the reveal's own `task_id`/`epoch`/`shard_index` labels must name the
  scope being audited — a reveal that describes another round is not an
  answer to this one;
* **trajectory continuity.** A v2 reveal carries the hash-only preimage of
  every leaf. The auditor rebuilds `transcript_root` from it, anchors step 0
  at `model_root`, and requires `H(θ_i)` of step `i` to equal `H(θ_i)` input
  of step `i+1` for EVERY `i`. Without this a worker that builds its own
  Merkle tree can commit to individually-valid steps that do not join — a
  "splice" — and pass every re-execution, including one of adjacent steps.
  A reveal without the skeleton can never PASS; it is INCONCLUSIVE because
  pre-v2 workers still run the same FL protocol.

**Why check 4 is tolerant and check 1 is not.** Floating-point reassociation
makes bit-exact reproduction impossible across hardware, so the recomputation
is compared with a tolerance. The *claimed* state is still pinned exactly by
its hash — the adversary's freedom is therefore ε per coordinate per audited
step, not "whatever it can talk its way into". ε must sit well below the
per-step update magnitude AND above one quantization unit `2^-scale_log2`
(below that the state hash cannot see a perturbation at all, so a tighter ε
would only produce false positives).

**A missing or unparseable reveal is a FAILURE, never a pass.** A verifier
that cannot perform the deterministic checks (no reexecutor, unsupported
model/optimizer, missing chain binding, local execution failure) returns
`INCONCLUSIVE` and the committee voter abstains. The whole point of P2b is
that "we could not check", "we checked and it was fine", and "the worker
cheated" remain three distinct outcomes.
"""

from __future__ import annotations

import hashlib
import heapq
import itertools
import json
import math
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Sequence

from .pott import (
    AUDIT_REVEAL_VERSION,
    DEFAULT_SCALE_LOG2,
    MAX_AUDIT_RECORDS_PER_ROUND,
    POTT_VERSIONS_SUPPORTED,
    UPDATE_BINDING_COORDS,
    derive_update_coordinates,
    verify_state_chunk_opening,
    dataset_leaf,
    derive_batch_indices,
    derive_round_seed,
    hyper_hash,
    merkle_root,
    optimizer_state_hash,
    state_hash,
    training_commitment,
    transcript_leaf,
    verify_merkle_path,
)
from .runtime_profile import AUDITABLE_OPTIMIZERS
from .step_reexec import TieOverflowError

__all__ = [
    "MAX_AUDIT_RECORDS_PER_ROUND",
    "AuditFinding",
    "AuditPolicyIncompatible",
    "AuditPolicyUnavailable",
    "AuditVerdict",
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
FINDING_ROLLOUT_MISMATCH = "continuous_rollout_mismatch"
FINDING_MISSING_STEP = "missing_audited_step"
FINDING_NOT_REEXECUTABLE = "not_reexecutable"
FINDING_REVEAL_TOO_LARGE = "reveal_exceeds_privacy_budget"
FINDING_CONTEXT_MISMATCH = "reveal_context_mismatch"
FINDING_TRAJECTORY_ROOT_MISMATCH = "trajectory_root_mismatch"
FINDING_TRAJECTORY_DISCONTINUITY = "trajectory_discontinuity"
#: A pre-v2 reveal carries no skeleton, so continuity is undetermined. Never
#: PASS, never worker FAIL on its own (see `_SOFT_FINDINGS`).
FINDING_TRAJECTORY_UNAVAILABLE = "trajectory_unavailable"
FINDING_SEED_MISMATCH = "round_seed_mismatch"
#: The committed hyperparameters leave the execution profile that the task's
#: chain policy fingerprint pinned before the task was assigned (ADR 0044).
FINDING_EXECUTION_PROFILE_MISMATCH = "execution_profile_mismatch"
#: The committed update disagrees with the transcript's start/final states at
#: an audited coordinate, or its binding material does not open (ADR 0045).
FINDING_UPDATE_BINDING_MISMATCH = "update_binding_mismatch"
#: The verifier cannot evaluate the binding (chain context, model layout, or
#: every sampled coordinate outside the modelled layout). Soft.
FINDING_UPDATE_BINDING_UNAVAILABLE = "update_binding_unavailable"
#: The round did not start from the chain-canonical global model (ADR 0046).
FINDING_START_STATE_MISMATCH = "start_state_not_global"
#: The canonical global model could not be established. Soft.
FINDING_GLOBAL_MODEL_UNAVAILABLE = "global_model_unavailable"
#: The reveal does not open the seed's beacon (pre-ADR-0043 worker), so the
#: seed cannot be tied to the audited epoch. Soft, like the above.
FINDING_SEED_UNBOUND = "round_seed_unbound"
#: A v3 round did not start from an empty optimizer state (ADR 0049).
FINDING_OPTIMIZER_NOT_RESET = "optimizer_state_not_reset"
#: A v3 reveal's successor optimizer state does not hash to the next leaf's
#: committed `optimizer_before` (ADR 0049).
FINDING_OPTIMIZER_SUCCESSOR_MISMATCH = "optimizer_successor_mismatch"
#: The re-executed optimizer state disagrees with the committed successor
#: state beyond tolerance, or has a different layout (ADR 0049).
FINDING_OPTIMIZER_STATE_MISMATCH = "optimizer_state_mismatch"

#: Optimizers whose state the v3 successor check is defined for. AdamW's
#: second moment `v ≈ g²` sits below the state-hash grid, so its continuity
#: stays undecided (soft) until it has its own quantization (ADR 0049).
_OPTIMIZER_CONTINUITY_SUPPORTED = AUDITABLE_OPTIMIZERS

#: Findings that describe what the verifier could not determine rather than
#: what the worker did. Alone they yield INCONCLUSIVE, never FAIL.
_SOFT_FINDINGS = frozenset(
    {
        FINDING_NOT_REEXECUTABLE,
        FINDING_TRAJECTORY_UNAVAILABLE,
        FINDING_SEED_UNBOUND,
        FINDING_UPDATE_BINDING_UNAVAILABLE,
        FINDING_GLOBAL_MODEL_UNAVAILABLE,
    }
)

#: Reveal labels that must name the audited scope when present (v1 reveals
#: already carried them; v2 requires them).
_CONTEXT_LABELS = ("task_id", "epoch", "shard_index")


def default_epsilon(scale_log2: int = DEFAULT_SCALE_LOG2) -> float:
    """Tolerance floor for check 4.

    Anything below one quantization unit is invisible to the state hash, so a
    tighter ε cannot catch more cheating — it can only reject honest workers
    whose hardware reassociates differently. The 8x margin is a starting
    point, NOT a calibrated value: docs/FLPOW_SECURITY.md makes measuring the
    honest false-positive rate on target hardware an exit criterion.
    """
    return 8.0 * (2.0 ** -int(scale_log2))


def evidence_hash(
    findings: Sequence["AuditFinding"], policy_id: int | None = None
) -> bytes | None:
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
    bound_policy = (
        int(policy_id).to_bytes(4, "little", signed=False)
        if policy_id is not None
        else b"\xff" * 4
    )
    return hashlib.sha256(b"FLCHAIN-POTT-EVIDENCE-V2" + bound_policy + payload).digest()


@dataclass(slots=True)
class AuditFinding:
    kind: str
    step: int = -1
    detail: str = ""


class AuditPolicyIncompatible(RuntimeError):
    """The chain audit policy does not match this verifier's runtime.

    Raised by an ε policy provider when the chain-side model/runtime
    fingerprint is incompatible. The auditor converts this into an
    INCONCLUSIVE verdict so the voter abstains instead of using a local ε.
    """


class AuditPolicyUnavailable(AuditPolicyIncompatible):
    """The chain policy snapshot cannot be read for this audit."""


class AuditVerdict(str, Enum):
    """Three-valued audit outcome (FL-002).

    ``PASS`` and ``FAIL`` are assertions about the worker. ``INCONCLUSIVE``
    is an assertion about the verifier's ability to determine either of the
    former: no reexecutor, unsupported model/optimizer/dtype, incompatible
    runtime fingerprint, or a DA/local-execution failure. Voters must abstain
    on ``INCONCLUSIVE`` rather than casting either worker verdict.
    """

    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


@dataclass(slots=True)
class TranscriptAuditResult:
    #: Backwards-compatible boolean projection of ``verdict``. New code MUST
    #: branch on ``verdict``; this field exists for older call sites and is
    #: never true for an INCONCLUSIVE result.
    passed: bool
    #: 0..10_000. Full marks only for PASS (every selected step re-executed
    #: within tolerance). FAIL and INCONCLUSIVE both score zero.
    score_bps: int
    findings: list[AuditFinding] = field(default_factory=list)
    steps_checked: int = 0
    steps_reexecuted: int = 0
    #: Largest observed `‖θ_recomputed − θ_claimed‖_∞`, for ε calibration.
    max_deviation: float = 0.0
    #: The authoritative three-state verdict. Defaults to a projection of the
    #: legacy ``passed`` argument only when the full PASS invariant below is
    #: satisfied.
    verdict: AuditVerdict = AuditVerdict.FAIL
    #: Number of beacon-selected steps this result was required to inspect.
    expected_steps: int = 0
    #: Immutable chain policy snapshot used for epsilon/runtime checks.
    policy_id: int | None = None
    #: Chain policy floor for the number of re-executed selected steps.
    min_reexecuted_steps: int = 1

    def __post_init__(self) -> None:
        requested_pass = self.verdict is AuditVerdict.PASS or self.passed
        pass_invariant = (
            not self.findings
            and self.expected_steps > 0
            and self.steps_checked == self.expected_steps
            and self.steps_reexecuted == self.expected_steps
            and self.steps_reexecuted >= self.min_reexecuted_steps
        )
        if requested_pass and pass_invariant:
            self.verdict = AuditVerdict.PASS
            self.passed = True
            self.score_bps = 10_000
        elif requested_pass:
            # A legacy caller setting only ``passed=True`` must never recreate
            # the original structural-only PASS bug.
            self.verdict = AuditVerdict.INCONCLUSIVE
            self.passed = False
            self.score_bps = 0
        else:
            self.passed = False
            if self.verdict is not AuditVerdict.FAIL:
                self.score_bps = 0

    @property
    def evidence(self) -> bytes | None:
        return evidence_hash(self.findings, self.policy_id)


class TranscriptAuditor:
    """Audits one worker's round against its on-chain PoTT commitment.

    `chain` must expose `get_dataset_commitment` (or `dataset_commitment_at`)
    and `get_commitment_transcript_meta`; `reexecutor` is an optional
    single-step re-execution backend (see `TorchStepReexecutor`). Without a
    re-executor checks 0–3 still run, but a structurally sound round is
    returned as `AuditVerdict.INCONCLUSIVE` — PASS requires every selected
    step to be re-executed within tolerance.
    """

    def __init__(
        self,
        chain: Any,
        *,
        reexecutor: Any = None,
        epsilon: float | None = None,
        global_model: Any = None,
    ) -> None:
        self._chain = chain
        self._reexecutor = reexecutor
        self._epsilon = epsilon
        #: Optional `(task_id=, epoch=, shard_index=) -> list[float]`: the
        #: float32 model a round of that epoch must start from, in update
        #: order (ADR 0046). Production verifiers configure it; without it
        #: the start state is not compared.
        self._global_model = global_model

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
            # A missing shared-FS/DA object cannot prove whether the worker
            # withheld it or the transport/mount failed. Until the protocol
            # has a worker-signed publication receipt, that ambiguity is an
            # infrastructure outcome: abstain, never slash and never PASS.
            return TranscriptAuditResult(
                False,
                0,
                [AuditFinding(FINDING_NO_REVEAL)],
                0,
                0,
                0.0,
                AuditVerdict.INCONCLUSIVE,
            )
        if steps is None:
            # The chain could not scope this audit — no pinned beacon, or the
            # commitment carried no PoTT binding. That is a verifier/chain
            # capability failure, not evidence against the worker: abstain.
            return TranscriptAuditResult(
                False,
                0,
                [
                    AuditFinding(
                        FINDING_NOT_REEXECUTABLE, detail="no audited steps on chain"
                    )
                ],
                0,
                0,
                0.0,
                AuditVerdict.INCONCLUSIVE,
            )
        expected_steps = [int(step) for step in steps]
        if not expected_steps:
            return TranscriptAuditResult(
                False,
                0,
                [
                    AuditFinding(
                        FINDING_NOT_REEXECUTABLE, detail="empty audited step set"
                    )
                ],
                0,
                0,
                0.0,
                AuditVerdict.INCONCLUSIVE,
            )

        payload = (
            reveal if isinstance(reveal, dict) else getattr(reveal, "__dict__", None)
        )
        envelope_beacon: Any = None
        if isinstance(payload, dict) and "transcript" in payload:
            # The worker publishes ONE reveal envelope carrying both the DP
            # material (M7) and the transcript opening (P2b); unwrap ours.
            # The DP half's `chain_beacon` is validated as canonical by the
            # DP evaluator, so the round seed must come from the same one.
            envelope_beacon = payload.get("chain_beacon")
            payload = payload.get("transcript")
        if not isinstance(payload, dict) or "steps" not in payload:
            return TranscriptAuditResult(False, 0, [AuditFinding(FINDING_MALFORMED)])

        try:
            scale_log2 = int(payload.get("scale_log2", DEFAULT_SCALE_LOG2))
            seed = bytes.fromhex(payload["seed"])
            model_root = bytes.fromhex(payload["model_root"])
            transcript_root = bytes.fromhex(payload["transcript_root"])
            salt = bytes.fromhex(payload["dataset_salt"])
            hyper_params = dict(payload["hyper_params"])
            raw_steps = payload["steps"]
            if not isinstance(raw_steps, list):
                raise TypeError("steps must be a list")
            revealed: dict[int, dict[str, Any]] = {}
            disclosed = 0
            for entry in raw_steps:
                if not isinstance(entry, dict):
                    raise TypeError("step entry must be an object")
                raw_index = entry["index"]
                if isinstance(raw_index, bool) or not isinstance(raw_index, int):
                    raise TypeError("step index must be an integer")
                if raw_index in revealed:
                    raise ValueError(f"duplicate step index {raw_index}")
                revealed[raw_index] = entry
                disclosed += len(entry.get("batch") or [])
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
            findings.append(
                AuditFinding(
                    FINDING_NO_DATASET_COMMITMENT,
                    detail="verifier cannot resolve a chain dataset commitment",
                )
            )
            return TranscriptAuditResult(
                False, 0, findings, 0, 0, 0.0, AuditVerdict.INCONCLUSIVE
            )
        data_root, committed_records = committed

        on_chain = self._chain_transcript_meta(task_id, worker, epoch, shard_index)
        if on_chain is None:
            # Without the on-chain transcript binding the verifier cannot pin
            # the reveal to the committed trajectory. This is a verifier/chain
            # capability failure, not proof that the worker cheated.
            findings.append(
                AuditFinding(
                    FINDING_NOT_REEXECUTABLE,
                    detail="no on-chain transcript metadata available",
                )
            )
            return TranscriptAuditResult(
                False, 0, findings, 0, 0, 0.0, AuditVerdict.INCONCLUSIVE
            )
        try:
            chain_scale_log2 = int(on_chain["scale_log2"])
            chain_num_leaves = int(on_chain["num_leaves"])
            hyper_scale_log2 = int(hyper_params["scale_log2"])
            hyper_num_steps = int(hyper_params["num_steps"])
            pott_version = hyper_params.get("pott_version", 1)
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            findings.append(
                AuditFinding(
                    FINDING_NOT_REEXECUTABLE,
                    detail=f"chain transcript profile unavailable: {str(exc)[:120]}",
                )
            )
            return TranscriptAuditResult(
                False, 0, findings, 0, 0, 0.0, AuditVerdict.INCONCLUSIVE
            )
        if (
            isinstance(pott_version, bool)
            or pott_version not in POTT_VERSIONS_SUPPORTED
        ):
            # Bound by `training_commitment`; an unknown format is the
            # worker's own declaration, not a verifier capability gap.
            findings.append(
                AuditFinding(FINDING_MALFORMED, detail=f"pott_version={pott_version!r}")
            )
            return TranscriptAuditResult(False, 0, findings)
        #: v2 declared at commitment time makes every v2 field mandatory.
        v2 = pott_version >= 2
        #: v3 adds the optimizer-state openings (ADR 0049).
        v3 = pott_version >= 3
        #: v4 hashes trainable parameters only and binds the frozen ones by
        #: `frozen_root`; optimizer states are lossless (ADR 0052).
        v4 = pott_version >= 4
        if (
            scale_log2 != chain_scale_log2
            or scale_log2 != hyper_scale_log2
            or chain_num_leaves != hyper_num_steps
        ):
            # These are three preimages supplied/committed by the worker, not
            # a verifier capability question. Letting them diverge permits a
            # coarse reveal grid to masquerade as the calibrated profile.
            findings.append(
                AuditFinding(
                    FINDING_COMMITMENT_MISMATCH,
                    detail="transcript scale/length profile",
                )
            )
            return TranscriptAuditResult(False, 0, findings)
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
        if bytes(on_chain.get("training_commitment", b"")) != expected_commitment:
            # Either the worker trained on a dataset other than the one it
            # pre-committed, or it lied about a hyperparameter in the
            # reveal. Both land here, and both are fatal.
            findings.append(AuditFinding(FINDING_COMMITMENT_MISMATCH))
            return TranscriptAuditResult(False, 0, findings)
        if bytes(on_chain.get("transcript_root", b"")) != transcript_root:
            findings.append(
                AuditFinding(FINDING_COMMITMENT_MISMATCH, detail="transcript_root")
            )
            return TranscriptAuditResult(False, 0, findings)

        # --- context: the reveal must describe THIS audit's round ---------
        # Deliberately AFTER the chain binding resolved and matched: a
        # verifier that scoped its query wrongly never gets this far (it
        # abstains above), so a mismatch here is the worker describing the
        # committed transcript as some other round's.
        context_error = _context_mismatch(
            payload,
            {"task_id": task_id, "epoch": epoch, "shard_index": shard_index},
        )
        if context_error is not None:
            findings.append(
                AuditFinding(FINDING_CONTEXT_MISMATCH, detail=context_error)
            )
            return TranscriptAuditResult(False, 0, findings)

        # --- seed: derived from the beacon for THIS task/epoch/shard -----
        findings.extend(
            _seed_findings(
                payload.get("training_beacon"),
                envelope_beacon,
                required=v2,
                seed=seed,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
            )
        )

        # --- continuity: every step starts where the previous one ended ---
        # Findings accumulate rather than return, so the per-step checks
        # below still report WHICH audited steps were also wrong.
        trajectory_findings = _trajectory_findings(
            payload.get("trajectory"),
            num_leaves=chain_num_leaves,
            model_root=model_root,
            transcript_root=transcript_root,
            required=v2,
            empty_optimizer=(
                optimizer_state_hash([], scale_log2=scale_log2, version=pott_version)
                if v3
                else None
            ),
        )
        findings.extend(trajectory_findings)
        #: The verified skeleton, for the v3 successor check. Without one
        #: the trajectory is already a hard finding.
        skeleton = (
            payload["trajectory"] if v3 and not trajectory_findings else None
        )

        # A v4 step is re-executed on THIS verifier's frozen parameters (the
        # reveal carries only trainable ones), so they must be the base the
        # worker bound in `frozen_root`. The worker's value is already bound
        # by `training_commitment`; a verifier holding another base cannot
        # tell a cheat from its own misconfiguration, so it abstains (ADR
        # 0052). The update binding below maps coordinates through the same
        # layout, so it abstains too. A chain policy that pins `frozen_root` turns a worker-side
        # mismatch into an execution-profile FAIL instead.
        reexecution_blocked: str | None = None
        if v4 and self._reexecutor is not None:
            reexecution_blocked = _frozen_root_mismatch(
                self._reexecutor, hyper_params.get("frozen_root")
            )

        # --- update binding: the submitted update IS this trajectory's ----
        if v2:
            if trajectory_findings:
                final_state_hash = None
            else:
                final_state_hash = bytes.fromhex(
                    payload["trajectory"][-1]["state_after"]
                )
            findings.extend(
                self._update_binding_findings(
                    payload.get("update_binding"),
                    worker=worker,
                    task_id=task_id,
                    epoch=epoch,
                    shard_index=shard_index,
                    start_state_hash=model_root,
                    final_state_hash=final_state_hash,
                    scale_log2=scale_log2,
                    trainable_only=v4,
                    layout_blocked=reexecution_blocked,
                )
            )

        batch_size = int(hyper_params.get("batch_size", 0))
        checked = 0
        reexecuted = 0
        max_deviation = 0.0
        try:
            (
                epsilon,
                policy_id,
                min_reexecuted_steps,
                expected_hyper_params,
                profile_chain_bound,
            ) = self._resolve_policy(
                worker=worker,
                task_id=task_id,
                epoch=epoch,
                shard_index=shard_index,
                fallback=default_epsilon(scale_log2),
            )
        except AuditPolicyIncompatible as exc:
            findings.append(
                AuditFinding(
                    FINDING_NOT_REEXECUTABLE,
                    detail=f"chain audit policy incompatible: {exc}",
                )
            )
            return TranscriptAuditResult(
                passed=False,
                score_bps=0,
                findings=findings,
                verdict=AuditVerdict.INCONCLUSIVE,
                expected_steps=len(expected_steps),
            )

        profile_mismatch = _execution_profile_mismatch(
            hyper_params, expected_hyper_params
        )
        if profile_mismatch is not None and profile_chain_bound:
            # The chain pinned this profile (policy fingerprint) before the
            # task was assigned, the worker preflight refuses to run any
            # other, and `training_commitment` binds the worker to the
            # hyperparameters it revealed. Training something cheaper than
            # the calibrated profile is exactly what an audit must slash;
            # abstaining here would make it free (ADR 0044).
            findings.append(
                AuditFinding(
                    FINDING_EXECUTION_PROFILE_MISMATCH,
                    detail=f"committed hyperparameters leave the chain profile: {profile_mismatch}",
                )
            )
            return TranscriptAuditResult(
                passed=False,
                score_bps=0,
                findings=findings,
                verdict=AuditVerdict.FAIL,
                expected_steps=len(expected_steps),
                policy_id=policy_id,
                min_reexecuted_steps=min_reexecuted_steps,
            )
        if profile_mismatch is not None:
            findings.append(
                AuditFinding(
                    FINDING_NOT_REEXECUTABLE,
                    detail=(
                        "committed worker hyperparameters are outside the "
                        f"calibrated execution profile: {profile_mismatch}"
                    ),
                )
            )
            return TranscriptAuditResult(
                passed=False,
                score_bps=0,
                findings=findings,
                verdict=AuditVerdict.INCONCLUSIVE,
                expected_steps=len(expected_steps),
                policy_id=policy_id,
                min_reexecuted_steps=min_reexecuted_steps,
            )

        # --- v4: the frozen parameters are the committed ones ----------
        if len(expected_steps) < min_reexecuted_steps:
            findings.append(
                AuditFinding(
                    FINDING_NOT_REEXECUTABLE,
                    detail=(
                        f"chain selected {len(expected_steps)} steps but policy "
                        f"requires at least {min_reexecuted_steps}"
                    ),
                )
            )
            return TranscriptAuditResult(
                passed=False,
                score_bps=0,
                findings=findings,
                verdict=AuditVerdict.INCONCLUSIVE,
                expected_steps=len(expected_steps),
                policy_id=policy_id,
                min_reexecuted_steps=min_reexecuted_steps,
            )

        for step in expected_steps:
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
                    entry["state_before"], scale_log2=scale_log2, version=pott_version
                )
                leaf = transcript_leaf(
                    step,
                    state_before_hash,
                    optimizer_state_hash(
                        entry["optimizer_before"],
                        scale_log2=scale_log2,
                        version=pott_version,
                    ),
                    state_hash(
                        entry["state_after"],
                        scale_log2=scale_log2,
                        version=pott_version,
                    ),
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
                findings.append(AuditFinding(FINDING_MODEL_ROOT_MISMATCH, step=step))
                continue
            if not verify_merkle_path(
                leaf, step, path, transcript_root, num_leaves=chain_num_leaves
            ):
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
                if not verify_merkle_path(
                    record_leaf,
                    record_index,
                    record_path,
                    data_root,
                    num_leaves=committed_records,
                ):
                    record_ok = False
                    break
            if not record_ok:
                findings.append(AuditFinding(FINDING_RECORD_PATH_INVALID, step=step))
                continue

            # --- check 1b (v3): the successor optimizer state is committed --
            successor: list[float] | None = None
            if skeleton is not None and step + 1 < chain_num_leaves:
                successor, successor_finding = _successor_optimizer_state(
                    entry.get("optimizer_after"),
                    committed=skeleton[step + 1]["optimizer_before"],
                    scale_log2=scale_log2,
                    version=pott_version,
                    step=step,
                )
                if successor_finding is not None:
                    findings.append(successor_finding)
                    continue

            # --- check 3: the batch is PRF(seed, i), not one it chose -----
            # MED-9: the PRF's dataset size is the CHAIN's committed n_records,
            # never the reveal's self-reported one — otherwise a worker that
            # inflated its committed dataset could force a cheaper batch.
            expected_indices = derive_batch_indices(
                seed, step, batch_size, committed_records
            )
            if [int(opened["index"]) for opened in batch] != expected_indices:
                findings.append(AuditFinding(FINDING_BATCH_MISMATCH, step=step))
                continue

            # --- check 4: re-execute one step, compare with tolerance -----
            if self._reexecutor is None:
                continue
            if reexecution_blocked is not None:
                findings.append(
                    AuditFinding(
                        FINDING_NOT_REEXECUTABLE, step=step, detail=reexecution_blocked
                    )
                )
                continue
            #: Converts optimizer-state deviation into parameter units: a
            #: buffer error `d` moves the next SGD step by at most `lr · d`,
            #: so `lr · ‖o' − o‖_∞ ≤ ε` gives the worker no more freedom
            #: than the parameter tolerance already does (ADR 0049).
            optimizer_weight = 0.0
            if successor is not None:
                optimizer_weight, unsupported = _optimizer_weight(
                    hyper_params, successor, epsilon
                )
                if unsupported is not None:
                    findings.append(
                        AuditFinding(
                            FINDING_NOT_REEXECUTABLE, step=step, detail=unsupported
                        )
                    )
                    continue
            try:
                if successor is None:
                    candidates = [
                        (parameters, None, ())
                        for parameters in recompute_candidates(
                            self._reexecutor,
                            state_before=entry["state_before"],
                            optimizer_before=entry["optimizer_before"],
                            batch=[opened["record"] for opened in batch],
                            hyper_params=hyper_params,
                            claimed=entry["state_after"],
                        )
                    ]
                else:
                    candidates = recompute_candidates_with_optimizer(
                        self._reexecutor,
                        state_before=entry["state_before"],
                        optimizer_before=entry["optimizer_before"],
                        batch=[opened["record"] for opened in batch],
                        hyper_params=hyper_params,
                        claimed=entry["state_after"],
                    )
            except TieOverflowError as overflow:
                finding = tie_overflow_finding(
                    overflow,
                    entry["state_after"],
                    epsilon=epsilon,
                    step=step,
                    successor=successor,
                    optimizer_weight=optimizer_weight,
                )
                if finding is not None:
                    findings.append(finding)
                    continue
                # A guided replay matched: a genuine execution of this step,
                # so it counts as re-executed exactly like an enumerated one.
                guided = guided_overflow_deviation(
                    overflow,
                    entry["state_after"],
                    successor=successor,
                    optimizer_weight=optimizer_weight,
                )
                max_deviation = max(max_deviation, guided)
                reexecuted += 1
                continue
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    AuditFinding(
                        FINDING_NOT_REEXECUTABLE, step=step, detail=str(exc)[:120]
                    )
                )
                continue
            if not candidates:
                findings.append(AuditFinding(FINDING_NOT_REEXECUTABLE, step=step))
                continue
            # Every candidate is a genuine execution of this step (the primary
            # one, plus one per winner assignment of near-tied max-pool
            # windows); an honest worker's state matches one of them. Under
            # v3 the parameters and the optimizer state must match the SAME
            # candidate.
            parameter_deviation = min(
                _max_abs_difference(theta, entry["state_after"])
                for theta, _optimizer, _markers in candidates
            )
            if successor is not None:
                candidates = [
                    candidate
                    for candidate in candidates
                    if _same_layout(candidate[1], candidate[2], successor)
                ]
            if successor is not None and not candidates:
                # The verifier's own execution fixes the layout, and the
                # successor is the worker's committed state: a different
                # shape is a forged state, never a verifier gap. A wrong
                # parameter state is reported as such first.
                if math.isfinite(parameter_deviation) and parameter_deviation > epsilon:
                    findings.append(
                        AuditFinding(
                            FINDING_STEP_MISMATCH,
                            step=step,
                            detail=f"linf={parameter_deviation:.3e}>eps={epsilon:.3e}",
                        )
                    )
                else:
                    findings.append(
                        AuditFinding(
                            FINDING_OPTIMIZER_STATE_MISMATCH,
                            step=step,
                            detail="optimizer state layout differs from re-execution",
                        )
                    )
                continue
            deviation = min(
                _combined_deviation(
                    theta,
                    entry["state_after"],
                    optimizer,
                    successor,
                    optimizer_weight,
                )
                for theta, optimizer, _markers in candidates
            )
            if not math.isfinite(deviation):
                # A verifier-side NaN/Inf or incompatible model length cannot
                # prove worker misconduct. It also can never satisfy PASS:
                # IEEE comparisons make ``nan > epsilon`` false.
                findings.append(
                    AuditFinding(
                        FINDING_NOT_REEXECUTABLE,
                        step=step,
                        detail="non-finite or incompatible re-executed state",
                    )
                )
                continue
            max_deviation = max(max_deviation, deviation)
            reexecuted += 1
            if parameter_deviation > epsilon:
                findings.append(
                    AuditFinding(
                        FINDING_STEP_MISMATCH,
                        step=step,
                        detail=f"linf={parameter_deviation:.3e}>eps={epsilon:.3e}",
                    )
                )
            elif deviation > epsilon:
                findings.append(
                    AuditFinding(
                        FINDING_OPTIMIZER_STATE_MISMATCH,
                        step=step,
                        detail=f"lr*linf={deviation:.3e}>eps={epsilon:.3e}",
                    )
                )

        # Protocol 13: the chain-selected five-step set contains a contiguous
        # window. Re-execute it without resetting to claimed intermediate states.
        # The same calibrated epsilon covers the whole window, not 3*epsilon.
        if len(expected_steps) >= 5 and not findings and reexecuted == len(expected_steps):
            windows = audit_rollout_windows(expected_steps)
            if not windows:
                findings.append(AuditFinding(
                    FINDING_NOT_REEXECUTABLE, detail="chain selection lacks a rollout window",
                ))
            for window in windows:
                entries = [dict(revealed[index], batch=[
                    opened["record"] for opened in revealed[index]["batch"]
                ]) for index in window]
                try:
                    rollout = continuous_rollout_search(
                        self._reexecutor, entries, hyper_params, epsilon=epsilon,
                    )
                except Exception as exc:  # backend/branch budget is never worker guilt
                    findings.append(AuditFinding(
                        FINDING_NOT_REEXECUTABLE, step=window[0],
                        detail=f"continuous rollout unavailable: {str(exc)[:100]}",
                    ))
                    continue
                max_deviation = max(max_deviation, rollout.deviation)
                if rollout.deviation > epsilon:
                    findings.append(AuditFinding(
                        FINDING_NOT_REEXECUTABLE if rollout.guided else FINDING_ROLLOUT_MISMATCH,
                        step=window[0],
                        detail=f"window_linf={rollout.deviation:.3e}>eps={epsilon:.3e}; guided={rollout.guided}",
                    ))

        expected_checked = len(expected_steps)
        hard_findings = [
            finding for finding in findings if finding.kind not in _SOFT_FINDINGS
        ]
        if hard_findings:
            verdict = AuditVerdict.FAIL
        elif (
            findings
            or self._reexecutor is None
            or checked != expected_checked
            or reexecuted != expected_checked
        ):
            # Structural checks alone can never justify PASS. A missing
            # reexecutor, an exception while rebuilding the model/optimizer,
            # or an unavailable chain binding is a verifier-capability gap:
            # abstain rather than slash the worker.
            if not findings and self._reexecutor is None:
                findings.append(
                    AuditFinding(
                        FINDING_NOT_REEXECUTABLE,
                        detail="no reexecutor configured; PASS requires re-execution",
                    )
                )
            verdict = AuditVerdict.INCONCLUSIVE
        else:
            verdict = AuditVerdict.PASS

        return TranscriptAuditResult(
            passed=verdict is AuditVerdict.PASS,
            score_bps=10_000 if verdict is AuditVerdict.PASS else 0,
            findings=findings,
            steps_checked=checked,
            steps_reexecuted=reexecuted,
            max_deviation=max_deviation,
            verdict=verdict,
            expected_steps=expected_checked,
            policy_id=policy_id,
            min_reexecuted_steps=min_reexecuted_steps,
        )

    # -- chain reads -----------------------------------------------------

    def _update_binding_findings(
        self,
        binding: Any,
        *,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        start_state_hash: bytes,
        final_state_hash: bytes | None,
        scale_log2: int,
        trainable_only: bool = False,
        layout_blocked: str | None = None,
    ) -> list[AuditFinding]:
        """ADR 0045: the committed update equals `clip · (θ_k − θ_0)`.

        Checked on `UPDATE_BINDING_COORDS` coordinates drawn from the delayed
        audit beacon. Chain facts come from the chain, the layout from this
        verifier's own model; the reveal supplies only openings.
        """
        def unavailable(detail: str) -> list[AuditFinding]:
            return [AuditFinding(FINDING_UPDATE_BINDING_UNAVAILABLE, detail=detail)]

        # The chain decides whether there is an update to bind at all: a V1
        # (norm-only) commitment has none, and an unreadable context is this
        # verifier's problem. Only a context proving a committed vector makes
        # a missing opening the worker's omission.
        reader = getattr(self._chain, "update_binding_context", None)
        if not callable(reader):
            return unavailable("chain client cannot read the update binding context")
        try:
            context = reader(task_id, worker, epoch, shard_index)
        except Exception as exc:  # noqa: BLE001 - RPC failure is not worker guilt
            return unavailable(f"update binding context: {str(exc)[:100]}")
        if not context:
            return unavailable("chain has no update binding context")
        if context.get("has_update", True) is False:
            # Norm-only (V1) commitment: nothing was submitted to bind.
            return []
        if binding is None:
            return [AuditFinding(FINDING_MALFORMED, detail="update_binding missing")]
        if final_state_hash is None:
            # The trajectory is already a hard finding; there is no committed
            # final state to bind against.
            return []
        if layout_blocked is not None:
            # v4: this verifier's frozen set is not the worker's, so its
            # trainable offsets cannot locate the worker's coordinates.
            return unavailable(layout_blocked)
        layouts_reader = getattr(self._reexecutor, "parameter_layouts", None)
        if not callable(layouts_reader):
            return unavailable("verifier cannot derive the model layout")
        try:
            layouts = layouts_reader()
            beacon = bytes(context["beacon"])
            update_root = bytes(context["update_root"])
            vector_len = int(context["vector_len"])
            bits = int(context["quantization_bits"])
            num_shards = int(context["num_shards"])
        except Exception as exc:  # noqa: BLE001
            return unavailable(f"update binding inputs: {str(exc)[:100]}")

        from .sketch import verify_coordinate_opening
        from .update_binding import layouts_have_no_buffers, map_update_coordinate

        global_state: list[float] | None = None
        global_findings: list[AuditFinding] = []
        if self._global_model is not None and layouts_have_no_buffers(layouts):
            try:
                raw_global = list(
                    self._global_model(
                        task_id=task_id, epoch=epoch, shard_index=shard_index
                    )
                )
                checked_global: list[float] = []
                for value in raw_global:
                    if isinstance(value, bool) or not isinstance(value, (int, float)):
                        raise ValueError("global model contains non-numeric value")
                    fval = float(value)
                    if not math.isfinite(fval):
                        raise ValueError("global model contains non-finite value")
                    checked_global.append(fval)
                global_state = checked_global
            except Exception as exc:  # noqa: BLE001 - unavailability, not guilt
                global_findings = [
                    AuditFinding(
                        FINDING_GLOBAL_MODEL_UNAVAILABLE, detail=str(exc)[:120]
                    )
                ]

        def mismatch(detail: str, step: int = -1) -> list[AuditFinding]:
            return [
                AuditFinding(FINDING_UPDATE_BINDING_MISMATCH, step=step, detail=detail)
            ]

        expected = derive_update_coordinates(beacon, vector_len, UPDATE_BINDING_COORDS)
        try:
            clip_scale = binding["clip_scale"]
            entries = list(binding["coordinates"])
            if isinstance(clip_scale, bool) or not isinstance(clip_scale, (int, float)):
                raise TypeError("clip_scale must be a number")
            clip_scale = float(clip_scale)
            indices = [int(entry["index"]) for entry in entries]
        except (KeyError, TypeError, ValueError) as exc:
            return [AuditFinding(FINDING_MALFORMED, detail=f"update_binding: {exc}")]
        if not (math.isfinite(clip_scale) and 0.0 < clip_scale <= 1.0):
            return mismatch(f"clip_scale {clip_scale!r} outside (0, 1]")
        if indices != expected:
            return mismatch("opened coordinates are not the beacon-selected set")

        theta_unit = 2.0 ** -int(scale_log2)
        update_unit = 2.0 ** -bits
        # θ_0 and θ_k are each within half a state unit of the true floats,
        # so their difference is within one; the update adds half its unit.
        tolerance = clip_scale * theta_unit + update_unit
        checked = 0
        for entry in entries:
            index = int(entry["index"])
            try:
                value = int(entry["value"])
                salt = bytes.fromhex(entry["salt"])
                proof = [bytes.fromhex(node) for node in entry["proof"]]
            except (KeyError, TypeError, ValueError) as exc:
                return [AuditFinding(FINDING_MALFORMED, detail=f"update_binding: {exc}")]
            if not verify_coordinate_opening(
                update_root, index, value, salt, proof, vector_len=vector_len
            ):
                return mismatch(f"coordinate {index} does not open update_root", index)
            target = map_update_coordinate(
                layouts,
                index,
                vector_len=vector_len,
                num_shards=num_shards,
                shard_index=shard_index,
                # PoTT v4 states hold trainable parameters only (ADR 0052).
                trainable_only=trainable_only,
            )
            if target.kind in ("padding", "frozen"):
                # Padding and (v4) frozen parameters never move, so their
                # committed update is exactly zero.
                if value != 0:
                    return mismatch(
                        f"{target.kind} coordinate {index} is non-zero", index
                    )
                checked += 1
                continue
            if target.kind != "state":
                continue
            start = verify_state_chunk_opening(
                start_state_hash, entry.get("start"), target.state_index
            )
            final = verify_state_chunk_opening(
                final_state_hash, entry.get("final"), target.state_index
            )
            if start is None or final is None:
                return mismatch(f"coordinate {index} state openings are invalid", index)
            if global_state is not None:
                if not 0 <= target.global_index < len(global_state):
                    global_findings = [
                        AuditFinding(
                            FINDING_GLOBAL_MODEL_UNAVAILABLE,
                            detail="global model shorter than the update layout",
                        )
                    ]
                    global_state = None
                else:
                    scaled_global = global_state[target.global_index] * (
                        2.0 ** int(scale_log2)
                    )
                    if not math.isfinite(scaled_global):
                        global_findings = [
                            AuditFinding(
                                FINDING_GLOBAL_MODEL_UNAVAILABLE,
                                detail="global model coordinate overflows fixed-point scale",
                            )
                        ]
                        global_state = None
                    else:
                        expected_start = int(round(scaled_global))
                        # One unit of slack for fleet float32 rounding; a round
                        # started from another model differs by far more.
                        if abs(start - expected_start) > 1:
                            return [
                                AuditFinding(
                                    FINDING_START_STATE_MISMATCH,
                                    step=index,
                                    detail=(
                                        f"coordinate {index}: start {start} != "
                                        f"canonical global {expected_start}"
                                    ),
                                )
                            ]
            expected_value = clip_scale * (final - start) * theta_unit
            if abs(value * update_unit - expected_value) > tolerance:
                return mismatch(
                    f"coordinate {index}: update {value * update_unit:.3e} != "
                    f"clip*(θk-θ0) {expected_value:.3e}",
                    index,
                )
            checked += 1
        if checked == 0:
            return unavailable("no sampled coordinate maps onto the parameter state")
        return global_findings

    def _resolve_policy(
        self,
        *,
        worker: str,
        task_id: int,
        epoch: int,
        shard_index: int,
        fallback: float,
    ) -> tuple[float, int | None, int, dict[str, Any] | None, bool]:
        """Resolve ε and policy identity without trusting a local default.

        A fixed float remains supported for deterministic tests and legacy
        development callers. A callable is a chain-policy provider and must
        return a policy mapping with ``policy_id``, ``epsilon`` and
        ``min_reexecuted_steps``. Missing policy/RPC state is INCONCLUSIVE;
        production never falls back to a verifier-local epsilon.
        """
        epsilon = self._epsilon
        expected_hyper_params: dict[str, Any] | None = None
        # True only when the provider derived `expected_hyper_params` from a
        # runtime whose fingerprint equals the chain policy's. Only then is
        # a mismatch the worker's deviation rather than this verifier's.
        chain_bound = False
        if callable(epsilon):
            try:
                policy = epsilon(
                    worker=worker,
                    task_id=task_id,
                    epoch=epoch,
                    shard_index=shard_index,
                )
            except AuditPolicyIncompatible:
                raise
            except Exception as exc:  # noqa: BLE001 - converted to abstention
                raise AuditPolicyUnavailable(str(exc)[:120]) from exc
            if policy is None:
                raise AuditPolicyUnavailable("no chain audit-policy snapshot")
            if not isinstance(policy, dict):
                # Compatibility for development-only providers used by older
                # tests. Such a result has no chain policy identity and must
                # not be used by the production voter.
                epsilon = policy
                policy_id = None
                min_steps = 1
            else:
                try:
                    epsilon = policy["epsilon"]
                    raw_policy_id = policy["policy_id"]
                    raw_min_steps = policy["min_reexecuted_steps"]
                    if isinstance(raw_policy_id, bool) or isinstance(raw_min_steps, bool):
                        raise TypeError("policy_id and min_reexecuted_steps must be ints")
                    policy_id = int(raw_policy_id)
                    min_steps = int(raw_min_steps)
                    raw_expected = policy.get("expected_hyper_params")
                    if raw_expected is not None and not isinstance(
                        raw_expected, dict
                    ):
                        raise TypeError("expected_hyper_params must be an object")
                    expected_hyper_params = raw_expected
                    chain_bound = (
                        raw_expected is not None
                        and policy.get("expected_hyper_params_chain_bound") is True
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    raise AuditPolicyUnavailable(
                        "malformed chain audit-policy snapshot"
                    ) from exc
                if epsilon is None:
                    raise AuditPolicyUnavailable(
                        "chain audit-policy snapshot missing epsilon"
                    )
                if policy_id < 0 or min_steps <= 0:
                    raise AuditPolicyUnavailable(
                        "invalid policy id or min_reexecuted_steps"
                    )
        else:
            policy_id = None
            min_steps = 1
        if epsilon is None:
            return fallback, policy_id, min_steps, expected_hyper_params, chain_bound
        if isinstance(epsilon, bool):
            raise AuditPolicyUnavailable("audit epsilon is not numeric")
        try:
            resolved = float(epsilon)
        except (TypeError, ValueError):
            raise AuditPolicyUnavailable("audit epsilon is not numeric")
        if not math.isfinite(resolved) or resolved <= 0.0:
            raise AuditPolicyUnavailable(
                "audit epsilon must be finite and positive"
            )
        return resolved, policy_id, min_steps, expected_hyper_params, chain_bound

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


def _context_mismatch(payload: dict[str, Any], scope: dict[str, int]) -> str | None:
    """Describe how the reveal's self-labels disagree with the audit scope.

    A v1 reveal may omit a label; from v2 on every label is required. The
    labels are the worker's own description of the round, so a mismatch is
    attributable to the worker, not to the verifier.
    """
    try:
        version = int(payload.get("version", 1))
    except (TypeError, ValueError):
        return "version"
    for key in _CONTEXT_LABELS:
        if key not in payload:
            if version >= AUDIT_REVEAL_VERSION:
                return f"{key} missing"
            continue
        value = payload[key]
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{key} is not an integer"
        if value != int(scope[key]):
            return f"{key}={value} but audit scope is {int(scope[key])}"
    return None


def _beacon_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        raw = bytes.fromhex(value[2:] if value.startswith("0x") else value)
    else:
        raise TypeError("beacon must be bytes or hex")
    if len(raw) != 32:
        raise ValueError("beacon must be 32 bytes")
    return raw


def _seed_findings(
    training_beacon: Any,
    envelope_beacon: Any,
    *,
    seed: bytes,
    task_id: int,
    epoch: int,
    shard_index: int,
    required: bool = False,
) -> list[AuditFinding]:
    """Tie the revealed batch seed to the audited round (ADR 0043).

    `training_commitment` binds only `H(seed)`, and nothing on chain binds
    the seed to an epoch, so without this a worker could re-commit an old
    round's transcript (roots and all) for a new epoch. Recomputing
    `derive_round_seed(beacon, task, epoch, shard)` makes that a preimage
    problem. Requiring the beacon to equal the envelope's DP `chain_beacon`
    (which the DP evaluator checks is the worker's canonical delayed beacon)
    stops the worker grinding beacons for a convenient batch sequence.
    """
    if training_beacon is None:
        if required:
            # A v2 transcript promised this opening when it was committed.
            return [AuditFinding(FINDING_MALFORMED, detail="training_beacon missing")]
        return [
            AuditFinding(
                FINDING_SEED_UNBOUND,
                detail="reveal does not open the round seed's beacon",
            )
        ]
    try:
        beacon = _beacon_bytes(training_beacon)
    except (TypeError, ValueError) as exc:
        return [AuditFinding(FINDING_MALFORMED, detail=f"training_beacon: {exc}")]
    if derive_round_seed(beacon, task_id, epoch, shard_index) != seed:
        return [
            AuditFinding(
                FINDING_SEED_MISMATCH,
                detail="seed is not derived for this task/epoch/shard",
            )
        ]
    if envelope_beacon is not None:
        try:
            dp_beacon = _beacon_bytes(envelope_beacon)
        except (TypeError, ValueError):
            # The DP evaluator owns the verdict on malformed DP material.
            return []
        if dp_beacon != beacon:
            return [
                AuditFinding(
                    FINDING_SEED_MISMATCH,
                    detail="training beacon differs from the DP chain beacon",
                )
            ]
    return []


def _trajectory_findings(
    trajectory: Any,
    *,
    num_leaves: int,
    model_root: bytes,
    transcript_root: bytes,
    required: bool = False,
    empty_optimizer: bytes | None = None,
) -> list[AuditFinding]:
    """Check the v2 hash-only skeleton against the committed root.

    Exact hash comparisons only: every quantity here is a digest the worker
    itself committed, so there is no floating-point tolerance to extend.
    `empty_optimizer` (v3) is the digest step 0's optimizer state must have:
    a round that starts from a chosen momentum is steered from its first
    step (ADR 0049).
    """
    if trajectory is None:
        if required:
            return [AuditFinding(FINDING_MALFORMED, detail="trajectory missing")]
        return [
            AuditFinding(
                FINDING_TRAJECTORY_UNAVAILABLE,
                detail="reveal carries no trajectory skeleton; continuity unchecked",
            )
        ]
    if not isinstance(trajectory, list) or len(trajectory) != num_leaves:
        return [
            AuditFinding(
                FINDING_MALFORMED,
                detail=f"trajectory must list all {num_leaves} committed steps",
            )
        ]
    parsed: list[tuple[bytes, bytes, bytes, int]] = []
    try:
        for entry in trajectory:
            grad_norm = entry["grad_norm_quantized"]
            if isinstance(grad_norm, bool) or not isinstance(grad_norm, int):
                raise TypeError("grad_norm_quantized must be an integer")
            hashes = tuple(
                bytes.fromhex(entry[key])
                for key in ("state_before", "optimizer_before", "state_after")
            )
            if any(len(digest) != 32 for digest in hashes):
                raise ValueError("trajectory hashes must be 32 bytes")
            parsed.append((*hashes, grad_norm))
        leaves = [
            transcript_leaf(index, before, optimizer, after, grad_norm)
            for index, (before, optimizer, after, grad_norm) in enumerate(parsed)
        ]
    except (KeyError, TypeError, ValueError, OverflowError, AttributeError) as exc:
        return [
            AuditFinding(FINDING_MALFORMED, detail=f"trajectory: {str(exc)[:100]}")
        ]
    if merkle_root(leaves) != transcript_root:
        return [AuditFinding(FINDING_TRAJECTORY_ROOT_MISMATCH)]

    findings: list[AuditFinding] = []
    if parsed and parsed[0][0] != model_root:
        findings.append(AuditFinding(FINDING_MODEL_ROOT_MISMATCH, step=0))
    if parsed and empty_optimizer is not None and parsed[0][1] != empty_optimizer:
        findings.append(
            AuditFinding(
                FINDING_OPTIMIZER_NOT_RESET,
                step=0,
                detail="step 0 optimizer state is not empty",
            )
        )
    for index in range(1, len(parsed)):
        if parsed[index][0] != parsed[index - 1][2]:
            findings.append(
                AuditFinding(
                    FINDING_TRAJECTORY_DISCONTINUITY,
                    step=index,
                    detail="state_before differs from the previous state_after",
                )
            )
    return findings


def tie_overflow_finding(
    overflow: Any,
    claimed: Sequence[float],
    *,
    epsilon: float,
    step: int,
    successor: Sequence[float] | None = None,
    optimizer_weight: float = 0.0,
) -> "AuditFinding | None":
    """Verdict for a step with more near-tied max-pool branches than replayed.

    A claim within epsilon of an execution the guided search tried passes
    (None): each one is a genuine replay of the step. Under v3 the optimizer
    state must match the same replay (`guided_overflow_deviation`). Otherwise
    the coordinates upstream of the tied pools cannot be decided, so they
    abstain (invariant 5: undecidable is INCONCLUSIVE, never FAIL). Every
    other coordinate is branch-independent and still decides: a fabricated
    step fails there, so an all-ties model does not buy an abstention.
    """
    guided = guided_overflow_deviation(
        overflow, claimed, successor=successor, optimizer_weight=optimizer_weight
    )
    if guided is not None and guided <= epsilon:
        return None
    if len(overflow.primary) != len(claimed) or len(overflow.routed) != len(claimed):
        return AuditFinding(FINDING_NOT_REEXECUTABLE, step=step)
    branch_free = max(
        (
            abs(float(actual) - float(value))
            for actual, value, routed in zip(
                overflow.primary, claimed, overflow.routed, strict=True
            )
            if not routed
        ),
        default=0.0,
    )
    if not math.isfinite(branch_free):
        return AuditFinding(FINDING_NOT_REEXECUTABLE, step=step)
    if branch_free > epsilon:
        return AuditFinding(
            FINDING_STEP_MISMATCH,
            step=step,
            detail=f"branch-independent linf={branch_free:.3e}>eps={epsilon:.3e}",
        )
    return AuditFinding(FINDING_NOT_REEXECUTABLE, step=step, detail=str(overflow)[:120])


def overflow_candidates(overflow: Any) -> list[tuple[list[float], Any, tuple[int, ...]]]:
    """The guided search's replays as `(θ, o | None, markers)` triples.

    `step_candidates` reports bare parameter vectors and
    `step_candidates_with_optimizer` reports triples; both normalise here.
    """
    normalised = []
    for candidate in getattr(overflow, "candidates", ()):
        if isinstance(candidate, tuple):
            theta, optimizer, *rest = candidate
            markers = tuple(rest[0]) if rest else ()
            normalised.append(
                (list(theta), None if optimizer is None else list(optimizer), markers)
            )
        else:
            normalised.append((list(candidate), None, ()))
    return normalised


def guided_overflow_deviation(
    overflow: Any,
    claimed: Sequence[float],
    *,
    successor: Sequence[float] | None = None,
    optimizer_weight: float = 0.0,
) -> float | None:
    """Check 4's deviation against the closest guided replay, or None.

    Same rule as an enumerated step: under v3 a replay must have the claimed
    optimizer layout and θ and `o` are taken from that one replay (ADR 0049).
    """
    deviations = []
    for theta, optimizer, markers in overflow_candidates(overflow):
        if len(theta) != len(claimed):
            continue
        if successor is not None and (
            optimizer is None or not _same_layout(optimizer, markers, successor)
        ):
            continue
        deviation = _combined_deviation(
            theta, claimed, optimizer, successor, optimizer_weight
        )
        if math.isfinite(deviation):
            deviations.append(deviation)
    return min(deviations) if deviations else None


def _successor_optimizer_state(
    raw: Any, *, committed: str, scale_log2: int, version: int, step: int
) -> tuple[list[float] | None, AuditFinding | None]:
    """Parse the revealed `o_i` and bind it to leaf `i+1` (ADR 0049).

    The successor leaf already commits `H(o_i)` as its `optimizer_before`, so
    the opening is checked exactly. A v3 worker declared this opening when it
    committed, so omitting it is the worker's failure, not an abstention.
    """
    if raw is None:
        return None, AuditFinding(
            FINDING_MALFORMED, step=step, detail="optimizer_after missing"
        )
    try:
        if not isinstance(raw, list) or any(
            isinstance(value, bool) or not isinstance(value, (int, float))
            for value in raw
        ):
            raise TypeError("optimizer_after must be a list of numbers")
        values = [float(value) for value in raw]
        digest = optimizer_state_hash(values, scale_log2=scale_log2, version=version)
        expected = bytes.fromhex(committed)
    except (TypeError, ValueError, OverflowError) as exc:
        return None, AuditFinding(
            FINDING_MALFORMED, step=step, detail=f"optimizer_after: {str(exc)[:100]}"
        )
    if digest != expected:
        return None, AuditFinding(
            FINDING_OPTIMIZER_SUCCESSOR_MISMATCH,
            step=step,
            detail="optimizer_after does not open the next leaf's optimizer state",
        )
    return values, None


def _frozen_root_mismatch(reexecutor: Any, committed: Any) -> str | None:
    """Why this verifier cannot re-execute a v4 step on its own base, if so."""
    reader = getattr(reexecutor, "frozen_root", None)
    if not callable(reader):
        return "re-executor cannot report its frozen_root (PoTT v4)"
    try:
        own = bytes(reader())
    except Exception as exc:  # noqa: BLE001 - a verifier gap, not worker guilt
        return f"frozen_root unavailable: {str(exc)[:100]}"
    if not isinstance(committed, str) or committed != own.hex():
        return "verifier frozen parameters differ from the committed frozen_root"
    return None


def _optimizer_weight(
    hyper_params: dict[str, Any], successor: Sequence[float], epsilon: float
) -> tuple[float, str | None]:
    """`lr`, or why this verifier cannot decide the optimizer state.

    `epsilon` is accepted for symmetry with the caller; the layout markers
    are compared exactly, so no ε/lr bound is needed to pin them.

    Both reasons are verifier capability gaps (soft). An empty successor
    needs no weight: it can only match an execution that also leaves no
    state, and any other layout is a hard mismatch.
    """
    if not successor:
        return 0.0, None
    optimizer = str(hyper_params.get("optimizer", ""))
    if optimizer not in _OPTIMIZER_CONTINUITY_SUPPORTED:
        return 0.0, f"optimizer-state continuity is not defined for {optimizer!r}"
    try:
        lr = float(hyper_params["learning_rate"])
    except (KeyError, TypeError, ValueError):
        return 0.0, "learning_rate is not numeric"
    if not (math.isfinite(lr) and lr > 0.0):
        return 0.0, "learning_rate must be finite and positive"
    return lr, None


def _same_layout(
    optimizer: Sequence[float],
    markers: Sequence[int],
    claimed: Sequence[float],
) -> bool:
    """Same length and bit-equal parameter-position markers."""
    if len(optimizer) != len(claimed):
        return False
    return all(
        0 <= int(index) < len(claimed)
        and float(claimed[int(index)]) == float(optimizer[int(index)])
        for index in markers
    )


def _combined_deviation(
    theta: Sequence[float],
    claimed_theta: Sequence[float],
    optimizer: Sequence[float] | None,
    claimed_optimizer: Sequence[float] | None,
    optimizer_weight: float,
) -> float:
    """`max(‖θ' − θ‖_∞, lr · ‖o' − o‖_∞)` for one candidate execution."""
    deviation = _max_abs_difference(theta, claimed_theta)
    if claimed_optimizer is None or optimizer is None:
        return deviation
    if not claimed_optimizer:
        return deviation
    return max(
        deviation,
        optimizer_weight * _max_abs_difference(optimizer, claimed_optimizer),
    )


def recompute_candidates_with_optimizer(
    reexecutor: Any, *, claimed: Sequence[float] | None = None, **step: Any
) -> list[Any]:
    """Every honest `(θ_i, o_i)` of one step (ADR 0049).

    A backend that cannot report the optimizer state cannot decide a v3
    step; the caller turns this error into an abstention. ``claimed`` only
    guides the tie search past the exhaustive cap, as in
    `recompute_candidates`.
    """
    enumerate_candidates = getattr(reexecutor, "step_candidates_with_optimizer", None)
    if not callable(enumerate_candidates):
        raise NotImplementedError("re-executor cannot report the optimizer state")
    if claimed is not None:
        step = {**step, "claimed": claimed}
    candidates = []
    for candidate in enumerate_candidates(**step):
        theta, optimizer, *rest = candidate
        markers = tuple(rest[0]) if rest else ()
        candidates.append((list(theta), list(optimizer), markers))
    return candidates


def recompute_candidates(
    reexecutor: Any, *, claimed: Sequence[float] | None = None, **step: Any
) -> list[Any]:
    """Every honest result of one step: `step_candidates` when the backend
    enumerates near-tie branches, else its single `step` result.

    ``claimed`` (the worker's state_after) only guides the tie search past
    the exhaustive cap; it never becomes a candidate itself."""
    enumerate_candidates = getattr(reexecutor, "step_candidates", None)
    if callable(enumerate_candidates):
        if claimed is not None:
            return list(enumerate_candidates(**step, claimed=claimed))
        return list(enumerate_candidates(**step))
    recomputed = reexecutor.step(**step)
    return [] if recomputed is None else [recomputed]


def _max_abs_difference(left: Sequence[float], right: Sequence[float]) -> float:
    """`‖left − right‖_∞`, treating a length mismatch as infinitely far.

    A different parameter count is not a near miss — it is a different model.
    """
    if len(left) != len(right):
        return float("inf")
    maximum = 0.0
    for actual, claimed in zip(left, right, strict=True):
        difference = abs(float(actual) - float(claimed))
        if not math.isfinite(difference):
            return float("inf")
        maximum = max(maximum, difference)
    return maximum


def _execution_profile_mismatch(
    actual: dict[str, Any], expected: dict[str, Any] | None
) -> str | None:
    """Return the first calibrated hyperparameter mismatch, if any.

    The training commitment proves only that the worker chose one immutable
    preimage. It does not prove that this preimage belongs to the runtime
    profile whose epsilon was calibrated. Production policy providers attach
    the locally derived expected fields after matching the on-chain runtime
    fingerprint. A mismatch is policy incompatibility, so callers abstain
    rather than accusing the worker.
    """
    if expected is None:
        return None
    allowed = {
        "batch_size",
        "clip_norm",
        "dp_sigma",
        "dtype",
        "frozen_root",
        "learning_rate",
        "num_steps",
        "optimizer",
        "pott_version",
        "scale_log2",
    }
    if not expected or not set(expected).issubset(allowed):
        return "malformed expected execution profile"
    numeric_fields = {"clip_norm", "dp_sigma", "learning_rate"}
    integer_fields = {"batch_size", "num_steps", "pott_version", "scale_log2"}
    for name, expected_value in expected.items():
        if name == "pott_version" and name not in actual:
            # v1 preimages predate the field; their version is 1.
            actual = {**actual, "pott_version": 1}
        if name not in actual:
            return f"missing {name}"
        try:
            if name in numeric_fields:
                if isinstance(actual[name], bool) or isinstance(expected_value, bool):
                    matches = False
                else:
                    actual_value = float(actual[name])
                    wanted = float(expected_value)
                    matches = (
                        math.isfinite(actual_value)
                        and math.isfinite(wanted)
                        and actual_value == wanted
                    )
            elif name in integer_fields:
                if isinstance(actual[name], bool) or isinstance(expected_value, bool):
                    matches = False
                else:
                    matches = int(actual[name]) == int(expected_value)
            else:
                matches = str(actual[name]) == str(expected_value)
        except (TypeError, ValueError, OverflowError):
            matches = False
        if not matches:
            return f"{name}={actual.get(name)!r}, expected {expected_value!r}"
    return None


def audit_rollout_windows(steps: Sequence[int]) -> list[tuple[int, int, int]]:
    """One canonical three-step window in the authenticated selection."""
    selected = set(steps)
    for start in sorted(selected):
        if start + 1 in selected and start + 2 in selected:
            return [(start, start + 1, start + 2)]
    return []


MAX_ROLLOUT_EXPANSIONS = 64


@dataclass(frozen=True)
class RolloutOutcome:
    deviation: float
    guided: bool
    expansions: int
    replays: int


def continuous_rollout_search(
    reexecutor: Any, entries: Sequence[dict[str, Any]], hyper_params: dict[str, Any],
    *, epsilon: float | None = None, max_expansions: int = MAX_ROLLOUT_EXPANSIONS,
) -> RolloutOutcome:
    """Best-first bottleneck replay; epsilon permits a rejecting lower bound.

    Replays counts candidate executions, including duplicates before sibling
    deduplication. Guided candidates are genuine but not exhaustive: a miss
    cannot establish worker guilt. Budget/backend errors remain unavailable.
    """
    if len(entries) != 3 or max_expansions < 1:
        raise ValueError("rollout requires exactly three steps and a positive expansion budget")
    if epsilon is not None and (not math.isfinite(epsilon) or epsilon < 0):
        raise ValueError("rollout epsilon must be finite and nonnegative")
    if str(hyper_params.get("optimizer")) not in _OPTIMIZER_CONTINUITY_SUPPORTED:
        raise ValueError("optimizer is not supported for continuous replay")
    indices = [int(entry["index"]) for entry in entries]
    if indices != list(range(indices[0], indices[0] + 3)):
        raise ValueError("rollout steps are not contiguous")
    order = itertools.count()
    frontier = [(0.0, next(order), 0, list(entries[0]["state_before"]),
                 list(entries[0]["optimizer_before"]))]
    guided = False
    expansions = replays = 0
    while frontier:
        previous_deviation, _, depth, theta, optimizer = heapq.heappop(frontier)
        if depth == len(entries) or (epsilon is not None and previous_deviation > epsilon):
            return RolloutOutcome(previous_deviation, guided, expansions, replays)
        if expansions >= max_expansions:
            raise ValueError("continuous rollout expansion budget exceeded")
        entry = entries[depth]
        successor = entry.get("optimizer_after")
        weight, unsupported = _optimizer_weight(hyper_params, successor or [], 0.0)
        if unsupported:
            raise ValueError(unsupported)
        expansions += 1
        try:
            candidates = recompute_candidates_with_optimizer(
                reexecutor, state_before=theta, optimizer_before=optimizer,
                batch=entry["batch"], hyper_params=hyper_params,
                claimed=entry["state_after"],
            )
        except TieOverflowError as overflow:
            candidates = overflow_candidates(overflow)
            if not candidates:
                raise
            guided = True
        if not candidates:
            raise ValueError("reexecutor returned no rollout candidates")
        replays += len(candidates)
        siblings = set()
        for after, opt_after, markers in candidates:
            if successor is not None and not _same_layout(opt_after, markers, successor):
                raise ValueError("rollout optimizer layout cannot be reconciled")
            deviation = _combined_deviation(
                after, entry["state_after"], opt_after, successor, weight,
            )
            if not math.isfinite(deviation):
                raise ValueError("non-finite or incompatible rollout state")
            key = (struct.pack(f">{len(after)}d", *after),
                   struct.pack(f">{len(opt_after)}d", *opt_after))
            if key in siblings:
                continue
            siblings.add(key)
            heapq.heappush(frontier, (max(previous_deviation, deviation), next(order),
                                     depth + 1, after, opt_after))
    raise ValueError("reexecutor returned no rollout paths")


def continuous_rollout_deviation(
    reexecutor: Any, entries: Sequence[dict[str, Any]], hyper_params: dict[str, Any],
    **kwargs: Any,
) -> float:
    """Float-only convenience interface to the same rollout search."""
    return continuous_rollout_search(reexecutor, entries, hyper_params, **kwargs).deviation

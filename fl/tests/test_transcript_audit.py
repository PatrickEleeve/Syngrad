"""P2b transcript audit — the check that makes an audit mean something.

The load-bearing test here is the pair
`test_an_honest_round_passes_re_execution` /
`test_a_fabricated_step_is_caught`: before P2b the chain could not tell those
two apart at all, and every other guarantee in the layer rested on it.
"""

from __future__ import annotations

import pytest

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.data_loader import PrfIndexLoader
from flchain_fl.pott import DEFAULT_SCALE_LOG2, derive_audit_steps
from flchain_fl.pott_session import PottConfig, PottSession
from flchain_fl.transcript_audit import (
    FINDING_BATCH_MISMATCH,
    FINDING_COMMITMENT_MISMATCH,
    FINDING_CONTEXT_MISMATCH,
    FINDING_EXECUTION_PROFILE_MISMATCH,
    FINDING_GLOBAL_MODEL_UNAVAILABLE,
    FINDING_LEAF_PATH_INVALID,
    FINDING_MALFORMED,
    FINDING_NO_DATASET_COMMITMENT,
    FINDING_NO_REVEAL,
    FINDING_NOT_REEXECUTABLE,
    FINDING_OPTIMIZER_NOT_RESET,
    FINDING_OPTIMIZER_STATE_MISMATCH,
    FINDING_OPTIMIZER_SUCCESSOR_MISMATCH,
    FINDING_SEED_MISMATCH,
    FINDING_SEED_UNBOUND,
    FINDING_START_STATE_MISMATCH,
    FINDING_STEP_MISMATCH,
    FINDING_TRAJECTORY_DISCONTINUITY,
    FINDING_TRAJECTORY_ROOT_MISMATCH,
    FINDING_TRAJECTORY_UNAVAILABLE,
    FINDING_UPDATE_BINDING_MISMATCH,
    FINDING_UPDATE_BINDING_UNAVAILABLE,
    AuditVerdict,
    TranscriptAuditor,
    TranscriptAuditResult,
    default_epsilon,
    evidence_hash,
)

TASK = 1
EPOCH = 3
WORKER = "worker-0"
STEPS = 4


def _model(torch, frozen=False):
    class Demo(torch.nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.linear = torch.nn.Linear(2, 1)

        def forward(self, input, **kwargs):  # noqa: A002
            return self.linear(input)

    class FrozenBase(torch.nn.Module):
        """A frozen "base" under a trainable head, as LoRA has (ADR 0052)."""

        def __init__(self) -> None:
            super().__init__()
            self.base = torch.nn.Linear(2, 2)
            self.linear = torch.nn.Linear(2, 1)
            self.base.requires_grad_(False)

        def forward(self, input, **kwargs):  # noqa: A002
            return self.linear(self.base(input))

    return FrozenBase() if frozen else Demo()


class _Dataset:
    def __init__(self, torch, size: int) -> None:
        self._items = [
            {
                "input": torch.tensor([float(i), float(i) + 1.0]),
                "target": torch.tensor([float(i) * 0.5]),
            }
            for i in range(size)
        ]

    def __len__(self) -> int:
        return len(self._items)

    def __getitem__(self, index: int) -> dict:
        return self._items[index]


def _factory(torch, frozen=False, seed=0):
    """The auditor's rebuild of the worker's model family.

    Deterministic seeding matters only for the architecture; the audit loads
    the revealed parameters over whatever this initialises. Under PoTT v4 the
    frozen parameters are NOT revealed, so with `frozen` the seed also fixes
    the base the auditor re-executes on.
    """

    def build():
        torch.manual_seed(seed)
        model = _model(torch, frozen)
        optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
        loss_fn = lambda output, batch: torch.nn.functional.mse_loss(  # noqa: E731
            output, batch["target"]
        )
        return model, optimizer, loss_fn

    return build


#: The committed update's quantization (task `sketch_config.quantization_bits`)
#: and clip bound (`max_l2_norm`) for the fixture's simulated worker.
UPDATE_BITS = 24
UPDATE_CLIP = 1.0
AUDIT_BEACON = b"\x99" * 32


def _make_round(
    tmp_path, *, pott_version=None, clip=UPDATE_CLIP, frozen=False, adapter_only=False, audited_count=3
):
    """A real PoTT round plus the worker's committed V2 update (ADR 0045).

    `adapter_only` commits the trainable-parameter flatten, as the ``lora``
    family does, instead of the full `state_dict()` delta."""
    torch = pytest.importorskip("torch")
    import flchain_fl.pott_session as pott_session_module
    from flchain_fl.gradient_quantizer import quantize_vector
    from flchain_fl.model_vector import flatten_state, flatten_trainable_state
    from flchain_fl.pott import UPDATE_BINDING_COORDS, derive_update_coordinates
    from flchain_fl.sketch import coordinate_merkle_root
    from flchain_fl.trainer import LocalTrainer, TrainerConfig

    def update_order(model):
        if adapter_only:
            return flatten_trainable_state(model)[0]
        return flatten_state(model.state_dict())[0]

    torch.manual_seed(0)
    model = _model(torch, frozen)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
    dataset = _Dataset(torch, 8)
    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=PrfIndexLoader(dataset, seed=b"\x00" * 32, batch_size=2),
        loss_fn=lambda output, batch: torch.nn.functional.mse_loss(
            output, batch["target"]
        ),
        config=TrainerConfig(max_grad_norm=1.0),
    )

    chain = InMemoryChainClient()
    chain.create_task(TASK, "0x" + "00" * 32)
    session = PottSession(
        PottConfig(
            task_id=TASK, shard_index=0, worker_id=WORKER, state_dir=str(tmp_path)
        )
    )
    session.ensure_dataset_committed(chain, trainer.data_loader)

    original_version = pott_session_module.POTT_VERSION_CURRENT
    if pott_version is not None:
        pott_session_module.POTT_VERSION_CURRENT = pott_version
    try:
        recorder = session.begin_round(
            trainer, epoch=EPOCH, beacon=b"\x07" * 32, num_steps=STEPS, dp_sigma=1.1
        )
    finally:
        pott_session_module.POTT_VERSION_CURRENT = original_version
    before = update_order(trainer.model)
    trainer.train_steps(STEPS)
    after = update_order(trainer.model)
    meta = session.finish_round(recorder)
    assert meta is not None

    # The worker's dense V2 path: clip, quantize, commit per-coordinate.
    delta = [a - b for a, b in zip(after, before, strict=True)]
    norm = sum(d * d for d in delta) ** 0.5
    clip_scale = 1.0 if norm <= clip or norm == 0.0 else clip / norm
    quantized = quantize_vector(delta, scale=1 << UPDATE_BITS, clip_norm=clip)
    salts = [bytes([i + 1]) * 16 for i in range(len(quantized))]
    update_root = coordinate_merkle_root(quantized, salts)
    session.record_update(
        EPOCH,
        quantized_values=quantized,
        salts=salts,
        clip_scale=clip_scale,
        num_shards=1,
    )

    # The dataset commitment takes effect at the task's NEXT epoch, and the
    # audited round must be covered by it.
    chain.tasks[TASK].epoch = EPOCH
    chain.commit_task_dataset(
        TASK, session.compute_data_root(trainer.data_loader)[0], 8
    )
    chain.tasks[TASK].epoch = EPOCH - 1
    chain.dataset_commitments[(TASK, "")]["effective_from_epoch"] = 0

    chain.commitment_meta = {
        "training_commitment": meta["training_commitment"],
        "transcript_root": meta["transcript_root"],
        "num_leaves": meta["num_leaves"],
        "scale_log2": meta["scale_log2"],
    }
    chain.get_commitment_transcript_meta = lambda *_a, **_k: chain.commitment_meta
    chain.tasks[TASK].submissions.append(
        {
            "worker": "",
            "epoch": EPOCH,
            "shard_index": 0,
            "update_root": update_root,
            "vector_meta": {"vector_len": len(quantized)},
        }
    )
    chain.update_binding_params = {
        TASK: {"quantization_bits": UPDATE_BITS, "num_shards": 1}
    }
    chain.audit_beacons[(TASK, "", EPOCH, 0)] = (AUDIT_BEACON, meta["num_leaves"])

    steps = derive_audit_steps(AUDIT_BEACON, meta["num_leaves"], audited_count)
    coordinates = derive_update_coordinates(
        AUDIT_BEACON, len(quantized), UPDATE_BINDING_COORDS
    )
    reveal = session.build_audit_reveal(EPOCH, steps, update_coordinates=coordinates)
    return {
        "chain": chain,
        "session": session,
        "reveal": reveal,
        "steps": steps,
        "coordinates": coordinates,
        "meta": meta,
        "torch": torch,
        "frozen": frozen,
        "quantized": quantized,
        "salts": salts,
        "update_root": update_root,
        # θ_0 in update order: what the chain-canonical global model must be.
        "start_state": before,
    }


@pytest.fixture
def honest_round(tmp_path):
    """A real PoTT v2 round: chain state, reveal payload, audited steps."""
    return _make_round(tmp_path)


@pytest.fixture
def honest_v3_round(tmp_path):
    """The same round committed by a PoTT v3 (ADR 0049) worker."""
    return _make_round(tmp_path, pott_version=3)


@pytest.fixture
def honest_v1_round(tmp_path):
    """The same round committed by a pre-ADR-0045 (PoTT v1) worker."""
    round_ = _make_round(tmp_path, pott_version=1)
    round_["reveal"].pop("update_binding", None)
    return round_


#: Distinguishes "use the fixture's value" from an explicit `None`, which
#: is itself a case under test (a missing reveal, an unscopeable audit).
_UNSET = object()


def _audit(fixture, reveal=_UNSET, steps=_UNSET, **kwargs):
    from flchain_fl.step_reexec import TorchStepReexecutor

    auditor = TranscriptAuditor(
        fixture["chain"],
        reexecutor=TorchStepReexecutor(
            _factory(fixture["torch"], fixture.get("frozen", False))
        ),
        **kwargs,
    )
    return auditor.audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=fixture["steps"] if steps is _UNSET else steps,
        reveal=fixture["reveal"] if reveal is _UNSET else reveal,
    )


# --- the pair that matters ----------------------------------------------


def test_an_honest_round_passes_re_execution(honest_round):
    result = _audit(honest_round)
    assert result.passed, result.findings
    assert result.score_bps == 10_000
    assert result.steps_reexecuted == result.steps_checked == len(honest_round["steps"])
    assert result.evidence is None
    # The honest deviation is what calibrates epsilon; if this ever
    # approaches the tolerance the audit is about to start failing honest
    # workers, which is a louder signal than a passing assertion.
    assert result.max_deviation <= default_epsilon(DEFAULT_SCALE_LOG2)


@pytest.mark.parametrize("in_window", [False, True])
def test_a_fabricated_step_is_caught(honest_round, tmp_path, monkeypatch, in_window):
    # THE point of P2b. The worker reports a state_after it never computed —
    # exactly what a worker skipping the work would do — and the transcript
    # leaf still opens, because it fabricated the leaf too. Only re-execution
    # separates this from an honest round.
    import copy

    from flchain_fl.pott import (
        merkle_path,
        optimizer_state_hash,
        state_hash,
        transcript_leaf,
    )

    if in_window:
        monkeypatch.setattr(__import__(__name__, fromlist=["STEPS"]), "STEPS", 8)
        honest_round = _make_round(tmp_path, audited_count=5)

    # Deep-copy only the payload: the fixture also carries the torch module
    # and live chain/session objects, which are not copyable and must stay
    # shared anyway.
    reveal = copy.deepcopy(honest_round["reveal"])
    fixture = dict(honest_round, reveal=reveal)
    session = honest_round["session"]

    victim = reveal["steps"][0]
    if in_window:
        from flchain_fl.transcript_audit import audit_rollout_windows
        start = audit_rollout_windows(honest_round["steps"])[0][0]
        victim = next(entry for entry in reveal["steps"] if entry["index"] == start)
    victim["state_after"] = [value + 0.25 for value in victim["state_after"]]

    # Rebuild the transcript so the FORGED leaf is the committed one — a
    # cheater controls its own transcript, so a test that leaves the old root
    # in place would be catching the wrong thing (check 1, not check 4).
    transcript = session._store.get(TASK, EPOCH, 0)
    leaves = list(transcript.leaves)
    version = reveal["hyper_params"]["pott_version"]
    leaves[victim["index"]] = transcript_leaf(
        victim["index"],
        state_hash(
            victim["state_before"], scale_log2=reveal["scale_log2"], version=version
        ),
        optimizer_state_hash(
            victim["optimizer_before"], scale_log2=reveal["scale_log2"], version=version
        ),
        state_hash(
            victim["state_after"], scale_log2=reveal["scale_log2"], version=version
        ),
        victim["grad_norm_quantized"],
    )
    from flchain_fl.pott import merkle_root

    forged_root = merkle_root(leaves)
    reveal["transcript_root"] = forged_root.hex()
    for entry in reveal["steps"]:
        entry["leaf_path"] = [
            node.hex() for node in merkle_path(leaves, entry["index"])
        ]
    fixture["chain"].commitment_meta = {
        "training_commitment": honest_round["meta"]["training_commitment"],
        "transcript_root": forged_root,
        "num_leaves": honest_round["meta"]["num_leaves"],
        "scale_log2": honest_round["meta"]["scale_log2"],
    }

    result = _audit(fixture, reveal=reveal)
    assert not result.passed
    assert any(f.kind == FINDING_STEP_MISMATCH for f in result.findings), (
        result.findings
    )
    assert result.score_bps == 0
    assert result.evidence is not None


# --- the other checks ----------------------------------------------------


@pytest.mark.parametrize("omitted", range(5))
def test_selective_disclosure_cannot_pass(tmp_path, monkeypatch, omitted):
    from flchain_fl.transcript_audit import FINDING_MISSING_STEP

    monkeypatch.setattr(__import__(__name__, fromlist=["STEPS"]), "STEPS", 8)
    fixture = _make_round(tmp_path, pott_version=4, audited_count=5)
    assert _audit(fixture).steps_reexecuted == 5
    removed = fixture["reveal"]["steps"].pop(omitted)
    result = _audit(fixture)
    assert result.verdict is AuditVerdict.FAIL
    assert not result.passed and result.score_bps == 0
    assert any(
        finding.kind == FINDING_MISSING_STEP and finding.step == removed["index"]
        for finding in result.findings
    )


def test_a_missing_reveal_is_inconclusive_never_worker_fail_or_pass(honest_round):
    result = _audit(honest_round, reveal=None)
    assert not result.passed and result.score_bps == 0
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert [f.kind for f in result.findings] == [FINDING_NO_REVEAL]


def test_an_unscopeable_audit_is_a_failure(honest_round):
    # No pinned beacon / no PoTT binding on chain: the audit cannot be
    # scoped. "Could not check" must not read the same as "checked and fine".
    result = _audit(honest_round, steps=None)
    assert not result.passed and result.score_bps == 0


def test_a_worker_with_no_dataset_commitment_fails(honest_round):
    honest_round["chain"].dataset_commitments.clear()
    result = _audit(honest_round)
    assert not result.passed
    assert [f.kind for f in result.findings] == [FINDING_NO_DATASET_COMMITMENT]


def test_data_root_comes_from_the_chain_not_the_reveal(honest_round):
    # Check 0. `training_commitment` is opaque, so the pallet cannot see which
    # data_root went into it — the auditor reading the registry instead of the
    # payload is what makes the S1<->S2 link a binding.
    honest_round["chain"].dataset_commitments[(TASK, "")]["data_root"] = b"\x77" * 32
    result = _audit(honest_round)
    assert not result.passed
    assert any(f.kind == FINDING_COMMITMENT_MISMATCH for f in result.findings)


def test_lying_about_batch_size_breaks_the_commitment(honest_round):
    # A worker that trained on smaller batches and says otherwise: the
    # hyper preimage folds into training_commitment, so the lie dies at
    # check 0 rather than being evaluated on the worker's own terms.
    honest_round["reveal"]["hyper_params"]["batch_size"] = 1
    result = _audit(honest_round)
    assert not result.passed
    assert any(f.kind == FINDING_COMMITMENT_MISMATCH for f in result.findings)


def test_reveal_scale_must_match_chain_and_hyper_profile(honest_round):
    honest_round["reveal"]["scale_log2"] = 8
    result = _audit(honest_round)
    assert result.verdict is AuditVerdict.FAIL
    assert any(
        finding.kind == FINDING_COMMITMENT_MISMATCH
        and "scale/length" in finding.detail
        for finding in result.findings
    )


def test_a_substituted_batch_is_caught(honest_round):
    # The records still open against data_root (they are genuinely the
    # worker's), but they are not the ones PRF(seed, i) demanded — the
    # cheapest way to train on an easier subset.
    reveal = honest_round["reveal"]
    victim = reveal["steps"][0]
    other = reveal["steps"][1]["batch"][0]
    victim["batch"] = [other, victim["batch"][1]]
    result = _audit(honest_round, reveal=reveal)
    assert not result.passed
    assert any(f.kind == FINDING_BATCH_MISMATCH for f in result.findings)


def test_states_from_outside_the_committed_trajectory_are_rejected(honest_round):
    # Check 1: the revealed states must rebuild a leaf that opens against the
    # committed root. Without this the worker could hand over any convenient
    # pair of states and re-execution would happily confirm them.
    reveal = honest_round["reveal"]
    reveal["steps"][0]["state_before"] = [
        value + 1.0 for value in reveal["steps"][0]["state_before"]
    ]
    result = _audit(honest_round, reveal=reveal)
    assert not result.passed
    assert any(f.kind == FINDING_LEAF_PATH_INVALID for f in result.findings)


def test_withholding_an_audited_step_fails(honest_round):
    # Revealing only the steps it can defend is the most direct cheat there
    # is, so a short reveal must never be a partial pass.
    reveal = honest_round["reveal"]
    reveal["steps"] = reveal["steps"][:1]
    result = _audit(honest_round, reveal=reveal)
    assert not result.passed
    assert result.steps_checked < len(honest_round["steps"])


def test_structural_only_audit_can_never_pass(honest_round):
    # FL-002: without a re-executor checks 0-3 still run, but a structurally
    # sound round is INCONCLUSIVE — PASS requires every selected step to be
    # re-executed within tolerance.
    auditor = TranscriptAuditor(honest_round["chain"], reexecutor=None)
    result = auditor.audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=honest_round["steps"],
        reveal=honest_round["reveal"],
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed
    assert result.score_bps == 0
    assert result.steps_checked == len(honest_round["steps"])
    assert result.steps_reexecuted == 0


def test_reexecutor_exception_is_inconclusive_not_worker_fail(honest_round):
    # FL-002: an unsupported model/optimizer/dtype or a local execution error
    # says nothing about the worker. It must abstain, not slash.
    class _Explodes:
        def step(self, **kwargs):  # noqa: D102
            raise RuntimeError("unsupported optimizer implementation")

    auditor = TranscriptAuditor(honest_round["chain"], reexecutor=_Explodes())
    result = auditor.audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=honest_round["steps"],
        reveal=honest_round["reveal"],
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed
    assert result.score_bps == 0
    assert result.steps_reexecuted == 0


def test_non_finite_reexecution_is_inconclusive_not_a_silent_pass(honest_round):
    # IEEE comparisons make ``nan > epsilon`` false. Without an explicit
    # finite-value gate, a broken numerical backend could therefore turn an
    # unverifiable step into PASS and split an audit committee.
    class _ReturnsNaN:
        def step(self, **kwargs):  # noqa: D102
            return [float("nan")] * len(kwargs["state_before"])

    auditor = TranscriptAuditor(honest_round["chain"], reexecutor=_ReturnsNaN())
    result = auditor.audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=honest_round["steps"],
        reveal=honest_round["reveal"],
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed
    assert result.steps_reexecuted == 0


def test_epsilon_comes_from_chain_policy_provider(honest_round):
    # Two verifier sidecars with different local environment values must still
    # converge on the chain policy. The audit module never reads os.environ;
    # it only calls the injected provider.
    from flchain_fl.step_reexec import TorchStepReexecutor

    scope = (TASK, "", EPOCH, 0)
    honest_round["chain"].audit_policy_epsilons[scope] = 1.25
    honest_round["chain"].audit_policy_ids[scope] = 7
    auditor = TranscriptAuditor(
        honest_round["chain"],
        reexecutor=TorchStepReexecutor(_factory(honest_round["torch"])),
        epsilon=lambda **scope: honest_round["chain"].audit_execution_policy(**scope),
    )
    # A recomputed step is much closer than 1.25, so this is a PASS and proves
    # the provider value (rather than the default floor) was consumed.
    result = auditor.audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=honest_round["steps"],
        reveal=honest_round["reveal"],
    )
    assert result.passed
    assert result.verdict is AuditVerdict.PASS
    assert result.policy_id == 7


@pytest.mark.parametrize("epsilon", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_policy_epsilon_abstains(honest_round, epsilon):
    """A malformed policy value cannot exploit IEEE comparisons to PASS."""
    result = _audit(
        honest_round,
        epsilon=lambda **scope: {
            "policy_id": 7,
            "epsilon": epsilon,
            "min_reexecuted_steps": 3,
        },
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed
    assert result.steps_reexecuted == 0


def test_policy_lookup_is_scoped_to_the_audited_worker():
    from flchain_fl.chain_client import InMemoryChainClient

    chain = InMemoryChainClient()
    chain.audit_policy_epsilons[(TASK, "worker-a", EPOCH, 0)] = 0.25
    chain.audit_policy_epsilons[(TASK, "worker-b", EPOCH, 0)] = 0.75
    assert chain.audit_execution_policy(TASK, "worker-a", EPOCH, 0)["epsilon"] == 0.25
    assert chain.audit_execution_policy(TASK, "worker-b", EPOCH, 0)["epsilon"] == 0.75


def test_legacy_boolean_cannot_construct_a_pass_without_reexecution():
    result = TranscriptAuditResult(
        passed=True,
        score_bps=5_000,
        steps_checked=3,
        steps_reexecuted=0,
        expected_steps=3,
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed
    assert result.score_bps == 0


def test_incompatible_chain_policy_abstains(honest_round):
    # A verifier whose runtime fingerprint does not match the chain policy
    # must not vote PASS/FAIL with a locally chosen ε.
    from flchain_fl.transcript_audit import AuditPolicyIncompatible

    def incompatible(**scope):
        raise AuditPolicyIncompatible("fingerprint mismatch")

    auditor = TranscriptAuditor(
        honest_round["chain"],
        reexecutor=None,
        epsilon=incompatible,
    )
    result = auditor.audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=honest_round["steps"],
        reveal=honest_round["reveal"],
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed


def test_self_consistent_hyperparameters_outside_calibrated_profile_abstain(
    honest_round,
):
    """A valid commitment cannot make an uncalibrated execution profile PASS."""

    def policy(**_scope):
        return {
            "policy_id": 7,
            "epsilon": 0.01,
            "min_reexecuted_steps": 3,
            "expected_hyper_params": {"batch_size": 8, "clip_norm": 1.0},
        }

    result = _audit(honest_round, epsilon=policy)
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed
    assert result.steps_reexecuted == 0
    assert result.policy_id == 7
    assert any(
        finding.kind == FINDING_NOT_REEXECUTABLE
        and "calibrated execution profile" in finding.detail
        for finding in result.findings
    )


def test_chain_policy_rpc_failure_abstains(honest_round):
    """An RPC timeout says nothing about worker behavior."""
    from flchain_fl.transcript_audit import AuditPolicyUnavailable

    def unavailable(**scope):
        raise AuditPolicyUnavailable("audit policy RPC timeout")

    result = TranscriptAuditor(
        honest_round["chain"],
        reexecutor=None,
        epsilon=unavailable,
    ).audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=honest_round["steps"],
        reveal=honest_round["reveal"],
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not result.passed
    assert result.score_bps == 0


# --- evidence ------------------------------------------------------------


def test_evidence_hash_is_stable_and_binds_policy():
    from flchain_fl.transcript_audit import AuditFinding

    assert evidence_hash([]) is None
    findings = [AuditFinding(FINDING_STEP_MISMATCH, step=2, detail="linf")]
    assert evidence_hash(findings) == evidence_hash(list(findings))
    assert evidence_hash(findings, 1) != evidence_hash(findings, 2)
    assert evidence_hash(findings) != evidence_hash(
        [AuditFinding(FINDING_STEP_MISMATCH, step=3, detail="linf")]
    )


def test_epsilon_never_goes_below_one_quantization_unit():
    # Below 2^-scale_log2 a perturbation is invisible to the state hash, so a
    # tighter tolerance cannot catch more cheating — only reject honest
    # workers whose hardware reassociates differently.
    for scale in (8, 16, 24):
        assert default_epsilon(scale) >= 2.0**-scale


def test_the_transcript_is_unwrapped_from_the_worker_reveal_envelope(honest_round):
    # The worker publishes ONE envelope carrying the DP material (M7) and the
    # transcript opening (P2b). The auditor must find its half rather than
    # rejecting the whole thing as malformed.
    enveloped = {
        "dp_noise_seed": "00" * 32,
        "dp_sigma": 1.1,
        "transcript": honest_round["reveal"],
    }
    result = _audit(honest_round, reveal=enveloped)
    assert result.passed, result.findings
    assert result.steps_reexecuted == len(honest_round["steps"])


def test_selected_reveal_transport_preserves_transcript_for_reexecution(
    honest_round, tmp_path
):
    """Exercise the real worker mailbox boundary before PoTT verification.

    A serializer that retains only the DP fields makes the direct-envelope
    test above pass while every cross-process verifier receives a malformed
    reveal. This pins the selected-only transport and auditor together.
    """
    from flchain_fl.audit_transport import AuditRevealStore

    store = AuditRevealStore(tmp_path / "selected-reveals")
    store.publish(
        WORKER,
        TASK,
        EPOCH,
        0,
        {
            "dp_noise_seed": b"n" * 32,
            "dp_sigma": 1.1,
            "local_entropy": b"l" * 32,
            # The honest worker derives the PoTT seed and DP entropy from
            # the same canonical beacon (ADR 0043).
            "chain_beacon": b"\x07" * 32,
            "beacon_block": 10,
            "dp_vrf_pre_output": b"p" * 32,
            "dp_vrf_proof": b"v" * 64,
            "transcript": honest_round["reveal"],
        },
    )

    transported = store.peek(WORKER, TASK, EPOCH, 0)
    assert transported is not None
    assert transported.transcript is not None
    assert len(transported.transcript["steps"]) == len(honest_round["steps"])
    result = _audit(honest_round, reveal=transported)
    assert result.passed, result.findings
    assert result.steps_reexecuted == len(honest_round["steps"])


# --- optimizer state round-trip -----------------------------------------


@pytest.mark.parametrize("make_optimizer", ["sgd_momentum", "adamw"])
def test_optimizer_state_round_trips_exactly(make_optimizer):
    # If this breaks, every audited step of a stateful-optimizer family
    # mismatches and the audit slashes HONEST workers. AdamW is the harder
    # case: tensor buffers plus a scalar `step` that drives bias correction,
    # so a layout that dropped the scalar would look almost right and be
    # wrong by exactly the correction factor.
    torch = pytest.importorskip("torch")

    from flchain_fl.step_reexec import _load_flat, _prime_optimizer_state
    from flchain_fl.trainer import LocalTrainer

    def build():
        torch.manual_seed(7)
        model = torch.nn.Linear(3, 2)
        if make_optimizer == "adamw":
            return model, torch.optim.AdamW(model.parameters(), lr=0.01)
        return model, torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)

    model, optimizer = build()
    for _ in range(3):
        optimizer.zero_grad()
        model(torch.ones(4, 3)).sum().backward()
        optimizer.step()

    theta = LocalTrainer.flatten_parameters(model)
    opt_state = LocalTrainer.flatten_optimizer_state(optimizer)
    assert opt_state, "a stateful optimizer must expose buffers after stepping"

    twin, twin_optimizer = build()
    _load_flat(twin, theta)
    _prime_optimizer_state(twin, twin_optimizer, opt_state)
    assert LocalTrainer.flatten_parameters(twin) == theta
    assert LocalTrainer.flatten_optimizer_state(twin_optimizer) == opt_state

    # The property that actually matters: the NEXT step agrees. Restoring the
    # buffers but perturbing theta (or vice versa) would pass the two
    # assertions above and still diverge here.
    for target, opt in ((model, optimizer), (twin, twin_optimizer)):
        opt.zero_grad()
        target(torch.ones(4, 3)).sum().backward()
        opt.step()
    assert LocalTrainer.flatten_parameters(twin) == LocalTrainer.flatten_parameters(
        model
    )


def test_priming_an_empty_optimizer_state_is_the_step_zero_case():
    # Step 0 legitimately has no buffers yet, and that must leave the
    # optimizer untouched rather than raise — otherwise every round's first
    # audited step fails.
    torch = pytest.importorskip("torch")

    from flchain_fl.step_reexec import _prime_optimizer_state
    from flchain_fl.trainer import LocalTrainer

    model = torch.nn.Linear(2, 1)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
    before = LocalTrainer.flatten_parameters(model)
    _prime_optimizer_state(model, optimizer, [])
    assert LocalTrainer.flatten_parameters(model) == before


def test_loading_a_state_of_the_wrong_length_raises(honest_round):
    # A silent truncation would produce a confident wrong answer, which in an
    # audit means slashing an honest worker.
    torch = honest_round["torch"]
    from flchain_fl.step_reexec import _load_flat

    model = _model(torch)
    with pytest.raises(ValueError, match="values"):
        _load_flat(model, [0.1, 0.2])


def test_reexecution_moves_nested_batch_tensors_to_model_device():
    torch = pytest.importorskip("torch")

    from flchain_fl.step_reexec import _move_to_device

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    batch = {
        "input": torch.ones(2),
        "nested": [torch.zeros(1), (torch.full((1,), 2.0), "metadata")],
    }

    moved = _move_to_device(batch, device)

    assert moved["input"].device == device
    assert moved["nested"][0].device == device
    assert moved["nested"][1][0].device == device
    assert moved["nested"][1][1] == "metadata"


# --- epsilon calibration (P2b exit criterion) ---------------------------


def test_calibration_measures_a_zero_false_positive_rate_in_process():
    # P2b's exit criterion is a MEASURED honest false-positive rate < 0.1%,
    # not a guessed tolerance. This runs the shipped harness at small scale
    # so a regression in the encode/restore path (which would show up as a
    # nonzero in-process deviation) fails CI rather than silently slashing
    # honest workers in production.
    #
    # NOTE what this does and does not establish: same process, same machine,
    # so it proves the flatten/load round-trip is exact. The FLEET number —
    # the one the exit criterion actually asks for — needs the audit half run
    # on different hardware than the training half.
    pytest.importorskip("torch")
    import importlib.util
    import pathlib
    import sys

    spec = importlib.util.spec_from_file_location(
        "calibrate_audit_epsilon",
        pathlib.Path(__file__).resolve().parents[2]
        / "scripts"
        / "calibrate_audit_epsilon.py",
    )
    module = importlib.util.module_from_spec(spec)
    # exec_module does not register the module itself; dataclass string
    # annotations resolve `cls.__module__` through sys.modules on 3.13+.
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)

    deviations = module.measure(
        model_name="demo",
        rounds=3,
        steps=5,
        batch_size=4,
        max_grad_norm=10.0,
        scale_log2=DEFAULT_SCALE_LOG2,
    )
    assert len(deviations) == 15
    report = module.summarise(deviations, scale_log2=DEFAULT_SCALE_LOG2, margin=8.0)
    assert report["non_finite"] == 0, "a length mismatch means the wrong model"
    assert report["fp_rate_at_current_default"] == 0.0
    # The shipped default must not be BELOW what the measurement recommends,
    # or honest workers fail audits the moment they hit the observed spread.
    assert report["current_default_epsilon"] >= report["recommended_epsilon"]


# --------------------------------------------------------------------------
# T1 privacy budget (S7): the audit reveal is bounded, and the bound is the
# REAL quantity — audited_steps x batch_size, not the legacy "<= 64 records"
# that the doc used to promise while the code revealed three times as many.
# --------------------------------------------------------------------------


def test_an_over_budget_reveal_fails_the_audit():
    """Over-disclosure cannot be undone — the records are already out. What
    the check buys is that a worker ignoring the cap FAILS its audit rather
    than leaking more than the tier promised for free."""
    from flchain_fl.transcript_audit import (
        FINDING_REVEAL_TOO_LARGE,
        MAX_AUDIT_RECORDS_PER_ROUND,
        TranscriptAuditor,
    )

    over = MAX_AUDIT_RECORDS_PER_ROUND + 1
    reveal = {
        "transcript": {
            "seed": "00" * 32,
            "model_root": "11" * 32,
            "transcript_root": "22" * 32,
            "dataset_salt": "33" * 16,
            "hyper_params": {"batch_size": over},
            "n_records": 10_000,
            "steps": [
                {
                    "index": 0,
                    "batch": [
                        {"index": i, "record": b"x", "path": []} for i in range(over)
                    ],
                }
            ],
        }
    }
    auditor = TranscriptAuditor(chain=None)
    result = auditor.audit(
        task_id=1, worker="w", epoch=1, shard_index=0, reveal=reveal, steps=[0]
    )
    assert result.passed is False
    assert [f.kind for f in result.findings] == [FINDING_REVEAL_TOO_LARGE]


def test_the_budget_is_checked_before_anything_consumes_the_batch():
    """Ordering matters: the budget check must precede check 0, or a reveal
    with no dataset commitment would be reported as merely unauditable while
    its over-disclosure went unrecorded."""
    from flchain_fl.transcript_audit import (
        FINDING_NO_DATASET_COMMITMENT,
        FINDING_REVEAL_TOO_LARGE,
        MAX_AUDIT_RECORDS_PER_ROUND,
        TranscriptAuditor,
    )

    over = MAX_AUDIT_RECORDS_PER_ROUND + 1
    reveal = {
        "transcript": {
            "seed": "00" * 32,
            "model_root": "11" * 32,
            "transcript_root": "22" * 32,
            "dataset_salt": "33" * 16,
            "hyper_params": {"batch_size": over},
            "n_records": 10_000,
            "steps": [
                {
                    "index": 0,
                    "batch": [
                        {"index": i, "record": b"x", "path": []} for i in range(over)
                    ],
                }
            ],
        }
    }
    # chain=None makes the dataset commitment unresolvable, so check 0 would
    # also fail — the budget finding must be the one that fires.
    result = TranscriptAuditor(chain=None).audit(
        task_id=1, worker="w", epoch=1, shard_index=0, reveal=reveal, steps=[0]
    )
    kinds = [f.kind for f in result.findings]
    assert FINDING_REVEAL_TOO_LARGE in kinds
    assert FINDING_NO_DATASET_COMMITMENT not in kinds


def test_a_reveal_inside_the_budget_is_not_flagged_for_size():
    from flchain_fl.transcript_audit import (
        FINDING_REVEAL_TOO_LARGE,
        MAX_AUDIT_RECORDS_PER_ROUND,
        TranscriptAuditor,
    )

    reveal = {
        "transcript": {
            "seed": "00" * 32,
            "model_root": "11" * 32,
            "transcript_root": "22" * 32,
            "dataset_salt": "33" * 16,
            "hyper_params": {"batch_size": 8},
            "n_records": 10_000,
            "steps": [
                {
                    "index": 0,
                    "batch": [
                        {"index": i, "record": b"x", "path": []}
                        for i in range(MAX_AUDIT_RECORDS_PER_ROUND)
                    ],
                }
            ],
        }
    }
    result = TranscriptAuditor(chain=None).audit(
        task_id=1, worker="w", epoch=1, shard_index=0, reveal=reveal, steps=[0]
    )
    assert FINDING_REVEAL_TOO_LARGE not in [f.kind for f in result.findings]


# --- trajectory continuity and reveal context (ADR 0042) -----------------


def _splice(fixture, forged: int, audited: list[int]):
    """A CONSISTENT splice: the worker builds its own tree around a step that
    genuinely re-executes from a state the previous step never produced.

    Every revealed leaf opens, every re-execution matches, and the skeleton
    rebuilds the committed root; only the join between steps is wrong. This
    is the counterexample reports/audit_campaign_v1 found against v1.
    """
    import copy

    from flchain_fl.pott import merkle_path, merkle_root, state_hash, transcript_leaf
    from flchain_fl.step_reexec import TorchStepReexecutor

    session = fixture["session"]
    full = copy.deepcopy(
        session.build_audit_reveal(EPOCH, list(range(fixture["meta"]["num_leaves"])))
    )
    scale = full["scale_log2"]
    entry = full["steps"][forged]
    entry["state_before"] = [entry["state_before"][0] + 0.25, *entry["state_before"][1:]]
    entry["state_after"] = TorchStepReexecutor(_factory(fixture["torch"])).step(
        state_before=entry["state_before"],
        optimizer_before=entry["optimizer_before"],
        batch=[opened["record"] for opened in entry["batch"]],
        hyper_params=full["hyper_params"],
    )
    full["trajectory"][forged] = dict(
        full["trajectory"][forged],
        state_before=state_hash(entry["state_before"], scale_log2=scale).hex(),
        state_after=state_hash(entry["state_after"], scale_log2=scale).hex(),
    )
    leaves = [
        transcript_leaf(
            index,
            bytes.fromhex(item["state_before"]),
            bytes.fromhex(item["optimizer_before"]),
            bytes.fromhex(item["state_after"]),
            item["grad_norm_quantized"],
        )
        for index, item in enumerate(full["trajectory"])
    ]
    root = merkle_root(leaves)
    full["transcript_root"] = root.hex()
    for item in full["steps"]:
        item["leaf_path"] = [node.hex() for node in merkle_path(leaves, item["index"])]
    full["steps"] = [item for item in full["steps"] if item["index"] in audited]
    chain = fixture["chain"]
    chain.commitment_meta = dict(chain.commitment_meta, transcript_root=root)
    return full


@pytest.mark.parametrize(
    "audited",
    [[0, 1, 2], [1, 2, 3], [0, 2, 3], [3]],
    ids=["adjacent-before", "adjacent-after", "forged-step-unsampled", "far"],
)
def test_a_spliced_trajectory_fails_whichever_steps_are_sampled(
    honest_round, audited
):
    reveal = _splice(honest_round, forged=1, audited=audited)
    result = _audit(honest_round, reveal=reveal, steps=audited)
    assert result.verdict is AuditVerdict.FAIL, result.findings
    discontinuities = [
        f for f in result.findings if f.kind == FINDING_TRAJECTORY_DISCONTINUITY
    ]
    # Both joins around the forged step are broken, and the auditor sees
    # them without re-executing either neighbour.
    assert {f.step for f in discontinuities} == {1, 2}
    # The forged step itself re-executes cleanly — which is exactly why the
    # re-execution check alone could not catch it.
    assert not any(f.kind == FINDING_STEP_MISMATCH for f in result.findings)


def test_a_v1_transcript_without_a_skeleton_is_never_a_pass(honest_v1_round):
    # A PoTT v1 worker predates the skeleton, the beacon opening and the
    # update binding; its round is undetermined, never PASS, never FAIL.
    reveal = dict(honest_v1_round["reveal"], version=1)
    reveal.pop("trajectory")
    reveal.pop("training_beacon")
    result = _audit(honest_v1_round, reveal=reveal)
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert sorted(f.kind for f in result.findings) == sorted(
        [FINDING_TRAJECTORY_UNAVAILABLE, FINDING_SEED_UNBOUND]
    )
    # Every selected step still re-executed; only continuity is unknown.
    assert result.steps_reexecuted == len(honest_v1_round["steps"])


def test_a_v1_transcript_still_fails_on_a_worker_fault(honest_v1_round):
    # Omitting the skeleton must not soften a fault the v1 checks can see.
    reveal = dict(honest_v1_round["reveal"], version=1)
    reveal.pop("trajectory")
    reveal["steps"] = reveal["steps"][:1]
    result = _audit(honest_v1_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL


@pytest.mark.parametrize("field", ["trajectory", "training_beacon", "update_binding"])
def test_a_v2_transcript_must_carry_every_v2_opening(honest_round, field):
    # The worker committed to PoTT v2 before it knew it would be audited.
    # Leaving out a v2 opening is its choice, so it cannot buy an abstention
    # (which would keep the 75% of unaudited rounds paid and this one safe).
    reveal = dict(honest_round["reveal"])
    reveal.pop(field)
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert any(
        f.kind == FINDING_MALFORMED and "missing" in f.detail for f in result.findings
    )


def test_a_skeleton_that_does_not_rebuild_the_root_fails(honest_round):
    reveal = honest_round["reveal"]
    reveal["trajectory"][0]["grad_norm_quantized"] += 1
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert any(f.kind == FINDING_TRAJECTORY_ROOT_MISMATCH for f in result.findings)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t.pop(),
        lambda t: t.append(dict(t[-1])),
        lambda t: t[0].update(state_before="zz"),
        lambda t: t[0].update(state_after="00"),
        lambda t: t[0].update(grad_norm_quantized=True),
        lambda t: t[0].update(grad_norm_quantized=-1),
        lambda t: t[0].pop("optimizer_before"),
    ],
    ids=["short", "long", "bad-hex", "short-hash", "bool", "negative", "missing"],
)
def test_a_malformed_skeleton_is_a_worker_failure(honest_round, mutate):
    reveal = honest_round["reveal"]
    mutate(reveal["trajectory"])
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert any(f.kind == FINDING_MALFORMED for f in result.findings)


@pytest.mark.parametrize("label", ["task_id", "epoch", "shard_index"])
def test_a_reveal_labelled_for_another_round_fails(honest_round, label):
    reveal = dict(honest_round["reveal"])
    reveal[label] += 1
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_CONTEXT_MISMATCH]


def test_a_v2_reveal_must_label_its_round(honest_round):
    reveal = dict(honest_round["reveal"])
    reveal.pop("epoch")
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_CONTEXT_MISMATCH]


# --- round-seed binding (ADR 0043) ---------------------------------------


def test_the_reveal_opens_the_seed_beacon_for_this_round(honest_round):
    from flchain_fl.pott import derive_round_seed

    reveal = honest_round["reveal"]
    assert reveal["training_beacon"] == ("07" * 32)
    assert derive_round_seed(b"\x07" * 32, TASK, EPOCH, 0).hex() == reveal["seed"]


def test_an_old_transcript_recommitted_for_a_new_epoch_fails(honest_round):
    # The replay counterexample: the same roots and seed are committed again
    # (the fixture's chain answers for any epoch) and the reveal relabelled
    # for a later epoch. Everything but the seed derivation is valid.
    from flchain_fl.step_reexec import TorchStepReexecutor

    result = TranscriptAuditor(
        honest_round["chain"],
        reexecutor=TorchStepReexecutor(_factory(honest_round["torch"])),
    ).audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH + 1,
        shard_index=0,
        steps=honest_round["steps"],
        reveal=dict(honest_round["reveal"], epoch=EPOCH + 1),
    )
    assert result.verdict is AuditVerdict.FAIL
    assert FINDING_SEED_MISMATCH in [f.kind for f in result.findings]


@pytest.mark.parametrize(
    ("beacon", "kind"),
    [
        ("08" * 32, FINDING_SEED_MISMATCH),
        ("07" * 31, FINDING_MALFORMED),
        ("zz", FINDING_MALFORMED),
    ],
    ids=["other-beacon", "short", "bad-hex"],
)
def test_a_seed_not_derived_from_the_opened_beacon_fails(honest_round, beacon, kind):
    reveal = dict(honest_round["reveal"], training_beacon=beacon)
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert any(f.kind == kind for f in result.findings)


def test_the_training_beacon_must_be_the_dp_chain_beacon(honest_round):
    enveloped = {
        "chain_beacon": b"\x08" * 32,
        "transcript": honest_round["reveal"],
    }
    result = _audit(honest_round, reveal=enveloped)
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_SEED_MISMATCH]
    enveloped["chain_beacon"] = b"\x07" * 32
    assert _audit(honest_round, reveal=enveloped).verdict is AuditVerdict.PASS


def test_a_v1_reveal_without_the_seed_beacon_is_never_a_pass(honest_v1_round):
    reveal = dict(honest_v1_round["reveal"])
    reveal.pop("training_beacon")
    result = _audit(honest_v1_round, reveal=reveal)
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert [f.kind for f in result.findings] == [FINDING_SEED_UNBOUND]


# --- chain-pinned execution profile (ADR 0044) ---------------------------


def _profile_policy(expected, *, chain_bound):
    def policy(**_scope):
        return {
            "policy_id": 9,
            "epsilon": default_epsilon(DEFAULT_SCALE_LOG2),
            "min_reexecuted_steps": 3,
            "expected_hyper_params": expected,
            "expected_hyper_params_chain_bound": chain_bound,
        }

    return policy


def test_leaving_the_chain_pinned_profile_is_a_worker_failure(honest_round):
    # The honest round trained batch_size=2; the chain-pinned profile is 8.
    # A fingerprint-matched verifier knows the worker deviated from what the
    # chain published before the task started: cheaper training, same pay.
    result = _audit(
        honest_round,
        epsilon=_profile_policy({"batch_size": 8}, chain_bound=True),
    )
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_EXECUTION_PROFILE_MISMATCH]
    assert result.policy_id == 9
    assert result.evidence is not None


def test_the_chain_pinned_profile_passes_when_it_matches(honest_round):
    reveal_hyper = honest_round["reveal"]["hyper_params"]
    expected = {
        key: reveal_hyper[key]
        for key in ("batch_size", "clip_norm", "optimizer", "dtype", "learning_rate")
    }
    result = _audit(
        honest_round, epsilon=_profile_policy(expected, chain_bound=True)
    )
    assert result.verdict is AuditVerdict.PASS, result.findings


@pytest.mark.parametrize("flag", [False, None, "true", 1])
def test_an_unanchored_expected_profile_still_abstains(honest_round, flag):
    # Only an explicit True from a fingerprint-matched provider may turn a
    # profile mismatch into worker guilt.
    result = _audit(honest_round, epsilon=_profile_policy({"batch_size": 8}, chain_bound=flag))
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert not any(
        f.kind == FINDING_EXECUTION_PROFILE_MISMATCH for f in result.findings
    )


# --- final state <-> committed update (ADR 0045) -------------------------


def _recommit_update(fixture, values):
    """The worker trains honestly, then commits `values` instead of its delta.

    Everything a real cheater controls is kept consistent: fresh salts, a
    correct `update_root` on chain, a recorded update and a rebuilt reveal.
    """
    from flchain_fl.sketch import coordinate_merkle_root

    session = fixture["session"]
    salts = [bytes([0x40 + i]) * 16 for i in range(len(values))]
    root = coordinate_merkle_root(values, salts)
    record_path = session._update_path(EPOCH)
    import json

    with open(record_path) as handle:
        record = json.load(handle)
    session.record_update(
        EPOCH,
        quantized_values=values,
        salts=salts,
        clip_scale=record["clip_scale"],
        num_shards=1,
    )
    submission = fixture["chain"].tasks[TASK].submissions[-1]
    submission["update_root"] = root
    return session.build_audit_reveal(
        EPOCH, fixture["steps"], update_coordinates=fixture["coordinates"]
    )


@pytest.mark.parametrize(
    "forge",
    [
        lambda q: [0 for _ in q],
        lambda q: [2 * v for v in q],
        lambda q: [v + (1 << 20) for v in q],
    ],
    ids=["zero-update", "doubled", "shifted"],
)
def test_an_update_unrelated_to_the_trajectory_fails(honest_round, forge):
    reveal = _recommit_update(honest_round, forge(honest_round["quantized"]))
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_UPDATE_BINDING_MISMATCH]


def test_a_clipped_honest_update_still_binds(tmp_path):
    # A tiny clip bound forces clip_scale < 1; the audit must scale with it.
    fixture = _make_round(tmp_path, clip=1e-4)
    assert fixture["reveal"]["update_binding"]["clip_scale"] < 1.0
    result = _audit(fixture)
    assert result.verdict is AuditVerdict.PASS, result.findings


@pytest.mark.parametrize("clip_scale", [0.5, 0.0, 1.5, float("nan"), True])
def test_a_misreported_clip_scale_fails(honest_round, clip_scale):
    reveal = dict(honest_round["reveal"])
    reveal["update_binding"] = dict(reveal["update_binding"], clip_scale=clip_scale)
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL


def test_tampered_state_openings_fail(honest_round):
    import copy

    reveal = copy.deepcopy(honest_round["reveal"])
    entry = reveal["update_binding"]["coordinates"][0]
    entry["final"]["values"][0] += 1
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_UPDATE_BINDING_MISMATCH]


def test_opening_other_coordinates_than_the_beacon_selected_fails(honest_round):
    import copy

    reveal = copy.deepcopy(honest_round["reveal"])
    reveal["update_binding"]["coordinates"] = reveal["update_binding"][
        "coordinates"
    ][:-1]
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_UPDATE_BINDING_MISMATCH]


def test_a_verifier_without_the_binding_context_abstains(honest_round):
    # Missing chain facts are the verifier's problem, never worker guilt.
    honest_round["chain"].update_binding_params = {}
    result = _audit(honest_round)
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert [f.kind for f in result.findings] == [FINDING_UPDATE_BINDING_UNAVAILABLE]


def test_a_v1_transcript_is_off_a_chain_pinned_v2_profile(honest_v1_round):
    # The chain fingerprint pins the PoTT source, so declaring v1 to dodge
    # the mandatory v2 openings leaves the calibrated profile: FAIL.
    hyper = honest_v1_round["reveal"]["hyper_params"]
    expected = {
        "batch_size": hyper["batch_size"],
        "pott_version": 2,
    }
    result = _audit(
        honest_v1_round, epsilon=_profile_policy(expected, chain_bound=True)
    )
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_EXECUTION_PROFILE_MISMATCH]


def test_a_norm_only_commitment_has_no_update_to_bind(honest_round):
    # V1 (norm-only) tasks commit a transcript but no update vector.
    honest_round["chain"].tasks[TASK].submissions[-1].pop("vector_meta")
    reveal = dict(honest_round["reveal"])
    reveal.pop("update_binding")
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.PASS, result.findings


def test_a_missing_binding_with_an_unreadable_context_abstains(honest_round):
    honest_round["chain"].update_binding_params = {}
    reveal = dict(honest_round["reveal"])
    reveal.pop("update_binding")
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.INCONCLUSIVE



# --- the round starts from the chain-canonical global model (ADR 0046) ---


def _global_provider(values=None, *, error=None):
    def provider(**_scope):
        if error is not None:
            raise error
        return values

    return provider


def test_a_round_started_from_the_canonical_global_model_passes(honest_round):
    from flchain_fl.global_model import global_start_state

    canonical = global_start_state(
        honest_round["start_state"], [0.0] * len(honest_round["start_state"])
    )
    result = _audit(honest_round, global_model=_global_provider(canonical))
    assert result.verdict is AuditVerdict.PASS, result.findings


def test_a_round_started_from_another_model_fails(honest_round):
    # E.g. a stale local model, or one an aggregator fed the worker: the
    # trajectory, the update and the binding are all self-consistent.
    other = [value + 0.05 for value in honest_round["start_state"]]
    result = _audit(honest_round, global_model=_global_provider(other))
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_START_STATE_MISMATCH]


def test_an_unavailable_global_model_abstains(honest_round):
    from flchain_fl.global_model import GlobalModelUnavailable

    result = _audit(
        honest_round,
        global_model=_global_provider(error=GlobalModelUnavailable("DA offline")),
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert [f.kind for f in result.findings] == [FINDING_GLOBAL_MODEL_UNAVAILABLE]


# --- PoTT v3: optimizer-state continuity (ADR 0049) ----------------------


class _OptimizerTamperingReexecutor:
    """Honest re-execution whose reported optimizer state is altered."""

    def __init__(self, inner, alter):
        self._inner = inner
        self._alter = alter

    def step_candidates(self, **step):
        return self._inner.step_candidates(**step)

    def parameter_layouts(self):
        return self._inner.parameter_layouts()

    def frozen_root(self):
        return self._inner.frozen_root()

    def step_candidates_with_optimizer(self, **step):
        return [
            (theta, self._alter(optimizer, markers), markers)
            for theta, optimizer, markers in self._inner.step_candidates_with_optimizer(
                **step
            )
        ]


def _shift_buffers(delta):
    def alter(state, markers):
        return [
            value if index in markers else value + delta
            for index, value in enumerate(state)
        ]

    return alter


def _audit_with(fixture, reexecutor, reveal=_UNSET):
    return TranscriptAuditor(fixture["chain"], reexecutor=reexecutor).audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=fixture["steps"],
        reveal=fixture["reveal"] if reveal is _UNSET else reveal,
    )


def _non_last(fixture):
    return [
        entry
        for entry in fixture["reveal"]["steps"]
        if entry["index"] + 1 < fixture["meta"]["num_leaves"]
    ]


@pytest.mark.parametrize("version", [3, 4])
def test_v3_round_starts_empty_and_opens_successor_optimizer_state(
    honest_round, honest_v3_round, version
):
    from flchain_fl.pott import optimizer_state_hash
    from flchain_fl.step_reexec import TorchStepReexecutor

    fixture = honest_v3_round if version == 3 else honest_round
    reveal = fixture["reveal"]
    assert reveal["hyper_params"]["pott_version"] == version
    assert reveal["trajectory"][0]["optimizer_before"] == optimizer_state_hash(
        [], version=version
    ).hex()
    for entry in reveal["steps"]:
        successor = entry["optimizer_after"]
        if entry["index"] + 1 < fixture["meta"]["num_leaves"]:
            # SGD momentum: every step leaves a buffer behind.
            assert successor
            assert (
                optimizer_state_hash(successor, version=version).hex()
                == reveal["trajectory"][entry["index"] + 1]["optimizer_before"]
            )
        else:
            assert successor is None
    assert _non_last(fixture), "fixture must audit a step with a successor"
    assert TranscriptAuditor(
        fixture["chain"],
        reexecutor=TorchStepReexecutor(_factory(fixture["torch"])),
    ).audit(
        worker="",
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=fixture["steps"],
        reveal=reveal,
    ).verdict is AuditVerdict.PASS


def test_v3_missing_successor_opening_fails(honest_round):
    import copy

    reveal = copy.deepcopy(honest_round["reveal"])
    victim = next(
        entry
        for entry in reveal["steps"]
        if entry["index"] + 1 < honest_round["meta"]["num_leaves"]
    )
    victim["optimizer_after"] = None
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert (FINDING_MALFORMED, victim["index"]) in {
        (finding.kind, finding.step) for finding in result.findings
    }


def test_v3_successor_opening_must_match_the_next_leaf(honest_round):
    import copy

    reveal = copy.deepcopy(honest_round["reveal"])
    victim = next(
        entry
        for entry in reveal["steps"]
        if entry["index"] + 1 < honest_round["meta"]["num_leaves"]
    )
    # Change one buffer value (the layout's last entry) to another float32,
    # so the opening stays well formed under v4's lossless encoding.
    import struct

    tampered = list(victim["optimizer_after"])
    tampered[-1] = struct.unpack("<f", struct.pack("<f", tampered[-1] + 0.5))[0]
    victim["optimizer_after"] = tampered
    result = _audit(honest_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert (FINDING_OPTIMIZER_SUCCESSOR_MISMATCH, victim["index"]) in {
        (finding.kind, finding.step) for finding in result.findings
    }


def test_v3_optimizer_state_off_by_more_than_epsilon_over_lr_fails(honest_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    inner = TorchStepReexecutor(_factory(honest_round["torch"]))
    # lr = 0.1, so a 0.01 buffer error is 1e-3 in parameter units, far above
    # the default ε of 8 · 2^-16 ≈ 1.2e-4.
    result = _audit_with(
        honest_round,
        _OptimizerTamperingReexecutor(inner, _shift_buffers(0.01)),
    )
    assert result.verdict is AuditVerdict.FAIL
    kinds = {finding.kind for finding in result.findings}
    assert kinds == {FINDING_OPTIMIZER_STATE_MISMATCH}


def test_v3_optimizer_state_within_tolerance_passes(honest_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    inner = TorchStepReexecutor(_factory(honest_round["torch"]))
    # 1e-4 / lr = 1e-3 buffer units is below ε / lr ≈ 1.2e-3.
    result = _audit_with(
        honest_round,
        _OptimizerTamperingReexecutor(inner, _shift_buffers(1e-4)),
    )
    assert result.verdict is AuditVerdict.PASS, result.findings


def test_v3_optimizer_layout_mismatch_is_the_workers_failure(honest_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    inner = TorchStepReexecutor(_factory(honest_round["torch"]))
    result = _audit_with(
        honest_round,
        _OptimizerTamperingReexecutor(
            inner, lambda state, _markers: list(state) + [0.0]
        ),
    )
    assert result.verdict is AuditVerdict.FAIL
    assert {finding.kind for finding in result.findings} == {
        FINDING_OPTIMIZER_STATE_MISMATCH
    }


def test_v3_optimizer_position_markers_are_compared_exactly(honest_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    inner = TorchStepReexecutor(_factory(honest_round["torch"]))

    def move_marker(state, markers):
        moved = list(state)
        moved[markers[-1]] += 1e-9
        return moved

    # Far inside ε / lr, but the layout itself differs.
    result = _audit_with(
        honest_round,
        _OptimizerTamperingReexecutor(inner, move_marker),
    )
    assert result.verdict is AuditVerdict.FAIL
    assert {finding.kind for finding in result.findings} == {
        FINDING_OPTIMIZER_STATE_MISMATCH
    }


def test_v3_reexecutor_without_optimizer_state_abstains(honest_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    class ParametersOnly:
        def __init__(self, inner):
            self._inner = inner

        def step_candidates(self, **step):
            return self._inner.step_candidates(**step)

        def parameter_layouts(self):
            return self._inner.parameter_layouts()

        def frozen_root(self):
            return self._inner.frozen_root()

    result = _audit_with(
        honest_round,
        ParametersOnly(TorchStepReexecutor(_factory(honest_round["torch"]))),
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert {finding.kind for finding in result.findings} == {
        FINDING_NOT_REEXECUTABLE
    }


def test_v2_round_needs_no_successor_opening(tmp_path):
    round_ = _make_round(tmp_path, pott_version=2)
    assert all(entry["optimizer_after"] is None for entry in round_["reveal"]["steps"])
    result = _audit(round_)
    assert result.verdict is AuditVerdict.PASS, result.findings


def test_v3_skeleton_must_start_from_an_empty_optimizer_state():
    from flchain_fl.pott import merkle_root, state_hash, transcript_leaf
    from flchain_fl.transcript_audit import _trajectory_findings

    model_root = state_hash([1.0, 2.0], version=3)
    empty = state_hash([], version=3)
    carried = state_hash([1.0, 0.5, 0.5], version=3)
    after = state_hash([1.5, 2.5], version=3)
    trajectory = [
        {
            "state_before": model_root.hex(),
            "optimizer_before": carried.hex(),
            "state_after": after.hex(),
            "grad_norm_quantized": 1,
        }
    ]
    root = merkle_root([transcript_leaf(0, model_root, carried, after, 1)])
    findings = _trajectory_findings(
        trajectory,
        num_leaves=1,
        model_root=model_root,
        transcript_root=root,
        required=True,
        empty_optimizer=empty,
    )
    assert [(f.kind, f.step) for f in findings] == [
        (FINDING_OPTIMIZER_NOT_RESET, 0)
    ]
    # v2 has no such rule.
    assert (
        _trajectory_findings(
            trajectory,
            num_leaves=1,
            model_root=model_root,
            transcript_root=root,
            required=True,
        )
        == []
    )


@pytest.mark.parametrize(
    ("hyper", "successor", "epsilon", "unsupported"),
    [
        ({"optimizer": "SGD", "learning_rate": 0.1}, [1.0, 0.2], 1e-4, None),
        ({"optimizer": "AdamW", "learning_rate": 0.1}, [1.0, 0.2], 1e-4, "AdamW"),
        ({"optimizer": "AdamW", "learning_rate": 0.1}, [], 1e-4, None),
        ({"optimizer": "SGD", "learning_rate": 0.0}, [1.0, 0.2], 1e-4, "positive"),
        ({"optimizer": "SGD", "learning_rate": "x"}, [1.0, 0.2], 1e-4, "numeric"),
    ],
)
def test_optimizer_weight_is_decided_for_sgd_only(hyper, successor, epsilon, unsupported):
    from flchain_fl.transcript_audit import _optimizer_weight

    weight, reason = _optimizer_weight(hyper, successor, epsilon)
    if unsupported is None:
        assert reason is None
        assert weight == (hyper["learning_rate"] if successor else 0.0)
    else:
        assert unsupported in reason


def test_a_v2_transcript_is_off_a_chain_pinned_v3_profile(tmp_path):
    # Declaring v2 must not dodge the mandatory v3 optimizer openings.
    round_ = _make_round(tmp_path, pott_version=2)
    expected = {
        "batch_size": round_["reveal"]["hyper_params"]["batch_size"],
        "pott_version": 3,
    }
    result = _audit(round_, epsilon=_profile_policy(expected, chain_bound=True))
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_EXECUTION_PROFILE_MISMATCH]


class _GuidedOverflowReexecutor:
    """Reports every step as past the tie cap, with the honest execution
    among the guided replays (as `step_reexec` does after a search hit)."""

    def __init__(self, inner, alter=None):
        self._inner = inner
        self._alter = alter

    def parameter_layouts(self):
        return self._inner.parameter_layouts()

    def frozen_root(self):
        return self._inner.frozen_root()

    def step_candidates(self, *, claimed=None, **step):
        # The last leaf has no successor state: parameters only.
        from flchain_fl.step_reexec import TieOverflowError

        assert claimed is not None, "the auditor must pass the claim to the search"
        replays = self._inner.step_candidates(**step)
        raise TieOverflowError(
            "forced overflow",
            primary=replays[0],
            routed=[True] * len(replays[0]),
            candidates=replays,
        )

    def step_candidates_with_optimizer(self, *, claimed=None, **step):
        from flchain_fl.step_reexec import TieOverflowError

        assert claimed is not None, "the auditor must pass the claim to the search"
        replays = [
            (theta, self._alter(optimizer, markers) if self._alter else optimizer, markers)
            for theta, optimizer, markers in self._inner.step_candidates_with_optimizer(
                **step
            )
        ]
        raise TieOverflowError(
            "forced overflow",
            primary=replays[0][0],
            routed=[True] * len(replays[0][0]),
            candidates=replays,
        )


def test_v3_guided_replay_hit_counts_as_reexecuted(honest_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    inner = TorchStepReexecutor(_factory(honest_round["torch"]))
    result = _audit_with(honest_round, _GuidedOverflowReexecutor(inner))
    assert result.verdict is AuditVerdict.PASS, result.findings
    assert result.steps_reexecuted == result.expected_steps


def test_v3_guided_replay_with_wrong_momentum_does_not_pass(honest_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    inner = TorchStepReexecutor(_factory(honest_round["torch"]))
    result = _audit_with(
        honest_round, _GuidedOverflowReexecutor(inner, alter=_shift_buffers(1.0))
    )
    # Every coordinate is "routed" here, so nothing is branch-independent:
    # the step abstains rather than passing on θ alone.
    assert result.verdict is AuditVerdict.INCONCLUSIVE, result.findings


# --- PoTT v4: trainable-only state, frozen_root (ADR 0052) ---------------


@pytest.fixture
def frozen_base_round(tmp_path):
    """A v4 round whose model has a frozen base under a trainable head."""
    return _make_round(tmp_path, frozen=True)


def test_v4_state_holds_trainable_parameters_and_binds_the_frozen_root(
    frozen_base_round,
):
    from flchain_fl.trainer import LocalTrainer

    reveal = frozen_base_round["reveal"]
    torch = frozen_base_round["torch"]
    assert reveal["hyper_params"]["pott_version"] == 4
    # The head is Linear(2, 1): 3 trainable values; the frozen 2x2 base is
    # not in any revealed state.
    assert all(len(entry["state_before"]) == 3 for entry in reveal["steps"])
    model, _optimizer, _loss = _factory(torch, frozen=True)()
    assert reveal["hyper_params"]["frozen_root"] == (
        LocalTrainer.frozen_parameters_root(model).hex()
    )
    result = _audit(frozen_base_round)
    assert result.verdict is AuditVerdict.PASS, result.findings
    assert result.steps_reexecuted == len(frozen_base_round["steps"])


def test_v4_verifier_with_another_frozen_base_abstains(frozen_base_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    torch = frozen_base_round["torch"]
    result = _audit_with(
        frozen_base_round,
        TorchStepReexecutor(_factory(torch, frozen=True, seed=1)),
    )
    # The verifier cannot tell a cheating worker from its own wrong base.
    assert result.verdict is AuditVerdict.INCONCLUSIVE, result.findings
    assert result.findings
    # Re-execution and the update binding both use this verifier's model.
    assert {finding.kind for finding in result.findings} == {
        FINDING_NOT_REEXECUTABLE,
        FINDING_UPDATE_BINDING_UNAVAILABLE,
    }
    assert all("frozen_root" in finding.detail for finding in result.findings)


def test_v4_reexecutor_without_a_frozen_root_abstains(frozen_base_round):
    from flchain_fl.step_reexec import TorchStepReexecutor

    inner = TorchStepReexecutor(_factory(frozen_base_round["torch"], frozen=True))

    class NoFrozenRoot:
        def step_candidates(self, **step):
            return inner.step_candidates(**step)

        def step_candidates_with_optimizer(self, **step):
            return inner.step_candidates_with_optimizer(**step)

        def parameter_layouts(self):
            return inner.parameter_layouts()

    result = _audit_with(frozen_base_round, NoFrozenRoot())
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert {finding.kind for finding in result.findings} == {
        FINDING_NOT_REEXECUTABLE,
        FINDING_UPDATE_BINDING_UNAVAILABLE,
    }


def test_v4_chain_pinned_frozen_root_mismatch_is_a_worker_failure(
    frozen_base_round,
):
    result = _audit(
        frozen_base_round,
        epsilon=_profile_policy({"frozen_root": "00" * 32}, chain_bound=True),
    )
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_EXECUTION_PROFILE_MISMATCH]


def test_v4_frozen_root_is_bound_by_the_training_commitment(frozen_base_round):
    import copy

    reveal = copy.deepcopy(frozen_base_round["reveal"])
    reveal["hyper_params"]["frozen_root"] = "11" * 32
    result = _audit(frozen_base_round, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert [f.kind for f in result.findings] == [FINDING_COMMITMENT_MISMATCH]


def test_v4_verifier_with_another_frozen_set_abstains_on_the_update_binding(
    frozen_base_round,
):
    """A verifier freezing other parameters cannot locate the worker's
    trainable coordinates; that is its own misconfiguration, not guilt."""
    from flchain_fl.step_reexec import TorchStepReexecutor

    torch = frozen_base_round["torch"]
    build = _factory(torch, frozen=True)

    def unfrozen():
        model, _optimizer, loss_fn = build()
        model.base.requires_grad_(True)
        optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
        return model, optimizer, loss_fn

    result = _audit_with(frozen_base_round, TorchStepReexecutor(unfrozen))
    assert result.verdict is AuditVerdict.INCONCLUSIVE, result.findings
    kinds = {finding.kind for finding in result.findings}
    assert kinds == {FINDING_NOT_REEXECUTABLE, FINDING_UPDATE_BINDING_UNAVAILABLE}


def test_v4_adapter_only_update_is_bound_through_the_trainable_state(tmp_path):
    """The lora family commits only the trainable (adapter) flatten, sorted by
    name; v4 maps it onto the registration-ordered trainable state."""
    round_ = _make_round(tmp_path, frozen=True, adapter_only=True)
    # Linear(2, 1) head: 3 adapter coordinates, the frozen 2x2 base excluded.
    assert len(round_["quantized"]) == 3
    entries = round_["reveal"]["update_binding"]["coordinates"]
    assert entries and all("start" in e and "final" in e for e in entries)
    result = _audit(round_)
    assert result.verdict is AuditVerdict.PASS, result.findings


def test_v4_adapter_only_update_rejects_a_forged_coordinate(tmp_path):
    import copy

    round_ = _make_round(tmp_path, frozen=True, adapter_only=True)
    reveal = copy.deepcopy(round_["reveal"])
    entry = reveal["update_binding"]["coordinates"][0]
    # Open another state coordinate's chunk: the binding must notice.
    entry["final"] = reveal["update_binding"]["coordinates"][-1]["start"]
    result = _audit(round_, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL


def test_continuous_window_passes_for_real_honest_sgd(tmp_path, monkeypatch):
    monkeypatch.setattr(__import__(__name__, fromlist=["STEPS"]), "STEPS", 8)
    fixture = _make_round(tmp_path, audited_count=5)
    result = _audit(fixture)
    assert result.verdict == AuditVerdict.PASS, result.findings
    assert result.steps_reexecuted == 5


def test_continuous_window_catches_drift_that_each_local_step_accepts():
    from flchain_fl.transcript_audit import continuous_rollout_deviation
    class Replay:
        def step_candidates_with_optimizer(self, *, state_before, optimizer_before, **kwargs):
            return [([state_before[0] + 1], [optimizer_before[0] + 1], ())]
    entries = [dict(index=i, state_before=[1.08 * i], state_after=[1.08 * (i + 1)],
                    optimizer_before=[float(i)], optimizer_after=[float(i + 1)], batch=[])
               for i in range(3)]
    # Independent replay from each CLAIMED start has only 0.08 error.
    assert all(abs(entry["state_after"][0] - entry["state_before"][0] - 1) < 0.1
               for entry in entries)
    drift = continuous_rollout_deviation(Replay(), entries, {"optimizer": "SGD", "learning_rate": 0.1})
    assert drift == pytest.approx(0.24)
    assert drift > 0.1


def test_continuous_window_never_resets_optimizer_to_claimed_state():
    from flchain_fl.transcript_audit import continuous_rollout_deviation
    class Momentum:
        def step_candidates_with_optimizer(self, *, state_before, optimizer_before, **kwargs):
            velocity = optimizer_before[0] + 1
            return [([state_before[0] + velocity], [velocity], ())]
    honest = [dict(index=i, state_before=[before], state_after=[after],
                   optimizer_before=[float(i)], optimizer_after=[float(i + 1)], batch=[])
              for i, (before, after) in enumerate([(0, 1), (1, 3), (3, 6)])]
    hyper = {"optimizer": "SGD", "learning_rate": 0.1}
    assert continuous_rollout_deviation(Momentum(), honest, hyper) == 0
    honest[1]["optimizer_before"] = [999.0] # must not become the replay's input
    assert continuous_rollout_deviation(Momentum(), honest, hyper) == 0
    class Branching(Momentum):
        def step_candidates_with_optimizer(self, **kwargs):
            return super().step_candidates_with_optimizer(**kwargs) * 5
    assert continuous_rollout_deviation(Branching(), honest, hyper, max_expansions=3) == 0
    with pytest.raises(ValueError, match="expansion budget"):
        continuous_rollout_deviation(Branching(), honest, hyper, max_expansions=2)


@pytest.mark.parametrize("outcome", ["drift", "unavailable", "guided_miss", "guided_match"])
def test_continuous_window_result_controls_final_audit_verdict(tmp_path, monkeypatch, outcome):
    import flchain_fl.transcript_audit as audit_module
    monkeypatch.setattr(__import__(__name__, fromlist=["STEPS"]), "STEPS", 8)
    fixture = _make_round(tmp_path, audited_count=5)
    original = audit_module.continuous_rollout_search
    def rollout(*args, **kwargs):
        if outcome == "unavailable":
            return original(*args, **kwargs, max_expansions=2)
        return audit_module.RolloutOutcome(0.0 if outcome == "guided_match" else 1.0,
                                           outcome.startswith("guided"), 3, 3)
    monkeypatch.setattr(audit_module, "continuous_rollout_search", rollout)
    result = _audit(fixture)
    if outcome == "guided_match":
        assert result.verdict is AuditVerdict.PASS
    elif outcome in {"unavailable", "guided_miss"}:
        assert result.verdict is AuditVerdict.INCONCLUSIVE
        assert any(f.kind == FINDING_NOT_REEXECUTABLE for f in result.findings)
    else:
        assert result.verdict is AuditVerdict.FAIL
        assert any(f.kind == audit_module.FINDING_ROLLOUT_MISMATCH for f in result.findings)


def test_policy_dict_with_explicit_none_epsilon_fails_closed(tmp_path):
    fixture = _make_round(tmp_path)
    result = _audit(
        fixture,
        epsilon=lambda **_kw: {
            "policy_id": 7,
            "epsilon": None,
            "min_reexecuted_steps": 1,
        },
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert any(f.kind == FINDING_NOT_REEXECUTABLE for f in result.findings)


def test_duplicate_step_indices_in_reveal_are_rejected(tmp_path):
    import copy

    fixture = _make_round(tmp_path)
    reveal = copy.deepcopy(fixture["reveal"])
    reveal["steps"].append(copy.deepcopy(reveal["steps"][0]))
    result = _audit(fixture, reveal=reveal)
    assert result.verdict is AuditVerdict.FAIL
    assert any(f.kind == FINDING_MALFORMED for f in result.findings)


def test_nonfinite_global_state_abstains_without_crashing(tmp_path):
    fixture = _make_round(tmp_path)
    result = _audit(
        fixture,
        epsilon=1e-2,
        global_model=lambda **_kw: [float("nan")] * 16,
    )
    assert result.verdict is AuditVerdict.INCONCLUSIVE
    assert any(f.kind == FINDING_GLOBAL_MODEL_UNAVAILABLE for f in result.findings)


def test_execution_profile_mismatch_enforces_dp_sigma():
    from flchain_fl.transcript_audit import _execution_profile_mismatch

    actual = {"dp_sigma": 0.5, "batch_size": 4, "learning_rate": 0.1}
    assert _execution_profile_mismatch(actual, {"dp_sigma": 0.5}) is None
    assert _execution_profile_mismatch(actual, {"dp_sigma": 1.0}) is not None
    assert _execution_profile_mismatch({"dp_sigma": True}, {"dp_sigma": 1.0}) is not None


@pytest.mark.parametrize("dtype_name", ["float16", "bfloat16", "float32"])
@pytest.mark.parametrize("case", ["tie", "near", "limit"])
def test_tie_flipper_preserves_pooled_values_and_routes_gradients(dtype_name, case):
    torch = pytest.importorskip("torch")
    from flchain_fl.step_reexec import _tie_flipper

    dtype = getattr(torch, dtype_name)
    pool = torch.nn.MaxPool2d(2)
    top = torch.finfo(dtype).max if case == "limit" else 1.0
    second = 1.0 - torch.finfo(dtype).eps / 2 if case == "near" else top
    h = torch.tensor(
        [[[[top, second, 1024.0, 0.0], [0.5, 0.5, 0.0, 0.0]]]],
        dtype=dtype,
        requires_grad=True,
    )
    hook = _tie_flipper(pool, [(0, 1)])
    (flipped,) = hook(pool, (h,))
    assert flipped.dtype == dtype
    assert flipped[0, 0, 0, 1] > flipped[0, 0, 0, 0]
    assert torch.equal(flipped[..., 2:], h[..., 2:])
    pooled = pool(flipped)
    assert torch.equal(pooled, pool(h))
    pooled.backward(torch.ones_like(pooled))
    expected = torch.zeros_like(h)
    expected[0, 0, 0, 1:3] = 1
    assert torch.equal(h.grad, expected)


@pytest.mark.parametrize("dtype_name", ["float16", "bfloat16", "float32"])
def test_tie_flipper_opens_a_zero_gate_without_changing_the_maximum(dtype_name):
    torch = pytest.importorskip("torch")
    from flchain_fl.step_reexec import _tie_flipper, gate_open

    pool = torch.nn.MaxPool2d(2)
    x = torch.tensor(
        [[[[-1.0, 0.0], [-1.0, -1.0]]]],
        dtype=getattr(torch, dtype_name),
        requires_grad=True,
    )
    h = torch.relu(x)
    hook = _tie_flipper(pool, [(0, gate_open(1))], {id(h): (h, x)})
    (flipped,) = hook(pool, (h,))
    pooled = pool(flipped)
    assert pooled.item() == 0.0
    pooled.backward()
    assert x.grad.flatten().tolist() == [0.0, 1.0, 0.0, 0.0]


def test_step_reexec_clip_grad_norm_raises_on_nonfinite_grad():
    torch = pytest.importorskip("torch")
    from flchain_fl.step_reexec import TorchStepReexecutor

    class _DictLinear(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.linear = torch.nn.Linear(2, 1)

        def forward(self, input, **kwargs):
            return self.linear(input)

    model = _DictLinear()
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1)

    def exploding_loss(output, _batch):
        return output.sum() * float("inf")

    with pytest.raises(RuntimeError):
        TorchStepReexecutor._execute(
            model,
            optimizer,
            exploding_loss,
            state_before=[0.1, 0.2, 0.3],
            optimizer_before=[],
            batch=[{"input": torch.tensor([1.0, 1.0]), "target": torch.tensor([1.0])}],
            hyper_params={"clip_norm": 1.0, "pott_version": 4},
        )

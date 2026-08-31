import dataclasses
import json
from types import SimpleNamespace

import pytest
from flchain_fl import (
    FLConfig,
    FLWorker,
    InMemoryChainClient,
    LocalTrainer,
    TrainerConfig,
)
from flchain_fl.vss_prover import PublicParams
from flchain_fl.worker import (
    PendingCommitmentRecoveryError,
    _allow_insecure_grpc_target,
    _apply_privacy_env,
    _build_chain_client,
    _build_worker_audit_reveal_store,
    _env_flag,
    _int_to_bytes,
    _is_dh_cohort_stale_error,
    _is_dh_rekey_rejection,
    _load_or_create_vrf_keypair,
    _public_params_from_proto,
    _resolve_min_local_steps,
    _resolve_round_epoch,
    _sign_vrf,
    _single_implicit_shard,
)


def _fake_params_proto(params: PublicParams) -> SimpleNamespace:
    return SimpleNamespace(
        rsa_modulus=_int_to_bytes(params.rsa_modulus),
        generator_g=_int_to_bytes(params.generator_g),
        generator_h=_int_to_bytes(params.generator_h),
        lift_prime=params.lift_prime,
        crt_primes=list(params.crt_primes),
        threshold=params.threshold,
        # p_min travels as big-endian bytes on the wire (overflows uint64).
        p_min=_int_to_bytes(params.p_min),
        randomness_bound_l=params.randomness_bound_l,
    )


def test_implicit_shard_resolution_rejects_multiple_assignments():
    assert _single_implicit_shard([]) is None
    assert _single_implicit_shard([2, 2]) == 2
    with pytest.raises(RuntimeError, match="multiple on-chain shard assignments"):
        _single_implicit_shard([0, 1])


def test_public_params_from_proto_validates_aggregator_params(monkeypatch):
    demo = PublicParams.demo((59, 61, 67, 71), threshold=2)
    proto = _fake_params_proto(demo)

    # Local/dev: the small demo group is accepted.
    monkeypatch.delenv("FLCHAIN_DEPLOYMENT_MODE", raising=False)
    adopted = _public_params_from_proto(proto)
    assert adopted.rsa_modulus == demo.rsa_modulus

    # Production: a semi-honest aggregator cannot foist the insecure demo group
    # on the worker — validation rejects it before any training round.
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    with pytest.raises(ValueError):
        _public_params_from_proto(proto)


def test_public_params_from_proto_decodes_bytes_p_min_beyond_uint64():
    demo = PublicParams.demo((59, 61, 67, 71), threshold=2)
    proto = _fake_params_proto(demo)
    big_p_min = 2**80 + 12345  # would overflow the old uint64 wire field
    proto.p_min = _int_to_bytes(big_p_min)

    adopted = _public_params_from_proto(proto)

    assert adopted.p_min == big_p_min


def test_public_params_from_proto_tolerates_legacy_int_p_min():
    demo = PublicParams.demo((59, 61, 67, 71), threshold=2)
    proto = _fake_params_proto(demo)
    proto.p_min = demo.p_min  # older peers/tests pass a plain int

    adopted = _public_params_from_proto(proto)

    assert adopted.p_min == demo.p_min


class _EpochChain:
    """Chain-client stub exposing the task-epoch surface of the real backends."""

    def __init__(self, epoch=3, error=None):
        self._epoch = epoch
        self._error = error

    def get_task_epoch(self, task_id: int) -> int:
        if self._error is not None:
            raise self._error
        return self._epoch


def test_resolve_round_epoch_follows_chain_epoch():
    # Heterogeneous hardware paces local counters differently; the on-chain
    # task epoch is the shared source of truth for all workers.
    assert _resolve_round_epoch(_EpochChain(epoch=7), task_id=1, fallback_epoch=42) == 7


def test_resolve_round_epoch_falls_back_without_chain_epoch_support():
    class NoEpochChain:
        pass

    assert _resolve_round_epoch(NoEpochChain(), task_id=1, fallback_epoch=5) == 5


def test_resolve_round_epoch_falls_back_on_rpc_failure():
    chain = _EpochChain(error=ConnectionError("node restarting"))
    assert _resolve_round_epoch(chain, task_id=1, fallback_epoch=5) == 5


def test_resolve_round_epoch_ignores_unstarted_chain_epoch():
    assert _resolve_round_epoch(_EpochChain(epoch=0), task_id=1, fallback_epoch=5) == 5


def test_resolve_round_epoch_uses_in_memory_backend_and_tracks_advance():
    client = InMemoryChainClient()
    client.create_task(1, model_hash="ab" * 32)
    start = _resolve_round_epoch(client, task_id=1, fallback_epoch=99)

    client.advance_task_epoch(1)

    assert _resolve_round_epoch(client, task_id=1, fallback_epoch=99) == start + 1


def test_resolve_min_local_steps_enforces_chain_difficulty():
    class DifficultyChain:
        def get_current_difficulty_k(self):
            return 120

    assert _resolve_min_local_steps(DifficultyChain(), configured_steps=50) == 120
    # Configured steps above k are kept; the chain value is a floor, not a cap.
    assert _resolve_min_local_steps(DifficultyChain(), configured_steps=200) == 200


def test_resolve_min_local_steps_keeps_configured_steps_without_chain_support():
    class NoDifficultyChain:
        pass

    class FailingDifficultyChain:
        def get_current_difficulty_k(self):
            raise ConnectionError("transient")

    assert _resolve_min_local_steps(NoDifficultyChain(), configured_steps=50) == 50
    assert _resolve_min_local_steps(FailingDifficultyChain(), configured_steps=50) == 50


def test_is_dh_rekey_rejection_matches_aggregator_error():
    assert _is_dh_rekey_rejection(
        RuntimeError("worker DH key share already registered")
    )
    assert _is_dh_rekey_rejection(RuntimeError("ALREADY REGISTERED for epoch"))
    assert not _is_dh_rekey_rejection(
        RuntimeError("epoch is outside retained session window")
    )


def test_is_dh_cohort_stale_error_matches_aggregator_retry_reasons():
    assert _is_dh_cohort_stale_error(
        RuntimeError("missing DH unmask commitments for peers: b")
    )
    assert _is_dh_cohort_stale_error(
        RuntimeError("unexpected DH unmask commitments for peers: c")
    )
    assert _is_dh_cohort_stale_error(
        RuntimeError("masking cohort changed during verification; retry")
    )
    assert not _is_dh_cohort_stale_error(RuntimeError("worker is not in this round"))


def test_env_flag_only_accepts_explicit_truthy_values(monkeypatch):
    for truthy in ("1", "true", "TRUE", "yes", "on"):
        monkeypatch.setenv("FLCHAIN_TEST_FLAG", truthy)
        assert _env_flag("FLCHAIN_TEST_FLAG") is True
    for falsy in ("0", "false", "no", "off", ""):
        monkeypatch.setenv("FLCHAIN_TEST_FLAG", falsy)
        assert _env_flag("FLCHAIN_TEST_FLAG") is False
    monkeypatch.delenv("FLCHAIN_TEST_FLAG", raising=False)
    assert _env_flag("FLCHAIN_TEST_FLAG", default=True) is True


def test_production_worker_does_not_require_or_inherit_root_signer(monkeypatch):
    captured = {}

    class _Client:
        def __init__(self, *args, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr("flchain_fl.worker.SubstrateRPCClient", _Client)
    monkeypatch.setenv("CHAIN_SIGNER_URI", "worker-production-signer")
    monkeypatch.delenv("CHAIN_SUDO_URI", raising=False)
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "0")

    _build_chain_client(FLConfig(), "substrate")

    assert captured["signer_uri"] == "worker-production-signer"
    assert captured["sudo_uri"] is None


def test_worker_audit_store_is_writer_pinned_to_connected_genesis(monkeypatch):
    captured = {}

    class _Chain:
        def get_genesis_hash(self):
            return b"g" * 32

        def sign_audit_reveal(self, payload):
            return b"signature"

    def fake_builder(env, **kwargs):
        captured["env"] = dict(env)
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(
        "flchain_fl.audit_object_store.build_audit_reveal_store",
        fake_builder,
    )
    repository = _build_worker_audit_reveal_store(
        _Chain(),
        deployment_mode="production",
        environ={"FLCHAIN_AUDIT_REVEAL_STORE": "s3"},
    )

    assert repository is not None
    assert captured["role"].value == "writer"
    assert captured["genesis_hash"] == b"g" * 32
    assert callable(captured["signer"])


def test_worker_audit_store_keeps_directory_shorthand_dev_only(monkeypatch, tmp_path):
    captured = {}

    class _Chain:
        def get_genesis_hash(self):
            return b"g" * 32

    def fake_builder(env, **kwargs):
        captured["env"] = dict(env)
        return object()

    monkeypatch.setattr(
        "flchain_fl.audit_object_store.build_audit_reveal_store",
        fake_builder,
    )
    assert (
        _build_worker_audit_reveal_store(
            _Chain(),
            deployment_mode="local",
            environ={},
        )
        is None
    )
    _build_worker_audit_reveal_store(
        _Chain(),
        deployment_mode="local",
        environ={"FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path)},
    )
    assert captured["env"]["FLCHAIN_AUDIT_REVEAL_STORE"] == "local"

    with pytest.raises(RuntimeError, match="require FLCHAIN_AUDIT_REVEAL_STORE=s3"):
        _build_worker_audit_reveal_store(
            _Chain(),
            deployment_mode="production",
            environ={"FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path)},
        )
    with pytest.raises(RuntimeError, match="allowed only"):
        _build_worker_audit_reveal_store(
            _Chain(),
            deployment_mode="production",
            environ={
                "FLCHAIN_AUDIT_REVEAL_STORE": "local",
                "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path),
            },
        )
    _build_worker_audit_reveal_store(
        _Chain(),
        deployment_mode="production",
        environ={
            "FLCHAIN_AUDIT_REVEAL_STORE": "local",
            "FLCHAIN_DP_AUDIT_REVEAL_DIR": str(tmp_path),
            "FLCHAIN_SINGLE_HOST_REHEARSAL": "1",
        },
    )
    assert captured["env"]["FLCHAIN_DEPLOYMENT_MODE"] == "production"


class _FailingSubstrate:
    """A substrate-backed client whose chain-head fetch always fails."""

    _substrate = object()  # presence of this attr selects the real-chain path

    def __init__(self):
        self._substrate = self

    def get_chain_head(self):
        raise RuntimeError("transient RPC failure")


def test_sign_vrf_refuses_zero_block_hash_on_real_chain():
    # On the real chain, a failed parent-hash fetch must NOT fall back to an
    # all-zero block hash (which would let a worker grind the audit VRF); it
    # must raise instead.
    client = _FailingSubstrate()
    with pytest.raises(RuntimeError, match="chain head"):
        _sign_vrf(
            (b"\x01" * 32, b"\x02" * 32),
            task_id=1,
            epoch=1,
            shard_index=0,
            chain_client=client,
        )


def test_audit_submission_context_hash_matches_runtime_golden_vector():
    from flchain_fl.worker import _audit_submission_context_hash

    assert _audit_submission_context_hash(bytes(range(32)), 42).hex() == (
        "97e00ffc969a2129ee2c14be1da17792102be26ea31c63f719105ac3e6bdef35"
    )


def test_sign_vrf_refreshes_submission_context_from_each_chain_head(monkeypatch):
    import flchain_fl.worker as worker_module

    heads = [bytes([1]) * 32, bytes([2]) * 32]
    numbers = [40, 41]

    class _Substrate:
        def get_chain_head(self):
            return "0x" + heads.pop(0).hex()

        def get_block_header(self, _head):
            return {"header": {"number": numbers.pop(0)}}

    recorded_contexts = []

    def _record_signature(_secret, _task_id, _epoch, _shard, context):
        recorded_contexts.append(bytes(context))
        return {
            "output": bytes(32),
            "pre_output": bytes(32),
            "proof": bytes(64),
        }

    monkeypatch.setattr(
        worker_module,
        "_rust_privacy",
        SimpleNamespace(sign_sr25519_vrf=_record_signature),
    )
    client = SimpleNamespace(_substrate=_Substrate())

    for _ in range(2):
        _sign_vrf(
            (b"\x01" * 32, b"\x02" * 32),
            task_id=1,
            epoch=1,
            shard_index=0,
            chain_client=client,
        )

    assert recorded_contexts == [
        worker_module._audit_submission_context_hash(bytes([1]) * 32, 41),
        worker_module._audit_submission_context_hash(bytes([2]) * 32, 42),
    ]
    assert recorded_contexts[0] != recorded_contexts[1]


def test_worker_retries_only_structured_vrf_dispatch_rejection():
    from flchain_fl.chain_client import _ExtrinsicDispatchFailure
    from flchain_fl.worker import _is_vrf_context_rejection

    class _VrfRetryChain(InMemoryChainClient):
        def __init__(self):
            super().__init__()
            self.attempts = 0

        def submit_commitment(self, task_id, payload):
            self.attempts += 1
            if self.attempts < 3:
                raise _ExtrinsicDispatchFailure(
                    "FlPow.VrfProofInvalid",
                    module_index=6,
                    error_index=35,
                    error_name="VrfProofInvalid",
                )
            return super().submit_commitment(task_id, payload)

    client = _VrfRetryChain()
    worker = FLWorker(FLConfig(), client)
    result = worker.process_round(
        gradient_norm=1.2, shard_index=0, num_samples=32, epoch=1
    )

    assert result.submission_index == 0
    assert client.attempts == 3

    non_vrf = _ExtrinsicDispatchFailure(
        "another pallet reused error 35",
        module_index=7,
        error_index=35,
        error_name=None,
    )
    assert not _is_vrf_context_rejection(non_vrf)
    assert _is_vrf_context_rejection(
        _ExtrinsicDispatchFailure(
            "metadata name unavailable",
            module_index=6,
            error_index=35,
            error_name=None,
        )
    )
    assert not _is_vrf_context_rejection(
        _ExtrinsicDispatchFailure(
            "wrong pallet claimed a familiar name",
            module_index=7,
            error_index=35,
            error_name="VrfProofInvalid",
        )
    )
    assert not _is_vrf_context_rejection(
        _ExtrinsicDispatchFailure(
            "pallet identity unavailable",
            module_index=None,
            error_index=35,
            error_name="VrfProofInvalid",
        )
    )
    assert not _is_vrf_context_rejection(
        _ExtrinsicDispatchFailure(
            "metadata name disagrees with variant",
            module_index=6,
            error_index=35,
            error_name="DifferentError",
        )
    )
    assert not _is_vrf_context_rejection(
        _ExtrinsicDispatchFailure(
            "metadata name paired with the wrong variant",
            module_index=6,
            error_index=34,
            error_name="VrfProofInvalid",
        )
    )
    assert not _is_vrf_context_rejection(ConnectionError("FlPow.VrfProofInvalid"))
    assert not _is_vrf_context_rejection(ConnectionError("Module error 0x23000000"))


def test_worker_submits_commitment():
    client = InMemoryChainClient()
    worker = FLWorker(FLConfig(), client)

    result = worker.process_round(
        gradient_norm=1.2, shard_index=0, num_samples=32, epoch=1
    )

    assert result.submission_index == 0
    assert result.bundle.verify(worker.params)
    submissions = client.list_commitments(1)
    assert len(submissions) == 1
    assert submissions[0]["worker_id"] == "worker-1"
    assert "pre_output" in submissions[0]["vrf_output"]
    assert "proof" in submissions[0]["vrf_output"]
    # The tight local accountant charges every actual training step, not one
    # synthetic step per commitment.
    assert worker.dp_accountant.steps == 50


def test_worker_builds_v2_vector_metadata_for_commitment():
    pytest.importorskip("grpc")
    client = InMemoryChainClient()
    config = FLConfig()
    config.verification.profile = "v2_sketch"
    config.verification.sketch_dim = 3
    worker = FLWorker(config, client)

    result = worker.process_v2_vector_round(
        gradient_norm=1.2,
        quantized_values=[11, -22, 33],
        shard_index=0,
        num_samples=32,
        epoch=1,
        salts=[b"a" * 16, b"b" * 16, b"c" * 16],
        sketch_seed=b"s" * 32,
    )

    assert result.v2_update is not None
    assert result.v2_update["opening"] is not None
    submissions = client.list_commitments(1)
    assert submissions[0]["verification_profile"] == "V2Sketch"
    assert len(submissions[0]["update_root"]) == 32
    assert len(submissions[0]["masked_payload_hash"]) == 32
    assert len(submissions[0]["params_id"]) == 32


def test_worker_uses_ceremony_bound_task_params_id_for_v2_commitment():
    client = InMemoryChainClient()
    config = FLConfig()
    config.verification.profile = "v2_sketch"
    config.verification.sketch_dim = 3
    worker = FLWorker(config, client)
    ceremony_bound_id = bytes.fromhex("a5" * 32)
    assert ceremony_bound_id != worker.params.params_id()
    worker.update_public_params(worker.params, params_id=ceremony_bound_id)

    worker.process_v2_vector_round(
        gradient_norm=1.2,
        quantized_values=[11, -22, 33],
        shard_index=0,
        num_samples=32,
        epoch=1,
        salts=[b"a" * 16, b"b" * 16, b"c" * 16],
        sketch_seed=b"s" * 32,
    )

    assert client.list_commitments(1)[0]["params_id"] == ceremony_bound_id


def test_worker_trains_then_submits_commitment():
    torch = pytest.importorskip("torch")
    nn = torch.nn

    config = FLConfig()
    config.worker.local_steps = 3
    client = InMemoryChainClient()
    worker = FLWorker(config, client)

    x = torch.randn(32, 4)
    y = x @ torch.randn(4, 1) + 0.01 * torch.randn(32, 1)
    batches = [
        {"input": x[i : i + 8], "target": y[i : i + 8]} for i in range(0, len(x), 8)
    ]

    class DemoModel(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.linear = nn.Linear(4, 1)

        def forward(self, input, **kwargs):  # noqa: A002
            return self.linear(input)

    model = DemoModel()
    optimizer = torch.optim.SGD(model.parameters(), lr=0.01)

    def loss_fn(output, batch):
        return nn.functional.mse_loss(output, batch["target"])

    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=batches,
        loss_fn=loss_fn,
        config=TrainerConfig(max_grad_norm=10.0),
    )

    result = worker.process_training_round(trainer, shard_index=0, epoch=2)

    assert result.num_steps == 3
    assert result.num_samples > 0
    assert result.loss >= 0.0
    assert result.bundle.verify(worker.params)

    submissions = client.list_commitments(1)
    assert len(submissions) == 1
    assert submissions[0]["num_steps"] == 3
    assert submissions[0]["epoch"] == 2


def test_plain_grpc_requires_loopback_or_explicit_dev_override(monkeypatch):
    monkeypatch.delenv("FLCHAIN_ALLOW_INSECURE_GRPC", raising=False)
    assert _allow_insecure_grpc_target("127.0.0.1:8080")
    assert _allow_insecure_grpc_target("[::1]:8080")
    assert not _allow_insecure_grpc_target("aggregator:8080")
    assert not _allow_insecure_grpc_target("10.0.0.10:8080")

    monkeypatch.setenv("FLCHAIN_ALLOW_INSECURE_GRPC", "1")
    assert _allow_insecure_grpc_target("aggregator:8080")
    assert _allow_insecure_grpc_target("10.0.0.10:8080")


def test_production_worker_requires_persistent_dp_and_vrf_state(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.delenv("FLCHAIN_DP_STATE_FILE", raising=False)
    monkeypatch.delenv("FLCHAIN_VRF_SEED_FILE", raising=False)
    with pytest.raises(RuntimeError, match="FLCHAIN_DP_STATE_FILE"):
        FLWorker(FLConfig(), InMemoryChainClient())

    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp.json"))
    with pytest.raises(RuntimeError, match="FLCHAIN_VRF_SEED_FILE"):
        FLWorker(FLConfig(), InMemoryChainClient())


def test_vrf_seed_file_keeps_registered_key_stable(tmp_path):
    seed_file = tmp_path / "vrf-seed.bin"
    first = _load_or_create_vrf_keypair(str(seed_file))
    second = _load_or_create_vrf_keypair(str(seed_file))

    assert first == second
    assert seed_file.read_bytes() == first[1]


def test_privacy_environment_overrides_are_validated(monkeypatch):
    config = FLConfig()
    monkeypatch.setenv("MAX_GRADIENT_NORM", "2.5")
    monkeypatch.setenv("DP_SIGMA", "1.25")
    monkeypatch.setenv("DP_TARGET_EPSILON", "25")
    monkeypatch.setenv("DP_DELTA", "0.000001")
    monkeypatch.setenv("DP_SAMPLING_RATE", "0.2")
    _apply_privacy_env(config)
    assert config.privacy.max_gradient_norm == 2.5
    assert config.privacy.dp_sigma == 1.25
    assert config.privacy.dp_target_epsilon == 25
    assert config.privacy.dp_delta == 0.000001
    assert config.privacy.dp_sampling_rate == 0.2

    monkeypatch.setenv("DP_SAMPLING_RATE", "0")
    with pytest.raises(ValueError, match="DP_SAMPLING_RATE"):
        _apply_privacy_env(FLConfig())


# === DP/VSS range-coherence preflight ====================================


def test_dp_vss_preflight_warns_on_incoherent_config(capsys):
    # Clip 10.0 at 32-bit quantization -> ceiling ~4.3e10 >= the default demo
    # group's p_min (17,120,443). Dev mode constructs fine but emits the
    # preflight event with the exact safe clip so the operator can size C
    # before burning DP budget on doomed epochs.
    config = FLConfig()
    config.privacy.quantization_bits = 32
    worker = FLWorker(config, InMemoryChainClient())

    events = [
        json.loads(line)
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("{")
    ]
    incoherent = [e for e in events if e.get("event") == "dp_vss_range_incoherent"]
    assert incoherent, "expected a dp_vss_range_incoherent preflight event"
    detail = incoherent[0]
    assert detail["quantizer_ceiling"] >= detail["p_min"]
    p_min = worker.params.p_min
    assert detail["max_safe_clip"] == pytest.approx((p_min - 1) / 2**32)


def test_dp_vss_preflight_silent_on_coherent_clip(capsys):
    config = FLConfig()
    config.privacy.max_gradient_norm = 0.04  # 2621 < p_min 3599
    FLWorker(config, InMemoryChainClient())

    events = [
        json.loads(line)
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("{")
    ]
    assert not [e for e in events if e.get("event") == "dp_vss_range_incoherent"]


def test_dp_vss_smoke_clip_is_coherent_with_current_smallest_demo_group(capsys):
    config = FLConfig()
    config.privacy.max_gradient_norm = 0.0008
    worker = FLWorker(config, InMemoryChainClient())
    capsys.readouterr()

    worker.update_public_params(PublicParams.demo((59,), threshold=1))

    events = [
        json.loads(line)
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("{")
    ]
    assert round(config.privacy.max_gradient_norm * 2**16) < worker.params.p_min
    assert not [e for e in events if e.get("event") == "dp_vss_range_incoherent"]


def test_dp_vss_preflight_refuses_production_start(monkeypatch, tmp_path):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("FLCHAIN_DP_STATE_FILE", str(tmp_path / "dp.json"))
    monkeypatch.setenv("FLCHAIN_VRF_SEED_FILE", str(tmp_path / "vrf-seed.bin"))
    config = FLConfig()
    config.privacy.quantization_bits = 32

    # The coherence gate fires before the prover build, so the (also
    # production-only) Rust-backend requirement is never reached.
    with pytest.raises(RuntimeError, match="DP/VSS range incoherent"):
        FLWorker(config, InMemoryChainClient())


def test_dp_vss_preflight_reruns_on_params_update(capsys):
    config = FLConfig()
    config.privacy.max_gradient_norm = 0.04
    worker = FLWorker(config, InMemoryChainClient())
    capsys.readouterr()

    # Adopting a group whose p_min is below the quantizer ceiling must
    # re-trigger the preflight (params can arrive from the aggregator).
    small = dataclasses.replace(PublicParams.demo((59, 61, 67, 71)), p_min=100)
    worker.update_public_params(small)

    events = [
        json.loads(line)
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("{")
    ]
    assert [e for e in events if e.get("event") == "dp_vss_range_incoherent"]


# === Round-resume cache ===================================================


def test_resume_round_result_matches_only_same_epoch():
    from flchain_fl.worker import _resume_round_result

    result = object()
    assert _resume_round_result((7, result), 7) is result
    assert _resume_round_result((7, result), 8) is None
    assert _resume_round_result(None, 7) is None


def test_worker_reconciles_exact_commitment_before_duplicate_submission():
    # Fidelity with fl-pow's SubmittedCommitments key (who, task, epoch,
    # shard): the second submission for the same key must fail with a
    # DuplicateCommitment-marked error, as the live chain does (0x22). The
    # worker must now stop one layer earlier, before another DP spend or
    # opening overwrite reaches that duplicate call.
    client = InMemoryChainClient()
    config = FLConfig()
    # Enough DP budget for four rounds — this test is about the chain check.
    config.privacy.dp_target_epsilon = 1000.0
    worker = FLWorker(config, client)

    worker.process_round(gradient_norm=1.2, shard_index=0, num_samples=32, epoch=1)
    key = ("worker-1", 1, 1, 0)
    original = dict(worker.audit_reveals[key])
    spent = worker.dp_accountant.steps
    with pytest.raises(PendingCommitmentRecoveryError) as caught:
        worker.process_round(gradient_norm=1.2, shard_index=0, num_samples=32, epoch=1)
    assert caught.value.status == "confirmed"
    assert worker.dp_accountant.steps == spent
    assert worker.audit_reveals[key] == original

    # A different epoch or shard is NOT a duplicate.
    worker.process_round(gradient_norm=1.2, shard_index=1, num_samples=32, epoch=1)
    worker.process_round(gradient_norm=1.2, shard_index=0, num_samples=32, epoch=2)


# === Aggregator failover ==================================================


def test_split_aggregator_urls_parses_failover_list():
    from flchain_fl.worker import _split_aggregator_urls

    assert _split_aggregator_urls("a:8080, b:8080 ,,c:8080") == [
        "a:8080",
        "b:8080",
        "c:8080",
    ]
    assert _split_aggregator_urls(None) == []
    assert _split_aggregator_urls("  ") == []


def test_aggregator_unavailable_classifies_connectivity_only():
    grpc = pytest.importorskip("grpc")

    from flchain_fl.worker import _aggregator_unavailable

    class _Rpc(grpc.RpcError):
        def __init__(self, code):
            self._code = code

        def code(self):
            return self._code

    assert _aggregator_unavailable(_Rpc(grpc.StatusCode.UNAVAILABLE))
    assert _aggregator_unavailable(_Rpc(grpc.StatusCode.DEADLINE_EXCEEDED))
    assert _aggregator_unavailable(TimeoutError("wait_until_ready"))
    # Protocol-level rejections from a HEALTHY aggregator never trigger
    # endpoint hopping.
    assert not _aggregator_unavailable(_Rpc(grpc.StatusCode.INVALID_ARGUMENT))
    assert not _aggregator_unavailable(_Rpc(grpc.StatusCode.FAILED_PRECONDITION))
    assert not _aggregator_unavailable(ValueError("bad payload"))


def test_registration_lost_is_distinguished_from_endpoint_down():
    # Regression: an aggregator process restart keeps the endpoint but drops
    # its in-memory per-epoch registrations, so every later leg fails
    # FAILED_PRECONDITION "worker is not registered for epoch". That is not
    # retryable and not endpoint-down, so registered_epoch stayed == epoch
    # and the worker could never re-register — the fleet livelocked for the
    # whole epoch until every container was restarted by hand.
    grpc = pytest.importorskip("grpc")

    from flchain_fl.worker import (
        _aggregator_registration_lost,
        _aggregator_unavailable,
    )

    class _Rpc(grpc.RpcError):
        def __init__(self, code, details=""):
            self._code = code
            self._details = details

        def code(self):
            return self._code

        def details(self):
            return self._details

    lost = _Rpc(
        grpc.StatusCode.FAILED_PRECONDITION, "worker is not registered for epoch 4"
    )
    assert _aggregator_registration_lost(lost)
    # ...and it must NOT be mistaken for a down endpoint (no failover).
    assert not _aggregator_unavailable(lost)

    # Other protocol rejections do not trigger re-registration.
    assert not _aggregator_registration_lost(
        _Rpc(grpc.StatusCode.FAILED_PRECONDITION, "round already sealed")
    )
    assert not _aggregator_registration_lost(_Rpc(grpc.StatusCode.UNAVAILABLE, ""))
    assert not _aggregator_registration_lost(ValueError("nope"))


class _EndpointChain:
    def __init__(self, leader=None, endpoint=None):
        self._leader = leader
        self._endpoint = endpoint

    def get_round(self, task_id):
        return {"leader": self._leader} if self._leader else {}

    def get_aggregator_endpoint(self, leader):
        return self._endpoint


def test_next_aggregator_url_prefers_chain_leader_endpoint():
    from flchain_fl.worker import _next_aggregator_url

    chain = _EndpointChain(leader="alice", endpoint="leader:9000")
    assert (
        _next_aggregator_url(
            "dead:8080",
            ["dead:8080", "backup:8080"],
            chain,
            0,
            endpoint_from_chain=True,
        )
        == "leader:9000"
    )
    # The chain pointing at the SAME dead endpoint falls through to the
    # static list.
    chain = _EndpointChain(leader="alice", endpoint="dead:8080")
    assert (
        _next_aggregator_url(
            "dead:8080",
            ["dead:8080", "backup:8080"],
            chain,
            0,
            endpoint_from_chain=True,
        )
        == "backup:8080"
    )


def test_next_aggregator_url_rotates_static_list():
    from flchain_fl.worker import _next_aggregator_url

    chain = _EndpointChain()
    urls = ["a:1", "b:2", "c:3"]
    assert (
        _next_aggregator_url("b:2", urls, chain, 0, endpoint_from_chain=False) == "c:3"
    )
    # Wraps around past the end.
    assert (
        _next_aggregator_url("c:3", urls, chain, 0, endpoint_from_chain=False) == "a:1"
    )
    # Single-endpoint deployments have nowhere to go.
    assert (
        _next_aggregator_url("a:1", ["a:1"], chain, 0, endpoint_from_chain=False)
        is None
    )
    assert _next_aggregator_url("a:1", [], chain, 0, endpoint_from_chain=False) is None

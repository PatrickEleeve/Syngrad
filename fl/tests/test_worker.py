from types import SimpleNamespace

import pytest
from flchain_fl import (
    FLConfig,
    FLWorker,
    InMemoryChainClient,
    LocalTrainer,
    PrivacyConfig,
    TrainerConfig,
)
from flchain_fl.worker import (
    PendingCommitmentRecoveryError,
    _allow_insecure_grpc_target,
    _apply_authoritative_sketch_config,
    _apply_privacy_env,
    _build_chain_client,
    _build_worker_audit_reveal_store,
    _env_flag,
    _is_dh_cohort_stale_error,
    _is_dh_rekey_rejection,
    _load_or_create_vrf_keypair,
    _resolve_min_local_steps,
    _resolve_round_epoch,
    _sign_vrf,
    _single_implicit_shard,
    _trainer_update_vector_length,
    _validate_v2_model_shape,
)


def test_implicit_shard_resolution_rejects_multiple_assignments():
    assert _single_implicit_shard([]) is None
    assert _single_implicit_shard([2, 2]) == 2
    with pytest.raises(RuntimeError, match="multiple on-chain shard assignments"):
        _single_implicit_shard([0, 1])


def test_v2_shape_preflight_rejects_legacy_demo_and_shard_too_small():
    class _Tensor:
        def __init__(self, size):
            self._size = size

        def numel(self):
            return self._size

    class _Model:
        def __init__(self, size):
            self._size = size

        def state_dict(self):
            return {"weight": _Tensor(self._size)}

    legacy = SimpleNamespace(model=_Model(9), adapter_only=False)
    compatible = SimpleNamespace(model=_Model(256), adapter_only=False)
    assert _trainer_update_vector_length(compatible) == 256

    with pytest.raises(RuntimeError, match="committed_vector_length=9"):
        _validate_v2_model_shape(
            legacy,
            sketch_dim=64,
            num_shards=1,
            shard_ranges=False,
            model_name="demo",
        )
    assert _validate_v2_model_shape(
        compatible,
        sketch_dim=128,
        num_shards=1,
        shard_ranges=False,
        model_name="demo-v2",
    ) == (256, 256)
    with pytest.raises(RuntimeError, match="committed_vector_length=64"):
        _validate_v2_model_shape(
            compatible,
            sketch_dim=128,
            num_shards=4,
            shard_ranges=True,
            model_name="demo-v2",
        )


def test_authoritative_task_sketch_drives_worker_encoding_config():
    config = FLConfig()
    params_id = b"p" * 32
    _apply_authoritative_sketch_config(
        config,
        params_id,
        {
            "quantization_bits": 20,
            "max_l2_norm_quantized": 3 * (1 << 20),
            "sketch_dim": 64,
            "opened_coords_per_round": 128,
            "params_id": params_id,
            "min_worker_stake": 10,
        },
    )

    assert config.verification.v2_quantization_bits == 20
    assert config.verification.max_l2_norm == 3.0
    assert config.verification.sketch_dim == 64
    assert config.verification.opened_coords_per_round == 128
    assert config.verification.params_id == params_id.hex()

    with pytest.raises(RuntimeError, match="params_id differs"):
        _apply_authoritative_sketch_config(
            config,
            b"x" * 32,
            {
                "quantization_bits": 20,
                "max_l2_norm_quantized": 3 * (1 << 20),
                "sketch_dim": 64,
                "opened_coords_per_round": 128,
                "params_id": params_id,
                "min_worker_stake": 10,
            },
        )


@pytest.mark.parametrize("active_params_id", [b"", b"x" * 31, b"\x00" * 32])
def test_authoritative_task_sketch_rejects_invalid_active_params_id(active_params_id):
    with pytest.raises(ValueError, match="public-parameter id"):
        _apply_authoritative_sketch_config(FLConfig(), active_params_id, {})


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


@pytest.mark.parametrize("backend", ["s3", "gcs"])
def test_worker_audit_store_is_writer_pinned_to_connected_genesis(monkeypatch, backend):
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
        environ={"FLCHAIN_AUDIT_REVEAL_STORE": backend},
    )

    assert repository is not None
    assert captured["role"].value == "writer"
    assert captured["env"]["FLCHAIN_AUDIT_REVEAL_STORE"] == backend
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
    assert result.bundle.shard_index == 0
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
    config.verification.sketch_dim = 64
    worker = FLWorker(config, client)
    quantized_values = [11, -22, 33, *([0] * 61)]
    salts = [bytes([index + 1]) * 16 for index in range(64)]

    result = worker.process_v2_vector_round(
        gradient_norm=1.2,
        quantized_values=quantized_values,
        shard_index=0,
        num_samples=32,
        epoch=1,
        salts=salts,
        sketch_seed=b"s" * 32,
    )

    assert result.v2_update is not None
    assert result.v2_update["opening"] is not None
    submissions = client.list_commitments(1)
    assert submissions[0]["verification_profile"] == "V2Sketch"
    assert len(submissions[0]["update_root"]) == 32
    assert len(submissions[0]["masked_payload_hash"]) == 32
    assert len(submissions[0]["params_id"]) == 32


def test_worker_uses_task_params_id_for_v2_commitment():
    client = InMemoryChainClient()
    config = FLConfig()
    config.verification.profile = "v2_sketch"
    config.verification.sketch_dim = 64
    worker = FLWorker(config, client)
    ceremony_bound_id = bytes.fromhex("a5" * 32)
    assert ceremony_bound_id != worker.params_id
    worker.set_params_id(ceremony_bound_id)
    with pytest.raises(ValueError, match="non-zero"):
        worker.set_params_id(b"\x00" * 32)
    quantized_values = [11, -22, 33, *([0] * 61)]
    salts = [bytes([index + 1]) * 16 for index in range(64)]

    worker.process_v2_vector_round(
        gradient_norm=1.2,
        quantized_values=quantized_values,
        shard_index=0,
        num_samples=32,
        epoch=1,
        salts=salts,
        sketch_seed=b"s" * 32,
    )

    assert client.list_commitments(1)[0]["params_id"] == ceremony_bound_id


def test_worker_takes_shard_count_from_the_chain_task():
    class SixShardChain(InMemoryChainClient):
        def get_task_num_shards(self, task_id):
            return 6

    worker = FLWorker(FLConfig(), SixShardChain())

    # The config default carries four legacy primes; the task has six shards.
    assert len(FLConfig().privacy.crt_primes) == 4
    assert worker.num_shards == 6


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
    assert result.bundle.shard_index == 0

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


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("DP_SIGMA", "nan"),
        ("DP_SIGMA", "inf"),
        ("MAX_GRADIENT_NORM", "nan"),
        ("DP_TARGET_EPSILON", "inf"),
        ("DP_DELTA", "nan"),
        ("DP_SAMPLING_RATE", "inf"),
    ],
)
def test_non_finite_privacy_environment_is_rejected(monkeypatch, name, value):
    monkeypatch.setenv(name, value)

    with pytest.raises(ValueError, match=name):
        _apply_privacy_env(FLConfig())


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_worker_rejects_non_finite_round_values_before_dp_spend(value):
    client = InMemoryChainClient()
    worker = FLWorker(FLConfig(), client)

    with pytest.raises(ValueError, match="gradient_norm"):
        worker.process_round(value, shard_index=0, num_samples=8, epoch=1, loss=0.5)
    with pytest.raises(ValueError, match="loss"):
        worker.process_round(0.5, shard_index=0, num_samples=8, epoch=1, loss=value)

    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}
    assert client.list_commitments(1) == []


def test_worker_rejects_negative_gradient_norm_before_dp_spend():
    client = InMemoryChainClient()
    worker = FLWorker(FLConfig(), client)

    with pytest.raises(ValueError, match="gradient_norm"):
        worker.process_round(-1.0, shard_index=0, num_samples=8, epoch=1, loss=-1.0)

    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}
    assert client.list_commitments(1) == []


def test_v2_local_inputs_fail_before_payload_preparer():
    worker = FLWorker(FLConfig(), InMemoryChainClient())
    calls = 0

    def payload_preparer(**_kwargs):
        nonlocal calls
        calls += 1
        raise AssertionError("payload preparation must not start")

    base = {
        "gradient_norm": 0.5,
        "quantized_values": [1, 2],
        "shard_index": 0,
        "num_samples": 8,
        "epoch": 1,
        "payload_preparer": payload_preparer,
    }
    with pytest.raises(ValueError, match="salts"):
        worker.process_v2_vector_round(**base, salts=[])
    with pytest.raises(ValueError, match="salt"):
        worker.process_v2_vector_round(**base, salts=[b"short", b"x" * 16])
    with pytest.raises(ValueError, match="sketch_seed"):
        worker.process_v2_vector_round(**base, sketch_seed=b"")
    with pytest.raises(ValueError, match="local_transform"):
        worker.process_v2_vector_round(**base, local_transform=[])
    with pytest.raises(ValueError, match="num_leaves"):
        worker.process_v2_vector_round(
            **base,
            transcript_meta={
                "training_commitment": b"t" * 32,
                "transcript_root": b"r" * 32,
                "num_leaves": 49,
                "scale_log2": 16,
            },
        )

    assert calls == 0
    assert worker.dp_accountant.steps == 0


def test_v2_budget_preflight_runs_before_payload_preparer():
    config = FLConfig()
    config.privacy.dp_target_epsilon = 1e-12
    worker = FLWorker(config, InMemoryChainClient())
    calls = 0

    def payload_preparer(**_kwargs):
        nonlocal calls
        calls += 1
        raise AssertionError("payload preparation must not start")

    with pytest.raises(RuntimeError, match="privacy budget exhausted"):
        worker.process_v2_vector_round(
            gradient_norm=0.5,
            quantized_values=[1, 2],
            shard_index=0,
            num_samples=8,
            epoch=1,
            payload_preparer=payload_preparer,
        )

    assert calls == 0


def test_invalid_high_level_round_identity_fails_before_training():
    worker = FLWorker(FLConfig(), InMemoryChainClient())

    class NeverTrain:
        def train_steps(self, _steps):
            raise AssertionError("training must not start")

    with pytest.raises(ValueError, match="epoch"):
        worker.process_training_round(NeverTrain(), shard_index=0, epoch=-1)
    with pytest.raises(ValueError, match="shard_index"):
        worker.process_v2_training_round(NeverTrain(), shard_index=99, epoch=1)


def test_compression_mode_fails_closed_in_production(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("FLCHAIN_COMPRESSION", "topk_ef")

    with pytest.raises(RuntimeError, match="production top-k compression is disabled"):
        FLWorker(FLConfig(), InMemoryChainClient())


def test_deployment_mode_typo_fails_closed_before_worker_security_gates(monkeypatch):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "prodution")

    with pytest.raises(ValueError, match="FLCHAIN_DEPLOYMENT_MODE"):
        FLWorker(FLConfig(), InMemoryChainClient())


def test_unknown_compression_mode_is_rejected(monkeypatch):
    monkeypatch.setenv("FLCHAIN_COMPRESSION", "mystery")

    with pytest.raises(ValueError, match="FLCHAIN_COMPRESSION"):
        FLWorker(FLConfig(), InMemoryChainClient())


def test_v2_compression_is_shard_local_and_commits_residual_after_success(
    monkeypatch,
):
    monkeypatch.setenv("FLCHAIN_COMPRESSION", "topk_ef")
    monkeypatch.setenv("FLCHAIN_TOPK", "1")
    monkeypatch.setenv("FLCHAIN_SHARD_RANGES", "1")
    worker = FLWorker(FLConfig(), InMemoryChainClient())

    class Model:
        values = [0.0, 0.0, 0.0, 0.0]

        def state_dict(self):
            return {"weight": list(self.values)}

    class Trainer:
        model = Model()
        adapter_only = False

        def train_steps(self, steps):
            self.model.values = [100.0, 1.0, 0.5, 0.25]
            return SimpleNamespace(
                gradient_norm=1.0,
                loss=0.5,
                num_samples=8,
                num_steps=steps,
            )

    captured = {}

    def submit(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(v2_update={"local_transform": kwargs["local_transform"]})

    monkeypatch.setattr(worker, "process_v2_vector_round", submit)
    result = worker.process_v2_training_round(Trainer(), shard_index=1, epoch=1)

    # Four model coordinates / four CRT shards => shard 1 owns only the second
    # coordinate. Full-vector top-k would have selected 100 from shard 0 and
    # submitted zero here; shard-first compression preserves this shard's 1.0.
    assert captured["quantized_values"] == [1 << 24]
    assert result.v2_update["local_transform"]["compression"] == {
        "compression_version": 1,
        "compression_top_k": 1,
    }
    _settings, compressor = next(iter(worker._compressors.values()))
    assert compressor.residual == [0.0]


def test_failed_v2_submission_does_not_advance_compression_residual(monkeypatch):
    monkeypatch.setenv("FLCHAIN_COMPRESSION", "topk_ef")
    monkeypatch.setenv("FLCHAIN_TOPK", "1")
    worker = FLWorker(FLConfig(), InMemoryChainClient())

    class Model:
        values = [0.0, 0.0]

        def state_dict(self):
            return {"weight": list(self.values)}

    class Trainer:
        model = Model()
        adapter_only = False

        def train_steps(self, steps):
            self.model.values = [1.0, 0.5]
            return SimpleNamespace(
                gradient_norm=1.0,
                loss=0.5,
                num_samples=8,
                num_steps=steps,
            )

    def fail_submit(**_kwargs):
        raise RuntimeError("injected submit failure")

    monkeypatch.setattr(worker, "process_v2_vector_round", fail_submit)
    with pytest.raises(RuntimeError, match="injected submit failure"):
        worker.process_v2_training_round(Trainer(), shard_index=0, epoch=1)

    _settings, compressor = next(iter(worker._compressors.values()))
    assert compressor.residual == []


def test_worker_revalidates_mutated_privacy_config_on_startup():
    config = FLConfig()
    config.privacy.dp_sigma = float("nan")

    with pytest.raises(ValueError, match="dp_sigma"):
        FLWorker(config, InMemoryChainClient())


def test_sigma_below_runtime_floor_cannot_round_up_into_valid_policy():
    with pytest.raises(ValueError, match="dp_sigma"):
        PrivacyConfig(dp_sigma=0.099_999_6)


def test_worker_revalidates_mutated_verification_config_on_startup():
    config = FLConfig()
    config.verification.v2_quantization_bits = 65

    with pytest.raises(ValueError, match="v2_quantization_bits"):
        FLWorker(config, InMemoryChainClient())


@pytest.mark.parametrize(
    ("section", "field", "value", "message"),
    [
        ("chain", "task_id", -1, "task_id"),
        ("chain", "task_id", 1 << 64, "task_id"),
        ("worker", "local_steps", 1.5, "local_steps"),
        ("worker", "local_steps", 1 << 32, "local_steps"),
        ("worker", "batch_size", 0, "batch_size"),
    ],
)
def test_worker_revalidates_mutated_wire_config_on_startup(
    section, field, value, message
):
    config = FLConfig()
    setattr(getattr(config, section), field, value)

    with pytest.raises(ValueError, match=message):
        FLWorker(config, InMemoryChainClient())


def test_privacy_config_rejects_unlimited_or_zero_policy():
    with pytest.raises(ValueError, match="dp_target_epsilon"):
        PrivacyConfig(dp_target_epsilon=float("inf"))
    with pytest.raises(ValueError, match="dp_sigma"):
        PrivacyConfig(dp_sigma=0.0)
    with pytest.raises(ValueError, match="runtime policy range"):
        PrivacyConfig(dp_sigma=0.05)
    with pytest.raises(ValueError, match="runtime policy range"):
        PrivacyConfig(dp_sigma=5.1)
    with pytest.raises(ValueError, match="quantization_bits"):
        PrivacyConfig(quantization_bits=16.0)
    with pytest.raises(ValueError, match="uint64 telemetry"):
        PrivacyConfig(quantization_bits=64)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("max_gradient_norm", True),
        ("dp_sigma", True),
        ("dp_target_epsilon", True),
        ("dp_delta", True),
        ("dp_sampling_rate", True),
    ],
)
def test_privacy_config_rejects_boolean_numeric_policies(field, value):
    with pytest.raises(ValueError, match=field):
        PrivacyConfig(**{field: value})


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("num_samples", 1 << 32, "num_samples"),
        ("num_steps", 1 << 32, "num_steps"),
        ("epoch", 1 << 32, "epoch"),
        ("shard_index", 1 << 16, "shard_index"),
    ],
)
def test_round_wire_integers_fail_before_dp_spend(field, value, message):
    client = InMemoryChainClient()
    worker = FLWorker(FLConfig(), client)
    arguments = {
        "gradient_norm": 0.5,
        "shard_index": 0,
        "num_samples": 8,
        "epoch": 1,
        "num_steps": 50,
        "loss": 0.5,
    }
    arguments[field] = value

    with pytest.raises(ValueError, match=message):
        worker.process_round(**arguments)

    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}
    assert client.list_commitments(1) == []


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"gradient_norm": float("nan")}, "gradient_norm"),
        ({"loss": float("inf")}, "loss"),
        ({"quantized_values": [1 << 127]}, "signed 128-bit"),
    ],
)
def test_v2_invalid_input_fails_before_payload_preparation(overrides, message):
    client = InMemoryChainClient()
    worker = FLWorker(FLConfig(), client)
    calls = []

    def prepare_payload(**kwargs):
        calls.append(kwargs)
        return {}

    arguments = {
        "gradient_norm": 0.5,
        "quantized_values": [1, -1],
        "shard_index": 0,
        "num_samples": 8,
        "epoch": 1,
        "num_steps": 50,
        "loss": 0.5,
        "payload_preparer": prepare_payload,
    }
    arguments.update(overrides)

    with pytest.raises((ValueError, FloatingPointError), match=message):
        worker.process_v2_vector_round(**arguments)

    assert calls == []
    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}


def test_direct_malformed_v2_update_fails_before_dp_spend():
    client = InMemoryChainClient()
    worker = FLWorker(FLConfig(), client)

    with pytest.raises(ValueError, match="v2_update"):
        worker.process_round(
            gradient_norm=0.5,
            shard_index=0,
            num_samples=8,
            epoch=1,
            num_steps=50,
            loss=0.5,
            v2_update=[],
        )

    assert worker.dp_accountant.steps == 0
    assert worker.audit_reveals == {}
    assert client.list_commitments(1) == []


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


def test_insecure_grpc_and_simple_agg_forbidden_in_production_and_ipv6_parsing(
    monkeypatch,
):
    from flchain_fl.worker import (
        AggregatorClient,
        _allow_insecure_grpc_target,
        _select_secure_agg_protocol,
    )

    monkeypatch.delenv("FLCHAIN_DEPLOYMENT_MODE", raising=False)
    monkeypatch.delenv("FLCHAIN_ALLOW_INSECURE_GRPC", raising=False)
    monkeypatch.delenv("FLCHAIN_ALLOW_SIMPLE_AGG", raising=False)

    # IPv6 targets (with and without brackets/port/scheme) parsed via urlsplit.
    assert _allow_insecure_grpc_target("[::1]")
    assert _allow_insecure_grpc_target("[::1]:8080")
    assert _allow_insecure_grpc_target("::1")
    assert _allow_insecure_grpc_target("http://[::1]:8080")
    assert not _allow_insecure_grpc_target("[2001:db8::1]:8080")
    assert not _allow_insecure_grpc_target("[2001:db8::1]")

    # Production mode forbids FLCHAIN_ALLOW_INSECURE_GRPC=1 and FLCHAIN_ALLOW_SIMPLE_AGG=1.
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("FLCHAIN_ALLOW_INSECURE_GRPC", "1")
    assert not _allow_insecure_grpc_target("aggregator:8080")
    assert not _allow_insecure_grpc_target("127.0.0.1:8080")
    assert not _allow_insecure_grpc_target("[::1]:8080")
    with pytest.raises(RuntimeError, match="FLCHAIN_ALLOW_INSECURE_GRPC=1"):
        AggregatorClient("127.0.0.1:8080")

    monkeypatch.delenv("FLCHAIN_ALLOW_INSECURE_GRPC", raising=False)
    monkeypatch.setenv("FLCHAIN_ALLOW_SIMPLE_AGG", "1")
    with pytest.raises(ValueError, match="FLCHAIN_ALLOW_SIMPLE_AGG=1"):
        _select_secure_agg_protocol("simple")
    with pytest.raises(ValueError, match="FLCHAIN_ALLOW_SIMPLE_AGG=1"):
        _select_secure_agg_protocol("dh")
    monkeypatch.delenv("FLCHAIN_ALLOW_SIMPLE_AGG", raising=False)
    with pytest.raises(ValueError, match="forbidden in production"):
        _select_secure_agg_protocol("simple")


def test_process_v2_vector_round_checks_audit_capacity_before_payload_preparer():
    chain = InMemoryChainClient()
    worker = FLWorker(FLConfig(), chain)
    worker._max_audit_reveals = 1
    # Epoch 1 is current (not prunable), so capacity is genuinely full for epoch 2.
    worker.audit_reveals[("worker-1", 1, 1, 0)] = {"dp_noise_seed": b"\x00" * 32}

    preparer_called = {"flag": False}

    def preparer(**_kwargs):
        preparer_called["flag"] = True
        raise AssertionError("payload_preparer must not run when audit queue is full")

    with pytest.raises(RuntimeError, match="pending audit reveal state is full"):
        worker.process_v2_vector_round(
            gradient_norm=1.0,
            quantized_values=[1, 2, 3, 4],
            shard_index=0,
            num_samples=8,
            epoch=2,
            payload_preparer=preparer,
        )
    assert preparer_called["flag"] is False


def test_fetch_global_model_bounds_vector_length():
    from types import SimpleNamespace
    from flchain_fl.worker import AggregatorClient

    client = object.__new__(AggregatorClient)
    client.get_global_model = lambda **_kwargs: SimpleNamespace(
        rounds_aggregated=1,
        vector_length=10_000,
        accumulated_delta=[],
    )
    with pytest.raises(RuntimeError, match="exceeds bound"):
        client.fetch_global_model(
            worker_id="w1", task_id=1, max_vector_length=1024
        )

    client.get_global_model = lambda **_kwargs: SimpleNamespace(
        rounds_aggregated=1,
        vector_length=2,
        accumulated_delta=[1.0, 2.0, 3.0],
    )
    with pytest.raises(RuntimeError, match="exceeded declared vector_length"):
        client.fetch_global_model(worker_id="w1", task_id=1, max_vector_length=1024)


def test_stream_v2_chunks_rechecks_payload_root_on_retry():
    from types import SimpleNamespace
    from flchain_fl.worker import AggregatorClient

    grpc = pytest.importorskip("grpc")
    root = b"\x11" * 32
    wrong_root = b"\x22" * 32
    query_calls = {"count": 0}

    def fake_query(_req, **_kwargs):
        query_calls["count"] += 1
        if query_calls["count"] == 1:
            return SimpleNamespace(
                known=False,
                last_sequence=-1,
                payload_root=b"",
                protocol_version=0,
            )
        return SimpleNamespace(
            known=True,
            last_sequence=0,
            payload_root=wrong_root,
            protocol_version=6,
        )

    client = object.__new__(AggregatorClient)
    client._dataplane_stub = SimpleNamespace(
        QueryUpload=fake_query,
        StreamGradientChunks=lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("StreamGradientChunks must not run on forged resume root")
        ),
    )
    client._call_with_retry = lambda _op, fn: fn()
    client._rpc_call_kwargs = dict

    with pytest.raises(RuntimeError, match="bound to another payload root"):
        client._stream_v2_chunks(
            worker_id="w1",
            task_id=1,
            epoch=1,
            shard_index=0,
            chunks=[b"abc"],
            commitment_ref=b"\x33" * 32,
            vector_length=4,
            stream_hashes={},
            payload_root=root,
            payload_hashes=[b"\x44" * 32],
            payload_proofs=[()],
            protocol_version=6,
        )
    assert query_calls["count"] == 2
    assert grpc is not None


def test_audit_is_pott_bound_fails_closed_on_rpc_errors():
    from types import SimpleNamespace

    def boom(*_args, **_kwargs):
        raise RuntimeError("rpc unavailable")

    worker = FLWorker(FLConfig(), InMemoryChainClient())
    key = ("worker-1", 1, 2, 0)

    # meta_reader fails and no lister -> fail closed (True).
    worker.chain_client = SimpleNamespace(get_commitment_transcript_meta=boom)
    assert worker._audit_is_pott_bound(key) is True

    # meta_reader fails and lister also fails -> fail closed (True).
    worker.chain_client = SimpleNamespace(
        get_commitment_transcript_meta=boom,
        list_commitments=boom,
    )
    assert worker._audit_is_pott_bound(key) is True

    # lister alone fails -> fail closed (True).
    worker.chain_client = SimpleNamespace(list_commitments=boom)
    assert worker._audit_is_pott_bound(key) is True


def test_prune_finished_audit_reveals_persists_manifest_before_deleting_envelope():
    from flchain_fl.audit_reveal_state import PREPARED_ENVELOPE_DIGEST_FIELD

    worker = FLWorker(FLConfig(), InMemoryChainClient())
    key = ("worker-1", 1, 1, 0)
    worker.audit_reveals[key] = {
        "dp_noise_seed": b"\x01" * 32,
        PREPARED_ENVELOPE_DIGEST_FIELD: b"\xaa" * 32,
    }
    events: list[str] = []

    class _Spool:
        def delete(self, k, digest):
            events.append(f"delete:{k}:{digest.hex()[:4]}")

    worker._prepared_audit_reveal_store = _Spool()
    snapshot = (5, [], frozenset())

    # 1. If persist fails, spool envelope MUST NOT be deleted and in-memory state is restored.
    def fail_persist():
        events.append("persist_fail")
        raise OSError("disk full")

    worker._persist_audit_reveals = fail_persist
    with pytest.raises(OSError, match="disk full"):
        worker._prune_finished_audit_reveals(snapshot)
    assert events == ["persist_fail"]
    assert key in worker.audit_reveals

    # 2. When persist succeeds, manifest persist occurs BEFORE spool deletion.
    events.clear()
    worker._persist_audit_reveals = lambda: events.append("persist_ok")
    removed = worker._prune_finished_audit_reveals(snapshot)
    assert removed == 1
    assert events == ["persist_ok", f"delete:{key}:aaaa"]
    assert key not in worker.audit_reveals


def test_daemon_retry_disarms_watchdog_and_defers_registered_epoch(monkeypatch):
    from types import SimpleNamespace
    import flchain_fl.worker as worker_mod

    monkeypatch.setenv("CHAIN_BACKEND", "memory")
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("AGGREGATOR_URL", "127.0.0.1:8080")
    monkeypatch.setenv("MAX_ROUNDS", "1")
    monkeypatch.setenv("ROUND_INTERVAL_SECONDS", "0")
    monkeypatch.setenv("LOCAL_STEPS", "2")
    monkeypatch.setenv("BATCH_SIZE", "2")
    monkeypatch.setenv("EPOCH", "1")

    watchdog_events: list[tuple[str, int | None]] = []

    class _SpyWatchdog:
        def __init__(self, _timeout):
            self.armed = False

        def arm(self, *, epoch):
            self.armed = True
            watchdog_events.append(("arm", epoch))

        def disarm(self):
            self.armed = False
            watchdog_events.append(("disarm", None))

    sleep_watchdog_armed: list[bool] = []
    spy_watchdog_holder: list[_SpyWatchdog] = []

    def make_watchdog(timeout):
        wd = _SpyWatchdog(timeout)
        spy_watchdog_holder.append(wd)
        return wd

    def fake_sleep(_seconds):
        sleep_watchdog_armed.append(spy_watchdog_holder[-1].armed)
        if len(sleep_watchdog_armed) > 10:
            raise AssertionError("daemon loop exceeded expected retry count")

    load_attempts = {"count": 0}
    train_calls = {"count": 0}
    register_calls = {"count": 0}

    def fake_load_verified(*_args, **_kwargs):
        load_attempts["count"] += 1
        # Fail first attempt, succeed second attempt.
        return load_attempts["count"] >= 2

    class _FakeAgg:
        secure_agg_protocol = "dh"
        threshold_unmask_enabled = False
        prepare_v2_payload = None

        def wait_until_ready(self, timeout=30.0):
            return None

        def prune_settled_completion_receipts(self, **_kwargs):
            return 0

        def register_worker(self, *_args, **_kwargs):
            register_calls["count"] += 1
            if register_calls["count"] == 1:
                raise RuntimeError("re-key refused for epoch")
            return SimpleNamespace(peer_worker_ids=[])

        def share_key(self, *_args, **_kwargs):
            if register_calls["count"] == 2:
                raise RuntimeError("re-key refused on share_key")
            return {}

        def heartbeat(self, *_args, **_kwargs):
            return None

        def submit_masked_gradient(self, *_args, **_kwargs):
            return None

        def close(self):
            return None

    class _FakeTrainer:
        model = SimpleNamespace(
            state_dict=lambda: {"w": SimpleNamespace(numel=lambda: 256)}
        )
        data_loader = None

        def __init__(self, *_args, **_kwargs):
            pass

    def spy_process_v2(self, *args, **kwargs):
        # Training MUST NOT start until _load_verified_global_model has succeeded.
        assert load_attempts["count"] == 2
        train_calls["count"] += 1
        return SimpleNamespace(
            submission_index=0,
            bundle=SimpleNamespace(shard_index=0),
            quantized_norm=1,
            epoch=1,
            num_samples=2,
            num_steps=2,
            loss=0.1,
            v2_update=None,
        )

    class _FakeChain(InMemoryChainClient):
        def get_task_verification_profile(self, _task_id):
            return "V2Sketch"

    import flchain_fl.model_vector as mv_mod

    monkeypatch.setenv("FLCHAIN_CHAIN_OPENINGS", "0")
    monkeypatch.setenv("FLCHAIN_POTT", "0")
    monkeypatch.setattr(worker_mod, "_build_chain_client", lambda *_a, **_k: _FakeChain())
    monkeypatch.setattr(worker_mod, "RoundWatchdog", make_watchdog)
    monkeypatch.setattr(worker_mod.time, "sleep", fake_sleep)
    monkeypatch.setattr(worker_mod, "_is_dh_rekey_rejection", lambda exc: "re-key" in str(exc))
    monkeypatch.setattr(worker_mod, "_finalized_round_wait_reason", lambda *_a, **_k: None)
    monkeypatch.setattr(worker_mod, "_load_verified_global_model", fake_load_verified)
    monkeypatch.setattr(worker_mod, "AggregatorClient", lambda *_a, **_k: _FakeAgg())
    monkeypatch.setattr(worker_mod, "LocalTrainer", _FakeTrainer)
    monkeypatch.setattr(
        mv_mod, "flatten_trainable_state", lambda _m: ([0.0], SimpleNamespace(total=1))
    )
    monkeypatch.setattr(worker_mod, "_global_model_fetcher", lambda: object())
    monkeypatch.setattr(worker_mod.FLWorker, "process_v2_training_round", spy_process_v2)

    rc = worker_mod.main()
    assert rc == 0
    # 1: register rekey retry, 2: share_key rekey retry, 3: verified model fail retry, 4: success
    assert register_calls["count"] == 4
    assert load_attempts["count"] == 2
    assert train_calls["count"] == 1
    # Every single retry sleep had the watchdog DISARMED.
    assert len(sleep_watchdog_armed) == 3
    assert all(armed is False for armed in sleep_watchdog_armed)

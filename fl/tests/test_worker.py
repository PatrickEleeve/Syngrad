from types import SimpleNamespace

import pytest

from flchain_fl import FLConfig, FLWorker, InMemoryChainClient, LocalTrainer, TrainerConfig
from flchain_fl.worker import (
    _allow_insecure_grpc_target,
    _env_flag,
    _int_to_bytes,
    _public_params_from_proto,
    _sign_vrf,
)
from flchain_fl.vss_prover import PublicParams


def _fake_params_proto(params: PublicParams) -> SimpleNamespace:
    return SimpleNamespace(
        rsa_modulus=_int_to_bytes(params.rsa_modulus),
        generator_g=_int_to_bytes(params.generator_g),
        generator_h=_int_to_bytes(params.generator_h),
        lift_prime=params.lift_prime,
        crt_primes=list(params.crt_primes),
        threshold=params.threshold,
        p_min=params.p_min,
        randomness_bound_l=params.randomness_bound_l,
    )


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


def test_env_flag_only_accepts_explicit_truthy_values(monkeypatch):
    for truthy in ("1", "true", "TRUE", "yes", "on"):
        monkeypatch.setenv("FLCHAIN_TEST_FLAG", truthy)
        assert _env_flag("FLCHAIN_TEST_FLAG") is True
    for falsy in ("0", "false", "no", "off", ""):
        monkeypatch.setenv("FLCHAIN_TEST_FLAG", falsy)
        assert _env_flag("FLCHAIN_TEST_FLAG") is False
    monkeypatch.delenv("FLCHAIN_TEST_FLAG", raising=False)
    assert _env_flag("FLCHAIN_TEST_FLAG", default=True) is True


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
    with pytest.raises(RuntimeError, match="parent block hash"):
        _sign_vrf((b"\x01" * 32, b"\x02" * 32), task_id=1, epoch=1, shard_index=0, chain_client=client)


def test_worker_submits_commitment():
    client = InMemoryChainClient()
    worker = FLWorker(FLConfig(), client)

    result = worker.process_round(gradient_norm=1.2, shard_index=0, num_samples=32, epoch=1)

    assert result.submission_index == 0
    assert result.bundle.verify(worker.params)
    submissions = client.list_commitments(1)
    assert len(submissions) == 1
    assert submissions[0]["worker_id"] == "worker-1"
    assert "pre_output" in submissions[0]["vrf_output"]
    assert "proof" in submissions[0]["vrf_output"]


def test_worker_builds_v2_vector_metadata_for_commitment():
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
        {"input": x[i : i + 8], "target": y[i : i + 8]}
        for i in range(0, len(x), 8)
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

"""The real worker's v2 path records exactly the update it commits (ADR 0045).

Drives `FLWorker.process_v2_training_round` with a real torch trainer and
PoTT on, captures the chain submission, then answers an audit through the
worker's own `_pott_audit_reveal` and checks it with `TranscriptAuditor`.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.config import FLConfig
from flchain_fl.worker import FLWorker

torch = pytest.importorskip("torch")

TASK = 0
EPOCH = 2
STEPS = 4
BEACON = b"\x5a" * 32


def _model():
    class Demo(torch.nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.linear = torch.nn.Linear(3, 2)

        def forward(self, input, **_kwargs):  # noqa: A002
            return self.linear(input)

    torch.manual_seed(1)
    return Demo()


class _Dataset:
    def __init__(self, size: int) -> None:
        self._items = [
            {
                "input": torch.tensor([float(i), 1.0, -float(i)]),
                "target": torch.tensor([0.5 * i, -0.25 * i]),
            }
            for i in range(size)
        ]

    def __len__(self) -> int:
        return len(self._items)

    def __getitem__(self, index: int) -> dict:
        return self._items[index]


def _loss(output, batch):
    return torch.nn.functional.mse_loss(output, batch["target"])


def _trainer():
    from flchain_fl.data_loader import PrfIndexLoader
    from flchain_fl.trainer import LocalTrainer, TrainerConfig

    model = _model()
    return LocalTrainer(
        model=model,
        optimizer=torch.optim.SGD(model.parameters(), lr=0.05, momentum=0.9),
        data_loader=PrfIndexLoader(_Dataset(8), seed=b"\x00" * 32, batch_size=2),
        loss_fn=_loss,
        config=TrainerConfig(max_grad_norm=1.0),
    )


def _factory():
    model = _model()
    return model, torch.optim.SGD(model.parameters(), lr=0.05, momentum=0.9), _loss


@pytest.mark.parametrize("max_l2_norm", [100.0, 1e-3], ids=["unclipped", "clipped"])
def test_worker_commits_the_update_its_audit_reveal_binds(
    tmp_path, monkeypatch, max_l2_norm
):
    from flchain_fl.step_reexec import TorchStepReexecutor
    from flchain_fl.transcript_audit import AuditVerdict, TranscriptAuditor

    config = FLConfig()
    config.chain.task_id = TASK
    config.worker.local_steps = STEPS
    config.verification.max_l2_norm = max_l2_norm
    chain = InMemoryChainClient()
    chain.create_task(TASK, "0x" + "00" * 32)
    worker = FLWorker(config, chain)
    session = worker.enable_pott(0, state_dir=str(tmp_path))
    trainer = _trainer()
    session.ensure_dataset_committed(chain, trainer.data_loader)

    submitted = {}

    def process_round(**kwargs):
        submitted.update(kwargs)
        return SimpleNamespace(v2_update=kwargs["v2_update"])

    monkeypatch.setattr(worker, "process_round", process_round)
    worker.process_v2_training_round(trainer, shard_index=0, epoch=EPOCH)
    v2_update = submitted["v2_update"]
    meta = submitted["transcript_meta"]
    assert meta is not None

    # The chain now holds this commitment; mirror it for the auditor.
    worker_id = worker._audit_worker_identity()
    chain.tasks[TASK].epoch = EPOCH
    chain.commit_task_dataset(TASK, session.compute_data_root(trainer.data_loader)[0], 8)
    chain.tasks[TASK].epoch = EPOCH - 1
    chain.dataset_commitments[(TASK, "")]["effective_from_epoch"] = 0
    # The in-memory client stores the signer's commitment under "".
    chain.dataset_commitments[(TASK, worker_id)] = chain.dataset_commitments[(TASK, "")]
    chain.get_commitment_transcript_meta = lambda *_a, **_k: meta
    chain.tasks[TASK].submissions.append(
        {
            "worker": worker_id,
            "epoch": EPOCH,
            "shard_index": 0,
            "update_root": bytes(v2_update["update_root"]),
            "vector_meta": {"vector_len": len(v2_update["quantized_values"])},
        }
    )
    chain.update_binding_params = {
        TASK: {
            "quantization_bits": config.verification.v2_quantization_bits,
            "num_shards": len(worker.params.crt_primes),
        }
    }
    chain.audit_beacons[(TASK, worker_id, EPOCH, 0)] = (BEACON, meta["num_leaves"])
    from flchain_fl.pott import derive_audit_steps

    steps = derive_audit_steps(BEACON, meta["num_leaves"], 3)
    chain.audit_steps_for = lambda *_a, **_k: steps

    reveal = worker._pott_audit_reveal(EPOCH, 0)
    assert reveal is not None and reveal["update_binding"] is not None
    clip_scale = reveal["update_binding"]["clip_scale"]
    assert (clip_scale < 1.0) == (max_l2_norm < 1.0)

    result = TranscriptAuditor(
        chain, reexecutor=TorchStepReexecutor(_factory)
    ).audit(
        worker=worker_id,
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=steps,
        reveal=reveal,
    )
    assert result.verdict is AuditVerdict.PASS, result.findings


def test_a_round_whose_update_cannot_be_recorded_is_never_submitted(
    tmp_path, monkeypatch
):
    # Committing a v2 transcript whose update binding cannot be opened later
    # would turn a local disk failure into a slashable audit. Abort first.
    config = FLConfig()
    config.chain.task_id = TASK
    config.worker.local_steps = STEPS
    chain = InMemoryChainClient()
    chain.create_task(TASK, "0x" + "00" * 32)
    worker = FLWorker(config, chain)
    session = worker.enable_pott(0, state_dir=str(tmp_path))
    trainer = _trainer()
    session.ensure_dataset_committed(chain, trainer.data_loader)

    def broken_record(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(session, "record_update", broken_record)
    submitted = []
    monkeypatch.setattr(worker, "process_round", lambda **kw: submitted.append(kw))
    with pytest.raises(OSError, match="disk full"):
        worker.process_v2_training_round(trainer, shard_index=0, epoch=EPOCH)
    assert submitted == []


def test_pott_refuses_non_dense_compression(monkeypatch):
    monkeypatch.setenv("FLCHAIN_COMPRESSION", "topk_ef")
    worker = FLWorker(FLConfig(), InMemoryChainClient())
    with pytest.raises(RuntimeError, match="dense V2 updates"):
        worker.enable_pott(0)


# --- rounds start from the chain-canonical global model (ADR 0046) -------


def _publish_epoch_checkpoint(tmp_path, chain, *, epoch, accumulated):
    from flchain_fl.da_checkpoint import RoundCheckpoint
    from flchain_fl.da_manifest import build_round_manifest

    checkpoint = RoundCheckpoint(
        task_id=TASK,
        epoch=epoch,
        checkpoint_cid="cid",
        rounds_aggregated=1,
        vector_length=len(accumulated),
        accumulated_delta=list(accumulated),
        round_delta=list(accumulated),
    )
    manifest, objects = build_round_manifest(
        task_id=TASK,
        round_id=9,
        attempt=1,
        epoch=epoch,
        transcript_bytes=b"{}",
        checkpoint_bytes=checkpoint.to_canonical_json(),
        checkpoint_cid="cid",
        replicas=["test"],
    )
    for key, payload in objects.items():
        path = tmp_path / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    chain.finalized_epoch_rounds[(TASK, epoch)] = [(0, 9)]
    chain.round_outcomes[(TASK, 0, 9)] = {
        "round_id": 9,
        "shard_index": 0,
        "attempt": 1,
        "phase": "Finalized",
        "proposal": {"da_manifest_hash": manifest.manifest_hash()},
        "task_epoch": epoch,
    }


def _verifier_global_provider(chain, fetcher):
    from flchain_fl.global_model import canonical_global_delta, global_start_state
    from flchain_fl.model_vector import flatten_trainable_state

    init, _ = flatten_trainable_state(_model())

    def provider(*, task_id, epoch, shard_index):
        del shard_index
        delta = canonical_global_delta(
            chain, fetcher, task_id=task_id, epoch=epoch, length=len(init)
        )
        return global_start_state(init, delta)

    return provider


@pytest.mark.parametrize("load_global", [True, False], ids=["verified", "stale"])
def test_a_round_must_start_from_the_verified_global_model(
    tmp_path, monkeypatch, load_global
):
    from flchain_fl.model_vector import flatten_trainable_state
    from flchain_fl.pott import derive_audit_steps
    from flchain_fl.step_reexec import TorchStepReexecutor
    from flchain_fl.transcript_audit import AuditVerdict, TranscriptAuditor
    from flchain_fl.verifier import DAFetcher
    from flchain_fl.worker import _load_verified_global_model

    config = FLConfig()
    config.chain.task_id = TASK
    config.worker.local_steps = STEPS
    config.verification.max_l2_norm = 100.0
    chain = InMemoryChainClient()
    chain.create_task(TASK, "0x" + "00" * 32)
    worker = FLWorker(config, chain)
    session = worker.enable_pott(0, state_dir=str(tmp_path / "pott"))
    trainer = _trainer()
    session.ensure_dataset_committed(chain, trainer.data_loader)

    da_dir = tmp_path / "da"
    baseline = flatten_trainable_state(trainer.model)
    accumulated = [0.01 * (i + 1) for i in range(baseline[1].total)]
    _publish_epoch_checkpoint(da_dir, chain, epoch=EPOCH - 1, accumulated=accumulated)
    fetcher = DAFetcher(base_dir=str(da_dir))
    if load_global:
        assert _load_verified_global_model(
            trainer,
            chain,
            fetcher,
            task_id=TASK,
            epoch=EPOCH,
            baseline=baseline,
            deployment_mode="production",
        )

    submitted = {}
    monkeypatch.setattr(
        worker,
        "process_round",
        lambda **kw: submitted.update(kw) or SimpleNamespace(v2_update=kw["v2_update"]),
    )
    worker.process_v2_training_round(trainer, shard_index=0, epoch=EPOCH)
    v2_update, meta = submitted["v2_update"], submitted["transcript_meta"]

    worker_id = worker._audit_worker_identity()
    chain.tasks[TASK].epoch = EPOCH
    chain.commit_task_dataset(TASK, session.compute_data_root(trainer.data_loader)[0], 8)
    chain.tasks[TASK].epoch = EPOCH - 1
    chain.dataset_commitments[(TASK, "")]["effective_from_epoch"] = 0
    chain.dataset_commitments[(TASK, worker_id)] = chain.dataset_commitments[(TASK, "")]
    chain.get_commitment_transcript_meta = lambda *_a, **_k: meta
    chain.tasks[TASK].submissions.append(
        {
            "worker": worker_id,
            "epoch": EPOCH,
            "shard_index": 0,
            "update_root": bytes(v2_update["update_root"]),
            "vector_meta": {"vector_len": len(v2_update["quantized_values"])},
        }
    )
    chain.update_binding_params = {
        TASK: {
            "quantization_bits": config.verification.v2_quantization_bits,
            "num_shards": len(worker.params.crt_primes),
        }
    }
    chain.audit_beacons[(TASK, worker_id, EPOCH, 0)] = (BEACON, meta["num_leaves"])
    steps = derive_audit_steps(BEACON, meta["num_leaves"], 3)
    chain.audit_steps_for = lambda *_a, **_k: steps

    result = TranscriptAuditor(
        chain,
        reexecutor=TorchStepReexecutor(_factory),
        global_model=_verifier_global_provider(chain, fetcher),
    ).audit(
        worker=worker_id,
        task_id=TASK,
        epoch=EPOCH,
        shard_index=0,
        steps=steps,
        reveal=worker._pott_audit_reveal(EPOCH, 0),
    )
    if load_global:
        assert result.verdict is AuditVerdict.PASS, result.findings
    else:
        assert result.verdict is AuditVerdict.FAIL
        assert [f.kind for f in result.findings] == ["start_state_not_global"]


def test_production_skips_an_epoch_whose_base_model_cannot_be_verified(tmp_path):
    from flchain_fl.model_vector import flatten_trainable_state
    from flchain_fl.verifier import DAFetcher
    from flchain_fl.worker import _load_verified_global_model

    chain = InMemoryChainClient()
    chain.finalized_epoch_rounds[(TASK, EPOCH - 1)] = []  # pruned
    trainer = _trainer()
    before = flatten_trainable_state(trainer.model)[0]
    kwargs = dict(
        task_id=TASK,
        epoch=EPOCH,
        baseline=flatten_trainable_state(trainer.model),
    )
    fetcher = DAFetcher(base_dir=str(tmp_path))
    assert not _load_verified_global_model(
        trainer, chain, fetcher, deployment_mode="production", **kwargs
    )
    assert _load_verified_global_model(
        trainer, chain, fetcher, deployment_mode="devnet", **kwargs
    )
    assert flatten_trainable_state(trainer.model)[0] == before


@pytest.mark.parametrize(
    ("has_baseline", "fetcher", "message"),
    [
        (False, object(), "FLCHAIN_PULL_GLOBAL"),
        (True, None, "FLCHAIN_GLOBAL_DA_URL"),
    ],
)
def test_production_pott_workers_require_a_verifiable_global_model(
    has_baseline, fetcher, message
):
    from flchain_fl.worker import require_verified_global_model_source

    with pytest.raises(RuntimeError, match=message):
        require_verified_global_model_source(
            deployment_mode="production",
            pott_on=True,
            task_profile="V2Sketch",
            has_baseline=has_baseline,
            fetcher=fetcher,
        )
    require_verified_global_model_source(
        deployment_mode="devnet",
        pott_on=True,
        task_profile="V2Sketch",
        has_baseline=has_baseline,
        fetcher=fetcher,
    )

"""P2a worker-side PoTT wiring (docs/FLPOW_SECURITY.md S1/S2).

Covers the seams that turn the frozen formats in `pott.py` into something a
round actually produces: the PRF loader, the dataset pre-commitment, and the
`transcript_meta` a commitment carries.
"""

from __future__ import annotations

import pytest

from flchain_fl.chain_client import InMemoryChainClient
from flchain_fl.data_loader import PrfIndexLoader
from flchain_fl.pott import derive_round_seed
from flchain_fl.pott_session import PottConfig, PottSession, pott_enabled


class _ListDataset:
    def __init__(self, size: int) -> None:
        self._items = [{"value": index} for index in range(size)]

    def __len__(self) -> int:
        return len(self._items)

    def __getitem__(self, index: int) -> dict:
        return self._items[index]


def _session(tmp_path, **kwargs) -> PottSession:
    return PottSession(
        PottConfig(
            task_id=kwargs.pop("task_id", 1),
            shard_index=kwargs.pop("shard_index", 0),
            worker_id="worker-0",
            state_dir=str(tmp_path),
            **kwargs,
        )
    )


# --- PRF loader ----------------------------------------------------------


def test_prf_loader_is_reproducible_and_does_not_exhaust():
    # `LocalTrainer.train_steps` cycles its loader, and cycling would restart
    # the step index — every restarted step would reuse step 0's batch and the
    # transcript's step numbering would stop matching the audit's.
    dataset = _ListDataset(16)
    loader = PrfIndexLoader(dataset, seed=b"\x01" * 32, batch_size=4)

    served = 0
    for _batch in loader:
        served += 1
        if served == 10:
            break
    assert served == 10, "the loader must not exhaust before train_steps stops"
    assert loader.step_indices[0] != loader.step_indices[1], (
        "consecutive steps must draw different batches"
    )

    twin = PrfIndexLoader(dataset, seed=b"\x01" * 32, batch_size=4)
    assert twin.indices_for_step(7) == loader.indices_for_step(7)
    other = PrfIndexLoader(dataset, seed=b"\x02" * 32, batch_size=4)
    assert other.indices_for_step(7) != loader.indices_for_step(7)


def test_prf_loader_records_every_step_it_served():
    dataset = _ListDataset(8)
    loader = PrfIndexLoader(dataset, seed=b"\x03" * 32, batch_size=2, max_steps=3)
    consumed = list(loader)
    assert len(consumed) == 3
    assert loader.step_indices == [loader.indices_for_step(i) for i in range(3)]


def test_torch_loader_exposes_records_for_the_dataset_commitment():
    torch = pytest.importorskip("torch")
    from flchain_fl.data_loader import TorchDataLoader

    records = [
        {"input": torch.tensor([float(i)]), "target": torch.tensor([0.0])}
        for i in range(6)
    ]
    loader = TorchDataLoader(records, batch_size=2, shuffle=True)
    assert len(loader.records) == 6
    assert loader.dataset is not None


# --- dataset commitment --------------------------------------------------


def test_dataset_salt_survives_a_restart(tmp_path):
    # The salt is an input to `data_root`. A regenerated salt silently
    # invalidates the on-chain commitment and every audit served against it,
    # and the worker would have no way to notice until it was slashed.
    first = _session(tmp_path)
    root_a, count = first.compute_data_root(
        PrfIndexLoader(_ListDataset(5), seed=b"\x00" * 32, batch_size=1)
    )
    assert count == 5

    restarted = _session(tmp_path)
    root_b, _ = restarted.compute_data_root(
        PrfIndexLoader(_ListDataset(5), seed=b"\x00" * 32, batch_size=1)
    )
    assert root_a == root_b
    assert restarted.dataset_salt == first.dataset_salt


def test_dataset_commitment_is_published_once_and_is_epoch_scoped(tmp_path):
    chain = InMemoryChainClient()
    chain.create_task(1, "0x" + "00" * 32)
    session = _session(tmp_path)
    loader = PrfIndexLoader(_ListDataset(4), seed=b"\x00" * 32, batch_size=2)

    first = session.ensure_dataset_committed(chain, loader)
    assert first["event"] == "pott_dataset_committed"
    # Re-running must NOT re-commit: the task commitment is immutable so every
    # in-flight audit and fraud challenge keeps resolving the same root.
    again = session.ensure_dataset_committed(chain, loader)
    assert again["event"] == "pott_dataset_already_committed"

    # Effective from the task's NEXT epoch, so it cannot retroactively cover
    # the round a worker is already being audited for.
    live_epoch = chain.tasks[1].epoch
    assert chain.dataset_commitment_at(1, live_epoch) is None
    resolved = chain.dataset_commitment_at(1, live_epoch + 1)
    assert resolved is not None and resolved[1] == 4


def test_changed_dataset_requires_a_new_task(tmp_path):
    chain = InMemoryChainClient()
    chain.create_task(1, "0x" + "00" * 32)
    session = _session(tmp_path)
    original = PrfIndexLoader(_ListDataset(4), seed=b"\x00" * 32, batch_size=2)
    changed = PrfIndexLoader(_ListDataset(5), seed=b"\x00" * 32, batch_size=2)

    session.ensure_dataset_committed(chain, original)
    with pytest.raises(RuntimeError, match="immutable.*new task"):
        session.ensure_dataset_committed(chain, changed)

    # The mirror also rejects a direct replacement after any number of task
    # epochs, matching the on-chain rule and closing the challenge-window
    # eviction path.
    chain.tasks[1].epoch += 10
    with pytest.raises(ValueError, match="immutable.*new task"):
        chain.commit_task_dataset(1, b"\x02" * 32, 5)
    assert chain.dataset_commitment_at(1, chain.tasks[1].epoch) == (
        session.compute_data_root(original)[0],
        4,
    )


def test_committing_a_loader_that_cannot_enumerate_fails_loudly(tmp_path):
    class Opaque:
        pass

    with pytest.raises(TypeError, match="records"):
        _session(tmp_path).compute_data_root(Opaque())


# --- round lifecycle -----------------------------------------------------


def test_begin_round_swaps_the_loader_and_binds_the_round(tmp_path):
    torch = pytest.importorskip("torch")
    from flchain_fl.trainer import LocalTrainer, TrainerConfig

    model = _DemoModel(torch)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
    dataset = _TensorDataset(torch, 8)
    loader = PrfIndexLoader(dataset, seed=b"\x00" * 32, batch_size=2)
    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=loader,
        loss_fn=lambda output, batch: torch.nn.functional.mse_loss(
            output, batch["target"]
        ),
        config=TrainerConfig(max_grad_norm=1.0),
    )

    session = _session(tmp_path)
    recorder = session.begin_round(
        trainer, epoch=3, beacon=b"\x07" * 32, num_steps=4, dp_sigma=1.1
    )
    assert isinstance(trainer.data_loader, PrfIndexLoader)
    assert trainer.transcript_recorder is recorder
    assert recorder.transcript.seed == derive_round_seed(b"\x07" * 32, 1, 3, 0)

    result = trainer.train_steps(4)
    assert result.num_steps == 4
    transcript = recorder.transcript
    assert len(transcript.leaves) == 4
    # Every step recorded the batch it actually used, so an auditor can check
    # the indices against PRF(seed, i) rather than taking the worker's word.
    assert all(step["batch_indices"] for step in transcript.steps)

    meta = session.finish_round(recorder)
    assert meta["num_leaves"] == 4
    assert meta["transcript_root"] == transcript.root()
    assert meta["training_commitment"] == transcript.commitment()
    # Persisted BEFORE it is advertised on-chain: a transcript that reached
    # the chain but not the disk is an audit this worker cannot answer.
    assert session.transcript_for(3) is not None


def test_begin_round_rejects_a_round_that_can_never_open_its_audit(tmp_path):
    # The T1 leak is audited_steps x batch_size per audited ROUND: a product
    # over MAX_AUDIT_RECORDS_PER_ROUND is statically undefendable, so it must
    # be refused at claim — before the trainer is mutated or a step trained —
    # not discovered by build_audit_reveal after the budget is spent.
    torch = pytest.importorskip("torch")
    from flchain_fl.pott import MAX_AUDIT_RECORDS_PER_ROUND
    from flchain_fl.pott_session import AuditDisclosureBudgetExceeded
    from flchain_fl.trainer import LocalTrainer, TrainerConfig

    model = _DemoModel(torch)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
    loader = PrfIndexLoader(
        _TensorDataset(torch, 8), seed=b"\x00" * 32, batch_size=4
    )
    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=loader,
        loss_fn=lambda output, batch: torch.nn.functional.mse_loss(
            output, batch["target"]
        ),
        config=TrainerConfig(max_grad_norm=1.0),
    )
    session = _session(tmp_path)

    # 65 audited steps x batch_size 4 = 260 > 256.
    over_budget = MAX_AUDIT_RECORDS_PER_ROUND // 4 + 1
    with pytest.raises(AuditDisclosureBudgetExceeded, match="MAX_AUDIT_RECORDS"):
        session.begin_round(
            trainer,
            epoch=3,
            beacon=b"\x07" * 32,
            num_steps=4,
            dp_sigma=1.1,
            audited_steps_per_round=over_budget,
        )
    # The refusal precedes every round-scoped mutation: no recorder is
    # attached and the loader is not re-seeded onto the round's PRF seed.
    assert trainer.transcript_recorder is None
    assert trainer.data_loader is loader

    # The same round inside the bound still claims normally.
    recorder = session.begin_round(
        trainer,
        epoch=3,
        beacon=b"\x07" * 32,
        num_steps=4,
        dp_sigma=1.1,
        audited_steps_per_round=MAX_AUDIT_RECORDS_PER_ROUND // 4,
    )
    assert recorder.transcript is not None


def test_optimizer_state_enters_the_chain_once_momentum_exists(tmp_path):
    # Without the optimizer state in the leaf, a single-step re-execution of
    # SGD-with-momentum (mnist-cnn) or AdamW (lora) cannot reproduce the
    # transition at all — PoTT would only ever work for the `demo` family.
    torch = pytest.importorskip("torch")
    from flchain_fl.trainer import LocalTrainer

    model = torch.nn.Linear(2, 1)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
    assert LocalTrainer.flatten_optimizer_state(optimizer) == [], (
        "buffers are lazy: empty before the first step is correct, not a gap"
    )

    output = model(torch.ones(1, 2))
    output.sum().backward()
    optimizer.step()
    assert LocalTrainer.flatten_optimizer_state(optimizer), (
        "the momentum buffer must be visible once it exists"
    )


def test_pott_enabled_reads_the_env_gate(monkeypatch):
    monkeypatch.delenv("FLCHAIN_POTT", raising=False)
    assert not pott_enabled()
    monkeypatch.setenv("FLCHAIN_POTT", "1")
    assert pott_enabled()
    monkeypatch.setenv("FLCHAIN_POTT", "0")
    assert not pott_enabled()


def _DemoModel(torch):
    """A model with the `forward(input, **kwargs)` shape the trainer calls
    dict batches with (bare `nn.Linear` chokes on the `target` key)."""

    class Demo(torch.nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.linear = torch.nn.Linear(2, 1)

        def forward(self, input, **kwargs):  # noqa: A002
            return self.linear(input)

    return Demo()


class _TensorDataset:
    def __init__(self, torch, size: int) -> None:
        self._torch = torch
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


# --- on-chain encoding ---------------------------------------------------


def test_transcript_meta_encoder_refuses_a_leaf_count_mismatch():
    # The chain rejects this anyway (fl-pow TranscriptMetaInvalid), but by
    # then a round of real training is already spent. Failing here turns a
    # wasted round into an error at the place that can explain it.
    from flchain_fl.chain_client import _encode_transcript_meta

    meta = {
        "training_commitment": b"\x11" * 32,
        "transcript_root": b"\x22" * 32,
        "num_leaves": 5,
        "scale_log2": 16,
    }
    with pytest.raises(ValueError, match="leaves"):
        _encode_transcript_meta(meta, num_steps=60)

    encoded = _encode_transcript_meta(meta, num_steps=5)
    assert encoded["num_leaves"] == 5
    assert encoded["scale_log2"] == 16
    assert len(encoded["transcript_root"]) == 32
    # `None` stays `None`: a pre-PoTT commitment is a valid SCALE encoding,
    # just an unauditable round.
    assert _encode_transcript_meta(None, num_steps=60) is None


def test_transcript_meta_encoder_mirrors_the_spec48_step_budget():
    # ADR 0059: `num_samples` is the reward-side contribution weight but
    # was only bounded by MaxSamplesPerRound / n_records — unlinkable from
    # actual training volume since the audit replays steps, it does not
    # recount samples. The chain now requires
    # num_samples <= num_leaves * MaxBatchSizePerStep (256); this mirror
    # fails the claim locally instead of burning a submission.
    from flchain_fl.chain_client import _encode_transcript_meta

    meta = {
        "training_commitment": b"\x11" * 32,
        "transcript_root": b"\x22" * 32,
        "num_leaves": 5,
        "scale_log2": 16,
    }
    budget = 5 * 256
    # Over the budget -> the chain would reject NumSamplesExceedsStepBudget.
    with pytest.raises(ValueError, match="MaxBatchSizePerStep"):
        _encode_transcript_meta(meta, num_steps=5, num_samples=budget + 1)
    # At the budget -> admissible.
    assert _encode_transcript_meta(meta, num_steps=5, num_samples=budget) is not None
    # No declared count -> no step-budget opinion.
    assert _encode_transcript_meta(meta, num_steps=5) is not None
    # No binding -> the chain applies no step budget, so neither does the
    # mirror (a RequireTranscript chain rejects the submission earlier).
    assert _encode_transcript_meta(None, num_steps=5, num_samples=10**9) is None


# --- audit reveal (P2b) --------------------------------------------------


def _trained_session(tmp_path, *, steps=4, max_state_bytes=None):
    """A completed PoTT round, ready to answer an audit."""
    torch = pytest.importorskip("torch")
    from flchain_fl.trainer import LocalTrainer, TrainerConfig

    model = _DemoModel(torch)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9)
    dataset = _TensorDataset(torch, 8)
    trainer = LocalTrainer(
        model=model,
        optimizer=optimizer,
        data_loader=PrfIndexLoader(dataset, seed=b"\x00" * 32, batch_size=2),
        loss_fn=lambda output, batch: torch.nn.functional.mse_loss(
            output, batch["target"]
        ),
        config=TrainerConfig(max_grad_norm=1.0),
    )
    kwargs = {} if max_state_bytes is None else {"max_state_bytes": max_state_bytes}
    session = PottSession(
        PottConfig(
            task_id=1,
            shard_index=0,
            worker_id="worker-0",
            state_dir=str(tmp_path),
            **kwargs,
        )
    )
    recorder = session.begin_round(
        trainer, epoch=3, beacon=b"\x07" * 32, num_steps=steps, dp_sigma=1.1
    )
    trainer.train_steps(steps)
    meta = session.finish_round(recorder)
    return session, recorder, meta


def test_reveal_opens_the_committed_leaf_and_records(tmp_path):
    from flchain_fl.pott import (
        dataset_leaf,
        derive_batch_indices,
        optimizer_state_hash,
        state_hash,
        transcript_leaf,
        verify_merkle_path,
    )

    session, recorder, meta = _trained_session(tmp_path)
    assert meta is not None
    transcript = recorder.transcript
    reveal = session.build_audit_reveal(3, [1, 2])
    assert [entry["index"] for entry in reveal["steps"]] == [1, 2]

    data_root, _n = session.compute_data_root(
        PrfIndexLoader(_TensorDataset(pytest.importorskip("torch"), 8),
                       seed=b"\x00" * 32, batch_size=2)
    )
    salt = bytes.fromhex(reveal["dataset_salt"])

    for entry in reveal["steps"]:
        index = entry["index"]
        # The revealed states must hash to the COMMITTED leaf — this is the
        # exact-match check that makes the reveal binding rather than a
        # plausible story told after selection.
        version = reveal["hyper_params"]["pott_version"]
        leaf = transcript_leaf(
            index,
            state_hash(
                entry["state_before"], scale_log2=reveal["scale_log2"], version=version
            ),
            optimizer_state_hash(
                entry["optimizer_before"],
                scale_log2=reveal["scale_log2"],
                version=version,
            ),
            state_hash(
                entry["state_after"], scale_log2=reveal["scale_log2"], version=version
            ),
            entry["grad_norm_quantized"],
        )
        assert leaf == transcript.leaves[index]
        assert verify_merkle_path(
            leaf, index, [bytes.fromhex(p) for p in entry["leaf_path"]], transcript.root()
        )
        # Every revealed record opens against the committed data_root...
        for opened in entry["batch"]:
            assert verify_merkle_path(
                dataset_leaf(opened["record"], salt=salt),
                opened["index"],
                [bytes.fromhex(p) for p in opened["path"]],
                data_root,
            )
        # ...and the batch is exactly PRF(seed, i), not a batch of the
        # worker's choosing.
        assert [opened["index"] for opened in entry["batch"]] == derive_batch_indices(
            bytes.fromhex(reveal["seed"]), index, reveal["batch_size"], reveal["n_records"]
        )


def test_reveal_carries_the_hyper_preimage_not_just_its_hash(tmp_path):
    # `hyper` is opaque, so an auditor handed only the hash would have to take
    # `batch_size` on trust from the party under audit. With the preimage it
    # recomputes hyper_hash -> training_commitment and a lie fails there.
    from flchain_fl.pott import hyper_hash, training_commitment

    session, recorder, _meta = _trained_session(tmp_path)
    reveal = session.build_audit_reveal(3, [0])
    assert hyper_hash(**reveal["hyper_params"]) == recorder.transcript.hyper
    assert training_commitment(
        data_root=recorder.transcript.data_root,
        model_root=bytes.fromhex(reveal["model_root"]),
        hyper=hyper_hash(**reveal["hyper_params"]),
        seed=bytes.fromhex(reveal["seed"]),
    ) == recorder.transcript.commitment()


def test_a_round_over_the_state_budget_claims_no_transcript(tmp_path):
    # Advertising a transcript_root the worker cannot open is strictly worse
    # than advertising nothing: it promises an audit answer that never comes,
    # and an unanswered audit is a FAILED one.
    session, recorder, meta = _trained_session(tmp_path, max_state_bytes=1)
    assert not session.last_round_retained_states
    assert not recorder.retains_states
    assert meta is None, "must not claim a binding it cannot defend"


def test_reveal_refuses_when_the_round_was_not_retained(tmp_path):
    session, _recorder, _meta = _trained_session(tmp_path, max_state_bytes=1)
    with pytest.raises(LookupError, match="no transcript retained"):
        session.build_audit_reveal(3, [0])


def test_reveal_refuses_a_step_beyond_the_transcript(tmp_path):
    session, _recorder, _meta = _trained_session(tmp_path, steps=4)
    with pytest.raises(LookupError, match="beyond the transcript"):
        session.build_audit_reveal(3, [99])


def test_reveal_carries_the_whole_trajectory_skeleton(tmp_path):
    # ADR 0042: the m re-executed steps cannot show that the trajectory joins
    # up. The v2 reveal opens every leaf's hash-only preimage so the auditor
    # can rebuild the root and check each boundary.
    from flchain_fl.pott import AUDIT_REVEAL_VERSION, merkle_root, transcript_leaf

    session, recorder, _meta = _trained_session(tmp_path, steps=4)
    reveal = session.build_audit_reveal(3, [1])
    assert reveal["version"] == AUDIT_REVEAL_VERSION == 2
    trajectory = reveal["trajectory"]
    assert len(trajectory) == 4
    # Hashes only: no state vector or record rides along with the skeleton.
    assert all(
        set(entry) == {"state_before", "optimizer_before", "state_after",
                       "grad_norm_quantized"}
        for entry in trajectory
    )
    leaves = [
        transcript_leaf(
            index,
            bytes.fromhex(entry["state_before"]),
            bytes.fromhex(entry["optimizer_before"]),
            bytes.fromhex(entry["state_after"]),
            entry["grad_norm_quantized"],
        )
        for index, entry in enumerate(trajectory)
    ]
    assert merkle_root(leaves) == recorder.transcript.root()
    for before, after in zip(trajectory, trajectory[1:]):
        assert after["state_before"] == before["state_after"]


def test_reveal_refuses_hashes_that_do_not_rebuild_the_committed_leaves(tmp_path):
    session, recorder, _meta = _trained_session(tmp_path, steps=4)
    transcript = recorder.transcript
    transcript.steps[2]["state_after_hash"] = "00" * 32
    session._store.put(transcript)
    with pytest.raises(LookupError, match="do not rebuild its committed leaf"):
        session.build_audit_reveal(3, [0])


def test_worker_waits_for_pinned_dataset_before_training(tmp_path):
    from types import SimpleNamespace

    from flchain_fl.worker import _finalized_round_wait_reason

    session = _session(tmp_path)
    loader = PrfIndexLoader(_ListDataset(128), seed=bytes(32), batch_size=2)
    root, count = session.compute_data_root(loader)
    entry = dict(data_root=root, n_records=count, effective_from_epoch=2)
    authority = dict(task_epoch=1, finalized_head="head1")
    seen = []

    def dataset(task, *, block_hash):
        seen.append((task, block_hash))
        return entry

    client = SimpleNamespace(
        get_finalized_receipt_authority=lambda *_args, **_kwargs: authority,
        get_dataset_commitment=dataset,
    )

    def wait(steps=50):
        return _finalized_round_wait_reason(
            client, 1, 0, authority["task_epoch"],
            pott_session=session, steps=steps, loader=loader,
        )

    assert "epoch 2" in wait()
    authority.update(task_epoch=2, finalized_head="head2")
    assert wait() is None
    assert seen == [(1, "head1"), (1, "head2")]
    assert wait(64) is None
    assert "130 samples" in wait(65)
    assert not loader.step_indices
    for key, bad in (
        ("data_root", bytes(32)),
        ("n_records", True),
        ("n_records", 127),
        ("effective_from_epoch", False),
        ("effective_from_epoch", 0),
    ):
        saved = entry[key]
        entry[key] = bad
        assert wait() is not None
        entry[key] = saved
    entry = None
    assert wait() is not None

    def unavailable(*args, **kwargs):
        raise ConnectionError("offline")

    client.get_dataset_commitment = unavailable
    assert "unavailable" in wait()
    authority.pop("finalized_head")
    assert "incomplete" in wait()
    assert not loader.step_indices


def test_reused_session_clears_states_and_uses_num_leaves_minus_one(tmp_path):
    from flchain_fl.pott import verify_merkle_path
    from flchain_fl.trainer import LocalTrainer, TrainerConfig

    torch = pytest.importorskip("torch")
    session = _session(tmp_path)
    model = _DemoModel(torch)
    trainer = LocalTrainer(
        model=model,
        optimizer=torch.optim.SGD(model.parameters(), lr=0.1, momentum=0.9),
        data_loader=PrfIndexLoader(_TensorDataset(torch, 8), seed=b"\x00" * 32, batch_size=2),
        loss_fn=lambda output, batch: torch.nn.functional.mse_loss(output, batch["target"]),
        config=TrainerConfig(max_grad_norm=1.0),
    )

    # Epoch 1: 6 steps.
    rec1 = session.begin_round(
        trainer, epoch=1, beacon=b"\x11" * 32, num_steps=6, dp_sigma=0.0
    )
    trainer.train_steps(6)
    session.finish_round(rec1)

    # Epoch 2 on the SAME session: shrinks to 2 steps.
    rec2 = session.begin_round(
        trainer, epoch=2, beacon=b"\x22" * 32, num_steps=2, dp_sigma=0.0
    )
    trainer.train_steps(2)
    meta2 = session.finish_round(rec2)
    assert meta2 is not None and meta2["num_leaves"] == 2

    loaded = session._states.load(1, 2, 0)
    assert sorted(loaded.keys()) == [0, 1], "stale steps from epoch 1 leaked into epoch 2"

    # Even if stale extra keys exist in the state dict, _update_binding must
    # open index num_leaves - 1 (step 1), never max(states).
    vec_len = sum(p.numel() for p in trainer.model.parameters())
    session.record_update(
        2,
        quantized_values=[0] * vec_len,
        salts=[bytes([i % 256]) * 32 for i in range(vec_len)],
        clip_scale=1.0,
        num_shards=1,
    )
    poisoned_states = dict(loaded)
    poisoned_states[99] = {
        "state_before": [999.0] * vec_len,
        "optimizer_before": [],
        "state_after": [999.0] * vec_len,
    }
    binding = session._update_binding(
        2, [0], poisoned_states, num_leaves=2, trainable_only=True
    )
    assert binding is not None
    # Opening must match epoch 2's step-1 state_after, NOT step 99's 999.0.
    assert binding["coordinates"][0]["final"]["values"][0] != 999 * (1 << session._config.scale_log2)

    reveal = session.build_audit_reveal(2, [0, 1], update_coordinates=[0])
    assert reveal["update_binding"] is not None
    transcript = session.transcript_for(2)
    assert transcript is not None
    for entry in reveal["steps"]:
        step = entry["index"]
        path = [bytes.fromhex(h) for h in entry["leaf_path"]]
        assert verify_merkle_path(
            transcript.leaves[step], step, path, transcript.root(), num_leaves=2
        )

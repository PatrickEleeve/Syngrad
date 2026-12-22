import json
import sys
from dataclasses import replace
from types import SimpleNamespace

import pytest

import test_general_lm as fixtures

fixture = fixtures.fixture
torch = fixtures.torch
from flchain_fl.general_lm import run, sha256, load_model
from flchain_fl.general_lm_checkpoint import read_snapshot
from flchain_fl.general_lm_verifier import verify, compare
from flchain_fl.general_lm_launch import launch
from flchain_fl.general_lm_shards import local_state, restore_local


def test_v2_roundtrip_replays_full_optimizer_rng_and_cursor(fixture, tmp_path):
    model, tokens, spec = fixture
    spec["steps"] = 4
    run(spec, model, tokens, tmp_path / "paused", checkpoint_version=2, stop_after=2)
    snapshot = tmp_path / "paused/step-00000002"
    manifest = read_snapshot(snapshot, spec)
    assert manifest["version"] == 2
    assert set(manifest["files"]) == {"state-0.pt", "rank-0.pt"}
    assert not (snapshot / "checkpoint.pt").exists()
    run(spec, model, tokens, tmp_path / "done", checkpoint_version=2, resume=snapshot)
    assert verify(spec, model, tokens, tmp_path / "done")["status"] == "PASS"


@pytest.mark.parametrize(
    "damage", ["missing", "extra", "digest", "partial", "runtime", "budget"]
)
def test_v2_incomplete_corrupt_unpublished_never_restores(fixture, tmp_path, damage):
    model, tokens, spec = fixture
    run(spec, model, tokens, tmp_path / "out", checkpoint_version=2)
    path = tmp_path / "out/step-00000002"
    if damage == "missing":
        (path / "state-0.pt").unlink()
    elif damage == "extra":
        (path / "state-1.pt").write_bytes(b"extra rank")
    elif damage == "digest":
        with (path / "state-0.pt").open("ab") as f:
            f.write(b"corrupt")
    elif damage == "partial":
        moved = path.with_suffix(".partial")
        path.rename(moved)
        path = moved
    elif damage == "runtime":
        manifest = json.loads((path / "manifest.json").read_text())
        manifest["runtime"]["torch"] = "another runtime"
        (path / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises((ValueError, FileNotFoundError)):
        read_snapshot(path, spec, max_bytes=1 if damage == "budget" else 8 * 1024**3)


def test_rank_splice_and_layout_do_not_mutate_model(fixture):
    root, _, spec = fixture
    model = load_model(root, spec["model_files"])
    optimizer = torch.optim.AdamW(model.parameters())
    state = local_state(model, optimizer, spec, 1, 0)
    original = {k: v.clone() for k, v in model.named_parameters()}
    state["rank"] = 1
    with pytest.raises(ValueError, match="topology/layout"):
        restore_local(state, model, optimizer, spec, 0)
    state["rank"] = 0
    key = next(iter(state["parameters"]))
    state["parameters"][key] = torch.zeros(1)
    with pytest.raises(ValueError, match="tensor mismatch"):
        restore_local(state, model, optimizer, spec, 0)
    assert compare(original, dict(model.named_parameters()))


def test_v2_failed_save_recovers_previous_commit(fixture, tmp_path, monkeypatch):
    root, tokens, spec = fixture
    spec["steps"] = 3
    save = torch.save

    def fail(value, path, *args, **kwargs):
        if "step-00000002.partial" in str(path):
            raise OSError("disk full")
        return save(value, path, *args, **kwargs)

    monkeypatch.setattr(torch, "save", fail)
    with pytest.raises(OSError, match="disk full"):
        run(
            spec,
            root,
            tokens,
            tmp_path / "failed",
            checkpoint_version=2,
            checkpoint_every=1,
        )
    monkeypatch.setattr(torch, "save", save)
    assert not (tmp_path / "failed/result.json").exists()
    run(
        spec,
        root,
        tokens,
        tmp_path / "recovered",
        checkpoint_version=2,
        resume=tmp_path / "failed/step-00000001",
    )
    assert verify(spec, root, tokens, tmp_path / "recovered")["status"] == "PASS"


def test_v2_forged_49_steps_cannot_pass(fixture, tmp_path):
    root, tokens, spec = fixture
    spec["steps"] = 50
    out = tmp_path / "forged"
    run(
        spec,
        root,
        tokens,
        out,
        checkpoint_version=2,
        stop_after=49,
        checkpoint_every=50,
    )
    snapshot = out / "step-00000050"
    (out / "step-00000049").rename(snapshot)
    for name in ("state-0.pt", "rank-0.pt"):
        state = torch.load(snapshot / name, weights_only=True)
        state["step"] = 50
        for v in state.get("optimizer", {}).get("state", {}).values():
            v["step"].fill_(50)
        torch.save(state, snapshot / name)
    manifest = json.loads((snapshot / "manifest.json").read_text())
    manifest["step"] = 50
    manifest["files"] = {name: sha256(snapshot / name) for name in manifest["files"]}
    (snapshot / "manifest.json").write_text(json.dumps(manifest))
    rank = json.loads((out / "rank-0.json").read_text())
    rank["steps"] = 50
    (out / "rank-0.json").write_text(json.dumps(rank))
    result = json.loads((out / "result.json").read_text())
    result.update(execution="COMPLETED", snapshot=snapshot.name)
    result["artifacts"] = {name: sha256(out / name) for name in result["artifacts"]}
    (out / "result.json").write_text(json.dumps(result))
    v = verify(spec, root, tokens, out)
    assert v["status"] == "INCONCLUSIVE"
    assert "differs from complete replay" in v["reason"]


@pytest.mark.skipif(sys.platform != "linux", reason="real Gloo requires Linux")
def test_v2_two_rank_gloo_resume_and_replay(fixture, tmp_path):
    root, tokens, spec = fixture
    spec.update(parallelism="ddp", world_size=2, steps=4)
    specfile = tmp_path / "spec.json"
    specfile.write_text(json.dumps(spec))
    assert (
        launch(
            specfile,
            root,
            tokens,
            tmp_path / "pause",
            checkpoint_version=2,
            stop_after=2,
        )["execution"]
        == "CHECKPOINTED"
    )
    assert (
        launch(
            specfile,
            root,
            tokens,
            tmp_path / "done",
            checkpoint_version=2,
            resume=tmp_path / "pause/step-00000002",
        )["execution"]
        == "COMPLETED"
    )
    assert verify(spec, root, tokens, tmp_path / "done")["status"] == "PASS"


def test_bound_cas_real_sr25519_journal_and_lost_settlement_response(fixture, tmp_path):
    sr25519 = pytest.importorskip("sr25519")
    from flchain_fl.compute_artifacts import LocalArtifactStore
    from flchain_fl.compute_protocol import ComputeReceipt, verify_sr25519
    from flchain_fl.compute_receipt_signer import ReceiptConflictError
    from flchain_fl.compute_service_oci import ConfiguredOCIPort
    from flchain_fl.general_lm_settlement import (
        publish_output,
        GeneralModelReceiptAdapter,
    )
    from test_compute_protocol import vector

    root, tokens, spec = fixture
    run(spec, root, tokens, tmp_path / "out", checkpoint_version=2)
    store = LocalArtifactStore(tmp_path / "cas")
    pair = sr25519.pair_from_seed(b"\x07" * 32)
    calls = []

    def sign(payload):
        calls.append(payload)
        return sr25519.sign(pair, payload)

    signer = SimpleNamespace(crypto_type=1, public_key=pair[0], sign=sign)
    # The encoding vector exercises a nonzero counter. Fixed-price v1 requires zero.
    receipt = replace(
        ComputeReceipt.from_dict(vector()["receipt"]), provider_key=pair[0], usage_counter=0
    )
    _, published = publish_output(
        store,
        tmp_path / "out",
        spec,
        receipt,
        1,
        tenant="tenant",
        retain_until=9999999999,
    )
    # Existing delivery implementation, with only the external finalized-chain
    # transport replaced. This is not evidence of live on-chain payment.
    port = object.__new__(ConfiguredOCIPort)
    unit = {"receipt_hash": "0x" + "00" * 32}
    sends = []

    def submit(r, signature):
        assert r.verify_signature(signature, verify_sr25519)
        sends.append(r.receipt_id)
        unit["receipt_hash"] = r.receipt_id
        raise ConnectionError("response lost after acceptance")

    port.relayer = SimpleNamespace(
        snapshot=lambda *args: {"units": {"0x" + receipt.unit_id.hex(): unit}},
        submit_receipt=submit,
    )
    b = SimpleNamespace(
        spec=SimpleNamespace(job_id="job"),
        unit_id="unit",
        reservation_id="0x" + receipt.reservation_id.hex(),
    )
    port.bindings = {b.reservation_id: b}
    port._write_once = lambda j, u, a, send, **kwargs: send()
    current = [True]
    kwargs = dict(
        deployment="local-dev",
        store=store,
        tenant="tenant",
        spec=spec,
        model=root,
        tokens=tokens,
        receipt=receipt,
        attempt=1,
        output_hash=published.manifest_hash,
        signer=signer,
        journal_path=tmp_path / "journal.sqlite",
        authorize=lambda r, a: current[0] and a == 1,
        settlement_port=port,
    )
    adapter = GeneralModelReceiptAdapter(**kwargs)
    intent = adapter.receipt_intent()
    assert len(calls) == 1
    with pytest.raises(ConnectionError, match="response lost"):
        adapter.deliver_receipt(intent)
    with pytest.raises(ReceiptConflictError):
        adapter.journal.sign(
            replace(ComputeReceipt.from_dict(intent["receipt"]), charge_raw=0)
        )
    adapter.close()
    # Restart after signed intent/remote acceptance. Retrying exact bytes must
    # not sign or submit again, even if the authorization is now terminal.
    current[0] = False
    adapter = GeneralModelReceiptAdapter(**kwargs)
    assert adapter.deliver_receipt(intent)
    assert len(calls) == len(sends) == 1
    adapter.close()
    # A new attempt cannot adopt the previous attempt's checkpoint/report.
    stale = GeneralModelReceiptAdapter(
        **dict(kwargs, attempt=2, journal_path=tmp_path / "new.sqlite")
    )
    with pytest.raises(ValueError, match="attempt mismatch"):
        stale.verification()
    stale.close()
    with pytest.raises(ValueError, match="GPU settlement"):
        GeneralModelReceiptAdapter(**dict(kwargs, spec=dict(spec, device="cuda")))
    raw = store.read(published.manifest_hash, tenant="tenant", principal="verifier")
    wrong = store.publish(
        raw,
        tenant="tenant",
        readers=("verifier",),
        obligations=("settlement",),
        retain_until=9999999999,
        safety_period=60,
    )
    invalid = GeneralModelReceiptAdapter(
        **dict(
            kwargs,
            output_hash=wrong.manifest_hash,
            journal_path=tmp_path / "wrong-root.sqlite",
        )
    )
    with pytest.raises(ValueError, match="checkpoint v2 root"):
        invalid.verification()
    invalid.close()
    store.db.close()


@pytest.mark.parametrize("answer", [False, None, 1, "yes", "unavailable"])
def test_unavailable_or_nonboolean_authorization_never_creates_intent(
    fixture, tmp_path, answer
):
    from flchain_fl.general_lm_settlement import GeneralModelReceiptAdapter
    from flchain_fl.compute_receipt_signer import ReceiptAuthorizationError
    from test_compute_receipt_signer import Signer, receipt

    root, tokens, spec = fixture
    r = receipt()
    signer = Signer(r.provider_key)

    def authorize(*args):
        if answer == "unavailable":
            raise OSError("finalized RPC unavailable")
        return answer

    adapter = GeneralModelReceiptAdapter(
        deployment="local-dev",
        store=None,
        tenant="tenant",
        spec=spec,
        model=root,
        tokens=tokens,
        receipt=r,
        attempt=1,
        output_hash="ab" * 32,
        signer=signer,
        journal_path=tmp_path / "journal",
        authorize=authorize,
        settlement_port=None,
    )
    with pytest.raises(ReceiptAuthorizationError):
        adapter.journal.sign(r)
    assert signer.calls == 0
    assert (
        adapter.journal._db.execute("SELECT count(*) FROM intents").fetchone()[0] == 0
    )
    adapter.close()


@pytest.mark.parametrize("damage", ["step", "moment", "lr"])
def test_v2_optimizer_corruption_rejected_before_model_mutation(
    fixture, tmp_path, damage
):
    root, tokens, spec = fixture
    run(spec, root, tokens, tmp_path / "out", checkpoint_version=2)
    state = torch.load(tmp_path / "out/step-00000002/state-0.pt", weights_only=True)
    model = load_model(root, spec["model_files"])
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=spec["learning_rate"], weight_decay=0.0, foreach=False
    )
    original = {k: v.clone() for k, v in model.named_parameters()}
    first = next(iter(state["optimizer"]["state"].values()))
    if damage == "step":
        first["step"].fill_(1)
    elif damage == "moment":
        first["exp_avg"] = torch.zeros(1)
    else:
        state["optimizer"]["param_groups"][0]["lr"] = 10
    with pytest.raises(ValueError, match="optimizer"):
        restore_local(state, model, optimizer, spec, 0)
    assert compare(original, dict(model.named_parameters()))


def _fsdp_cpu_worker():
    """Actual FSDP/Gloo API exercise, not a CUDA qualification/profile."""
    import os
    import random
    from datetime import timedelta
    from functools import partial
    from pathlib import Path
    import numpy as np
    import torch.distributed as dist
    from torch.distributed.fsdp import FullyShardedDataParallel as FSDP
    from torch.distributed.fsdp.wrap import size_based_auto_wrap_policy
    from flchain_fl.general_lm_checkpoint import save_snapshot, restore_snapshot

    rank = int(os.environ["RANK"])
    output, resume, stop = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
    torch.set_num_threads(1)
    dist.init_process_group("gloo", timeout=timedelta(seconds=30))
    try:
        torch.manual_seed(17)
        model = FSDP(
            torch.nn.Sequential(
                torch.nn.Linear(7, 11), torch.nn.Dropout(0.1), torch.nn.Linear(11, 3)
            ),
            device_id=torch.device("cpu"),
            use_orig_params=True,
            auto_wrap_policy=partial(size_based_auto_wrap_policy, min_num_params=32),
        )
        optimizer = torch.optim.AdamW(
            model.parameters(), lr=0.001, weight_decay=0.0, foreach=False
        )
        # Deliberately not a general_lm.validate_spec-admissible paid/CUDA profile.
        spec = {
            "world_size": 2,
            "steps": 6,
            "parallelism": "fsdp",
            "device": "cpu",
            "test_profile": "nested-linear-fsdp-cpu-v1",
        }
        torch.manual_seed(31 + rank)
        np.random.seed(31 + rank)
        random.seed(31 + rank)
        step = 0
        if resume != "-":
            step, _ = restore_snapshot(
                resume, spec, model, optimizer, torch.device("cpu"), rank
            )
        for step in range(step, stop):
            optimizer.zero_grad(set_to_none=True)
            loss = model(torch.randn(2, 7)).square().mean()
            loss.backward()
            model.clip_grad_norm_(1.0)
            optimizer.step()
        if rank == 0:
            output.mkdir()
        dist.barrier()
        save_snapshot(
            output,
            spec,
            model,
            optimizer,
            stop,
            loss,
            torch.device("cpu"),
            rank,
            version=2,
        )
    finally:
        dist.destroy_process_group()


@pytest.mark.skipif(
    sys.platform != "linux", reason="actual FSDP CPU surrogate requires Linux/Gloo"
)
def test_actual_fsdp_local_views_resume_without_full_state_gather(tmp_path):
    from pathlib import Path
    from flchain_fl.general_lm_verifier import supervised, execution_environment

    script = tmp_path / "worker.py"
    script.write_text(
        "from test_general_lm_shards import _fsdp_cpu_worker\n_fsdp_cpu_worker()\n"
    )
    env = execution_environment()
    env["PYTHONPATH"] = (
        str(Path(__file__).parent) + ":" + str(Path(__file__).parents[1])
    )
    for name, resume, stop in (
        ("reference", "-", 6),
        ("paused", "-", 3),
        ("resumed", str(tmp_path / "paused/step-00000003"), 6),
    ):
        code = supervised(
            [
                sys.executable,
                "-m",
                "torch.distributed.run",
                "--standalone",
                "--nnodes=1",
                "--nproc-per-node=2",
                "--max-restarts=0",
                str(script),
                str(tmp_path / name),
                resume,
                str(stop),
            ],
            tmp_path / f"{name}.log",
            timeout=90,
            env=env,
        )
        assert code == 0, (tmp_path / f"{name}.log").read_text()
    for rank in range(2):
        for name in (f"state-{rank}.pt", f"rank-{rank}.pt"):
            actual = torch.load(
                tmp_path / "resumed/step-00000006" / name, weights_only=True
            )
            expected = torch.load(
                tmp_path / "reference/step-00000006" / name, weights_only=True
            )
            assert compare(expected, actual)
    assert not (tmp_path / "resumed/step-00000006/checkpoint.pt").exists()


def test_local_state_clones_optimizer_tensors_and_validates_before_mutating():
    torch = pytest.importorskip("torch")
    from flchain_fl.general_lm_shards import local_state, restore_local

    model = torch.nn.Linear(4, 4)
    opt = torch.optim.AdamW(model.parameters(), lr=1e-3, foreach=False)
    x = torch.ones(2, 4)
    model(x).sum().backward()
    opt.step()
    spec = {"parallelism": "single"}
    snap = local_state(model, opt, spec, 1, 0)
    # Mutating live optimizer state must not mutate the saved snapshot.
    live_exp_avg = opt.state[next(iter(model.parameters()))]["exp_avg"]
    saved_exp_avg = snap["optimizer"]["state"][0]["exp_avg"]
    assert saved_exp_avg.data_ptr() != live_exp_avg.data_ptr()
    before_param = model.weight.detach().clone()
    snap["optimizer"]["state"][0]["exp_avg"] = torch.full_like(saved_exp_avg, float("nan"))
    with pytest.raises(ValueError, match="moment mismatch"):
        restore_local(snap, model, opt, spec, 0)
    assert torch.equal(model.weight, before_param)

"""Real Linux torchrun reference tests; Mac results never imply Linux acceptance."""

import copy
import hashlib
import json
from pathlib import Path
import shutil
import sys

import pytest

from flchain_fl import compute_ddp_verifier as v
from flchain_fl.compute_workloads import builtin_registry, canonical_digest


def config(steps=50):
    return {
        "workload": "byte-lm-ddp-train-v1",
        "device": "cpu",
        "model": dict(v.MODEL),
        "training": {**v.TRAINING, "steps": steps},
        "dataset": {"name": "train.txt", "sha256": v.DATASET_SHA256},
        "distributed": {
            "nodes": 2,
            "ranks_per_node": 1,
            "world_size": 2,
            "backend": "gloo",
            "parallelism": "ddp",
            "timeout_seconds": 120,
        },
    }


@pytest.mark.parametrize(
    "change", ["cuda", "fsdp", "resume", "steps", "model", "data", "bool"]
)
def test_unsupported_contract_abstains_without_execution(monkeypatch, change):
    c = config()
    if change == "cuda":
        c["device"] = "cuda"
    elif change == "fsdp":
        c["distributed"]["parallelism"] = "fsdp"
    elif change == "resume":
        c["resume"] = {"name": "resume.pt", "sha256": "a" * 64}
    elif change == "steps":
        c["training"]["steps"] = 51
    elif change == "model":
        c["model"]["width"] = 16
    elif change == "data":
        c["dataset"]["sha256"] = "a" * 64
    else:
        c["training"]["steps"] = True
    monkeypatch.setattr(
        v.subprocess, "run", lambda *a, **kw: pytest.fail("unsupported execution")
    )
    assert not v.supports(c)
    assert v.verify_ddp_output(c, ".", ".", descriptor=None)["status"] == "INCONCLUSIVE"


def test_exact_policy_required():
    assert (
        v.verify_ddp_output(
            config(), ".", ".", descriptor=None, policy_id="cpu-batch-full-v1"
        )["status"]
        == "INCONCLUSIVE"
    )


@pytest.fixture(scope="module")
def actual(tmp_path_factory):
    if sys.platform != "linux":
        pytest.skip("real CPU/Gloo acceptance runs on Linux")
    pytest.importorskip("torch")
    from test_compute_distributed import fixture
    from flchain_fl.compute_distributed import run_distributed

    root = tmp_path_factory.mktemp("ddp-replay")
    inputs, _, policy = fixture(root, timeout=120)
    shutil.copyfile(
        Path(__file__).parents[1] / "examples/compute-workloads/train.txt",
        inputs / "train.txt",
    )
    c = config()
    output = root / "output"
    from types import SimpleNamespace
    from flchain_fl.compute_gang_transport import rank_environment

    descriptor = builtin_registry(
        "example/runtime@sha256:" + "a" * 64,
        architecture="amd64",
        distributed_policy=policy,
    ).resolve(c["workload"])
    env = rank_environment(SimpleNamespace(descriptor=descriptor, policy=policy), c)
    with pytest.MonkeyPatch.context() as patch:
        for k, val in env.items():
            patch.setenv(k, val)
        run_distributed(c, inputs, output, policy)
    identity = v.installed_identity(c, descriptor)
    return c, inputs, output, identity, policy, descriptor, env


def _copy(actual, tmp_path):
    c, inputs, output, identity, policy, _, _ = actual
    shutil.copytree(output / "checkpoint", tmp_path / "checkpoint")
    shutil.copyfile(output / "result.json", tmp_path / "result.json")
    return copy.deepcopy(c), inputs, tmp_path, identity


def _rewrite(output, change):
    """A malicious provider may recompute *every* unsigned content digest."""
    import torch

    p = output / "checkpoint"
    # The malicious provider owns its copies and can replace immutable outputs.
    for path in [output / "result.json", *p.iterdir()]:
        if path.is_file():
            path.chmod(0o600)
    training = torch.load(p / "training.pt", weights_only=True)
    complete = torch.load(p / "checkpoint.pt", weights_only=True)
    result = json.loads((output / "result.json").read_text())
    change(training, result)
    complete["identity"] = training["identity"]
    complete["state"] = training["state"]
    torch.save(training, p / "training.pt")
    for rank, value in enumerate(training["state"]["ranks"]):
        torch.save(value, p / f"rank-{rank}.pt")
    candidate = json.loads((p / "candidate.json").read_text())
    candidate["files"] = {
        n: hashlib.sha256((p / n).read_bytes()).hexdigest() for n in candidate["files"]
    }
    (p / "candidate.json").write_text(json.dumps(candidate))
    complete["completion"]["candidate_sha256"] = canonical_digest(candidate)
    (p / "COMPLETE.json").write_text(json.dumps(complete["completion"]))
    torch.save(complete, p / "checkpoint.pt")
    result["checkpoint_sha256"] = hashlib.sha256(
        (p / "checkpoint.pt").read_bytes()
    ).hexdigest()
    (output / "result.json").write_text(json.dumps(result))


def test_actual_50_step_ddp_full_replay(actual):
    c, inputs, output, identity, _, descriptor, _ = actual
    result = v.verify_ddp_output(c, inputs, output, descriptor=descriptor)
    assert result["status"] == "PASS", result


@pytest.mark.parametrize(
    "field",
    ["model", "optimizer", "scheduler", "rng", "rank", "cursor", "loss", "identity"],
)
def test_tampering_never_passes_after_rehash(actual, tmp_path, field):
    c, inputs, output, identity = _copy(actual, tmp_path)

    def change(t, result):
        s = t["state"]
        if field == "model":
            next(iter(s["model"].values())).view(-1)[0] += 1
        elif field == "optimizer":
            next(iter(s["optimizer"]["state"].values()))["momentum_buffer"].view(-1)[
                0
            ] += 1
        elif field == "scheduler":
            s["scheduler"]["last_epoch"] -= 1
        elif field == "rng":
            s["ranks"][1]["cpu_rng"][0] ^= 1
        elif field == "rank":
            s["ranks"][1]["rank"] = 0
        elif field == "cursor":
            s["ranks"][1]["cursor"] = 0
        elif field == "loss":
            s["loss"] = float("nan")
            result["loss"] = float("nan")
        else:
            t["identity"]["image"] = "forged"

    _rewrite(output, change)
    assert v._verify(c, inputs, output, identity)["status"] != "PASS"


@pytest.mark.parametrize(
    "name", ["rank-1.pt", "training.pt", "checkpoint.pt", "COMPLETE.json"]
)
def test_missing_rank_or_completion_abstains(actual, tmp_path, name):
    c, inputs, output, identity = _copy(actual, tmp_path)
    (output / "checkpoint" / name).unlink()
    assert v._verify(c, inputs, output, identity)["status"] == "INCONCLUSIVE"


def test_49_actual_steps_forged_as_50_cannot_pass(actual, tmp_path):
    from dataclasses import replace
    from test_compute_distributed import free_port
    from flchain_fl.compute_distributed import run_distributed

    c, inputs, _, identity, policy, _, env = actual
    short = config(49)
    with pytest.MonkeyPatch.context() as patch:
        for k, val in env.items():
            patch.setenv(k, val)
        run_distributed(
            short, inputs, tmp_path, replace(policy, rendezvous_port=free_port())
        )
    assert v._verify(short, inputs, tmp_path, identity)["status"] == "PASS"

    import torch

    baseline_output = actual[2]
    truthful = torch.load(baseline_output / "checkpoint/training.pt", weights_only=True)
    truthful_result = json.loads((baseline_output / "result.json").read_text())

    def forge(t, result):
        # Grant the attacker even truthful 50-step metadata. Only the actual
        # 49-step model/momentum tensors remain, so metadata checks alone cannot
        # make this regression green; the numerical replay must detect it.
        weights = t["state"]["model"]
        momentum = t["state"]["optimizer"]["state"]
        t["state"] = copy.deepcopy(truthful["state"])
        t["state"]["model"] = weights
        t["state"]["optimizer"]["state"] = momentum
        session = result["session"]
        result.update(copy.deepcopy(truthful_result))
        result["session"] = session

    _rewrite(tmp_path, forge)
    assert v._verify(c, inputs, tmp_path, identity)["status"] == "INCONCLUSIVE"


def test_output_cannot_be_rebound_to_other_funded_steps(actual):
    _, inputs, output, identity, _, _, _ = actual
    assert v._verify(config(49), inputs, output, identity)["status"] != "PASS"


def test_reference_uses_mean_not_sum_of_two_shards():
    torch = pytest.importorskip("torch")
    from flchain_fl.pretraining import ByteLM, LMConfig

    torch.set_num_threads(1)
    raw = (
        Path(__file__).parents[1] / "examples/compute-workloads/train.txt"
    ).read_bytes()
    expected = v.replay(config(1), raw)
    torch.manual_seed(7)
    model = ByteLM(LMConfig(**v.MODEL))
    optimizer = torch.optim.SGD(model.parameters(), lr=0.01, momentum=0.9)
    tokens = torch.tensor(list(raw), dtype=torch.long)
    indices = torch.randperm(
        (len(raw) - 1) // 4, generator=torch.Generator().manual_seed(7)
    ).tolist()[:4]
    x = torch.stack([tokens[i * 4 : i * 4 + 4] for i in indices])
    y = torch.stack([tokens[i * 4 + 1 : i * 4 + 5] for i in indices])
    loss = torch.nn.functional.cross_entropy(model(x).reshape(-1, 256), y.reshape(-1))
    loss.backward()
    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0, error_if_nonfinite=True)
    optimizer.step()
    for name, value in model.state_dict().items():
        assert torch.allclose(value, expected["model"][name], rtol=v.RTOL, atol=v.ATOL)


def test_service_verifies_funded_v2_checkpoint_and_exact_policy(actual, tmp_path):
    from types import SimpleNamespace
    from flchain_fl.compute_artifacts import LocalArtifactStore
    from flchain_fl.compute_service_remote import ConfiguredRemoteBase
    from flchain_fl.compute_checkpoint_store import (
        CheckpointMetadata,
        publish_checkpoint,
    )
    from flchain_fl.compute_workloads import (
        WorkloadManifest,
        WorkloadRegistry,
        delivery_members,
    )

    c, inputs, output, identity, policy, descriptor, _ = actual
    store = LocalArtifactStore(tmp_path / "artifacts")
    common = dict(
        tenant="tenant",
        readers=("verifier",),
        obligations=("test-payment",),
        retain_until=9999999999,
        safety_period=7,
        environment_digest="sha256:" + "a" * 64,
    )
    data = store.publish((inputs / "train.txt").read_bytes(), **common)
    manifest = WorkloadManifest(
        {
            "id": c["workload"],
            "version": descriptor.version,
            "digest": descriptor.digest,
            "params": c,
        },
        {
            "train.txt": {
                "manifest_hash": data.manifest_hash,
                "sha256": data.content_sha256,
            }
        },
        delivery={
            "version": 2,
            "max_total_bytes": 32 * 1024**2,
            "shard_bytes": 1024**2,
        },
    )
    primary = store.publish(manifest.canonical_bytes(), **common)
    execution = tmp_path / "execution.json"
    execution.write_text(
        json.dumps(
            {
                "version": 1,
                "status": "COMPLETED",
                "returncode": 0,
                "verification": "not_performed",
                "architecture": "",
                "gpu_devices": [],
                "environment_digest": "",
            }
        )
    )
    files = delivery_members(c["workload"], output)
    files["execution.json"] = execution
    metadata = CheckpointMetadata(
        "output",
        descriptor.digest.removeprefix("sha256:"),
        "a" * 64,
        50,
        "pytorch-ddp-v1",
        world_size=2,
        rank_cursors=(10, 10),
    )
    _, root = publish_checkpoint(
        store,
        files,
        metadata=metadata,
        **{k: val for k, val in common.items() if k != "environment_digest"},
    )
    spec = SimpleNamespace(
        tenant_id="tenant",
        image_digest="sha256:" + "a" * 64,
        verification_policy_id=v.POLICY_ID,
    )
    binding = SimpleNamespace(
        spec=spec,
        input_manifest_hash="0x" + primary.manifest_hash,
        submit_until=9999999000,
    )
    base = object.__new__(ConfiguredRemoteBase)
    base.artifacts = store
    base.registry = WorkloadRegistry((descriptor,))
    base._binding = lambda *_: binding
    base._require_compute = lambda _: None
    base._obligations = lambda _: ("test-payment",)
    base._track_artifact = lambda *_: None
    observed = base.verify("job", "unit", "sha256:" + root.manifest_hash)
    assert observed.decision == "accepted"
    assert observed.policy_id == v.POLICY_ID
    spec.verification_policy_id = "cpu-batch-full-v1"
    assert (
        base.verify("job", "unit", "sha256:" + root.manifest_hash).decision
        == "inconclusive"
    )
    store.db.close()

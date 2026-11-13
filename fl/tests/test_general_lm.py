import copy
import json
import os
import signal
import subprocess
import sys
import time

import pytest

np = pytest.importorskip("numpy")
torch = pytest.importorskip("torch")
transformers = pytest.importorskip("transformers")
pytest.importorskip("psutil")
GPT2Config = transformers.GPT2Config
GPT2LMHeadModel = transformers.GPT2LMHeadModel
LlamaConfig = transformers.LlamaConfig
LlamaForCausalLM = transformers.LlamaForCausalLM

from flchain_fl.general_lm import (
    bundle_manifest,
    load_model,
    run,
    sha256,
    validate_spec,
)

from flchain_fl.general_lm_checkpoint import read_snapshot
from flchain_fl.general_lm_verifier import verify, compare
from flchain_fl.general_lm_launch import launch


@pytest.fixture(params=["gpt2", "llama"])
def fixture(request, tmp_path):
    torch.manual_seed(11)
    if request.param == "gpt2":
        model = GPT2LMHeadModel(
            GPT2Config(vocab_size=32, n_positions=16, n_embd=16, n_layer=1, n_head=2)
        )
    else:
        model = LlamaForCausalLM(
            LlamaConfig(
                vocab_size=32,
                hidden_size=16,
                intermediate_size=32,
                num_hidden_layers=1,
                num_attention_heads=2,
                num_key_value_heads=2,
            )
        )
    root = tmp_path / "model"
    model.save_pretrained(root, safe_serialization=True)
    tokens = tmp_path / "tokens.npy"
    np.save(tokens, np.arange(81, dtype=np.int64) % 32)
    spec = {
        "model_files": bundle_manifest(root),
        "tokens_sha256": sha256(tokens),
        "context": 4,
        "steps": 2,
        "batch_size": 2,
        "learning_rate": 0.001,
        "max_grad_norm": 1.0,
        "seed": 7,
        "device": "cpu",
        "parallelism": "single",
        "world_size": 1,
    }
    return root, tokens, spec


def test_real_training_reproducible_and_not_paid(fixture, tmp_path):
    root, tokens, spec = fixture
    initial = load_model(root, spec["model_files"]).state_dict()
    for name in ("a", "b"):
        run(spec, root, tokens, tmp_path / name)
    a = torch.load(tmp_path / "a/checkpoint.pt", weights_only=True)
    b = torch.load(tmp_path / "b/checkpoint.pt", weights_only=True)
    assert all(torch.equal(a["model"][k], b["model"][k]) for k in a["model"])
    assert any(not torch.equal(a["model"][k], initial[k]) for k in initial)
    result = json.loads((tmp_path / "a/result.json").read_text())
    assert result["verification"] == "NOT_RUN" and result["paid_eligible"] is False
    assert result["artifacts"]["checkpoint.pt"] == sha256(tmp_path / "a/checkpoint.pt")


def test_reject_tampering_before_training(fixture, tmp_path):
    root, tokens, spec = fixture
    with tokens.open("ab") as stream:
        stream.write(b"tampered")
    with pytest.raises(ValueError, match="dataset identity"):
        run(spec, root, tokens, tmp_path / "output")
    assert not (tmp_path / "output").exists()
    (root / "config.json").write_text("{}")
    with pytest.raises(ValueError, match="bundle identity"):
        load_model(root, spec["model_files"])


def test_reject_pickle_or_executable_bundle(fixture):
    root, _, _ = fixture
    (root / "pytorch_model.bin").write_bytes(b"pickle")
    with pytest.raises(ValueError, match="only JSON and safetensors"):
        bundle_manifest(root)


def test_topology_and_precision_are_explicit(fixture, tmp_path):
    root, tokens, spec = fixture
    bad = copy.deepcopy(spec)
    bad.update(parallelism="fsdp", world_size=2)
    with pytest.raises(ValueError, match="actual CUDA"):
        validate_spec(bad)
    bad.update(device="cuda")
    validate_spec(bad)
    with pytest.raises(ValueError, match="launcher world"):
        run(bad, root, tokens, tmp_path / "output")
    bad = dict(spec, precision="bf16")
    with pytest.raises(ValueError, match="exact experimental"):
        validate_spec(bad)


def test_symlink_and_nonfinite_config_rejected(fixture, tmp_path):
    root, _, spec = fixture
    link = tmp_path / "model-link"
    link.symlink_to(root, target_is_directory=True)
    with pytest.raises(ValueError, match="real directory"):
        bundle_manifest(link)
    with pytest.raises(ValueError, match="positive finite"):
        validate_spec(dict(spec, learning_rate=float("nan")))


def test_resume_preserves_optimizer_rng_and_cursor(fixture, tmp_path):
    root, tokens, spec = fixture
    spec["steps"] = 6
    run(spec, root, tokens, tmp_path / "full", checkpoint_every=2)
    run(spec, root, tokens, tmp_path / "interrupted", stop_after=3, checkpoint_every=2)
    snapshot = tmp_path / "interrupted/step-00000003"
    run(spec, root, tokens, tmp_path / "resumed", resume=snapshot)
    for name in ("checkpoint.pt", "rank-0.pt"):
        full = torch.load(tmp_path / "full/step-00000006" / name, weights_only=True)
        resumed = torch.load(
            tmp_path / "resumed/step-00000006" / name, weights_only=True
        )
        assert compare(full, resumed)
        if name == "checkpoint.pt":
            assert all(
                torch.equal(full["model"][k], resumed["model"][k])
                for k in full["model"]
            )
    assert verify(spec, root, tokens, tmp_path / "resumed")["status"] == "PASS"


def test_incomplete_or_tampered_snapshot_never_resumes(fixture, tmp_path):
    root, tokens, spec = fixture
    run(spec, root, tokens, tmp_path / "original", stop_after=1)
    snapshot = tmp_path / "original/step-00000001"
    with pytest.raises(ValueError, match="contract/runtime"):
        read_snapshot(snapshot, dict(spec, learning_rate=0.5))
    (snapshot / "rank-0.pt").unlink()
    with pytest.raises(ValueError, match="file set"):
        run(spec, root, tokens, tmp_path / "bad", resume=snapshot)
    assert not (tmp_path / "bad/result.json").exists()
    assert (tmp_path / "bad/failure.json").exists()
    assert verify(spec, root, tokens, tmp_path / "bad")["status"] == "INCONCLUSIVE"


def test_checkpoint_write_failure_preserves_last_committed(
    fixture, tmp_path, monkeypatch
):
    root, tokens, spec = fixture
    spec["steps"] = 3
    original_save = torch.save

    def interrupted_save(value, path, *args, **kwargs):
        if "step-00000002.partial" in str(path):
            raise OSError("injected disk failure")
        return original_save(value, path, *args, **kwargs)

    monkeypatch.setattr(torch, "save", interrupted_save)
    with pytest.raises(OSError, match="disk failure"):
        run(spec, root, tokens, tmp_path / "failed", checkpoint_every=1)
    assert read_snapshot(tmp_path / "failed/step-00000001", spec)["step"] == 1
    with pytest.raises(ValueError, match="committed"):
        read_snapshot(tmp_path / "failed/step-00000002.partial", spec)
    assert not (tmp_path / "failed/result.json").exists()
    monkeypatch.setattr(torch, "save", original_save)
    run(
        spec,
        root,
        tokens,
        tmp_path / "recovered",
        resume=tmp_path / "failed/step-00000001",
    )
    assert verify(spec, root, tokens, tmp_path / "recovered")["status"] == "PASS"


def test_full_replay_rejects_49_steps_forged_as_50(fixture, tmp_path):
    root, tokens, spec = fixture
    spec["steps"] = 50
    output = tmp_path / "forged"
    run(spec, root, tokens, output, stop_after=49, checkpoint_every=50)
    snapshot = output / "step-00000050"
    (output / "step-00000049").rename(snapshot)
    state = torch.load(snapshot / "checkpoint.pt", weights_only=True)
    state["step"] = 50
    for value in state["optimizer"]["state"].values():
        value["step"].fill_(50)
    torch.save(state, snapshot / "checkpoint.pt")
    local = torch.load(snapshot / "rank-0.pt", weights_only=True)
    local["step"] = 50
    torch.save(local, snapshot / "rank-0.pt")
    manifest = json.loads((snapshot / "manifest.json").read_text())
    manifest["step"] = 50
    manifest["files"] = {name: sha256(snapshot / name) for name in manifest["files"]}
    (snapshot / "manifest.json").write_text(json.dumps(manifest))
    info = json.loads((output / "rank-0.json").read_text())
    info["steps"] = 50
    (output / "rank-0.json").write_text(json.dumps(info))
    result = json.loads((output / "result.json").read_text())
    result.update(execution="COMPLETED", snapshot=snapshot.name)
    result["artifacts"] = {name: sha256(output / name) for name in result["artifacts"]}
    (output / "result.json").write_text(json.dumps(result))
    verdict = verify(spec, root, tokens, output)
    assert verdict["status"] == "INCONCLUSIVE"
    assert "differs from complete replay" in verdict["reason"]


def test_replay_timeout_and_gpu_abstain(fixture, tmp_path):
    root, tokens, spec = fixture
    assert (
        verify(dict(spec, device="cuda"), root, tokens, tmp_path)["status"]
        == "INCONCLUSIVE"
    )
    run(spec, root, tokens, tmp_path / "output")
    assert (
        "timed out"
        in verify(spec, root, tokens, tmp_path / "output", timeout=0.01)["reason"]
    )
    assert (
        verify(spec, root, tokens, tmp_path / "output", max_bytes=10)["status"]
        == "INCONCLUSIVE"
    )


def test_compare_checks_optimizer_and_nonfinite():
    assert not compare(
        {"x": torch.tensor(float("nan"))}, {"x": torch.tensor(float("nan"))}
    )
    assert not compare({"step": 49}, {"step": 50})
    assert not compare({"moment": torch.ones(2)}, {"moment": torch.zeros(2)})


def test_execution_environment_excludes_unrelated_credentials(monkeypatch):
    from flchain_fl.general_lm_verifier import execution_environment

    monkeypatch.setenv("UNRELATED_API_KEY", "dummy-test-value")
    monkeypatch.setenv("GLOO_SOCKET_IFNAME", "lo")
    assert "UNRELATED_API_KEY" not in execution_environment()
    assert execution_environment()["GLOO_SOCKET_IFNAME"] == "lo"


def test_supervisor_reaps_descendants(tmp_path):
    from flchain_fl.general_lm_verifier import supervised

    marker = tmp_path / "child.pid"
    child_script = "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
    script = (
        "import subprocess,sys,time,pathlib; "
        f"p=subprocess.Popen([sys.executable,'-c',{child_script!r}], start_new_session=True); "
        f"pathlib.Path({str(marker)!r}).write_text(str(p.pid)); time.sleep(60)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        supervised([sys.executable, "-c", script], tmp_path / "log", timeout=1)
    pid = int(marker.read_text())
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if sys.platform == "linux":
            from pathlib import Path

            try:
                status = (
                    Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
                )
            except FileNotFoundError:
                status = ""
        else:
            status = subprocess.run(
                ["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True
            ).stdout.strip()
        if not status or status.startswith("Z"):
            break
        time.sleep(0.05)
    assert not status or status.startswith("Z")


def test_supervised_launch_timeout_and_resume(fixture, tmp_path):
    root, tokens, spec = fixture
    spec["steps"] = 4
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec))
    assert (
        launch(spec_path, root, tokens, tmp_path / "timed", timeout=0.01)["execution"]
        == "TIMED_OUT"
    )
    assert (
        launch(spec_path, root, tokens, tmp_path / "paused", stop_after=2)["execution"]
        == "CHECKPOINTED"
    )
    assert (
        launch(
            spec_path,
            root,
            tokens,
            tmp_path / "done",
            resume=tmp_path / "paused/step-00000002",
        )["execution"]
        == "COMPLETED"
    )
    assert verify(spec, root, tokens, tmp_path / "done")["status"] == "PASS"


@pytest.mark.skipif(
    sys.platform != "linux", reason="real Gloo acceptance requires Linux"
)
def test_real_two_rank_gloo_replay_and_resume(fixture, tmp_path):
    root, tokens, spec = fixture
    spec.update(parallelism="ddp", world_size=2, steps=4)
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec))
    assert (
        launch(spec_path, root, tokens, tmp_path / "paused", stop_after=2)["execution"]
        == "CHECKPOINTED"
    )
    assert (
        launch(
            spec_path,
            root,
            tokens,
            tmp_path / "done",
            resume=tmp_path / "paused/step-00000002",
        )["execution"]
        == "COMPLETED"
    )
    assert verify(spec, root, tokens, tmp_path / "done")["status"] == "PASS"


def test_index_cannot_escape_pinned_model(fixture):
    root, _, _ = fixture
    (root / "model.safetensors.index.json").write_text(
        json.dumps({"weight_map": {"x": "../outside.safetensors"}})
    )
    with pytest.raises(ValueError, match="unpinned file"):
        load_model(root, bundle_manifest(root))


def test_sigkill_preserves_restart_point(fixture, tmp_path):
    root, tokens, spec = fixture
    spec["steps"] = 50
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec))
    output = tmp_path / "killed"
    command = [
        sys.executable,
        "-m",
        "flchain_fl.general_lm",
        "--spec",
        str(spec_path),
        "--model",
        str(root),
        "--tokens",
        str(tokens),
        "--output",
        str(output),
        "--checkpoint-every",
        "1",
    ]
    with (tmp_path / "killed.log").open("wb") as stream:
        proc = subprocess.Popen(
            command, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True
        )
        try:
            deadline = time.monotonic() + 30
            while not (output / "step-00000001/manifest.json").exists():
                assert proc.poll() is None, (tmp_path / "killed.log").read_text()
                assert time.monotonic() < deadline
                time.sleep(0.01)
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
    assert not (output / "result.json").exists()
    run(spec, root, tokens, tmp_path / "restarted", resume=output / "step-00000001")
    assert verify(spec, root, tokens, tmp_path / "restarted")["status"] == "PASS"


@pytest.mark.skipif(
    sys.platform != "linux", reason="real Gloo failure supervision requires Linux"
)
def test_torchrun_peer_failure_terminates_waiting_rank(tmp_path):
    from flchain_fl.general_lm_verifier import supervised
    import psutil

    script = tmp_path / "peer_failure.py"
    script.write_text(
        "import os,time,pathlib,torch.distributed as dist\n"
        f"root=pathlib.Path({str(tmp_path)!r})\n"
        "rank=int(os.environ['RANK'])\n"
        "(root / f'rank-{rank}.pid').write_text(str(os.getpid()))\n"
        "if rank == 1: raise RuntimeError('injected peer crash')\n"
        "dist.init_process_group('gloo')\n"
        "dist.barrier()\n"
    )
    command = [
        sys.executable,
        "-m",
        "torch.distributed.run",
        "--standalone",
        "--nproc-per-node=2",
        "--max-restarts=0",
        str(script),
    ]
    assert supervised(command, tmp_path / "peer.log", timeout=30) != 0
    assert len(list(tmp_path.glob("rank-*.pid"))) == 2
    for marker in tmp_path.glob("rank-*.pid"):
        try:
            assert (
                psutil.Process(int(marker.read_text())).status() == psutil.STATUS_ZOMBIE
            )
        except psutil.NoSuchProcess:
            pass


def test_private_rank_directories_resume_and_replay(fixture, tmp_path):
    """Separate filesystems simulated by disjoint roots; not physical hosts."""
    import socket
    from flchain_fl.general_lm_verifier import execution_environment

    model, tokens, spec = fixture
    spec = dict(spec, world_size=2, parallelism="ddp", steps=4)
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec))

    def ranks(name, *, resume=None, stop=None):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        processes, logs, paths = [], [], []
        try:
            for rank in range(2):
                output = tmp_path / f"{name}-{rank}"
                paths.append(output)
                command = [sys.executable, "-m", "flchain_fl.general_lm",
                           "--spec", str(spec_path), "--model", str(model),
                           "--tokens", str(tokens), "--output", str(output),
                           "--checkpoint-version", "2", "--checkpoint-every", "2",
                           "--isolated-outputs"]
                if resume is not None:
                    command += ["--resume", str(resume[rank] / "step-00000002")]
                if stop is not None:
                    command += ["--stop-after", str(stop)]
                env = execution_environment()
                env.update(RANK=str(rank), WORLD_SIZE="2", LOCAL_RANK="0",
                           LOCAL_WORLD_SIZE="1", MASTER_ADDR="127.0.0.1",
                           MASTER_PORT=str(port), GLOO_SOCKET_IFNAME="lo")
                stream = (tmp_path / f"{name}-{rank}.log").open("wb")
                logs.append(stream)
                processes.append(subprocess.Popen(command, env=env, stdout=stream,
                                                  stderr=subprocess.STDOUT))
            for rank, proc in enumerate(processes):
                assert proc.wait(timeout=60) == 0, (tmp_path / f"{name}-{rank}.log").read_text()
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=10)
            for stream in logs:
                stream.close()
        return paths

    interrupted = ranks("partial", stop=2)
    for path in interrupted:
        manifest = read_snapshot(path / "step-00000002", spec)
        assert manifest["step"] == 2
        assert json.loads((path / "result.json").read_text())["execution"] == "CHECKPOINTED"
    restored = ranks("restored", resume=interrupted)
    for name in ("manifest.json", "state-0.pt", "state-1.pt", "rank-0.pt", "rank-1.pt"):
        assert sha256(restored[0] / "step-00000004" / name) == sha256(restored[1] / "step-00000004" / name)
    assert verify(spec, model, tokens, restored[0], timeout=60)["status"] == "PASS"

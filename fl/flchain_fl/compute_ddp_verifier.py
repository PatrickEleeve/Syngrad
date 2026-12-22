"""Bounded two-rank CPU DDP full replay, independent of worker training state.

The reference uses explicit per-shard gradients, not a DDP process group. This
proves agreement with the funded result contract, not physical work attribution.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import math
import os
from pathlib import Path
import random
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

from .compute_training_verifier import (
    ATOL,
    RTOL,
    DATASET_SHA256,
    _compare,
    _InvalidEvidence,
    _MissingEvidence,
    _NumericalDisagreement,
    _verdict,
)
from .compute_workloads import canonical_digest

POLICY_ID = "byte-lm-ddp-cpu-replay-v1"
MODEL = {"context": 4, "width": 8, "heads": 2, "layers": 1, "seed": 7}
TRAINING = {"batch_size": 2, "learning_rate": 0.01, "max_grad_norm": 1.0}
MAX_BYTES = 4 * 1024 * 1024
TIMEOUT_SECONDS = 120


def supports(config):
    from .compute_distributed import validate_distributed_params

    try:
        validate_distributed_params(config)
        return (
            set(config)
            == {"workload", "device", "model", "training", "dataset", "distributed"}
            and config["workload"] == "byte-lm-ddp-train-v1"
            and config["device"] == "cpu"
            and canonical_digest(config["model"]) == canonical_digest(MODEL)
            and config["dataset"] == {"name": "train.txt", "sha256": DATASET_SHA256}
            and 1 <= config["training"]["steps"] <= 50
            and canonical_digest(
                {k: v for k, v in config["training"].items() if k != "steps"}
            )
            == canonical_digest(TRAINING)
            and all(
                config["distributed"][k] == v
                for k, v in {
                    "nodes": 2,
                    "ranks_per_node": 1,
                    "world_size": 2,
                    "backend": "gloo",
                    "parallelism": "ddp",
                }.items()
            )
        )
    except (ValueError, KeyError, TypeError):
        return False


def installed_identity(config, descriptor):
    """Identity from the installed descriptor, never from delivered evidence."""
    from types import SimpleNamespace
    from .compute_distributed import IslandTrainingPolicy, POLICY_ENV, _identity
    from .compute_gang_transport import rank_environment

    policy = IslandTrainingPolicy.parse(dict(descriptor.environment)[POLICY_ENV])
    env = rank_environment(
        SimpleNamespace(descriptor=descriptor, policy=policy), config
    )
    identity = _identity(config, policy)
    identity.update(
        descriptor_execution_digest=env["FLCHAIN_DISTRIBUTED_IMPLEMENTATION"],
        image=descriptor.image,
    )
    # These pins may be installed by a measured OCI runtime profile. A replay
    # runtime mismatch abstains before comparing any provider evidence.
    if "FLCHAIN_DISTRIBUTED_TORCH_VERSION" in env:
        identity["framework"] = env["FLCHAIN_DISTRIBUTED_TORCH_VERSION"]
    if "FLCHAIN_DISTRIBUTED_SOURCE_SHA256" in env:
        identity["implementation_sha256"] = env["FLCHAIN_DISTRIBUTED_SOURCE_SHA256"]
    if "FLCHAIN_DISTRIBUTED_CUDA_BUILD" in env:
        identity["torch_cuda_build"] = (
            None
            if env["FLCHAIN_DISTRIBUTED_CUDA_BUILD"] == "none"
            else env["FLCHAIN_DISTRIBUTED_CUDA_BUILD"]
        )
    return identity


def _read(root, name, maximum=MAX_BYTES):
    relative = Path(name)
    if relative.is_absolute() or not relative.parts or any(p in (".", "..") for p in relative.parts):
        raise _MissingEvidence("invalid evidence path")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        dfd = os.open(Path(root), dir_flags)
    except OSError as exc:
        raise _MissingEvidence("linked or missing evidence root") from exc
    fd = -1
    try:
        for part in relative.parts[:-1]:
            next_dfd = os.open(part, dir_flags, dir_fd=dfd)
            os.close(dfd)
            dfd = next_dfd
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(relative.parts[-1], file_flags, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > maximum:
            raise _MissingEvidence("bounded ordinary evidence missing")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise _MissingEvidence("bounded ordinary evidence missing")
        return data
    except OSError as exc:
        raise _MissingEvidence("linked or missing evidence path") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dfd)


def _decode(raw):
    import torch

    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if (
            len(entries) > 256
            or sum(e.file_size for e in entries) > MAX_BYTES
            or any(e.compress_type != zipfile.ZIP_STORED for e in entries)
        ):
            raise _MissingEvidence("unsupported checkpoint container")
    return torch.load(io.BytesIO(raw), map_location="cpu", weights_only=True)


def replay(config, raw):
    """Fresh initialization, explicit sampler permutation and mean gradients.

    Returns only reference state. No worker tensors, RNG or optimizer state can
    enter this function. Rebuild each replica from the reference after every step.
    """
    import torch
    from .pretraining import ByteLM, LMConfig

    torch.manual_seed(MODEL["seed"])
    base = ByteLM(LMConfig(**MODEL))
    optimizer = torch.optim.SGD(
        base.parameters(), lr=TRAINING["learning_rate"], momentum=0.9
    )
    scheduler = torch.optim.lr_scheduler.StepLR(optimizer, step_size=5, gamma=0.9)
    tokens = torch.tensor(list(raw), dtype=torch.long)
    count = (len(raw) - 1) // MODEL["context"]
    rng = [
        torch.Generator().manual_seed(MODEL["seed"] + r).get_state() for r in range(2)
    ]
    epoch = cursor = 0
    for _ in range(config["training"]["steps"]):
        if cursor + 2 > count // 2:
            epoch += 1
            cursor = 0
        permutation = torch.randperm(
            count, generator=torch.Generator().manual_seed(MODEL["seed"] + epoch)
        ).tolist()[: count // 2 * 2]
        replicas, losses = [], []
        for rank in range(2):
            replica = copy.deepcopy(base).train()
            torch.set_rng_state(rng[rank])
            indices = permutation[rank::2][cursor : cursor + 2]
            x = torch.stack([tokens[i * 4 : i * 4 + 4] for i in indices])
            y = torch.stack([tokens[i * 4 + 1 : i * 4 + 5] for i in indices])
            loss = torch.nn.functional.cross_entropy(
                replica(x).reshape(-1, 256), y.reshape(-1)
            )
            loss.backward()
            replicas.append(replica)
            losses.append(loss.detach())
            rng[rank] = torch.get_rng_state()
        optimizer.zero_grad(set_to_none=True)
        for parameter, a, b in zip(
            base.parameters(), replicas[0].parameters(), replicas[1].parameters()
        ):
            parameter.grad = (a.grad + b.grad) * 0.5
        torch.nn.utils.clip_grad_norm_(
            base.parameters(), TRAINING["max_grad_norm"], error_if_nonfinite=True
        )
        optimizer.step()
        scheduler.step()
        cursor += 2
    return {
        "model": base.state_dict(),
        "optimizer": optimizer.state_dict(),
        "scheduler": scheduler.state_dict(),
        "step": config["training"]["steps"],
        "loss": float((losses[0] + losses[1]) * 0.5),
        "ranks": [
            {
                "rank": r,
                "node_rank": r,
                "local_rank": 0,
                "world_size": 2,
                "step": config["training"]["steps"],
                "epoch": epoch,
                "cursor": cursor,
                "cpu_rng": rng[r],
                "python_rng": random.Random(MODEL["seed"] + r).getstate(),
                "cuda_rng": None,
            }
            for r in range(2)
        ],
    }


def _verify(config, inputs, outputs, identity):
    import torch

    if not supports(config):
        return _verdict("INCONCLUSIVE", "unsupported bounded DDP contract")
    try:
        # Verify the independent process itself matches installed code/runtime.
        source = hashlib.sha256(
            Path(__file__).with_name("compute_distributed.py").read_bytes()
            + Path(__file__).with_name("pretraining.py").read_bytes()
        ).hexdigest()
        if (
            identity["framework"] != str(torch.__version__)
            or identity["torch_cuda_build"] != torch.version.cuda
            or identity["implementation_sha256"] != source
        ):
            return _verdict("INCONCLUSIVE", "installed DDP replay runtime unavailable")
        raw = _read(inputs, "train.txt", 149)
        if hashlib.sha256(raw).hexdigest() != DATASET_SHA256:
            return _verdict("INCONCLUSIVE", "funded dataset unavailable")
        result = json.loads(_read(outputs, "result.json", 65536))
        complete_raw = _read(outputs, "checkpoint/checkpoint.pt")
        complete = _decode(complete_raw)
        candidate = json.loads(_read(outputs, "checkpoint/candidate.json", 65536))
        marker = json.loads(_read(outputs, "checkpoint/COMPLETE.json", 65536))
        session = result["session"]
        if type(session) is not str or not re.fullmatch(r"[0-9a-f]{32}", session):
            raise _InvalidEvidence("invalid distributed session")
        expected_files = {"training.pt", "rank-0.pt", "rank-1.pt"}
        if (
            set(candidate) != {"session", "world_size", "files"}
            or set(candidate["files"]) != expected_files
        ):
            raise _InvalidEvidence("candidate rank set differs")
        _compare(
            {k: candidate[k] for k in ("session", "world_size")},
            {"session": session, "world_size": 2},
        )
        decoded = {}
        for name in expected_files:
            data = _read(outputs, "checkpoint/" + name)
            if hashlib.sha256(data).hexdigest() != candidate["files"][name]:
                raise _InvalidEvidence("candidate content binding differs")
            decoded[name] = _decode(data)
        training = decoded["training.pt"]
        if any(
            training["identity"].get(k) != identity[k]
            for k in ("framework", "torch_cuda_build")
        ):
            raise _MissingEvidence("candidate runtime differs from available reference")
        _compare(
            complete,
            {
                "version": 1,
                "identity": identity,
                "state": training["state"],
                "completion": marker,
            },
        )
        _compare(
            training, {"version": 1, "identity": identity, "state": complete["state"]}
        )
        if type(marker.get("generation")) is not int or marker["generation"] < 1:
            raise _InvalidEvidence("invalid completion generation")
        _compare(
            marker,
            {
                "session": session,
                "generation": marker["generation"],
                "world_size": 2,
                "rank_ids": [0, 1],
                "node_exit_codes": [0, 0],
                "candidate_sha256": canonical_digest(candidate),
            },
        )
        # Full reference run happens without loading any provider state into a model.
        expected = replay(config, raw)
        actual = complete["state"]
        if set(actual) != set(expected):
            raise _MissingEvidence("complete training state required")
        for rank, local in enumerate(expected["ranks"]):
            local["node"] = identity["rank_binding"][rank]["node"]
            observed = actual["ranks"][rank]
            runtime = observed["runtime_digest"]
            if type(runtime) is not str or not re.fullmatch(
                r"sha256:[0-9a-f]{64}|native-local-reviewed-v1", runtime
            ):
                raise _InvalidEvidence("invalid rank runtime digest")
            # Runtime observations are not hardware attestations. All actual
            # training/RNG/cursor fields are independently recomputed above.
            local["runtime_digest"] = runtime
            _compare(decoded[f"rank-{rank}.pt"], observed)
        for key in set(expected) - {"loss"}:
            _compare(actual[key], expected[key])
        if type(actual["loss"]) is not float or not math.isfinite(actual["loss"]):
            raise _InvalidEvidence("invalid training loss")
        if not math.isclose(
            actual["loss"], expected["loss"], rel_tol=RTOL, abs_tol=ATOL
        ):
            raise _NumericalDisagreement("loss differs from complete DDP replay")
        expected_result = {
            "workload": config["workload"],
            "config_sha256": canonical_digest(config),
            "dataset_sha256": DATASET_SHA256,
            "device": "cpu",
            "steps": expected["step"],
            "world_size": 2,
            "nodes": 2,
            "parallelism": "ddp",
            "loss": actual["loss"],
            "precision": "float32",
            "framework": identity["framework"],
            "rank_cursors": [
                {k: r[k] for k in ("rank", "world_size", "epoch", "cursor", "step")}
                for r in expected["ranks"]
            ],
            "checkpoint_sha256": hashlib.sha256(complete_raw).hexdigest(),
            "checkpoint": "checkpoint/checkpoint.pt",
            "verification": "UNVERIFIED",
            "session": session,
            "topology": result["topology"],
        }
        if result["topology"] not in (
            "logical-local-agents",
            "authenticated-logical-local-agents",
            "authenticated-private-island-agents",
            "operator-qualified-island",
        ):
            raise _InvalidEvidence("unknown topology observation")
        _compare(result, expected_result)
        return _verdict(
            "PASS",
            "complete two-rank CPU replay; model, optimizer, scheduler, all rank RNG/cursors and loss verified at rtol=1e-5, atol=1e-6",
        )
    except _InvalidEvidence as exc:
        return _verdict("FAIL", str(exc))
    except (_MissingEvidence, _NumericalDisagreement) as exc:
        return _verdict("INCONCLUSIVE", str(exc))
    except Exception:
        return _verdict(
            "INCONCLUSIVE", "DDP evidence or independent replay unavailable"
        )


def verify_ddp_output(config, inputs, outputs, *, descriptor, policy_id=POLICY_ID):
    if policy_id != POLICY_ID or not supports(config):
        return _verdict("INCONCLUSIVE", "unsupported DDP workload/policy pair")
    try:
        identity = installed_identity(config, descriptor)
        with tempfile.TemporaryDirectory(prefix="ddp-replay-") as temporary:
            request = Path(temporary) / "request.json"
            request.write_text(
                json.dumps({"config": config, "identity": identity}, allow_nan=False)
            )
            package_root = str(Path(__file__).resolve().parents[1])
            minimal_env = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": str(temporary),
                "TMPDIR": str(temporary),
                "PYTHONPATH": package_root,
                "OMP_NUM_THREADS": "1",
                "MKL_NUM_THREADS": "1",
                "OPENBLAS_NUM_THREADS": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            child = subprocess.run(
                [
                    sys.executable,
                    "-s",
                    "-m",
                    "flchain_fl.compute_ddp_verifier",
                    str(request),
                    str(Path(inputs).resolve(strict=True)),
                    str(Path(outputs).resolve(strict=True)),
                ],
                cwd=temporary,
                env=minimal_env,
                capture_output=True,
                timeout=TIMEOUT_SECONDS,
                check=False,
            )
            if child.returncode != 0 or len(child.stdout) > 4096:
                raise ValueError("replay unavailable")
            result = json.loads(child.stdout)
            if (
                type(result) is not dict
                or set(result) != {"status", "reason"}
                or result["status"] not in ("PASS", "FAIL", "INCONCLUSIVE")
                or type(result["reason"]) is not str
            ):
                raise ValueError("invalid replay result")
            return result
    except Exception:
        return _verdict("INCONCLUSIVE", "bounded DDP verifier unavailable")


def main():
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT_SECONDS, TIMEOUT_SECONDS))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if sys.platform != "linux":
            raise RuntimeError("address-space limit enforcement requires Linux")
        resource.setrlimit(resource.RLIMIT_AS, (8 * 1024**3, 8 * 1024**3))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BYTES, MAX_BYTES))
        import torch

        torch.set_num_threads(1)
        torch.set_num_interop_threads(1)
        request_path = Path(sys.argv[1])
        request = json.loads(_read(request_path.parent, request_path.name, 65536))
        result = _verify(
            request["config"], Path(sys.argv[2]), Path(sys.argv[3]), request["identity"]
        )
    except Exception:
        result = _verdict("INCONCLUSIVE", "bounded DDP replay process unavailable")
    print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    main()

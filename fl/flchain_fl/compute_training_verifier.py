"""Bounded full replay acceptance for the 13M byteLM experiment (ADR0070).

This verifies a result, not where/whether a provider performed the computation.
No worker-supplied code, checkpoint, or optimizer state seeds the reference run.
"""

from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from .compute_workloads import canonical_digest

POLICY_ID = "byte-lm-13m-replay-v1"
CUDA_POLICY_ID = "byte-lm-13m-cuda-replay-v2"
DATASET_SHA256 = "7629e8146dde773a12c2a5d0d59dcecaf594bbee8da2ed1ae74a998e29758b70"
MODEL = {"context": 128, "width": 512, "heads": 8, "layers": 4, "seed": 42}
TRAINING = {
    "steps": 50,
    "batch_size": 1,
    "learning_rate": 0.001,
    "max_grad_norm": 1.0,
}
# Policy constants, never worker/config supplied. A numerical disagreement is
# inconclusive until heterogeneous hardware calibration can attribute it.
RTOL, ATOL = 1e-5, 1e-6
MAX_CHECKPOINT_BYTES = 128 * 1024 * 1024
TIMEOUT_SECONDS = 120


def _verdict(status, reason):
    return {"status": status, "reason": reason}


def supports(config):
    """Exact experiment contract; no resume, distributed, or arbitrary inputs."""
    try:
        device = config["device"]
        expected = {
            "workload": "byte-lm-train-v1",
            "device": device,
            "dataset": {"name": "train.txt", "sha256": DATASET_SHA256},
            "model": MODEL,
            "training": TRAINING,
        }
        return device in ("cpu", "cuda") and canonical_digest(
            config
        ) == canonical_digest(expected)
    except (KeyError, TypeError, ValueError):
        return False


def verify_training_output(
    config, input_dir, output_dir, *, policy_id=POLICY_ID, cuda_reference=None
):
    """Run the installed verifier in a resource/time-bounded fresh process."""
    if not supports(config):
        return _verdict("INCONCLUSIVE", "unsupported fixed training contract")
    if policy_id not in (POLICY_ID, CUDA_POLICY_ID):
        return _verdict("INCONCLUSIVE", "unsupported training verification policy")
    if policy_id == CUDA_POLICY_ID and config["device"] != "cuda":
        return _verdict(
            "INCONCLUSIVE", "CUDA replay policy requires funded CUDA config"
        )
    try:
        with (
            tempfile.TemporaryDirectory(prefix="byte-lm-replay-") as temporary,
            ExitStack() as cleanup,
        ):
            config_path = Path(temporary) / "config.json"
            config_path.write_text(json.dumps(config, allow_nan=False))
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
            command = [
                sys.executable,
                "-s",
                "-m",
                "flchain_fl.compute_training_verifier",
                str(config_path),
                str(Path(input_dir).resolve(strict=True)),
                str(Path(output_dir).resolve(strict=True)),
            ]
            process_options = {"cwd": temporary, "env": minimal_env}
            if policy_id == CUDA_POLICY_ID:
                from .compute_cuda_reference import CUDAReference

                if type(cuda_reference) is not CUDAReference:
                    return _verdict(
                        "INCONCLUSIVE", "operator CUDA reference configuration required"
                    )
                reference = Path(temporary) / "reference"
                reference.mkdir(mode=0o700)
                raw = _read_file(input_dir, "train.txt", 149)
                cuda_reference.replay(raw, reference, timeout=TIMEOUT_SECONDS)
                descriptor = os.open(
                    reference, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                )
                cleanup.callback(os.close, descriptor)
                command += ["--reference-dir-fd", str(descriptor)]
                process_options["pass_fds"] = (descriptor,)
            completed = subprocess.run(
                command,
                capture_output=True,
                timeout=TIMEOUT_SECONDS,
                check=False,
                **process_options,
            )
            if completed.returncode != 0 or len(completed.stdout) > 4096:
                return _verdict("INCONCLUSIVE", "training verifier process unavailable")
            result = json.loads(completed.stdout)
            if (
                type(result) is not dict
                or set(result) != {"status", "reason"}
                or result["status"] not in ("PASS", "FAIL", "INCONCLUSIVE")
                or type(result["reason"]) is not str
            ):
                raise ValueError("invalid verifier result")
            return result
    except Exception:  # noqa: BLE001 -- reference infrastructure must abstain
        return _verdict(
            "INCONCLUSIVE", "training verifier or required evidence unavailable"
        )


def _read_file(root, name, limit):
    if not isinstance(name, str) or "/" in name or "\\" in name or name in ("", ".", ".."):
        raise ValueError("bounded single evidence filename required")
    root_path = Path(root)
    is_proc_fd = str(root_path).startswith("/proc/self/fd/")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | (0 if is_proc_fd else getattr(os, "O_NOFOLLOW", 0))
    dfd = os.open(root_path, dir_flags)
    fd = -1
    try:
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(name, file_flags, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("bounded ordinary evidence file required")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("bounded ordinary evidence file required")
        return data
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dfd)


class _MissingEvidence(Exception):
    pass


class _InvalidEvidence(Exception):
    pass


class _NumericalDisagreement(Exception):
    pass


def _compare(actual, expected):
    import torch

    if isinstance(expected, torch.Tensor):
        if (
            type(actual) is not torch.Tensor
            or actual.layout != torch.strided
            or actual.dtype != expected.dtype
            or actual.shape != expected.shape
            or not torch.isfinite(actual).all()
        ):
            raise _InvalidEvidence("invalid checkpoint tensor")
        if not torch.allclose(actual, expected, rtol=RTOL, atol=ATOL):
            raise _NumericalDisagreement("checkpoint differs from complete CPU replay")
    elif isinstance(expected, dict):
        if not isinstance(actual, dict):
            raise _InvalidEvidence("invalid checkpoint mapping")
        if expected.keys() - actual.keys():
            raise _MissingEvidence("checkpoint fields missing")
        if actual.keys() != expected.keys():
            raise _InvalidEvidence("unexpected checkpoint fields")
        for key, value in expected.items():
            _compare(actual[key], value)
    elif isinstance(expected, (tuple, list)):
        if type(actual) is not type(expected) or len(actual) != len(expected):
            raise _InvalidEvidence("invalid checkpoint sequence")
        for a, e in zip(actual, expected):
            _compare(a, e)
    elif type(actual) is not type(expected) or actual != expected:
        raise _InvalidEvidence(
            "checkpoint identity, optimizer configuration, or step count differs"
        )


def _decode_checkpoint(raw):
    import io
    import torch

    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if (
            len(entries) > 256
            or sum(e.file_size for e in entries) > MAX_CHECKPOINT_BYTES
            or any(e.compress_type != zipfile.ZIP_STORED for e in entries)
        ):
            raise _MissingEvidence("unsupported checkpoint archive")
    return torch.load(io.BytesIO(raw), map_location="cpu", weights_only=True)


def _validate_reference(expected, metadata):
    """Bad local reference evidence is unavailable, never proof of worker fault."""
    import torch
    from .pretraining import ByteLM, LMConfig

    try:
        _compare({k: expected[k] for k in metadata}, metadata)
        model = ByteLM(LMConfig(**MODEL))
        parameters = list(model.parameters())
        if expected.keys() != {
            "version",
            "identity",
            "steps",
            "cursor",
            "model",
            "optimizer",
        }:
            raise ValueError("unexpected reference checkpoint fields")
        if expected["model"].keys() != model.state_dict().keys():
            raise ValueError("reference model fields unavailable")
        for name, template in model.state_dict().items():
            tensor = expected["model"][name]
            if (
                type(tensor) is not torch.Tensor
                or tensor.shape != template.shape
                or tensor.dtype != template.dtype
                or not torch.isfinite(tensor).all()
            ):
                raise ValueError("reference model invalid")
        optimizer = expected["optimizer"]
        groups = torch.optim.SGD(
            parameters, lr=TRAINING["learning_rate"], momentum=0.9
        ).state_dict()["param_groups"]
        _compare(optimizer["param_groups"], groups)
        if optimizer.keys() != {"state", "param_groups"} or optimizer[
            "state"
        ].keys() != set(range(len(parameters))):
            raise ValueError("reference optimizer fields unavailable")
        for index, parameter in enumerate(parameters):
            state = optimizer["state"][index]
            tensor = state["momentum_buffer"]
            if (
                state.keys() != {"momentum_buffer"}
                or type(tensor) is not torch.Tensor
                or tensor.shape != parameter.shape
                or tensor.dtype != parameter.dtype
                or not torch.isfinite(tensor).all()
            ):
                raise ValueError("reference optimizer invalid")
    except Exception as exc:
        raise _MissingEvidence("complete CUDA reference unavailable") from exc


def _verify(config, input_dir, output_dir, *, prepared_reference=None):
    """Child only: load untrusted tensors after limits, never execute pickle code."""
    if not supports(config):
        return _verdict("INCONCLUSIVE", "unsupported fixed training contract")
    try:
        import torch

        from .compute_workloads import run_builtin

        if torch.__version__.split("+")[0] != "2.13.0":
            return _verdict("INCONCLUSIVE", "reference requires PyTorch 2.13.0")
        raw = _read_file(input_dir, "train.txt", 149)
        if len(raw) != 149 or hashlib.sha256(raw).hexdigest() != DATASET_SHA256:
            return _verdict("INCONCLUSIVE", "bound training input unavailable")
        actual = json.loads(_read_file(output_dir, "result.json", 8192))
        checkpoint_bytes = _read_file(output_dir, "checkpoint.pt", MAX_CHECKPOINT_BYTES)
        expected_metadata = {
            "workload": "byte-lm-train-v1",
            "device": config["device"],
            "steps": 50,
            "verification": "UNVERIFIED",
            "config_sha256": canonical_digest(config),
            "dataset_sha256": DATASET_SHA256,
            "model_binding": canonical_digest(
                {"family": "byte-lm-local-v1", "model": MODEL}
            ),
            "checkpoint_sha256": hashlib.sha256(checkpoint_bytes).hexdigest(),
        }
        if type(actual) is not dict or set(expected_metadata) | {"loss"} != set(actual):
            return _verdict(
                "INCONCLUSIVE", "complete training result evidence required"
            )
        if any(
            type(actual[k]) is not type(v) or actual[k] != v
            for k, v in expected_metadata.items()
        ):
            return _verdict(
                "FAIL", "training result binding or completed steps mismatch"
            )
        if type(actual["loss"]) is not float or not math.isfinite(actual["loss"]):
            return _verdict("FAIL", "invalid final training loss")

        # Read/load the same bytes that were hashed; reject compressed archives
        # and oversized declared storage before weights_only unpickling.
        saved = _decode_checkpoint(checkpoint_bytes)
        del checkpoint_bytes
        if (
            type(saved) is not dict
            or not {"version", "identity", "steps", "cursor", "model", "optimizer"}
            <= saved.keys()
        ):
            raise _MissingEvidence("checkpoint fields missing")
        _compare(
            {k: saved[k] for k in ("version", "identity", "steps", "cursor")},
            {
                "version": 1,
                "steps": 50,
                "cursor": 0,
                "identity": {
                    "model_binding": expected_metadata["model_binding"],
                    "dataset_sha256": DATASET_SHA256,
                    "training": {k: v for k, v in TRAINING.items() if k != "steps"},
                },
            },
        )
        # Always initialize afresh and execute every step from the bound data.
        # The original funded CUDA config remains the result/config binding.
        reference_config = dict(config, device="cpu")
        device = "cuda" if prepared_reference is not None else "cpu"
        with tempfile.TemporaryDirectory(prefix="byte-lm-reference-") as temporary:
            if prepared_reference is None:
                reference = Path(temporary)
                result = run_builtin(reference_config, input_dir, reference)
                expected = torch.load(
                    reference / "checkpoint.pt", map_location="cpu", weights_only=True
                )
            else:
                if config["device"] != "cuda":
                    raise _MissingEvidence(
                        "CUDA reference cannot authorize a CPU contract"
                    )
                raw_reference = _read_file(
                    prepared_reference, "checkpoint.pt", MAX_CHECKPOINT_BYTES
                )
                result = json.loads(_read_file(prepared_reference, "result.json", 8192))
                reference_metadata = dict(
                    expected_metadata,
                    checkpoint_sha256=hashlib.sha256(raw_reference).hexdigest(),
                )
                if (
                    type(result) is not dict
                    or result.keys() != reference_metadata.keys() | {"loss"}
                    or any(
                        type(result[k]) is not type(v) or result[k] != v
                        for k, v in reference_metadata.items()
                    )
                    or type(result["loss"]) is not float
                    or not math.isfinite(result["loss"])
                ):
                    raise _MissingEvidence("CUDA reference binding unavailable")
                expected = _decode_checkpoint(raw_reference)
                _validate_reference(
                    expected,
                    {k: saved[k] for k in ("version", "identity", "steps", "cursor")},
                )
            _compare(saved, expected)
            if not math.isclose(
                actual["loss"], result["loss"], rel_tol=RTOL, abs_tol=ATOL
            ):
                raise _NumericalDisagreement(
                    f"loss differs from complete {device.upper()} replay"
                )
        return _verdict(
            "PASS",
            f"complete 50-step {device.upper()} replay; all model and optimizer tensors within rtol=1e-5, atol=1e-6",
        )
    except _InvalidEvidence as exc:
        return _verdict("FAIL", str(exc))
    except (_MissingEvidence, _NumericalDisagreement) as exc:
        if (
            prepared_reference is not None
            and str(exc) == "checkpoint differs from complete CPU replay"
        ):
            return _verdict(
                "INCONCLUSIVE", "checkpoint differs from complete CUDA replay"
            )
        return _verdict("INCONCLUSIVE", str(exc))
    except Exception:  # noqa: BLE001 -- all replay infrastructure failures abstain
        # Decoder, dependency, storage, memory and execution failures cannot
        # establish worker fault. No unchecked error is promoted to acceptance.
        return _verdict(
            "INCONCLUSIVE", "training evidence or independent replay unavailable"
        )


def main():
    try:
        import resource

        # Set limits before importing torch or decoding untrusted tensor storage.
        if sys.platform != "linux":
            raise RuntimeError("address-space limit enforcement requires Linux")
        resource.setrlimit(resource.RLIMIT_AS, (8 * 1024**3, 8 * 1024**3))
        resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT_SECONDS, TIMEOUT_SECONDS))
        resource.setrlimit(
            resource.RLIMIT_FSIZE, (MAX_CHECKPOINT_BYTES, MAX_CHECKPOINT_BYTES)
        )
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        import argparse

        parser = argparse.ArgumentParser()
        parser.add_argument("config_path")
        parser.add_argument("inputs")
        parser.add_argument("outputs")
        # Internal comparison stage only. Public/service acceptance must call
        # verify_training_output, which creates its own reference afresh.
        parser.add_argument("--reference-dir-fd", type=int)
        args = parser.parse_args()
        config_path, inputs, outputs = args.config_path, args.inputs, args.outputs
        config = json.loads(
            _read_file(Path(config_path).parent, Path(config_path).name, 8192)
        )
        reference = None
        if args.reference_dir_fd is not None:
            if not stat.S_ISDIR(os.fstat(args.reference_dir_fd).st_mode):
                raise ValueError("coordinator reference directory capability required")
            reference = Path(f"/proc/self/fd/{args.reference_dir_fd}")
        result = _verify(
            config, Path(inputs), Path(outputs), prepared_reference=reference
        )
    except Exception:  # noqa: BLE001 -- child boundary must fail closed
        result = _verdict("INCONCLUSIVE", "bounded training verifier unavailable")
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

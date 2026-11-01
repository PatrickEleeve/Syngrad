"""Bounded full replay acceptance for the 13M byteLM experiment (ADR0070).

This verifies a result, not where/whether a provider performed the computation.
No worker-supplied code, checkpoint, or optimizer state seeds the reference run.
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from .compute_workloads import canonical_digest

POLICY_ID = "byte-lm-13m-replay-v1"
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


def verify_training_output(config, input_dir, output_dir):
    """Run the installed verifier in a resource/time-bounded fresh process."""
    if not supports(config):
        return _verdict("INCONCLUSIVE", "unsupported fixed training contract")
    try:
        with tempfile.TemporaryDirectory(prefix="byte-lm-replay-") as temporary:
            config_path = Path(temporary) / "config.json"
            config_path.write_text(json.dumps(config, allow_nan=False))
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "flchain_fl.compute_training_verifier",
                    str(config_path),
                    str(Path(input_dir).resolve(strict=True)),
                    str(Path(output_dir).resolve(strict=True)),
                ],
                capture_output=True,
                timeout=TIMEOUT_SECONDS,
                check=False,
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
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return _verdict(
            "INCONCLUSIVE", "training verifier or required evidence unavailable"
        )


def _read_file(root, name, limit):
    path = Path(root) / name
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("bounded ordinary evidence file required")
    return path.read_bytes()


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


def _verify(config, input_dir, output_dir):
    """Child only: load untrusted tensors after limits, never execute pickle code."""
    if not supports(config):
        return _verdict("INCONCLUSIVE", "unsupported fixed training contract")
    try:
        import torch

        from .compute_workloads import run_builtin

        if torch.__version__.split("+")[0] != "2.10.0":
            return _verdict("INCONCLUSIVE", "reference requires PyTorch 2.10.0")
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
        import io

        with zipfile.ZipFile(io.BytesIO(checkpoint_bytes)) as archive:
            entries = archive.infolist()
            if (
                len(entries) > 256
                or sum(e.file_size for e in entries) > MAX_CHECKPOINT_BYTES
                or any(e.compress_type != zipfile.ZIP_STORED for e in entries)
            ):
                return _verdict("INCONCLUSIVE", "unsupported checkpoint archive")
        saved = torch.load(
            io.BytesIO(checkpoint_bytes), map_location="cpu", weights_only=True
        )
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
        with tempfile.TemporaryDirectory(prefix="byte-lm-reference-") as temporary:
            reference = Path(temporary)
            result = run_builtin(reference_config, input_dir, reference)
            expected = torch.load(
                reference / "checkpoint.pt", map_location="cpu", weights_only=True
            )
            _compare(saved, expected)
            if not math.isclose(
                actual["loss"], result["loss"], rel_tol=RTOL, abs_tol=ATOL
            ):
                raise _NumericalDisagreement("loss differs from complete CPU replay")
        return _verdict(
            "PASS",
            "complete 50-step CPU replay; all model and optimizer tensors within rtol=1e-5, atol=1e-6",
        )
    except _InvalidEvidence as exc:
        return _verdict("FAIL", str(exc))
    except (_MissingEvidence, _NumericalDisagreement) as exc:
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
        resource.setrlimit(resource.RLIMIT_AS, (8 * 1024**3, 8 * 1024**3))
        resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT_SECONDS, TIMEOUT_SECONDS))
        resource.setrlimit(
            resource.RLIMIT_FSIZE, (MAX_CHECKPOINT_BYTES, MAX_CHECKPOINT_BYTES)
        )
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        config_path, inputs, outputs = sys.argv[1:]
        config = json.loads(
            _read_file(Path(config_path).parent, Path(config_path).name, 8192)
        )
        result = _verify(config, Path(inputs), Path(outputs))
    except Exception:  # noqa: BLE001 -- child boundary must fail closed
        result = _verdict("INCONCLUSIVE", "bounded training verifier unavailable")
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

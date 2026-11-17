"""Opt-in, operator-pinned CPU causal-model service profile.

The submitted manifest cannot choose code, model files, training parameters or
resource budgets. Only the service's separate OCI replay can authorize evidence;
the training command itself never produces a paid verdict.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time
import uuid

from .compute_workloads import WorkloadDescriptor, canonical_digest, _safe_relative
from .general_lm import validate_spec, sha256

POLICY_ID = "general-lm-cpu-full-replay-v1"
PROFILE_ENV = "FLCHAIN_GENERAL_PROFILE"
MAX_BYTES = 256 * 1024**2


def validate_profile(value):
    required = {"id", "spec", "cpus", "memory_mib", "seconds", "max_bytes"}
    if type(value) is not dict or set(value) != required:
        raise ValueError("exact operator general-model profile required")
    if not re.fullmatch(r"general-lm-[a-z0-9-]{1,40}", value["id"]):
        raise ValueError("namespaced general-model profile required")
    spec = validate_spec(value["spec"])
    if spec["device"] != "cpu" or spec["world_size"] not in (1, 2):
        raise ValueError("only qualified one/two-rank CPU profiles supported")
    for name in spec["model_files"]:
        _safe_relative("model/" + name)
        if Path(name).suffix not in (".json", ".safetensors"):
            raise ValueError("only pinned non-executable model files supported")
    if (
        "config.json" not in spec["model_files"]
        or not any(name.endswith(".safetensors") for name in spec["model_files"])
        or len(spec["model_files"]) > 63
    ):
        raise ValueError("bounded complete model bundle required")
    for key, low, high in (
        ("cpus", spec["world_size"], 64),
        ("memory_mib", 512, 65536),
        ("seconds", 30, 600),
        ("max_bytes", 1, MAX_BYTES),
    ):
        if type(value[key]) is not int or not low <= value[key] <= high:
            raise ValueError("unsupported operator resource budget: " + key)
    return json.loads(json.dumps(value, allow_nan=False))


class GeneralModelDescriptor(WorkloadDescriptor):
    @property
    def profile(self):
        return validate_profile(json.loads(dict(self.environment)[PROFILE_ENV]))

    def validate_params(self, params):
        expected = {
            "workload": self.workload_id,
            "profile": canonical_digest(self.profile),
        }
        if params != expected:
            raise ValueError("submitted parameters differ from installed profile")
        return expected

    def validate_manifest(self, manifest):
        if (
            json.loads(manifest.canonical_bytes())["output_schema"]
            != "builtin-result-v1"
        ):
            raise ValueError("general service output schema mismatch")
        spec = self.profile["spec"]
        expected = {
            "model/" + name: digest for name, digest in spec["model_files"].items()
        }
        expected["tokens.npy"] = spec["tokens_sha256"]
        if {name: item["sha256"] for name, item in manifest.files.items()} != expected:
            raise ValueError("funded input files differ from installed profile")
        if (
            manifest.delivery is None
            or manifest.delivery["max_total_bytes"] > self.profile["max_bytes"]
        ):
            raise ValueError("bounded v2 checkpoint delivery required")

    def execution_spec(self, **kwargs):
        profile = self.profile
        if (
            kwargs["cpus"] != profile["cpus"]
            or kwargs["memory_mib"] != profile["memory_mib"]
        ):
            raise ValueError("allocation differs from installed resource profile")
        if kwargs.get("max_seconds", 300) < profile["seconds"]:
            raise ValueError("insufficient training execution budget")
        kwargs["max_seconds"] = profile["seconds"]
        return super().execution_spec(**kwargs)


def installed_descriptor(image, profile, architecture=None):
    profile = validate_profile(profile)
    if architecture != "amd64":
        raise ValueError("general service qualification requires Linux amd64")
    return GeneralModelDescriptor(
        profile["id"],
        image,
        ("python", "-m", "flchain_fl.compute_general_model", "train"),
        environment=((PROFILE_ENV, json.dumps(profile, sort_keys=True)),),
        architecture=architecture,
        independent_verifier=POLICY_ID,
    )


def validate_inputs(profile, inputs):
    expected = {
        "model/" + name: digest
        for name, digest in profile["spec"]["model_files"].items()
    }
    expected["tokens.npy"] = profile["spec"]["tokens_sha256"]
    total = 0
    for name, digest in expected.items():
        path = inputs / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("missing or unsafe immutable input")
        total += path.stat().st_size
        if total > profile["max_bytes"] or sha256(path) != digest:
            raise ValueError("input byte budget or identity mismatch")


def delivery_members(outputs, descriptor):
    """Ship only the final rank-local snapshot, never intermediate state/logs."""
    from .general_lm_checkpoint import snapshot_files

    spec = descriptor.profile["spec"]
    prefix = f"training/step-{spec['steps']:08d}"
    names = (
        {"training/result.json", "training/checkpoint.json"}
        | {f"training/rank-{rank}.json" for rank in range(spec["world_size"])}
        | {prefix + "/" + name for name in snapshot_files(spec, 2) | {"manifest.json"}}
    )
    selected = {name: outputs / name for name in names}
    total = 0
    for path in selected.values():
        if (
            path.is_symlink()
            or path.resolve() != path
            or not path.is_file()
            or path.stat().st_nlink != 1
        ):
            raise ValueError("unsafe or incomplete final checkpoint")
        total += path.stat().st_size
    if total > descriptor.profile["max_bytes"]:
        raise ValueError("final checkpoint exceeds operator budget")
    return selected


class OCIReference:
    """Fresh no-network same-image replay, using the existing executor journal."""

    def __init__(self, backend):
        self.backend = backend

    def recover(self):
        """Only reap expired executions recorded in this dedicated workspace."""
        rows = self.backend.journal.execute(
            "SELECT name FROM executions WHERE deadline<=? AND state IN ('running','inconclusive') LIMIT 16",
            (time.time(),),
        ).fetchall()
        for (name,) in rows:
            stopped = self.backend._cancel_name(name)
            if stopped.status == "CANCELLED":
                with self.backend.journal:
                    self.backend.journal.execute(
                        "UPDATE executions SET state='expired' WHERE name=?", (name,)
                    )

    def close(self):
        self.backend.journal.close()

    def verify(self, descriptor, inputs, outputs, *, deadline):
        from .compute_executor import ExecutionLease, ExecutionSpec

        profile = descriptor.profile
        self.recover()
        unknown = {"status": "INCONCLUSIVE", "reason": "general OCI replay unavailable"}
        if deadline - time.time() < profile["seconds"]:
            return unknown
        validate_inputs(profile, inputs)
        selected = delivery_members(outputs, descriptor)
        with tempfile.TemporaryDirectory(
            prefix="general-reference-", dir=self.backend.workspace_root
        ) as temporary:
            root = Path(temporary)
            staged, result = root / "inputs", root / "outputs"
            shutil.copytree(inputs, staged)
            result.mkdir(mode=0o777)
            result.chmod(0o777)
            root.chmod(0o755)
            for name, source in selected.items():
                target = staged / "candidate" / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            for path in staged.rglob("*"):
                path.chmod(0o755 if path.is_dir() else 0o444)
            staged.chmod(0o755)
            spec = ExecutionSpec(
                descriptor.image,
                ("python", "-m", "flchain_fl.compute_general_model", "verify"),
                profile["cpus"],
                profile["memory_mib"],
                staged,
                result,
                max_seconds=profile["seconds"],
                architecture="amd64",
                environment=descriptor.environment,
            )
            lease = ExecutionLease(
                "general-reference-" + uuid.uuid4().hex,
                0,
                deadline,
                deadline,
                True,
                architecture="amd64",
                cpus=profile["cpus"],
                memory_mib=profile["memory_mib"],
            )
            execution = self.backend.run(spec, lease)
            path = result / "verdict.json"
            if (
                execution.status != "COMPLETED"
                or execution.returncode != 0
                or not path.is_file()
                or path.is_symlink()
                or path.stat().st_size > 65536
            ):
                return unknown
            observed = json.loads(path.read_text())
            if observed.get("profile") != canonical_digest(profile) or observed.get(
                "status"
            ) not in ("PASS", "INCONCLUSIVE"):
                return unknown
            return {"status": observed["status"], "reason": observed["reason"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("train", "verify"))
    args = parser.parse_args()
    profile = validate_profile(json.loads(os.environ[PROFILE_ENV]))
    inputs, outputs = Path("/inputs"), Path("/outputs")
    validate_inputs(profile, inputs)
    if args.mode == "train":
        from .general_lm_launch import launch

        expected = {"workload": profile["id"], "profile": canonical_digest(profile)}
        if json.loads((inputs / "config.json").read_text()) != expected:
            raise ValueError("execution parameters differ from installed profile")
        spec_path = outputs / "spec.json"
        spec_path.write_text(json.dumps(profile["spec"]))
        result = launch(
            spec_path,
            inputs / "model",
            inputs / "tokens.npy",
            outputs / "training",
            timeout=profile["seconds"] - 5,
            checkpoint_every=profile["spec"]["steps"],
            checkpoint_version=2,
        )
        if result["execution"] == "COMPLETED":
            # The offline runner hard-links the root manifest to the final
            # snapshot. OCI delivery deliberately refuses multiply-linked files.
            # Detach that known alias, preserving its exact hashed bytes.
            checkpoint = outputs / "training/checkpoint.json"
            detached = outputs / "training/checkpoint.json.detached"
            shutil.copyfile(checkpoint, detached)
            detached.replace(checkpoint)
        raise SystemExit(0 if result["execution"] == "COMPLETED" else 1)
    from .general_lm_verifier import verify

    result = verify(
        profile["spec"],
        inputs / "model",
        inputs / "tokens.npy",
        inputs / "candidate/training",
        timeout=profile["seconds"] - 5,
        max_bytes=profile["max_bytes"],
    )
    result["profile"] = canonical_digest(profile)
    (outputs / "verdict.json").write_text(json.dumps(result))


if __name__ == "__main__":
    main()

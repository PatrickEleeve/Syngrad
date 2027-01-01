"""Operator-reviewed workload registry and bounded built-in execution adapters.

Execution produces artifacts, never settlement acceptance. Submitted JSON cannot
select Python imports, shell commands, environment variables or image tags.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any
import zipfile

_IMAGE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._/:\-]*@sha256:[0-9a-f]{64}")
_ID = re.compile(r"[a-z][a-z0-9-]{0,63}")
_DISTRIBUTED = frozenset({"byte-lm-ddp-train-v1", "byte-lm-fsdp-train-v1"})
_BUILTINS = (
    frozenset({"cpu-batch-v1", "byte-lm-train-v1", "byte-lm-infer-v1"}) | _DISTRIBUTED
)


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


@dataclass(frozen=True)
class WorkloadDescriptor:
    """Installed by an operator, not reconstructed from submitted job metadata."""

    workload_id: str
    image: str
    argv: tuple[str, ...]
    version: int = 1
    environment: tuple[tuple[str, str], ...] = ()
    parameter_names: tuple[str, ...] = ()
    device: str = "cpu"
    architecture: str | None = None
    independent_verifier: str | None = None

    def __post_init__(self):
        if type(self.version) is not int or self.version < 1:
            raise ValueError("positive descriptor version required")
        if not _ID.fullmatch(self.workload_id) or not _IMAGE.fullmatch(self.image):
            raise ValueError("reviewed identifier and digest-pinned OCI image required")
        if (
            type(self.argv) is not tuple
            or not self.argv
            or any(type(v) is not str or not v or "\0" in v for v in self.argv)
        ):
            raise ValueError("immutable structured argv required")
        if type(self.environment) is not tuple or any(
            type(pair) is not tuple
            or len(pair) != 2
            or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", pair[0])
            or type(pair[1]) is not str
            or "\0" in pair[1]
            for pair in self.environment
        ):
            raise ValueError("immutable structured environment required")
        if len({key for key, _ in self.environment}) != len(self.environment):
            raise ValueError("duplicate environment key")
        if self.device not in ("cpu", "cuda"):
            raise ValueError("device must be cpu or cuda")

    @property
    def digest(self) -> str:
        metadata = asdict(self)
        if self.workload_id in _DISTRIBUTED:
            metadata["environment"] = tuple(
                (key, value)
                for key, value in self.environment
                if key != "FLCHAIN_DISTRIBUTED_POLICY"
            )
        return "sha256:" + canonical_digest(metadata)

    def validate_params(self, params: dict) -> dict:
        if type(params) is not dict or len(json.dumps(params, allow_nan=False)) > 65536:
            raise ValueError("bounded JSON parameters required")
        if self.workload_id in _DISTRIBUTED:
            from .compute_distributed import validate_distributed_params

            return validate_distributed_params(
                params, expected_workload=self.workload_id, expected_device=self.device
            )
        if self.workload_id in _BUILTINS:
            common = {"workload", "dataset", "device"}
            allowed = common | (
                {"model", "training", "resume"}
                if self.workload_id == "byte-lm-train-v1"
                else {"model", "checkpoint", "max_new_tokens"}
                if self.workload_id == "byte-lm-infer-v1"
                else set()
            )
            required = {"workload", "dataset"} | (
                {"model", "training"}
                if self.workload_id == "byte-lm-train-v1"
                else {"model", "checkpoint", "max_new_tokens"}
                if self.workload_id == "byte-lm-infer-v1"
                else set()
            )
            _keys(params, required, allowed - required)
            if (
                params["workload"] != self.workload_id
                or params.get("device", "cpu") != self.device
            ):
                raise ValueError("parameters do not match trusted workload/device")
            for name in ("dataset", "resume", "checkpoint"):
                if name in params:
                    _keys(params[name], ("name", "sha256"))
                    _safe_relative(params[name]["name"])
                    _hex_digest(params[name]["sha256"])
            if "model" in params:
                model = params["model"]
                _keys(model, ("context", "width", "heads", "layers", "seed"))
                for key, maximum in (
                    ("context", 4096),
                    ("width", 1024),
                    ("heads", 32),
                    ("layers", 16),
                ):
                    _integer(model[key], key, 1, maximum)
                _integer(model["seed"], "seed", 0, 2**63 - 1)
                if model["width"] % model["heads"]:
                    raise ValueError("width must be divisible by heads")
            if "training" in params:
                train = params["training"]
                _keys(train, ("steps", "batch_size", "learning_rate", "max_grad_norm"))
                _integer(train["steps"], "steps", 1, 100000)
                _integer(train["batch_size"], "batch_size", 1, 256)
                for key in ("learning_rate", "max_grad_norm"):
                    if (
                        type(train[key]) not in (int, float)
                        or not math.isfinite(train[key])
                        or train[key] <= 0
                    ):
                        raise ValueError("positive finite training values required")
            if "max_new_tokens" in params:
                _integer(params["max_new_tokens"], "max_new_tokens", 1, 256)
        else:
            _keys(params, (), self.parameter_names)
        return json.loads(json.dumps(params, sort_keys=True, allow_nan=False))

    def validate_manifest(self, manifest):
        """Additional operator-installed input binding checks, if required."""

    def execution_spec(
        self,
        *,
        input_dir: Path,
        output_dir: Path,
        cpus: int,
        memory_mib: int,
        max_seconds: int = 300,
        gpu_devices: tuple[str, ...] = (),
        gpu_memory_mib: int = 0,
        gpu_model: str = "",
    ):
        from .compute_executor import ExecutionSpec

        if (self.device == "cuda") != bool(gpu_devices):
            raise ValueError(
                "CUDA requires explicit allocated GPU devices; CPU cannot request GPUs"
            )
        extra = {}
        if self.architecture is not None:
            extra["architecture"] = self.architecture
        if gpu_devices:
            extra.update(
                gpu_devices=gpu_devices,
                gpu_memory_mib=gpu_memory_mib,
                gpu_model=gpu_model,
            )
        environment = list(self.environment)
        if self.workload_id in _DISTRIBUTED:
            from .compute_distributed import IslandTrainingPolicy, POLICY_ENV
            from .compute_executor import PrivateIslandNetwork
            import time

            raw = dict(self.environment).get(POLICY_ENV)
            if raw is None:
                raise PermissionError(
                    "distributed workloads require installed operator island policy"
                )
            policy = IslandTrainingPolicy.parse(raw)
            policy.validate(nodes=len(policy.node_ids), now=int(time.time()))
            implementation = asdict(self)
            implementation["environment"] = tuple(
                (key, value) for key, value in self.environment if key != POLICY_ENV
            )
            environment.extend(
                (
                    (
                        "FLCHAIN_DISTRIBUTED_IMPLEMENTATION",
                        "sha256:" + canonical_digest(implementation),
                    ),
                    ("FLCHAIN_DISTRIBUTED_DESCRIPTOR", self.digest),
                    ("FLCHAIN_DISTRIBUTED_IMAGE", self.image),
                )
            )
            if policy.network_scope == "private-island":
                extra["network_policy"] = PrivateIslandNetwork(
                    policy.docker_network,
                    policy.allowed_private_cidrs,
                    policy.island_id,
                    policy.evidence_sha256,
                    policy.measured_at,
                    policy.measurement_ttl,
                    policy.rendezvous_address,
                    policy.docker_network_driver,
                    policy.docker_network_id,
                )
        if environment:
            extra["environment"] = tuple(environment)
        return ExecutionSpec(
            image=self.image,
            argv=self.argv,
            cpus=cpus,
            memory_mib=memory_mib,
            input_dir=input_dir,
            output_dir=output_dir,
            max_seconds=max_seconds,
            **extra,
        )


class WorkloadRegistry:
    def __init__(self, descriptors=()):
        self._descriptors: dict[str, WorkloadDescriptor] = {}
        for descriptor in descriptors:
            self.register(descriptor)

    def register(self, descriptor: WorkloadDescriptor):
        if not isinstance(descriptor, WorkloadDescriptor):
            raise TypeError("operator-created descriptor required")
        if descriptor.workload_id in self._descriptors:
            raise ValueError("workload identifiers cannot be replaced")
        self._descriptors[descriptor.workload_id] = descriptor

    def resolve(
        self, workload_id: str, *, expected_digest: str | None = None
    ) -> WorkloadDescriptor:
        try:
            descriptor = self._descriptors[workload_id]
        except KeyError as exc:
            raise ValueError(
                "workload is not installed in the trusted registry"
            ) from exc
        if expected_digest is not None and descriptor.digest != expected_digest:
            raise ValueError("workload descriptor binding mismatch")
        return descriptor

    def resolve_task(self, workload: dict) -> WorkloadDescriptor:
        _keys(workload, ("id", "version", "digest", "params"), ("manifest_hash",))
        descriptor = self.resolve(workload["id"], expected_digest=workload["digest"])
        if (
            type(workload["version"]) is not int
            or workload["version"] != descriptor.version
        ):
            raise ValueError("workload version mismatch")
        descriptor.validate_params(workload["params"])
        return descriptor

    def resolve_manifest(self, raw: bytes, *, expected_hash: str | None = None):
        manifest = WorkloadManifest.parse(raw, expected_hash=expected_hash)
        descriptor = self.resolve_task(manifest.workload)
        descriptor.validate_manifest(manifest)
        return descriptor, manifest.params, manifest.files


def builtin_registry(
    image: str,
    *,
    device="cpu",
    architecture=None,
    distributed_policy=None,
    general_profiles=(),
    general_gpu_profiles=(),
) -> WorkloadRegistry:
    """Image digest is operator supplied after build; no fabricated default pin."""
    registry = WorkloadRegistry(
        WorkloadDescriptor(
            name,
            image,
            (
                "python",
                "-m",
                "flchain_fl.compute_workloads",
                "run",
                "--config",
                "/inputs/config.json",
                "--input",
                "/inputs",
                "--output",
                "/outputs",
                "--workload",
                name,
                "--device",
                device,
            ),
            device=device,
            architecture=architecture,
            environment=(
                (
                    "FLCHAIN_DISTRIBUTED_POLICY",
                    json.dumps(
                        asdict(distributed_policy),
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                ),
            )
            if name in _DISTRIBUTED
            else (),
        )
        for name in sorted(_BUILTINS)
        if (device == "cpu" or name != "cpu-batch-v1")
        and (name not in _DISTRIBUTED or distributed_policy is not None)
        and (name != "byte-lm-fsdp-train-v1" or device == "cuda")
    )
    if general_profiles:
        if device != "cpu":
            raise ValueError("general service profiles require qualified CPU execution")
        from .compute_general_model import installed_descriptor

        for profile in general_profiles:
            registry.register(installed_descriptor(image, profile, architecture))
    if general_gpu_profiles:
        if device != "cuda" or distributed_policy is None:
            raise ValueError("general GPU profiles require explicit CUDA island")
        from .compute_general_gpu import installed_descriptor as gpu_descriptor
        for profile in general_gpu_profiles:
            registry.register(gpu_descriptor(image, profile, architecture))
    return registry


def _hex_digest(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("lowercase SHA256 required")
    return value


def _safe_relative(value):
    if type(value) is not str or not value or "\\" in value or "\0" in value:
        raise ValueError("invalid staged input name")
    path = Path(value)
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", value)
        or path.is_absolute()
        or any(p in ("", ".", "..") for p in value.split("/"))
        or value in ("config.json", "result.json")
    ):
        raise ValueError("unsafe or reserved staged input name")
    return value


class WorkloadManifest:
    """Canonical funded manifest. All properties return copies of committed data.

    files maps safe staged filenames to {manifest_hash,sha256}, both bare hex.
    config.json is generated from params, never downloaded separately.
    """

    def __init__(
        self,
        workload: dict,
        files: dict,
        *,
        output_schema="builtin-result-v1",
        delivery=None,
    ):
        _keys(workload, ("id", "version", "digest", "params"))
        if (
            not _ID.fullmatch(workload["id"])
            or type(workload["version"]) is not int
            or workload["version"] < 1
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", workload["digest"])
        ):
            raise ValueError("invalid manifest workload identity")
        if (
            type(workload["params"]) is not dict
            or type(files) is not dict
            or len(files) > 64
        ):
            raise ValueError("bounded parameters and files required")
        for name, binding in files.items():
            _safe_relative(name)
            _keys(binding, ("manifest_hash", "sha256"))
            _hex_digest(binding["manifest_hash"])
            _hex_digest(binding["sha256"])
        if workload["id"] in _BUILTINS:
            needed = {}
            for field in ("dataset", "resume", "checkpoint"):
                if field in workload["params"]:
                    binding = workload["params"][field]
                    _keys(binding, ("name", "sha256"))
                    needed[binding["name"]] = binding["sha256"]
            if set(needed) != set(files) or any(
                files[name]["sha256"] != digest for name, digest in needed.items()
            ):
                raise ValueError(
                    "manifest files differ from immutable workload input bindings"
                )
            if output_schema != "builtin-result-v1":
                raise ValueError("unsupported builtin output schema")
        if type(output_schema) is not str or not _ID.fullmatch(output_schema):
            raise ValueError("invalid output schema")
        value = {
            "version": 1,
            "workload": workload,
            "files": files,
            "output_schema": output_schema,
        }
        if delivery is not None:
            _keys(delivery, ("version", "max_total_bytes", "shard_bytes"))
            if type(delivery["version"]) is not int or delivery["version"] != 2:
                raise ValueError("unsupported output delivery protocol")
            _integer(delivery["max_total_bytes"], "output byte ceiling", 1, 1024**4)
            _integer(delivery["shard_bytes"], "output shard size", 1, 64 * 1024**2)
            value["delivery"] = dict(delivery)
        self._canonical = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
        if len(self._canonical) > 131072:
            raise ValueError("workload manifest too large")

    def canonical_bytes(self):
        return self._canonical

    @property
    def content_hash(self):
        return hashlib.sha256(self._canonical).hexdigest()

    @property
    def workload(self):
        return json.loads(self._canonical)["workload"]

    @property
    def params(self):
        return self.workload["params"]

    @property
    def files(self):
        return json.loads(self._canonical)["files"]

    @property
    def delivery(self):
        return json.loads(self._canonical).get("delivery")

    @classmethod
    def parse(cls, raw: bytes, *, expected_hash=None):
        if type(raw) is not bytes or len(raw) > 131072:
            raise ValueError("bounded manifest bytes required")
        if expected_hash is not None and hashlib.sha256(raw).hexdigest() != _hex_digest(
            expected_hash.removeprefix("sha256:")
        ):
            raise ValueError("workload manifest content hash mismatch")
        value = json.loads(raw)
        _keys(value, ("version", "workload", "files", "output_schema"), ("delivery",))
        if type(value["version"]) is not int or value["version"] != 1:
            raise ValueError("unsupported manifest version")
        manifest = cls(
            value["workload"],
            value["files"],
            output_schema=value["output_schema"],
            delivery=value.get("delivery"),
        )
        if manifest.canonical_bytes() != raw:
            raise ValueError("workload manifest must use canonical encoding")
        return manifest


def _keys(value, required, optional=()):
    if (
        type(value) is not dict
        or set(value) - set(required) - set(optional)
        or set(required) - set(value)
    ):
        raise ValueError("invalid configuration fields")


def _integer(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} outside supported bounds")
    return value


def _bound_file(root: Path, binding: dict) -> tuple[Path, bytes]:
    _keys(binding, ("name", "sha256"))
    name, digest = binding["name"], binding["sha256"]
    if (
        type(name) is not str
        or type(digest) is not str
        or not re.fullmatch("[0-9a-f]{64}", digest)
    ):
        raise ValueError("file name and SHA256 binding required")
    relative = Path(name)
    if (
        relative.is_absolute()
        or not relative.parts
        or any(p in (".", "..") for p in relative.parts)
    ):
        raise ValueError("input must be relative to the staged input directory")
    _safe_relative(name)
    target = root / relative
    if (
        any(
            (root.joinpath(*relative.parts[:i])).is_symlink()
            for i in range(1, len(relative.parts) + 1)
        )
        or not target.is_file()
    ):
        raise ValueError("bound input must be an ordinary file")
    if target.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("bound input exceeds supported file size")
    raw = target.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("input content binding mismatch")
    return target, raw


def _model_config(value):
    from .pretraining import LMConfig

    _keys(value, ("context", "width", "heads", "layers", "seed"))
    for key, maximum in (
        ("context", 4096),
        ("width", 1024),
        ("heads", 32),
        ("layers", 16),
    ):
        _integer(value[key], key, 1, maximum)
    return LMConfig(**value)


def _device(name):
    import torch

    if name not in ("cpu", "cuda"):
        raise ValueError("supported devices are cpu and cuda")
    if name == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA requested but unavailable; CPU fallback is forbidden")
    return torch.device(name)


_MAX_CHECKPOINT_BYTES = 128 * 1024 * 1024
_MAX_RESULT_JSON_BYTES = 65536


def _read_bounded_regular_file(root: Path, name: str, limit: int) -> bytes:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("ordinary directory required")
    path = root / name
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("bounded ordinary file required")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("bounded ordinary file required")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def _checkpoint(root, binding):
    import torch

    _, raw = _bound_file(root, binding)
    if len(raw) > _MAX_CHECKPOINT_BYTES:
        raise ValueError("checkpoint exceeds supported 128 MiB limit")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if (
                len(entries) > 256
                or sum(e.file_size for e in entries) > _MAX_CHECKPOINT_BYTES
                or any(e.compress_type != zipfile.ZIP_STORED for e in entries)
            ):
                raise ValueError("unsupported checkpoint archive")
    except zipfile.BadZipFile as exc:
        raise ValueError("checkpoint must be a stored zip archive") from exc
    value = torch.load(io.BytesIO(raw), map_location="cpu", weights_only=True)
    _keys(value, ("version", "identity", "model", "optimizer", "steps", "cursor"))
    if value["version"] != 1:
        raise ValueError("unsupported checkpoint version")
    return value


def run_builtin(
    config: dict,
    input_dir: Path,
    output_dir: Path,
    *,
    expected_workload=None,
    expected_device=None,
) -> dict:
    """Runs installed code only. Resource isolation belongs to the OCI executor."""
    _keys(
        config,
        ("workload", "dataset"),
        (
            "device",
            "model",
            "training",
            "resume",
            "checkpoint",
            "max_new_tokens",
            "distributed",
        ),
    )
    workload = config["workload"]
    if (
        workload not in _BUILTINS
        or expected_workload is not None
        and workload != expected_workload
    ):
        raise ValueError("workload differs from the installed descriptor")
    device = config.get("device", "cpu")
    if expected_device is not None and device != expected_device:
        raise ValueError("device differs from the installed descriptor")
    if workload in _DISTRIBUTED:
        import os
        from .compute_distributed import (
            IslandTrainingPolicy,
            POLICY_ENV,
            run_distributed,
            validate_distributed_params,
        )

        validate_distributed_params(
            config, expected_workload=expected_workload, expected_device=expected_device
        )
        if POLICY_ENV not in os.environ:
            raise PermissionError("operator-approved island policy required")
        return run_distributed(
            config,
            input_dir,
            output_dir,
            IslandTrainingPolicy.parse(os.environ[POLICY_ENV]),
        )
    root = Path(input_dir).resolve(strict=True)
    output = Path(output_dir)
    if output.is_symlink():
        raise ValueError("output directory cannot be a link")
    output.mkdir(parents=True, exist_ok=True)
    output = output.resolve(strict=True)
    if output == root or root in output.parents or output in root.parents:
        raise ValueError("input and output directories must be disjoint")
    _, raw = _bound_file(root, config["dataset"])
    binding = canonical_digest(config)
    if workload == "cpu-batch-v1":
        _keys(config, ("workload", "dataset"), ("device",))
        if device != "cpu":
            raise ValueError("CPU batch cannot request CUDA")
        values = json.loads(raw)
        if (
            type(values) is not list
            or not values
            or len(values) > 1_000_000
            or any(type(v) is not int or abs(v) > 2**63 - 1 for v in values)
        ):
            raise ValueError("batch requires bounded JSON integers")
        result = {"sum": sum(values), "count": len(values)}
    else:
        import torch
        from .pretraining import ByteLM

        torch.set_num_threads(1)
        selected = _device(device)
        model_config = _model_config(config.get("model"))
        raw.decode("utf-8")
        with torch.random.fork_rng(devices=[]):
            torch.manual_seed(model_config.seed)
            model = ByteLM(model_config).to(selected)
        model_binding = canonical_digest(
            {"family": "byte-lm-local-v1", "model": asdict(model_config)}
        )
        if workload == "byte-lm-train-v1":
            _keys(
                config,
                ("workload", "dataset", "model", "training"),
                ("device", "resume"),
            )
            train = config["training"]
            _keys(train, ("steps", "batch_size", "learning_rate", "max_grad_norm"))
            steps = _integer(train["steps"], "steps", 1, 100_000)
            batch = _integer(train["batch_size"], "batch_size", 1, 256)
            for key in ("learning_rate", "max_grad_norm"):
                if (
                    type(train[key]) not in (int, float)
                    or not math.isfinite(train[key])
                    or train[key] <= 0
                ):
                    raise ValueError(f"{key} must be finite and positive")
            count = (len(raw) - 1) // model_config.context
            if count < 1:
                raise ValueError("training dataset is too short")
            tokens = torch.tensor(list(raw), dtype=torch.long, device=selected)
            optimizer = torch.optim.SGD(
                model.parameters(), lr=train["learning_rate"], momentum=0.9
            )
            identity = {
                "model_binding": model_binding,
                "dataset_sha256": config["dataset"]["sha256"],
                "training": {k: v for k, v in train.items() if k != "steps"},
            }
            cursor = completed = 0
            if "resume" in config:
                saved = _checkpoint(root, config["resume"])
                if saved["identity"] != identity:
                    raise ValueError(
                        "checkpoint dataset/model/training binding mismatch"
                    )
                model.load_state_dict(saved["model"], strict=True)
                optimizer.load_state_dict(saved["optimizer"])
                completed = _integer(saved["steps"], "completed steps", 0, 2**63 - 1)
                cursor = _integer(saved["cursor"], "cursor", 0, count - 1)
            model.train()
            for _ in range(steps):
                indices = [(cursor + i) % count for i in range(batch)]
                cursor = (cursor + batch) % count
                x = torch.stack(
                    [
                        tokens[
                            i * model_config.context : (i + 1) * model_config.context
                        ]
                        for i in indices
                    ]
                )
                y = torch.stack(
                    [
                        tokens[
                            i * model_config.context + 1 : (i + 1)
                            * model_config.context
                            + 1
                        ]
                        for i in indices
                    ]
                )
                optimizer.zero_grad(set_to_none=True)
                logits = model(x)
                loss = torch.nn.functional.cross_entropy(
                    logits.reshape(-1, 256), y.reshape(-1)
                )
                if not torch.isfinite(loss):
                    raise RuntimeError("nonfinite training loss")
                loss.backward()
                torch.nn.utils.clip_grad_norm_(
                    model.parameters(), train["max_grad_norm"], error_if_nonfinite=True
                )
                optimizer.step()
            checkpoint = {
                "version": 1,
                "identity": identity,
                "model": {k: v.detach().cpu() for k, v in model.state_dict().items()},
                "optimizer": optimizer.state_dict(),
                "steps": completed + steps,
                "cursor": cursor,
            }
            destination = output / "checkpoint.pt"
            if destination.exists() or destination.is_symlink():
                raise ValueError("checkpoint output already exists")
            torch.save(checkpoint, destination)
            result = {
                "steps": completed + steps,
                "loss": float(loss.detach().cpu()),
                "model_binding": model_binding,
                "checkpoint_sha256": hashlib.sha256(
                    destination.read_bytes()
                ).hexdigest(),
            }
        else:
            _keys(
                config,
                ("workload", "dataset", "model", "checkpoint", "max_new_tokens"),
                ("device",),
            )
            saved = _checkpoint(root, config["checkpoint"])
            if saved["identity"].get("model_binding") != model_binding:
                raise ValueError("checkpoint model binding mismatch")
            model.load_state_dict(saved["model"], strict=True)
            generated = list(raw)
            if not generated:
                raise ValueError("inference prompt is empty")
            new_tokens = _integer(config["max_new_tokens"], "max_new_tokens", 1, 256)
            model.eval()
            with torch.no_grad():
                for _ in range(new_tokens):
                    x = torch.tensor(
                        [generated[-model_config.context :]],
                        dtype=torch.long,
                        device=selected,
                    )
                    generated.append(int(model(x)[0, -1].argmax().item()))
            result = {
                "generated_hex": bytes(generated).hex(),
                "new_tokens": new_tokens,
                "model_binding": model_binding,
                "checkpoint_sha256": config["checkpoint"]["sha256"],
            }
    result.update(
        workload=workload,
        config_sha256=binding,
        dataset_sha256=config["dataset"]["sha256"],
        verification="UNVERIFIED",
        device=device,
    )
    destination = output / "result.json"
    with destination.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, sort_keys=True, allow_nan=False)
    return result


def delivery_members(workload_id: str, output_dir: Path) -> dict[str, Path]:
    """Reviewed distributed payload; operational journals/logs never delivered."""
    root = Path(output_dir).resolve(strict=True)
    if workload_id not in _DISTRIBUTED:
        raise ValueError("explicit distributed collector required")
    members = {"result.json": root / "result.json"}
    checkpoint = root / "checkpoint"
    if (
        checkpoint.is_symlink()
        or not checkpoint.is_dir()
        or not (checkpoint / "COMPLETE.json").is_file()
    ):
        raise ValueError("globally complete distributed checkpoint required")
    for path in checkpoint.iterdir():
        if (
            path.name in {"config.json"}
            or path.suffix == ".log"
            or re.fullmatch(r"node-[0-9]+-python\.json", path.name)
        ):
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError("ordinary committed checkpoint files required")
        if path.name not in {
            "training.pt",
            "checkpoint.pt",
            "candidate.json",
            "COMPLETE.json",
        } and not re.fullmatch(r"rank-[0-9]+\.pt", path.name):
            raise ValueError("unreviewed checkpoint payload member")
        members["checkpoint/" + path.name] = path
    if not members["result.json"].is_file():
        raise ValueError("distributed result record missing")
    return members


def verify_builtin_output(
    config: dict,
    input_dir: Path,
    output_dir: Path,
    *,
    policy_id=None,
    cuda_reference=None,
) -> dict:
    """Independent bounded CPU batch or fixed 13M training replay.

    This result is evidence for a verifier, not a settlement transaction.
    """
    if isinstance(config, dict) and config.get("workload") == "byte-lm-train-v1":
        from .compute_training_verifier import verify_training_output

        from .compute_training_verifier import POLICY_ID

        return verify_training_output(
            config,
            input_dir,
            output_dir,
            policy_id=policy_id or POLICY_ID,
            cuda_reference=cuda_reference,
        )
    try:
        _, raw = _bound_file(Path(input_dir).resolve(strict=True), config["dataset"])
        actual = json.loads(
            _read_bounded_regular_file(
                Path(output_dir), "result.json", _MAX_RESULT_JSON_BYTES
            )
        )
    except (OSError, ValueError, KeyError, TypeError):
        return {
            "status": "INCONCLUSIVE",
            "reason": "required bound input/output evidence unavailable",
        }
    if config.get("workload") != "cpu-batch-v1":
        return {
            "status": "INCONCLUSIVE",
            "reason": "model execution needs independent task-specific acceptance; output shape is not correctness",
        }
    try:
        _keys(config, ("workload", "dataset"), ("device",))
        values = json.loads(raw)
        if (
            config.get("device", "cpu") != "cpu"
            or type(values) is not list
            or not values
            or len(values) > 1_000_000
            or any(type(v) is not int or abs(v) > 2**63 - 1 for v in values)
        ):
            raise ValueError("unsupported fixture")
        expected = {
            "sum": sum(values),
            "count": len(values),
            "workload": "cpu-batch-v1",
            "config_sha256": canonical_digest(config),
            "dataset_sha256": config["dataset"]["sha256"],
            "verification": "UNVERIFIED",
            "device": "cpu",
        }
    except (ValueError, TypeError, KeyError):
        return {"status": "INCONCLUSIVE", "reason": "unsupported input contract"}
    try:
        matches = canonical_digest(actual) == canonical_digest(expected)
    except (ValueError, TypeError):
        matches = False
    return {
        "status": "PASS" if matches else "FAIL",
        "reason": "complete independent bounded integer reexecution",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--config", type=Path, required=True)
    run.add_argument("--input", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--workload", choices=sorted(_BUILTINS))
    run.add_argument("--device", choices=("cpu", "cuda"))
    args = parser.parse_args(argv)
    config = json.loads(args.config.read_text(encoding="utf-8"))
    result = run_builtin(
        config,
        args.input,
        args.output,
        expected_workload=args.workload,
        expected_device=args.device,
    )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Read-only operator preflight, then optional existing funded mTLS gang runner.

Only local operator configuration can select SSH hosts and installed containers.
No package installation, funding, network changes, or numerical tolerance changes.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

# Accepts either a bare content digest (`sha256:<64 hex>`) or a canonical
# immutable OCI image reference (`[registry[:port]/]name[/name...]@sha256:<64 hex>`),
# rejecting mutable tags, traversal segments, leading dashes, and stray colons.
IMAGE_DIGEST_RE = re.compile(
    r"^(?:"
    r"sha256:[0-9a-f]{64}"
    r"|"
    r"(?:[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?::[0-9]{1,5})?/)*"
    r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"@sha256:[0-9a-f]{64}"
    r")$"
)
_USER_HOST_RE = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9_.:-]*$"
)
_DOCKER_BIN_RE = re.compile(r"^/[A-Za-z0-9_./+-]+$")
_STRIPPED_DOCKER_ENV_VARS = frozenset({"DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"})

PROFILE = {
    "system": "Linux",
    "machine": "x86_64",
    "python": "3.12.16",
    "torch": "2.13.0+cpu",
    "numpy": "2.3.5",
    "cuda": None,
    "gloo": True,
    "cpu_capability": "DEFAULT",
    "environment": {
        "GLOO_DEVICE_TRANSPORT": "TCP",
        "ATEN_CPU_CAPABILITY": "default",
        "MKL_CBWR": "COMPATIBLE",
        "OMP_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
    },
}
PROBE = """import json,platform,os,hashlib,pathlib,sys
import torch,numpy
from flchain_fl import compute_distributed as d
p=pathlib.Path(d.__file__)
print(json.dumps({'system':platform.system(),'machine':platform.machine(),
'python':platform.python_version(),'torch':str(torch.__version__),
'numpy':str(numpy.__version__),'cuda':torch.version.cuda,'gloo':torch.distributed.is_gloo_available(),
'cpu_capability':torch.backends.cpu.get_cpu_capability(),
'environment':{k:os.environ.get(k) for k in ['GLOO_DEVICE_TRANSPORT','ATEN_CPU_CAPABILITY','MKL_CBWR','OMP_NUM_THREADS','MKL_NUM_THREADS','OPENBLAS_NUM_THREADS']},
'implementation_sha256':hashlib.sha256(p.read_bytes()+p.with_name('pretraining.py').read_bytes()).hexdigest()}))
"""


def validate_image_digest(image: object) -> str:
    if not isinstance(image, str) or not IMAGE_DIGEST_RE.fullmatch(image):
        raise ValueError("immutable image digest reference (repo@sha256:...) required")
    return image


def validate_report(report, image, source):
    for key, expected in PROFILE.items():
        if (
            key not in report
            or type(report[key]) is not type(expected)
            or report[key] != expected
        ):
            raise ValueError(
                f"unsupported CPU runtime field {key}: {report.get(key)!r}; expected {expected!r}"
            )
    if report.get("image") != image or report.get("implementation_sha256") != source:
        raise ValueError("image or implementation pin mismatch")


def ssh_command(node, command):
    host = node.get("host")
    if not isinstance(host, str) or not _USER_HOST_RE.fullmatch(host):
        raise ValueError("explicit user@host required")
    known = Path(node["known_hosts"]).expanduser().resolve(strict=True)
    if (
        not known.is_file()
        or type(node.get("port", 22)) is not int
        or not 1 <= node.get("port", 22) <= 65535
    ):
        raise ValueError("invalid pinned SSH endpoint")
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "UserKnownHostsFile=" + str(known),
        "-o",
        "SetEnv=DOCKER_TLS_VERIFY=",
        "-o",
        "SetEnv=DOCKER_CERT_PATH=",
        "-p",
        str(node.get("port", 22)),
        "--",
        host,
        shlex.join(command),
    ]


def _sanitized_subprocess_env() -> dict[str, str]:
    return {
        key: value
        for key, value in os.environ.items()
        if key not in _STRIPPED_DOCKER_ENV_VARS
    }


def probe(node, *, runner=subprocess.run, funded=False):
    docker = node["docker"]
    if (
        not isinstance(docker, str)
        or not _DOCKER_BIN_RE.fullmatch(docker)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", node["container"])
    ):
        raise ValueError(
            "installed absolute Docker path and exact container name required"
        )
    validate_image_digest(node["image"])

    # Funded rank agents always address the local Unix socket. A Docker CLI
    # context can otherwise inspect a different daemon from the executor.
    client = [docker, "--host=unix:///var/run/docker.sock"] if funded else [docker]
    clean_env = _sanitized_subprocess_env()

    def call(args):
        p = runner(
            ssh_command(node, client + args),
            capture_output=True,
            text=True,
            timeout=35,
            check=True,
            env=clean_env,
        )
        if len(p.stdout) > 65536:
            raise ValueError("preflight response exceeds bound")
        return json.loads(p.stdout)

    if funded:
        daemon = call(
            [
                "info",
                "--format",
                '{"os":{{json .OSType}},"arch":{{json .Architecture}}}',
            ]
        )
        if (
            not isinstance(daemon, dict)
            or daemon.get("os") != "linux"
            or daemon.get("arch") not in ("amd64", "x86_64")
        ):
            raise ValueError(
                "funded CPU gang requires a Linux amd64 Docker daemon on every node"
            )
        platform = call(
            [
                "image",
                "inspect",
                "--format",
                '{"os":{{json .Os}},"arch":{{json .Architecture}}}',
                node["image"],
            ]
        )
        if (
            not isinstance(platform, dict)
            or platform.get("os") != "linux"
            or platform.get("arch") not in ("amd64", "x86_64")
        ):
            raise ValueError("funded CPU gang requires an installed Linux amd64 image")

    info = call(["inspect", "--format", "{{json .}}", node["container"]])
    if info["State"]["Running"] is not True:
        raise ValueError("installed CPU container is not running")
    resolved_image = call(
        ["image", "inspect", "--format", "{{json .Id}}", node["image"]]
    )
    if info["Image"] != resolved_image:
        raise ValueError("installed container differs from immutable image pin")
    report = call(
        [
            "exec",
            "-e",
            "PYTHONPATH=" + node["pythonpath"],
            node["container"],
            "python",
            "-B",
            "-c",
            PROBE,
        ]
    )
    after = call(["inspect", "--format", "{{json .}}", node["container"]])
    if (
        after["Id"] != info["Id"]
        or after["Image"] != info["Image"]
        or not after["State"]["Running"]
    ):
        raise ValueError("container changed during runtime probe")
    report["image"] = node["image"]
    report["resolved_image_id"] = resolved_image
    report["container_id"] = info["Id"]
    if funded:
        report["docker_daemon"] = daemon
        report["image_platform"] = platform
    return report


def preflight(config, *, funded=False):
    if config.get("version") != 1 or config.get("profile") != "linux-amd64-cpu-gloo-v1":
        raise ValueError("explicit supported deployment profile required")
    nodes = config["nodes"]
    if not isinstance(nodes, dict) or len(nodes) != 2:
        raise ValueError("this acceptance profile requires two distinct node IDs")
    image = config["image"]
    source = config["implementation_sha256"]
    if not isinstance(image, str) or not IMAGE_DIGEST_RE.fullmatch(
        image
    ) or not isinstance(source, str) or not re.fullmatch(r"[0-9a-f]{64}", source):
        raise ValueError("immutable image and source pins required")
    if len(
        {(n["host"], n.get("port", 22), n["container"]) for n in nodes.values()}
    ) != len(nodes):
        raise ValueError("duplicate physical endpoint/container")
    result = {}
    for name, node in nodes.items():
        if node["image"] != image:
            raise ValueError("mixed images are not admitted")
        result[name] = probe(node, funded=funded)
        validate_report(result[name], image, source)
    return {
        "status": "PASS_RUNTIME_COMPATIBILITY_ONLY",
        "profile": config["profile"],
        "measured_at": int(time.time()),
        "nodes": result,
        "scope": "operator SSH runtime inspection; not topology qualification, chain authorization, training or hardware attestation",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument(
        "--check-executor",
        action="store_true",
        help="check each local OCI daemon and installed image before funding",
    )
    p.add_argument("--gang-config", type=Path)
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    if bool(args.gang_config) != bool(args.output):
        p.error("--gang-config and --output are required together")
    if args.report.exists():
        p.error("report already exists; use a fresh evidence path")
    config = json.loads(args.config.read_text())
    check_executor = args.check_executor or args.gang_config is not None
    phase = "funded_executor_preflight" if check_executor else "runtime_preflight"
    try:
        result = preflight(config, funded=check_executor)
        if args.gang_config:
            gang = json.loads(args.gang_config.read_text())
            if set(gang["nodes"]) != set(config["nodes"]):
                raise ValueError("runtime probes must cover every funded gang node")
            validate_image_digest(gang.get("image"))
            if gang["image"].split("@")[-1] != config["image"].split("@")[-1]:
                raise ValueError("funded gang image differs from preflight image")
            if gang.get("native_development"):
                raise ValueError(
                    "two-host deployment cannot use loopback development runtime"
                )
            # Reuse all existing chain, mTLS, lease, topology and checkpoint fences.
            sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))
            from flchain_fl.compute_distributed import IslandTrainingPolicy

            phase = "policy_preflight"
            policy = IslandTrainingPolicy.parse(gang["policy"])
            policy.validate(nodes=len(config["nodes"]), now=int(time.time()))
            result["training"] = "NOT_STARTED"
            args.report.write_text(json.dumps(result, indent=2) + "\n")
            from flchain_fl.compute_distributed import run_distributed
            from flchain_fl.compute_gang_transport import configured_gang_transport

            phase = "funded_native_execution"
            transport, params, policy = configured_gang_transport(gang)
            result["result"] = run_distributed(
                params,
                Path(gang["input_cache_root"]),
                args.output,
                policy,
                transport=transport,
            )
            result["training"] = "COMPLETED_UNVERIFIED"
        args.report.write_text(json.dumps(result, indent=2) + "\n")
        print(result["status"])
    except Exception as exc:
        args.report.write_text(
            json.dumps(
                {
                    "status": "REJECTED",
                    "error_type": type(exc).__name__,
                    "error": str(exc)
                    if phase != "funded_native_execution"
                    else "native execution rejected; inspect private service logs",
                    "phase": phase,
                    "training": "NOT_ACCEPTED",
                },
                indent=2,
            )
            + "\n"
        )
        if phase == "funded_native_execution":
            raise SystemExit(
                "Native deployment rejected; see private service logs"
            ) from None
        raise


if __name__ == "__main__":
    main()

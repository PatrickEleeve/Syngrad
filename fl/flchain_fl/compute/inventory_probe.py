"""Local OS/device measurement; operator metadata is explicitly separate.

python -m flchain_fl.compute.inventory_probe --node node --island island \
  --provider ADDRESS --image sha256:... --policy policy --scope dataset
No GPU is advertised unless --gpu is requested and nvidia-smi succeeds.
This is a local observation, not remote hardware attestation.
"""

import argparse
import csv
from dataclasses import asdict
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time
from .inventory import NodeProfile


def probe_local_node(
    *,
    node_id,
    island_id,
    provider_id,
    region,
    trust_level,
    verification_policies,
    data_scopes,
    image_digests,
    trust_policies=("identified",),
    ttl=60,
    include_gpu=False,
    clock=time.time,
):
    cpus = (
        len(os.sched_getaffinity(0))
        if hasattr(os, "sched_getaffinity")
        else os.cpu_count()
    )
    if not cpus:
        raise RuntimeError("CPU count unavailable")
    memory_bytes = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    # A container cannot advertise host memory beyond its enforced cgroup limit.
    for name in (
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ):
        try:
            value = Path(name).read_text().strip()
            if value != "max":
                memory_bytes = min(memory_bytes, int(value))
        except (OSError, ValueError):
            pass
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota != "max":
            quota_cpus = int(quota) // int(period)
            if quota_cpus < 1:
                raise RuntimeError("CPU quota is below one whole schedulable CPU")
            cpus = min(cpus, quota_cpus)
    except (OSError, ValueError):
        pass
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(
        platform.machine(), platform.machine()
    )
    devices = []
    if include_gpu:
        nvidia_smi = (
            "/usr/bin/nvidia-smi"
            if Path("/usr/bin/nvidia-smi").is_file()
            else shutil.which("nvidia-smi")
        )
        if not nvidia_smi:
            raise RuntimeError("nvidia-smi executable not found")
        result = subprocess.run(
            [
                nvidia_smi,
                "--query-gpu=name,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        for row in csv.reader(io.StringIO(result.stdout)):
            if len(row) != 2 or not row[0].strip() or int(row[1]) <= 0:
                raise RuntimeError("unrecognized GPU measurement")
            devices.append((row[0].strip(), int(row[1])))
        if not devices or len(set(devices)) != 1:
            raise RuntimeError(
                "GPU inventory must be homogeneous; register heterogeneous devices separately"
            )
    measured = {
        "architecture": architecture,
        "cpus": cpus,
        "ram_mib": memory_bytes // (1024**2),
        "gpu_devices": devices,
        "measured_at": int(clock()),
        "source": "local-os-and-nvidia-smi" if include_gpu else "local-os",
    }
    evidence = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(measured, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    profile = NodeProfile(
        node_id,
        island_id,
        provider_id,
        architecture,
        cpus,
        measured["ram_mib"],
        len(devices),
        devices[0][0] if devices else "",
        devices[0][1] if devices else 0,
        region,
        trust_level,
        tuple(verification_policies),
        tuple(data_scopes),
        tuple(image_digests),
        measured["measured_at"],
        ttl,
        trust_policies=tuple(trust_policies),
        capability_source=measured["source"],
        measurement_evidence_hash=evidence,
    )
    return profile, {
        "measured": measured,
        "measurement_evidence_hash": evidence,
        "declared": {
            "region": region,
            "trust_level": trust_level,
            "trust_policies": list(trust_policies),
            "provider_id": provider_id,
            "island_id": island_id,
        },
        "topology": "unmeasured; multi-node tightly-coupled scheduling denied",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("node", "island", "provider", "image", "policy", "scope"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--region", default="local")
    parser.add_argument("--trust-level", type=int, default=0)
    parser.add_argument("--ttl", type=int, default=60)
    parser.add_argument("--gpu", action="store_true")
    args = parser.parse_args()
    profile, evidence = probe_local_node(
        node_id=args.node,
        island_id=args.island,
        provider_id=args.provider,
        region=args.region,
        trust_level=args.trust_level,
        verification_policies=(args.policy,),
        data_scopes=(args.scope,),
        image_digests=(args.image,),
        ttl=args.ttl,
        include_gpu=args.gpu,
    )
    print(
        json.dumps(
            {"profile": asdict(profile), "evidence": evidence}, indent=2, sort_keys=True
        )
    )


if __name__ == "__main__":
    main()

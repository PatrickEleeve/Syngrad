# Actual local OCI CPU Gloo acceptance — 2026-10-31

**Passed:** one non-root Docker container, one torchrun agent, two CPU Gloo ranks.
The output mount's private `.control/gang.sqlite` committed `complete` and was
reopened read-only by UID 65534. All selected checkpoint files were readable by
the host worker. The runtime retained `--network=none`, read-only root filesystem,
resource limits and the existing restricted OCI command.

The [sanitized JSON evidence](compute-oci-cpu-gloo-2026-10-31.json) records the
immutable local image digest, frozen source/dependency fingerprints, runtime,
rank completion and payload hashes. It contains no credentials, certificates,
capability tokens or private wallet data.

The first actual container run exposed TorchElastic choosing an unresolved
container hostname for bootstrap. The reviewed launchers now supply the approved
`--local_addr`; the rebuilt image passed without relaxing network isolation.

Reproduce from the frozen checkout:

```sh
python scripts/build_compute_cpu_image.py --push-local \
  --report /workspace/compute-cpu-build-final.json
python scripts/compute_oci_gang_smoke.py \
  --image localhost:5001/flchain-compute@sha256:7f927559697975b33f96d0c9c7788b5fb0c03e47c6b685232c2e609c073b27bf \
  --root /workspace/compute-oci-gang-final
```

Use the RepoDigest returned by the new build when reproducing; export timestamps
can change the image digest. The helper rejects external registry tags, verifies
source before/after the build and inside the image, uses hash-locked CPU wheels,
and mounts the public proxy CA only during the build. No external image was
published.

This is an explicit authorization fixture and model execution remains
`UNVERIFIED`, with payment authorization false. It does not establish a real
funded-chain run, physical multi-host qualification, GPU/CUDA/NCCL/FSDP support,
model correctness, or fleet performance.

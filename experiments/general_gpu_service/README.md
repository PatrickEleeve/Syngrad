# Two-host GPU deployment checks

Use two full Linux GPU hosts, distinct hardware UUIDs, an encrypted private
underlay and an immutable executor image. Keep the external deletion watchdog
active throughout deployment, execution and evidence collection.

Create the rank network on the Swarm manager with **all** isolation properties:

```sh
docker network create --driver overlay --internal --attachable \
  --opt encrypted --opt com.docker.network.driver.mtu=1280 \
  --subnet 10.99.0.0/24 flchain-gpu-island
docker network inspect flchain-gpu-island
```

Before funding, confirm `Internal: true`, `Attachable: true`, `Scope: swarm`,
`Driver: overlay`, the `encrypted` option, the actual IPAM subnet and matching
network IDs on both hosts. Qualify actual two-host connectivity. Pin this network
ID in the installed policy. The executor deliberately rejects a non-internal
network; do not weaken that check to compensate for a deployment error.

The service plan has two distinct identifiers: top-level `island_hash` is the
32-byte chain identifier; `policy.island_id` is the logical scheduler identifier.
The latter must match the funded JobSpec allowed islands and authorization binding.
Supply measured network metadata to each NodeProfile as well as the island policy.

Keep the controller owner file and all journals for `--resume`; first confirm the
previous controller is stopped. A live attempt lease must expire before another
attempt starts. Reserve enough time for both full executions and retry overhead,
bounded by the funded cutoff, island lifetime and external deletion deadline.
Do not extend an existing funded contract or edit payment/execution state to retry.

Serialize transactions sharing a development account nonce. Preserve finalized
refund/payment evidence before releasing hosts. Same-account concurrent smoke
cases can otherwise collide even when their jobs and databases are separate.

The GPU image installs locked wheels into an isolated venv layered over the
pinned CUDA/PyTorch runtime; no source compilation on the operator's Mac is needed.
See [acceptance evidence](../../docs/GENERAL_TWO_HOST_GPU_CANDIDATE.md) for the
actual tested boundary.

On Toolkit 1.17.x hosts, long-lived GPU control containers can lose NVML access
following a systemd reload while host `nvidia-smi` still works. Check GPU access
inside every agent before releasing readiness. For the trusted control containers
on a single-GPU host, explicitly requesting the selected GPU device and NVIDIA
control device nodes is a documented mitigation. Derive device nodes from the
measured host allocation; do not blindly expose all devices on multi-GPU hosts.
This does not authorize changing the untrusted executor's exclusive UUID lease.
See [NVIDIA troubleshooting](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/1.17.8/troubleshooting.html#containers-losing-access-to-gpus-with-error-failed-to-initialize-nvml-unknown-error).

Keep a minimal, non-GPU anchor attached to the overlay on each host for the
campaign lifetime. In this acceptance environment, the worker's local overlay
instance disappeared after its final preflight endpoint exited, causing the
executor's mandatory pre-create network inspection to fail. Anchors need no
credentials, host mounts or Docker socket; remove them with the owned campaign.

The development smoke driver exposes `--lease-seconds` (default 1200) and
`--submit-blocks` (default 300) for newly funded cases. Set these using observed
chain block timing and the external shutdown deadline, including finality and
refund recovery time. `--max-seconds` only bounds the driver process. Resume
preserves the original contract deadlines; none of these options relax numerical
verification or change existing funded terms.

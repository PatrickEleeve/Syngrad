# Two-host CPU deployment preflight

The current CPU image and preflight require Torch 2.13.0+cpu. Repeat the
two-host acceptance on this version before deployment.

The previously accepted functional profile is **Linux x86-64, Python 3.12.16, Torch 2.10.0+cpu,
NumPy 2.3.5, Gloo/TCP**, with the same immutable image and implementation on both
nodes. On an ARM Mac, a Linux amd64 container running under Docker Desktop
emulation can pass the runtime-only probe. A funded OCI job also requires the
Docker daemon that will launch the rank to report Linux amd64. For example, an
x86-64 Linux guest on the Mac can supply a matching daemon. Measure cold start,
training and checkpoint delivery on that guest before reserving a short job.

`compute_gang_preflight.py` inspects installed containers over pinned SSH before
optionally calling the existing funded `configured_gang_transport` and
`run_distributed`. It does not install software, start containers, fund jobs,
change networks, or relax training tolerances. Missing or mismatched runtime
fields are rejected. Container identity is checked before and after probing.

## Operator preparation

1. Install the same reviewed Linux amd64 CPU image on both nodes. Record its
   immutable Docker image digest and the SHA-256 of concatenated installed
   `compute_distributed.py` and `pretraining.py` bytes. Do not use a mutable tag
   as the admission identity. Keep source mounts read-only when using them.
2. Set `GLOO_DEVICE_TRANSPORT=TCP`, `ATEN_CPU_CAPABILITY=default`,
   `MKL_CBWR=COMPATIBLE`, and `OMP_NUM_THREADS=MKL_NUM_THREADS=OPENBLAS_NUM_THREADS=1`
   in the installed runtime. These are a complete, tested numeric profile;
   individual switches have not been separately calibrated.
3. Install SSH host keys in a dedicated known-hosts file. SSH hosts, containers,
   Docker executable paths and Python paths are local operator configuration,
   never funded workload parameters. The SSH identity necessarily has Docker
   access; protect it as an administrative credential.
4. Prepare the original version-2 gang configuration: pinned development or
   approved chain genesis/runtime, finalized funded contract, PostgreSQL fencing,
   reviewed private-island Docker network, two distinct mTLS node endpoints and
   certificate pins, installed descriptor and bounded checkpoint delivery.
   Use the existing agent entry point:
   `python -m flchain_fl.compute_gang_transport serve --config agent.json`.
5. Measure the actual data-plane topology. The legacy gang performance profile
   requires RTT <= 5 ms and bandwidth >= 1000 Mbps; it is not an FL requirement.
   For DDP, an operator-owned `communication_budget` can instead qualify the
   exact workload against measured throughput, latency, execution timeout and
   lease. See [training modes](FEDERATED_MODES.md). Attach the evidence hash and freshness window to
   the operator policy. A successful TCP connection or runtime probe does not
   qualify that network. WireGuard namespace sharing from an experiment is not
   automatically a reviewed Docker bridge/overlay for the native OCI agents.

The controller's environment still needs the existing Python/compute dependencies
and private DSN selected by `control_dsn_env`. Credentials are not embedded in the
preflight report. Source/image hashes identify operator-selected software, not
remote hardware attestation or resistance to a dishonest host administrator.

For a CPU/Gloo DDP job, `distributed.timeout_seconds` bounds the full execution.
An optional `distributed.collective_timeout_seconds` sets a shorter rendezvous
and process-group wait. For example, a new job may specify 180 seconds for the
whole run and 60 seconds for communication. Both values enter the funded
workload manifest and any workload-specific communication budget. Include cold
process startup when estimating `compute_seconds` and leave time for collecting
the checkpoint within the lease.

## Configuration

Use a local JSON file with this structure. Replace every placeholder with a
reviewed installed value; both image fields on the nodes must equal the top-level
image reference. Published OCI manifest digests are resolved to installed image IDs
and compared to the running container; a mutable container tag cannot override the pin.
A local `sha256:...` image ID is also supported for inspection, but it must not be
confused with a different published manifest digest when funding a gang. Node names must match the funded gang configuration exactly.

```json
{
  "version": 1,
  "profile": "linux-amd64-cpu-gloo-v1",
  "image": "registry.example/cpu@sha256:<64 lowercase hex>",
  "implementation_sha256": "<64 lowercase hex>",
  "nodes": {
    "node-a": {
      "host": "operator@node-a",
      "port": 22,
      "known_hosts": "/operator/private/known_hosts",
      "docker": "/usr/bin/docker",
      "container": "installed-cpu-runtime",
      "image": "registry.example/cpu@sha256:<same 64 lowercase hex>",
      "pythonpath": "/opt/flchain"
    },
    "node-b": {
      "host": "operator@node-b",
      "port": 22,
      "known_hosts": "/operator/private/known_hosts",
      "docker": "/usr/bin/docker",
      "container": "installed-cpu-runtime",
      "image": "registry.example/cpu@sha256:<same 64 lowercase hex>",
      "pythonpath": "/opt/flchain"
    }
  }
}
```

Probe only, using a fresh report filename:

```bash
python scripts/compute_gang_preflight.py --config runtime.json --report runtime-report.json
```

`PASS_RUNTIME_COMPATIBILITY_ONLY` explicitly says nothing about training,
settlement, network qualification or node honesty. Probe containers must represent
the installed image used by the funded gang. The existing agents independently
recheck their descriptors, chain authorization, resource assignments and fences;
preflight does not replace these checks.

Before funding, run the local daemon and image checks on every node:

```bash
python scripts/compute_gang_preflight.py --config runtime.json \
  --check-executor --report executor-report.json
```

Run through the guarded native deployment entry point:

```bash
python scripts/compute_gang_preflight.py --config runtime.json \
  --report deployment-report.json --gang-config controller.json --output output-new
```

For funded execution, the wrapper contacts the same local Docker socket used by
the rank executor and checks the daemon and pinned image platforms on each node
before constructing the funded transport. The report records both platforms.
The wrapper rejects incomplete node coverage, an image mismatch, native loopback
mode and an unqualified/expired topology before calling the existing transport.
The original all-node supervision, authenticated bounded checkpoint collection,
strict replica checks and atomic finalization remain in `run_distributed`.
A completed training artifact remains UNVERIFIED until its independent verification
and receipt/settlement path completes. Unknown/infrastructure failures are not
proof of worker computation fraud.

## Recorded acceptance boundary (2026-11-02)

Two real physical hosts passed normal, reverse and delayed starts, checkpoint
transfer, process failure, network interruption and recovery with bitwise-equal
complete training state under the fixed profile. Those executions used a controlled
SSH harness and are not native funded mTLS gang deployment certification.

The new preflight passed on both installed Linux containers. The measured encrypted
TCP path reached 761/806 Mbps with maximum sampled RTT 4.13 ms; it **failed** the
unchanged default 1000 Mbps island requirement. The guarded native entry point
rejected that measured policy before creating output or starting training.
That archived run remains rejected under its selected performance profile.
A newly admitted workload-budget profile is a separate execution, not a rewrite
of that result. Native funded two-host gang deployment still needs reviewed
network topology and its own end-to-end acceptance; successful budget admission
is not production readiness. The separate real CPU worker/control restart and
settlement experiments are not a substitute for this gang deployment check.

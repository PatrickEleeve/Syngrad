# Remote compute development

The remote execution path connects a coordinator to identified Linux workers
through mutually authenticated HTTPS. Workers pull assignments, so a WSL2
worker does not require inbound SSH or port forwarding. Tailscale can carry
this HTTPS traffic; its presence does not replace certificate authentication.
Development and tests do not connect to the operator's personal machines.

## Implemented workload scope

| Workload | Implementation and evidence |
| --- | --- |
| CPU batch | Pinned OCI integer batch adapter; independent full recomputation can determine PASS/FAIL. |
| Small language-model pretraining | Randomly initialized byte-level Transformer; CPU/CUDA selection, safe checkpoints, exact configuration/data binding and resume. Real CPU train/resume/inference tests; no real GPU acceptance claimed. |
| Language-model inference | Load the matching checkpoint with weights-only loading and bounded generation; output is execution evidence, not an independent correctness proof. |
| Operator extensions | Register an immutable descriptor for an installed pinned image, fixed argv/environment and parameter schema. Jobs cannot import arbitrary Python, replace a registered adapter or choose new executable commands. |

CUDA must be explicitly requested and available; it never silently falls back
to CPU. The executor binds named UUIDs to measured devices and uses Docker's
NVIDIA runtime. Native image/host architecture must match; ARM64 coordinator
and x86-64 worker images are distinct deployments. Apple GPU/MPS execution and
multi-node DDP/FSDP are not implemented by this path.

Device leases are exclusive among managed executions sharing the same canonical
host workspace and its durable GPU ledger. GPU worker configurations explicitly
name `host_workspace_root`; per-worker journals may live in private subdirectories.
All workers on that GPU host must share the host root. The ledger is not a global lock against unrelated
applications or a hardware VRAM quota. A device is reusable only after confirmed
container termination; an independent deadline reaper is still required.

## Install and images

The coordinator/worker Python process uses the project with `compute,substrate`
extras. Model tests and local training additionally require the `torch` extra.
The workload image is separate from the service that holds keys and network
credentials. `docker/Dockerfile.compute` builds a non-root image from a pinned
multi-architecture Python base. Its default CPU batch image needs no Torch:

```sh
docker build -f docker/Dockerfile.compute -t YOUR_REGISTRY/flchain-compute:cpu .
```

Build the reviewed Torch CPU image with the exact version and wheel-hash lock:

```sh
python scripts/build_compute_cpu_image.py --push-local \
  --report /workspace/compute-cpu-build.json
```

The helper permits only the loopback registry at `localhost:5001` (or
`127.0.0.1:5001`), preserves Docker credentials/proxy defaults, mounts the public
combined CA only during the dependency-installing build step, verifies the image
source tree against the frozen checkout, and probes PyTorch CPU/Gloo plus NumPy.
It never publishes externally or requests GPU devices. Configure the returned
**RepoDigest**, not the mutable tag, in the trusted workload registry. Source
changes during the build cause a failure before publication; repeat after the
source is frozen.

For direct operator builds, `INSTALL_TORCH=1` uses
`docker/requirements.compute-cpu.lock` with `pip --require-hashes`:

```sh
docker build -f docker/Dockerfile.compute --build-arg INSTALL_TORCH=1 \
  --secret id=build_ca,src=/etc/ssl/certs/ca-certificates.crt \
  -t localhost:5001/flchain-compute:torch-cpu .
```

Regenerate the CPU lock from its committed input file and PyPI for support packages and the PyTorch CPU wheel page for Torch:

```sh
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt uv pip compile \
  docker/requirements.compute-cpu.in --python-version 3.11 \
  --python-platform x86_64-unknown-linux-gnu --generate-hashes \
  --only-binary :all: --find-links https://download.pytorch.org/whl/cpu/torch/ \
  --output-file docker/requirements.compute-cpu.lock
```

The pinned base image, locked wheels and source fingerprint make dependency and
source selection reproducible; this is not a claim of bit-identical OCI export
timestamps.

A CUDA image requires a separate reviewed hash-locked requirements file supplied
through `TORCH_REQUIREMENTS_FILE`, a compatible NVIDIA host driver and NVIDIA
Container Toolkit. Switching only the index URL does not turn the CPU lock into
a CUDA build. No CUDA image or GPU hardware acceptance is established by the
CPU build commands above. Managed builds can select a combined public CA bundle
with `--secret id=build_ca,src=/path/to/ca-bundle.pem`; TLS verification stays
enabled. No build credentials or proxy CA are copied into the workload image.

## Local development certificates

Generate separate server and worker identities without changing any host service:

```sh
python -m flchain_fl.compute_cluster_pki --output /private/compute-pki \
  --server-host coordinator.example.internal --server-host 127.0.0.1 \
  --worker gpu-worker --worker cpu-worker
```

The output directory must not already exist. Private keys are mode 0600;
certificates expire after 30 days by default. Keep `ca/key.pem` offline on the
issuing machine. Each endpoint receives only its own directory, containing its
key/certificate and the public CA certificate. `identities.json` contains public
certificate fingerprints for coordinator allowlisting. It contains no private
keys. Use a reviewed organizational PKI for production rotation and revocation.

## Authorization and immutable inputs

The worker starts with
`python -m flchain_fl.compute_remote_worker --config /private/worker.json`.
It uses an operator-pinned coordinator origin, certificate, artifact origins,
genesis/runtime version, provider account and immutable funded contracts file.
Use `--once` for one bounded reconciliation pass. The independent executor
deadline reaper must use the same host workspace as the Docker backend.
The concrete coordinator composition and exact configuration are documented in
[COMPUTE_REMOTE_COORDINATOR.md](COMPUTE_REMOTE_COORDINATOR.md).

Fund the canonical workload manifest before dispatch. Its content contains the
installed descriptor digest, exact parameters, and every dataset/checkpoint
artifact hash. The existing JobSpec v1 and quote commit the input manifest;
this extension does not silently change old JobSpec serialization or hashes.
A detached JSON parameter change cannot authorize a different model or dataset.

Workers independently read finalized chain state, check the configured network,
provider identity, accepted quote, available collateral, resources and execution
cutoff. A coordinator-supplied `finalized` flag is not authority. Remote leases
bind coordinator epoch, attempt and reservation generation; heartbeats cannot
extend their fixed deadline. The journal persists assignments, output bytes and
result delivery before acknowledgements. An uncertain RPC response permits exact
replay, not a new result or an increased payment.

Artifact grants bind the TLS certificate, tenant, principal, job, unit,
reservation generation, attempt, exact manifest, action, size and expiration.
Workers accept only operator-configured HTTPS artifact origins; redirects and
untrusted URL fetching are not allowed. The current adapter caps each artifact
at 64 MiB and the remote JSON output bundle at a smaller bounded size. Large
checkpoint sharding/streaming needs further work. A grant's expiry does not
release an artifact's payment/challenge retention obligations. Issued grants
remain valid until their expiry; transport access is not payment authority.

Remote results are unsigned execution evidence. The coordinator must publish the
single authoritative output under the current fence, independently verify it,
then request a receipt. Training/inference without an approved independent
verifier remain INCONCLUSIVE. The durable receipt signer commits one immutable
intent per reservation before signing; every process using a provider key must
share its journal (or use one provider signing authority). Exact retries return
the persisted signature, and a conflicting payload is refused. Its adapter signs
compute receipts only; beneficiary and relayer transaction signers stay separate.

## Validation boundary

Recorded validation for this extension:

- Full Python regression with PostgreSQL, real Docker CPU recovery and the
  actual HTTPS/OCI remote smoke enabled: **2,056 passed, 20 skipped, 5 warnings**.
- After a final coordinator CLI configuration-binding correction, all
  **10 coordinator composition tests passed**, including its new CLI lifecycle
  regression and isolated PostgreSQL fencing. These tests overlap the full suite;
  their counts must not be added.
- Ruff undefined/unused-name checks, protocol manifest, generated documentation
  checks and `git diff --check` passed. Production-spec structure passed with
  the repository's existing seed-calibration exception.
- Actual CUDA hardware validation was not run: this execution environment has
  no measured NVIDIA device. The added GPU tests verify command construction,
  allocation, process races and recovery in software; the real-device test skips.

The full command uses the same legacy suite exclusions documented in
`COMPUTE_VALIDATION.md` (`test_e2e.py` and `test_ipfs_client.py`). The remote
extension does not change native runtime code; the earlier native test evidence
is separate from this Python/transport verification.

The test suite exercises actual localhost mutual TLS and artifact transfer,
restart/replay, stale leases, scoped identity isolation, Docker resource fencing,
and real CPU model execution. These checks do not establish actual Mac/WSL2
connectivity, physical GPU execution, multi-host fault isolation or universal
model correctness. The earlier native settlement evidence remains in
[COMPUTE_VALIDATION.md](COMPUTE_VALIDATION.md); remote execution transport does
not itself replace those settlement or verification rules.

The retained [remote smoke report](evidence/compute-remote-smoke.json) records
actual HTTPS services, scoped transfer and a non-root Docker CPU workload. A
socket was closed after committing the result; reopening the worker and queue
recovered the acknowledgement with exactly one container and one result outbox
event. Independent full recomputation confirmed sum 121 across six inputs.
This report explicitly uses fixture chain authorization, records zero chain
transactions and does not authorize payment. Reopened objects in this smoke
are not an operating-system process crash.

Reproduce with an already installed reviewed image (no implicit image download):

```sh
python scripts/compute_remote_smoke.py --image YOUR_REGISTRY/flchain-compute@sha256:YOUR_DIGEST \
  --root /private/remote-smoke-run
```

For the full Python suite, set the private `COMPUTE_TEST_POSTGRES_DSN`, enable
`FLCHAIN_LIVE_DOCKER=1`, and set `FLCHAIN_COMPUTE_REMOTE_SMOKE_IMAGE` to that pinned
image. The actual GPU test remains opt-in and requires a real measured NVIDIA
device plus a compatible already-installed CUDA image. Software GPU tests are
not hardware acceptance.

# General CPU model service acceptance

This opt-in path uses the configured service, not the private development receipt
adapter. Qualification is bounded to Linux amd64 CPU and one/two local ranks.
Do not admit arbitrary models or generic GPU/FSDP profiles from this result.

## Image

Build a digest-pinned torch 2.13.0 CPU base using `docker/Dockerfile.compute` and
its existing CPU dependency lock. On Linux amd64 Python 3.12, stage binary wheels:

```sh
python -m pip download --only-binary=:all: --require-hashes \
  -r docker/requirements.general-cpu.lock --dest wheels
docker build --network none -f docker/Dockerfile.general-compute \
  --build-arg BASE_IMAGE=REGISTRY/compute@sha256:REVIEWED_DIGEST \
  -t REGISTRY/general:reviewed .
```

Push to the operator's registry, record the resulting repository digest, and use
that digest on both worker and coordinator. No submitted image tags or online
model downloads are allowed. Build and run on Linux; no Mac Rust build is needed.

## Installed profile and configuration

Both configurations require the same `general_profiles` list. A profile contains
exactly `id`, `spec`, `cpus`, `memory_mib`, `seconds`, `max_bytes`. `spec` is the
existing complete general-model specification, including all model file hashes,
token hash, optimizer parameters, seed and topology. A manifest submits only
`workload` and the canonical profile digest. Its funded input map must match the
installed files exactly. Use `model/<filename>` and `tokens.npy` and v2 delivery.

The coordinator additionally requires a dedicated `general_reference_workspace`.
Its actual Linux Docker backend runs a fresh same-image verifier with no network,
non-root user, readonly root and resource limits. The worker must advertise
`general-lm-cpu-full-replay-v1`, the pinned image, tenant scope, exact CPU/RAM and
amd64 architecture. Verifier/arbitrator capacity and finalized funding remain
mandatory. Each coordinator/attempt/resource TTL must be at least
`2 * seconds + 120`; this does not extend any original funded cutoff.

## Real service campaign

Start an isolated prebuilt Development node and PostgreSQL with bounded stop
watchdogs. Supply the database DSN through `GENERAL_SERVICE_DSN`; do not commit
private DSNs, CA keys or runtime configurations. With the reviewed image present:

```sh
python scripts/general_lm_service_smoke.py --allow-dev-keys \
  --url ws://127.0.0.1:29947 --root /ABSOLUTE/NEW/CASE \
  --image REGISTRY/general@sha256:REVIEWED_DIGEST --model gpt2
```

Repeat with `--model llama` and a new case directory after the first service has
closed. Ports are checked before funding. For a restart after configuration
publication, use `--resume` with the original root and image; it reuses the saved
job, contract and PostgreSQL schema. `--remote-port` and `--artifact-port` can
move the service endpoints without replacing the funded workload. Ports 31447/31448 are isolated loopback mTLS endpoints. The campaign uses
real PostgreSQL schemas, pinned-client mTLS, scoped artifact transfer, OCI worker
execution, independent OCI replay, durable sr25519 signatures and finalized
receipt/verification/claim/refund transactions. It rejects a valid but unpinned
client certificate, a missing client certificate and a duplicate beneficiary
claim. Check `result.json` and the ledger; a running process is not PASS.

On failure, retain logs and funded job identifiers. Cancel/refund through ordinary
chain calls; Reserved funds remain locked until the real submission deadline.
Never delete a chain with unresolved experiment liabilities or fake terminal
control state. Preserve public evidence and hashes, then stop owned services.
Do not upload private runtime directories. A timeout or partial stage is
INCONCLUSIVE, not a completed service acceptance.

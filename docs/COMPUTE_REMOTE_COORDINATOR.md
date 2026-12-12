# Concrete private coordinator

Run `python -m flchain_fl.compute_service_remote --config coordinator.json`.
`--once` runs one durable WorkerLoop pass while the two mTLS servers are live.
The coordinator needs no Docker daemon. Remote workers run the separately
configured OCI backend and independently read the finalized chain.

The factory `configured_remote_port(config)` returns `(control, port)`. It builds
PostgreSQL control/inventory/admission, a persistent RemoteTaskQueue, scoped
artifact and worker mTLS servers, immutable WorkloadManifest dispatch, the
bundle-aware verifier, and provider receipt journals. Config cannot import Python
or supply remote argv. `remote_bind`/`artifact_bind` are private listener addresses;
`artifact_url` is the HTTPS origin workers can reach and pin locally.

Required config shape (replace the public examples with actual adopted values):

```json
{
  "version": 1,
  "deployment": "controlled-network",
  "rpc_url": "wss://chain.internal.example",
  "genesis_hash": "0x<64 lowercase hex>",
  "expected_spec_version": 51,
  "dsn_env": "FLCHAIN_COMPUTE_DSN",
  "contracts_file": "/etc/flchain/contracts.json",
  "registry_image": "registry.internal/flchain-compute@sha256:<actual built digest>",
  "device": "cpu",
  "workspace_root": "/var/lib/flchain/coordinator",
  "artifact_root": "/var/lib/flchain/artifacts",
  "queue_db": "/var/lib/flchain/coordinator/remote-queue.sqlite",
  "signer_journal_root": "/var/lib/flchain/provider-signing",
  "grant_secret_file": "/etc/flchain/grant-secret.bin",
  "artifact_url": "https://artifacts.internal.example:9444",
  "remote_bind": ["10.0.0.10", 9443],
  "artifact_bind": ["10.0.0.10", 9444],
  "tls": {
    "cert_file": "/etc/flchain/coordinator.crt",
    "key_file": "/etc/flchain/coordinator.key",
    "ca_file": "/etc/flchain/cluster-ca.crt"
  },
  "provider_keys": {"unit": {"uri_env": "FLCHAIN_PROVIDER_URI"}},
  "beneficiary_keys": {"unit": {"uri_env": "FLCHAIN_BENEFICIARY_URI"}},
  "relayer_key": {"uri_env": "FLCHAIN_RELAYER_URI"},
  "verifier_key": {"uri_env": "FLCHAIN_VERIFIER_URI"},
  "service_capacity": [],
  "unit_workers": {"unit": "worker-one"},
  "workers": {
    "worker-one": {
      "tls_sha256": "<64 lowercase certificate DER SHA256>",
      "gpu_devices": [],
      "gpu_model": "",
      "profile": {
        "node_id": "worker-one",
        "island_id": "island-one",
        "provider_id": "0x<registered provider AccountId32>",
        "architecture": "amd64",
        "cpus": 4,
        "ram_mib": 8192,
        "gpu_count": 0,
        "gpu_model": "",
        "gpu_memory_mib": 0,
        "region": "private",
        "trust_level": 1,
        "verification_policies": ["cpu-batch-full-v1"],
        "data_scopes": ["tenant-one"],
        "image_digests": ["sha256:<same image digest>"],
        "measured_at": 1793400000,
        "measurement_ttl": 600
      }
    }
  },
  "coordinator_ttl": 60,
  "attempt_ttl": 30,
  "resource_lease_seconds": 120,
  "client_request_id": "adopted-request-one"
}
```

`contracts_file` contains `{"job": <existing JobSpec v1>, "bindings": [...]}`.
Bindings use the existing `AuthorizationBinding` fields: local unit ID, chain
unit ID, generation, quote/input-manifest commitments, island IDs and conservative
Unix submit cutoff. The funded WorkloadManifest artifact is the binding's input
manifest and is included in JobSpec.inputs before funding. Its referenced
artifacts must already be published to artifact_root with the correct tenant,
worker/verifier readers and retention. The dispatcher generates config.json from
committed manifest params; worker endpoints carry only scoped references.

`service_capacity` contains actual `ServiceCapacity` records for enrolled,
bonded verifier/arbitrator accounts; an empty list admits nothing unless suitable
capacity was already registered. Profile measurements are operator-supplied
observations, not hardware attestation. Static profiles expire: provide a fresh
measured config rather than silently extending measurement TTL. Each configured
worker must be the actual node selected by durable inventory; use disjoint
admitted slices/islands and real GPU UUID assignments. GPU host-level exclusivity
is also enforced by the worker backend; logical profiles are not hard VRAM quotas.

TTLs must be positive integers, attempt_ttl <= coordinator_ttl, and resource lease
>= attempt TTL. Defaults are 60/30/120 seconds. Set larger explicit values for
bounded training jobs; chain cutoff, finality freshness, admission/service and
inventory expiry still take precedence. Polling renews only the currently live
owner/epoch, never a stale epoch, and does not extend the execution attempt.

Keep the random issuer secret at least 32 bytes in a private ordinary mode0600
file and preserve it across restarts. Pin each worker's actual certificate DER
SHA256, one distinct certificate per identity, and configure the worker's
coordinator/artifact CA and HTTPS origins. The CLI starts both mTLS listeners;
firewall them to the private cluster. Key environment variables name actual
operator secrets; config contains selectors, never seed material. For explicit
local development only, deployment=`local-dev`, allow_dev_keys=true permits
`{"dev_uri":"//Alice"}` selectors when RPC confirms a Development chain.

Every use of a provider key must share its stable provider-signing journal.
Journals are keyed by public key, never job/attempt/epoch. Do not run copies of the
same provider key with unrelated journals on other coordinators. Receipt-only
journal adapters reject extrinsics; raw beneficiary/relayer keys remain separate.
The signing callback checks committed output CAS, independent acceptance, exact
current finalized terms, policy/evidence and fresh authorization before signing.
The durable intent commits before signing, and returned signatures replay exactly.
A private key copy outside this service can bypass the journal; it is not a
cryptographic prevention of owner equivocation.

The general integer acceptance policy is `cpu-batch-v1` with
`cpu-batch-full-v1`: the verifier reads bound inputs and checks complete integer
reexecution. The new opt-in `byte-lm-train-v1` / `byte-lm-13m-replay-v1` pair
supports only the exact fixture in
[`byte-lm-13m-train.json`](../fl/examples/compute-workloads/byte-lm-13m-train.json).
Install PyTorch 2.13.0 on the verifier and provision its bounded CPU replay child
(8 GiB virtual address limit, 120 seconds). Fund v2 delivery with
`{"version":2,"max_total_bytes":134217728,"shard_bytes":8388608}` for its
~103.5 MB checkpoint. All model/optimizer tensors are compared to complete CPU
reexecution; numerical disagreement abstains. See
[ADR0070](adr/0070-fixed-byte-lm-training-replay.md) for exact limits and unvalidated
CUDA/hardware boundaries. Unknown policies and other byteLM configurations remain INCONCLUSIVE,
even when artifacts and checkpoints are well formed. They execute remotely and
publish artifacts, but cannot produce paid acceptance without a separately
reviewed task-specific verifier. No remote result or worker ACK authorizes
payment. Finalized chain settlement remains authoritative.

For preserved CUDA output, explicitly fund `byte-lm-13m-cuda-replay-v2` and add
this **operator-side service configuration**, never JobSpec/worker parameters:

```json
{
  "coordinator_ttl": 600,
  "resource_lease_seconds": 600,
  "cuda_reference": {
    "python": "/absolute/reviewed-cuda-venv/bin/python",
    "gpu_uuid": "GPU-9fd26de2-4395-06e2-79ad-5617aba4597c",
    "workspace_root": "/absolute/shared-host-executor-root"
  }
}
```

Use the same canonical workspace root as every managed Docker GPU executor.
The comparison service runs CPU-only PyTorch 2.13.0; the installed reference
interpreter must provide PyTorch 2.10.0+cu128, CUDA 12.8 and the selected sm86 GPU.
No submitted checkpoint enters the GPU process. The existing bounded CPU decoder
compares all tensors after the independent GPU process exits. v2 requires both
configured leases at least 600 seconds; fund additional transfer/deadline headroom.
This is an additive policy, with no automatic CPU fallback or tolerance change.
See [ADR0071](adr/0071-cuda-reference-replay.md) and the
[acceptance runbook](COMPUTE_TRAINING_REPLAY_ACCEPTANCE.md).

To inspect the fixed training evidence locally before deployment, use the
installed verifier (this command neither signs nor settles):

```bash
python -m flchain_fl.compute_training_verifier \
  /path/to/config.json /path/to/inputs /path/to/outputs
```

Inputs must contain the bound `train.txt`; outputs must contain `result.json`
and `checkpoint.pt`. Keep the original CUDA config unchanged when verifying a
CUDA artifact. A PASS only means this fixed result-equivalence policy passed;
it does not establish GPU provenance or complete experiment A acceptance.

Budget the coordinator lease for both verification and the signing-time replay,
plus artifact transfer. The default 60-second lease is not a worst-case budget
for two 120-second verifier calls; for the controlled experiment provision, for
example, `coordinator_ttl: 600`, with `attempt_ttl <= coordinator_ttl`, and fund
adequate submission deadlines. This does not extend existing contract deadlines
or weaken generation/finality checks. A lease/deadline expiry still fails closed.

Tests use a real CPU child process, RemoteWorker, durable queue, HMAC scoped
artifact grants, output CAS, verifier and signing journal with an explicit chain
fixture. A separate test reads an actual isolated PostgreSQL schema via
PostgreSQLFenceReader. This does not establish real chain/GPU production fleet
acceptance or network reliability.

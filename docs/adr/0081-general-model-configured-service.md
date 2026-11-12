# ADR0081: Operator-pinned general CPU models in the configured service

Status: implemented; bounded CPU configured-service acceptance passed. See
[the evidence report](../evidence/general-model-service-2026-11-12/README.md).
This is not mainnet or arbitrary-model production certification.

## Decision

Install explicit `general_profiles` on both the configured coordinator and worker.
Each profile binds an offline safetensors/config bundle, token hash, exact training
specification, CPU/RAM/time/byte budgets and a named workload. The descriptor also
binds the digest-pinned OCI image and `general-lm-cpu-full-replay-v1` policy. No
submitted Python, model hub lookup, wildcard model, custom argv or GPU admission.
An absent profile remains rejected. Historical built-in descriptor fields and
hashes are unchanged.

The first qualified scope is Linux amd64 CPU, one or two local ranks, unchanged
same-runtime full replay and at most 256 MiB of evidence. Input and output limits
are enforced separately. This is not arbitrary large-model or multi-host DDP
qualification. GPU/FSDP profiles must await separate actual qualification.

## Service path

Funded immutable manifest and finalized authorization -> inventory and designated
verifier/arbitrator capacity admission -> pinned-client mTLS worker lease ->
scoped HTTPS artifact grants -> existing DockerOCIBackend -> final rank-local
checkpoint-v2 transport -> independent same-image OCI replay -> durable accepted
observation -> existing sr25519 signer journal -> receipt delivery and finalized
verification -> challenge window -> one beneficiary claim and customer refund.

The reference runs with the existing no-network/non-root/readonly-root OCI
confinement and resource journal. It receives pinned initial inputs and candidate
artifacts, never credentials or worker-selected code. It compares model,
optimizer, RNG, cursor and loss using the unchanged comparison rules. Single-host torchrun rendezvous is pinned
to loopback so no-network OCI does not depend on container DNS. Unknown,
timeout, missing files, mismatched runtime and incomplete training abstain.
Training and diagnostic CLI output alone never confer settlement rights.

The descriptor requires bounded v2 delivery; only the final `checkpoint.json`,
result/rank manifests and final snapshot files are delivered. Intermediate states
and operational logs remain outside the payable artifact. Recovery reaps only
expired container names in the dedicated reference workspace journal and retains
an unconfirmed stop for retry. Service leases must cover training, full replay
and settlement reserve; a worker lease never extends the funded cutoff.

## Validation and compatibility

`scripts/general_lm_service_smoke.py` uses an existing loopback Development node,
real PostgreSQL, configured service/worker entry points, mTLS endpoints and actual
OCI execution. Public dev keys require explicit opt-in. Evidence must record
finalized transaction outcomes and conserved ledgers, including duplicate-claim
rejection and refund. A successful smoke is service-path development acceptance,
not mainnet security certification or public-network deployment.

No runtime/storage/receipt encoding/domain/FL protocol or snapshot migration.
Fixed 13M CUDA baseline and all replay tolerances remain unchanged. Existing
private development receipt adapter remains separate. Rejected alternatives:
host-only execution labeled OCI, mocked authorization labeled settlement, or
relaxed numerical tolerances to accept a mismatched runtime.

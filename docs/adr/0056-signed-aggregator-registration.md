# ADR 0056: Signed worker registration at the aggregator

## Status

**Implemented (2026-10-27).** Aggregator gRPC only: adds
`WorkerRegisterRequest.registration_signature` (field 6). No chain, SCALE,
receipt or `FL_PROTOCOL_VERSION` change (see below).

## Problem

Every worker of a deployment holds the same `AGGREGATOR_AUTH_TOKEN`, so the
token is not participant identity (THREAT_MODEL). `Register` trusted the
caller's `worker_id` and `chain_pubkey`, and the first registration of a
`worker_id` in an epoch won. A token holder could register `worker-7` under
its own key before Alice; Alice's registration then failed with
"chain_pubkey changed" and her `proof_worker` no longer matched, so she lost
the epoch. An empty slot pubkey could also be filled by whoever called next.
The chain still rejects forged commitments, so the impact is targeted denial
of service, repeatable every epoch.

## Decision

* A 32-byte `chain_pubkey` must carry an sr25519 `registration_signature`
  over `worker_registration_digest`: domain
  `FLCHAIN-AGGREGATOR-WORKER-REGISTRATION-V1\0`, epoch, length-prefixed
  `worker_id` and `chain_pubkey`, and the optional declared shard. It is
  checked with `_verify_sr25519_binding` before any state changes.
* Other non-empty identities are rejected unless they equal the
  `worker_id` bytes (the in-memory backend's identity).
* When payload commitments are required (production) an empty or
  worker_id-derived identity is rejected, so every production slot is bound
  to a proven account key.
* A `worker_id` stays bound to its identity in every retained epoch; a
  different identity, or filling an empty slot later, is `PERMISSION_DENIED`.
* `AggregatorClient.register_worker` signs automatically with the chain
  client's `sign_audit_reveal` (the account key whose public key is
  `proof_worker_bytes`), or an explicit `registration_signer`.

## Why no `FL_PROTOCOL_VERSION` bump

`FL_PROTOCOL_VERSION` is a runtime constant bound into on-chain
`RoundContext`s. Nothing on chain reads this field or digest; it is an
aggregator admission rule, like `chain_shard_index` (field 5, #53), which
also shipped without a bump. Bumping would force a runtime upgrade and
recalibration for an off-chain change. Compatibility is documented in
`docs/COMPAT.md`: substrate-backed workers and aggregators upgrade together.

## Rejected alternatives

* **Per-worker bearer tokens.** Needs a new provisioning channel and still
  does not tie the token to the chain key that signs commitments.
* **Signing a task id.** `WorkerRegisterRequest` carries no task id and an
  aggregator serves one task; adding one gains nothing the domain plus
  epoch do not already bind. A cross-deployment replay can only register the
  same worker under its own key, which is that worker's own identity.
* **Checking on-chain task assignments at registration.** Adds a chain read
  to every registration and still allows squatting before assignment.

## Residual risk

The first registration of a never-seen `worker_id` (fresh process, or after
its epochs leave retention) is trust-on-first-use: a token holder can take an
unused name under its own key, but cannot take a name already bound to
another key, nor claim another worker's key.

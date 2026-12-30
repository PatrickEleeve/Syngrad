# ADR 0090: Authenticate scalar submissions before durable admission

Status: accepted for runtime spec 55 / FL protocol 14.

## Invariant and threat model

A worker must not create durable aggregator state attributed to another
registered worker. The deployment bearer token admits a caller to the service
but is intentionally shared by workers, so it cannot authorize `worker_id`.
Before this change, `SubmitMaskedGradient` compared `proof_worker` with public
registration bytes and performed first-write duplicate admission without a
proof that the caller possessed that account key. A token holder could
therefore journal a conflicting request under a victim and block the victim's
V2 delivery across aggregator restart.

## Decision

The worker signs a protocol-14 digest containing the deterministic complete
`MaskedGradientRequest`, chain genesis, task and epoch, registered shard, and
the current GRANDPA-finalized aggregation round and attempt. The signature and
context travel in binary gRPC metadata, following the existing signed vector
preparation precedent. The aggregator resolves the registered account and
current receipt authority, verifies the signature before either duplicate
lookup, and revalidates the same authority before mutation.

Protocol-v6 journal schema 3 stores the exact request with its authentication
context and signature. Restart independently verifies the retained signature
against the frozen participant key. Schema-2 journals fail closed because they
contain only request protobufs and cannot establish who submitted them.

Exact signed retries remain idempotent, and a differently signed second request
retains the existing `ALREADY_EXISTS` behavior. Local legacy registrations
without a 32-byte chain identity retain their development-only unsigned path;
authoritative payload admission still requires the chain identity and proof.

## Rejected alternatives

- Repeating `proof_worker` was rejected because it is public and proves no key
  possession.
- Trusting a prior signed vector-preparation RPC was rejected because another
  connection holding the shared token could reuse that worker identifier.
- Reordering V2 upload was rejected because forged scalar state would remain
  in finalization and restart paths rather than restoring participant isolation.

## Compatibility and rollout

The new signature domain is incompatible with older sidecars, so the runtime
advertises FL protocol 14 and spec 55; Python accepts spec 55 only. No pallet
storage, SCALE layout, call index, receipt format or chain migration changes.
Operators must drain active rounds, stop the old aggregator, archive or remove
its empty schema-2 active-round journal, and deploy the node, aggregator and
workers together. Retaining a schema-2 journal intentionally blocks startup;
no automatic reinterpretation of unauthenticated rows is safe.

## Verification scope

Focused Python regression source covers cross-worker token misuse, tampering of
each request representation, finalized-attempt mismatch, exact retry behavior,
client signing and durable proof retention. Protocol-manifest source pins the
55/14 compatibility boundary and the new domain. Runtime checks were not
performed for this static remediation.

# ADR 0037: Chain-anchored remote audit reveals

- Status: Accepted for runtime spec 36 / FL protocol 5
- Date: 2026-08-25

## Context and invariant

A PoTT `PASS` requires every chain-selected step to be re-executed. The base
committee and any fraud-challenge committee must therefore evaluate the exact
same worker-authenticated reveal bytes. Missing, inaccessible, malformed or
otherwise unverifiable transport state is infrastructure uncertainty and must
remain `INCONCLUSIVE`; it is not evidence of worker failure.

The protocol-3 signed reveal envelope closed content authentication on a
single shared POSIX volume, but it did not provide a production multi-host
transport. Merely copying that envelope to object storage would leave two
material gaps:

1. the chain would not identify which exact signed bytes the committee was
   expected to fetch, so replacement or inconsistent reads would not be
   publicly detectable; and
2. the envelope did not bind the genesis chain, raw worker account, audit key,
   frozen beacon and steps, chain policy, or exact commitment roots.

## Threat model

Workers, aggregators, verifiers and ordinary object-store credentials may be
Byzantine. A worker must not overwrite one reveal after a verifier has read it,
and one worker credential must not write another worker's namespace. Verifiers
must authenticate the worker signature and compare every signed context field
with one GRANDPA-finalized chain snapshot.

For this milestone the S3-compatible service, its IAM control plane and its
KMS control plane are trusted to enforce the configured policy and provide
their advertised durability. Administrators inside that trusted boundary can
still delete or deny access. Consequently, an absent object cannot prove
whether the worker withheld it or infrastructure removed it. Cryptographic
availability attribution is outside this decision.

The production read role covers the authorized verifier fleet, not only the
currently sampled committee. Strict per-committee confidentiality would need a
finality-aware authorization broker, short-lived object capabilities, or
client-side committee encryption; static S3 IAM cannot express a committee
whose membership changes on chain.

## Decision

Runtime spec 36 adds `FlPow.AuditRevealDigests`, keyed by the existing
`audit_key`, and signed call 19 `commit_audit_reveal`. Only the audited worker
may call it. The request must still be pending; its beacon and audit-policy
snapshot must exist; a non-empty base committee must already be present; the
first write must occur before `AuditVoteCommitDeadlines`; and the SHA-256
digest must be non-zero. An already stored identical digest is checked before
the first-write committee/deadline validation and remains idempotent for
reconciliation after that window or committee state changes. A different
digest is rejected permanently.

The digest survives the provisional verdict and every bounded challenge
attempt. It is removed only when the base audit reaches terminal `PASS`,
`FAIL`, or `INCONCLUSIVE`. This is additive storage: no historical SCALE value
changes layout.

FL protocol 5 introduces a new signed reveal envelope and signature domain.
Its canonical unsigned content binds:

- protocol version and genesis hash;
- raw worker `AccountId32`, display worker id, task, epoch and shard;
- the chain-derived audit key, pinned beacon, transcript leaf count and exact
  selected step list;
- the snapshotted audit-policy id and its exact integer policy fields;
- the verified commitment's update root, masked-payload hash, transcript root,
  training commitment and optional payload root; and
- the bounded DP and PoTT reveal material.

The worker creates and signs the envelope once, atomically persists those
exact bytes on its private durable volume, and persists their SHA-256 before
submitting call 19. After the digest is visible at a GRANDPA-finalized block,
it publishes the same bytes remotely. Restart recovery loads the persisted
bytes, reconciles the finalized on-chain digest, and retries without signing a
replacement envelope. A verifier first reads one finalized context and
expected digest, fetches the object, checks SHA-256, validates the worker
signature and all context bindings, and only then evaluates DP and PoTT.

The S3-compatible adapter enforces:

- HTTPS with certificate verification, an expected bucket owner and an exact
  genesis-scoped namespace;
- SSE-KMS with a configured key;
- conditional create (`If-None-Match: *`) and exact-byte reconciliation after
  a lost response or precondition failure, backed by bucket-policy conditions
  `s3:if-none-match` plus `s3:ObjectCreationOperation` rather than trusting the
  client header alone;
- checksum verification and bounded reads;
- worker write/read-back only for its namespace, verifier read-only access,
  and a separate terminal janitor role whose reference policy contains only
  `s3:GetObject` and `s3:DeleteObjectVersion`, never `s3:DeleteObject`; and
- versioning/retention and public-access blocking as deployment policy.

The reference bucket uses COMPLIANCE Object Lock. After terminal chain state,
the janitor requests deletion with the observed `VersionId`; a 403 before
retention expiry is expected and leaves cleanup queued for a later retry. An
unversioned delete would only add a marker that makes ordinary GET return 404,
not permanently remove the locked version, so it is not an early-cleanup path.

The AWS reference is deliberately split. Deploy the shared
`scripts/audit-reveal-s3-cloudformation.json` base once per chain and region,
passing actual `ReaderRoleName` and `JanitorRoleName` values so their policies
are attached; a CloudFormation Rule rejects equal role names. Deploy one
uniquely named
`scripts/audit-reveal-s3-writer-cloudformation.json` stack per worker, passing
only `BaseStackName`, `WriterRoleName` and the worker's `WorkerPrefix`. It
imports bucket, owner, KMS key, genesis and audit-reveal prefix from the base
and scopes that writer to one prefix. `WriterRoleName` cannot be reused for the
reader, janitor or another worker; because separate stacks cannot compare those
names, deployment acceptance must audit the actual managed-policy attachments.
CloudFormation exports are account- and region-local. Cross-account
readers/writers/janitors need a separately reviewed KMS key policy and template
design and are outside this reference deployment.

AWS general-purpose S3 supplies the reviewed conditional-write/current-version
semantics used by this design. An S3-compatible endpoint using HTTPS, a CA
bundle and the same API shape is not thereby equivalent: independently verify
`If-None-Match`, current-version selection and enforcement of the corresponding
policy condition keys. Static analysis, fake-S3/MinIO tests and the current
production environment gate do not provide that acceptance evidence.

Application and transport errors never become worker `FAIL`. Missing digest,
404, 403, timeout, TLS, IAM, KMS, checksum, signature, decoding, context or
finality failure yields verifier abstention and an `INCONCLUSIVE` committee
outcome. Only a successfully authenticated, context-matched reveal whose
re-execution deterministically contradicts the commitment can support
`FAIL`.

## Rejected alternatives

- **Remote signed-v2 bytes without a chain digest.** Content authentication
  alone does not give the base and challenge committees one publicly fixed
  byte identity.
- **Store a mutable URL on chain.** A locator does not authenticate its
  contents and introduces provider-specific, unbounded chain data.
- **Treat missing remote data as worker failure.** Storage or authorization
  failure is indistinguishable from withholding under the stated trust model.
- **Put the full reveal on chain.** PoTT openings are model-sized and would
  make block weight and state growth unacceptable.
- **Require client-side committee encryption now.** It solves a stronger
  administrator/verifier-fleet confidentiality problem but needs dynamic
  finality-aware key distribution. It remains a follow-up rather than being
  simulated by static IAM.

## Compatibility and rollout

[ADR 0086](0086-gcs-audit-reveal-backend.md) adds the native GCS/Cloud KMS
transport with the same byte-identity and INCONCLUSIVE invariants. Its GCS
control mapping and operator acceptance do not replace multi-host acceptance
or change this ADR's chain/signature bindings.

The new storage and call require runtime `spec_version = 36`. The envelope,
signature domain and cross-component protocol context require
`FL_PROTOCOL_VERSION = 5`; mixed v4/v5 sidecars must not process one live
audit. The masked-payload transport's protocol field also moves to 5 while its
`FLCHAIN-PAYLOAD-CHUNK-V1` tree/domain stays unchanged, so prepared chunks,
sessions and V3 receipts cannot cross the boundary either. Existing stored
commitment layouts are unchanged, so no value migration runs. Testnets must
reset or perform a coordinated runtime and sidecar cutover because pending v4
audit reveals have no V5 digest/context binding.

Single-machine fake-S3 or MinIO tests can validate codec, restart, conditional
write, checksum, TLS configuration and failure semantics. They do not count as
multi-host IAM/KMS, durability, soak or fleet-acceptance evidence; those remain
deployment gates.

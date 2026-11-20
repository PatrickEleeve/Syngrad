# ADR 0085: GCS audit-reveal backend

- Status: Accepted implementation; live A5 and B4 acceptance outstanding

## Invariant and threat model

ADR [0037](0037-chain-anchored-remote-audit-reveal-v5.md) remains authoritative
for chain-anchored byte identity and authenticated replay. Missing or
unverifiable infrastructure is INCONCLUSIVE, never worker FAIL or PASS.
Adding a provider must not change reveal bytes, signatures, domains, on-chain
digests, calls or storage layouts.

As with the S3 service/IAM/KMS boundary, GCS, IAM, Cloud KMS and their
administrators are trusted to enforce policy and provide advertised
durability. Workers and application credentials can be Byzantine. The reader
role covers the authorized verifier fleet, not dynamically selected committees.
This is not cryptographic availability attribution or administrator-blind
encryption. A malicious principal may deny availability without proving worker
fraud. Administrative deletion, key disablement and inherited grants remain
inside the operational threat model.

## Decision

Use the native Google Cloud Storage JSON API and Google SDK, with HTTPS,
project-number and UBLA pinning before side effects. GCS lacks a per-request
ExpectedBucketOwner control; the adapter instead reloads bucket metadata
before first use, checks the numeric project owner and requires uniform
bucket-level access. Namespace keys retain genesis/worker isolation, where
the worker component is `audit_reveal_worker_prefix(worker)`.

Uploads use `if_generation_match=0`, canonical bytes, digest metadata and a
server-validated MD5. GCS overwrite requires create **and delete** permission;
the writer role has create/get only. IAM conditions bind each writer to one
worker prefix. Exact retries reconcile identical bytes and reuse the observed
generation; different bytes conflict. Reads pin generation, bound size, verify
metadata/checksums and check the exact CMEK key plus key-version suffix on
every object read. Janitor deletion specifies both generation and generation
precondition; no unversioned deletion is available.

The base Terraform JSON template locks bucket retention (the GCS COMPLIANCE
analogue), enables versioning, UBLA and enforced public-access prevention,
sets default CMEK, and protects bucket/key resources from Terraform destroy.
Key rotation is bounded to 24 hours through 90 days. Only the project's GCS
service agent gets direct KMS encrypter/decrypter; application principals never
get direct KMS decrypt. Reader, janitor and every writer use separate service
accounts.

| AWS control | GCP control |
|---|---|
| ExpectedBucketOwner on requests | Lazy bucket project-number + UBLA check; no per-request equivalent |
| `If-None-Match: *` and conditional-write deny | `if_generation_match=0` plus writer lacking `storage.objects.delete` |
| Worker-scoped object ARN | Exact `resource.name.startsWith` chain/worker IAM condition |
| SSE-KMS key ARN checks | Exact Cloud KMS key and version checks on all object reads |
| Application KMS policy | GCS service-agent-only KMS encrypt/decrypt; no direct application decrypt |
| VersionId-pinned GET/delete | Generation-pinned download and generation + match deletion |
| COMPLIANCE Object Lock | Irreversibly locked bucket retention; expected 403 before expiry |
| Block Public Access | UBLA plus `public_access_prevention = "enforced"` |
| Split CloudFormation stacks | Base and per-worker Terraform JSON roots with distinct state |

## Evidence and residuals

[Operator instructions](../AUDIT_REVEAL_GCS.md) describe templates, offline
checks, live read-only preflight and the mutating single-operator acceptance
harness. The harness uses reserved task/unique run coordinates, tests actual
credential-to-role bindings, raw overwrite/cross-prefix/delete denials,
anonymous denial, retry/conflict behavior and non-pinned encryption rejection.
It records retention-held deletion only on a retention-specific 403, not an
arbitrary permission denial. Objects persist until retention expiry. Fake
clients prove code behavior only; no live GCP acceptance is claimed here.

- Default CMEK does not prohibit CSEK or Google-managed encryption. Uncertain
  provider enforcement fields were deliberately omitted. The acceptance
  harness attempts CSEK and records whether the service denies it or the
  reader rejects the resulting non-pinned object. No client key is persisted.
- Bucket IAM members do not remove default grants. Bucket preflight cannot
  see inherited project/folder/organization permissions or impersonation.
  Audit those independently; inherited delete defeats writer write-once.
- Bucket owner pinning is metadata-based, not a per-request GCS guarantee.
  Location/key consistency, retention, rotation and deployed IAM require
  ongoing preflight and independent operational review.
- Adding `audit_object_store_gcs.py` to the runtime-source inventory, and
  changing shared source files, changes the derived runtime fingerprint.
  **B4 must calibrate the exact final commit/image after source freeze.**
  Existing calibration is not transferable. A5 single-operator evidence does
  not complete multi-host WAN/failure, restore or soak acceptance.

## Rejected alternatives

- **S3 interoperability/HMAC XML API:** would add HMAC key custody and rely
  on an S3-shaped interface without proving the required AWS semantics.
- **Deployment Manager:** Terraform JSON supports Python offline validation
  and the current native provider; no new legacy deployment path is needed.
- **CSEK client keys:** adds distribution/rotation/recovery responsibilities,
  undermines the service-agent CMEK boundary and does not solve dynamic
  committee authorization. The adapter rejects customer-supplied encryption.

## Compatibility

No runtime/protocol version bump or chain migration is introduced by the
transport. Existing signed envelopes and digest bindings remain unchanged.
Upgrade relevant daemons together and regenerate source-locked calibration.
Production environment validation now explicitly accepts `s3` or `gcs`;
local/POSIX remains rehearsal-only. This ADR does not release any launch gate.

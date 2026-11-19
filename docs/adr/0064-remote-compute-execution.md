# ADR 0064: Remote execution with independent authorization and fenced results

Status: controlled-development implementation; no production deployment.

## Problem and invariants

Local execution and native settlement exist, but neither a connected network nor
an accepted task envelope proves that a remote worker may run a workload. A lost
response must not rerun a completed attempt, replace authoritative output, double
pay or make a provider sign contradictory receipts. Model execution is distinct
from independent verification. Existing JobSpec v1 hashes and chain encodings
must remain unchanged in this additive unreleased extension.

## Decision

Use worker-initiated mutual TLS with pinned client identities and bounded JSON
assignments. A fixed lease binds epoch, attempt, reservation generation, funded
spec/input/image hashes and installed workload descriptor. The worker rechecks
finalized chain authorization, collateral and cutoff using its own configured
RPC and genesis/runtime pins. TLS authentication cannot replace that check.

Commit immutable workload parameters and all dataset/checkpoint content through
the existing input manifest before funding. Install trusted registry descriptors
locally; job metadata cannot choose Python imports, mutable image tags, arbitrary
environment variables or executable commands. CUDA requests must name allocated
UUIDs and match measured architecture/model/memory capabilities. A shared durable
allocator prevents managed processes from reusing a GPU until actual container
termination. It cannot partition VRAM or exclude unrelated host applications.

Use expiring artifact grants tied to TLS identity, exact scope, action, digest,
size, ACL and retention. Origins are operator-configured HTTPS endpoints without
redirect following. Open payment/challenge obligations outlive transport grants.
Pin retention before reading to close cleanup races. Per-artifact and output
bundle bounds intentionally restrict large checkpoints in this first adapter.

Persist poll IDs, accepted attempts, output bytes and result intent before their
external acknowledgement. Claim execution atomically before staging. Ambiguous
interrupted attempts wait for expiry and require a fresh fenced attempt; exact
stored outputs retry upload/ack. Rotate bounded scans so blocked old work cannot
permanently starve later cleanup or result delivery.

Remote output is unsigned evidence. The coordinator first accepts one output
under the control-plane fence, then obtains task-specific verification, then a
provider receipt. A durable signing journal commits an immutable intent before
signing and serializes all processes using that provider key. The journal returns
persisted signatures on exact retries and rejects differing payloads. All users
of a key must share the journal or use one signing authority. It never signs
arbitrary transaction bytes.

## Alternatives and limits

Rejected: SSH/password automation as the task protocol, trust in a coordinator's
`finalized` flag, sharing cloud credentials with containers, automatic CPU
fallback for CUDA, signing every retry before authoritative output acceptance,
and treating a content hash as proof of GPU/model correctness.

Tests exercise actual local HTTPS/OCI and CPU model computation. They do not
prove physical multi-host isolation, GPU hardware behavior or economic validity.
The current simple model adapters are not a distributed DDP/FSDP trainer. Missing
verifiers yield INCONCLUSIVE. Production compute and incentive adoption remain
unchanged and disabled; no network migration or issuance is performed here.

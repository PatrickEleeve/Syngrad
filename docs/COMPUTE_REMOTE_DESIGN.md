# Remote compute extension: implementation contracts and audit

This extension connects the existing funded computation state machine to real
remote worker processes over authenticated transport. It is part of the same
unreleased runtime spec 51 / FL protocol 12 source bundle. It changes no chain
storage, call indices, receipts or existing signing domains. Remote transport has
its own explicit JSON schema version 1. No SSH/device access or production
connection is required to implement and test the protocol locally.

The target is a coherent single-node CPU/GPU execution path with independently
validated chain authorization, scoped immutable artifacts and durable retry
behavior. Multi-node training, hardware performance certification, arbitrary
program correctness and production identity governance remain separate work.

## Immutable workload binding

Existing JobSpec v1 serialization and spec_hash must remain byte-identical.
A canonical WorkloadManifest carries adapter ID/version, parameters, model and
input commitments. It is published as an immutable artifact and included in the
existing JobSpec.inputs and accepted quote input bundle **before funding**.
An assignment references this manifest; it cannot introduce detached parameters,
a different model, a different image or uncommitted executable code.

The worker verifies the complete chain of commitments:

1. Actual finalized chain Job.spec_hash matches the immutable local JobSpec.
2. Actual accepted quote/reservation binds job, unit, provider, generation, image,
   input bundle, price and deadlines.
3. The committed bundle/JobSpec inputs include the WorkloadManifest reference.
4. The fetched manifest and referenced bytes match their content hashes.
5. A registered adapter recognizes the exact manifest schema/version and derives
   its execution specification under the committed resource limits.

Adding a default field to JobSpec.storage_json would change existing hashes and
is prohibited. JSON is transport, not a replacement for existing canonical SCALE
receipt signatures. The receipt remains signed by the registered provider key.

## Shared component contracts

| Component/owner | Contract |
|---|---|
| Remote transport (`client_api`) | Defines strict versioned assignment/result types and mutually authenticated pull routes. Certificate identity maps to an admitted provider/node; request-body identity is never authority. |
| Remote worker/control (`control_plane`) | Persists lease ownership, attempts, coordinator epochs, accepted assignments, authoritative output and signed result intent. Checks actual finalized authorization before execution. |
| OCI/GPU backend (`executor`) | Enforces image, argv, filesystem, CPU/RAM/time constraints and exact locally allocated GPU UUIDs; records device/environment evidence and confirms termination. |
| Workload adapters (`economics`) | Owns WorkloadManifest schema and registered inference/training adapters, bounded parameter validation, execution specifications and honest verification policy. |
| Artifact transport (`settlement`) | Issues and validates operation/content/attempt-scoped expiring grants; performs bounded immutable uploads/downloads and preserves responsibility retention. |
| Integration (`root`) | Builds local PKI and executable coordinator/worker tests using separate authenticated components, existing dev chain and isolated storage. |

Owners publish their exact callable interfaces before integrating competing
implementations. One shared wire dataclass/parser should define assignments;
coordinator and worker must not independently reinterpret the same JSON.

## Authentication, leases and replay

Use pull workers over mutual TLS. A certificate fingerprint is mapped by the
trusted operator to a provider and node. Unknown certificate identities fail
closed. HTTP headers and body fields cannot override that mapping. TLS server
identity and configured network genesis are pinned/validated; disabling TLS
verification is not an implementation fallback.

Each assignment binds a stable lease ID, job/spec hash, unit, reservation ID and
generation, attempt, coordinator epoch, quote/image/input/workload commitments,
resource limits and finite execution deadline. Wall-clock lease limits and chain
block deadlines remain separate. An included finalized flag or block hash is
only context: the worker independently reads actual finalized chain state,
checks timestamp freshness, and verifies all immutable bindings.

The worker journals an accepted assignment before execution. A duplicate delivery
returns its durable running/completed status; it cannot create concurrent second
execution. Completion reports are immutable and bound to the original lease.
Coordinator output acceptance checks the current epoch/attempt/generation and
provider identity in one durable transaction. Queue acknowledgement and durable
outbox effects must be atomic.

A lost acknowledgement is reconciled by stable identifiers. Execution may be
at least once after a lease expires, but authoritative output and fixed-price
payment remain unique. Old processes must be bounded by the executor/supervisor.
Fencing cannot undo external side effects; supported workloads are pure compute.
A valid provider receipt already signed under the accepted chain reservation
remains directly relayable when the coordinator changes; coordinator epoch must
not be retroactively injected into the existing receipt signing domain.

For nondeterministic workloads, the provider must sign only after the coordinator
has durably accepted one immutable output under the current fence. Persist a
signing intent keyed by network/reservation/generation before signing, and refuse
any different payload for that key. Separate workers sharing a provider key need
a shared signing authority; independent local journals do not prevent conflicting
signatures. The current remote execution result carries no provider signature
and explicitly grants no payment authority. Receipt integration must preserve
this ordering before enabling settlement for that path.

## Scoped artifact operations

An artifact grant binds the authenticated principal, tenant/job/unit,
reservation/generation/attempt, exact artifact identity, GET or PUT, byte cap and
expiry. Issuer authentication and scope integrity are mandatory. When a grant is
certificate-bound, possession alone does not authorize another certificate.
Tokens and credentials never enter workload containers or logs.

Only configured artifact origins are contacted. Arbitrary URL/path fetches,
redirects to unrelated origins, host filesystem paths and path traversal are
rejected. Workers verify manifest, chunk and content hashes after download.
Uploads use a stable upload ID, bounded staged bytes and atomic immutable
publication. A retry must match the original upload content; it cannot overwrite
an input, another tenant's object or an existing authoritative result.

Grant expiration is an access decision, not permission to delete evidence.
Reservation-specific obligations remain pinned through related payment,
verification and dispute responsibility plus the contracted safety interval.
Shared manifests retain all active obligations. Cross-database recovery must
prefer retaining orphaned evidence to deleting unresolved responsibilities.

## GPU allocation and workload verification

GPU resources are explicit local device UUID allocations. The measured local
inventory identifies each device, model, per-device VRAM and backend support.
A durable allocator locks the exact UUID set for the attempt; concurrent leases
cannot share a device unless a separately implemented sharing policy permits it.
Unknown/stale devices, duplicate UUIDs, insufficient memory and missing NVIDIA
runtime support are rejected. The backend must never translate a request into
unrestricted `--gpus all` or accept arbitrary Docker/device flags.

All managed processes on the same host must share the durable allocator root.
This enforces exclusive whole-device allocation among those managed processes;
it neither excludes unrelated host applications nor implements a hard VRAM
partition. Report per-device memory as an admission minimum, not a memory quota.

Device allocation metadata and execution-environment evidence accompany the
result. CPU tests may validate command construction and conflict exclusion;
they do not certify CUDA behavior, device isolation or performance.

Adapters select allowlisted code/image entrypoints and validate bounded
parameters. Remote JSON cannot import arbitrary host Python or choose privileged
mounts, shell commands or network destinations. Training checkpoints restore only
under an explicitly compatible workload/environment contract.

Output shape, format, hashes and finite values establish structural validity;
they do not alone justify correctness PASS. Deterministic supported workloads
may PASS after complete re-execution. GPU inference/training must use an explicit
designated V0 acceptance policy or an actually implemented task-specific
verification method. Missing artifacts, failed infrastructure and unsupported
numerical/runtime conditions are INCONCLUSIVE, never automatic worker FAIL.

## Required local integration evidence

- Coordinator and worker authenticate using actual local TLS certificates;
  unknown or swapped identities cannot pull, report or use another grant.
- Restart either component after lease, execution, upload or result persistence;
  duplicate/lost messages cannot create duplicate authoritative output/payment.
- Reject stale epochs/generations/attempts, cross-job manifests, changed workload
  parameters, substituted image/model bytes and unfinalized/old chain state.
- Reject wrong method/content/principal/attempt, expired tokens, over-cap uploads,
  path traversal, origin redirects and altered chunks.
- Test exact GPU selection, duplicate-device admission and lease release with
  mock device inventory. Report actual hardware runs separately when available.
- Exercise one actual CPU workload through local remote transport and immutable
  artifacts; validate outputs and existing financial settlement independently.
- Keep all previously established FL, settlement, conservation and production
  admission gates unchanged. Production compute/economic defaults remain off.

## Audit status

Architecture above states the implementation contract, not completion status.
The auditor independently ran `test_compute_remote.py`,
`test_compute_artifact_transport.py`, `test_compute_workloads.py`, and
`test_compute_executor_gpu.py`: **51 passed** in the initial remote implementation
snapshot. This is focused local evidence; it does not establish actual GPU
hardware execution or end-to-end remote financial settlement.

Source review confirmed the workload artifact is bound to both accepted input
commitment and JobSpec inputs, fetched content matches that artifact, and the
installed descriptor controls executable/image selection. GPU allocations remain
locked unless the backend confirms termination. Remote result acceptance is
explicitly pending verification with `payment_authorized=false`.

Findings and follow-up evidence:

- Worker restart could strand accepted assignments; concurrent processes could
  let a losing execution attempt overwrite a running result with infrastructure
  failure. Latest source adds accepted-row recovery and an atomic
  accepted-to-preparing claim before external work. Interrupted preparing/running
  states never re-execute. The auditor independently ran the final worker suite:
  **12 passed**, including restart, concurrent claim and acknowledgement binding.
- Artifact download previously read before adding its new responsibility,
  allowing a cleanup race. The source now pins the obligation before reading.
  The auditor reran all artifact transport tests: **9 passed**, including the
  cleanup-at-read-boundary regression.
- Worker bounded retry scans now persist fair visit counts and filter expiry
  before SQL LIMIT so failing or long-lived rows do not starve later work.
- Remote receipt integration must implement the fenced output/signing ordering
  above; execution completion alone cannot authorize payment or correctness PASS.
  The new `ReceiptSignerJournal` has been independently reviewed and its
  **12 tests passed**: FULL-sync canonical intent precedes signing, conflicting
  payloads fail, concurrent callers share persisted results, and existing signed
  receipts replay without requiring fresh coordinator authority. The concrete
  service acceptance callback has also been reviewed in the concrete composition;
  the journal alone does not establish real-chain settlement correctness.

The concrete remote coordinator source now uses a separate PostgreSQL fence
reader, checks immutable task bindings, polls only within the attempt cutoff,
reconstructs artifact ACL/retention from its issued task policy, and installs
shared per-provider receipt journals. Its signing callback checks committed
output, accepted verification, fresh finalized authorization, exact chain terms,
and independently regenerated evidence before signing. An audit found that the
initial verifier copied arbitrary funded policy names onto CPU verification;
that review restricted acceptance to the exact `cpu-batch-v1` / `cpu-batch-full-v1`
pair. ADR0070 subsequently adds the exact fixed `byte-lm-train-v1` /
`byte-lm-13m-replay-v1` pair with complete CPU replay and numerical-disagreement
abstention. Other policies/model configurations remain inconclusive. The auditor independently
ran the concrete composition suite: **7 passed**, including the isolated real
PostgreSQL fence reader, actual worker CPU subprocess and output CAS before
independent verification/signing, changed-policy rejection, task tampering and
lease renewal without extending the attempt cutoff. Chain authorization and
receipt delivery are test doubles in that composition suite; these are not
real-chain settlement tests.

The auditor inspected `/workspace/remote-smoke-verified/result.json`: actual
same-host HTTPS mutual TLS, immutable artifact transfer and Docker execution
completed with one container run. A deliberately lost result response followed
by worker and queue reopening produced one outbox event and acknowledged state;
the integer output sum 121 passed independent recomputation. Chain authorization
was explicitly mocked, there were zero chain transactions, and payment authority
remained false. This validates transport/execution recovery, not remote chain
settlement or cross-host/GPU acceptance.

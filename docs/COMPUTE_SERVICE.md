# Durable compute service operations

The service combines PostgreSQL ownership, a durable workflow queue, measured
local resource admission, an OCI executor, immutable artifacts, a designated
verifier and direct finalized-chain reconciliation. The current concrete
adapter supports a reviewed integer-sum CPU fixture on a local **Development**
chain. It does not implement general model scheduling, GPU training,
independent multi-host acceptance, arbitrary-program verification, or a
production wallet service.

## Start the processes

Install the Python substrate and PostgreSQL client dependencies and use an
operator-owned PostgreSQL database. The backend creates its versioned schema
on startup. Prefer an isolated database/schema for each development run; the
smoke report records `postgres_schema`. A DSN can set PostgreSQL `search_path`
through its `options` connection parameter. Keep credentials in the process
manager's private environment; do not place them in committed configuration.

The service configuration selects a DSN environment variable by `dsn_env`,
for example `COMPUTE_SERVICE_DSN`. It includes the exact immutable `job` and
`bindings` adopted from the actual funded/accepted chain contracts, a stable
`client_request_id`, existing `workspace_root` and `artifact_root` paths,
configured `service_capacity`, and separate `provider_keys`,
`beneficiary_keys`, `relayer_key` and `verifier_key` selectors. A key selector
contains either an explicit development URI or a private environment-variable
name (`{"uri_env":"COMPUTE_WORKER_KEY"}`). The worker signing key and payment
beneficiary key are different roles; do not substitute one for the other.
Configuration is data and cannot import Python modules or select arbitrary
workload commands.

The concrete adapter requires `version: 1`, `deployment: "local-dev"`,
`allow_dev_keys: true`, `expected_genesis_hash`, `expected_spec_version` and a
loopback `ws://` RPC whose chain type is `Development`. The runtime must also
be within the client's supported range. Its digest-pinned Alpine image and integer-sum command are
fixed in `flchain_fl/compute_service_oci.py`. Providers, verifier and arbitrator
must already be registered, bonded and named in the finalized contracts.
This adapter accepts only Compute contracts without parent or required-audit
dependencies; other service kinds require their own reviewed implementation.
Disabled admission prevents new execution but does not prevent terminal cleanup.
Service capacity records bind canonical AccountId32 identities, role,
concurrent slots, minimum raw-unit collateral, an operator-reviewed evidence
commitment and validity cutoff. An evidence hash alone is not a service or
hardware audit.

From the `fl` directory run the worker and deadline supervisor as **separate
processes**, each under a service manager that restarts it after failure:

```sh
python -m flchain_fl.compute.service --config /private/compute-service.json
python -m flchain_fl.compute_executor /absolute/workspace/root --interval 5
```

Use the same workspace root in both processes. The supervisor reads durable
execution records and Docker deadline labels and stops expired containers.
Docker does not enforce an absolute workload lease by itself. Losing the
coordinator does not immediately stop its container; the independent
supervisor bounds that interval. `--once` is available on both commands for
an operator reconciliation pass. Keep the supervisor running during worker
restarts and chain outages.

`scripts/compute_cluster_smoke.py --allow-dev-keys` provisions the controlled
local fixture and writes its exact `contracts.json`, `worker-config.json`,
service-capacity evidence, transaction log and `result.json` under the printed
run directory. Set `COMPUTE_SERVICE_DSN` with that run's recorded PostgreSQL
schema before using the generated worker configuration. Its two
logical islands share one measured host; the inventory admits disjoint shares
of that host. These artifacts are reproducible local acceptance evidence,
not evidence of two independent hosts or operators.

## Shared signer journal startup

Every process using one provider key must retain and share the same receipt
journal; creating separate journals does not provide cross-process sign-once
protection. Concurrent first startup now retries only SQLite BUSY/LOCKED
initialization contention within the configured `ReceiptSignerJournal` timeout
(default 30 seconds). One monotonic budget covers WAL confirmation, synchronous
mode, schema initialization and identity binding; it is not renewed per retry.
Failed connections roll back and close before backoff/reopen. Initialization
requires confirmed WAL mode and binds schema/identity atomically.

A provider-key/algorithm mismatch, corrupt state or non-lock infrastructure error
fails instead of rebinding or looping. Restore the correct journal/dependencies;
do not delete an identity or signed intent to make startup succeed. After startup
the original signing transactions, authoritative acceptance callback, immutable
payload conflict guard and signature replay behavior still apply. A larger parent
test queue timeout cannot fix a constructor database-lock exception. See ADR0069.

## Durable stages and recovery

`WorkerLoop` obtains a unique coordinator-instance lease and epoch. A restarted
process uses a new owner identity and waits for the previous lease to expire.
Each stage checks the current epoch. Outbox acknowledgement commits in the
same transaction as the durable per-unit workflow intent; consuming a message
never makes an in-memory queue authoritative.

| Queue phase | Meaning and recovery |
| --- | --- |
| `queued` | Wait for accepted DAG predecessors, a finalized accepted quote, capacity and fresh admission. |
| `executing` | A bounded attempt was issued. After a process crash, wait for its execution lease to expire before starting a new attempt. |
| `output` | Immutable authoritative output was published; do not rerun it. |
| `inconclusive` | Verification infrastructure could not determine the result; retry verification, never infer PASS or worker FAIL. |
| `verification_failed` | Local output was rejected. Do not create a billable receipt; continue financial expiry/drain reconciliation. |
| `receipt_pending` | Exact canonical receipt and signature are persisted before delivery. Query finalized storage for that exact receipt hash before retrying submission. |
| `receipt_finalized` | The receipt exists on chain; verification, challenge, maturity and claim obligations may remain. |
| `settled` | The port confirmed terminal financial rights and drained local/service reservations. |
| `draining` | Cancellation stopped new local execution, but the financial port has not confirmed closure. Continue finalized reconciliation across restart. |
| `cancelled` | An unfunded local unit with no settlement port closed without authorized execution. |

Each pass reads a SQL-bounded work batch (32 units by default), ordered by
persistent visit count and then job/unit ID. Visit increments commit under the
coordinator fence before external work. Waiting units and process crashes
therefore cannot permanently hide later independent jobs; the ordering also
survives restart. Outbox consumption is separately bounded to 128 events per
pass by default, leaving later events pending for subsequent passes. These
limits bound per-pass client reads, not workload completion time.

After core reconciliation, the optional bounded `maintenance()` port runs under
a renewed active coordinator context, including when all queue entries are
settled or the queue is empty. Artifact retention and obligation checks remain
authoritative. Cleanup does not hold the SQL writer lock during storage I/O.
A maintenance infrastructure failure leaves financial queue progress intact;
`WorkerLoop.last_maintenance_error` exposes only its exception class, never
credential-bearing exception text. A later pass retries cleanup.

Old `rejected` queue rows are also revisited for financial reconciliation.
Receipt response loss does not authorize recomputation or a different signed
receipt. Duplicate delivery uses the same stored intent and the chain's
immutable receipt identity. A finalized receipt is not a payout: the concrete
port separately advances deadline-eligible verification/finalization/claim
paths and drains only after `Paid` or `Refunded`. Disputes follow the locked
arbitration deadline and chain policy.

The concrete port journals write intent before broadcasting and waits at least
60 seconds before retrying an ambiguous receipt, verification, finalization or
claim transaction. Each retry first rechecks finalized state. This bounds rapid
repeat broadcasts; extended response loss can still incur transaction fees.
It never creates a second fixed-price payment entitlement.

Admission refresh performs RPC outside scheduling transactions. The bounded
local cache is then checked under the serialized PostgreSQL transaction,
including actual registered identities, funded locks, aggregate provider and
validation-service collateral coverage, local verifier/arbitrator slots,
resource TTL and measured capability freshness. Frozen finalized heads cannot
be renewed by repeated RPC responses. If funding finality outlasts the local
gang lease, reacquire the same immutable resource contract before execution.
Service slots remain occupied until explicit finalized terminal release;
cache/config expiry does not release open dispute responsibility.

## Resident generation replacement and cross-database recovery

For API-driven replacements, configure `api_journal_db` with the absolute path
of the durable API journal. The resident OCI/remote coordinator must be able to
read and acknowledge that same journal throughout its lifetime; a copied startup
snapshot is insufficient. This local journal access is a deployment requirement,
not an HTTP authentication bypass or permission to trust customer binding fields.
Retain its volume, the control database and signer/service journals across restart.
An admission callback alone cannot recover a crash after the API commits and
before the control database receives the adopted binding.

The API protects both the global `(tenant, route, client_request_id)` identity
and logical tenant/job/unit adoption across processes. They are different scopes:
a request ID cannot be reused for a different job/unit payload. Global and logical
claims are acquired atomically; registration and completion recheck ownership,
and a completed response cannot be overwritten. Exact retries of unknown
broadcasts, including legacy pending journal entries, reconcile only. Do not
remove request claims or change request IDs as a way to retry an uncertain send.

The API protects adoption of each logical tenant/job/unit across processes. New
generations must strictly exceed the adopted maximum, all different registered
contracts must have finalized terminal rights, and a different control
authorization must have drained. Exact retries preserve their binding; they do
not authorize another reservation broadcast. The immutable binding and durable
delivery intent commit together in the API journal. Pending delivery is retried
until the separate control database durably receives it and the source is
acknowledged. An ambiguous broadcast requires exact finalized reconciliation.
The API journal exposes `pending_admissions()` and
`acknowledge_admission(event_id)`; control stores immutable candidates through
`receive_admission(event_id, payload)` in `service_admissions`. Source delivery
readiness is separate from finalized execution authorization. Unresolved
`broadcast_intent` claims cannot authorize another send.

Each resident pass discovers candidates before filtering terminal workflow rows.
Discovery restores immutable binding history, then checks the exact finalized
job/unit, generation, reservation and quote. It is not execution authorization.
Offered, stale, missing or conflicting observations remain non-executable. Once
the accepted target passes financial, resource and coordinator-fencing checks,
the ordinary preparation/authorization path emits the durable control outbox
event. The queue archives the old reservation scope before requeuing the new
one; it never reuses an older receipt or execution result. Operators must not
manually call `prepare()` to make an accepted replacement visible, or delete the
old `settled` row as a recovery workaround. See ADR0067.

### Recover terminal cleanup after authorization drain

`service_terminal_cleanups` stores the exact reservation/generation and an
immutable full binding snapshot before `drain_unit()` can commit. A restart can
therefore finish cleanup when authorization is already empty and no contract is
live. Settlement recovery uses the recorded workflow scope; new-work preparation
continues to require a unique finalized live binding. Never select the largest
generation as a cleanup fallback.

The service polls pending cleanup intents before new admissions. Every attempt
rechecks fresh finalized extinguished rights and the coordinator fence, then
idempotently drains only matching authorization, releases that reservation's
resource lease and validation-service slots, and closes its artifact duties. A
new generation's authorization, running resource claim and queue are separate
scopes. Replaying an old cleanup intent must not replace them. Legacy recovery
needs exact queue/admission ownership; missing or ambiguous identity requires
reconciliation rather than guessed cleanup.

Intent `pending` persists across release failures and related evidence duties;
`done` means evidence cleanup completed. A financial queue may reach `settled`
while related artifact duties still keep its cleanup intent pending. Visits
commit before external RPC, errors record only their class, and one failed
cleanup does not stop other pending scopes. Do not delete intents or service
slots to clear capacity. Restore dependencies and let the same recovery path
retry. Independent obligations, artifact retention and safety grace still apply.

The earlier `b8b2d79` normal readmission record establishes neither this
crash-after-drain path nor recovery between release steps. Inspect the dedicated
cleanup recovery evidence separately; a successful normal rebooking is not a
substitute.

### Native rank installation and runtime diagnostics

Native development gang ranks additionally preflight dependencies using the
same absolute interpreter and restricted environment as the actual rank command.
Install CPU Torch 2.13.0 and NumPy 2.3.5 in that interpreter, or configure
reviewed absolute dependency roots explicitly. NumPy is required by distributed
object gathering and checkpoint serialization; preflight exercises the actual
Torch-to-NumPy byte conversion as well as imports. Parent-process imports, user-site packages and ambient
`PYTHONPATH` are not dependency acceptance evidence. Preflight checks Torch,
the distributed backend and reviewed workload code origins; dependency failures
remain infrastructure failures. Run
`python -m flchain_fl.compute_distributed preflight-native` with the intended
interpreter to diagnose installation before service startup; per-attempt checks
and their remaining-lease deadline still apply. Inspect `native-python.json` or
the bounded `agent.log` diagnostic, not only the parent pytest import. OCI
execution continues to use image-contained dependencies, not host import roots.
For the current native interpreter, the environment builder derives a loader
path only from an already-loaded libpython inside its verified base-installation
`lib` subtree. Do not add arbitrary `LD_LIBRARY_PATH` or `LD_PRELOAD` values as a
recovery workaround; they are excluded. A separately selected Python executable
must have its own working loader installation. Bounded diagnostics now record
parent/child executable, prefixes, import path, Torch module specification and
mapped libpython before Torch import, so failure preserves evidence that a
success-only report could not provide. A local shared-Python causal fixture does
not establish a remote CI root cause or CI success. Inspect the actual failed
process diagnostics before attributing a failure to a runtime-library mismatch.
For runtime regression diagnosis, a wrong-installation test must prove the fake
package is actually selected from an isolated working directory. The
shared-library fixture uses complete private baseline and selected installations,
checks exact prefix/library ownership and saves bounded failed-stage logs plus
layout/library hashes. It does not rely on an original toolcache directory being
present after relocation. Keep these local fixture results separate from actual
rank evidence, historical CI diagnosis and remote calibration completion. See
ADR0069; do not relax production origin checks to accommodate a fixture layout.

Static rendezvous binds authenticated nodes to
fixed ranks so arrival order cannot change the checkpoint collector or ownership
of rank-local RNG/sampler state. This is not GPU or cross-host qualification.

## Inspect without changing authority

Use a read-only PostgreSQL role for monitoring. The DSN must select the same
schema as the worker:

```sql
SELECT job_id, unit_id, phase, owner_epoch, claim_until, errors, last_error
FROM workflow_queue ORDER BY job_id, unit_id;
SELECT id, owner, epoch, expires FROM coordinator;
SELECT job_id, unit_id, execution, artifact, verification, settlement,
       attempt, lease_until, epoch, output, spent_raw FROM units;
SELECT id, event, delivered FROM outbox ORDER BY id;
SELECT event_id, job_id, unit_id, reservation_id, generation, state,
       visits, last_error FROM service_admissions ORDER BY job_id, unit_id, generation;
SELECT reservation_id, generation, job_id, unit_id, state, visits, last_error
FROM service_terminal_cleanups ORDER BY visits, reservation_id;
SELECT reservation_id, job_id, unit_id, expires, released FROM resource_leases;
SELECT reservation_id, account, role, expires FROM service_slots;
```

`service_admissions` remains `pending` while finality or preparation is unavailable;
`admitted` records successful exact authorization and `superseded` retains older
immutable targets. `WorkerLoop.last_admission_error` reports a pump failure's
exception class. Inspect `api_admissions.ready/acked` and
`api_admission_claims.phase` in the source SQLite API journal to distinguish
unresolved broadcasts from undelivered candidates. Do not mark these rows
acknowledged or complete manually to force execution.

`last_error` contains an exception class, not credential-bearing RPC details.
Inspect chain storage at a finalized block and the immutable binding when
investigating funding/identity errors. Inspect the evidence referenced by an
operator-approved capacity record when capacity is exhausted. Do not clear
queue rows, erase receipts, reset epochs, delete service slots, or enlarge a
budget as a recovery shortcut. Restore database/artifact availability and run
the normal reconciliation loop. Artifact cleanup remains blocked while
payment/challenge retention obligations remain open.

## Validation boundary

Control tests cover a hard worker-process exit, coordinator takeover, bounded
attempt retry, immutable output, lost receipt-response replay, rejected and
unexecuted timeout cleanup, and atomic outbox acknowledgement. PostgreSQL
integration tests use independent sessions to race budgets, gang resources,
service slots and output publication. Local OCI tests exercise timeout and
supervisor recovery. These checks do not replace a multi-host soak, GPU
calibration, verifier independence review or commercial economic acceptance.

## Large remote checkpoints (delivery v2)

New workloads can commit an optional `delivery` object in the canonical
`WorkloadManifest` **before funding**:

```json
{"version":2,"max_total_bytes":8589934592,"shard_bytes":8388608}
```

The containing WorkloadManifest artifact remains in existing `JobSpec.inputs`
and the quote input bundle. Existing JobSpec v1 serialization and old manifests
without `delivery` remain unchanged. A detached worker task cannot enlarge this
funded aggregate ceiling or select another shard size. The worker also enforces
its operator-configured `max_checkpoint_bytes` quota (8 GiB by default). The
checkpoint format ceiling of 1 TiB is a validation limit, not a capacity or
performance commitment.

Delivery v2 produces a small canonical checkpoint index containing safe relative
file paths, whole-file sizes and SHA256 digests, contiguous shard offsets, and
exact immutable shard ArtifactManifests. Shards are 8 MiB by default and remain
subject to the existing 64 MiB artifact ceiling. The index includes workload and
environment bindings and ACL/retention policy; it contains no arbitrary URLs.
The remote root-grant proposal is bounded separately from ordinary task/result
messages and is checked against the funded aggregate policy **before** a token
or future-shard obligation can be created.

The worker streams files into immutable local shards and commits the root,
result and exact transfer identity before network publication. It uploads the
root plan first, then uploads each individually scoped shard. Its durable
`worker_transfers` journal records confirmed shard uploads; after interruption
it retries the same bytes and skips confirmed shards. A lost chunk reply can
repeat that immutable chunk, never produce a different accepted output. A root
stored before all shards is an incomplete plan: normal root downloads reject it,
and the coordinator independently verifies every referenced shard and whole-file
digest before authoritative output CAS.

Checkpoint inputs use the same mechanism. A funded file link addresses the
checkpoint index while retaining the SHA256 of the original logical file. The
worker requests a scoped download grant for each shard reachable from that
funded index, streams verified shards into a durable cache, then atomically
materializes the verified whole file. The verifier uses streamed materialization
as well. No remote input request can select a detached shard or change the
worker certificate, job, reservation generation or epoch/attempt scope.

A per-attempt OS lock spans input staging, execution launch and immutable result
commit. A `staging` crash can resume verified downloads after the dead process
releases that lock; another live process cannot steal the row. A `running`
attempt remains bounded by its original lease and must not be re-executed as the
same attempt. The independent executor supervisor still provides physical
expiry enforcement.

Root and shard responsibilities propagate atomically, including obligations for
shards whose bytes have not arrived yet. Durable output plans let maintenance
reconcile partial uploads after finalized payment/dispute rights end. Previously
issued tokens can arrive late before expiry; bounded maintenance revisits closed
plans, closes any reopened responsibilities, and preserves the contractual
retention and safety grace. Closing financial rights does not immediately erase
checkpoint evidence.

The integrated regression transfers a distinct-data checkpoint larger than
64 MiB through the real worker/coordinator ports, interrupts a chunk reply,
reopens the worker journal, materializes the output, and checks its whole-file
hash. It forbids whole-file `Path.read_bytes` on large files. A second regression
streams a large funded input and resumes cached shards. These tests establish
bounded transfer and recovery behavior, not model correctness: structurally valid
training/inference checkpoints still require their designated independent
verification policy and do not automatically receive PASS or payment.

For remote-worker recovery, inspect its private SQLite journal without dumping
`task` (which contains scoped capability tokens):

```sql
SELECT execution_id,state,expires,last_error FROM assignments;
SELECT execution_id,manifest_hash,state FROM worker_transfers;
```

A confirmed `uploaded` shard is reusable only for the exact immutable transfer
identity. Do not remove attempt locks, edit a running row back to accepted, or
replace a persisted output/root plan. Coordinator-side partial plans live in the
artifact catalog's `checkpoint_output_plans` and `checkpoint_output_indexes`;
financial ownership and authoritative output remain in PostgreSQL. Both remote
CLIs accept an optional `metrics_file`; advisory download/run/upload and workflow
observations do not grant execution, validation or settlement authority.

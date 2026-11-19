# ADR 0067: monotonic compute readmission and native rank preflight

Status: corrections to the unreleased runtime 51 / FL envelope 12 source bundle;
no production activation, migration or acceptance claim.

## Invariants and threat model

A logical task may adopt a new immutable reservation only after every different
registered contract has finalized without remaining payment rights and its old
control authorization has drained. New generation numbers strictly increase;
request order must not bypass that rule. Exact retries retain their original
binding. A process crash between the API journal and control database must not
lose an adopted binding or create a second reservation broadcast.

A resident worker must discover an accepted replacement without a caller
manually invoking `prepare()` or `authorize_unit()`. A terminal queue row from an
older reservation must neither hide the replacement nor supply its old output,
receipt or financial intent to the new contract. Discovery is a scheduling hint,
not chain authorization.

The adversary can reorder generation requests, use different idempotency keys,
race API processes, or interrupt either database write. A dependency visible to a
parent pytest process is not necessarily installed for the rank interpreter and
its restricted environment. Missing dependencies and RPC failures are
infrastructure conditions, not worker fraud or computation verification.

## Decisions

### Atomic generation admission and durable delivery

Serialize admission for the logical tenant/job/unit across API processes with a
durable `api_admission_claims` claim. Its short journal transaction preserves an
exact adopted-binding replay; otherwise the requested generation must exceed the
maximum adopted generation. Perform external checks without holding the database
writer lock, and register only if the claim token remains current. Competing
requests cannot pass an unresolved claim; an exact retry can replace a checking
claim and fence its former validator. Inspect all other registered contracts,
including relevant legacy
history, rather than only records with smaller generation numbers. Require their
exact finalized terminal states and reject a different live control authorization.
Missing, ambiguous or unavailable observations fail closed before reservation
broadcast. Existing immutable-output protections remain: terminal contract status
is not permission to recompute an accepted fixed-price output. Generation-specific
chain IDs and existing receipt domains do not change.

Commit the immutable adopted contract and its durable binding-delivery intent in
the same API-journal transaction. The API journal and control database do not
share a distributed SQL transaction: the intent is a transactional outbox, with
idempotent control ingestion and acknowledgement after durable ingestion. Retry
unacknowledged delivery after restart. Unknown reservation broadcast outcomes
still require exact finalized reconciliation; an outbox retry does not authorize
another broadcast. `api_admissions` becomes deliverable only after a known
submission result or an exact finalized reconciliation; a `broadcast_intent`
claim with unknown outcome remains blocked. Deployments must retain both
databases and the signer journal. Configure the resident service's
`api_journal_db` to the durable source API journal so it continuously pumps
unacknowledged intents. A one-shot in-process callback is an optimization, not a
complete cross-database crash-recovery mechanism.
The source exposes `pending_admissions()` and `acknowledge_admission(event_id)`;
`control.receive_admission(event_id, payload)` durably ingests the immutable
candidate. An acknowledgement is safe only after that ingestion succeeds.

### Resident discovery and reservation-scoped workflow recovery

The resident service refreshes immutable binding history from durable admission
records instead of relying on its startup snapshot. It verifies each candidate
against the exact finalized chain job/unit, generation, quote and reservation
before preparing control authorization. Offered or unverifiable bindings cannot
start execution. A failed observation leaves the discovery item recoverable.
`poll_admissions(owner, epoch)` runs before terminal queue filtering. The
`service_admissions` states are `pending`, `admitted` and `superseded`; failed
observations retain `pending` with a bounded exception-type diagnostic. The
fenced authorization transaction compares the highest immutable admission target
so an older RPC response cannot restore a superseded binding, even in the same
coordinator epoch.

A durable control event makes the newly authorized reservation visible even when
the logical queue row is already terminal. The workflow archives the old
reservation scope, including receipt and delivery intent, before requeuing the
replacement. Resource admission, current coordinator fencing and finalized
execution authorization remain prerequisites. Old payment rights are never
removed merely to make the new queue item runnable. The same resident loop can
process a drained no-output refund followed by API acceptance of a higher
generation; no manual pre-authorization is part of that path.

### Same-interpreter dependency preflight

Native development rank launch uses `native_rank_environment()` and
`preflight_native_rank()` with the same absolute Python executable and environment
used for the actual rank command. The preflight imports Torch, distributed launch
and the selected backend, checks the reviewed workload modules' actual origins,
and emits a bounded diagnostic report before launch. The preflight timeout is
bounded by the remaining lease, followed by renewed cancellation, finality and
lease checks before process launch. User-site imports and incidental parent
`PYTHONPATH` entries are excluded. Extra dependency directories
are explicit operator installation choices, not customer workload parameters.

`NativeRankDependencyError` denotes dependency or launch infrastructure failure;
it cannot produce verification PASS, a billable result, or worker FAIL. Install
Torch for the selected interpreter; increasing training timeouts or importing
Torch only in the parent process cannot repair a missing child dependency.
The explicit `python -m flchain_fl.compute_distributed preflight-native` command
allows dependency checks with the selected interpreter before service startup;
per-attempt preflight still applies. Native diagnostics use `native-python.json`
and bounded `agent.log` output. OCI dependencies remain image-contained; no host
dependency paths are injected into a container.
The native development runtime remains loopback CPU; this preflight does not
qualify GPU hardware, container images or cross-host placement.

Distributed launch uses the static Torch rendezvous backend with the reviewed
node rank, world size and fixed rendezvous endpoint. Arrival order must not assign
a different global rank to an authenticated node. The checkpoint collector and
rank-local RNG/sampler state depend on that identity; a c10d rendezvous that
reassigns group ranks by arrival is incompatible with those commitments. This
corrects identity and checkpoint ownership rather than masking a timeout.

## Rejected alternatives

Checking only lower-numbered generations permits a generation-2-then-generation-1
bypass. A process-local mutex or independent check/register transactions do not
serialize competing daemons. Writing only an in-memory callback loses discovery
on crash; pretending two databases commit atomically hides a recovery gap.
Restarting the service or requiring an operator to call `prepare()` does not
implement resident replacement. Resetting a terminal queue in place would lose
reservation-scoped financial history. Broadly copying the parent's import path
would make incidental dependencies and unrelated workload code authoritative.

## Compatibility, recovery and evidence limits

Retain spec51 and FL12: these are local admission/journal/discovery and native
execution corrections within the same unreleased bundle. Existing JobSpec v1,
quote/receipt SCALE bytes, generation-1 chain IDs, runtime storage and dispatch
indices remain unchanged. Additive local journal state must be retained across
restart; ambiguous legacy records require reconciliation, not guessed adoption.
This ADR does not reopen the six previously closed PR #133 findings or change
production compute, governance or economics activation policy.

Validation must exercise reverse-order generations, competing admissions,
interruption between API commit and control ingestion, and the same resident
worker continuing after a no-output refund using only new quote acceptance.
Native-rank validation must use its actual interpreter/environment and preserve
preflight diagnostics. Test counts and CI outcomes belong to the corresponding
execution reports; this decision document does not assert that those runs passed.

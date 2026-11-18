# ADR0075: Bounded compute RPC recovery and durable acceptance evidence

## Invariant and threat model

An idle WebSocket can fail after a coordinator waits for a lease. Infrastructure
failure must neither become worker FAIL nor cause an ambiguous transaction to be
submitted twice. A finalized receipt alone does not prove cleanup or conservation.

## Decision

Wrap the configured compute service WebSocket transport with one reconnect and
one retry for an explicit set of read-only RPC methods. Disable SDK automatic
retries. Submissions, subscriptions, unknown methods and requests with a result
handler are never replayed: repair the connection for later reconciliation, then
propagate the original error to the existing durable journal. A second read
failure propagates. HTTP and injected non-WebSocket adapters are unchanged.

The paid cancellation/takeover experiment exposed repeated BrokenPipeError after
the original 600-second lease expired. Reproduction shut down the actual local
RPC socket; the patched coordinator reconnected and reached settlement without
rewriting leases, accepted terms, output or verification tolerances. Financial
and cleanup checks remain separate from the workflow phase.

New development certificates include subject and authority key identifiers so
strict TLS validation can verify generated chains. Certificate verification and
peer fingerprint checks remain enabled. Existing certificates are not rotated
implicitly. Acceptance drivers persist finalized headers and events immediately,
before a development node prunes historical state; an archival failure preserves
the known transaction outcome and fails evidence collection.

Cancellation before local authorization must retain financial reconciliation
when a settlement port exists. The queue uses nonterminal `draining` until that
port confirms closure. A missing local authorization is not evidence that a
chain reservation has no outstanding rights. Purely local unfunded units without
a settlement port can still become `cancelled`. No new execution is dispatched
while waiting for financial drain, including after coordinator restart. The
bounded fair queue scan also rechecks legacy `cancelled` cursors when a financial
port is installed, so upgrades can recover stranded obligations without SQL edits.

## Rejected alternatives

Unbounded retries can hide persistent failures. Retrying every RPC may duplicate
mutations with unknown outcomes. Disabling strict TLS checks weakens identity
validation. Re-querying old pruned state cannot recover missing evidence.

## Compatibility and validation

No chain storage, SCALE, receipt, signature, wire or training-policy change;
spec51/FL12 and original CUDA baseline/tolerances remain unchanged. New PKI
material changes fingerprints and requires coordinated configuration distribution.
Regression tests cover bounded reads, non-replayed mutations, strict mutual TLS,
and evidence preservation. Physical campaign results are recorded separately;
unit tests do not certify the remaining fault branches.

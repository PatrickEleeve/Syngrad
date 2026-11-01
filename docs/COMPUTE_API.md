# Private compute pilot API

Run with the optional `substrate` Python dependency installed:

```sh
cd fl
python -m flchain_fl.compute_api --config /absolute/path/api.json
```

This is a bounded, single-process **custodial test/pilot service**, not a
production identity provider, highly available wallet, or public gateway. Each
pinned TLS client certificate controls a configured tenant and its own funded
wallet. Keep it on a private network. The service requires verified mutual TLS
with the configured CA and then pins the peer certificate's DER SHA-256
fingerprint; caller headers never supply identity. Configure key URI files with
mode `0600`. Never use development seed URIs outside an explicitly controlled
development network.

A minimal operator configuration is:

```json
{
  "host": "127.0.0.1",
  "port": 8443,
  "rpc_url": "ws://127.0.0.1:9944",
  "genesis_hash": "0x<actual 64 hex genesis hash>",
  "tls_cert_file": "/private/server.pem",
  "tls_key_file": "/private/server.key",
  "tls_ca_file": "/private/client-ca.pem",
  "state_db": "/private/control.sqlite",
  "journal_db": "/private/api-journal.sqlite",
  "quotes_file": "/private/quotes.json",
  "identities": [{
    "certificate_sha256": "<64 hex SHA-256 of actual client certificate DER>",
    "tenant_id": "customer-a",
    "subject": "customer-a-wallet",
    "permissions": ["compute:read", "compute:write"],
    "key_uri_file": "/private/customer-a-wallet-uri"
  }]
}
```

Set `postgres_dsn_file` instead of `state_db` to use the PostgreSQL control
backend. The API idempotency journal remains SQLite and supports one service
instance; do not horizontally replicate this pilot. PostgreSQL scheduling uses
the independently configured inventory/resource manager and an operator
scheduler, not the HTTP handler. Configure that scheduler with
`FinalizedAuthorizationReader` and immutable `AuthorizationBinding` records.

`quotes.json` is an operator-provisioned immutable JSON array (initially `[]`).
Each entry contains `quote_id`, `tenant_id`, public `job_id`, public DAG
`unit_id`, `terms` (every current Rust Contract field), `island_id`,
`island_hash`, and `submit_until` (a conservative Unix execution cutoff).
`terms.quote_hash` and `quote_id` must equal
`canonical_quote_hash(genesis_hash, namespaced_id(tenant,'job',job_id),
chain_unit_id(tenant, public_job_id, logical_unit_id, terms['generation']), terms)`. This hashes the fixed SCALE
Contract with `quote_hash` zeroed, binding all terms, identities, genesis, job
and unit. Runtime block numbers are **u64**. `submit_until` is separate from the
chain's `submit_by` height. Quotes are validated at startup and retained immutably in the API journal,
including island and wall-cutoff bindings. Removing an entry from the operator
file does not erase adopted evidence. Changing terms requires a different quote
ID; changing metadata under an existing ID is rejected. There is no HTTP route
that writes this trusted registry.

Requests use JSON and the authenticated client certificate:

- `POST /v1/jobs`: `{"spec": <JobSpec object>, "client_request_id": "..."}`.
  The tenant must match the certificate. It stores the immutable contract and
  submits a customer-signed `create_job` that transfers the exact raw budget
  into chain escrow. Returns `202` with the funding transaction hash. Wait for
  the finalized ledger before reserving work. Current runtime `create_job`
  marks this as a test job; it does not assert commercial provenance.
- `GET /v1/jobs/{public_job_id}`: local execution/artifact/verification states
  plus actual Jobs and all Units queried at one finalized chain hash.
- `POST /v1/quotes/accept`: `{"job_id":"...", "quote_id":"0x...",
  "client_request_id":"..."}` submits the customer's `reserve` for the
  exact trusted quote. The named verifier and arbitrator must each sign their
  own per-contract approval before the provider independently calls `accept`
  from its registered account. HTTP acceptance never means chain finality.
- `POST /v1/receipts`: `{"job_id":"...", "receipt":<exact v1 object>,
  "provider_signature":"0x<64 bytes>"}`. The signature covers
  `FLCHAIN_COMPUTE_RECEIPT_V1 || SCALE(Receipt)`, never serialized JSON. Its
  stable ID is Blake2-256 of those signing bytes. Job and DAG unit ownership
  are checked before relaying; chain verification is authoritative. V0 uses
  fixed-price receipts with `usage_counter=0`.
- `POST /v1/jobs/{public_job_id}/cancel`:
  `{"client_request_id":"..."}` drains local scheduling and submits chain
  cancellation. The returned refundable amount is the finalized observation,
  not confirmation of the submitted cancellation. Existing obligations must
  settle. Use the direct customer `refund` call to withdraw available funds.

All amounts are unsigned raw integers, with exact `cmp_to_raw`/`raw_to_cmp`
helpers for CMP's 12 decimal places. Public identifiers are deterministically
namespaced by tenant into internal H256 identifiers. The stored JobSpec uses
that internal job ID. Its deterministic `storage_json()` UTF-8 SHA-256 is
committed by the customer's signed funding extrinsic. Quote adoption uses the
customer's signed reserve extrinsic and the provider's signed accept extrinsic
for the exact on-chain terms. **This implementation uses those signed
extrinsics as JobSpec/Quote consent; it does not implement portable detached
JobSpec/Quote signatures.** Provider receipts do have standalone canonical
cross-language signatures and checked-in Rust/Python golden vectors.

The direct `ComputeSettlementClient` also exposes registration, roles, bonds,
bundled reserves, receipt submission, verification, challenge, arbitration,
finalize, claim, refund, cancellation and equivocation reporting. Provider
registration requires proof from the execution signing key; provider account,
execution key and beneficiary remain separate. Runtime receipt encoding is
fixed-width SCALE, including u32 generation, u128 charge and u64 usage/nonce.

Idempotency keys are scoped to tenant and endpoint. Reusing a key with a changed
request returns `409`. The complete original request and its hash are durably
marked pending **before** any broadcast. After response loss or restart, a retry
recovers only from an exact finalized match: funding spec hash, deposited
budget and customer; the full adopted reservation Contract; the stable receipt
hash; or the cancelled job flag. It returns finalized evidence without another
broadcast. A missing or incompatible finalized match remains pending (`409`);
absence alone does not prove transaction non-inclusion.

Operators can run reconciliation using the retained original request:

```sh
python -m flchain_fl.compute_api --config /private/api.json \
  --reconcile-route /v1/quotes/accept --request-key ORIGINAL_CLIENT_REQUEST_ID \
  --certificate-sha256 PINNED_CERTIFICATE_FINGERPRINT
```

For receipts use `/v1/receipts` and the stable receipt ID as the request key.
For cancellation use `--reconcile-cancel-job PUBLIC_JOB_ID` instead of
`--reconcile-route`. This command never rebroadcasts pending mutations. Preserve
both databases. Unknown or absent outcomes require wallet nonce/non-inclusion
investigation; there is no automatic transaction replacement or unsafe pending
reset endpoint. Broadcasts say `finalized:false`; exact recovered state says
`finalized:true` with its observed block hash and no invented transaction hash.

The HTTPS server allows one request at a time, backlog eight, 15-second socket
and handshake deadlines, 1 MiB input bodies, 16 KiB parsed headers and 2 MiB
responses. TLS certificate issuance/revocation, wallet custody/backups, ingress
rate limits, PostgreSQL HA and operational incident procedures require separate
production deployment work. Current tests cover exact amounts, receipt and
quote encoding, real sr25519 verification, tenant isolation, crash replay,
finalized chain bindings and timestamp freshness, lost-response reconciliation,
and actual loopback mutual TLS. They do not establish
internet-facing capacity or multi-host availability.


## Generations, history and schema migration

Use the public helper
`chain_unit_id(tenant_id, public_job_id, logical_unit_id, generation)` everywhere
that needs the chain storage key. Generation 1 preserves the previous
`namespaced_id(tenant,'unit',logical_unit)` exactly. Generation 2 and later use
a distinct v2 domain incorporating public job ID, logical unit ID and the exact
positive u32 generation. The canonical quote must be recalculated for that
actual key. Reservation IDs continue to bind chain job, chain unit and generation.

The API journal's unit-registry schema is now version 2. Before broadcasting a
reserve, it durably binds `(tenant, public job, logical unit, generation)` to one
immutable chain key, quote hash/ID and reservation ID. A generation cannot be
rebound to a different quote. Previous control authorization must first drain,
and prior registered contracts must be terminal at finalized chain state. A
logical unit with an already committed fixed-price output cannot be rerun: the
API rejects a new generation before reserving a contract that control cannot
execute. Historical cached responses remain unchanged as stored JSON data
and do not invoke quote lookup, change a mapping or broadcast again.
Submission or timeout alone does not extinguish old payment rights.

GET returns every registered generation in `contracts` and each logical unit's
`contract_history`, plus all historical chain keys in the pinned settlement
snapshot. `current_contract` follows the control plane's exact current
reservation/generation; it is never selected by quote sorting or largest number.
Receipt ownership checks require the registered chain unit, generation,
reservation and quote hash together. A valid old receipt can be retried only
against its old contract; it cannot publish an output into a newer generation.
No old on-chain Unit, quote, receipt or journal row is deleted.

On first opening a pre-v2 journal, retained quotes are copied into an immutable
legacy index. Configured startup imports generation-1 mappings only when the
actual finalized Unit matches the stored generation and quote hash. Generation-1
keys and existing request payloads/fingerprints are unchanged. Pre-v2 quotes for
generation >1 were signed for the old reused key: they remain visible in
`legacy_quotes` and are quarantined from further acceptance. Existing completed
request responses are returned unchanged as historical records; this does not
authorize another submission. Their old journal
must never be reconciled against a newly derived key. Operators must establish
whether that legacy Unit/transaction ever existed and whether payment rights
ended, then issue a new canonical quote for the v2 key. Unknown pending outcomes
still block rebooking; do not erase their journal to force another broadcast.
There is intentionally no automatic legacy-gen>1 rebinding or destructive repair
endpoint. Unknown future registry schema versions are rejected.

The OCI service chooses bindings using current control authorization. Without an
authorization and with multiple historical bindings, only one finalized live
contract may be selected. Provider/beneficiary signer maps may use reservation
IDs or actual chain-unit IDs; logical-unit keys remain compatible for a single
provider. Its `service_writes_v2` journal scopes receipt/verify/finalize/claim
intents by reservation. Legacy logical-only write rows remain untouched: they
are automatically imported only if one binding makes their scope unambiguous.
Otherwise an operator must reconcile the original finalized transaction and
record its reservation in `service_writes_legacy_scope` before continuing; never
assign old writes to whichever binding happens to be current.

## Independent verifier and arbitrator consent

`/v1/quotes/accept` only submits the customer's `reserve`, creating an Offered
contract. Role enrollment does not consent to arbitrary customer contracts.
After that Unit is finalized, the named role accounts separately approve the
exact contract from their **own** signed clients:

```python
unit = verifier.snapshot(chain_job, [chain_unit])["units"][chain_unit]
quote_hash = unit["terms"]["quote_hash"]
verifier.approve_role_contract(chain_job, chain_unit, 2, quote_hash,
                              unit["verifier_liability"])
arbitrator.approve_role_contract(chain_job, chain_unit, 3, quote_hash,
                                unit["arbitrator_liability"])
# After both approvals finalize, the provider uses its own signed client:
provider.accept(chain_job, chain_unit)
```

The liability values are the stored Unit's role-specific snapshots, **not** the
provider's `terms.liability`, price or an estimated bond. Approval binds the
actual generation's chain key and quote. The provider's `accept` atomically
consumes both approvals and locks the authorized liabilities. An Offered
contract approval may be withdrawn by that same role through
`withdraw_role_contract` with the same arguments; consumed approvals cannot be
withdrawn or replayed. The adapter provides no alternate signer, Sudo or
third-party-signing shortcut. API `role_approvals_required:true` describes the
Offered workflow requirement, not a claim about whether either approval has
already been submitted or finalized.

## Atomic generation admission and recoverable wake events

A new logical-unit binding must use a generation strictly greater than every
adopted generation, including requested legacy records. All other contracts
must exactly match their recorded generation and quote and be finalized Paid
or Refunded; any different control authorization or fixed output blocks the
new binding. Merely configuring a quote does not adopt it.

The SQLite journal claims the logical unit with `BEGIN IMMEDIATE` before
external reads. It releases its database lock while reading control and chain
state, then checks the claim token and atomically registers the immutable
contract, original request intent, retained quote metadata and admission outbox.
Only the claim owner can broadcast. Concurrent requests cannot reserve another
generation while the outcome remains unknown. An ambiguous send is reconciled
against exact finalized contract bytes and is never blindly rebroadcast.
An exact adopted binding under another request ID performs only reconciliation;
it does not change the current logical claim or send another reserve. Original
cached requests return their original response even after later generations.

Known submission responses and exact finalized reconciliation mark the same
stable admission event ready. `pending_admissions(limit=128)` and
`acknowledge_admission(event_id)` support an at-least-once bridge to
`control.receive_admission(event_id, payload)`. Delivery is bounded and fair;
one rejected event does not block other events or change a committed API
response. Cached replay and API startup recover undelivered events from retained
immutable metadata. The worker service may use `api_journal_db` to pump events
without an API request. The two databases do not share an atomic transaction:
control deduplicates before acknowledgement, and a lost acknowledgement safely
repeats the same event.

The event is a candidate notification, never execution authorization. Trusted
`Quote.execution` metadata supplies `island_id`, `island_hash` and the local
`submit_until` cutoff; legacy four-argument quotes leave these fields absent.
Workers still require independent finalized contract/provider verification,
resource admission and current fencing before authorization. No event, HTTP
202 response or transaction hash proves finality or authorizes payment.

The idempotency identity is `(tenant, route, client_request_id)`, independent
of the job or logical unit. `api_request_claims` acquires this global identity
and the logical-unit claim in the same SQLite write transaction. A different
payload using that key is rejected before validation or reserve, including
across API processes, jobs and units. Registration rechecks both ownership and
the original request fingerprint; completion checks ownership and fingerprint
and writes only a still-empty response. An already completed response is
returned unchanged. A rejected registration releases only its own checking
claims, never another handler's claims. Exact checking retries fence an older
validator; retries after a broadcast reconcile without revoking the in-flight
sender. Legacy pending requests without a matching local contract remain
reconciliation-only and cannot trigger a fresh reserve.

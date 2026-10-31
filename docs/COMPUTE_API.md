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
namespaced_id(tenant,'unit',unit_id), terms)`. This hashes the fixed SCALE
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
  exact trusted quote. The provider must independently call `accept` from its
  registered account. HTTP acceptance never means chain finality.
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

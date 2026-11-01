# PR #133 first review corrections (historical `e3c7ec8`)

This report records the first correction, not the latest PR head. The second
review found two remaining generation boundaries: reverse-order admission and
resident-worker readmission. In particular, the live driver below manually
called `prepare()` before creating its WorkerLoop; it did **not** establish
automatic readmission by an already-running worker. Subsequent CI diagnostics
also established that the actual rank subprocess could not import Torch,
although the local parent process could. The local passing checks below remain
historical evidence, not proof that either CI task passed.

The review targeted initial commit `08a3ae9`. ADR0066 and COMPAT describe the
corrective interfaces and migration boundaries. This report separates local
regressions, actual development-chain integration and external CI acceptance.

## Frozen implementation checks

| Check | Result |
| --- | --- |
| Rust workspace, 23 suites | 571 passed, 0 failed, 0 ignored |
| Workspace/all-target strict Clippy and Rust formatting | Passed |
| Fresh node build including runtime WASM | Passed |
| Full Python with real local PostgreSQL and live Docker opt-in | 2150 passed, 23 skipped, 5 warnings, 125.20 seconds |
| Repository Python F-class lint (generated protobuf excluded) | Passed |
| Protocol manifest and generated documentation | Passed |
| Workflow YAML syntax and diff whitespace checks | Passed |
| Production genesis structure | Passed with existing seed-policy exception; calibration provenance unverified |

The Python command excluded `test_e2e.py` and `test_ipfs_client.py`, enabled
`COMPUTE_TEST_POSTGRES_DSN` and `FLCHAIN_LIVE_DOCKER=1`, and fixed OMP/MKL/OpenBLAS
threads to one. Optional GPU/NCCL/FSDP and separately configured remote-image
tests are not certified by skips. Five warnings are the existing Opacus
experimental RNG/accountant and PyTorch backward-hook warnings. The upstream
`trie-db` future-incompatibility notice is not a current Rust test failure.

Frozen runtime WASM SHA256:
`e803ba84aa77519f55db065310073119e3b22f6c32961e7b6ba2e1dd1581aec4`.

## Actual fresh-node generation result

[The retained report](compute-pr133-generation-smoke.json) is **PASS** on a new
disposable Development chain using the WASM hash above. All recorded Python
module hashes match the frozen API, chain adapter, OCI port, executor and worker
loop sources. It records **24 finalized transactions**, including one deliberately
rejected duplicate claim, and no unexpected dispatch failures.

The actual API handler and PostgreSQL control plane funded one logical task.
Its first provider obtained both roles' signed quote/liability approvals and
accepted generation 1, then delivered nothing. Actual finalized block expiry
made that contract Refunded and returned 1 CMP to available job escrow. Only
after draining those rights did the API reserve generation 2 under a different
chain unit with a different dev provider. The actual Docker/WorkerLoop path
produced, independently recomputed and submitted the output, waited through the
challenge window, and paid exactly once.

Final native ledger: **1,000,000,000,000 raw deposited =
1,000,000,000,000 raw withdrawn**, with available/locked/pending/claimable all
zero. The first refund was reused inside escrow, not withdrawn to the customer;
the final ledger's customer-refunded amount is consequently zero. Physical
escrow backing covered aggregate obligations at every recorded snapshot. Both
providers', verifier's and arbitrator's remaining liabilities were zero.

Reopening the API journal preserved both chain contracts. Three artifacts had
their obligations closed after actual finalized settlement; early deletion was
rejected and deletion after a **simulated retention/grace clock** succeeded.
This is two development providers on one Docker host and an in-process API
handler, not physical multi-host, HTTPS API, GPU, independent commercial demand
or general-model correctness acceptance. No worker process was killed in this
particular smoke; the first accepted provider intentionally produced no output.

## Review finding coverage

1. **Third-party collateral:** direct pallet regressions reject unapproved
   verifier/arbitrator locking, wrong quote/liability/role and replay. Both exact
   approvals are atomically consumed; rejected acceptance rolls everything back.
   Maximum contract duration and signed withdrawal retain normal exits.
2. **Cancellation before launch:** tests exercise the actual worker/backend with
   recording Docker command runners, cancellation during preflight/create,
   restart, unconfirmed stops, GPU-claim retention and fair retry. Three actual
   local Docker execution/timeout/process-death tests passed. These are not GPU
   hardware tests.
3. **Orphan output:** actual mTLS tests upload without reporting a result, close
   finalized fixture rights, accept a still-valid late PUT and then clean up only
   after retention/grace. Cross-process different-manifest claims conflict;
   exact retries remain valid. Other obligations and unfinished related rights
   survive. A failed first maintenance item does not starve a healthy next item.
4. **Generation replacement:** API/control tests retain old chain keys and exact
   receipts, use a distinct new key, reject premature replacement/fixed output,
   reopen the registry and scope OCI write intents by captured reservation.
   SQLite and actual PostgreSQL tests cover workflow history and stale writes.
5. **Year boundaries:** delayed grants and session awards remain payable against
   their approval year, while all years' outstanding commitments share the actual
   funded/principal ceiling. Legacy unversioned commitments require explicit
   bounded reconciliation.
6. **Keeper batching:** sealed closed-year allocations pay identical amounts
   across keeper order/subsets. Missing funds, missing budget or zero allocations
   cannot consume eligibility. Complete-set membership is an explicit governance
   attestation rather than proof of independent commercial demand.
7. **Governance reachability:** real signed proposal/approval/delay/dispatch tests
   cover commercial, team, session, period sealing and reconciliation actions;
   direct signed Root-only calls and Sudo remain rejected. Conflicts, protected
   recipients and overweight proposals fail closed.

Focused runs overlap with the full suites and are not additional unique-test
totals. Some chain-facing Python tests use explicit finality/settlement fixtures;
they must not be represented as live-chain acceptance.

## Integration-discovered migration defect

The first real generation run reached actual first-contract refund and second-
provider acceptance, then exposed a PostgreSQL migration defect: the legacy
`scope_status` default also labelled subsequently inserted fresh queue rows as
legacy. Two historical reservations consequently quarantined a new row forever.
That run was stopped and is not PASS evidence. New inserts now explicitly set
`unbound`; existing legacy rows stay quarantined until their ownership is proven.
New SQLite and actual PostgreSQL regressions reproduce the exact empty-old-table,
two-reservation, first-new-queue sequence and pass. The full Python result above
was rerun after this correction.

## CI failure boundaries

Repeated nonce rejection now drains only authenticated bounded request bodies
for a bounded interval. A client send failure becomes `PermissionError` only
when an actual HTTP denial is received; an unclassified TLS disconnect remains
an infrastructure error. Regression tests cover both paths.

The previous CI gang failure lacked exit codes and rank logs, so its historical
root cause is not established. The actual HTTPS two-agent CPU training test
passed five times with fresh fixtures (7.27–8.53 seconds), without extending its
deadline. Torch/BLAS thread counts are fixed and CI now uploads bounded agent
diagnostics plus JUnit even on failure. This is local stability evidence, not a
claim that the remote CI job has already passed. Wheel artifact-upload
`ECONNRESET` is not reclassified as a build failure or hidden by ignoring errors.

No production deployment, issuance, migration/reset, GPU qualification or
physical multi-host acceptance is performed by these corrections. Disposable
local development nodes are used only for explicitly opted-in smoke testing.

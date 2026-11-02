# Compute implementation validation

This records controlled-development evidence for the user-supplied compute
blockchain design. The complete requirement map and remaining work are in
[COMPUTE_DESIGN_COVERAGE.md](COMPUTE_DESIGN_COVERAGE.md). The executable service
and recovery procedures are in [COMPUTE_SERVICE.md](COMPUTE_SERVICE.md).

## Planned market validation (no results yet)

The [compute market validation plan](COMPUTE_MARKET_VALIDATION_PLAN.md) defines
the next bounded test-token experiment and its evidence contract. Workload,
baseline, quality rubric, pass/fail thresholds, resources and schedule remain
to be selected before execution. Future reports must link their raw evidence,
cost worksheet, recovery timeline and finalized settlement records here, with
customer demand, provider income before subsidies and token necessity assessed
separately. The technical results below do not establish those market hypotheses.

## PR #133 corrective validation

ADR0066 addresses the initial PR's collateral consent, cancellation, output
retention, generation replacement, cross-year awards, reward batching and
governance reachability findings. ADR0067 follows up on strictly increasing
admission, durable resident-worker readmission, and native rank dependency and
rank-placement checks. The [first review evidence](evidence/compute-pr133-review-validation.md)
is historical: its generation smoke explicitly prepared the replacement before
starting the WorkerLoop and did not prove automatic resident-worker readmission.
The [readmission report](evidence/compute-pr133-readmission-validation.md) records
the preceding normal-flow snapshot. ADR0068 covers global request identity,
terminal cleanup crash recovery and native runtime/dependency selection; current
results are in [the crash-recovery validation report](evidence/compute-pr133-crash-recovery-validation.md).
The older
tables below are historical implementation-wave results, not counts for the
corrected PR head. Native/runtime tests and old financial smoke evidence do not
substitute for the new real-chain generation driver.

```sh
python scripts/compute_generation_smoke.py --allow-dev-keys \
  --url ws://127.0.0.1:19944 --dsn "$COMPUTE_TEST_POSTGRES_DSN" \
  --root /tmp/flchain-generation-smoke
```

Run against a newly built disposable Development node, PostgreSQL and the pinned
local Docker image. The harness funds a job through the actual API handler,
obtains each role's own signed consent, waits for actual first-contract expiry,
reuses returned escrow for generation 2 with another dev provider, and checks
unique payment and retained contract history. The default mode keeps the same
WorkerLoop and port alive throughout: generation 1 has an explicit injected
infrastructure outage before output; generation 2 enters only through API quote
acceptance and normal on-chain role/provider consent. The driver never calls
`prepare()` or `control.authorize()` itself, and does not inject the new binding
into the worker registry. Durable admission discovery must activate generation 2. Artifact
obligations close only after actual finality; deletion advances a separately
labelled simulated retention clock. It is neither production nor physical
multi-host acceptance. A fresh run ID creates isolated PostgreSQL/journal state.

Add `--crash-after-drain` to interrupt after the real authorization-drain commit
while its resource lease and service slots remain. This mode closes and reopens
the service databases and port, clears the in-memory binding registry, and waits
for the actual previous coordinator lease before a new owner recovers cleanup.
The recovered loop then handles generation 2 through the API. The report marks
this as in-process service reconstruction, not an OS process kill.

## Recorded checks (2026-10-31)

| Check | Result |
| --- | --- |
| Rust workspace tests | 515 passed, 0 failed |
| Rust formatting | Passed |
| Workspace/all-target Clippy with warnings denied | Passed |
| Development node build including runtime WASM | Passed |
| Python full regression with real PostgreSQL, Docker and mutual TLS | 1,957 passed, 19 skipped, 5 warnings |
| Concrete OCI service after the final missing-finality guard | 16 passed |
| Protocol manifest and generated documentation checks | Passed |
| Production genesis structural validation | Passed with the documented seed-calibration exception |

Rust reports an upstream `trie-db 0.30.0` future-incompatibility notice; it is
not a current compilation or Clippy failure. The full Python run preceded the
last narrowly scoped missing-finality cleanup guard; all 16 concrete-service
tests were then rerun successfully, including its new regression. These
overlapping test totals must not be added. Python warnings are existing
Opacus/PyTorch test warnings.

## Reproduce the checks

Use the repository Rust toolchain and Python dependencies, including the
`compute` extra for PostgreSQL. A real runtime WASM must be built for node
execution; skipping WASM is appropriate only for native unit tests/lint.

```sh
cargo fmt --all -- --check
SKIP_WASM_BUILD=1 cargo test --workspace
SKIP_WASM_BUILD=1 cargo clippy --workspace --all-targets -- -D warnings
cargo build -p flchain-node
python scripts/check_protocol_manifest.py --check
python scripts/update_docs_from_manifest.py --check
python scripts/check_prod_spec.py --allow-seed-audit-policy chain/specs/production-genesis-patch.json
```

From the repository root, with a private test PostgreSQL DSN configured and a
local Docker daemon available:

```sh
OMP_NUM_THREADS=1 FLCHAIN_LIVE_DOCKER=1 python -m pytest fl/tests/ \
  --ignore=fl/tests/test_e2e.py --ignore=fl/tests/test_ipfs_client.py -q
```

Set `COMPUTE_TEST_POSTGRES_DSN` in the private process environment. PostgreSQL
tests create and remove isolated schemas, so use a disposable test database.
The two excluded legacy FL suites require their own chain/IPFS fixtures; this
command does not claim they passed. Hardware/environment-dependent skips are
reported separately. The production-spec structural check uses the existing
seed-policy exception and does not validate calibration provenance.

## Real local chain evidence

The smoke driver requires an explicit `--allow-dev-keys` flag, a local
Development chain, PostgreSQL, the pinned CPU image and an admitted local
Docker executor. It records genesis/spec, finalized transactions, measured
inventory, actual container outputs and exact balance equations. Its logical
islands use disjoint shares of one host. Development identities and a designated
verifier cannot establish independent operators or commercial demand.

Both the direct-driver run and the subsequent shared WorkerLoop run on
2026-10-31 passed with 3 CMP deposited, 2 CMP paid and 1 CMP refunded. Duplicate
receipt, claim and refund checks preserved the ledger and physical escrow backing.
The [retained final report](evidence/compute-local-smoke.json) records 28 finalized
transactions (including expected duplicate-claim rejections), nine balance
snapshots and two settled queue entries with zero errors. Both signed receipt
intents remained byte-identical after reopening PostgreSQL and reconstructing
the service port. That live restart is same-process reconstruction; actual hard
process-death/takeover and independent container reaping are separate tests.

The final live workload used the same durable WorkerLoop and concrete OCI port
as the service. It validates standalone CPU Compute contracts, not HTTP job
submission, independent audit execution, generic training or remote workers.
The report's run ID is `22f34f8cc09148a59e0ac4c6f911e599`; absolute workspace paths
inside the report identify artifacts of this run and must be regenerated in
another environment.

A fresh subprocess also ran
`python -m flchain_fl.compute.service --config worker-config.json --once`
successfully against the generated configuration and existing PostgreSQL state.
It validated the pinned genesis/runtime, reconstructed the ports, took over the
released terminal coordinator lease and consumed six remaining outbox events
without repeating execution or payment (`progressed=0`, `waiting=0`).

## Deployment boundary

The entire design is not accepted for production. Remote transport, sharded
checkpoints, governance/supply guards and the CPU/GPU executor now have separate
implementation and test evidence in [COMPUTE_REMOTE.md](COMPUTE_REMOTE.md) and
the coverage ledger. Remaining work includes broader validated adapters and
workload-specific verification, actual multi-GPU DDP/FSDP qualification,
benchmarked dispatch weights and operational scaling. Production policy adoption,
real multi-host failure campaigns, hardware calibration and economic attack/cost
measurements remain independent acceptance gates.

Runtime spec 51 / FL protocol 12 append compute pallets at indices 16, 17 and 18.
All existing FL daemon versions must move together, and source fingerprints need
fresh calibration. Production admission and incentive spending remain disabled.
No production deployment, token issuance or environment publication is part of
this implementation. Native pallet tests and a local dev-chain run do not prove
production weights, governance safety, multi-host availability, GPU scaling or
arbitrary-model correctness.

# PR #133 second review corrections (historical `b8b2d79`)

This records the preceding source snapshot. A subsequent review found a global
idempotency-key race across logical tasks and a crash window after committed
terminal authorization drain. The normal live run below did not inject that
cleanup interruption. Both remote CI jobs subsequently failed their native
Torch preflight before pytest; these local passing counts are not remote CI
results or acceptance evidence for the later crash-recovery correction.

This follows the review of `e3c7ec8`. The first correction's results remain in
[the historical report](compute-pr133-review-validation.md); its manually
prepared replacement did not test resident-worker discovery. ADR0067 documents
this follow-up's local state and recovery interfaces. Runtime spec51/FL12,
consensus code and the six previously closed findings are unchanged.

## Scope and causal evidence

- New reservations must exceed all adopted generations; exact adopted retries
  preserve their binding. A durable logical-unit claim serializes competing API
  processes, checks every historical contract and current control authorization,
  and fences uncertain broadcasts against another send.
- An API transactional outbox and idempotent control ingestion bridge the two
  databases. The same resident worker discovers replacement bindings, verifies
  finalized chain terms, and archives/requeues the old drained workflow scope.
  Persisted bindings remain discoverable after process restart.
- The reviewed CI logs established `ModuleNotFoundError: No module named
  'torch'` in rank subprocesses, but did not prove why the parent process could
  import Torch. Both CI jobs now explicitly install CPU Torch with the selected
  Python interpreter and run a preflight in the actual restricted rank
  environment. An isolated-environment regression demonstrates the parent-only
  import-path failure rather than assuming a cause for the historical runner.
- Actual local HTTPS training exposed a separate placement assumption: c10d
  dynamic rendezvous could assign global rank 0 to logical node 1. Fixed gangs
  now use static rendezvous, preserving the committed node/rank/device mapping
  and rank-0 checkpoint ownership even when node 1 starts first.

Dependency failure remains infrastructure failure. No missing-dependency skip,
training timeout increase, verification PASS, or worker-fraud result substitutes
for successful training. Rank preflight is bounded by remaining lease time and
launch rechecks cancellation and authority.

## Validation boundaries

The generation driver uses actual finalized development-chain state, PostgreSQL
and pinned local Docker execution. Its first provider has an explicitly injected
infrastructure outage before producing output. It keeps the same WorkerLoop and
port for both generations; neither direct `prepare()`/`authorize()` calls nor
manual registry injection may activate the replacement. Normal signed role
consent and provider acceptance remain necessary on chain.

This is one physical host with two logical development providers, not GPU,
physical multi-host, production economics or independent commercial-demand
qualification. Artifact deletion uses an explicitly simulated retention clock
only after actual finalized obligations close. Remote CI results must be checked
on the pushed PR; local passing runs do not establish remote job success.

## Targeted evidence

The executor's final distributed/network/gang/review/adverse run passed **50
cases**. Independent audit ran the native environment/cancellation/deadline
regressions and actual HTTPS gang file, including node-1-first launch. The final
API/admission/resident/control/OCI/remote audit passed **97 cases**, with actual
PostgreSQL enabled for database-dependent cases. These runs overlap with one
another and the full regression; their counts must not be summed.

The retained [native preflight](compute-pr133-native-preflight.json) identifies
the actual interpreter, CPU Torch installation, backend and reviewed code hashes.
The [real import-boundary experiment](compute-pr133-native-import-boundary.json)
uses the same isolated interpreter in both processes: explicitly supplied parent
`PYTHONPATH` finds real Torch 2.10.0+cpu, while the rank environment rejects that
incidental dependency. It establishes this possible failure mechanism, not the
unobserved historical configuration of the remote runner.

The provisional full regression found two failures: an existing generation test
fixture omitted the now-required finalized marker, and the generated capability
inventory lacked the new local `FLCHAIN_COMPUTE_ADMISSION_V1` domain. The fixture
now explicitly states finality; the production check was not relaxed. The
capability inventory was regenerated without a runtime or receipt-format change.
The provisional live lifecycle also passed, but its source snapshot preceded
final crash-fairness/history checks, so it is not the frozen acceptance evidence.

## Frozen implementation checks

| Check | Result |
| --- | --- |
| Full Python regression, actual PostgreSQL and live Docker enabled | **2186 passed, 23 skipped, 5 warnings**, 142.90 seconds |
| Final resident/control/API/OCI/remote targeted run | **98 passed**, 9.57 seconds; overlaps the full suite |
| Protocol manifest and generated documentation | Passed |
| Rust formatting | Passed; Rust/runtime sources unchanged in this follow-up |

The full command was:

```sh
OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 \
  COMPUTE_TEST_POSTGRES_DSN="$PRIVATE_TEST_POSTGRES_DSN" \
  FLCHAIN_LIVE_DOCKER=1 \
  FLCHAIN_GANG_DIAGNOSTICS_DIR=/private/test-diagnostics \
  python -m pytest fl/tests/ --ignore=fl/tests/test_e2e.py \
    --ignore=fl/tests/test_ipfs_client.py -q
```

The 23 skips retain explicit optional hardware/backend/environment requirements;
real local HTTPS CPU training is executed, not skipped. Five warnings are existing
Opacus experimental RNG/accountant and PyTorch backward-hook warnings. The final
targeted run additionally strengthened the already-paid replacement's old-event
replay assertion without changing production source. Native Rust tests/Clippy and
WASM build were not repeated for this Python-only follow-up; the preceding
571-test Rust result applies to unchanged Rust/runtime sources. The production
specification check retains the documented seed-policy exception and does not
verify calibration provenance.

## Frozen real-chain resident-worker result

[The retained final report](compute-pr133-resident-readmission-smoke.json) is
**PASS**, recording **24 finalized transactions**, including one deliberately
rejected duplicate claim. Its seven implementation source-file hashes and driver hash
match the final sources. The disposable Development node runs the unchanged
runtime WASM SHA256
`e803ba84aa77519f55db065310073119e3b22f6c32961e7b6ba2e1dd1581aec4`.

The same WorkerLoop and port automatically authorized the first reservation,
observed its explicit no-output infrastructure fault, finalized the actual chain
expiry, drained rights and reached `settled`. Only then did the API accept
generation 2, followed by each role's exact signed consent and the second
provider's on-chain acceptance. Durable discovery supplied the new binding;
the driver never manually prepared/authorized it or inserted it into the port
registry. The resident worker executed the pinned Docker workload, verified and
submitted its output, waited through the real challenge period, claimed once,
and again reached `settled`. The archived first workflow retains its terminal
phase, empty receipt and six recorded infrastructure errors; the replacement
has a separate clean workflow scope.

Final ledger: **1,000,000,000,000 raw deposited = 1,000,000,000,000 raw withdrawn**,
with available/locked/pending/claimable all zero. Generation 1's refund returned
to available job escrow and financed generation 2; it was not withdrawn to the
customer. Physical escrow backing covered recorded obligations. Remaining
provider/verifier/arbitrator liabilities were all zero. Reopening the API journal
preserved both chain bindings. All three artifact obligations closed under actual
finality; early deletion was rejected and a separately labelled simulated
retention/grace clock permitted deletion later.

Ruff F-class lint, workflow YAML syntax, protocol/docs checks, production-spec
structure with its existing seed exception, and diff whitespace checks passed.
Git transport is available. GitHub GraphQL returned `Forbidden` in this environment,
so the new remote CI results are **not asserted** by this report.

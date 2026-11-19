# PR #133 global request identity and terminal crash recovery

This follows the review of `b8b2d79`. Its normal resident readmission results are
retained as [historical evidence](compute-pr133-readmission-validation.md).
Normal generation replacement remains supported; this correction addresses
cross-task global idempotency, interruptions inside terminal cleanup, and native
Python installation selection. ADR0068 describes the local recovery interfaces.
Runtime spec51/FL12 and Rust/runtime sources remain unchanged.

## Evidence boundaries

The reviewed CI run failed before pytest in both Python and Privacy PyO3 jobs.
Installing Torch in the parent interpreter's visible site-packages did not prove
that the restricted subprocess selected that same installation. Its failure is
not a distributed training timeout or a successful test skip. The new preflight
must retain bounded diagnostics even when importing Torch fails.

The integration harness's optional `--crash-after-drain` fault interrupts the
service immediately after the real PostgreSQL drain transaction commits, while
its resource lease and verifier/arbitrator service slots still remain. It closes
and reopens the control/journal/port, clears the in-memory binding registry, and
uses a new owner only after the actual coordinator lease expires. This is
explicit **in-process service reconstruction**, not an OS process kill. Chain
state, PostgreSQL and Docker execution remain real. Artifact deletion alone uses
a simulated retention clock after finalized obligations close.

One development host and designated roles do not establish physical multi-host,
GPU, commercial independence or production-policy acceptance. Remote CI results
must be checked separately; the earlier API endpoint was denied and the current
job web page returned 404 in this environment.

## Global idempotency and interpreter evidence

The independent API audit passed **42 tests**, including five portable
cross-task regressions with actual spawned API processes. Those five tests fail
against the preceding `b8b2d79` implementation: both conflicting requests can
broadcast and cache ownership can change. The corrected code admits one global
request identity, rejects a conflicting payload, and preserves the winning
response; a rejected logical claim can be retried with a new request key.

Before the clean-install NumPy correction, the runtime-library change's
distributed/network/gang/review/adverse suite passed **52 tests**, including
normal and reversed-start-order actual HTTPS CPU training. Final dependency
acceptance is recorded below. The retained
[shared-Python experiment](compute-pr133-shared-python-runtime.json) uses a private
copy of a real CPython shared library and a small launcher. Only that fixture
copy's compiled prefix is changed; the original library SHA256 is recorded and
the installed interpreter/library is not modified. With real Torch 2.10.0+cpu
visible at the fixture installation, removing its loader path makes the same
executable select a different library/prefix and lose Torch visibility. The
corrected environment derives just the verified, currently loaded interpreter
library directory and restores the prefix and successful real-Torch preflight.

This is direct local causal evidence for runtime-library/prefix drift, not proof
that the inaccessible historical GitHub runner had precisely that configuration.
The [normal native preflight](compute-pr133-runtime-preflight.json) also records
actual parent and restricted-child diagnostics plus reviewed code hashes. Both
CI jobs now create separate, fresh virtual environments and use `--no-user`
installation. The privacy wheel is built explicitly for, and installed into, its
job's same interpreter. This makes dependency placement independent of the
self-hosted runner's user-site or previously installed packages. Both jobs retain
stdout/stderr artifacts and display bounded failure diagnostics before pytest,
without copying arbitrary `LD_LIBRARY_PATH`, `LD_PRELOAD` or the
entire parent environment. Missing dependencies remain hard infrastructure
failures; tests and deadlines are not weakened.

Targeted counts overlap the full regression and must not be added together.

## Frozen implementation checks

| Check | Result |
| --- | --- |
| Full Python with actual PostgreSQL and live Docker | **2209 passed, 23 skipped, 5 warnings**, 149.10 seconds |
| Final cleanup/control/inventory/admission/OCI/remote targeted suite | **83 passed**, 8.77 seconds; includes the 10 dedicated cleanup regressions |
| Independent cleanup/service audit with PostgreSQL | **79 passed**; final dedicated cleanup file separately **10 passed**, overlapping |
| Repository F-class Python lint | Passed (generated protobuf excluded) |
| Protocol manifest and generated documentation | Passed |
| Rust formatting | Passed; Rust/runtime sources unchanged |
| Modified workflow YAML and every shell block of both jobs | Parsed successfully |
| Production genesis structure | Passed with existing seed-policy exception; calibration provenance unverified |

The full Python command fixed OMP/MKL/OpenBLAS threads to one, set
`COMPUTE_TEST_POSTGRES_DSN`, enabled `FLCHAIN_LIVE_DOCKER=1`, and excluded the
separately provisioned `test_e2e.py`/`test_ipfs_client.py` suites. Optional
hardware/environment skips are not passes. The five warnings are existing
Opacus experimental RNG/accountant and PyTorch backward-hook warnings. The prior
571-test Rust/Clippy and WASM build evidence applies to unchanged native sources;
those builds/tests were not repeated for this Python-only correction.

Cleanup regressions interrupt after the drain, resource release, service-slot
release and artifact closure, then reopen the database with empty in-memory
bindings. They also cover already-drained legacy state without an intent,
related evidence duties, fresh-finality rejection, old cleanup while a new
generation is running, and durable fair retries. Chain responses in these
regressions are explicit fixtures, not live-chain evidence.

## Frozen real-chain cleanup recovery

[The retained final report](compute-pr133-terminal-cleanup-smoke.json) is **PASS**.
Its nine implementation-source hashes and driver hash match the final relevant
sources. The unchanged runtime WASM SHA256 is
`e803ba84aa77519f55db065310073119e3b22f6c32961e7b6ba2e1dd1581aec4`.
The later NumPy preflight correction is outside these nine OCI/control source
files and does not change the captured live-path implementation.

Immediately after generation 1's finalized refund and committed local drain,
the injected interruption observed `auth=null`, `resource.released=0` and **two
remaining service slots**. After database/port reconstruction, empty binding
registry and actual coordinator lease expiry, a new owner recovered the exact
old scope: `resource.released=1`, **zero service slots** and queue `settled`.
No old work was recomputed and no new payment was authorized by the cleanup.

That recovered loop then accepted generation 2 through the API and ordinary
signed role/provider consent, executed and verified the actual Docker workload,
waited through the real challenge window and paid once. There was no manual
`prepare()`/authorization or registry insertion. The report records **24
finalized transactions**, with only the deliberately rejected duplicate claim
failing. Its three finalized snapshots conserve escrow and show backing covers
obligations. Final deposited and withdrawn amounts both equal
**1,000,000,000,000 raw (1 CMP)**; other job balances and all four roles' remaining
liabilities are zero. Generation 1's returned funds financed generation 2 inside
job escrow. Three artifact obligations closed under actual finality; deletion
used only the separately labelled simulated retention clock.

## Clean dependency installation, including the discovered NumPy gap

The additional [fresh-environment experiment](compute-pr133-clean-install/summary.json)
created a Python **3.12** virtual environment with both user-site and system-site
packages disabled. It ran the CI-style editable `fl[dev,substrate]` and CPU-only
Torch 2.10.0 installation commands. The original import-only preflight passed,
but both actual training cases failed with `RuntimeError: Numpy is not available`
during distributed object gathering/checkpoint serialization (**2 failed, 2
passed**). The existing developer environment already had NumPy and masked this
missing installation requirement.

NumPy 2.3.5 is now explicit in the Torch/all extras and both CI jobs, matching the
pinned CPU image. Preflight checks NumPy visibility and the actual uint8
`Tensor.numpy().tobytes()` bridge. In the same fresh environment, the new preflight
first rejected missing NumPy; after installing that one declared dependency,
preflight passed, the gang file passed **4 tests in 15.44 seconds**, and **12
native/runtime/dependency regressions passed in 5.77 seconds** without skips.
The auditor independently reran that gang file: **4 passed in 16.26 seconds**.
Each gang-file run includes two real HTTPS CPU training cases and two wire/env
checks, not four training experiments. The retained summary, exact installation
commands, preflight evidence and before/after JUnit files distinguish these runs.

These results do not claim a local Python 3.11 or privacy-wheel rebuild, nor a
successful new remote CI run. The pipeline installs and builds each job into its
own fresh environment and keeps failed preflight diagnostics available for the
remote confirmation.

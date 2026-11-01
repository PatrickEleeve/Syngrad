# PR #133 signer bootstrap and runtime fixture corrections

The review of `e608d3b` closed global request-key contention, terminal cleanup
recovery and native Torch dependency selection. It also confirmed both actual
HTTPS training cases passed in both Python and Privacy CI jobs. Those findings
and the retained [cleanup evidence](compute-pr133-crash-recovery-validation.md)
are not reopened here.

This correction addresses concurrent first initialization of a receipt signer
journal and two runtime tests. Runtime spec51/FL12, receipt encoding/signature
domains, signed intent transactions, native source-origin checks and chain/runtime
sources are unchanged. ADR0069 describes the local bootstrap behavior.

## Signer initialization

WAL selection, full synchronization, schema creation and provider-key identity
binding share a monotonic initialization contention budget. Only SQLite BUSY or
LOCKED errors retry; every failed connection is rolled back when necessary and
closed before another attempt. Schema/identity bind inside a write transaction,
and successful initialization restores the requested timeout for the existing
signing transactions. Identity conflicts and unrelated errors remain failures.

The independent signer suite passed **28 tests**, including multiple rounds of
**eight real spawned processes synchronized before journal construction**. Every
same-key process initializes and obtains the same signature, with exactly one
signer callback. Separate cases exercise different keys, contention at WAL,
schema and identity steps, a real lock bounded by the initialization timeout,
connection cleanup, and existing conflicting-receipt protections.

## External CI boundaries

The reviewed macOS ARM/Python 3.13 wheel job stopped during Rust toolchain download
with a TLS handshake EOF. The calibration job was cancelled during its campaign
step. These are not reclassified as runtime/source failures or successful checks.
GitHub's run API returned `Forbidden` in this environment, so cancellation details
and manual remote reruns could not be confirmed here. A branch update triggers
the existing PR workflows again; their new outcomes remain external validation.

## Runtime fixture validation

The wrong-installation fixture now runs from an isolated directory and explicitly
checks the selected fake module before expecting the production guard to reject
it. This addresses the original difference between running pytest at repository
root and from `fl/`.

The shared-library fixture uses CPython's compiled configuration prefix and two
complete private installations. Both children must start: baseline must report
its exact library/prefix with no Torch, while the selected child must report its
exact library/prefix and execute the real Torch/NumPy preflight. Compiler and
launcher stdout/stderr are saved with bounded lengths before failure assertions.

A locally unpacked official `actions/python-versions` Python 3.11.18 toolchain
reproduced a missing-stdlib bootstrap failure in the old fixture. The final
fixture passes both target tests from repository root and from `fl/` under that
toolchain, independently checked by the audit agent. This explains an observed
local layout failure; unavailable historical CI stderr prevents claiming that
it proves the historical `CalledProcessError` had precisely that cause.

## Local calibration

The existing Python 3.12.14 / CPU Torch 2.10.0 / Opacus 1.5.4 environment completed
all calibration commands: **144 passed, 2 skipped, 5 warnings**, including all
27 audit-campaign tests. The two skips require optional Transformers/PEFT.
Summarization ran on copied evidence and reproduced both tracked summaries
byte-for-byte; tracked reports were unchanged. E0 has 20 PASS; E2 has 11 PASS
and 5 INCONCLUSIVE. Both remain `production_eligible=false`.

This is local calibration execution, not evidence that the cancelled remote
Python 3.11 calibration job completed or that fleet acceptance was achieved.

## Final full-suite checks

All three runs use the final source hashes in
[full-suite-results.json](compute-pr133-bootstrap/full-suite-results.json).

| Environment and working directory | Result |
| --- | --- |
| Fresh Python 3.11.17, `fl/`, general CI dependency set | 2210 passed, 37 skipped; 162.77s |
| Fresh Python 3.11.17, repo root, locally built Privacy wheel plus FL suite | 2254 passed, 30 skipped, 24 warnings; 164.48s |
| Python 3.12.14, `fl/`, real PostgreSQL and Docker opt-ins | 2225 passed, 23 skipped, 5 warnings; 166.86s |

General runs execute `python -m pytest tests/ --ignore=tests/test_e2e.py
--ignore=tests/test_ipfs_client.py`; Privacy executes `python -m pytest
privacy/python/tests/ fl/tests/ --ignore=fl/tests/test_e2e.py
--ignore=fl/tests/test_ipfs_client.py` from repository root. CPU library threads
are bounded to one. Skip reasons and JUnit hashes are retained in the JSON.

The Linux CPython 3.11 Privacy wheel was built with `maturin build --locked
--release` for the fresh interpreter and installed before testing. Its SHA256 is
`1279504a5099c818ba862549520d233750c0115b8dd96334303ad8f665bafcd8`.
This does not validate the failed macOS ARM wheel download job.

Also passed: Ruff F checks, formatting of changed Python files, `cargo fmt`,
protocol manifest/docs checks, production spec validation with the documented
seed-policy exception, workflow YAML parsing, and `git diff --check`. The seed
policy check does not establish calibration provenance. Rust runtime/pallet
sources are unchanged; their prior test/clippy and real-chain evidence is retained,
not represented as newly rerun here.

Retained evidence: [six runtime combinations](compute-pr133-bootstrap/runtime-matrix.json),
[local relocated-toolchain failure stderr](compute-pr133-bootstrap/relocated-toolchain-before.stderr.txt),
and [local calibration commands/results](compute-pr133-bootstrap/local-calibration.json).

## Subsequent remote review and calibration budget

The user's review of `d88bc7c5` reports 19 successful checks and one cancelled
calibration job in run `41252150538`; all three code findings are closed. Both
Python suites and all 12 wheel builds passed remotely according to that review.
The remaining acceptance condition is a completed calibration job, including
campaign tests and both evidence summaries.

The supplied job log places startup-hook entry at 23:23:48 UTC, checkout at
23:30:18, campaign start at 23:31:09 and cancellation at 23:33:53. This is
consistent with exhaustion of the former ten-minute job budget, but the log does
not establish the cancellation cause. Repository comments describe a machine-wide
lock in the runner startup hook; its implementation/configuration is off-repo
and was not inspected or changed here. Runner-side diagnosis should correlate
hook entry, lock acquisition/release and checkout timestamps with the other heavy
jobs before attributing the delay to lock contention.

The calibration job now has a bounded 25-minute budget, allowing the observed
roughly 6.5-minute startup delay, campaign's ten-minute step limit, two two-minute
summary limits and setup headroom. The observed local complete calibration took
4m43; these are ceilings, not expected execution times. Campaign and E0/E2
summaries remain sequential success-dependent steps in the same job, preserving
commands and CPU thread limits without another startup hook. No assertion is
removed, failure ignored or production code changed.

Validation for this workflow-only follow-up: YAML parse, shell syntax, comparison
of every calibration command/environment against the prior workflow, and diff
whitespace checks. Prior full-suite and calibration execution evidence remains
above; it was not rerun for this timeout/step-label-only change. GitHub API access
still returns `Forbidden`, so a successful new remote calibration run cannot be
claimed here. Push triggers the existing PR workflow; merge remains conditional
on campaign and both summaries completing successfully.

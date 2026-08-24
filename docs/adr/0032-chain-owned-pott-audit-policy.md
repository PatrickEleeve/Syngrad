# ADR 0032: Chain-owned PoTT audit policy and tri-state verdicts

Status: Accepted for runtime spec 32 / FL protocol 2.

## Context and invariant

A PoTT `PASS` is an assertion about worker computation. It is valid only when
every beacon-selected step was deterministically re-executed under one policy
known to the whole committee. Missing data availability, an unsupported
model/runtime, an incompatible verifier fingerprint, or an RPC/execution
failure is not evidence that the worker cheated.

Before spec 32, a structurally valid reveal could produce `passed=true` with
zero re-executed steps, and each verifier could choose epsilon from its local
environment. Honest committee members could therefore disagree or cast an
unsubstantiated worker verdict.

## Decision

- Audit results are `PASS`, `FAIL`, or `INCONCLUSIVE`. `PASS` requires a
  non-empty selected set and `steps_checked == steps_reexecuted ==
  expected_steps`. `INCONCLUSIVE` makes the voter abstain.
- Epsilon, the minimum re-executed-step count, the model/runtime fingerprint,
  and the calibration-manifest hash live in immutable on-chain audit policies.
  A task is pinned before work starts and each scheduled audit snapshots the
  policy id.
- The v2 vote commitment and PoTT evidence digest bind `policy_id`. Python and
  Rust share golden vectors for the exact SCALE/hash preimages.
- Production-style `RequireTranscript` submissions require both an audit
  policy and an epoch-effective dataset commitment. Self-reported
  `num_samples` is capped by that commitment's `n_records`.
- `protocol/current-capabilities.json` and generated current-implementation
  tables make interface/version drift a CI failure.

## Rejected alternatives

- Treating missing re-execution as `FAIL` was rejected because verifier or DA
  failure is not worker misconduct and would enable infrastructure-induced
  slashing.
- Keeping epsilon as an environment variable was rejected because it makes
  the consensus-facing verdict depend on local configuration. A local override
  remains available only behind an explicit development flag and still needs
  an on-chain policy id for v2 voting.
- Appending the policy to `TrainingTaskData` was rejected to avoid changing
  that SCALE layout. Independent maps make the change additive and permit a
  task-level lock plus per-audit snapshot.
- Silently minting a default policy when none exists was rejected. Missing or
  malformed policy state remains inconclusive/fail-closed.

## Compatibility and rollout

This adds fl-pow storage, events, errors, and calls 13/14; changes the audit
vote/evidence domains; and moves production round contexts to FL protocol 2.
No occupied or retired call index is reused. The repository is still in its
testnet phase, so spec 32 uses a documented testnet reset rather than migrating
open v1 audit commitments, saved sidecar votes, or prior round-context
preimages. Historical data may be read from an archived pre-reset chain but
must not be submitted as new protocol-2 work.

Fleet epsilon calibration is not established by unit tests. Operators must run
`scripts/calibrate_audit_epsilon.py` across the actual worker/verifier hardware,
publish the calibration manifest, and configure matching 32-byte fingerprints
before claiming production readiness.

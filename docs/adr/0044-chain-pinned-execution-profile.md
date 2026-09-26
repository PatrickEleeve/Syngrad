# ADR 0044: Make leaving the chain-pinned execution profile an audit FAIL

## Status

Accepted. Python verifier/worker semantics only: runtime `spec_version` 39,
`FL_PROTOCOL_VERSION` 6, SCALE layouts, call indices and every signature/proof
domain are unchanged.

## Problem

A transcript whose committed hyperparameters (batch size, clipping, learning
rate, optimizer, dtype) differ from the calibrated profile made an honest
verifier abstain (`INCONCLUSIVE`), so it could never be slashed. The docs
treated this as a wasted-audit-capacity issue. It is worse than that:

* the same commitment is paid normally whenever it is **not** audited (75% of
  commitments at the runtime's 25% audit probability);
* when it is audited, the worker is only withheld for that contribution;
* so a worker training with, say, `batch_size = 1` instead of 8 does about an
  eighth of the compute and has positive expected profit. The S8 bond
  inequality assumes a detected cheat is slashed, and this cheat never is.

## Why the chain already defines the profile

The task's `AuditExecutionPolicyData.model_runtime_fingerprint` hashes the
whole execution profile (`runtime_profile.build_runtime_profile`): model
structure, optimizer class and every parameter-group value (learning rate,
momentum, …), dtype, batch size, clipping bound, `scale_log2`, the calibrated
image digest and the replay source digests. The policy is fixed when the task
is assigned (`TaskAuditPolicyLocked`), before any training.

A verifier derives `expected_hyper_params` only after its locally computed
fingerprint equals that chain fingerprint (`scripts/verifier_loop.py`). Its
expected profile is therefore the chain's profile, not a local preference.
`training_commitment` binds the worker to the hyperparameters it reveals. A
difference between the two is a deviation the worker chose.

## Decision

1. **Auditor.** When the policy provider sets
   `expected_hyper_params_chain_bound: True` (exactly the boolean), a
   committed profile outside it yields `execution_profile_mismatch`, which is
   a FAIL and therefore slashable. Without that flag (any other provider, or
   one whose fingerprint did not match), the previous abstention is kept
   unchanged. `scripts/verifier_loop.py` sets the flag only on the
   fingerprint-matched path.
2. **Worker preflight.** At startup with PoTT on, the worker reads the task's
   policy (`task_audit_policy`: `TaskAuditPolicies[task]`, else
   `DefaultAuditPolicy`), computes its own runtime fingerprint, and:
   * production: refuses to start on a mismatch, or when the chain has no
     policy for the task, so an honest worker cannot be slashed for a
     misconfiguration;
   * `local`/`devnet`: logs `execution_profile_mismatch` /
     `execution_profile_unchecked` and continues;
   * against the checked-in public-testnet seed placeholder (`[1;32]`):
     continues and logs `execution_profile_uncalibrated_seed_policy`. No
     verifier runtime can match a placeholder, so no audit can FAIL anyone
     under it, and refusing would only halt an uncalibrated testnet.

## Why no protocol or runtime change

The earlier proposal added an `execution_profile_hash` to both the policy and
`TrainingTranscriptMetaData`, with an admission check (spec 40 / protocol 7,
testnet reset). Deterrence does not need it: the policy fingerprint already
publishes the profile before training, and audit-time FAIL restores the
slash. Admission-time rejection would additionally stop off-profile
commitments from being *paid* when they are not audited. Under this ADR such
commitments carry the same risk as any other unaudited cheat: they are paid
unless selected, and slashed when selected. The S8 inequality prices exactly
that. Admission-time profile binding remains a candidate for the next protocol
version, where it would also let open admission reject honest
misconfiguration without an audit.

## Operational requirements

Workers and verifiers must run the calibrated image with `FLCHAIN_CAL_IMAGE`
set to its digest (the production compose overlays already do this) and the
calibrated `WORKER_MODEL`/`BATCH_SIZE`/`MAX_GRADIENT_NORM`. A production
worker that does not will now refuse to start instead of silently producing
unslashable off-profile work.

## Tests

* `fl/tests/test_transcript_audit.py`: a chain-bound profile mismatch is FAIL
  with exactly `execution_profile_mismatch`; a chain-bound match passes; a
  flag of `False`, `None`, `"true"` or `1` still abstains.
* `fl/tests/test_worker_profile_preflight.py`: a matching fingerprint is
  verified; production refuses a mismatch and a missing policy; `devnet`
  reports both; the seed placeholder neither blocks nor verifies.

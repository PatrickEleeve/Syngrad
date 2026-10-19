# ADR 0050: Hardware-class-scoped tasks (Apple M-series, CUDA)

## Status

**Accepted; the chain side is implemented in runtime spec 42.** Rollout step 2
below is done: fingerprint declarations, filtered assignment and filtered
committees. Steps 3 and 4 (CUDA runtime-profile facts and deterministic mode,
then the arm64 image) are separate work. The change touches fingerprinted
runtime sources (`chain_client.py`, `worker.py`, `verifier_loop.py`), so
existing calibrated policies must be re-signed on the new sources.

## Problem

A PoTT audit can only compare a worker's step against a re-execution on the
same numeric platform. The chain encodes that as one
`model_runtime_fingerprint` per audit policy (ADR 0044), and each task locks
one policy (`TaskAuditPolicies`). Today every calibrated policy is x86-64 CPU
(`cpu-v1`). Two other platforms are wanted:

- **Apple M-series** (arm64): a different torch build (no MKL, different
  BLAS/oneDNN kernels, NEON instead of AVX). It is a different fingerprint by
  design, not by accident: its rounding and tie behaviour must be measured,
  not assumed.
- **CUDA GPUs**: GPU kernels differ per GPU architecture (cuDNN picks
  algorithms per device) and are non-deterministic by default (atomic adds
  in convolution backward).

The chain already supports several policies side by side
(`AuditPolicies` id → policy, `TaskAuditPolicies` task → id). Two paths
are still hardware-blind, and both break a non-x86 task:

1. **Assignment.** `task-registry::assign_task` draws from every active
   worker. An M-series worker assigned to an x86 task fails its
   execution-profile preflight (`worker.preflight_execution_profile`) and
   never commits, so the shard misses its cohort.
2. **Audit committees.** `fl-pow::draw_audit_committee` draws from the whole
   `VerifierList`. A verifier whose local fingerprint differs from the task
   policy abstains (`verifier_loop`, invariant 5). The committee threshold is
   7/7, so one mismatched member makes every audit of that task
   INCONCLUSIVE, and a minority-platform task could never PASS.

Nothing is unsafe today: a mismatch always abstains and never slashes. It
only means a mixed fleet cannot run non-x86 tasks.

## Decision (proposed)

**One platform per task. The runtime fingerprint is the platform key.**

No new hardware taxonomy is introduced. A worker or verifier declares the
runtime fingerprints it can reproduce, and the chain matches them against
the task policy's `model_runtime_fingerprint`:

- `register_worker` / `register_verifier` (or a new `set_runtime_profiles`
  call) take a bounded set, `BoundedVec<[u8; 32], ConstU32<8>>`, of
  fingerprints. The daemon derives each one locally, exactly as the
  preflight already does, for every model configuration it serves. The
  fingerprint includes the model, batch size, clipping and scale, so one
  machine may advertise several.
- `assign_shards` only considers workers whose set contains the task
  policy's fingerprint.
- `draw_audit_committee` only draws verifiers whose set contains the
  fingerprint snapshotted for that audit. The pool-size and delegate-fallback
  checks count eligible verifiers per fingerprint, not the raw pool.

**Why self-declaration is enough.** The declaration is an eligibility
filter, not evidence. A worker that lies about its platform fails its own
preflight and misses rounds, which task-registry reliability already
penalises. A verifier that lies abstains when it replays. Neither can move
a verdict: PASS/FAIL still requires a genuine fingerprint-matched replay.

**Upgrade path.** Fingerprints change with every release (they hash the
replay sources), so daemons re-declare on start. A task keeps its locked
policy; new releases need a new calibrated policy, as today.

## As implemented (spec 42)

- Storage: two separate maps, `TaskRegistry.WorkerRuntimeFingerprints` and
  `TaskRegistry.VerifierRuntimeFingerprints`
  (`AccountId -> BoundedVec<[u8; 32], ConstU32<8>>`). Keeping them out of the
  worker/verifier records means no storage migration.
- Calls: `set_worker_runtime_fingerprints` (19, active registered worker) and
  `set_verifier_runtime_fingerprints` (20, account in `VerifierList`). Each
  replaces the set; entries are non-zero and distinct; empty clears. A worker's
  set is cleared by `set_worker_active(false)` and `deregister_worker`, a
  verifier's by `unbond_verifier` and `claim_unbonded_verifier`. There is no
  slash path that removes a verifier from the pool, so none needs a cleanup.
- Undeclared accounts are **ineligible** (strict). A lenient rule would let an
  undeclared verifier into a 7/7 committee and recreate the INCONCLUSIVE
  problem this ADR fixes.
- Assignment: `assign_task` and the auto-assign crank ask the runtime-wired
  `TaskRuntimeFingerprint` (fl-pow) for the task's requirement. fl-pow resolves
  `TaskAuditPolicies[task]` else `DefaultAuditPolicy` and **pins** the resolved
  id into `TaskAuditPolicies` when absent, so assignment and the later audit
  snapshot cannot resolve different policies. No policy at all means no
  filter. A policy id without a stored policy keeps the task Pending. The
  full-schedule check runs on the filtered workers, so too few matching
  workers is `NotEnoughWorkers`, never a partial schedule.
- Committees: `draw_audit_committee` and `draw_challenge_committee` keep only
  verifiers that declared the fingerprint of the policy snapshotted for that
  audit. The bootstrap latch `DelegateFallbackClosed` closes only when the
  matching candidates reach `MinAuditCommitteeSize`.
- Daemons: the worker declares its locally derived fingerprint before it
  waits for shards (plus the public-testnet seed placeholder when the task
  policy is that seed, which its preflight already accepts).
  `verifier_loop` declares one fingerprint per `VERIFIER_SCALE_LOG2S` scale
  (default `16`) when its account is pooled. In production both refuse to
  start when the declaration fails.
- Seed policy: verifiers never declare the public-testnet seed placeholder,
  because no replay can match it. Seed-policy audits therefore draw no
  pooled committee (`AuditCommitteeUnavailable`, or the delegate fallback
  while the latch is open). Before spec 42 such a committee was drawn but
  every member abstained, so the outcome, no verdict, is the same.

## Platform notes

### Apple M-series

- **Supported form:** the arm64 Linux worker image under Docker on macOS.
  That is one torch build, the same one used on arm64 Linux servers.
  Native macOS (Accelerate or MPS backends) would be a separate platform,
  out of scope for now.
- **Calibration hardware:** GCP has no Apple silicon. Evidence that M-series
  hosts reproduce each other needs real Macs: the operator's own machines,
  or rented cloud Macs (AWS EC2 Mac is billed per dedicated host with a
  24-hour minimum). An Axion/Ampere arm64 campaign on GCP establishes the
  arm64 image but not Apple's microarchitecture, since the SIMD capability
  line is no longer hashed (ADR 0048 context). Whether Apple and Axion hosts
  may share one policy is an empirical question for a cross-host campaign.
- **Tie replay (ADR 0048)** is backend-independent and applies unchanged.

### CUDA

- **Runtime profile** gains device facts: execution device `cuda`, GPU name
  and compute capability, CUDA runtime and cuDNN versions, driver major
  version, and the determinism settings (`torch.use_deterministic_algorithms`,
  `CUBLAS_WORKSPACE_CONFIG`, `cudnn.benchmark = False`). Replay must run in
  deterministic mode, and the worker must train in it too, or its own
  trajectory is not reproducible.
- **Platform granularity:** to start, one policy per GPU architecture
  (for example T4/sm_75, L4/sm_89, A100/sm_80, H100/sm_90). Verifiers need
  the same class of GPU. CPU replay of GPU training is not planned: the
  rounding spread is likely too large to keep single-skipped-step detection.
- **Calibration cost:** GPU quota on a new GCP project is usually zero and
  must be requested. Two T4 or L4 hosts cost roughly US$0.4–1.5 per hour
  each.

## Out of scope

Mixed-platform tasks (x86 and arm64, or CPU and GPU, in one task) would need
a policy holding several fingerprints plus a cross-platform ε, and that ε is
likely too large to detect skipped steps. Revisit only if measured
cross-platform spreads say otherwise.

## Open questions

1. Which GPUs should be supported first (consumer RTX cards, or cloud
   T4/L4/A100)? This decides the calibration hardware and cost.
2. Should M-series calibration use the operator's Macs or rented cloud Macs?
3. Order: CUDA first or M-series first?

## Rollout

1. Finish `cpu-v1` on the current code.
2. **Done (spec 42).** Fingerprint-set registration, filtered assignment and
   filtered committees. No storage migration was needed (separate maps).
   Deploy workers and verifiers on spec-42 daemons together with the runtime
   upgrade: until an account declares, the chain will not schedule it or draw
   it. Re-sign the x86 policies on the new sources.

   **The bootstrap delegate fallback is not fingerprint-filtered.** While the
   latch is open, a task whose platform has fewer than
   `MinAuditCommitteeSize` matching verifiers is audited by the active
   delegates (`T::AuditCommittee::members()`). Delegates on another platform
   abstain, so those audits are INCONCLUSIVE: never a wrong slash, but never a
   PASS either. Open GPU or arm64 tasks only after at least seven verifiers
   have declared that platform's fingerprint.
3. Add CUDA runtime-profile facts and a deterministic mode, then run one
   GPU-class campaign.
4. Build and calibrate the arm64 image, then run the M-series campaign.

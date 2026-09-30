# Campaign `cpu-v1` — operator decision record

Status: **RUNNING on `2431d07`** (spec 40 / ADR 0047, "stop verifying VSS
NIZKs on chain"). The campaign was paused before `up` on the earlier commit
`985971e` and restarted from the `image` phase on `2431d07`; see §4 for that
halt and §5 for the restart.

`EPSILON_CEILING = 0.0005` was pre-committed during the paused attempt, before
any validation round existed anywhere, and is reused verbatim (§1, §5).

Campaign: `cpu-v1` · profile `mnist-cnn`, k=50, m=3, batch=8, clip=10.0,
`scale_log2`=16 · gate `confidence=0.95`, `max_fp=0.001`, `epsilon_scale=6`.

---

## 1. `EPSILON_CEILING = 0.0005` (5.0e-4)

Pre-committed before any validation data existed, as
`docs/FLEET_CALIBRATION.md` requires ("The operator must choose an ε ceiling
before looking at validation results"). No validation round had been emitted
when this value was fixed — the campaign had not passed `up`.

### The rule being applied

The runbook defines the ceiling as an adversarial sensitivity bound: *the
largest tolerance that still catches the minimum fabricated update the
deployment intends to detect.*

Audit check 4 (`fl/flchain_fl/transcript_audit.py`) computes
`deviation = ‖θ_recomputed − θ_claimed‖_∞` and FAILs when
`deviation > epsilon`. So the ceiling must be expressed in that same L-inf
metric on the parameter state.

### What the minimum fabricated update is

The unit of fraud in this protocol is a **skipped training step**: the worker
claims k steps and is paid per admitted commitment, so the cheapest possible
fabrication is to claim a step and not apply its parameter update. This is
the threat model the design already states — `CLAUDE.md` §0 bound 1 and
`docs/FLPOW_SECURITY.md` quantify evasion as "skipping j/k steps evades all m
probes with probability ((k-j)/k)^m", i.e. fraud is counted in skipped steps.

If a step is claimed but not applied, an honest re-execution of that step
differs from the claimed `state_after` by exactly that step's genuine
parameter update. Therefore:

> ε must stay strictly below the L-inf magnitude of one genuine training
> step, or a worker that does nothing on a probed step passes check 4.

### Measurement (in the exact calibration profile)

`‖θ_after − θ_before‖_∞` was measured for **every** step of full k=50
trajectories, reusing the emitter's own code path from
`scripts/calibrate_audit_epsilon.py` — same `build_mnist_trainer`, same
`PrfIndexLoader`, same `derive_round_seed`/`_round_randomness`, same
`TranscriptRecorder`, batch=8, clip=10.0, `scale_log2`=16.

Two samples were taken; the larger one governs.

| statistic | 20 rounds / 1000 steps | 60 rounds / 3000 steps |
|---|---|---|
| minimum | 5.06e-3 | **3.43e-3** |
| p0.1 | 6.47e-3 | 4.45e-3 |
| p1 | 8.16e-3 | 7.15e-3 |
| p5 | 1.21e-2 | 1.04e-2 |
| median | 2.84e-2 | 2.61e-2 |
| maximum | 1.19e-1 | 1.37e-1 |

The weakest genuine step observed over 3000 steps is **3.43e-3**. Widening
the sample lowered the observed minimum (5.06e-3 → 3.43e-3), so this is a
sampled lower bound on the tail, not a proven floor; the margin below is
stated against the 3000-step figure.

### The choice

`EPSILON_CEILING = 5.0e-4`, i.e. about **1/7 of the weakest genuine step**.

- **Detection:** any fabrication whose L-inf signature is ≥ 5.0e-4 is caught
  when probed. The weakest fully skipped step observed has signature
  3.43e-3, giving a **~6.9× margin** over the worst of 3000 sampled steps.
- **Not over-tight:** 5.0e-4 is 32× the quantization unit
  `2^-16 = 1.53e-5` (below which a perturbation is invisible to the state
  hash, so a tighter ε buys no detection and only manufactures false
  positives) and 4× the development floor `8·2^-16 = 1.22e-4`.
- The ceiling is a **hard upper bound**: `fit` is blocked if the fitted ε
  from honest cross-machine deviation exceeds it. If that happens, the
  ceiling must NOT be raised to make `fit` pass — that would defeat the
  purpose of pre-committing it. A block is a real finding: it would mean
  honest cross-machine noise is within ~7× of the minimum fabrication
  signature and this profile lacks adequate separation.

### Scope of this derivation

It depends only on training dynamics, not on chain plumbing. It must be
re-measured if a future commit changes `model_zoo.py`, `trainer.py`,
`data_loader.py`, or the `pott.py` quantization scale. A change confined to
e.g. `chain_client.py` moves the runtime fingerprint but does **not**
invalidate this number.

---

## 2. Attestations — NOT YET SET

`ATTEST_INDEPENDENT_VALIDATION=1` and
`ATTEST_PRODUCTION_PROFILE_SCOPE=1` were authorized by the operator for the
`finalize` phase. `finalize` was never reached, so neither has been applied
to any artifact. The reasoning below is recorded for the re-run, including
one unresolved gap that a reader must not miss.

### `ATTEST_INDEPENDENT_VALIDATION=1` — basis

The two hosts are `n2-standard-16` in `us-central1-a` and `n2d-standard-16`
in `us-central1-b`: different zones and different CPU microarchitectures
(Intel vs AMD, both x86_64), hence two directed environment strata at the
Bonferroni-adjusted 3,688 held-out rounds each. Different zones are distinct
physical hosts, which is what the attestation asserts.

Recorded limit, not covered by the attestation: both VMs come from a single
cloud provider. The runbook is explicit that this is the campaign's host
scope and is *not* evidence of independently operated production nodes (B2).

### `ATTEST_PRODUCTION_PROFILE_SCOPE=1` — basis and an open gap

Operator authorization: production will run only the calibrated
configuration.

**Unresolved gap, stated plainly.** `docs/FLEET_CALIBRATION.md` warns: "Each
trial currently constructs a fresh trainer before its k-step trajectory. It
therefore does not establish the numerical spread of later global checkpoints
or rebased model states... Do not use `--attest-production-profile-scope`
unless the launch lifecycle is actually restricted to that calibrated
fresh-state profile."

The deployed worker does **not** match that fresh-state profile. Commit
`2005759` ("start every round from the chain-verified global model") makes
every production round begin from a rebased global checkpoint — exactly the
case the calibration does not cover. So this attestation holds only if the
launch is operationally restricted to fresh-state rounds, which the current
worker code contradicts.

Two further restrictions the attestation silently requires:

- **Difficulty:** the campaign establishes the false-positive bound only at
  k=50. Runtime bounds are 50–500 and there is no consensus flag freezing
  adaptive difficulty, so production must pin k=50 operationally or a
  campaign covering the intended range must be approved first.
- **Data:** the profile is the deterministic synthetic fixture. Task
  admission does not enforce dataset classification, so private-data tasks
  need a separate calibrated/data-governance profile.

Setting this flag is an operator commitment to those restrictions, not
evidence that they hold. Anyone reading the resulting manifest should treat
the checkpoint-lifecycle item above as an open gap rather than a cleared one.

---

## 3. Script version change mid-campaign — no local deviation remains

### 3a. Switched to `f35741d` partway through the campaign

The campaign started on the `2431d07` version of
`scripts/gcp/fleet_calibration.sh` and was moved mid-flight to the version from
**`f35741d`** ("move private bundles VM→VM through a staging bucket").

Two reasons, both encountered in this campaign rather than anticipated:

1. **A single IAP SSH session does not survive a phase.** The first
   `calibrate` attempt died with `client_loop: send disconnect: Broken pipe`
   → `return code 255`. That was not a calibration failure: the detached
   remote work kept running, and 12 of 20 shards were already on disk. Worse,
   the orphaned process group was later reaped by sshd, so VM A silently
   stalled at 16/20 — an interrupted phase could look finished while being
   incomplete.
2. **The operator asked that private data not consume local resources.** The
   old `relay()` streamed every private bundle VM → operator workstation → VM.
   At validation size that is ~30 GB per direction, and this workstation
   repeatedly killed processes under memory pressure during the campaign.

`f35741d` addresses both: remote commands run detached with short polling SSH
calls and a dropped poll is retried, and private bundles move VM→VM through a
private campaign-scoped Cloud Storage bucket (uniform access, public access
prevention, `objectAdmin` to the VM identity on that bucket only). The sender
publishes a SHA-256 list, the receiver verifies every file, restores mode
0600, and deletes the staged objects; a failed check keeps them for retry and
a verified directory is skipped on rerun. `down` deletes the bucket, and a
3-day lifecycle rule covers a missed `down`.

Consequences for this record:

- The interim local `ssh_vm` patch described in earlier versions of this file
  has been **discarded**; `f35741d` supersedes it. There is now **no local
  modification** to the campaign script.
- The transport change is an official runbook change (`docs/FLEET_CALIBRATION.md`
  is updated in the same commit), not an operator deviation.
- Private bundles already moved by the old operator relay were **re-transferred
  through the bucket and SHA-256 verified**, so every bundle used as evidence
  travelled the documented path. Re-running skips completed shards and reports
  (`test -s` guards), so no measurement was redone.

### 3b. Build plumbing — fixed upstream, no longer a deviation

Two build-plumbing problems blocked Cloud Build on the first attempt. They
were worked around locally then, and `2431d07` has since **upstreamed both**
as parameters, so these two are no longer local modifications (the working
tree was clean at the restart, before the §3a patch was applied).

- `BUILD_MACHINE_TYPE`, default empty → the default build pool.
- `BUILD_TARGETARCH`, default `amd64` → passed as `--build-arg TARGETARCH=`.

The original failures, for the record:

1. **Removed `options: machineType: E2_HIGHCPU_32`.** Cloud Build returned
   `FAILED_PRECONDITION: due to quota restrictions, Cloud Build cannot run
   builds of this machine type in this region` — a fresh project has no quota
   for custom build machine types. Dropping it falls back to the default
   build pool.
2. **Added `--build-arg TARGETARCH=amd64`.** `docker/Dockerfile.worker`
   declares `ARG TARGETARCH` with no default and BuildKit normally populates
   it; the `gcr.io/cloud-builders/docker` classic builder leaves it empty, so
   the build died on `unsupported worker image architecture:`. Both
   calibration hosts are x86_64, so `amd64` is what BuildKit would have set,
   and it selects the CPU `torch==2.10.0` wheel the documented profile
   requires.

Neither affects what goes into the image, only how it is built: the image is
still built from `git archive <ref>` with the same Dockerfile and the same
Debian mirror build args, and every phase still consumes it by `@sha256`
digest. Neither changes the runtime fingerprint, which is computed inside the
image from the source inventory.

---

## 4. Halt

Paused on operator instruction before `up`, because spec 40 will modify
`fl/flchain_fl/chain_client.py`.

Verified: `chain_client.py` is a member of `RUNTIME_SOURCE_FILES` in
`fl/flchain_fl/runtime_profile.py`, and the runtime profile requires an exact
per-file SHA-256 inventory whose key set must equal that tuple. Editing it
therefore changes `model_runtime_fingerprint`, which the candidate and
manifest freeze — so an image and any ε evidence produced from commit
`985971e` would not match the deployed commit. The runbook states the same
rule: "The runtime fingerprint covers the replay/auditor source, so calibrate
the commit you deploy. Evidence from an earlier commit does not carry over."

State at the halt:

- `main` at `985971e`; no VM was ever created (`instances list` → 0 items);
  no calibration, validation, candidate, manifest or policy artifact exists.
- The image build on `985971e` is **superseded and must not be used as
  evidence.** It was allowed to finish only to confirm the two fixes in §3
  work, so the re-run does not hit them again. It succeeded, which confirms
  both: the default build pool is usable, and `TARGETARCH=amd64` carries the
  `torch==2.10.0` CPU install and its in-Dockerfile version/CUDA assertion.
  For traceability, the superseded artifact is
  `us-central1-docker.pkg.dev/flchain-calib-114444/flchain/flchain-worker@sha256:321f4a7c1917d8af98dd9414af84cdfa788043138cd7f910d711123a69f1a3e5`
  (tag `cal-985971e0ce8c`). It is built from the wrong commit for spec 40 and
  must be rebuilt, not reused. No `image-digest` file was written locally,
  because the local build process was killed for host memory pressure while
  the server-side build continued; this affected only the local status
  poller, not the build or any campaign state.
- §1 (`EPSILON_CEILING = 0.0005`) stands and is reused as-is, since spec 40
  touches chain plumbing rather than training dynamics (see §1 scope). If
  spec 40 also changes the trainer, model zoo, data loader or quantization
  scale, re-run the §1 measurement first.

Re-run: set `FLCHAIN_REF` to the new commit and start again from `image`.

---

## 6. `fit` BLOCKED by the pre-committed ceiling on `e6d6919`

The campaign reached `fit` with a clean calibration corpus and **stopped
there**. The ceiling was not raised. `validate` was not run, and no manifest
or policy exists.

### The corpus was sound

All 40 reports (20 per direction) on the fixed image
`@sha256:f60f1320…` from `e6d6919`:

- `runtime_compatible: true` — 40/40 (was 0/40 before the fix)
- `production_evidence_ready: true` — 40/40
- `distinct_host_ids: true` — 40/40
- `inconclusive_rounds: 0` — total across all 40
- `(emit, audit)` pairs: `(host-a, host-b)` ×20 and `(host-b, host-a)` ×20
- one `model_runtime_fingerprint` across all 40: `b37952207cbe…`
- 16,000 summed rounds; 2,400 step observations

Cross-family audits (Intel AVX512 ↔ AMD AVX2) are therefore determinate, which
is what `e6d6919` set out to restore.

### The blocker

```
epsilon          0.001879      (= ceil(8 × 2.348e-4) at scale 6)
epsilon_ceiling  0.0005
selection_ready  false
blockers         ["candidate epsilon 0.001879 exceeds safety ceiling 0.0005"]
```

`fit` selects `max` over per-shard recommendations, and that maximum is driven
by **one step observation out of 2,400**:

| | max L-inf deviation |
|---|---|
| 2,399 of 2,400 observations | ≤ 1.79e-7 (median **2.98e-8**) |
| `host-b-8`, round 88, step 19 | **2.348e-4** |

That single sample is ~4 orders of magnitude above the median and ~1,300× the
next largest. Emission is deterministic in `(campaign, phase, round)`, so it
is a **reproducible property of this profile, not flakiness**.

### Why the block is correct on the merits, not merely procedural

§1 fixed the ceiling at `5.0e-4` because the weakest genuine single training
step measured `3.43e-3` in L-inf, and a skipped step is the cheapest
fabrication the audit exists to catch. An ε of `1.879e-3` sits only **1.8×**
below that weakest genuine step, so a worker that performed no update on a
probed step would be nearly indistinguishable from an honest one. Accepting it
would keep the false-positive gate happy while gutting the detection the gate
is supposed to protect — exactly the failure mode an operator-precommitted
ceiling exists to prevent.

The ceiling was therefore left at `5.0e-4` and `fit` left blocked.

### The real finding

This profile's honest and adversarial signals are too close together:

```
honest cross-family tail   2.348e-4
minimum fabrication        3.43e-3     (~15× apart)
conventional margin        8×          → no ε satisfies both
```

With a margin of 8, **no ε is simultaneously false-positive-safe and
detection-sensitive** for mixed AVX512/AVX2 hosts at `mnist-cnn`, k=50,
batch=8, fp32, `deterministic_algorithms: false`. Note the corpus found
exactly one such event in 2,400 observations, so the true tail is
uncharacterised — it may be worse.

### Open options (operator decision, not taken here)

1. **Shrink the honest tail.** The profile currently records
   `deterministic_algorithms: false`. Enabling deterministic algorithms,
   pinning reduction order, or raising working precision could remove the
   outlier. Any of these changes the runtime fingerprint, so it requires a
   fresh image and a full recalibration.
2. **Characterise the tail first.** One event in 2,400 observations does not
   bound the distribution. More calibration rounds would establish what ε has
   to cover before any ε is chosen.
3. **Investigate round 88 / step 19 specifically.** If one operation is
   responsible, pinning that op may fix the tail without a blanket determinism
   change.
4. **Re-derive the detection threshold from the attacker model.** If the
   deployment genuinely only intends to catch larger fabrications (multi-step
   skips), a higher ceiling can be justified — but that is a deliberate,
   documented weakening of the security claim, it must be argued from the
   attacker model rather than from a desire to pass, and it is **post-hoc**
   relative to this corpus. The honest form is a fresh pre-committed ceiling
   and a fresh validation corpus, recorded as such.

### Resolution (`c9d132b`, ADR 0048) — none of the four options was needed

The round 88 / step 19 outlier was traced to a **near-tied max-pool window**
in the second pooling layer: the two largest values in one window differed by
only 1.3e-8, and the Intel (AVX512) and AMD (AVX2) hosts picked different
winners, so the gradient flowed through different paths. That is an honest
branch point, not numerical drift that ε should absorb.

`c9d132b` (PR #92, ADR 0048) makes audit re-execution replay **every** winner
of such a near-tied window and take the closest honest result. The fix lives
entirely on the audit side (`step_reexec.py`, `transcript_audit.py`,
`calibrate_audit_epsilon.py`); training (`model_zoo`, `trainer`,
`data_loader`, `pott`) is untouched.

The §1 ceiling of `0.0005` is kept unchanged. The weakest genuine single-step
update is still 3.43e-3, and a skipped step differs from *every* honest replay
branch by roughly a full step update, so taking the closest branch cannot pull
a skipped step inside the tolerance.

**The 40 reports and blocked candidate from `e6d6919` above are void.**
`step_reexec.py` and `transcript_audit.py` are in `RUNTIME_SOURCE_FILES`, so
`c9d132b` moves the runtime fingerprint and that corpus cannot be reused. They
remain in git history as the record of how the outlier was found; the
campaign was rerun from `up` on `c9d132b` (§7).

### Teardown

`fetch` saved the public artifacts (40 reports + the blocked
`epsilon-candidate.json`) to this directory; no private file was copied
(verified: no `*.json.gz`, no `SHA256SUMS`, no `.transferred`). `down` then
deleted both VMs, their disks and the staging bucket — confirmed 0 instances,
0 disks, bucket removed. The private reveal bundles died with the disks.

---

## 4b. First calibration corpus voided — host-detected CPU capability in the build hash

The first complete calibration corpus on `2431d07` (40 cross-audited reports,
20 per direction) is **void and was deleted**. It was never used for `fit`.

**Symptom.** `calibrate` failed with xargs status 123 (a child exited
non-zero). All 40 reports were written but every one carried
`runtime_compatible: false` and `production_evidence_ready: false`, with
`distinct_host_ids: true` and `inconclusive_rounds: 0`.

**Cause.** Diffing the two hosts' `runtime_profile` showed exactly one
differing field, `torch.build_config_sha256`. Printing
`torch.__config__.show()` inside the same image digest on each host explained
it:

```
VM A  n2-standard-4  Intel Xeon @2.80GHz   CPU capability usage: AVX512
VM B  n2d-standard-4 AMD                   CPU capability usage: AVX2
```

Every other line of the build description was identical. `show()` ends with
the SIMD level ATen detected on *this* CPU at startup — a host property, not a
build property — so hashing it made one immutable image fingerprint
differently on every CPU family. No calibration, verifier or worker could ever
match across a mixed fleet.

**This was a fingerprint bug, not an evidence-model problem.** It is fixed in
`e6d6919`, which strips the `CPU capability usage:` line before hashing and
adds `ATEN_CPU_CAPABILITY` to the recorded numeric environment so a host that
was *forced* to a dispatch level stays distinguishable from one that detected
its own. The numeric effect of differing dispatch levels is precisely what
fleet ε calibration is supposed to measure across machine families, so it
belongs in the measurement, not in the identity.

Two workarounds were explicitly rejected, because both would have narrowed
what the campaign can claim in order to satisfy a bug:

- two hosts of the same CPU family — production would then be restricted to a
  single CPU type;
- forcing `ATEN_CPU_CAPABILITY` on both hosts — this pins the instruction
  level rather than measuring across it.

**What the voided corpus did show, for the record** (not admissible as
evidence, since the fingerprints did not match): cross-family agreement was
excellent. Over 60 measured samples with 0 inconclusive,
`max` deviation `5.96e-8`, `p50` `2.98e-8`, `p99` `5.96e-8`, and
`recommended_epsilon` `1.22e-4` — clamped up to the `8·2^-16` development
floor, since `8 × 5.96e-8` is far below it. That sits comfortably under the
pre-committed ceiling of `5.0e-4`, so the AVX512-vs-AVX2 numerical spread was
never the problem; the identity check was.

**Redone on `e6d6919`.** `runtime_profile.py` is itself in
`RUNTIME_SOURCE_FILES`, so the fix changes the source-inventory hash and hence
the fingerprint: the old image, bundles and reports could not be reused under
any reading. Both VMs were reused, but `private/calibration-a`,
`private/calibration-b` and `reports/calibration` were deleted on each host
first (3.1 GB + 3.1 GB + 484 KB per host, including the `.transferred`
markers) — otherwise the `test -s` resume guards would have skipped the very
work that had to be redone. `e6d6919` touches no training-dynamics file, so
the §1 ceiling of `0.0005` carries over unchanged.

---

## 5. Restart on `2431d07`

`FLCHAIN_REF=2431d072bd7f34d4d528d5de958e802b96ba3c76` — "stop verifying VSS
NIZKs on chain (spec 40, ADR 0047)". Restarted from the `image` phase, as the
fingerprint rule in §4 requires.

### Why the §1 ceiling is reused rather than re-measured

§1 states the condition for re-measurement: the derivation depends only on
training dynamics, so it must be redone if the commit changes `model_zoo.py`,
`trainer.py`, `data_loader.py`, or the `pott.py` quantization scale.

Checked `git diff --name-only 985971e 2431d07` (25 files). **None of those
files is touched**, and neither are `step_reexec.py`, `model_vector.py` or
`transcript_audit.py` — so the audit metric, the re-execution path and the
per-step update magnitudes are all unchanged. `EPSILON_CEILING = 0.0005` is
therefore reused exactly, still pre-committed relative to every validation
round that will be emitted.

Spec 40 removes on-chain VSS NIZK verification, which is a separate control
from PoTT transcript re-execution; it does not touch what check 4 compares or
the tolerance it compares against.

### What did change, and why a rebuild was still mandatory

`fl/flchain_fl/chain_client.py` is in `RUNTIME_SOURCE_FILES`, so its new
SHA-256 changes `model_runtime_fingerprint`. The candidate and manifest freeze
that fingerprint and production verifiers re-derive it locally, so evidence
from `985971e` would not match the deployed commit. The image and all evidence
are rebuilt from `2431d07`; nothing is carried over.

Other changed files in fingerprint scope: none beyond `chain_client.py`. The
remaining 24 files are chain-side Rust (`fl-pow` verification, runtime,
weights), docs/ADR, protocol manifest, tests, and the calibration script
itself.

---

## 7. Rerun on `c9d132b`

`FLCHAIN_REF=c9d132b3d3ec49aed396d7c2f62966141dab02a1`. n2 + n2d kept,
`EPSILON_CEILING=0.0005` kept. Rerun from `up`.

- VM A came up in `us-central1-a`. VM B's `n2d-standard-4` hit
  `ZONE_RESOURCE_POOL_EXHAUSTED` in `us-central1-b` (a GCE stockout), so VM B
  was created in **`us-central1-c`** with the identical flags `cmd_up` uses,
  and `GCP_ZONE_B=us-central1-c` is set for every later phase (see
  `campaign.env`). Zone choice does not affect the evidence: the hosts remain
  in different zones, hence distinct physical hosts, and the machine families
  and strata are unchanged.
- The voided `e6d6919` reports and candidate were removed from this directory
  before the rerun so they cannot mix with the new corpus; they stay in git
  history.

### Calibration corpus on `c9d132b`

Image `@sha256:216f0f2991e915448bcbe696cf185e2b53a331a2fda4b09e61a0750b28b608e4`.
Before `calibrate`, both hosts were checked to derive the same runtime
fingerprint.

All 40 cross-audited reports (20 per direction, 2,400 step observations):
`runtime_compatible`, `production_evidence_ready` and `distinct_host_ids`
true 40/40, 0 inconclusive rounds, a single model fingerprint. The largest
per-shard deviation is **1.788e-7**; the round 88 / step 19 outlier is gone.
Every report recommends the `8·2^-16` floor, 1.2207e-4.

### `fit` passed

```
epsilon          0.000123   (ceil(1.2207e-4 × 10^6), epsilon_scale 6)
epsilon_ceiling  0.0005
selection_ready  true
blockers         []
validation plan  3,688 rounds × 2 directed strata, offset 100000
```

The frozen ε is ~4× below the pre-committed ceiling and ~28× below the
weakest genuine single-step update (3.43e-3). The ceiling was fixed before
any data existed and was never changed. `validate` started against this
frozen candidate.

### `validate` resumed after the local driver was lost (2026-09-27 04:21 UTC)

The operator-side driver ended with the previous Claude Code session. Nothing
remote was lost: VM A's detached emit job was still running, with 72/100
validation-a shards on disk and the newest written at 04:18.

Simply rerunning `validate` at that moment would have started a second emit on
VM A alongside the still-running job, and the two would compete for the same
unfinished shards (the tool refuses to overwrite). Instead:

1. VM B's validation-b emit was started immediately with the script's own
   `remote_emit`, using exactly the arguments `cmd_validate` passes;
2. `validate` is rerun only once an explicit gate holds on **both** VMs:
   `private/validation-a` and `private/validation-b` each contain exactly
   100 `*.json.gz`, and `docker ps` is empty. Waiting only for a job exit code
   is not enough. Rerunning earlier would start a second emit batch that
   races the live one for the unfinished shards: the two batches would split
   the 4 vCPUs, and whichever finished second would fail on the tool's
   refuse-to-overwrite. If a VM has no containers and its job has written an
   exit status but holds fewer than 100 shards, the gate stops and reports
   instead of waiting forever;
3. the rerun's `test -s` guards then skip all 200 emitted shards and go
   straight to the bucket transfers and the cross-audits.

This changes only the order of execution (B's emit overlaps A's tail instead
of following it). Every in-image command is the one `cmd_validate` issues, so
the evidence is unaffected. The driver `.run/resume_validate.sh` runs in a
`tmux` session (`flcal`), so closing the terminal or ending the Claude Code
session does not stop it. macOS has no `setsid`, and its `/bin/bash` 3.2 lacks
associative arrays, so the driver avoids both.

### `validate` on `c9d132b`: one false positive; `finalize` BLOCKED

After both hosts passed the idle gate (13:27 UTC: 100/100 shards each,
`docker ps` empty, both emit jobs exit 0), `validate` was rerun. Both bucket
transfers verified 100/100 bundles by SHA-256 and deleted the staged objects.
It finished at 19:41 UTC with exit 0.

The 200 validation reports cover both directions completely: 3,688 distinct
rounds each (100000–103687), one fingerprint, one ε (`0.000123`), one
candidate (`df64dd32…`), 0 inconclusive rounds, and 22,128 step observations.

**One round failed.** `host-a-0`, round **102300**, step **36**,
host-a → host-b, deviation **1.127e-3** (≈9× ε). Its `tie_candidates` is **1**,
so ADR 0048's replay did not treat this step as a near-tied max-pool window:
**this divergence is not the case `c9d132b` handles.** The cause has not
been investigated. One hypothesis, unverified: a different branch point,
such as a ReLU pre-activation near 0 whose sign the two hosts decide
differently.

The tail is also heavier than the calibration partition suggested. The
median is still 2.98e-8, but 8 of 22,128 observations exceed 1e-5 (next
largest: 6.98e-5 with `tie_candidates=3`, then 4.94e-5, 4.56e-5, 3.07e-5,
1.96e-5). Calibration's 2,400 observations topped out at 1.8e-7, so they did
not see this tail.

`finalize` (with both attestations set as authorised) refused:

| stratum | rounds | FP | 97.5 % upper bound | limit | result |
|---|---|---|---|---|---|
| host-a → host-b | 3,688 | **1** | **1.51e-3** | 1e-3 | **fail** |
| host-b → host-a | 3,688 | 0 | 9.997e-4 | 1e-3 | pass |

`audit-policy-candidate.json` is an ineligible tombstone
(`production_eligible: false`, blocker: "validation stratum does not
establish the false-positive bound").

**Nothing was tuned to pass.** ε and the ceiling are unchanged, and no
round was dropped or rerun. Raising ε would not help on the merits: the
failing deviation 1.127e-3 is about one third of the weakest genuine
single-step update (3.43e-3), so an ε that covers it with any margin is
already at the scale of a skipped step.

Artifacts committed: 40 calibration reports, 200 validation reports, the
candidate, the manifest, and the tombstone policy; no private file. `down`
deleted both VMs, their disks and the staging bucket. The round 102300
bundle is not lost for diagnosis: emission is deterministic in
`(campaign, phase, round)`, so it can be regenerated on an Intel `n2` host.

A `qwen-image` `g2-standard-16` preemptible VM with an external IP, and its
200 GB disk, were found in the project at teardown. They are not part of
this campaign and were left untouched.

---

## 8. Bit-identity probe for the portable-numerics profile (option B) — feasibility only

The operator chose option B: pin the numeric path so that the Intel and AMD
hosts compute bit-identical results, rather than calibrating a tolerance to
absorb divergence. Before paying for another full campaign, a ~US$2
feasibility **probe** is run on
`FLCHAIN_REF=dee6f1080897e56980ea0b40a3921eda7e41224e` (branch
`claude/project-review-development-odf5ke`, not yet on `main`).

This is **not** a calibration run. No `calibrate`, `fit`, `validate` or
`finalize`, no attestation, and the ε ceiling is untouched. The sequence is
`image → up → PORTABLE_NUMERICS=1 probe → down`. `PORTABLE_NUMERICS=1` makes
every container run with `FLCHAIN_PORTABLE_NUMERICS=1`,
`ATEN_CPU_CAPABILITY=avx2`, `MKL_CBWR=AVX2,STRICT` and
`MKL_ENABLE_INSTRUCTIONS=AVX2`. The probe emits 40 rounds
(offset 900000) on each host, audits them across hosts, and prints one
summary line with every replayed step's deviation plus a
`BIT-IDENTICAL` / `NOT bit-identical` verdict. Parameters are in `probe.env`.

**Hosts.** Every `n2` shape (`n2-standard-4`, `n2-highcpu-4`,
`n2-highmem-4`, `n2-standard-8`) returned `ZONE_RESOURCE_POOL_EXHAUSTED` in
all four `us-central1` zones (a, b, c, f). This was a stockout, not a quota
limit: `CPUS_ALL_REGIONS` usage was 4/12. VM A (`n2-standard-4`, Intel)
was therefore created in **`us-east1-b`**, with Private Google Access
enabled on the `us-east1` default subnet so it can pull from the
`us-central1` Artifact Registry without an external address. VM B
(`n2d-standard-4`, AMD) is in `us-central1-c`. Both were created with the
same flags `cmd_up` uses. Placement does not bear on a bit-identity
question, and this probe makes no host-independence claim.

**Image.** `@sha256:cab678aa7e8b3a073a980859cebc73a59debac001c28bdce76e39c2fec91142c`
(built from `dee6f10`). The four portable-numerics variables were checked in
the remote job script before the result was trusted.

### Result: NOT bit-identical

The probe's final two lines, verbatim:

```
probe: 238 replayed steps, 235 nonzero, max deviation 5.960e-08, 2 inconclusive, 0 runtime-incompatible reports
NOT bit-identical
```

- Under the portable profile, both hosts derived the same runtime
  fingerprint (`64b5d630…`, all 8 reports `runtime_compatible: true`), but
  **235 of 238** replayed steps still differ between Intel and AMD. The
  largest difference is 5.96e-8, at the float32 last-bit scale. Pinning
  ATen/MKL to AVX2 with `MKL_CBWR=AVX2,STRICT` shrinks divergence to ulp
  level but does not remove it.
- **2 steps were inconclusive**: the same step (round 900004, step 11) in
  both directions, with
  `TieOverflowError: 5 near-tied max-pool windows (256 branches) exceed the
  replay cap of 4 windows / 16 branches`. The ADR 0048 replay treated it
  correctly as inconclusive rather than a failure, so it is not a false
  positive. It does show that the cap can be exceeded in practice: here 40
  rounds × 3 probed steps × 2 directions = 240 probed steps produced 2
  overflows.

**Operational note.** The first `probe` run exited 123 in the audit phase,
because the two inconclusive shards exit 1. It therefore never reached the
summary. It was rerun unchanged, as the script prescribes: the `test -s`
guards skipped all emitted shards and written reports, then the reports were
relayed and summarised. No data was re-emitted or re-audited.

**Teardown.** `down` deleted both VMs and the staging bucket. Private Google
Access, enabled on the `us-east1` default subnet only for VM A, was switched
back off. The only resource left in the project is the operator's own
`qwen-image` (see below), which was not touched.

**`qwen-image`.** Cloud Audit Logs show it was created on 2026-09-27 at 18:31
UTC by `patrickp2798@gmail.com` (the operator account) via
`gcloud compute instances create` (gcloud 586.0.0). It was not created by
this campaign. It is a SPOT `g2-standard-16`, now `TERMINATED`; its 200 GB
`pd-balanced` disk remains and keeps billing. Left for the operator to decide.

---

## 9. Probe on `929f1dc` (guided tie search) — tie overflow fixed

`929f1dc` (branch `claude/project-review-development-odf5ke`) adds a
**guided search** for steps whose near-ties exceed the exhaustive replay cap
(4 windows / 16 branches). It is steered by the worker's claimed state and
capped at 16 windows / 96 replays. A step it finds is PASS; one it cannot
find stays INCONCLUSIVE and is never FAIL. The change touches
fingerprinted source, so the image was rebuilt. The operator approved this
run in this session: it was requested by a peer session (flchain-17), and
the permission check held it until the operator confirmed.

Image `@sha256:6ca9b0290777c6f688fe984cfa31dc92c7a8cfe18c3819a2fb1d1d93a60517c2`,
run with `PORTABLE_NUMERICS=1` (confirmed in the remote job scripts). VM A is
`n2-standard-4` in `us-east1-b`. VM B is `n2d-standard-4` in **`us-west1-a`**:
`n2d-standard-4` was out of stock in all four `us-central1` zones and in
`us-east1-c/d`. Private Google Access is enabled on the `us-east1` and
`us-west1` default subnets for these hosts.

Probe result, verbatim:

```
probe: 240 replayed steps, 237 nonzero, max deviation 5.960e-08, 0 inconclusive, 0 runtime-incompatible reports
NOT bit-identical
```

The step that overflowed under `dee6f10` (round 900004 / step 11) is now
measured in both directions via `tie_search: guided`:

| direction | deviation | tie_candidates | tie_search |
|---|---|---|---|
| host-a → host-b | 2.98e-8 | 32 | guided |
| host-b → host-a | 2.98e-8 | 44 | guided |

All three acceptance criteria are met: 0 inconclusive, round 900004 / step 11
measured with `tie_search=guided`, and the maximum deviation still at the
1e-7 scale. Bit-identity is not achieved (237 of 240 steps nonzero), so the
calibrated tolerance remains necessary.

The VMs are kept for the formal campaign, which waits on the go-ahead from
flchain-17.

---

## 10. Formal campaign on `929f1dc` — calibrate passed, `fit` blocked by a check that rejects the portable profile

Started 2026-09-30 01:30 UTC on the operator's go-ahead, with the `929f1dc`
image `@sha256:6ca9b029…` from §9, `PORTABLE_NUMERICS=1` (confirmed in the
remote job scripts), `EPSILON_CEILING=0.0005`, and the same two hosts
(n2 `us-east1-b`, n2d `us-west1-a`). Parameters are in `campaign.env`.

**Calibrate passed** (exit 0 at 02:48; both transfers verified 20/20 bundles
by SHA-256). All 40 reports are `runtime_compatible` and have
`distinct_host_ids`, and all share fingerprint `2595177c20af`:

| stratum | obs | max | p99.9 | p50 | nonzero | guided | inconclusive |
|---|---|---|---|---|---|---|---|
| host-a → host-b | 1,200 | 1.192e-7 | 8.382e-8 | 1.49e-8 | 1,188 | 19 | 0 |
| host-b → host-a | 1,200 | 7.823e-8 | 6.706e-8 | 1.49e-8 | 1,191 | 20 | 0 |

Every report recommends 1.2207e-4, so the candidate ε is `0.000123`.

**`fit` refused** with `selection_ready: false` and:

```
calibration runtime profile does not use the supported production numerical environment
```

The ε ceiling is not involved. In `929f1dc`, `scripts/calibrate_audit_epsilon.py`
requires each report's `runtime_profile.numeric_environment` to **equal**
`PRODUCTION_NUMERIC_ENVIRONMENT`, which contains only the three
thread-count variables. Under `PORTABLE_NUMERICS=1` the reports correctly
record seven: those three plus `ATEN_CPU_CAPABILITY=avx2`,
`MKL_CBWR=AVX2,STRICT`, `MKL_ENABLE_INSTRUCTIONS=AVX2` and
`FLCHAIN_PORTABLE_NUMERICS=1`. A portable-profile campaign therefore can
never pass `fit`; `finalize` applies the same equality check. The probe
path never runs `fit`, which is why §8 and §9 did not surface this.

Nothing was changed to get past it: no code, no environment, no ε, no
ceiling. The fix belongs in the code (flchain-17 has the details). One open
question decides whether the 40 reports can be reused.
`calibrate_audit_epsilon.py` is not in `RUNTIME_SOURCE_FILES`, but a fix
still needs a rebuilt image. Whether the image digest (`container_image`)
enters the fingerprint determines whether `fit` can simply be rerun or
`calibrate` must be redone.

Both VMs are kept, idle, with the private bundles and reports on disk,
pending the fix and the operator's confirmation.

---

## 11. Formal campaign on `8c55e9a` — PASSED, production-eligible policy

`8c55e9a` (branch `claude/project-review-development-odf5ke`) makes `fit`,
`finalize` and `check_prod_spec` accept exactly two complete numeric
environments: the three single-thread variables alone, or those plus
`PORTABLE_NUMERICS_ENV` and `FLCHAIN_PORTABLE_NUMERICS=1`. A half-configured
environment is still refused. It touches no fingerprinted runtime source.
It still required a rebuild: `runtime_profile_fingerprint` hashes the
**whole** profile including `container_image`, so a new image means a new
fingerprint. The §10 corpus was therefore void, and `calibrate` was rerun
rather than reused. Mixing report generations is refused anyway, since
`finalize` requires a single `container_image`. The operator approved this
run in-session because the commit was named by a peer session.

**Setup.** Image
`@sha256:03d19028f03c9f8d1cb430ea0482484d0092cb29cd26d99dc5dbe4e68ac281dd`,
`PORTABLE_NUMERICS=1`, `EPSILON_CEILING=0.0005`, and the same hosts as §9–10
(n2 `us-east1-b`, n2d `us-west1-a`). Before `calibrate`, stale
`private/calibration-*`, `probe-*`, `reports/calibration`, `reports/probe`
and the blocked `epsilon-candidate.json` were deleted on both VMs, so the
`test -s` guards could not skip the rerun.

**Calibrate and fit** (02:48–04:25 UTC). All 40 reports are
`runtime_compatible` with one fingerprint, `984e19feb2e9`. Per stratum:
host-a → host-b max 1.192e-7, p99.9 8.38e-8, 19 guided tie searches;
host-b → host-a max 7.82e-8, p99.9 6.71e-8, 20 guided; 0 inconclusive in
both. The figures match §10 exactly, as they should: the same training code
and deterministic emission, with only the image identity changed. `fit`:
ε `0.000123`, `selection_ready: true`, no blockers.

**Validate** (04:27–19:56 UTC). Both transfers verified 100/100 bundles by
SHA-256. There are 200 reports, all `runtime_compatible`, with one
fingerprint, one ε and one candidate (`6829c890…`).

| stratum | rounds | FP | inconclusive | max deviation | p99.9 | guided |
|---|---|---|---|---|---|---|
| host-a → host-b | 3,688 (100000–103687) | **0** | 0 | **8.874e-5** | 1.19e-7 | 159 |
| host-b → host-a | 3,688 (100000–103687) | **0** | 0 | 2.98e-7 | 1.19e-7 | 160 |

**Finalize** (both attestations as authorised): both strata **passed**, each
with 0 false positives in 3,688 rounds and a 97.5 % upper bound of
9.997e-4 < 1e-3. `calibration-manifest.json` and `audit-policy-candidate.json`
are **`production_eligible: true`** with no blockers: ε `0.000123`
(quantised 123 at scale 6), ceiling `0.0005`, k=50, m=3, 240 reports, and the
full portable numeric environment recorded.

### Caveats that travel with this policy

1. **A near-miss.** host-a → host-b, round **101596**, step **17**, deviated
   by **8.874e-5**, only ~1.4× below ε, and triggered no tie search. It is
   the only one of 22,128 validation observations above 1e-6; the next
   largest is 2.98e-7. It did not cross ε, so it is not a false positive, but
   it points to a divergence mechanism outside the max-pool near-tie replay
   that comes close to the gate. It is worth investigating before k, the
   model or the fleet changes.
2. **Not bit-identical.** The portable profile narrows Intel/AMD divergence
   to ulp scale but does not remove it (§8–9), so the calibrated tolerance is
   load-bearing.
3. **Scope carried over from §2.** The profile is `mnist-cnn`, k=50, a
   synthetic fixture, and fresh-state trials. The
   `ATTEST_PRODUCTION_PROFILE_SCOPE` gap (production rebases on the global
   checkpoint; calibration builds a fresh trainer) is still open, and the
   attestation remains an operator commitment rather than evidence.
4. **Host placement.** `n2` and `n2d` stockouts put the hosts in two regions
   (`us-east1-b`, `us-west1-a`). They are distinct physical hosts under one
   cloud provider, which is the host scope the runbook records; this is not
   independently operated nodes.

**Teardown.** `fetch` took only public artifacts: 40 calibration reports,
200 validation reports, the candidate, the manifest and the policy. No
`*.json.gz`, `SHA256SUMS` or `.transferred` came down. The previous
(`c9d132b`) local artifacts were removed first and remain in git history.
`down` deleted both VMs, their disks and the staging bucket. Private Google
Access on the `us-east1` and `us-west1` default subnets was switched back
off. The only other resource in the project is the operator's own
`qwen-image` (TERMINATED, with a 200 GB disk still billing), left untouched.

# FL-PoW Security Analysis and Remediation Design

Status: **implemented through S6b and S7's structural half; only the T2/T3
verifiers (P6) remain.** Every phase
of the remediation train below is landed except the two the plan itself
defers, each with stated unblock conditions. Section 6 records the residual
risk that survives all of it. This is the authoritative
analysis of what FLChain's "useful work" layer actually guarantees today,
where it does not hold up, and a complete protocol design that closes the
gaps. `docs/THREAT_MODEL.md` catalogues the deployed defenses; this document
covers the layer underneath them — whether a gradient commitment corresponds
to real training at all.

Scope: the FL-PoW contribution/verification layer. Chain safety (Aura +
GRANDPA over the DPoS set) is out of scope and unaffected.

---

## 0. The honest bottom line

**A policy-compatible verifier committee can distinguish sampled real training
from a well-formed fabrication**: an audit re-executes a beacon-selected slice
of the worker's committed trajectory and compares the recomputed state under
the chain-snapshotted tolerance. Missing capability is `INCONCLUSIVE`, never a
worker verdict. This closes the implementation gap; heterogeneous-fleet
calibration remains a production gate and is not claimed by unit tests.

What that does and does not buy, precisely:

* **Detection is probabilistic, by design.** A worker skipping a fraction
  `j/k` of its steps evades all `m` probes with probability `((k−j)/k)^m`.
  With `m = 3` that is not a proof of computation, it is a spot check whose
  evasion probability is bounded and priced.
* **The pricing rests on two soft inputs.** The S8 bond inequality is
  enforced, but against a creator-*declared* `C_round` and a conventional
  λ = 3. Neither is derived from a measured attacker cost model.
* **ε is calibrated in-process only.** Zero honest false positives on one
  machine proves the encode/restore path is exact; it does not bound the
  spread across heterogeneous fleet hardware. Run
  `scripts/calibrate_audit_epsilon.py` with the audit half on different
  hardware before a production rollout.
* **Byzantine updates are now excluded, opt-in.** S6b removes flagged
  workers from the aggregate by treating them as DROPPED (pairwise masks
  cancel only over the exact survivor set, so exclusion has to be a drop).
  Enforcement is off by default and degrades to observe-only if the chain's
  verdict does not arrive in time — liveness beats enforcement at the
  margin, and the reward-side consequence applies either way.
* **Data authenticity remains unprovable.** S2 shows the records predate
  audit selection; nothing shows they are real rather than plausible
  synthetic. That is a permanent limit of FL, not a roadmap item.
* **The audit leaks raw records.** T1's bargain: ~192 records per audited
  round (`AuditedStepsPerRound × batch_size`), not the "≤ 64" earlier drafts
  of this document claimed. Bounded, enforced, and now COUNTED per worker
  (`dp.AuditDisclosureLedger`) — but deliberately never folded into ε,
  because a full disclosure of a subsample does not compose like a Gaussian
  mechanism. See docs/PRIVACY.md.

The committee that issues verdicts is no longer the block-producer set: it is
sampled from a bonded verifier pool, votes commit–reveal, and a wrong verdict
is slashable through `challenge_audit_verdict`. A colluding majority can
still lie — but no longer undetectably or for free.

For what remains after all of it, see §6.

---

## 1. The fundamental trilemma

Before any specific fix, the shape of the problem must be stated, because
several of the gaps below are not bugs — they are consequences of wanting
three properties that cannot all hold with today's tools:

> **(A) unconditional data privacy** — no record ever leaves its silo
> **(B) verifiable computation** — anyone can check the training happened
> **(C) cheap verification** — checking costs ≪ doing

* **A + C, no B** — the status quo. Data stays home, verification is a
  signature check, and nothing proves the work.
* **B + C, no A** — spot-check re-execution: verification is a small
  fraction of training cost, but the auditor must see *some* records.
* **A + B, no C** — ZK proofs of training, or TEE-attested re-execution.
  Sound and private; either infeasible at 7B scale (ZK) or a hardware trust
  assumption (TEE).

**The design below chooses B + C by default, with A degraded to a bounded,
accounted, cryptographically-bound leak**, and offers A + B as a deployment
tier for silos that cannot accept any leak. This choice must be explicit in
the task profile, because it changes what the network promises data owners.

---

## 2. What is actually proven today

| Claim | Verified on-chain? | Reality |
|---|---|---|
| The committed norm is in `[0, P_min)` | **Yes** — `R_range` NIZK | True but weak: bounds a number the worker picked |
| The shard residue matches the commitment | **Yes** — `R_mod` NIZK | Prevents cross-shard inconsistency, says nothing about training |
| The opened coordinates match the committed update vector | **Yes** — spec 12 Merkle openings at chain-derived indices | Real and valuable: binds the *submitted vector* |
| The aggregate equals the sum of committed updates | **Yes** — on-chain sketch recomputation | Real; catches a lying leader |
| DP noise parameters match what was declared | **Yes** — `dp_noise_commitment` pre-commitment + selected reveal | Real; the one honest audit path that exists |
| **`num_steps` training steps were performed** | **Partly** — P2a/P2b | The transcript binds the whole trajectory and an audit re-executes `m` of `k` steps. Not a proof of *all* `k`: skipping a fraction `j/k` evades all probes with probability `((k−j)/k)^m` |
| **The update came from the worker's real data** | **Partly** — S2 | `data_root` is pre-committed and audits resolve it from the chain, so records provably predate selection. Cannot show the data is *authentic* rather than plausible synthetic — a permanent limit, see S2 |
| **The update is not adversarial** | **Yes, opt-in** — S6a+S6b | The chain runs a robust statistic on the opened projection and publishes who it flags; the aggregator drops them from the fold (`AGGREGATOR_ENFORCE_EXCLUSION`). Degrades to observe-only if the verdict is late |
| **The audit verdict reflects re-execution** | **Yes** — P2b | `TranscriptAuditor` re-executes beacon-selected steps; the committee votes that result and commits an evidence hash. Verdicts are challengeable (S3.3) |
| **The verdict-makers are accountable** | **Yes** — P1 + S3.3 | Committees are sampled from a bonded verifier pool (not block producers) and vote commit–reveal; a wrong verdict is slashable via `challenge_audit_verdict` |
| **The reward's α-term reflects individual work** | **Yes** — S5 | Leave-one-out alignment scales the round loss delta per worker, so a near-zero update forfeits the performance bonus |
| **Cheating is negative-EV** | **Conditionally** — S8 | The bond inequality is enforced at task creation; it rests on a creator-declared `C_round` and a conventional λ = 3 (see docs/TOKENOMICS.md §5) |

---

## 3. Historical gap register (superseded baseline)

This table records the pre-remediation findings that motivated S1–S8. It is
historical, not a statement of the current implementation; current status is
in §2, the shipped subsections below, and §6 residual risks.

| # | Gap | Severity | Class |
|---|---|---|---|
| G1 | No proof of computational effort; `num_steps` self-reported | **Critical** | Protocol |
| G2 | Audit re-execution was not implemented; verdict was a bare vote | **Closed by P2b/FL-002** | Historical implementation gap |
| G3 | Audit committee == validator set; no independent verification | **Critical** | Protocol |
| G4 | Statistical anomaly baseline is the worker's own history | High | Protocol |
| G5 | Reward's dominant (α=0.6) term is a per-round constant | High | Economics |
| G6 | Secure aggregation forecloses Byzantine-robust aggregation | High | Design tension |
| G7 | Audit requires private data; no dataset pre-commitment | High | Protocol |
| G8 | Bond/slash/audit-rate relationship never stated or enforced | Medium | Economics |
| G9 | "Hybrid consensus" framing overstates FL-PoW's role | Low | Documentation |

---

## 4. Solution architecture

### S1 — Proof of Training Transcript (PoTT) *(closes G1, G2)*

The core construction. It replaces "trust that k steps happened" with
"commit to the whole trajectory, then prove a random slice of it".

**Trajectory commitment.** (The first draft called this "pre-round"; only
`data_root` is genuinely committed before the round. `training_commitment`
folds `num_steps`, so it is submitted in the SAME extrinsic as
`transcript_root` — the binding that matters is that both are fixed before
the worker learns which steps are audited, which the delayed beacon
guarantees.) The worker publishes

```
training_commitment = H( data_root ‖ model_root ‖ hyper_hash ‖ H(seed) )
```

* `data_root` — Merkle root over the worker's local dataset shard (S2);
  committed once per (worker, task) via a new `commit_task_dataset`
  extrinsic. Note: **there is no "task join" in this codebase** — workers
  register globally (`register_worker`) and are attached to tasks by the
  deterministic scheduler (`assign_task` / `auto_assign_epoch_tasks`), so
  the commitment needs its own call, gated on live registration AND presence
  in `TaskAssignments`.
* `model_root` — hash of the starting parameters. The chain already knows
  the canonical value (deterministic init + accumulated delta), so it can
  check this equals the round's expected checkpoint instead of trusting it.
* `hyper_hash` — `H(lr, batch_size, k, optimizer, clip_norm, sigma, dtype)`.
* `H(seed)` — seed for batch sampling and DP noise; revealed only on audit.

**Training transcript.** While training, the worker records one entry per
step and commits the Merkle root with its submission:

```
step_i         = ( i, state_hash_{i-1}, opt_hash_{i-1}, state_hash_i, grad_norm_i )
state_hash_i   = H( encode_int_vector( quantize(θ_i, 2^s) ) )
opt_hash_{i-1} = H( encode_int_vector( quantize(optimizer_state_{i-1}, 2^s) ) )
transcript_root = MerkleRoot( step_0 … step_{k-1} )
```

The transcript is a **hash chain**: step *i+1*'s input state must be step
*i*'s output state. This is what makes partial fabrication useless — see the
soundness argument below.

Two corrections to the first draft of this section, both found by reading the
trainers this repo actually ships:

* **`opt_hash` is not optional.** The first draft chained parameters only.
  Two of the three model families in `model_zoo.py` use stateful optimizers —
  `mnist-cnn` uses SGD with momentum, `lora` uses AdamW — so `θ_{i-1} → θ_i`
  is **not** reproducible from parameters alone. Without the optimizer state
  in the leaf, a single-step re-execution of those families cannot be
  verified at all, and PoTT would only ever work for the `demo` family.
* **`state_hash = H(θ)` is under-specified.** θ is a float tensor; a raw
  float hash is neither reproducible across hardware nor comparable. Hash
  the fixed-point encoding the repo already uses for committed vectors
  (`gradient_quantizer.quantize_vector` then `sketch.encode_int_vector`,
  16-byte big-endian two's complement), with the scale exponent `s` bound
  into `hyper_hash`. Note for any reimplementation: `quantize_vector` uses
  `int(round(x·scale))` — IEEE-754 round-half-to-even — so a Rust twin must
  NOT use `f64::round()` (half-away-from-zero). **Consequence for the audit:
  perturbations below `2^-s` are invisible to the hash, so ε can never be
  set below one quantization unit.**

**Audit.** When the delayed beacon selects a worker (the existing
`AuditEntropyDelayBlocks` machinery), it also derives `m` step indices out
of `k`. Within a deadline the worker reveals, for each selected step *i*:

* the Merkle path of `step_i` in `transcript_root`;
* `θ_{i-1}` **and `θ_i`** (the claimed input AND output state — the first
  draft revealed only the input, but the verifier's tolerance comparison in
  check 2 needs the claimed output value, not just its hash);
* `optimizer_state_{i-1}`, without which stateful optimizers cannot be
  stepped;
* the batch records used at step *i*, with Merkle paths into `data_root`;
* `seed`, so batch selection is reproducible.

The verifier recomputes one optimizer step and accepts iff

1. `H(θ_{i-1})` equals the committed `state_hash_{i-1}`, **and**
2. `‖ θ_i^recomputed − θ_i ‖_∞ ≤ ε`, **and**
3. every revealed record's Merkle path verifies against `data_root`, **and**
4. the batch indices equal `PRF(seed, i)` under the committed `batch_size`.
   **This requires a loader change, not just a check**: today
   `build_demo_trainer` uses `TorchDataLoader(..., shuffle=True)` and
   `LocalTrainer.train_steps` cycles it, so batch composition is torch-RNG
   driven and unreproducible. PoTT mode must swap in a PRF-indexed loader,
   and the seed must be derived PER ROUND from the chain beacon (the pattern
   `derive_dp_noise_seed` already uses) — a process-lifetime seed would also
   train every epoch on an identical batch sequence, a training-quality
   regression.

Check 0, added in review: **the auditor reads `data_root` from the on-chain
`WorkerDatasetCommitments`, never from the reveal payload**, and recomputes
`training_commitment` against it. `training_commitment` is an opaque hash, so
the pallet itself cannot verify the `data_root` folded into it matches the
registry — this convention is what makes the S1↔S2 link real rather than an
existence check.

**Cost.** `m` forward/backward passes on one batch each, versus `k` for full
re-execution. With `k = 500, m = 3` an audit costs **0.6%** of the round it
audits. That is what makes a *high* audit rate affordable (see S8).

**Soundness argument.** The worker commits `transcript_root` before learning
which steps are audited.

* *Fabricating a step's output* is caught unless that step is unselected —
  but because the transcript is a hash chain, the next step's input is the
  fabricated state, so every later step must be a valid transition *from the
  fake*. Producing those still costs real forward/backward work.
* *Skipping work entirely* therefore is not available: the adversary's
  cheapest evasion is to run a genuine trajectory that is cheaper per step,
  and each cheapening lever is bound — `batch_size` and `dtype` by
  `hyper_hash`, the batch contents by `data_root` + `PRF(seed, i)`, the
  starting point by `model_root`.
* *Skipping a fraction j/k of steps* (leaving gaps the chain does not check
  the linkage of) evades all `m` probes with probability `((k−j)/k)^m`;
  combined with the audit rate this yields the economic condition in S8.

**Determinism.** Floating-point reassociation makes bit-exact reproduction
impossible on heterogeneous hardware. This design deliberately hashes the
worker's *claimed* state exactly (binding) and compares the recomputation
with tolerance `ε` (robust). The adversary therefore gets `ε` of freedom per
coordinate per audited step; `ε` must be set well below the per-step update
magnitude, and its calibration on target hardware is an exit criterion, not
a guess.

**On-chain surface.** New: `training_commitment` and `transcript_root`
fields on `GradientCommitment`; a `reveal_training_steps` extrinsic (or DA
publication with an on-chain hash, preferred for size); step-index
derivation folded into the existing delayed-beacon audit selection.

#### P2a as shipped (spec 25)

`fl-pow` carries one trailing `Option<TrainingTranscriptMetaData>`
(`chain/pallets/fl-pow/src/types.rs`) instead of two bare hashes. Two fields
in it are additions to the design above, both because the chain would
otherwise accept a binding no audit could act on:

* **`num_leaves`, checked equal to `num_steps`.** The audit derives step
  indices modulo the leaf count. A worker paid and difficulty-scored for
  `k = 500` while recording 5 leaves would only ever be probed over those 5:
  the audited fraction `m/k` silently becomes 100% of a trajectory 1% as long
  as the one it was paid for. This is the check that keeps the evasion
  probability `((k−j)/k)^m` meaningful.
* **`scale_log2`, bounded to `[8, 40]`.** It is already inside `hyper_hash`,
  but a verifier needs it to parse the transcript *before* reconstructing the
  hyperparameters, and an unbounded value would let a worker pick a grid so
  coarse that ε has no floor to sit above.

What the pallet does **not** check, by construction: both roots are opaque
hashes, so `validate_transcript_meta` establishes only that the binding is
*usable by an auditor*, never that the transcript is correct. Soundness comes
from P2b's re-execution.

**Rollout gate.** `FlPow::RequireTranscript` (genesis-configured, default
`false`) decides whether a commitment without the binding is accepted. A chain
running with it `false` has **no compute-integrity guarantee at all** — and
a commitment without the binding is INCONCLUSIVE to an honest tri-state
auditor, never PASS. Production genesis sets it `true`.

#### P2b as shipped (spec 26)

The re-execution path exists end to end and an adversarial fabrication is
caught by it (`fl/tests/test_transcript_audit.py`).

**ε calibration.** `scripts/calibrate_audit_epsilon.py` is the harness that
produces this phase's exit number: it runs honest rounds, re-executes
*every* step the way a committee member would, and reports the distribution
of `‖θ_recomputed − θ_claimed‖_∞`.

Measured in-process on one machine (x86-64, CPU torch):

| model | samples | max deviation | FP rate at default ε |
|---|---|---|---|
| `demo` | 100 | 0.0 | 0.0% |
| `mnist-cnn` (SGD+momentum) | 24 | 0.0 | 0.0% |

`default_epsilon` = `8 · 2^-scale_log2` = 1.22e-4 at the default scale remains
a development/calibration floor. Production voters use the immutable epsilon
from `AuditPolicySnapshots` + `AuditPolicies`; they do not substitute this
local value when a snapshot is missing.

**What that number does and does not establish, stated plainly.** Zero
in-process deviation proves the flatten/restore path is *exact* — the thing
most likely to break and slash honest workers. It is **not** the fleet
number: floating-point reassociation is the entire reason ε exists, so a
one-machine measurement cannot bound the spread across different CPUs, GPUs,
BLAS backends or thread counts. **Before a production rollout, run the
harness with the audit half on different hardware than the training half.**
Until that is done, the deployed ε rests on the quantization floor plus an
8× margin, not on a measurement of the deployment's own heterogeneity.

**Step selection.** `FlPow::AuditBeacons` pins `(beacon, num_leaves)` per
audit in the same pass that draws the committee, and
`audit_step_indices(beacon, num_leaves, m)` derives the probed steps.
`AuditedStepsPerRound` is `m` (runtime default 3).

Two things forced the design here:

* **The entropy MUST be the delayed beacon.** A forced (no-baseline) audit
  is deterministic — a worker knows its first submission will be audited —
  so indices derivable from anything available at commitment-build time
  would let it fabricate every step except the probed ones.
* **The beacon is STORED, not recomputed.** `AuditEntropy` keeps moving, so
  a verifier recomputing it a few blocks after the worker would derive
  different steps and reject an honest reveal.

`num_leaves` rides along in `AuditSelectionData` because there is no
per-worker commitment map — only a per-task `BoundedVec` — and re-scanning
it per lookup is not what a hot path should do.

**Reveal.** `PottSession.build_audit_reveal` opens the transcript leaf and
the batch records with Merkle paths, and carries `θ_{i-1}`,
`optimizer_{i-1}`, `θ_i`, the seed, the dataset salt and the **hyper
preimage**. The preimage is not optional: `hyper` is opaque, so an auditor
given only the hash would have to take `batch_size` on trust from the party
under audit; with it, a lie fails the `training_commitment` recomputation.

**Retention, and its cost.** Check 1 is an EXACT hash match, so the worker
must hand back the very vectors it hashed — it cannot re-derive them, and
the audited steps are only known after training. `RoundStateStore` therefore
retains `k · (2|θ| + |opt|)` floats per round. A round exceeding
`PottConfig.max_state_bytes` retains nothing and **claims no transcript at
all**, because advertising a `transcript_root` the worker cannot open
promises an audit answer that never arrives — strictly worse than
advertising nothing. Known gap: for large models this budget is the binding
constraint. A checkpoint-every-C-steps scheme plus deterministic replay
would cut it to `|θ|·k/C` at the cost of requiring bit-exact replay on the
worker's own machine; not built, and the budget refusal is what keeps the
gap visible rather than silent.

**Verdict.** `TranscriptAuditor` runs checks 0–4 and returns a three-state
`AuditVerdict`: `PASS` only when every selected step was re-executed within
the chain audit policy ε; `FAIL` for explicit reveal/proof/batch/state
inconsistency; `INCONCLUSIVE` for verifier-capability gaps (no reexecutor,
unsupported model/optimizer, incompatible runtime fingerprint, missing chain
binding, DA/local execution failure). `AuditCommitteeVoter` abstains on
`INCONCLUSIVE` — infrastructure failure is never converted into a worker
FAIL vote. ε is read from `FlPow.AuditPolicySnapshots` +
`FlPow.AuditPolicies`, never from a verifier environment variable in
production.

**Transport, stated plainly.** The reveal travels through the shared
filesystem mailbox (`AuditRevealStore`), whose size cap moved from 16 KiB to
64 MiB because a transcript opening is `O(m·|θ|)` rather than a few scalars.
That works when worker and auditor share a volume — the compose topology,
where `audit-reveal-data` is now mounted into both. **A multi-machine
deployment needs the reveal on the DA layer with only its hash on chain**,
which is the shape this section calls "preferred for size". Not built.

**Worker side.** Gated on `FLCHAIN_POTT=1`:
`fl/flchain_fl/pott.py` (frozen encodings + recorder + durable store),
`pott_session.py` (per-task/per-round orchestration),
`data_loader.PrfIndexLoader` (reproducible batches),
`LocalTrainer.transcript_recorder` (records `θ` **and** the optimizer state
per step). PoTT setup failures degrade the round to an unauditable-but-valid
submission rather than dropping real training on the floor — the accept/reject
policy lives on-chain in `RequireTranscript`, which is the only place that can
enforce it uniformly.

### S2 — Dataset pre-commitment *(closes G7)*

At task join the worker publishes

```
data_root = MerkleRoot( H(salt ‖ record_j) )   for j in its local shard
n_records = |shard|                            (public, caps num_samples)
```

`salt` is worker-chosen and revealed only under audit, so committed record
hashes cannot be dictionary-attacked against public datasets.

This is what makes any audit meaningful: without it, a worker selected for
audit can fabricate a dataset *after* selection that is consistent with
whatever it submitted. With it, the revealed records provably predate the
selection.

**Privacy cost, stated plainly.** An audited worker reveals up to
`MAX_AUDIT_RECORDS_PER_ROUND` (256) records — ~192 at the deployed
`m = 3` and batch 64. This must be charged to the privacy
budget: extend the RDP accountant with a reveal term and refuse further
participation when the combined budget is exhausted. `docs/PRIVACY.md` must
say that under the default profile, data leaves the silo *under audit*,
bounded and accounted — not never.

**Accepted residual.** No protocol can verify that committed data is
*authentic* rather than plausible synthetic data. FL can verify data
*consistency*, never data *provenance*. Defense is task-level: the task
creator vets participants, or requires out-of-band data attestation. This
must be documented as a permanent limit, not a roadmap item.

#### S2 as shipped (spec 25)

`TaskRegistry::commit_task_dataset` (call 17) →
`WorkerDatasetCommitments: (task, worker) -> DatasetCommitment`. Three
details that only surface against the real code:

* **"At task join" does not exist here.** Workers register globally
  (`register_worker`) and the deterministic scheduler attaches them
  (`assign_task` / `auto_assign_epoch_tasks`), so the commitment needs its
  own call, gated on live registration AND presence in `TaskAssignments`.
* **`effective_from_epoch = task.epoch + 1`, always.** A commitment that took
  effect immediately would let a worker selected for audit publish a
  fabricated dataset covering the very round it is being audited for —
  exactly the attack this section exists to close.
* **Depth-1 retention of the superseded entry.** A worker whose local shard
  legitimately grows must be able to re-commit without failing an audit of
  the round that ran under the old root. Retention is deliberately ONE: a
  worker that re-commits twice inside the audit horizon loses the ability to
  answer an audit of the oldest round, which fails *its own* audit. That is
  self-punishing, not exploitable, so an unbounded history buys nothing.

`Pallet::dataset_commitment_at(task, worker, epoch)` is what an auditor
resolves check 0 against. It returns `None` for a round no commitment covers,
and **`None` means UNAUDITABLE, which must be scored as a failure, never a
pass** — a worker with no pre-commitment is precisely the one that can
fabricate after selection.

The privacy-budget reveal term above is still outstanding; P2b owns it,
because P2a reveals nothing.

### S3 — Independent verification committee *(closes G3)*

Three changes, in increasing order of cost:

1. **Separate the role.** A `verifier` registry with its own bond
   (`MinVerifierBond`), sampled per audit by VRF from the whole pool
   (committee size 7–15), not the 21 block producers. Being a validator
   neither grants nor blocks verifier status.
2. **Commit–reveal voting.** `commit_audit_vote(H(verdict ‖ score ‖ nonce))`
   then `reveal_audit_vote(...)`. Today's plaintext sequential voting lets
   later voters copy earlier ones, so the "independent" votes the ceil(2c/3)
   threshold assumes are in fact correlated — the threshold overstates its
   own security.
3. **Fraud proofs over verdicts.** Any party may `challenge_audit_verdict`
   by publishing its own re-execution of the same revealed material (which
   is public post-audit). A larger second committee adjudicates; the losing
   side is slashed. This converts the committee from *trusted* to
   *accountable*, which is the property that actually matters: a colluding
   majority can still lie, but not undetectably or for free.

Sampling must exclude the audited worker; excluding its delegation graph is
best-effort and remains a residual.

**Four blockers found in review, with their resolutions:**

* **The reveal transport is consume-on-read.** `AuditRevealStore.consume()`
  (`fl/flchain_fl/audit_transport.py:144`) `unlink()`s the mailbox entry, so
  with a committee of size > 1 the first poller deletes it and the other
  members see `reveal is None` → vote FAIL. On a 7-member committee that is
  6 spurious failures, clearing ceil(2c/3) = 5 and slashing an honest
  worker. **A non-destructive `peek()` is a prerequisite for any committee
  larger than one**, not a nicety.
* **Commit–reveal makes a premature vote irrevocable.** The existing driver
  waits `AUDIT_REVEAL_GRACE_BLOCKS` because the worker only publishes after
  seeing itself in `PendingAudits`. A voter that commits on its first poll
  seals a FAIL the reveal would have refuted. The voter must not commit
  while the reveal is absent and the grace window has not expired.
* **`UnbondingDelay` defaults to 0** in the runtime and every mock, so a
  verifier that skips its reveal can unbond before being slashed.
  `unbond_verifier` must therefore ALWAYS park the bond in
  `PendingVerifierUnbonds` and keep `VerifierBonds` until the claim,
  regardless of the configured delay.
* **A fresh production chain would have a 0% audit rate.** With the delegate
  fallback switched off by genesis and a minimum committee size of 7, no
  audit can be drawn until 7 verifiers bond. Use a **latch** instead of a
  boolean: the delegate fallback is consulted only while the pool is below
  the minimum, and flips off permanently once the pool has ever reached it.
  And a pool-short forced audit is **never deleted and never silently
  passed** — it stays pending, emits `AuditCommitteeUnavailable`, and drains
  as `AuditInconclusive`. **"No committee available" is a coverage failure,
  not a pass.**

### S4 — Cohort-relative anomaly detection *(closes G4)*

Add a cohort-relative detector alongside the self-history one:

```
mad_eff = max(MAD, median · CohortMadFloorBps / 10_000)
z_i     = |norm_i − median(norms of this task/epoch/shard)| / (1.4826 · mad_eff)
if z_i > MaxCohortZ:  set should_audit  (NEVER reject)
```

Four things the first draft of this section got wrong, corrected here after
reading the code:

* **It cannot reject, and it cannot run at submit time as a gate.**
  `submit_commitment` verifies ONE commitment; the cohort for
  `(task, epoch, shard)` only exists once peers have submitted. A rejection
  rule would be order-dependent — the adversary submits first and escapes
  entirely, while an early outlier moves the baseline for later honest
  workers. The check therefore sets `should_audit` and is complemented by a
  deferred pass over the complete cohort. **A slash still only ever follows
  a committee verdict**, which keeps the existing accountability model.
* **"One pass over the round's commitments" is a PoV trap.** The only
  on-chain home of `gradient_norm_quantized` is `VerifiedCommitments`, whose
  entries carry range proofs with up to 8 auxiliary blobs of `MaxProofBytes`
  — hundreds of KB per submission. A dedicated lean `CohortState` index
  keyed `(task, epoch, shard)` holding only `(AccountId, u128)` pairs
  (~2.5 KB at 64 members) is mandatory, not an optimisation.
* **MAD = 0 is the common case, not an edge case.** Honest workers all clip
  to the same `max_grad_norm`, so their norms cluster tightly and MAD is
  frequently zero — an unfloored z is then infinite for every non-identical
  member. Hence `mad_eff`, and skip the check entirely when `median == 0`.
* **`MaxCohortZ` needs a cohort-size floor.** Median/MAD are not estimators
  below ~5 samples. Below `MinCohortSize` the check is skipped and behaviour
  is byte-identical to today. Single-worker and tiny-cohort rounds are
  therefore explicitly unaffected — documented, not silently different.

**"Replace" must not be read as "delete".** In the real code the
self-history block (`verification.rs:216-237`) is a hard reject whose `else`
branch sets `force_audit` for workers carrying the
`NO_BASELINE_STD_SENTINEL` placeholder. Deleting it would remove the
pre-baseline audit forcing. It stays behaviourally unchanged; only its
classification changes — it detects *change*, not *quality*.

Residual: a coordinated group large enough to move the median moves the
baseline with it. Bound it by keeping the absolute `MAX_GRADIENT_NORM` gate
and by S6.

### S5 — A per-worker contribution signal *(closes G5)*

Today `ContributionScore.loss_delta_milli` is filled from
`RoundLoss::loss_delta_milli(task_id, epoch)` — the committee median for the
*round*. Every worker in the same task and epoch receives the identical
value, so the α = 0.6 "performance-dominant" term carries **zero** individual
information, and free-riding with a well-formed near-zero update earns the
same as real work (net of audit risk). The reward formula in `CLAUDE.md` is
therefore not implemented as documented.

**Fix, using data the chain already has.** Every participant's verified
opened coordinates sit in `RoundOpenings` at the *same* chain-derived
indices.

The first draft of this section proposed

```
align_i = Σ_c clamp(open_i[c], ±cap) · sign(agg[c]) / Σ_c |clamp(open_i[c], ±cap)|
```

**which does not deliver the property this section exists for**, on two
counts found in review:

* **It is magnitude-blind.** The expression is invariant to the scale of
  `open_i` — a free-rider submitting a correctly-*directed* but tiny update
  scores exactly the same as a worker doing full-magnitude honest work. That
  is precisely the free-riding this section is meant to price.
* **It is self-referential.** `agg` in `do_propose_aggregate` is the sum over
  ALL participants *including worker i*, so every worker is partly aligned
  with a total it contributed to — most visibly in a small cohort, where a
  single worker is a large fraction of the sum.

Corrected: score against the **leave-one-out** aggregate and keep magnitude,
normalised by the cohort rather than by the worker's own norm:

```
loo_c    = agg[c] − open_i[c]                       # remove own contribution
raw_i    = Σ_c clamp(open_i[c], ±cap) · sign(loo_c)  # signed, magnitude-carrying
align_i  = raw_i / max(median_j(|raw_j|), 1)         # cohort-normalised, clamped to ±1
```

A zero vector scores 0; an update pulling with the consensus at typical
magnitude scores ≈ +1; a poisoning update pulling against it scores
negative; a tiny-but-aligned free-rider scores near 0, which is the whole
point. All arithmetic is integer (`i128`, the wrapping semantics the sketch
sum already uses) — no floats in the runtime. Cost is the same order as the
aggregate-sketch sum already computed in `propose_aggregate`
(≤ 256 coordinates × participants), plus one median over participants.

Fold `align_i` into the performance term in place of the round constant, and
keep the committee loss delta as a *round-level multiplier* (it correctly
measures whether the round as a whole helped). Higher-fidelity leave-one-out
scoring stays available for audited workers, where the individual vector is
revealed anyway.

### S6 — Robust aggregation on the sketch projection *(mitigates G6)*

Secure aggregation means the aggregator sees only the masked sum, so
Krum / trimmed-mean / median over full update vectors is impossible **by
construction**. But the chain *does* see every participant's opened
coordinates — a random projection chosen after the updates were committed.

Run robust statistics on that projection:

```
for each opened coordinate c:  med_c = median over participants
outlier_i = #{ c : |open_i[c] − med_c| > τ · MAD_c }
exclude i from the vector aggregation if outlier_i > OutlierCoordBudget
```

Excluded workers are published on-chain and removed from the aggregate via
the existing dropout/unmask path (their pairwise masks are already
recoverable — this is the same machinery as a timed-out worker).

**What this buys, precisely.** An adversarial update that is undetectable in
a uniformly random 256-coordinate projection must be small in the vast
majority of coordinates; its influence on the aggregate is bounded by the
same argument that makes the sketch a good norm estimator. It does not stop
a slow, well-below-threshold, coordinated backdoor. That residual is real
and should be monitored by S5's cross-round alignment history rather than
claimed away.

**S6 splits, and the data-plane half is DEFERRED.** Review found a genuine
three-way deadlock in enforcing exclusion on the live data plane: the
worker's post-opening drain blocks in `_submit_v2_data_plane`, which must
return before `chain_openings.poll()` can submit the on-chain openings that
`close_openings` needs to compute the exclusion that the aggregator is
waiting on to fold, to make the anchor ready that the drain is waiting on.
That is a redesign, not a patch.

* **S6a (ships):** the chain-side statistic, the `RoundExcluded` set, and the
  reporting — **observe-only**, no data-plane change. It makes exclusion
  visible and gives S5 a partition to score against.
* **S6b (SHIPPED):** actually removing excluded workers from the aggregate.
  All four unblock conditions were resolved as stated:

  1. The seed wait now drives `chain_openings.poll()` on every idle
     iteration, so a worker parked on the aggregator keeps submitting the
     on-chain openings the exclusion is computed from.
  2. `RoundLeader._propose` gained the anchor-readiness gate; the
     `Open`-phase gate became a commit-QUIESCENCE gate (close once the
     committer set stops growing, with a hard cap). Moving the anchor check
     also removed a latent bug: `_propose` used to fall back to a ZERO
     transcript hash when the anchor was unready.
  3. Exclusion state is cached per `(task, shard)` with an all-shards
     barrier, written by the existing chain refresher OUTSIDE the service
     lock — an RPC under that lock serialises the whole data plane.
  4. The drain stays inside its armed watchdog window; the pump adds no
     time to the round budget.

  **The key realisation that made it tractable**: exclusion in a masked
  aggregate is not a filter. Pairwise masks cancel only over the exact
  survivor set, so dropping a term leaves the excluded worker's masks in the
  total and corrupts every coordinate. Exclusion therefore had to be a
  RETROACTIVE DROP — reusing the dropout reveal protocol wholesale — which
  is also why the verdict must land before the seed is fixed, not after.

### S7 — Privacy tiers, chosen per task *(structures G7)*

Make the trilemma choice an explicit task-profile field:

| Tier | Verification | Privacy promise | Cost |
|---|---|---|---|
| **T1 Spot-check** (default) | S1 + S2 reveal to the committee | Data leaves under audit only: ≤ 64 records, DP-accounted, bound to a pre-commitment | ~0.6% overhead |
| **T2 Enclave** | S1 re-executed inside a TEE at the data holder; only the verdict + attestation leave | No raw data leaves | Hardware trust (SGX/SEV/H100 CC), attestation infrastructure |
| **T3 Zero-knowledge** | ZK proof of step execution | No raw data leaves, no hardware trust | Infeasible at 7B today; track as the long-term target |

The task creator picks the tier; workers see it before joining. The chain
enforces that a T1 task's workers carry `data_root`, and that a T2 task's
audits carry a valid attestation quote.

### S8 — The economic safety condition *(closes G8)*

Cheating is negative-EV only if

```
P_audit · f_slash · Bond  >  C_round · λ        (λ ≥ 3 safety margin)
```

where `C_round` is the compute cost of one honest round. Today
`P_audit = 5%`, worker slashes are 5–20%, and `MinWorkerBond = 1_000` — a
placeholder with no relation to any compute cost. Nothing in genesis, the
runtime, or `check_prod_spec.py` states or checks this relationship.

**Actions:**

1. Add a declared `expected_round_cost` to the task, and enforce
   `MinWorkerBond ≥ λ · C_round / (P_audit · f_slash)` at task join.
2. Assert the same inequality over genesis parameters in
   `scripts/check_prod_spec.py`.
3. **Exploit the S1 synergy:** with audits costing 0.6% instead of 100% of a
   round, `P_audit` can rise from 5% to 25–50%, which cuts the required bond
   by 5–10× for the same deterrence. Cheap verification is what makes the
   economics work; this is the strongest argument for S1 beyond soundness.
4. Publish the worked numbers for the 7B reference workload in
   `docs/TOKENOMICS.md`.

### S9 — Honest framing *(closes G9)*

Chain safety comes entirely from DPoS + Aura + GRANDPA. FL-PoW contributes
nothing to block security; it is a *proof-of-useful-contribution* reward and
verification layer. `CLAUDE.md`'s "replaces Proof-of-Work's wasteful hash
computation" implies the training secures the chain. It does not, and a
reader sizing the network's security budget from that sentence would be
badly misled. Reword to state that consensus is DPoS and FL-PoW governs
reward eligibility.

---

## 5. Phased plan

Ordering is driven by what unblocks what: S2 is worthless without S1's
audit, S1's audit is worthless without S3's honest verdict, and S8's
economics only close once S1 makes audits cheap.

Order below is the **review-corrected** one. The naive reading ("smallest
first", or "P4 is cheap so do it first") is wrong for reasons that only
surface against the real code; each is stated.

| Phase | Contents | Exit criterion |
|---|---|---|
| **P0 — Truth in documentation** ✅ | S9; correct `CLAUDE.md`/`docs/CONSENSUS.md`; add the gaps to `THREAT_MODEL.md` | No document claims a guarantee the code does not provide |
| **Slice 0 — Audit-path hardening** ✅ | Make the forced-audit push soft-fail (it currently ends in `?`, so a full buffer REJECTS the commitment); add the `MaxTrainSteps` submission bound (`num_steps` has no upper bound today — `MaxTrainSteps` is used only by difficulty adjustment) | Three later slices stop needing their own copy of the same fix |
| **P1 — Make verdicts honest** ✅ | S3.1 + S3.2 | A colluding block-producer majority cannot by itself decide an audit; votes are provably independent |
| **P2a — Transcript plumbing** ✅ | S1/S2 commitments, the recorder, the PRF loader, the dataset commitment | A worker records a verifiable transcript; leaf format frozen (incl. `opt_hash`) so P2b never forces a second reset |
| **P2b — Make audits real** ✅ | Step selection, DA reveal, single-step re-execution, evidence | A fabricated update is caught with the designed probability in an adversarial run; ε calibrated with a measured honest false-positive rate < 0.1% |
| **S6a — Exclusion, observe-only** ✅ | Chain-side robust statistic + `RoundExcluded` | Outliers are identified and published; no data-plane behaviour change |
| **P4 — Make rewards mean something** ✅ | S5 (leave-one-out alignment), S4 (cohort anomaly) | A free-rider submitting well-formed near-zero updates earns measurably less than an honest worker in a live run |
| **P3 — Make cheating unprofitable** ✅ | S8 (bond condition, raised `P_audit`), S3.3 (verdict fraud proofs) | The inequality holds with λ ≥ 3 under production parameters and is CI-asserted |
| **S6b — Exclusion, enforced** ✅ | Data-plane removal | A flagged worker's vector is masked out of the finalized aggregate; all four unblock conditions resolved |
| **S7 — Tier declared + T1 enforced** ✅ | `PrivacyTier` on the task; reveal budget | Workers see the tier before joining; T2/T3 are REJECTED at creation rather than silently run as T1 |
| **P6 — T2/T3 verifiers** | Attestation + ZK step verification | A T2 task completes a round with no raw record leaving the silo |

**Why P1 precedes P2b and P4.** Both ship a mechanism whose only consequence
is to *invoke the audit committee* — and that committee is currently the
validator set voting in plaintext, where a lazy voter copies the first
revealed verdict. Landing them first means shipping a detector wired to a
verdict this document classifies as Critical-broken. P1 also removes one of
P2b's blockers for free: a forced audit can currently be resolved before the
beacon delay elapses, but once a vote requires a drawn committee, no
committee ⇒ no vote ⇒ no premature resolution.

**Why S6a precedes P4.** P4 scores every member of the frozen participant
set; S6a is what partitions that set into included and excluded. If P4 lands
first, an excluded worker simply has no alignment entry, which settlement
reads as *neutral* — the same multiplier an honest worker gets. Landing S6a
first lets P4 score excluded workers explicitly, which gives S6 a reward
consequence without needing a slash.

**One `spec_version` bump (23 → 24) for the whole train.** Every slice here
is storage-layout-breaking (`ContributionScore` gains a trailing field;
`GradientCommitmentData` gains two trailing `Option`s; `AuditSelectionData`
grows), and the repo convention is testnet reset without migration — pay the
reset once, not five times.

> **Correction (P2a as shipped).** The train took two bumps, not one: P1
> landed at 24 and P2a at **25**. The PoTT surfaces are additive and land as
> ONE trailing `Option<TrainingTranscriptMetaData>` on
> `GradientCommitmentData` (`training_commitment` + `transcript_root` +
> `num_leaves` + `scale_log2`) rather than two bare `Option<[u8;32]>` —
> either field alone proves nothing, so one `Option` makes "exactly one
> present" unrepresentable instead of a validation rule someone can forget.
> `num_leaves` and `scale_log2` are new relative to this section and are
> load-bearing: see "P2a as shipped" under S1.

P0 is documentation only and should land immediately — it is currently
possible to read this repository and believe training correctness is
cryptographically enforced.

---

## 6. Residual risk after full implementation

State these plainly; they do not go away.

1. **Data authenticity is unverifiable.** A worker can commit to and train
   honestly on synthetic or poisoned data. Only task-level vetting or
   out-of-band provenance addresses this.
2. **A colluding verifier supermajority can lie** — S3.3 makes it
   detectable and expensive, not impossible.
3. **Slow coordinated poisoning below the projection's detection threshold**
   remains feasible; S6 bounds per-round influence, not a patient campaign.
4. **Audit-time reveals leak data.** Bounded and accounted, but non-zero
   under T1. T2/T3 exist for silos that cannot accept it.
5. **`ε` tolerance is exploitable at the margin.** The adversary has ε per
   coordinate per audited step; calibration is a safety parameter, and a
   too-generous ε silently weakens S1.
6. **Beacon grinding by consecutive colluding authors** (already documented
   in `THREAT_MODEL.md`) also biases S1's step selection.
7. **Exclusion is opt-in and best-effort.** With
   `AGGREGATOR_ENFORCE_EXCLUSION` off, S6b does nothing. With it on, a
   verdict that misses the bounded wait degrades the round to observe-only.
   A worker that registered no chain pubkey can never be joined to a chain
   account and so can never be excluded at all.
8. **The bond condition rests on a declared cost.** `expected_round_cost` is
   creator-supplied and unverifiable on-chain; λ = 3 is a convention, not a
   derivation. See docs/TOKENOMICS.md §5.
9. **ε is calibrated in-process only.** Zero honest false positives on one
   machine bounds the encode/restore path, not the fleet's floating-point
   spread. The cross-hardware harness exists
   (`--emit-reveals` / `--audit-reveals`); until someone RUNS it on
   heterogeneous hardware, item 5 above is unquantified rather than merely
   present.

---

## 7. Parameter appendix

Deployed values, as of spec 27.

| Parameter | Deployed | Rationale |
|---|---|---|
| `AuditProbability` | **25%** (was 5%) | Affordable once an audit costs 0.6% of a round (S1) |
| `AuditedStepsPerRound` (`m`) | **3** of `k` | Evasion probability `((k−j)/k)^m`; see S1 |
| `ε` (state tolerance) | **`8 · 2^-scale_log2`** = 1.22e-4 | Floor + 8× margin. Measured 0 FP in-process; NOT a fleet measurement — see §6.9 |
| `MAX_AUDIT_RECORDS_PER_ROUND` | 256 | The REAL T1 leak bound (`m × batch_size`, ~192 deployed). The legacy `AUDIT_SAMPLE_SIZE = 64` never matched the code. DP accounting still outstanding |
| `AGGREGATOR_ENFORCE_EXCLUSION` | off | S6b enforcement; needs a chain-backed refresher to be useful |
| `AGGREGATOR_EXCLUSION_WAIT_SECONDS` | 45 | How long a round waits for the chain's verdict before folding unexcluded |
| `commit_grace_seconds` / cap | 20 / 180 | Open-phase commit quiescence (S6b-1) |
| `MaxAuditCommittee` / `MinAuditCommitteeSize` | 7 / 3, sampled from the verifier pool | Independence from block production (P1) |
| `MinWorkerBond` | `15_000` — secures `C_round ≤ 125` | Enforced against `λ · C_round / (P_audit · f_slash)` at task creation (S8); expected penalty 0.25·0.10·15 000 = 375 > 3× `BaseRewardPerCommitment` |
| `EconomicSafetyMarginX100` (λ) | 300 (= 3.0) | Convention, not a derivation |
| `MaxCohortZX100` | 350 (= 3.5) | Cohort-relative anomaly gate, FLAG-ONLY (S4) |
| `MinCohortSize` | 5 | Median/MAD are not estimators below this |
| `OutlierCoordBudgetBps` | 2 000 (20% of opened coords) | Robust-projection flagging, observe-only (S6a) |
| `ChallengeWindowBlocks` | 600 (~30 min) | Must exceed independent re-execution time (S3.3) |
| `ChallengeCommitteeMultiplier` | 2× | The second opinion must be harder to capture than the first |

---

## 8. Relationship to other documents

* `docs/THREAT_MODEL.md` — deployed defenses and their honest limits. G1–G9
  belong in its open-risk list; this document is the remediation design.
* `docs/PRIVACY.md` — must state the T1 audit-reveal leak and its DP
  accounting once S2 lands.
* `docs/PRODUCTION_READINESS.md` — P1–P3 are mainnet blockers and outrank
  the remaining B1/B2 measurement work.
* `docs/TOKENOMICS.md` — S8's worked numbers and the assumptions the
  economic argument rests on.
* `docs/CONSENSUS.md`, `CLAUDE.md` — updated: `CLAUDE.md`'s Layer-4 block and
  constants now match the implementation, and `COSINE_SIM_THRESHOLD` is
  marked superseded (the audit compares recomputed parameter state under an
  L∞ tolerance, not gradient cosine similarity).

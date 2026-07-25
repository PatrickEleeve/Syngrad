# FL-PoW Security Analysis and Remediation Design

Status: **design document, not implemented.** This is the authoritative
analysis of what FLChain's "useful work" layer actually guarantees today,
where it does not hold up, and a complete protocol design that closes the
gaps. `docs/THREAT_MODEL.md` catalogues the deployed defenses; this document
covers the layer underneath them — whether a gradient commitment corresponds
to real training at all.

Scope: the FL-PoW contribution/verification layer. Chain safety (Aura +
GRANDPA over the DPoS set) is out of scope and unaffected.

---

## 0. The honest bottom line

**Today the network cannot distinguish real training from a well-formed
fabrication.** Everything the chain verifies about a submission is either

* a statement about a number the worker *chose* (the range proof bounds a
  quantized norm; the modular proof binds it to a shard), or
* a self-reported field (`num_steps`, `num_samples`), or
* a consistency check against the worker's own history.

The one mechanism that could catch fabrication — the probabilistic audit —
is, in the deployed code, a committee **vote**: `vote_audit` records a
`passed: bool` supplied by delegates. The cosine-similarity re-execution
described in `CLAUDE.md` and `docs/CONSENSUS.md` exists in neither the Rust
nor the Python tree. And the committee is the validator set
(`DposAuditCommittee` reads `Dpos::active_delegates()`), so "useful work" is
currently secured by trust in the same 2/3 that produce blocks — not by
cryptography and not by economics.

Nothing here is exploitable *by an outsider*; it is a soundness gap that a
participant with ordinary access can exploit for profit. It is therefore a
mainnet blocker, not a research nicety.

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
| **`num_steps` training steps were performed** | **No** | Self-reported `u32`, compared only to a minimum (`verification.rs:123`) |
| **The update came from the worker's real data** | **No** | No dataset commitment exists anywhere |
| **The update is not adversarial** | **No** | Norm-bounded ≠ benign; no robust aggregation |
| **The audit verdict reflects re-execution** | **No** | `vote_audit` takes a boolean; no re-execution code exists |

---

## 3. Gap register

| # | Gap | Severity | Class |
|---|---|---|---|
| G1 | No proof of computational effort; `num_steps` self-reported | **Critical** | Protocol |
| G2 | Audit re-execution not implemented — verdict is a bare vote | **Critical** | Missing implementation |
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

**Pre-round commitment.** Before training, alongside the existing gradient
commitment, the worker publishes

```
training_commitment = H( data_root ‖ model_root ‖ hyper_hash ‖ H(seed) )
```

* `data_root` — Merkle root over the worker's local dataset shard (S2);
  committed once at task join, not per round.
* `model_root` — hash of the starting parameters. The chain already knows
  the canonical value (deterministic init + accumulated delta), so it can
  check this equals the round's expected checkpoint instead of trusting it.
* `hyper_hash` — `H(lr, batch_size, k, optimizer, clip_norm, sigma, dtype)`.
* `H(seed)` — seed for batch sampling and DP noise; revealed only on audit.

**Training transcript.** While training, the worker records one entry per
step and commits the Merkle root with its submission:

```
step_i        = ( i, state_hash_{i-1}, state_hash_i, grad_norm_i )
state_hash_i  = H( θ_i )                       # exact hash of claimed params
transcript_root = MerkleRoot( step_0 … step_{k-1} )
```

The transcript is a **hash chain**: step *i+1*'s input state must be step
*i*'s output state. This is what makes partial fabrication useless — see the
soundness argument below.

**Audit.** When the delayed beacon selects a worker (the existing
`AuditEntropyDelayBlocks` machinery), it also derives `m` step indices out
of `k`. Within a deadline the worker reveals, for each selected step *i*:

* the Merkle path of `step_i` in `transcript_root`;
* `θ_{i-1}` (the claimed input state);
* the batch records used at step *i*, with Merkle paths into `data_root`;
* `seed`, so batch selection is reproducible.

The verifier recomputes one optimizer step and accepts iff

1. `H(θ_{i-1})` equals the committed `state_hash_{i-1}`, **and**
2. `‖ θ_i^recomputed − θ_i ‖_∞ ≤ ε`, **and**
3. every revealed record's Merkle path verifies against `data_root`, **and**
4. the batch indices equal `PRF(seed, i)` under the committed `batch_size`.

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
`AUDIT_SAMPLE_SIZE` (64) records. This must be charged to the privacy
budget: extend the RDP accountant with a reveal term and refuse further
participation when the combined budget is exhausted. `docs/PRIVACY.md` must
say that under the default profile, data leaves the silo *under audit*,
bounded and accounted — not never.

**Accepted residual.** No protocol can verify that committed data is
*authentic* rather than plausible synthetic data. FL can verify data
*consistency*, never data *provenance*. Defense is task-level: the task
creator vets participants, or requires out-of-band data attestation. This
must be documented as a permanent limit, not a roadmap item.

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

### S4 — Cohort-relative anomaly detection *(closes G4)*

Replace the self-referential check as the primary detector:

```
z_i = |norm_i − median(norms of this task/epoch/shard)| / (1.4826 · MAD)
reject if z_i > MaxCohortZ
```

All inputs are already public on-chain (`gradient_norm_quantized`), so this
costs one pass over the round's commitments. Keep the existing self-history
check as a *secondary* detector for sudden change — it is genuinely useful
for a compromised-but-previously-honest worker, and useless for a
consistently dishonest one, which is exactly how it should be classified.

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
indices. Define

```
align_i = Σ_c  clamp(open_i[c], ±cap) · sign(agg[c])  /  Σ_c |clamp(open_i[c], ±cap)|
```

giving a per-worker alignment in `[−1, 1]`: a zero vector scores 0, an update
pulling with the consensus scores positive, a poisoning update pulling
against it scores negative. Cost is the same order as the aggregate-sketch
sum already computed in `propose_aggregate` (≤ 256 coordinates × participants).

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

| Phase | Contents | Exit criterion |
|---|---|---|
| **P0 — Truth in documentation** | S9; correct `CLAUDE.md`/`docs/CONSENSUS.md` so no doc describes unimplemented re-execution; add G1–G9 to `THREAT_MODEL.md` open risks | No document claims a guarantee the code does not provide |
| **P1 — Make verdicts honest** | S3.1 + S3.2 (separate verifier registry, commit–reveal) | A colluding block-producer majority cannot by itself decide an audit; votes are provably independent |
| **P2 — Make audits real** | S1 + S2 (transcript commitment, dataset commitment, step reveal, single-step re-execution) | A worker submitting a fabricated update is caught with the designed probability in an adversarial testnet run; ε calibrated on target hardware with a measured honest false-positive rate < 0.1% |
| **P3 — Make cheating unprofitable** | S8 (bond condition, raised `P_audit`), S3.3 (verdict fraud proofs) | The inequality holds with λ ≥ 3 under production parameters and is CI-asserted |
| **P4 — Make rewards mean something** | S5 (per-worker alignment), S4 (cohort anomaly) | A free-rider submitting well-formed near-zero updates earns measurably less than an honest worker in a live run |
| **P5 — Bound poisoning** | S6 (robust statistics on the projection) | An injected bounded-norm backdoor is excluded, or its measured influence is within the documented bound |
| **P6 — Tiered privacy** | S7 (T2 enclave path) | A T2 task completes a round with no raw record leaving the silo |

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

---

## 7. Parameter appendix

| Parameter | Today | Proposed | Rationale |
|---|---|---|---|
| `AuditProbability` | 5% | 25–50% | Affordable once an audit costs 0.6% of a round (S1) |
| Audited steps `m` | — | 3–5 of `k` | Evasion probability `((k−j)/k)^m`; see S1 |
| `ε` (state tolerance) | — | calibrated | Must be ≪ per-step update magnitude; measured, never guessed |
| `AUDIT_SAMPLE_SIZE` | 64 (docs only) | 64, enforced | Bounds the T1 privacy leak; enters the DP budget |
| Committee size | 21 (= validators) | 7–15 sampled from a verifier pool | Independence from block production |
| `MinWorkerBond` | `1_000` (placeholder) | `λ · C_round / (P_audit · f_slash)` | S8 |
| `MaxCohortZ` | — | ~4 | Cohort-relative anomaly gate (S4) |
| `OutlierCoordBudget` | — | ~10% of opened coords | Robust-projection exclusion (S6) |

---

## 8. Relationship to other documents

* `docs/THREAT_MODEL.md` — deployed defenses and their honest limits. G1–G9
  belong in its open-risk list; this document is the remediation design.
* `docs/PRIVACY.md` — must state the T1 audit-reveal leak and its DP
  accounting once S2 lands.
* `docs/PRODUCTION_READINESS.md` — P1–P3 are mainnet blockers and outrank
  the remaining B1/B2 measurement work.
* `docs/CONSENSUS.md`, `CLAUDE.md` — currently describe re-execution and a
  cosine-similarity threshold that no code implements (P0).

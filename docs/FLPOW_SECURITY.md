# FL-PoW Security Analysis and Remediation Design

[Spec 54 revalidation](adr/0089-spec54-revalidation.md) covers the current
[Lean entry points](../formal/lean/README.md), [bounded lifecycle](../formal/tla/Spec54.tla)
and [sampling regression tests](../fl/tests/test_spec54_math.py). Under ideal
distinct draws, for a fixed step covered by the three-step window with
probability `w`, its opening probability conditional on an effective audit
is `w + (1 - w) * 2 / (k - 3)`. Averaging over positions gives `5/k`.
At the first position, `w = 1/k`. At `k = 500` and a 25% selection rate
this yields about 0.1504% per submission. This is exposure, not a guarantee
of detection or economic loss. A discrepancy inside tolerance, a missing
honest quorum or a biased beacon changes what can be concluded. For seven
members, three abstentions can block quorum and five matching votes can
decide it. A fourteen-member challenge requires ten matching votes.
The collateral inequality for full fabrication assumes an effective
audit and a credible cost bound. Partial work and correlated committees
require separate analysis.

Since runtime 53, candidate no-reward mode is enforced through governance-owned
`RewardsHalted`, not the seed audit policy or operator configuration: verified
commitments while halted create no reward contribution or escrow draw (see
[ADR 0088](adr/0088-onchain-reward-kill-switch.md)).

Spec 50 / FL protocol 11 security admission and outstanding-liability rules are
specified in [ADR 0061](adr/0061-security-admission-and-liability.md): production
DA fails closed, cohort preparation is signed by the worker, slashed reserves
must be replenished for new work, reliability survives exits, and verifier
withdrawals wait for all audit/challenge obligations. The upgrade requires a
drained chain or reset; source changes are not live acceptance evidence.

**Local research finding (2026-09-10):** the source-pinned CPU campaign at
`aeb4faa` reproduced an auditor-side trajectory-binding gap: a malicious worker
can rebuild a valid Merkle tree containing a locally correct spliced step, and
the auditor still returns PASS when that step and its neighbors are selected.
The honest recorder's continuity guard is not an adversarial verification
boundary. This is local auditor evidence, not a demonstrated live-chain
settlement exploit; production admission/envelope checks need separate tests.
Treat broad mechanism-closure statements below as subject to this finding.
See the [campaign report](../reports/audit_campaign_v1/README.md) and
[separate repair review scope](research/audit_binding_followup.md).

Status: **implemented through S6b and S7's structural half; T2/T3 verifiers
(P6) remain. Runtime spec 39 also retires the S4 norm detector because its
input is not training-proven.** Every active phase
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
* **There is no public norm any more.** Its VSS proof bound a worker-selected
  scalar without showing that training produced it; spec 39 removed it from
  every decision and spec 44 removed it from the commitment (ADR 0055).
  Proving an exact all-step aggregate requires a future protocol design.
* **The pricing rests on two soft inputs.** The S8 bond inequality is
  enforced, but against a creator-*declared* `C_round` and a conventional
  λ = 3. Neither is derived from a measured attacker cost model.
* **Fleet ε evidence has not been collected.** Zero honest false positives on
  one machine proves the encode/restore path is exact; it does not bound the
  deployed fleet. The harness now enforces cross-host calibration, frozen
  candidate and disjoint held-out validation with per-stratum confidence
  bounds, but operators must still run that campaign before rollout.
* **Suspect cohorts require evidence.** Any flagged coordinate budget or
  insufficient sample size holds the entire cohort for review. Statistical
  labels confer no authority to drop workers or reconstruct masks. Only
  complete, conclusive final verdicts can release a held cohort. A failed
  replay or elapsed evidence deadline closes the attempt without an aggregate.
* **Data authenticity remains unprovable.** S2 shows the records predate
  audit selection; nothing shows they are real rather than plausible
  synthetic. That is a permanent limit of FL, not a roadmap item.
* **The audit leaks raw records.** T1's bargain: ~192 records per audited
  round (`AuditedStepsPerRound × batch_size`), not the "≤ 64" earlier drafts
  of this document claimed. Bounded, enforced, and now COUNTED per worker
  (`dp.AuditDisclosureLedger`) — but deliberately never folded into ε,
  because a full disclosure of a subsample does not compose like a Gaussian
  mechanism. See docs/PRIVACY.md.

Once at least seven eligible bonded verifiers remain after excluding the
audited worker, the one-way bootstrap latch closes and audit verdict-makers are
sampled as a 7/7 committee from that pool rather than from block producers. Before that event,
the active DPoS delegates are the explicit bootstrap fallback; after it, a
sub-minimum verifier pool makes the audit unavailable rather than reopening the
fallback. Commit–reveal prevents later voters from copying plaintext votes, and
a wrong verdict is challengeable, but neither sampling nor role separation
proves statistical or organizational independence. A colluding majority can
still lie — accountability and slashing make it detectable and costly.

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
| ~~The committed scalar is in `[0, P_min)`~~ | **Removed in spec 44** (ADR 0055); verified off chain only since spec 40 (ADR 0047) | The scalar was a number the worker picked; no security decision used it |
| The opened coordinates match the committed update vector | **Yes** — spec 12 Merkle openings at chain-derived indices | Real and valuable: binds the *submitted vector* |
| Each accepted masked upload chunk belongs to the committed payload | **Yes in protocol 4** — context-bound payload Merkle path plus exact finalized commitment lookup | Binds transport bytes/root/index/count to the chain commitment; it does not reveal or prove the private update by itself |
| The aggregate equals the sum of committed updates | **Yes** — on-chain sketch recomputation | Real; catches a lying leader |
| DP noise parameters match what was declared | **Yes** — `dp_noise_commitment` pre-commitment + selected reveal | Binds the scalar's noise policy and entropy, not the worker-selected pre-noise scalar to training |
| **`num_steps` training steps were performed** | **Partly** — P2a/P2b | The transcript binds the whole trajectory and an audit re-executes `m` of `k` steps. Not a proof of *all* `k`: skipping a fraction `j/k` evades all probes with probability `((k−j)/k)^m` |
| **`num_samples` is bounded by committed work** | **Yes, spec 48** — admission | `num_samples <= num_leaves × MaxBatchSizePerStep` (256) whenever the commitment carries the PoTT binding, alongside `MaxSamplesPerRound` and `n_records`. A conservative cap, not a recount: audited steps are re-executed, sample counts are not — a worker can still under-train WITHIN the budget |
| **The update came from the worker's real data** | **Partly** — S2 | `data_root` is pre-committed and audits resolve it from the chain, so records provably predate selection. Cannot show the data is *authentic* rather than plausible synthetic — a permanent limit, see S2 |
| **Resistance to adversarial updates** | Partial | MAD over opened coordinates can require cohort replay. Sparse poisoning can pass and honest heterogeneity can trigger review. The evidence gate applies to the full cohort. |
| **The audit verdict reflects re-execution** | **Yes** — P2b | `TranscriptAuditor` re-executes beacon-selected steps; the committee votes that result and commits an evidence hash. Verdicts are challengeable (S3.3) |
| **The verdict-makers are accountable** | **Yes** — P1 + S3.3 | After seven eligible bonded verifiers remain once the audited worker is excluded and the bootstrap latch closes, 7/7 committees are sampled from that bonded pool rather than block producers; before then active DPoS delegates are the fallback. Votes use commit–reveal and a wrong verdict is slashable via the enumerable second-opinion challenge path. This is role separation, not proof that operators are statistically independent. |
| **The reward's α-term reflects individual work** | **Yes** — S5 | Leave-one-out alignment scales the round loss delta per worker, so a near-zero update forfeits the performance bonus |
| **Cheating is negative-EV** | **Conditionally** — S8 | The bond inequality is enforced at task creation; it rests on a creator-declared `C_round` and a conventional λ = 3 (see docs/TOKENOMICS.md §5) |

Protocol 4 closes the previously separate transport gap. Before an
irreversible commitment, `PrepareVectorUpload` freezes the complete
chain-assigned same-shard DH cohort. Runtime spec 58 makes that cohort
reachable by assigning five distinct worker identities to every shard; the
commitment path rejects legacy under-replicated assignment state. The worker
masks once, constructs the
canonical `FLCHAIN-PAYLOAD-CHUNK-V1` tree over those exact chunks, and fsyncs
the manifest/opening material. Production `RequirePayloadRoot` rejects
rootless commitments. The aggregator then verifies every chunk hash/path and
matches root, update root, dimensions and concatenated payload hash to the
worker's exact finalized commitment before accepting completion. Per-chunk V3
signatures retain payload-protocol-5 transport semantics. Protocol 6 signs
slashable omission evidence only after the complete vector and durable opening
are present, using `chunk_index=u32::MAX`, the exact root and full
`masked_payload_hash`; the on-chain challenge also requires that worker's exact
current-attempt `RoundOpening`. Unknown/unavailable chain or storage state is
retryable infrastructure failure, not worker `FAIL`. See ADR 0036 for the byte
layout and ADR 0038 for the current completion semantics.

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
| G4 | Statistical anomaly input is worker-selected and not training-proven | **Retired in spec 39** | Historical protocol flaw; scalar is now telemetry only |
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

**Cost (FL13).** Five distinct steps are opened. All five are replayed
individually, plus one three-step continuous window. This is eight step
executions on a single branch, with additional cost for numerical tie branches
(best-first search capped at 64 replay expansions, not paths; see
[ADR 0085](adr/0085-best-first-continuous-rollout-replay.md)), proof checks and
transport. Guided rollout matches are genuine executions; a guided miss or
budget exhaustion is INCONCLUSIVE, never worker FAIL or automatic PASS.
Calibration measures the same search without epsilon early stopping and
records guided status and expansion/replay work. The earlier 0.6% claim applied
to three single-step probes and is not a benchmark for this protocol.

**Soundness argument.** The worker commits `transcript_root` before learning
which steps are audited.

* A selected detectably invalid transition fails re-execution. Hash-chain
  continuity authenticates neighboring states; it does not establish the
  correctness of unselected transitions.
* Batch contents and declared execution parameters are bound to commitments
  and policy. Correct execution on maliciously chosen committed data can still
  poison training; these bindings alone do not prove useful computation.
* For a fixed set of `j` detectably invalid steps among `k`, the original three
  ideal uniform anchors evade that set with probability
  `C(k-j,3)/C(k,3)` (zero if fewer than three clean steps remain). The added
  contiguous window cannot worsen that coverage, but must not be counted as
  two more uniform independent probes. Within-tolerance drift and a compromised
  audit committee are outside this conditional detection argument.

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

**ε calibration.** `scripts/calibrate_audit_epsilon.py` is the harness for the
fleet evidence, but selection and validation are now deliberately separate.
Calibration shards run honest rounds and select a margin-adjusted candidate
from `‖θ_recomputed − θ_claimed‖_∞`. That value is upward-quantized and frozen
in a hashed candidate. Disjoint held-out shards then evaluate the frozen value
using one complete audit round (any selected step outside ε) as one
false-positive trial.

Measured in-process on one machine (x86-64, CPU torch):

| model | samples | max deviation | FP rate at default ε |
|---|---|---|---|
| `demo` | 100 | 0.0 | 0.0% |
| `mnist-cnn` (SGD+momentum) | 24 | 0.0 | 0.0% |

`default_epsilon` = `8 · 2^-scale_log2` = 1.22e-4 at the default scale remains
a development/calibration floor. Production voters use the immutable epsilon
from `AuditPolicySnapshots` + `AuditPolicies`; they do not substitute this
local value when a snapshot is missing. The checked-in ε=8.0 policy is only a
public-testnet seed and must not be confused with that development floor or a
measured production value.

**What that number does and does not establish, stated plainly.** The historic
zero in-process deviation proves the flatten/restore path is exact. It is not
the fleet number. A production manifest additionally requires distinct
operator-assigned physical host IDs, a matching locked runtime fingerprint,
no inconclusive rounds, and a one-sided exact Clopper–Pearson upper bound below
0.1% for every directed environment stratum (Bonferroni-adjusted for multiple
strata). At 95% confidence a single zero-failure stratum first passes at 2,995
held-out rounds. An operator-precommitted ε ceiling also protects detection
sensitivity; otherwise an arbitrarily large tolerance could trivially pass the
honest false-positive gate.

The first supported calibration profile is CPU-only
`demo`/`demo-v2`/`mnist-cnn` with a
deterministic synthetic fixture. Reveal bundles contain raw records and full
model/optimizer states, are private mode-0600 artifacts, and must not be
committed or published. GPU, LoRA, mixed architectures and private training
data require a separately implemented and validated replay/data-governance
profile. Task admission does not enforce this classification. The emitter supports warmed/scaled initialization and exact model/optimizer
checkpoints (`--checkpoint`); snapshot SHA-256 and state regime bind candidate
and validation. Coverage of later checkpoints and the adaptive-`k` range still
requires explicit measured campaigns, not just a matching kernel fingerprint. See `docs/FLEET_CALIBRATION.md`.

**Step selection.** `FlPow::AuditBeacons` pins `(beacon, num_leaves)` per
audit in the same pass that draws the committee, and
`audit_step_indices(beacon, num_leaves, m)` derives the probed steps.
`AuditedStepsPerRound` is 5. The selection retains the original three uniform
anchors, adds the neighbors needed for a contiguous three-step window and
fills any remaining slots deterministically. Replay propagates actual model
and optimizer states without loading claimed intermediate states; every prefix
must fit the SAME calibrated epsilon. The five openings are correlated, so the
five-probe uniform hypergeometric formula does not apply. The original three
anchors retain their conditional bound for a fixed detectable bad-step set.

Two things forced the design here:

* **The entropy MUST be the delayed beacon.** If indices were derivable from
  anything available at commitment-build time, a worker could fabricate every
  step except the known probes and defeat the spot check.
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

**Continuity (reveal v2, ADR 0042).** The reveal also carries the
hash-only preimage of all `k` leaves. The auditor rebuilds `transcript_root`
from it and requires `H(θ)` to join at every step boundary and step 0 to start
at `model_root`. Without this, a worker that builds its own Merkle tree could
commit to individually valid steps that do not form one run (a *splice*), and
pass every re-execution. The local campaign demonstrated this against the
pre-v2 auditor, including an audit of steps `[0,1,2]`. A reveal without the
skeleton is `INCONCLUSIVE`, never `PASS`. The reveal's round labels must match
the audited scope. The reveal also opens the seed's beacon (ADR 0043). The
auditor recomputes the seed for the audited task/epoch/shard, and requires the
beacon to equal the DP envelope's validated chain beacon, so an old round
cannot be replayed into a new epoch. PoTT v2 (ADR 0045) makes state hashes
coordinate-openable. The reveal opens 16 beacon-selected coordinates of the
committed update and of the start/final states, and the auditor requires
`update ≈ clip · (θ_k − θ_0)` there, so the submitted update must be this
trajectory's result. For v2 transcripts every one of these openings is
mandatory (a missing one is FAIL), and the chain-pinned profile makes a v1
transcript off-profile. The round's start state must also be the
chain-canonical global model (ADR 0046). Workers rebuild it from
`FinalizedEpochRounds` and the DA hash chain rather than trusting the
aggregator, and the auditor compares the opened `θ_0` coordinates with it.
PoTT v3 (ADR 0049) binds optimizer state. Every round starts from an empty
optimizer state, which the skeleton's step 0 must show. Each audited step
`i < k−1` also opens the successor state that leaf `i+1` commits, and the
auditor requires `max(‖θ' − θ_i‖_∞, lr · ‖o' − o_i‖_∞) ≤ ε` for one
re-executed candidate. This is decided for SGD only; AdamW stays
INCONCLUSIVE.
PoTT v4 (ADR 0052) keeps those rules and changes what the leaves hash:
parameter states hold only trainable parameters, the frozen ones are bound
once by `frozen_root` in the hyper preimage (a verifier whose own frozen
parameters differ abstains), and optimizer states are hashed as exact
IEEE-754 bit patterns, so no buffer can hide inside a fixed-point cell.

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

**Installed verifier identity.** A source checkout and a wheel built from it
must bind identical raw replay inputs, including the verifier loop. The
wheel carries a copy of the loop. The verifier compares its executing file
with the script digest in the locally derived profile. Missing code or a
mismatched loop stops fingerprint declaration and prevents an audit vote.
Never substitute a hash from a nearby checkout or an operator setting.
See the [client compatibility notes](COMPAT.md).

**Transport, stated plainly.** Protocol 5 carries the reveal in the finite,
tagged `flchain-dp-audit-reveal-v3` envelope. The worker sr25519-signs canonical
bytes under `FLCHAIN-AUDIT-REVEAL-ENVELOPE-V2`; those bytes bind the chain
genesis, raw worker account, audit key, stored beacon/leaf count, selected
steps, exact integer audit policy and every commitment root needed for replay.
Anomaly selection can populate `PendingAudits` before the delayed beacon
is final. A V5 worker waits for the complete finalized context even on a
development chain. It cannot consume the journal by posting an unbound
opening to a legacy mailbox while it waits. A missing durable spool or
raw write-once interface stops publication.
Before any network write the worker fsyncs that one encoded envelope and its
SHA-256 digest. FlPow call 19 accepts a first digest only from the audited
worker, only for a fully bound pending audit before
`AuditVoteCommitDeadlines`. Once present, the identical digest remains an
idempotent reconciliation before the first-write committee/deadline checks; a
different digest always conflicts. The worker publishes only
after the same digest is visible in a newly read GRANDPA-finalized context, and
it uploads the exact persisted bytes rather than re-signing or re-encoding.
**Spec 47 (ADR 0058):** never sending call 19 is no longer free. The digest
is attributable by construction — the worker is its only writer, the
frozen committee/beacon/policy binding it needs is guaranteed present
whenever a vote window exists, and `close_audit_vote` can only run after
that whole window has shut — so an audit that closes `INCONCLUSIVE` with
a MISSING digest is charged as a miss: the per-worker `MissedAuditReveals`
counter, one `note_worker_audit(false)` observation into the reliability
EMA, and a bond sanction. Spec 52 supersedes the original 500-bps discount:
`MissingAuditReveal` shares the rewards offence counter and AuditFailure's
1000-bps base, 250-bps increments and 8000-bps cap. Silence is attributable
non-performance, not a failed re-execution: the verdict remains INCONCLUSIVE.
A present digest with unavailable transport or quorum does not take this path.

A production verifier pins all context reads to one finalized block, fetches
the object non-destructively, requires its SHA-256 to equal
`AuditRevealDigests`, and then verifies context and worker signature before
replay. A missing context/object, RPC/S3 failure, malformed or signature-invalid
envelope, digest mismatch, or unavailable re-executor is `INCONCLUSIVE`; it
causes abstention, not PASS and not a worker-fault vote. Signed input remains
resource-untrusted, so the 64 MiB, JSON depth/node/separator, mapping-size,
tensor-rank, total-element and dtype caps still run before allocation. Before
vote close the operator persists cleanup work and retains the remote object
through the fraud-challenge deadline and any open challenge. Call 15 finalizes
an unchallenged base verdict; a determinate challenge uniquely finalizes its
second verdict. Terminal cleanup removes the chain digest with the beacon and
policy bindings. The janitor then requests version-specific deletion; under
COMPLIANCE Object Lock that request is expected to return 403 until retention
expires, so the durable queue retains and retries it. Adding an unversioned
delete marker merely makes ordinary GET return 404 while retaining the locked
version and is not accepted as early cleanup.

Before selection, the worker separately retains the compact DP opening in a
bounded private state file (0700 directory, 0600 file, fsync plus atomic
replace), while the PoTT session retains transcript material. Both survive a
worker restart. No reveal is prepared until the coordinates appear in
`PendingAudits` at a GRANDPA-finalized snapshot. Protocol 5 then persists the
exact signed envelope in `FLCHAIN_PREPARED_AUDIT_REVEAL_DIR` (or its durable
derived location) before call 19; an unfinalized best-head fork or any
finality/RPC failure therefore causes neither publication nor deletion. A
failed or ambiguous publish keeps the prepared bytes and private opening for an
exact retry. A successful publish sets a durable `opening_published` tombstone
and is not repeated. A keyed disclosure journal is fsynced immediately before
the remote write; once present it means the payload may have become visible, so
restart reconciliation conservatively advances its exact ledger target once
even if the later tombstone was never written. The opening and tombstone are
pruned only after the task epoch advances and delayed selection is
authoritatively complete. Queue exhaustion refuses a new commitment before
additional DP spend rather than evicting unresolved evidence.
`FLCHAIN_AUDIT_REVEAL_STATE_FILE` may override the private state path;
otherwise it is derived beside `FLCHAIN_DP_STATE_FILE` on the durable worker
volume.

Both transaction writers treat lost responses as ambiguous inclusion, not as
permission to generate fresh cryptographic material. The worker fsyncs
`prepared → submitting → confirmed` and reconciles the exact signer-SS58/task/
epoch/shard key before trainer, PoTT or DP state can change. `prepared` is
durable before the separate accountant charge, so chain absence alone cannot
prove that charge did not survive; every retained state parks without
overwriting the opening or spending again. Selected raw-record publication
uses a keyed baseline/target disclosure journal and reconciles every
may-have-published entry before pruning, so a crash cannot lose or double its
local disclosure count.
The committee voter likewise fsyncs its nonce and
`commit_may_be_on_chain` before submitting, retries the identical commitment in
the commit phase, and probes inclusion with that same nonce in the reveal
phase. Production requires that private journal; malformed state fails closed,
atomic replacement fsyncs its parent directory, and `DuplicateAuditVote` is
acknowledged only after reading back the exact commitment bytes. Only an
explicit `AuditVoteNotCommitted` permits nonce rotation. These
are safety-first parks: a confirmed worker commitment whose aggregator payload
was not durably retained requires exact-material or operator recovery, never
silent retraining.

Rewards cannot race either lifecycle. FL-PoW increments
`PendingSelectionsByEpochWorker` when a delayed draw is queued and releases it
only when that item reaches entropy resolution; a genuinely new scheduled
audit independently increments `UnresolvedAuditsByEpochWorker`, which remains
non-zero through every provisional/challenge state until terminal pending
removal. The runtime's O(1) `AuditFinalityProvider` makes permissionless reward
settlement defer that worker without deleting its contribution. Ready workers
are reached through a persistent bounded cursor even when the storage prefix
starts with unresolved entries. A terminal base `INCONCLUSIVE` marks the
affected task contribution nonpayable without a FAIL statistic or an
audit-failure slash — and since spec 47, when the inconclusive close was
caused by the worker's own missing reveal digest, the worker additionally
absorbs the attributable-miss price (`MissedAuditReveals` + reliability +
`MissedAuditRevealSlashBps` bond slash), which is strictly below the
failure penalty and never tallied as a FAIL. An inconclusive close whose
digest WAS committed stays fully penalty-free. Therefore a terminal FAIL follows
the normal pre-settlement exclusion path rather than receiving a clean payout
and losing only the late-audit percentage slash.

Production uses the S3-compatible reveal store, not a shared POSIX mailbox.
Object names are scoped by the connected chain's genesis hash and an opaque,
domain-separated worker prefix. The client requires HTTPS certificate
verification, expected bucket owner, one exact SSE-KMS key, provider checksum
plus its own digest metadata, bounded reads and `If-None-Match: *`; the worker,
verifier and cleanup processes have distinct writer, reader and janitor roles.
Bucket/IAM policy must independently enforce create-only writes with both
`s3:if-none-match` and `s3:ObjectCreationOperation`, because the SDK header does
not constrain a credential used outside this client.
SSE-KMS is server-side encryption, not committee-only client-side encryption:
the storage/KMS control plane and every principal granted reader access remain
trusted with the raw records. The object store also supplies no cryptographic
proof of availability or attribution for a missing object. Production launch
therefore still requires reviewed IAM/KMS/bucket policy, retention/versioning,
multi-host failure testing and operational evidence; storage failure remains
an abstention. Local POSIX is admitted only with the explicit
single-host-rehearsal acknowledgement.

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

Since spec 48 (ADR 0059) `n_records` is no longer the only honest cap on
`num_samples`: when the commitment carries the PoTT binding, admission
also requires `num_samples <= num_leaves * MaxBatchSizePerStep` (256, the
`MAX_AUDIT_RECORDS_PER_ROUND` reveal budget — a per-step batch larger
than that could never open an audit). The two caps are complementary,
not redundant: `n_records` binds the claim to the committed SHARD SIZE,
the step budget binds it to the committed TRAJECTORY LENGTH. Neither
proves the samples were actually consumed — that remains a sampled-audit
question — but the step budget removes the trivially profitable
"declare `n_records`, train one batch" inflation.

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

#### S2 as shipped (spec 25, immutable-task hardening in spec 33)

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
* **Immutable for the task lifetime (spec 33).** The first
  `(task, worker)` commitment cannot be replaced; an exact retry is an
  idempotent no-op, while changed data requires a new task. The former
  depth-one replacement rule was unsafe under tri-state auditing: two updates
  could evict the original root, and missing chain evidence correctly makes
  verifiers abstain as `INCONCLUSIVE` rather than manufacture worker `FAIL`.
  Immutability keeps the root available throughout every base vote and later
  fraud challenge without unbounded per-worker history.

`Pallet::dataset_commitment_at(task, worker, epoch)` is what an auditor
resolves check 0 against. It returns `None` for a round no commitment covers.
Because a verifier cannot distinguish missing chain evidence from an
infrastructure/capability failure, `None` is **INCONCLUSIVE** and the verifier
abstains; it is never PASS and never an invented worker FAIL. Production
submission separately refuses an epoch with no effective commitment when
`RequireTranscript` is enabled.

The privacy-budget reveal term above is still outstanding; P2b owns it,
because P2a reveals nothing.

### S3 — Bonded verification committee with conditional role separation *(closes G3)*

Three changes, in increasing order of cost:

1. **Separate the role.** A `verifier` registry with its own bond
   (`MinVerifierBond`), sampled per audit by VRF from the whole pool. The
   deployed base committee is exactly 7 (`MaxAuditCommittee =
   MinAuditCommitteeSize = 7`) and the disjoint challenge committee is capped
   at 14. Being a validator neither grants nor blocks verifier status after the
   bootstrap latch closes; before then active DPoS delegates are the fallback.
2. **Commit–reveal voting.** `commit_audit_vote(H(verdict ‖ score ‖ nonce))`
   then `reveal_audit_vote(...)` replaced plaintext sequential voting. The
   chain stores separate `commit_end` and `reveal_end` deadlines and rejects
   every reveal until the commit phase has ended, for both base and challenge
   committees. Call 4 is retained only as a retired ABI that always errors.
   Commit–reveal therefore removes the on-chain copy channel; it does not prove
   that distinct accounts/operators make independent choices.
3. **Fraud proofs over verdicts.** A bonded verifier may
   `challenge_audit_verdict`. `OpenAuditChallenges` exposes the original audit
   coordinates to the authorized second committee, which re-executes the same
   retained authenticated reveal under the same retained beacon/policy. Members
   use distinct calls 16/17 to commit and reveal under
   `challenge_key(base_audit_key)`; `close_audit_challenge` adjudicates and
   slashes the losing side. The reveal remains private, not "public
   post-audit." This converts the committee from *trusted* to *accountable*;
   a colluding majority can still lie, but not undetectably or for free.

   The base committee snapshot includes non-revealers. The challenge draw uses
   the retained base beacon and excludes the audited worker, challenger and
   every base member; its target is 2× the complete base size (capped at 14),
   not 2× the number that happened to reveal. Caller timing therefore cannot
   grind the committee. Infrastructure uncertainty may still leave a challenge
   `INCONCLUSIVE`, so `MaxChallengeAttempts = 2` permits one retry whose attempt
   number rotates the draw while keeping the base beacon fixed. A second
   inconclusive result slashes neither challenger and terminally applies the
   retained provisional base verdict/score. This rejects both unsafe worker
   FAIL attribution and an unlimited zero-cost evidence lock.

Sampling must exclude the audited worker; excluding its delegation graph is
best-effort and remains a residual.

**Review blockers and their resolutions:**

* **Consume-on-read was unsafe for a committee.** It was replaced by
  non-destructive `peek()`, worker-authenticated v2 envelopes and a durable
  terminal cleanup queue. Authentication/storage failure is `INCONCLUSIVE` and
  voters abstain. The operator retains evidence through challenge and only then
  removes it; call 15 finalizes/prunes an unchallenged base verdict, call 12
  adjudicates a challenge, calls 16/17 carry challenge votes and call 18
  retries a missing base draw. A base quorum is provisional until call 15 or a
  determinate challenge, so Rewards never observes a verdict that later needs
  an impossible rollback.
* **Commit–reveal makes a premature vote irrevocable.** The driver
  waits `AUDIT_REVEAL_GRACE_BLOCKS` because the worker only publishes after
  seeing itself in `PendingAudits`. A voter that commits on its first poll
  would seal a FAIL the reveal could have refuted. The implemented voter does
  not commit a missing/auth-invalid result; it abstains as `INCONCLUSIVE`.
* **A nominal commit/reveal without disjoint phases was still copyable.** Base
  and challenge voting now use an additive commit deadline strictly before the
  existing reveal deadline. A sidecar calls a voter at most once per task per
  outer pass and a spec-33 sidecar refuses to downgrade if either deadline is
  unavailable.
* **Terminal uncertainty was previously paid as though no audit happened.**
  `on_audit_inconclusive` withholds the selected task component while leaving
  worker reliability and bond untouched. This makes unavailable evidence
  neither PASS nor punitive FAIL.
* **A zero unbonding delay formerly let a verifier escape later slashing.**
  `unbond_verifier` now ALWAYS parks the bond in
  `PendingVerifierUnbonds` and keeps `VerifierBonds` until the claim,
  regardless of the configured delay.
* **A long-pending audit formerly let a worker escape its slash by unbonding.**
  Spec 49 gates `claim_unbonded_worker` on `WorkerUnbondGuard`: the bond stays
  reserved while `OpenAuditWorkByWorker` or `UnsettledEpochsByWorker` is
  non-zero, so audit resolution may exceed `UnbondingDelay` safely.
* **A fresh production chain would otherwise have a 0% audit rate.** The
  implemented one-way latch consults the active-DPoS fallback only until seven
  eligible bonded verifiers remain after excluding the audited worker, then
  closes permanently.
  And a pool-short selected audit is **never deleted and never silently
  passed** — it stays pending/escrowed and emits `AuditCommitteeUnavailable`.
  Any signed operator may drive call 18 for the exact pending coordinates once
  its immutable beacon/policy bindings exist; a failed retry preserves state,
  and a successful retry opens the ordinary two-phase vote. Membership is
  sampled from that frozen beacon, never from retry-time block entropy, and
  settled/challenged base state rejects retry even though its live deadline
  has already been removed. The production operator persists a block-based
  retry cooldown so an unavailable pool cannot consume a fee every poll. The legacy
  plaintext path cannot resolve it.
  **"No committee available" is a coverage failure, not a pass.**

### Spec-34 task completion drain boundary

A creator cannot terminate a task in the middle of the audit lifecycle and
recover escrow needed by already admitted work. TaskRegistry call 18
`request_task_completion` snapshots the task's current `drain_epoch`, rejects
all later commitment submissions, and starts a 1,400-block minimum cooldown.
It deliberately leaves existing round, selection, base-vote, challenge, and
settlement transitions live. The request and Aggregation's bounded snapshot of
every committed or already-live shard are one storage transaction; a snapshot
failure rolls the request back instead of publishing an incomplete barrier.

After that minimum, call 4 is permissionless but the runtime completion guard
still requires all of the following to be empty/terminal:

- aggregation work for the snapshotted task epoch, including live attempts and
  verified contributions that still need a terminal shard outcome;
- delayed audit selections plus scheduled, voting, provisional, or challenged
  audit work for the task;
- reward contribution and epoch-pool state attributable to the task/epoch.

FlPow's compact `VerifiedV2CommitmentShards` index supplies the bounded
request-time shard set. Its `PendingSelectionsByTask` counter, Rewards'
`UnsettledRewardEpochsByTask` counter, and Aggregation's
`CompletionDrainPendingShards` plus O(1) terminal-failure bit in
`CompletionDrainStatus` avoid repeatedly decoding proof-bearing commitments in
the completion/reward hot paths. Terminal shard transitions update that cache,
and successful completion removes it. Missing compact index state falls back
to authoritative verified commitments; a live request missing its Aggregation
snapshot remains undrained, and absent terminal status withholds instead of
assigning worker fault.

Spec 49 (ADR 0060) allows finalized V2 preparation authority before commitment
only for Assigned shards with a distinct qualifying cohort (or verified work).
Normal opens freeze all qualifying assigned and committed siblings before any
round can finalize. `close_commits` still requires verified work; an empty
bootstrap cannot propose, checkpoint, settle rewards or establish a finalized
epoch. An empty timeout does not slash the leader. Grace-gated empty-epoch
rescue closes old live empty rounds atomically with advancing the task epoch;
recorded progress, completion or verified work prevents that rescue. Failure
rolls the entire transaction back. Workers still wait for a new finalized live
round; old archived authority is never reinterpreted under the next epoch.

The observer unions admitted shards into the existing epoch barrier and never
deletes a carry-forward sibling. Only the snapshotted pending shards may
open/retry during shutdown; carry alone grants no new round right. If those
admitted shards become terminal without satisfying the preserved all-shards
barrier, the cached terminal-failure bit makes Rewards abstain without worker
fault and closes the cadence rather than inventing more work.

Unavailable committee or aggregator infrastructure therefore leaves
`TaskCompletionInFlight`; it is never translated into worker `FAIL`. The
caller that drives finalization cannot redirect the refund: undrawn escrow
returns to the stored creator. This state-based gate, not the 1,400-block
clock, is the security boundary.

All five named storage items above are additive in spec 34 and have no live
migration. Testnet reset starts them and `TaskCompletionRequests` empty; an
accidental live upgrade must reset/rollback or use a separately reviewed
migration, never bypass the conservative missing-snapshot behavior.

### S4 — Norm anomaly detection *(retired in spec 39)*

The earlier self-history hard reject and cohort-relative audit flag both used
`gradient_norm_quantized`. That scalar is chosen by the worker; its VSS proofs
establish range and commitment consistency but do not bind it to the submitted
update or training transcript. A malicious worker could therefore select the
value needed to pass or steer either detector.

Spec 39 removes both uses. `CohortState` is no longer populated or scored, and
legacy entries are drained without scheduling audits. The worker-record
sentinel and all other norm-record values are inert compatibility telemetry;
audit selection remains delayed-VRF based. Stored fields and metadata
discriminants remain decodable but carry no current security semantics.

This is intentionally a reduction in claim, not a replacement detector. A
sound all-round norm would require authenticated per-step values plus a sum
proof, a ZK aggregation proof, or complete replay. Three sampled PoTT steps
cannot prove an exact 50–500-step mean. See ADR 0041.

### S5 — A per-worker contribution signal *(closes G5)*

`ContributionScore.loss_delta_milli` is filled from
`RoundLoss::loss_delta_milli(task_id, epoch)` — the committee median for the
*round*. On its own every worker in that task/epoch would receive the identical
value. The current worker-local payout factor therefore multiplies it by the
worker's leave-one-out alignment; the old additive reward formula and a
validation-loss Shapley interpretation are not implemented.

**Implemented construction, using data the chain already has.** Every participant's checked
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

Spec 52 scores against the **leave-one-out** aggregate. Own-norm normalization
bounds directional agreement, while a cohort magnitude floor discounts tiny work:

```
loo_c    = agg[c] − open_i[c]                       # remove own contribution
raw_i    = Σ_c clamp(open_i[c], ±cap) · sign(loo_c)  # signed, magnitude-carrying
norm_i   = Σ_{c: loo_c != 0} |clamp(open_i[c], ±cap)|
align_i  = raw_i / max(norm_i, median_j(norm_j), 1)
```

A zero vector scores 0; an update pulling with the consensus at typical
magnitude scores ≈ +1; a poisoning update pulling against it scores
negative; a tiny-but-aligned free-rider scores near 0, which is the whole
point. All arithmetic is integer (`i128`, the wrapping semantics the sketch
sum already uses) — no floats in the runtime. Cost is the same order as the
aggregate-sketch sum already computed in `propose_aggregate`
(≤ 256 coordinates × participants), plus one median over participants.

Settlement folds `align_i` into its worker-local performance factor and keeps
the committee loss delta as a *round-level multiplier* (it measures whether the
round as a whole helped). This is still projection-level evidence, not a
coalition-model validation-loss Shapley value.

### S6 — Robust aggregation on the sketch projection *(mitigates G6)*

Secure aggregation means the aggregator sees only the masked sum, so
Krum / trimmed-mean / median over full update vectors is impossible **by
construction**. But the chain *does* see every participant's opened
coordinates — a random projection chosen after the updates were committed.

Run robust statistics on that projection:

```
for each opened coordinate c:  med_c = median over participants
outlier_i = #{ c : MAD_eff_c > 0 and |open_i[c] − med_c| > τ · MAD_eff_c }
request cohort-wide replay when any outlier_i > OutlierCoordBudget
```

**Spec 52 / FL13 evidence gate.** A MAD flag requests PoTT audits of every
member of the frozen cohort. `RoundAuditPending` keeps the phase at
SeedFinalized, so neither a proposal nor a data-plane recovery plan is allowed.
Only final PASS for every participant (after the challenge lifecycle) releases
the unchanged cohort. A final FAIL or unresolved 1600-block deadline closes
this round. MAD labels never authorize individual exclusion, mask recovery or
punishment. Existing auditable misconduct is sanctioned by the audit path.
`AbortedAuditEpochs` prevents a released epoch barrier from masquerading as a
successful aggregate at reward settlement; unresolved evidence and subsequent
delivery timeout do not imply leader or worker misconduct.

**Limits.** Sampled coordinates do not bound unseen-coordinate influence.
Sparse/within-threshold poisoning can pass; majority influence can still cause
false alarms and denial of service. Audit committees must satisfy their own
honesty assumptions.

**Spec 59.** Global capacity counts each retained shard position for an
account across all tasks, including drains and previous task epochs.
A failed flow rolls back any tentative audit policy pin. No task can
consume the same slot again through re-registration. After migration
old overcommit remains visible and cannot receive new assignments until
the account has headroom. Successful task completion releases exactly
the recorded positions inside the refund transaction. Audit and reward
obligations, unbond guards, pending openings and the contribution loop
retain their existing rules. The distinct-task reward index has its own
limit, which sequential scheduling can still reach. Keep rewards halted.
Account counts do not prove GPU or operator independence. See
[ADR 0096](adr/0096-global-shard-capacity.md).

**Spec 58.** Five distinct accounts are assigned per shard. Five valid
openings are needed for MAD. An undersized cohort remains statistically
unchecked even after a unanimous replay. It triggers the same full-cohort
evidence gate and deadline as a flag. A five-member threshold release plan
requires four survivors, preserving one outage beyond the three shares
needed for reconstruction. Holding different accounts does not prove
independent ownership. The two previous epochs remain available alongside
the current page. An additional historical slot accommodates unresolved
work. Delayed selections, pending requests, vote deadlines, provisional
verdicts and open challenges pin evidence through pruning. Full history
stops new writes until space can be reclaimed.

**Data plane.** Workers continue pumping both chain openings and selected
audit reveals while waiting for the aggregate. Only a finalized hold for
the same live epoch, shard, round, attempt and leader extends the seed
wait. The worker rechecks the gate at the authority's finalized head
before renewing the watchdog. After this hold, a finalized transition
to `OpeningsVerified` with the gate explicitly false allows seed polling
in windows of at most 30 seconds within the existing wait limit. Further
windows require strictly advancing finality below the unchanged phase
deadline. Pin the phase, gate and height to one finalized hash per check.
Release never renews the watchdog. A seed after any hold requires a fresh
check of the original live authority and release before an opening.
A hold never authorizes an opening, completion or vote. The leader waits
for commit quiescence before fixing the seed. The aggregator refreshes the finalized
round and evidence status per shard outside the service lock. A nonempty
legacy label set cannot become a list of dropout authorizations. Keep the
mask plan bound to the same frozen attempt. A check that was never applicable
stays unscored even after successful replay.

For committee rehearsals and local time budgets see
[the signed replay procedure](testing/committee-replay.md).

### S7 — Privacy tiers, chosen per task *(structures G7)*

Make the trilemma choice an explicit task-profile field:

| Tier | Verification | Privacy promise | Cost |
|---|---|---|---|
| **T1 Spot-check** (default) | S1 + S2 reveal to the committee | Data leaves under audit only: ≤ 256 records enforced (five-step profile permits batch size at most 51), counted and bound to a pre-commitment | Replay/transport cost must be measured |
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
| **P1 — Make verdicts accountable** ✅ | S3.1 + S3.2 | After the 7-verifier latch closes, block producers do not decide an audit merely by that role; commit–reveal prevents vote copying. Operator independence remains an assumption, not a proof. |
| **P2a — Transcript plumbing** ✅ | S1/S2 commitments, the recorder, the PRF loader, the dataset commitment | A worker records a verifiable transcript; leaf format frozen (incl. `opt_hash`) so P2b never forces a second reset |
| **P2b — Make audits real (mechanism)** ✅ | Step selection, DA reveal, single-step re-execution, evidence | A fabricated update is caught in the adversarial functional tests; PASS requires every selected step to be re-executed |
| **P2c — Fleet ε evidence** ⏳ | Cross-host calibration, frozen candidate, held-out validation, immutable image/profile | Operators run the physical-host campaign and establish the honest false-positive upper bound < 0.1% for every approved environment stratum |
| **Robust statistic** | Chain-side MAD and `RoundOutliersScored` | An unscored sample or a flag triggers whole-cohort replay |
| **P4 — Make rewards mean something** ✅ | S5 (leave-one-out alignment); S4 norm anomaly retired in spec 39 | A free-rider submitting a near-zero update loses the independently evaluated performance bonus; no worker-selected norm is used |
| **P3 — Make cheating unprofitable** ✅ | S8 (bond condition, raised `P_audit`), S3.3 (verdict fraud proofs) | The inequality holds with λ ≥ 3 under production parameters and is CI-asserted |
| **Evidence gate** | Hold or abort | Statistical labels alone never authorize masking out a worker |
| **S7 — Tier declared + T1 enforced** ✅ | `PrivacyTier` on the task; reveal budget | Workers see the tier before joining; T2/T3 are REJECTED at creation rather than silently run as T1 |
| **P6 — T2/T3 verifiers** | Attestation + ZK step verification | A T2 task completes a round with no raw record leaving the silo |

**Why P1 precedes P2b and P4.** At the pre-P1 baseline, both would have shipped
a mechanism whose only consequence was to *invoke the audit committee* — then
the validator set voting in plaintext, where a lazy voter could copy the first
revealed verdict. Landing them first would have meant shipping a detector wired to a
verdict this document classifies as Critical-broken. P1 also removes one of
P2b's blockers for free: in the earlier design a forced audit could be resolved
before the beacon delay elapsed, but once a vote requires a drawn committee, no
committee ⇒ no vote ⇒ no premature resolution.

**Alignment and evidence.** Alignment is computed for the opened cohort.
A statistical flag can delay settlement. It carries no individual reward
or penalty verdict.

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
7. **Exclusion trades liveness for safety in production.** Production
   enforces S6b unconditionally; a verdict that misses the bounded wait holds
   the round, and the round is abandoned at the hard abort cap, so a chain
   that stops publishing verdicts stalls aggregation instead of folding
   unvetted updates. Outside production enforcement is opt-in and a late
   verdict degrades to observe-only. A worker that registered no chain pubkey
   can never be joined to a chain account and so can never be excluded at
   all.
8. **The bond condition rests on a declared cost.** `expected_round_cost` is
   creator-supplied and unverifiable on-chain; λ = 3 is a convention, not a
   derivation. See docs/TOKENOMICS.md §§1–4.
9. **Fleet ε evidence has not been collected.** Zero honest false positives
   on one machine bounds the encode/restore path, not the fleet's
   floating-point spread. The cross-host harness now separates calibration
   from held-out validation and emits a provenance-bound policy only after
   every confidence stratum passes. Its current scope is one `k`, fresh model
   initialization, synthetic/public fixtures and a permissioned host inventory;
   the chain does not enforce those operational restrictions. Until someone
   RUNS that campaign and resolves the launch scope, item 5 above remains
   unquantified.
10. **`num_samples` is bounded, not proven.** Spec 48 (ADR 0059) caps the
    reward weight at `num_leaves × MaxBatchSizePerStep` whenever the PoTT
    binding is present, which removes the trivially profitable
    "declare `n_records`, train one batch" inflation. Within that budget a
    worker can still under-train relative to its claim: the audit
    re-executes `m` selected steps, it does not recount records — each
    audited step proves its batch existed, nothing more. Commitments
    without the binding keep the legacy acceptance rule.

---

## 7. Parameter appendix

Deployed values, as of spec 34 (the spec-34 reward change did not alter these
audit parameters).

| Parameter | Deployed | Rationale |
|---|---|---|
| `AuditProbability` | **25%** (was 5%) | Replay cost is profile-dependent (S1) |
| `AuditedStepsPerRound` (`m`) | **5** of `k` | Three uniform anchors plus a continuous window; see S1 |
| `AuditCommitPhaseBlocks` | **100** | Commit interval `[open, open + 100)`; no reveal is accepted yet |
| `AuditVoteDeadlineBlocks` | **200 total** | Reveal interval `[open + 100, open + 200)`; permissionless close starts at `open + 200`. Base and challenge windows use the same split |
| `ε` (state tolerance) | **8.0 public-testnet seed** | Genesis placeholder only, not production evidence. The separate development replay floor is `8 · 2^-scale_log2` = 1.22e-4; see §6.9 |
| `MAX_AUDIT_RECORDS_PER_ROUND` | 256 | The REAL T1 leak bound (`m × batch_size`, ~192 deployed). The legacy `AUDIT_SAMPLE_SIZE = 64` never matched the code. DP accounting still outstanding. Spec 48 reuses the same figure as `MaxBatchSizePerStep`, the on-chain per-step sample ceiling: `num_samples <= num_leaves × 256` whenever the commitment carries the PoTT binding (ADR 0059) |
| `AGGREGATOR_ENFORCE_EXCLUSION` | **forced on in production**; off elsewhere | S6b enforcement; needs a chain-backed refresher to be useful. Production rejects any value other than `1` |
| `AGGREGATOR_EXCLUSION_WAIT_SECONDS` | 45 | How long a round waits for the chain's verdict. After it, dev folds unexcluded; production keeps holding until `AGGREGATOR_ROUND_ABORT_SECONDS` (600) and then abandons the round |
| `commit_grace_seconds` / cap | 20 / 180 | Open-phase commit quiescence (S6b-1) |
| `MaxAuditCommittee` / `MinAuditCommitteeSize` | **7 / 7** | Before seven eligible bonded verifiers remain after excluding the audited worker, active DPoS delegates are the bootstrap fallback; the latch then closes permanently and base committees contain exactly seven eligible non-worker verifiers. This separates roles conditionally but does not prove operator independence. |
| `MaxChallengeCommittee` / `ChallengeCommitteeMultiplier` | 14 / 2× | Larger disjoint second opinion, enumerated by `OpenAuditChallenges` and voted through calls 16–17 under the challenge key |
| `MaxChallengeAttempts` | 2 | One attempt-number-rotated retry after an inconclusive challenge; the second inconclusive result terminally applies the provisional base verdict without slashing the challenger |
| `MinWorkerBond` | `15_000` — secures `C_round ≤ 125` | Enforced against `λ · C_round / (P_audit · f_slash)` at task creation (S8); expected penalty 0.25·0.10·15 000 = 375 > 3× `BaseRewardPerCommitment` |
| `EconomicSafetyMarginX100` (λ) | 300 (= 3.0) | Convention, not a derivation |
| `TaskCompletionCooldownBlocks` | **1,400** | Minimum observation window after creator/Root closes commitment admission; cross-pallet aggregation/audit/reward drain remains mandatory afterward |
| `MaxCohortZX100` | 350 (= 3.5) | Legacy metadata/config compatibility; inert since spec 39 |
| `MinCohortSize` | 5 | Legacy metadata/config compatibility; inert since spec 39 |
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


## Spec 52 review boundaries

See [ADR 0084](adr/0084-math-review-economic-and-statistical-boundaries.md) and
[claim-by-claim verification](MATH_REVIEW_2026-11-12.md). Single-step epsilon is
not an end-to-end trajectory error bound. Continuous hashes bind the declared
trajectory but do not re-execute unselected steps. A three-step authenticated continuous window now checks local accumulated
drift; unselected trajectory drift and fleet calibration remain open.
Calibration supports `--checkpoint`, `--warmup-steps` and `--parameter-scale`;
a frozen candidate cannot validate another state regime. Such experiments are
not evidence for arbitrary late-training checkpoints.

Live reward quality now starts at the funded neutral base and applies bounded
performance discounts, rather than dividing by a hypothetical 1.6x maximum.
Reliability and audit discounts still apply; intentional residual burns remain.
The opt-in permutation helper is separate from live settlement.

## Queue integrity and anomaly retries (spec 55)

A missing FIFO entry or original pinned beacon halts progress at that
cursor. Monitor stalled cursors and admission backpressure. Reconcile
against finalized state before recovery. Never substitute fresh entropy,
discard liabilities, or classify the failure as worker misconduct.
Permissionless polls can resubmit the rejected subset of a frozen anomaly
cohort until its original deadline. An accepted or inconclusive audit
cannot be resurrected. Timeout releases no aggregate or training reward.

## Worker-signed batches (spec 57, FL 14)

A relay only transports the worker's sr25519 signature. Bind the full
canonical commitment, FL version and genesis as defined by ADR 0094.
Reject nonzero VRF fields or submission height. The leader cannot change the
signed update, forge a single VRF or authorize payload upload. Reconcile the
finalized unique key and all signed business fields, excluding the chain's
height and path-specific VRF only. Missing finality is inconclusive.
Initial delayed selection mixes the leaf digest with pinned entropy. A later
anomaly request uses the stored zero pre-output, fresh delayed entropy and
the worker, task, epoch, shard and request height. All selected steps must
still be replayed for PASS. The reward freeze remains in force.

The worker checks its own finalized VRF registration before charging a
batch, then persists the signed leaf and post-charge privacy counters
before relay handoff. A restarted worker verifies the original signature,
genesis, scope, prepared bytes and cumulative accounting floor. Recovery
can tolerate later charges. A missing or regressed local accountant parks
the update. This does not protect against rollback of the entire host.

The SDK defaults to read-only recovery. With an explicitly configured
batch relay the worker can request one recovery single. Live relay timeout,
VRF retries and restart recovery all check the current task epoch, a unique
shard assignment, VRF key, commitment page and deduplication bit at one
finalized head before single submission. Recovery requires the original private
opening, DP policy and any bound transcript and update. The sender
durably claims the retry before sending. A missing response keeps the
record parked until an exact finalized match. Neither the single nor a
competing batch can create a second chain commitment for the same key.
A relay receives only the public signed leaf. The callback alone provides
no network authentication, deadlines or cross-host availability.

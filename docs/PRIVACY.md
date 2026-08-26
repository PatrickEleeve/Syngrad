# Privacy Architecture

FLChain's privacy stack has four defence layers, each targeting a distinct threat model.
The layers are independent and composable: removing one layer degrades a specific privacy
guarantee without breaking the others.

## Layers

```
Layer 4 — Probabilistic Audit          (computation integrity)
Layer 3 — Verifiable Secret Sharing    (input validity)
Layer 2 — Secure Aggregation           (individual gradient confidentiality)
Layer 1 — Differential Privacy         (individual data-point confidentiality)
```

### Layer 1: Differential Privacy

Implemented in `fl/flchain_fl/dp.py` and enforced by `FLWorker`.

- Gradient norm clipping at `max_gradient_norm = C`
- Calibrated Gaussian noise: `N(0, σ²C²I)` added before commitment/upload
- Rényi Differential Privacy (RDP) accountant blocks rounds that would exceed
  `dp_target_epsilon`. The accountant uses the full Mironov subsampled-Gaussian
  binomial bound (not the leading-order term), so it does not under-count.
- `dp_target_epsilon = 100.0`, `dp_delta = 1e-5`, `dp_sigma = 0.8` by default
  in `PrivacyConfig` (the scalar norm-attestation path). `dp.py` also provides
  an Opacus DP-SGD path (`attach_dp_to_model` + `DPConfig`, defaults
  `max_grad_norm = 1.0`, `noise_multiplier = 1.1`, `target_epsilon = 8.0`) for
  per-sample-clipping training.
- Aggregator and FL-PoW both reject missing or all-zero `dp_noise_commitment`.
  The on-chain verifier additionally enforces a minimum quantized sigma
  (`dp_sigma_quantized >= MinDpSigmaQuantized`, else `DpSigmaTooLow`). The DP
  seed is a genuine reproducible 256-bit value, so an auditor can re-execute the
  attestation off-chain (`dp_audit.audit_dp_attestation` +
  `dp.reproduce_privatized_norm`).

#### M7 (spec 16): policy-bound attestation, chain-mixed seed, on-chain budget

**Policy-bound attestation preimage.** With the optional committed
`dp_policy` (`GradientCommitment.dp_policy = Some(DpPolicyData { sample_rate_milli,
clip_norm_quantized, accountant_id })`, verified non-degenerate on-chain:
`1 <= sample_rate_milli <= 1000`, `clip_norm_quantized > 0`,
`accountant_id == 1` (the supported RDP accountant)), the attestation binds
the FULL DP policy. Chains with an enabled on-chain DP budget require this
policy-bound form; the legacy `None` form is accepted only when the budget is
disabled for dev/local compatibility. Byte-level
preimage (SHA-256; Python `flchain_fl.vss_prover._dp_noise_commitment`):

```text
legacy  (dp_policy = None):
    H( seed(32B) ‖ sigma_quantized(8B BE) ‖ ascii("%.6f" % sigma) )
policy-bound (M7):
    H( seed(32B) ‖ sigma_quantized(8B BE) ‖ ascii("%.6f" % sigma)
         ‖ sample_rate_milli(4B BE) ‖ clip_norm_quantized(8B BE)
         ‖ accountant_id(1B) )
```

A worker that trains under a different sampling rate, clipping bound, sigma
or accountant than it committed fails the attestation recomputation during
audit re-execution.

**Delayed-beacon + registered-VRF noise seed.** Aggregation's opening seed is
created only after commitments close, so it cannot honestly seed the DP value
inside those same commitments. M7 instead anchors each worker to an immutable
VRF key and a future chain beacon:

```text
registration_block = FlPow::VrfKeyRegisteredAt[worker]
beacon_block = registration_block + AuditEntropyDelayBlocks
beacon = canonical GRANDPA-finalized block_hash(beacon_block)
local_entropy = sr25519_VRF(registered_key, task_id, epoch, shard, beacon)
seed = SHA-256("flchain-dp-seed-v1" ‖ local_entropy(32B) ‖ beacon(32B) ‖
              task_id(8B BE) ‖ epoch(4B BE) ‖ shard(2B BE))
```

The key is fixed before the future beacon exists; registering another key is
rejected. The auditor requires that exact canonical finalized block and
verifies the VRF proof under the key stored in `WorkerRecords`, so the worker
cannot substitute arbitrary entropy or choose among a window of recent
beacons. Validator collusion over the delayed beacon remains the same
chain-randomness trust boundary as probabilistic audit selection.

The worker keeps reveal material private until its exact
`(worker, task, epoch, shard)` appears in `PendingAudits`. Protocol 5 then
constructs and fsyncs one finite `flchain-dp-audit-reveal-v3` envelope, signed
by the worker over a canonical context containing chain genesis, raw worker
account, frozen beacon/policy/selected steps and all commitment roots. It
commits `SHA256(exact signed bytes)` through FlPow call 19, waits until that
digest is visible in one GRANDPA-finalized context, and only then publishes the
same bytes. Verifiers fetch non-destructively and require chain digest, context
and signature equality before replay. Missing, unreadable, malformed,
digest-conflicting or authentication-invalid material is `INCONCLUSIVE`, so a
verifier abstains; it never auto-passes and is not evidence for worker FAIL.
The operator retains the object through any fraud-challenge window. After
terminal chain state the janitor requests deletion of the observed version;
COMPLIANCE retention can defer that request with 403, so cleanup stays queued
and retries after expiry. An unversioned delete marker is not early erasure of
the locked version. Unselected rounds never publish their seed.

Production uses the role-scoped S3-compatible store. Its names are scoped by
genesis and an opaque worker prefix; the client requires HTTPS verification,
the expected bucket owner, conditional create, provider checksum plus exact
digest metadata, bounded reads and one configured SSE-KMS key. The worker,
verifier and janitor use distinct writer/reader/delete roles, which bucket and
IAM policies must independently enforce. This is selected-round disclosure,
not zero knowledge or end-to-end encryption: SSE-KMS protects provider storage
but every authorized reader and the trusted storage/KMS control plane can see
the raw records. Nor does S3 prove which party caused an object to be missing.
Local POSIX is a trusted single-host rehearsal only; production acceptance
still requires reviewed IAM/KMS/retention controls and multi-host failure
evidence.

**On-chain DP budget (conservative ceiling).** Each verified commitment
charges the `(worker, task)` pair `FlPow::DpBudgetSpentMilli` with a
conservative per-round epsilon estimate; when the accumulated spend would
exceed the active limit (`FlPow::DpBudgetLimit`, genesis-overridable from
`Config::MaxDpBudgetMilli` = 100000 milli = ε 100.0 in the checked-in runtime;
`0` disables — dev/local chain specs set 0), the submission is rejected with
`DpBudgetExhausted`. The bound (all integer math, every rounding upward,
δ fixed at 1e-5):

```text
rho_milli = ceil( 1000 · num_steps · S² / (2 · dp_sigma_quantized²) )   S = 1e6
eps_round_milli = rho_milli + 2·ceil( sqrt(rho_milli · 11513) )         11513 ≥ 1000·ln(1e5)
```

This is the zCDP composition bound `eps ≤ ρ + 2√(ρ·ln(1/δ))` for
`num_steps` Gaussian-mechanism steps at noise multiplier σ, deliberately
**ignoring Poisson subsampling amplification** — amplification only ever
reduces the true epsilon, so the chain estimate upper-bounds the real spend
for every declared `sample_rate_milli`. The Python `RDPAccountant` remains
the tight tracker (full Mironov subsampled-Gaussian bound); the chain
enforces the coarse ceiling.

The checked-in defaults are cross-layer consistent: sigma `0.8` and the
minimum `50` steps cost about `81.5` epsilon under the conservative chain
formula (and about `88.9` in the tight full-sampling Python RDP accountant), so
the first default production commitment fits the epsilon-100 ceiling. A later
round is rejected once cumulative spend would exceed it.

**Accountant/key persistence.** The worker charges the Python accountant by
the actual submitted `num_steps`. `RDPAccountant.save_state`/`load_state`
persist via `FLCHAIN_DP_STATE_FILE`, which is required in production; normal
reloads merge via elementwise max. `FLCHAIN_VRF_SEED_FILE` is also required so
the immutable registered VRF identity survives restarts. A host rollback can
still replace either local file, so the local state is not claimed to be
rollback-proof; the on-chain `DpBudgetSpentMilli` map is the authoritative
monotone budget gate. Docker workers mount a dedicated persistent volume for
both files.

**Threat**: an adversary observing the final aggregate learns nothing about any single
training example beyond what follows from (ε, δ)-DP.

### Layer 2: Secure Aggregation

Implemented in `fl/flchain_fl/secure_agg.py`, following
[Bonawitz et al., CCS 2017](https://dl.acm.org/doi/10.1145/3133956.3133982).

Protocol phases per `(task_id, epoch)` aggregation round:

1. **Advertise** — workers register and exchange Curve25519 public keys
2. **MaskedInput** — each worker sends `(g_i + Σ_j ±PRG(DH(sk_i, pk_j))) mod 2^k`,
   i.e. full-width pairwise masks drawn over the output group `Z_{2^k}` (default
   `k = 64`, configurable via `SecureAggConfig.mask_modulus_bits`) and combined
   **modulo `2^k`**. The pairwise masks cancel mod `2^k`, and because each mask
   is a full `k`-bit uniform value, any single masked value is uniformly random
   over the group — the aggregator learns nothing about `g_i` from it.
3. **Unmasking** — surviving workers reveal signed pairwise mask contributions for dropped peers
4. **Aggregate** — aggregator sums the masked values mod `2^k` and center-lifts
   the result to recover `Σ g_i` without seeing any individual `g_i`

Dropout resilience: protocol completes as long as `≥ ⌈2n/3⌉` workers survive Phase 2.
The gRPC service enforces this rule directly: masks are derived for the specific
`(task_id, epoch)` round, and a DH-masked round with missing registered
submissions is aggregated only after every survivor reveals the mask contribution
it derived with each dropped peer for that same round. The aggregator subtracts
those residual dropout masks before computing the weighted aggregate; if any
required share is absent, or if the survivor threshold is not met, the round is
refused.

**V1 limitation**: the current VSS layer proves that the submitted scalar norm is
committed, bounded, and CRT-consistent. It does not prove that the masked vector
payload equals a genuine trained gradient. Semi-honest aggregation is therefore a
privacy assumption for the aggregator, not a complete malicious-worker defense.
The V2 design in `docs/V2_DESIGN.md` adds vector payload roots and delayed random
sketch openings to bind aggregated payloads to committed updates.

**Threat**: the aggregator (and any single worker) learns nothing about individual gradient
vectors beyond what follows from the aggregate.

### Layer 3: Verifiable Secret Sharing (VSS)

Implemented in `privacy/` (Rust), with Python bindings in `privacy/python/` (PyO3/maturin).

Based on *"A Proof System for Rings"* (Chen, Guo, Liu — NYU Shanghai, Fall 2025).

The worker commits to the quantized integer representation of the gradient L2 norm
and generates two NIZK proofs:

| Proof | Relation | What it proves |
|---|---|---|
| `R_range` | Boudot square decomposition | `0 ≤ S < P_min` (norm is bounded) |
| `R_mod` | Shifted-base Σ-protocol | `S ≡ sᵢ (mod pᵢ)` (shard is consistent) |

Both proofs use the Fiat-Shamir transform to produce non-interactive transcripts that
are verified on-chain by the `fl-pow` pallet.

**The scalar norm `S` is public by design — these are correctness proofs, not
norm-hiding proofs.** The lifted quantized norm is published in the
`GradientCommitment` as `gradient_norm_quantized` (a `pub` field) and consumed
on-chain as the mod-proof `claimed_value` and for the statistical-anomaly
(`avg_norm`/`std_norm`) and Shapley-contribution paths. `R_range` and `R_mod`
therefore exist to prove the committed norm is *bounded* and *shard-consistent*,
not to hide it. Consequently the intentionally unblinded square-root commitment
`A = g^w` in the Boudot sub-proof (`privacy/src/nizk/range_proof.rs`) and the
collapse of the CRT lift for small parameter sets are **not** confidentiality
defects: recovering `S` from the proof reveals only what is already published on
chain. Confidentiality of the individual gradient *vector* is provided by Layer 2
(secure aggregation / pairwise masking) and Layer 1 (DP), never by hiding `S`.
Do not "fix" the range proof to blind `A` without first changing the design so
that `S` is no longer published — doing so would break the cross-language golden
vectors and the on-chain verifier for no confidentiality gain.

The Fiat-Shamir transcript is bound to `(task_id, epoch, shard_index, worker identity
bytes, model_hash)`.  Off-chain gRPC commitments carry `proof_worker` so the
aggregator verifies the same transcript as the chain. This prevents replaying a
valid proof across epochs, workers, shards, tasks, or model versions.

**Integer Commitment**: `C_S = g^S · h^r mod N` in the RSA group `QR_N` (quadratic
residues mod safe-prime RSA modulus).  The Strong RSA assumption makes it computationally
binding; statistical hiding follows from the size of the randomness space.

**Key architectural property**: VSS decouples scalar norm validity from the rest of
the aggregation protocol. In V1 this is a boundedness guarantee, not a complete
input-validity guarantee for the full gradient vector. V2 extends the protocol
with update Merkle roots and random sketch openings before rewards are finalized.

**Threat**: a worker cannot submit an out-of-range or shard-inconsistent gradient without
producing a forged NIZK proof, which is computationally infeasible under Strong RSA.

### Layer 4: Probabilistic Audit

Implemented in `chain/pallets/fl-pow/src/vrf.rs` + `verification.rs`.

- VRF output from each commitment is compared against a block-hash-derived threshold
- 25% of submissions are selected for committee audit under the current
  production manifest (off-chain evidence)
- Selected submissions are written to the pallet's pending-audit queue
- The worker publishes only that selected round's authenticated DP + PoTT
  envelope; auditors read the authoritative commitment, beacon and policy from chain
- Before seven eligible bonded verifiers remain after excluding the audited
  worker, active DPoS delegates are the audit bootstrap fallback. The latch
  then closes permanently and exact 7/7 eligible non-worker base committees
  are sampled from the verifier pool. Base and larger
  challenge committees vote in separate commit–reveal domains (calls 8/9 and
  16/17); call 18 retries a missing base draw without re-rolling an open
  window. Role separation does not prove operator independence.
- A PoTT `PASS` requires re-execution of every chain-selected step under the
  snapshotted execution policy. Missing, unavailable, or incompatible evidence
  is `INCONCLUSIVE` and causes verifier abstention; only determined invalid
  evidence is `FAIL` and enters the slashing workflow.

**Honest limit**: a PoTT `PASS` independently re-executes every selected step,
not all training steps and not a cryptographic proof of SGD. The selected
committee receives the raw batches and optimizer/model state needed for that
replay; this is a bounded but real privacy disclosure. A colluding committee can
still lie, subject to the larger second-opinion challenge and slashing path.

**Training-correctness claim (final wording, M7).** FLChain does NOT prove
training correctness cryptographically (there is no ZK proof of SGD). The
guarantee is *probabilistic audit + economic security*: every commitment is
audit-eligible with the probability recorded in the protocol capability
manifest (currently 25%); a detected fabrication burns
reserved stake (15% `AuditFailure` tier) and destroys the offender's future
reward stream, so sustained cheating has negative expected value whenever
`audit_probability × slash ≥ per-round cheating gain`. Parties that need
stronger guarantees must treat model quality as attested by the attestation
committee + loss reporting (spec 14), not as a cryptographic fact.

---

## Trust Model

| Party | Sees | Trust assumption |
|---|---|---|
| Worker | Own data, own gradient | Untrusted; scalar VSS/policy checks + probabilistic/economic audit |
| Aggregator | Sum of masked gradients only | Semi-honest for masking; V2 openings/committee attest aggregate consistency |
| Blockchain | Commitments + NIZK transcripts | Trustless (Σ-protocol verification on-chain) |
| Other workers | Nothing about peer data | No trust required |

---

## Implementation Status

### What Is Implemented and Verified

- Integer commitments in `QR_N`: `C_S = g^S · h^r mod N`
- Boudot square decomposition for `R_range` (four-square theorem, auxiliary commitments
  `E_1..E_8`, linked Σ-protocol sub-proofs for square knowledge)
- Shifted-base Σ-protocol for `R_mod` (quotient knowledge proof, Fiat-Shamir),
  covering both the public `p_0` opening and each shard prime `p_i`
- CRT share derivation and reconstruction with uniqueness check (`S < P_min`)
- Full VSS protocol state machine (`Share → Verify → Reconst`)
- PyO3 bindings exposing context-bound proving/verification and `PublicParams` to Python
- Pairwise DH secure aggregation with strict registration/key-share/submission gates
- DH dropout recovery after task-bound survivor unmask-share reveal, gated by `ceil(2n/3)` survivors
- Precommitted DH unmask-share openings: survivors commit to every peer's
  recovery share with a nonce during masked submission, then reveal
  `share + nonce` only for dropped peers; malformed late shares are rejected
- RDP accountant and DP noise commitment admission checks
- M7 (spec 16): policy-bound DP attestation preimage, immutable-key VRF over
  a delayed finalized beacon, selected-only audit reveal, conservative on-chain
  DP budget per (worker, task), persistent local accountant/key state, and
  ceremony-transcript binding for production
  public parameters (`params_id = blake2b-256("FLCHAIN-PARAMS-V1" ‖
  transcript_hash ‖ …)`, see docs/CRYPTO_SETUP.md)
- On-chain NIZK verification in the `fl-pow` pallet (range + modular consistency)
- On-chain task epoch, shard assignment, VRF, DP attestation, and pending-audit checks
- End-to-end test: worker commits → on-chain verification → aggregation round

### Known Limitations and Future Work

1. **RSA Trusted Setup**
   The RSA modulus `N = P'Q'` requires honest generation of two large safe primes.
   The implementation now separates demo and production admission paths:
   `PublicParams::validate_structure()` accepts structurally valid demo parameters
   for tests, while `PublicParams::validate()` and the FL-PoW pallet production
   policy reject RSA moduli below 2048 bits. The current dev runtime explicitly
   enables demo parameters so local smoke tests remain fast.
   - *Near-term*: Boneh-Franklin distributed RSA key generation (MPC, no single trusted party)
   - *Long-term*: Migrate to Class Groups of imaginary quadratic fields (transparent setup, no
     trusted party at all; see Couteau et al., ePrint 2021/540)

   Production deployments must use externally ceremony-generated distributed
   RSA parameters, set `AllowInsecureDemoParams = false` in the runtime, publish
   the setup transcript/hash before accepting training tasks, and pass
   `scripts/verify_rsa_ceremony.py`. The repository still does not implement
   Boneh-Franklin DKG or class-group commitments; those remain future work.

2. **Scalar Commitment Only**
   We commit to the gradient *norm* (scalar `S`), not the full gradient vector. This
   prevents norm inflation but does not bind the masked aggregation payload to the
   committed update. V2 addresses this with `update_root`, `masked_payload_hash`,
   and delayed-randomness sketch openings; full vector commitments remain a
   longer-term strengthening.

3. **Proof Size**
   Σ-protocol proofs are ~2–4 KB vs. 128 bytes for a Groth16 proof.  This is acceptable
   for one commitment per worker per epoch but would need addressing for high-frequency
   submissions.

4. **Dynamic Range**
   If the model architecture changes mid-training, the CRT parameters (`crt_primes`,
   `P_min`) must be recomputed.  This is handled by storing them per-task on-chain.

5. **Dropout Unmasking**
   Dropped-peer mask recovery is implemented by having every survivor reveal the
   signed pairwise mask contribution it derived with each dropped peer for the
   same `(task_id, epoch)` aggregation round. Survivors now precommit to each
   future reveal during masked submission, binding the later share to
   `(task_id, epoch, revealer, dropped peer, DH public keys, nonce)`. The service
   refuses to aggregate if any required contribution is missing, malformed, not
   precommitted, or if fewer than `ceil(2n/3)` workers survive. Full
   threshold-share commitments and blame attribution remain future hardening
   work.

6. **Malicious Worker Inputs**
   The current secure aggregation assumes a semi-honest aggregator and does not
   by itself stop malicious workers from sending bounded but directionally wrong
   updates. V2 combines random sketch consistency, probabilistic audits, robust
   scoring, and stake slashing to make those attacks detectable and negative EV.

---

## Security Parameters

| Parameter | Value | Rationale |
|---|---|---|
| RSA modulus bits | 2048 | 112-bit classical security (NIST SP 800-131A) |
| Quantization bits | 16 (V1 norm path; 24 for V2 sketch) | Fixed-point precision (`PrivacyConfig.quantization_bits`) |
| Security slack bits | 128 | Statistical hiding slack in Σ-protocols |
| Audit probability | 25% | Raised from 5% once P2b made an audit cost ~0.6% of a round (S8) |
| DP noise multiplier | 0.8 default | Configurable; enforced through RDP accountant with default target ε = 100 and δ = 1e-5 |
| Audit reveal budget | 256 records / audited round | `pott.MAX_AUDIT_RECORDS_PER_ROUND`; see "The audit reveals raw records" below |
| Privacy tier | T1 SpotCheck | The only tier `create_task` accepts (S7); T2/T3 are declared but unenforceable |
| ~~Cosine sim threshold~~ | ~~0.95~~ | SUPERSEDED by P2b — the audit compares recomputed parameter state under an L∞ tolerance ε, not gradient cosine similarity |

---

## The audit reveals raw records — bounded, but real

This is the T1 (`PrivacyTier::SpotCheck`) bargain, and it is the one place
where FLChain's privacy story has a deliberate hole. State it plainly.

**What leaks.** When a worker is audited, its reveal opens the actual
training records of the audited steps to the sampled committee: for each of
`AuditedStepsPerRound` steps, the whole batch that produced it, with Merkle
paths into the pre-committed `data_root`. These are raw records, not
gradients and not noised statistics.

**Why it cannot be sampled down.** Check 4 re-executes an optimizer step and
compares the recomputed parameter state. Re-execution needs the WHOLE batch
that produced the step — a subsample recomputes a different gradient and the
comparison becomes meaningless. So "reveal fewer records per step" is not
available; only "audit fewer steps" is, and that directly weakens detection
(evasion probability `((k−j)/k)^m` rises with smaller `m`).

**The real bound.** `AuditedStepsPerRound × batch_size` records per audited
round. With the deployed `m = 3` and a batch of 64 that is **192 records** —
not the "≤ 64" this document and `FLPOW_SECURITY.md` previously claimed by
reusing the legacy `AUDIT_SAMPLE_SIZE` constant. The old figure was never
what the code did. The bound is now enforced rather than asserted:
`pott.MAX_AUDIT_RECORDS_PER_ROUND = 256` is checked in two places, because
they do different jobs —

* the **worker refuses to build** an over-budget reveal, which is the only
  point at which the leak can actually be prevented (after publication the
  records are out); and
* the **auditor rejects** one, which makes a worker that ignores the cap
  fail its audit instead of quietly leaking more than the tier promised.

**It is now counted — and deliberately kept out of ε.**
`dp.AuditDisclosureLedger` tracks, per worker and across restarts, how many
raw records have actually been revealed and in how many audits. Immediately
before remote publication, the worker durably journals the exact payload
count plus the ledger's baseline and target. If publication succeeds, or if a
crash/transport error leaves its outcome ambiguous, restart reconciliation
conservatively advances that keyed target exactly once. It cannot safely claim
zero disclosure after the write may have become visible. The worker counts
what the payload actually carries rather than the nominal
`AuditedStepsPerRound × batch_size` — a partial opening leaks less, and
charging the nominal figure would overstate the leak for exactly the workers
who leaked least.

`RDPAccountant.privacy_report()` returns both quantities, separately
labelled, with `audit_disclosure_covered_by_epsilon: false`.

**Why they are not summed, and will not be.** This is a design decision, not
a missing feature. DP-SGD noise is a Gaussian mechanism and composes as one.
An audit reveal is a *full disclosure of a subsample*: the committee sees the
records themselves, in the clear, with Merkle paths proving they are the
committed ones. There is no σ to charge. Folding a count into an ε would
produce a single number that reads as an end-to-end privacy guarantee and is
not one — strictly worse than reporting the two side by side. An operator who
needs a bound on this channel should cap lifetime disclosure per worker from
the ledger, or route the silo to a tier where records never leave.

**What is still NOT done.** The ledger is per-worker and local, with the same
rollback caveat as the ε state: a fresh process cannot detect host-level
rollback of the file, and the on-chain audit record is the authoritative
history. There is no chain-enforced disclosure cap.

For silos that cannot accept this at all, the answer is not a smaller
number: it is T2 (enclave) or T3 (ZK), both declared in `PrivacyTier` and
both rejected by `create_task` today because neither has a verifier.

---

## References

1. Z. Chen, K. Guo, P. Liu. *A Proof System for Rings.* NYU Shanghai CS Capstone, Fall 2025.
2. F. Boudot. *Efficient proofs that a committed number lies in an interval.* EUROCRYPT 2000.
3. K. Bonawitz et al. *Practical Secure Aggregation for Privacy-Preserving Machine Learning.* CCS 2017.
4. G. Couteau, M. Klooß, H. Lin, M. Reichle. *Efficient range proofs with transparent setup from bounded integer commitments.* ePrint 2021/540.
5. I. Damgård. *On Σ-protocols.* Aarhus University Lecture Notes, 2002.
6. M. Abadi et al. *Deep Learning with Differential Privacy.* CCS 2016 (Opacus implementation).

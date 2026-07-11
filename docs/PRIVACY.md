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
- 5% of submissions are selected for expensive re-execution (off-chain)
- Selected submissions are written to the pallet's pending-audit queue
- Selected workers must re-submit a gradient over a 64-sample audit dataset
- The audit committee (active DPoS delegates) resolves the queue on-chain by
  threshold vote (`vote_audit(...)`, ceil(2c/3) agreeing members)
- Cosine similarity ≥ 0.95 required; failure triggers slashing

**Threat**: a worker who submits a valid NIZK proof but did not actually perform the
declared training is caught with probability 1 − 0.95^k over k epochs.

---

## Trust Model

| Party | Sees | Trust assumption |
|---|---|---|
| Worker | Own data, own gradient | Semi-honest (VSS proves input validity) |
| Aggregator | Sum of masked gradients only | Semi-honest (sufficient — VSS guarantees inputs are well-formed) |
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
| Audit probability | 5% | Negative EV for cheating over ~20 epochs |
| DP noise multiplier | 0.8 default | Configurable; enforced through RDP accountant with default target ε = 100 and δ = 1e-5 |
| Cosine sim threshold | 0.95 | Audit gradient match requirement |

---

## References

1. Z. Chen, K. Guo, P. Liu. *A Proof System for Rings.* NYU Shanghai CS Capstone, Fall 2025.
2. F. Boudot. *Efficient proofs that a committed number lies in an interval.* EUROCRYPT 2000.
3. K. Bonawitz et al. *Practical Secure Aggregation for Privacy-Preserving Machine Learning.* CCS 2017.
4. G. Couteau, M. Klooß, H. Lin, M. Reichle. *Efficient range proofs with transparent setup from bounded integer commitments.* ePrint 2021/540.
5. I. Damgård. *On Σ-protocols.* Aarhus University Lecture Notes, 2002.
6. M. Abadi et al. *Deep Learning with Differential Privacy.* CCS 2016 (Opacus implementation).

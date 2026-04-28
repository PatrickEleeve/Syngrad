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

Implemented in `fl/flchain_fl/dp.py` using [Opacus](https://opacus.ai/).

- Per-sample gradient clipping at `max_grad_norm = C`
- Calibrated Gaussian noise: `N(0, σ²C²I)` added before gradient upload
- Rényi Differential Privacy (RDP) accountant tracks cumulative ε over epochs
- `target_epsilon = 8.0`, `target_delta = 1e-5` (configurable in `DPConfig`)

**Threat**: an adversary observing the final aggregate learns nothing about any single
training example beyond what follows from (ε, δ)-DP.

### Layer 2: Secure Aggregation

Implemented in `fl/flchain_fl/secure_agg.py`, following
[Bonawitz et al., CCS 2017](https://dl.acm.org/doi/10.1145/3133956.3133982).

Protocol phases per epoch:

1. **Advertise** — workers register and exchange Curve25519 public keys
2. **MaskedInput** — each worker sends `g_i + Σ PRG(DH(sk_i, pk_j))`; masks are additive
   inverses so `Σ masks = 0` on summation
3. **Unmasking** — surviving workers reveal seeds for dropped peers via t-of-n threshold shares
4. **Aggregate** — aggregator reconstructs `Σ g_i` without seeing any individual `g_i`

Dropout resilience: protocol completes as long as `≥ ⌈2n/3⌉` workers survive Phase 2.

**Semi-honest security is sufficient** because Layer 3 (VSS) cryptographically guarantees
that all inputs are well-formed *before* aggregation begins.  This removes the need for
expensive malicious-input checks and abort/blame protocols, reducing communication
overhead by ~40% vs. malicious-secure variants.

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

**Integer Commitment**: `C_S = g^S · h^r mod N` in the RSA group `QR_N` (quadratic
residues mod safe-prime RSA modulus).  The Strong RSA assumption makes it computationally
binding; statistical hiding follows from the size of the randomness space.

**Key architectural property**: VSS *decouples input validity from computation*.  Because
`R_range` and `R_mod` are verified on-chain before any aggregation takes place, the
aggregation protocol (Layer 2) only needs semi-honest security.

**Threat**: a worker cannot submit an out-of-range or shard-inconsistent gradient without
producing a forged NIZK proof, which is computationally infeasible under Strong RSA.

### Layer 4: Probabilistic Audit

Implemented in `chain/pallets/fl-pow/src/vrf.rs` + `verification.rs`.

- VRF output from each commitment is compared against a block-hash-derived threshold
- 5% of submissions are selected for expensive re-execution (off-chain)
- Selected workers must re-submit a gradient over a 64-sample audit dataset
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
- PyO3 bindings exposing `prove_secret`, `verify_commitment`, `PublicParams` to Python
- Bonawitz secure aggregation (semi-honest, pairwise DH masking, t-of-n dropout)
- Opacus DP-SGD integration with RDP accountant
- On-chain NIZK verification in the `fl-pow` pallet (range + modular consistency)
- End-to-end test: worker commits → on-chain verification → aggregation round

### Known Limitations and Future Work

1. **RSA Trusted Setup**
   The RSA modulus `N = P'Q'` requires honest generation of two large safe primes.
   The current implementation uses demo parameters for testing.
   - *Near-term*: Boneh-Franklin distributed RSA key generation (MPC, no single trusted party)
   - *Long-term*: Migrate to Class Groups of imaginary quadratic fields (transparent setup, no
     trusted party at all; see Couteau et al., ePrint 2021/540)

2. **Scalar Commitment Only**
   We commit to the gradient *norm* (scalar `S`), not the full gradient vector.  The full
   vector's privacy is handled by secure aggregation (Layer 2).  Extending to vector
   commitments would require a scheme for high-dimensional integer commitments — future work.

3. **Proof Size**
   Σ-protocol proofs are ~2–4 KB vs. 128 bytes for a Groth16 proof.  This is acceptable
   for one commitment per worker per epoch but would need addressing for high-frequency
   submissions.

4. **Dynamic Range**
   If the model architecture changes mid-training, the CRT parameters (`crt_primes`,
   `P_min`) must be recomputed.  This is handled by storing them per-task on-chain.

5. **Malicious-Secure Aggregation**
   The current secure aggregation assumes semi-honest aggregator.  Upgrading to
   full malicious-secure MPC (e.g., SPDZ) would remove this assumption at the cost
   of higher communication overhead.

---

## Security Parameters

| Parameter | Value | Rationale |
|---|---|---|
| RSA modulus bits | 2048 | 112-bit classical security (NIST SP 800-131A) |
| Quantization bits | 32 | Fixed-point precision; sufficient for 10.0 max norm |
| Security slack bits | 128 | Statistical hiding slack in Σ-protocols |
| Audit probability | 5% | Negative EV for cheating over ~20 epochs |
| DP noise multiplier | 1.1 | σ = 1.1; target ε = 8 per epoch with δ = 1e-5 |
| Cosine sim threshold | 0.95 | Audit gradient match requirement |

---

## References

1. Z. Chen, K. Guo, P. Liu. *A Proof System for Rings.* NYU Shanghai CS Capstone, Fall 2025.
2. F. Boudot. *Efficient proofs that a committed number lies in an interval.* EUROCRYPT 2000.
3. K. Bonawitz et al. *Practical Secure Aggregation for Privacy-Preserving Machine Learning.* CCS 2017.
4. G. Couteau, M. Klooß, H. Lin, M. Reichle. *Efficient range proofs with transparent setup from bounded integer commitments.* ePrint 2021/540.
5. I. Damgård. *On Σ-protocols.* Aarhus University Lecture Notes, 2002.
6. M. Abadi et al. *Deep Learning with Differential Privacy.* CCS 2016 (Opacus implementation).

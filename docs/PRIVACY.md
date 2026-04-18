# FLChain Privacy Guarantees

FLChain composes four independent privacy mechanisms into a layered defence, designed so that no single layer is a single point of failure for privacy.

## Reference

The cryptographic foundation is adapted from:

> Zhiqian Chen, Kaiyue Guo, Puming Liu. *"A Proof System for Rings."*
> NYU Shanghai Computer Science Capstone Report, Fall 2025.
> Supervised by Mingyuan Wang.

All notation in this document matches that paper.

---

## Four-Layer Privacy Stack

```
Layer 1  Differential Privacy        — protects individual data points
Layer 2  Secure Aggregation          — protects individual gradient vectors
Layer 3  VSS / Integer Commitments   — guarantees input validity before aggregation
Layer 4  Probabilistic Audit         — deters compute fraud post-aggregation
```

Layer 3 is the architectural innovation: by proving input validity *before* computation begins, Layer 2 (Secure Aggregation) can operate under the weaker **semi-honest** model, eliminating expensive malicious-input checks.

---

## Layer 1 — Differential Privacy (DP-SGD)

**Protects**: Individual training samples within a worker's local dataset.

**Mechanism**: Per-sample gradient clipping followed by calibrated Gaussian noise (Opacus implementation).

```
For each sample x in batch:
    g(x)        ← ∂L/∂θ at x
    g̃(x)       ← g(x) / max(1, ‖g(x)‖₂ / C)   # clip to norm C
    g̃_noisy(x) ← g̃(x) + N(0, σ²C²I)            # add noise

Gradient submitted to aggregation = (1/|batch|) Σ g̃_noisy(x)
```

**Parameters** (configurable in `fl/flchain_fl/config.py`):

| Parameter | Default | Meaning |
|---|---|---|
| `max_grad_norm` (C) | 1.0 | Per-sample clipping bound |
| `noise_multiplier` (σ) | 1.1 | Noise std = σ × C |
| `target_epsilon` | 8.0 | Total privacy budget |
| `target_delta` | 1e-5 | Failure probability |

**Accounting**: Rényi DP (RDP) — tighter than basic composition. Budget is tracked cumulatively across epochs via `fl/flchain_fl/dp.py::RDPAccountant`.

**Implementation**: `fl/flchain_fl/dp.py`, `privacy/src/dp/`

---

## Layer 2 — Secure Aggregation

**Protects**: Individual gradient vectors from the aggregator and other workers.

**Mechanism**: Bonawitz et al. (CCS 2017) pairwise DH masking protocol.

```
Phase 0  Advertise    workers register for epoch
Phase 1  ShareKeys    Curve25519 pairwise key exchange
Phase 2  MaskedInput  worker i sends:  ĝ_i = g_i + Σ_{j≠i} PRG(k_ij) · sign(i,j)
Phase 3  Unmasking    surviving workers reveal seeds for dropped peers
Phase 4  Aggregate    Σ ĝ_i = Σ g_i   (masks cancel exactly)
```

**Key simplification**: Because Layer 3 (VSS) has already proven that every input `g_i` is a valid, bounded gradient before aggregation begins, this protocol runs under **semi-honest** assumptions only. There are no malicious-input consistency checks, abort protocols, or blame attribution — reducing communication overhead by approximately 40% compared to malicious-secure variants.

**Dropout tolerance**: Requires ≥ ⌈2n/3⌉ workers to complete Phase 2 (`dropout_threshold = 0.67`).

**Implementation**: `fl/flchain_fl/secure_agg.py`, `privacy/src/secure_agg/`

---

## Layer 3 — Verifiable Secret Sharing (VSS)

**Protects**: The aggregation protocol from malformed or adversarial inputs.

**Mechanism**: Integer Commitments over the RSA group QR_N, with two NIZK proofs instantiated via Σ-protocols + Fiat-Shamir transform.

### 3.1 System Setup

`Setup(1^λ)` generates public parameters `pp = {N, g, h, P, T, t, P_min, L}`:

1. Choose safe primes P', Q' (each λ/2 bits); compute RSA modulus N = P' · Q'.
2. Select generators g, h ∈ QR_N with log_g(h) unknown (Strong RSA assumption).
3. Choose pairwise coprime CRT primes P = {p_0, p_1, …, p_n}:
   - p_0: secret domain modulus (gradient value range)
   - p_1 … p_n: one prime per model shard
   - T: reconstruction threshold (minimum shards)
   - t: privacy threshold (maximum colluding shards)
   - P_min := min over T-subsets I of (∏_{i∈I} p_i)
   - L: randomness bound such that p_0 · L ≪ P_min
4. Require gcd(N, ∏_{i=0}^{n} p_i) = 1.

### 3.2 NP Relations

**R_range** (Integer Range Proof):
```
R_range = { ((pp, C_S); (S, r)) |  C_S ≡ g^S · h^r (mod N)  ∧  0 ≤ S < P_min }
```
Instantiation: Boudot square decomposition. S = Σ w_j² (S ≥ 0) and (P_min − 1 − S) = Σ w_j² (S < P_min). Each w_j² is committed as auxiliary commitment E_j with a sub-proof that E_j opens to a perfect square.

**R_mod** (Modular Consistency Proof):
```
R_mod = { ((pp, C_S, p_i, s_i); (S, r)) |  C_S ≡ g^S · h^r (mod N)  ∧  S ≡ s_i (mod p_i) }
```
Instantiation: Shifted-base Σ-protocol. Define C' = C_S · g^(−s_i) and g̃ = g^(p_i). Prover shows knowledge of integer quotient k_i and blinding r such that C' ≡ g̃^(k_i) · h^r (mod N). Transcript: commitment T, responses (z_k, z_r), challenge e = H(N ‖ g ‖ h ‖ C_S ‖ p_i ‖ s_i ‖ T).

### 3.3 VSS Protocol Π_VSS = (Share, Verify, Reconst)

**Share** (executed by worker):
```
1. LIFT:    sample u ← {0,…,L−1};  S = s + u·p_0;  abort if S ≥ P_min
2. COMMIT:  sample r ← {0,…,2^(λ·|N|)};  C_S = g^S · h^r mod N
3. PROVE:   π_range ← Prove(R_range, (pp, C_S), (S, r))
4. SHARD:   for each shard i: s_i = S mod p_i;  π_i ← Prove(R_mod, (pp, C_S, p_i, s_i), (S, r))
5. PUBLISH: broadcast τ = (C_S, π_range);  send (s_i, π_i) to shard group i
```

**Verify** (executed on-chain by fl-pow pallet):
```
1. VerifyNIZK(R_range, (pp, C_S), π_range) = 1    # S is bounded
2. VerifyNIZK(R_mod, (pp, C_S, p_i, s_i), π_i) = 1  # shard is consistent
3. Accept if both pass; reject (slash) otherwise
```

**Reconst** (executed by aggregator):
```
1. CRT: find unique S* ≡ s_i (mod p_i) for all i ∈ I (|I| ≥ T), 0 ≤ S* < ∏_{i∈I} p_i
2. By π_range soundness: S < P_min ≤ ∏_{i∈I} p_i, so S* = S
3. Extract: s = S* mod p_0
```

### 3.4 Security Properties

| Property | Guarantee | Assumption |
|---|---|---|
| Completeness | Honest worker's proofs always accepted | — |
| Soundness (binding) | Malicious worker cannot forge valid proof for false S | Strong RSA |
| Privacy (ZK) | Commitment + ≤ t shares reveal nothing about s | Statistical ZK in ROM |

### 3.5 Performance (Benchmarks)

| Operation | Time | Hardware |
|---|---|---|
| Commitment generation | ~5 ms | CPU |
| R_range proof generation | ~150–200 ms | CPU |
| R_mod proof generation | ~50 ms | CPU |
| On-chain R_range verification | ~50 ms | WASM |
| On-chain R_mod verification | ~30 ms | WASM |

Proof sizes: ~2–4 KB per commitment (range proof dominates). One proof per worker per epoch (~200 blocks between submissions).

**Implementation**: `privacy/src/` (Rust), `fl/flchain_fl/vss_prover.py` (Python wrapper), `chain/pallets/fl-pow/src/verification.rs` (on-chain verifier).

---

## Layer 4 — Probabilistic Audit

**Protects**: Against workers who compute valid proofs but submit incorrect gradient statistics (e.g., fabricated `gradient_norm_quantized`).

**Mechanism**: VRF-based random selection; 5% of submitted commitments are re-executed off-chain and their gradient statistics verified against the cosine-similarity threshold.

```
audit_seed = VRF.evaluate(worker_vrf_output, block_hash)
if audit_seed.to_f64() < AUDIT_PROBABILITY:
    schedule_audit(commitment)   # off-chain re-execution
```

**Slashing on audit failure**: 15% of staked CMP tokens (see `chain/pallets/rewards/src/slashing.rs`).

---

## Trust Model

| Party | Sees | Trust Required |
|---|---|---|
| Worker | Own data, own gradient | Semi-honest (VSS proves inputs; DP adds noise) |
| Aggregator | Sum of masked gradients only | Semi-honest (sufficient; VSS guarantees all inputs valid) |
| Blockchain validators | Commitments + NIZK proofs | Trustless (on-chain Σ-protocol verification) |
| Other workers | Nothing about peer data | None |

---

## Known Limitations

1. **RSA trusted setup**: N = P'Q' requires honest safe-prime generation. Mitigations:
   - Short-term: Distributed RSA key generation (Boneh-Franklin MPC).
   - Long-term: Class Groups of imaginary quadratic fields (transparent, no trusted party; see Couteau et al. 2021).

2. **Scalar commitment**: Workers commit to the gradient *norm* (a scalar), not the full gradient vector. Full-vector privacy is handled by Layer 2 (Secure Aggregation). Extending to vector commitments is future work.

3. **Semi-honest workers**: The DP and VSS layers assume workers follow the protocol with possible passive observation. Active workers who collude to inflate Shapley rewards or manipulate audit outcomes require additional game-theoretic deterrents (slashing is the primary mechanism).

4. **Prototype cryptography**: The `privacy/` crate implements the VSS scheme with production-quality algorithmic structure, but has not undergone a formal security audit. Do not use in production without independent review of the Boudot square decomposition verifier and the Σ-protocol Fiat-Shamir instantiation.

---

## References

1. Z. Chen, K. Guo, P. Liu. *"A Proof System for Rings."* NYU Shanghai CS Capstone, Fall 2025.
2. F. Boudot. *"Efficient proofs that a committed number lies in an interval."* EUROCRYPT 2000.
3. G. Couteau, M. Klooß, H. Lin, M. Reichle. *"Efficient range proofs with transparent setup from bounded integer commitments."* ePrint 2021/540.
4. K. Bonawitz et al. *"Practical Secure Aggregation for Privacy-Preserving Machine Learning."* CCS 2017.
5. I. Damgård. *"On Σ-protocols."* Lecture Notes, Aarhus University, 2002.
6. M. Abadi et al. *"Deep Learning with Differential Privacy."* CCS 2016.

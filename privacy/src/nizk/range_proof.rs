use alloc::vec::Vec;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};

use crate::commitment::{
    IntegerCommitment, PublicParams, hash_to_biguint, is_valid_group_element, mod_inverse,
};
use crate::nizk::sigma::{ProofContext, challenge_from_biguints_with_context};

// ---------------------------------------------------------------------------
// Boudot square decomposition range proof
//
// Proves 0 <= S < P_min for a committed value S in an integer commitment
// C_S = g^S * h^r mod N.
//
// Lower bound (S >= 0):
//   Decompose S = w1^2 + w2^2 + w3^2 + w4^2  (Lagrange four-square theorem)
//   Commit E_j = g^(w_j^2) * h^(r_j) mod N  for j = 1..4
//   Each E_j includes a Sigma-protocol sub-proof that it commits to a square.
//
// Upper bound (S < P_min):
//   Decompose (P_min - 1 - S) = w5^2 + w6^2 + w7^2 + w8^2
//   Commit E_j = g^(w_j^2) * h^(r_j) mod N  for j = 5..8
//   Each E_j includes a Sigma-protocol sub-proof that it commits to a square.
//
// The verifier checks:
//   1. Each sub-proof is valid (each E_j commits to a perfect square)
//   2. Π lower_j == C_S
//   3. Π upper_j == g^(P_min - 1) * C_S^(-1)
// ---------------------------------------------------------------------------

/// Sub-proof that an auxiliary commitment E = g^(w^2) * h^r_e commits to a
/// perfect square.
///
/// Uses a two-part linked Sigma-protocol:
///   Part 1 (root knowledge): proves knowledge of w in A = g^w mod N.
///   Part 2 (consistency): proves E = A^w * h^(r_e) mod N.
///
/// Since A = g^w (no h-blinding), the consistency relation becomes:
///   E = (g^w)^w * h^(r_e) = g^(w^2) * h^(r_e)
/// which is exactly what we want.
///
/// Protocol:
///   Prover picks random alpha_w, alpha_r.
///   Computes T_a = g^(alpha_w) mod N.                  (first move, root)
///   Computes T_c = A^(alpha_w) * h^(alpha_r) mod N.    (first move, consistency)
///   Challenge e = H(domain || params || E || A || T_a || T_c).
///   Responses:
///     z_w = alpha_w + e * w
///     z_r = alpha_r + e * r_e
///
/// Verification:
///   1. g^(z_w) == T_a * A^e  (mod N)         — knowledge of root w
///   2. A^(z_w) * h^(z_r) == T_c * E^e  (mod N)  — consistency
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SquareProof {
    /// Auxiliary commitment A = g^w mod N (commits to the square root).
    pub root_commitment: BigUint,
    /// First sigma move for root knowledge: T_a = g^(alpha_w) mod N.
    pub t_root: BigUint,
    /// First sigma move for consistency: T_c = A^(alpha_w) * h^(alpha_r) mod N.
    pub t_consistency: BigUint,
    /// Response z_w = alpha_w + e * w.
    pub z_w: BigUint,
    /// Response z_r = alpha_r + e * r_e.
    pub z_r: BigUint,
}

/// An auxiliary commitment E_j together with its square sub-proof.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuxiliaryCommitment {
    /// E_j = g^(w_j^2) * h^(r_j) mod N.
    pub value: BigUint,
    /// Whether the commitment uses h^(-r_j) instead of h^(r_j).
    pub invert_blinding: bool,
    /// Sigma-protocol proof that `value` commits to a perfect square.
    pub square_proof: SquareProof,
}

/// Boudot square-decomposition range proof for 0 <= S < P_min.
///
/// Contains 4 auxiliary commitments for the lower bound (S >= 0) and
/// 4 for the upper bound (S < P_min), each with a sub-proof that the
/// committed value is a perfect square.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RangeProof {
    /// The value being proved in-range (public for verification).
    pub claimed_value: BigUint,
    /// Lower-bound auxiliary commitments: E_1..E_4.
    pub lower: Vec<AuxiliaryCommitment>,
    /// Upper-bound auxiliary commitments: E_5..E_8.
    pub upper: Vec<AuxiliaryCommitment>,
}

// ---------------------------------------------------------------------------
// Lagrange four-square decomposition
// ---------------------------------------------------------------------------

/// Decompose a non-negative BigUint into four squares: n = a^2 + b^2 + c^2 + d^2.
///
/// Uses Lagrange's four-square theorem: every non-negative integer can be
/// represented as the sum of four squares.
fn four_square_decompose(n: &BigUint) -> Option<[BigUint; 4]> {
    if n.is_zero() {
        return Some([
            BigUint::zero(),
            BigUint::zero(),
            BigUint::zero(),
            BigUint::zero(),
        ]);
    }

    let mut a = integer_sqrt(n);
    loop {
        let a_sq = &a * &a;
        let remainder = n - &a_sq;
        if let Some([b, c, d]) = try_three_squares(&remainder) {
            return Some([a, b, c, d]);
        }
        if a.is_zero() {
            break;
        }
        a -= BigUint::one();
    }
    None
}

/// Try to decompose n into three squares using enumeration.
fn try_three_squares(n: &BigUint) -> Option<[BigUint; 3]> {
    let a_max = integer_sqrt(n);
    let mut a = a_max;
    loop {
        let a_sq = &a * &a;
        let rem_a = n - &a_sq;
        if let Some((b, c)) = two_square_decompose(&rem_a) {
            return Some([a, b, c]);
        }
        if a.is_zero() {
            break;
        }
        a -= BigUint::one();
    }
    None
}

/// Try to decompose n into two squares: n = a^2 + b^2.
fn two_square_decompose(n: &BigUint) -> Option<(BigUint, BigUint)> {
    if n.is_zero() {
        return Some((BigUint::zero(), BigUint::zero()));
    }
    let a_max = integer_sqrt(n);
    let mut a = a_max;
    loop {
        let a_sq = &a * &a;
        let rem = n - &a_sq;
        let b = integer_sqrt(&rem);
        if &b * &b == rem {
            return Some((a, b));
        }
        if a.is_zero() {
            break;
        }
        a -= BigUint::one();
    }
    None
}

/// Integer square root: largest k such that k^2 <= n.
fn integer_sqrt(n: &BigUint) -> BigUint {
    if n.is_zero() {
        return BigUint::zero();
    }
    // Newton's method
    let mut x = n.clone();
    let mut y: BigUint = (&x + BigUint::one()) >> 1;
    while y < x {
        x = y.clone();
        y = (&x + n / &x) >> 1;
    }
    x
}

// ---------------------------------------------------------------------------
// Square-proof generation and verification
// ---------------------------------------------------------------------------

/// Generate a square sub-proof that E = g^(w^2) * h^(r_e) for known (w, r_e).
///
/// The auxiliary root commitment is A = g^w mod N (no h-blinding), which makes
/// the consistency relation E = A^w * h^(r_e) straightforward.
#[allow(clippy::too_many_arguments)]
fn generate_square_proof(
    params: &PublicParams,
    w: &BigUint,
    r_e: &BigUint,
    alpha_w: &BigUint,
    alpha_r: &BigUint,
    invert_blinding: bool,
    context: &ProofContext,
    claimed_value: &BigUint,
) -> Option<(BigUint, SquareProof)> {
    let n = &params.rsa_modulus;
    let g = &params.generator_g;
    let h = &params.generator_h;
    let h_base = if invert_blinding {
        mod_inverse(h, n)?
    } else {
        h.clone()
    };

    let w_sq = w * w;

    // E = g^(w^2) * h^(r_e) mod N
    let e_val = (g.modpow(&w_sq, n) * h_base.modpow(r_e, n)) % n;

    // A = g^w mod N  (root commitment, no h-blinding)
    let root_commitment = g.modpow(w, n);

    // T_a = g^(alpha_w) mod N  (first move for root knowledge)
    let t_root = g.modpow(alpha_w, n);

    // T_c = A^(alpha_w) * h^(alpha_r) mod N  (first move for consistency)
    let t_consistency = (root_commitment.modpow(alpha_w, n) * h_base.modpow(alpha_r, n)) % n;

    // Challenge
    let challenge = square_challenge(
        params,
        &e_val,
        &root_commitment,
        &t_root,
        &t_consistency,
        context,
        claimed_value,
    );

    // Responses (over the integers)
    let z_w = alpha_w + &challenge * w;
    let z_r = alpha_r + &challenge * r_e;

    Some((
        e_val,
        SquareProof {
            root_commitment,
            t_root,
            t_consistency,
            z_w,
            z_r,
        },
    ))
}

/// Verify a square sub-proof for commitment E.
///
/// Checks:
///   1. g^(z_w) == T_a * A^e  (mod N)               — knowledge of root w
///   2. A^(z_w) * h^(z_r) == T_c * E^e  (mod N)     — consistency: E = A^w * h^(r_e)
fn verify_square_proof(
    params: &PublicParams,
    e_val: &BigUint,
    invert_blinding: bool,
    proof: &SquareProof,
    context: &ProofContext,
    claimed_value: &BigUint,
) -> bool {
    let n = &params.rsa_modulus;
    let g = &params.generator_g;
    let h = &params.generator_h;
    let h_base = if invert_blinding {
        match mod_inverse(h, n) {
            Some(value) => value,
            None => return false,
        }
    } else {
        h.clone()
    };

    let challenge = square_challenge(
        params,
        e_val,
        &proof.root_commitment,
        &proof.t_root,
        &proof.t_consistency,
        context,
        claimed_value,
    );

    // Check 1: g^(z_w) == T_a * A^e  (mod N)
    let lhs1 = g.modpow(&proof.z_w, n);
    let rhs1 = (&proof.t_root * proof.root_commitment.modpow(&challenge, n)) % n;
    if lhs1 != rhs1 {
        return false;
    }

    // Check 2: A^(z_w) * h^(z_r) == T_c * E^e  (mod N)
    let lhs2 = (proof.root_commitment.modpow(&proof.z_w, n) * h_base.modpow(&proof.z_r, n)) % n;
    let rhs2 = (&proof.t_consistency * e_val.modpow(&challenge, n)) % n;
    lhs2 == rhs2
}

fn square_challenge(
    params: &PublicParams,
    e_val: &BigUint,
    root_commitment: &BigUint,
    t_root: &BigUint,
    t_consistency: &BigUint,
    context: &ProofContext,
    claimed_value: &BigUint,
) -> BigUint {
    challenge_from_biguints_with_context(
        b"flchain-square-v1",
        context,
        &[
            &params.rsa_modulus,
            &params.generator_g,
            &params.generator_h,
            claimed_value,
            e_val,
            root_commitment,
            t_root,
            t_consistency,
        ],
        &[],
    )
}

// ---------------------------------------------------------------------------
// Range proof generation
// ---------------------------------------------------------------------------

/// Generate a Boudot square-decomposition range proof that 0 <= S < P_min,
/// where `commitment` is C_S = g^S * h^r mod N.
///
/// Parameters:
///   - `params`: public parameters (RSA modulus, generators, P_min)
///   - `_commitment`: the integer commitment C_S (unused; consistency enforced by
///     the mod proofs in the outer bundle)
///   - `claimed_value`: the secret value S (must be 0 <= S < P_min)
///   - `randomness`: the blinding factor r used in C_S (used to derive sub-blindings)
///   - `blinding`: additional entropy used to derive sub-proof blindings
pub fn generate_range_proof(
    params: &PublicParams,
    _commitment: &IntegerCommitment,
    witness_value: &BigUint,
    public_claimed_value: &BigUint,
    randomness: &BigUint,
    blinding: &BigUint,
) -> RangeProof {
    try_generate_range_proof_with_context(
        params,
        _commitment,
        witness_value,
        public_claimed_value,
        randomness,
        blinding,
        &ProofContext::empty(),
    )
    .unwrap_or_else(|| invalid_range_proof(public_claimed_value))
}

pub fn generate_range_proof_with_context(
    params: &PublicParams,
    _commitment: &IntegerCommitment,
    witness_value: &BigUint,
    public_claimed_value: &BigUint,
    randomness: &BigUint,
    blinding: &BigUint,
    context: &ProofContext,
) -> RangeProof {
    try_generate_range_proof_with_context(
        params,
        _commitment,
        witness_value,
        public_claimed_value,
        randomness,
        blinding,
        context,
    )
    .unwrap_or_else(|| invalid_range_proof(public_claimed_value))
}

pub fn try_generate_range_proof_with_context(
    params: &PublicParams,
    _commitment: &IntegerCommitment,
    witness_value: &BigUint,
    public_claimed_value: &BigUint,
    randomness: &BigUint,
    blinding: &BigUint,
    context: &ProofContext,
) -> Option<RangeProof> {
    params.validate_structure().ok()?;
    if witness_value >= &params.p_min {
        return None;
    }

    let blind_bits = range_blinding_bits(params);

    // --- Lower bound: S = w1^2 + w2^2 + w3^2 + w4^2 ---
    let lower_squares = four_square_decompose(witness_value)?;
    let lower_blindings = split_blinding(randomness, blinding, b"r_lower");

    // Generate blindings and sub-proofs for lower decomposition.
    let lower: Option<Vec<AuxiliaryCommitment>> = lower_squares
        .iter()
        .enumerate()
        .map(|(i, w_j)| {
            let r_j = lower_blindings[i].clone();
            let alpha_w = derive_blinding_bits(randomness, b"aw_lower", i, blind_bits);
            let alpha_r = derive_blinding_bits(blinding, b"ar_lower", i, blind_bits);

            let (e_val, square_proof) = generate_square_proof(
                params,
                w_j,
                &r_j,
                &alpha_w,
                &alpha_r,
                false,
                context,
                public_claimed_value,
            )?;

            Some(AuxiliaryCommitment {
                value: e_val,
                invert_blinding: false,
                square_proof,
            })
        })
        .collect();
    let lower = lower?;

    // --- Upper bound: (P_min - 1 - S) = w5^2 + w6^2 + w7^2 + w8^2 ---
    let gap = &params.p_min - BigUint::one() - witness_value;
    let upper_squares = four_square_decompose(&gap)?;
    let upper_blindings = split_blinding(randomness, blinding, b"r_upper");

    let upper: Option<Vec<AuxiliaryCommitment>> = upper_squares
        .iter()
        .enumerate()
        .map(|(i, w_j)| {
            let r_j = upper_blindings[i].clone();
            let alpha_w = derive_blinding_bits(randomness, b"aw_upper", i, blind_bits);
            let alpha_r = derive_blinding_bits(blinding, b"ar_upper", i, blind_bits);

            let (e_val, square_proof) = generate_square_proof(
                params,
                w_j,
                &r_j,
                &alpha_w,
                &alpha_r,
                true,
                context,
                public_claimed_value,
            )?;

            Some(AuxiliaryCommitment {
                value: e_val,
                invert_blinding: true,
                square_proof,
            })
        })
        .collect();
    let upper = upper?;

    Some(RangeProof {
        claimed_value: public_claimed_value.clone(),
        lower,
        upper,
    })
}

fn invalid_range_proof(public_claimed_value: &BigUint) -> RangeProof {
    RangeProof {
        claimed_value: public_claimed_value.clone(),
        lower: Vec::new(),
        upper: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Range proof verification
// ---------------------------------------------------------------------------

/// Verify a Boudot square-decomposition range proof.
///
/// Checks:
///   1. Exactly 4 lower and 4 upper auxiliary commitments present
///   2. Each lower auxiliary commitment is a valid commitment to a perfect square
///   3. Each upper auxiliary commitment is a valid commitment to a perfect square
///   4. The lower commitments multiply to `C_S`
///   5. The upper commitments multiply to `g^(P_min - 1) * C_S^(-1)`
pub fn verify_range_proof(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    proof: &RangeProof,
) -> bool {
    verify_range_proof_with_context(params, commitment, proof, &ProofContext::empty())
}

pub fn verify_range_proof_with_context(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    proof: &RangeProof,
    context: &ProofContext,
) -> bool {
    if params.validate_structure().is_err()
        || !is_valid_group_element(&commitment.value, &params.rsa_modulus)
    {
        return false;
    }

    // 1. Must have exactly 4 lower and 4 upper auxiliary commitments
    if proof.lower.len() != 4 || proof.upper.len() != 4 {
        return false;
    }

    // 2. Verify each lower square sub-proof
    for aux in &proof.lower {
        if aux.invert_blinding
            || !is_valid_group_element(&aux.value, &params.rsa_modulus)
            || !is_valid_group_element(&aux.square_proof.root_commitment, &params.rsa_modulus)
            || !is_valid_group_element(&aux.square_proof.t_root, &params.rsa_modulus)
            || !is_valid_group_element(&aux.square_proof.t_consistency, &params.rsa_modulus)
            || !verify_square_proof(
                params,
                &aux.value,
                aux.invert_blinding,
                &aux.square_proof,
                context,
                &proof.claimed_value,
            )
        {
            return false;
        }
    }

    // 3. Verify each upper square sub-proof
    for aux in &proof.upper {
        if !aux.invert_blinding
            || !is_valid_group_element(&aux.value, &params.rsa_modulus)
            || !is_valid_group_element(&aux.square_proof.root_commitment, &params.rsa_modulus)
            || !is_valid_group_element(&aux.square_proof.t_root, &params.rsa_modulus)
            || !is_valid_group_element(&aux.square_proof.t_consistency, &params.rsa_modulus)
            || !verify_square_proof(
                params,
                &aux.value,
                aux.invert_blinding,
                &aux.square_proof,
                context,
                &proof.claimed_value,
            )
        {
            return false;
        }
    }

    // 4. Lower commitments must multiply to C_S
    let lower_product = proof.lower.iter().fold(BigUint::one(), |acc, aux| {
        (acc * &aux.value) % &params.rsa_modulus
    });
    if lower_product != commitment.value {
        return false;
    }

    // 5. Upper commitments must multiply to g^(P_min - 1) * C_S^(-1)
    let upper_product = proof.upper.iter().fold(BigUint::one(), |acc, aux| {
        (acc * &aux.value) % &params.rsa_modulus
    });
    let commitment_inv = match mod_inverse(&commitment.value, &params.rsa_modulus) {
        Some(value) => value,
        None => return false,
    };
    let upper_target = (params
        .generator_g
        .modpow(&(&params.p_min - BigUint::one()), &params.rsa_modulus)
        * commitment_inv)
        % &params.rsa_modulus;
    upper_product == upper_target
}

// ---------------------------------------------------------------------------
// Blinding derivation helpers
// ---------------------------------------------------------------------------

/// Derive a 256-bit blinding value from seed material and an index.
///
/// Used only for `split_blinding`, where each candidate is subsequently reduced
/// modulo the remaining budget, so 256 bits of entropy is sufficient.
fn derive_blinding(seed: &BigUint, domain: &[u8], index: usize) -> BigUint {
    use crate::commitment::biguint_bytes;
    let seed_bytes = biguint_bytes(seed);
    let idx_bytes = (index as u64).to_be_bytes();
    hash_to_biguint(&[domain, &seed_bytes, &idx_bytes])
}

/// Derive a `target_bits`-wide blinding via counter-mode SHA-256 expansion.
///
/// The Schnorr-style responses are computed over the integers as
/// `z = alpha + challenge * secret`. For the transcript to be statistically
/// hiding (the zero-knowledge property, Theorem 3), the first-move blinding
/// `alpha` must exceed `challenge * secret` by a statistical-security margin.
/// A single SHA-256 (256 bits) is far too small to mask `challenge * r_e`, where
/// `r_e` can be as wide as the commitment randomness (~`rsa_bits + 128` bits),
/// so `z_r` would otherwise leak the commitment randomness. This concatenates
/// enough SHA-256 blocks (each domain/seed/index/counter-bound) to reach
/// `target_bits`, preserving deterministic derivation.
fn derive_blinding_bits(
    seed: &BigUint,
    domain: &[u8],
    index: usize,
    target_bits: usize,
) -> BigUint {
    use crate::commitment::biguint_bytes;
    let seed_bytes = biguint_bytes(seed);
    let idx_bytes = (index as u64).to_be_bytes();
    let blocks = target_bits.div_ceil(256);
    let mut acc = BigUint::zero();
    for counter in 0..blocks {
        let block = hash_to_biguint(&[
            domain,
            &seed_bytes,
            &idx_bytes,
            &(counter as u64).to_be_bytes(),
        ]);
        acc = (acc << 256usize) | block;
    }
    let mask = (BigUint::one() << target_bits) - BigUint::one();
    acc & mask
}

/// Statistical-hiding width for the range-proof first-move blindings: it must
/// dominate `challenge (256 bits) * r_e (up to rsa_bits + 128 bits)` with a
/// 128-bit margin, i.e. `rsa_bits + 512` bits.
fn range_blinding_bits(params: &PublicParams) -> usize {
    params.rsa_modulus.bits() as usize + 512
}

fn split_blinding(total: &BigUint, seed: &BigUint, domain: &[u8]) -> [BigUint; 4] {
    let mut remaining = total.clone();
    let mut parts = [
        BigUint::zero(),
        BigUint::zero(),
        BigUint::zero(),
        BigUint::zero(),
    ];

    for (index, slot) in parts.iter_mut().take(3).enumerate() {
        let candidate = derive_blinding(seed, domain, index);
        let bounded = if remaining.is_zero() {
            BigUint::zero()
        } else {
            candidate % (&remaining + BigUint::one())
        };
        *slot = bounded.clone();
        remaining -= bounded;
    }
    parts[3] = remaining;
    parts
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_integer_sqrt() {
        assert_eq!(integer_sqrt(&BigUint::from(0u32)), BigUint::from(0u32));
        assert_eq!(integer_sqrt(&BigUint::from(1u32)), BigUint::from(1u32));
        assert_eq!(integer_sqrt(&BigUint::from(4u32)), BigUint::from(2u32));
        assert_eq!(integer_sqrt(&BigUint::from(9u32)), BigUint::from(3u32));
        assert_eq!(integer_sqrt(&BigUint::from(10u32)), BigUint::from(3u32));
        assert_eq!(integer_sqrt(&BigUint::from(100u32)), BigUint::from(10u32));
        assert_eq!(
            integer_sqrt(&BigUint::from(1_000_000u64)),
            BigUint::from(1000u32)
        );
    }

    #[test]
    fn test_four_square_decompose() {
        for val in [0u64, 1, 2, 3, 4, 5, 7, 10, 15, 100, 999, 12345, 65535] {
            let n = BigUint::from(val);
            let [a, b, c, d] = four_square_decompose(&n).expect("decomposition exists");
            let sum = &a * &a + &b * &b + &c * &c + &d * &d;
            assert_eq!(sum, n, "four_square_decompose failed for {val}");
        }
    }

    #[test]
    fn test_response_blinding_is_wide_enough_for_hiding() {
        // Regression for the ZK-hiding fix: the first-move blinding must be wide
        // enough to statistically hide `challenge (256b) * r_e (up to
        // rsa_bits+128 b)` with a 128-bit margin. A single SHA-256 (256b) was
        // far too small and leaked the commitment randomness.
        let params = PublicParams::demo(4, 3);
        let target = range_blinding_bits(&params);
        assert!(
            target >= params.rsa_modulus.bits() as usize + 384,
            "blinding target {target} too small for rsa_bits {}",
            params.rsa_modulus.bits()
        );
        let seed = BigUint::from(0x1234_5678_9abc_def0u64);
        let blinding = derive_blinding_bits(&seed, b"aw_lower", 0, target);
        // Within one 256-bit block of the requested width, and deterministic.
        assert!(blinding.bits() as usize + 256 >= target);
        assert!(blinding.bits() as usize <= target);
        assert_eq!(
            blinding,
            derive_blinding_bits(&seed, b"aw_lower", 0, target)
        );
        assert_ne!(
            blinding,
            derive_blinding_bits(&seed, b"aw_lower", 1, target)
        );
    }

    #[test]
    fn test_square_proof_roundtrip() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::from(42u32);
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);
        let context = ProofContext::empty();
        let claimed_value = BigUint::from(100u32);

        let (e_val, proof) = generate_square_proof(
            &params,
            &w,
            &r_e,
            &alpha_w,
            &alpha_r,
            false,
            &context,
            &claimed_value,
        )
        .expect("valid square proof inputs");

        assert!(verify_square_proof(
            &params,
            &e_val,
            false,
            &proof,
            &context,
            &claimed_value
        ));
    }

    #[test]
    fn test_square_proof_zero() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::zero();
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);
        let context = ProofContext::empty();
        let claimed_value = BigUint::from(0u32);

        let (e_val, proof) = generate_square_proof(
            &params,
            &w,
            &r_e,
            &alpha_w,
            &alpha_r,
            false,
            &context,
            &claimed_value,
        )
        .expect("valid square proof inputs");

        assert!(verify_square_proof(
            &params,
            &e_val,
            false,
            &proof,
            &context,
            &claimed_value
        ));
    }

    #[test]
    fn test_square_proof_bad_response() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::from(42u32);
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);
        let context = ProofContext::empty();
        let claimed_value = BigUint::from(100u32);

        let (e_val, mut proof) = generate_square_proof(
            &params,
            &w,
            &r_e,
            &alpha_w,
            &alpha_r,
            false,
            &context,
            &claimed_value,
        )
        .expect("valid square proof inputs");

        // Corrupt z_w
        proof.z_w += BigUint::one();
        assert!(!verify_square_proof(
            &params,
            &e_val,
            false,
            &proof,
            &context,
            &claimed_value
        ));
    }

    #[test]
    fn test_square_proof_bad_root_commitment() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::from(42u32);
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);
        let context = ProofContext::empty();
        let claimed_value = BigUint::from(100u32);

        let (e_val, mut proof) = generate_square_proof(
            &params,
            &w,
            &r_e,
            &alpha_w,
            &alpha_r,
            false,
            &context,
            &claimed_value,
        )
        .expect("valid square proof inputs");

        // Corrupt root commitment
        proof.root_commitment += BigUint::one();
        assert!(!verify_square_proof(
            &params,
            &e_val,
            false,
            &proof,
            &context,
            &claimed_value
        ));
    }

    #[test]
    fn test_range_proof_roundtrip() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(12_345u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let proof = generate_range_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            &blinding,
        );
        assert!(verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_zero() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(0u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let proof = generate_range_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            &blinding,
        );
        assert!(verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_at_boundary() {
        let params = PublicParams::demo(4, 3);
        // p_min for demo(4,3) = 59 * 61 * 67 = 241,843
        let secret = &params.p_min - BigUint::one();
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let proof = generate_range_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            &blinding,
        );
        assert!(verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_tampered_claimed_value_fails() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(100u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let mut proof = generate_range_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            &blinding,
        );
        // Tampering with claimed_value must now invalidate the proof
        // because claimed_value is included in the Fiat-Shamir challenge hash.
        proof.claimed_value = params.p_min.clone();
        assert!(!verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_wrong_count() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(100u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let mut proof = generate_range_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            &blinding,
        );
        proof.lower.pop();
        assert!(!verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_corrupted_square_proof_fails() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(12_345u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let mut proof = generate_range_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            &blinding,
        );
        // Corrupt a square sub-proof
        proof.lower[0].square_proof.z_w += BigUint::one();
        assert!(!verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_corrupted_upper_fails() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(12_345u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let mut proof = generate_range_proof(
            &params,
            &commitment,
            &secret,
            &secret,
            &randomness,
            &blinding,
        );
        // Corrupt an upper square sub-proof
        proof.upper[1].square_proof.z_r += BigUint::one();
        assert!(!verify_range_proof(&params, &commitment, &proof));
    }
}

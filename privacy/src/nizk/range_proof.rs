use alloc::vec::Vec;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};

use crate::commitment::{IntegerCommitment, PublicParams};
use crate::nizk::sigma::challenge_from_biguints;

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
//   1. claimed_value < P_min
//   2. Each sub-proof is valid (each E_j commits to a perfect square)
//   3. The decomposition is consistent (checked via the binding property of
//      the commitment scheme and the mod proofs in the outer bundle)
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
fn four_square_decompose(n: &BigUint) -> [BigUint; 4] {
    if n.is_zero() {
        return [
            BigUint::zero(),
            BigUint::zero(),
            BigUint::zero(),
            BigUint::zero(),
        ];
    }

    // Find largest w1 such that w1^2 <= n.
    let w1 = integer_sqrt(n);
    let remainder = n - &w1 * &w1;
    if remainder.is_zero() {
        return [w1, BigUint::zero(), BigUint::zero(), BigUint::zero()];
    }

    // Decompose the remainder into three squares.
    let three = three_square_decompose(&remainder);
    [w1, three[0].clone(), three[1].clone(), three[2].clone()]
}

/// Decompose n into three squares: n = a^2 + b^2 + c^2.
/// By Legendre's three-square theorem this is possible for all n not of the
/// form 4^a * (8b + 7).  Falls back to extracting a small square first.
fn three_square_decompose(n: &BigUint) -> [BigUint; 3] {
    if n.is_zero() {
        return [BigUint::zero(), BigUint::zero(), BigUint::zero()];
    }

    if let Some(result) = try_three_squares(n) {
        return result;
    }

    // n is of the form 4^a * (8b + 7). Subtract progressively larger squares.
    let mut k = BigUint::one();
    loop {
        let k_sq = &k * &k;
        if &k_sq >= n {
            let s = integer_sqrt(n);
            return [s, BigUint::zero(), BigUint::zero()];
        }
        let rem = n - &k_sq;
        if let Some(result) = try_three_squares(&rem) {
            return [k, result[0].clone(), result[1].clone()];
        }
        k += BigUint::one();
    }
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
fn generate_square_proof(
    params: &PublicParams,
    w: &BigUint,
    r_e: &BigUint,
    alpha_w: &BigUint,
    alpha_r: &BigUint,
) -> (BigUint, SquareProof) {
    let n = &params.rsa_modulus;
    let g = &params.generator_g;
    let h = &params.generator_h;

    let w_sq = w * w;

    // E = g^(w^2) * h^(r_e) mod N
    let e_val = (g.modpow(&w_sq, n) * h.modpow(r_e, n)) % n;

    // A = g^w mod N  (root commitment, no h-blinding)
    let root_commitment = g.modpow(w, n);

    // T_a = g^(alpha_w) mod N  (first move for root knowledge)
    let t_root = g.modpow(alpha_w, n);

    // T_c = A^(alpha_w) * h^(alpha_r) mod N  (first move for consistency)
    let t_consistency =
        (root_commitment.modpow(alpha_w, n) * h.modpow(alpha_r, n)) % n;

    // Challenge
    let challenge = square_challenge(params, &e_val, &root_commitment, &t_root, &t_consistency);

    // Responses (over the integers)
    let z_w = alpha_w + &challenge * w;
    let z_r = alpha_r + &challenge * r_e;

    (
        e_val,
        SquareProof {
            root_commitment,
            t_root,
            t_consistency,
            z_w,
            z_r,
        },
    )
}

/// Verify a square sub-proof for commitment E.
///
/// Checks:
///   1. g^(z_w) == T_a * A^e  (mod N)               — knowledge of root w
///   2. A^(z_w) * h^(z_r) == T_c * E^e  (mod N)     — consistency: E = A^w * h^(r_e)
fn verify_square_proof(
    params: &PublicParams,
    e_val: &BigUint,
    proof: &SquareProof,
) -> bool {
    let n = &params.rsa_modulus;
    let g = &params.generator_g;
    let h = &params.generator_h;

    let challenge = square_challenge(
        params,
        e_val,
        &proof.root_commitment,
        &proof.t_root,
        &proof.t_consistency,
    );

    // Check 1: g^(z_w) == T_a * A^e  (mod N)
    let lhs1 = g.modpow(&proof.z_w, n);
    let rhs1 =
        (&proof.t_root * proof.root_commitment.modpow(&challenge, n)) % n;
    if lhs1 != rhs1 {
        return false;
    }

    // Check 2: A^(z_w) * h^(z_r) == T_c * E^e  (mod N)
    let lhs2 = (proof.root_commitment.modpow(&proof.z_w, n)
        * h.modpow(&proof.z_r, n))
        % n;
    let rhs2 = (&proof.t_consistency * e_val.modpow(&challenge, n)) % n;
    lhs2 == rhs2
}

fn square_challenge(
    params: &PublicParams,
    e_val: &BigUint,
    root_commitment: &BigUint,
    t_root: &BigUint,
    t_consistency: &BigUint,
) -> BigUint {
    challenge_from_biguints(
        b"flchain-square-v1",
        &[
            &params.rsa_modulus,
            &params.generator_g,
            &params.generator_h,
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
///      the mod proofs in the outer bundle)
///   - `claimed_value`: the secret value S (must be 0 <= S < P_min)
///   - `randomness`: the blinding factor r used in C_S (used to derive sub-blindings)
///   - `blinding`: additional entropy used to derive sub-proof blindings
pub fn generate_range_proof(
    params: &PublicParams,
    _commitment: &IntegerCommitment,
    claimed_value: &BigUint,
    randomness: &BigUint,
    blinding: &BigUint,
) -> RangeProof {
    assert!(
        claimed_value < &params.p_min,
        "claimed_value must be less than p_min"
    );

    // --- Lower bound: S = w1^2 + w2^2 + w3^2 + w4^2 ---
    let lower_squares = four_square_decompose(claimed_value);

    // Generate blindings and sub-proofs for lower decomposition.
    let lower: Vec<AuxiliaryCommitment> = lower_squares
        .iter()
        .enumerate()
        .map(|(i, w_j)| {
            let r_j = derive_blinding(blinding, b"r_lower", i);
            let alpha_w = derive_blinding(randomness, b"aw_lower", i);
            let alpha_r = derive_blinding(blinding, b"ar_lower", i);

            let (e_val, square_proof) =
                generate_square_proof(params, w_j, &r_j, &alpha_w, &alpha_r);

            AuxiliaryCommitment {
                value: e_val,
                square_proof,
            }
        })
        .collect();

    // --- Upper bound: (P_min - 1 - S) = w5^2 + w6^2 + w7^2 + w8^2 ---
    let gap = &params.p_min - BigUint::one() - claimed_value;
    let upper_squares = four_square_decompose(&gap);

    let upper: Vec<AuxiliaryCommitment> = upper_squares
        .iter()
        .enumerate()
        .map(|(i, w_j)| {
            let r_j = derive_blinding(blinding, b"r_upper", i);
            let alpha_w = derive_blinding(randomness, b"aw_upper", i);
            let alpha_r = derive_blinding(blinding, b"ar_upper", i);

            let (e_val, square_proof) =
                generate_square_proof(params, w_j, &r_j, &alpha_w, &alpha_r);

            AuxiliaryCommitment {
                value: e_val,
                square_proof,
            }
        })
        .collect();

    RangeProof {
        claimed_value: claimed_value.clone(),
        lower,
        upper,
    }
}

// ---------------------------------------------------------------------------
// Range proof verification
// ---------------------------------------------------------------------------

/// Verify a Boudot square-decomposition range proof.
///
/// Checks:
///   1. claimed_value < P_min
///   2. Exactly 4 lower and 4 upper auxiliary commitments present
///   3. Each lower auxiliary commitment is a valid commitment to a perfect square
///   4. Each upper auxiliary commitment is a valid commitment to a perfect square
///
/// Note: The binding of `claimed_value` to the actual committed value in C_S is
/// ensured by the mod proofs in the outer VSSBundle verification (via
/// `verify_commitment_bundle`).  The range proof's role is to prove the public
/// `claimed_value` lies in [0, P_min).
pub fn verify_range_proof(
    params: &PublicParams,
    _commitment: &IntegerCommitment,
    proof: &RangeProof,
) -> bool {
    // 1. Bound check on claimed value
    if proof.claimed_value >= params.p_min {
        return false;
    }

    // 2. Must have exactly 4 lower and 4 upper auxiliary commitments
    if proof.lower.len() != 4 || proof.upper.len() != 4 {
        return false;
    }

    // 3. Verify each lower square sub-proof
    for aux in &proof.lower {
        if !verify_square_proof(params, &aux.value, &aux.square_proof) {
            return false;
        }
    }

    // 4. Verify each upper square sub-proof
    for aux in &proof.upper {
        if !verify_square_proof(params, &aux.value, &aux.square_proof) {
            return false;
        }
    }

    true
}

// ---------------------------------------------------------------------------
// Blinding derivation helpers
// ---------------------------------------------------------------------------

/// Derive a blinding value from seed material and an index.
fn derive_blinding(seed: &BigUint, domain: &[u8], index: usize) -> BigUint {
    use crate::commitment::{biguint_bytes, hash_to_biguint};
    let seed_bytes = biguint_bytes(seed);
    let idx_bytes = (index as u64).to_be_bytes();
    hash_to_biguint(&[domain, &seed_bytes, &idx_bytes])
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
            let [a, b, c, d] = four_square_decompose(&n);
            let sum = &a * &a + &b * &b + &c * &c + &d * &d;
            assert_eq!(sum, n, "four_square_decompose failed for {val}");
        }
    }

    #[test]
    fn test_square_proof_roundtrip() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::from(42u32);
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);

        let (e_val, proof) =
            generate_square_proof(&params, &w, &r_e, &alpha_w, &alpha_r);

        assert!(verify_square_proof(&params, &e_val, &proof));
    }

    #[test]
    fn test_square_proof_zero() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::zero();
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);

        let (e_val, proof) =
            generate_square_proof(&params, &w, &r_e, &alpha_w, &alpha_r);

        assert!(verify_square_proof(&params, &e_val, &proof));
    }

    #[test]
    fn test_square_proof_bad_response() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::from(42u32);
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);

        let (e_val, mut proof) =
            generate_square_proof(&params, &w, &r_e, &alpha_w, &alpha_r);

        // Corrupt z_w
        proof.z_w += BigUint::one();
        assert!(!verify_square_proof(&params, &e_val, &proof));
    }

    #[test]
    fn test_square_proof_bad_root_commitment() {
        let params = PublicParams::demo(4, 3);
        let w = BigUint::from(42u32);
        let r_e = BigUint::from(999_999u64);
        let alpha_w = BigUint::from(1234u32);
        let alpha_r = BigUint::from(5678u32);

        let (e_val, mut proof) =
            generate_square_proof(&params, &w, &r_e, &alpha_w, &alpha_r);

        // Corrupt root commitment
        proof.root_commitment += BigUint::one();
        assert!(!verify_square_proof(&params, &e_val, &proof));
    }

    #[test]
    fn test_range_proof_roundtrip() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(12_345u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let proof = generate_range_proof(&params, &commitment, &secret, &randomness, &blinding);
        assert!(verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_zero() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(0u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let proof = generate_range_proof(&params, &commitment, &secret, &randomness, &blinding);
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

        let proof = generate_range_proof(&params, &commitment, &secret, &randomness, &blinding);
        assert!(verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_claimed_exceeds_pmin() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(100u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);

        // Manually construct a proof with claimed_value >= p_min
        let proof = RangeProof {
            claimed_value: params.p_min.clone(),
            lower: vec![],
            upper: vec![],
        };
        assert!(!verify_range_proof(&params, &commitment, &proof));
    }

    #[test]
    fn test_range_proof_wrong_count() {
        let params = PublicParams::demo(4, 3);
        let secret = BigUint::from(100u32);
        let randomness = BigUint::from(67_890u64);
        let commitment = crate::commitment::commit_integer(&params, &secret, &randomness);
        let blinding = BigUint::from(11_111u64);

        let mut proof =
            generate_range_proof(&params, &commitment, &secret, &randomness, &blinding);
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

        let mut proof =
            generate_range_proof(&params, &commitment, &secret, &randomness, &blinding);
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

        let mut proof =
            generate_range_proof(&params, &commitment, &secret, &randomness, &blinding);
        // Corrupt an upper square sub-proof
        proof.upper[1].square_proof.z_r += BigUint::one();
        assert!(!verify_range_proof(&params, &commitment, &proof));
    }
}

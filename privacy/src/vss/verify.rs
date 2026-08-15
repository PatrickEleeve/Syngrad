use num_bigint::BigUint;
use num_traits::ToPrimitive;

use crate::nizk::{verify_commitment_bundle, verify_commitment_bundle_with_context};
use crate::{ProofContext, PublicParams, VssBundle};

pub fn verify_bundle(params: &PublicParams, bundle: &VssBundle) -> bool {
    verify_bundle_with_context(params, bundle, &ProofContext::empty())
}

/// Verify a complete VSS bundle against `params`.
///
/// The verifier relies ONLY on public data: the commitment, the NIZK proofs,
/// and the CRT shares. `bundle.secret` is treated as the claimed value bound
/// into the Fiat-Shamir challenges (not as trusted witness material), and
/// `bundle.lifted_secret` is cross-checked against the share residues
/// (`shares[i].residue == lifted_secret mod primes[i]`), so tampering with
/// either metadata field is rejected. The verifier never needs the witness
/// fields `randomness` / `lift_factor` and callers MUST NOT reveal them.
pub fn verify_bundle_with_context(
    params: &PublicParams,
    bundle: &VssBundle,
    context: &ProofContext,
) -> bool {
    if params.validate_structure().is_err()
        || bundle.secret >= params.lift_prime.into()
        || bundle.lifted_secret >= params.p_min
    {
        return false;
    }
    let expected_secret_residue = match bundle.secret.to_u64() {
        Some(value) => value,
        None => return false,
    };
    if bundle.range_proof.claimed_value != bundle.secret
        || bundle.public_mod_proof.claimed_value != bundle.secret
        || bundle.public_mod_proof.shard_prime != params.lift_prime
        || bundle.public_mod_proof.shard_residue != expected_secret_residue
    {
        return false;
    }
    let proofs_ok = if *context == ProofContext::empty() {
        verify_commitment_bundle(
            params,
            &bundle.commitment,
            &bundle.range_proof,
            &bundle.public_mod_proof,
            &bundle.mod_proofs,
        )
    } else {
        verify_commitment_bundle_with_context(
            params,
            &bundle.commitment,
            &bundle.range_proof,
            &bundle.public_mod_proof,
            &bundle.mod_proofs,
            context,
        )
    };
    if !proofs_ok {
        return false;
    }

    if bundle.mod_proofs.len() != params.crt_primes.len()
        || bundle.shares.len() != params.crt_primes.len()
        || bundle.mod_proofs.len() != bundle.shares.len()
    {
        return false;
    }

    bundle
        .shares
        .iter()
        .zip(&bundle.mod_proofs)
        .enumerate()
        .all(|(index, (share, proof))| {
            proof.claimed_value == bundle.secret
                && share.shard_index == index
                && share.prime == params.crt_primes[index]
                && share.prime == proof.shard_prime
                && share.residue == proof.shard_residue
                // Cross-bind the claimed lifted secret to the share residues:
                // shares are derived as `lifted_secret mod prime_i`, so a
                // bundle whose `lifted_secret` metadata disagrees with its own
                // shares is inconsistent and must be rejected.
                && (&bundle.lifted_secret % BigUint::from(share.prime))
                    == BigUint::from(share.residue)
        })
}

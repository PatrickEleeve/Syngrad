use num_traits::ToPrimitive;

use crate::nizk::verify_commitment_bundle;
use crate::{PublicParams, VssBundle};

pub fn verify_bundle(params: &PublicParams, bundle: &VssBundle) -> bool {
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
    if !verify_commitment_bundle(
        params,
        &bundle.commitment,
        &bundle.range_proof,
        &bundle.public_mod_proof,
        &bundle.mod_proofs,
    ) {
        return false;
    }

    if bundle.mod_proofs.len() != bundle.shares.len() {
        return false;
    }

    bundle
        .shares
        .iter()
        .zip(&bundle.mod_proofs)
        .all(|(share, proof)| {
            proof.claimed_value == bundle.secret
                && share.prime == proof.shard_prime
                && share.residue == proof.shard_residue
        })
}

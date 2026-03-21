use crate::nizk::verify_commitment_bundle;
use crate::{PublicParams, VssBundle};

pub fn verify_bundle(params: &PublicParams, bundle: &VssBundle) -> bool {
    if !verify_commitment_bundle(
        params,
        &bundle.commitment,
        &bundle.range_proof,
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
            share.prime == proof.shard_prime && share.residue == proof.shard_residue
        })
}

use crate::{
    IntegerCommitment, ModProof, PublicParams, RangeProof, verify_mod_proof, verify_range_proof,
};

pub fn verify_commitment_bundle(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    range_proof: &RangeProof,
    mod_proofs: &[ModProof],
) -> bool {
    verify_range_proof(params, commitment, range_proof)
        && mod_proofs
            .iter()
            .all(|proof| verify_mod_proof(params, commitment, proof))
}

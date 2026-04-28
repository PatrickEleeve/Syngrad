use crate::{
    verify_mod_proof, verify_range_proof, IntegerCommitment, ModProof, PublicParams, RangeProof,
};

pub fn verify_commitment_bundle(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    range_proof: &RangeProof,
    public_mod_proof: &ModProof,
    mod_proofs: &[ModProof],
) -> bool {
    verify_range_proof(params, commitment, range_proof)
        && verify_mod_proof(params, commitment, public_mod_proof)
        && mod_proofs
            .iter()
            .all(|proof| verify_mod_proof(params, commitment, proof))
}

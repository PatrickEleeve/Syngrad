use crate::{
    IntegerCommitment, ModProof, ProofContext, PublicParams, RangeProof, verify_mod_proof,
    verify_mod_proof_with_context, verify_range_proof, verify_range_proof_with_context,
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

pub fn verify_commitment_bundle_with_context(
    params: &PublicParams,
    commitment: &IntegerCommitment,
    range_proof: &RangeProof,
    public_mod_proof: &ModProof,
    mod_proofs: &[ModProof],
    context: &ProofContext,
) -> bool {
    verify_range_proof_with_context(params, commitment, range_proof, context)
        && verify_mod_proof_with_context(params, commitment, public_mod_proof, context)
        && mod_proofs
            .iter()
            .all(|proof| verify_mod_proof_with_context(params, commitment, proof, context))
}

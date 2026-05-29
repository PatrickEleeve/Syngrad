#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod commitment;
#[cfg(feature = "std")]
pub mod dp;
pub mod nizk;
#[cfg(feature = "std")]
pub mod secure_agg;
#[cfg(feature = "std")]
pub mod vss;

pub use commitment::{IntegerCommitment, ParamError, PublicParams, commit_integer, verify_opening};
#[cfg(feature = "std")]
pub use commitment::{
    RsaModulus, generate_rsa_modulus, generate_safe_prime, is_safe_prime, select_generators,
};
#[cfg(feature = "std")]
pub use dp::{RdpAccountant, calibrate_gaussian_sigma, clip_scalar};
pub use nizk::{
    AuxiliaryCommitment, ModProof, ProofContext, RangeProof, SquareProof, generate_mod_proof,
    generate_mod_proof_with_context, generate_range_proof, generate_range_proof_with_context,
    try_generate_range_proof_with_context, verify_commitment_bundle,
    verify_commitment_bundle_with_context, verify_mod_proof, verify_mod_proof_with_context,
    verify_range_proof, verify_range_proof_with_context,
};
#[cfg(feature = "std")]
pub use secure_agg::{
    DEFAULT_MASK_BYTES, DealerInfo, DhKeypair, DroppedWorker, IdentityKeypair, KeyShare,
    SECRET_LEN, SecureAggError, SignedKeyShare, aggregate_masked_values, derive_pairwise_mask,
    derive_pairwise_mask_with_context, dropped_worker_residual, generate_dh_keypair,
    generate_identity_keypair, identity_public_key, mask_scalar, minimum_threshold,
    public_key_from_private, reconstruct_dropped_key, reconstruct_secret as reconstruct_key_secret,
    recover_aggregate, sign_key_shares, split_secret, sum_masked_values, verify_key_share,
};
#[cfg(feature = "std")]
pub use vss::{
    ReconstructionError, ShardShare, VssBundle, derive_shares, prove_secret,
    prove_secret_with_context, reconstruct_master_secret, reconstruct_secret, verify_bundle,
    verify_bundle_with_context,
};

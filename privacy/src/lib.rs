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
pub use commitment::{biguint_bytes, is_prime_u64, largest_demo_lift_prime};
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
    DEFAULT_MASK_BYTES, DEFAULT_MASK_MODULUS_BITS, DealerInfo, DealerInfoV2, DhKeypair,
    DroppedWorker, HolderInfoV2, IdentityKeypair, KEY_SHARE_DOMAIN_V2, KeyShare, KeyShareContextV2,
    SECRET_LEN, SecretKindV2, SecureAggError, SignedKeyShare, SignedKeyShareV2,
    aggregate_masked_values, center_lift, derive_pairwise_mask, derive_pairwise_mask_stream,
    derive_pairwise_mask_stream_seed, derive_pairwise_mask_with_context, dropped_worker_residual,
    dropped_worker_residual_mod, generate_dh_keypair, generate_identity_keypair,
    identity_public_key, key_share_transcript_v2, mask_bytes_for_modulus, mask_scalar,
    mask_scalar_mod, mask_vector_mod, minimum_threshold, public_key_from_private,
    reconstruct_dropped_key, reconstruct_secret as reconstruct_key_secret,
    reconstruct_threshold_secret_v2, recover_aggregate, recover_aggregate_mod, sign_key_share_v2,
    sign_key_shares, split_secret, stream_mask_at, sum_masked_values, sum_masked_values_mod,
    verify_key_share, verify_key_share_v2,
};
#[cfg(feature = "std")]
pub use vss::{
    ReconstructionError, ShardShare, VssBundle, VssError, derive_shares, prove_secret,
    prove_secret_with_context, reconstruct_master_secret, reconstruct_secret, verify_bundle,
    verify_bundle_with_context,
};

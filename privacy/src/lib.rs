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

pub use commitment::{commit_integer, verify_opening, IntegerCommitment, ParamError, PublicParams};
#[cfg(feature = "std")]
pub use commitment::{
    generate_rsa_modulus, generate_safe_prime, is_safe_prime, select_generators, RsaModulus,
};
#[cfg(feature = "std")]
pub use dp::{calibrate_gaussian_sigma, clip_scalar, RdpAccountant};
pub use nizk::{
    generate_mod_proof, generate_range_proof, verify_commitment_bundle, verify_mod_proof,
    verify_range_proof, AuxiliaryCommitment, ModProof, RangeProof, SquareProof,
};
#[cfg(feature = "std")]
pub use secure_agg::{
    aggregate_masked_values, derive_pairwise_mask, generate_dh_keypair, mask_scalar,
    minimum_threshold, public_key_from_private, sum_masked_values, DhKeypair, SecureAggError,
    DEFAULT_MASK_BYTES,
};
#[cfg(feature = "std")]
pub use vss::{
    derive_shares, prove_secret, reconstruct_master_secret, reconstruct_secret, verify_bundle,
    ReconstructionError, ShardShare, VssBundle,
};

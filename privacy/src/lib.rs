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

pub use commitment::{IntegerCommitment, PublicParams, commit_integer, verify_opening};
#[cfg(feature = "std")]
pub use dp::{RdpAccountant, calibrate_gaussian_sigma, clip_scalar};
pub use nizk::{
    AuxiliaryCommitment, ModProof, RangeProof, SquareProof, generate_mod_proof,
    generate_range_proof, verify_commitment_bundle, verify_mod_proof, verify_range_proof,
};
#[cfg(feature = "std")]
pub use secure_agg::{derive_pairwise_mask, mask_scalar, minimum_threshold};
#[cfg(feature = "std")]
pub use vss::{
    ReconstructionError, ShardShare, VssBundle, derive_shares, prove_secret, reconstruct_secret,
    verify_bundle,
};

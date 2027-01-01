#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

// The VSS integer-commitment, NIZK and CRT-sharing modules (`commitment`,
// `nizk`, `vss`) were removed with FL protocol 9 / runtime spec 44 (ADR 0055).
// Nothing in production verified them after spec 40 (ADR 0047), and the
// scalar they bound was worker-selected telemetry.

#[cfg(feature = "std")]
pub mod dp;
#[cfg(feature = "std")]
pub mod secure_agg;

#[cfg(feature = "std")]
pub use dp::{MAX_SUPPORTED_ALPHA, RdpAccountant, calibrate_gaussian_sigma, clip_scalar};
#[cfg(feature = "std")]
pub use secure_agg::{
    DEFAULT_MASK_BYTES, DEFAULT_MASK_MODULUS_BITS, DealerInfo, DealerInfoV2, DhKeypair,
    DroppedWorker, HolderInfoV2, IdentityKeypair, KEY_SHARE_DOMAIN_V2, KeyShare, KeyShareContextV2,
    MAX_MASK_STREAM_COUNT, SECRET_LEN, SecretKindV2, SecureAggError, SignedKeyShare,
    SignedKeyShareV2, aggregate_masked_values, center_lift, derive_pairwise_mask,
    derive_pairwise_mask_stream, derive_pairwise_mask_stream_seed,
    derive_pairwise_mask_with_context, dropped_worker_residual, dropped_worker_residual_mod,
    generate_dh_keypair, generate_identity_keypair, generate_random_seed, identity_public_key,
    key_share_transcript_v2, mask_bytes_for_modulus, mask_scalar, mask_scalar_mod, mask_vector_mod,
    minimum_threshold, public_key_from_private, reconstruct_dropped_key,
    reconstruct_secret as reconstruct_key_secret, reconstruct_threshold_secret_v2,
    recover_aggregate, recover_aggregate_mod, sign_key_share_v2, sign_key_shares, split_secret,
    stream_mask_at, sum_masked_values, sum_masked_values_mod, verify_key_share,
    verify_key_share_v2,
};
#[cfg(feature = "std")]
#[doc(hidden)]
pub use zeroize::Zeroizing;

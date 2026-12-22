mod identity;
mod identity_v2;
mod masking;
mod protocol;
mod recovery;
mod shamir;
mod threshold;

pub use identity::{
    DealerInfo, IdentityKeypair, SignedKeyShare, generate_identity_keypair, identity_public_key,
    sign_key_shares, verify_key_share,
};
pub use identity_v2::{
    DealerInfoV2, HolderInfoV2, KEY_SHARE_DOMAIN_V2, KeyShareContextV2, SecretKindV2,
    SignedKeyShareV2, key_share_transcript_v2, reconstruct_threshold_secret_v2, sign_key_share_v2,
    verify_key_share_v2,
};
pub use masking::{
    DEFAULT_MASK_BYTES, DEFAULT_MASK_MODULUS_BITS, DhKeypair, MAX_MASK_STREAM_COUNT,
    SecureAggError, center_lift, derive_pairwise_mask, derive_pairwise_mask_stream,
    derive_pairwise_mask_stream_seed, derive_pairwise_mask_with_context, generate_dh_keypair,
    generate_random_seed, mask_bytes_for_modulus, mask_scalar, mask_scalar_mod, mask_vector_mod,
    public_key_from_private, stream_mask_at,
};
pub use protocol::{aggregate_masked_values, sum_masked_values, sum_masked_values_mod};
pub use recovery::{
    DroppedWorker, dropped_worker_residual, dropped_worker_residual_mod, reconstruct_dropped_key,
    recover_aggregate, recover_aggregate_mod,
};
pub use shamir::{KeyShare, SECRET_LEN, reconstruct_secret, split_secret};
pub use threshold::minimum_threshold;

use std::collections::HashMap;
use std::fmt;

use hkdf::Hkdf;
use rand::TryRngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Legacy per-pairwise-mask width (bytes) for [`derive_pairwise_mask`]. Retained
/// for backward compatibility with callers that request a specific width.
pub const DEFAULT_MASK_BYTES: usize = 6;

/// Default secure-aggregation output-group width `k` (bits). Masks are drawn
/// uniformly over `Z_{2^k}` and combined with the value MODULO `2^k`, so a
/// single masked value is uniformly random over the whole group (Bonawitz et
/// al.). 64 bits comfortably covers the quantized value range plus the
/// `log2(n)` summation headroom for realistic worker counts.
pub const DEFAULT_MASK_MODULUS_BITS: u32 = 64;

/// Maximum number of coordinate masks generated in a single stream call
/// (512 MiB of `u64` masks) to prevent OOM aborts from untrusted length inputs.
pub const MAX_MASK_STREAM_COUNT: usize = 64_000_000;

/// Number of HKDF output bytes needed to cover a `k`-bit modulus (`ceil(k/8)`,
/// clamped to the 1..=8 range supported by the u64 mask carrier).
pub fn mask_bytes_for_modulus(mask_modulus_bits: u32) -> usize {
    (mask_modulus_bits.div_ceil(8).clamp(1, 8)) as usize
}

/// Bitmask covering the low `mask_modulus_bits` bits of a `u64`.
fn modulus_bitmask(mask_modulus_bits: u32) -> u64 {
    if mask_modulus_bits == 0 {
        0
    } else if mask_modulus_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << mask_modulus_bits) - 1
    }
}

/// Reduce a wrapping `u64` accumulator modulo `2^k` and lift it to a centered
/// signed value: residues in `[2^{k-1}, 2^k)` map to negatives. For `k == 64`
/// this is exactly the two's-complement reinterpretation of the accumulator.
pub fn center_lift(acc: u64, mask_modulus_bits: u32) -> i64 {
    // The mask carrier is a u64; output groups wider than 2^64 are not
    // representable. Clamp instead of silently returning a non-modular value.
    let mask_modulus_bits = mask_modulus_bits.min(64);
    if mask_modulus_bits >= 64 {
        return acc as i64;
    }
    // `mask_modulus_bits == 0` is degenerate: Z_{2^0} = Z_1 = {0}, so every
    // accumulator reduces to 0. Guard before `mask_modulus_bits - 1` below,
    // which would underflow and panic in debug builds.
    if mask_modulus_bits == 0 {
        return 0;
    }
    let modulus = 1u128 << mask_modulus_bits;
    let half = 1u128 << (mask_modulus_bits - 1);
    let reduced = u128::from(acc) & (modulus - 1);
    if reduced >= half {
        (reduced as i128 - modulus as i128) as i64
    } else {
        reduced as i64
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DhKeypair {
    pub private_key: [u8; 32],
    #[zeroize(skip)]
    pub public_key: [u8; 32],
}

impl fmt::Debug for DhKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DhKeypair")
            .field("private_key", &"[REDACTED]")
            .field("public_key", &self.public_key)
            .finish()
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SecureAggError {
    #[error("mask_bytes must be between 1 and 8")]
    InvalidMaskBytes,
    #[error("participant pair must contain two distinct non-empty worker ids")]
    InvalidParticipantPair,
    #[error("missing private key for worker {0}")]
    MissingPrivateKey(String),
    #[error("missing public key for peer {0}")]
    MissingPeerKey(String),
    #[error("peer X25519 public key is invalid (zero or non-canonical low-order point)")]
    InvalidPeerPublicKey,
    #[error("private key does not match public key for worker {0}")]
    KeyMismatch(String),
    #[error("insufficient active participants: got {active}, need at least {required}")]
    InsufficientParticipants { active: usize, required: usize },
    #[error("masked value overflowed signed 64-bit range")]
    MaskOverflow,
    #[error("coordinate index overflowed u64 range")]
    IndexOverflow,
    #[error("mask stream count {got} exceeds maximum allowed {max}")]
    MaskStreamTooLarge { got: usize, max: usize },
    #[error("threshold must be at least 1")]
    InvalidThreshold,
    #[error("insufficient key shares: got {got}, need at least {required}")]
    InsufficientShares { got: usize, required: usize },
    #[error("holder id must be non-zero")]
    InvalidHolderId,
    #[error("duplicate holder id {0}")]
    DuplicateHolderId(u8),
    #[error("inconsistent share from holder {0} does not lie on reconstructed polynomial")]
    InconsistentShare(u8),
    #[error("operating system RNG is unavailable")]
    RngUnavailable,
    #[error("invalid ed25519 verifying key for worker {0}")]
    InvalidVerifyingKey(String),
    #[error("invalid ed25519 signature on share from holder {0}")]
    InvalidShareSignature(u8),
    #[error("reconstructed key does not match registered public key for worker {0}")]
    ReconstructionMismatch(String),
    #[error("no surviving holders submitted shares for dropped worker {0}")]
    NoSharesForDropped(String),
    #[error("inconsistent participant set: {0}")]
    InvalidParticipantSet(&'static str),
}

/// Fill a 32-byte seed from the operating-system RNG, failing closed on error.
pub fn generate_random_seed() -> Result<[u8; 32], SecureAggError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| SecureAggError::RngUnavailable)?;
    Ok(*seed)
}

/// Validate a peer X25519 public key before using it in a Diffie-Hellman.
///
/// x25519-dalek does not validate incoming public keys: a low-order (or
/// all-zero) u-coordinate silently produces a zero shared secret, which would
/// let a malicious peer force a known mask onto a victim. This rejects:
///   - the all-zero 32-byte encoding,
///   - non-canonical encodings: the 255th bit set, or the 255-bit
///     little-endian u-coordinate `>= 2^255 - 19`.
///
/// The remaining low-order u-coordinates (e.g. `u = 1`) are caught after the
/// DH by checking the shared secret is non-zero in [`derive_pairwise_mask`] &
/// co. (a cofactor-cleared scalar times any low-order point is the identity,
/// i.e. an all-zero shared secret).
fn is_valid_peer_public_key(peer_public_key: &[u8; 32]) -> bool {
    if peer_public_key.iter().all(|&b| b == 0) {
        return false;
    }
    // Canonical X25519 u-coordinate: bit 255 is always 0 (u < 2^255).
    if peer_public_key[31] & 0x80 != 0 {
        return false;
    }
    // u must be < p = 2^255 - 19. Little-endian bytes of p:
    // [0xed, 0xff, ..., 0xff, 0x7f].
    const P_LE: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, //
    ];
    let mut u = *peer_public_key;
    u[31] &= 0x7f; // the top bit is not part of the u-coordinate
    for i in (0..32).rev() {
        if u[i] < P_LE[i] {
            return true;
        }
        if u[i] > P_LE[i] {
            return false;
        }
    }
    // u == p, i.e. not < p: non-canonical.
    false
}

pub fn generate_dh_keypair() -> Result<DhKeypair, SecureAggError> {
    let private_key = Zeroizing::new(generate_random_seed()?);
    let public_key = public_key_from_private(&private_key);
    Ok(DhKeypair {
        private_key: *private_key,
        public_key,
    })
}

pub fn public_key_from_private(private_key: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private_key);
    PublicKey::from(&secret).to_bytes()
}

pub fn derive_pairwise_mask(
    private_key: &[u8; 32],
    peer_public_key: &[u8; 32],
    round: u64,
    mask_bytes: usize,
) -> Result<u64, SecureAggError> {
    if !(1..=8).contains(&mask_bytes) {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    if !is_valid_peer_public_key(peer_public_key) {
        return Err(SecureAggError::InvalidPeerPublicKey);
    }

    let secret = StaticSecret::from(*private_key);
    let peer = PublicKey::from(*peer_public_key);
    let shared_secret = secret.diffie_hellman(&peer);
    // Reject low-order points (u = 1, ...): a cofactor-cleared scalar times a
    // low-order point is the identity, i.e. an all-zero shared secret that an
    // attacker could force a known mask from.
    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(SecureAggError::InvalidPeerPublicKey);
    }

    expand_mask(shared_secret.as_bytes(), round, mask_bytes, &[])
}

pub fn derive_pairwise_mask_with_context(
    private_key: &[u8; 32],
    own_worker_id: &str,
    own_public_key: &[u8; 32],
    peer_worker_id: &str,
    peer_public_key: &[u8; 32],
    round: u64,
    mask_bytes: usize,
) -> Result<u64, SecureAggError> {
    if !(1..=8).contains(&mask_bytes) {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    if own_worker_id.is_empty() || peer_worker_id.is_empty() || own_worker_id == peer_worker_id {
        return Err(SecureAggError::InvalidParticipantPair);
    }
    if public_key_from_private(private_key) != *own_public_key {
        return Err(SecureAggError::KeyMismatch(own_worker_id.to_string()));
    }
    if !is_valid_peer_public_key(peer_public_key) {
        return Err(SecureAggError::InvalidPeerPublicKey);
    }

    let secret = StaticSecret::from(*private_key);
    let peer = PublicKey::from(*peer_public_key);
    let shared_secret = secret.diffie_hellman(&peer);
    // Reject low-order points (see [`derive_pairwise_mask`]).
    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(SecureAggError::InvalidPeerPublicKey);
    }
    let transcript = pair_context_transcript(
        own_worker_id,
        own_public_key,
        peer_worker_id,
        peer_public_key,
    );
    expand_mask(shared_secret.as_bytes(), round, mask_bytes, &transcript)
}

/// Mask `value` against every peer using the default `2^64` output group.
pub fn mask_scalar(
    value: i64,
    worker_id: &str,
    private_key: &[u8; 32],
    own_public_key: &[u8; 32],
    peer_keys: &HashMap<String, [u8; 32]>,
    round: u64,
) -> Result<i64, SecureAggError> {
    mask_scalar_mod(
        value,
        worker_id,
        private_key,
        own_public_key,
        peer_keys,
        round,
        DEFAULT_MASK_MODULUS_BITS,
    )
}

/// Mask `value` against every peer over the output group `Z_{2^mask_modulus_bits}`.
///
/// Each pairwise mask is a full `mask_modulus_bits`-wide value and is added
/// (when `own_id < peer_id`) or subtracted MODULO `2^k` using wrapping
/// arithmetic, so the returned (centered) masked value is uniformly random over
/// the group regardless of `value`. Pairwise masks cancel mod `2^k` when all
/// participants' masked values are summed.
pub fn mask_scalar_mod(
    value: i64,
    worker_id: &str,
    private_key: &[u8; 32],
    own_public_key: &[u8; 32],
    peer_keys: &HashMap<String, [u8; 32]>,
    round: u64,
    mask_modulus_bits: u32,
) -> Result<i64, SecureAggError> {
    if mask_modulus_bits == 0 || mask_modulus_bits > 64 {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    let mask_bytes = mask_bytes_for_modulus(mask_modulus_bits);
    // Work in the wrapping group Z_{2^64}; reduce/center to k bits at the end.
    let mut acc = value as u64;

    for (peer_id, peer_public_key) in peer_keys {
        let mask = derive_pairwise_mask_with_context(
            private_key,
            worker_id,
            own_public_key,
            peer_id,
            peer_public_key,
            round,
            mask_bytes,
        )?;
        if worker_id < peer_id.as_str() {
            acc = acc.wrapping_add(mask);
        } else {
            acc = acc.wrapping_sub(mask);
        }
    }

    Ok(center_lift(acc, mask_modulus_bits))
}

// ---------------------------------------------------------------------------
// Vector masking (V2): a per-coordinate mask STREAM keyed to the global
// coordinate index, so chunk boundaries do not affect which mask lands on which
// coordinate. Each pairwise (round) derives a 32-byte HKDF stream seed once, and
// coordinate `i`'s mask is trunc_k(SHA256("...coord" || seed || u64_be(i))).
// ---------------------------------------------------------------------------

/// Derive the 32-byte pairwise mask-stream seed for a `(pair, round)`, from
/// which per-coordinate masks are expanded. Validates the pair and that the
/// private key matches `own_public_key`.
pub fn derive_pairwise_mask_stream_seed(
    private_key: &[u8; 32],
    own_worker_id: &str,
    own_public_key: &[u8; 32],
    peer_worker_id: &str,
    peer_public_key: &[u8; 32],
    round: u64,
) -> Result<[u8; 32], SecureAggError> {
    if own_worker_id.is_empty() || peer_worker_id.is_empty() || own_worker_id == peer_worker_id {
        return Err(SecureAggError::InvalidParticipantPair);
    }
    if public_key_from_private(private_key) != *own_public_key {
        return Err(SecureAggError::KeyMismatch(own_worker_id.to_string()));
    }
    if !is_valid_peer_public_key(peer_public_key) {
        return Err(SecureAggError::InvalidPeerPublicKey);
    }
    let secret = StaticSecret::from(*private_key);
    let peer = PublicKey::from(*peer_public_key);
    let shared_secret = secret.diffie_hellman(&peer);
    // Reject low-order points (see [`derive_pairwise_mask`]).
    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(SecureAggError::InvalidPeerPublicKey);
    }
    let transcript = pair_context_transcript(
        own_worker_id,
        own_public_key,
        peer_worker_id,
        peer_public_key,
    );
    let hkdf = Hkdf::<Sha256>::new(
        Some(b"flchain-secure-agg-mask-v1"),
        shared_secret.as_bytes(),
    );
    let mut info = b"flchain-mask-stream-v1".to_vec();
    put_part(&mut info, &round.to_be_bytes());
    put_part(&mut info, &transcript);
    let mut seed = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, seed.as_mut())
        .map_err(|_| SecureAggError::InvalidMaskBytes)?;
    Ok(*seed)
}

/// Expand the coordinate `index`'s `mask_bytes`-wide mask from a stream seed.
/// Rejects `mask_bytes` outside `1..=8` instead of clamping silently.
pub fn stream_mask_at(
    seed: &[u8; 32],
    index: u64,
    mask_bytes: usize,
) -> Result<u64, SecureAggError> {
    if !(1..=8).contains(&mask_bytes) {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"flchain-mask-stream-coord-v1");
    hasher.update(seed);
    hasher.update(index.to_be_bytes());
    let digest = hasher.finalize();
    let mut truncated = [0u8; 8];
    truncated[(8 - mask_bytes)..].copy_from_slice(&digest[..mask_bytes]);
    Ok(u64::from_be_bytes(truncated))
}

/// Derive `count` consecutive pairwise masks starting at global coordinate
/// `start_index` for a `(pair, round)`.
#[allow(clippy::too_many_arguments)]
pub fn derive_pairwise_mask_stream(
    private_key: &[u8; 32],
    own_worker_id: &str,
    own_public_key: &[u8; 32],
    peer_worker_id: &str,
    peer_public_key: &[u8; 32],
    round: u64,
    start_index: u64,
    count: usize,
    mask_modulus_bits: u32,
) -> Result<Vec<u64>, SecureAggError> {
    if mask_modulus_bits == 0 || mask_modulus_bits > 64 {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    if count > MAX_MASK_STREAM_COUNT {
        return Err(SecureAggError::MaskStreamTooLarge {
            got: count,
            max: MAX_MASK_STREAM_COUNT,
        });
    }
    if let Some(last_offset) = count.checked_sub(1) {
        let last_offset_u64 =
            u64::try_from(last_offset).map_err(|_| SecureAggError::IndexOverflow)?;
        start_index
            .checked_add(last_offset_u64)
            .ok_or(SecureAggError::IndexOverflow)?;
    }
    let mask_bytes = mask_bytes_for_modulus(mask_modulus_bits);
    let bitmask = modulus_bitmask(mask_modulus_bits);
    let seed = Zeroizing::new(derive_pairwise_mask_stream_seed(
        private_key,
        own_worker_id,
        own_public_key,
        peer_worker_id,
        peer_public_key,
        round,
    )?);
    let mut masks = Vec::with_capacity(count);
    for i in 0..count {
        let idx = start_index
            .checked_add(i as u64)
            .ok_or(SecureAggError::IndexOverflow)?;
        masks.push(stream_mask_at(&seed, idx, mask_bytes)? & bitmask);
    }
    Ok(masks)
}

/// Mask a vector of quantized coordinate `values` against every peer over the
/// output group `Z_{2^mask_modulus_bits}`. Coordinate `i`'s masks use global
/// index `start_index + i`, and are added (`own_id < peer_id`) or subtracted mod
/// `2^k`, so the pairwise masks cancel when all participants' masked vectors are
/// summed coordinate-wise.
#[allow(clippy::too_many_arguments)]
pub fn mask_vector_mod(
    values: &[i64],
    worker_id: &str,
    private_key: &[u8; 32],
    own_public_key: &[u8; 32],
    peer_keys: &HashMap<String, [u8; 32]>,
    round: u64,
    start_index: u64,
    mask_modulus_bits: u32,
) -> Result<Vec<i64>, SecureAggError> {
    if mask_modulus_bits == 0 || mask_modulus_bits > 64 {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    if values.len() > MAX_MASK_STREAM_COUNT {
        return Err(SecureAggError::MaskStreamTooLarge {
            got: values.len(),
            max: MAX_MASK_STREAM_COUNT,
        });
    }
    if let Some(last_offset) = values.len().checked_sub(1) {
        let last_offset_u64 =
            u64::try_from(last_offset).map_err(|_| SecureAggError::IndexOverflow)?;
        start_index
            .checked_add(last_offset_u64)
            .ok_or(SecureAggError::IndexOverflow)?;
    }
    let mask_bytes = mask_bytes_for_modulus(mask_modulus_bits);
    let bitmask = modulus_bitmask(mask_modulus_bits);
    let mut acc: Vec<u64> = values.iter().map(|&v| v as u64).collect();

    for (peer_id, peer_public_key) in peer_keys {
        let seed = Zeroizing::new(derive_pairwise_mask_stream_seed(
            private_key,
            worker_id,
            own_public_key,
            peer_id,
            peer_public_key,
            round,
        )?);
        let add = worker_id < peer_id.as_str();
        for (i, slot) in acc.iter_mut().enumerate() {
            let idx = start_index
                .checked_add(i as u64)
                .ok_or(SecureAggError::IndexOverflow)?;
            let mask = stream_mask_at(&seed, idx, mask_bytes)? & bitmask;
            *slot = if add {
                slot.wrapping_add(mask)
            } else {
                slot.wrapping_sub(mask)
            };
        }
    }

    Ok(acc
        .iter()
        .map(|&a| center_lift(a, mask_modulus_bits))
        .collect())
}

fn expand_mask(
    shared_secret: &[u8; 32],
    round: u64,
    mask_bytes: usize,
    context: &[u8],
) -> Result<u64, SecureAggError> {
    if !(1..=8).contains(&mask_bytes) {
        return Err(SecureAggError::InvalidMaskBytes);
    }
    let hkdf = Hkdf::<Sha256>::new(Some(b"flchain-secure-agg-mask-v1"), shared_secret);
    let mut info = b"flchain-mask-v2".to_vec();
    put_part(&mut info, &round.to_be_bytes());
    put_part(&mut info, &(mask_bytes as u64).to_be_bytes());
    put_part(&mut info, context);
    let mut truncated = Zeroizing::new([0u8; 8]);
    let mut derived = Zeroizing::new([0u8; 8]);
    hkdf.expand(&info, &mut derived[..mask_bytes])
        .map_err(|_| SecureAggError::InvalidMaskBytes)?;
    truncated[(8 - mask_bytes)..].copy_from_slice(&derived[..mask_bytes]);

    Ok(u64::from_be_bytes(*truncated))
}

fn pair_context_transcript(
    own_worker_id: &str,
    own_public_key: &[u8; 32],
    peer_worker_id: &str,
    peer_public_key: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    if own_worker_id < peer_worker_id {
        put_part(&mut out, own_worker_id.as_bytes());
        put_part(&mut out, own_public_key);
        put_part(&mut out, peer_worker_id.as_bytes());
        put_part(&mut out, peer_public_key);
    } else {
        put_part(&mut out, peer_worker_id.as_bytes());
        put_part(&mut out, peer_public_key);
        put_part(&mut out, own_worker_id.as_bytes());
        put_part(&mut out, own_public_key);
    }
    out
}

fn put_part(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&(part.len() as u64).to_be_bytes());
    out.extend_from_slice(part);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn dh_keypair_redacts_debug_and_zeroizes() {
        assert_zeroize_on_drop::<DhKeypair>();
        let mut kp = DhKeypair {
            private_key: [0xAB; 32],
            public_key: [0xCD; 32],
        };
        let debug_str = format!("{kp:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("171")); // 0xAB == 171
        kp.zeroize();
        assert_eq!(kp.private_key, [0u8; 32]);
        assert_eq!(kp.public_key, [0xCD; 32]);
    }

    #[test]
    fn stream_mask_at_rejects_invalid_mask_bytes() {
        let seed = [0x11u8; 32];
        assert_eq!(
            stream_mask_at(&seed, 0, 0),
            Err(SecureAggError::InvalidMaskBytes)
        );
        assert_eq!(
            stream_mask_at(&seed, 0, 9),
            Err(SecureAggError::InvalidMaskBytes)
        );
        assert!(stream_mask_at(&seed, 0, 1).is_ok());
        assert!(stream_mask_at(&seed, 0, 8).is_ok());
    }

    #[test]
    fn mask_stream_rejects_overflow_and_excessive_count() {
        let alice = generate_dh_keypair().expect("os rng");
        let bob = generate_dh_keypair().expect("os rng");

        assert_eq!(
            derive_pairwise_mask_stream(
                &alice.private_key,
                "alice",
                &alice.public_key,
                "bob",
                &bob.public_key,
                1,
                u64::MAX,
                2,
                64,
            ),
            Err(SecureAggError::IndexOverflow)
        );

        assert_eq!(
            derive_pairwise_mask_stream(
                &alice.private_key,
                "alice",
                &alice.public_key,
                "bob",
                &bob.public_key,
                1,
                0,
                MAX_MASK_STREAM_COUNT + 1,
                64,
            ),
            Err(SecureAggError::MaskStreamTooLarge {
                got: MAX_MASK_STREAM_COUNT + 1,
                max: MAX_MASK_STREAM_COUNT,
            })
        );

        // Exact boundary u64::MAX with count == 1 is valid.
        let single = derive_pairwise_mask_stream(
            &alice.private_key,
            "alice",
            &alice.public_key,
            "bob",
            &bob.public_key,
            1,
            u64::MAX,
            1,
            64,
        )
        .unwrap();
        assert_eq!(single.len(), 1);

        let mut peers = HashMap::new();
        peers.insert("bob".to_string(), bob.public_key);
        assert_eq!(
            mask_vector_mod(
                &[1, 2],
                "alice",
                &alice.private_key,
                &alice.public_key,
                &peers,
                1,
                u64::MAX,
                64,
            ),
            Err(SecureAggError::IndexOverflow)
        );
    }

    #[test]
    fn mask_stream_clears_high_bits_for_non_byte_aligned_modulus() {
        let alice = generate_dh_keypair().expect("os rng");
        let bob = generate_dh_keypair().expect("os rng");

        for bits in [1u32, 7, 12, 19, 33, 53] {
            let masks = derive_pairwise_mask_stream(
                &alice.private_key,
                "alice",
                &alice.public_key,
                "bob",
                &bob.public_key,
                7,
                0,
                64,
                bits,
            )
            .unwrap();
            let bound = 1u64 << bits;
            assert!(
                masks.iter().all(|&m| m < bound),
                "bits={bits}: mask exceeded 2^{bits}"
            );
        }
    }
}

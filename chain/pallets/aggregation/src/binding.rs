//! V2.1 vector-binding primitives (M3): byte-for-byte Rust twins of the
//! off-chain construction in `fl/flchain_fl/sketch.py`.
//!
//! Locked byte-level spec (any change requires a version bump of the
//! quantization scheme AND new golden vectors — see
//! `fl/tests/vectors/v21_golden.json` and docs/V2_DESIGN.md):
//!
//! * **Coordinate leaf payload** (one leaf per coordinate of the FULL update
//!   vector, index 0..vector_len-1):
//!   `index(u64 BE, 8B) ‖ value(i128 two's-complement BE, 16B) ‖
//!    salt_len(u32 BE, 4B) ‖ salt`
//! * **Merkle tree** (SHA-256):
//!   leaf  = `sha256(0x00 ‖ payload_len(u64 BE, 8B) ‖ payload)`
//!   node  = `sha256(0x01 ‖ left ‖ right)`; an odd node is paired with
//!   itself; the empty tree root is `sha256("flchain-v2-empty-merkle")`.
//!   Path verification walks the leaf index's parity upward
//!   (`even → H(cur ‖ sib)`, `odd → H(sib ‖ cur)`, `index /= 2`).
//!   A proof is only canonical for the tree over exactly `vector_len`
//!   leaves: `index < vector_len`, exactly `merkle_proof_depth(vector_len)`
//!   siblings, and a self-paired odd node's sibling equals itself.
//! * **Opening seed**:
//!   `sha256("flchain-v2.1-opening-seed" ‖ round_seed(32) ‖ round_ctx_hash(32))`
//!   where `round_ctx_hash = RoundContext::hash()` of the ROUND'S OWN shard
//!   (`round_context(task_id, shard_index)`, spec 21) — NOT `shard_id = 0`.
//!   Each shard round selects its own opening coordinates; deriving with a
//!   hardcoded shard 0 makes every shard-N opening fail verification.
//! * **Signed coordinates** (identical to the off-chain V2 derivation):
//!   `digest_k = sha256("flchain-v2-sketch-coordinate" ‖ seed ‖ k(u64 BE))`,
//!   `index = u64::from_be(digest_k[0..8]) % vector_len`, duplicates skipped,
//!   `sign = +1 if digest_k[8] & 1 == 0 else -1`,
//!   until `min(count, vector_len)` distinct indices are selected.
//! * **Sketch domain**: contributions and their sum live in Z_2^128 in
//!   two's-complement representation (`i128` with explicit `wrapping_add` /
//!   `wrapping_neg`). Contribution entry = `sign * value` at each derived
//!   coordinate, in derivation order.
//! * **Aggregate sketch hash**:
//!   `sha256("flchain-v2-aggregate-sketch-v1" ‖ sum_i(i128 BE, 16B)...)` —
//!   unchanged from the off-chain V2 aggregator.

use sp_io::hashing::sha2_256;
use sp_std::vec::Vec;

/// Domain prefix of the V2.1 opening-coordinate seed. Python twin:
/// `flchain_fl.sketch.OPENING_SEED_DOMAIN`.
pub const OPENING_SEED_DOMAIN: &[u8] = b"flchain-v2.1-opening-seed";
/// Domain prefix of the signed-coordinate derivation (shared with V2.0
/// off-chain sketching).
pub const COORDINATE_DOMAIN: &[u8] = b"flchain-v2-sketch-coordinate";
/// Domain prefix of the aggregate-sketch hash (shared with V2.0 off-chain
/// aggregation).
pub const AGGREGATE_SKETCH_DOMAIN: &[u8] = b"flchain-v2-aggregate-sketch-v1";

/// A derived opening coordinate: vector index plus ±1 sign.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SignedCoordinate {
    pub index: u64,
    /// `true` = +1, `false` = -1.
    pub positive: bool,
}

/// V2.1 opening seed: binds the finalized round seed to the round-attempt
/// domain (`RoundContext::hash` with `shard_id = 0`).
pub fn derive_opening_seed(round_seed: &[u8; 32], round_ctx_hash: &[u8; 32]) -> [u8; 32] {
    let mut preimage =
        Vec::with_capacity(OPENING_SEED_DOMAIN.len() + round_seed.len() + round_ctx_hash.len());
    preimage.extend_from_slice(OPENING_SEED_DOMAIN);
    preimage.extend_from_slice(round_seed);
    preimage.extend_from_slice(round_ctx_hash);
    sha2_256(&preimage)
}

/// Derive `min(count, vector_len)` distinct signed coordinates from `seed`.
///
/// Returns `None` only if the (astronomically unlikely) bounded rejection
/// loop fails to find enough distinct indices; the bound keeps on-chain
/// execution finite where the Python twin loops unboundedly.
pub fn derive_signed_coordinates(
    seed: &[u8; 32],
    vector_len: u64,
    count: u32,
) -> Option<Vec<SignedCoordinate>> {
    if vector_len == 0 || count == 0 {
        return None;
    }
    let target = (count as u64).min(vector_len) as usize;
    let max_iterations = (target as u64).saturating_mul(64).saturating_add(64);
    let mut selected: Vec<SignedCoordinate> = Vec::with_capacity(target);
    let mut counter: u64 = 0;
    while selected.len() < target && counter < max_iterations {
        let mut preimage = Vec::with_capacity(COORDINATE_DOMAIN.len() + 32 + 8);
        preimage.extend_from_slice(COORDINATE_DOMAIN);
        preimage.extend_from_slice(seed);
        preimage.extend_from_slice(&counter.to_be_bytes());
        let digest = sha2_256(&preimage);
        counter += 1;
        let mut index_bytes = [0u8; 8];
        index_bytes.copy_from_slice(&digest[0..8]);
        let index = u64::from_be_bytes(index_bytes) % vector_len;
        if selected.iter().any(|coord| coord.index == index) {
            continue;
        }
        selected.push(SignedCoordinate {
            index,
            positive: digest[8] & 1 == 0,
        });
    }
    (selected.len() == target).then_some(selected)
}

/// Coordinate leaf payload:
/// `index(8B BE) ‖ value(i128 16B BE) ‖ salt_len(4B BE) ‖ salt`.
pub fn coordinate_leaf_payload(index: u64, value: i128, salt: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + 16 + 4 + salt.len());
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&value.to_be_bytes());
    payload.extend_from_slice(&(salt.len() as u32).to_be_bytes());
    payload.extend_from_slice(salt);
    payload
}

/// Merkle leaf hash: `sha256(0x00 ‖ payload_len(8B BE) ‖ payload)`.
pub fn hash_leaf(payload: &[u8]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(1 + 8 + payload.len());
    preimage.push(0x00);
    preimage.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    preimage.extend_from_slice(payload);
    sha2_256(&preimage)
}

/// Merkle node hash: `sha256(0x01 ‖ left ‖ right)`.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(65);
    preimage.push(0x01);
    preimage.extend_from_slice(left);
    preimage.extend_from_slice(right);
    sha2_256(&preimage)
}

/// Number of siblings in a canonical proof for a tree of `leaf_count`
/// leaves: `ceil(log2(leaf_count))` (0 for a single leaf).
pub fn merkle_proof_depth(leaf_count: u64) -> u32 {
    if leaf_count <= 1 {
        0
    } else {
        u64::BITS - (leaf_count - 1).leading_zeros()
    }
}

/// Verify a coordinate opening against a salted coordinate Merkle root over
/// exactly `vector_len` leaves. The proof length, the in-range index and the
/// odd-node rule pin every opening of `index` to the single leaf position of
/// the canonical tree, so a worker-built tree cannot embed alternative leaves
/// for one index at different depths.
pub fn verify_coordinate_opening(
    root: &[u8; 32],
    vector_len: u64,
    index: u64,
    value: i128,
    salt: &[u8],
    siblings: &[[u8; 32]],
) -> bool {
    if salt.is_empty() || index >= vector_len {
        return false;
    }
    if siblings.len() as u64 != merkle_proof_depth(vector_len) as u64 {
        return false;
    }
    let mut current = hash_leaf(&coordinate_leaf_payload(index, value, salt));
    let mut position = index;
    let mut width = vector_len;
    for sibling in siblings {
        current = if position.is_multiple_of(2) {
            if position + 1 == width && sibling != &current {
                return false;
            }
            hash_node(&current, sibling)
        } else {
            hash_node(sibling, &current)
        };
        position /= 2;
        width = width.div_ceil(2);
    }
    &current == root
}

/// Canonical hash of an aggregate sketch vector (fixed i128 domain):
/// `sha256(domain ‖ each value as 16-byte BE two's complement)`.
pub fn aggregate_sketch_hash(values: &[i128]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(AGGREGATE_SKETCH_DOMAIN.len() + values.len() * 16);
    preimage.extend_from_slice(AGGREGATE_SKETCH_DOMAIN);
    for value in values {
        preimage.extend_from_slice(&value.to_be_bytes());
    }
    sha2_256(&preimage)
}

/// Elementwise sum of sketch contributions in Z_2^128 (explicit wrapping).
/// Returns `None` on length mismatch.
pub fn sum_sketches(total: &mut Vec<i128>, contribution: &[i128]) -> Option<()> {
    if total.is_empty() {
        total.extend_from_slice(contribution);
        return Some(());
    }
    if total.len() != contribution.len() {
        return None;
    }
    for (slot, value) in total.iter_mut().zip(contribution.iter()) {
        *slot = slot.wrapping_add(*value);
    }
    Some(())
}

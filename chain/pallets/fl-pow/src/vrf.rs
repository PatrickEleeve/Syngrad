use codec::{Decode, Encode};
use sp_core::crypto::VrfPublic;
use sp_core::sr25519::{
    Public,
    vrf::{VrfInput, VrfPreOutput, VrfProof, VrfSignature, VrfTranscript},
};
use sp_runtime::Perbill;

use crate::{VrfOutput, VrfOutputData};

const VRF_TRANSCRIPT_LABEL: &[u8] = b"FLCHAIN-AUDIT-VRF-V1";
const VRF_OUTPUT_CONTEXT: &[u8] = b"FLCHAIN-AUDIT-SCORE-V1";

/// Derive the audit score from verified VRF output bytes.
pub fn evaluate(output: &VrfOutput) -> Perbill {
    // Defensive, non-panicking conversion: copy up to the first 8 bytes into a
    // fixed buffer rather than slicing-and-unwrapping, so a future change to the
    // VRF output width can never panic on-chain.
    let mut buf = [0u8; 8];
    let n = output.len().min(8);
    buf[..n].copy_from_slice(&output[..n]);
    let sample = u64::from_be_bytes(buf);
    Perbill::from_rational(sample, u64::MAX)
}

/// Construct the deterministic VRF transcript from commitment context fields.
pub fn construct_vrf_input(
    task_id: u64,
    epoch: u32,
    shard_index: u16,
    block_hash: &[u8; 32],
) -> VrfInput {
    let task_id_bytes = task_id.to_le_bytes();
    let epoch_bytes = epoch.to_le_bytes();
    let shard_index_bytes = shard_index.to_le_bytes();

    VrfTranscript::new(
        VRF_TRANSCRIPT_LABEL,
        &[
            (b"task_id", &task_id_bytes),
            (b"epoch", &epoch_bytes),
            (b"shard_index", &shard_index_bytes),
            (b"block_hash", block_hash),
        ],
    )
}

fn decode_signature(vrf_data: &VrfOutputData) -> Option<VrfSignature> {
    let pre_output = VrfPreOutput::decode(&mut &vrf_data.pre_output[..]).ok()?;
    let proof = VrfProof::decode(&mut &vrf_data.proof[..]).ok()?;
    Some(VrfSignature { pre_output, proof })
}

/// Verify a worker-submitted sr25519 VRF proof against the commitment context.
///
/// The `block_hash` here is the SUBMISSION context hash derived from the
/// including block's parent hash and number (see `lib.rs::submit_commitment`).
/// It is intentionally NOT relaxed to "current or a few previous blocks":
/// accepting a stale context would let a worker grind a small set of audit
/// scores, so a mismatch must fail closed. The worker is expected to sign
/// against the just-finalized parent and retry with the new context if its
/// transaction lands in a later block (MED-4).
pub fn verify_vrf_proof(
    vrf_data: &VrfOutputData,
    vrf_public_key: &[u8; 32],
    task_id: u64,
    epoch: u32,
    shard_index: u16,
    block_hash: &[u8; 32],
) -> bool {
    let input = construct_vrf_input(task_id, epoch, shard_index, block_hash);
    let sign_data = input.clone().into_sign_data();
    let public = Public::from_raw(*vrf_public_key);
    let signature = match decode_signature(vrf_data) {
        Some(signature) => signature,
        None => return false,
    };

    public.vrf_verify(&sign_data, &signature)
}

/// Derive the final 32-byte audit randomness from a verified sr25519 VRF proof.
pub fn derive_vrf_output(
    vrf_data: &VrfOutputData,
    vrf_public_key: &[u8; 32],
    task_id: u64,
    epoch: u32,
    shard_index: u16,
    block_hash: &[u8; 32],
) -> Option<VrfOutput> {
    let input = construct_vrf_input(task_id, epoch, shard_index, block_hash);
    let sign_data = input.clone().into_sign_data();
    let public = Public::from_raw(*vrf_public_key);
    let signature = decode_signature(vrf_data)?;

    if !public.vrf_verify(&sign_data, &signature) {
        return None;
    }

    public
        .make_bytes::<32>(VRF_OUTPUT_CONTEXT, &input, &signature.pre_output)
        .ok()
}

pub fn encode_vrf_proof(signature: &VrfSignature) -> VrfOutputData {
    VrfOutputData {
        pre_output: signature
            .pre_output
            .encode()
            .try_into()
            .expect("sr25519 vrf pre-output is always 32 bytes"),
        proof: signature
            .proof
            .encode()
            .try_into()
            .expect("sr25519 vrf proof is always 64 bytes"),
    }
}

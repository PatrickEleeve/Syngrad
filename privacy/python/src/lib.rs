extern crate flchain_privacy as privacy_crate;

use codec::{Decode, Encode};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use sp_core::Pair;
use sp_core::crypto::{VrfPublic, VrfSecret};
use sp_core::sr25519::{
    self, Public,
    vrf::{VrfInput, VrfPreOutput, VrfProof, VrfSignature},
};

use std::collections::HashMap;

use privacy_crate::{
    DealerInfo, DealerInfoV2, DroppedWorker, HolderInfoV2, KeyShare, KeyShareContextV2,
    MAX_MASK_STREAM_COUNT, RdpAccountant, SecretKindV2, SecureAggError, SignedKeyShare,
    SignedKeyShareV2, Zeroizing, derive_pairwise_mask, derive_pairwise_mask_stream,
    derive_pairwise_mask_with_context, generate_dh_keypair, generate_identity_keypair,
    generate_random_seed, identity_public_key, key_share_transcript_v2, mask_vector_mod,
    minimum_threshold, public_key_from_private, reconstruct_dropped_key,
    reconstruct_threshold_secret_v2, recover_aggregate, sign_key_share_v2, sign_key_shares,
    split_secret, verify_key_share, verify_key_share_v2,
};

/// Map `SecureAggError` to Python exceptions, preserving the protocol
/// invariant that infrastructure faults (`RngUnavailable`) raise
/// `RuntimeError` rather than `ValueError` (so callers never misclassify them
/// as invalid worker inputs).
fn secure_agg_err_to_py(err: SecureAggError) -> PyErr {
    match err {
        SecureAggError::RngUnavailable => PyRuntimeError::new_err(err.to_string()),
        other => PyValueError::new_err(other.to_string()),
    }
}

fn extract_u64(dict: &Bound<'_, PyDict>, key: &str) -> PyResult<u64> {
    let item = dict
        .get_item(key)?
        .ok_or_else(|| PyValueError::new_err(format!("missing key: {key}")))?;
    item.extract::<u64>()
}

fn extract_u32(dict: &Bound<'_, PyDict>, key: &str) -> PyResult<u32> {
    let item = dict
        .get_item(key)?
        .ok_or_else(|| PyValueError::new_err(format!("missing key: {key}")))?;
    item.extract::<u32>()
}

fn extract_u16(dict: &Bound<'_, PyDict>, key: &str) -> PyResult<u16> {
    let item = dict
        .get_item(key)?
        .ok_or_else(|| PyValueError::new_err(format!("missing key: {key}")))?;
    item.extract::<u16>()
}

fn extract_32_bytes(bytes: &Bound<'_, PyBytes>, field: &str) -> PyResult<[u8; 32]> {
    bytes
        .as_bytes()
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{field} must be exactly 32 bytes")))
}

fn extract_64_bytes(bytes: &Bound<'_, PyBytes>, field: &str) -> PyResult<[u8; 64]> {
    bytes
        .as_bytes()
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{field} must be exactly 64 bytes")))
}

fn extract_dict_32_bytes(dict: &Bound<'_, PyDict>, key: &str) -> PyResult<[u8; 32]> {
    let item = dict
        .get_item(key)?
        .ok_or_else(|| PyValueError::new_err(format!("missing key: {key}")))?;
    let bytes: Bound<'_, PyBytes> = item.cast_into()?;
    extract_32_bytes(&bytes, key)
}

fn key_share_v2_common_from_dict(
    dict: &Bound<'_, PyDict>,
) -> PyResult<(KeyShareContextV2, SecretKindV2, DealerInfoV2)> {
    let secret_kind_name = dict
        .get_item("secret_kind")?
        .ok_or_else(|| PyValueError::new_err("missing key: secret_kind"))?
        .extract::<String>()?;
    let secret_kind = match secret_kind_name.as_str() {
        "pairwise_dh_sk" => SecretKindV2::PairwiseDhSk,
        "self_mask_seed" => SecretKindV2::SelfMaskSeed,
        _ => {
            return Err(PyValueError::new_err(
                "secret_kind must be 'pairwise_dh_sk' or 'self_mask_seed'",
            ));
        }
    };
    let dealer_item = dict
        .get_item("dealer")?
        .ok_or_else(|| PyValueError::new_err("missing key: dealer"))?;
    let dealer_dict: Bound<'_, PyDict> = dealer_item.cast_into()?;
    let dealer = DealerInfoV2 {
        worker_id: dealer_dict
            .get_item("worker_id")?
            .ok_or_else(|| PyValueError::new_err("missing key: dealer.worker_id"))?
            .extract::<String>()?,
        account: extract_dict_32_bytes(&dealer_dict, "account")?,
        mask_public_key: extract_dict_32_bytes(&dealer_dict, "mask_public_key")?,
        identity_public_key: extract_dict_32_bytes(&dealer_dict, "identity_public_key")?,
    };
    let context = KeyShareContextV2 {
        protocol_version: extract_u32(dict, "protocol_version")?,
        genesis_hash: extract_dict_32_bytes(dict, "genesis_hash")?,
        task_id: extract_u64(dict, "task_id")?,
        epoch: extract_u32(dict, "epoch")?,
        shard_index: extract_u16(dict, "shard_index")?,
        chain_round_id: extract_u32(dict, "chain_round_id")?,
        attempt: extract_u32(dict, "attempt")?,
        cohort_hash: extract_dict_32_bytes(dict, "cohort_hash")?,
        threshold: dict
            .get_item("threshold")?
            .ok_or_else(|| PyValueError::new_err("missing key: threshold"))?
            .extract::<u8>()?,
    };
    Ok((context, secret_kind, dealer))
}

fn key_share_v2_payload_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<(HolderInfoV2, [u8; 32])> {
    let holder_item = dict
        .get_item("holder")?
        .ok_or_else(|| PyValueError::new_err("missing key: holder"))?;
    let holder_dict: Bound<'_, PyDict> = holder_item.cast_into()?;
    let holder = HolderInfoV2 {
        worker_id: holder_dict
            .get_item("worker_id")?
            .ok_or_else(|| PyValueError::new_err("missing key: holder.worker_id"))?
            .extract::<String>()?,
        account: extract_dict_32_bytes(&holder_dict, "account")?,
        holder_id: holder_dict
            .get_item("holder_id")?
            .ok_or_else(|| PyValueError::new_err("missing key: holder.holder_id"))?
            .extract::<u8>()?,
    };
    Ok((holder, extract_dict_32_bytes(dict, "share")?))
}

fn signed_key_share_v2_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<SignedKeyShareV2> {
    let (holder, share) = key_share_v2_payload_from_dict(dict)?;
    let signature_item = dict
        .get_item("signature")?
        .ok_or_else(|| PyValueError::new_err("missing key: signature"))?;
    let signature_bytes: Bound<'_, PyBytes> = signature_item.cast_into()?;
    Ok(SignedKeyShareV2 {
        holder,
        share,
        signature: extract_64_bytes(&signature_bytes, "signature")?,
    })
}

// ---------------------------------------------------------------------------
// Threshold dropout-recovery helpers (Shamir + Ed25519 signed shares)
// ---------------------------------------------------------------------------

fn dealer_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<DealerInfo> {
    let worker_id = dict
        .get_item("worker_id")?
        .ok_or_else(|| PyValueError::new_err("missing key: worker_id"))?
        .extract::<String>()?;
    let x_item = dict
        .get_item("x25519_public_key")?
        .ok_or_else(|| PyValueError::new_err("missing key: x25519_public_key"))?;
    let x_bytes: Bound<'_, PyBytes> = x_item.cast_into()?;
    let identity_item = dict
        .get_item("identity_public_key")?
        .ok_or_else(|| PyValueError::new_err("missing key: identity_public_key"))?;
    let identity_bytes: Bound<'_, PyBytes> = identity_item.cast_into()?;
    Ok(DealerInfo {
        worker_id,
        x25519_public_key: extract_32_bytes(&x_bytes, "x25519_public_key")?,
        identity_public_key: extract_32_bytes(&identity_bytes, "identity_public_key")?,
    })
}

fn key_share_to_dict<'py>(py: Python<'py>, share: &KeyShare) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("holder_id", share.holder_id)?;
    dict.set_item("share", PyBytes::new(py, &share.bytes))?;
    Ok(dict)
}

fn key_share_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<KeyShare> {
    let holder_id = dict
        .get_item("holder_id")?
        .ok_or_else(|| PyValueError::new_err("missing key: holder_id"))?
        .extract::<u8>()?;
    let share_item = dict
        .get_item("share")?
        .ok_or_else(|| PyValueError::new_err("missing key: share"))?;
    let share_bytes: Bound<'_, PyBytes> = share_item.cast_into()?;
    Ok(KeyShare {
        holder_id,
        bytes: extract_32_bytes(&share_bytes, "share")?,
    })
}

fn signed_share_to_dict<'py>(
    py: Python<'py>,
    signed: &SignedKeyShare,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("holder_id", signed.holder_id)?;
    dict.set_item("share", PyBytes::new(py, &signed.share))?;
    dict.set_item("signature", PyBytes::new(py, &signed.signature))?;
    Ok(dict)
}

fn signed_share_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<SignedKeyShare> {
    let holder_id = dict
        .get_item("holder_id")?
        .ok_or_else(|| PyValueError::new_err("missing key: holder_id"))?
        .extract::<u8>()?;
    let share_item = dict
        .get_item("share")?
        .ok_or_else(|| PyValueError::new_err("missing key: share"))?;
    let share_bytes: Bound<'_, PyBytes> = share_item.cast_into()?;
    let sig_item = dict
        .get_item("signature")?
        .ok_or_else(|| PyValueError::new_err("missing key: signature"))?;
    let sig_bytes: Bound<'_, PyBytes> = sig_item.cast_into()?;
    Ok(SignedKeyShare {
        holder_id,
        share: extract_32_bytes(&share_bytes, "share")?,
        signature: extract_64_bytes(&sig_bytes, "signature")?,
    })
}

fn signed_shares_from_list(list: &Bound<'_, PyList>) -> PyResult<Vec<SignedKeyShare>> {
    let mut out = Vec::with_capacity(list.len());
    for item in list.iter() {
        let dict: Bound<'_, PyDict> = item.cast_into()?;
        out.push(signed_share_from_dict(&dict)?);
    }
    Ok(out)
}

fn pubkey_map_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<HashMap<String, [u8; 32]>> {
    let mut out = HashMap::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        let worker_id: String = key.extract()?;
        let pk_bytes: Bound<'_, PyBytes> = value.cast_into()?;
        out.insert(worker_id, extract_32_bytes(&pk_bytes, "public_key")?);
    }
    Ok(out)
}

fn masked_value_map_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<HashMap<String, i64>> {
    let mut out = HashMap::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        let worker_id: String = key.extract()?;
        out.insert(worker_id, value.extract::<i64>()?);
    }
    Ok(out)
}

fn build_vrf_input(task_id: u64, epoch: u32, shard_index: u16, block_hash: &[u8; 32]) -> VrfInput {
    let task_id_bytes = task_id.to_le_bytes();
    let epoch_bytes = epoch.to_le_bytes();
    let shard_index_bytes = shard_index.to_le_bytes();

    VrfInput::new(
        b"FLCHAIN-AUDIT-VRF-V1",
        &[
            (b"task_id", &task_id_bytes),
            (b"epoch", &epoch_bytes),
            (b"shard_index", &shard_index_bytes),
            (b"block_hash", block_hash),
        ],
    )
}

#[pyfunction(name = "generate_sr25519_vrf_keypair")]
#[pyo3(signature = (seed = None))]
fn py_generate_sr25519_vrf_keypair<'py>(
    py: Python<'py>,
    seed: Option<&Bound<'_, PyBytes>>,
) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let seed_bytes = match seed {
        Some(seed) => Zeroizing::new(extract_32_bytes(seed, "seed")?),
        // Use fallible OS RNG instead of `sr25519::Pair::generate()` so an
        // unavailable OS RNG raises `RuntimeError` rather than panicking.
        None => Zeroizing::new(generate_random_seed().map_err(secure_agg_err_to_py)?),
    };
    let pair = sr25519::Pair::from_seed(&seed_bytes);

    Ok((
        PyBytes::new(py, pair.public().as_ref()).unbind(),
        PyBytes::new(py, &*seed_bytes).unbind(),
    ))
}

#[pyfunction(name = "sign_sr25519_vrf")]
fn py_sign_sr25519_vrf<'py>(
    py: Python<'py>,
    seed: &Bound<'_, PyBytes>,
    task_id: u64,
    epoch: u32,
    shard_index: u16,
    block_hash: &Bound<'_, PyBytes>,
) -> PyResult<Bound<'py, PyDict>> {
    let seed_bytes = Zeroizing::new(extract_32_bytes(seed, "seed")?);
    let block_hash_bytes = extract_32_bytes(block_hash, "block_hash")?;
    let (pre_output_enc, proof_enc, output) = py.detach(|| {
        let pair = sr25519::Pair::from_seed(&seed_bytes);
        let input = build_vrf_input(task_id, epoch, shard_index, &block_hash_bytes);
        let signature = pair.vrf_sign(&input.clone().into_sign_data());
        let output = pair.make_bytes::<32>(b"FLCHAIN-AUDIT-SCORE-V1", &input);
        (
            signature.pre_output.encode(),
            signature.proof.encode(),
            output,
        )
    });

    let dict = PyDict::new(py);
    dict.set_item("pre_output", PyBytes::new(py, &pre_output_enc))?;
    dict.set_item("proof", PyBytes::new(py, &proof_enc))?;
    dict.set_item("output", PyBytes::new(py, &output))?;
    Ok(dict)
}

enum VrfVerifyOutcome {
    InvalidEncoding(&'static str),
    InvalidProof,
    DeriveOutputFailed,
    Valid([u8; 32]),
}

/// Verify a VRF proof and return its unique 32-byte output.
///
/// This is the Python auditor twin of the on-chain FL-PoW verifier.  The DP
/// noise path uses it with the worker's immutable registered key and delayed
/// chain beacon, preventing the worker from substituting arbitrary
/// "local entropy" during an audit.
// Each argument maps to a distinct Python parameter of the auditor twin, so
// the argument count mirrors the on-chain VRF verifier's inputs rather than a
// refactorable Rust signature.
#[allow(clippy::too_many_arguments)]
#[pyfunction(name = "verify_sr25519_vrf")]
fn py_verify_sr25519_vrf<'py>(
    py: Python<'py>,
    public_key: &Bound<'_, PyBytes>,
    task_id: u64,
    epoch: u32,
    shard_index: u16,
    block_hash: &Bound<'_, PyBytes>,
    pre_output: &Bound<'_, PyBytes>,
    proof: &Bound<'_, PyBytes>,
) -> PyResult<Option<Py<PyBytes>>> {
    let public_key = extract_32_bytes(public_key, "public_key")?;
    let block_hash = extract_32_bytes(block_hash, "block_hash")?;
    let pre_output_bytes = extract_32_bytes(pre_output, "pre_output")?;
    let proof_bytes = extract_64_bytes(proof, "proof")?;

    let outcome = py.detach(|| {
        let Ok(pre_output) = VrfPreOutput::decode(&mut &pre_output_bytes[..]) else {
            return VrfVerifyOutcome::InvalidEncoding("invalid sr25519 VRF pre_output");
        };
        let Ok(proof) = VrfProof::decode(&mut &proof_bytes[..]) else {
            return VrfVerifyOutcome::InvalidEncoding("invalid sr25519 VRF proof");
        };
        let signature = VrfSignature { pre_output, proof };
        let input = build_vrf_input(task_id, epoch, shard_index, &block_hash);
        let public = Public::from_raw(public_key);
        if !public.vrf_verify(&input.clone().into_sign_data(), &signature) {
            return VrfVerifyOutcome::InvalidProof;
        }
        // `vrf_verify` already succeeded; a failure deriving output bytes is an
        // internal verifier error and must raise `RuntimeError` so auditors
        // abstain rather than scoring it as worker FAIL.
        match public.make_bytes::<32>(b"FLCHAIN-AUDIT-SCORE-V1", &input, &signature.pre_output) {
            Ok(output) => VrfVerifyOutcome::Valid(output),
            Err(_) => VrfVerifyOutcome::DeriveOutputFailed,
        }
    });

    match outcome {
        VrfVerifyOutcome::InvalidEncoding(msg) => Err(PyValueError::new_err(msg)),
        VrfVerifyOutcome::InvalidProof => Ok(None),
        VrfVerifyOutcome::DeriveOutputFailed => Err(PyRuntimeError::new_err(
            "could not derive sr25519 VRF output",
        )),
        VrfVerifyOutcome::Valid(output) => Ok(Some(PyBytes::new(py, &output).unbind())),
    }
}

#[pyfunction(name = "generate_x25519_keypair")]
fn py_generate_x25519_keypair<'py>(py: Python<'py>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let keypair = generate_dh_keypair().map_err(secure_agg_err_to_py)?;
    Ok((
        PyBytes::new(py, &keypair.private_key).unbind(),
        PyBytes::new(py, &keypair.public_key).unbind(),
    ))
}

#[pyfunction(name = "x25519_public_key_from_private")]
fn py_x25519_public_key_from_private<'py>(
    py: Python<'py>,
    private_key: &Bound<'_, PyBytes>,
) -> PyResult<Py<PyBytes>> {
    let private_key = Zeroizing::new(extract_32_bytes(private_key, "private_key")?);
    Ok(PyBytes::new(py, &public_key_from_private(&private_key)).unbind())
}

#[pyfunction(name = "derive_x25519_mask")]
#[pyo3(signature = (private_key, peer_public_key, round_id, mask_bytes = 6))]
fn py_derive_x25519_mask(
    py: Python<'_>,
    private_key: &Bound<'_, PyBytes>,
    peer_public_key: &Bound<'_, PyBytes>,
    round_id: u64,
    mask_bytes: usize,
) -> PyResult<u64> {
    let private_key = Zeroizing::new(extract_32_bytes(private_key, "private_key")?);
    let peer_public_key = extract_32_bytes(peer_public_key, "peer_public_key")?;
    py.detach(|| derive_pairwise_mask(&private_key, &peer_public_key, round_id, mask_bytes))
        .map_err(secure_agg_err_to_py)
}

#[pyfunction(name = "derive_x25519_mask_for_pair")]
#[pyo3(signature = (
    private_key,
    own_worker_id,
    own_public_key,
    peer_worker_id,
    peer_public_key,
    round_id,
    mask_bytes = 6,
))]
#[allow(clippy::too_many_arguments)]
fn py_derive_x25519_mask_for_pair(
    py: Python<'_>,
    private_key: &Bound<'_, PyBytes>,
    own_worker_id: &str,
    own_public_key: &Bound<'_, PyBytes>,
    peer_worker_id: &str,
    peer_public_key: &Bound<'_, PyBytes>,
    round_id: u64,
    mask_bytes: usize,
) -> PyResult<u64> {
    let private_key = Zeroizing::new(extract_32_bytes(private_key, "private_key")?);
    let own_public_key = extract_32_bytes(own_public_key, "own_public_key")?;
    let peer_public_key = extract_32_bytes(peer_public_key, "peer_public_key")?;
    py.detach(|| {
        derive_pairwise_mask_with_context(
            &private_key,
            own_worker_id,
            &own_public_key,
            peer_worker_id,
            &peer_public_key,
            round_id,
            mask_bytes,
        )
    })
    .map_err(secure_agg_err_to_py)
}

/// Mask a vector of quantized coordinates against every peer over Z_{2^k}.
/// `peer_public_keys` maps peer worker id -> 32-byte X25519 public key.
#[pyfunction(name = "mask_vector")]
#[pyo3(signature = (
    values,
    worker_id,
    private_key,
    own_public_key,
    peer_public_keys,
    round_id,
    start_index = 0,
    mask_modulus_bits = 64,
))]
#[allow(clippy::too_many_arguments)]
fn py_mask_vector(
    values: Vec<i64>,
    worker_id: &str,
    private_key: &Bound<'_, PyBytes>,
    own_public_key: &Bound<'_, PyBytes>,
    peer_public_keys: HashMap<String, Py<PyBytes>>,
    round_id: u64,
    start_index: u64,
    mask_modulus_bits: u32,
    py: Python<'_>,
) -> PyResult<Vec<i64>> {
    if values.len() > MAX_MASK_STREAM_COUNT {
        return Err(secure_agg_err_to_py(SecureAggError::MaskStreamTooLarge {
            got: values.len(),
            max: MAX_MASK_STREAM_COUNT,
        }));
    }
    let private_key = Zeroizing::new(extract_32_bytes(private_key, "private_key")?);
    let own_public_key = extract_32_bytes(own_public_key, "own_public_key")?;
    let mut peers: HashMap<String, [u8; 32]> = HashMap::with_capacity(peer_public_keys.len());
    for (peer_id, pk) in peer_public_keys {
        let bound = pk.bind(py);
        peers.insert(peer_id, extract_32_bytes(bound, "peer_public_key")?);
    }
    py.detach(|| {
        mask_vector_mod(
            &values,
            worker_id,
            &private_key,
            &own_public_key,
            &peers,
            round_id,
            start_index,
            mask_modulus_bits,
        )
    })
    .map_err(secure_agg_err_to_py)
}

/// Re-derive `count` consecutive pairwise masks for a pair/round starting at
/// `start_index`. Used by the aggregator's dropout recovery once a dropped
/// worker's X25519 private key has been reconstructed from Shamir shares.
#[pyfunction(name = "derive_x25519_mask_stream")]
#[pyo3(signature = (
    private_key,
    own_worker_id,
    own_public_key,
    peer_worker_id,
    peer_public_key,
    round_id,
    start_index,
    count,
    mask_modulus_bits = 64,
))]
#[allow(clippy::too_many_arguments)]
fn py_derive_x25519_mask_stream(
    py: Python<'_>,
    private_key: &Bound<'_, PyBytes>,
    own_worker_id: &str,
    own_public_key: &Bound<'_, PyBytes>,
    peer_worker_id: &str,
    peer_public_key: &Bound<'_, PyBytes>,
    round_id: u64,
    start_index: u64,
    count: usize,
    mask_modulus_bits: u32,
) -> PyResult<Vec<u64>> {
    if count > MAX_MASK_STREAM_COUNT {
        return Err(secure_agg_err_to_py(SecureAggError::MaskStreamTooLarge {
            got: count,
            max: MAX_MASK_STREAM_COUNT,
        }));
    }
    let private_key = Zeroizing::new(extract_32_bytes(private_key, "private_key")?);
    let own_public_key = extract_32_bytes(own_public_key, "own_public_key")?;
    let peer_public_key = extract_32_bytes(peer_public_key, "peer_public_key")?;
    py.detach(|| {
        derive_pairwise_mask_stream(
            &private_key,
            own_worker_id,
            &own_public_key,
            peer_worker_id,
            &peer_public_key,
            round_id,
            start_index,
            count,
            mask_modulus_bits,
        )
    })
    .map_err(secure_agg_err_to_py)
}

// ---------------------------------------------------------------------------
// Threshold dropout recovery (PyO3 surface)
// ---------------------------------------------------------------------------

#[pyfunction(name = "minimum_threshold")]
fn py_minimum_threshold(total_workers: usize) -> usize {
    minimum_threshold(total_workers)
}

#[pyfunction(name = "generate_identity_keypair")]
fn py_generate_identity_keypair(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let keypair = generate_identity_keypair().map_err(secure_agg_err_to_py)?;
    Ok((
        PyBytes::new(py, &keypair.signing_key).unbind(),
        PyBytes::new(py, &keypair.verifying_key).unbind(),
    ))
}

#[pyfunction(name = "identity_public_key")]
fn py_identity_public_key(
    py: Python<'_>,
    signing_key: &Bound<'_, PyBytes>,
) -> PyResult<Py<PyBytes>> {
    let sk = Zeroizing::new(extract_32_bytes(signing_key, "signing_key")?);
    Ok(PyBytes::new(py, &identity_public_key(&sk)).unbind())
}

#[pyfunction(name = "shamir_split_key")]
fn py_shamir_split_key<'py>(
    py: Python<'py>,
    secret: &Bound<'_, PyBytes>,
    threshold: u8,
    holder_ids: Vec<u8>,
) -> PyResult<Bound<'py, PyList>> {
    let secret = Zeroizing::new(extract_32_bytes(secret, "secret")?);
    let shares = py
        .detach(|| split_secret(&secret, threshold, &holder_ids))
        .map_err(secure_agg_err_to_py)?;
    let list = PyList::empty(py);
    for share in &shares {
        list.append(key_share_to_dict(py, share)?)?;
    }
    Ok(list)
}

/// Return the canonical bytes for one V2 share package.
///
/// `context` contains all common round fields, `secret_kind`, and the nested
/// `dealer` dict. `share` contains the nested `holder` dict and 32-byte
/// `share` value.
#[pyfunction(name = "key_share_transcript_v2")]
fn py_key_share_transcript_v2(
    py: Python<'_>,
    context: &Bound<'_, PyDict>,
    share: &Bound<'_, PyDict>,
) -> PyResult<Py<PyBytes>> {
    let (context, secret_kind, dealer) = key_share_v2_common_from_dict(context)?;
    let (holder, share) = key_share_v2_payload_from_dict(share)?;
    let share = Zeroizing::new(share);
    let transcript = Zeroizing::new(key_share_transcript_v2(
        &context,
        secret_kind,
        &dealer,
        &holder,
        &share,
    ));
    Ok(PyBytes::new(py, &transcript).unbind())
}

/// Sign one canonical V2 share and return its 64-byte Ed25519 signature.
#[pyfunction(name = "sign_key_share_v2")]
fn py_sign_key_share_v2(
    py: Python<'_>,
    signing_key: &Bound<'_, PyBytes>,
    context: &Bound<'_, PyDict>,
    share: &Bound<'_, PyDict>,
) -> PyResult<Py<PyBytes>> {
    let signing_key = Zeroizing::new(extract_32_bytes(signing_key, "signing_key")?);
    let (context, secret_kind, dealer) = key_share_v2_common_from_dict(context)?;
    let (holder, share) = key_share_v2_payload_from_dict(share)?;
    let share = Zeroizing::new(share);
    let signature = py
        .detach(|| {
            sign_key_share_v2(
                &signing_key,
                &context,
                secret_kind,
                &dealer,
                &holder,
                &share,
            )
        })
        .map_err(secure_agg_err_to_py)?;
    Ok(PyBytes::new(py, &signature).unbind())
}

/// Verify one canonical V2 share. A well-formed but invalid signature returns
/// `False`; structurally invalid inputs raise `ValueError`.
#[pyfunction(name = "verify_key_share_v2")]
fn py_verify_key_share_v2(
    py: Python<'_>,
    context: &Bound<'_, PyDict>,
    share: &Bound<'_, PyDict>,
    signature: &Bound<'_, PyBytes>,
) -> PyResult<bool> {
    let signature = extract_64_bytes(signature, "signature")?;
    let (context, secret_kind, dealer) = key_share_v2_common_from_dict(context)?;
    let (holder, share) = key_share_v2_payload_from_dict(share)?;
    let share = Zeroizing::new(share);
    match py
        .detach(|| verify_key_share_v2(&context, secret_kind, &dealer, &holder, &share, &signature))
    {
        Ok(()) => Ok(true),
        Err(SecureAggError::InvalidShareSignature(_)) => Ok(false),
        Err(e) => Err(secure_agg_err_to_py(e)),
    }
}

/// Verify, de-duplicate, and reconstruct a generic 32-byte V2 secret.
///
/// Every item in `shares` has the same shape accepted by
/// `sign_key_share_v2`, plus a 64-byte `signature` field.
#[pyfunction(name = "reconstruct_threshold_secret_v2")]
fn py_reconstruct_threshold_secret_v2(
    py: Python<'_>,
    context: &Bound<'_, PyDict>,
    shares: &Bound<'_, PyList>,
) -> PyResult<Py<PyBytes>> {
    let (context, secret_kind, dealer) = key_share_v2_common_from_dict(context)?;
    let mut signed = Vec::with_capacity(shares.len());
    for item in shares.iter() {
        let dict: Bound<'_, PyDict> = item.cast_into()?;
        signed.push(signed_key_share_v2_from_dict(&dict)?);
    }
    let secret = Zeroizing::new(
        py.detach(|| reconstruct_threshold_secret_v2(&context, secret_kind, &dealer, &signed))
            .map_err(secure_agg_err_to_py)?,
    );
    Ok(PyBytes::new(py, &*secret).unbind())
}

#[pyfunction(name = "sign_key_shares")]
fn py_sign_key_shares<'py>(
    py: Python<'py>,
    signing_key: &Bound<'_, PyBytes>,
    round: u64,
    dealer: &Bound<'_, PyDict>,
    shares: &Bound<'_, PyList>,
) -> PyResult<Bound<'py, PyList>> {
    let sk = Zeroizing::new(extract_32_bytes(signing_key, "signing_key")?);
    let dealer = dealer_from_dict(dealer)?;
    let mut key_shares = Vec::with_capacity(shares.len());
    for item in shares.iter() {
        let dict: Bound<'_, PyDict> = item.cast_into()?;
        key_shares.push(key_share_from_dict(&dict)?);
    }
    let signed = py
        .detach(|| sign_key_shares(&sk, round, &dealer, &key_shares))
        .map_err(secure_agg_err_to_py)?;
    let list = PyList::empty(py);
    for s in &signed {
        list.append(signed_share_to_dict(py, s)?)?;
    }
    Ok(list)
}

/// Verify a signed key share. Returns `True` if valid, `False` if the
/// signature does not verify, and raises for structurally invalid inputs
/// (e.g. a malformed dealer identity key).
#[pyfunction(name = "verify_key_share")]
fn py_verify_key_share(
    py: Python<'_>,
    round: u64,
    dealer: &Bound<'_, PyDict>,
    signed_share: &Bound<'_, PyDict>,
) -> PyResult<bool> {
    let dealer = dealer_from_dict(dealer)?;
    let signed = signed_share_from_dict(signed_share)?;
    match py.detach(|| verify_key_share(round, &dealer, &signed)) {
        Ok(_) => Ok(true),
        Err(SecureAggError::InvalidShareSignature(_)) => Ok(false),
        Err(e) => Err(secure_agg_err_to_py(e)),
    }
}

#[pyfunction(name = "reconstruct_dropped_key")]
fn py_reconstruct_dropped_key<'py>(
    py: Python<'py>,
    round: u64,
    dealer: &Bound<'_, PyDict>,
    threshold: u8,
    signed_shares: &Bound<'_, PyList>,
) -> PyResult<Py<PyBytes>> {
    let dealer = dealer_from_dict(dealer)?;
    let signed = signed_shares_from_list(signed_shares)?;
    let key = Zeroizing::new(
        py.detach(|| reconstruct_dropped_key(round, &dealer, threshold, &signed))
            .map_err(secure_agg_err_to_py)?,
    );
    Ok(PyBytes::new(py, &*key).unbind())
}

/// Recover the true survivor aggregate, verifying and cancelling every
/// dropped worker's pairwise masks from `threshold`-of-`n` signed shares.
///
/// `dropped` is a list of dicts: `{"dealer": {...}, "threshold": int,
/// "shares": [signed-share-dict, ...]}`.
#[pyfunction(name = "recover_aggregate")]
fn py_recover_aggregate(
    py: Python<'_>,
    round: u64,
    survivor_masked_values: &Bound<'_, PyDict>,
    survivor_public_keys: &Bound<'_, PyDict>,
    dropped: &Bound<'_, PyList>,
) -> PyResult<i64> {
    let masked = masked_value_map_from_dict(survivor_masked_values)?;
    let survivor_keys = pubkey_map_from_dict(survivor_public_keys)?;

    let mut dropped_workers = Vec::with_capacity(dropped.len());
    for item in dropped.iter() {
        let dict: Bound<'_, PyDict> = item.cast_into()?;
        let dealer_item = dict
            .get_item("dealer")?
            .ok_or_else(|| PyValueError::new_err("missing key: dealer"))?;
        let dealer_dict: Bound<'_, PyDict> = dealer_item.cast_into()?;
        let dealer = dealer_from_dict(&dealer_dict)?;
        let threshold = dict
            .get_item("threshold")?
            .ok_or_else(|| PyValueError::new_err("missing key: threshold"))?
            .extract::<u8>()?;
        let shares_item = dict
            .get_item("shares")?
            .ok_or_else(|| PyValueError::new_err("missing key: shares"))?;
        let shares_list: Bound<'_, PyList> = shares_item.cast_into()?;
        let submitted_shares = signed_shares_from_list(&shares_list)?;
        dropped_workers.push(DroppedWorker {
            dealer,
            threshold,
            submitted_shares,
        });
    }

    py.detach(|| recover_aggregate(round, &masked, &survivor_keys, &dropped_workers))
        .map_err(secure_agg_err_to_py)
}

// ---------------------------------------------------------------------------
// RDP Accountant
// ---------------------------------------------------------------------------

#[pyclass(name = "RdpAccountant")]
struct PyRdpAccountant {
    inner: RdpAccountant,
}

#[pymethods]
impl PyRdpAccountant {
    #[new]
    fn new() -> Self {
        PyRdpAccountant {
            inner: RdpAccountant::new(),
        }
    }

    #[pyo3(signature = (sigma, sampling_rate = 1.0))]
    fn record_step(&mut self, sigma: f64, sampling_rate: f64) {
        self.inner.record_step(sigma, sampling_rate);
    }

    #[pyo3(signature = (delta = 1e-5))]
    fn epsilon_spent(&self, delta: f64) -> f64 {
        self.inner.epsilon_spent(delta)
    }

    fn raw_rdp_epsilon(&self) -> f64 {
        self.inner.raw_rdp_epsilon()
    }

    fn steps(&self) -> u32 {
        self.inner.steps()
    }
}

// ---------------------------------------------------------------------------
// Module
// ---------------------------------------------------------------------------

#[pymodule(gil_used = true)]
fn flchain_privacy(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyRdpAccountant>()?;

    m.add_function(wrap_pyfunction!(py_generate_sr25519_vrf_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(py_sign_sr25519_vrf, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_sr25519_vrf, m)?)?;
    m.add_function(wrap_pyfunction!(py_generate_x25519_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(py_x25519_public_key_from_private, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_x25519_mask, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_x25519_mask_for_pair, m)?)?;
    m.add_function(wrap_pyfunction!(py_mask_vector, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_x25519_mask_stream, m)?)?;

    // Threshold dropout recovery
    m.add_function(wrap_pyfunction!(py_minimum_threshold, m)?)?;
    m.add_function(wrap_pyfunction!(py_generate_identity_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(py_identity_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_shamir_split_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_key_share_transcript_v2, m)?)?;
    m.add_function(wrap_pyfunction!(py_sign_key_share_v2, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_key_share_v2, m)?)?;
    m.add_function(wrap_pyfunction!(py_reconstruct_threshold_secret_v2, m)?)?;
    m.add_function(wrap_pyfunction!(py_sign_key_shares, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_key_share, m)?)?;
    m.add_function(wrap_pyfunction!(py_reconstruct_dropped_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_recover_aggregate, m)?)?;

    Ok(())
}

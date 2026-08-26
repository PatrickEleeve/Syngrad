extern crate flchain_privacy as privacy_crate;

use codec::{Decode, Encode};
use num_bigint::BigUint;
use num_traits::One;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use sp_core::Pair;
use sp_core::crypto::{VrfPublic, VrfSecret};
use sp_core::sr25519::{
    self, Public,
    vrf::{VrfInput, VrfPreOutput, VrfProof, VrfSignature},
};

use std::collections::HashMap;

use privacy_crate::largest_demo_lift_prime;
use privacy_crate::nizk::{AuxiliaryCommitment, SquareProof};
use privacy_crate::{
    DealerInfo, DealerInfoV2, DroppedWorker, HolderInfoV2, IntegerCommitment, KeyShare,
    KeyShareContextV2, ModProof, ProofContext, PublicParams, RangeProof, RdpAccountant,
    SecretKindV2, ShardShare, SignedKeyShare, SignedKeyShareV2, VssBundle, commit_integer,
    derive_pairwise_mask, derive_pairwise_mask_stream, derive_pairwise_mask_with_context,
    generate_dh_keypair, generate_identity_keypair, generate_mod_proof, generate_range_proof,
    identity_public_key, key_share_transcript_v2, mask_vector_mod, minimum_threshold, prove_secret,
    prove_secret_with_context, public_key_from_private, reconstruct_dropped_key,
    reconstruct_master_secret, reconstruct_secret, reconstruct_threshold_secret_v2,
    recover_aggregate, sign_key_share_v2, sign_key_shares, split_secret, verify_bundle,
    verify_bundle_with_context, verify_key_share, verify_key_share_v2, verify_mod_proof,
    verify_range_proof,
};

// ---------------------------------------------------------------------------
// Helpers: BigUint <-> Python bytes
// ---------------------------------------------------------------------------

fn biguint_to_pybytes(py: Python<'_>, v: &BigUint) -> Py<PyBytes> {
    PyBytes::new(py, &privacy_crate::biguint_bytes(v)).unbind()
}

fn pybytes_to_canonical_biguint(obj: &Bound<'_, PyBytes>, field: &str) -> PyResult<BigUint> {
    let bytes = obj.as_bytes();
    if bytes.is_empty() {
        return Err(PyValueError::new_err(format!("{field} must not be empty")));
    }
    if bytes.len() > 1 && bytes[0] == 0 {
        return Err(PyValueError::new_err(format!(
            "{field} must use canonical minimal big-endian encoding"
        )));
    }
    Ok(BigUint::from_bytes_be(bytes))
}

fn extract_biguint(dict: &Bound<'_, PyDict>, key: &str) -> PyResult<BigUint> {
    let item = dict
        .get_item(key)?
        .ok_or_else(|| PyValueError::new_err(format!("missing key: {key}")))?;
    let py_bytes: Bound<'_, PyBytes> = item.downcast_into()?;
    pybytes_to_canonical_biguint(&py_bytes, key)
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

fn proof_context_from_optional_dict(context: Option<&Bound<'_, PyDict>>) -> PyResult<ProofContext> {
    let Some(dict) = context else {
        return Ok(ProofContext::empty());
    };
    let worker_item = dict
        .get_item("worker")?
        .ok_or_else(|| PyValueError::new_err("missing key: worker"))?;
    let worker_bytes: Bound<'_, PyBytes> = worker_item.downcast_into()?;
    let model_hash_item = dict
        .get_item("model_hash")?
        .ok_or_else(|| PyValueError::new_err("missing key: model_hash"))?;
    let model_hash_bytes: Bound<'_, PyBytes> = model_hash_item.downcast_into()?;
    let model_hash: [u8; 32] = model_hash_bytes
        .as_bytes()
        .try_into()
        .map_err(|_| PyValueError::new_err("model_hash must be exactly 32 bytes"))?;
    Ok(ProofContext::new(
        extract_u64(dict, "task_id")?,
        extract_u32(dict, "epoch")?,
        extract_u16(dict, "shard_index")?,
        worker_bytes.as_bytes().to_vec(),
        model_hash,
    ))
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
    let bytes: Bound<'_, PyBytes> = item.downcast_into()?;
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
    let dealer_dict: Bound<'_, PyDict> = dealer_item.downcast_into()?;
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
    let holder_dict: Bound<'_, PyDict> = holder_item.downcast_into()?;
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
    let signature_bytes: Bound<'_, PyBytes> = signature_item.downcast_into()?;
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
    let x_bytes: Bound<'_, PyBytes> = x_item.downcast_into()?;
    let identity_item = dict
        .get_item("identity_public_key")?
        .ok_or_else(|| PyValueError::new_err("missing key: identity_public_key"))?;
    let identity_bytes: Bound<'_, PyBytes> = identity_item.downcast_into()?;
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
    let share_bytes: Bound<'_, PyBytes> = share_item.downcast_into()?;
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
    let share_bytes: Bound<'_, PyBytes> = share_item.downcast_into()?;
    let sig_item = dict
        .get_item("signature")?
        .ok_or_else(|| PyValueError::new_err("missing key: signature"))?;
    let sig_bytes: Bound<'_, PyBytes> = sig_item.downcast_into()?;
    Ok(SignedKeyShare {
        holder_id,
        share: extract_32_bytes(&share_bytes, "share")?,
        signature: extract_64_bytes(&sig_bytes, "signature")?,
    })
}

fn signed_shares_from_list(list: &Bound<'_, PyList>) -> PyResult<Vec<SignedKeyShare>> {
    let mut out = Vec::with_capacity(list.len());
    for item in list.iter() {
        let dict: Bound<'_, PyDict> = item.downcast_into()?;
        out.push(signed_share_from_dict(&dict)?);
    }
    Ok(out)
}

fn pubkey_map_from_dict(dict: &Bound<'_, PyDict>) -> PyResult<HashMap<String, [u8; 32]>> {
    let mut out = HashMap::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        let worker_id: String = key.extract()?;
        let pk_bytes: Bound<'_, PyBytes> = value.downcast_into()?;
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

// ---------------------------------------------------------------------------
// PyPublicParams
// ---------------------------------------------------------------------------

#[pyclass(name = "PublicParams")]
#[derive(Clone)]
struct PyPublicParams {
    inner: PublicParams,
}

#[pymethods]
impl PyPublicParams {
    #[classmethod]
    #[pyo3(signature = (crt_primes, threshold = None))]
    fn demo(
        _cls: &Bound<'_, pyo3::types::PyType>,
        crt_primes: Vec<u64>,
        threshold: Option<usize>,
    ) -> PyResult<Self> {
        let n = crt_primes.len();
        if n == 0 {
            return Err(PyValueError::new_err("crt_primes must be non-empty"));
        }
        let t = threshold.unwrap_or(n);
        if t == 0 || t > n {
            return Err(PyValueError::new_err("invalid threshold"));
        }
        let mut smallest = crt_primes.clone();
        smallest.sort_unstable();
        let p_min = smallest
            .iter()
            .take(t)
            .fold(BigUint::one(), |acc, prime| acc * BigUint::from(*prime));
        let p_min_u64 =
            u64::try_from(&p_min).map_err(|_| PyValueError::new_err("demo p_min exceeds u64"))?;
        let lift_prime = largest_demo_lift_prime(p_min_u64, &crt_primes);
        let pp = PublicParams {
            rsa_modulus: BigUint::parse_bytes(b"9516311845790656153499716760847001433441357", 10)
                .expect("valid demo modulus"),
            generator_g: BigUint::from(5u32),
            generator_h: BigUint::from(7u32),
            lift_prime,
            crt_primes,
            threshold: t,
            p_min,
            randomness_bound_l: ((p_min_u64.saturating_sub(1)) / lift_prime).max(1),
        };
        pp.validate_with_policy(true)
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(PyPublicParams { inner: pp })
    }

    #[classmethod]
    #[pyo3(signature = (rsa_bits = 2048, num_shards = 4, privacy_threshold = 2, secret_bits = 32))]
    fn generate(
        _cls: &Bound<'_, pyo3::types::PyType>,
        rsa_bits: u32,
        num_shards: usize,
        privacy_threshold: usize,
        secret_bits: u32,
    ) -> PyResult<Self> {
        if rsa_bits < PublicParams::MIN_PRODUCTION_MODULUS_BITS as u32 {
            return Err(PyValueError::new_err(format!(
                "rsa_bits must be at least {} for production parameters",
                PublicParams::MIN_PRODUCTION_MODULUS_BITS
            )));
        }
        if num_shards == 0 {
            return Err(PyValueError::new_err("num_shards must be positive"));
        }
        if privacy_threshold == 0 || privacy_threshold > num_shards {
            return Err(PyValueError::new_err(
                "privacy_threshold must be in [1, num_shards]",
            ));
        }
        let inner = PublicParams::generate(rsa_bits, num_shards, privacy_threshold, secret_bits);
        inner
            .validate()
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(PyPublicParams { inner })
    }

    #[classmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        rsa_modulus,
        generator_g,
        generator_h,
        lift_prime,
        crt_primes,
        threshold,
        randomness_bound_l = 1,
        allow_insecure_demo = false,
    ))]
    fn from_components(
        _cls: &Bound<'_, pyo3::types::PyType>,
        rsa_modulus: &Bound<'_, PyBytes>,
        generator_g: &Bound<'_, PyBytes>,
        generator_h: &Bound<'_, PyBytes>,
        lift_prime: u64,
        crt_primes: Vec<u64>,
        threshold: usize,
        randomness_bound_l: u64,
        allow_insecure_demo: bool,
    ) -> PyResult<Self> {
        if threshold == 0 || threshold > crt_primes.len() {
            return Err(PyValueError::new_err("invalid threshold"));
        }
        let mut smallest = crt_primes.clone();
        smallest.sort_unstable();
        let p_min = smallest
            .iter()
            .take(threshold)
            .fold(BigUint::one(), |acc, prime| acc * BigUint::from(*prime));
        let inner = PublicParams {
            rsa_modulus: pybytes_to_canonical_biguint(rsa_modulus, "rsa_modulus")?,
            generator_g: pybytes_to_canonical_biguint(generator_g, "generator_g")?,
            generator_h: pybytes_to_canonical_biguint(generator_h, "generator_h")?,
            lift_prime,
            crt_primes,
            threshold,
            p_min,
            randomness_bound_l,
        };
        inner
            .validate_with_policy(allow_insecure_demo)
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(PyPublicParams { inner })
    }

    fn is_demo(&self) -> bool {
        self.inner.is_demo()
    }

    #[pyo3(signature = (allow_insecure_demo = false))]
    fn validate(&self, allow_insecure_demo: bool) -> PyResult<bool> {
        self.inner
            .validate_with_policy(allow_insecure_demo)
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(true)
    }

    #[getter]
    fn rsa_modulus<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        biguint_to_pybytes(py, &self.inner.rsa_modulus)
    }

    #[getter]
    fn generator_g<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        biguint_to_pybytes(py, &self.inner.generator_g)
    }

    #[getter]
    fn generator_h<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        biguint_to_pybytes(py, &self.inner.generator_h)
    }

    #[getter]
    fn p_min<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        biguint_to_pybytes(py, &self.inner.p_min)
    }

    #[getter]
    fn crt_primes(&self) -> Vec<u64> {
        self.inner.crt_primes.clone()
    }

    #[getter]
    fn threshold(&self) -> usize {
        self.inner.threshold
    }

    #[getter]
    fn lift_prime(&self) -> u64 {
        self.inner.lift_prime
    }

    #[getter]
    fn randomness_bound_l(&self) -> u64 {
        self.inner.randomness_bound_l
    }
}

// ---------------------------------------------------------------------------
// PyIntegerCommitment
// ---------------------------------------------------------------------------

#[pyclass(name = "IntegerCommitment")]
#[derive(Clone)]
struct PyIntegerCommitment {
    inner: IntegerCommitment,
}

#[pymethods]
impl PyIntegerCommitment {
    #[classmethod]
    fn create(
        _cls: &Bound<'_, pyo3::types::PyType>,
        params: &PyPublicParams,
        secret: &Bound<'_, PyBytes>,
        randomness: &Bound<'_, PyBytes>,
    ) -> PyResult<Self> {
        let s = pybytes_to_canonical_biguint(secret, "secret")?;
        let r = pybytes_to_canonical_biguint(randomness, "randomness")?;
        let inner = commit_integer(&params.inner, &s, &r);
        Ok(PyIntegerCommitment { inner })
    }

    #[getter]
    fn value<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        biguint_to_pybytes(py, &self.inner.value)
    }
}

// ---------------------------------------------------------------------------
// Commitment helper
// ---------------------------------------------------------------------------

#[pyfunction]
fn py_commit_integer(
    params: &PyPublicParams,
    secret: &Bound<'_, PyBytes>,
    randomness: &Bound<'_, PyBytes>,
) -> PyResult<PyIntegerCommitment> {
    let s = pybytes_to_canonical_biguint(secret, "secret")?;
    let r = pybytes_to_canonical_biguint(randomness, "randomness")?;
    Ok(PyIntegerCommitment {
        inner: commit_integer(&params.inner, &s, &r),
    })
}

// ---------------------------------------------------------------------------
// Range proof  (Boudot square-decomposition)
//
// RangeProof { claimed_value, lower: Vec<AuxiliaryCommitment>,
//              upper: Vec<AuxiliaryCommitment> }
// AuxiliaryCommitment { value, square_proof: SquareProof }
// SquareProof { root_commitment, t_root, t_consistency, z_w, z_r }
// ---------------------------------------------------------------------------

fn square_proof_to_dict<'py>(py: Python<'py>, sp: &SquareProof) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item(
        "root_commitment",
        biguint_to_pybytes(py, &sp.root_commitment),
    )?;
    dict.set_item("t_root", biguint_to_pybytes(py, &sp.t_root))?;
    dict.set_item("t_consistency", biguint_to_pybytes(py, &sp.t_consistency))?;
    dict.set_item("z_w", biguint_to_pybytes(py, &sp.z_w))?;
    dict.set_item("z_r", biguint_to_pybytes(py, &sp.z_r))?;
    Ok(dict)
}

fn dict_to_square_proof(dict: &Bound<'_, PyDict>) -> PyResult<SquareProof> {
    Ok(SquareProof {
        root_commitment: extract_biguint(dict, "root_commitment")?,
        t_root: extract_biguint(dict, "t_root")?,
        t_consistency: extract_biguint(dict, "t_consistency")?,
        z_w: extract_biguint(dict, "z_w")?,
        z_r: extract_biguint(dict, "z_r")?,
    })
}

fn aux_commitment_to_dict<'py>(
    py: Python<'py>,
    aux: &AuxiliaryCommitment,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("value", biguint_to_pybytes(py, &aux.value))?;
    dict.set_item("invert_blinding", aux.invert_blinding)?;
    dict.set_item("square_proof", square_proof_to_dict(py, &aux.square_proof)?)?;
    Ok(dict)
}

fn dict_to_aux_commitment(dict: &Bound<'_, PyDict>) -> PyResult<AuxiliaryCommitment> {
    let value = extract_biguint(dict, "value")?;
    let invert_blinding = dict
        .get_item("invert_blinding")?
        .map(|item| item.extract::<bool>())
        .transpose()?
        .unwrap_or(false);
    let sp_item = dict
        .get_item("square_proof")?
        .ok_or_else(|| PyValueError::new_err("missing key: square_proof"))?;
    let sp_dict: Bound<'_, PyDict> = sp_item.downcast_into()?;
    Ok(AuxiliaryCommitment {
        value,
        invert_blinding,
        square_proof: dict_to_square_proof(&sp_dict)?,
    })
}

fn aux_list_to_pylist<'py>(
    py: Python<'py>,
    auxs: &[AuxiliaryCommitment],
) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for aux in auxs {
        list.append(aux_commitment_to_dict(py, aux)?)?;
    }
    Ok(list)
}

fn pylist_to_aux_vec(list: &Bound<'_, PyList>) -> PyResult<Vec<AuxiliaryCommitment>> {
    let mut out = Vec::with_capacity(list.len());
    for item in list.iter() {
        let dict: Bound<'_, PyDict> = item.downcast_into()?;
        out.push(dict_to_aux_commitment(&dict)?);
    }
    Ok(out)
}

fn range_proof_to_dict<'py>(py: Python<'py>, proof: &RangeProof) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item(
        "claimed_value",
        biguint_to_pybytes(py, &proof.claimed_value),
    )?;
    dict.set_item("lower", aux_list_to_pylist(py, &proof.lower)?)?;
    dict.set_item("upper", aux_list_to_pylist(py, &proof.upper)?)?;
    Ok(dict)
}

fn dict_to_range_proof(dict: &Bound<'_, PyDict>) -> PyResult<RangeProof> {
    let claimed_value = extract_biguint(dict, "claimed_value")?;

    let lower_item = dict
        .get_item("lower")?
        .ok_or_else(|| PyValueError::new_err("missing key: lower"))?;
    let lower_list: Bound<'_, PyList> = lower_item.downcast_into()?;
    let lower = pylist_to_aux_vec(&lower_list)?;

    let upper_item = dict
        .get_item("upper")?
        .ok_or_else(|| PyValueError::new_err("missing key: upper"))?;
    let upper_list: Bound<'_, PyList> = upper_item.downcast_into()?;
    let upper = pylist_to_aux_vec(&upper_list)?;

    Ok(RangeProof {
        claimed_value,
        lower,
        upper,
    })
}

#[pyfunction]
fn py_generate_range_proof<'py>(
    py: Python<'py>,
    params: &PyPublicParams,
    commitment: &PyIntegerCommitment,
    claimed_value: &Bound<'_, PyBytes>,
    randomness: &Bound<'_, PyBytes>,
    blinding: &Bound<'_, PyBytes>,
) -> PyResult<Bound<'py, PyDict>> {
    let cv = pybytes_to_canonical_biguint(claimed_value, "claimed_value")?;
    let r = pybytes_to_canonical_biguint(randomness, "randomness")?;
    let b = pybytes_to_canonical_biguint(blinding, "blinding")?;
    if cv >= params.inner.p_min {
        return Err(PyValueError::new_err(
            "claimed_value must be less than p_min",
        ));
    }
    let proof = generate_range_proof(&params.inner, &commitment.inner, &cv, &cv, &r, &b);
    range_proof_to_dict(py, &proof)
}

#[pyfunction]
fn py_verify_range_proof(
    params: &PyPublicParams,
    commitment: &PyIntegerCommitment,
    range_proof_dict: &Bound<'_, PyDict>,
) -> PyResult<bool> {
    let proof = dict_to_range_proof(range_proof_dict)?;
    Ok(verify_range_proof(&params.inner, &commitment.inner, &proof))
}

// ---------------------------------------------------------------------------
// Mod proof
// ---------------------------------------------------------------------------

fn mod_proof_to_dict<'py>(py: Python<'py>, proof: &ModProof) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item(
        "claimed_value",
        biguint_to_pybytes(py, &proof.claimed_value),
    )?;
    dict.set_item("shard_prime", proof.shard_prime)?;
    dict.set_item("shard_residue", proof.shard_residue)?;
    dict.set_item("commitment_t", biguint_to_pybytes(py, &proof.commitment_t))?;
    dict.set_item("response_zk", biguint_to_pybytes(py, &proof.response_zk))?;
    dict.set_item("response_zr", biguint_to_pybytes(py, &proof.response_zr))?;
    Ok(dict)
}

fn dict_to_mod_proof(dict: &Bound<'_, PyDict>) -> PyResult<ModProof> {
    Ok(ModProof {
        claimed_value: extract_biguint(dict, "claimed_value")?,
        shard_prime: extract_u64(dict, "shard_prime")?,
        shard_residue: extract_u64(dict, "shard_residue")?,
        commitment_t: extract_biguint(dict, "commitment_t")?,
        response_zk: extract_biguint(dict, "response_zk")?,
        response_zr: extract_biguint(dict, "response_zr")?,
    })
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (params, commitment, claimed_value, randomness, shard_prime, blinding_k, blinding_r))]
fn py_generate_mod_proof<'py>(
    py: Python<'py>,
    params: &PyPublicParams,
    commitment: &PyIntegerCommitment,
    claimed_value: &Bound<'_, PyBytes>,
    randomness: &Bound<'_, PyBytes>,
    shard_prime: u64,
    blinding_k: &Bound<'_, PyBytes>,
    blinding_r: &Bound<'_, PyBytes>,
) -> PyResult<Bound<'py, PyDict>> {
    let cv = pybytes_to_canonical_biguint(claimed_value, "claimed_value")?;
    let r = pybytes_to_canonical_biguint(randomness, "randomness")?;
    let bk = pybytes_to_canonical_biguint(blinding_k, "blinding_k")?;
    let br = pybytes_to_canonical_biguint(blinding_r, "blinding_r")?;
    let proof = generate_mod_proof(
        &params.inner,
        &commitment.inner,
        &cv,
        &cv,
        &r,
        shard_prime,
        &bk,
        &br,
    )
    .ok_or_else(|| PyValueError::new_err("mod proof generation failed"))?;
    mod_proof_to_dict(py, &proof)
}

#[pyfunction]
fn py_verify_mod_proof(
    params: &PyPublicParams,
    commitment: &PyIntegerCommitment,
    mod_proof_dict: &Bound<'_, PyDict>,
) -> PyResult<bool> {
    let proof = dict_to_mod_proof(mod_proof_dict)?;
    Ok(verify_mod_proof(&params.inner, &commitment.inner, &proof))
}

// ---------------------------------------------------------------------------
// VSS high-level
// ---------------------------------------------------------------------------

fn shard_share_to_dict<'py>(py: Python<'py>, share: &ShardShare) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("shard_index", share.shard_index)?;
    dict.set_item("prime", share.prime)?;
    dict.set_item("residue", share.residue)?;
    Ok(dict)
}

fn dict_to_shard_share(dict: &Bound<'_, PyDict>) -> PyResult<ShardShare> {
    let shard_index = dict
        .get_item("shard_index")?
        .ok_or_else(|| PyValueError::new_err("missing key: shard_index"))?
        .extract::<usize>()?;
    let prime = extract_u64(dict, "prime")?;
    let residue = extract_u64(dict, "residue")?;
    Ok(ShardShare {
        shard_index,
        prime,
        residue,
    })
}

fn vss_bundle_to_dict<'py>(py: Python<'py>, bundle: &VssBundle) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("secret", biguint_to_pybytes(py, &bundle.secret))?;
    dict.set_item(
        "lifted_secret",
        biguint_to_pybytes(py, &bundle.lifted_secret),
    )?;
    dict.set_item("lift_factor", biguint_to_pybytes(py, &bundle.lift_factor))?;
    dict.set_item("randomness", biguint_to_pybytes(py, &bundle.randomness))?;

    // commitment as bytes
    dict.set_item(
        "commitment_value",
        biguint_to_pybytes(py, &bundle.commitment.value),
    )?;

    // range_proof as a sub-dict
    let rp = range_proof_to_dict(py, &bundle.range_proof)?;
    dict.set_item("range_proof", rp)?;

    let public_mp = mod_proof_to_dict(py, &bundle.public_mod_proof)?;
    dict.set_item("public_mod_proof", public_mp)?;

    // mod_proofs as a list of dicts
    let mp_list = PyList::empty(py);
    for mp in &bundle.mod_proofs {
        let mp_dict = mod_proof_to_dict(py, mp)?;
        mp_list.append(mp_dict)?;
    }
    dict.set_item("mod_proofs", mp_list)?;

    // shares as a list of dicts
    let shares_list = PyList::empty(py);
    for share in &bundle.shares {
        let sd = shard_share_to_dict(py, share)?;
        shares_list.append(sd)?;
    }
    dict.set_item("shares", shares_list)?;

    Ok(dict)
}

fn dict_to_vss_bundle(dict: &Bound<'_, PyDict>) -> PyResult<VssBundle> {
    let secret = extract_biguint(dict, "secret")?;
    let lifted_secret = extract_biguint(dict, "lifted_secret")?;
    let lift_factor = extract_biguint(dict, "lift_factor")?;
    let randomness = extract_biguint(dict, "randomness")?;
    let commitment_value = extract_biguint(dict, "commitment_value")?;
    let commitment = IntegerCommitment {
        value: commitment_value,
    };

    let rp_item = dict
        .get_item("range_proof")?
        .ok_or_else(|| PyValueError::new_err("missing key: range_proof"))?;
    let rp_dict: Bound<'_, PyDict> = rp_item.downcast_into()?;
    let range_proof = dict_to_range_proof(&rp_dict)?;

    let public_mp_item = dict
        .get_item("public_mod_proof")?
        .ok_or_else(|| PyValueError::new_err("missing key: public_mod_proof"))?;
    let public_mp_dict: Bound<'_, PyDict> = public_mp_item.downcast_into()?;
    let public_mod_proof = dict_to_mod_proof(&public_mp_dict)?;

    let mp_item = dict
        .get_item("mod_proofs")?
        .ok_or_else(|| PyValueError::new_err("missing key: mod_proofs"))?;
    let mp_list: Bound<'_, PyList> = mp_item.downcast_into()?;
    let mut mod_proofs = Vec::with_capacity(mp_list.len());
    for item in mp_list.iter() {
        let mp_dict: Bound<'_, PyDict> = item.downcast_into()?;
        mod_proofs.push(dict_to_mod_proof(&mp_dict)?);
    }

    let shares_item = dict
        .get_item("shares")?
        .ok_or_else(|| PyValueError::new_err("missing key: shares"))?;
    let shares_list: Bound<'_, PyList> = shares_item.downcast_into()?;
    let mut shares = Vec::with_capacity(shares_list.len());
    for item in shares_list.iter() {
        let sd: Bound<'_, PyDict> = item.downcast_into()?;
        shares.push(dict_to_shard_share(&sd)?);
    }

    Ok(VssBundle {
        secret,
        lifted_secret,
        lift_factor,
        randomness,
        commitment,
        range_proof,
        public_mod_proof,
        mod_proofs,
        shares,
    })
}

#[pyfunction]
#[pyo3(signature = (params, secret, seed, context = None))]
fn py_prove_secret<'py>(
    py: Python<'py>,
    params: &PyPublicParams,
    secret: &Bound<'_, PyBytes>,
    seed: u64,
    context: Option<&Bound<'_, PyDict>>,
) -> PyResult<Bound<'py, PyDict>> {
    let s = pybytes_to_canonical_biguint(secret, "secret")?;
    let proof_context = proof_context_from_optional_dict(context)?;
    // `prove_secret` validates the parameters and the secret range and returns
    // an error (rather than panicking) when they are invalid.
    let bundle = if proof_context == ProofContext::empty() {
        prove_secret(&params.inner, s, seed)
    } else {
        prove_secret_with_context(&params.inner, s, seed, &proof_context)
    }
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    vss_bundle_to_dict(py, &bundle)
}

#[pyfunction]
#[pyo3(signature = (params, bundle_dict, context = None))]
fn py_verify_bundle(
    params: &PyPublicParams,
    bundle_dict: &Bound<'_, PyDict>,
    context: Option<&Bound<'_, PyDict>>,
) -> PyResult<bool> {
    let bundle = dict_to_vss_bundle(bundle_dict)?;
    let proof_context = proof_context_from_optional_dict(context)?;
    Ok(if proof_context == ProofContext::empty() {
        verify_bundle(&params.inner, &bundle)
    } else {
        verify_bundle_with_context(&params.inner, &bundle, &proof_context)
    })
}

#[pyfunction]
#[pyo3(signature = (shares_list, params = None))]
fn py_reconstruct_secret<'py>(
    py: Python<'py>,
    shares_list: &Bound<'_, PyList>,
    params: Option<&PyPublicParams>,
) -> PyResult<Py<PyBytes>> {
    let mut shares = Vec::with_capacity(shares_list.len());
    for item in shares_list.iter() {
        let sd: Bound<'_, PyDict> = item.downcast_into()?;
        shares.push(dict_to_shard_share(&sd)?);
    }
    let result = match params {
        Some(params) => reconstruct_secret(&params.inner, &shares),
        None => reconstruct_master_secret(&shares),
    }
    .map_err(|e| PyValueError::new_err(format!("reconstruction failed: {e}")))?;
    Ok(biguint_to_pybytes(py, &result))
}

#[pyfunction(name = "generate_sr25519_vrf_keypair")]
#[pyo3(signature = (seed = None))]
fn py_generate_sr25519_vrf_keypair<'py>(
    py: Python<'py>,
    seed: Option<&Bound<'_, PyBytes>>,
) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let (pair, seed_bytes) = match seed {
        Some(seed) => {
            let seed_bytes = extract_32_bytes(seed, "seed")?;
            (sr25519::Pair::from_seed(&seed_bytes), seed_bytes)
        }
        None => {
            let (pair, seed_bytes) = sr25519::Pair::generate();
            (pair, seed_bytes)
        }
    };

    Ok((
        PyBytes::new(py, pair.public().as_ref()).unbind(),
        PyBytes::new(py, &seed_bytes).unbind(),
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
    let seed_bytes = extract_32_bytes(seed, "seed")?;
    let block_hash_bytes = extract_32_bytes(block_hash, "block_hash")?;
    let pair = sr25519::Pair::from_seed(&seed_bytes);
    let input = build_vrf_input(task_id, epoch, shard_index, &block_hash_bytes);
    let signature = pair.vrf_sign(&input.clone().into_sign_data());
    let output = pair.make_bytes::<32>(b"FLCHAIN-AUDIT-SCORE-V1", &input);

    let dict = PyDict::new(py);
    dict.set_item(
        "pre_output",
        PyBytes::new(py, &signature.pre_output.encode()),
    )?;
    dict.set_item("proof", PyBytes::new(py, &signature.proof.encode()))?;
    dict.set_item("output", PyBytes::new(py, &output))?;
    Ok(dict)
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
    if pre_output.as_bytes().len() != 32 {
        return Err(PyValueError::new_err("pre_output must be exactly 32 bytes"));
    }
    if proof.as_bytes().len() != 64 {
        return Err(PyValueError::new_err("proof must be exactly 64 bytes"));
    }
    let pre_output = VrfPreOutput::decode(&mut &pre_output.as_bytes()[..])
        .map_err(|_| PyValueError::new_err("invalid sr25519 VRF pre_output"))?;
    let proof = VrfProof::decode(&mut &proof.as_bytes()[..])
        .map_err(|_| PyValueError::new_err("invalid sr25519 VRF proof"))?;
    let signature = VrfSignature { pre_output, proof };
    let input = build_vrf_input(task_id, epoch, shard_index, &block_hash);
    let public = Public::from_raw(public_key);
    if !public.vrf_verify(&input.clone().into_sign_data(), &signature) {
        return Ok(None);
    }
    let output = public
        .make_bytes::<32>(b"FLCHAIN-AUDIT-SCORE-V1", &input, &signature.pre_output)
        .map_err(|_| PyValueError::new_err("could not derive sr25519 VRF output"))?;
    Ok(Some(PyBytes::new(py, &output).unbind()))
}

#[pyfunction(name = "generate_x25519_keypair")]
fn py_generate_x25519_keypair<'py>(py: Python<'py>) -> (Py<PyBytes>, Py<PyBytes>) {
    let keypair = generate_dh_keypair();
    (
        PyBytes::new(py, &keypair.private_key).unbind(),
        PyBytes::new(py, &keypair.public_key).unbind(),
    )
}

#[pyfunction(name = "x25519_public_key_from_private")]
fn py_x25519_public_key_from_private<'py>(
    py: Python<'py>,
    private_key: &Bound<'_, PyBytes>,
) -> PyResult<Py<PyBytes>> {
    let private_key = extract_32_bytes(private_key, "private_key")?;
    Ok(PyBytes::new(py, &public_key_from_private(&private_key)).unbind())
}

#[pyfunction(name = "derive_x25519_mask")]
#[pyo3(signature = (private_key, peer_public_key, round_id, mask_bytes = 6))]
fn py_derive_x25519_mask(
    private_key: &Bound<'_, PyBytes>,
    peer_public_key: &Bound<'_, PyBytes>,
    round_id: u64,
    mask_bytes: usize,
) -> PyResult<u64> {
    let private_key = extract_32_bytes(private_key, "private_key")?;
    let peer_public_key = extract_32_bytes(peer_public_key, "peer_public_key")?;
    derive_pairwise_mask(&private_key, &peer_public_key, round_id, mask_bytes)
        .map_err(|err| PyValueError::new_err(err.to_string()))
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
fn py_derive_x25519_mask_for_pair(
    private_key: &Bound<'_, PyBytes>,
    own_worker_id: &str,
    own_public_key: &Bound<'_, PyBytes>,
    peer_worker_id: &str,
    peer_public_key: &Bound<'_, PyBytes>,
    round_id: u64,
    mask_bytes: usize,
) -> PyResult<u64> {
    let private_key = extract_32_bytes(private_key, "private_key")?;
    let own_public_key = extract_32_bytes(own_public_key, "own_public_key")?;
    let peer_public_key = extract_32_bytes(peer_public_key, "peer_public_key")?;
    derive_pairwise_mask_with_context(
        &private_key,
        own_worker_id,
        &own_public_key,
        peer_worker_id,
        &peer_public_key,
        round_id,
        mask_bytes,
    )
    .map_err(|err| PyValueError::new_err(err.to_string()))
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
    let private_key = extract_32_bytes(private_key, "private_key")?;
    let own_public_key = extract_32_bytes(own_public_key, "own_public_key")?;
    let mut peers: HashMap<String, [u8; 32]> = HashMap::with_capacity(peer_public_keys.len());
    for (peer_id, pk) in peer_public_keys {
        let bound = pk.bind(py);
        peers.insert(peer_id, extract_32_bytes(bound, "peer_public_key")?);
    }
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
    .map_err(|err| PyValueError::new_err(err.to_string()))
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
    let private_key = extract_32_bytes(private_key, "private_key")?;
    let own_public_key = extract_32_bytes(own_public_key, "own_public_key")?;
    let peer_public_key = extract_32_bytes(peer_public_key, "peer_public_key")?;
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
    .map_err(|err| PyValueError::new_err(err.to_string()))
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
    let keypair = generate_identity_keypair().map_err(|e| PyValueError::new_err(e.to_string()))?;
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
    let sk = extract_32_bytes(signing_key, "signing_key")?;
    Ok(PyBytes::new(py, &identity_public_key(&sk)).unbind())
}

#[pyfunction(name = "shamir_split_key")]
fn py_shamir_split_key<'py>(
    py: Python<'py>,
    secret: &Bound<'_, PyBytes>,
    threshold: u8,
    holder_ids: Vec<u8>,
) -> PyResult<Bound<'py, PyList>> {
    let secret = extract_32_bytes(secret, "secret")?;
    let shares = split_secret(&secret, threshold, &holder_ids)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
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
    let transcript = key_share_transcript_v2(&context, secret_kind, &dealer, &holder, &share);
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
    let signing_key = extract_32_bytes(signing_key, "signing_key")?;
    let (context, secret_kind, dealer) = key_share_v2_common_from_dict(context)?;
    let (holder, share) = key_share_v2_payload_from_dict(share)?;
    let signature = sign_key_share_v2(
        &signing_key,
        &context,
        secret_kind,
        &dealer,
        &holder,
        &share,
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &signature).unbind())
}

/// Verify one canonical V2 share. A well-formed but invalid signature returns
/// `False`; structurally invalid inputs raise `ValueError`.
#[pyfunction(name = "verify_key_share_v2")]
fn py_verify_key_share_v2(
    context: &Bound<'_, PyDict>,
    share: &Bound<'_, PyDict>,
    signature: &Bound<'_, PyBytes>,
) -> PyResult<bool> {
    let signature = extract_64_bytes(signature, "signature")?;
    let (context, secret_kind, dealer) = key_share_v2_common_from_dict(context)?;
    let (holder, share) = key_share_v2_payload_from_dict(share)?;
    match verify_key_share_v2(&context, secret_kind, &dealer, &holder, &share, &signature) {
        Ok(()) => Ok(true),
        Err(privacy_crate::SecureAggError::InvalidShareSignature(_)) => Ok(false),
        Err(e) => Err(PyValueError::new_err(e.to_string())),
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
        let dict: Bound<'_, PyDict> = item.downcast_into()?;
        signed.push(signed_key_share_v2_from_dict(&dict)?);
    }
    let secret = reconstruct_threshold_secret_v2(&context, secret_kind, &dealer, &signed)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &secret).unbind())
}

#[pyfunction(name = "sign_key_shares")]
fn py_sign_key_shares<'py>(
    py: Python<'py>,
    signing_key: &Bound<'_, PyBytes>,
    round: u64,
    dealer: &Bound<'_, PyDict>,
    shares: &Bound<'_, PyList>,
) -> PyResult<Bound<'py, PyList>> {
    let sk = extract_32_bytes(signing_key, "signing_key")?;
    let dealer = dealer_from_dict(dealer)?;
    let mut key_shares = Vec::with_capacity(shares.len());
    for item in shares.iter() {
        let dict: Bound<'_, PyDict> = item.downcast_into()?;
        key_shares.push(key_share_from_dict(&dict)?);
    }
    let signed = sign_key_shares(&sk, round, &dealer, &key_shares)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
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
    round: u64,
    dealer: &Bound<'_, PyDict>,
    signed_share: &Bound<'_, PyDict>,
) -> PyResult<bool> {
    let dealer = dealer_from_dict(dealer)?;
    let signed = signed_share_from_dict(signed_share)?;
    match verify_key_share(round, &dealer, &signed) {
        Ok(_) => Ok(true),
        Err(privacy_crate::SecureAggError::InvalidShareSignature(_)) => Ok(false),
        Err(e) => Err(PyValueError::new_err(e.to_string())),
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
    let key = reconstruct_dropped_key(round, &dealer, threshold, &signed)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &key).unbind())
}

/// Recover the true survivor aggregate, verifying and cancelling every
/// dropped worker's pairwise masks from `threshold`-of-`n` signed shares.
///
/// `dropped` is a list of dicts: `{"dealer": {...}, "threshold": int,
/// "shares": [signed-share-dict, ...]}`.
#[pyfunction(name = "recover_aggregate")]
fn py_recover_aggregate(
    round: u64,
    survivor_masked_values: &Bound<'_, PyDict>,
    survivor_public_keys: &Bound<'_, PyDict>,
    dropped: &Bound<'_, PyList>,
) -> PyResult<i64> {
    let masked = masked_value_map_from_dict(survivor_masked_values)?;
    let survivor_keys = pubkey_map_from_dict(survivor_public_keys)?;

    let mut dropped_workers = Vec::with_capacity(dropped.len());
    for item in dropped.iter() {
        let dict: Bound<'_, PyDict> = item.downcast_into()?;
        let dealer_item = dict
            .get_item("dealer")?
            .ok_or_else(|| PyValueError::new_err("missing key: dealer"))?;
        let dealer_dict: Bound<'_, PyDict> = dealer_item.downcast_into()?;
        let dealer = dealer_from_dict(&dealer_dict)?;
        let threshold = dict
            .get_item("threshold")?
            .ok_or_else(|| PyValueError::new_err("missing key: threshold"))?
            .extract::<u8>()?;
        let shares_item = dict
            .get_item("shares")?
            .ok_or_else(|| PyValueError::new_err("missing key: shares"))?;
        let shares_list: Bound<'_, PyList> = shares_item.downcast_into()?;
        let submitted_shares = signed_shares_from_list(&shares_list)?;
        dropped_workers.push(DroppedWorker {
            dealer,
            threshold,
            submitted_shares,
        });
    }

    recover_aggregate(round, &masked, &survivor_keys, &dropped_workers)
        .map_err(|e| PyValueError::new_err(e.to_string()))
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

#[pymodule]
fn flchain_privacy(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyPublicParams>()?;
    m.add_class::<PyIntegerCommitment>()?;
    m.add_class::<PyRdpAccountant>()?;

    m.add_function(wrap_pyfunction!(py_commit_integer, m)?)?;
    m.add_function(wrap_pyfunction!(py_generate_range_proof, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_range_proof, m)?)?;
    m.add_function(wrap_pyfunction!(py_generate_mod_proof, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_mod_proof, m)?)?;
    m.add_function(wrap_pyfunction!(py_prove_secret, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_bundle, m)?)?;
    m.add_function(wrap_pyfunction!(py_reconstruct_secret, m)?)?;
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

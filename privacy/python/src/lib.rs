extern crate flchain_privacy as privacy_crate;

use codec::Encode;
use num_bigint::BigUint;
use num_traits::One;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use sp_core::Pair;
use sp_core::crypto::VrfSecret;
use sp_core::sr25519::{self, vrf::VrfInput};

use privacy_crate::nizk::{AuxiliaryCommitment, SquareProof};
use privacy_crate::{
    IntegerCommitment, ModProof, ProofContext, PublicParams, RangeProof, RdpAccountant, ShardShare,
    VssBundle, commit_integer, derive_pairwise_mask, derive_pairwise_mask_with_context,
    generate_dh_keypair, generate_mod_proof, generate_range_proof, prove_secret,
    prove_secret_with_context, reconstruct_master_secret, reconstruct_secret, verify_bundle,
    verify_bundle_with_context, verify_mod_proof, verify_range_proof,
};

// ---------------------------------------------------------------------------
// Helpers: BigUint <-> Python bytes
// ---------------------------------------------------------------------------

fn biguint_to_pybytes(py: Python<'_>, v: &BigUint) -> Py<PyBytes> {
    let bytes = v.to_bytes_be();
    PyBytes::new(py, if bytes.is_empty() { &[0u8] } else { &bytes }).unbind()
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

fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n < 4 {
        return true;
    }
    if n % 2 == 0 || n % 3 == 0 {
        return false;
    }
    let mut i = 5u64;
    while i * i <= n {
        if n % i == 0 || n % (i + 2) == 0 {
            return false;
        }
        i += 6;
    }
    true
}

fn largest_demo_lift_prime(upper_bound: u64, shard_primes: &[u64]) -> u64 {
    let mut candidate = upper_bound.saturating_sub(1);
    if candidate % 2 == 0 {
        candidate = candidate.saturating_sub(1);
    }
    while candidate >= 3 {
        if is_prime_u64(candidate) && !shard_primes.contains(&candidate) {
            return candidate;
        }
        candidate = candidate.saturating_sub(2);
    }
    2
}

fn extract_32_bytes(bytes: &Bound<'_, PyBytes>, field: &str) -> PyResult<[u8; 32]> {
    bytes
        .as_bytes()
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{field} must be exactly 32 bytes")))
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
    if s >= BigUint::from(params.inner.lift_prime) {
        return Err(PyValueError::new_err("secret must be less than lift_prime"));
    }
    let proof_context = proof_context_from_optional_dict(context)?;
    let bundle = if proof_context == ProofContext::empty() {
        prove_secret(&params.inner, s, seed)
    } else {
        prove_secret_with_context(&params.inner, s, seed, &proof_context)
    };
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

#[pyfunction(name = "generate_x25519_keypair")]
fn py_generate_x25519_keypair<'py>(py: Python<'py>) -> (Py<PyBytes>, Py<PyBytes>) {
    let keypair = generate_dh_keypair();
    (
        PyBytes::new(py, &keypair.private_key).unbind(),
        PyBytes::new(py, &keypair.public_key).unbind(),
    )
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
    m.add_function(wrap_pyfunction!(py_generate_x25519_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_x25519_mask, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_x25519_mask_for_pair, m)?)?;

    Ok(())
}

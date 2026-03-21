use crate as flchain_fl_pow;

use frame_support::{
    BoundedVec, assert_ok, construct_runtime, derive_impl, parameter_types, traits::ConstU32,
};
use sp_runtime::{BuildStorage, Perbill};

use flchain_privacy::{PublicParams, VssBundle, prove_secret};
use flchain_task_registry::{CreateTaskParams, ModelSpec, TaskStatus, TrainingTask};
use num_bigint::BigUint;

use crate::{
    AuxiliaryCommitmentPayloadData, GradientCommitment, GradientCommitmentData,
    IntegerCommitmentPayloadData, ModProofPayloadData, PublicParamsPayload,
    PublicParamsPayloadData, RangeProofPayloadData, SquareProofPayloadData, VerificationContext,
    VerificationError, VrfOutput, WorkerRecord, adjust_difficulty, verify_commitment,
};

type Block = frame_system::mocking::MockBlock<Test>;
type ProofBlob = BoundedVec<u8, ConstU32<512>>;

construct_runtime!(
    pub enum Test {
        System: frame_system,
        TaskRegistry: flchain_task_registry,
        FlPow: flchain_fl_pow,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = u64;
}

impl flchain_task_registry::Config for Test {
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    type MaxAssignmentsPerTask = ConstU32<64>;
}

parameter_types! {
    pub const AuditProbability: Perbill = Perbill::from_percent(5);
    pub const MaxNormDeviationMultiplier: u128 = 3;
}

impl crate::Config for Test {
    type MaxProofBytes = ConstU32<512>;
    type MaxVerifiedCommitmentsPerTask = ConstU32<64>;
    type MinTrainSteps = ConstU32<50>;
    type AuditProbability = AuditProbability;
    type MaxNormDeviationMultiplier = MaxNormDeviationMultiplier;
}

fn new_test_ext() -> sp_io::TestExternalities {
    frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .expect("mock storage")
        .into()
}

fn task(params: &PublicParams) -> TrainingTask {
    TrainingTask {
        id: 1,
        epoch: 4,
        model_hash: [3u8; 32],
        model: ModelSpec {
            name: b"gpt-7b".to_vec(),
            parameter_count: 7_000_000_000,
            num_shards: params.crt_primes.len() as u16,
            model_hash: [3u8; 32],
        },
        min_train_steps: 50,
        crt_primes: params.crt_primes.clone(),
        status: TaskStatus::Assigned,
    }
}

fn encode_biguint(value: &BigUint) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    if bytes.is_empty() { vec![0] } else { bytes }
}

fn encode_public_params(params: &PublicParams) -> PublicParamsPayload {
    PublicParamsPayloadData {
        rsa_modulus: encode_biguint(&params.rsa_modulus),
        generator_g: encode_biguint(&params.generator_g),
        generator_h: encode_biguint(&params.generator_h),
        threshold: params.threshold as u16,
        randomness_bound_l: params.randomness_bound_l,
    }
}

fn encode_aux_commitment(
    aux: &flchain_privacy::AuxiliaryCommitment,
) -> AuxiliaryCommitmentPayloadData<Vec<u8>> {
    AuxiliaryCommitmentPayloadData {
        value: encode_biguint(&aux.value),
        square_proof: SquareProofPayloadData {
            root_commitment: encode_biguint(&aux.square_proof.root_commitment),
            t_root: encode_biguint(&aux.square_proof.t_root),
            t_consistency: encode_biguint(&aux.square_proof.t_consistency),
            z_w: encode_biguint(&aux.square_proof.z_w),
            z_r: encode_biguint(&aux.square_proof.z_r),
        },
    }
}

fn encode_range_proof(
    proof: &flchain_privacy::RangeProof,
) -> RangeProofPayloadData<Vec<u8>> {
    let lower: [AuxiliaryCommitmentPayloadData<Vec<u8>>; 4] = core::array::from_fn(|i| {
        encode_aux_commitment(&proof.lower[i])
    });
    let upper: [AuxiliaryCommitmentPayloadData<Vec<u8>>; 4] = core::array::from_fn(|i| {
        encode_aux_commitment(&proof.upper[i])
    });
    RangeProofPayloadData {
        claimed_value: proof.claimed_value.clone().try_into().expect("u128 value"),
        lower,
        upper,
    }
}

fn encode_commitment(
    task: &TrainingTask,
    bundle: &VssBundle,
    worker: Vec<u8>,
    shard_index: u16,
    num_steps: u32,
) -> GradientCommitment {
    GradientCommitmentData {
        worker,
        task_id: task.id,
        shard_index,
        epoch: task.epoch,
        gradient_commitment: IntegerCommitmentPayloadData {
            value: encode_biguint(&bundle.commitment.value),
        },
        range_proof: encode_range_proof(&bundle.range_proof),
        mod_proof: ModProofPayloadData {
            claimed_value: bundle.secret.clone().try_into().expect("u128 secret"),
            shard_prime: bundle.mod_proofs[shard_index as usize].shard_prime,
            shard_residue: bundle.mod_proofs[shard_index as usize].shard_residue,
            commitment_t: encode_biguint(&bundle.mod_proofs[shard_index as usize].commitment_t),
            response_zk: encode_biguint(&bundle.mod_proofs[shard_index as usize].response_zk),
            response_zr: encode_biguint(&bundle.mod_proofs[shard_index as usize].response_zr),
        },
        gradient_norm_quantized: bundle.secret.clone().try_into().expect("u128 secret"),
        num_samples: 128,
        num_steps,
        dp_noise_commitment: [1u8; 32],
        vrf_output: [2u8; 32],
        submitted_at: 99,
        model_hash: task.model_hash,
    }
}

fn bounded(bytes: Vec<u8>) -> ProofBlob {
    BoundedVec::try_from(bytes).expect("bounded proof bytes")
}

fn encode_aux_commitment_bounded(
    aux: &flchain_privacy::AuxiliaryCommitment,
) -> AuxiliaryCommitmentPayloadData<ProofBlob> {
    AuxiliaryCommitmentPayloadData {
        value: bounded(encode_biguint(&aux.value)),
        square_proof: SquareProofPayloadData {
            root_commitment: bounded(encode_biguint(&aux.square_proof.root_commitment)),
            t_root: bounded(encode_biguint(&aux.square_proof.t_root)),
            t_consistency: bounded(encode_biguint(&aux.square_proof.t_consistency)),
            z_w: bounded(encode_biguint(&aux.square_proof.z_w)),
            z_r: bounded(encode_biguint(&aux.square_proof.z_r)),
        },
    }
}

fn encode_range_proof_bounded(
    proof: &flchain_privacy::RangeProof,
) -> RangeProofPayloadData<ProofBlob> {
    let lower: [AuxiliaryCommitmentPayloadData<ProofBlob>; 4] = core::array::from_fn(|i| {
        encode_aux_commitment_bounded(&proof.lower[i])
    });
    let upper: [AuxiliaryCommitmentPayloadData<ProofBlob>; 4] = core::array::from_fn(|i| {
        encode_aux_commitment_bounded(&proof.upper[i])
    });
    RangeProofPayloadData {
        claimed_value: proof.claimed_value.clone().try_into().expect("u128 value"),
        lower,
        upper,
    }
}

#[test]
fn commitment_verifies_for_valid_submission() {
    let params = PublicParams::demo(4, 3);
    let task = task(&params);
    let bundle = prove_secret(&params, BigUint::from(12_345u32), 19);
    let commitment = encode_commitment(&task, &bundle, b"worker-1".to_vec(), 0, 60);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 12_300,
            std_norm_quantized: 100,
        }),
        ..VerificationContext::default()
    };

    let outcome =
        verify_commitment(&commitment, &task, &encode_public_params(&params), &context).unwrap();
    assert!(outcome.audit_score.deconstruct() <= Perbill::one().deconstruct());
}

#[test]
fn insufficient_steps_are_rejected() {
    let params = PublicParams::demo(3, 2);
    let task = task(&params);
    let bundle = prove_secret(&params, BigUint::from(2_222u32), 21);
    let commitment = encode_commitment(&task, &bundle, b"worker-1".to_vec(), 1, 10);
    let context = VerificationContext {
        worker_record: Some(WorkerRecord {
            avg_norm_quantized: 2_200,
            std_norm_quantized: 25,
        }),
        ..VerificationContext::default()
    };

    let error = verify_commitment(&commitment, &task, &encode_public_params(&params), &context)
        .unwrap_err();
    assert_eq!(error, VerificationError::InsufficientSteps);
}

#[test]
fn pallet_verifies_and_stores_commitments() {
    new_test_ext().execute_with(|| {
        let params = PublicParams::demo(4, 3);
        let bundle = prove_secret(&params, BigUint::from(12_345u32), 19);

        assert_ok!(TaskRegistry::register_worker(
            RuntimeOrigin::signed(1),
            80,
            5_000,
            9_900,
            4,
        ));
        assert_ok!(TaskRegistry::create_task(
            RuntimeOrigin::root(),
            CreateTaskParams {
                epoch: 4,
                model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                parameter_count: 7_000_000_000,
                num_shards: 4,
                model_hash: [3u8; 32],
                min_train_steps: 50,
                crt_primes: BoundedVec::try_from(vec![59u64, 61, 67, 71]).expect("crt primes"),
            },
        ));
        assert_ok!(FlPow::set_public_params(
            RuntimeOrigin::root(),
            0,
            PublicParamsPayloadData {
                rsa_modulus: bounded(encode_biguint(&params.rsa_modulus)),
                generator_g: bounded(encode_biguint(&params.generator_g)),
                generator_h: bounded(encode_biguint(&params.generator_h)),
                threshold: params.threshold as u16,
                randomness_bound_l: params.randomness_bound_l,
            },
        ));
        assert_ok!(FlPow::update_worker_record(
            RuntimeOrigin::root(),
            1u64,
            12_300,
            100,
        ));

        let task = TaskRegistry::tasks(0).expect("task stored");
        let commitment = GradientCommitmentData {
            worker: 1u64,
            task_id: task.id,
            shard_index: 0,
            epoch: task.epoch,
            gradient_commitment: IntegerCommitmentPayloadData {
                value: bounded(encode_biguint(&bundle.commitment.value)),
            },
            range_proof: encode_range_proof_bounded(&bundle.range_proof),
            mod_proof: ModProofPayloadData {
                claimed_value: 12_345,
                shard_prime: bundle.mod_proofs[0].shard_prime,
                shard_residue: bundle.mod_proofs[0].shard_residue,
                commitment_t: bounded(encode_biguint(&bundle.mod_proofs[0].commitment_t)),
                response_zk: bounded(encode_biguint(&bundle.mod_proofs[0].response_zk)),
                response_zr: bounded(encode_biguint(&bundle.mod_proofs[0].response_zr)),
            },
            gradient_norm_quantized: 12_345,
            num_samples: 128,
            num_steps: 60,
            dp_noise_commitment: [1u8; 32],
            vrf_output: [2u8; 32],
            submitted_at: 99,
            model_hash: task.model_hash,
        };

        assert_ok!(FlPow::submit_commitment(
            RuntimeOrigin::signed(1),
            commitment,
        ));
        assert_eq!(FlPow::verified_commitments(0).len(), 1);
    });
}

#[test]
fn difficulty_adjustment_is_clamped() {
    assert_eq!(adjust_difficulty(100, 10_000, 30_000), 75);
    assert_eq!(adjust_difficulty(100, 100_000, 30_000), 125);
}

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod nonce;

use alloc::string::String;
use alloc::vec;
use frame_support::genesis_builder_helper;
use frame_support::{construct_runtime, derive_impl, parameter_types, traits::ConstU32};
use flchain_dpos as pallet_dpos;
use flchain_fl_pow as pallet_fl_pow;
use flchain_rewards as pallet_rewards;
use flchain_task_registry as pallet_task_registry;
use pallet_sudo as pallet_sudo;
use nonce::LenientCheckNonce;
use sp_api::impl_runtime_apis;
use sp_core::OpaqueMetadata;
use sp_runtime::{
    ApplyExtrinsicResult, MultiSignature, Perbill, generic,
    traits::{BlakeTwo256, Block as BlockT, IdentifyAccount, Verify},
    transaction_validity::TransactionSource,
};
use sp_std::borrow::Cow;
use sp_std::vec::Vec;
use sp_version::RuntimeVersion;

#[cfg(feature = "std")]
include!(concat!(env!("OUT_DIR"), "/wasm_binary.rs"));

pub type Signature = MultiSignature;
pub type AccountId = <<Signature as Verify>::Signer as IdentifyAccount>::AccountId;
pub type Address = sp_runtime::MultiAddress<AccountId, ()>;
pub type Nonce = u32;
pub type SignedExtra = (
    frame_system::CheckNonZeroSender<Runtime>,
    frame_system::CheckSpecVersion<Runtime>,
    frame_system::CheckTxVersion<Runtime>,
    frame_system::CheckGenesis<Runtime>,
    frame_system::CheckEra<Runtime>,
    LenientCheckNonce<Runtime>,
    frame_system::CheckWeight<Runtime>,
);
pub type Header = generic::Header<u64, BlakeTwo256>;
pub type UncheckedExtrinsic =
    generic::UncheckedExtrinsic<Address, RuntimeCall, Signature, SignedExtra>;
pub type Block = generic::Block<Header, UncheckedExtrinsic>;

#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: Cow::Borrowed("flchain"),
    impl_name: Cow::Borrowed("flchain-dev"),
    authoring_version: 1,
    spec_version: 1,
    impl_version: 1,
    apis: RUNTIME_API_VERSIONS,
    transaction_version: 1,
    system_version: 1,
};

#[cfg(feature = "std")]
pub fn native_version() -> sp_version::NativeVersion {
    sp_version::NativeVersion {
        runtime_version: VERSION,
        can_author_with: Default::default(),
    }
}

parameter_types! {
    pub Version: RuntimeVersion = VERSION;
    pub const AuditProbability: Perbill = Perbill::from_percent(5);
    pub const MaxNormDeviationMultiplier: u128 = 3;
}

construct_runtime!(
    pub enum Runtime {
        System: frame_system,
        Sudo: pallet_sudo,
        Dpos: pallet_dpos,
        TaskRegistry: pallet_task_registry,
        FlPow: pallet_fl_pow,
        Rewards: pallet_rewards,
    }
);

#[derive_impl(frame_system::config_preludes::SolochainDefaultConfig)]
impl frame_system::Config for Runtime {
    type Block = Block;
    type Version = Version;
}

impl pallet_sudo::Config for Runtime {
    type RuntimeCall = RuntimeCall;
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
}

impl pallet_dpos::Config for Runtime {
    type MaxCandidates = ConstU32<128>;
    type MaxActiveDelegates = ConstU32<21>;
}

impl pallet_task_registry::Config for Runtime {
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    type MaxAssignmentsPerTask = ConstU32<64>;
}

impl pallet_fl_pow::Config for Runtime {
    type MaxProofBytes = ConstU32<512>;
    type MaxVerifiedCommitmentsPerTask = ConstU32<64>;
    type MinTrainSteps = ConstU32<50>;
    type AuditProbability = AuditProbability;
    type MaxNormDeviationMultiplier = MaxNormDeviationMultiplier;
}

impl pallet_rewards::Config for Runtime {
    type MaxRewardRecipients = ConstU32<32>;
    type MaxSlashHistory = ConstU32<16>;
}

pub type Executive = frame_executive::Executive<
    Runtime,
    Block,
    frame_system::ChainContext<Runtime>,
    Runtime,
    AllPalletsWithSystem,
>;

impl_runtime_apis! {
    impl sp_api::Core<Block> for Runtime {
        fn version() -> RuntimeVersion {
            VERSION
        }

        fn execute_block(block: <Block as BlockT>::LazyBlock) {
            Executive::execute_block(block);
        }

        fn initialize_block(header: &<Block as BlockT>::Header) -> sp_runtime::ExtrinsicInclusionMode {
            Executive::initialize_block(header)
        }
    }

    impl sp_api::Metadata<Block> for Runtime {
        fn metadata() -> OpaqueMetadata {
            OpaqueMetadata::new(Runtime::metadata().into())
        }

        fn metadata_at_version(version: u32) -> Option<OpaqueMetadata> {
            Runtime::metadata_at_version(version)
        }

        fn metadata_versions() -> Vec<u32> {
            Runtime::metadata_versions()
        }
    }

    impl sp_block_builder::BlockBuilder<Block> for Runtime {
        fn apply_extrinsic(extrinsic: <Block as BlockT>::Extrinsic) -> ApplyExtrinsicResult {
            Executive::apply_extrinsic(extrinsic)
        }

        fn finalize_block() -> <Block as BlockT>::Header {
            Executive::finalize_block()
        }

        fn inherent_extrinsics(data: sp_inherents::InherentData) -> Vec<<Block as BlockT>::Extrinsic> {
            data.create_extrinsics()
        }

        fn check_inherents(
            block: <Block as BlockT>::LazyBlock,
            data: sp_inherents::InherentData,
        ) -> sp_inherents::CheckInherentsResult {
            data.check_extrinsics(&block)
        }
    }

    impl sp_transaction_pool::runtime_api::TaggedTransactionQueue<Block> for Runtime {
        fn validate_transaction(
            source: TransactionSource,
            tx: <Block as BlockT>::Extrinsic,
            block_hash: <Block as BlockT>::Hash,
        ) -> sp_runtime::transaction_validity::TransactionValidity {
            Executive::validate_transaction(source, tx, block_hash)
        }
    }

    impl frame_system_rpc_runtime_api::AccountNonceApi<Block, AccountId, Nonce> for Runtime {
        fn account_nonce(account: AccountId) -> Nonce {
            System::account_nonce(account)
        }
    }

    impl sp_session::SessionKeys<Block> for Runtime {
        fn generate_session_keys(_seed: Option<Vec<u8>>) -> Vec<u8> {
            Vec::new()
        }

        fn decode_session_keys(
            _encoded: Vec<u8>,
        ) -> Option<Vec<(Vec<u8>, sp_core::crypto::KeyTypeId)>> {
            Some(Vec::new())
        }
    }

    impl sp_genesis_builder::GenesisBuilder<Block> for Runtime {
        fn build_state(json: Vec<u8>) -> sp_genesis_builder::Result {
            genesis_builder_helper::build_state::<RuntimeGenesisConfig>(json)
        }

        fn get_preset(id: &Option<sp_genesis_builder::PresetId>) -> Option<Vec<u8>> {
            genesis_builder_helper::get_preset::<RuntimeGenesisConfig>(id, |name| {
                preset_for_name(name)
            })
        }

        fn preset_names() -> Vec<sp_genesis_builder::PresetId> {
            vec![
                String::from(sp_genesis_builder::DEV_RUNTIME_PRESET),
                String::from(sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET),
            ]
        }
    }
}

fn preset_for_name(name: &sp_genesis_builder::PresetId) -> Option<Vec<u8>> {
    match name.as_str() {
        sp_genesis_builder::DEV_RUNTIME_PRESET =>
            Some(serde_json::to_vec(&RuntimeGenesisConfig::default()).ok()?),
        sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET =>
            Some(serde_json::to_vec(&RuntimeGenesisConfig::default()).ok()?),
        _ => None,
    }
}

#[cfg(any(test, feature = "std"))]
pub fn new_test_ext() -> sp_io::TestExternalities {
    use sp_runtime::BuildStorage;
    frame_system::GenesisConfig::<Runtime>::default()
        .build_storage()
        .expect("runtime storage")
        .into()
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use frame_support::assert_ok;

    use super::{AccountId, Dpos, FlPow, Rewards, RuntimeOrigin, TaskRegistry, new_test_ext};
    use flchain_fl_pow::{
        AuxiliaryCommitmentPayloadData, GradientCommitmentData, IntegerCommitmentPayloadData,
        ModProofPayloadData, PublicParamsPayloadData, RangeProofPayloadData,
        SquareProofPayloadData, VrfOutput,
    };
    use flchain_privacy::{PublicParams, prove_secret};
    use flchain_rewards::{RewardRecipient, SlashReason};
    use flchain_task_registry::CreateTaskParams;
    use frame_support::BoundedVec;
    use num_bigint::BigUint;

    fn account(seed: u8) -> AccountId {
        sp_runtime::AccountId32::new([seed; 32])
    }

    type ProofBlob = BoundedVec<u8, frame_support::traits::ConstU32<512>>;

    fn bounded_bytes(bytes: Vec<u8>) -> ProofBlob {
        BoundedVec::try_from(bytes).expect("bounded proof bytes")
    }

    fn encode_biguint_bytes(value: &BigUint) -> Vec<u8> {
        let bytes = value.to_bytes_be();
        if bytes.is_empty() { vec![0] } else { bytes }
    }

    fn encode_aux_bounded(
        aux: &flchain_privacy::AuxiliaryCommitment,
    ) -> AuxiliaryCommitmentPayloadData<ProofBlob> {
        AuxiliaryCommitmentPayloadData {
            value: bounded_bytes(encode_biguint_bytes(&aux.value)),
            square_proof: SquareProofPayloadData {
                root_commitment: bounded_bytes(encode_biguint_bytes(&aux.square_proof.root_commitment)),
                t_root: bounded_bytes(encode_biguint_bytes(&aux.square_proof.t_root)),
                t_consistency: bounded_bytes(encode_biguint_bytes(&aux.square_proof.t_consistency)),
                z_w: bounded_bytes(encode_biguint_bytes(&aux.square_proof.z_w)),
                z_r: bounded_bytes(encode_biguint_bytes(&aux.square_proof.z_r)),
            },
        }
    }

    fn encode_range_proof_bounded(
        proof: &flchain_privacy::RangeProof,
    ) -> RangeProofPayloadData<ProofBlob> {
        let lower: [AuxiliaryCommitmentPayloadData<ProofBlob>; 4] = core::array::from_fn(|i| {
            encode_aux_bounded(&proof.lower[i])
        });
        let upper: [AuxiliaryCommitmentPayloadData<ProofBlob>; 4] = core::array::from_fn(|i| {
            encode_aux_bounded(&proof.upper[i])
        });
        RangeProofPayloadData {
            claimed_value: proof.claimed_value.clone().try_into().expect("u128 value"),
            lower,
            upper,
        }
    }

    #[test]
    fn runtime_wires_rewards_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);

            assert_ok!(Rewards::fund_account(
                RuntimeOrigin::signed(alice.clone()),
                1_000
            ));
            assert_ok!(Rewards::distribute_rewards(
                RuntimeOrigin::root(),
                BoundedVec::try_from(vec![RewardRecipient {
                    account: alice.clone(),
                    amount: 250,
                    contribution_score: 9_000,
                }])
                .expect("bounded reward vec"),
            ));
            assert_ok!(Rewards::slash_account(
                RuntimeOrigin::root(),
                alice.clone(),
                SlashReason::AuditFailure,
                1,
            ));

            assert!(Rewards::reward_balances(alice) < 1_250);
        });
    }

    #[test]
    fn runtime_wires_dpos_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            let bob = account(2);
            let carol = account(3);

            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::signed(alice.clone()),
                100,
                8_500,
            ));
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::signed(bob.clone()),
                100,
                9_200,
            ));
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::signed(carol.clone()),
                150,
                2_000,
            ));
            assert_ok!(Dpos::run_election(RuntimeOrigin::root()));

            let delegates = Dpos::active_delegates();
            assert_eq!(delegates.len(), 3);
            assert_eq!(delegates[0], carol);
            assert_eq!(Dpos::delegate_for_slot(4), Some(bob));
        });
    }

    #[test]
    fn runtime_wires_task_registry_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);

            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(alice),
                48,
                2_500,
                9_500,
                3,
            ));
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::root(),
                CreateTaskParams {
                    epoch: 2,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 1,
                    model_hash: [1u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
                },
            ));
            assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));

            assert_eq!(TaskRegistry::task_assignments(0).len(), 1);
        });
    }

    #[test]
    fn runtime_wires_fl_pow_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);
            let params = PublicParams::demo(1, 1);
            let bundle = prove_secret(&params, BigUint::from(42u32), 7);

            assert_ok!(TaskRegistry::register_worker(
                RuntimeOrigin::signed(alice.clone()),
                48,
                2_500,
                9_500,
                3,
            ));
            assert_ok!(TaskRegistry::create_task(
                RuntimeOrigin::root(),
                CreateTaskParams {
                    epoch: 2,
                    model_name: BoundedVec::try_from(b"gpt-7b".to_vec()).expect("model name"),
                    parameter_count: 7_000_000_000,
                    num_shards: 1,
                    model_hash: [1u8; 32],
                    min_train_steps: 50,
                    crt_primes: BoundedVec::try_from(vec![59u64]).expect("crt primes"),
                },
            ));
            assert_ok!(FlPow::set_public_params(
                RuntimeOrigin::root(),
                0,
                PublicParamsPayloadData {
                    rsa_modulus: BoundedVec::try_from(params.rsa_modulus.to_bytes_be())
                        .expect("bounded modulus"),
                    generator_g: BoundedVec::try_from(params.generator_g.to_bytes_be())
                        .expect("bounded g"),
                    generator_h: BoundedVec::try_from(params.generator_h.to_bytes_be())
                        .expect("bounded h"),
                    threshold: params.threshold as u16,
                    randomness_bound_l: params.randomness_bound_l,
                },
            ));
            assert_ok!(FlPow::update_worker_record(
                RuntimeOrigin::root(),
                alice.clone(),
                40,
                100,
            ));
            assert_ok!(FlPow::submit_commitment(
                RuntimeOrigin::signed(alice.clone()),
                GradientCommitmentData {
                    worker: alice,
                    task_id: 0,
                    shard_index: 0,
                    epoch: 2,
                    gradient_commitment: IntegerCommitmentPayloadData {
                        value: BoundedVec::try_from(bundle.commitment.value.to_bytes_be())
                            .expect("commitment bytes"),
                    },
                    range_proof: encode_range_proof_bounded(&bundle.range_proof),
                    mod_proof: ModProofPayloadData {
                        claimed_value: 42,
                        shard_prime: bundle.mod_proofs[0].shard_prime,
                        shard_residue: bundle.mod_proofs[0].shard_residue,
                        commitment_t: BoundedVec::try_from(
                            bundle.mod_proofs[0].commitment_t.to_bytes_be()
                        )
                        .expect("mod t"),
                        response_zk: BoundedVec::try_from(
                            bundle.mod_proofs[0].response_zk.to_bytes_be()
                        )
                        .expect("mod zk"),
                        response_zr: BoundedVec::try_from(
                            bundle.mod_proofs[0].response_zr.to_bytes_be()
                        )
                        .expect("mod zr"),
                    },
                    gradient_norm_quantized: 42,
                    num_samples: 64,
                    num_steps: 60,
                    dp_noise_commitment: [1u8; 32],
                    vrf_output: [3u8; 32],
                    submitted_at: 10,
                    model_hash: [1u8; 32],
                },
            ));

            assert_eq!(FlPow::verified_commitments(0).len(), 1);
        });
    }
}

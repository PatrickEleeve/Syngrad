#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod nonce;

use alloc::string::String;
use alloc::vec;
use flchain_dpos as pallet_dpos;
use flchain_fl_pow as pallet_fl_pow;
use flchain_rewards as pallet_rewards;
use flchain_task_registry as pallet_task_registry;
use frame_support::genesis_builder_helper;
use frame_support::{
    construct_runtime, derive_impl, parameter_types,
    traits::{ConstU32, ConstU64},
};
use nonce::LenientCheckNonce;
use pallet_sudo as pallet_sudo;
use sp_api::impl_runtime_apis;
use sp_consensus_aura::sr25519::AuthorityId as AuraId;
use sp_core::OpaqueMetadata;
use sp_runtime::{
    generic,
    traits::{BlakeTwo256, Block as BlockT, IdentifyAccount, Verify},
    transaction_validity::TransactionSource,
    ApplyExtrinsicResult, MultiSignature, Perbill,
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
    spec_version: 2,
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
    /// Aura slot duration: 3 000 ms per block.
    pub const AuraSlotDurationMs: u64 = 3_000;
    pub const BlocksPerEpoch: u32 = 200;
}

// ---------------------------------------------------------------------------
// Aura authority storage (without pallet-aura, to avoid frame-support 46 dep)
//
// We define a raw StorageValue that lives at the same key as pallet-aura would
// use: twox_128("Aura") ++ twox_128("Authorities").  The chain-spec genesis
// config patch can set this via `"aura": { "authorities": [...] }` once a
// proper pallet-aura is integrated.  For now, dev and local-testnet presets
// return the hardcoded well-known SR25519 keys via `aura_authorities_for_preset`.
// ---------------------------------------------------------------------------

struct AuraStoragePrefix;
impl frame_support::traits::StorageInstance for AuraStoragePrefix {
    const STORAGE_PREFIX: &'static str = "Authorities";
    fn pallet_prefix() -> &'static str { "Aura" }
}

type AuraAuthoritiesStorage = frame_support::storage::types::StorageValue<
    AuraStoragePrefix,
    frame_support::BoundedVec<AuraId, ConstU32<32>>,
    frame_support::storage::types::ValueQuery,
>;

// Well-known dev SR25519 public keys (from sp_keyring::Sr25519Keyring).
// These are the keys that Substrate's `--alice`, `--bob` etc. flags load into
// the node keystore, so Aura block authoring works out-of-the-box.
const ALICE_SR25519: [u8; 32] = [
    0xd4, 0x35, 0x93, 0xc7, 0x15, 0xfd, 0xd3, 0x1c,
    0x61, 0x14, 0x1a, 0xbd, 0x04, 0xa9, 0x9f, 0xd6,
    0x82, 0x2c, 0x85, 0x58, 0x85, 0x4c, 0xcd, 0xe3,
    0x9a, 0x56, 0x84, 0xe7, 0xa5, 0x6d, 0xa2, 0x7d,
];
const BOB_SR25519: [u8; 32] = [
    0x8e, 0xaf, 0x04, 0x15, 0x16, 0x87, 0x73, 0x63,
    0x26, 0xc9, 0xfe, 0xa1, 0x7e, 0x25, 0xfc, 0x52,
    0x87, 0x61, 0x37, 0x57, 0x42, 0x2a, 0x2a, 0xb9,
    0x22, 0x00, 0x44, 0x51, 0x59, 0x53, 0x92, 0x17,
];
const CHARLIE_SR25519: [u8; 32] = [
    0x90, 0xb5, 0xab, 0x20, 0x5c, 0x69, 0x74, 0xc9,
    0xea, 0x84, 0x1b, 0xe6, 0x88, 0x86, 0x46, 0x33,
    0xdc, 0x9c, 0xa8, 0xa3, 0x57, 0x84, 0x3e, 0xea,
    0xcf, 0x23, 0x14, 0x64, 0x99, 0x65, 0xfe, 0x22,
];

fn aura_id(bytes: [u8; 32]) -> AuraId {
    sp_core::sr25519::Public::from_raw(bytes).into()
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
    type BlocksPerEpoch = BlocksPerEpoch;
    type EpochObservers = (TaskRegistry, Rewards, FlPow);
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
    type MaxTrainSteps = ConstU32<500>;
    type BlockTimeMs = ConstU64<3_000>;
    type TargetRoundTimeMs = ConstU64<30_000>;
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

    impl sp_consensus_aura::AuraApi<Block, AuraId> for Runtime {
        fn slot_duration() -> sp_consensus_aura::SlotDuration {
            // 3-second blocks (3 000 ms per Aura slot).
            sp_consensus_aura::SlotDuration::from_millis(AuraSlotDurationMs::get())
        }

        fn authorities() -> Vec<AuraId> {
            // Read from on-chain storage (set at genesis or updated via governance).
            let stored = AuraAuthoritiesStorage::get();
            if !stored.is_empty() {
                return stored.into_inner();
            }
            // Fallback for dev/local-testnet: return Alice so the node can author
            // blocks immediately when started with `--alice`.
            vec![aura_id(ALICE_SR25519)]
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
        sp_genesis_builder::DEV_RUNTIME_PRESET => {
            Some(serde_json::to_vec(&RuntimeGenesisConfig::default()).ok()?)
        }
        sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET => {
            Some(serde_json::to_vec(&RuntimeGenesisConfig::default()).ok()?)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Genesis helpers: seed Aura authorities at chain start.
// Called from chain_spec.rs via `with_genesis_config_patch`.
// ---------------------------------------------------------------------------

/// Initialise the on-chain Aura authority set for dev mode (single Alice node).
#[cfg(feature = "std")]
pub fn dev_aura_authorities() -> Vec<AuraId> {
    vec![aura_id(ALICE_SR25519)]
}

/// Initialise the on-chain Aura authority set for local testnet (Alice + Bob + Charlie).
#[cfg(feature = "std")]
pub fn local_testnet_aura_authorities() -> Vec<AuraId> {
    vec![
        aura_id(ALICE_SR25519),
        aura_id(BOB_SR25519),
        aura_id(CHARLIE_SR25519),
    ]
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

    use super::{new_test_ext, AccountId, Dpos, FlPow, Rewards, RuntimeOrigin, TaskRegistry};
    use flchain_fl_pow::{
        construct_vrf_input, encode_vrf_proof, AuxiliaryCommitmentPayloadData,
        GradientCommitmentData, IntegerCommitmentPayloadData, ModProofPayloadData,
        PublicParamsPayloadData, RangeProofPayloadData, SquareProofPayloadData,
    };
    use flchain_privacy::{prove_secret, PublicParams};
    use flchain_rewards::{RewardRecipient, SlashReason};
    use flchain_task_registry::CreateTaskParams;
    use frame_support::BoundedVec;
    use num_bigint::BigUint;
    use sp_core::{crypto::VrfSecret, sr25519, Pair};

    fn account(seed: u8) -> AccountId {
        sp_runtime::AccountId32::new([seed; 32])
    }

    type ProofBlob = BoundedVec<u8, frame_support::traits::ConstU32<512>>;

    fn bounded_bytes(bytes: Vec<u8>) -> ProofBlob {
        BoundedVec::try_from(bytes).expect("bounded proof bytes")
    }

    fn encode_biguint_bytes(value: &BigUint) -> Vec<u8> {
        let bytes = value.to_bytes_be();
        if bytes.is_empty() {
            vec![0]
        } else {
            bytes
        }
    }

    fn encode_aux_bounded(
        aux: &flchain_privacy::AuxiliaryCommitment,
    ) -> AuxiliaryCommitmentPayloadData<ProofBlob> {
        AuxiliaryCommitmentPayloadData {
            value: bounded_bytes(encode_biguint_bytes(&aux.value)),
            invert_blinding: aux.invert_blinding,
            square_proof: SquareProofPayloadData {
                root_commitment: bounded_bytes(encode_biguint_bytes(
                    &aux.square_proof.root_commitment,
                )),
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
        let lower: [AuxiliaryCommitmentPayloadData<ProofBlob>; 4] =
            core::array::from_fn(|i| encode_aux_bounded(&proof.lower[i]));
        let upper: [AuxiliaryCommitmentPayloadData<ProofBlob>; 4] =
            core::array::from_fn(|i| encode_aux_bounded(&proof.upper[i]));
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
            let vrf_pair = sr25519::Pair::from_seed(&[1u8; 32]);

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
                    lift_prime: params.lift_prime,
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
            assert_ok!(FlPow::register_vrf_key(
                RuntimeOrigin::signed(alice.clone()),
                vrf_pair.public().0,
            ));

            // Read the actual parent hash from the runtime, matching what submit_commitment uses.
            let parent_hash = frame_system::Pallet::<super::Runtime>::parent_hash();
            let mut block_hash = [0u8; 32];
            block_hash.copy_from_slice(parent_hash.as_ref());
            let vrf_input = construct_vrf_input(0, 2, 0, &block_hash);
            let vrf_signature = vrf_pair.vrf_sign(&vrf_input.into_sign_data());
            let vrf_data = encode_vrf_proof(&vrf_signature);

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
                    public_mod_proof: ModProofPayloadData {
                        claimed_value: 42,
                        shard_prime: bundle.public_mod_proof.shard_prime,
                        shard_residue: bundle.public_mod_proof.shard_residue,
                        commitment_t: BoundedVec::try_from(
                            bundle.public_mod_proof.commitment_t.to_bytes_be()
                        )
                        .expect("public mod t"),
                        response_zk: BoundedVec::try_from(
                            bundle.public_mod_proof.response_zk.to_bytes_be()
                        )
                        .expect("public mod zk"),
                        response_zr: BoundedVec::try_from(
                            bundle.public_mod_proof.response_zr.to_bytes_be()
                        )
                        .expect("public mod zr"),
                    },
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
                    vrf_output: vrf_data,
                    submitted_at: 10,
                    model_hash: [1u8; 32],
                },
            ));

            assert_eq!(FlPow::verified_commitments(0).len(), 1);
        });
    }
}

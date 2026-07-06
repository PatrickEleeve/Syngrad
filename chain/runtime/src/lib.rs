#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use codec::{Decode, Encode};
use flchain_dpos as pallet_dpos;
use flchain_fl_pow as pallet_fl_pow;
use flchain_rewards as pallet_rewards;
use flchain_task_registry as pallet_task_registry;
use frame_support::genesis_builder_helper;
use frame_support::{
    construct_runtime, derive_impl, parameter_types,
    traits::{ConstBool, ConstU8, ConstU16, ConstU32, ConstU64, ConstU128},
    weights::{ConstantMultiplier, IdentityFee},
};
use pallet_transaction_payment::{self, FungibleAdapter};
use sp_api::impl_runtime_apis;
use sp_consensus_aura::sr25519::AuthorityId as AuraId;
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
pub type Balance = u128;
pub type SignedExtra = (
    frame_system::CheckNonZeroSender<Runtime>,
    frame_system::CheckSpecVersion<Runtime>,
    frame_system::CheckTxVersion<Runtime>,
    frame_system::CheckGenesis<Runtime>,
    frame_system::CheckEra<Runtime>,
    frame_system::CheckNonce<Runtime>,
    frame_system::CheckWeight<Runtime>,
    pallet_transaction_payment::ChargeTransactionPayment<Runtime>,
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
    spec_version: 8,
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
    pub const MinCandidateStake: u128 = 1_000;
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

/// Key type for Aura authoring keys (`*b"aura"`). Used by
/// `SessionKeys::generate_session_keys` to place a fresh sr25519 key in the
/// keystore so `author_rotateKeys` / `key insert --key-type aura` work.
const AURA_KEY_TYPE: sp_core::crypto::KeyTypeId = sp_core::crypto::KeyTypeId(*b"aura");

struct AuraStoragePrefix;
impl frame_support::traits::StorageInstance for AuraStoragePrefix {
    const STORAGE_PREFIX: &'static str = "Authorities";
    fn pallet_prefix() -> &'static str {
        "Aura"
    }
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
    0xd4, 0x35, 0x93, 0xc7, 0x15, 0xfd, 0xd3, 0x1c, 0x61, 0x14, 0x1a, 0xbd, 0x04, 0xa9, 0x9f, 0xd6,
    0x82, 0x2c, 0x85, 0x58, 0x85, 0x4c, 0xcd, 0xe3, 0x9a, 0x56, 0x84, 0xe7, 0xa5, 0x6d, 0xa2, 0x7d,
];
const BOB_SR25519: [u8; 32] = [
    0x8e, 0xaf, 0x04, 0x15, 0x16, 0x87, 0x73, 0x63, 0x26, 0xc9, 0xfe, 0xa1, 0x7e, 0x25, 0xfc, 0x52,
    0x87, 0x61, 0x37, 0x57, 0x42, 0x2a, 0x2a, 0xb9, 0x22, 0x00, 0x44, 0x51, 0x59, 0x53, 0x92, 0x17,
];
const CHARLIE_SR25519: [u8; 32] = [
    0x90, 0xb5, 0xab, 0x20, 0x5c, 0x69, 0x74, 0xc9, 0xea, 0x84, 0x1b, 0xe6, 0x88, 0x86, 0x46, 0x33,
    0xdc, 0x9c, 0xa8, 0xa3, 0x57, 0x84, 0x3e, 0xea, 0xcf, 0x23, 0x14, 0x64, 0x99, 0x65, 0xfe, 0x22,
];

fn aura_id(bytes: [u8; 32]) -> AuraId {
    sp_core::sr25519::Public::from_raw(bytes).into()
}

fn aura_id_from_account(account: &AccountId) -> Option<AuraId> {
    let raw: &[u8] = account.as_ref();
    let bytes: [u8; 32] = raw.try_into().ok()?;
    Some(aura_id(bytes))
}

// ---------------------------------------------------------------------------
// GRANDPA finality (fixed devnet authority set — see docs/SCALING.md M2)
//
// Mirrors the hand-rolled Aura integration above: a raw StorageValue at the
// key pallet-grandpa would use ("Grandpa"/"Authorities"), plus a hardcoded
// dev fallback so keyring devnets finalize out of the box. The set is STATIC
// (set_id stays 0, no authority-change digests): rotating the GRANDPA set
// with DPoS elections is M3 work alongside verifier attestation.
// ---------------------------------------------------------------------------

/// Key type for GRANDPA voter keys (`*b"gran"`, ed25519).
const GRANDPA_KEY_TYPE: sp_core::crypto::KeyTypeId = sp_core::crypto::KeyTypeId(*b"gran");

struct GrandpaStoragePrefix;
impl frame_support::traits::StorageInstance for GrandpaStoragePrefix {
    const STORAGE_PREFIX: &'static str = "Authorities";
    fn pallet_prefix() -> &'static str {
        "Grandpa"
    }
}

type GrandpaAuthoritiesStorage = frame_support::storage::types::StorageValue<
    GrandpaStoragePrefix,
    frame_support::BoundedVec<(sp_consensus_grandpa::AuthorityId, u64), ConstU32<32>>,
    frame_support::storage::types::ValueQuery,
>;

// Well-known dev ED25519 public keys (from sp_keyring::Ed25519Keyring). These
// are what `--alice`, `--bob`, `--charlie` load into the keystore under key
// type `gran`, so keyring devnets finalize without provisioning.
const ALICE_ED25519: [u8; 32] = [
    0x88, 0xdc, 0x34, 0x17, 0xd5, 0x05, 0x8e, 0xc4, 0xb4, 0x50, 0x3e, 0x0c, 0x12, 0xea, 0x1a, 0x0a,
    0x89, 0xbe, 0x20, 0x0f, 0xe9, 0x89, 0x22, 0x42, 0x3d, 0x43, 0x34, 0x01, 0x4f, 0xa6, 0xb0, 0xee,
];
const BOB_ED25519: [u8; 32] = [
    0xd1, 0x7c, 0x2d, 0x78, 0x23, 0xeb, 0xf2, 0x60, 0xfd, 0x13, 0x8f, 0x2d, 0x7e, 0x27, 0xd1, 0x14,
    0xc0, 0x14, 0x5d, 0x96, 0x8b, 0x5f, 0xf5, 0x00, 0x61, 0x25, 0xf2, 0x41, 0x4f, 0xad, 0xae, 0x69,
];
const CHARLIE_ED25519: [u8; 32] = [
    0x43, 0x96, 0x60, 0xb3, 0x6c, 0x6c, 0x03, 0xaf, 0xaf, 0xca, 0x02, 0x7b, 0x91, 0x0b, 0x4f, 0xec,
    0xf9, 0x98, 0x01, 0x83, 0x4c, 0x62, 0xa5, 0xe6, 0x00, 0x6f, 0x27, 0xd9, 0x78, 0xde, 0x23, 0x4f,
];

fn grandpa_id(bytes: [u8; 32]) -> sp_consensus_grandpa::AuthorityId {
    sp_core::ed25519::Public::from_raw(bytes).into()
}

construct_runtime!(
    pub enum Runtime {
        System: frame_system,
        Balances: pallet_balances,
        TransactionPayment: pallet_transaction_payment,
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
    type AccountData = pallet_balances::AccountData<Balance>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Runtime {
    type Balance = Balance;
    type AccountStore = System;
    type ExistentialDeposit = ConstU128<1>;
    type WeightInfo = ();
    // Named reserves are used for the worker registration bond
    // (task-registry WORKER_RESERVE_ID = *b"flworker"), slashed by the rewards
    // pallet. The default prelude uses () for these, which does not support
    // named reserves.
    type ReserveIdentifier = [u8; 8];
    type MaxReserves = ConstU32<8>;
}

parameter_types! {
    pub const TransactionByteFee: Balance = 1;
}

impl pallet_transaction_payment::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type OnChargeTransaction = FungibleAdapter<Balances, ()>;
    type OperationalFeeMultiplier = ConstU8<5>;
    type WeightToFee = IdentityFee<Balance>;
    type LengthToFee = ConstantMultiplier<Balance, TransactionByteFee>;
    type FeeMultiplierUpdate = ();
    type WeightInfo = ();
}

impl pallet_sudo::Config for Runtime {
    type RuntimeCall = RuntimeCall;
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
}

impl pallet_dpos::Config for Runtime {
    type MaxCandidates = ConstU32<128>;
    type MaxActiveDelegates = ConstU32<21>;
    type MinCandidateStake = MinCandidateStake;
    type BlocksPerEpoch = BlocksPerEpoch;
    type EpochObservers = (TaskRegistry, Rewards, FlPow);
    type StakeCurrency = Balances;
    type WeightInfo = pallet_dpos::weights::SubstrateWeight<Runtime>;
}

impl pallet_task_registry::Config for Runtime {
    type MaxModelNameLen = ConstU32<64>;
    type MaxCrtPrimes = ConstU32<16>;
    type MaxAssignmentsPerTask = ConstU32<64>;
    type InitialWorkerReliabilityBps = ConstU16<5_000>;
    type AllowV1Tasks = ConstBool<false>;
    type Currency = Balances;
    // Worker registration bond (reserved under WORKER_RESERVE_ID, slashable).
    type MinWorkerBond = ConstU128<1_000>;
    // Aggregator bond backing on-chain round records (AGGREGATOR_RESERVE_ID).
    type MinAggregatorBond = ConstU128<5_000>;
    type MaxCheckpointCidLen = ConstU32<96>;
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
    // Minimum DP sigma floor: sigma >= 0.1 at the worker's 1e6 fixed-point
    // quantization scale (see fl/flchain_fl/vss_prover.py::DP_SIGMA_QUANT_SCALE).
    type MinDpSigmaQuantized = ConstU64<100_000>;
    // The canonical runtime rejects the hardcoded small RSA demo group.
    // Tests and pallet mocks opt into demo params explicitly.
    type AllowInsecureDemoParams = ConstBool<false>;
    type WeightInfo = pallet_fl_pow::weights::SubstrateWeight<Runtime>;
    // Resolve audits 5 blocks after submission, folding several block hashes.
    type AuditEntropyDelayBlocks = ConstU32<5>;
}

impl pallet_rewards::Config for Runtime {
    type MaxRewardRecipients = ConstU32<32>;
    type MaxSlashHistory = ConstU32<16>;
    type Currency = Balances;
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
        fn generate_session_keys(seed: Option<Vec<u8>>) -> Vec<u8> {
            // This runtime does not integrate pallet-aura/pallet-session, so we
            // cannot use `impl_opaque_keys!`. Generate the single Aura key
            // directly in the keystore (key type `aura`) and return its
            // SCALE-encoded public key, which is what `author_rotateKeys` and
            // `key insert` round-trip through `decode_session_keys`.
            let aura_public = sp_io::crypto::sr25519_generate(AURA_KEY_TYPE, seed.clone());
            let grandpa_public = sp_io::crypto::ed25519_generate(GRANDPA_KEY_TYPE, seed);
            let mut encoded = aura_public.encode();
            encoded.extend(grandpa_public.encode());
            encoded
        }

        fn decode_session_keys(
            encoded: Vec<u8>,
        ) -> Option<Vec<(Vec<u8>, sp_core::crypto::KeyTypeId)>> {
            let mut input = &encoded[..];
            let aura_public = sp_core::sr25519::Public::decode(&mut input).ok()?;
            let mut keys = vec![(aura_public.encode(), AURA_KEY_TYPE)];
            // Post-GRANDPA runtimes append the ed25519 voter key; accept the
            // legacy single-key encoding for backwards compatibility.
            if !input.is_empty() {
                let grandpa_public = sp_core::ed25519::Public::decode(&mut input).ok()?;
                keys.push((grandpa_public.encode(), GRANDPA_KEY_TYPE));
            }
            Some(keys)
        }
    }

    impl sp_consensus_grandpa::GrandpaApi<Block> for Runtime {
        fn grandpa_authorities() -> sp_consensus_grandpa::AuthorityList {
            // Chain-spec / governance supplied set first.
            let stored = GrandpaAuthoritiesStorage::get();
            if !stored.is_empty() {
                return stored.into_inner();
            }
            // Dev fallback: the keyring authorities, equal weight. Matches the
            // `gran` keys `--alice`/`--bob`/`--charlie` load, so keyring
            // devnets finalize without provisioning.
            [ALICE_ED25519, BOB_ED25519, CHARLIE_ED25519]
                .into_iter()
                .map(|raw| (grandpa_id(raw), 1u64))
                .collect()
        }

        fn current_set_id() -> sp_consensus_grandpa::SetId {
            // The devnet GRANDPA set is static: no authority-change digests
            // are ever emitted, so the set id never advances. Rotating the
            // set with DPoS elections is M3 (see docs/SCALING.md).
            0
        }

        fn submit_report_equivocation_unsigned_extrinsic(
            _equivocation_proof: sp_consensus_grandpa::EquivocationProof<
                <Block as BlockT>::Hash,
                sp_runtime::traits::NumberFor<Block>,
            >,
            _key_owner_proof: sp_consensus_grandpa::OpaqueKeyOwnershipProof,
        ) -> Option<()> {
            // Equivocation slashing for finality voters lands with the
            // dynamic set (M3); a static dev set has nothing to slash.
            None
        }

        fn generate_key_ownership_proof(
            _set_id: sp_consensus_grandpa::SetId,
            _authority_id: sp_consensus_grandpa::AuthorityId,
        ) -> Option<sp_consensus_grandpa::OpaqueKeyOwnershipProof> {
            None
        }
    }

    impl sp_consensus_aura::AuraApi<Block, AuraId> for Runtime {
        fn slot_duration() -> sp_consensus_aura::SlotDuration {
            // 3-second blocks (3 000 ms per Aura slot).
            sp_consensus_aura::SlotDuration::from_millis(AuraSlotDurationMs::get())
        }

        fn authorities() -> Vec<AuraId> {
            let elected = Dpos::active_delegates()
                .iter()
                .filter_map(aura_id_from_account)
                .collect::<Vec<_>>();
            if !elected.is_empty() {
                return elected;
            }

            // Read from on-chain storage (set at genesis or updated via governance).
            let stored = AuraAuthoritiesStorage::get();
            if !stored.is_empty() {
                return stored.into_inner();
            }
            // Last-resort dev fallback so a fresh single-node chain can author.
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
    use frame_support::{assert_noop, assert_ok, traits::Currency};

    use super::{
        AccountId, Balances, Dpos, FlPow, Rewards, RuntimeOrigin, TaskRegistry, new_test_ext,
    };
    use flchain_fl_pow::PublicParamsPayloadData;
    use flchain_privacy::PublicParams;
    use flchain_rewards::{RewardRecipient, SlashReason};
    use flchain_task_registry::{CreateTaskParams, SketchConfig, VerificationProfile};
    use frame_support::BoundedVec;

    fn account(seed: u8) -> AccountId {
        sp_runtime::AccountId32::new([seed; 32])
    }

    fn fund(account: &AccountId, amount: u128) {
        let _ = <Balances as Currency<AccountId>>::make_free_balance_be(account, amount);
    }

    fn v2_sketch_config() -> SketchConfig {
        SketchConfig {
            quantization_bits: 24,
            max_l2_norm_quantized: 10 * (1u128 << 24),
            sketch_dim: 128,
            opened_coords_per_round: 32,
            params_id: [7u8; 32],
            min_worker_stake: 1_000,
        }
    }

    #[test]
    fn runtime_wires_rewards_pallet() {
        new_test_ext().execute_with(|| {
            let alice = account(1);

            assert_ok!(Rewards::fund_account(
                RuntimeOrigin::root(),
                alice.clone(),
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
            fund(&alice, 2_000);
            fund(&bob, 2_000);
            fund(&carol, 2_000);

            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::root(),
                alice.clone(),
                1_000,
                8_500,
            ));
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::root(),
                bob.clone(),
                1_000,
                9_200,
            ));
            assert_ok!(Dpos::register_candidate(
                RuntimeOrigin::root(),
                carol.clone(),
                1_500,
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
            // register_worker reserves the MinWorkerBond, so fund alice first.
            fund(&alice, 1_000_000);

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
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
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
            // register_worker reserves the MinWorkerBond, so fund alice first.
            fund(&alice, 1_000_000);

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
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(v2_sketch_config()),
                },
            ));
            assert_ok!(TaskRegistry::assign_task(RuntimeOrigin::root(), 0));
            assert_noop!(
                FlPow::set_public_params(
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
                        params_id: [7u8; 32],
                    },
                ),
                flchain_fl_pow::Error::<super::Runtime>::InvalidPublicParams
            );
        });
    }
}

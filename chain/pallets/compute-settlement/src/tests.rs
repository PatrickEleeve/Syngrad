use super::*;
use frame_support::{
    assert_noop, assert_ok, construct_runtime, derive_impl, parameter_types, traits::ConstU128,
};
use sp_core::Pair;
use sp_runtime::{AccountId32, BuildStorage};
type Block = frame_system::mocking::MockBlock<Test>;
frame_support::parameter_types! { pub static RewardsActive: bool = true; }
construct_runtime!(pub enum Test { System:frame_system, Balances:pallet_balances, Compute:crate });
#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
    type AccountId = AccountId32;
    type Lookup = sp_runtime::traits::IdentityLookup<AccountId32>;
    type AccountData = pallet_balances::AccountData<u128>;
}
#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type Balance = u128;
    type AccountStore = System;
    type ExistentialDeposit = ConstU128<1>;
}
parameter_types! {pub const Escrow:PalletId=PalletId(*b"cmp/escr");pub const Bond:PalletId=PalletId(*b"cmp/bond");pub const Dispute:PalletId=PalletId(*b"cmp/disp");pub const Revenue:PalletId=PalletId(*b"cmp/revn");pub const Gamma:Permill=Permill::from_parts(250_000);}
parameter_types! {pub RevenueDestination:AccountId32=Revenue::get().into_account_truncating();pub ValidatorRevenue:AccountId32=a(90);pub RiskRevenue:AccountId32=a(91);}
pub struct DynamicAdmission;
const ADMISSION_PAUSED: &[u8] = b"compute-test-dynamic-admission-paused";
impl frame_support::traits::Get<bool> for DynamicAdmission {
    fn get() -> bool {
        !frame_support::storage::unhashed::get::<bool>(ADMISSION_PAUSED).unwrap_or(false)
    }
}
impl Config for Test {
    type RewardsActive = RewardsActive;
    type ValidatorRevenueAccount = ValidatorRevenue;
    type RiskAccount = RiskRevenue;
    type EmergencyOrigin = frame_system::EnsureRoot<AccountId32>;
    type MaxPause = frame_support::traits::ConstU64<10>;
    type MaxContractDuration = frame_support::traits::ConstU64<100>;
    type RevenueAccount = RevenueDestination;
    type ValidationLiability = ConstU128<1>;
    type Currency = Balances;
    type Enable = DynamicAdmission;
    type EscrowId = Escrow;
    type BondId = Bond;
    type DisputeId = Dispute;
    type Gamma = Gamma;
}
fn a(n: u8) -> AccountId32 {
    AccountId32::new([n; 32])
}
fn h(n: u8) -> H256 {
    H256::repeat_byte(n)
}
fn origin(n: u8) -> RuntimeOrigin {
    RuntimeOrigin::signed(a(n))
}
fn pair() -> sr25519::Pair {
    sr25519::Pair::from_seed(&[42; 32])
}
fn ext() -> sp_io::TestExternalities {
    RewardsActive::set(true);
    let mut s = frame_system::GenesisConfig::<Test>::default()
        .build_storage()
        .unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: (1..=8).map(|n| (a(n), 10_000)).collect(),
        ..Default::default()
    }
    .assimilate_storage(&mut s)
    .unwrap();
    crate::GenesisConfig::<Test> {
        enabled: true,
        _marker: Default::default(),
    }
    .assimilate_storage(&mut s)
    .unwrap();
    let mut e: sp_io::TestExternalities = s.into();
    e.execute_with(|| System::set_block_number(1));
    e
}

#[test]
fn reward_halt_blocks_only_protocol_funded_job_creation() {
    ext().execute_with(|| {
        RewardsActive::set(false);
        assert_noop!(
            Compute::create_job_with_policy(
                RuntimeOrigin::signed(a(1)),
                H256::repeat_byte(1),
                H256::repeat_byte(2),
                100,
                true,
                false
            ),
            Error::<Test>::RewardsHalted
        );
        assert!(!Jobs::<Test>::contains_key(H256::repeat_byte(1)));
        assert_ok!(Compute::create_job_with_policy(
            RuntimeOrigin::signed(a(1)),
            H256::repeat_byte(1),
            H256::repeat_byte(2),
            100,
            false,
            false
        ));
        RewardsActive::set(true);
        assert_ok!(Compute::create_job_with_policy(
            RuntimeOrigin::signed(a(1)),
            H256::repeat_byte(3),
            H256::repeat_byte(2),
            100,
            true,
            false
        ));
        assert!(
            Jobs::<Test>::get(H256::repeat_byte(3))
                .unwrap()
                .protocol_funded
        );
    });
}
fn terms() -> Contract<AccountId32, u64> {
    Contract {
        service: ServiceKind::Compute,
        maturity: Maturity::IndependentEvidence,
        provider: a(2),
        signing_key: pair().public().0,
        beneficiary: a(3),
        verifier: a(4),
        arbitrator: a(5),
        quote_hash: h(4),
        image_digest: h(5),
        input_manifest_hash: h(6),
        parent_unit: None,
        parent_receipt: H256::zero(),
        required_audits: 0,
        audit_scope: H256::zero(),
        generation: 7,
        price: 100,
        liability: 80,
        submit_by: 10,
        verify_by: 20,
        challenge_period: 5,
        arbitrate_by: 30,
        challenge_deposit: 10,
    }
}
fn reserve(
    origin: RuntimeOrigin,
    job: H256,
    unit: H256,
    mut t: Contract<AccountId32, u64>,
) -> DispatchResult {
    t.quote_hash = Compute::quote_hash(job, unit, &t);
    Compute::reserve(origin, job, unit, t)
}
#[frame_support::transactional]
fn accept(origin: RuntimeOrigin, job: H256, unit: H256) -> DispatchResult {
    if let Some(u) = Units::<Test>::get(job, unit)
        && u.state == State::Offered
    {
        for (role, who, liability) in [
            (2u8, u.terms.verifier, u.verifier_liability),
            (3u8, u.terms.arbitrator, u.arbitrator_liability),
        ] {
            Compute::approve_role_contract(
                RuntimeOrigin::signed(who),
                job,
                unit,
                role,
                u.terms.quote_hash,
                liability,
            )?;
        }
    }
    Compute::accept(origin, job, unit)
}
fn setup() {
    assert_ok!(Compute::register_role(origin(4), 2));
    assert_ok!(Compute::register_role(origin(5), 3));
    assert_ok!(Compute::bond(origin(4), 100));
    assert_ok!(Compute::bond(origin(5), 100));
    assert_ok!(Compute::register_provider(
        origin(2),
        pair().public().0,
        a(3),
        h(9),
        h(10),
        pair().sign(&Compute::registration_payload(&a(2), &a(3), h(9), h(10)))
    ));
    assert_ok!(Compute::bond(origin(2), 100));
    assert_ok!(Compute::create_job(origin(1), h(1), h(2), 1_000));
    assert_ok!(reserve(origin(1), h(1), h(3), terms()));
    assert_ok!(accept(origin(2), h(1), h(3)));
}
fn receipt() -> Receipt {
    Receipt {
        genesis_hash: System::block_hash(0),
        job_id: h(1),
        unit_id: h(3),
        reservation_id: Compute::reservation_id(h(1), h(3), 7),
        provider_key: pair().public().0,
        generation: 7,
        quote_hash: Units::<Test>::get(h(1), h(3)).unwrap().terms.quote_hash,
        image_digest: h(5),
        input_manifest_hash: h(6),
        output_manifest_hash: h(7),
        charge_raw: 100,
        usage_counter: 0,
        nonce: 2,
        evidence_hash: h(8),
    }
}
fn deliver() {
    let r = receipt();
    let sig = pair().sign(&r.signing_payload());
    assert_ok!(Compute::submit_receipt(origin(8), r, sig));
}
fn invariant() {
    let j = Jobs::<Test>::get(h(1)).unwrap();
    assert_eq!(
        j.deposited,
        j.available + j.locked + j.pending + j.claimable + j.withdrawn + j.refunded
    );
    assert!(Balances::free_balance(Compute::escrow_account()) >= EscrowObligation::<Test>::get());
    assert_eq!(
        EscrowObligation::<Test>::get(),
        j.available + j.locked + j.pending + j.claimable
    );
}
#[test]
fn native_conservation_permissionless_replay_and_claim() {
    ext().execute_with(|| {
        setup();
        invariant();
        deliver();
        deliver();
        invariant();
        assert_eq!(Liabilities::<Test>::get(a(2)), 80);
        assert_noop!(Compute::unbond(origin(2), 1), Error::<Test>::BondCoverage);
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Pass, h(11)));
        System::set_block_number(7);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_eq!(Liabilities::<Test>::get(a(2)), 0);
        let before = Balances::free_balance(a(3));
        assert_ok!(Compute::claim(origin(3), h(1), h(3)));
        assert_eq!(Balances::free_balance(a(3)), before + 100);
        assert_noop!(
            Compute::claim(origin(3), h(1), h(3)),
            Error::<Test>::InvalidState
        );
        assert_ok!(Compute::refund(origin(1), h(1)));
        invariant();
        assert_eq!(Balances::free_balance(Compute::escrow_account()), 0);
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().refunded, 900);
    });
}
#[test]
fn receipt_domain_generation_amount_and_deadline_are_binding() {
    ext().execute_with(|| {
        setup();
        let r = receipt();
        let mut variants = vec![];
        let mut wrong = r.clone();
        wrong.genesis_hash = h(90);
        variants.push(wrong);
        let mut wrong = r.clone();
        wrong.generation = 8;
        variants.push(wrong);
        let mut wrong = r.clone();
        wrong.charge_raw = 99;
        variants.push(wrong);
        let mut wrong = r.clone();
        wrong.reservation_id = h(40);
        variants.push(wrong);
        for wrong in variants {
            let s = pair().sign(&wrong.signing_payload());
            assert_noop!(
                Compute::submit_receipt(origin(8), wrong, s),
                Error::<Test>::BadReceipt
            );
        }
        System::set_block_number(11);
        assert_noop!(
            Compute::submit_receipt(origin(8), r.clone(), pair().sign(&r.signing_payload())),
            Error::<Test>::Deadline
        );
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        invariant();
        assert_noop!(
            reserve(origin(1), h(1), h(3), terms()),
            Error::<Test>::Exists
        );
    });
}
#[test]
fn arbitration_timeout_refunds_without_slash_and_cannot_extend() {
    ext().execute_with(|| {
        setup();
        deliver();
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Pass, h(11)));
        assert_noop!(
            Compute::challenge(origin(8), h(1), h(3), 0, h(12)),
            Error::<Test>::Unauthorized
        );
        assert_noop!(
            Compute::challenge(origin(1), h(1), h(3), 0, H256::zero()),
            Error::<Test>::MissingEvidence
        );
        assert_ok!(Compute::challenge(origin(1), h(1), h(3), 0, h(12)));
        assert_noop!(
            Compute::challenge(origin(1), h(1), h(3), 0, h(12)),
            Error::<Test>::InvalidState
        );
        assert_noop!(Compute::unbond(origin(2), 100), Error::<Test>::BondCoverage);
        System::set_block_number(31);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_eq!(Bonds::<Test>::get(a(2)), 100);
        assert_eq!(Balances::free_balance(Compute::dispute_account()), 0);
        assert_ok!(Compute::refund(origin(1), h(1)));
        invariant();
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().refunded, 1000);
    });
}
#[test]
fn cancellation_drains_existing_obligations_and_blocks_admission() {
    ext().execute_with(|| {
        setup();
        deliver();
        assert_ok!(Compute::cancel(origin(1), h(1)));
        assert_ok!(Compute::refund(origin(1), h(1)));
        invariant();
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().pending, 100);
        assert_noop!(
            reserve(origin(1), h(1), h(40), terms()),
            Error::<Test>::InvalidState
        );
        assert_ok!(Compute::verify(
            origin(4),
            h(1),
            h(3),
            Outcome::Inconclusive,
            h(11)
        ));
        System::set_block_number(7);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_ok!(Compute::refund(origin(1), h(1)));
        invariant();
    });
}
#[test]
fn concurrent_coverage_ceil_and_role_separation() {
    ext().execute_with(|| {
        setup();
        assert_ok!(reserve(origin(1), h(1), h(40), terms()));
        assert_noop!(accept(origin(2), h(1), h(40)), Error::<Test>::BondCoverage);
        assert_eq!(Liabilities::<Test>::get(a(2)), 80);
        let mut t = terms();
        t.verifier = a(2);
        assert_noop!(
            reserve(origin(1), h(1), h(41), t),
            Error::<Test>::InvalidTerms
        );
        assert_noop!(
            Compute::register_provider(
                origin(4),
                sr25519::Pair::from_seed(&[4; 32]).public().0,
                a(4),
                h(9),
                h(10),
                sr25519::Pair::from_seed(&[4; 32]).sign(&Compute::registration_payload(
                    &a(4),
                    &a(4),
                    h(9),
                    h(10)
                ))
            ),
            Error::<Test>::InvalidTerms
        );
        assert_ok!(Compute::cancel(origin(1), h(1)));
        assert_noop!(accept(origin(2), h(1), h(40)), Error::<Test>::InvalidState);
        invariant();
    });
}
#[test]
fn no_verification_never_passes() {
    ext().execute_with(|| {
        setup();
        deliver();
        System::set_block_number(21);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_eq!(
            Units::<Test>::get(h(1), h(3)).unwrap().state,
            State::Refunded
        );
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().claimable, 0);
        invariant();
    });
}
#[test]
fn disabled_admission_preserves_exits() {
    ext().execute_with(|| {
        setup();
        Enabled::<Test>::put(false);
        assert_noop!(
            Compute::create_job(origin(1), h(50), h(2), 100),
            Error::<Test>::Disabled
        );
        System::set_block_number(11);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_ok!(Compute::refund(origin(1), h(1)));
        assert_ok!(Compute::unbond(origin(2), 100));
        invariant();
    });
}
#[test]
fn python_rust_golden_scale_vector() {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("../../../../protocol/compute-v1-vectors.json")).unwrap();
    fn bytes(s: &str) -> Vec<u8> {
        s.strip_prefix("0x")
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    let reservation = Compute::reservation_id(h(2), h(3), 7);
    let r = Receipt {
        genesis_hash: h(1),
        job_id: h(2),
        unit_id: h(3),
        reservation_id: reservation,
        provider_key: [4; 32],
        generation: 7,
        quote_hash: h(5),
        image_digest: h(6),
        input_manifest_hash: h(7),
        output_manifest_hash: h(8),
        charge_raw: 123456789012345678901234567890,
        usage_counter: 123456789,
        nonce: 987654321,
        evidence_hash: h(9),
    };
    assert_eq!(r.encode(), bytes(json["scale_hex"].as_str().unwrap()));
    assert_eq!(
        r.signing_payload(),
        bytes(json["signing_payload_hex"].as_str().unwrap())
    );
    assert_eq!(
        sp_io::hashing::blake2_256(&r.signing_payload()).to_vec(),
        bytes(json["receipt_id"].as_str().unwrap())
    );
}
#[test]
fn independent_audit_can_earn_when_main_computation_fails() {
    ext().execute_with(|| {
        setup();
        deliver();
        let audit_pair = sr25519::Pair::from_seed(&[60; 32]);
        assert_ok!(Compute::register_provider(
            origin(6),
            audit_pair.public().0,
            a(7),
            h(30),
            h(31),
            audit_pair.sign(&Compute::registration_payload(&a(6), &a(7), h(30), h(31)))
        ));
        assert_ok!(Compute::bond(origin(6), 100));
        let mut audit = terms();
        audit.provider = a(6);
        audit.signing_key = audit_pair.public().0;
        audit.beneficiary = a(7);
        audit.service = ServiceKind::Audit;
        audit.parent_unit = Some(h(3));
        audit.parent_receipt = Units::<Test>::get(h(1), h(3)).unwrap().receipt_hash;
        audit.audit_scope = h(20);
        assert_ok!(reserve(origin(1), h(1), h(40), audit.clone()));
        assert_ok!(accept(origin(6), h(1), h(40)));
        // Use a real dedicated audit execution key and independent identity.

        let mut r = receipt();
        r.unit_id = h(40);
        r.quote_hash = Units::<Test>::get(h(1), h(40)).unwrap().terms.quote_hash;
        r.reservation_id = Compute::reservation_id(h(1), h(40), 7);
        r.provider_key = audit_pair.public().0;
        let sig = audit_pair.sign(&r.signing_payload());
        assert_ok!(Compute::submit_receipt(origin(8), r, sig));
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Fail, h(11)));
        assert_ok!(Compute::verify(
            origin(4),
            h(1),
            h(40),
            Outcome::Pass,
            h(12)
        ));
        System::set_block_number(7);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_ok!(Compute::finalize(origin(8), h(1), h(40)));
        assert_ok!(Compute::claim(origin(7), h(1), h(40)));
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().withdrawn, 100);
        assert_eq!(
            Units::<Test>::get(h(1), h(3)).unwrap().state,
            State::Refunded
        );
        invariant();
    });
}
#[test]
fn bounded_pause_preserves_exits_and_expires() {
    ext().execute_with(|| {
        setup();
        assert_ok!(Compute::pause_admission(RuntimeOrigin::root(), 5));
        assert_noop!(
            Compute::pause_admission(RuntimeOrigin::root(), 5),
            Error::<Test>::InvalidState
        );
        assert_noop!(
            Compute::create_job(origin(1), h(50), h(2), 100),
            Error::<Test>::Disabled
        );
        assert_ok!(Compute::refund(origin(1), h(1)));
        System::set_block_number(7);
        assert_ok!(Compute::create_job(origin(1), h(50), h(2), 100));
    });
}
#[test]
fn funding_failure_rolls_back_ledger_and_bundle_atomically() {
    ext().execute_with(|| {
        setup();
        deliver();
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Pass, h(11)));
        System::set_block_number(7);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        let snapshot = Jobs::<Test>::get(h(1));
        let u = Units::<Test>::get(h(1), h(3));
        let obligation = EscrowObligation::<Test>::get();
        let _ = Balances::make_free_balance_be(&Compute::escrow_account(), 1);
        assert_noop!(
            Compute::claim(origin(3), h(1), h(3)),
            Error::<Test>::Insolvent
        );
        assert_eq!(snapshot, Jobs::<Test>::get(h(1)));
        assert_eq!(u, Units::<Test>::get(h(1), h(3)));
        assert_eq!(obligation, EscrowObligation::<Test>::get());
        let mut t = terms();
        t.quote_hash = Compute::quote_hash(h(1), h(40), &t);
        let mut too_much = terms();
        too_much.price = 1000;
        too_much.quote_hash = Compute::quote_hash(h(1), h(41), &too_much);
        let contracts = vec![(h(40), t), (h(41), too_much)].try_into().unwrap();
        assert_noop!(
            Compute::reserve_bundle(origin(1), h(1), contracts),
            Error::<Test>::InsufficientBudget
        );
        assert!(!Units::<Test>::contains_key(h(1), h(40)));
        assert_eq!(snapshot, Jobs::<Test>::get(h(1)));
    });
}
#[test]
fn equivocation_is_proven_capped_and_never_duplicate_penalty() {
    ext().execute_with(|| {
        setup();
        deliver();
        let first = receipt();
        let first_sig = pair().sign(&first.signing_payload());
        assert_noop!(
            Compute::prove_equivocation(
                origin(8),
                first.clone(),
                first_sig,
                first.clone(),
                pair().sign(&first.signing_payload())
            ),
            Error::<Test>::BadReceipt
        );
        let mut second = first.clone();
        second.output_manifest_hash = h(88);
        let second_sig = pair().sign(&second.signing_payload());
        let before = Balances::free_balance(a(1));
        assert_ok!(Compute::prove_equivocation(
            origin(8),
            first.clone(),
            pair().sign(&first.signing_payload()),
            second.clone(),
            second_sig
        ));
        assert_eq!(Balances::free_balance(a(1)), before + 80);
        assert_eq!(Bonds::<Test>::get(a(2)), 20);
        assert_eq!(Liabilities::<Test>::get(a(2)), 0);
        assert_noop!(
            Compute::prove_equivocation(
                origin(8),
                first.clone(),
                pair().sign(&first.signing_payload()),
                second.clone(),
                pair().sign(&second.signing_payload())
            ),
            Error::<Test>::InvalidState
        );
        invariant();
    });
}
#[test]
fn no_third_party_role_squatting() {
    ext().execute_with(|| {
        setup();
        let mut t = terms();
        t.arbitrator = a(8);
        assert_noop!(
            reserve(origin(1), h(1), h(40), t),
            Error::<Test>::Unauthorized
        );
        assert_eq!(Roles::<Test>::get(a(8)), 0);
    });
}
proptest::proptest! {
 #![proptest_config(proptest::test_runner::Config::with_cases(64))]
 #[test] fn arbitrary_transition_sequences_preserve_funded_obligations(actions in proptest::collection::vec(0u8..12,0..100)) {
  ext().execute_with(|| {setup();let issuance=Balances::total_issuance();for action in actions {let before=sp_io::storage::root(sp_runtime::StateVersion::V1);let result=match action {
   0=>Compute::refund(origin(1),h(1)),1=>Compute::cancel(origin(1),h(1)),2=>Compute::finalize(origin(8),h(1),h(3)),3=>Compute::claim(origin(3),h(1),h(3)),4=>Compute::unbond(origin(2),1),5=>Compute::verify(origin(4),h(1),h(3),Outcome::Pass,h(11)),6=>Compute::verify(origin(4),h(1),h(3),Outcome::Fail,h(11)),7=>Compute::challenge(origin(1),h(1),h(3),0,h(12)),8=>Compute::arbitrate(origin(5),h(1),h(3),Outcome::Inconclusive,h(13)),9=>{let r=receipt();let sig=pair().sign(&r.signing_payload());Compute::submit_receipt(origin(8),r,sig)},10=>Compute::bond(origin(2),1),_=>{System::set_block_number(System::block_number()+1);Ok(())}};
   if result.is_err(){assert_eq!(before,sp_io::storage::root(sp_runtime::StateVersion::V1));}invariant();assert_eq!(Balances::total_issuance(),issuance);assert!(Bonds::<Test>::get(a(2))>=(Liabilities::<Test>::get(a(2))+Gamma::get().mul_ceil(Liabilities::<Test>::get(a(2)))));
  }});
 }
}
#[test]
fn mandatory_audit_budget_is_atomic_and_execution_requires_accepted_auditor() {
    ext().execute_with(|| {
        setup();
        let auditor = sr25519::Pair::from_seed(&[60; 32]);
        assert_ok!(Compute::register_provider(
            origin(6),
            auditor.public().0,
            a(7),
            h(30),
            h(31),
            auditor.sign(&Compute::registration_payload(&a(6), &a(7), h(30), h(31)))
        ));
        assert_ok!(Compute::bond(origin(6), 100));
        assert_ok!(Compute::bond(origin(2), 100));
        let mut main = terms();
        main.required_audits = 1;
        main.quote_hash = Compute::quote_hash(h(1), h(40), &main);
        let mut audit = terms();
        audit.service = ServiceKind::Audit;
        audit.provider = a(6);
        audit.signing_key = auditor.public().0;
        audit.beneficiary = a(7);
        audit.parent_unit = Some(h(40));
        audit.audit_scope = h(20);
        audit.quote_hash = Compute::quote_hash(h(1), h(41), &audit);
        assert_ok!(Compute::reserve_bundle(
            origin(1),
            h(1),
            vec![(h(40), main), (h(41), audit)].try_into().unwrap()
        ));
        assert_noop!(accept(origin(2), h(1), h(40)), Error::<Test>::InvalidTerms);
        assert_ok!(accept(origin(6), h(1), h(41)));
        assert_ok!(accept(origin(2), h(1), h(40)));
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().locked, 300);
        invariant();
    });
}
#[test]
fn appendix_a_eight_contract_pairs_end_with_41_paid_and_59_refunded() {
    ext().execute_with(|| {
        assert_ok!(Compute::register_role(origin(4), 2));
        assert_ok!(Compute::register_role(origin(5), 3));
        assert_ok!(Compute::bond(origin(4), 100));
        assert_ok!(Compute::bond(origin(5), 100));
        assert_ok!(Compute::register_provider(
            origin(2),
            pair().public().0,
            a(3),
            h(9),
            h(10),
            pair().sign(&Compute::registration_payload(&a(2), &a(3), h(9), h(10)))
        ));
        let auditor = sr25519::Pair::from_seed(&[60; 32]);
        assert_ok!(Compute::register_provider(
            origin(6),
            auditor.public().0,
            a(7),
            h(30),
            h(31),
            auditor.sign(&Compute::registration_payload(&a(6), &a(7), h(30), h(31)))
        ));
        assert_ok!(Compute::bond(origin(2), 100));
        assert_ok!(Compute::bond(origin(6), 100));
        assert_ok!(Compute::create_job(origin(1), h(1), h(2), 100));
        let mut bundle = vec![];
        for i in 0..8 {
            let main_id = h(40 + i);
            let audit_id = h(60 + i);
            let mut main = terms();
            main.price = 7;
            main.liability = 1;
            main.required_audits = 1;
            main.quote_hash = Compute::quote_hash(h(1), main_id, &main);
            let mut audit = terms();
            audit.service = ServiceKind::Audit;
            audit.price = 1;
            audit.liability = 1;
            audit.provider = a(6);
            audit.signing_key = auditor.public().0;
            audit.beneficiary = a(7);
            audit.parent_unit = Some(main_id);
            audit.audit_scope = h(20);
            audit.quote_hash = Compute::quote_hash(h(1), audit_id, &audit);
            bundle.push((main_id, main));
            bundle.push((audit_id, audit));
        }
        assert_ok!(Compute::reserve_bundle(
            origin(1),
            h(1),
            bundle.try_into().unwrap()
        ));
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().available, 36);
        for i in 0..8 {
            assert_ok!(accept(origin(6), h(1), h(60 + i)));
            assert_ok!(accept(origin(2), h(1), h(40 + i)));
        }
        for i in [0, 1, 2, 3, 4, 7] {
            for (id, key, charge) in [(h(40 + i), pair(), 7), (h(60 + i), auditor.clone(), 1)] {
                let t = Units::<Test>::get(h(1), id).unwrap().terms;
                let r = Receipt {
                    genesis_hash: System::block_hash(0),
                    job_id: h(1),
                    unit_id: id,
                    reservation_id: Compute::reservation_id(h(1), id, 7),
                    provider_key: key.public().0,
                    generation: 7,
                    quote_hash: t.quote_hash,
                    image_digest: h(5),
                    input_manifest_hash: h(6),
                    output_manifest_hash: h(7),
                    charge_raw: charge,
                    usage_counter: 0,
                    nonce: 0,
                    evidence_hash: h(8),
                };
                let sig = key.sign(&r.signing_payload());
                assert_ok!(Compute::submit_receipt(origin(8), r, sig));
                let outcome = if i == 7 && charge == 7 {
                    Outcome::Fail
                } else {
                    Outcome::Pass
                };
                assert_ok!(Compute::verify(origin(4), h(1), id, outcome, h(11)));
            }
        }
        assert_eq!(Jobs::<Test>::get(h(1)).unwrap().pending, 48);
        System::set_block_number(11);
        for i in 0..8 {
            for id in [h(40 + i), h(60 + i)] {
                assert_ok!(Compute::finalize(origin(8), h(1), id));
            }
        }
        for i in [0, 1, 2, 3, 4, 7] {
            if i != 7 {
                assert_ok!(Compute::claim(origin(3), h(1), h(40 + i)));
            }
            assert_ok!(Compute::claim(origin(7), h(1), h(60 + i)));
        }
        assert_ok!(Compute::refund(origin(1), h(1)));
        let j = Jobs::<Test>::get(h(1)).unwrap();
        assert_eq!((j.withdrawn, j.refunded), (41, 59));
        invariant();
    });
}
#[test]
fn python_signed_receipt_verifies_in_rust() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../protocol/compute-v1-vectors.json")).unwrap();
    let v = &v["signed_example"];
    fn bytes(s: &str) -> Vec<u8> {
        s.strip_prefix("0x")
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    let payload = bytes(v["signing_payload_hex"].as_str().unwrap());
    let signature =
        sr25519::Signature::from_raw(bytes(v["signature"].as_str().unwrap()).try_into().unwrap());
    let key = sr25519::Public::from_raw(
        bytes(v["receipt"]["provider_key"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    assert!(sp_io::crypto::sr25519_verify(&signature, &payload, &key));
}
#[test]
fn commercial_eligibility_is_funded_terminal_and_reviewed() {
    ext().execute_with(|| {
        assert_ok!(Compute::register_role(origin(4), 2));
        assert_ok!(Compute::register_role(origin(5), 3));
        assert_ok!(Compute::bond(origin(4), 100));
        assert_ok!(Compute::bond(origin(5), 100));
        assert_ok!(Compute::register_provider(
            origin(2),
            pair().public().0,
            a(3),
            h(9),
            h(10),
            pair().sign(&Compute::registration_payload(&a(2), &a(3), h(9), h(10)))
        ));
        assert_ok!(Compute::bond(origin(2), 100));
        assert_ok!(Compute::create_job_with_policy(
            origin(1),
            h(1),
            h(2),
            1000,
            false,
            false
        ));
        assert_ok!(reserve(origin(1), h(1), h(3), terms()));
        assert_ok!(accept(origin(2), h(1), h(3)));
        deliver();
        assert_eq!(Compute::eligible_net_fee(h(1)), None);
        let collector = sr25519::Pair::from_seed(&[60; 32]);
        let revenue = Compute::revenue_account();
        assert_ok!(Compute::register_provider(
            origin(6),
            collector.public().0,
            revenue.clone(),
            h(30),
            h(31),
            collector.sign(&Compute::registration_payload(
                &a(6),
                &revenue,
                h(30),
                h(31)
            ))
        ));
        assert_ok!(Compute::bond(origin(6), 100));
        let mut fee = terms();
        fee.service = ServiceKind::ProtocolFee;
        fee.maturity = Maturity::SuccessOnly;
        fee.provider = a(6);
        fee.signing_key = collector.public().0;
        fee.beneficiary = revenue.clone();
        fee.price = 10;
        fee.liability = 1;
        fee.parent_unit = Some(h(3));
        fee.parent_receipt = Units::<Test>::get(h(1), h(3)).unwrap().receipt_hash;
        fee.audit_scope = h(20);
        assert_ok!(reserve(origin(1), h(1), h(40), fee));
        assert_ok!(accept(origin(6), h(1), h(40)));
        let mut r = receipt();
        r.unit_id = h(40);
        r.quote_hash = Units::<Test>::get(h(1), h(40)).unwrap().terms.quote_hash;
        r.reservation_id = Compute::reservation_id(h(1), h(40), 7);
        r.provider_key = collector.public().0;
        r.charge_raw = 10;
        let sig = collector.sign(&r.signing_payload());
        assert_ok!(Compute::submit_receipt(origin(8), r, sig));
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Pass, h(11)));
        assert_ok!(Compute::verify(
            origin(4),
            h(1),
            h(40),
            Outcome::Pass,
            h(12)
        ));
        System::set_block_number(7);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_ok!(Compute::finalize(origin(8), h(1), h(40)));
        assert_ok!(Compute::claim(origin(3), h(1), h(3)));
        assert_ok!(Compute::claim(origin(8), h(1), h(40)));
        assert_eq!(Balances::free_balance(revenue), 10);
        assert_eq!(PaidProtocolRevenue::<Test>::get(h(1)), 10);
        assert_noop!(
            Compute::attest_commercial(origin(1), h(1), h(21)),
            sp_runtime::DispatchError::BadOrigin
        );
        assert_noop!(
            Compute::attest_commercial(RuntimeOrigin::root(), h(1), h(21)),
            Error::<Test>::InvalidState
        );
        assert_ok!(Compute::refund(origin(1), h(1)));
        assert_ok!(Compute::attest_commercial(
            RuntimeOrigin::root(),
            h(1),
            h(21)
        ));
        assert_eq!(Compute::eligible_net_fee(h(1)), Some(10));
        invariant();
    });
}
#[test]
fn quote_scale_matches_python_u64_runtime_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../protocol/compute-v1-vectors.json")).unwrap();
    let v = &v["quote_example"];
    fn bytes(s: &str) -> Vec<u8> {
        s.strip_prefix("0x")
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    let raw = bytes(v["contract_scale_hex"].as_str().unwrap());
    let t = Contract::<AccountId32, u64>::decode(&mut &raw[..]).unwrap();
    assert_eq!(t.encode(), raw);
    assert_eq!(t.price, 123456789012345678901234567890);
    assert_eq!(t.required_audits, 1);
    assert_eq!(t.submit_by, (1u64 << 40) + 100);
    let mut zero = t.clone();
    zero.quote_hash = H256::zero();
    let mut payload = b"FLCHAIN_COMPUTE_QUOTE_V1".to_vec();
    payload.extend((h(1), h(2), h(3), zero).encode());
    assert_eq!(payload, bytes(v["signing_payload_hex"].as_str().unwrap()));
    assert_eq!(
        sp_io::hashing::blake2_256(&payload).to_vec(),
        bytes(v["quote_hash"].as_str().unwrap())
    );
}
#[test]
fn verifier_and_arbitrator_native_collateral_cannot_cover_concurrent_orders_twice() {
    ext().execute_with(|| {
        setup();
        assert_eq!(Liabilities::<Test>::get(a(4)), 1);
        assert_eq!(Liabilities::<Test>::get(a(5)), 1);
        assert_noop!(Compute::unbond(origin(4), 99), Error::<Test>::BondCoverage);
        assert_ok!(Compute::unbond(origin(4), 98));
        assert_ok!(Compute::bond(origin(2), 100));
        assert_ok!(reserve(origin(1), h(1), h(40), terms()));
        assert_noop!(accept(origin(2), h(1), h(40)), Error::<Test>::BondCoverage);
        assert_eq!(Liabilities::<Test>::get(a(2)), 80);
        assert_eq!(Liabilities::<Test>::get(a(4)), 1);
        assert_eq!(Liabilities::<Test>::get(a(5)), 1);
        System::set_block_number(11);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_eq!(Liabilities::<Test>::get(a(4)), 0);
        assert_eq!(Liabilities::<Test>::get(a(5)), 0);
        assert_ok!(Compute::unbond(origin(4), 2));
        invariant();
    });
}
#[test]
fn draining_one_job_never_spends_another_jobs_native_backing() {
    ext().execute_with(|| {
        setup();
        assert_ok!(Compute::create_job(origin(8), h(50), h(51), 333));
        deliver();
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Pass, h(11)));
        System::set_block_number(7);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_ok!(Compute::claim(origin(3), h(1), h(3)));
        assert_ok!(Compute::refund(origin(1), h(1)));
        assert_eq!(EscrowObligation::<Test>::get(), 333);
        assert_eq!(Balances::free_balance(Compute::escrow_account()), 333);
        let other = Jobs::<Test>::get(h(50)).unwrap();
        assert_eq!(
            (other.deposited, other.available, other.refunded),
            (333, 333, 0)
        );
        assert_ok!(Compute::refund(origin(8), h(50)));
        assert_eq!(EscrowObligation::<Test>::get(), 0);
        invariant();
    });
}
#[test]
fn appendix_a_failed_main_retains_only_earned_audit_not_success_fees() {
    ext().execute_with(|| {
        assert_ok!(Compute::register_role(origin(4), 2));
        assert_ok!(Compute::register_role(origin(5), 3));
        assert_ok!(Compute::bond(origin(4), 100));
        assert_ok!(Compute::bond(origin(5), 100));
        let audit_key = sr25519::Pair::from_seed(&[60; 32]);
        let fee_key = sr25519::Pair::from_seed(&[80; 32]);
        for (id, key, beneficiary) in [
            (2, pair(), a(3)),
            (6, audit_key.clone(), a(7)),
            (8, fee_key.clone(), Compute::revenue_account()),
        ] {
            assert_ok!(Compute::register_provider(
                origin(id),
                key.public().0,
                beneficiary.clone(),
                h(9),
                h(10),
                key.sign(&Compute::registration_payload(
                    &a(id),
                    &beneficiary,
                    h(9),
                    h(10)
                ))
            ));
            assert_ok!(Compute::bond(origin(id), 100));
        }
        assert_ok!(Compute::create_job(origin(1), h(1), h(2), 100));
        let mut main = terms();
        main.price = 80;
        main.liability = 1;
        main.required_audits = 1;
        let mut audit = terms();
        audit.service = ServiceKind::Audit;
        audit.provider = a(6);
        audit.signing_key = audit_key.public().0;
        audit.beneficiary = a(7);
        audit.price = 5;
        audit.liability = 1;
        audit.parent_unit = Some(h(3));
        audit.audit_scope = h(20);
        let mut fee = audit.clone();
        fee.service = ServiceKind::ProtocolFee;
        fee.maturity = Maturity::SuccessOnly;
        fee.provider = a(8);
        fee.signing_key = fee_key.public().0;
        fee.beneficiary = Compute::revenue_account();
        fee.price = 15;
        for (id, t) in [(h(3), main), (h(40), audit), (h(41), fee)] {
            assert_ok!(reserve(origin(1), h(1), id, t));
        }
        assert_ok!(accept(origin(8), h(1), h(41)));
        assert_noop!(accept(origin(2), h(1), h(3)), Error::<Test>::InvalidTerms);
        assert_ok!(accept(origin(6), h(1), h(40)));
        assert_ok!(accept(origin(2), h(1), h(3)));
        for (id, key) in [(h(3), pair()), (h(40), audit_key), (h(41), fee_key)] {
            let t = Units::<Test>::get(h(1), id).unwrap().terms;
            let r = Receipt {
                genesis_hash: System::block_hash(0),
                job_id: h(1),
                unit_id: id,
                reservation_id: Compute::reservation_id(h(1), id, 7),
                provider_key: key.public().0,
                generation: 7,
                quote_hash: t.quote_hash,
                image_digest: h(5),
                input_manifest_hash: h(6),
                output_manifest_hash: h(7),
                charge_raw: t.price,
                usage_counter: 0,
                nonce: 0,
                evidence_hash: h(8),
            };
            let sig = key.sign(&r.signing_payload());
            assert_ok!(Compute::submit_receipt(origin(8), r, sig));
            assert_ok!(Compute::verify(
                origin(4),
                h(1),
                id,
                if id == h(3) {
                    Outcome::Fail
                } else {
                    Outcome::Pass
                },
                h(11)
            ));
        }
        System::set_block_number(7);
        for id in [h(3), h(40), h(41)] {
            assert_ok!(Compute::finalize(origin(8), h(1), id));
        }
        assert_ok!(Compute::claim(origin(7), h(1), h(40)));
        assert_ok!(Compute::refund(origin(1), h(1)));
        let j = Jobs::<Test>::get(h(1)).unwrap();
        assert_eq!((j.withdrawn, j.refunded), (5, 95));
        assert_eq!(PaidProtocolRevenue::<Test>::get(h(1)), 0);
        assert_eq!(Compute::eligible_net_fee(h(1)), None);
        invariant();
    });
}
#[test]
fn validator_and_risk_service_fees_transfer_only_to_locked_sovereign_destinations() {
    for kind in [ServiceKind::ValidatorFee, ServiceKind::Risk] {
        ext().execute_with(|| {
            setup();
            deliver();
            let destination = if kind == ServiceKind::ValidatorFee {
                ValidatorRevenue::get()
            } else {
                RiskRevenue::get()
            };
            let key = sr25519::Pair::from_seed(&[60; 32]);
            assert_ok!(Compute::register_provider(
                origin(6),
                key.public().0,
                destination.clone(),
                h(30),
                h(31),
                key.sign(&Compute::registration_payload(
                    &a(6),
                    &destination,
                    h(30),
                    h(31)
                ))
            ));
            assert_ok!(Compute::bond(origin(6), 100));
            let mut t = terms();
            t.service = kind.clone();
            t.maturity = Maturity::SuccessOnly;
            t.provider = a(6);
            t.signing_key = key.public().0;
            t.beneficiary = destination.clone();
            t.price = 10;
            t.liability = 1;
            t.parent_unit = Some(h(3));
            t.audit_scope = h(20);
            t.parent_receipt = Units::<Test>::get(h(1), h(3)).unwrap().receipt_hash;
            let mut bad = t.clone();
            bad.beneficiary = a(7);
            assert_noop!(
                reserve(origin(1), h(1), h(40), bad),
                Error::<Test>::InvalidTerms
            );
            let mut bad = t.clone();
            bad.maturity = Maturity::IndependentEvidence;
            assert_noop!(
                reserve(origin(1), h(1), h(40), bad),
                Error::<Test>::InvalidTerms
            );
            assert_ok!(reserve(origin(1), h(1), h(40), t));
            assert_ok!(accept(origin(6), h(1), h(40)));
            let mut r = receipt();
            r.unit_id = h(40);
            r.quote_hash = Units::<Test>::get(h(1), h(40)).unwrap().terms.quote_hash;
            r.provider_key = key.public().0;
            r.reservation_id = Compute::reservation_id(h(1), h(40), 7);
            r.charge_raw = 10;
            let sig = key.sign(&r.signing_payload());
            assert_ok!(Compute::submit_receipt(origin(8), r, sig));
            for id in [h(3), h(40)] {
                assert_ok!(Compute::verify(origin(4), h(1), id, Outcome::Pass, h(11)));
            }
            System::set_block_number(7);
            for id in [h(3), h(40)] {
                assert_ok!(Compute::finalize(origin(8), h(1), id));
            }
            let caller_before = Balances::free_balance(a(8));
            assert_ok!(Compute::claim(origin(8), h(1), h(40)));
            assert_eq!(Balances::free_balance(a(8)), caller_before);
            assert_eq!(Balances::free_balance(destination), 10);
            let tag = if kind == ServiceKind::ValidatorFee {
                3
            } else {
                4
            };
            assert_eq!(PaidRoleRevenue::<Test>::get(h(1), tag), 10);
            assert_eq!(PaidProtocolRevenue::<Test>::get(h(1)), 0);
            invariant();
        });
    }
}
#[test]
fn late_equivocation_evidence_cannot_extend_uncranked_liability_windows() {
    ext().execute_with(|| {
        setup();
        deliver();
        let first = receipt();
        let mut second = first.clone();
        second.output_manifest_hash = h(88);
        System::set_block_number(21);
        assert_noop!(
            Compute::prove_equivocation(
                origin(8),
                first.clone(),
                pair().sign(&first.signing_payload()),
                second.clone(),
                pair().sign(&second.signing_payload())
            ),
            Error::<Test>::Deadline
        );
        assert_eq!(Bonds::<Test>::get(a(2)), 100);
        assert_eq!(Liabilities::<Test>::get(a(2)), 80);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        invariant();
    });
}
#[test]
fn duplicate_audits_cannot_charge_or_fake_independent_auditor_count() {
    ext().execute_with(|| {
        setup();
        assert_ok!(Compute::bond(origin(2), 100));
        let key = sr25519::Pair::from_seed(&[60; 32]);
        assert_ok!(Compute::register_provider(
            origin(6),
            key.public().0,
            a(7),
            h(30),
            h(31),
            key.sign(&Compute::registration_payload(&a(6), &a(7), h(30), h(31)))
        ));
        assert_ok!(Compute::bond(origin(6), 200));
        let mut main = terms();
        main.required_audits = 2;
        assert_ok!(reserve(origin(1), h(1), h(40), main));
        let mut audit = terms();
        audit.service = ServiceKind::Audit;
        audit.provider = a(6);
        audit.signing_key = key.public().0;
        audit.beneficiary = a(7);
        audit.parent_unit = Some(h(40));
        audit.audit_scope = h(20);
        assert_ok!(reserve(origin(1), h(1), h(41), audit.clone()));
        let before = Jobs::<Test>::get(h(1));
        assert_noop!(
            reserve(origin(1), h(1), h(42), audit.clone()),
            Error::<Test>::Exists
        );
        assert_eq!(Jobs::<Test>::get(h(1)), before);
        audit.audit_scope = h(21);
        assert_ok!(reserve(origin(1), h(1), h(42), audit.clone()));
        assert_ok!(accept(origin(6), h(1), h(41)));
        assert_ok!(accept(origin(6), h(1), h(42)));
        assert_noop!(accept(origin(2), h(1), h(40)), Error::<Test>::InvalidTerms);
        let other = sr25519::Pair::from_seed(&[80; 32]);
        assert_ok!(Compute::register_provider(
            origin(8),
            other.public().0,
            a(8),
            h(32),
            h(33),
            other.sign(&Compute::registration_payload(&a(8), &a(8), h(32), h(33)))
        ));
        assert_ok!(Compute::bond(origin(8), 100));
        audit.provider = a(8);
        audit.signing_key = other.public().0;
        audit.beneficiary = a(8);
        audit.audit_scope = h(20);
        assert_ok!(reserve(origin(1), h(1), h(43), audit));
        assert_ok!(accept(origin(8), h(1), h(43)));
        assert_ok!(accept(origin(2), h(1), h(40)));
        invariant();
    });
}

#[test]
fn dynamic_runtime_gate_blocks_new_liabilities_without_blocking_earned_funds_or_expiry() {
    ext().execute_with(|| {
        setup();
        assert_ok!(reserve(origin(1), h(1), h(40), terms()));
        // Model governance changing the runtime Get<bool> after genesis. The
        // persistent deployment flag remains true throughout this pause.
        frame_support::storage::unhashed::put(ADMISSION_PAUSED, &true);
        assert!(Enabled::<Test>::get());
        assert_noop!(
            Compute::create_job(origin(1), h(50), h(2), 100),
            Error::<Test>::Disabled
        );
        assert_noop!(
            Compute::create_job_with_policy(origin(1), h(50), h(2), 100, false, false),
            Error::<Test>::Disabled
        );
        assert_noop!(
            reserve(origin(1), h(1), h(41), terms()),
            Error::<Test>::Disabled
        );
        let mut contract = terms();
        contract.quote_hash = Compute::quote_hash(h(1), h(41), &contract);
        assert_noop!(
            Compute::reserve_bundle(origin(1), h(1), vec![(h(41), contract)].try_into().unwrap()),
            Error::<Test>::Disabled
        );
        assert_noop!(accept(origin(2), h(1), h(40)), Error::<Test>::Disabled);
        assert_noop!(Compute::bond(origin(2), 100), Error::<Test>::Disabled);
        assert_noop!(
            Compute::register_role(origin(8), 2),
            Error::<Test>::Disabled
        );
        let key = sr25519::Pair::from_seed(&[80; 32]);
        assert_noop!(
            Compute::register_provider(
                origin(8),
                key.public().0,
                a(8),
                h(30),
                h(31),
                key.sign(&Compute::registration_payload(&a(8), &a(8), h(30), h(31)))
            ),
            Error::<Test>::Disabled
        );
        // Work accepted before the gate closed retains its direct settlement path.
        deliver();
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Pass, h(11)));
        System::set_block_number(7);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        let beneficiary_before = Balances::free_balance(a(3));
        assert_ok!(Compute::claim(origin(3), h(1), h(3)));
        assert_eq!(Balances::free_balance(a(3)), beneficiary_before + 100);
        assert_ok!(Compute::refund(origin(1), h(1)));
        assert_ok!(Compute::unbond(origin(2), 100));
        // Even an unaccepted offer can be expired and refunded while paused.
        System::set_block_number(11);
        assert_ok!(Compute::finalize(origin(8), h(1), h(40)));
        assert_ok!(Compute::refund(origin(1), h(1)));
        invariant();
        // Reopening the dynamic gate restores admission, but cannot enable a
        // deployment whose separate persistent genesis gate is disabled.
        frame_support::storage::unhashed::put(ADMISSION_PAUSED, &false);
        assert_ok!(Compute::create_job(origin(1), h(50), h(2), 100));
        assert_ok!(Compute::refund(origin(1), h(50)));
        Enabled::<Test>::put(false);
        assert_noop!(
            Compute::create_job(origin(1), h(51), h(2), 100),
            Error::<Test>::Disabled
        );
        invariant();
    });
}

#[test]
fn registered_roles_do_not_authorize_low_price_or_unbounded_third_party_liability() {
    ext().execute_with(|| {
        setup();
        System::set_block_number(11);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_ok!(Compute::refund(origin(1), h(1)));
        assert_ok!(Compute::create_job(origin(1), h(50), h(51), 1));
        let mut attack = terms();
        attack.price = 1;
        attack.liability = 1;
        attack.submit_by = u64::MAX - 10;
        attack.verify_by = u64::MAX - 5;
        attack.challenge_period = 1;
        attack.arbitrate_by = u64::MAX - 1;
        assert_noop!(
            reserve(origin(1), h(50), h(52), attack.clone()),
            Error::<Test>::InvalidTerms
        );
        assert!(!Units::<Test>::contains_key(h(50), h(52)));
        attack.submit_by = 90;
        attack.verify_by = 95;
        attack.arbitrate_by = 110;
        assert_ok!(reserve(origin(1), h(50), h(52), attack));
        assert_noop!(
            Compute::accept(origin(2), h(50), h(52)),
            Error::<Test>::MissingRoleApproval
        );
        for who in [a(2), a(4), a(5)] {
            assert_eq!(Liabilities::<Test>::get(who), 0);
        }
        // No victim approval or accepted liability exists, so the entire role
        // collateral remains withdrawable even if the malicious offer persists.
        assert_ok!(Compute::unbond(origin(4), 100));
        assert_ok!(Compute::unbond(origin(5), 100));
        frame_support::storage::unhashed::put(ADMISSION_PAUSED, &true);
        System::set_block_number(91);
        assert_ok!(Compute::finalize(origin(8), h(50), h(52)));
        assert_ok!(Compute::refund(origin(1), h(50)));
        invariant();
    });
}

#[test]
fn role_consent_is_quote_role_liability_bound_revocable_and_consumed_exactly_once() {
    ext().execute_with(|| {
        setup();
        assert_ok!(Compute::bond(origin(2), 100));
        assert_ok!(reserve(origin(1), h(1), h(40), terms()));
        assert_ok!(reserve(origin(1), h(1), h(41), terms()));
        let u = Units::<Test>::get(h(1), h(40)).unwrap();
        let q = u.terms.quote_hash;
        assert_noop!(
            Compute::approve_role_contract(origin(2), h(1), h(40), 2, q, 1),
            Error::<Test>::Unauthorized
        );
        assert_noop!(
            Compute::approve_role_contract(origin(4), h(1), h(40), 3, q, 1),
            Error::<Test>::Unauthorized
        );
        assert_noop!(
            Compute::approve_role_contract(origin(4), h(1), h(40), 1, q, 1),
            Error::<Test>::InvalidTerms
        );
        assert_noop!(
            Compute::approve_role_contract(origin(4), h(1), h(40), 2, h(99), 1),
            Error::<Test>::QuoteMismatch
        );
        assert_noop!(
            Compute::approve_role_contract(origin(4), h(1), h(40), 2, q, 2),
            Error::<Test>::QuoteMismatch
        );
        assert_noop!(
            Compute::approve_role_contract(origin(4), h(1), h(41), 2, q, 1),
            Error::<Test>::QuoteMismatch
        );
        let before = [
            Liabilities::<Test>::get(a(2)),
            Liabilities::<Test>::get(a(4)),
            Liabilities::<Test>::get(a(5)),
        ];
        assert_ok!(Compute::approve_role_contract(
            origin(4),
            h(1),
            h(40),
            2,
            q,
            1
        ));
        assert_noop!(
            Compute::accept(origin(2), h(1), h(40)),
            Error::<Test>::MissingRoleApproval
        );
        assert_eq!(RoleApprovals::<Test>::get(h(1), (h(40), 2)), Some((q, 1)));
        assert_ok!(Compute::approve_role_contract(
            origin(5),
            h(1),
            h(40),
            3,
            q,
            1
        ));
        // Duplicate approval is an exact idempotent authorization, not capacity.
        assert_ok!(Compute::approve_role_contract(
            origin(5),
            h(1),
            h(40),
            3,
            q,
            1
        ));
        assert_eq!(
            [
                Liabilities::<Test>::get(a(2)),
                Liabilities::<Test>::get(a(4)),
                Liabilities::<Test>::get(a(5))
            ],
            before
        );
        frame_support::storage::unhashed::put(ADMISSION_PAUSED, &true);
        assert_ok!(Compute::withdraw_role_contract(
            origin(4),
            h(1),
            h(40),
            2,
            q,
            1
        ));
        frame_support::storage::unhashed::put(ADMISSION_PAUSED, &false);
        assert_noop!(
            Compute::accept(origin(2), h(1), h(40)),
            Error::<Test>::MissingRoleApproval
        );
        assert_noop!(
            Compute::withdraw_role_contract(origin(4), h(1), h(40), 2, q, 1),
            Error::<Test>::MissingRoleApproval
        );
        assert_ok!(Compute::approve_role_contract(
            origin(4),
            h(1),
            h(40),
            2,
            q,
            1
        ));
        assert_ok!(Compute::accept(origin(2), h(1), h(40)));
        assert!(RoleApprovals::<Test>::get(h(1), (h(40), 2)).is_none());
        assert!(RoleApprovals::<Test>::get(h(1), (h(40), 3)).is_none());
        assert_noop!(
            Compute::accept(origin(2), h(1), h(40)),
            Error::<Test>::InvalidState
        );
        assert_noop!(
            Compute::approve_role_contract(origin(4), h(1), h(40), 2, q, 1),
            Error::<Test>::InvalidState
        );
        assert_noop!(
            Compute::withdraw_role_contract(origin(5), h(1), h(40), 3, q, 1),
            Error::<Test>::InvalidState
        );
        assert_eq!(Liabilities::<Test>::get(a(4)), before[1] + 1);
        assert_eq!(Liabilities::<Test>::get(a(5)), before[2] + 1);
        // Consent for unit40 cannot authorize unit41, whose canonical quote differs.
        assert_noop!(
            Compute::accept(origin(2), h(1), h(41)),
            Error::<Test>::MissingRoleApproval
        );
        System::set_block_number(11);
        for id in [h(3), h(40), h(41)] {
            assert_ok!(Compute::finalize(origin(8), h(1), id));
        }
        assert_ok!(Compute::refund(origin(1), h(1)));
        assert_ok!(Compute::unbond(origin(4), 100));
        assert_ok!(Compute::unbond(origin(5), 100));
        assert_noop!(
            Compute::approve_role_contract(origin(4), h(1), h(40), 2, q, 1),
            Error::<Test>::InvalidState
        );
        invariant();
    });
}

#[test]
fn failed_accept_rolls_back_both_role_approvals_and_all_collateral() {
    ext().execute_with(|| {
        setup();
        assert_ok!(reserve(origin(1), h(1), h(40), terms()));
        let q = Units::<Test>::get(h(1), h(40)).unwrap().terms.quote_hash;
        for (who, role) in [(4, 2), (5, 3)] {
            assert_ok!(Compute::approve_role_contract(
                origin(who),
                h(1),
                h(40),
                role,
                q,
                1
            ));
        }
        assert_noop!(
            Compute::accept(origin(2), h(1), h(40)),
            Error::<Test>::BondCoverage
        );
        assert_eq!(RoleApprovals::<Test>::get(h(1), (h(40), 2)), Some((q, 1)));
        assert_eq!(RoleApprovals::<Test>::get(h(1), (h(40), 3)), Some((q, 1)));
        assert_eq!(Liabilities::<Test>::get(a(2)), 80);
        assert_eq!(Liabilities::<Test>::get(a(4)), 1);
        assert_eq!(Liabilities::<Test>::get(a(5)), 1);
        System::set_block_number(11);
        assert_ok!(Compute::finalize(origin(8), h(1), h(40)));
        assert!(RoleApprovals::<Test>::get(h(1), (h(40), 2)).is_none());
        assert!(RoleApprovals::<Test>::get(h(1), (h(40), 3)).is_none());
        invariant();
    });
}

#[test]
fn lifetime_boundary_and_expired_or_cancelled_offer_consent_preserve_role_exit() {
    ext().execute_with(|| {
        setup();
        let mut t = terms();
        t.arbitrate_by = 102;
        assert_noop!(
            reserve(origin(1), h(1), h(40), t.clone()),
            Error::<Test>::InvalidTerms
        );
        t.arbitrate_by = 101;
        assert_ok!(reserve(origin(1), h(1), h(40), t));
        let q = Units::<Test>::get(h(1), h(40)).unwrap().terms.quote_hash;
        assert_ok!(Compute::approve_role_contract(
            origin(4),
            h(1),
            h(40),
            2,
            q,
            1
        ));
        System::set_block_number(11);
        assert_noop!(
            Compute::approve_role_contract(origin(5), h(1), h(40), 3, q, 1),
            Error::<Test>::Deadline
        );
        assert_noop!(
            Compute::accept(origin(2), h(1), h(40)),
            Error::<Test>::Deadline
        );
        assert_ok!(Compute::cancel(origin(1), h(1)));
        assert_noop!(
            Compute::approve_role_contract(origin(5), h(1), h(40), 3, q, 1),
            Error::<Test>::InvalidState
        );
        frame_support::storage::unhashed::put(ADMISSION_PAUSED, &true);
        assert_ok!(Compute::withdraw_role_contract(
            origin(4),
            h(1),
            h(40),
            2,
            q,
            1
        ));
        for id in [h(3), h(40)] {
            assert_ok!(Compute::finalize(origin(8), h(1), id));
        }
        assert_ok!(Compute::refund(origin(1), h(1)));
        assert_ok!(Compute::unbond(origin(4), 100));
        assert_ok!(Compute::unbond(origin(5), 100));
        invariant();
    });
}

#[test]
fn success_only_child_enforces_parent_deadline_and_rejects_refunded_parent() {
    ext().execute_with(|| {
        setup();
        let fee_key = sr25519::Pair::from_seed(&[61; 32]);
        let revenue = Compute::revenue_account();
        assert_ok!(Compute::register_provider(
            origin(6),
            fee_key.public().0,
            revenue.clone(),
            h(30),
            h(31),
            fee_key.sign(&Compute::registration_payload(
                &a(6),
                &revenue,
                h(30),
                h(31)
            ))
        ));
        assert_ok!(Compute::bond(origin(6), 100));

        // SuccessOnly child with arbitrate_by < parent.arbitrate_by (30) is rejected.
        let mut fee = terms();
        fee.service = ServiceKind::ProtocolFee;
        fee.maturity = Maturity::SuccessOnly;
        fee.provider = a(6);
        fee.signing_key = fee_key.public().0;
        fee.beneficiary = revenue.clone();
        fee.price = 10;
        fee.liability = 1;
        fee.parent_unit = Some(h(3));
        fee.audit_scope = h(20);
        fee.arbitrate_by = 29;
        assert_noop!(
            reserve(origin(1), h(1), h(40), fee.clone()),
            Error::<Test>::InvalidTerms
        );

        // SuccessOnly child with arbitrate_by >= parent.arbitrate_by (30) succeeds.
        fee.arbitrate_by = 30;
        assert_ok!(reserve(origin(1), h(1), h(40), fee.clone()));

        // Once parent is Refunded, reserving any new child against it is rejected.
        System::set_block_number(11);
        assert_ok!(Compute::finalize(origin(8), h(1), h(3)));
        assert_eq!(
            Units::<Test>::get(h(1), h(3)).unwrap().state,
            State::Refunded
        );
        fee.submit_by = 20;
        fee.verify_by = 30;
        fee.arbitrate_by = 40;
        assert_noop!(
            reserve(origin(1), h(1), h(41), fee),
            Error::<Test>::InvalidState
        );
        invariant();
    });
}

#[test]
fn role_separation_rejects_beneficiary_verifier_arbitrator_and_sovereign_pots() {
    ext().execute_with(|| {
        setup();
        // Register provider with verifier (a(4)) as beneficiary; reserve must reject role conflict.
        let p6 = sr25519::Pair::from_seed(&[62; 32]);
        assert_ok!(Compute::register_provider(
            origin(6),
            p6.public().0,
            a(4),
            h(30),
            h(31),
            p6.sign(&Compute::registration_payload(&a(6), &a(4), h(30), h(31)))
        ));
        let mut t = terms();
        t.provider = a(6);
        t.signing_key = p6.public().0;
        t.beneficiary = a(4);
        assert_noop!(
            reserve(origin(1), h(1), h(40), t),
            Error::<Test>::InvalidTerms
        );

        // Register provider with arbitrator (a(5)) as beneficiary; reserve must reject role conflict.
        let p7 = sr25519::Pair::from_seed(&[63; 32]);
        assert_ok!(Compute::register_provider(
            origin(7),
            p7.public().0,
            a(5),
            h(32),
            h(33),
            p7.sign(&Compute::registration_payload(&a(7), &a(5), h(32), h(33)))
        ));
        let mut t = terms();
        t.provider = a(7);
        t.signing_key = p7.public().0;
        t.beneficiary = a(5);
        assert_noop!(
            reserve(origin(1), h(1), h(41), t),
            Error::<Test>::InvalidTerms
        );

        // Sovereign pots (escrow, bond, dispute) cannot be registered as provider beneficiaries.
        let p8 = sr25519::Pair::from_seed(&[64; 32]);
        for pot in [
            Compute::escrow_account(),
            Compute::bond_account(),
            Compute::dispute_account(),
        ] {
            assert_noop!(
                Compute::register_provider(
                    origin(8),
                    p8.public().0,
                    pot.clone(),
                    h(34),
                    h(35),
                    p8.sign(&Compute::registration_payload(&a(8), &pot, h(34), h(35)))
                ),
                Error::<Test>::InvalidTerms
            );
        }
        invariant();
    });
}

#[test]
fn optional_audit_child_does_not_block_accept_when_required_audits_is_zero() {
    ext().execute_with(|| {
        setup();
        assert_ok!(Compute::bond(origin(2), 100));
        let audit_key = sr25519::Pair::from_seed(&[65; 32]);
        assert_ok!(Compute::register_provider(
            origin(6),
            audit_key.public().0,
            a(7),
            h(30),
            h(31),
            audit_key.sign(&Compute::registration_payload(&a(6), &a(7), h(30), h(31)))
        ));
        let mut main = terms();
        main.required_audits = 0;
        assert_ok!(reserve(origin(1), h(1), h(40), main));
        let mut opt_audit = terms();
        opt_audit.service = ServiceKind::Audit;
        opt_audit.provider = a(6);
        opt_audit.signing_key = audit_key.public().0;
        opt_audit.beneficiary = a(7);
        opt_audit.parent_unit = Some(h(40));
        opt_audit.audit_scope = h(20);
        assert_ok!(reserve(origin(1), h(1), h(41), opt_audit));
        // Optional audit is still Offered, yet main unit with required_audits == 0 can accept.
        assert_ok!(accept(origin(2), h(1), h(40)));
        assert_eq!(
            Units::<Test>::get(h(1), h(40)).unwrap().state,
            State::Reserved
        );
        invariant();
    });
}

#[test]
fn equivocation_clears_stale_pass_outcome_and_hygiene_checks_hold() {
    use frame_support::dispatch::GetDispatchInfo;
    ext().execute_with(|| {
        setup();
        // Zero-amount bond and unbond are rejected.
        assert_noop!(Compute::bond(origin(2), 0), Error::<Test>::InvalidTerms);
        assert_noop!(Compute::unbond(origin(2), 0), Error::<Test>::InvalidTerms);

        // reserve_bundle has a non-zero base weight even on an empty vec.
        let empty_call = Call::<Test>::reserve_bundle {
            job: h(1),
            contracts: BoundedVec::default(),
        };
        let weight = empty_call.get_dispatch_info().call_weight;
        assert!(weight.ref_time() > 0 && weight.proof_size() > 0);

        // Proving equivocation after a Verified(Pass) verdict overwrites stale Pass outcome.
        deliver();
        assert_ok!(Compute::verify(origin(4), h(1), h(3), Outcome::Pass, h(11)));
        assert_eq!(
            Units::<Test>::get(h(1), h(3)).unwrap().outcome,
            Outcome::Pass
        );
        let first = receipt();
        let mut second = first.clone();
        second.output_manifest_hash = h(88);
        assert_ok!(Compute::prove_equivocation(
            origin(8),
            first.clone(),
            pair().sign(&first.signing_payload()),
            second.clone(),
            pair().sign(&second.signing_payload()),
        ));
        let u = Units::<Test>::get(h(1), h(3)).unwrap();
        assert_eq!(u.state, State::Refunded);
        assert_eq!(u.outcome, Outcome::Fail);
        invariant();
    });
}

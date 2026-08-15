//! Benchmarks for the DPoS pallet.
//!
//! These execute the real extrinsic logic and are run on-hardware via the
//! generated test suite (`cargo test -p flchain-dpos --features runtime-benchmarks`).
//! To generate production weight constants, build a node with the
//! `runtime-benchmarks` feature and run `benchmark pallet --pallet pallet_dpos
//! --extrinsic '*'` on representative validator hardware, then replace the
//! `weights::SubstrateWeight` constants with the generated `weights.rs`.
//!
//! (The module is `#[cfg(feature = "runtime-benchmarks")]`-gated in `lib.rs`.)

use super::*;
use frame_benchmarking::v2::*;
use frame_support::traits::{Currency, Get};
use frame_system::RawOrigin;

#[benchmarks]
mod benchmarks {
    use super::*;

    fn fund<T: Config>(who: &T::AccountId, amount: u128) {
        // Enough free balance to cover the candidate/delegation lock.
        let _ = T::StakeCurrency::make_free_balance_be(who, amount.saturating_add(1_000));
    }

    fn register<T: Config>(who: &T::AccountId, stake: u128) {
        Pallet::<T>::register_candidate(
            RawOrigin::Signed(who.clone()).into(),
            who.clone(),
            stake,
            0,
        )
        .expect("candidate registration succeeds in benchmark setup");
    }

    #[benchmark]
    fn register_candidate() {
        let caller: T::AccountId = whitelisted_caller();
        let stake = T::MinCandidateStake::get();
        fund::<T>(&caller, stake.saturating_mul(4));

        #[extrinsic_call]
        _(RawOrigin::Signed(caller.clone()), caller.clone(), stake, 0);

        assert!(Candidates::<T>::contains_key(&caller));
    }

    #[benchmark]
    fn unregister_candidate() {
        let caller: T::AccountId = whitelisted_caller();
        let stake = T::MinCandidateStake::get();
        fund::<T>(&caller, stake.saturating_mul(4));
        register::<T>(&caller, stake);

        #[extrinsic_call]
        _(RawOrigin::Signed(caller.clone()), caller.clone());

        assert!(!Candidates::<T>::contains_key(&caller));
    }

    #[benchmark]
    fn run_election() {
        // NOTE: `run_election` now shares the keyed-candidate filter with the
        // session planner, so on a runtime whose `SessionKeyRegistered` is not
        // `Everything` the setup must register session keys for the candidates
        // before this benchmark can promote them. The mock (`Everything`) used
        // by the test suite exercises the full path.
        // Fill the candidate set so the election runs over the worst case.
        let n = T::MaxCandidates::get();
        let stake = T::MinCandidateStake::get();
        for i in 0..n {
            let acct: T::AccountId = account("candidate", i, 0);
            fund::<T>(&acct, stake.saturating_mul(4));
            register::<T>(&acct, stake);
        }

        #[extrinsic_call]
        _(RawOrigin::Root);

        assert!(ElectionRound::<T>::get() >= 1);
    }

    #[benchmark]
    fn delegate() {
        let target: T::AccountId = account("target", 0, 0);
        let stake = T::MinCandidateStake::get();
        fund::<T>(&target, stake.saturating_mul(4));
        register::<T>(&target, stake);

        let delegator: T::AccountId = whitelisted_caller();
        let amount = stake.max(1);
        fund::<T>(&delegator, amount.saturating_mul(4));

        #[extrinsic_call]
        _(RawOrigin::Signed(delegator.clone()), target.clone(), amount);

        assert!(Delegations::<T>::contains_key(&delegator));
    }

    #[benchmark]
    fn undelegate() {
        let target: T::AccountId = account("target", 0, 0);
        let stake = T::MinCandidateStake::get();
        fund::<T>(&target, stake.saturating_mul(4));
        register::<T>(&target, stake);

        let delegator: T::AccountId = whitelisted_caller();
        let amount = stake.max(1);
        fund::<T>(&delegator, amount.saturating_mul(4));
        Pallet::<T>::delegate(
            RawOrigin::Signed(delegator.clone()).into(),
            target.clone(),
            amount,
        )
        .expect("delegation succeeds in benchmark setup");

        #[extrinsic_call]
        _(RawOrigin::Signed(delegator.clone()));

        assert!(!Delegations::<T>::contains_key(&delegator));
    }

    impl_benchmark_test_suite!(Pallet, crate::tests::new_test_ext(), crate::tests::Test);
}

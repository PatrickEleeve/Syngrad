//! Benchmarks for the FL-PoW pallet.
//!
//! Only calls whose setup is expressible inside the runtime are covered:
//! `update_worker_record` and `register_vrf_key`. `submit_commitment` and the
//! audit-committee calls are NOT benchmarked here. `submit_commitment`
//! verifies an sr25519 VRF proof, and a proof cannot be produced inside the
//! wasm runtime (no VRF signing host function), so its weight stays a
//! hand-tuned over-estimate (see `weights.rs`).

use super::*;
use frame_benchmarking::v2::*;
use frame_system::RawOrigin;

#[benchmarks]
mod benchmarks {
    use super::*;

    #[benchmark]
    fn update_worker_record() {
        let worker: T::AccountId = whitelisted_caller();

        #[extrinsic_call]
        _(RawOrigin::Root, worker.clone(), 1_000, 100);

        assert!(WorkerRecords::<T>::contains_key(&worker));
    }

    #[benchmark]
    fn register_vrf_key() {
        let caller: T::AccountId = whitelisted_caller();
        Pallet::<T>::update_worker_record(RawOrigin::Root.into(), caller.clone(), 1_000, 100)
            .expect("worker record setup");

        #[extrinsic_call]
        _(RawOrigin::Signed(caller.clone()), [7u8; 32]);

        assert!(VrfKeyRegisteredAt::<T>::contains_key(&caller));
    }

    impl_benchmark_test_suite!(Pallet, crate::tests::new_test_ext(), crate::tests::Test);
}

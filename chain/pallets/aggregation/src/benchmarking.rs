//! Benchmarks for the aggregation pallet.
//!
//! Only `set_paused` is covered. The round-lifecycle calls need a task, bonded
//! workers and openings with Merkle paths, which cannot be built inside the
//! runtime without fixtures, so their weights stay hand-tuned over-estimates
//! (see `weights.rs`).

use super::*;
use frame_benchmarking::v2::*;
use frame_system::RawOrigin;

#[benchmarks]
mod benchmarks {
    use super::*;

    #[benchmark]
    fn set_paused() {
        #[extrinsic_call]
        _(RawOrigin::Root, true);

        assert!(Paused::<T>::get());
    }

    impl_benchmark_test_suite!(Pallet, crate::tests::new_test_ext(), crate::tests::Test);
}

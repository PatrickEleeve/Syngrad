//! Weight definitions for the DPoS pallet.
//!
//! Weights are expressed behind the [`WeightInfo`] trait so they are pluggable
//! and benchmark-ready: [`SubstrateWeight`] derives them from the runtime
//! `DbWeight` scaled by the relevant bounds (the honest conservative upper
//! bound used today), and the trait can be swapped for `frame-benchmarking`
//! generated constants once benchmarks are run on target hardware. Tests use
//! the `()` implementation.

use core::marker::PhantomData;
use frame_support::traits::Get;
use frame_support::weights::Weight;

/// Weight functions for the DPoS pallet extrinsics and the epoch-boundary hook.
pub trait WeightInfo {
    fn register_candidate() -> Weight;
    fn unregister_candidate() -> Weight;
    fn run_election(candidates: u32) -> Weight;
    fn delegate() -> Weight;
    fn undelegate() -> Weight;
    /// Weight of the epoch-boundary `on_initialize` path (election + observers)
    /// for up to `candidates` delegate candidates.
    fn on_new_epoch(candidates: u32) -> Weight;
    /// Weight of a non-boundary `on_initialize` block (a single storage read).
    fn on_initialize_noop() -> Weight;
    /// Permissionless leftover-delegation cleanup crank. `limit` is the
    /// configured `MaxDelegationsPerCleanup` bound (worst-case entries
    /// scanned and rewritten in one call).
    fn crank_delegation_cleanup(limit: u32) -> Weight;
}

/// `DbWeight`-derived weights. Conservative upper bounds scaled by the pallet
/// bounds; replace with `frame-benchmarking` generated constants when available.
pub struct SubstrateWeight<T>(PhantomData<T>);

impl<T: frame_system::Config> WeightInfo for SubstrateWeight<T> {
    fn register_candidate() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 3)
            .saturating_add(Weight::from_parts(30_000_000, 0))
    }

    fn unregister_candidate() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 3)
            .saturating_add(Weight::from_parts(20_000_000, 0))
    }

    fn run_election(candidates: u32) -> Weight {
        let c = candidates as u64;
        // Iterate up to `candidates` entries (+ a delegated-stake read each),
        // sort them, and write the active set.
        T::DbWeight::get()
            .reads_writes(c.saturating_mul(2).saturating_add(2), 2)
            .saturating_add(Weight::from_parts(c.saturating_mul(10_000), 0))
    }

    fn delegate() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 3)
            .saturating_add(Weight::from_parts(30_000_000, 0))
    }

    fn undelegate() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 3)
            .saturating_add(Weight::from_parts(20_000_000, 0))
    }

    fn on_new_epoch(candidates: u32) -> Weight {
        let c = candidates as u64;
        // effective_candidates iterates candidates (+ delegated-stake read each),
        // the election sorts them, ActiveDelegates is rewritten, and every epoch
        // observer runs. The fixed +8 reads/writes leave headroom for observers.
        T::DbWeight::get()
            .reads_writes(c.saturating_mul(2).saturating_add(8), 8)
            .saturating_add(Weight::from_parts(c.saturating_mul(10_000), 0))
    }

    fn on_initialize_noop() -> Weight {
        T::DbWeight::get().reads(1)
    }

    fn crank_delegation_cleanup(limit: u32) -> Weight {
        let n = limit as u64;
        // Worst case: scan `limit` Delegation entries; each match removes
        // the record, updates DelegatedStake, and mutates the unbonding
        // queue. Plus the cleanup-queue / overflow map reads and writes.
        T::DbWeight::get()
            .reads_writes(
                n.saturating_mul(3).saturating_add(4),
                n.saturating_mul(3).saturating_add(4),
            )
            .saturating_add(Weight::from_parts(n.saturating_mul(15_000), 0))
    }
}

/// Unit weights for mocks/tests (fixed, non-zero).
impl WeightInfo for () {
    fn register_candidate() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn unregister_candidate() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn run_election(_candidates: u32) -> Weight {
        Weight::from_parts(500_000_000, 0)
    }
    fn delegate() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn undelegate() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn on_new_epoch(_candidates: u32) -> Weight {
        Weight::from_parts(500_000_000, 0)
    }
    fn on_initialize_noop() -> Weight {
        Weight::from_parts(1_000, 0)
    }
    fn crank_delegation_cleanup(limit: u32) -> Weight {
        Weight::from_parts(
            (limit as u64).saturating_mul(50_000).saturating_add(20_000),
            0,
        )
    }
}

//! Weight definitions for the FL-PoW pallet.
//!
//! Weights are expressed behind the [`WeightInfo`] trait so they are pluggable
//! and benchmark-ready, mirroring the DPoS pallet. [`SubstrateWeight`] derives
//! conservative `DbWeight`-scaled bounds; the trait can be swapped for
//! `frame-benchmarking`-generated constants once benchmarks run on target
//! hardware (see `docs/BENCHMARKING.md`). Tests use the `()` implementation.
//!
//! The dominant cost is [`WeightInfo::submit_commitment`], which runs the VSS
//! NIZK verification: a Boudot range proof (8 auxiliary square sub-proofs, each
//! several modular exponentiations over the RSA modulus) plus a shifted-base
//! mod proof. That is tens of 2048-bit modexps in the WASM runtime, so the
//! previous hardcoded 2 ms `ref_time` grossly under-counted it and let a worker
//! stuff blocks with expensive verifications. The bound below is a conservative
//! over-estimate pending on-hardware benchmarking.

use core::marker::PhantomData;
use frame_support::traits::Get;
use frame_support::weights::Weight;

/// Conservative `ref_time` (in ps; 1 s = 1e12) for one full VSS NIZK
/// verification. ~120 ms upper bound for tens of 2048-bit WASM modexps.
const NIZK_VERIFY_REF_TIME: u64 = 120_000_000_000;

/// PoV/proof-size allowance (bytes) for a commitment submission: the bounded
/// commitment payload plus the storage proof it reads/writes.
const SUBMIT_PROOF_SIZE: u64 = 16 * 1024;

pub trait WeightInfo {
    fn set_public_params() -> Weight;
    fn update_worker_record() -> Weight;
    fn submit_commitment() -> Weight;
    fn register_vrf_key() -> Weight;
    fn resolve_audit() -> Weight;
    fn prune_verified_commitments(entries: u32) -> Weight;
    fn prune_audit_results(entries: u32) -> Weight;
    /// Weight of the `on_initialize` audit-resolution hook for up to `selections`
    /// pending audit selections at this block.
    fn on_initialize(selections: u32) -> Weight;
}

/// `DbWeight`-derived conservative weights.
pub struct SubstrateWeight<T>(PhantomData<T>);

impl<T: frame_system::Config> WeightInfo for SubstrateWeight<T> {
    fn set_public_params() -> Weight {
        // Validates params (a few modexp structural checks) + one write.
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(50_000_000, 0))
    }

    fn update_worker_record() -> Weight {
        T::DbWeight::get().reads_writes(1, 1)
    }

    fn submit_commitment() -> Weight {
        // Reads: task, assignments, params, worker record, dedup key,
        // difficulty, DP budget limit and worker/task DP spend.
        // Writes: pending audits, audit selections, verified commitments, dedup
        // key, epoch range and DP spend. Plus the NIZK verification ref_time
        // and proof size.
        T::DbWeight::get()
            .reads_writes(8, 6)
            .saturating_add(Weight::from_parts(NIZK_VERIFY_REF_TIME, SUBMIT_PROOF_SIZE))
    }

    fn register_vrf_key() -> Weight {
        // WorkerRecord + immutable registration/beacon blocks.
        T::DbWeight::get().reads_writes(3, 3)
    }

    fn resolve_audit() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(20_000_000, 0))
    }

    fn prune_verified_commitments(entries: u32) -> Weight {
        let n = entries as u64;
        // Retain scans the per-task buffer (up to `entries`) and rewrites it.
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(n.saturating_mul(10_000), 0))
    }

    fn prune_audit_results(entries: u32) -> Weight {
        let n = entries as u64;
        // Retain scans the per-task buffer (up to `entries`) and rewrites it.
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(n.saturating_mul(10_000), 0))
    }

    fn on_initialize(selections: u32) -> Weight {
        let n = selections as u64;
        // Takes the per-block selection list and, per selection, derives audit
        // entropy and may push a pending audit.
        T::DbWeight::get()
            .reads_writes(n.saturating_add(2), n.saturating_add(1))
            .saturating_add(Weight::from_parts(n.saturating_mul(50_000), 0))
    }
}

/// Unit weights for mocks/tests (fixed, non-zero).
impl WeightInfo for () {
    fn set_public_params() -> Weight {
        Weight::from_parts(50_000_000, 0)
    }
    fn update_worker_record() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
    fn submit_commitment() -> Weight {
        Weight::from_parts(NIZK_VERIFY_REF_TIME, SUBMIT_PROOF_SIZE)
    }
    fn register_vrf_key() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
    fn resolve_audit() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn prune_verified_commitments(_entries: u32) -> Weight {
        Weight::from_parts(50_000_000, 0)
    }
    fn prune_audit_results(_entries: u32) -> Weight {
        Weight::from_parts(50_000_000, 0)
    }
    fn on_initialize(_selections: u32) -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
}

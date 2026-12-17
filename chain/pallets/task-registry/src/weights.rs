//! Conservative weight definitions for the task-registry pallet.
//!
//! These replace the previous hardcoded inline `Weight::from_parts` budgets
//! (LOW-7). They remain hand-tuned conservative bounds until a real
//! `frame-benchmarking` pass runs on target hardware; see
//! `docs/BENCHMARKING.md`. The trait boundary is the same pattern used by
//! the dpos / fl-pow / aggregation pallets, so generated weights can replace
//! this implementation without touching call sites.

use core::marker::PhantomData;
use frame_support::traits::Get;
use frame_support::weights::Weight;

const BASE_REF_TIME: u64 = 50_000_000;
const SCHEDULER_PROBE_REF_TIME: u64 = 5_000;
const AUTO_ASSIGN_FLOOR_REF_TIME: u64 = 20_000_000;
const SCHEDULER_PROOF_BYTES_PER_ITEM: u64 = 4 * 1024;

/// One microsecond of `ref_time` (ps).
const US: u64 = 1_000_000;

// ADR 0096. Charge every potential account, even when the same account
// occurs on several shards or tasks and the backend coalesces writes.
const POOL_ENTRY: u64 = 16 * US;
const PLACEMENT: u64 = 32 * US;

/// The storage-version check still reads one key after backfill completes.
/// The blocked flag is an independent probe while the walk is in progress.
pub(crate) fn migration_probe<T: frame_system::Config>() -> Weight {
    T::DbWeight::get()
        .reads(1)
        .saturating_add(Weight::from_parts(US, SCHEDULER_PROOF_BYTES_PER_ITEM))
}

fn migration_work(tasks: u32, max_assignments: u32) -> Weight {
    let rows = u64::from(tasks).saturating_mul(u64::from(max_assignments));
    Weight::from_parts(
        (500 * US).saturating_add(PLACEMENT.saturating_mul(rows)),
        scheduler_proof_bound(rows.saturating_add(8 * u64::from(tasks)).saturating_add(8)),
    )
}

/// Spec 56 (ADR 0093): fingerprint-index maintenance, measured in the runtime
/// wasm by fl-pow's `verifier_index_remove` and `verifier_index_insert`
/// benchmarks with a full pool where every verifier declared the maximum
/// fingerprints (every entry full), x3 margin. Remove: 68.3 us, 9 reads,
/// 8 writes. Insert at the end of eight entries: 173.5 us, 13 reads,
/// 8 writes. Each entry's storage proof is at most 4573 bytes.
const VERIFIER_INDEX_REMOVE_REF_TIME: u64 = 3 * 69 * US;
const VERIFIER_INDEX_INSERT_REF_TIME: u64 = 3 * 174 * US;
const VERIFIER_INDEX_ENTRY_PROOF: u64 = 4_573;

/// Take one verifier out of every index entry it declared (a slash below the
/// minimum bond).
pub fn verifier_index_remove_weight<T: frame_system::Config>() -> Weight {
    T::DbWeight::get()
        .reads_writes(9, 8)
        .saturating_add(Weight::from_parts(
            VERIFIER_INDEX_REMOVE_REF_TIME,
            2_780 + 8 * VERIFIER_INDEX_ENTRY_PROOF,
        ))
}

/// Recompute one verifier's place in the index after a bond, unbond, claim
/// or fingerprint declaration: leave up to eight old entries, join up to
/// eight new ones.
pub fn verifier_index_refresh_weight<T: frame_system::Config>() -> Weight {
    T::DbWeight::get()
        .reads_writes(13 + 8, 16)
        .saturating_add(Weight::from_parts(
            VERIFIER_INDEX_INSERT_REF_TIME.saturating_add(VERIFIER_INDEX_REMOVE_REF_TIME),
            16_000 + 16 * VERIFIER_INDEX_ENTRY_PROOF,
        ))
}

fn active_index_weight<T: crate::Config>() -> Weight {
    Weight::from_parts(1_000_000, 32).saturating_mul(T::MaxActiveWorkers::get().into())
}

fn scheduler_probe_bound(assignments: u32, workers: u32, shards: u32) -> u64 {
    // Include the last unsuccessful search, matrix construction, and
    // quadratic identity deduplication in addition to successful searches.
    let vertices = u64::from(workers) + u64::from(shards) + 2;
    (u64::from(assignments) + 3)
        .saturating_mul(vertices)
        .saturating_mul(vertices)
}

fn scheduler_proof_bound(items: u64) -> u64 {
    items
        .saturating_add(4)
        .saturating_mul(SCHEDULER_PROOF_BYTES_PER_ITEM)
}

pub trait WeightInfo {
    fn register_worker() -> Weight;
    fn set_worker_active() -> Weight;
    fn create_task() -> Weight;
    fn assign_task(max_assignments: u32) -> Weight;
    fn request_task_completion(max_shards: u32) -> Weight;
    fn complete_task(max_assignments: u32) -> Weight;
    fn migrate_assignments(tasks: u32, max_assignments: u32) -> Weight;
    fn auto_assign_epoch_tasks(max_tasks: u32, max_assignments: u32) -> Weight;
    fn deregister_worker() -> Weight;
    fn claim_unbonded_worker() -> Weight;
    fn unbond_aggregator() -> Weight;
    fn claim_unbonded_aggregator() -> Weight;
    fn bond_verifier() -> Weight;
    fn unbond_verifier() -> Weight;
    fn claim_unbonded_verifier() -> Weight;
    fn commit_task_dataset() -> Weight;
    fn bond_aggregator() -> Weight;
    fn set_aggregator_endpoint() -> Weight;
}

pub struct SubstrateWeight<T>(PhantomData<T>);

impl<T: crate::Config> WeightInfo for SubstrateWeight<T> {
    fn register_worker() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 3)
            .saturating_add(Weight::from_parts(
                BASE_REF_TIME + u64::from(T::MaxActiveWorkers::get()) * 1_000_000,
                4096 + 32 * u64::from(T::MaxActiveWorkers::get()),
            ))
            .saturating_add(T::DbWeight::get().reads_writes(4, 2))
    }

    fn set_worker_active() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
            .saturating_add(active_index_weight::<T>())
    }

    fn create_task() -> Weight {
        T::DbWeight::get()
            .reads_writes(5, 7)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn assign_task(max_assignments: u32) -> Weight {
        let bound = u64::from(T::MaxActiveWorkers::get());
        T::DbWeight::get()
            // Capabilities and occupancy. The dispatch annotation adds
            // per-worker fingerprint reads and the task policy pin.
            .reads_writes(2 * bound + 8, 4 + u64::from(max_assignments))
            .saturating_add(Weight::from_parts(
                BASE_REF_TIME
                    .saturating_add(POOL_ENTRY.saturating_mul(bound))
                    .saturating_add(PLACEMENT.saturating_mul(max_assignments.into()))
                    .saturating_add(
                        scheduler_probe_bound(
                            max_assignments,
                            T::MaxActiveWorkers::get(),
                            T::MaxCrtPrimes::get(),
                        )
                        .saturating_mul(SCHEDULER_PROBE_REF_TIME),
                    ),
                scheduler_proof_bound(3 * bound + 16),
            ))
    }

    fn request_task_completion(max_shards: u32) -> Weight {
        let shards = u64::from(max_shards);
        T::DbWeight::get()
            // Includes the runtime observer's bounded aggregation snapshot.
            .reads_writes(
                10u64.saturating_add(shards.saturating_mul(2)),
                4u64.saturating_add(shards),
            )
            .saturating_add(Weight::from_parts(
                BASE_REF_TIME
                    .saturating_mul(2)
                    .saturating_add(shards.saturating_mul(2_000_000)),
                128 * 1024,
            ))
    }

    fn complete_task(max_assignments: u32) -> Weight {
        let rows = u64::from(max_assignments);
        T::DbWeight::get()
            // Include the guard, aggregation cleanup, escrow and refund,
            // retained schedule and one occupancy read/write per placement.
            .reads_writes(32 + 2 * rows, 24 + rows)
            .saturating_add(Weight::from_parts(
                (500 * US).saturating_add(PLACEMENT.saturating_mul(rows)),
                scheduler_proof_bound(32 + 2 * rows),
            ))
    }

    fn migrate_assignments(tasks: u32, max_assignments: u32) -> Weight {
        let n = u64::from(tasks);
        let rows = n.saturating_mul(max_assignments.into());
        // Prefix probes, cursor, next_key + task + rows, account updates,
        // page checkpoint, final version, and failure marker. Hook adds the
        // version and blocked-state reads even when no page is processed.
        T::DbWeight::get()
            .reads_writes(rows.saturating_add(6 + 3 * n), rows.saturating_add(n + 3))
            .saturating_add(migration_work(tasks, max_assignments))
    }

    fn auto_assign_epoch_tasks(max_tasks: u32, max_assignments: u32) -> Weight {
        let tasks = u64::from(max_tasks.max(1).min(T::MaxTasksPerAssignmentCall::get()));
        let bound = u64::from(T::MaxActiveWorkers::get());
        let probes = tasks.saturating_mul(scheduler_probe_bound(
            max_assignments,
            T::MaxActiveWorkers::get(),
            T::MaxCrtPrimes::get(),
        ));
        let rows = tasks.saturating_mul(max_assignments.into());
        T::DbWeight::get()
            .reads_writes(
                2 * bound + 3 * tasks + 5,
                rows.saturating_add(4 * tasks + 1),
            )
            .saturating_add(Weight::from_parts(
                probes
                    .saturating_mul(SCHEDULER_PROBE_REF_TIME)
                    .saturating_add(AUTO_ASSIGN_FLOOR_REF_TIME)
                    .saturating_add(POOL_ENTRY.saturating_mul(bound))
                    .saturating_add(PLACEMENT.saturating_mul(rows)),
                scheduler_proof_bound(3 * bound + 8 * tasks + 12),
            ))
    }

    fn deregister_worker() -> Weight {
        // +2 reads: the cross-pallet worker-liability guard.
        T::DbWeight::get()
            .reads_writes(4, 3)
            .saturating_add(active_index_weight::<T>())
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
            .saturating_add(T::DbWeight::get().reads_writes(1, 1))
    }

    fn claim_unbonded_worker() -> Weight {
        // +2 reads: the cross-pallet worker-liability guard.
        T::DbWeight::get()
            .reads_writes(4, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn unbond_aggregator() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 3)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn claim_unbonded_aggregator() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn bond_verifier() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
            .saturating_add(T::DbWeight::get().reads_writes(3, 3))
            .saturating_add(verifier_index_refresh_weight::<T>())
    }

    fn unbond_verifier() -> Weight {
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
            .saturating_add(verifier_index_refresh_weight::<T>())
    }

    fn claim_unbonded_verifier() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
            .saturating_add(T::DbWeight::get().reads_writes(1, 0))
            .saturating_add(verifier_index_refresh_weight::<T>())
    }

    fn commit_task_dataset() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 1)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn bond_aggregator() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn set_aggregator_endpoint() -> Weight {
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }
}

impl WeightInfo for () {
    fn register_worker() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
    fn set_worker_active() -> Weight {
        Weight::from_parts(5_000_000, 0)
    }
    fn create_task() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn assign_task(max_assignments: u32) -> Weight {
        Weight::from_parts(
            30_000_000u64.saturating_add(
                scheduler_probe_bound(max_assignments, max_assignments, max_assignments)
                    .saturating_mul(SCHEDULER_PROBE_REF_TIME),
            ),
            scheduler_proof_bound(u64::from(max_assignments)),
        )
    }
    fn request_task_completion(max_shards: u32) -> Weight {
        Weight::from_parts(
            100_000_000u64.saturating_add(u64::from(max_shards).saturating_mul(2_000_000)),
            128 * 1024,
        )
    }
    fn complete_task(max_assignments: u32) -> Weight {
        migration_work(1, max_assignments)
    }
    fn migrate_assignments(tasks: u32, max_assignments: u32) -> Weight {
        migration_work(tasks, max_assignments)
    }
    fn auto_assign_epoch_tasks(max_tasks: u32, max_assignments: u32) -> Weight {
        let tasks = u64::from(max_tasks.min(max_assignments).max(1));
        Weight::from_parts(
            tasks
                .saturating_mul(scheduler_probe_bound(
                    max_assignments,
                    max_assignments,
                    max_assignments,
                ))
                .saturating_mul(SCHEDULER_PROBE_REF_TIME)
                .saturating_add(10_000_000),
            scheduler_proof_bound(
                u64::from(max_assignments).saturating_add(tasks.saturating_mul(3)),
            ),
        )
    }
    fn deregister_worker() -> Weight {
        Weight::from_parts(40_000_000, 0)
    }
    fn claim_unbonded_worker() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn unbond_aggregator() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn claim_unbonded_aggregator() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn bond_verifier() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn unbond_verifier() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn claim_unbonded_verifier() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn commit_task_dataset() -> Weight {
        Weight::from_parts(25_000_000, 0)
    }
    fn bond_aggregator() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn set_aggregator_endpoint() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
}

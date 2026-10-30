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

fn scheduler_probe_bound(max_assignments: u32) -> u64 {
    let bound = u64::from(max_assignments);
    // The residual graph has at most one source, `bound` shard nodes,
    // `bound` worker nodes and one sink. Edmonds-Karp performs at most
    // `bound` augmentations and the adjacency-matrix BFS probes V^2 edges.
    let vertices = bound.saturating_mul(2).saturating_add(2);
    bound.saturating_mul(vertices).saturating_mul(vertices)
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
    fn complete_task(max_shards: u32) -> Weight;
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

impl<T: frame_system::Config> WeightInfo for SubstrateWeight<T> {
    fn register_worker() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 3)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
            .saturating_add(T::DbWeight::get().reads_writes(4, 2))
    }

    fn set_worker_active() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn create_task() -> Weight {
        T::DbWeight::get()
            .reads_writes(5, 7)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn assign_task(max_assignments: u32) -> Weight {
        let bound = u64::from(max_assignments);
        T::DbWeight::get()
            // Includes the bounded ActiveWorkers index and one capability
            // lookup for each possible active worker.
            .reads_writes(bound.saturating_add(4), 3)
            .saturating_add(Weight::from_parts(
                BASE_REF_TIME.saturating_add(
                    scheduler_probe_bound(max_assignments).saturating_mul(SCHEDULER_PROBE_REF_TIME),
                ),
                scheduler_proof_bound(bound),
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

    fn complete_task(max_shards: u32) -> Weight {
        let shards = u64::from(max_shards);
        T::DbWeight::get()
            // Includes task/creator/escrow reads, the named-reserve refund and
            // its account/reserve writes, transactional status/index cleanup,
            // and the active-task counter. Keep explicit headroom until this
            // path has target-hardware benchmark output.
            .reads_writes(13u64.saturating_add(shards), 13)
            .saturating_add(Weight::from_parts(
                BASE_REF_TIME.saturating_mul(3),
                64 * 1024,
            ))
    }

    fn auto_assign_epoch_tasks(max_tasks: u32, max_assignments: u32) -> Weight {
        let tasks = u64::from(max_tasks.min(max_assignments).max(1));
        let bound = u64::from(max_assignments);
        let probes = tasks.saturating_mul(scheduler_probe_bound(max_assignments));
        T::DbWeight::get()
            .reads_writes(
                bound
                    .saturating_add(tasks.saturating_mul(2))
                    .saturating_add(2),
                tasks.saturating_mul(3).saturating_add(1),
            )
            .saturating_add(Weight::from_parts(
                probes
                    .saturating_mul(SCHEDULER_PROBE_REF_TIME)
                    .saturating_add(AUTO_ASSIGN_FLOOR_REF_TIME),
                scheduler_proof_bound(bound.saturating_add(tasks.saturating_mul(3))),
            ))
    }

    fn deregister_worker() -> Weight {
        // +2 reads: the cross-pallet worker-liability guard.
        T::DbWeight::get()
            .reads_writes(4, 3)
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
    }

    fn unbond_verifier() -> Weight {
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
    }

    fn claim_unbonded_verifier() -> Weight {
        T::DbWeight::get()
            .reads_writes(2, 2)
            .saturating_add(Weight::from_parts(BASE_REF_TIME, 0))
            .saturating_add(T::DbWeight::get().reads_writes(1, 0))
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
                scheduler_probe_bound(max_assignments).saturating_mul(SCHEDULER_PROBE_REF_TIME),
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
    fn complete_task(max_shards: u32) -> Weight {
        Weight::from_parts(
            150_000_000u64.saturating_add(u64::from(max_shards).saturating_mul(1_000_000)),
            64 * 1024,
        )
    }
    fn auto_assign_epoch_tasks(max_tasks: u32, max_assignments: u32) -> Weight {
        let tasks = u64::from(max_tasks.min(max_assignments).max(1));
        Weight::from_parts(
            tasks
                .saturating_mul(scheduler_probe_bound(max_assignments))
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

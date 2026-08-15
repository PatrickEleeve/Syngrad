use sp_std::vec::Vec;

use crate::{ShardAssignmentData, TrainingTaskData, WorkerCapabilityData};

/// MED-5: caps on self-reported hardware so a worker cannot submit
/// `u32::MAX` / `u16::MAX` claims and dominate the schedule. The clamps keep
/// every self-reported contribution well below the chain-maintained
/// `reliability_bps` axis (max 10_000 * 1_000 = 10_000_000), so reliability
/// — the only score component a worker cannot inflate — stays the dominant
/// term. Values above the caps are clamped rather than rejected so a
/// perfectly honest fast worker still gets its full ranking.
const MAX_SCORED_BANDWIDTH_MBPS: u32 = 100_000; // 100 Gbps, beyond any NIC
const MAX_SCORED_GPU_MEMORY_GB: u16 = 128; // beyond any current GPU
const MAX_SCORED_CONCURRENT_SHARDS: u16 = 128; // beyond any real worker

pub fn worker_score<AccountId>(worker: &WorkerCapabilityData<AccountId>) -> u128 {
    let reliability = worker.reliability_bps.min(10_000) as u128;
    let bandwidth = worker.bandwidth_mbps.min(MAX_SCORED_BANDWIDTH_MBPS) as u128;
    let gpu = worker.gpu_memory_gb.min(MAX_SCORED_GPU_MEMORY_GB) as u128;
    let shards = worker
        .max_concurrent_shards
        .min(MAX_SCORED_CONCURRENT_SHARDS) as u128;

    reliability.saturating_mul(1_000)
        + bandwidth.saturating_mul(50)
        + gpu.saturating_mul(1_200)
        + shards.saturating_mul(500)
}

pub fn assign_shards<Name, Primes, AccountId: Clone>(
    task: &TrainingTaskData<Name, Primes>,
    workers: &[WorkerCapabilityData<AccountId>],
) -> Vec<ShardAssignmentData<AccountId>> {
    if workers.is_empty() {
        return Vec::new();
    }

    let mut ranked = workers.to_vec();
    ranked.sort_by_key(|w| core::cmp::Reverse(worker_score(w)));

    // MED-4: track per-worker placements within this task so a worker whose
    // declared `max_concurrent_shards` is already exhausted is skipped rather
    // than over-subscribed. (Cross-task load would need a storage query; this
    // is the in-task limit the finding asks for as a minimum.)
    let mut used: Vec<usize> = (0..ranked.len()).map(|_| 0usize).collect();
    let mut assignments = Vec::with_capacity(task.model.num_shards as usize);

    let mut cursor = 0usize;
    while assignments.len() < task.model.num_shards as usize {
        let mut placed = false;
        for offset in 0..ranked.len() {
            let index = (cursor + offset) % ranked.len();
            let worker = &ranked[index];
            if used[index] >= worker.max_concurrent_shards as usize {
                continue;
            }
            assignments.push(ShardAssignmentData {
                task_id: task.id,
                worker_id: worker.worker_id.clone(),
                shard_index: assignments.len() as u16,
                priority: (ranked.len() - index) as u32,
            });
            used[index] += 1;
            cursor = (index + 1) % ranked.len();
            placed = true;
            break;
        }
        if !placed {
            // Every remaining worker is at its concurrency cap; no more shards
            // can be placed within this task.
            break;
        }
    }

    assignments
}

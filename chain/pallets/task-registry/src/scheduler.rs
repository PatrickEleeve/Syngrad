use sp_std::{vec, vec::Vec};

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

pub fn assign_shards<Name, Primes, AccountId: Clone + PartialEq>(
    task: &TrainingTaskData<Name, Primes>,
    workers: &[WorkerCapabilityData<AccountId>],
    workers_per_shard: u32,
) -> Option<Vec<ShardAssignmentData<AccountId>>> {
    if workers.is_empty() || workers_per_shard == 0 || task.model.num_shards == 0 {
        return None;
    }

    let mut ranked = workers.to_vec();
    ranked.sort_by_key(|w| core::cmp::Reverse(worker_score(w)));
    // The normal ActiveWorkers registry is unique, but consensus code must
    // not turn a duplicated/corrupt index entry into two apparent threshold
    // holders. Keep only the first (highest-ranked, then stable-index) record
    // for each chain identity.
    let mut unique_ranked: Vec<WorkerCapabilityData<AccountId>> = Vec::with_capacity(ranked.len());
    for worker in ranked {
        if unique_ranked
            .iter()
            .any(|candidate| candidate.worker_id.eq(&worker.worker_id))
        {
            continue;
        }
        unique_ranked.push(worker);
    }
    let ranked = unique_ranked;

    let Some(target_assignments) =
        usize::from(task.model.num_shards).checked_mul(workers_per_shard as usize)
    else {
        return None;
    };
    let shard_count = usize::from(task.model.num_shards);
    let worker_count = ranked.len();
    if workers_per_shard as usize > worker_count {
        return None;
    }

    // Deterministic bounded max flow, rather than a greedy placement. Greedy
    // can reject a feasible schedule by consuming a low-capacity worker on an
    // early shard. This network encodes the exact constraints:
    //
    // source -> shard     capacity `workers_per_shard`
    // shard  -> worker    capacity 1 (a distinct identity per shard)
    // worker -> sink      capacity `max_concurrent_shards`
    //
    // ActiveWorkers and TaskAssignments are both bounded by
    // MaxAssignmentsPerTask, so the residual matrix and O(flow * V^2) search
    // remain runtime-bounded. Node order preserves deterministic score-first
    // tie breaking.
    let source = 0usize;
    let shard_base = 1usize;
    let worker_base = shard_base + shard_count;
    let sink = worker_base + worker_count;
    let node_count = sink + 1;
    let mut residual = vec![vec![0u32; node_count]; node_count];
    for shard in 0..shard_count {
        let shard_node = shard_base + shard;
        residual[source][shard_node] = workers_per_shard;
        for worker in 0..worker_count {
            residual[shard_node][worker_base + worker] = 1;
        }
    }
    for (worker, capability) in ranked.iter().enumerate() {
        residual[worker_base + worker][sink] = u32::from(capability.max_concurrent_shards);
    }

    let mut flow = 0usize;
    while flow < target_assignments {
        let mut parent = vec![usize::MAX; node_count];
        let mut queue = Vec::with_capacity(node_count);
        parent[source] = source;
        queue.push(source);
        let mut head = 0usize;
        while head < queue.len() && parent[sink] == usize::MAX {
            let current = queue[head];
            head += 1;
            for next in 0..node_count {
                if parent[next] == usize::MAX && residual[current][next] > 0 {
                    parent[next] = current;
                    queue.push(next);
                    if next == sink {
                        break;
                    }
                }
            }
        }
        if parent[sink] == usize::MAX {
            break;
        }
        let mut current = sink;
        while current != source {
            let previous = parent[current];
            residual[previous][current] -= 1;
            residual[current][previous] += 1;
            current = previous;
        }
        flow += 1;
    }
    if flow != target_assignments {
        return None;
    }

    let mut assignments = Vec::with_capacity(flow);
    for shard in 0..shard_count {
        let shard_node = shard_base + shard;
        for (worker, capability) in ranked.iter().enumerate() {
            let worker_node = worker_base + worker;
            if residual[worker_node][shard_node] == 1 {
                assignments.push(ShardAssignmentData {
                    task_id: task.id,
                    worker_id: capability.worker_id.clone(),
                    shard_index: shard as u16,
                    priority: (ranked.len() - worker) as u32,
                });
            }
        }
    }

    Some(assignments)
}

use sp_std::vec::Vec;

use crate::{ShardAssignmentData, TrainingTaskData, WorkerCapabilityData};

pub fn worker_score<AccountId>(worker: &WorkerCapabilityData<AccountId>) -> u128 {
    (worker.reliability_bps as u128).saturating_mul(1_000)
        + (worker.bandwidth_mbps as u128).saturating_mul(50)
        + (worker.gpu_memory_gb as u128).saturating_mul(1_200)
        + (worker.max_concurrent_shards as u128).saturating_mul(500)
}

pub fn assign_shards<Name, Primes, AccountId: Clone>(
    task: &TrainingTaskData<Name, Primes>,
    workers: &[WorkerCapabilityData<AccountId>],
) -> Vec<ShardAssignmentData<AccountId>> {
    if workers.is_empty() {
        return Vec::new();
    }

    let mut ranked = workers.to_vec();
    ranked.sort_by(|left, right| worker_score(right).cmp(&worker_score(left)));

    (0..task.model.num_shards)
        .map(|shard_index| {
            let worker = &ranked[shard_index as usize % ranked.len()];
            ShardAssignmentData {
                task_id: task.id,
                worker_id: worker.worker_id.clone(),
                shard_index,
                priority: (ranked.len() - (shard_index as usize % ranked.len())) as u32,
            }
        })
        .collect()
}

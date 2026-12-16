//! ADR 0095. Price an entire scheduling page at each runtime's actual bounds.
use super::*;
use frame_benchmarking::v2::*;
use frame_support::traits::Get;
use frame_system::RawOrigin;

#[benchmarks]
mod benchmarks {
    use super::*;

    #[benchmark]
    fn auto_assign_epoch_tasks() {
        let caller: T::AccountId = whitelisted_caller();
        let mut workers = BoundedVec::<T::AccountId, T::MaxActiveWorkers>::default();
        let declarations = RuntimeFingerprints::try_from(
            (1..=MAX_RUNTIME_FINGERPRINTS)
                .map(|i| [i as u8; 32])
                .collect::<sp_std::vec::Vec<_>>(),
        )
        .unwrap();
        for i in 0..T::MaxActiveWorkers::get() {
            let worker: T::AccountId = account("worker", i, 0);
            WorkerCapabilities::<T>::insert(
                &worker,
                WorkerCapabilityData {
                    worker_id: worker.clone(),
                    gpu_memory_gb: 8,
                    bandwidth_mbps: 100,
                    reliability_bps: 9000,
                    max_concurrent_shards: 1,
                    active: true,
                },
            );
            WorkerRuntimeFingerprints::<T>::insert(&worker, &declarations);
            workers.try_push(worker).unwrap();
        }
        ActiveWorkers::<T>::put(workers);
        let shards = T::MaxCrtPrimes::get() as usize;
        let primes = [
            59u64, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131,
        ];
        let mut queue = BoundedVec::<TaskId, T::MaxPendingTasksPerEpoch>::default();
        for id in 0..u64::from(T::MaxPendingTasksPerEpoch::get()) {
            Tasks::<T>::insert(
                id,
                TrainingTaskData {
                    id,
                    epoch: 1,
                    model_hash: [3; 32],
                    model: ModelSpecData {
                        name: b"bench".to_vec().try_into().unwrap(),
                        parameter_count: 1_000_000_000,
                        num_shards: shards as u16,
                        model_hash: [3; 32],
                    },
                    min_train_steps: 1,
                    crt_primes: primes[..shards].to_vec().try_into().unwrap(),
                    status: TaskStatus::Pending,
                    verification_profile: VerificationProfile::V2Sketch,
                    sketch_config: Some(SketchConfig {
                        quantization_bits: 16,
                        max_l2_norm_quantized: 1u128 << 60,
                        sketch_dim: 256,
                        opened_coords_per_round: 256,
                        params_id: [5; 32],
                        min_worker_stake: 1000,
                    }),
                    expected_round_cost: 1000,
                    task_profile: Default::default(),
                    privacy_tier: PrivacyTier::SpotCheck,
                },
            );
            queue.try_push(id).unwrap();
        }
        PendingTasksByEpoch::<T>::insert(1, queue);
        #[extrinsic_call]
        _(RawOrigin::Signed(caller), 1, u32::MAX);
        for id in 0..u64::from(T::MaxTasksPerAssignmentCall::get()) {
            assert_eq!(
                TaskAssignments::<T>::get(id).len(),
                shards * T::MinWorkersPerShard::get() as usize
            );
        }
    }

    impl_benchmark_test_suite!(Pallet, crate::tests::new_test_ext(), crate::tests::Test);
}

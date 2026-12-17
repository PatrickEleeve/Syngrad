//! Benchmarks for the FL-PoW pallet.
//!
//! `submit_commitment` verifies an sr25519 VRF proof, and a proof cannot be
//! produced inside the wasm runtime (no VRF signing host function). So the
//! call is measured in two parts: the VRF check off-chain with the same
//! schnorrkel code (see `docs/BENCHMARKING.md`), and every storage step after
//! it here (`submit_commitment_storage`, with the task's reward escrow funded
//! and the DP budget charged, as on a live chain). Spec 55 (ADR 0092) adds the
//! audit-selection queue: pinning, the empty drain, and resolving one entry on
//! the unselected path and on the committee-drawing path.

use super::*;
use crate::BatchBenchmarkHelper;
use frame_benchmarking::v2::*;
use frame_support::{BoundedVec, traits::Get, weights::Weight};
use frame_system::{RawOrigin, pallet_prelude::BlockNumberFor};

const TASK: flchain_task_registry::TaskId = 7;
const EPOCH: u32 = 1;
/// Pinned entropy for the queue benchmarks; the pre-output is searched so the
/// draw lands on the path being measured.
const BENCH_ENTROPY: [u8; 32] = [0x5a; 32];
const FINGERPRINT: [u8; 32] = [1u8; 32];

fn insert_bench_task<T: Config>() {
    flchain_task_registry::Tasks::<T>::insert(
        TASK,
        flchain_task_registry::TrainingTaskData {
            id: TASK,
            epoch: EPOCH,
            model_hash: [3u8; 32],
            model: flchain_task_registry::ModelSpecData {
                name: b"bench-1t".to_vec().try_into().expect("name"),
                parameter_count: 1_000_000_000_000,
                num_shards: 1,
                model_hash: [3u8; 32],
            },
            min_train_steps: 1,
            crt_primes: sp_std::vec![59u64].try_into().expect("primes"),
            status: flchain_task_registry::TaskStatus::Assigned,
            verification_profile: flchain_task_registry::VerificationProfile::V2Sketch,
            sketch_config: Some(flchain_task_registry::SketchConfig {
                quantization_bits: 16,
                max_l2_norm_quantized: 1u128 << 60,
                sketch_dim: 256,
                opened_coords_per_round: 256,
                params_id: [5u8; 32],
                min_worker_stake: 0,
            }),
            expected_round_cost: 1_000,
            task_profile: Default::default(),
            privacy_tier: flchain_task_registry::PrivacyTier::SpotCheck,
        },
    );
}

fn fund<T: Config>(who: &T::AccountId) {
    use frame_support::traits::Currency;
    use sp_runtime::SaturatedConversion;
    <T as flchain_task_registry::Config>::Currency::make_free_balance_be(
        who,
        (1u128 << 100).saturated_into(),
    );
}

/// Fund the bench task's reward escrow so the reward observer takes its live
/// path (draw from the creator's reserve, then record the contribution).
/// Without it the observer returns after a few reads and the submission looks
/// about 17 writes cheaper than it is.
fn fund_task_escrow<T: Config>() {
    use frame_support::traits::NamedReservableCurrency;
    use sp_runtime::SaturatedConversion;
    let creator: T::AccountId = account("creator", 0, 0);
    fund::<T>(&creator);
    let amount: flchain_task_registry::BalanceOf<T> = (1u128 << 80).saturated_into();
    <T as flchain_task_registry::Config>::Currency::reserve_named(
        &flchain_task_registry::TASK_RESERVE_ID,
        &creator,
        amount,
    )
    .expect("reserve");
    flchain_task_registry::TaskCreators::<T>::insert(TASK, creator.clone());
    flchain_task_registry::CreatorRewardEscrowTotal::<T>::insert(&creator, amount);
    flchain_task_registry::TaskRewardEscrow::<T>::insert(TASK, amount);
}

/// A pre-output whose draw under `BENCH_ENTROPY` is `selected` (or not).
fn pre_output_for<T: Config>(worker: &T::AccountId, selected: bool) -> [u8; 32] {
    for i in 0u32..10_000 {
        let mut pre = [0u8; 32];
        pre[..4].copy_from_slice(&i.to_le_bytes());
        let (_, _, hit) =
            Pallet::<T>::audit_selection_draw(&selection::<T>(worker, pre), &BENCH_ENTROPY);
        if hit == selected {
            return pre;
        }
    }
    panic!("no pre-output reaches the requested audit path");
}

fn selection<T: Config>(worker: &T::AccountId, pre: [u8; 32]) -> AuditSelectionOf<T> {
    AuditSelectionData {
        worker: worker.clone(),
        task_id: TASK,
        epoch: EPOCH,
        shard_index: 0,
        vrf_pre_output: pre,
        submitted_at: 1_000,
        num_leaves: 500,
    }
}

/// The worst case for the pending-audit scan on the resolve path: the task's
/// audit queue has one slot remaining.
fn fill_pending_audits<T: Config>() {
    let cap = T::MaxTaskAuditEntries::get().saturating_sub(1);
    let entries: Vec<_> = (0..cap)
        .map(|i| AuditRequestOf::<T> {
            worker: account("audited", i, 0),
            task_id: TASK,
            epoch: EPOCH,
            shard_index: 0,
            audit_score_parts: 0,
            requested_at: 1_000,
        })
        .collect();
    PendingAudits::<T>::insert(TASK, BoundedVec::try_from(entries).expect("fit"));
}

/// Lock the worker's collateral and queue its selection, due at `height`,
/// with `BENCH_ENTROPY` already pinned for that height.
fn queue_one<T: Config>(height: u64, selected: bool) -> T::AccountId {
    let who: T::AccountId = account("worker", 0, 0);
    fund::<T>(&who);
    Pallet::<T>::lock_commitment_collateral(TASK, &who, EPOCH, 0).expect("collateral");
    let pre = pre_output_for::<T>(&who, selected);
    Pallet::<T>::queue_audit_selection(height, selection::<T>(&who, pre)).expect("queue");
    AuditSelectionEntropy::<T>::insert(height, BENCH_ENTROPY);
    who
}

/// Spec 57 (ADR 0094): a valid V2 commitment of `worker` for the bench task,
/// as a batch leaf carries it (no VRF output, no submission height).
fn batch_leaf_commitment<T: Config>(worker: T::AccountId) -> GradientCommitmentOf<T> {
    GradientCommitmentData {
        worker,
        task_id: TASK,
        shard_index: 0,
        epoch: EPOCH,
        num_samples: 65_536,
        num_steps: 500,
        dp_sigma_quantized: 1_000_000,
        dp_noise_commitment: core::array::from_fn(|i| (i as u8).wrapping_mul(31)),
        vrf_output: VrfOutputData::default(),
        submitted_at: 0,
        model_hash: [3u8; 32],
        verification_profile: flchain_task_registry::VerificationProfile::V2Sketch,
        update_root: [1u8; 32],
        masked_payload_hash: [4u8; 32],
        params_id: [5u8; 32],
        vector_meta: Some(VectorCommitmentMetaData {
            vector_len: 201_277_440,
            chunk_count: 4096,
            quantization_version: V21_QUANTIZATION_VERSION,
            payload_root: Some([2u8; 32]),
        }),
        dp_policy: Some(DpPolicyData {
            sample_rate_milli: 10,
            clip_norm_quantized: 1_000_000,
            accountant_id: DP_ACCOUNTANT_ID_RDP,
        }),
        transcript_meta: Some(TrainingTranscriptMetaData {
            training_commitment: [14u8; 32],
            transcript_root: [15u8; 32],
            num_leaves: 500,
            scale_log2: 16,
        }),
    }
}

/// A production-shaped chain for the batch benchmark: DP budget on,
/// transcripts and payload roots required, an audit policy, a funded reward
/// escrow, and `MaxBatchLeaves` registered, bonded workers assigned to shard
/// 0, each with a worker record and a dataset commitment. The task already
/// holds `MaxVerifiedCommitmentsPerTask - MaxBatchLeaves` commitments, so the
/// vector rewrite is at its largest for a full batch. Returns the workers.
fn setup_batch_chain<T: Config>() -> Vec<T::AccountId> {
    use frame_support::traits::NamedReservableCurrency;
    frame_system::Pallet::<T>::set_block_number(1_000u32.into());
    insert_bench_task::<T>();
    fund_task_escrow::<T>();
    DpBudgetLimit::<T>::put(u64::MAX / 2);
    RequireTranscript::<T>::put(true);
    RequirePayloadRoot::<T>::put(true);
    AuditPolicies::<T>::insert(
        0,
        AuditExecutionPolicyData {
            epsilon_quantized: 8_000_000,
            epsilon_scale: 6,
            min_reexecuted_steps: 3,
            model_runtime_fingerprint: FINGERPRINT,
            calibration_manifest_hash: [2u8; 32],
        },
    );
    AuditPolicyCount::<T>::put(1);
    DefaultAuditPolicy::<T>::put(0);
    let max = T::MaxBatchLeaves::get();
    let workers: Vec<T::AccountId> = (0..max)
        .map(<T as Config>::BenchmarkHelper::worker)
        .collect();
    let mut assignments = Vec::new();
    for (i, who) in workers.iter().enumerate() {
        fund::<T>(who);
        <T as flchain_task_registry::Config>::Currency::reserve_named(
            &flchain_task_registry::WORKER_RESERVE_ID,
            who,
            <T as flchain_task_registry::Config>::MinWorkerBond::get(),
        )
        .expect("worker bond");
        flchain_task_registry::WorkerCapabilities::<T>::insert(
            who,
            flchain_task_registry::WorkerCapabilityData {
                worker_id: who.clone(),
                gpu_memory_gb: 24,
                bandwidth_mbps: 100,
                reliability_bps: 9_900,
                max_concurrent_shards: 4,
                active: true,
            },
        );
        flchain_task_registry::WorkerDatasetCommitments::<T>::insert(
            TASK,
            who,
            flchain_task_registry::DatasetCommitmentData {
                data_root: [6u8; 32],
                n_records: 1_000_000,
                effective_from_epoch: 0,
                committed_at: 1u32.into(),
                previous: None,
            },
        );
        Pallet::<T>::update_worker_record(RawOrigin::Root.into(), who.clone(), 1_000, 100)
            .expect("worker record");
        assignments.push(flchain_task_registry::ShardAssignmentData {
            task_id: TASK,
            worker_id: who.clone(),
            shard_index: 0,
            priority: i as u32,
        });
    }
    flchain_task_registry::TaskAssignments::<T>::insert(
        TASK,
        BoundedVec::try_from(assignments).expect("assignment bound"),
    );
    let room = T::MaxVerifiedCommitmentsPerTask::get().saturating_sub(max);
    let existing: Vec<_> = (0..room)
        .map(|i| {
            let mut c = batch_leaf_commitment::<T>(account("other", i, 0));
            c.submitted_at = 1;
            c
        })
        .collect();
    VerifiedCommitments::<T>::insert(TASK, BoundedVec::try_from(existing).expect("fit"));
    workers
}

/// Keep the original batch and one-leaf rotation controls. Here the
/// assignment scan has all 80 entries, in shard order, and the signers
/// occupy the last b positions. Only the measured workers need funded
/// signing keys. Earlier rows model existing state outside the timed call.
fn full_roster_leaves<T: Config>(
    b: u32,
    rotate: bool,
) -> BoundedVec<SignedLeafOf<T>, T::MaxBatchLeaves> {
    let workers = setup_batch_chain::<T>();
    let width = T::MaxVerifiedCommitmentsPerTask::get();
    assert_eq!(width, 16 * 5);
    assert!(b > 0 && b <= workers.len() as u32 && b <= width);
    let first = width - b;
    let epoch = if rotate { EPOCH + 1 } else { EPOCH };
    flchain_task_registry::Tasks::<T>::mutate(TASK, |task| {
        let task = task.as_mut().expect("bench task");
        task.epoch = epoch;
        task.model.num_shards = 16;
        task.crt_primes = sp_std::vec![
            59u64, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131,
        ]
        .try_into()
        .expect("16 shards");
    });
    let genesis = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::from(0u32));
    let mut roster = Vec::new();
    let mut existing = Vec::new();
    let mut leaves = Vec::new();
    for i in 0..width {
        let who = if i < first {
            account("prior", i, 0)
        } else {
            workers[(i - first) as usize].clone()
        };
        let shard_index = (i / 5) as u16;
        roster.push(flchain_task_registry::ShardAssignmentData {
            task_id: TASK,
            worker_id: who.clone(),
            shard_index,
            priority: i,
        });
        if rotate || i < first {
            let mut prior = batch_leaf_commitment::<T>(who.clone());
            prior.shard_index = shard_index;
            prior.submitted_at = 1;
            existing.push(prior);
        }
        if i >= first {
            let mut commitment = batch_leaf_commitment::<T>(who.clone());
            commitment.shard_index = shard_index;
            commitment.epoch = epoch;
            let message = crate::batch_leaf_message(
                T::BatchProtocolVersion::get(),
                genesis.as_ref(),
                &commitment,
            );
            leaves.push(SignedLeafData {
                commitment,
                signature: <T as Config>::BenchmarkHelper::sign(&who, &message),
            });
        }
    }
    flchain_task_registry::TaskAssignments::<T>::insert(
        TASK,
        BoundedVec::try_from(roster).expect("full assignment"),
    );
    VerifiedCommitments::<T>::insert(TASK, BoundedVec::try_from(existing).expect("page"));
    BoundedVec::try_from(leaves).expect("batch bound")
}

/// `v` bonded verifiers that declare the default policy's fingerprint.
fn bond_bench_verifiers<T: Config>(v: u32) {
    AuditPolicies::<T>::insert(
        0,
        AuditExecutionPolicyData {
            epsilon_quantized: 8_000_000,
            epsilon_scale: 6,
            min_reexecuted_steps: 3,
            model_runtime_fingerprint: FINGERPRINT,
            calibration_manifest_hash: [2u8; 32],
        },
    );
    AuditPolicyCount::<T>::put(1);
    DefaultAuditPolicy::<T>::put(0);
    for i in 0..v {
        let who: T::AccountId = account("verifier", i, 0);
        fund::<T>(&who);
        flchain_task_registry::Pallet::<T>::bond_verifier(RawOrigin::Signed(who.clone()).into())
            .expect("bond");
        flchain_task_registry::Pallet::<T>::set_verifier_runtime_fingerprints(
            RawOrigin::Signed(who).into(),
            BoundedVec::try_from(sp_std::vec![FINGERPRINT]).expect("fingerprint bound"),
        )
        .expect("fingerprint");
    }
}

/// Spec 56 (ADR 0093): `MaxVerifiers - 1` bonded verifiers, each declaring
/// the same `MAX_RUNTIME_FINGERPRINTS` fingerprints, so every index entry is
/// as large as it can get. Returns those fingerprints.
fn fill_verifier_index<T: Config>() -> flchain_task_registry::RuntimeFingerprints {
    let keys: Vec<[u8; 32]> = (0..flchain_task_registry::MAX_RUNTIME_FINGERPRINTS)
        .map(|i| [0x40u8.saturating_add(i as u8); 32])
        .collect();
    let keys = BoundedVec::try_from(keys).expect("fingerprint bound");
    let pool = <T as flchain_task_registry::Config>::MaxVerifiers::get();
    for i in 0..pool.saturating_sub(1) {
        let who: T::AccountId = account("indexed", i, 0);
        fund::<T>(&who);
        flchain_task_registry::Pallet::<T>::bond_verifier(RawOrigin::Signed(who.clone()).into())
            .expect("bond");
        flchain_task_registry::Pallet::<T>::set_verifier_runtime_fingerprints(
            RawOrigin::Signed(who).into(),
            keys.clone(),
        )
        .expect("fingerprint");
    }
    keys
}

/// An audit of `worker` in its vote window: `m` bonded committee members,
/// every one of whom committed a vote, the reveal deadline already past.
fn open_audit_vote<T: Config>(worker: &T::AccountId, m: u32) -> ([u8; 32], Vec<T::AccountId>) {
    let key = crate::audit_key(TASK, worker, EPOCH, 0);
    bond_bench_verifiers::<T>(m);
    let members: Vec<T::AccountId> = (0..m).map(|i| account("verifier", i, 0)).collect();
    for who in &members {
        AuditVoteCommits::<T>::insert(key, who, [9u8; 32]);
    }
    AuditCommittees::<T>::insert(
        key,
        BoundedVec::try_from(members.clone()).expect("committee bound"),
    );
    AuditVoteCommitDeadlines::<T>::insert(key, BlockNumberFor::<T>::from(500u32));
    AuditVoteDeadlines::<T>::insert(key, BlockNumberFor::<T>::from(900u32));
    AuditBeacons::<T>::insert(key, (BENCH_ENTROPY, 0u32));
    AuditPolicySnapshots::<T>::insert(key, 0u32);
    (key, members)
}

/// Exercise the same provisional vote as call 10, then time only call 15.
/// One task can retain four pages. Vary the split between pending audits
/// and finalized results without filling both buffers with 320 live rows.
/// At seven liabilities this is the normal path. Larger samples stress
/// cleanup of retained parties up to the storage bound, not a claim that
/// a seven-member committee can seat 128 voters.
fn prepare_finalization<T: Config>(passed: bool, p: u32, l: u32) -> T::AccountId {
    frame_system::Pallet::<T>::set_block_number(1_000u32.into());
    insert_bench_task::<T>();
    fund_task_escrow::<T>();
    let worker: T::AccountId = account("worker", 0, 0);
    fund::<T>(&worker);
    flchain_task_registry::WorkerCapabilities::<T>::insert(
        &worker,
        flchain_task_registry::WorkerCapabilityData {
            worker_id: worker.clone(),
            gpu_memory_gb: 8,
            bandwidth_mbps: 100,
            reliability_bps: 9_000,
            max_concurrent_shards: 1,
            active: true,
        },
    );
    Pallet::<T>::lock_commitment_collateral(TASK, &worker, EPOCH, 0).expect("collateral");
    T::CommitmentObserver::on_verified_commitment(TASK, EPOCH, &worker, 0, 65_536, 500, true);
    let (key, members) = open_audit_vote::<T>(&worker, 7);
    let mut liable = members.clone();
    liable.extend((7..l).map(|i| account::<T::AccountId>("retained", i, 0)));
    for who in &liable {
        OpenVerifierLiabilities::<T>::insert(who, 1u32);
    }
    AuditLiableVerifiers::<T>::insert(key, BoundedVec::try_from(liable).expect("liability bound"));
    OpenAuditWorkByWorker::<T>::insert(&worker, 1u32);
    UnresolvedAuditsByEpochWorker::<T>::insert(EPOCH, &worker, 1u32);
    let pending: Vec<_> = (0..p)
        .map(|i| AuditRequestOf::<T> {
            worker: if i + 1 == p {
                worker.clone()
            } else {
                account("pending", i, 0)
            },
            task_id: TASK,
            epoch: EPOCH,
            shard_index: 0,
            audit_score_parts: 0,
            requested_at: 1,
        })
        .collect();
    PendingAudits::<T>::insert(TASK, BoundedVec::try_from(pending).expect("pending bound"));
    let results: Vec<_> = (p..T::MaxTaskAuditEntries::get())
        .map(|i| AuditResultOf::<T> {
            worker: account("resolved", i, 0),
            task_id: TASK,
            epoch: EPOCH,
            shard_index: 0,
            passed: true,
            audit_score_bps: 9_000,
            resolved_at: 999,
        })
        .collect();
    AuditResults::<T>::insert(TASK, BoundedVec::try_from(results).expect("result bound"));
    let reveals: Vec<_> = members
        .into_iter()
        .map(|who| (who, passed, if passed { 9_000u16 } else { 0u16 }))
        .collect();
    AuditVoteReveals::<T>::insert(key, BoundedVec::try_from(reveals).expect("reveal bound"));
    AuditRevealDigests::<T>::insert(key, [4u8; 32]);
    let caller: T::AccountId = whitelisted_caller();
    Pallet::<T>::close_audit_vote(
        RawOrigin::Signed(caller).into(),
        TASK,
        worker.clone(),
        EPOCH,
        0,
    )
    .expect("provisional vote");
    let (verdict, votes, deadline) = SettledAuditVotes::<T>::get(key).expect("challenge window");
    assert_eq!(verdict, passed);
    assert_eq!(votes.len(), 7);
    assert!(CommitmentCollaterals::<T>::contains_key(key));
    frame_system::Pallet::<T>::set_block_number(deadline);
    worker
}

fn check_finalization<T: Config>(worker: T::AccountId, passed: bool, p: u32, l: u32) {
    let key = crate::audit_key(TASK, &worker, EPOCH, 0);
    let results = AuditResults::<T>::get(TASK);
    assert_eq!(results.len() as u32, T::MaxTaskAuditEntries::get() - p + 1);
    let result = results.last().expect("final result");
    assert!(result.worker == worker && result.passed == passed);
    assert_eq!(PendingAudits::<T>::get(TASK).len() as u32, p - 1);
    assert!(!SettledAuditVotes::<T>::contains_key(key));
    assert!(!SettledAuditScores::<T>::contains_key(key));
    assert!(!SettledAuditCommittees::<T>::contains_key(key));
    assert!(!AuditRevealDigests::<T>::contains_key(key));
    assert!(!AuditBeacons::<T>::contains_key(key));
    assert!(!AuditPolicySnapshots::<T>::contains_key(key));
    assert!(!CommitmentCollaterals::<T>::contains_key(key));
    assert!(!Pallet::<T>::has_open_audit_work(&worker));
    assert!(!UnresolvedAuditsByEpochWorker::<T>::contains_key(
        EPOCH, &worker
    ));
    assert!(!AuditLiableVerifiers::<T>::contains_key(key));
    for i in 0..l {
        let who: T::AccountId = account(if i < 7 { "verifier" } else { "retained" }, i, 0);
        assert!(!Pallet::<T>::has_open_verifier_liability(&who));
    }
}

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

    /// Every storage step of `submit_commitment` after the VRF check (which
    /// is measured separately), with `n` commitments already in the task and
    /// `q` selections already queued for the same height. The task's reward
    /// escrow is funded and the DP budget is charged, so the reward observer
    /// and the budget take their live paths. Sample one page of FIFO
    /// arrivals for comparison. The FIFO itself has no page-size cap.
    #[benchmark]
    fn submit_commitment_storage(
        n: Linear<0, { T::MaxVerifiedCommitmentsPerTask::get().saturating_sub(1) }>,
        q: Linear<0, { T::MaxVerifiedCommitmentsPerTask::get().saturating_sub(1) }>,
    ) {
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        insert_bench_task::<T>();
        fund_task_escrow::<T>();
        let record = |worker: T::AccountId| GradientCommitmentData {
            worker,
            task_id: TASK,
            shard_index: 0,
            epoch: EPOCH,
            num_samples: 65_536,
            num_steps: 500,
            dp_sigma_quantized: 1_000_000,
            dp_noise_commitment: [11u8; 32],
            vrf_output: VrfOutputData {
                pre_output: [12u8; 32],
                proof: [13u8; 64],
            },
            submitted_at: 1,
            model_hash: [3u8; 32],
            verification_profile: flchain_task_registry::VerificationProfile::V2Sketch,
            update_root: [1u8; 32],
            masked_payload_hash: [4u8; 32],
            params_id: [5u8; 32],
            vector_meta: Some(VectorCommitmentMetaData {
                vector_len: 201_277_440,
                chunk_count: 4096,
                quantization_version: V21_QUANTIZATION_VERSION,
                payload_root: Some([2u8; 32]),
            }),
            dp_policy: Some(DpPolicyData {
                sample_rate_milli: 10,
                clip_norm_quantized: 1_000_000,
                accountant_id: DP_ACCOUNTANT_ID_RDP,
            }),
            transcript_meta: Some(TrainingTranscriptMetaData {
                training_commitment: [14u8; 32],
                transcript_root: [15u8; 32],
                num_leaves: 500,
                scale_log2: 16,
            }),
        };
        let existing: Vec<_> = (0..n).map(|i| record(account("other", i, 0))).collect();
        VerifiedCommitments::<T>::insert(TASK, BoundedVec::try_from(existing).expect("fit"));
        let delay = T::AuditEntropyDelayBlocks::get().max(1) as u64;
        let resolve_at = 1_000u64 + delay;
        for i in 0..q {
            let queued: T::AccountId = account("queued", i, 0);
            Pallet::<T>::queue_audit_selection(resolve_at, selection::<T>(&queued, [9u8; 32]))
                .expect("queue");
        }
        let who: T::AccountId = account("worker", 0, 0);
        fund::<T>(&who);
        let commitment = record(who.clone());

        #[block]
        {
            let _ = SubmittedCommitments::<T>::get((&who, TASK, EPOCH, 0u16));
            let task = flchain_task_registry::Pallet::<T>::tasks(TASK).expect("task");
            let _ = flchain_task_registry::Pallet::<T>::task_accepts_new_work(TASK);
            let a = flchain_task_registry::Pallet::<T>::assignments_for(TASK);
            let _ = flchain_task_registry::Pallet::<T>::assignments_have_required_cohort(&a, 0);
            let _ = flchain_task_registry::WorkerCapabilities::<T>::contains_key(&who);
            let _ = flchain_task_registry::Pallet::<T>::worker_bond_is_sufficient(&who);
            let _ = DpBudgetLimit::<T>::get();
            let spent = DpBudgetSpentMilli::<T>::get(&who, TASK);
            let _ = flchain_task_registry::Pallet::<T>::dataset_commitment_at(TASK, &who, EPOCH);
            let _ = RequireTranscript::<T>::get();
            let _ = RequirePayloadRoot::<T>::get();
            let _ = CurrentDifficultyK::<T>::get();
            let _ = WorkerRecords::<T>::get(&who);
            let _ = frame_system::Pallet::<T>::parent_hash();
            Pallet::<T>::lock_commitment_collateral(TASK, &who, EPOCH, 0).expect("collateral");
            Pallet::<T>::queue_audit_selection(
                resolve_at,
                AuditSelectionData {
                    worker: who.clone(),
                    task_id: TASK,
                    epoch: EPOCH,
                    shard_index: 0,
                    vrf_pre_output: [9u8; 32],
                    submitted_at: 1_000,
                    num_leaves: 500,
                },
            )
            .expect("queue");
            let shards = VerifiedCommitments::<T>::try_mutate(TASK, |entries| {
                entries.try_push(commitment.clone()).map_err(|_| ())?;
                let mut shards: BoundedVec<u16, T::MaxVerifiedCommitmentsPerTask> =
                    Default::default();
                for entry in entries.iter().filter(|e| e.epoch == EPOCH) {
                    if !shards.contains(&entry.shard_index) {
                        shards.try_push(entry.shard_index).map_err(|_| ())?;
                    }
                }
                Ok::<_, ()>(shards)
            })
            .expect("push");
            VerifiedV2CommitmentShards::<T>::insert(TASK, EPOCH, shards);
            DpBudgetSpentMilli::<T>::insert(&who, TASK, spent.saturating_add(1_000));
            SubmittedCommitments::<T>::insert((&who, TASK, EPOCH, 0u16), true);
            EpochSubmissionRange::<T>::mutate(TASK, EPOCH, |range| {
                *range = Some((1_000, 1_000));
            });
            T::CommitmentObserver::on_verified_commitment(
                TASK,
                EPOCH,
                &who,
                0,
                65_536,
                500,
                matches!(
                    task.verification_profile,
                    flchain_task_registry::VerificationProfile::V2Sketch
                ),
            );
        }
        assert!(SubmittedCommitments::<T>::get((&who, TASK, EPOCH, 0u16)));
        assert_eq!(VerifiedCommitments::<T>::get(TASK).len() as u32, n + 1);
        assert_eq!(AuditSelectionQueueLen::<T>::get(resolve_at), q + 1);
    }
    /// Spec 57 (ADR 0094): the real `submit_commitment_batch` call with `b`
    /// worker-signed leaves on a production-shaped chain (see
    /// `setup_batch_chain`): every leaf's signature is verified and every
    /// admission step runs, including the reward observer's live path and
    /// the DP charge.
    #[benchmark]
    fn submit_commitment_batch(b: Linear<1, { T::MaxBatchLeaves::get() }>) {
        let workers = setup_batch_chain::<T>();
        let genesis = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::from(0u32));
        let leaves: Vec<SignedLeafOf<T>> = workers
            .iter()
            .take(b as usize)
            .map(|who| {
                let commitment = batch_leaf_commitment::<T>(who.clone());
                let message = crate::batch_leaf_message(
                    T::BatchProtocolVersion::get(),
                    genesis.as_ref(),
                    &commitment,
                );
                SignedLeafData {
                    commitment,
                    signature: <T as Config>::BenchmarkHelper::sign(who, &message),
                }
            })
            .collect();
        let leaves = BoundedVec::try_from(leaves).expect("batch bound");
        let leader = workers[0].clone();

        #[extrinsic_call]
        _(RawOrigin::Signed(leader), TASK, EPOCH, leaves);

        assert!(SubmittedCommitments::<T>::get((
            &workers[b as usize - 1],
            TASK,
            EPOCH,
            0u16
        )));
    }

    /// Worst rotation atop the ordinary batch benchmark. Fill the old page,
    /// change the task epoch and post a real signed leaf for the new epoch.
    #[benchmark]
    fn submit_first_leaf_of_next_epoch() {
        let workers = setup_batch_chain::<T>();
        let leader = workers[0].clone();
        let old: Vec<_> = (0..T::MaxVerifiedCommitmentsPerTask::get())
            .map(|i| {
                let mut entry = batch_leaf_commitment::<T>(account("old", i, 0));
                entry.submitted_at = 1;
                entry
            })
            .collect();
        VerifiedCommitments::<T>::insert(TASK, BoundedVec::try_from(old).expect("page"));
        flchain_task_registry::Tasks::<T>::mutate(TASK, |task| {
            task.as_mut().unwrap().epoch = EPOCH + 1
        });
        let genesis = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::from(0u32));
        let mut commitment = batch_leaf_commitment::<T>(leader.clone());
        commitment.epoch = EPOCH + 1;
        let message = crate::batch_leaf_message(
            T::BatchProtocolVersion::get(),
            genesis.as_ref(),
            &commitment,
        );
        let signature = <T as Config>::BenchmarkHelper::sign(&leader, &message);
        let leaf = SignedLeafData {
            commitment,
            signature,
        };
        let leaves = BoundedVec::try_from(sp_std::vec![leaf]).expect("batch");
        #[block]
        {
            Pallet::<T>::submit_commitment_batch(
                RawOrigin::Signed(leader).into(),
                TASK,
                EPOCH + 1,
                leaves,
            )
            .expect("first leaf");
        }
        assert_eq!(
            ArchivedCommitmentPages::<T>::get(TASK, EPOCH)
                .unwrap()
                .len(),
            T::MaxVerifiedCommitmentsPerTask::get() as usize
        );
        assert_eq!(VerifiedCommitments::<T>::get(TASK).len(), 1);
    }

    /// Fill the final b positions of the active page in one signed call.
    #[benchmark]
    fn submit_full_roster_tail(b: Linear<1, { T::MaxBatchLeaves::get() }>) {
        let leaves = full_roster_leaves::<T>(b, false);
        let leader = leaves[b as usize - 1].commitment.worker.clone();
        #[block]
        {
            Pallet::<T>::submit_commitment_batch(
                RawOrigin::Signed(leader).into(),
                TASK,
                EPOCH,
                leaves,
            )
            .expect("last batch");
        }
        let page = VerifiedCommitments::<T>::get(TASK);
        assert_eq!(page.len(), 80);
        assert_eq!(VerifiedV2CommitmentShards::<T>::get(TASK, EPOCH).len(), 16);
        assert!(!ArchivedCommitmentPages::<T>::contains_key(TASK, EPOCH));
        for entry in page.iter().skip(80 - b as usize) {
            assert_eq!(entry.epoch, EPOCH);
            assert!(SubmittedCommitments::<T>::get((
                &entry.worker,
                TASK,
                EPOCH,
                entry.shard_index
            )));
        }
    }

    /// Rotate a full 80-entry page and admit b leaves in the same call.
    #[benchmark]
    fn submit_full_roster_rotation(b: Linear<1, { T::MaxBatchLeaves::get() }>) {
        let leaves = full_roster_leaves::<T>(b, true);
        let leader = leaves[b as usize - 1].commitment.worker.clone();
        #[block]
        {
            Pallet::<T>::submit_commitment_batch(
                RawOrigin::Signed(leader).into(),
                TASK,
                EPOCH + 1,
                leaves,
            )
            .expect("first batch");
        }
        let old = ArchivedCommitmentPages::<T>::get(TASK, EPOCH).expect("archived page");
        assert_eq!(old.len(), 80);
        assert!(old.iter().all(|entry| entry.epoch == EPOCH));
        assert!(ArchivedCommitmentEpochs::<T>::get(TASK).contains(&EPOCH));
        let current = VerifiedCommitments::<T>::get(TASK);
        assert_eq!(current.len(), b as usize);
        let shards = VerifiedV2CommitmentShards::<T>::get(TASK, EPOCH + 1);
        assert_eq!(shards.len(), b.div_ceil(5) as usize);
        assert_eq!(shards.last(), Some(&15));
        for entry in current.iter() {
            assert_eq!(entry.epoch, EPOCH + 1);
            assert!(SubmittedCommitments::<T>::get((
                &entry.worker,
                TASK,
                EPOCH + 1,
                entry.shard_index
            )));
        }
    }

    /// Pin the entropy of a height that has queued selections.
    #[benchmark]
    fn audit_queue_pin() {
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        insert_bench_task::<T>();
        let who: T::AccountId = account("worker", 0, 0);
        Pallet::<T>::queue_audit_selection(1_005, selection::<T>(&who, [9u8; 32])).expect("queue");
        frame_system::Pallet::<T>::set_block_number(1_005u32.into());

        #[block]
        {
            let _ = Pallet::<T>::pin_audit_selection_entropy(1_005);
        }
        assert!(AuditSelectionEntropy::<T>::contains_key(1_005));
    }

    /// A drain that finds nothing due: cursor read, one empty-height step,
    /// cursor write.
    #[benchmark]
    fn audit_queue_empty_drain() {
        frame_system::Pallet::<T>::set_block_number(1_005u32.into());
        AuditSelectionCursor::<T>::put((1_005u64, 0u32));

        #[block]
        {
            let _ = Pallet::<T>::drain_audit_selections(1_005, Weight::MAX);
        }
        assert_eq!(AuditSelectionCursor::<T>::get(), Some((1_006, 0)));
    }

    /// Drain one due entry whose draw is NOT selected and that has no other
    /// pending audit: the collateral is released and the counters settle.
    #[benchmark]
    fn audit_queue_resolve_unselected() {
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        insert_bench_task::<T>();
        fill_pending_audits::<T>();
        let who = queue_one::<T>(1_005, false);
        frame_system::Pallet::<T>::set_block_number(1_005u32.into());
        AuditSelectionCursor::<T>::put((1_005u64, 0u32));

        #[block]
        {
            let _ = Pallet::<T>::drain_audit_selections(1_005, Weight::MAX);
        }
        assert!(Pallet::<T>::queued_audit_selections(1_005).is_empty());
        assert!(!CommitmentCollaterals::<T>::contains_key(crate::audit_key(
            TASK, &who, EPOCH, 0
        )));
    }

    /// Drain one due entry whose draw IS selected: the audit is scheduled, its
    /// policy snapshotted and a committee drawn from `v` fingerprint-matching
    /// verifiers (each one read and checked).
    #[benchmark]
    fn audit_queue_resolve_committee(v: Linear<7, 64>) {
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        insert_bench_task::<T>();
        bond_bench_verifiers::<T>(v);
        // Leave room for this worker's audit in the per-task queue.
        let cap = T::MaxTaskAuditEntries::get().saturating_sub(2);
        let entries: Vec<_> = (0..cap)
            .map(|i| AuditRequestOf::<T> {
                worker: account("audited", i, 0),
                task_id: TASK,
                epoch: EPOCH,
                shard_index: 0,
                audit_score_parts: 0,
                requested_at: 1_000,
            })
            .collect();
        PendingAudits::<T>::insert(TASK, BoundedVec::try_from(entries).expect("fit"));
        let who = queue_one::<T>(1_005, true);
        frame_system::Pallet::<T>::set_block_number(1_005u32.into());
        AuditSelectionCursor::<T>::put((1_005u64, 0u32));

        #[block]
        {
            let _ = Pallet::<T>::drain_audit_selections(1_005, Weight::MAX);
        }
        let key = crate::audit_key(TASK, &who, EPOCH, 0);
        let members = AuditCommittees::<T>::get(key).expect("committee drawn");
        assert_eq!(members.len() as u32, T::MaxAuditCommittee::get().min(v));
    }

    /// `close_audit_vote` settling a verdict: `m` members, all committed and
    /// revealed PASS, the worker's reveal digest present.
    #[benchmark]
    fn close_audit_vote_settled(m: Linear<1, 32>) {
        let m = m.min(T::MaxAuditVotes::get());
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        insert_bench_task::<T>();
        let worker: T::AccountId = account("worker", 0, 0);
        let (key, members) = open_audit_vote::<T>(&worker, m);
        let reveals: Vec<_> = members
            .into_iter()
            .map(|who| (who, true, 9_000u16))
            .collect();
        AuditVoteReveals::<T>::insert(key, BoundedVec::try_from(reveals).expect("reveal bound"));
        AuditRevealDigests::<T>::insert(key, [4u8; 32]);
        let caller: T::AccountId = whitelisted_caller();

        #[extrinsic_call]
        close_audit_vote(RawOrigin::Signed(caller), TASK, worker, EPOCH, 0);

        assert!(SettledAuditVotes::<T>::contains_key(key));
    }

    /// Finalize an unchallenged PASS, returning the worker's collateral.
    #[benchmark]
    fn finalize_settled_audit_pass(
        p: Linear<1, { T::MaxTaskAuditEntries::get() }>,
        l: Linear<7, 128>,
    ) {
        let worker = prepare_finalization::<T>(true, p, l);
        let caller: T::AccountId = whitelisted_caller();

        #[extrinsic_call]
        prune_settled_audit_votes(RawOrigin::Signed(caller), TASK, worker.clone(), EPOCH, 0);

        check_finalization::<T>(worker, true, p, l);
    }

    /// Finalize an unchallenged FAIL, forfeiting the worker's collateral.
    #[benchmark]
    fn finalize_settled_audit_fail(
        p: Linear<1, { T::MaxTaskAuditEntries::get() }>,
        l: Linear<7, 128>,
    ) {
        let worker = prepare_finalization::<T>(false, p, l);
        let caller: T::AccountId = whitelisted_caller();

        #[extrinsic_call]
        prune_settled_audit_votes(RawOrigin::Signed(caller), TASK, worker.clone(), EPOCH, 0);

        check_finalization::<T>(worker, false, p, l);
    }

    /// `close_audit_vote` settling with quorum while `s` committed members
    /// withheld their reveals: a full committee of `MaxAuditVotes`, the
    /// first `s` members committed but never revealed and are slashed, the
    /// rest revealed PASS. `s` stays within what still reaches the 2/3
    /// threshold (10 of 32).
    #[benchmark]
    fn close_audit_vote_settled_missed(s: Linear<0, 10>) {
        use frame_support::traits::NamedReservableCurrency;
        let m = T::MaxAuditVotes::get();
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        insert_bench_task::<T>();
        let worker: T::AccountId = account("worker", 0, 0);
        let (key, members) = open_audit_vote::<T>(&worker, m);
        let missing = members[0].clone();
        let before = <T as flchain_task_registry::Config>::Currency::reserved_balance_named(
            &flchain_task_registry::VERIFIER_RESERVE_ID,
            &missing,
        );
        let reveals: Vec<_> = members
            .into_iter()
            .skip(s as usize)
            .map(|who| (who, true, 9_000u16))
            .collect();
        AuditVoteReveals::<T>::insert(key, BoundedVec::try_from(reveals).expect("reveal bound"));
        AuditRevealDigests::<T>::insert(key, [4u8; 32]);
        let caller: T::AccountId = whitelisted_caller();

        #[extrinsic_call]
        close_audit_vote(RawOrigin::Signed(caller), TASK, worker, EPOCH, 0);

        assert!(SettledAuditVotes::<T>::contains_key(key));
        let after = <T as flchain_task_registry::Config>::Currency::reserved_balance_named(
            &flchain_task_registry::VERIFIER_RESERVE_ID,
            &missing,
        );
        assert_eq!(s > 0, after < before);
    }

    /// `close_audit_vote` worst case: `m` members committed and none
    /// revealed, the worker never committed its reveal digest. Every member
    /// and the worker are slashed, the collateral is forfeited, the pending
    /// audit is removed from a full per-task queue and `l` verifier
    /// liabilities are released.
    #[benchmark]
    fn close_audit_vote_inconclusive(m: Linear<1, 32>, l: Linear<0, 128>) {
        use frame_support::traits::NamedReservableCurrency;
        let m = m.min(T::MaxAuditVotes::get());
        frame_system::Pallet::<T>::set_block_number(1_000u32.into());
        insert_bench_task::<T>();
        let worker: T::AccountId = account("worker", 0, 0);
        fund::<T>(&worker);
        Pallet::<T>::lock_commitment_collateral(TASK, &worker, EPOCH, 0).expect("collateral");
        let bond: flchain_task_registry::BalanceOf<T> = 1_000_000u32.into();
        <T as flchain_task_registry::Config>::Currency::reserve_named(
            &flchain_task_registry::WORKER_RESERVE_ID,
            &worker,
            bond,
        )
        .expect("worker bond");
        let (key, _) = open_audit_vote::<T>(&worker, m);
        let cap = T::MaxTaskAuditEntries::get().saturating_sub(1);
        let mut entries: Vec<_> = (0..cap)
            .map(|i| AuditRequestOf::<T> {
                worker: account("audited", i, 0),
                task_id: TASK,
                epoch: EPOCH,
                shard_index: 0,
                audit_score_parts: 0,
                requested_at: 1_000,
            })
            .collect();
        entries.push(AuditRequestOf::<T> {
            worker: worker.clone(),
            task_id: TASK,
            epoch: EPOCH,
            shard_index: 0,
            audit_score_parts: 0,
            requested_at: 1_000,
        });
        PendingAudits::<T>::insert(TASK, BoundedVec::try_from(entries).expect("fit"));
        let liable: Vec<T::AccountId> = (0..l).map(|i| account("liable", i, 0)).collect();
        for who in &liable {
            OpenVerifierLiabilities::<T>::insert(who, 1u32);
        }
        AuditLiableVerifiers::<T>::insert(key, BoundedVec::try_from(liable).expect("bound"));
        let caller: T::AccountId = whitelisted_caller();

        #[extrinsic_call]
        close_audit_vote(RawOrigin::Signed(caller), TASK, worker.clone(), EPOCH, 0);

        assert!(!CommitmentCollaterals::<T>::contains_key(key));
        assert_eq!(MissedAuditReveals::<T>::get(&worker), 1);
    }

    /// `commit_audit_vote` by the last of a full committee (`MaxAuditVotes`
    /// members), so the membership scan is at its bound.
    #[benchmark]
    fn commit_audit_vote() {
        let m = T::MaxAuditVotes::get();
        frame_system::Pallet::<T>::set_block_number(100u32.into());
        insert_bench_task::<T>();
        let worker: T::AccountId = account("worker", 0, 0);
        let (key, members) = open_audit_vote::<T>(&worker, m);
        let voter = members.last().expect("non-empty").clone();
        AuditVoteCommits::<T>::remove(key, &voter);

        #[extrinsic_call]
        _(
            RawOrigin::Signed(voter.clone()),
            TASK,
            worker,
            EPOCH,
            0,
            [7u8; 32],
        );

        assert!(AuditVoteCommits::<T>::contains_key(key, &voter));
    }

    /// `reveal_audit_vote` by the last of a full committee after every other
    /// member revealed, so the duplicate scan is at its bound.
    #[benchmark]
    fn reveal_audit_vote() {
        let m = T::MaxAuditVotes::get();
        frame_system::Pallet::<T>::set_block_number(600u32.into());
        insert_bench_task::<T>();
        let worker: T::AccountId = account("worker", 0, 0);
        let (key, members) = open_audit_vote::<T>(&worker, m);
        let voter = members.last().expect("non-empty").clone();
        let evidence = Some([6u8; 32]);
        let nonce = [5u8; 32];
        let commitment =
            crate::audit_vote_commitment(&voter, &key, 0, true, 9_000, &evidence, &nonce);
        AuditVoteCommits::<T>::insert(key, &voter, commitment);
        let others: Vec<_> = members[..members.len() - 1]
            .iter()
            .map(|who| (who.clone(), true, 9_000u16))
            .collect();
        AuditVoteReveals::<T>::insert(key, BoundedVec::try_from(others).expect("bound"));

        #[extrinsic_call]
        _(
            RawOrigin::Signed(voter),
            TASK,
            worker,
            EPOCH,
            0,
            true,
            9_000,
            evidence,
            nonce,
        );

        assert_eq!(AuditVoteReveals::<T>::get(key).len() as u32, m);
    }

    /// Spec 56 (ADR 0093): take one verifier out of the index, as a slash
    /// below the minimum bond does. A full pool where every verifier
    /// declared the maximum fingerprints, so all eight entries are full.
    #[benchmark]
    fn verifier_index_remove() {
        let keys = fill_verifier_index::<T>();
        let who: T::AccountId = account("indexed", 0, 0);

        #[block]
        {
            flchain_task_registry::Pallet::<T>::remove_from_verifier_fingerprint_index(&who);
        }

        assert!(!flchain_task_registry::Pallet::<T>::eligible_verifiers(&keys[0]).contains(&who));
    }

    /// Spec 56 (ADR 0093): put the last verifier in `VerifierList` into all
    /// eight full entries, which searches each entry to its end for the
    /// insertion point. The worst case of the refresh a bond or a
    /// fingerprint declaration runs.
    #[benchmark]
    fn verifier_index_insert() {
        let keys = fill_verifier_index::<T>();
        let who: T::AccountId = account("indexed-last", 0, 0);
        fund::<T>(&who);
        flchain_task_registry::Pallet::<T>::bond_verifier(RawOrigin::Signed(who.clone()).into())
            .expect("bond");
        flchain_task_registry::VerifierRuntimeFingerprints::<T>::insert(&who, keys.clone());
        let previous = flchain_task_registry::RuntimeFingerprints::default();

        #[block]
        {
            flchain_task_registry::Pallet::<T>::refresh_verifier_fingerprint_index(&who, &previous)
                .expect("benchmark registry fits its configured bound");
        }

        assert_eq!(
            flchain_task_registry::Pallet::<T>::eligible_verifiers(&keys[0]).last(),
            Some(&who)
        );
    }

    impl_benchmark_test_suite!(Pallet, crate::tests::new_test_ext(), crate::tests::Test);
}

//! Benchmarks for the aggregation round hot path (spec 55, ADR 0092).
//! Openings are real depth-28 Merkle proofs
//! for a 201,277,440-coordinate committed vector, built as a sparse tree over
//! the coordinates the chain derives after `finalize_seed`.

use super::*;
use binding::SignedCoordinate;
use flchain_task_registry::{
    AggregatorList, ModelSpecData, PrivacyTier, SketchConfig, TaskStatus, Tasks, TrainingTaskData,
    VerificationProfile,
};
use frame_benchmarking::v2::*;
use frame_support::traits::Get;
use frame_system::RawOrigin;
use sp_std::{collections::btree_map::BTreeMap, vec, vec::Vec};

const VLEN: u32 = 201_277_440;
const TASK: flchain_task_registry::TaskId = 7;
const EPOCH: u32 = 1;
const SEED: u32 = 0;
const MAX_N: u32 = 64;

fn worker<T: Config>(i: u32) -> T::AccountId {
    account("worker", i, SEED)
}

fn infos<T: Config>(n: u32, root: [u8; 32]) -> Vec<V2CommitmentInfo<T::AccountId>> {
    (0..n)
        .map(|i| V2CommitmentInfo {
            worker: worker::<T>(i),
            shard_index: 0,
            update_root: root,
            vector_len: Some(VLEN),
            payload_root: Some([2u8; 32]),
            masked_payload_hash: [4u8; 32],
        })
        .collect()
}

/// Assigned single-shard V2 task, two aggregators, `n` V2.1 commitments.
fn setup_task<T: Config>(sketch_dim: u32, n: u32) {
    frame_system::Pallet::<T>::set_block_number(1_000u32.into());
    let task = TrainingTaskData {
        id: TASK,
        epoch: EPOCH,
        model_hash: [3u8; 32],
        model: ModelSpecData {
            name: b"bench-1t".to_vec().try_into().expect("name"),
            parameter_count: 1_000_000_000_000,
            num_shards: 1,
            model_hash: [3u8; 32],
        },
        min_train_steps: 1,
        crt_primes: vec![59u64].try_into().expect("primes"),
        status: TaskStatus::Assigned,
        verification_profile: VerificationProfile::V2Sketch,
        sketch_config: Some(SketchConfig {
            quantization_bits: 16,
            max_l2_norm_quantized: 1u128 << 60,
            sketch_dim,
            opened_coords_per_round: sketch_dim,
            params_id: [5u8; 32],
            min_worker_stake: 0,
        }),
        expected_round_cost: 0,
        task_profile: Default::default(),
        privacy_tier: PrivacyTier::SpotCheck,
    };
    Tasks::<T>::insert(TASK, task);
    let aggs: Vec<T::AccountId> = vec![account("agg", 0, SEED), account("agg", 1, SEED)];
    AggregatorList::<T>::put(BoundedVec::try_from(aggs).expect("aggregators"));
    T::CommitmentSource::bench_set_commitments(TASK, EPOCH, infos::<T>(n, [1u8; 32]));
}

fn leader<T: Config>() -> T::AccountId {
    Rounds::<T>::get(TASK, 0).expect("round").leader
}

fn to_seed_finalized<T: Config>() -> T::AccountId {
    Pallet::<T>::crank_round(RawOrigin::Signed(account("anyone", 0, SEED)).into(), TASK)
        .expect("crank");
    let l = leader::<T>();
    Pallet::<T>::close_commits(RawOrigin::Signed(l.clone()).into(), TASK).expect("close");
    Pallet::<T>::finalize_seed(RawOrigin::Signed(l.clone()).into(), TASK).expect("seed");
    l
}

fn coords<T: Config>(count: u32) -> Vec<SignedCoordinate> {
    let seed = Rounds::<T>::get(TASK, 0)
        .expect("round")
        .seed
        .expect("seed");
    let ctx = Pallet::<T>::round_context(TASK, 0).expect("ctx");
    let opening_seed = binding::derive_opening_seed(&seed, &ctx.hash());
    binding::derive_signed_coordinates(&opening_seed, VLEN as u64, count).expect("coords")
}

fn default_hash(level: u32) -> [u8; 32] {
    sp_io::hashing::sha2_256(&[0xEE, level as u8])
}

/// Sparse Merkle tree over the opened coordinates (every other leaf is an
/// arbitrary default subtree). Returns the root and one opening per coord.
fn build_openings<T: Config>(cs: &[SignedCoordinate]) -> ([u8; 32], Vec<CoordinateOpeningOf<T>>) {
    let depth = binding::merkle_proof_depth(VLEN as u64);
    let mut leaves: Vec<(u64, i128, Vec<u8>)> = Vec::new();
    let mut level: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for (k, c) in cs.iter().enumerate() {
        let value = (k as i128 % 17) * 1_000 - 8_000;
        let salt = sp_io::hashing::sha2_256(&c.index.to_be_bytes())[..16].to_vec();
        let h = binding::hash_leaf(&binding::coordinate_leaf_payload(c.index, value, &salt));
        level.insert(c.index, h);
        leaves.push((c.index, value, salt));
    }
    let mut levels = vec![level];
    let mut widths = vec![VLEN as u64];
    for lvl in 0..depth {
        let cur = &levels[lvl as usize];
        let w = widths[lvl as usize];
        let mut next = BTreeMap::new();
        for &pos in cur.keys() {
            let p = pos / 2;
            if next.contains_key(&p) {
                continue;
            }
            let left = cur
                .get(&(2 * p))
                .copied()
                .unwrap_or_else(|| default_hash(lvl));
            let right = if 2 * p + 1 >= w {
                left
            } else {
                cur.get(&(2 * p + 1))
                    .copied()
                    .unwrap_or_else(|| default_hash(lvl))
            };
            next.insert(p, binding::hash_node(&left, &right));
        }
        levels.push(next);
        widths.push(w.div_ceil(2));
    }
    let root = *levels[depth as usize].get(&0).expect("root");
    let openings = leaves
        .into_iter()
        .map(|(index, value, salt)| {
            let mut sib = Vec::new();
            let mut pos = index;
            for lvl in 0..depth {
                let w = widths[lvl as usize];
                let cur = &levels[lvl as usize];
                let s = if pos % 2 == 0 && pos + 1 == w {
                    *cur.get(&pos).expect("self")
                } else {
                    cur.get(&(pos ^ 1))
                        .copied()
                        .unwrap_or_else(|| default_hash(lvl))
                };
                sib.push(s);
                pos /= 2;
            }
            crate::CoordinateOpeningData {
                value,
                salt: salt.try_into().expect("salt"),
                siblings: sib.try_into().expect("siblings"),
            }
        })
        .collect();
    (root, openings)
}

fn sketch_of(cs: &[SignedCoordinate], openings_values: &[i128], jitter: i128) -> Vec<i128> {
    cs.iter()
        .zip(openings_values.iter())
        .map(|(c, v)| {
            let v = v + jitter;
            if c.positive { v } else { v.wrapping_neg() }
        })
        .collect()
}

/// Store an opening record for worker `i` directly (setup only).
fn put_record<T: Config>(i: u32, sketch: Vec<i128>) {
    let state = Rounds::<T>::get(TASK, 0).expect("round");
    RoundOpenings::<T>::insert(
        (TASK, 0u16, worker::<T>(i)),
        OpeningRecordOf::<T> {
            round_id: state.round_id,
            attempt: state.attempt,
            shard_index: 0,
            vector_len: VLEN,
            sketch: sketch.try_into().expect("sketch"),
        },
    );
}

#[benchmarks]
mod benchmarks {
    use super::*;

    /// Opens round 1 for a task with `n` verified commitments.
    #[benchmark]
    fn crank_round(n: Linear<1, MAX_N>) {
        // The pallet's own bound: 64 in the runtime, smaller in the test mock.
        let n = n.min(T::MaxRoundParticipants::get());
        setup_task::<T>(64, n);
        let caller: T::AccountId = account("anyone", 0, SEED);
        #[extrinsic_call]
        _(RawOrigin::Signed(caller), TASK);
        assert!(Rounds::<T>::get(TASK, 0).is_some());
    }

    #[benchmark]
    fn close_commits(n: Linear<1, MAX_N>) {
        // The pallet's own bound: 64 in the runtime, smaller in the test mock.
        let n = n.min(T::MaxRoundParticipants::get());
        setup_task::<T>(64, n);
        Pallet::<T>::crank_round(RawOrigin::Signed(account("anyone", 0, SEED)).into(), TASK)
            .expect("crank");
        let l = leader::<T>();
        #[extrinsic_call]
        _(RawOrigin::Signed(l), TASK);
    }

    #[benchmark]
    fn finalize_seed(n: Linear<1, MAX_N>) {
        // The pallet's own bound: 64 in the runtime, smaller in the test mock.
        let n = n.min(T::MaxRoundParticipants::get());
        setup_task::<T>(64, n);
        Pallet::<T>::crank_round(RawOrigin::Signed(account("anyone", 0, SEED)).into(), TASK)
            .expect("crank");
        let l = leader::<T>();
        Pallet::<T>::close_commits(RawOrigin::Signed(l.clone()).into(), TASK).expect("close");
        #[extrinsic_call]
        _(RawOrigin::Signed(l), TASK);
    }

    /// `o` openings (sketch_dim) by the last of `p + 1` committed workers,
    /// with `p` earlier openings already stored in the shard.
    #[benchmark]
    fn submit_openings(o: Linear<64, 256>, p: Linear<0, 63>) {
        setup_task::<T>(o, p + 1);
        to_seed_finalized::<T>();
        let cs = coords::<T>(o);
        let (root, openings) = build_openings::<T>(&cs);
        T::CommitmentSource::bench_set_commitments(TASK, EPOCH, infos::<T>(p + 1, root));
        let values: Vec<i128> = openings.iter().map(|op| op.value).collect();
        for i in 0..p {
            put_record::<T>(i, sketch_of(&cs, &values, 0));
        }
        let caller = worker::<T>(p);
        let bounded: BoundedVec<_, T::MaxOpenedCoords> = openings.try_into().expect("bound");
        #[extrinsic_call]
        _(RawOrigin::Signed(caller.clone()), TASK, bounded);
        assert!(RoundOpenings::<T>::contains_key((TASK, 0u16, caller)));
    }

    /// Leader freezes `n` openers (256 coordinates each), honest cohort.
    #[benchmark]
    fn close_openings(n: Linear<1, MAX_N>) {
        // The pallet's own bound: 64 in the runtime, smaller in the test mock.
        let n = n.min(T::MaxRoundParticipants::get());
        setup_task::<T>(256, n);
        let l = to_seed_finalized::<T>();
        let cs = coords::<T>(256);
        let values: Vec<i128> = (0..256).map(|k| (k as i128 % 17) * 1_000 - 8_000).collect();
        for i in 0..n {
            put_record::<T>(i, sketch_of(&cs, &values, (i % 3) as i128 - 1));
        }
        #[extrinsic_call]
        _(RawOrigin::Signed(l), TASK, Vec::new());
        assert_eq!(
            Rounds::<T>::get(TASK, 0).expect("round").phase,
            RoundPhase::OpeningsVerified
        );
    }

    /// Leader proposes the aggregate over `n` openers (sum + hash check).
    #[benchmark]
    fn propose_aggregate(n: Linear<1, MAX_N>) {
        // The pallet's own bound: 64 in the runtime, smaller in the test mock.
        let n = n.min(T::MaxRoundParticipants::get());
        setup_task::<T>(256, n);
        let l = to_seed_finalized::<T>();
        let cs = coords::<T>(256);
        let values: Vec<i128> = (0..256).map(|k| (k as i128 % 17) * 1_000 - 8_000).collect();
        let mut total: Vec<i128> = Vec::new();
        for i in 0..n {
            let s = sketch_of(&cs, &values, (i % 3) as i128 - 1);
            binding::sum_sketches(&mut total, &s).expect("sum");
            put_record::<T>(i, s);
        }
        Pallet::<T>::close_openings(RawOrigin::Signed(l.clone()).into(), TASK, Vec::new())
            .expect("close openings");
        let hash = binding::aggregate_sketch_hash(&total);
        #[extrinsic_call]
        _(
            RawOrigin::Signed(l),
            TASK,
            [1u8; 32],
            [2u8; 32],
            hash,
            b"bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".to_vec(),
            [4u8; 32],
        );
        assert_eq!(
            Rounds::<T>::get(TASK, 0).expect("round").phase,
            RoundPhase::Attesting
        );
    }

    #[benchmark]
    fn set_paused() {
        #[extrinsic_call]
        _(RawOrigin::Root, true);

        assert!(Paused::<T>::get());
    }

    impl_benchmark_test_suite!(Pallet, crate::tests::new_test_ext(), crate::tests::Test);
}

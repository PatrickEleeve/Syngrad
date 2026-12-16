//! Weight definitions for the FL-PoW pallet.
//!
//! Weights are expressed behind the [`WeightInfo`] trait so they are pluggable
//! and benchmark-ready, mirroring the DPoS pallet. [`SubstrateWeight`] derives
//! conservative `DbWeight`-scaled bounds; the trait can be swapped for
//! `frame-benchmarking`-generated constants once benchmarks run on target
//! hardware (see `docs/BENCHMARKING.md`). Tests use the `()` implementation.
//!
//! Spec 55 (ADR 0092) sets the hot-path compute from `frame-omni-bencher`
//! runs of the runtime WASM (`benchmarking.rs`, `docs/BENCHMARKING.md`) and
//! multiplies every measured compute figure by [`COMPUTE_MARGIN`], so a
//! validator about three times slower than the 4-vCPU 2.3 GHz measurement
//! host still finishes a full block inside its slot. Storage access is
//! charged through `T::DbWeight`, which the runtime now sets to RocksDB
//! reference costs (25 us per read, 100 us per write) instead of zero.
//! Calls that have no benchmark keep their earlier hand-tuned compute, which
//! now also pays for its declared reads and writes.

use core::marker::PhantomData;
use frame_support::traits::Get;
use frame_support::weights::Weight;

/// Safety factor applied to every measured compute time below.
pub const COMPUTE_MARGIN: u64 = 3;

/// One microsecond of `ref_time` (ps).
const US: u64 = 1_000_000;

/// `ref_time` (ps; 1 s = 1e12) for the non-storage work of one
/// `submit_commitment`, with the margin applied:
///
/// * one sr25519 VRF verification (`verify_vrf_proof`), measured at ~0.35 ms
///   with the runtime's schnorrkel code (the wasm runtime cannot build a
///   proof, so this part is measured off-chain);
/// * the storage-side steps measured in wasm by `submit_commitment_storage`
///   with the reward escrow funded and the DP budget charged: 107-155 us +
///   0.8-1.6 us per commitment already in the task (at most 64) + 0.9-1.4 us
///   of trie-size noise per queued selection (charged at 64), about 350 us at
///   the bounds over two runs.
///
/// Before spec 55 this was a flat 20 ms over-estimate.
/// `close_audit_vote`, measured (spec 55): settled 75.3 + 7.86·m µs;
/// inconclusive 251.4 + 52.7·m + 6.55·l µs (m members slashed, l
/// liabilities released). x3 margin, rounded up.
const CLOSE_SETTLED_BASE_REF_TIME: u64 = COMPUTE_MARGIN * 93 * US;
const CLOSE_SETTLED_PER_MEMBER_REF_TIME: u64 = COMPUTE_MARGIN * 8 * US;
/// Each committed member that withheld its reveal on a settled close is
/// slashed: measured 46.7 us, 3 reads, 3 writes (`close_audit_vote_settled_missed`).
const CLOSE_MISSED_REVEAL_REF_TIME: u64 = COMPUTE_MARGIN * 47 * US;
const CLOSE_INCONCLUSIVE_BASE_REF_TIME: u64 = COMPUTE_MARGIN * 252 * US;
const CLOSE_INCONCLUSIVE_PER_MEMBER_REF_TIME: u64 = COMPUTE_MARGIN * 53 * US;
const CLOSE_PER_LIABILITY_REF_TIME: u64 = COMPUTE_MARGIN * 7 * US;
const COMMIT_AUDIT_VOTE_REF_TIME: u64 = COMPUTE_MARGIN * 56 * US;
const REVEAL_AUDIT_VOTE_REF_TIME: u64 = COMPUTE_MARGIN * 76 * US;
const SUBMIT_VERIFY_REF_TIME: u64 = COMPUTE_MARGIN * (350 * US + 350 * US);

/// PoV/proof-size allowance (bytes) for a commitment submission: the bounded
/// commitment payload plus the storage proof it reads/writes (measured
/// estimate 32,611 B with the reward observer on its live path).
const SUBMIT_PROOF_SIZE: u64 = 32 * 1024;

/// Spec 57 (ADR 0094) `submit_commitment_batch`, measured in wasm with the
/// real call (`submit_commitment_batch` benchmark, b = 1..32 leaves, 32 steps
/// x 20 repeats, each leaf a real sr25519 signature over its digest, reward
/// escrow funded, DP budget charged, transcript and payload roots required,
/// `VerifiedCommitments` prefilled to its bound): about 206-233 us + 221-239 us
/// per leaf, 29 + 15 b reads, 16 + 15 b writes, proof 19.9 KB + 406 B per
/// leaf. Charged at 250 us + 245 us per leaf (the upper envelope of the
/// low-noise points) with the x3 margin, one extra base write as headroom,
/// and the single-submit proof allowance plus 2 KiB per leaf.
const BATCH_BASE_REF_TIME: u64 = COMPUTE_MARGIN * 250 * US;
const BATCH_PER_LEAF_REF_TIME: u64 = COMPUTE_MARGIN * 245 * US;
const BATCH_BASE_READS: u64 = 29;
const BATCH_BASE_WRITES: u64 = 17;
const BATCH_PER_LEAF_READS: u64 = 15;
const BATCH_PER_LEAF_WRITES: u64 = 15;
const BATCH_PER_LEAF_PROOF_SIZE: u64 = 2 * 1024;

/// Spec 55 audit queue, measured in wasm (ADR 0092), margin applied.
/// Pin the height's entropy: 17.9 us, 5 reads, 1 write.
const AUDIT_QUEUE_PIN_REF_TIME: u64 = COMPUTE_MARGIN * 18 * US;
/// A drain that finds nothing due: 7.0 us, 3 reads, 1 write.
const AUDIT_QUEUE_BASE_REF_TIME: u64 = COMPUTE_MARGIN * 7 * US;
/// Peek one entry and evaluate its draw (not separately measurable; both
/// resolve figures below already include one full drain around the entry).
const AUDIT_QUEUE_STEP_REF_TIME: u64 = COMPUTE_MARGIN * 10 * US;
/// Unselected path, whole one-entry drain: 85.6 us, 11 reads, 10 writes.
const RESOLVE_UNSELECTED_REF_TIME: u64 = COMPUTE_MARGIN * 86 * US;
/// Committee path, whole one-entry drain, spec 56 (ADR 0093): 173.1 us +
/// 0.2 us per matching verifier, 24 reads (one of them the fingerprint index
/// entry), 23 writes. Before the index it was 203 us + 17.5 us per verifier
/// in the pool and 24 + 4 per verifier reads.
const RESOLVE_COMMITTEE_BASE_REF_TIME: u64 = COMPUTE_MARGIN * 174 * US;
const RESOLVE_COMMITTEE_PER_VERIFIER_REF_TIME: u64 = COMPUTE_MARGIN * US;

/// The committee path of one resolved selection: schedule the audit, pin its
/// beacon, snapshot the policy, read the policy fingerprint's entry of the
/// verifier index (one read, at most `MaxVerifiers` accounts), then record
/// the committee, vote deadlines and verifier liabilities. Charged at the
/// pool bound, not its current size.
fn resolve_committee_weight<T: crate::Config>() -> Weight {
    let verifiers = u64::from(<T as flchain_task_registry::Config>::MaxVerifiers::get());
    T::DbWeight::get()
        .reads_writes(24, 23)
        .saturating_add(Weight::from_parts(
            RESOLVE_COMMITTEE_BASE_REF_TIME
                .saturating_add(verifiers.saturating_mul(RESOLVE_COMMITTEE_PER_VERIFIER_REF_TIME)),
            20 * 1024,
        ))
}

/// Spec 56 (ADR 0093): a verifier slash that drops the bond below the
/// minimum also takes the verifier out of the fingerprint index.
fn verifier_slash_index<T: crate::Config>(slashes: u64) -> Weight {
    flchain_task_registry::weights::verifier_index_remove_weight::<T>().saturating_mul(slashes)
}

// ADR 0095. In addition to the spec-57 measurements, charge every
// submission for the worst first write of an epoch (directory and old
// page). Until re-benchmarked, allow 0.5 ms and a 64 KiB page for copies.
fn rotation_weight<T: crate::Config>() -> Weight {
    T::DbWeight::get()
        .reads_writes(2, 2)
        .saturating_add(Weight::from_parts(500_000_000, 64 * 1024))
}

// Up to four retained epochs of pending requests and final verdicts.
fn audit_buffer_weight<T: crate::Config>() -> Weight {
    Weight::from_parts(1_000_000, 256).saturating_mul(T::MaxTaskAuditEntries::get().into())
}

pub trait WeightInfo {
    fn update_worker_record() -> Weight;
    fn submit_commitment() -> Weight;
    fn register_vrf_key() -> Weight;
    fn resolve_audit() -> Weight;
    fn retired_vote_audit() -> Weight;
    fn commit_audit_vote() -> Weight;
    fn reveal_audit_vote() -> Weight;
    fn open_audit_challenge(verifiers: u32, open_challenges: u32) -> Weight;
    fn close_audit(votes: u32) -> Weight;
    fn close_audit_challenge(votes: u32, open_challenges: u32) -> Weight;
    fn finalize_settled_audit() -> Weight;
    fn commit_audit_challenge_vote() -> Weight;
    fn reveal_audit_challenge_vote() -> Weight;
    fn retry_audit_committee(verifiers: u32) -> Weight;
    fn commit_audit_reveal() -> Weight;
    fn prune_verified_commitments(entries: u32) -> Weight;
    fn prune_audit_results(entries: u32) -> Weight;
    /// `entries` = `MaxVerifiedCommitmentsPerTask` bound scanned for a
    /// current-epoch commitment.
    fn skip_empty_task_epoch(entries: u32) -> Weight;
    /// Spec 55 audit-selection queue: pin the resolution entropy of the
    /// current height in `on_initialize`.
    fn audit_queue_pin() -> Weight;
    /// Spec 55: cursor read/write paid once per drain call.
    fn audit_queue_base() -> Weight;
    /// Spec 55: one queue step: read a height's length/entropy or peek one
    /// entry and evaluate its draw (including the pending-audit check).
    fn audit_queue_step() -> Weight;
    /// Additional ceiling while the bootstrap delegate fallback is possible.
    fn bootstrap_committee() -> Weight;
    /// Spec 55: resolve one entry after its draw is known. `draws_committee`
    /// is the expensive path (selected, or meets an earlier-requested audit):
    /// schedule the audit, pin its beacon and draw a verifier committee.
    fn resolve_audit_selection(draws_committee: bool) -> Weight;
    /// Spec 55: actual weight of a `close_audit_vote` that settled a verdict,
    /// for a committee of `members` of whom `committed` committed a vote and
    /// `missed` of those never revealed and were slashed.
    fn close_audit_settled(members: u32, committed: u32, missed: u32) -> Weight;
    /// Spec 55: actual weight of a `close_audit_vote` that closed
    /// inconclusive: up to `committed` non-revealers slashed, the worker's
    /// missed reveal priced, `liable` verifier liabilities released.
    fn close_audit_inconclusive(members: u32, committed: u32, liable: u32) -> Weight;
    /// Spec 57 (ADR 0094): `submit_commitment_batch` carrying `leaves`
    /// worker-signed commitments.
    fn submit_commitment_batch(leaves: u32) -> Weight;
}

/// `DbWeight`-derived conservative weights.
pub struct SubstrateWeight<T>(PhantomData<T>);

impl<T: crate::Config> WeightInfo for SubstrateWeight<T> {
    fn update_worker_record() -> Weight {
        // Measured 10.0 us, 1 read, 1 write.
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(COMPUTE_MARGIN * 10 * US, 0))
    }

    fn submit_commitment() -> Weight {
        // Measured: 41 reads and 31 writes on the storage side (task,
        // assignments, capabilities, bonds, DP budget and its spend, dataset
        // commitment, transcript/payload flags, difficulty, worker record,
        // parent hash, collateral reserve, queue length, counters, verified
        // commitments, V2 shard index, dedup key, epoch range, and the reward
        // observer: the escrow draw from the task creator's reserve and the
        // per-worker contribution records). One extra write is declared as
        // headroom.
        T::DbWeight::get()
            .reads_writes(41, 32)
            .saturating_add(rotation_weight::<T>())
            .saturating_add(Weight::from_parts(
                SUBMIT_VERIFY_REF_TIME,
                SUBMIT_PROOF_SIZE,
            ))
    }

    fn register_vrf_key() -> Weight {
        // WorkerRecord + immutable registration/beacon blocks. Measured
        // 14.5 us, 1 read, 3 writes.
        T::DbWeight::get()
            .reads_writes(3, 3)
            .saturating_add(Weight::from_parts(COMPUTE_MARGIN * 15 * US, 0))
    }

    fn resolve_audit() -> Weight {
        // Conservative compatibility weight retained for downstream mock
        // implementations; live calls use the phase-specific methods below.
        T::DbWeight::get()
            .reads_writes(9, 10)
            .saturating_add(Weight::from_parts(80_000_000, 8 * 1024))
            .saturating_add(audit_buffer_weight::<T>())
    }

    fn retired_vote_audit() -> Weight {
        // Call 4 authenticates the signed origin and immediately rejects.
        Weight::from_parts(5_000_000, 0)
    }

    fn commit_audit_vote() -> Weight {
        // Policy, snapshotted committee, duplicate key and commit deadline;
        // then one commitment write. Measured 55.3 µs, proof 4538 B
        // (spec 55, committee of MaxAuditVotes).
        T::DbWeight::get()
            .reads_writes(4, 1)
            .saturating_add(Weight::from_parts(COMMIT_AUDIT_VOTE_REF_TIME, 4538))
    }

    fn reveal_audit_vote() -> Weight {
        // Non-empty committee, commit + reveal deadlines, policy, commitment
        // and reveal vector. Measured 75.8 µs, proof 4634 B with the
        // committee one reveal short of full.
        T::DbWeight::get()
            .reads_writes(6, 1)
            .saturating_add(Weight::from_parts(REVEAL_AUDIT_VOTE_REF_TIME, 4634))
    }

    fn open_audit_challenge(verifiers: u32, open_challenges: u32) -> Weight {
        let n = verifiers as u64;
        let q = open_challenges as u64;
        // Reads the retained verdict/committee/beacon and the policy
        // fingerprint's verifier-index entry (spec 56, ADR 0093; it replaced
        // four reads per pooled verifier), filters it, then writes
        // committee/deadline/open-work, challenge and the bounded attempt
        // counter.
        T::DbWeight::get()
            .reads_writes(13, 9)
            .saturating_add(Weight::from_parts(
                50_000_000u64.saturating_add(n.saturating_add(q).saturating_mul(250_000)),
                8u64.saturating_mul(1024)
                    .saturating_add(n.saturating_add(q).saturating_mul(64))
                    .saturating_add(4_573),
            ))
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(257, 129)
                    .saturating_add(Weight::from_parts(50_000_000, 128 * 4096)),
            )
    }

    fn close_audit(votes: u32) -> Weight {
        // Declared worst case: every member committed and is slashed, and
        // the largest liability set (128) is released. The call refunds to
        // `close_audit_settled` / `close_audit_inconclusive`.
        close_settled_weight::<T>(votes, votes, votes)
            .max(close_inconclusive_weight::<T>(
                votes,
                votes,
                MAX_AUDIT_LIABLE,
            ))
            .saturating_add(audit_buffer_weight::<T>())
    }

    fn close_audit_challenge(votes: u32, open_challenges: u32) -> Weight {
        let n = votes as u64;
        let q = open_challenges as u64;
        // Two bounded slash loops (challenge non-revealers and wrong base
        // voters), the worst-case Rewards failure finalization, attempt-state
        // accounting, prefix cleanup and a bounded open-work retain scan.
        T::DbWeight::get()
            .reads_writes(
                34u64.saturating_add(n.saturating_mul(10)),
                35u64.saturating_add(n.saturating_mul(9)),
            )
            .saturating_add(Weight::from_parts(
                200_000_000u64
                    .saturating_add(n.saturating_mul(10_000_000))
                    .saturating_add(q.saturating_mul(100_000)),
                32u64
                    .saturating_mul(1024)
                    .saturating_add(n.saturating_mul(512))
                    .saturating_add(q.saturating_mul(64)),
            ))
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(131, 131)
                    .saturating_add(Weight::from_parts(50_000_000, 128 * 4096)),
            )
            // Spec 52: settle one commitment collateral record and reserve.
            .saturating_add(T::DbWeight::get().reads_writes(3, 3))
            // Spec 56: each slash may take a verifier out of the fingerprint
            // index: up to `n` challenge non-revealers, then either the
            // challenger or up to `n` base voters.
            .saturating_add(verifier_slash_index::<T>(n.saturating_mul(2)))
            .saturating_add(audit_buffer_weight::<T>())
    }

    fn finalize_settled_audit() -> Weight {
        // Reads the provisional verdict/score and applies the sole Rewards
        // observer notification (including the Rewards failure/slash path)
        // before clearing all retained bindings and the attempt counter.
        T::DbWeight::get()
            .reads_writes(34, 34)
            .saturating_add(Weight::from_parts(250_000_000, 32 * 1024))
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(131, 131)
                    .saturating_add(Weight::from_parts(50_000_000, 128 * 4096)),
            )
            // Spec 52: settle one commitment collateral record and reserve.
            .saturating_add(T::DbWeight::get().reads_writes(3, 3))
            .saturating_add(audit_buffer_weight::<T>())
    }

    fn commit_audit_challenge_vote() -> Weight {
        T::DbWeight::get()
            .reads_writes(5, 1)
            .saturating_add(Weight::from_parts(30_000_000, 4 * 1024))
    }

    fn reveal_audit_challenge_vote() -> Weight {
        T::DbWeight::get()
            .reads_writes(7, 1)
            .saturating_add(Weight::from_parts(40_000_000, 4 * 1024))
    }

    fn retry_audit_committee(verifiers: u32) -> Weight {
        let n = verifiers as u64;
        // Pending-audit validation plus immutable beacon/policy bindings, then
        // the same bounded verifier-pool sampling and vote-window writes as a
        // first draw. Charge the unavailable path too because it emits and
        // updates coverage telemetry.
        T::DbWeight::get()
            // Includes the O(1) provisional-verdict/challenge guards and the
            // second read that loads (rather than merely checks) the frozen
            // beacon used for sampling.
            .reads_writes(24, 18)
            .saturating_add(Weight::from_parts(
                75_000_000u64.saturating_add(n.saturating_mul(250_000)),
                8u64.saturating_mul(1024)
                    .saturating_add(n.saturating_mul(64)),
            ))
            // Spec 50: reserve eligibility and bounded verifier liability
            // accounting. Spec 56 (ADR 0093): the draw reads one
            // verifier-index entry instead of four items per pooled verifier.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(258, 129)
                    .saturating_add(Weight::from_parts(50_000_000, 128 * 4096 + 4_573)),
            )
    }

    fn commit_audit_reveal() -> Weight {
        // Pending request, frozen beacon/policy, non-empty committee and vote
        // deadline are all checked before one immutable digest write. An
        // exact retry reads the existing digest and performs no write.
        T::DbWeight::get()
            .reads_writes(7, 1)
            .saturating_add(Weight::from_parts(35_000_000, 4 * 1024))
            .saturating_add(audit_buffer_weight::<T>())
    }

    fn prune_verified_commitments(entries: u32) -> Weight {
        let n = entries as u64;
        // Reads PendingAudits once, then for every old commitment may inspect
        // base deadline, provisional verdict and open challenge before the
        // bounded commitment vector is rewritten. Rebuilding the lightweight
        // V2 presence index may write one small key for every distinct epoch
        // represented by the bounded input (worst case: `entries`).
        T::DbWeight::get()
            .reads_writes(
                6u64.saturating_add(n.saturating_mul(4)),
                3u64.saturating_add(n.saturating_mul(3)),
            )
            .saturating_add(Weight::from_parts(
                500_000_000u64.saturating_add(n.saturating_mul(1_000_000)),
                128 * 1024 + n * 16 * 1024,
            ))
    }

    fn prune_audit_results(entries: u32) -> Weight {
        let n = entries as u64;
        // Retain scans the per-task buffer (up to `entries`) and rewrites it.
        T::DbWeight::get()
            .reads_writes(2, 1)
            .saturating_add(audit_buffer_weight::<T>())
            .saturating_add(Weight::from_parts(n.saturating_mul(10_000), 0))
    }

    fn skip_empty_task_epoch(entries: u32) -> Weight {
        let n = entries as u64;
        // Reads: task record, completion request, the bounded
        // verified-commitment vector (scanned for a current-epoch entry)
        // and the epoch-start stamp. Writes: task epoch + start stamp plus
        // the epoch observer's difficulty read/write and bounded cohort
        // sweep.
        T::DbWeight::get()
            .reads_writes(6, 5)
            .saturating_add(Weight::from_parts(
                30_000_000u64.saturating_add(n.saturating_mul(50_000)),
                4u64.saturating_mul(1024)
                    .saturating_add(n.saturating_mul(64)),
            ))
    }

    fn audit_queue_pin() -> Weight {
        // Queue length, the three previous block hashes, the entropy slot.
        T::DbWeight::get()
            .reads_writes(5, 1)
            .saturating_add(Weight::from_parts(AUDIT_QUEUE_PIN_REF_TIME, 0))
    }

    fn audit_queue_base() -> Weight {
        // Cursor read/write plus one empty-height check.
        T::DbWeight::get()
            .reads_writes(3, 1)
            .saturating_add(Weight::from_parts(AUDIT_QUEUE_BASE_REF_TIME, 0))
    }

    fn audit_queue_step() -> Weight {
        // Length, entropy, entry, pending audits and bootstrap latch.
        // A completed height instead removes both length and entropy.
        T::DbWeight::get()
            .reads(5)
            .max(T::DbWeight::get().reads_writes(2, 2))
            .saturating_add(audit_buffer_weight::<T>())
            .saturating_add(Weight::from_parts(AUDIT_QUEUE_STEP_REF_TIME, 4 * 1024))
    }

    fn bootstrap_committee() -> Weight {
        // Bound all delegates by the actual snapshot capacity. Reserve a
        // delegate-list read plus both liability reads and the write per seat
        // on top of the measured normal draw. Conservative until benchmarked.
        let seats = u64::from(T::MaxAuditVotes::get());
        T::DbWeight::get()
            .reads_writes(1 + 2 * seats, seats)
            .saturating_add(Weight::from_parts(100_000_000, 4096).saturating_mul(seats))
    }

    fn resolve_audit_selection(draws_committee: bool) -> Weight {
        if draws_committee {
            resolve_committee_weight::<T>()
        } else {
            // Remove the entry, settle the commitment collateral (record,
            // reserve, account) and release both delayed-selection counters
            // plus the worker's open-work counter.
            T::DbWeight::get()
                .reads_writes(11, 10)
                .saturating_add(Weight::from_parts(RESOLVE_UNSELECTED_REF_TIME, 4 * 1024))
        }
    }

    fn close_audit_settled(members: u32, committed: u32, missed: u32) -> Weight {
        close_settled_weight::<T>(members, committed, missed)
            .saturating_add(audit_buffer_weight::<T>())
    }

    fn close_audit_inconclusive(members: u32, committed: u32, liable: u32) -> Weight {
        close_inconclusive_weight::<T>(members, committed, liable)
            .saturating_add(audit_buffer_weight::<T>())
    }

    fn submit_commitment_batch(leaves: u32) -> Weight {
        batch_weight::<T>(leaves)
    }
}

/// Spec 57: one batch of `leaves` leaves (charged at `MaxBatchLeaves` when
/// the count exceeds it, which the call's bound already rules out).
fn batch_weight<T: crate::Config>(leaves: u32) -> Weight {
    let b = u64::from(leaves.min(<T as crate::Config>::MaxBatchLeaves::get()));
    T::DbWeight::get()
        .reads_writes(
            BATCH_BASE_READS + b * BATCH_PER_LEAF_READS,
            BATCH_BASE_WRITES + b * BATCH_PER_LEAF_WRITES,
        )
        .saturating_add(rotation_weight::<T>())
        .saturating_add(Weight::from_parts(
            BATCH_BASE_REF_TIME.saturating_add(b.saturating_mul(BATCH_PER_LEAF_REF_TIME)),
            SUBMIT_PROOF_SIZE.saturating_add(b.saturating_mul(BATCH_PER_LEAF_PROOF_SIZE)),
        ))
}

/// Bound of `AuditLiableVerifiers` (spec 50).
const MAX_AUDIT_LIABLE: u32 = 128;

/// Commitment-observer allowance: the benchmarks run the rewards observer
/// on empty state, where it returns early, so its bounded record updates
/// (contribution, inconclusive and slash flags) are charged by hand.
const CLOSE_OBSERVER_READS: u64 = 8;
const CLOSE_OBSERVER_WRITES: u64 = 6;

fn close_settled_weight<T: crate::Config>(members: u32, committed: u32, missed: u32) -> Weight {
    let m = u64::from(members.max(committed));
    let s = u64::from(missed.min(committed));
    T::DbWeight::get()
        .reads_writes(
            5 + m + 3 * s + CLOSE_OBSERVER_READS,
            7 + m + 3 * s + CLOSE_OBSERVER_WRITES,
        )
        .saturating_add(Weight::from_parts(
            CLOSE_SETTLED_BASE_REF_TIME
                .saturating_add(m * CLOSE_SETTLED_PER_MEMBER_REF_TIME)
                .saturating_add(s * CLOSE_MISSED_REVEAL_REF_TIME),
            4_634 + m * 2_603 + s * 2_716,
        ))
        .saturating_add(verifier_slash_index::<T>(s))
}

fn close_inconclusive_weight<T: crate::Config>(
    members: u32,
    committed: u32,
    liable: u32,
) -> Weight {
    // Measured with every member committed and slashed; members that never
    // committed cost no more than slashed ones.
    let m = u64::from(members.max(committed));
    let l = u64::from(liable);
    T::DbWeight::get()
        .reads_writes(
            27 + 4 * m + l + CLOSE_OBSERVER_READS,
            23 + 4 * m + l + CLOSE_OBSERVER_WRITES,
        )
        .saturating_add(Weight::from_parts(
            CLOSE_INCONCLUSIVE_BASE_REF_TIME
                .saturating_add(m * CLOSE_INCONCLUSIVE_PER_MEMBER_REF_TIME)
                .saturating_add(l * CLOSE_PER_LIABILITY_REF_TIME),
            8_149 + m * 2_716 + l * 2_527,
        ))
        .saturating_add(verifier_slash_index::<T>(m))
}

/// Unit weights for mocks/tests (fixed, non-zero).
impl WeightInfo for () {
    fn update_worker_record() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
    fn submit_commitment() -> Weight {
        Weight::from_parts(SUBMIT_VERIFY_REF_TIME, SUBMIT_PROOF_SIZE)
    }
    fn register_vrf_key() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
    fn resolve_audit() -> Weight {
        Weight::from_parts(80_000_000, 8 * 1024)
    }
    fn retired_vote_audit() -> Weight {
        Weight::from_parts(5_000_000, 0)
    }
    fn commit_audit_vote() -> Weight {
        Weight::from_parts(30_000_000, 4 * 1024)
    }
    fn reveal_audit_vote() -> Weight {
        Weight::from_parts(40_000_000, 4 * 1024)
    }
    fn open_audit_challenge(verifiers: u32, open_challenges: u32) -> Weight {
        Weight::from_parts(
            50_000_000u64.saturating_add(
                (verifiers as u64)
                    .saturating_add(open_challenges as u64)
                    .saturating_mul(250_000),
            ),
            8 * 1024,
        )
    }
    fn close_audit(votes: u32) -> Weight {
        Weight::from_parts(
            50_000_000u64.saturating_add((votes as u64).saturating_mul(5_000_000)),
            (votes as u64).saturating_mul(256),
        )
    }
    fn close_audit_settled(_members: u32, _committed: u32, missed: u32) -> Weight {
        Weight::from_parts(
            100_000_000u64.saturating_add(u64::from(missed).saturating_mul(5_000_000)),
            32 * 1024,
        )
    }
    fn close_audit_inconclusive(_members: u32, _committed: u32, _liable: u32) -> Weight {
        Weight::from_parts(150_000_000, 32 * 1024)
    }
    fn submit_commitment_batch(leaves: u32) -> Weight {
        let b = u64::from(leaves);
        Weight::from_parts(
            BATCH_BASE_REF_TIME.saturating_add(b.saturating_mul(BATCH_PER_LEAF_REF_TIME)),
            SUBMIT_PROOF_SIZE.saturating_add(b.saturating_mul(BATCH_PER_LEAF_PROOF_SIZE)),
        )
    }
    fn close_audit_challenge(votes: u32, open_challenges: u32) -> Weight {
        Weight::from_parts(
            200_000_000u64
                .saturating_add((votes as u64).saturating_mul(10_000_000))
                .saturating_add((open_challenges as u64).saturating_mul(100_000)),
            24u64
                .saturating_mul(1024)
                .saturating_add((votes as u64).saturating_mul(512)),
        )
    }
    fn finalize_settled_audit() -> Weight {
        Weight::from_parts(250_000_000, 24 * 1024)
    }
    fn commit_audit_challenge_vote() -> Weight {
        Weight::from_parts(30_000_000, 4 * 1024)
    }
    fn reveal_audit_challenge_vote() -> Weight {
        Weight::from_parts(40_000_000, 4 * 1024)
    }
    fn retry_audit_committee(verifiers: u32) -> Weight {
        Weight::from_parts(
            75_000_000u64.saturating_add((verifiers as u64).saturating_mul(250_000)),
            8u64.saturating_mul(1024),
        )
    }
    fn commit_audit_reveal() -> Weight {
        Weight::from_parts(35_000_000, 4 * 1024)
    }
    fn prune_verified_commitments(entries: u32) -> Weight {
        Weight::from_parts(
            20_000_000u64.saturating_add((entries as u64).saturating_mul(150_000)),
            4u64.saturating_mul(1024)
                .saturating_add((entries as u64).saturating_mul(320)),
        )
    }
    fn prune_audit_results(_entries: u32) -> Weight {
        Weight::from_parts(50_000_000, 0)
    }
    fn skip_empty_task_epoch(entries: u32) -> Weight {
        Weight::from_parts(
            30_000_000u64.saturating_add((entries as u64).saturating_mul(50_000)),
            4u64.saturating_mul(1024)
                .saturating_add((entries as u64).saturating_mul(64)),
        )
    }
    fn audit_queue_pin() -> Weight {
        Weight::from_parts(1_000_000, 0)
    }
    fn audit_queue_base() -> Weight {
        Weight::from_parts(1_000_000, 0)
    }
    fn audit_queue_step() -> Weight {
        Weight::from_parts(1_000_000, 0)
    }
    fn bootstrap_committee() -> Weight {
        Weight::from_parts(1_000_000, 0)
    }
    fn resolve_audit_selection(draws_committee: bool) -> Weight {
        if draws_committee {
            Weight::from_parts(100_000_000, 16 * 1024)
        } else {
            Weight::from_parts(10_000_000, 1024)
        }
    }
}

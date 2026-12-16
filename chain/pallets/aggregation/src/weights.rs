//! Weight definitions for the Aggregation pallet.
//!
//! Weights are expressed behind the [`WeightInfo`] trait so they are pluggable
//! and benchmark-ready, mirroring the fl-pow and DPoS pallets.
//! [`SubstrateWeight`] derives conservative `DbWeight`-scaled bounds; the
//! trait can be swapped for `frame-benchmarking`-generated constants once
//! benchmarks run on target hardware (see `docs/BENCHMARKING.md`). Tests use
//! the `()` implementation.
//!
//! Spec 55 (ADR 0092) sets the round hot path from `frame-omni-bencher` runs
//! of the runtime WASM (`benchmarking.rs`, real depth-28 Merkle openings and
//! fully populated commitment records) and multiplies every measured compute
//! figure by [`COMPUTE_MARGIN`]. Storage access is charged through
//! `T::DbWeight`, which the runtime now sets to RocksDB reference costs
//! instead of zero. The per-participant bound is [`MAX_PARTICIPANTS`], the
//! runtime's `MaxRoundParticipants` (checked by a runtime test), not the
//! former assumed 256 openers. Calls without a benchmark (attestation,
//! settlement, pruning, challenges, loss reports) keep their hand-tuned
//! compute and now also pay for their declared reads and writes.

use core::marker::PhantomData;
use frame_support::traits::Get;
use frame_support::weights::Weight;

/// Safety factor applied to every measured compute time below.
pub const COMPUTE_MARGIN: u64 = 3;

/// One microsecond of `ref_time` (ps).
const US: u64 = 1_000_000;

/// Upper bound on round participants that the weights below are sized for.
/// Must be `>= MaxRoundParticipants` (runtime test).
pub const MAX_PARTICIPANTS: u64 = 64;

/// Verifying one coordinate opening (depth-28 Merkle proof + signed
/// coordinate): measured 11.5-16.1 us; charged at 16.1 us x margin.
const OPENING_VERIFY_REF_TIME: u64 = COMPUTE_MARGIN * 16_100_000;

/// `submit_openings` scans the openings already stored for the round (one
/// read and ~7 us per earlier submitter). Charged at the participant bound.
const OPENING_PRIOR_SUBMITTER_REF_TIME: u64 = COMPUTE_MARGIN * 7 * US;

/// One anomaly-audit request on the `close_openings` path that flags a
/// participant (not benchmarked: charged at a conservative 25 reads, 12
/// writes and 800 us of compute including archived lookup and larger buffers).
const ANOMALY_REQUEST_READS: u64 = 25;
const ANOMALY_REQUEST_WRITES: u64 = 12;
const ANOMALY_REQUEST_REF_TIME: u64 = 800 * US;

pub trait WeightInfo {
    /// `participants` is the configured `MaxOpeningsClear` bound:
    /// a timeout retry clears that many `RoundOpenings` entries.
    fn crank_round(participants: u32) -> Weight;
    fn close_commits() -> Weight;
    fn finalize_seed() -> Weight;
    fn propose_aggregate() -> Weight;
    fn finalize_unattested() -> Weight;
    fn settle_round() -> Weight;
    fn prune_round() -> Weight;
    fn set_round_interval() -> Weight;
    /// `openings` = number of coordinate openings in the call (bounded by
    /// `MaxOpenedCoords`); each one costs a Merkle-proof verification.
    fn submit_openings(openings: u32) -> Weight;
    fn close_openings() -> Weight;
    fn attest_round() -> Weight;
    fn submit_round_challenge() -> Weight;
    fn report_round_loss() -> Weight;
    fn set_paused() -> Weight;
}

/// `DbWeight`-derived conservative weights.
pub struct SubstrateWeight<T>(PhantomData<T>);

impl<T: frame_system::Config> WeightInfo for SubstrateWeight<T> {
    fn crank_round(participants: u32) -> Weight {
        // Reads: round, task, bonded aggregators, interval, block number;
        // writes: round state (+ outcome on timeout close) plus a full
        // RoundOpenings prefix clear (Codex P1). Completion-aware open/close
        // also reads the request snapshot and may update the cached pending
        // shard/status keys. These are deliberately conservative pending a
        // benchmark rerun with the shutdown path enabled.
        // Measured 95.7 us + 0.08 us per participant, 10 reads, 10 writes on
        // the open path; the timeout path also clears `n` openings.
        let n = participants as u64;
        T::DbWeight::get()
            .reads_writes(12u64.saturating_add(n), 10u64.saturating_add(n))
            // A poll can retry the entire rejected cohort. Reserve the same
            // bounded request work as close_openings, including verdict reads.
            .saturating_add(Self::close_openings())
            .saturating_add(Weight::from_parts(
                COMPUTE_MARGIN * (96 * US + n.saturating_mul(US)),
                256 * 1024,
            ))
    }

    fn close_commits() -> Weight {
        // Measured 33.3 us, 3 reads, 1 write.
        T::DbWeight::get()
            .reads_writes(5, 1)
            .saturating_add(Weight::from_parts(COMPUTE_MARGIN * 34 * US, 64 * 1024))
    }

    fn finalize_seed() -> Weight {
        // Reads the lagged block hash and commitment set to fix the seed.
        // Measured 32.0 us + 0.06 us per participant, 4 reads, 1 write.
        T::DbWeight::get()
            .reads_writes(4, 1)
            .saturating_add(Weight::from_parts(COMPUTE_MARGIN * 36 * US, 0))
    }

    fn propose_aggregate() -> Weight {
        // Hashes the bounded proposal payload and, for V2.1 rounds, re-reads
        // every frozen participant's RoundOpenings entry and re-sums the
        // sketch. Measured 47.3 us + 10.3 us per participant, 5 + n reads,
        // 1 write.
        let n = MAX_PARTICIPANTS;
        T::DbWeight::get()
            .reads_writes(5u64.saturating_add(n), 2)
            .saturating_add(Weight::from_parts(
                COMPUTE_MARGIN * (48 * US + n.saturating_mul(11 * US)),
                8 * 1024 + 32 * 1024,
            ))
    }

    fn finalize_unattested() -> Weight {
        // Worst case includes completion-snapshot reads, barrier progress,
        // and the O(1) drain frontier/status update.
        T::DbWeight::get()
            .reads_writes(12, 10)
            .saturating_add(Weight::from_parts(60_000_000, 16 * 1024))
    }

    fn settle_round() -> Weight {
        T::DbWeight::get()
            .reads_writes(3, 2)
            .saturating_add(Weight::from_parts(30_000_000, 0))
    }

    fn prune_round() -> Weight {
        // Removes the outcome, attempt history and per-round bookkeeping.
        T::DbWeight::get()
            .reads_writes(4, 7)
            .saturating_add(Weight::from_parts(30_000_000, 64 * 1024))
    }

    fn set_round_interval() -> Weight {
        T::DbWeight::get()
            .reads_writes(1, 1)
            .saturating_add(Weight::from_parts(10_000_000, 0))
    }

    fn submit_openings(openings: u32) -> Weight {
        // Measured: round, task, commitments, block hash, own entry, plus one
        // RoundOpenings read per earlier submitter (charged at the bound);
        // one write. Per opening: Merkle inclusion proof + signed coordinate.
        let n = openings as u64;
        let prior = MAX_PARTICIPANTS.saturating_sub(1);
        T::DbWeight::get()
            .reads_writes(6u64.saturating_add(prior), 2)
            .saturating_add(Weight::from_parts(
                n.saturating_mul(OPENING_VERIFY_REF_TIME)
                    .saturating_add(prior.saturating_mul(OPENING_PRIOR_SUBMITTER_REF_TIME)),
                32 * 1024,
            ))
    }

    fn close_openings() -> Weight {
        // Participant-root + aggregate-sketch recompute over every opener:
        // measured 39.4 us + 43.1 us per participant, 5 + n reads, 4 writes.
        // Worst case also flags every participant for an anomaly audit, which
        // is charged at the conservative per-request bound above.
        let n = MAX_PARTICIPANTS;
        T::DbWeight::get()
            .reads_writes(
                6u64.saturating_add(n)
                    .saturating_add(n.saturating_mul(ANOMALY_REQUEST_READS + 4)),
                6u64.saturating_add(n.saturating_mul(ANOMALY_REQUEST_WRITES)),
            )
            .saturating_add(Weight::from_parts(
                COMPUTE_MARGIN * (40 * US + n.saturating_mul(44 * US))
                    + n.saturating_mul(ANOMALY_REQUEST_REF_TIME),
                2 * 1024 * 1024,
            ))
    }

    fn attest_round() -> Weight {
        // Committee membership read + vote write + quorum evaluation. At
        // quorum this includes the same barrier and completion-cache writes
        // as `finalize_unattested`.
        T::DbWeight::get()
            .reads_writes(13, 10)
            .saturating_add(Weight::from_parts(80_000_000, 16 * 1024))
    }

    fn submit_round_challenge() -> Weight {
        // Challenge evidence re-verification (hashing over bounded payload).
        T::DbWeight::get()
            .reads_writes(4, 2)
            .saturating_add(Weight::from_parts(200_000_000, 16 * 1024))
    }

    fn report_round_loss() -> Weight {
        // Dedup + median recompute over the bounded committee report set.
        T::DbWeight::get()
            .reads_writes(3, 1)
            .saturating_add(Weight::from_parts(50_000_000, 0))
    }

    fn set_paused() -> Weight {
        // Measured 4.5-6.5 us, 1 write.
        T::DbWeight::get()
            .reads_writes(0, 1)
            .saturating_add(Weight::from_parts(COMPUTE_MARGIN * 7 * US, 0))
    }
}

/// Unit weights for mocks/tests (fixed, non-zero).
impl WeightInfo for () {
    fn crank_round(participants: u32) -> Weight {
        Weight::from_parts(
            75_000_000u64.saturating_add((participants as u64).saturating_mul(1_000)),
            16 * 1024,
        )
    }
    fn close_commits() -> Weight {
        Weight::from_parts(20_000_000, 0)
    }
    fn finalize_seed() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn propose_aggregate() -> Weight {
        Weight::from_parts(100_000_000, 0)
    }
    fn finalize_unattested() -> Weight {
        Weight::from_parts(60_000_000, 16 * 1024)
    }
    fn settle_round() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn prune_round() -> Weight {
        Weight::from_parts(30_000_000, 0)
    }
    fn set_round_interval() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
    fn submit_openings(openings: u32) -> Weight {
        Weight::from_parts((openings as u64).saturating_mul(OPENING_VERIFY_REF_TIME), 0)
            .saturating_add(Weight::from_parts(10_000_000, 0))
    }
    fn close_openings() -> Weight {
        Weight::from_parts(100_000_000, 0)
    }
    fn attest_round() -> Weight {
        Weight::from_parts(80_000_000, 16 * 1024)
    }
    fn submit_round_challenge() -> Weight {
        Weight::from_parts(200_000_000, 0)
    }
    fn report_round_loss() -> Weight {
        Weight::from_parts(50_000_000, 0)
    }
    fn set_paused() -> Weight {
        Weight::from_parts(10_000_000, 0)
    }
}

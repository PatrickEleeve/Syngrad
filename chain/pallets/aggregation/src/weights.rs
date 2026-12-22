//! Weight definitions for the Aggregation pallet.
//!
//! Weights are expressed behind the [`WeightInfo`] trait so they are pluggable
//! and benchmark-ready, mirroring the fl-pow and DPoS pallets.
//! [`SubstrateWeight`] derives conservative `DbWeight`-scaled bounds; the
//! trait can be swapped for `frame-benchmarking`-generated constants once
//! benchmarks run on target hardware (see `docs/BENCHMARKING.md`). Tests use
//! the `()` implementation.
//!
//! The previous inline `Weight::from_parts(N, 0)` constants were placeholder
//! nanosecond-scale ref_times with zero proof size — `submit_openings`
//! (per-opening Merkle-proof verification, WASM hashing) and
//! `propose_aggregate` / `submit_round_challenge` (bounded-payload hashing)
//! were under-counted by ~3 orders of magnitude, letting a caller stuff
//! blocks with expensive verification. The bounds below are conservative
//! over-estimates pending on-hardware benchmarking.

use core::marker::PhantomData;
use frame_support::traits::Get;
use frame_support::weights::Weight;

/// Conservative `ref_time` (ps) for verifying ONE coordinate opening:
/// a Merkle inclusion proof (~log2(vector_len) WASM hashes) plus the
/// signed-coordinate derivation. ~200 µs upper bound each.
const OPENING_VERIFY_REF_TIME: u64 = 200_000_000;

/// Worst-case opening participants folded into the flat `close_openings`
/// bound (participant-root + aggregate-sketch recompute per opener).
const MAX_ASSUMED_OPENERS: u64 = 256;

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
        let n = participants as u64;
        T::DbWeight::get()
            .reads_writes(12u64.saturating_add(n), 8u64.saturating_add(n))
            .saturating_add(Weight::from_parts(75_000_000, 256 * 1024))
    }

    fn close_commits() -> Weight {
        T::DbWeight::get()
            .reads_writes(5, 1)
            .saturating_add(Weight::from_parts(20_000_000, 64 * 1024))
    }

    fn finalize_seed() -> Weight {
        // Reads the lagged block hash and commitment set to fix the seed.
        T::DbWeight::get()
            .reads_writes(4, 1)
            .saturating_add(Weight::from_parts(30_000_000, 0))
    }

    fn propose_aggregate() -> Weight {
        // Hashes the bounded proposal payload into the round context AND —
        // for V2.1 rounds — re-reads every frozen participant's
        // RoundOpenings entry and re-sums the sketch (O(participants x
        // sketch_dim) i128 additions). The declared 4 reads / 0.1 ms left
        // that whole loop uncharged; bound it the same conservative way
        // close_openings does until real benchmarks land (B1).
        T::DbWeight::get()
            .reads_writes(4, 2)
            .saturating_add(T::DbWeight::get().reads(MAX_ASSUMED_OPENERS))
            .saturating_add(Weight::from_parts(
                100_000_000u64.saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(20_000_000)),
                8 * 1024 + 32 * 1024,
            ))
    }

    fn finalize_unattested() -> Weight {
        // Worst case includes completion-snapshot reads, barrier progress,
        // the O(1) drain frontier/status update, and `note_sketch_verified`
        // for every frozen participant (up to MAX_ASSUMED_OPENERS).
        T::DbWeight::get()
            .reads_writes(
                13u64.saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(2)),
                10u64.saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(2)),
            )
            .saturating_add(Weight::from_parts(
                60_000_000u64.saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(2_000_000)),
                16u64
                    .saturating_mul(1024)
                    .saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(256)),
            ))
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
        let n = openings as u64;
        // Reads: round, audit-pending, task, commitment info, dedup key, plus
        // the `RoundOpenings::iter_prefix` scan for vector-length uniformity
        // (up to MAX_ASSUMED_OPENERS); writes: openings.
        // Per opening: Merkle inclusion proof + signed-coordinate check.
        T::DbWeight::get()
            .reads_writes(6u64.saturating_add(MAX_ASSUMED_OPENERS), 2)
            .saturating_add(Weight::from_parts(
                n.saturating_mul(OPENING_VERIFY_REF_TIME),
                32u64
                    .saturating_mul(1024)
                    .saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(512)),
            ))
    }

    fn close_openings() -> Weight {
        // Participant-root + aggregate-sketch recompute over every opener
        // (flat conservative bound of MAX_ASSUMED_OPENERS pending real
        // benchmarks), plus survivor/dropped set reconciliation.
        T::DbWeight::get()
            .reads_writes(6 + 24 * MAX_ASSUMED_OPENERS, 5 + 12 * MAX_ASSUMED_OPENERS)
            .saturating_add(Weight::from_parts(
                MAX_ASSUMED_OPENERS.saturating_mul(200_000_000),
                2 * 1024 * 1024,
            ))
    }

    fn attest_round() -> Weight {
        // Committee membership read + vote write + quorum evaluation. At
        // quorum this includes the same barrier, completion-cache, and
        // per-participant `note_sketch_verified` reads/writes as
        // `finalize_unattested`.
        T::DbWeight::get()
            .reads_writes(
                14u64.saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(2)),
                10u64.saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(2)),
            )
            .saturating_add(Weight::from_parts(
                80_000_000u64.saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(2_000_000)),
                16u64
                    .saturating_mul(1024)
                    .saturating_add(MAX_ASSUMED_OPENERS.saturating_mul(256)),
            ))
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
        T::DbWeight::get()
            .reads_writes(0, 1)
            .saturating_add(Weight::from_parts(10_000_000, 0))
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

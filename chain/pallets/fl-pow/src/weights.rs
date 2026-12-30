//! Weight definitions for the FL-PoW pallet.
//!
//! Weights are expressed behind the [`WeightInfo`] trait so they are pluggable
//! and benchmark-ready, mirroring the DPoS pallet. [`SubstrateWeight`] derives
//! conservative `DbWeight`-scaled bounds; the trait can be swapped for
//! `frame-benchmarking`-generated constants once benchmarks run on target
//! hardware (see `docs/BENCHMARKING.md`). Tests use the `()` implementation.
//!
//! [`WeightInfo::submit_commitment`] used to be dominated by on-chain VSS
//! NIZK verification (tens of 2048-bit modexps, ~1.25 s in wasm32, more than
//! the normal-class block budget). Spec 40 removed that verification
//! (ADR 0047) and spec 44 removed the proofs themselves (ADR 0055); the
//! submission now validates the commitment structure and verifies the VRF.
//! The bound below is a conservative over-estimate pending on-hardware
//! benchmarking.

use core::marker::PhantomData;
use frame_support::traits::Get;
use frame_support::weights::Weight;

/// `ref_time` (in ps; 1 s = 1e12) charged for the non-storage work of one
/// `submit_commitment`.
///
/// Since spec 44 (ADR 0055) a commitment carries no VSS proofs, so what
/// remains is two sr25519 VRF evaluations and the transcript/DP policy
/// checks. 20 ms is a deliberate over-estimate of that work pending
/// on-hardware benchmarks; it is unchanged from spec 40 so the bound only
/// gets looser.
const SUBMIT_VERIFY_REF_TIME: u64 = 20_000_000_000;

/// PoV/proof-size allowance (bytes) for a commitment submission: the bounded
/// commitment payload plus the storage proof it reads/writes.
const SUBMIT_PROOF_SIZE: u64 = 16 * 1024;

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
    /// Weight of the `on_initialize` audit-resolution hook for up to `selections`
    /// pending audit selections at this block.
    fn on_initialize(selections: u32) -> Weight;
}

/// `DbWeight`-derived conservative weights.
pub struct SubstrateWeight<T>(PhantomData<T>);

impl<T: crate::Config> WeightInfo for SubstrateWeight<T> {
    fn update_worker_record() -> Weight {
        T::DbWeight::get().reads_writes(1, 1)
    }

    fn submit_commitment() -> Weight {
        // Reads: task, assignments (also scanned for the fail-closed cohort
        // check), worker record, dedup key, difficulty, DP budget
        // limit and worker/task DP spend.
        // Writes: pending audits, audit selections and both reward-escrow
        // counters, the task-level completion counter, verified commitments,
        // the lightweight V2 shard index, dedup key, epoch range and DP
        // spend. Plus the VRF verification ref_time and proof size.
        T::DbWeight::get()
            .reads_writes(11, 10)
            .saturating_add(Weight::from_parts(
                SUBMIT_VERIFY_REF_TIME,
                SUBMIT_PROOF_SIZE,
            ))
            // Spec 55: task epoch, aggregation round and terminal outcome
            // (worst case) enforce the per-shard commitment cutoff.
            .saturating_add(T::DbWeight::get().reads(3))
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(T::DbWeight::get().reads(1))
            // Spec 52: per-commitment collateral reserve (account, reserves,
            // collateral record).
            .saturating_add(T::DbWeight::get().reads_writes(2, 3))
    }

    fn register_vrf_key() -> Weight {
        // WorkerRecord + immutable registration/beacon blocks.
        T::DbWeight::get().reads_writes(3, 3)
    }

    fn resolve_audit() -> Weight {
        // Conservative compatibility weight retained for downstream mock
        // implementations; live calls use the phase-specific methods below.
        T::DbWeight::get()
            .reads_writes(9, 10)
            .saturating_add(Weight::from_parts(80_000_000, 8 * 1024))
    }

    fn retired_vote_audit() -> Weight {
        // Call 4 authenticates the signed origin and immediately rejects.
        Weight::from_parts(5_000_000, 0)
    }

    fn commit_audit_vote() -> Weight {
        // Policy, snapshotted committee, duplicate key and commit deadline;
        // then one commitment write.
        T::DbWeight::get()
            .reads_writes(4, 1)
            .saturating_add(Weight::from_parts(30_000_000, 4 * 1024))
    }

    fn reveal_audit_vote() -> Weight {
        // Non-empty committee, commit + reveal deadlines, policy, commitment
        // and reveal vector.
        T::DbWeight::get()
            .reads_writes(6, 1)
            .saturating_add(Weight::from_parts(40_000_000, 4 * 1024))
    }

    fn open_audit_challenge(verifiers: u32, open_challenges: u32) -> Weight {
        let n = verifiers as u64;
        let q = open_challenges as u64;
        // Reads the retained verdict/committee/beacon and the full verifier
        // list, filters it, then writes committee/deadline/open-work,
        // challenge and the bounded attempt counter.
        T::DbWeight::get()
            .reads_writes(12, 9)
            .saturating_add(Weight::from_parts(
                50_000_000u64.saturating_add(n.saturating_add(q).saturating_mul(250_000)),
                8u64.saturating_mul(1024)
                    .saturating_add(n.saturating_add(q).saturating_mul(64)),
            ))
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(257 + 4 * n, 129)
                    .saturating_add(Weight::from_parts(50_000_000, 128 * 4096 + n * 4096)),
            )
    }

    fn close_audit(votes: u32) -> Weight {
        let n = votes as u64;
        // Worst case slashes every committed non-revealer, then retains the
        // provisional verdict, score and complete committee. spec 47 adds
        // the attributable-miss path on top: `MissedAuditReveals`, the
        // reliability `WorkerCapabilities` update and the worker-bond
        // reserve read/slash — three extra reads and four extra writes.
        T::DbWeight::get()
            .reads_writes(
                30u64.saturating_add(n.saturating_mul(4)),
                36u64.saturating_add(n.saturating_mul(3)),
            )
            .saturating_add(Weight::from_parts(
                100_000_000u64.saturating_add(n.saturating_mul(5_000_000)),
                32u64
                    .saturating_mul(1024)
                    .saturating_add(n.saturating_mul(256)),
            ))
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(131, 131)
                    .saturating_add(Weight::from_parts(50_000_000, 128 * 4096)),
            )
            // Spec 52: settle one commitment collateral record and reserve.
            .saturating_add(T::DbWeight::get().reads_writes(3, 3))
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
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(257 + 4 * n, 129)
                    .saturating_add(Weight::from_parts(50_000_000, 128 * 4096 + n * 4096)),
            )
    }

    fn commit_audit_reveal() -> Weight {
        // Pending request, frozen beacon/policy, non-empty committee and vote
        // deadline are all checked before one immutable digest write. An
        // exact retry reads the existing digest and performs no write.
        T::DbWeight::get()
            .reads_writes(7, 1)
            .saturating_add(Weight::from_parts(35_000_000, 4 * 1024))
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
                2u64.saturating_add(n.saturating_mul(3)),
                1u64.saturating_add(n.saturating_mul(2)),
            )
            .saturating_add(Weight::from_parts(
                20_000_000u64.saturating_add(n.saturating_mul(150_000)),
                4u64.saturating_mul(1024)
                    .saturating_add(n.saturating_mul(320)),
            ))
    }

    fn prune_audit_results(entries: u32) -> Weight {
        let n = entries as u64;
        // Retain scans the per-task buffer (up to `entries`) and rewrites it.
        T::DbWeight::get()
            .reads_writes(1, 1)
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

    fn on_initialize(selections: u32) -> Weight {
        let n = selections as u64;
        // Takes the per-block selection list and, per selection, derives audit
        // entropy, releases both delayed-selection counters (task and
        // epoch/worker) and may push a pending audit plus its unresolved-audit
        // counter. Selected work also snapshots policy, reads the bounded
        // verifier pool/fallback and may write a committee, beacon and
        // deadline. Charge every item as that worst case; the hook cannot know
        // the draw result before execution.
        T::DbWeight::get()
            .reads_writes(
                // Spec 52: +3/+3 per selection to release its collateral or
                // withhold a dropped selection's contribution.
                n.saturating_mul(16).saturating_add(2),
                n.saturating_mul(13).saturating_add(1),
            )
            .saturating_add(Weight::from_parts(
                n.saturating_mul(100_000_000),
                n.saturating_mul(16 * 1024),
            ))
            // Spec 50: reserve eligibility and bounded verifier liability accounting.
            .saturating_add(
                T::DbWeight::get()
                    .reads_writes(
                        n.saturating_mul(
                            257 + 4 * u64::from(
                                <T as flchain_task_registry::Config>::MaxVerifiers::get(),
                            ),
                        ),
                        n.saturating_mul(129),
                    )
                    .saturating_add(Weight::from_parts(
                        n.saturating_mul(50_000_000),
                        n.saturating_mul(
                            128 * 4096
                                + u64::from(
                                    <T as flchain_task_registry::Config>::MaxVerifiers::get(),
                                ) * 4096,
                        ),
                    )),
            )
    }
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
    fn on_initialize(selections: u32) -> Weight {
        Weight::from_parts(
            (selections as u64).saturating_mul(100_000_000),
            (selections as u64).saturating_mul(16 * 1024),
        )
    }
}

# ADR 0092 — Measured weights, priced storage and a metered audit queue

## Invariant

Spec 55 charges every hot-path call for its measured compute, times a safety
factor of three, plus its storage reads and writes at RocksDB reference
prices. No block may hold more work than a validator about three times slower
than the measurement host can execute in its slot. The number of commitments
per block is limited by weight alone. No per-block constant caps it.

## Problem

Up to spec 54 three things were wrong at once.

* `frame_system::Config::DbWeight` was `()`. Every declared storage read and
  write cost zero, so declared weights covered compute only. Measured, storage
  is about two thirds of the real cost of the round hot path.
* The compute side was hand-tuned. `submit_commitment` charged a flat 20 ms;
  `submit_openings` 200 us per opening; `close_openings` a 256-opener bound.
  These over-charged 10 to 25 times. A few calls, such as `crank_round`,
  `close_commits` and `finalize_seed`, under-charged.
* Delayed audit selections were stored per resolve height in a
  `BoundedVec<_, MaxVerifiedCommitmentsPerTask>` (64). A 65th commitment in any
  block across the whole network failed with `TooManyPendingAudits`. With
  corrected weights this constant, not weight, became the throughput limit.
  The `on_initialize` hook that resolved a bucket declared about 27 ms per
  selection once storage is priced. So it could not simply be repriced: 64
  of them would not fit a block.

## Decision

1. **Price storage.** `DbWeight = RocksDbWeight` (25 us per read, 100 us per
   write).
2. **Weights from benchmarks.** `frame-omni-bencher` 0.17.3 drives the
   runtime WASM through new benchmarks: `submit_commitment_storage`, the audit
   queue (pin, empty drain, unselected resolve, committee resolve over `v`
   verifiers) and the aggregation round path (`crank_round`, `close_commits`,
   `finalize_seed`, `submit_openings`, `close_openings`, `propose_aggregate`)
   with real depth-28 Merkle openings. The sr25519 VRF check cannot run in a
   benchmark (no signing host function), so it is measured off-chain with the
   runtime's schnorrkel code at about 0.35 ms and charged twice. Every
   measured compute figure is multiplied by `COMPUTE_MARGIN = 3`. Read and
   write counts are the measured ones, rounded up where a path was not
   covered. `close_openings` is charged as if every participant is flagged
   for an anomaly audit; that path is not benchmarked, so it carries a
   conservative 24 reads, 12 writes and 400 us per flagged participant.
3. **Append-only audit queue.** `AuditSelectionQueue (height, index)`,
   `AuditSelectionQueueLen` and `AuditSelectionCursor` replace the bounded
   bucket. Appending is O(1) with no per-height bound.
4. **Metered FIFO drain.** `on_initialize` resolves due entries oldest first
   within `AuditResolutionBudget` (runtime: 250 ms of the 1 s block); `on_idle`
   continues with whatever weight the block left unused. Each entry is charged
   the path it actually takes (committee draw or not), known before the
   expensive work starts. A full hook still leaves at least 99 % of the 750 ms
   normal class (runtime test).
5. **Pinned entropy.** The first block at a resolve height pins
   `blake2(domain, three previous block hashes)` in `AuditSelectionEntropy`.
   Every entry of that height draws from the pinned value, however late it is
   drained. Deferring resolution, for example by filling blocks so the budget
   runs out, cannot re-roll who is audited.
6. **Back-pressure.** While the oldest queued entry is more than
   `MaxAuditSelectionLagBlocks` (runtime: 50 blocks, 2.5 min) overdue, new
   selections fail with `AuditQueueCongested`. This bounds how late a draw can
   be, well inside the 200-block audit vote window.
7. **Migration.** Storage version 0 to 1 moves any legacy bucket into the
   queue in height order, at `max(height, now)`, and starts the cursor at the
   upgrade block.

## Anti-spam argument

Cheaper fees do not open a spam path, because commitments are not
permissionless. A `submit_commitment` must be signed by the worker it names.
The worker must be assigned to the task and shard. There is one commitment
per (worker, task, epoch, shard). Each one locks per-commitment collateral.
The task must be in the `Assigned` state. Commitments per epoch are therefore
bounded by assignments, not by fees. Within that bound the new weights still
keep a block from being filled cheaply:

* `submit_commitment` now declares about 6.3 ms (2.1 ms compute with margin
  + 41 reads + 32 writes), down from 20 ms of unpriced compute. Most of the
  storage cost is the reward observer: drawing the reward from the task
  creator's reserve and recording the worker's contribution. A block holds
  about 116 commitments by weight, against the former hard cap of 64.
* Resolving one entry costs about 1.6 ms (not selected) or 13.5 ms (committee
  draw over the 64-verifier bound). At the 25 % audit rate the expected cost
  is about 4.6 ms per commitment, so submission and resolution together use
  about 10.9 ms of a 1 s block per commitment.
* Each audit then runs a commit-reveal vote: one `commit_audit_reveal`, a
  commit and a reveal per committee member, and one `close_audit_vote`. With
  storage priced, `close_audit_vote` must declare its worst case (32 members,
  128 open liabilities, about 44 ms), so it now refunds to what the close did:
  about 3 ms for a settled 7-member vote (plus about 0.5 ms for each
  committed member that withheld its reveal and is slashed), about 10 ms when the vote is
  inconclusive and every member is slashed. A settled audit uses about 11 ms
  of declared weight in total (about 2.7 ms per commitment at the 25 % rate),
  instead of about 40 ms without the refund.
* Those figures cover the provisional vote. Uncontested finalization via
  `prune_settled_audit_votes` also charges 168 reads and 168 writes plus
  0.30 ms, or 21.30 ms per audit. At 25% selection this adds 5.325 ms per
  commitment. With 6.325 ms submission and 2.73 ms votes the 750 ms normal
  allowance gives about 52 commitments per block, before other calls,
  packing effects and the separate hook constraint. This is a pricing
  model. Benchmark terminal settlement before refunding any of this charge.
  An uncontested determinate audit waits at least 5 + 200 + 600 blocks.
* Calls that were under-charged (`crank_round`, `close_commits`,
  `finalize_seed`) now cost more.

## Alternatives rejected

* **Raise the per-block constant.** Any constant either wastes capacity or
  re-creates the overflow at a higher rate, and the old hook weight would
  exceed the block well before 64.
* **Switch `DbWeight` without redesigning the hook.** The hook's declared
  weight at 64 selections is about 1.7 s, more than the block.
* **Resolve with fresh entropy whenever drained.** Lets a block author who
  can delay resolution choose among outcomes.

## Not covered

Calls without a benchmark (attestation, settlement, pruning, challenges and
loss reports) keep their hand-tuned compute but now pay
for their declared storage access. Several calls in the rewards and compute-*
pallets use hard-coded weights that do not count storage; pricing them is
separate work.
Calls that already declared storage, such as `settle_epoch_rewards_batch`,
now pay for it: its per-recipient charge rises from 0.15 ms to about 29 ms of declared
weight. At the old batch bound of 32 recipients (about 937 ms) the call no
longer fit one extrinsic, so spec 55 lowers `MaxRewardRecipients` to 16
(about 470 ms); larger `max_recipients` arguments are clamped, and the Python
settlement driver now defaults to 16. A runtime test checks every bounded
call against the per-extrinsic limit at its configured bound.
All figures come from a 4-vCPU 2.3 GHz cloud VM, not validator hardware; the
margin is what covers that gap, and the numbers should be re-run on target
hardware before production.

## Bootstrap and recovery

The seven-seat benchmark omits the delegate fallback (up to 21 delegates).
Until the latch closes, reserve an extra list read and a full snapshot's
liability work using the 32-vote bound. This is a conservative allowance.
Benchmark the empty, seven- and 21-seat cases separately before reducing it.
DPoS computation still uses estimates. Compare cold genesis, a populated
spec 54 upgrade and repeated migration for queue order, draw heights,
account/task counts and locks. Backpressure at 50 blocks limits admission
and does not guarantee a maximum wait for entries already accepted.

Freeze the anomaly cohort once. Retry only rejected requests during polls
within its original deadline. Accepted requests, terminal abstentions and
resolved verdicts cannot be rolled again. Charge the bounded poll path on
both crank and close. Corrupt queue entries or missing pinned entropy stop
the drain at the first affected cursor until authoritative recovery.

# ADR 0034: Authenticated audit-reveal lifecycle

Status: Accepted for runtime spec 33 and FL protocol 3.

## Context

PoTT committee members need the same selected worker reveal. The former shared
mailbox neither authenticated the writer nor separated multi-reader retention
from terminal deletion. A missing or unreadable object also cannot prove worker
misconduct: storage and transport failure are observationally identical.
Keeping every reveal and every settled on-chain vote forever, however, creates
unbounded private and chain state.

A second lifecycle bug was applying a base committee PASS/FAIL to Rewards
before its fraud window closed. Rewards failure slashes and reliability updates
are intentionally irreversible; overturning that verdict cannot safely replay
the observer in reverse. Conversely, allowing an inconclusive challenge to
renew its deadline forever gives any bonded verifier a zero-penalty evidence
lock, especially if every retry deterministically draws the same committee.
Deferring the observer alone was insufficient: reward settlement is
permissionless, so a worker could be paid during the challenge window and a
later terminal FAIL would take only the ordinary first-offence 10% slash
instead of excluding the failed task contribution. The same race exists before
the delayed VRF audit selection reaches its entropy-resolution block.

The existing dataset-root history had a related lifetime bug. It retained only
one superseded commitment, so two worker updates could evict the root required
by an audit or challenge. Since unavailable evidence is correctly
`INCONCLUSIVE`, that eviction causes verifier abstention rather than the worker
FAIL assumed by the older design.

The invariant remains: `PASS` requires successful finite re-execution of every
selected step. Unknown, missing or unverifiable input is `INCONCLUSIVE` and
causes verifier abstention; infrastructure or authentication failure is never
worker `FAIL`.

## Decision

- The selected reveal uses the finite tagged
  `flchain-dp-audit-reveal-v2` JSON codec. The worker signs the canonical
  unsigned envelope with its Substrate sr25519 account under the
  `FLCHAIN-AUDIT-REVEAL-ENVELOPE-V1\0` domain. Production verifiers resolve the
  expected worker account from chain state and verify the signature before
  replay.
- A missing, malformed, unsigned or signature-invalid envelope is
  `INCONCLUSIVE`. The committee voter abstains and must not manufacture a FAIL
  vote from an authentication, mount or transport error.
- Call index 4 remains reserved but its plaintext `vote_audit` ABI is retired
  with `LegacyAuditVoteRetired`; a missing committee can no longer reopen the
  copyable legacy path. Bootstrap delegates are snapshotted into the same
  committee storage as bonded verifiers. `AuditVoteCommitDeadlines` records a
  strict `commit_end` before the existing `AuditVoteDeadlines` `reveal_end`.
  Both base and challenge commits are accepted only in the first phase and
  reveals only in the second. Sidecars missing either deadline on a spec-33
  chain abstain as protocol-incompatible instead of falling back.
- Committee admission excludes the audited worker before the minimum-size
  check and before closing the one-way fallback latch. Thus the deployed 7/7
  setting means seven eligible non-worker bonded verifiers. If a scheduled
  audit cannot draw that minimum, permissionless call 18 retries the exact
  pending coordinates only after their beacon and policy bindings exist and
  only before any committee/deadline/provisional verdict/challenge exists.
  Committee sampling reuses the frozen audit beacon, so choosing the retry
  block cannot grind membership. Failed retries preserve pending
  state and emit coverage unavailability; they never score the worker.
- A valid worker signature does not make its JSON resource-safe. Before tensor
  allocation/replay, the reader enforces the 64 MiB byte cap plus JSON separator
  and decoded-node caps (2,100,000 each), nesting depth 32, 100,000 mapping
  entries, tensor rank 8, 2,000,000 total tensor elements and an explicit dtype
  allowlist. Any limit violation is transport-unavailable evidence and therefore
  `INCONCLUSIVE`/abstention, not worker FAIL and never PASS. These bounds protect
  the 512 MiB verifier container from signed object-expansion/OOM attacks.
- Production verifier voting requires a private durable nonce journal. The
  journal is write-ahead and file-plus-directory fsynced, malformed or unsafe
  state fails closed, and a `DuplicateAuditVote` response is acknowledged only
  after the exact chain commitment matches the locally retained nonce.
- Committee members use non-destructive reads. Before closing an audit vote,
  the operator records the item in a bounded, atomically persisted cleanup
  queue. It retains the reveal through the fraud-challenge deadline and every
  open challenge, then deletes the terminal mailbox entry. The queue survives
  operator restarts and also stores a block-based retry watermark so a missing
  verifier pool does not trigger a fee-paying call 18 on every poll. Reward
  settlement is bounded per tick and resumes from task-scoped on-chain markers,
  keeping audit recovery schedulable during a backlog.
- A determinate base quorum is provisional. `close_audit_vote` retains the
  request in `PendingAudits`, records its score and complete base committee in
  additive `SettledAuditScores` / `SettledAuditCommittees`, and emits
  `AuditVerdictSettled`; it does not invoke Rewards or emit the terminal
  `AuditResolved`. Call 15 after an unchallenged deadline, or a determinate
  challenge, invokes `finalize_audit` exactly once and only then clears the
  retained bindings. We rejected observer compensation/rollback because a
  worker bond slash may already be burned and external consumers may already
  have acted on the event.
- FL-PoW maintains two additive O(1) reward-escrow indexes.
  `PendingSelectionsByEpochWorker(epoch, worker)` counts delayed audit draws
  from successful queue insertion until the resolution hook processes each
  item. `UnresolvedAuditsByEpochWorker(epoch, worker)` counts newly scheduled
  audits until their pending request is actually removed by terminal
  PASS/FAIL or base `INCONCLUSIVE`; a provisional verdict and every challenge
  attempt remain counted. The runtime implements Rewards'
  `AuditFinalityProvider` from both indexes. A bounded settlement batch skips
  an indexed worker without deleting its contribution. A persistent
  `EpochSettlementCursor` advances for paid and deferred entries and wraps at
  prefix end, so a blocked hash prefix cannot starve ready workers while each
  call remains bounded. The epoch cannot become settled while a deferred
  contribution remains. This prevents both pre-draw and challenge-window
  payout races.
- Per-recipient reward cleanup uses only the deduplicated union of the bounded
  worker-task, audit-failed-task and sketch-task indexes (at most 48 IDs). If a
  seventeenth task overflows the primary index, admission keeps worker-level
  aggregate/overflow accounting but creates no unindexable live per-task state;
  settlement withholds the whole worker epoch. An unindexed INCONCLUSIVE is
  non-punitive, while a proven failure can slash the worker only once. This
  keeps the declared settlement weight independent of the global task prefix.
- Terminal base `INCONCLUSIVE` invokes
  `FlPowObserver::on_audit_inconclusive` before removing the pending request.
  Rewards records `EpochAuditInconclusive(task, epoch, worker)` and withholds
  only that task component at settlement. It does not increment audit failure
  statistics, reduce reliability, or slash the worker; clean sibling tasks can
  still be paid. `EpochAuditInconclusivePresent(epoch, worker)` provides a
  fail-closed O(1) signal: if the bounded worker-task index overflowed and the
  task components cannot be partitioned, the worker receives zero for that
  epoch but is not slashed. This is intentionally distinct from both `FAIL` and the old
  neutral/no-audit multiplier: an unavailable reveal cannot prove worker
  misconduct, but it also cannot satisfy a selected audit and release that
  contribution as verified.
- `OpenAuditChallenges` is a bounded, per-task enumerable queue carrying the
  original audit coordinates. It lets second-opinion verifier sidecars discover
  work even though `AuditChallenges` itself is keyed by a one-way digest.
  Challenge committee members commit and reveal under
  `challenge_key(base_audit_key)` through calls 16 and 17, so their votes cannot
  enter the already-settled base verdict. They re-execute with the base
  `AuditBeacons` and `AuditPolicySnapshots`, which remain until adjudication.
  The challenge committee uses the saved base beacon, excludes the worker,
  challenger and complete base committee (including non-revealers), and sizes
  itself from that complete snapshot rather than only revealed votes.
- `AuditChallengeAttempts` counts successfully opened committees and is mixed
  into the fixed-beacon draw. With runtime `MaxChallengeAttempts = 2`, a first
  inconclusive attempt clears only challenge-scoped live state, extends the
  base window and permits one differently sampled retry. A second inconclusive
  attempt slashes neither challenger but terminally finalizes the stored base
  provisional verdict/score. This bounds liveness griefing without treating
  infrastructure uncertainty as evidence of fraud.
- `FlPow.prune_settled_audit_votes` is the permissionless call at index 15. It
  finalizes the provisional verdict and then deletes retained
  `SettledAuditVotes`, `SettledAuditScores`, `SettledAuditCommittees`,
  `AuditChallengeAttempts`, `AuditBeacons` and `AuditPolicySnapshots` only
  after the challenge deadline and while no challenge is open. Determinate or
  exhausted challenge adjudication removes the same base bindings and its
  `OpenAuditChallenges` entry; an inconclusive base close notifies the
  non-punitive withholding path, then removes the bindings because no
  challengeable verdict exists.
- Verified-commitment pruning preserves a matching commitment while its audit
  is pending, its base vote deadline exists, its provisional verdict is
  retained or a challenge is open. Retention is lifecycle-based, not merely
  epoch-based, including for Root pruning.
- Worker submission and verifier voting use write-ahead recovery state. The
  worker fsyncs the opening as `prepared`, transitions to `submitting` before
  the RPC and to `confirmed` only after a success response. It reconciles the
  exact signer SS58/task/epoch/shard before trainer, PoTT or DP writes. Because
  `prepared` is durable before the separate accountant charge, every retained
  state parks and preserves the original opening; chain absence cannot prove
  that local charge did not survive. Publication and retirement use task epoch,
  `PendingAudits` and delayed-selection counters read at one identical
  GRANDPA-finalized block hash; an unfinalized fork or failed finality query can
  neither disclose nor delete an opening. Successful mailbox publication
  records `opening_published` rather than deleting the restart guard in the same
  chain epoch. A keyed baseline/target disclosure journal is durable before the
  mailbox write and conservatively reconciles any may-have-published entry
  exactly once before pruning, including a crash before the later tombstone. A
  verifier fsyncs its vote nonce and
  `commit_may_be_on_chain` before the commit RPC, retries the identical
  commitment during commit phase, and reveals that retained nonce after the
  boundary. Only explicit `AuditVoteNotCommitted` proves safe nonce rotation.
  We accept a safety-first liveness park when inclusion or missing aggregator
  materials cannot be reconciled; silent retraining or deleting a possibly live
  commitment was rejected because it can double-spend privacy budget and make
  an honest opening unverifiable.
- The first `TaskRegistry.commit_task_dataset` write for a `(task, worker)` is
  immutable for the task lifetime. Exact retries are idempotent; changed roots
  or record counts return the appended `DatasetCommitmentImmutable` error and
  require a new task. This avoids both an unbounded history and any update that
  can erase evidence before the longest challenge lifecycle ends.
- A shared POSIX volume is admitted only for an explicitly acknowledged,
  trusted single-host or co-located rehearsal. It is not a production
  multi-host DA design: it does not establish accountable remote availability,
  confidentiality or identity-scoped access. Real multi-host production
  remains blocked until an authenticated and confidential remote DA transport
  supplies per-worker write ACLs and verifier read ACLs.

## Compatibility and rollout

Runtime `spec_version` is 33 and `FL_PROTOCOL_VERSION` is 3. Call indices 15–18,
`OpenAuditChallenges`, `SettledAuditScores`, `SettledAuditCommittees` and
`AuditChallengeAttempts`, plus the reward-escrow indexes
`PendingSelectionsByEpochWorker` / `UnresolvedAuditsByEpochWorker`, phase
storage `AuditVoteCommitDeadlines`, and Rewards storage
`EpochSettlementCursor` / `EpochAuditInconclusive` /
`EpochAuditInconclusivePresent`, are additive and no
existing stored-value SCALE layout changes. `AuditVerdictSettled`,
`ChallengeAttemptsExhausted`, `LegacyAuditVoteRetired` and
`AuditContributionWithheld` are appended variants.
Dataset immutability changes call semantics and appends an error, while
retaining the legacy `previous` storage field and `replaced` event field in
their original layouts. The authenticated reveal and sidecar lifecycle are
protocol-incompatible with protocol 2.

Testnets reset. Drain or abandon every pending audit/challenge window (including
the enumerable open-challenge queue) and remove v1/unsigned reveal, pending
base/challenge-vote and cleanup files before starting protocol-3
workers, verifiers and operators together. A mixed v2/v3 rolling deployment is
unsupported; preserving a live value-bearing chain would require a separate
reviewed transition/migration that this ADR does not provide.

## Consequences

Worker identity now authenticates reveal content, and the persistent terminal
cleanup path bounds both mailbox and settled-vote growth without deleting fraud
evidence early. Provisional base verdicts delay worker-facing effects for one
challenge window; reward escrow now delays that worker's payout for the same
period, while cursor-based batches guarantee other ready workers can progress.
Terminal uncertainty withholds the unverified task component without worker
punishment. Bounded retries trade a finite extra liveness delay for not falsely
punishing infrastructure failures.
Task-scoped dataset immutability
trades mid-task shard updates for a stable audit root; operators must create a
new task when the dataset changes. We rejected depth-one or time-based
retention because task epochs may advance faster than the fraud window, while a
long epoch can also outlive a fixed delay measured from the update. The design
still cannot attribute remote non-availability to a worker;
therefore the remote DA/ACL/confidentiality requirement remains a release gate,
not a claim satisfied by the signed envelope.

We also rejected an operator-only settlement delay because the settlement call
is permissionless, and rejected scanning Rewards' bounded per-worker task list:
that index can overflow, making a negative answer unsafe. The two FL-PoW
counters preserve O(1) fail-closed lookup without turning one worker's pending
audit into an epoch-wide payout denial.

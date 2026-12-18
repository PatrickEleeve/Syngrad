# ADR 0090 — Enforce sampled-verifier participation and replace blocked base committees

Status: accepted for runtime spec 55 / FL protocol 13.

## Invariant and threat model

A sampled verifier seat is an availability obligation once the audited worker
has committed its immutable reveal digest. Unknown or unavailable execution is
never a worker FAIL, but a verifier coalition must not avoid every participation
sanction merely by omitting `commit_audit_vote`. A present-digest committee that
misses quorum must not immediately make the worker's contribution terminally
nonpayable while unused eligible verifiers remain.

The attacker may bond many verifier accounts, declare the required runtime
fingerprint, occupy three seats in a seven-member committee and never create a
vote-commit row. It may also replenish a slashed bond before a retry. The chain
does not prove that account operators are organizationally independent.

## Decision

- Close paths enumerate the sampled `AuditCommittees` snapshot, not
  `AuditVoteCommits`. A member without a reveal receives
  `MissedRevealSlashBps` when the worker digest exists, unless its existing
  commit call stored the reserved all-zero explicit-abstention marker. The
  reference voter records that marker for `INCONCLUSIVE`, so unavailable
  evidence never becomes a fabricated vote or verifier slash. If the worker
  digest is absent, a verifier that never committed may also abstain silently;
  a verifier that committed a nonzero vote and withheld remains slashable.
- A present-digest base vote without quorum clears only its live committee,
  deadlines, commits and reveals. It emits `AuditVoteRetryRequired` and retains
  the pending audit, worker digest, beacon, policy snapshot, collateral and
  verifier liabilities.
- The verifier-only latch and initial draw require fourteen compatible
  non-worker accounts for a seven-member committee. This preserves at least one
  complete account-disjoint replacement; later retries still require seven.
- Call 18 draws a replacement committee from the frozen beacon. Every account
  already retained in `AuditLiableVerifiers` is excluded, so replenishing a
  slashed bond cannot put the same operator back on that audit. If replacement
  capacity never appears, the existing request-time entropy + vote + challenge
  horizon terminally records non-attributable INCONCLUSIVE without worker fault.
- Challenge close applies the same sampled-member participation accounting.
  Its existing bounded attempt counter still decides when the provisional base
  verdict becomes terminal; challenger and original-voter fraud sanctions remain
  separate from committee availability sanctions.

## Rejected alternatives

Do not lower the five-of-seven verdict threshold: that would weaken the safety
assumption to recover liveness. Do not interpret silence as PASS or FAIL. Do not
redraw from the same committee after bond replenishment. Do not treat an
explicit all-zero abstention as a vote or reveal obligation. Do not slash a
verifier that abstained before any worker digest existed, because there was no
immutable evidence to fetch or replay.

## Compatibility and deployment

Runtime spec 55 is required because base-audit close semantics and verifier
economics change. FL protocol remains 13: no wire, receipt, signature or proof
domain changes. `AuditVoteRetryRequired` is appended; call and error indices,
storage keys and stored SCALE layouts are unchanged, so no migration is needed.
Upgrade node and Python clients together, retain the permissionless call-18
crank, and provision at least one complete fingerprint-compatible replacement
committee if recovery rather than timeout is required.

Operator independence remains a launch and monitoring requirement. This change
makes silent blocking attributable and costly and prevents immediate terminal
withholding; it does not turn open account admission into proof of independent
real-world operators.

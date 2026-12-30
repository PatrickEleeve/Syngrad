# ADR 0090 — Freeze round commitments before seed publication

## Invariant

The exact worker identities and commitment roots eligible for a shard attempt
must be fixed before its opening seed makes the challenged coordinates public.
Commitments admitted during `Open` remain valid, and a later attempt or task
epoch must reopen ordinary admission.

## Threats

An assigned, registered and bonded worker could previously wait for
`SeedFinalized`, choose benign values at every known opened coordinate, submit
its first commitment, and immediately provide valid openings. Aggregation read
the append-only FL-PoW provider after seed publication, so commitment
immutability did not protect a worker that delayed its first submission.

## Decision

- `close_commits` copies the bounded per-shard commitment records, including
  worker, update root, vector metadata and payload bindings, into
  `Aggregation.RoundCommitmentSnapshots` with the round, attempt and task
  epoch.
- Seed finalization, opening verification, participant closure, legacy proposal
  selection, timeout attribution and current omission evidence resolve the
  frozen snapshot. Missing or mismatched snapshot metadata fails closed.
- FL-PoW calls a runtime-wired aggregation admission gate before commitment
  verification. The gate allows no round and `Open`, rejects the remainder of
  that attempt, and allows a terminal shard again only when its outcome belongs
  to an older task epoch.
- Runtime spec 55 keeps FL protocol 13 and all call, receipt and proof domains.
  The new storage prefix is additive. It is not backfilled because current
  provider state cannot prove which roots existed before an already-public
  seed.

## Rollout

Drain live rounds and their challenge windows before upgrading. A pre-spec-55
post-close round has no snapshot and therefore cannot finalize a seed, verify
openings or validate current omission evidence after upgrade; reset such
development/test state rather than synthesizing a snapshot. No rewrite of
terminal historical values is required.

## Alternatives rejected

Checking only `SeedFinalized` leaves the `CommitClosed` race and does not define
the eligible roots. Reading the live provider while separately rejecting new
calls duplicates security-sensitive state and gives corrupt or legacy state a
fallback. Deriving the snapshot during upgrade would bless commitments whose
pre-seed timing cannot be established.

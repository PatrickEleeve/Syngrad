# ADR 0056: Evidence domain separation and epoch-barrier liveness hardening

## Status

**Implemented (2026-10-27) in runtime spec 45 / `FL_PROTOCOL_VERSION` 10.**
New storage prefix `RoundAttestationRoster`; no in-place migration — a
spec-44 chain is drained and reset per docs/COMPAT.md. Call indices and
`transaction_version` are unchanged; `RoundChallengeEvidence` keeps all three
SCALE discriminants byte-identical.

## Problem

A full-repository security review (two passes: breadth scan plus a deep
audit following `docs/CRYPTO_AUDIT_SCOPE.md`) produced three classes of
confirmed defects.

1. **Forgeable equivocation evidence.** `submit_round_challenge` accepted
   `ConflictingProposal { alternative_proposal_hash, signature }` and verified
   the leader's sr25519 signature over the *raw* 32-byte hash with no domain
   separation and no round binding. A leader's everyday work is signing bare
   32-byte receipt digests (`signer.sign(digest)`), so any holder of one
   historical receipt — every worker — could submit
   `(receipt_digest, receipt_signature)` as "conflicting proposal" evidence.
   The result: 30% slash plus `evict_aggregator` on demand, against every
   honest aggregator, for one transaction fee. The reverse was also broken:
   leaders never sign `proposal_binding_hash` off-chain, so genuine double
   proposals could never be proven.

2. **Epoch-barrier wedge via dead shards.** `open_round` accepted any in-range
   `shard_index` into `EpochActiveShards`, the set the epoch barrier waits on.
   A shard with zero verified commitments can never produce openings, so its
   rounds time out into `Closed` — but `Closed` never wrote
   `EpochShardProgress`, so the barrier's `all()` could never hold: the task
   froze mid-epoch, every worker's rewards deferred, and each timed-out
   attempt slashed a different honest leader. Only task abandonment escaped
   the wedge.

3. **Determinate verdicts without evidence.** `close_audit_vote` and
   `close_audit_challenge` settled PASS/FAIL purely from committee votes;
   `AuditRevealDigests` was write-only on chain. A ≥⌈2m/3⌉ colluding
   committee could settle PASS on an audit whose worker never published
   reveal material — the challenge committee then had nothing to re-execute,
   abstained to exhaustion, and `finalize_audit(disputed)` kept the
   fabricated verdict.

## Options

- **(a) Domain-bind conflict evidence.** Verify the leader signature over
  `blake2_256("FLCHAIN-AGG-CONFLICT-V1" ‖ round_context_hash ‖
  alternative_proposal_hash)` — the same Blake2 domain family as proposals
  and receipts. Cheap, backwards-layout-preserving, kills receipt replay
  while keeping a genuine signed-alternative path open for a future
  signed-proposal channel.
- **(b) Remove `ConflictingProposal` entirely.** Simplest, but deletes the
  only designed evidence type for leader equivocation rather than fixing
  it.
- **(c) Require reveal material for determinate verdicts.** If
  `AuditRevealDigests` is absent, vote quorum computes to `None` and the
  audit closes inconclusive — fabricated verdicts (either direction)
  become impossible because no honest challenger can be starved of
  evidence.

## Decision

Adopt **(a)** and **(c)**, plus the supporting repairs the same review
confirmed:

- `open_round` rejects shards without a verified commitment
  (`ShardWithoutCommitments`); a shard whose round closes terminally is
  recorded in `EpochShardProgress` so the barrier completes on the
  surviving set (all-dead epochs advance rather than wedge); attempts
  with zero possible openings skip the withholding slash — there is no
  leader-caused withholding to punish.
- `create_task` rejects `epoch = 0` (`InvalidEpoch`): reward settlement
  never revisits epoch 0, so epoch-0 escrow would lock forever.
- Attestation committee membership and the quorum denominator are pinned
  to `RoundAttestationRoster` snapshotted at round open — a session
  rotation mid-window can no longer add voters or move the threshold.
- Committee loss reports stay open `LossReportWindowBlocks` (100) after
  `finalized_at` even once `settle_round` has run; settling is
  permissionless and must not be able to starve the committee's report.
- `submit_round_challenge` refuses while `Paused` — a frozen cadence must
  not slash a leader who cannot crank in defence.
- `UnbondingDelayBlocks` = 33_600, the full
  `MaxSetIdSessionEntries`-bounded equivocation-provable window (the old
  1,400 covered only `ReportLongevity`, the mempool TTL — the comment's
  arithmetic was wrong).
- Python side: every signed extrinsic carries a mortal era (128 blocks);
  malformed SS58/hex identities raise instead of silently degrading to a
  UTF-8 name; `FLCHAIN_TRUST_WORKER_SHARD` joins the production-forbidden
  opt-ins; DA fetches are capped at 64 MiB; the unverified legacy reveal
  peek is disabled in production; registrations must declare
  `chain_pubkey` in production; the legacy secure-agg round id binds the
  shard (`flchain-secagg-round-v2`); `generate_dh_keypair` returns
  `Result` instead of panicking on OS-RNG failure.

## Consequences

- Protocol-9 and protocol-10 peers must refuse each other on the evidence
  plane: a v9 verifier checking the raw hash would still accept replayed
  receipt signatures.
- Mixed-version legacy-DH cohorts derive different pads (v1 vs v2 round
  id), so a cohort must run one client version — the same constraint as
  any masking-domain change; production threshold cohorts are unaffected.
- Reveal-digest gating makes the Python reveal-path fix (the
  `protocol_version` constant that drifted to 5) a hard dependency: until
  workers on the fixed client commit digests, audits resolve inconclusive
  — the safe direction.

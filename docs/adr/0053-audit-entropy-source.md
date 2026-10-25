# ADR 0053: An audit entropy source that block authors cannot grind

## Status

**Proposed.** This ADR changes no code. It decides what has to replace
`fl-pow::audit_entropy()` before an incentivised testnet. Implementing it
needs a runtime spec bump and changes no fingerprinted Python source unless
option B below is chosen.

## Problem

Delayed audit selection (P2b) resolves in `on_initialize` of block
`resolve_at = submitted_at + AuditEntropyDelayBlocks` (5 in the runtime).
`audit_entropy()` folds the hashes of blocks `resolve_at-1`, `resolve_at-2`
and `resolve_at-3`. That one 32-byte value then decides three things for every
commitment that resolves in this block:

1. **Whether it is audited.** `derive_delayed_audit_output(selection, entropy)`
   is compared with `AuditProbability` (25%).
2. **Which steps are re-executed.** The output is pinned in `AuditBeacons`,
   and `audit_step_indices(beacon, num_leaves, m)` derives the `m` audited
   steps from it.
3. **Who sits on the committee.** `draw_audit_committee` samples verifiers
   with `blake2(key, entropy, cursor)`.

The comment in `audit_entropy` says a colluding *consecutive majority* of
authors could bias it. The real bound is weaker than that. Block
`resolve_at-1` is the last input, and its author knows it is the last one:
`resolve_at` is public from the moment of submission, and the hashes of the
two blocks before it are already fixed. Before sealing, that author can try
any number of variants of its own block, for example by reordering
extrinsics, leaving some out or adding its own, and evaluate all three
consequences offline for each candidate hash. **One author, in one slot,
working with one cheating worker, can therefore**:

- push that worker's audit score above 25%, so the commitment is never
  audited; with `n` candidate blocks the miss probability is `1 - 0.25^n`,
  so 16 candidates already make it almost certain;
- or, when an audit cannot be avoided, steer the `m = 3` audited steps away
  from the steps the worker skipped. This defeats the `((k-j)/k)^m` bound in
  `docs/FLPOW_SECURITY.md` §0, because that bound assumes uniform indices;
- or pick a committee that contains its own verifiers. In the other
  direction, this lets it put a FAIL vote in front of an honest worker.

Aura assigns slots round-robin over 21 delegates, so every delegate is the
`resolve_at-1` author for about 1/21 of all resolutions. No extra stake is
needed. The aggregation pallet's round seed (`SeedFinalityLagBlocks = 5`)
uses the same kind of block-hash entropy and is exposed to the same grinding,
with a smaller payoff: the attacker biases leader rotation, not verdicts.

This is acceptable on a permissioned testnet where every author is a known
operator. It is not acceptable once anyone can stake into the delegate set.

## Requirements

- **R1. No offline grinding.** An author may at most choose between producing
  its block and not producing it (one bit per slot, and the choice is
  visible and costs the block reward). It must not be able to try many
  candidate values.
- **R2. Unpredictable at submission.** The worker's transcript commitment is
  final before the entropy is known. P2b already guarantees this, and it has
  to stay that way.
- **R3. On-chain verifiable and deterministic.** Every node derives the same
  value from finalized state. No off-chain oracle may be needed to *replay*
  a verdict.
- **R4. Liveness-neutral.** If the beacon stalls, audits stay PENDING
  (coverage failure). It must never halt blocks or pass an audit.

## Options

### A. Move block production from Aura to BABE and use its VRF randomness

BABE authors prove slot leadership with a VRF output that is fixed by their
key and the slot, so an author cannot change it by editing the block (R1:
the only choice left is withholding). `pallet_babe::RandomnessFromOneEpochAgo`
or `ParentBlockRandomness` gives an unbiasable-up-to-withholding value.
DPoS still picks the authority set, because BABE takes its authorities from
`pallet_session` exactly as Aura does today.

- Pros: standard Substrate machinery, already audited, and no new crypto in
  this repository. It also fixes the aggregation round seed.
- Cons: a consensus-engine change (node service, keys, chain spec and a
  genesis reset or an engine-migration plan), and probabilistic slot
  leadership changes how often blocks are produced at the 3 s target.
  `ParentBlockRandomness` is still visible to the parent's author one block
  ahead, so the delay window must use randomness from a block that was
  *sealed* after the submission was included, not merely referenced.

### B. Commit-reveal beacon from the bonded verifier pool

Each bonded verifier commits `H(secret)` for a future beacon round and
reveals it after the round closes. The beacon is the hash of all reveals.
The repository already has commit-reveal audit votes, so most of the
transport and slashing plumbing exists.

- Pros: no consensus change, and the entropy comes from a set that is
  different from the block authors.
- Cons: the last revealer can withhold (one bit, so it needs a non-reveal
  slash plus a fallback rule); every beacon round adds a liveness dependency
  on the verifier pool; it adds new pallet state and a new slashing path;
  and the verifier daemons would have to take part, which touches
  fingerprinted `verifier_loop.py` and so means recalibration.

### C. External beacon (drand) imported via a signed inherent

A drand round is BLS-signed by the League of Entropy and can be verified on
chain.

- Pros: strongest bias resistance, and independent of every chain role.
- Cons: an external liveness and trust dependency; pairing verification in
  wasm costs real weight (it must be benchmarked like ADR 0047); and node
  operators need outbound access to drand relays.

### D. Keep block hashes and fold more of them

Rejected. The last author still controls the last input, and the delay does
not change that. More hashes only increase how many *earlier* authors would
have to collude. It does not affect the single-author attack above.

## Decision (proposed)

Adopt **A (BABE)** as the mainnet target, with a delay rule: the entropy for
a submission included in block `b` is the BABE epoch randomness of an epoch
that *starts after* `b` is finalized. This replaces the fixed 5-block delay.
Until the engine migration lands:

1. Treat the current construction as permissioned-only and say so in
   `docs/THREAT_MODEL.md` and `docs/PRODUCTION_READINESS.md`.
2. Have `check_prod_spec.py` refuse any spec that opens delegate election to
   unpermissioned stake while `audit_entropy` is still the block-hash fold.
   This can only be enforced once such a genesis flag exists, so for now the
   entry stays in the launch checklist.
3. Record the single-author grinding bound in the S8 economics
   (`docs/TOKENOMICS.md`). For an author-colluding cheater the effective
   `P_audit` is ≈ 0, so the bond condition provides no deterrence against
   that coalition.

Keep **B** as the fallback if the BABE migration turns out to be
impractical: for example, if the probabilistic block times cannot hold the
FL round cadence. Use **C** only if neither A nor B is acceptable.

## Consequences

- Audit selection, step indices and committees all draw from the new source.
  `AuditBeacons` keeps its layout (32 bytes plus `num_leaves`), so the Python
  auditor (`transcript_audit.py`, which reads the pinned beacon) is
  unchanged and **no recalibration is needed** for option A.
- The aggregation round seed should move to the same source in the same
  spec, so that a single randomness assumption covers the whole runtime.
- Tests: an attacker-author property test showing that a block author's
  choice of block contents leaves the beacon unchanged, and a regression test
  showing that missing randomness leaves an audit PENDING (R4).

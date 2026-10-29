# ADR 0060: Finalized V2 round bootstrap before commitment

## Context and invariant

Spec 45 rejected `open_round` without a verified commitment. The production
worker waits for a finalized live round before training, and threshold masking
must obtain the same authority before preparing the payload bound into its
commitment. This creates a bootstrap cycle. The in-memory backend did not
enforce the runtime's admission gate, masking the integration failure.

An untrusted signed crank must not create arbitrary barrier members, let a fast
shard skip a slower assigned sibling, finalize an empty checkpoint, or turn
infrastructure silence into worker/leader fault. Missing finalized authority
must remain unavailable, never a fabricated success.

## Decision

Runtime spec 49 allows a bootstrap `Open` for an Assigned V2 task's shard when
it has either a verified current-epoch commitment or a distinct assigned
cohort satisfying `MinWorkersPerShard`. Shard bounds, pause, bonded leader,
cadence and completion guards remain enforced. No new phase or call is added.

Opening a normal training round freezes all assigned qualifying shards and
all already-committed shards into the epoch's expectation set, preserving its
existing carry/progress. This happens before any round can finalize, so a
fast shard cannot advance the epoch before an unopened sibling participates.
Completion requests freeze only their existing admitted-work frontier; they
cannot bootstrap new training.

`close_commits` requires a real verified contribution on that shard. Existing
openings, proposal, committee, attestation and settlement gates remain intact.
An empty bootstrap grants preparation authority, not contribution validity,
checkpoint authority or rewards. Empty-cohort timeouts never slash a leader.
Retries remain bounded; exhausted shards release the barrier as before, but
an entirely empty epoch cannot manufacture a finalized-epoch index. It uses
the existing grace-gated empty-epoch rescue instead.

The rescue invokes a bounded, weighted runtime callback in the same storage
transaction as its epoch advance. It rejects inconsistent recorded progress,
archives every live empty round as `Closed` without slashing, and clears the
old expectation set. The callback is invoked only after the authoritative
zero-commitment, grace and no-completion checks. No old live round survives to
be relabelled under the new task epoch. Terminal receipt authority stays
bound to its archived old epoch; workers still wait for the new finalized
`Open`. Failed cleanup or epoch advancement rolls back the entire operation.

During a completion request an empty bootstrap cannot retry as new work; it
closes and drains through the existing bounded terminal path. Work with
verified commitments retains the existing completion-drain retry policy.

Worker/verifier fingerprint declarations encode `H256` as canonical hex, tested
with the actual SCALE codec rather than a permissive call-recording mock.

## Compatibility and evidence

This changes crank/close/rescue semantics, requiring runtime spec 49. Storage,
SCALE call/record layouts, call indices, receipt/proof domains and protobufs
are unchanged, so FL protocol remains 10 and no storage migration is required.
Operators must update the runtime and Python clients together; supported
client bounds and the generated protocol manifest are updated. Changes to
`chain_client.py` change the PoTT runtime-source fingerprint: calibration must
be regenerated after source/image/profile freeze, not carried over.

Regression coverage must include first and later epochs, unopened siblings,
invalid/underfilled cohorts, timeout without blame, no empty result/reward,
atomic rescue cleanup and callback failure, completion with and without
commitments, finalized-authority pacing, and real SCALE declaration encoding.
Process smoke must run against this exact runtime; unit/in-memory successes
do not establish real-chain or fleet acceptance.

Spec 49 also carries an unrelated slashing fix found in review: worker bond
release (`claim_unbonded_worker`) is gated on the runtime `WorkerUnbondGuard`
(no open FL-PoW audit work, no unsettled reward epoch), because audit
resolution has no hard deadline and could otherwise outlive `UnbondingDelay`.

## Rejected alternatives

- Removing worker finality gating or inventing a receipt authority: breaks
  finalized round/attempt binding and threshold-mask recovery.
- Removing only `ShardWithoutCommitments`: permits unassigned phantom shards
  and lets a first fast shard race unopened siblings.
- Root-injecting commitments or disabling secure aggregation in smoke: bypasses
  the production path instead of repairing bootstrap.
- Moving commitments before masking setup: the commitment already binds the
  exact masked payload; doing this safely would require a different protocol.
- Leaving live empty rounds behind an epoch skip: silently rebinds old
  authority and later outcomes to another epoch.

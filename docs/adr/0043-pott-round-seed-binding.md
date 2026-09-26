# ADR 0043: Bind the PoTT round seed to the audited epoch

## Status

Accepted for the off-chain transcript opening only (reveal v2, together with
ADR 0042). Runtime `spec_version` 39, `FL_PROTOCOL_VERSION` 6, the leaf
format, `training_commitment`, SCALE layouts and all signature/proof domains
are unchanged.

## Problem

`training_commitment = H(data_root ‖ model_root ‖ hyper ‖ H(seed))` binds the
batch seed by hash, and the auditor recomputed batches from the revealed
seed. Nothing tied that seed to the round being audited. A worker could
therefore re-commit an earlier round's `training_commitment` and
`transcript_root` for a new epoch, relabel the reveal, and pass: every leaf,
record path, batch and re-execution is genuine, just not for this round. The
local campaign's `replay_new_epoch` case reproduced that acceptance.

## Decision

1. The worker already derives the seed as
   `derive_round_seed(beacon, task_id, epoch, shard_index)`. The beacon comes
   from `get_dp_noise_beacon`, which in production is the worker's immutable
   delayed `VrfKeyBeaconBlock` hash. `TrainingTranscript` now retains the
   beacon, and the reveal opens it as `training_beacon`.
2. The auditor recomputes the seed from `training_beacon` and the **audited**
   `task_id`/`epoch`/`shard_index`. A mismatch is `round_seed_mismatch`
   (FAIL). Replaying an old seed under a new epoch now requires a SHA-256
   preimage.
3. If the reveal arrives in the worker envelope with the DP `chain_beacon`,
   the training beacon must equal it (`round_seed_mismatch`, FAIL
   otherwise). The DP evaluator already verifies that `chain_beacon` is the
   worker's canonical finalized beacon, and a PASS requires both evaluators to
   pass. So the worker cannot grind beacons to pick a convenient batch
   sequence either.
4. A reveal that does not open the beacon (a transcript persisted by
   pre-ADR-0043 software) is `round_seed_unbound`. This is a soft finding:
   INCONCLUSIVE, never PASS, never FAIL on its own.
5. The in-memory client's synthetic beacon is now stable per task, matching
   production semantics. Previously it drifted with round/attempt state, which
   would have let the PoTT and DP halves of one honest round disagree.

## Rejected alternatives

* **Read the beacon from chain inside `TranscriptAuditor`.** The auditor
  would need `submitted_at` and a finality-pinned block-hash read, which
  duplicates the DP evaluator's existing canonicality check. Equality with the
  already validated DP beacon gives the same guarantee with no new RPC path.
* **Put the epoch into `training_commitment`.** This changes the committed
  preimage and so needs a protocol bump and testnet reset. The seed already
  commits to the epoch once its derivation is checked.

## Residual gaps

* **Beacon predictability.** The production beacon is fixed per worker key,
  so a worker knows every future epoch's batch order in advance. This lets it
  precompute but not skip work, because every step must still re-execute
  from the committed states. A per-epoch delayed beacon would be a
  protocol/runtime change.
* **Starting model.** Nothing yet shows `model_root` equals the round's
  canonical global checkpoint. The chain stores only a checkpoint CID, not a
  state hash in the PoTT encoding.
* **Final state ↔ update root** (ADR 0042 residual). This is still open and
  still a strict xfail in the campaign tests. Closing it without revealing
  the individual update requires a per-coordinate vector commitment in the
  leaf, which is a protocol change.

## Tests

`fl/tests/test_transcript_audit.py` covers the opened beacon deriving the
seed, a replay into `epoch + 1` failing with exactly `round_seed_mismatch`,
another/short/non-hex beacon, a DP-envelope beacon mismatch (FAIL; the same
envelope with the matching beacon passes) and a missing beacon
(INCONCLUSIVE). The campaign's `replay_new_epoch` contract is now a passing
regression; `final_update_mismatch` remains a strict xfail.

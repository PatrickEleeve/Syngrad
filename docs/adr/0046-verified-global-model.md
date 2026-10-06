# ADR 0046: Rounds start from the chain-verified global model

## Status

Accepted. This changes Python worker and verifier semantics and adds
production configuration. Runtime `spec_version` 39, `FL_PROTOCOL_VERSION` 6,
SCALE, gRPC and signature domains are unchanged.

## Problem

1. **Workers trusted the aggregator's model.** Each epoch the worker called
   `GetGlobalModel` and loaded `init + accumulated_delta` without checking it
   against anything the chain attests. The threat model already lists
   "corrupt the model" as an aggregator attack, but the worker had no
   control for it. A malicious or buggy aggregator could feed any base model.
2. **The pull was best-effort.** On failure, or when no round had
   aggregated, the worker kept training whatever it last trained, so honest
   workers could start the same epoch from different models.
3. **So an audit could not bind `model_root`.** ADR 0045 binds the
   submitted update to `θ_k − θ_0`, but nothing tied `θ_0` to the round. A
   worker could start from a model of its choosing (for example a stale or
   poisoned one), run a genuine trajectory from it, and pass.

## What the chain already fixes

V2 task epochs advance **only** when every active shard finalizes. That
barrier writes `Aggregation.FinalizedEpochRounds[(task, e)] = [(shard, round)]`,
and the key is never removed (pruning empties the list). Each round's archived
outcome holds the finalized attempt and the proposal's `da_manifest_hash`,
which the attestation committee voted on. The DA checkpoint behind it carries
`accumulated_delta` (the global-model contract is
`deterministic init + accumulated_delta`) and, for shard rounds, the shard's
own coordinate window.

## Decision

1. **`global_model.canonical_global_delta(chain, fetcher, task, epoch)`**
   reconstructs the delta that epoch `e` starts from:
   * `FinalizedEpochRounds[e−1]` absent means `e` is the task's first epoch,
     so the delta is zero;
   * an empty list (pruned) is unavailable;
   * each listed round must be `Finalized`/`Settled` for epoch `e−1`. Its
     checkpoint is fetched through the verifier's hash chain (manifest
     blake2b = proposal hash, entry sha256/size, shard window), now shared as
     `verifier.fetch_verified_checkpoint`. The checkpoint's own epoch must be
     `e−1`;
   * a single unwindowed shard-0 checkpoint covers the vector. Otherwise each
     shard contributes exactly its declared window, and the windows must
     cover the whole model.
   Any failure raises `GlobalModelUnavailable`. `global_start_state` applies
   the same float32 rounding as the worker's `torch.tensor(list)` load.
2. **Worker.** When a global-model DA store is configured
   (`FLCHAIN_GLOBAL_DA_URL` / `_DIR` / `_BACKEND`, an independent replica
   like the verifier's), every epoch loads `init + verified delta`, including
   the zero delta of the first epoch, so a round never starts from the last
   local model. If the model cannot be verified, production **skips the
   epoch** (sleep and retry, not marked processed) instead of training. Dev
   logs and keeps the current model. A production V2 PoTT worker refuses to
   start without a store or with `FLCHAIN_PULL_GLOBAL=0`. Without a store in
   dev, the legacy aggregator pull is unchanged.
3. **Auditor.** `TranscriptAuditor(global_model=provider)`. At every
   update-binding coordinate (ADR 0045) that maps onto the parameter state,
   in layouts without buffers (so update order equals the pull's
   trainable-parameter order), the opened `θ_0` value must equal the canonical
   global model's quantized value within ±1 unit
   (`start_state_not_global`, FAIL). An unavailable global model is
   `global_model_unavailable` (soft, INCONCLUSIVE). `scripts/verifier_loop.py`
   builds the provider from its own seeded init and `VERIFIER_DA_*`, caches
   four epochs, and a production PoTT verifier refuses to start without a DA
   store.
4. **Deployment validation.** Calibrated production workers must set
   `FLCHAIN_GLOBAL_DA_URL` or `_DIR` and must not disable
   `FLCHAIN_PULL_GLOBAL`. Both compose files pass the variables through.

## Why ±1 unit

The worker and the verifier add the same float values and round to float32
identically, so they normally agree exactly. One unit of `2^-scale_log2`
absorbs any platform difference in the seeded init. A different base model
differs by orders of magnitude more at almost every coordinate.

## Limits

* Only the 16 audited coordinates are compared. A base model that differs
  from the canonical one on only a few coordinates evades with probability
  `(1−f)^16` for a fraction `f` of changed coordinates.
* Layouts with buffers (for example BatchNorm) or adapter-only vectors skip
  the comparison. Neither is in the first calibrated profile.
* Liveness now depends on the DA replica. An unreachable replica makes a
  production worker sit out epochs, rather than train where an audit would
  FAIL it. The replica needs the same availability monitoring as the
  verifier's.
* The aggregator's `GetGlobalModel` RPC remains for development only.
  Production never uses its values.

## Tests

* `fl/tests/test_global_model.py`: first epoch → zeros; single-shard and
  multi-shard window assembly; a wrong manifest hash, tampered bytes,
  missing objects, pruned rounds, a checkpoint from another epoch, an
  unfinalized round and window gaps are all unavailable. `global_start_state`
  equals torch's float32 load.
* `fl/tests/test_transcript_audit.py`: the canonical start PASSes, another
  base model FAILs (`start_state_not_global`), and an unavailable model
  abstains.
* `fl/tests/test_worker_update_binding.py`: the real worker loads the
  verified model, trains, and its audit PASSes; the same worker on a stale
  model FAILs. Production skips an unverifiable epoch without touching the
  model, and production startup refuses a missing store or a disabled pull.
* `fl/tests/test_deployment_security.py`: calibrated production requires
  the store and the pull; a directory store also satisfies it.

# ADR 0045: PoTT v2 — bind the submitted update to the audited trajectory

## Status

Accepted. This is an off-chain transcript-format change, versioned in-band.
Runtime `spec_version` 39, `FL_PROTOCOL_VERSION` 6, SCALE layouts, call
indices, the V5 envelope schema and all signature domains are unchanged. It
also completes ADR 0042/0043: their openings become mandatory for any v2
transcript.

## Problem

After ADR 0042/0043 an audit shows that the committed trajectory is one
continuous, correctly seeded run. Nothing showed that the update the worker
**submitted for aggregation and reward** is that run's result. A worker could
train honestly, pass every audit, and submit an unrelated `update_root`
(zeros, a scaled copy, a poisoning vector). This is the campaign's last open
contract, `final_update_mismatch`.

A second, cross-cutting problem: ADR 0042/0043 scored a missing skeleton or
beacon as `INCONCLUSIVE`. A missing opening chosen by an attacker must not buy
an abstention. An abstention means the audited round is withheld but never
slashed, while the 75% of unaudited rounds are still paid, so the cheat has
positive expected value (the same argument as ADR 0044).

## Decision

### 1. PoTT v2 state commitment (`pott.state_hash(..., version=2)`)

A state is quantized as before, then split into `STATE_CHUNK = 16`-coordinate
chunks. The digest is
`H("flchain-pott-state-v2" ‖ len ‖ MerkleRoot(H("…-state-chunk-v2" ‖ i ‖ chunk_i)))`.
`state_chunk_opening` / `verify_state_chunk_opening` open one coordinate
against the same digest. The chunk index, width, vector length and path depth
are all bound, so a chunk cannot be relocated or the vector resized. v1
digests are unchanged.

### 2. In-band versioning

The worker adds `"pott_version": 2` to the hyper preimage. `hyper_hash` folds
it into `"version"`; v1 preimages have no such key and hash byte-for-byte as
before. The auditor reads the version from the preimage that
`training_commitment` binds, and recomputes every state hash under that
version.

### 3. The binding check

At commitment time the worker records the exact update preimage: quantized
values, per-coordinate salts, the L2-clip factor `s = min(1, C/‖Δ‖)` the
quantizer applied, the shard count, and both model layouts. It does this
**before** submission, and a recording failure aborts the round. Under audit
it opens `UPDATE_BINDING_COORDS = 16` coordinates drawn from the delayed audit
beacon (`derive_update_coordinates`, own domain). For each coordinate `c` it
reveals:

* the committed value and salt with a Merkle proof against the on-chain
  `update_root`;
* the matching chunk of `θ_0` (the trajectory's start state, which must be
  `model_root`) and of `θ_k` (the skeleton's last `state_after`).

The auditor takes the beacon, `update_root`, `vector_len`, quantization bits
and shard count from the chain (`update_binding_context`). It derives the
coordinate mapping from **its own** model (`TorchStepReexecutor.parameter_layouts`).
The update is flattened from `state_dict()` sorted by name, the PoTT state
from `named_parameters()`, and uniform shard windows are handled; buffers and
unmodelled layouts are "unbound". The auditor then requires:

```
|q_c · 2^-bits  −  s · (θ_k[c] − θ_0[c]) · 2^-scale_log2|  ≤  s · 2^-scale_log2 + 2^-bits
```

with `0 < s ≤ 1`, the exact beacon-selected coordinate set, and zero values on
padding coordinates. Any failure is `update_binding_mismatch` (FAIL). If the
verifier lacks the chain context or a model layout, or every sampled coordinate
is unbound, the result is `update_binding_unavailable` (soft, INCONCLUSIVE).

### 4. Mandatory openings for v2

For a v2 transcript, a missing `trajectory`, `training_beacon` or
`update_binding` is `malformed_reveal` (FAIL). The worker declared v2 when it
committed, before it could know whether it would be audited.

### 5. v1 cannot be used to dodge v2

The chain fingerprint (ADR 0044) covers the PoTT/auditor source. The verifier
therefore adds `pott_version: 2` to its chain-bound expected profile, and a v1
preimage (implicitly version 1) under a calibrated policy is
`execution_profile_mismatch` (FAIL). v1 remains auditable, with its soft
outcomes, only where no chain-bound profile applies.

## Security argument and limits

* An update unrelated to the run is detected per sampled coordinate. Forging
  a fraction `f` of the coordinates evades all 16 probes with probability
  `(1−f)^16`, and `f` must be large to materially change the aggregate. The
  per-coordinate tolerance is one quantization unit, so it does not bound a
  sub-unit bias spread over every coordinate. Robust aggregation (S6) remains
  the control for that.
* `s` is worker-reported. The check enforces `0 < s ≤ 1` and consistency, not
  `s = min(1, C/‖Δ‖)`. A worker can therefore submit a *scaled-down* copy of
  its genuine update, which only reduces its own contribution. Leave-one-out
  scoring (S5) prices that.
* Adapter-only (LoRA) vectors are outside the modelled layout (unbound). They
  are also outside the first calibrated profile, so they cannot reach the
  chain-bound path.
* Optimizer-state continuity (ADR 0042 residual) remains open.

## Disclosure

Per audited round the committee additionally sees 16 committed update
coordinates and up to `16 × 16` quantized values of each of `θ_0` and `θ_k`,
so up to 256 coordinates of the worker's unclipped delta, at a resolution of
`2^-scale_log2`. No training record is added. Operators should count this
alongside the ≤256 raw records T1 already discloses to the same committee
(docs/PRIVACY.md).

## Cost

The worker hashes about `|θ|/16` extra chunk leaves per state (negligible next
to quantization) and stores one update record per round. The auditor does 16
coordinate proofs and 32 chunk openings.

## Rollout

Deploy workers and verifiers together from one calibrated image. Rounds
committed before the upgrade are v1 and audit with soft outcomes, and only
without a chain-bound profile. No chain migration or reset is needed. Existing
calibration artifacts must be regenerated anyway, because the source digest
changed.

## Tests

* `fl/tests/test_update_binding.py`: every coordinate opens for several
  vector lengths; v1≠v2 and the length is bound; seven tamper shapes are
  rejected; coordinates are deterministic and distinct; sorted→registration
  mapping, buffers unbound, shard windows and padding, and unmodelled layouts
  unbound.
* `fl/tests/test_transcript_audit.py`: an honest v2 round and a clipped one
  PASS. Zero, doubled and shifted committed updates FAIL with exactly
  `update_binding_mismatch`, and with the check disabled the same forgeries
  PASS. Misreported clip scales, tampered state openings and a wrong
  coordinate set FAIL. A missing chain context abstains. A v2 reveal missing
  any v2 opening FAILs, and a v1 transcript under a chain-pinned v2 profile
  FAILs.
* `fl/tests/test_worker_update_binding.py`: the real `FLWorker` v2 path
  (clipped and unclipped) records exactly what it commits, and its own
  `_pott_audit_reveal` PASSes the auditor. A failed update record aborts
  before submission.
* `experiments/audit_campaign/test_campaign.py`: `final_update_mismatch`
  is now a regression. The campaign has no remaining expected-failure
  contracts.

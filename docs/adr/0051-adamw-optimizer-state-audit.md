# ADR 0051: Make AdamW optimizer state auditable

## Status

**Accepted (design), 2026-10-18.** The operator approved option E and the
review answers recorded at the end. Docs only: no code lands with this
ADR. It is the follow-up that ADR 0049 Recommendation 4 left open, and the
"tier 2" step of the GPU / LLM roadmap (tier 1 is GPU + LoRA with SGD
momentum, tier 3 is full LLM training).

The lossless optimizer-state encoding this ADR needs is **not** specified
here. It ships in ADR 0052 (PoTT v4: trainable-parameter state, frozen
parameter root, lossless optimizer section), together with the
`pott_version` 4 and `FL_PROTOCOL_VERSION` 7 → 8 bump, so that the network
upgrades its leaf format once. This ADR covers only what is specific to
AdamW on top of v4: the pinned configuration, the tolerance metric, the
envelope metric, and when AdamW joins `AUDITABLE_OPTIMIZERS`.

## Context

### What the audit checks today

PoTT v3 (ADR 0049) re-executes `m = 3` of a round's `k` steps. For each
audited step `i` it restores the revealed `(θ_{i-1}, o_{i-1})`, runs one
step, and compares the result with the committed `(θ_i, o_i)` under one
calibrated tolerance ε:

```
deviation = max(‖θ' − θ_i‖_∞, lr · ‖o' − o_i‖_∞)        # _combined_deviation
```

The `lr` weight is right for SGD momentum: a buffer error `d` moves the next
parameter step by at most `lr · d`, so the buffer is measured in parameter
units.

`AUDITABLE_OPTIMIZERS = {"SGD"}` (`runtime_profile.py:230`). Any other
optimizer with a non-empty successor state is `not_reexecutable`
(INCONCLUSIVE: no slash, no reward). PR #103 therefore moved the `lora`
profile from AdamW to SGD(momentum = 0.9).

### Why AdamW cannot simply be added to that set

AdamW keeps two buffers per parameter and a step counter `t`:

```
m_t = β1·m_{t-1} + (1−β1)·g_t                 # running mean of gradients
v_t = β2·v_{t-1} + (1−β2)·g_t²                # running mean of squared gradients
m̂ = m_t / (1−β1^t),   v̂ = v_t / (1−β2^t)      # bias correction
θ_t = θ_{t-1}·(1 − lr·wd) − lr · m̂ / (√v̂ + eps)
```

Three things break.

1. **The state hash erases `v`.** States are hashed through
   `int(round(x · 2^16))`. Gradients of an LLM are typically 1e-3 to 1e-6,
   so `v ≈ g²` is 1e-6 to 1e-12, far below one grid unit (1.5e-5). Most of
   `v` hashes, and is revealed, as 0. A worker can then pick any `v` inside
   the zero cell. A different `v` is not a small error: the update divides
   by `√v̂`, so shrinking `v` by 100× makes that coordinate's step 10× larger
   while the hash stays the same.
2. **The auditor cannot restore the worker's state.** Even honestly, the
   revealed `v` is the rounded one, so re-execution starts from the wrong
   denominator and the honest deviation explodes. This is why ADR 0049 kept
   AdamW soft.
3. **`lr · ‖Δv‖_∞` measures the wrong thing.** A `v` error of 1e-12 looks
   negligible in absolute terms but can double a step when `v` itself is
   1e-12. AdamW's sensitivity is *relative* in `v`, not absolute.

### Relationship to PR #103

PR #103 was right for tier 1 and stays: LoRA fine-tuning trains well with SGD
momentum, and SGD momentum is auditable today. This ADR does not reopen it
and does not change the `lora` profile. It adds AdamW as a second auditable
optimizer for full-model training (tier 3), where SGD momentum is not a
realistic substitute. Whether `lora` should later move back to AdamW is a
separate decision after this lands and is calibrated.

## Options

| | A: keep INCONCLUSIVE | B: raise global `scale_log2` | C: per-tensor scale | D: log-domain `v` | **E: lossless optimizer section** | F: server-side Adam |
|---|---|---|---|---|---|---|
| Idea | Status quo; AdamW never earns reward | One finer grid for all states (e.g. 2^-40) | Each tensor gets its own power-of-two scale, committed with it | Commit `round(log2 v · 2^16)`; `m` in units of `√v` | Hash optimizer state as exact IEEE-754 bit patterns; compare with an Adam-aware tolerance | Workers run plain SGD locally; Adam runs at the aggregator on the verified global model (ADR 0046) |
| Closes the free-cell gap | — | Only above the new grid; `v` spans 1e-20…1e-2 | Only near each tensor's max; small entries in a tensor still underflow | Yes | **Yes (no cell at all)** | Yes (no local state) |
| Restore error the auditor inherits | — | Smaller but non-zero | Non-zero, uneven | Relative 2^-17; enters re-execution as noise | **Zero: bit-exact restore** | n/a |
| Rust twin / determinism | — | int64 overflow risk for large θ | Scale choice must be deterministic | Needs `log2` on the worker; libm is not correctly rounded across hosts, so the encoding is host-dependent | `f32::to_bits`; trivial | none |
| Training semantics | Unchanged (no AdamW) | Unchanged | Unchanged | Unchanged | Unchanged | **Changed** (FedAdam-style, research item) |
| Verdict | Fail-safe but no full-LLM tier | Rejected | Rejected | Rejected (E is strictly better) | **Recommended** | Keep as research alternative |

Why D loses to E: log encoding still rounds, so the auditor restarts from a
`v` that differs from the worker's, and that difference has to be paid for in
ε. It also needs a transcendental function inside a consensus-relevant
encoding. E has neither problem, and the original reason for fixed-point
hashing does not apply to optimizer state (see "Why raw bits are safe here").

## Decision: option E

### 1. Encoding: lossless optimizer state (specified in ADR 0052)

ADR 0052 defines the v4 optimizer section. What this ADR relies on:

* Optimizer state is hashed and revealed losslessly: the existing
  flattening order (`flatten_optimizer_state`: parameter-position marker,
  then keys sorted, `exp_avg`, `exp_avg_sq`, `step`), each tensor carried
  with a dtype tag and its exact bit patterns (fp32 or bf16 as stored, no
  up-casting), `step` as an exact integer. The decoder asserts the dtype
  tag, so fp32 and bf16 patterns can never be confused. Parameters keep
  the fixed-point encoding.
* SGD momentum buffers use the same lossless section under v4, so there is
  one optimizer encoding path.
* Non-finite optimizer values are not encodable. A worker whose state went
  non-finite has a diverged run; the round is `not_reexecutable`
  (INCONCLUSIVE, no reward), never FAIL, because honest divergence is not
  fraud.

**Why raw bits are safe here.** `pott.py` hashes through fixed point because
"a float hash is neither reproducible across hardware nor comparable". That
concern is about comparing *hashes* across hosts, which the audit never does.
The hash only binds the worker's own preimage, which the auditor re-hashes
from the reveal (same bits in, same bytes out, on any host). Cross-host
comparison happens on *values*, under ε, in §3 below. Lossless encoding gives
up nothing and removes the free cell entirely. Revealed state travels as JSON
floats today; fp32 → Python float → JSON → fp32 is an exact round trip
(Python's `repr` is the shortest round-tripping form), and so is bf16.

### 2. Pinned optimizer configuration

The policy hyper preimage pins `β1, β2, eps, wd` and the `lr` schedule, plus
`amsgrad = False, maximize = False, capturable = False, foreach = False,
fused = False`. PyTorch's fused and foreach (multi-tensor) kernels round
differently from the single-tensor loop, and CUDA defaults to
`foreach=True`; allowing them would make the deviation depend on a
worker-side switch.

`build_runtime_profile` records only `bool / int / float / str`
param-group values, so the PyTorch default `foreach=None` / `fused=None`
would silently drop out of the fingerprint. Trainers must therefore
construct AdamW with `foreach=False, fused=False` **set explicitly**, and
profile validation rejects an AdamW group that lacks either key.

`eps` defaults to PyTorch's `1e-8`. It is already fingerprinted through
`optimizer_groups`, so it is a policy-level knob: raising it (say to 1e-6)
shields more small-`v` coordinates from `D_v` (§3), but it also changes
training (those coordinates take smaller steps), so it is changed per policy
only if calibration shows `D_v` cannot be bounded at 1e-8. `t` restarts at
0 every round: ADR 0049 A2 already clears optimizer state in `begin_round`,
and resetting local Adam state per round is standard in federated Adam.

### 3. Tolerance: measure optimizer error by its effect on the update

Let `d = √v̂ + eps` be the per-coordinate denominator. For audited step `i`,
with re-executed state `(m', v', t')` and committed `(m, v, t)`:

* `t' == t` exactly; otherwise `optimizer_state_mismatch`.
* `D_m = lr · max_j |m̂'_j − m̂_j| / d_j`
  (how far the next step moves because of the mean buffer).
* `D_v = lr · B(k) · max_j (exp(|ln d'_j − ln d_j|) − 1)`
  (the largest step change any later gradient in the round could see
  because of the denominator; `B` grows with `t`, so `B(k)` covers the
  rest of the round).
* `deviation = max(‖θ' − θ_i‖_∞, D_m, D_v)`, compared with the same policy ε.

`B(t)` is the honest AdamW step-size envelope. By Cauchy–Schwarz,

```
|m̂_t| / √v̂_t  ≤  B(t) = √(Σ_{j<t} a_j² / b_j) · √(1−β2^t) / (1−β1^t),
a_j = (1−β1)·β1^j,   b_j = (1−β2)·β2^j
```

for every possible gradient sequence. With β1 = 0.9, β2 = 0.999:
B(1) = 1.00, B(50) = 1.61, B(100) = 2.24, B(500) = 4.56 (limit 7.27).
`B` depends only on pinned hyperparameters and `t`, so every auditor
computes it identically.

Why these two terms are enough:

* A relative error in `d` never grows forward. Both `d` and `d'` receive the
  same honest additions to `v`, which only shrink their ratio, so
  `D_v` bounds the effect on every later step, not just the next one. This is
  what `lr · ‖Δv‖_∞` got wrong.
* An error in `m` decays by β1 per step while `d` decays by at most √β2, and
  β1 / √β2 < 1, so the next step is the worst one for `D_m` (up to
  bias-correction factors, which the implementation bounds exactly).

For SGD momentum the v4 metric reduces to the v3 one (`lr · ‖Δbuffer‖_∞`), so
there is still one ε per policy and no new on-chain field.

### 4. Envelope metric (record-only first)

Every honest AdamW step satisfies, per coordinate,

```
|θ_i − (1 − lr·wd)·θ_{i-1}|  ≤  lr · B(t_i)
```

and therefore the whole round satisfies
`|θ_k − (1 − lr·wd)^k·θ_0| ≤ lr · Σ_i B(t_i)` against the bound update
(ADR 0045) and verified global model (ADR 0046).

The first implementation **records** this as `adam_envelope_ratio` (the
largest observed left side divided by the right side, per revealed step and
for the round) in the audit evidence. It does not change the verdict. Once a
calibration campaign shows honest workers never exceed 1 beyond ε slack
(weight decay, gradient clipping and bias correction all interact with it),
a later policy version promotes it to a FAIL finding
(`adam_envelope_violation`). It occupies no wire format, so the promotion
needs no protocol bump.

Why it is worth having: it gives AdamW something SGD momentum does not have.
Once enforced, a forged `v` on an *unaudited* edge can still steer the
trajectory, but only inside the honest step-size envelope, so the
"unbounded displacement" in ADR 0049's residual risk becomes bounded for
AdamW. The envelope is loose (honest steps are usually ≈ lr), so it limits
the damage of a patient steering campaign rather than detecting one.

### 5. Versioning and rollout

* The format change (`pott_version = 4`, `FL_PROTOCOL_VERSION` 7 → 8,
  `docs/COMPAT.md`, regenerated golden vectors) belongs to ADR 0052. This
  ADR's implementation changes no leaf, reveal field or wire format.
* It changes auditor behaviour (the §3 metric, the §4 record), which are
  fingerprinted runtime sources, so every runtime fingerprint changes and
  policies are re-pinned: drain admission, publish, reopen, as for
  ADR 0048 / 0049.
* `AUDITABLE_OPTIMIZERS` gains `"AdamW"` only for v4-pinned policies.
  Under a v3 policy AdamW stays INCONCLUSIVE.
* On chain: none. The chain stores transcript roots only; `fl-pow` has no
  Rust state-hash implementation, so neither `spec_version` nor any SCALE
  layout changes.

## Consequences

* **Calibration.** AdamW needs its own stratum: the honest cross-host
  `max(‖Δθ‖, D_m, D_v)` distribution on the target GPU class, in
  deterministic mode (tier 1 machines, little extra cost). Expect `D_v` to
  dominate on coordinates where `v` is tiny and `eps` does not mask it; if it
  does, raising that policy's `eps` is the knob (§2), not a larger ε.
* **Disclosure.** For SGD the buffer is derivable from revealed `θ`s
  (ADR 0049). For AdamW, `v` is a decayed sum of squared gradients and is not
  derivable. Revealing it to the committee discloses per-coordinate gradient
  magnitudes for the audited steps. The committee already sees the batch
  records themselves under T1, which reveal strictly more, so the T1 bound
  (`MAX_AUDIT_RECORDS_PER_ROUND`) is unchanged. It has to be revisited for any
  future no-record-disclosure tier (T2/T3).
* **Size.** AdamW state is 2× the parameters. For LoRA-scale adapters this is
  megabytes. For a 7B full model it is ~56 GB in fp32 per revealed state,
  and re-executing a step needs all of it. That is a tier-3 data-availability
  problem (A5), not something this ADR solves. Tier 3 also cannot afford a
  full-state hash every step (all parameters change, unlike LoRA), so it is
  likely to need a different PoTT granularity, e.g. one state hash per K
  steps with K-step replay. That is a later ADR.
* **Residual risk.** Single-edge forgery on an unaudited edge is still caught
  only with probability ≈ m/k per round (ADR 0049). Its size becomes bounded
  once the §4 envelope is enforced.

## Review answers (operator, 2026-10-18)

1. Option E is accepted over D, and SGD momentum buffers move to the lossless
   section. The encoding ships in ADR 0052 with the v4 / protocol 8 bump,
   not as a separate upgrade.
2. The envelope check ships as a record-only metric first and becomes a
   FAIL condition only after calibration (§4).
3. AdamW `eps` stays at the PyTorch default `1e-8`; it is raised per policy
   only if calibration requires it (§2).

## Implementation order

1. ADR 0052 / PoTT v4 lands (separate thread).
2. Then, one PR for this ADR: the §3 metric in `transcript_audit.py` and the
   calibration harness, the §4 record, explicit `foreach` / `fused` in the
   AdamW builder and profile validation, `AUDITABLE_OPTIMIZERS` for v4.
3. AdamW calibration stratum on the tier-1 GPU machines.

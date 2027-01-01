# ADR 0048: Replay every honest branch of a near-tied max-pool window

## Status

Accepted. Off-chain auditor and calibration harness only. No runtime, SCALE,
gRPC or protocol change. `fl/flchain_fl/step_reexec.py` and
`fl/flchain_fl/transcript_audit.py` are fingerprinted runtime sources, so
every runtime fingerprint changes and fleet calibration must be rerun.

## Problem

The first two-host fleet calibration (Intel n2 / AVX-512 and AMD n2d / AVX2,
`mnist-cnn`, k=50, m=3, 2,400 re-executed steps) measured a maximum
cross-host deviation of 1.79e-7 on 2,399 steps and **2.348e-4** on one:
round 88, step 19. With the conventional ×8 margin that gives ε = 1.88e-3,
above the pre-committed 5e-4 ceiling and within 2× of the smallest genuine
single-step update (3.43e-3), so the campaign stopped at `fit`.

Replaying that step showed the cause. One window of the second max-pool
layer had its two largest inputs 1.3e-8 apart, below float32 resolution for
those values. AVX-512 and AVX2 kernels sum the convolution in different
orders, so the two hosts picked different winners. Max-pool routes the whole
gradient to the winner, so the parameters moved by a learning-rate-sized
amount. Forcing that one window's other position to win reproduces
2.348e-4 exactly. The other audited steps of the round have no window closer
than about 1e-5.

This is a discrete branch flip, not accumulated rounding. More calibration
rounds would find more of them (about one per 2,400 steps), deterministic
algorithms do not change cross-hardware summation order, and raising ε to
cover them would give up detecting single skipped steps.

## Decision

`TorchStepReexecutor.step_candidates` runs the step once and records ties
between distinct points in each non-overlapping max-pool window. The gap
from the winner must be within `TIE_TOLERANCE` (2^-17) times the largest
input magnitude, including the pre-activation for a pool behind a ReLU.
It then re-runs the step once per combination of tied winners. Each selected
position takes the original window maximum. Competing maxima move down one
representable value. At a zero gate they move to the negative normal value
closest to zero so the tie also breaks on hosts that flush subnormals.
This preserves the pooled value even at the largest finite input and
routes gradients to the selected position.
The auditor (check 4) and the calibration harness accept the closest candidate.

- **Security.** Every candidate is a genuine execution of the revealed step
  on the revealed batch, so a worker can at most choose among honest
  outcomes. A skipped or fabricated step matches none of them (the round-88
  replay: 1e-2 to 5e-2 against every candidate).
- **Same point, not same value.** Positions with equal values in *every*
  channel of the pool input are the same point of the computation (flat
  image background). They are computed identically everywhere and route
  the same gradient whichever wins, so they are not ties. Counting them
  would exceed the cap on every real image. Equality in the pooled channel
  alone is not enough, because distinct patches can round to the same value
  on one host and apart on another, so such positions are replayed.
- **Over the cap: abstain on what cannot be decided, and nothing else.**
  Beyond `MAX_TIE_WINDOWS` = 4 windows or `MAX_TIE_BRANCHES` = 16 branches
  the honest branch cannot be determined, so by invariant 5 the step cannot
  FAIL on it. A max-pool winner only decides where the gradient flows into
  the pool, so only parameters upstream of a tied pool depend on it (found
  with autograd, `TieOverflowError.routed`). The auditor still compares
  every other coordinate against ε: a mismatch there is a FAIL, and a match
  abstains. A worker cannot turn audits into abstentions by training a
  degenerate all-ties model without doing the step's work (for `mnist-cnn`
  about 97% of the parameters sit downstream of both pools).
- **Guided search past the cap.** The first portable-numerics probe hit an
  honest step with 5 tied windows / 256 branches (round 900004, step 11),
  twice in 240 audited steps. Up to `MAX_GUIDED_WINDOWS` = 16 windows the
  auditor now searches the branches using the worker's claimed state: one
  window at a time, it keeps a winner when the replay moves closer (L2) to
  the claim, capped at `MAX_GUIDED_RUNS` = 96 replays. Each window routes
  gradient into its own positions, so their effects are close to additive
  and the search is linear, not exponential. Every replay tried is a genuine
  execution, so a claim within ε of one passes; the claim only steers which
  honest branches are tried. A search miss falls back to the rule above
  (abstain on routed coordinates, FAIL only on branch-independent ones), so
  it can never turn into a FAIL. Caps count replays, not seconds, so every
  verifier reaches the same verdict.
- **Gate ties (ReLU feeding a pool).** The `cpu-v2` validation corpus failed
  one honest round (Intel → AMD, round 100246, step 46, deviation 1.97e-4
  against ε 1.23e-4) with all 16 winner branches replayed. A two-VM
  reproduction on the same CPU models pinned it down: one conv2
  pre-activation was +9.3e-8 on Intel and −7.5e-8 on AMD. On Intel it passed
  the ReLU and won a max-pool window whose other three inputs were ReLU
  zeros, routing the full gradient into conv2 channel 4; on AMD the window
  was all zeros and was skipped as gradient-free. The auditor now records an
  all-zero window behind a ReLU as a *gate tie* when one of its ReLU inputs
  is within tolerance of zero. Its branches are `GATE_KEEP` (as computed)
  and `gate_open(p)`, which makes `p` win and adds `x − x.detach()` (zero in
  value, the pre-activation's gradient) so the gradient passes that ReLU as
  on the other host. Gate ties share the winner-tie caps and guided search.
  For a pool behind a ReLU the tie tolerance now scales with the larger of
  the pool input and the pre-activation, so the host on the positive side
  records the same window as an ordinary winner tie. Every branch is still a
  genuine execution of the revealed step.
- **Standalone gate ties (ReLU with no pool after it).** The `cpu-v3`
  validation corpus failed one honest round (Intel → AMD, round 101109,
  step 25, deviation 2.88e-4 against ε 1.23e-4) with no max-pool tie in the
  step. A replay on both VMs showed one `classifier.2` pre-activation at
  +4.8e-8 on Intel and −1.0e-7 on AMD: the hidden unit was open on one host
  and closed on the other, which moved `classifier.1.weight` by a
  learning-rate-sized amount. The auditor now records every element of a
  ReLU input within `TIE_TOLERANCE` (of that input's largest magnitude) of
  zero, for ReLUs whose output no tileable max-pool takes, at layer
  `relu_layer(r)` with branches `GATE_KEEP` and `GATE_TOGGLE`. The toggle
  opens a closed element with `x − x.detach()` or drops an open one, so the
  forward value moves by at most the tolerance while the backward pass takes
  the other host's branch. These ties share the caps and guided search;
  past the cap the routed mask covers the parameters feeding the ReLU.
- **Cost.** One extra step per branch on the rare steps that have a
  near-tie; none otherwise. On 120 locally audited `mnist-cnn` steps the
  wider ReLU-scaled tolerance and gate ties raised the mean from 3.1 to 4.1
  replays per audited step, with no new overflows. Standalone gate ties
  added 8 ties over another 120 local steps (3.93 → 4.09 replays per step,
  same 5 overflows).

## Limits

- Gate ties (pooled and standalone) cover `nn.ReLU` modules only; an
  in-place or functional ReLU, or another kinked activation, is not seen.
  Pooled gate ties assume the ReLU module directly feeds the pool (as in
  `nn.Sequential`).
- Two different points whose values coincide in every channel are treated
  as the same point. That needs all channels to collide at once.
- With gradient clipping active, a branch flip changes the global norm and so
  slightly rescales branch-independent coordinates. That matters only over
  the cap, which honest steps essentially never reach.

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

`TorchStepReexecutor.step_candidates` runs the step once, recording every
max-pool window (non-overlapping kernels) with positions within
`TIE_RELATIVE_GAP` = 2^-20 (about 8 float32 ulps) of the winner that are
different points of the computation. It then re-runs the step once per combination of tied winners,
each forced by raising the chosen position just past the window maximum.
That changes forward values by no more than the tie gap. The auditor (check
4) and the calibration harness accept the closest candidate.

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
- **Cost.** One extra step per branch on the rare steps that have a
  near-tie; none otherwise.

## Limits

- ReLU inputs within a few ulps of zero can flip the same way. No such event
  appeared in the 2,400 observations: the smallest ReLU margins were about
  5e-6, and a ReLU flip moves one unit's contribution, not a whole window's.
  It is left to calibration evidence rather than enumerated.
- Two different points whose values coincide in every channel are treated
  as the same point. That needs all channels to collide at once.
- With gradient clipping active, a branch flip changes the global norm and so
  slightly rescales branch-independent coordinates. That matters only over
  the cap, which honest steps essentially never reach.

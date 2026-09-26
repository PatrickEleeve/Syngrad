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
max-pool window (non-overlapping kernels) whose runner-up is within
`TIE_RELATIVE_GAP` = 2^-20 (about 8 float32 ulps) of the winner but not
equal to it. It then re-runs the step once per combination of tied winners,
each forced by raising the chosen position just past the window maximum.
That changes forward values by no more than the tie gap. The auditor (check
4) and the calibration harness accept the closest candidate.

- **Security.** Every candidate is a genuine execution of the revealed step
  on the revealed batch, so a worker can at most choose among honest
  outcomes. A skipped or fabricated step matches none of them (the round-88
  replay: 1e-2 to 5e-2 against every candidate).
- **Exact equality is not a tie.** Positions whose values are bit-identical
  come from identical inputs (flat image background). They are computed
  identically everywhere and route the same gradient whichever wins.
  Counting them would exceed the cap on every real image.
- **The cap never abstains.** Beyond `MAX_TIE_WINDOWS` = 4 windows or
  `MAX_TIE_BRANCHES` = 16 branches, the step is judged against the primary
  execution alone, exactly as before. Otherwise a worker could train a
  degenerate model whose windows are all near-ties and turn every audit into
  an unslashable INCONCLUSIVE.
- **Cost.** One extra step per branch on the rare steps that have a
  near-tie; none otherwise.

## Limits

- ReLU inputs within a few ulps of zero can flip the same way. No such event
  appeared in the 2,400 observations: the smallest ReLU margins were about
  5e-6, and a ReLU flip moves one unit's contribution, not a whole window's.
  It is left to calibration evidence rather than enumerated.
- Two positions with different inputs that happen to round to the same value
  on the auditor are treated as equal. That residual is the same as before
  this change.

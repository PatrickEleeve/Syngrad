# ADR 0087: Bound admission and preserve audit collateral on retries

Status: accepted for runtime spec 53 / FL protocol 13.

## Invariant and threat model

Self-reported training steps cannot dilute audit coverage above the runtime
cap. Every scheduled audit has its own collateral K, including anomaly
re-audits of commitments whose initial selection released K. Infrastructure
failure is INCONCLUSIVE, never worker FAIL. Reward credit requires a full base
reward draw. One peer's unbounded coordinate must not control the clipped
leave-one-out direction.

An adversary can choose task minima, budgets, update magnitude and when to
spend free balance. Audit policy, beacon and verifier availability can fail
independently of the worker. None of these fixes proves full training or
provides an audit-envelope availability receipt.

## Decision

- Enforce MaxTrainSteps in admission and task creation, sharing the fl-pow
  runtime constant through task-registry Config. Reuse ExcessiveSteps and
  InvalidMinTrainSteps.
- Evaluate the existing committee-unavailable fixed-horizon timeout before
  beacon/policy prerequisites, but retain the guards against closing a live
  committee, provisional verdict or challenge. Release K and withhold the
  contribution without penalty even if either prerequisite is absent.
- Reserve the same task-derived K atomically with anomaly scheduling and
  selection queue insertion. Retain an existing live collateral reservation
  rather than reserving twice. Insufficient free balance returns the existing
  InsufficientCommitmentCollateral error with no partial writes. Queue failure
  rolls back the reservation. Ordinary final audit settlement releases or burns K.
- Keep aggregation fail-closed: a rejected anomaly request does not clear
  RoundAuditPending. Without final PASS evidence for every participant the
  round remains blocked and eventually aborts, without attributing unavailable
  evidence to worker fraud. This deliberately permits availability loss rather
  than allowing a worker to evade scrutiny by spending its free balance.
- Require task budgets to be multiples of the base contribution reward (the
  runtime's MaxRewardPerCommitment), reusing InsufficientRewardBudget. Before
  funding contribution credit, require escrow for a full base draw; legacy
  partial remainders remain escrowed for the existing completion/refund path.
- Clip every coordinate before summing peer terms and subtract the clipped
  own term. Alignment remains a heuristic, not Byzantine training proof.
- Round the reliability EMA upward on PASS and retain floor rounding on FAIL,
  making 10000 reachable. Correct the upper-median comment without changing
  its calculation.

## Rejected alternatives

Do not enlarge MaxTrainSteps using a creator-selected task minimum. Do not
slash workers for absent policy, entropy or off-chain availability. Do not
schedule an uncollateralized anomaly audit or advance aggregation when its
request fails. Do not credit a whole contribution against a partial reward
draw, and do not change payout ordering to hide that underfunding.

## Launch assumptions still open

Present-digest/no-quorum INCONCLUSIVE releases K without penalty. A worker
can commit a digest and withhold the envelope, invalidating the economic
deterrence premise. Open worker admission is unsafe until an availability
receipt with appropriate fault attribution exists; the first launch requires
permissioned worker admission (an operational gate, not enforced by these fixes).

Committee collusion and silent blocking remain open. Verifier admission must
be permissioned and operators independently controlled and monitored. The
challenge is a second committee vote, not a fraud proof: pools below 21 have
unchallengeable verdicts, and 21 is not sufficient when the challenger or
fingerprint constraints consume additional candidates. Provision the full
disjoint challenge capacity and do not claim cryptographic adjudication.
Within-tolerance trajectory drift, self-declared cost and lambda calibration
remain open as well. Three-worker shards still do not reach the MAD floor of five.

## Compatibility and verification

Runtime spec 53 is required for changed admission/settlement semantics. FL
protocol remains 13: no wire, receipt, signature or proof-domain changes.
No storage items/layouts, calls, errors or events are added or reordered.
Task-registry exposes one additional Config constant, MaxTrainSteps. Python
supports spec 53 only. Drain outstanding audit selections, audits, rounds and
contributions before upgrading; finish/refund legacy tasks with oversized
minima or fractional budgets, or explicitly reset a development chain. No
storage migration or new SCALE encoding is required. Upgrade daemons together;
regenerate runtime fingerprints and calibration evidence for the new runtime.

Rust regressions cover hard-cap bypass, timeout without prerequisites,
collateral insufficiency/rollback/idempotence/settlement, whole and legacy
partial funding, peer-spike sign control and reliability endpoints. Existing
Python interface/golden-vector tests cover unchanged encoding and the new
runtime support range. The collateral TLA model includes committee timeout
and a bounded anomaly re-audit; it is not a proof of the aggregation state machine.
Full command results are reported with the implementation handoff, not claimed
as production calibration, deployment or fleet acceptance.

TLC 2.19 (`/opt/tla/tla2tools-1.7.4.jar`, `collateral.cfg`) checked all ten
configured invariants: 132 states generated, 95 distinct, zero queued, depth 11;
no error found. Timeout abstracts expiry of the fixed request-time horizon;
anomaly re-audit is bounded to one re-lock before reward settlement. Free-balance
and queue-failure behavior is covered by Rust tests, not this abstraction.

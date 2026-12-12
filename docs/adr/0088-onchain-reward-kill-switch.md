# ADR 0088 — On-chain reward kill switch

Status: implemented candidate; not deployed or fleet-calibrated.
Candidate: runtime 54 / FL protocol 13 (unchanged).

## Invariant and threat model

No-reward operation was operator policy only. `ComputeSettlement::Enabled`
controls compute admission, not all rewards; a seed audit policy does not
disable rewards. An operator/configuration mistake or rushed spec could enable
rewards before B4 calibration, exposing unbacked or economically undeterred
payouts. No-reward mode must be enforced on chain, independently of clients.

## Decision

- Store `RewardsHalted` in compute-governance. Append `HaltRewards` on the
  Emergency track and `ResumeRewards` on the Recovery track, with nonzero
  incident/evidence and explicit state transitions; no Root/sudo toggle.
- Gate reward settlement (public and internal), maturation, claims,
  verified-commitment contribution creation and task escrow draws; also gate
  economics session attestation/settlement, delivery sealing/settlement and
  protocol-funded compute job admission. Commitments verified while halted
  record no reward contribution and draw no escrow; they are not backfilled.
- Reject reward-bearing task creation while halted. Zero-budget tasks bypass
  the minimum only while halted; normal admission rules apply when active.
- Preserve pre-halt contributions, pending/claimable balances and escrow
  rights for resumption after `ResumeRewards`. Pending epochs stay unsettled,
  so outstanding liabilities that block unbonding persist while halted.
  Bounded round pruning removes alignment for task/epochs without recorded
  reward contributions; the reward liability index protects pre-halt scores.
- Leave slashing/burns, creator escrow refunds, bond returns, collateral
  release/forfeiture, audit/protocol progression, grants/team/budget/funding
  and customer-funded compute available. Existing compute contracts retain
  settlement rights; this switch gates protocol-funded job admission, not
  their existing contractual payments.
- Upgrades from <54 run a storage-version-1 migration that halts rewards.
  Fresh genesis uses its configured value (default false for dev/local);
  the production patch and public-testnet candidate explicitly set true.
  The production checker requires exact true in patch and raw specs. Python
  accepts spec 54 only and fails closed when querying the switch.
- The production patch has no governance members or adopted policies.
  Lifting the halt therefore needs a governed genesis/upgrade before a
  Recovery-track resume; an operator flag cannot activate it. B4 calibration
  and matching verifiers remain separate prerequisites, not proven by resume.

## Rejected alternatives

- Reuse `ComputeSettlement::Enabled`: it misses FL rewards and economics.
- Python/environment flag: bypassable by another client or operator mistake.
- Root/sudo toggle: bypasses the governance tracks and evidence requirements.
- Zero payouts instead of refusing: could consume preserved reward rights.
- `EmergencyPause` overlay: its maximum duration cannot enforce an indefinite
  no-reward candidate independently of broader emergency restrictions.

# ADR 0065: Explicit compute governance and fresh-genesis fixed supply

Status: implemented in the unreleased runtime 51 / FL envelope 12 bundle; no
production activation, issuance, migration, deployment or publication.

## Invariant and threat model

Compute budgets spend existing CMP. A supply promise cannot be enforced by an
unused accounting helper or an end-of-block issuance delta: burning and minting
within the same block can hide gross issuance. Root/Sudo, unchecked dispatch,
legacy balance repairs and runtime replacement must be considered explicitly.
Governance must not become an arbitrary Root proxy or rewrite accepted customer
terms. A compromised sponsor, conflicted beneficiary or repeated emergency vote
must not bypass multiparty approval, delay or bounded authority.

## Decision

Append ComputeGovernance at pallet index 18. Existing indices 0–17 remain intact.
Genesis council/safety membership and adopted track policies default empty. Valid
activation requires bounded unique members, protected-account exclusion, coherent
policies and enough participants for separate proposing, approval and execution.
The active-authority latch is one-way; corrupt or partially migrated activation
storage fails closed rather than restoring legacy Sudo authority. No balance-
weighted voting or production token-governance constitution is invented.

A proposal binds its typed action, evidence, related-party recusals, electorate,
threshold, delay, lifetime and emergency ceiling. Proposers cannot approve;
approvals cannot repeat; beneficiaries/known conflicts cannot participate. A
distinct nonconflicted keeper executes only after the final approval's delay.
Actions cannot be changed; cancellation is limited to pending proposals and
any keeper may expire outstanding proposals. Every track has its own bounded
active capacity so ordinary traffic cannot starve the safety committee. Failed
execution rolls back both downstream effects and proposal/counter changes.

The runtime executor maps only exact typed compute actions. Ordinary key 1
changes new-order baseline admission, not locked contract terms. Treasury actions
retain funded economics limits and milestone evidence. Emergency pause is an
independent new-work overlay; resume never enables baseline admission or clears
another pause. Fast-track incidents share a fixed ceiling and cannot repeatedly
reset the first window. Explicit higher-threshold, delayed Recovery approval is
required to extend/rearm it. Existing finalization, claims, refunds and approved
exits remain available.

UpgradeReview execution requires the approved BLAKE2-256 code hash and a bounded
preimage at final execution. The adapter uses checked System::set_code, not
set_code_without_checks; there is no arbitrary RuntimeCall or stored free blob.
A mere SupplyReview does not adopt a cap. AdoptSupplyFreeze separately binds the
policy hash, cap, approved current-issuance ceiling, audited gross historical
minted baseline and audit/migration/rollback evidence to the higher supply track.

The adopted supply regime is deliberately conservative: **no further minting**,
even when the approved cap exceeds the baseline. The implementation is a guard
for the audited runtime composition, not an interceptor inside every Currency or
fungible trait. Current funded transfer/reserve/slash/fee/reward paths are kept.
After adoption, known forced-balance/issuance, raw-storage and raw-code mutation
paths are rejected before an external caller can gain Root through Sudo. All
Sudo and raw System upgrade routes are already blocked whenever governance
activates, including sudo_as voter impersonation and previously authorized code.
Inspection of the currently composed nested dispatcher is bounded; adding any
new arbitrary-call wrapper requires a fresh bypass audit.

Supply adoption requires fresh governed genesis. After validated governance
storage is initialized, its genesis callback scans raw System account keys and
fully decoded values, checks current Balances logic and references, and reconciles
checked free-plus-reserved totals with issuance. Only then is
`ComputeSupply/FreshGovernedGenesisV1` written. This is provenance, not supply
adoption or minting. The `FixedSupplyAdoptionV1` record is immutable after an
approved adoption. Both records use a protected raw namespace, not another pallet
index. System raw-storage writes/deletes and overlapping prefix deletion cannot
forge or clear that namespace, even while legacy Sudo is otherwise enabled.

An actual issuance value at or below the approved ceiling allows benign fee burns
during voting and the delay. The ceiling must not exceed audited genesis
issuance, and the explicitly audited gross baseline must cover genesis and fit
the cap. Burns do not alter that baseline or reopen minting. Existing or
undecodable adoption records fail closed; no dispatchable resets either record.
Empty-governance genesis and upgraded legacy networks receive no provenance, so
later supply adoption fails. A legacy migration needs a separate bounded,
audited implementation; it cannot treat present balances as historical issuance.

## Rejected alternatives and remaining authority

Rejected: a universal mint cap claimed from one helper, burn/mint net accounting,
Root dispatch of arbitrary calls, retrospective term changes, mutable electorates,
implicit candidate issuance, stale balance imports and repeated fast emergency
clock resets. The 1B CMP allocation and 7/30-day, 3-of-5 and 72-hour examples remain
unapproved candidates; empty default track policies activate none of them.

Hashes and account addresses do not prove an independent audit or hidden common
control. Historical Root could have rewritten old state, so public review must
verify actual genesis and runtime history rather than treating a marker as proof
against all past authority. An approved runtime replacement can remove these
rules. This boundary is explicit; the cap is not mathematically immutable against
all future code upgrades. See COMPUTE_SUPPLY_GOVERNANCE.md for the audited surface.

## Compatibility, migration and verification

This is additive within the same unreleased spec51/FL12 source boundary; no second
version increase or deployed upgrade is performed. New proposal/action SCALE,
call indices 0–5, genesis fields and governance payload domain are public
interfaces. Keep them stable once released. New governance storage includes
adopted policies/activation, immutable proposals, global/per-track live counters,
pause/incident ceilings and approval records. Default-empty initialization does
not migrate legacy balances or authorize supply adoption. Live-network rollout
requires explicit migration/reset and existing rights review; this change does
not supply a legacy adoption path.

Validation covers proposal separation, locked snapshots, conflicts, expiry,
per-track capacity, failed execution rollback, finite pause/recovery, exact
upgrade preimages, concrete supply action binding, fresh-genesis account audits,
legacy adoption rejection, namespace and nested-dispatch filters, benign burns,
immutable/corrupt records and governance-active Sudo rejection. Worktree-wide
Rust tests, formatting and strict clippy results are reported separately; they
are not production rollout, independent audit or fleet acceptance evidence.

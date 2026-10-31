# Funded compute economics

This new pallet is a controlled-network budgeting component, not production issuance approval. It never calls issue/deposit_creating. Pool transfers use native CMP and fail atomically on insufficient funds. Policy `()` disables spending. `CandidatePolicy` and the 1B CMP constant are review helpers only; the runtime must explicitly approve any production adoption and inherited balances. No genesis supply is automatically created.

Pool IDs 0–5 segregate delivery, treasury, team, consensus reserve, research and onboarding principal; 6–7 segregate earned validator fees and protocol revenue. The latter are exempt from genesis lifetime principal limits but require independently configured annual budgets. Income cannot replenish principal counters. Budget approvals are immutable; grants reserve approved-unpaid budget, remain immutable, enforce annual related-project aggregate 10% caps and execute after GrantDelay. Their budget belongs to the approval year permanently: a grant or session maturing/claimed in a later year debits that original year, with no automatic expiry or carry-forward of unused annual allowance. TotalCommitted tracks all outstanding years together, so new-year approvals cannot reuse backing or lifetime principal already promised to older awards. Every grant stores a nonzero milestone acceptance evidence hash. Governance is responsible for conflict recusal, verifying milestones and recognizing related projects; addresses alone cannot prove these. There is no cross-pool reset or team grant bypass.

Team allocations are immutable, require actual free backing above the operational existential-deposit seed, and sum to at most team principal. Claims transfer from the team account after a 12-month cliff, followed by 36 months linear vesting with exact integer floors. Block height measures months from genesis using BlocksPerYear; this is not a wall-clock oracle.

Delivery incentives require a governance-sealed, complete set for a **closed
fiscal year** (`period < current_year`, where years use BlocksPerYear from
genesis). `seal_delivery_period(period, jobs, budget, evidence)` may execute once
per year. Its evidence attests the source, period membership, completeness and
closure of the eligible set; the pallet does not claim it can independently
discover all commercially eligible jobs or hidden common control. This trusted
review boundary is explicit. The runtime DeliveryEligibility reader supplies
final fees, quality and every role's requested amount, never keeper metadata.
The aggregate job cap is Eta × quality × final eligible net protocol fee; test/
protocol-funded jobs, refundable/rebated funds, gas, provider/audit income and
risk amounts must be excluded by settlement.

The exact budget is committed in the governance ballot. Sealing checks annual
budget, lifetime principal and actual pool backing for all years' outstanding
obligations, then freezes one common exact proportional ratio and every role's
allocation. No additional jobs or budget changes can be appended to that sealed
year. Rounding dust stays in the pool. Zero budget, insufficient funding, missing
eligibility or **any originally positive role rounding to zero** rejects the
entire seal atomically; no job is bound or marked paid, so lawful retries after
funding remain possible. Each job is globally bound to one sealed period and
cannot draw a second cap in another year.

Signed `settle_delivery` accepts only job IDs and transfers their already sealed
amounts. Keepers may split or reorder claims without changing anyone's amount;
new deposits cannot alter a sealed ratio. No arbitrary Rust `pay_delivery` or
`pay_delivery_batch` shortcut remains. An unsealed or zero-payment job cannot be
consumed through the public claim path. The default eligibility reader denies
all rewards; the runtime must supply reviewed irreversible settlement evidence.


Trusted record_completed_session records a bounded immutable retiring authority snapshot from runtime SessionManager::end_session. Signed settle_session pays only a previously accepted award: SessionServiceOrigin must attest a nonzero service-evidence hash, runtime CompletedSessions must confirm completed-session membership, every recipient must be unique and a member, and the award reserves actual funded annual budget and matures after GrantDelay. This verifies completed authority membership; privileged reviewers remain responsible for actual service/performance evaluation. Trusted pay_session additionally supports direct runtime service integration. Its replay record spans reserve and validator-fee sources. There is no signed performance-report payment entry point. CandidateFeeHandler implements optional 60/40 gas routing from existing negative imbalances and never creates subsidy eligibility. Runtime transaction-payment may use an adapter appropriate to its configured fungible/Currency charge interface; production must explicitly adopt the split.

IssuanceLedger is a checked reusable accounting primitive: burns never restore mint headroom. It is not a global enforcement claim. balances privileged adjustments, existing rewards, migration and genesis paths must all be audited and routed through a persistent guard before a chain-wide LifetimeMinted guarantee is possible.

Not implemented here: public governance proposal/voting and conflict identities, 7/30-day upgrade tracks, deployment of an independent emergency council (the configurable SafetyOrigin and bounded new-grant pause are implemented), anti-voting restrictions on pool accounts, milestone evidence verification, bootstrapping named-list 200k allocation workflow, automatic network service performance oracle, cross-asset settlement, or production supply adoption. This pallet uses fixed conservative provisional weights; benchmark before deployment. The added commitment-accounting schema requires the migration/reset rules below for existing unpublished state.

Pause stops new grants, new team allocations and new session awards. It automatically expires after MaxPauseBlocks and cannot be extended while active. Previously approved grant/session execution, vested claims and delivery settlement remain available. This limited economics pause cannot affect customer escrow. Both fee adapters require seeded destination accounts; fungible credit dust that cannot create a destination account follows normal currency credit-drop burning. Sealed delivery budgets require full free backing above the preserved existential-deposit seed and all outstanding commitments; leave an operational ED seed to permit spending all approved principal.

Runtime end_session must use record_session_snapshot_or_failure rather than ignoring a recording Result. It never panics: rejected snapshots store a bounded diagnostic code and emit SessionSnapshotFailed. A failure permanently excludes that session from further service attestation or payout; existing valid snapshots cannot be silently overwritten. Failure code 1 denotes duplicate/conflict, 2 empty membership, 3 excessive membership, 4 repeated authority, 5 another rejection. This does not halt consensus or retroactively reverse already settled service.


## Existing-state transition

New genesis initializes CommitmentLedgerVersion=1 with no unpaid obligations.
An existing network upgrading from the earlier pallet has no marker: new budget/
grant/session/seal approvals and payouts fail closed until audited reconciliation.
No missing total is silently interpreted as zero. `reconcile_commitments(evidence)`
is a one-time governance action that scans the entire raw Committed prefix, with
at most MaxRecipients entries. It validates canonical keys, complete u128 values,
yearly approved/paid/committed limits, aggregate principal and actual backing,
then atomically initializes TotalCommitted for every pool and marks readiness.
A truncated, corrupt, underfunded or larger history cannot be marked complete;
it needs a separately reviewed migration or controlled testnet reset. Governance
evidence must also reconcile these old annual counters with the retained award
records; this helper does not reconstruct deleted/corrupt historical promises.

Existing Grant and SessionAwards layouts and their approved years are retained;
a valid old award becomes claimable after reconciliation, even if its maturity
crossed a year. Old DeliveryPaid records remain paid and cannot enter new seals.
New period/allocation/total/version storage is additive; old calls and event/error
indices are preserved, with seal/reconciliation calls and events appended. The
old WrongYear error index remains reserved although maturity no longer uses it.
No existing network is automatically reset, funded or adopted by this change.

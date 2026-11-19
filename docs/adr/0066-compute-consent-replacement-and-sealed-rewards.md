# ADR 0066: explicit liability consent and recoverable compute obligations

Status: development implementation; production economics remain disabled.

## Invariants and threat model

A provider must not lock another account's collateral merely because that account
registered a verifier or arbitrator role. An accepted cancellation must prevent
a later process from starting compute. Upload authorization must leave a durable
cleanup obligation even when delivery of the result fails. Replacing a drained
logical task must preserve its former chain contract and signed receipt history.
Approved funded rewards must remain payable after a year boundary, and a public
keeper must not change reward shares by choosing a convenient settlement batch.

PR #133 review identified violations of these invariants in its initial
`08a3ae9` revision. The adversary can act as customer/provider or reward keeper,
choose long deadlines, split requests, and race cancellation, uploads or recovery.
Infrastructure failures remain inconclusive, never evidence of worker fraud.

## Decisions

- Require the designated verifier and arbitrator to sign separate on-chain
  approvals of the immutable job/unit/role/quote and snapshotted liability amount.
  Provider acceptance atomically consumes both approvals and locks liabilities;
  registration is not consent. Allow withdrawal before acceptance and bound the
  full contract horizon, without gating existing financial exits.
- Persist cancellation intent and synchronize it with launch. Container creation
  and execution are separate operations: after cancellation a late create may
  leave a stopped container, but cannot authorize a later start. Unconfirmed
  termination retains resource claims for continued supervision/recovery.
- Persist one immutable v1 output plan per execution before issuing a PUT grant.
  Discover uploaded-but-unreported and late-arriving objects from this plan;
  close only the relevant obligations after finalized related rights terminate.
  Other obligations, retention deadlines and safety grace continue to apply.
- Preserve generation-1 API IDs. Derive subsequent chain unit IDs from tenant,
  public job, logical unit and generation; journal their immutable mapping.
  Keep historical receipts and queries bound to their own reservations. Scope
  service write intents and workflow state by reservation rather than reusing an
  old generation's receipt, terminal phase or ambiguous transaction outcome.
- Charge grants and session awards to their approval-year budgets even when they
  mature later. Reserve aggregate outstanding commitments against actual funding
  and principal limits across all years. Legacy commitment totals require an
  explicit bounded reconciliation before spending or new commitments.
- Seal one complete, bounded eligibility set for a closed fiscal year through
  delayed typed governance. The ballot commits to the allocation budget; sealing
  fixes each job/role amount and reserves its funding. Public settlement pays
  those stored amounts, independent of batching/order. Zero funding/allocation
  cannot consume a job's one-time eligibility. Completeness of the closed-year
  set is an explicit governance/evidence attestation, not a cryptographic proof
  of commercial demand or an automatic on-chain enumeration.
- Add bounded Treasury actions for commercial attestation, team allocation,
  session attestation, period sealing and commitment reconciliation. Bind objects,
  evidence and amounts, check conflicts, and preserve the ban on generic Sudo.

## Rejected shortcuts

A deadline cap alone does not authorize third-party collateral. A check before
`run()` alone does not close the launch race. Deleting old chain units would erase
settlement and replay history. Ignoring missing finality or clearing all artifact
obligations would destroy evidence. Removing the year check without aggregate
commitment accounting would permit overcommitment. Root-only arbitrary batches
would not establish fixed proportional rewards for public keepers. A TLS socket
error alone is not proof of an authorization rejection.

## Compatibility and acceptance

This corrects the same unreleased spec51/FL12 source bundle relative to main's
spec50/FL11. Existing native contract/receipt encodings and call indices remain;
new calls, action variants, storage and local journal migrations are additive.
An earlier development checkout carrying spec51 is not thereby a compatible
live upgrade. See COMPAT for legacy commitment reconciliation and ambiguous
local-journal rejection; otherwise use a deliberately controlled testnet reset.
No production reset, issuance, governance adoption or migration is performed.

Regression evidence must include unauthorized collateral locking, cancel-before-
launch, orphan/late PUT cleanup, replacement history, cross-year awards, keeper
batch order and governance-activated business calls. The dev-chain replacement
driver additionally checks actual finalized refund-to-available escrow, a new
generation on another identified provider, one payment and artifact closure.
Its two providers share one physical host; retention time advancement is labelled
separately from actual chain time. CI preserves bounded rank exit/log diagnostics
instead of treating a timeout or missing evidence as success.

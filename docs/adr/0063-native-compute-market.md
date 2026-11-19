# ADR 0063: Native compute market with isolated obligations

Status: implemented for controlled development; production adoption disabled.
Source: user-supplied FLChain Compute Blockchain Incentives Design v0.1,
2026-10-31. See COMPUTE_DESIGN_COVERAGE.md for section-by-section evidence.

## Invariants and threat model

Keep the existing FL commit/mask/opening/propose/attest/settle loop, storage and
call indices. Append ComputeSettlement and ComputeEconomics after Aggregation.
Runtime spec51 and FL envelope12 coordinate this source release; compute receipt
v1 has separate domains. Existing payload/threshold/audit subprotocol versions
are unchanged. Python runtime compatibility is exactly51.

General computation is not a proof-of-work consensus algorithm. Aura/GRANDPA
and DPoS remain consensus. Customer escrow, performance collateral, challenge
deposits, protocol revenue and funded budget pools have separate accounts.
No implicit production issuance, 1B adoption, subsidy rate or gas split occurs.

Each job preserves D=A+L+P+C+W+F with real currency transfers and atomic rollback.
Only authenticated, immutable, quote-bound receipts consume a reservation.
Fixed-price work is billed once; separately quoted evidenced audits can be paid
when main computation fails. Cancellation stops new work and drains obligations.
Permissionless advancement and direct beneficiary claims survive coordinator loss.

Threats include replay, conflicting outputs, forged hardware/identity claims,
overbooking, stale coordinators, underfunded escrow, evidence deletion, false
validation, self-dealing and misclassified inconclusive computation. Distinct
coordinator epochs, attempts and reservation generations fence distinct scopes.
Finality and wall-clock/height windows are not interchangeable. All definitive
acceptance depends on the specified validator, not merely a content hash.

## Decision

Use PostgreSQL transactions and uniqueness for durable control; SQLite remains a
local test adapter. Inventory/gang leases require fresh measured capabilities and
trusted admission evidence. The first executable backend is pinned OCI on an
admitted trusted provider; no privileged workload/network/host-secret inheritance.
An independently supervised lease reaper is required for executor process death.
It has a finite polling/removal overshoot; no claim of instantly stopping WAN
processes or globally pooling GPU memory.

V0 acceptance and commercial eligibility are explicit trust boundaries. Roles
self-enroll, provider signing keys prove ownership, and accounts cannot squat
others' roles. Commercial eligibility requires actual terminal paid protocol
revenue and non-test/non-protocol-funded provenance, reviewed with evidence.
Governance review cannot mechanically identify hidden affiliations or rebates.
Budget policy and eta default to zero; no customer escrow is an incentive source.

## Compatibility and adoption

New pallet storage has no predecessor. There is no destructive migration of old
FL balances or obligations. Append indices16/17; keep old call indices. Freeze
new admission, drain affected FL responsibilities and verify before/after balances
before any upgrade. Existing FL daemons must upgrade together for spec51/FL12.
The source fingerprint inventory changes require fresh production calibration.
This change does not reset a network, alter existing private keys, publish an
environment, deploy a chain or authorize token issuance.

Only the explicit development chain enables compute genesis. Production JSON/raw
checks reject enabled compute pending separate approval. Candidate constants and
provisional dispatch weights are not production economics or capacity benchmarks.
The optional 60/40 fee adapter is implemented but not enabled in runtime.

Rejected: treating old FL rewards as a generic wallet, granting production access
to arbitrary code, using JSON serialization as cross-language signing bytes,
claiming real multi-host independence from local processes, and minting subsidies
based on self-reported FLOPs/uptime/turnover.

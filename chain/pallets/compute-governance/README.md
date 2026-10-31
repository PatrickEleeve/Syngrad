# Compute governance

This pallet supplies bounded identified-member governance without token voting.
Genesis council_members, safety_members and track_policies are empty by default:
no candidate electorate, threshold, delay, production issuance or upgrade is
implicitly adopted. The runtime can use `AdoptedPolicy<Runtime>` to read explicit
genesis policies. `governance_authority_active()` is a genesis activation latch;
once adopted it never falls back to legacy privileged authority merely because
membership/policy storage later changes. An adopted runtime must block sudo and
other bypass wrappers rather than allowing key impersonation of council members.

Genesis validates at most six distinct tracks, threshold >=2, positive ordinary
and major delays, lifetime greater than delay, stricter major/recovery threshold
and delay, enough members for a proposer/approvers/distinct executor, unique
members and exclusion of protected budget accounts. Nonempty membership without
policies is rejected. Public, incentive, unvested team, risk/bond and other
protected sovereign accounts must be supplied by runtime ProtectedAccounts.
Membership has no signed update path; future constitutional changes require an
explicit reviewed migration. This is not unspecified production token governance.

Every proposal stores immutable action, evidence hash, related-party recusals,
electorate, threshold, delay, lifetime, pause ceiling and payload hash. The sponsor
cannot approve; beneficiaries/known related parties/disclosed conflicts cannot
participate. Hidden common control is not mechanically detectable. Approvals are
unique and the final approval starts the timelock. The executor is any distinct,
nonconflicted signed keeper, excluded from sponsor and approving members; it has
no discretion to change the approved payload. Pending sponsors may cancel;
any keeper can expire pending/approved proposals. Execution/cancellation/expiry
are permanent and proposal IDs cannot be reused. Active proposals are capped separately for each track, so ordinary proposal traffic cannot starve the independent emergency track. Members,
conflicts and upgrade arguments are bounded. Historical records are retained for
audit; ongoing chain storage costs still require operational monitoring.

Only typed actions exist: new-order parameters, budget/grant approval, admission
pause/resume, delayed recovery, upgrade code-hash review, supply review and exact
one-time fixed-supply adoption. GovernanceActions is a runtime-installed adapter,
not a RuntimeCall proxy. Runtime adapters must whitelist parameter keys and exact
pallet entrypoints, retain existing contract terms and enforce economics budgets.
No escrow transfer, arbitrary call, arbitrary mint or raw-storage action exists.
The default adapter denies every action. Failed adapters roll back internal
markers and downstream storage atomically, retaining the approved proposal.

Emergency pauses are admission-only overlays. Fast safety proposals cannot reset
the initial pause window, even by changing incident IDs; Resume clears only this
overlay, never baseline admission or another security pause. After the first
window expires, new fast pauses deliberately fail until the higher-threshold,
long-delay Recovery track explicitly extends/rearms the existing incident. Such
extensions remain bounded by the snapshotted maximum and are separately evidenced.
The runtime must consult the overlay only on new/high-risk ingress: finalize,
claim, refund and already-approved exits stay available.

UpgradeReview execution requires `execute_with_preimage`, bounded by
MaxUpgradeBytes, with exact BLAKE2-256 code hash and the same approval/timelock/role
checks. Bare execute cannot install code. The runtime's execute_upgrade adapter
must use checked System::set_code, never set_code_without_checks. Bytes are not
stored as free unbounded preimages. An approved runtime replacement still has the
theoretical power to change supply/security rules; code-hash review does not make
a cap invariant against malicious approved runtime code.

SupplyReview only records approval evidence. AdoptSupplyFreeze is distinct and
binds policy hash, cap, expected current issuance, audited historical gross minted
baseline and audit/migration/rollback hashes. Its runtime adapter must call only
the one-time supply guard with these exact fields. This pallet neither invents a
historical baseline nor mints balances. Burns must not restore lifetime headroom.

Candidate 7/30-day delays, 3-of-5 emergency approval and 72-hour pause are not
hardcoded adoption. Block heights are not wall-clock guarantees. Configure policy
and benchmark weights before deployment. MaxUpgradeBytes must fit actual runtime
block/extrinsic length and execution-weight limits. This is new storage; runtime
integration requires an appended pallet index and compatibility/reset/migration
notes. Existing pallet indices and stored proposals must never be reinterpreted.

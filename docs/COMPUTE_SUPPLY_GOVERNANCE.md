# Supply adoption, dispatch enforcement and upgrade authority

The design's 1,000,000,000 CMP supply and 45/20/15/10/5/5 allocation remain
**unapproved candidates**. This change neither issues that amount nor allocates
balances. The production genesis patch does not enable a supply policy.
`ComputeEconomics` spends funded balances; its budget accounting does not enforce
a global issuance cap by itself.

The project owner's confirmed goal is an eventual FLChain token for both project
fundraising and compute-provider incentives. The
[compute market validation plan](COMPUTE_MARKET_VALIDATION_PLAN.md) requires
separate evidence for demand, sustainable provider economics and token utility
before reviewing fundraising scale or allocations. Confirming these goals does
not approve the candidate supply, allocations, issuance or production activation.
Fundraising proceeds, customer revenue, provider payments, subsidies and treasury
costs must remain distinct; test CMP settlement does not establish cash revenue.

## Adopted regime

The conservative first regime is a **fixed supply after adoption**: it permits
no subsequent minting through the audited externally reachable runtime paths,
even if the approved cap exceeds the audited historical issuance baseline.
Burns never reopen a mint path. Ordinary funded transfers, customer escrow,
claims/refunds, reserves, fee payments and existing FL reward-pot transfers keep
their existing behavior.

Adoption is one-time and mints nothing. It is supported only on a fresh genesis
where adopted governance authority activates immediately, so Sudo was never
available on that network. The genesis callback checks every System account's
Balances new-logic flag, canonical storage keys, complete value decoding, and
provider/consumer references, then reconciles checked free-plus-reserved totals
against total issuance before stamping `ComputeSupply/FreshGovernedGenesisV1`. The marker does
not approve a cap or activate the supply freeze. Empty-governance genesis and
upgraded legacy chains receive no marker; later adoption fails closed. A legacy
network requires a separately reviewed bounded migration protocol, which this
change does not implement.

The typed governance action must bind
these exact values before the higher-threshold supply vote and major delay:

- An approved policy hash and raw-u128 cap; CMP uses 12 decimal places.
- An approved current-issuance snapshot ceiling. Execution accepts actual
  issuance at or below that ceiling, allowing ordinary fee burns during voting
  and the timelock. An increase above the approved ceiling rejects adoption.
- The audited gross historical minted baseline, at least the approved snapshot ceiling and
  at most the cap. This is an explicit audit assertion, not inferred history.
- Nonzero audit, migration and rollback commitment hashes.

The approved snapshot must also be at most the verified genesis issuance, and
the audited gross baseline must be at least that genesis issuance.

The runtime executor calls `compute_supply::adopt` only after that specific
approved action's delay. There is no public supply-adoption, reset-counter or
mint dispatchable in the helper. A generic policy review alone is not adoption.
Failed checks write no policy or balances. The record is immutable after the
first successful adoption and includes both the approved ceiling and actual
issuance at its activation block.

With both supply and governance authority disabled, ordinary legacy dispatch
behavior remains. The newly introduced `ComputeSupply` raw-storage namespace is
always protected: `set_storage`, `kill_storage`, and overlapping `kill_prefix`
calls cannot forge genesis evidence, install a policy, or clear either record,
even through pre-adoption Sudo. Nested inspection is bounded to eight. Once validated governance membership and adopted track
policies latch governance authority active, **all Sudo calls are disabled**,
including `sudo_as` impersonation of voters, before any supply-adoption vote.
All raw System code authorization/application/replacement paths are blocked at
that point too, including code authorized before governance activation.
The latch cannot be cleared by signed calls or by emptying membership. After
supply adoption,
`frame_system::Config::BaseCallFilter` uses
`compute_supply::FixedSupplyFilter`. The stable storage key is
`twox128("ComputeSupply") ++ twox128("FixedSupplyAdoptionV1")`. Missing storage
means disabled; an existing undecodable or unknown-version record keeps the
privileged-call filter active and fails policy/invariant inspection. Migrations
must preserve both provenance and adoption records and its gross baseline; there is no supported reset.

## Audited issuance and bypass surface

| Surface | Current behavior and adopted enforcement |
| --- | --- |
| Balances genesis endowments | Issuance exists before adoption. Audit it and any pre-adoption mint/burn history; do not pretend a current-balance snapshot reconstructs gross historical issuance. |
| `Balances.force_set_balance` | Can mint or burn through imbalance drops. Entire call is blocked after adoption, including balance decreases. |
| `Balances.force_adjust_total_issuance` | Can change issuance without matching balances. Entire call, both directions, is blocked after adoption. |
| `Balances.burn` | Signed burn remains allowed. Its decrease never changes the fixed historical minted baseline. |
| Balances transfers/reserves/unreserves/force transfers | Funded movements remain available; they do not manufacture currency. Dust and fee burns may reduce current issuance. |
| `Sudo.sudo`, `sudo_unchecked_weight`, `sudo_as` | The signed **outer** call is recursively inspected before Sudo obtains Root and calls `dispatch_bypass_filter`. Unsafe calls remain rejected under every wrapper; harmless calls are allowed only while the independent governance-authority latch is inactive. Once governance is active all Sudo is rejected. Nesting beyond eight is rejected. |
| `System.set_storage`, `kill_storage`, `kill_prefix` | Blocked, including nested Sudo paths. These could otherwise rewrite balances, issuance or the adoption record itself. |
| `System.set_code`, `set_code_without_checks` | Raw externally dispatched code replacement is blocked after adoption. |
| `System.authorize_upgrade`, `authorize_upgrade_without_checks`, `apply_authorized_upgrade` | Blocked, including a previously authorized upgrade applied after adoption. |
| Typed governance | Only reviewed typed actions are exposed. An exact-code-hash, delayed upgrade executor is the intentional upgrade boundary; it must never become an arbitrary RuntimeCall/Root proxy. |
| Current custom pallets | Audited production currency usage is funded transfer/reserve/unreserve/slash, not `issue`, `deposit_creating`, `mint_into`, or `make_free_balance_be`. Benchmark/test balance seeding is not a production dispatch path. |
| Legacy Balances account upgrades | `ensure_upgraded` can repair old malformed reserve/provider state by adding an ED without an issuance adjustment. Existing-network adoption is blocked because it lacks the fresh-governed-genesis marker. A future legacy migration must prove all balance records use the current logic and reconcile free/reserved totals and provider references. Disabling the explicit `upgrade_accounts` call alone is insufficient because account mutations can trigger the same migration implicitly. |
| Current migrations | Task active-count, reward slash-history and aggregation-round migrations rewrite their own prefixes. They do not modify Balances issuance/accounts or the supply record. |
| GRANDPA unsigned reports/offchain extrinsics | These select runtime calls, not a caller-controlled Root origin. Current offence handling slashes existing collateral; it does not mint. |

The current runtime has no Utility, Scheduler, Proxy, Multisig, XCM or other
arbitrary-call dispatcher. Sudo is the only currently composed arbitrary nested
RuntimeCall dispatch path. Adding one requires a new recursive filter audit
before release. Static runtime currency wiring and migrations must be reviewed
for newly introduced minting traits or direct storage writes on every upgrade.

## What the enforcement does and does not prove

FRAME Root origins intrinsically bypass BaseCallFilter. An external transaction
cannot encode a Root origin: in this composition it can reach Root through Sudo
or the narrowly typed governance executor. Inspecting Sudo's outer signed call
and restricting the governance executor closes the known externally reachable
bypasses. This is an audited runtime-composition guard, **not** an interceptor
inside every `pallet-balances` Rust trait implementation. Trusted runtime Rust
can still directly call issuance traits, Root dispatch, or raw storage. No
currently audited production path does so to mint currency.

A policy-enforcement hook based only on end-of-block total-issuance deltas is
insufficient: a burn followed by an equal mint in one block nets to zero. This
implementation instead disables the known mint entrances before dispatch.
Post-adoption burned supply is observed as adopted current issuance minus
current issuance; an increase is an invariant error. That observation does not
authorize later minting and is not a gross-mint counter derived from net deltas.

If metered additional minting is ever approved, it needs a separate design:
pre-mutation gross accounting across every Currency/fungible issuance entrance,
forced balance changes, imbalance resolution, storage rewrites and migrations.
A post-hoc ledger or one guarded helper does not provide that enforcement.

A legacy network's historical Root authority could have written arbitrary state
or installed arbitrary code before these rules existed. A raw storage marker
alone is not a cryptographic proof against that historical authority. Public
review must verify the actual genesis configuration and runtime/code history;
this version blocks current-runtime raw marker forgery and refuses the
supported adoption path on unmarked legacy networks.

An authorized runtime upgrade can replace the filter, change storage or add an
issuance path. Higher governance thresholds, exact code commitments, public
migration/rollback evidence and execution delays constrain that authority; they
do not make a supply cap mathematically immutable against all future upgrades.
An upgrade that discards supply restrictions is an explicit governance change,
not something this version can cryptographically forbid forever.

## Verification and activation prerequisites

Rust runtime tests exercise inactive-genesis callback behavior, a real signed
proposal/approval/delay/execution adoption with unchanged balances, rejected
legacy adoption after voting, malformed genesis keys/values, legacy flags,
reference errors and checked aggregate overflow, adoption without minting,
exact cap boundaries and maximum-u128 baselines, an increased snapshot and benign burns during the approval delay, atomic failed
adoption, immutable records, governance-active Sudo impersonation rejection, funded transfers, same-block burn followed by a
rejected Sudo mint, every raw-storage/code-upgrade route under nested Sudo,
excess nesting corrupt-record fail-closed behavior, rejection of a pre-existing authorized
System upgrade once governance activates, rejection of late legacy-chain
provenance stamping, and rejection of pre-adoption raw-namespace forgery. They do not certify the
accuracy of a future externally audited historical issuance baseline.

Production adoption still requires an approved network-specific supply policy,
a complete existing-rights and historical-issuance inventory, fresh-governed-genesis provenance and reconciled free/reserved/issuance audit
(or a separately implemented and reviewed legacy migration), approved pool
restrictions/vesting and allocation budgets, migration/rehearsal results, an
exact typed governance proposal, its required vote and execution delay, and
public review of the final deployed runtime. No candidate production supply or
six-pool allocation is activated by these tests or by a local development run.

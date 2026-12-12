# Compute market: goals and validation plan

## Confirmed direction and decision boundary

The project owner's confirmed long-term goal is to issue FLChain's own token
for **both project fundraising and incentives for compute providers**. The
agreed next step is to validate a small compute market with real tasks, measured
costs, verifiable results and test-token settlement before deciding fundraising
scale or token allocation. This records a direction and plan, not evidence that
the market works or approval to issue tokens, sell them, allocate balances,
activate production policy, provision resources or start experiments.

The [coverage ledger](COMPUTE_DESIGN_COVERAGE.md) remains the implementation
inventory; [compute validation](COMPUTE_VALIDATION.md) records existing technical
evidence. Local CPU fixtures and test CMP payments do not establish paying
customers, independent operators, real multi-host reliability or production
readiness. Production admission and incentive spending remain disabled. Supply
and allocation candidates remain unapproved under
[supply governance](COMPUTE_SUPPLY_GOVERNANCE.md).

## Three hypotheses to test separately

| Hypothesis | Evidence required | Evidence that is insufficient |
| --- | --- | --- |
| Customers will pay for a specific advantage | Identify one user need and compare price, output quality, completion time and trust limits against a credible alternative; retain evidence of independent willingness to pay and, later, actual unsubsidized paid use and repeat use. | Free trials, internal jobs, interviews alone, test-token volume or subsidized node growth. |
| Providers can earn sustainably | Measure hardware depreciation or rental, power, idle capacity, networking, storage, verification and operational costs; compare actual service income against these costs at measured utilization, separately from subsidies. | Gross rewards, assumed full utilization, token appreciation or incentives alone. |
| A token has a necessary role | For a concrete collateral, coordination, settlement or governance requirement, compare the token design with ordinary payments and conventional deposits/permissions; identify the unmet requirement and added user and operator burden. | Fundraising ambition, governance code existing, or the ability to pay a local test contract. |

Success on one hypothesis does not imply success on the others. If ordinary
payments satisfy the requirement, record that result and reconsider the token's
role even if the compute service is useful. A token-financed treasury does not
by itself create recurring customer demand.

## First experiment: one small test-token market

Choose **one** WAN-friendly workload with independent or asynchronous units.
Evaluation, synthetic-data generation and RL rollout are candidates to assess,
not selected workloads or claims of implemented, validated adapters. Selection
must consider a reachable user need, existing adapter coverage, measurable output
quality, verification cost and failure-recovery granularity. Any missing adapter
or verifier is a separate implementation task before its experiment can pass.

Use a simple credible baseline for the same task, such as a single-machine or
managed batch execution path available to the target user. Freeze equivalent
inputs, output-quality acceptance rules, resource assumptions and cost boundaries
before comparison. Record hardware/network differences and cold/warm-cache cases;
do not infer a speed or price advantage from unmatched quality or hidden costs.

The proposed slice must demonstrate the full loop:

1. Submit a real workload with pinned inputs, output criteria, budget and trust
   assumptions; place and admit its units on suitable resources.
2. Execute the work, retain outputs and workload-specific verification evidence,
   and measure the complete resource and operator cost.
3. Inject a bounded worker failure and recover or reassign work. Retain the
   lost-work, retry and checkpoint evidence, including unsuccessful attempts.
4. Verify results before accepting work, then complete test-token payment or
   refund through the normal contract path. Reconcile finalized balances and
   prove retries do not create duplicate accepted output or payment.

Keep test tokens clearly separate from money and do not assign them an assumed
exchange value. This slice proves a technical loop only; a subsequent separately
scoped paid pilot is needed for actual commercial evidence. Test participants,
related parties, treasury-funded tasks and rebates must be identified in results.

Tightly coupled work belongs within verified fast-interconnect islands. WAN
capacity serves suitable independent/asynchronous work; it is not transparent
shared memory or one universal NCCL group. Unified submission, scheduling,
recovery and settlement do not imply datacenter-equivalent performance. This
experiment does not replace the physical-host/island or GPU acceptance gates
already recorded in the coverage ledger.

## Experiment contract and evidence requirements

Before running, record the workload and baseline, owner/reviewer, participant
independence, hardware and network topology, sample size/repeats, quality rubric,
cost assumptions, fault scenarios, resource budget and stop conditions. Set
numerical pass/fail thresholds for the metrics below **before** collecting the
comparison results. No thresholds, customers, dates or budgets are agreed by
this document. A 2–4 week validation window is a suggested planning option,
not an agreed deadline; scope and available resources determine the eventual
window.

| Measure | Required report |
| --- | --- |
| Cost per valid output | Total scoped execution, failed/retried work, transfer, storage, verification and operating cost divided by outputs meeting the fixed quality rubric. Report component costs, utilization and assumptions; zero valid outputs cannot yield a favorable unit cost. |
| End-to-end completion time | Submission to usable verified output, plus final settlement time separately; include queue, download, run, upload and verification stages, sample counts and spread. Do not report kernel time as customer completion time. |
| Node-failure loss and recovery | Actual failure time, lost completed/in-flight units or compute time, recovery duration, retries, recovered outputs and any duplicate execution, acceptance or payment. Distinguish process reconstruction, process kill, host loss and network partition. |
| Communication and verification overhead | Bytes transferred, transfer duration, verifier compute/storage cost and elapsed verification time, with explicit denominators when reporting overhead ratios. Include independent audit costs rather than hiding them in provider work. |
| Demand and provider viability | Price accepted by users, provenance of payment/rebates, repeat use and provider net service income before subsidies; leave commercial fields unproven during test-token-only trials. |

Each evidence record must retain the source commit, configuration and
image/input/output hashes, commands, environment/topology, run IDs, raw logs,
quality decisions, cost worksheet, fault timeline and finalized test-chain
settlement references. Link reports from [compute validation](COMPUTE_VALIDATION.md).
Label actual observations, estimates, fixtures, skips and missing measurements
separately. No market-validation result is recorded by this plan.

Use PASS only against the predeclared criteria. Missing or unverifiable evidence
is INCONCLUSIVE, never PASS; infrastructure failure is not worker FAIL. A failed
market/reliability criterion is a project decision signal, not authorization to
slash a provider. Changing criteria requires a new version and a new evaluation,
with the original result retained.

## Separate the economic accounts

Keep distinct records for fundraising cash, customer service payments, provider
payments, token subsidies and treasury operating costs. For every flow retain
its source, destination, asset/unit, purpose, job or funding reference and any
related-party or rebate status. Reconcile customer escrow, earned payments and
refunds without treating unearned deposits as revenue. Separate protocol fees
from provider pass-through payments; do not double-count the same customer spend.

Fundraising proceeds fund the project; they are not customer service revenue.
Token emissions or treasury token distributions are not service revenue, and
subsidy-driven node growth is not product demand. Report provider service income
minus measured provider costs **before subsidies**, then disclose subsidies
separately. Report treasury spending and remaining funded runway separately,
without assuming future token sales or price appreciation. Do not combine token
units with cash costs without a separately justified valuation assumption;
test-token balances provide no evidence of cash profitability.

## Staged decisions and stop conditions

1. **Define the experiment.** Select the workload and baseline; agree the quality,
   trust/SLA limits, evidence requirements, pass/fail thresholds, owner, budget
   and window. These decisions are outstanding.
2. **Validate the test-token loop.** Run the bounded slice and failure scenario;
   publish inspectable results, including failures and cost assumptions. A local
   fixture is an engineering checkpoint, not market acceptance.
3. **Validate commercial demand and sustainable supply.** Only after the technical
   criteria pass, scope a separately approved paid pilot with independent users
   and providers. Establish unsubsidized demand, repeat use and provider economics
   at measured utilization. Existing production/security gates still apply.
4. **Review the token and fundraising design.** Use the evidence to decide whether
   a token adds necessary utility and what funding and incentive needs exist.
   Supply, allocation, vesting, incentive budgets, governance and financing terms
   require separate decisions. Any real fundraising or public token launch also
   needs a separate qualified compliance review; this plan makes no legal finding.
5. **Expand only on evidence.** If the baseline is preferable, users will not pay,
   provider economics depend on unsustainable subsidies, verification/recovery
   fails, or token utility is unsupported, stop expansion in that direction.
   Narrow the workload and retest only with an explicit revised hypothesis, or
   preserve reusable research, scheduler, verification and settlement components.
   Elapsed development time alone is not a reason to expand.

The immediate priority is this bounded validation decision, before broadening
the general-compute roadmap. It changes prioritization, not the meaning of
existing acceptance evidence, runtime behavior or disabled production gates.

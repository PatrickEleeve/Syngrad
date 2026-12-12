# General compute design coverage and acceptance evidence

This ledger maps the 2026-10-31 v0.1 distributed-compute design to this checkout.
It is an implementation review, not approval of production parameters, issuance,
deployment, hardware compatibility, or economic security. Existing FL semantics
and the local compute foundation are separate from the new compute contracts.

The [compute market validation plan](COMPUTE_MARKET_VALIDATION_PLAN.md) adds
the confirmed fundraising/provider-incentive direction and a bounded experiment
priority. Its customer-demand, provider-economics and token-utility hypotheses
are unvalidated; it does not mark any section here complete or supersede the
physical-host, security, commercial or production-policy acceptance gates.

The subsequent remote execution extension is documented in
[COMPUTE_REMOTE_DESIGN.md](COMPUTE_REMOTE_DESIGN.md) and
[COMPUTE_REMOTE.md](COMPUTE_REMOTE.md). It adds implemented mTLS worker transport,
certificate-bound expiring artifact grants, trusted workload adapters, GPU device
leases and a concrete coordinator service. Its evidence supplements the native
settlement matrix below; actual GPU/multi-host and real-chain remote settlement
acceptance remain separate from the local transport tests.

Status words: **partial** means inspectable code covers only part of the section;
**pending** means integration or evidence has not been established; **deferred**
means the design itself places the feature beyond the initial controlled release.
A test file being listed is not a claim that its tests passed. Final command
results belong in the implementation handoff. No section below is certified as
production complete.

## PR 133 concurrent signer initialization and runtime fixture follow-up

The review of `e608d3b` closes the preceding global-idempotency, interrupted
cleanup and Torch-subprocess findings. It reports both actual two-agent HTTPS
training tests passing in both Python and Privacy CI jobs. Those closed paths
are not reopened here. Overall CI was not green: a signer-journal first-open
race, two runtime-test failures, one toolchain download failure and an unfinished
calibration job remain distinct items.

The new signer finding is availability during initial WAL setup: eight concurrent
first openers can encounter immediate `database is locked` despite the connection
timeout. The observed successful openers still invoked the signer only once;
there is no evidence of duplicate signing from this initialization defect.
Initialization now uses one monotonic timeout budget for WAL confirmation,
full-sync setup and transactional table/identity creation. Only SQLite BUSY or
LOCKED results retry; each failed attempt rolls back and closes its connection.
Provider-key conflicts fail without rebinding, and successful initialization
restores the original signing-transaction timeout. Canonical receipt/signing
transactions and domains are unchanged. The auditor independently ran **28
signer tests**, including three rounds of eight real spawn processes synchronized
before first construction, concurrent different-key rejection, stage-specific
contention, bounded exhaustion and failed-connection closure. All same-key
processes succeed with one signer invocation and identical persisted bytes.

The wrong-installation fixture now enters an isolated working directory and
first proves the fake module was selected before demanding rejection by the
unchanged production source guard. The shared-library fixture records bounded
stdout/stderr and layout evidence before failures. An official Python 3.11.18
toolchain extracted into a local directory reproduced a bootstrap failure when
the old fixture relied on an absent original compiled-prefix standard library.
The revised fixture supplies two complete private installations: the baseline
child must successfully start without Torch, and the selected child must use its
verified library/prefix and pass real Torch/NumPy preflight. No system library is
modified, and child failure is not accepted as success.

The auditor independently ran both final runtime fixtures with the official
shared Python 3.11.18 toolchain from both repository root and `fl/`: **2 passed
in each working directory**, without skips. Production runtime/source checks
were not modified. This local layout reproduction does not establish the exact
stderr of the historical CI failure, which lacked retained diagnostics. Final
whole-suite and remaining CI results are recorded separately in the
[signer/bootstrap validation record](evidence/compute-pr133-signer-bootstrap-validation.md);
these focused checks do not mark the cancelled calibration or toolchain-download
job complete. The only production module changed in this follow-up is receipt
journal initialization; runtime/chain interfaces and prior closed paths remain
unchanged.

## PR 133 global request identity and interrupted cleanup follow-up

The subsequent review of `b8b2d79` closes the direct reverse-generation and
normal resident readmission triggers, but identifies two additional crash/race
boundaries: a logical-unit claim did not serialize the globally scoped request
key, and cleanup could become unreachable after authorization drain committed.
The rank dependency preflight correctly rejected missing Torch, but the reported
remote CI jobs still failed before pytest. The earlier local full-suite and live
results below remain evidence for their recorded source, not proof that these
new boundaries or remote CI are resolved. See
[ADR0068](adr/0068-request-identity-and-terminal-cleanup-recovery.md) and this
round's [validation record](evidence/compute-pr133-crash-recovery-validation.md).

Global `(tenant, route, request key)` ownership and logical-unit admission now
share one SQLite transaction. Both registration and completion verify the request
fingerprint and ownership token; an existing response remains immutable. Checking
takeover fences stale validators, while an already recorded broadcast intent
permits only exact reconciliation and preserves the in-flight sender's token.
Legacy pending requests cannot rebroadcast even if their contract registry is
missing. The auditor independently ran **42 API/admission tests**, including five
portable global-key regressions with separate spawned processes for different
jobs/units, registration conflicts and an already completed exact response.

The auditor also independently ran **2 loader tests plus 7 existing native rank
boundary tests**. A real shared-CPython experiment reproduces different loaded
`libpython` libraries selecting different installation prefixes for the same
executable: removing the loader directory hides real CPU Torch, and the repaired
environment restores the selected prefix and passes real Torch preflight. The
repair derives only the currently loaded interpreter library within its trusted
installation; it does not inherit arbitrary loader variables, secrets or parent
Python paths. Failed preflight now reports bounded parent/child interpreter
evidence before importing Torch. This proves the local failure mechanism; the
historical GitHub runner cause and success of new remote CI runs remain separate
claims requiring their own evidence.

Terminal cleanup now persists an immutable reservation/generation intent before
draining authorization. Recovery reads the exact workflow/intent identity,
rechecks fresh finalized financial closure, and idempotently releases only that
reservation's inventory, service slots and artifact obligations. A newer
permission cannot be drained by an old cleanup; queue settlement remains scoped.
Legacy drain-without-intent state recovers from its durable workflow identity,
without guessing the largest generation or weakening new-work selection.
Related audit obligations keep cleanup pending even after the financial queue
settles. The auditor independently ran **79 cleanup/resident/control/OCI/remote
service tests with actual PostgreSQL configured**. The final dedicated cleanup
file independently passes **10 tests**: interruptions after each of five
independently committed boundaries, legacy recovery, deferred audit evidence,
old-cleanup/new-generation isolation, rejection of unfinalized/retained rights,
and durable retry fairness after process interruption. These runs overlap and
must not be summed. Chain finality and execution in these focused tests are explicit
fixtures. After the clean-environment NumPy correction, the integration owner
reports the final frozen main suite at **2,209 passed, 23 skipped, 5 warnings in
149.10 seconds**, with actual PostgreSQL, opt-in Docker and CPU thread limits;
E2E/IPFS suites were excluded. The auditor did not independently rerun that full
suite. The preceding 2,206-pass run predates the NumPy guard and is superseded
for this source. Neither full-suite count alone proves a clean installation;
the separate fresh-environment evidence below covers that boundary.

The auditor independently inspected the **PASS**
[real-chain interrupted-cleanup report](evidence/compute-pr133-terminal-cleanup-smoke.json):
all nine implementation hashes and the driver hash match the frozen
cleanup source. Its **24 finalized transactions** include one expected duplicate
claim rejection. After committed drain, authorization is absent while the resource
lease remains unreleased and two service slots remain. Reconstruction after the
actual coordinator lease expires releases the old resource and both slots and
settles the queue. The recovered loop then accepts the API-only replacement,
without manual preparation, and pays exactly **1 CMP once**, with zero remaining
role liabilities. Three finalized snapshots conserve and cover escrow. This is
explicit in-process service reconstruction with real PostgreSQL, chain and Docker,
not an OS process kill. Three artifact obligations close against finalized state;
only retention expiry/deletion advances a simulated clock. The native
preflight/NumPy changes are outside those nine hashed service modules.

The two affected CI jobs now create separate fresh virtual environments, install
using `python -m pip install --no-user`, and build the privacy wheel for that
same selected interpreter. Preflight remains mandatory and its diagnostics are
retained. The auditor reviewed the workflow diff; local syntax validation and
local test success do not establish that the remote CI jobs have passed.
A fresh installation additionally exposed a real missing NumPy dependency:
preflight imported Torch successfully, but actual gang training could not use
its Tensor/NumPy bridge. NumPy 2.3.5 is now explicit in the Torch/all extras and
the two CI installations; preflight tests an actual uint8 tensor-to-NumPy byte
conversion before launch. The auditor independently ran **11 native/NumPy
boundary tests**, including real Torch with NumPy absent, then reran the **4-test
gang file in the fresh Python 3.12 virtual environment: 4 passed in 16.26 seconds**.
Two tests perform real HTTPS CPU training; two test wire/environment behavior.
The clean-environment evidence's implementation/test hashes match the final
source. This independently qualifies that local installation path, not Python
3.11, the privacy wheel job, physical multi-host/GPU or remote CI success.

## PR 133 resident readmission and rank-environment follow-up

The subsequent review of `e3c7ec8` left six of the seven original findings closed,
but demonstrated that the original generation-key correction did not guarantee
strictly increasing adoption or automatic discovery by a resident WorkerLoop.
The previous live driver manually prepared the replacement; its PASS is retained
as historical evidence below, not evidence of automatic rebooking.

Frozen source now rejects a new generation unless it exceeds every adopted or
requested legacy generation. A durable per-logical-unit claim serializes API
processes; a token and historical-registry snapshot are rechecked before the
binding, original request and notification intent commit together. Every other
historical binding must be exactly matched and terminal at finalized state, with
no conflicting control authorization or fixed output. Unknown broadcasts are
reconciled read-only and never repeated. Exact cached replies preserve their
original response; read-only old-binding replay cannot replace the current claim.

The API journal and control database are **not one atomic transaction**. Their
handoff is a durable outbox: control first commits an idempotent event, then the
source acknowledges delivery. A separate persistent control state remains pending
until fresh finalized authority is verified. Source loss does not erase that
state. An event wakes discovery; it is not execution authorization. The same
WorkerLoop polls events even when the old queue is settled, verifies/authorizes
the replacement, and archives the drained old scope. Target generation checks
reject stale authorizations and conflicting same-generation reservations. Exact
bindings reload after restart, including admitted and settled history. Bounded
fair retries record a visit before external work, so a crash does not indefinitely
pin the first candidate. Unresolved legacy ambiguity still fails closed.

The auditor independently ran **97 tests** across API, generation, admission
review, resident readmission, queue, OCI and remote-service suites with actual
PostgreSQL configured. These include real multiprocessing admission contention,
both database-commit interruption windows, source outage, late old authorization
convergence, cached old-event replay, and the same persistent WorkerLoop rebooking
without manual prepare. Their chain/execution ports are explicit fixtures;
final fresh-node and full-suite results are recorded separately in
[the readmission validation report](evidence/compute-pr133-readmission-validation.md).
They must not be inferred from these focused tests. The integration owner reports
**2,186 passed, 23 skipped, 5 warnings in 142.90 seconds** for the final frozen
main Python suite with actual PostgreSQL, opt-in live Docker and CPU thread limits;
E2E/IPFS suites were excluded. This is an owner-run result, not this auditor's
independent full-suite rerun.

The final fresh-node [resident readmission report](evidence/compute-pr133-resident-readmission-smoke.json)
records **PASS with 24 finalized transactions**, including one expected rejected
duplicate claim. The auditor independently checked all seven implementation
hashes and the driver hash against the frozen checkout, inspected the driver,
and verified conservation/backing in all three finalized snapshots. The same
WorkerLoop and port remain alive: generation 1 produces no output during an
injected infrastructure outage, reaches actual block expiry and `Refunded`, then
only the API accepts generation 2. No manual prepare/authorize or replacement
binding insertion activates it. The resident loop discovers and pays the distinct
replacement contract; both queue scopes settle, with the first scope archived.
Exactly **1 CMP** deposited is paid once, all remaining payment rights and role
liabilities are zero, and reopening the API journal preserves both histories.
Three artifact obligations close against finalized state; only subsequent
retention expiry/deletion uses a simulated clock. The report's runtime WASM hash
is `e803ba84aa77519f55db065310073119e3b22f6c32961e7b6ba2e1dd1581aec4`
(spec 51). This is a development-chain, real PostgreSQL/Docker run with two
identified providers on one Docker host, an in-process API handler and designated
V0 verifier; it is not HTTPS API, physical multi-host/GPU, production policy or
issuance acceptance.

The newer CI diagnostics establish the **direct cause** of the observed rank
failure: its subprocess could not import Torch. The precise historical reason
why parent and child import visibility differed is not assumed. Native rank
execution now uses the selected interpreter and a controlled environment, checks
Torch/backend and reviewed source origins in that exact environment, and fails
as infrastructure error if dependencies are absent. Preflight is bounded by the
remaining lease and followed by finality/fence/cancellation checks; cancellation
and launch share a short lock. A separate actual local test exposed dynamic
rendezvous changing node-to-rank placement: fixed gangs now use static rendezvous
and verify rank/node/device assignments, including when node 1 starts first.
The auditor independently ran **7 dependency/preflight/timeout tests** and the
**4-test gang transport file**, all passing. Two of those four tests execute real
HTTPS CPU training (normal order and node 1 starting first); the other two cover
wire/environment behavior. The executor owner reports **50 combined
distributed/network/gang tests** passing. These local results do not establish
remote CI success or real GPU/physical multi-host qualification. Production
policy and the six closed findings were not expanded in this follow-up.

## PR 133 review corrections

The follow-up review identified seven concrete authorization/lifecycle defects.
This section supersedes earlier test counts only for the affected fixes; counts
from overlapping runs must not be summed as unique coverage.

| Finding | Current implementation and evidence |
|---|---|
| 1 Third-party role collateral | Fixed. Verifier and arbitrator must each sign an exact `(job, unit, role, quote_hash, liability)` approval before provider acceptance. Liability is snapshotted at reservation; acceptance consumes both approvals atomically with all three collateral checks. Offered consent can be withdrawn during pauses. Reservation bounds the final arbitration deadline; old exits remain available. Auditor independently ran all **32 settlement tests**. |
| 2 Cancellation before OCI launch | Fixed. Durable cancellation intent and an OS launch lock fence execution; separate Docker create/start prevents delayed requests from recreating a running container after removal. Worker cancellation remains durable until stop is confirmed, with fair bounded retries and per-item exception isolation. Auditor independently ran **55 executor/GPU-inventory/remote-worker tests**; this run used mock GPU inventory. The executor owner separately reports actual Docker checks, not independently reproduced in this audit. |
| 3 Orphaned ordinary output | Fixed in the inspected output-plan path. An immutable per-execution plan precedes grant issuance, rejects a different manifest under a new request ID, and permits terminal maintenance to discover uploads without result delivery, including late PUT. Auditor independently ran **3 tests** covering cross-process contention, actual mutual-TLS orphan/late-upload cleanup, and a bad first maintenance item not blocking a healthy later item. Maintenance persists only the exception class and continues per item. Chain termination remains an explicit fixture. |
| 4 Replacement generation chain identity | Fixed in frozen API/control/service code. Generation 1 retains its old chain key; later generations derive independent job/unit/generation keys with persistent history and exact receipt/reservation matching. Legacy generation>1 ambiguity is quarantined. The auditor independently ran **53 API/chain/OCI/remote tests** and **22 queue tests** with actual PostgreSQL configured. The first live attempt exposed new queues inheriting a migration-only `legacy` default: insertion now explicitly writes `unbound`, while conflict handling preserves genuine legacy rows. SQLite and actual PostgreSQL empty-old-schema → two historical reservations → fresh queue regressions pass. Old fixed outputs/receipts are retained, and write intents use the captured reservation. The manually prepared fresh-node recovery subsequently passed; its historical scope is inspected below. Strict admission ordering and resident discovery required the additional follow-up above. The first stalled attempt is not counted as a PASS. |
| 5 Cross-year committed payouts | Fixed. Mature grants/session awards spend against their approval year; global outstanding commitments protect principal and funded balances across years. No calendar boundary silently expires an earned allocation. |
| 6 Caller-selected reward batches | Fixed within the bounded trusted-review model. Governance seals one closed fiscal period with the full reviewed job list, explicit budget, immutable role allocations and evidence. Public keepers select only which fixed allocations to transfer. Missing funds, zero budget or a positive role rounding to zero reject the seal without consuming eligibility. Safety pauses block new seals while existing sealed claims remain payable. Completeness of the reviewed period remains a governance evidence assumption, not automatic proof of all commercial demand. |
| 7 Business authority after Sudo removal | Fixed. Append-only Treasury actions route commercial review, team allocation, session awards, delivery-period sealing and bounded legacy commitment reconciliation through signed proposals, independent approval, delay and execution. No general Root proxy was added. Beneficiaries and known commercial parties recuse; execution rechecks new conflicts. Protected pools cannot receive personal allocations. Sudo remains filtered. |

For findings 5–7, the auditor independently ran **32 economics tests**, **22
governance tests**, and **32 runtime tests**. Runtime business regressions exercise
actual signed proposal/approval/delayed dispatch, including sealed payout and
reconciliation. Their pre-existing terminal commercial ledger is a test fixture,
not new live-chain settlement evidence. Nonzero budget and incentive settings are
compiled only under `cfg(test)`; production getters still return zero.
The integration owner separately reports **571 full Rust workspace tests**, strict
Clippy/format checks and a fresh WASM/node build passing after these changes
(WASM SHA256 `e803ba84aa77519f55db065310073119e3b22f6c32961e7b6ba2e1dd1581aec4`).
For that preceding correction, the owner reported a Python run with real
PostgreSQL and opt-in live Docker: **2,150 passed, 23 skipped, 5 warnings**. Full-suite/build results are
owner-run, not independent full-suite reruns by this auditor. The live report
below was independently inspected and checked against the frozen source hashes.

Legacy economics state without a commitment-ledger marker fails closed until a
bounded raw-key/DecodeAll reconciliation validates the old per-year totals,
principal and backing. Excess or corrupt history requires separate migration
work; it is not silently treated as zero. New actions carry bounded payloads and
conservative action-specific review weights, including nested eligibility reads.
A proposal whose execution exceeds normal block limits is rejected before being
stored. The low-weight upgrade-preimage entry rejects non-upgrade actions before
performing business evidence scans. These weights are not benchmark results;
large period reviews can exceed the supported development batch size and need a
separate bounded migration/qualification plan, not understated block costs.

## Historical PR 133 manually prepared generation recovery evidence

[The final generation smoke report](evidence/compute-pr133-generation-smoke.json)
records **PASS** on a fresh local node and PostgreSQL schema using the new WASM
hash above. The auditor inspected the report and driver, checked all five recorded
Python source hashes against that preceding frozen checkout, and mechanically verified its 24
transaction records, conservation snapshots, distinct generation keys, zero
remaining collateral liabilities and sole expected duplicate-claim rejection.
This was an inspection of the owner's actual run, not a second independent run.

Generation 1 was accepted but delivered no receipt, then expired through actual
finalized blocks into `Refunded`; its 1 CMP returned to **available escrow**, not
to the customer's wallet. The API reserved generation 2 under a distinct chain
unit for another identified provider. Actual Docker and the WorkerLoop produced
the result, the designated verifier passed it, and the real challenge window
elapsed before payment. Exactly **1 CMP** was paid once; duplicate claim returned
`InvalidState`. All recorded snapshots satisfy deposit conservation and escrow
backing, and all provider/verifier/arbitrator liabilities end at zero. Reopening
the API journal preserves both generations. Three artifact records had their
obligations closed from actual finalized settlement; only the subsequent
retention-expiry deletion clock was explicitly simulated.

The first live attempt exposed the PostgreSQL `legacy` default defect and was
stopped; it is not counted as a successful run. The final PASS used another fresh
node/schema after that fix. Its API handler is in process rather than HTTPS,
providers share one Docker host, and verification uses the designated local V0
verifier. It proves this controlled, manually prepared generation recovery and single-payment
path, not automatic discovery by a resident worker or a physical multi-host, GPU, commercial-independence or production-policy
acceptance campaign. It does not establish a live governance upgrade or supply
adoption merely because that code is present in the tested WASM.

At that earlier checkpoint, the CI gang failure's cause was unconfirmed. Newer
CI logs subsequently identified missing Torch in the rank subprocess, as detailed
above; the historical parent/child environment difference is not inferred merely
from passing local tests. Real GPU/NCCL/FSDP and physical multi-host qualification
remain unaccepted, and skipped tests are not passes.

## Current implementation wave and external gates

Large sharded checkpoints and opt-in governance/supply enforcement now have the
focused evidence listed below. Distributed training and remote gang transport
now also pass the frozen-source local acceptance suite described below; physical
GPU and multi-host qualification remain pending. Governance uses bounded typed actions and
explicit authority routing. The adopted supply path permits no subsequent mint;
it does not infer gross mint history from net end-of-block issuance deltas.

Production adoption remains disabled. The proposed 1B cap, six allocations,
7/30-day governance delays and emergency thresholds are candidate parameters,
not approved settings. Existing balances/liabilities need an independently
reviewed migration inventory before any inherited allocation is adopted.
Runtime replacement remains ultimate authority and an explicit governance risk.

The source design itself requires external acceptance: P1 calls for 3–6 real
machines across 2–3 islands; GPU distributed training requires actual compatible
hardware evidence; P4 requires real customer demand, unsubsidized unit economics,
agreed trust/SLA limits and security review. Local CPU/Gloo, mocked CUDA inventory,
single-host TLS/Docker and test CMP do not satisfy those gates. They remain
blockers to those claims rather than reasons to activate candidate policy.

Reviewed fixes and current evidence boundaries:

- Checkpoint roots and children now acquire/release responsibilities under one
  SQLite write lock. Complete root retrieval rejects missing children. Partial
  output plans retain their validated index so terminal reconciliation can close
  even never-published roots and future shard pins. Bounded fair maintenance
  revisits closed plans, including late uploads under previously issued grants,
  without repeatedly resetting retention grace.
- Worker staging, launch, result persistence and failure mutations share a
  per-attempt process lock. The launch transition checks ownership and expiry;
  a second process cannot reclaim a live staging attempt or overwrite its result.
- The coordinator validates the canonical output index, funded aggregate cap,
  shard size, ACL and environment before issuing a root upload grant. Input grants
  cover only selected files committed by the funded workload manifest. Complete
  output materialization precedes authoritative output CAS and receipt signing.
- The auditor independently ran **38 Python tests** across checkpoint storage,
  checkpoint HTTPS, remote coordinator and remote worker suites with real
  PostgreSQL configured. This includes a **70 MiB-plus actual mutual-TLS artifact
  transfer**, forbidden whole-file reads, lost upload response/restart, partial
  plan cleanup and late-upload retention. The queue transport, chain authorizer
  and signer in this large-transfer test remain explicit test ports; it is not a
  real-chain or multi-host settlement test.
- The new governance pallet's **18 tests passed independently**. Typed tracks,
  immutable policy/electorate/conflict snapshots, role separation, per-track
  capacity, approval-time timelocks, bounded emergency windows, delayed recovery,
  exact upgrade preimages and executor-failure rollback are covered.
- Runtime admission now consults the dynamic governance gate on each new-work
  entry, closing the initial genesis-only wiring defect. Its dedicated regression
  **passed independently**: new liabilities fail while earned claims, refunds,
  finalization, unbonding and offer expiry remain available. Reopening the overlay
  cannot enable a separately disabled deployment.
- **18 focused runtime tests passed independently**, covering authority routing,
  nested Sudo/storage/upgrade bypass rejection and signed delayed supply adoption.
  Adoption is an opt-in fixed-supply freeze, not a generic mint scheduler. It
  requires fresh governed-genesis provenance: raw account-prefix traversal,
  canonical keys, full decoding, new balances logic, reference checks and checked
  aggregate free-plus-reserved equality to issuance. Legacy chains without this
  marker cannot adopt through this path. Historical baseline and approved snapshot
  ceiling remain explicit, burns never restore mint permission, and adoption
  issues no currency.
- The production-spec checker passed on the unchanged production patch using the
  existing seed-policy allowance; that allowance does not verify calibration
  provenance. Governance, supply adoption and compute production enablement remain
  disabled. No full-workspace regression claim follows from these focused runs.
- Distributed training and concrete remote gang transport passed independent
  frozen-source review and targeted local tests. Real GPU/FSDP and multi-host
  qualification are still external gates.
  A concrete version-2 mTLS node-agent transport and CLI now exist; locally
  installed adapters derive rank commands from the funded workload instead of
  accepting remote argv/environment. Initial combination review identified
  cross-process node admission, cancellation during staging/running, durable
  remote-start recovery before network side effects, and OCI node/network identity
  issues. Source now includes serialized node admission, immutable execution/session
  binding, pre-launch and continuous fencing, durable launch intent before HTTP,
  stop-before-start cancellation tombstones, node-scoped container identity and
  pinned private-overlay addresses. Streaming resume validation avoids whole-file
  checkpoint preflight reads; stable workload identity excludes fresh placement
  evidence while each task separately binds that policy. Final review found one
  additional stop-proof defect: a nonzero native parent exit could mask surviving
  descendants. The frozen repair separates failure detection from stop proof,
  refreshes session membership while waiting, and requires quiescent ranks before
  any exit is reported as stopped. The auditor independently ran **40 tests,
  all passed, plus 2 explicitly skipped actual GPU tests** in 62.60 seconds:
  `test_compute_distributed.py`, `test_compute_distributed_network.py`,
  `test_compute_distributed_gpu_live.py`, `test_compute_gang_transport.py`,
  `test_compute_gang_transport_review.py` and `test_compute_gang_adverse.py`.
  Evidence includes actual CPU/Gloo 12-step versus 5+7 resumed training equality,
  rank kill/timeout and surviving-child recovery, actual mTLS logical agents,
  cross-process admission, revoked fences, lost start replies retaining unknown
  leases, cancellation tombstones and bounded checkpoint access. The remote
  authorization/finality and fence ports remain fixtures in these tests; model
  completion remains UNVERIFIED. No full Python regression follows from this
  focused run. Actual HTTPS logical-agent tests alone do not establish cross-host
  OCI execution, CUDA/NCCL/FSDP acceptance or chain-authorized gang payment.

## Section-by-section traceability

| Design section | Implementation/evidence surface | Status and remaining acceptance |
|---|---|---|
| 1 Goals and decisions | New compute settlement and economics pallets; Python compute modules | Partial. Native prepaid fixed-price controlled-provider scope. No production issuance or performance claim. |
| 2 Baseline and units | Runtime, protocol manifest, `compute_protocol.py`, existing FL pallets | Partial. Exact 12-decimal integer conversion; preserve old funding semantics. Full before/after balance inventory still required for any live migration. |
| 3 Workload tiers | `compute/job.py`, `compute_executor.py`, `compute_verification.py`, `compute_training_verifier.py`; existing local training foundation | Partial pinned CPU batch and byte-LM training/inference adapters with immutable funded manifests. ADR0070 adds full replay only for the fixed 13M training fixture; other model outputs remain INCONCLUSIVE. Implemented torchrun DDP/FSDP paths and global checkpoint recovery have local CPU/Gloo evidence; physical island, CUDA/NCCL/FSDP and MPI evidence remain pending. Transparent WAN memory pooling unsupported. |
| 4 Architecture and trust | Separate chain custody and Python control/execution/artifact layers | Partial. Trusted adapter/service boundaries explicit. Mutual TLS with pinned client-certificate identity is implemented and tested; independent operator identity and complete deployed end-to-end wiring need acceptance. |
| 5 Resource registration and scheduling | `compute/scheduler.py`, `compute/control.py`, `compute/inventory.py`, pre-existing `compute_plan.py` | Partial authorization/fencing and durable all-or-none gang inventory with capability, region, trust and measurement TTL filtering. Observations are trusted operator inputs; actual topology probing, independent identity certification, fair queues, data-aware scoring and multi-host capacity enforcement require evidence/integration. |
| 6 Data and isolation | `compute_artifacts.py`, `compute_executor.py`; artifact/executor tests | Partial immutable content/chunks, certificate-bound expiring GET/PUT grants, retained obligations, restrictive CPU/GPU container execution and real local TLS/Docker tests. Large sharded checkpoint transport, funded aggregate caps, selected-file scopes and partial/late-upload retention are implemented with local TLS evidence. Broader network/storage admission limits and distributed checkpoint compatibility still require acceptance. |
| 7 Execution and recovery | `compute/control.py`, `compute/postgres.py`, `compute/service.py`, `compute_service_oci.py`: durable transactions/outbox, epoch/attempt/generation fencing | Partial SQLite and PostgreSQL adapter implementations. PostgreSQL uses one advisory writer lock; real PostgreSQL concurrency tests are reported by the control-plane owner. A durable outbox-consuming worker loop and concrete local-dev OCI port now exist. HA, distributed lease takeover, deployed recovery and partition/restart fault campaigns need acceptance. Fixed-deadline cleanup, rejected-result drain and bounded fair queue traversal are implemented and tested. At-least-once execution must never imply duplicate fixed-price payment. |
| 8 Quotes/contracts | Settlement `Contract`, reserve/accept, independent parent-linked audit units | Partial immutable fixed-price terms. Atomic bundle reservation and required child admission are implemented; adversarial ordering and canonical u64 quote/receipt golden tests pass. Job/quote consent and per-contract verifier/arbitrator approval use signed extrinsics, maximum contract duration is bounded, and dedicated fee routing is implemented; deployed quote-to-executor integration needs acceptance. Resource-time billing deferred. |
| 9 Chain/consensus | Existing Aura/GRANDPA/DPoS; new appended runtime pallets | Existing consensus preserved. Finalized authorization/receipt/claim RPC adapters and timestamp/no-progress finality gates are implemented. Direct local chain/PostgreSQL/OCI smoke passed; weights/storage-growth benchmarks and actual multi-host acceptance remain pending. |
| 10 Objects/modules | Compute settlement combines registry/market/ledger responsibilities; economics has dedicated pool keys | Partial. Provider key/operator/island commitments and events are implemented. Identity certification, payee rotation delay, bounded listing/pruning and policy snapshots require review. Separate crates alone do not establish complete responsibilities. |
| 11 Financial lifecycle | Settlement create/reserve/accept/receipt/verify/challenge/arbitrate/finalize/claim/refund/cancel | Implemented normal signed exit calls with no coordinator or admission requirement. Runtime-balance cancellation, replay and timeout cases pass; live chain acceptance remains separately reported. |
| 12 Conservation | Ledger D/A/L/P/C/W/F and aggregate escrow obligation | Generated legal-sequence/property tests, actual currency backing, rollback on transfer failure, multi-job isolation and both independent-audit examples passed. Large-scale resource/storage admission and additional account edge cases remain deployment review work. |
| 13 Verification levels | V0 designated chain verifier; exact cpu-batch-full-v1 and fixed byte-lm-13m-replay-v1 independent recomputation; existing FL V2 unchanged | Partial V0/V1. Complete fixed-fixture reexecution with artifact evidence; numerical disagreement and unsupported/missing evidence stay INCONCLUSIVE. Real CUDA/two-host acceptance remains pending. Random committee selection, V3 proofs and generic GPU correctness are not supplied. |
| 14 Disputes and availability | Fixed contract heights, challenge deposit and arbiter timeout | Partial. Evidence/reason retention, separate deposits, no-reset deadlines, service-specific maturity and terminal timeouts are implemented. Finality-stall/storage-outage integration and actual arbitration service capacity require acceptance. |
| 15 Bonds/liability | Independent bond pool and cumulative provider liability admission | Provider/verifier/arbitrator liabilities are atomically allocated against native collateral; ceiling rounding, concurrent coverage, unbond guards and self-enrolled role exclusion are tested. Capped equivocation compensation is implemented; real policy-specific auditor fault adjudication remains limited. |
| 16 Slashing/economic deterrence | Receipt signature domains and fixed evidence hashes | Partial signed contradictory-output equivocation proof and capped compensation. Full fault-policy and residual slash routing remain pending. No automatic infrastructure FAIL. Conditional attack-detection and recoverable-penalty experiments not available. |
| 17 CMP/REP/assets | Native CMP integer settlement; legacy REP unchanged | Partial native-only. No GOV issuance. Other settlement assets, oracle haircuts and bridges deferred; no implied stable purchasing power. |
| 18 Pricing/revenue | Fixed-price contract beneficiary and independent audit unit; economics pool accounts | Partial. Typed service lines and maturity, provider/auditor payment, dedicated validator/risk/protocol destinations and failed-main fee exclusion are implemented and tested. The direct local fixed-price slice passed; broader quote assembly and unit-economics reporting still need acceptance. Candidate 80/5/3/2/10 split is not production policy. |
| 19 Delivery incentives | Economics delivery hook and per-job total cap | Partial restricted hook. Proportional batch allocation (including actual funded balance minus ED) and settlement-eligibility port are implemented. Terminal settlement-derived paid-fee eligibility and explicit privileged commercial review are implemented, excluding declared test/protocol-funded jobs. External rebate provenance, independent demand and quality remain trusted-review assumptions; coalition tests require review. Hook arguments are trusted inputs, not independent proof of commercial demand. |
| 20 Supply | Economics transfers existing balances; production candidate caps disabled | Production issuance intentionally unapproved. Opt-in fresh-governed-genesis fixed-supply freeze and privileged-path filters are implemented and tested. Legacy adoption is blocked pending verified migration; inherited-rights inventory and production approval remain external gates. No 1B issuance performed; burns never justify claiming new mint allowance. |
| 21 Budgets/vesting | Economics annual/principal accounting, grant delays, vesting arithmetic | Partial. Funded immutable team allocations/claims, funded committed grant budgets, milestone evidence and earned-income separation are implemented. Cumulative curves, cross-pool anti-reset, bootstrap provenance and complete pool constraints need review/tests. |
| 22 Validator operations | Economics unique-session payment hook and fee pool | Partial hook. Candidate FeeHandler exists but production routing remains unchanged. Completed authority snapshots, governance-attested service awards and delayed unique payouts are implemented. Actual performance-evidence independence and live cost/security-budget measurements remain pending. No fixed APY or assumed production fee split. |
| 23 Governance | Configurable governance origin, delayed grants, bounded admission/grant pauses, disabled defaults | Partial. Typed delayed member tracks, role/conflict snapshots, bounded business-review/award/sealing actions, emergency/recovery, exact upgrade preimages and actual authority filters are implemented and tested. No token-voting system or proof of hidden affiliations is claimed; production authority adoption remains disabled. Sudo is not production governance. |
| 24 Threat model | Regression tests and findings below | Partial. Model covers replay, stale leases, budget races and missing evidence. Hidden affiliations, governance compromise, CMP purchasing-power risk and permanent chain halt remain explicit trust limits. |
| 25 Migration | Append-only runtime interfaces, separate compute domains/accounts, COMPAT/ADR | Pending final compatibility validation. Preserve all existing FL calls/storage and dirty foundation work. Coordinate spec/client/protocol updates, regenerate calibration fingerprints, inventory live obligations before upgrade. No reset authorized by implementation alone. |
| 26 Phases | Controlled local/devnet vertical-slice implementation | P0/P2 engineering work only until demonstrated. P1 real 3–6 hosts/2–3 islands, independent auditors, P3 attack measurements, P4 paid pilot and P5 expansion have no acceptance evidence here. |
| 27 Acceptance | Pallet tests, Python tests, golden vectors, CI checks | Partial; see acceptance matrix below. Single-host mocks cannot replace genuine chain/finality/storage/worker failure injection. |
| 28 Metrics | Component statuses and ledger fields | Partial raw observability. End-to-end throughput, queue/download/run/upload/verify/settlement timings, cold/warm cache baselines, operating cost, independent operators and conditional detection metrics need measured reporting. 70–80% target unverified. |

## Appendices

| Appendix | Required evidence | Status |
|---|---|---|
| A Worked orders | Eight-unit 100 CMP sequence ends W=41/F=59; second example audit W=5/F=95 despite main FAIL; separate deposits/bonds | Rust test `appendix_a_eight_contract_pairs_end_with_41_paid_and_59_refunded` passed independently; independent-audit tests cover main FAIL. The second example W=5/F=95 also passed independently; genuine distributed acceptance remains separate evidence. |
| B Interfaces/signatures | Job/quote canonical contracts, HTTP idempotency, exact receipt bytes, genesis/job/generation binding, direct chain calls, delayed payee rotation | `compute_protocol.py`, `compute_api.py` and `compute_chain.py` provide receipt schema, WSGI/injected API and direct calls. Golden vectors and actual sr25519 receipt verification pass. Funded API creation, actual finalized storage authorization, canonical u64 quote encoding and exact finalized reconciliation are implemented. Signed extrinsic consent replaces detached Job/Quote signatures in the controlled scope; complete deployed loop evidence remains pending. |
| C Candidate parameters | Production-disabled policy, raw units, all documented approval conditions, fixed-height/finality-stall tests | Candidate rates/windows/supply remain unapproved. Tests may select explicit small parameters; they do not authorize production adoption. |
| D Evidence/references | Fixed source baseline and explicit difference between references, code evidence, hardware measurements and approval | Original source design is the requirements source. External protocols and existing CI do not certify new distributed/economic claims. |

## Acceptance matrix and audit follow-up

| Property | Required check | Current evidence boundary |
|---|---|---|
| Conservation | Arbitrary legal operation sequences; backing and per-job equation after every step | Independent Rust run passed actual-transfer backing, 64-case generated operation sequences, issuance preservation and failure rollback tests; an explicit multi-job drain/isolation test also passed independently. |
| Unique settlement | Exact replay, conflicting output, cross-chain/job/generation signatures and lost responses | Shared canonical vectors plus pallet signature/replay cases; not HTTP-only deduplication. |
| Concurrency | Cancel-before-accept, late receipt/expiration, replacement with pending/claimable rights, unbond/challenge | Targeted cancellation, generation, late receipt, unbond/challenge and response-recovery cases pass; distributed race campaigns remain pending. |
| Recovery | Kill worker/coordinator/storage/node; chain stops; finality stalls while blocks advance | Component restart and actual local Docker/TLS lost-response recovery are recorded; multi-host/node/storage fault campaigns remain pending. |
| Audit fairness | Valid audit paid on main FAIL; missing/repeated/fabricated audit unpaid | Parent-linked independent audit contracts and main-FAIL/audit-paid examples pass. Duplicate logical audits are rejected, and required audits count distinct providers; the latest regression run passes. |
| Bounded disputes | Empty complaint rejected; one case; no timer extension; timeout refund | Pallet transition tests pass; independent arbitration availability under load remains unmeasured. |
| Liability | Atomic concurrent admission; no premature release; no double role backing | Exact quote/liability role consent, atomic concurrent role coverage and capped signed-equivocation compensation are tested; other attributable fault classes require separately defined policy. |
| Incentive coalition | All roles share one cap; fee refunds/rebates and protocol-funded jobs excluded | Runtime connects to terminal paid-fee accounting and privileged commercial review; hidden rebates and affiliations remain explicit assumptions. |
| Supply/budgets | Lifetime issuance, burn/no-remint, principal/annual/vesting rounding, routing | Production disabled. Fresh-genesis fixed-supply and governance runtime guards pass focused tests; live legacy migration and production adoption remain unapproved. |
| Upgrade/data | Legacy decode and balance/liability continuity; retention until final closure | Full suite results are separately recorded; live migration rehearsal pending. Artifact concurrency tests cover both local adapter and authenticated HTTP publication/download retention. |

## Final source-review findings and evidence

The reviewed source closes the identified job/unit authorization binding,
clock-domain confusion, stale finalized-head refresh, artifact publication and
retention races, cancellation-before-accept, evidence retention, third-party
role squatting, actual-funded subsidy scaling, and fixed fee-destination issues.
Quote encoding now uses this runtime's **u64** block number; the golden test
uses that actual layout. Provider receipt signatures are verified across Rust
and Python. API configured startup imports the runtime support window correctly,
pins client certificate identity, and rejects unsafe secret files.

Commercial subsidy eligibility requires terminal customer accounting, successful
compute, actual paid protocol fees and explicit privileged commercial review.
This review remains responsible for external rebate/provenance assumptions.
Protocol revenue maps to economics pool 7, validator fees to its fee pool, and
risk fees to a separate sovereign account. Session snapshot recording emits a
persistent failure record/event instead of silently discarding errors; failed
snapshots cannot authorize service payments. Economics policy caps and runtime
eta remain zero, and no candidate production supply is issued.

Normal signed users can finalize, claim, refund and unbond without the
coordinator or an admission-enabled flag. Pending API operations retain their
original request and reconcile exact finalized create/reserve/receipt/cancel
state, without rebroadcasting an unknown mutation. The authorization reader uses
finalized Timestamp.Now, including on first startup. A durable local-dev worker loop now consumes outbox jobs, persists signed receipt
intents and reconciles finalized settlement. Its fixed-deadline/rejected-result financial cleanup, long-running inventory
refresh, fair polling and periodic retention sweep are implemented and tested. These controlled service
interfaces do not establish independent operators or GPU correctness.

Independent checks performed by this auditor:

- Remote extension: worker **12 passed**, durable receipt signer **12 passed**,
  and latest concrete remote coordinator **10 passed** with an actual isolated
  PostgreSQL fence reader. The coordinator suite includes real CPU training and
  inference subprocesses that remain INCONCLUSIVE without signing. These tests
  use chain authorization/delivery fixtures, not remote real-chain settlement.
  The independently inspected TLS/Docker lost-response report and its explicit
  mocked-chain boundary are recorded in `COMPUTE_REMOTE_DESIGN.md`.
- Settlement: **27 tests passed** in the latest independent run, including
  64-case generated transition sequences, actual escrow backing and rollback,
  multi-job isolation, both Appendix A outcomes, canonical receipt/quote vectors,
  real signature verification, dedicated fee routing, fixed equivocation cutoffs and duplicate-audit admission.
- Economics: **21 tests passed** in the independent combined pallet run. The
  economics owner subsequently reports **22 passing** after session failure
  recording; that additional case was source-reviewed, not independently rerun.
- Python: artifact/executor/verification/control component tests passed. The
  latest protocol/API/client run passed **41 tests**, with the real socket test
  deselected; that mutual-TLS test passed independently with loopback permission.
  The client owner reports **52 focused tests** after further recovery cases.
  Counts from overlapping runs must not be added as unique test totals.
- Production-spec validation passed on the checked-in patch using the existing
  seed-policy allowance and rejected a temporary copy enabling compute. Seed
  calibration provenance is still explicitly unverified.
- Full workspace/runtime integration pass and live PostgreSQL concurrency tests
  are reported by their owners; this auditor has not independently rerun them.
  Owner-run Rust/WASM/raw-spec evidence is recorded separately in
  [the governance validation report](evidence/compute-governance-rust-validation-2026-10-31.md).
  Reading that report is not an independent full-workspace or fleet regression.

The opt-in executor test uses real Docker with a simulated chain authorization.
`compute_cluster_smoke.py` instead reads real finalized chain state and uses real
PostgreSQL/Docker, but runs two logical islands on one host. Closing and reopening
its control client demonstrates durable reconstruction, not killing a
coordinator process. Its designated verifier is an in-process deterministic
checker. A final PASS report must be inspected before citing that driver as
successful integration evidence. Neither path proves multi-host fault isolation,
independent commercial demand, hardware calibration or economic sustainability.

The auditor additionally ran the new service/inventory/admission Python tests:
**16 passed**. Source review confirms finalized timestamp and canonical account
normalization in the admission cache. Initial loop review found missing timeout
and rejected-result cleanup plus stale inventory refresh; these now have fixes
and specific regressions. Independent final port/loop/artifact/executor/verifier
run: **38 tests passed**. The concrete port deliberately supports only standalone
Compute integer-sum contracts, not fee services, paid-audit child execution, GPUs
or arbitrary workloads. Artifact obligations use unique reservation IDs; bounded
rotating maintenance preserves pending child evidence and eventually revisits
retention grace without blocking financial exits.

## Real integration result inspected

The direct-driver report at
`/workspace/compute-smoke/1a85d664689a4759975012cdbc655582/result.json`
was independently inspected: **PASS**, 22 finalized transaction records, 13
ledger/backing snapshots, no unexpected dispatch failures, and exactly
3,000,000,000,000 raw deposited = 2,000,000,000,000 paid +
1,000,000,000,000 refunded. All reported escrow balances cover their aggregate
obligations. This is real local chain/PostgreSQL/OCI integration on simulated
one-host islands. That earlier runtime image does not establish live acceptance
of the subsequently added governance/supply code, even though the unreleased
bundle still uses spec 51. The later shared WorkerLoop run and final complete suite are
recorded in [COMPUTE_VALIDATION.md](COMPUTE_VALIDATION.md); do not infer their
outcome from the earlier direct-driver report.

The entire design is **not implemented**. Remaining engineering includes scaling
the bounded remote transport and checkpoint storage, broader validated workload
adapters and workload-specific verifiers, qualified GPU DDP/FSDP/checkpoint
recovery, verified legacy supply migration and production governance adoption,
benchmarked weights and storage growth, full operational metrics/admission limits,
and multi-host failure
campaigns. Hardware calibration and economic demand/attack/cost measurements are
additional acceptance requirements. The current controlled dev slice does not
authorize production deployment, issuance or candidate economic parameters.

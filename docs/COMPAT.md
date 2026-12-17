# FLChain Interface & Compatibility Inventory

## Current candidate — runtime 59 / FL protocol 14

[ADR 0096](adr/0096-global-shard-capacity.md) makes concurrency a limit
across all retained tasks. TaskRegistry storage changes from version 1
to 2. The Python client accepts spec 59 only. Calls, existing SCALE
records, signatures, proofs, receipts, wire fields, transaction version
and the global FL version are unchanged. Rebuild the client and verify
the actual worker and verifier fingerprints before assigning work. The
worker code and supported runtime range are both fingerprint inputs.

| Added TaskRegistry interface | Meaning |
| --- | --- |
| `WorkerAssignedShards(AccountId)` | Blake2_128Concat map to `u32`, zero by default. Each retained shard position counts once, including while draining or inactive. |
| `AssignmentMigrateCursor` | Optional `u64` task ID at the last committed raw key. This is hash order, independent of the numerical IDs. |
| `AssignmentMigrationBlocked` | Boolean storage flag, absent normally. An event of the same name reports a rolled-back migration page requiring investigation. |
| `AssignmentCapacityInvariant` | Appended error for inconsistent rows, counters or arithmetic. Existing event and error indices retain their meaning. |

A failed or capacity-blocked attempt leaves no new pin or partial
schedule. A successful queue crank can return zero assignments. Query
`TaskAssignments`, the account limit and occupancy at **one finalized
head** after migration. Reducing a declaration below existing occupancy
or leaving the registry never erases it. Existing overcommit can exceed
the declared maximum. Remaining capacity floors at zero.

### Upgrading to spec 59

1. Keep rewards halted and stop provisioning. For chains older than 58,
   follow the drain and signature cutovers below first. A direct Wasm
   upgrade from a drained spec 54 still runs the intervening migrations.
   Do not convert old threshold groups in place. Archive a finalized
   snapshot, the exact clients and outstanding evidence.
2. For a 58 source, enumerate retained schedules and verify assignment
   status, matching task IDs, shard bounds and unique holders per shard.
   Reconcile pending and active tasks. Preserve all existing placements,
   including repeated accounts, inactive owners and jobs draining across
   epochs. Existing audit policies and unfinished journals still require
   their pinned replay context. A counter migration cannot convert their
   clients or recalibrate a policy.
3. The v0 active-task walk, if needed, finishes at v1. While below v2,
   creation, assignment, completion requests and completion are gated by
   `StorageMigrationInProgress`. The epoch observer makes no assignments.
   The v1 walk processes at most two retained tasks per hook, with up to
   two calls on the upgrade block. After the last row the walk must see
   the end of the prefix. An exact final page needs a further probe.
4. Check the raw registry version `0x0200`, absent cursor, clear blocked
   flag and per-account counts against all retained rows at finality.
   Test restart. On any discrepancy keep admission closed and preserve
   the snapshot. A malformed page needs a reviewed repair upgrade with
   the previous cursor and counts intact. Never assume an absent cursor
   alone means success. A disposable development chain can reset to new
   genesis. After new assignments or releases, reverting Wasm alone
   would invalidate the index. Restore a coordinated snapshot and
   reconcile off-chain state before any rollback.

See the [upgrade exercise](testing/runtime-upgrade.md) and
[capacity exercise](testing/signed-capacity.md). Neither authorizes
reward activation or an automatic migration of a live operator's state.

## Runtime 58 / FL protocol 14

[ADR 0095](adr/0095-five-worker-shard-capacity.md) raises assignment to five
distinct holders per shard and decouples 320 active workers, 64 queued tasks
per epoch, eight attempts per crank and 80 placements per task. The
spec 58 client supports that runtime only. No changes to call indices, element encodings,
wire fields, receipt or signature/proof domains. FL stays at 14. The
[batch vector](../protocol/batch-leaf-v1.hex) remains authoritative.
Python supplies the signed leaf list as the single member of the
metadata's `BoundedVec` composite. The encoded call still contains one
compact vector length. Rebuild the client and recompute its runtime
fingerprint before rehearsing real votes.

PoTT fingerprints cover literal source bytes. Fresh checkouts now pin LF
for the Python replay sources even on Git installations using autocrlf.
Existing worktrees can retain their previous line endings. Stage a clean
checkout of the target revision, recompute the profile from the actual
distribution and compare before declaring it. Do not normalize the hash
input or reuse a policy merely because the Git commit matches.

The FL wheel and source distribution now include the checkout's
`scripts/verifier_loop.py` under `flchain_fl/_profile_sources/`. The
profile still uses the same 46 logical source keys and hashes raw bytes.
The 45 package sources are read from the imported package. A checkout
reads the repository's verifier. An installed wheel reads its own copy.
A running verifier checks its own bytes against that input before
declaring a fingerprint or using it for replay. Missing or mixed sources
must be corrected before resuming voting.

This fixes fingerprint derivation outside a source checkout. The changed
Python sources change the fingerprint value. Recompute it for every
distribution and check the pinned policy before switching workers and
verifiers. Drain prior work or retain the exact old clients for those
liabilities. Existing calibration evidence does not carry over. There
is no storage, runtime version, wire format or digest algorithm change.
For a locally built wheel, run
`python scripts/check_fl_wheel_profile.py path/to/flchain_fl.whl`
with the actual wheel filename to compare an isolated installation with
the checkout. This tests source parity only. Numeric and dependency
settings still have to match.

Individual transport chunks use payload protocol 5.
The aggregator issues the complete-vector V3 receipt at version 8. The
name `completion_v6` in smoke summaries refers to the sentinel semantics
introduced in protocol 6. The SDK recognizes completion versions 6, 7 and
8. Aggregation call 11 also requires equality with the runtime's global FL
version. The intersection is empty under FL 13 and 14. A valid receipt in
a worker journal does not demonstrate a usable on-chain omission claim.
Do not enable this path by changing a client default. Any future mapping
needs a separate compatibility decision and cross-language vectors.

The opt-in V2 batch path adds private local fields to `replay.json`. It
persists the complete signed leaf, the post-charge accountant snapshot
and, when needed, a one-time recovery marker. These fields never enter
SCALE, the relay payload or the signed digest. Older workers reject these
extended journals. Drain pending batch work before downgrading, and keep
each journal with its DP, VRF, transcript and audit state. An older journal
without a signed leaf cannot authorize an automatic owner resend.

* Wider bounds retain the SCALE vector encoding. `ActiveWorkers` grows
  from 64 to 320, `TaskAssignments` and `VerifiedCommitments` from 64 to
  80. The latter now holds the most recent submitted epoch. The same
  80-entry bound also applies to the V2 presence vector, legacy cohort
  index and delayed-selection bucket. `PendingAudits`, `OpenAuditChallenges`
  and `AuditResults` grow to 320. Opening cleanup covers 80 entries.
* New `FlPow.ArchivedCommitmentEpochs(task)` enumerates up to three
  retained pages. `ArchivedCommitmentPages(task, epoch)` holds one optional
  vector per listed epoch. Query all maps at one finalized head. The
  directory can rotate. FlPow appends `CommitmentHistoryFull` and
  `CommitmentHistoryInconsistent`. Call 5 prunes one eligible page per
  invocation and call 7 prunes final results. Both retain the signed floor.
* Below five openings the production cohort enters the evidence gate.
  A replay does not create a clean statistical result for a small sample.

* The worker derives its signed audit mailbox label from the account's
  public key and the runtime's `System.SS58Prefix`. The development chain
  decodes prefix zero while a fresh signer normally displays prefix 42.
  Different strings would select different journal and object keys. Neither
  the schema nor the signature domain changes. Drain existing work and retain
  its original journals before the cutover. Do not rename, discard or sign
  another envelope for an already anchored digest. Recompute the runtime
  fingerprint with the upgraded client before provisioning fresh tasks.
* A client with a V5 context reader now waits for the finalized beacon even
  in development. Configure the durable spool and raw write-once store.
  Protocol-3 test mailboxes must explicitly omit the V5 context reader.
* The worker can continue polling the current upload during a finalized
  replay hold. A confirmed hold on the same attempt renews its ordinary
  watchdog, bounded by one 5,400-second seed wait. After release, the same
  attempt can poll in windows of at most 30 seconds without rearming the
  watchdog. Another window needs finalized progress below the original
  phase deadline. The worker rechecks the release at seed receipt. The
  wire format and completion requirements stay unchanged. Recompute
  the runtime profile fingerprint before replay.

### Upgrade procedure

1. Stop new submissions and tasks. Drain pending and assigned three-holder
   tasks on the old runtime, including final openings, attestations,
   settlement, delayed selections, votes, appeals, collateral and retained
   obligations. Reconcile journals, retire old threshold state only after
   finality and preserve evidence. Keep rewards halted.
2. For disposable development chains reset to fresh genesis if a complete
   drain cannot be demonstrated. Never widen a live assignment in place.
   Mixed-epoch old vectors remain readable and prunable. New writes reject
   mixed history. There is no unbounded scan or live roster conversion.
3. Upgrade all nodes and clients together. A direct jump from 54 still
   needs the 55 queue migration, 56 verifier index and 57 FL-14 transition
   below. Check repeat hooks and compare against a [signed staged rehearsal](testing/runtime-upgrade.md) before
   live use. Recreate tasks with fresh five-holder contexts and verify
   finality, page rotation and recovery. After new data is written, rollback
   requires a pre-upgrade snapshot and coordinated reconciliation.

## Runtime 57 / FL protocol 14

See [ADR 0094](adr/0094-commitment-batches.md). Spec 57 builds on spec 56.
fl-pow adds `submit_commitment_batch` (call index 21): an assigned worker
posts up to `MaxBatchLeaves` (32) commitments, each signed by its own worker
over `FLCHAIN-BATCH-LEAF-V1`, FL version 14, the genesis hash and the commitment. New
errors `EmptyCommitmentBatch`, `InvalidLeafSignature`, `BatchLeafMismatch`
and `BatchLeaderNotAssigned` and the event `CommitmentBatchSubmitted` are
appended after the existing variants. `submit_commitment` behaves as before.
No storage item, existing call index, event or error changes.

Python accepts spec 57 only. The new signature domain requires FL 14.
The sr25519 worker signs Blake2b-256 of a *single* SCALE tuple of the domain
byte slice, global u32, genesis byte slice and normalized commitment.
See [the shared V2 vector](../protocol/batch-leaf-v1.hex) for the preimage,
digest, MultiSignature and one-leaf call arguments in order. The ordinary
VRF format and receipt subprotocol versions remain unchanged.

Global FL version affects round context and seed derivation. Drain live
rounds, pending commitments and disputes before upgrading all nodes and
daemons, or reset the development chain. Invalidate unsigned queues and
re-sign unresolved leaves only after reconciliation. SelectiveOmissionV3
still requires global equality and a 6–8 evidence version. That pre-existing
path is unavailable under both 13 and 14. Keep it disabled pending a
separate evidence-version mapping review. Do not widen accepted signatures.

## Runtime 56 / FL protocol 13

See [ADR 0093](adr/0093-verifier-fingerprint-index.md). Spec 56 builds on
spec 55. `pallet-task-registry` adds two storage items,
`VerifiersByFingerprint` (fingerprint to eligible verifiers in
`VerifierList` order) and `VerifierFingerprintIndexBuilt`; the upgrade fills
the index once from the registry. fl-pow committee draws read the index and
pick exactly the committees the old scan picked. Weights change: the
committee draw, `open_audit_challenge` and `retry_audit_committee` cost less;
verifier bond calls and slashing paths cost a little more. No call index,
event, error or SCALE layout of an existing item changes.

A saturated inconsistent index rejects the mutation with the existing
`TooManyVerifiers` error. Reconcile against the registry and rebuild.

Python accepts spec 56 only. FL protocol stays 13. Upgrade node and daemons
together.

## Runtime 55 / FL protocol 13

See [ADR 0092](adr/0092-measured-weights-and-metered-audit-queue.md).
`DbWeight` is now `RocksDbWeight`, and the fl-pow and aggregation hot-path
weights come from benchmarks with a 3x compute margin. Fees change: most
hot-path calls cost less; calls whose hand-tuned weights left out storage,
such as rewards batch settlement, now cost more per item. Rewards
`MaxRewardRecipients` drops from 32 to 16 so one settlement batch still fits
an extrinsic; larger `max_recipients` arguments are clamped, and the Python
driver now defaults to 16.

fl-pow replaces the per-height `PendingAuditSelections` buckets with an
unbounded FIFO queue (`AuditSelectionQueue`, `AuditSelectionQueueLen`,
`AuditSelectionEntropy`, `AuditSelectionCursor`) drained by weight in
`on_initialize` (`AuditResolutionBudget`) and `on_idle`. Its storage version
moves from 0 to 1; the migration moves queued legacy buckets in height order.
A submission no longer fails because 64 commitments already landed in the
same block; the new `AuditQueueCongested` error is appended last, so existing error indices are
unchanged. No call index, event field or SCALE layout of an existing item
changes.

Aggregation adds `AnomalyRequestRetries`, an optional bounded task/shard
subset of the frozen cohort. It starts empty and changes no existing encoding.
Drain outstanding pre-upgrade anomaly gates first. No old failed requests
can be inferred from missing verdicts. Monitor cursor progress and reconcile
old buckets, pinned heights, counters and collateral before resuming work.

Python accepts spec 55 only. FL protocol stays 13: no wire, receipt or
proof-domain change. Upgrade node and daemons together.

## Spec 54 replay and declaration revalidation

[ADR 0089](adr/0089-spec54-revalidation.md) retains runtime 54, FL protocol
13, all existing SCALE bytes, storage, domains and replay tolerances.
The Python RPC client now supplies the one-field metadata wrapper for the
worker and verifier fingerprint vectors. The CUDA routing probe now
places decoded inputs on the model device. Before starting new V2 work,
a Substrate PoTT worker verifies its dataset eligibility, root and sample
capacity at the finalized receipt head. These sources contribute to the
runtime fingerprint. Rebuild matching workers and verifiers and
repeat calibration and validation before assigning a new policy. Do not
reuse old profile attestations. No chain migration or reset is needed.

## Dependency security update

Runtime 54 and FL protocol 13 keep their existing wire encodings and storage.
Node builders must use the committed Cargo lock and [SDK backports](../chain/vendor/README.md).
The CPU worker, gang preflight and bounded CPU comparison process now require
PyTorch 2.13.0. Rebuild the images together and requalify CPU replay before use.
The separate CUDA reference remains on the reviewed 2.10.0+cu128 profile.
Historical evidence applies only to the recorded environments. No workload,
replay tolerance, signature domain or reward rule changes.

Install `flchain-fl[substrate]` for RPC. The package now includes a
[private client](../fl/flchain_fl/_substrate/README.md) and no longer installs
the top-level `substrateinterface` module. Runtime profiles bind the client
source hash under the existing `substrate-interface` key. Regenerate calibration
evidence for the exact worker and verifier image. Flower simulations require
1.46.x and the general model runner requires Transformers 5.27.1.

## Runtime 54 / FL protocol 13

See [ADR 0088](adr/0088-onchain-reward-kill-switch.md). Adds
`ComputeGovernance.RewardsHalted`, genesis `rewardsHalted` and appended Action
variants `HaltRewards` (Emergency) / `ResumeRewards` (Recovery), with
`RewardsHalted` / `RewardsResumed` events and `InvalidRewardState`.
Consumers add `RewardsActive: Get<bool>`;
rewards, economics and settlement add `RewardsHalted`, and task-registry adds
`RewardBearingTasksHalted`. Existing call and enum indices are preserved.
Aggregation adds `RewardAlignmentRetention: Contains<(TaskId, u32)>`, wired
to the rewards task/epoch liability index. Round pruning removes alignment
only when no recorded reward contribution needs it, including epochs run
entirely while halted; pre-halt alignment survives until resumed settlement.
This cleanup adds no storage or storage migration.

Reward audit tallies require a live per-task contribution, independently of
the current halt state. `Rewards.EpochAuditFailureOverflowPresent` is a new
bounded worker/epoch flag preserving deferred slashing for unindexed task
overflow without recording reward audit tallies for those tasks. It defaults
to false and is removed with worker settlement state. Existing overflow
failure tallies remain recognized, so no storage rewrite is required.

Python accepts spec 54 only; its switch query fails closed and task creation
refuses nonzero budgets while halted. FL protocol stays 13: no wire, receipt
or proof-domain change.

The compute-governance storage-version migration from 0 to 1 sets the halt
on upgrades from <54; fresh genesis uses the configured value. Production
and public-testnet candidate genesis halt rewards; dev/local remain active.
Pre-halt rights survive and resume, but unsettled epochs/liabilities continue
to block unbonding while halted; halted verified commitments create no reward
contribution or escrow draw. Drain audits, contributions and rounds **before**
upgrading, or explicitly reset the test/development chain as in the v0.5.0
notes; halting is not a drain or liability waiver. Upgrade node and daemons
together and regenerate fingerprints/schema-2 B4 calibration evidence. The
production patch has no governance members: resume requires governed
genesis/upgrade provisioning and Recovery-track approval. No deployment,
network migration or fleet certification is claimed.

## Audit-risk fixes: runtime 53 / FL protocol 13

See [ADR 0087](adr/0087-audit-risk-fixes.md). That revision required spec53
clients; current compatibility is above.
Admission enforces an absolute training-step cap and whole-base-reward task
budgets. Committee timeout works without policy/beacon; anomaly re-audits
atomically reserve K and fail closed when unfunded. Alignment clips peer terms;
PASS reliability can reach 10000. Task-registry adds the MaxTrainSteps Config
constant, wired to fl-pow's cap. No storage/SCALE, call, error/event index,
wire, receipt or signature/proof-domain change; FL protocol stays 13.
Drain outstanding selections, audits, contributions and rounds before upgrade.
Finish/refund legacy oversized-minimum or fractional-budget tasks, or explicitly
reset a development chain. No storage migration is required. Upgrade all daemons
and regenerate runtime fingerprints/calibration together. This is not a
production deployment or hardware-fleet certification. Open worker admission
remains unsafe until an availability receipt exists; first launch requires
permissioned workers and independently operated permissioned verifiers.

## GCS audit-reveal runtime-source inventory (ADR0086)

The native GCS adapter is included in `runtime_profile.RUNTIME_SOURCE_FILES`;
shared audit-store/worker source changes also affect the derived fingerprint.
Regenerate B4 fleet fingerprints and calibration for the exact frozen
commit/image before deployment. This is an additive transport choice, not a
runtime/spec, FL protocol, storage, call-index, receipt or signature-domain
change; no chain migration or reset is introduced. Existing calibration must
not be reused. Live GCP and multi-host acceptance are still outstanding. See
[ADR0086](adr/0086-gcs-audit-reveal-backend.md).

## Historical mathematical review candidate: runtime 52 / FL protocol 13

[ADR 0085](adr/0085-best-first-continuous-rollout-replay.md) replaces the
continuous window's 64-path cap with a 64-expansion best-first replay budget.
Guided rollout misses and exhausted budgets remain INCONCLUSIVE; calibration
records guided status and work counters. No runtime/SCALE/wire or FL protocol
version changes. `transcript_audit.py` is fingerprinted, so upgrade daemon
declarations together and rerun B4 against the final modelRuntimeFingerprint;
previous fleet evidence does not cover these sources.

See [ADR 0084](adr/0084-math-review-economic-and-statistical-boundaries.md).
That revision required spec52 clients; current compatibility is above.
MissingAuditReveal appends SlashReason index 7;
existing enum indices and call indices stay intact. RoundAuditPending and
AbortedAuditEpochs are additive storage. MAD only requests cohort-wide audits;
final evidence gates aggregation and aborted epochs do not settle.
Three uniform audit anchors plus a contiguous window now require five distinct
openings. FL13 changes RoundContext bindings and step selection; the separate
V5 reveal envelope's subprotocol version 8 remains unchanged. Calibration
report/candidate/manifest schema is 2; old calibrations must be regenerated.
Cohort floors remain 3/5, capacities 64. Drain outstanding audits, contributions
and rounds before upgrade, or explicitly reset the development chain. Upgrade
all daemons and regenerate fingerprints/calibration together. No network
migration, reset, deployment or hardware-fleet certification was performed.

The compute sections below record the interface changes relative to their
original spec51/FL12 baseline. The combined candidate requires spec54/FL13.

## Experimental two-host general GPU service (ADR0082)

Adds opt-in local-dev GPU profiles and separate replay endpoints; controlled-network
activation remains rejected despite the bounded tiny GPT-2 physical development
service PASS. Large-model capacity and injected crash recovery remain unqualified. Existing gang v2,
checkpoint delivery, receipt domains and chain runtime are unchanged. General-model
snapshot runtime identity now includes the rank exchange module: old snapshots
must use their original source; no silent cross-source restore or migration.
Original fixed CUDA files and numerical tolerances are unchanged. See
[ADR0082](adr/0082-general-two-host-gpu-candidate.md).

## Opt-in general CPU configured service (ADR0081)

`general_profiles` adds operator-installed exact model/input/resource descriptors
to the existing registry. The new service policy uses isolated same-image CPU
replay and existing checkpoint-v2, mTLS, signer and settlement interfaces. Both
worker and coordinator must install identical profiles and image pins. The
coordinator additionally requires `general_reference_workspace` and sufficient
leases for training plus replay. Absent profiles remain inadmissible. No runtime,
receipt, FL protocol, historical descriptor or tolerance change. See
[ADR0081](adr/0081-general-model-configured-service.md) for the bounded scope.

## General-model development fault driver (ADR0080)

`general_lm_chain_smoke.py --suite faults` adds opt-in destructive process-fault
injection confined to its own signer child and private development jobs. Default
baseline cases remain available. No library, chain, receipt, registry, snapshot
format, tolerance or migration change. The private signing helper is not a
public service or production admission path.

## Finalized general-model development authorization (ADR0079)

Adds a CPU local-dev signing gate over finalized job/unit terms and the durable
attempt/publication fence. A native CPU development-chain acceptance script uses
existing receipt v1, checkpoint-v2 CAS and settlement calls, including terminal
cleanup. No runtime, storage, receipt domain, FL protocol, tolerance or funded
workload registry change. Not a generic production admission policy. See
[ADR0079](adr/0079-finalized-general-model-settlement.md).

## Rank-local experimental checkpoints (ADR0078)

Explicit `--checkpoint-version 2` adds per-rank tensor/optimizer files and a
`checkpoint.json` root instead of full `checkpoint.pt`; v1 remains the default.
Resume requires identical source/runtime/spec/topology; no automatic migration
of historical source fingerprints or resharding. Existing checkpoint-v2 CAS,
receipt v1 bytes/domains and runtime spec51/FL12 remain unchanged. The CPU-only
local-dev receipt adapter is not a funded-registry entry. See
[ADR0078](adr/0078-rank-local-checkpoints-and-development-receipts.md).

## Experimental general causal-model CLI (ADR0076)

`flchain_fl.general_lm` is an offline diagnostic runner, not a funded workload
or paid verifier. Experimental full-state snapshots and offline CPU replay add
no settlement acceptance rights. Its local specification/output is experimental. Existing runtime,
FL protocol, receipts, transport, fixed CUDA baseline and tolerances are unchanged.
No migration. See [ADR0076](adr/0076-experimental-general-causal-models.md).

## Compute transport recovery (ADR0075)

The workflow queue adds nonterminal `draining` for cancelled units awaiting
financial closure before local execution authorization. Existing text storage
needs no migration. Update controllers together; old controllers would mark this
scope terminal too early. The new loop rechecks legacy cancelled cursors with
a financial port, without manual row edits. The chain contract and payment
rights are unchanged.

Configured WebSocket compute clients retry only explicitly read-only RPCs, once
following reconnect. Ambiguous submissions remain journal-reconciled and are not
automatically replayed. Generated development PKI now includes SKI/AKI; existing
certificates are unchanged, and newly generated identities require distributing
new fingerprints. No runtime, receipt, wire, storage or CUDA-policy change.
See [ADR0075](adr/0075-compute-connection-recovery.md).

## Bounded CPU DDP replay (ADR0074)

Opt-in `byte-lm-ddp-cpu-replay-v1` covers the fixed two-rank CPU profile,
1–50 steps, through independent full replay. Optional operator `gang` configuration
uses existing mTLS agents and checkpoint-v2 delivery. All endpoints need the same
installed descriptor/source. Existing receipt/chain/wire interfaces remain
spec51/FL12; no storage migration or CUDA policy/tolerance change. See
[ADR0074](adr/0074-funded-cpu-ddp-replay.md). Hardware and funded acceptance require
separately recorded actual runs; unit tests are not that evidence.

## CPU/Gloo job timing (ADR 0073)

`byte-lm-ddp-train-v1` accepts the optional `distributed.collective_timeout_seconds`
for CPU/Gloo. Older executors reject the added field. Existing manifests use
`timeout_seconds` for both limits. Update the controller and the rank images
together before submitting a manifest with the option. The workload digest binds
both limits. The existing runtime and receipt interfaces use spec51/FL12.

## Opt-in local weight packet v1 (ADR 0072)

Local sync/async operator APIs and CLI support `flchain-local-weights-v1`
(`FLWGT01` magic), with authenticated-context/digest binding, lossless XOR+Zstd,
and full fallback for missing cache or insufficient savings. Existing NPZ CLI
remains supported. This local file format is not accepted by chain/FL gRPC or
compute checkpoint-v2 endpoints. Their wire formats, receipt domains, runtime,
and protocol stay spec51/FL12; no storage migration. See
[ADR0072](adr/0072-local-weight-delta-transport.md).

## Fixed byteLM replay policy (ADR 0070)

`byte-lm-13m-replay-v1` is a new opt-in funded policy for the exact 13M fixture.
It performs independent full CPU replay of CPU/CUDA result artifacts. Numerical
disagreement remains INCONCLUSIVE pending hardware calibration. Existing policies
are unchanged. Use existing v2 sharded delivery for the ~103.5 MB checkpoint.
No wire, receipt, signature/proof domain, descriptor, storage or runtime interface
changes: retain spec51/FL12, no migration. See
[ADR0070](adr/0070-fixed-byte-lm-training-replay.md) for the exact contract and
hardware acceptance boundary.

## CUDA reference policy (ADR 0071)

`byte-lm-13m-cuda-replay-v2` is a separate opt-in funded policy for the exact
CUDA fixture. Full independent CUDA replay retains rtol=1e-5 / atol=1e-6 and
all optimizer checks. Legacy v1 is not upgraded. Static operator configuration
selects the trusted interpreter, physical GPU UUID and shared executor journal;
unknown/unavailable references abstain. No wire/runtime/signature changes:
retain spec51/FL12. The local executor journal adds `cuda_references`; its shared
`gpu_allocations` table is unchanged. See [ADR0071](adr/0071-cuda-reference-replay.md).

## Compute source release: runtime 51 / FL envelope 12

ComputeSettlement, ComputeEconomics and ComputeGovernance append indices 16, 17
and 18; old pallet and call indices remain intact. Native compute receipt/quote/provider v1
use separate domain-prefixed fixed SCALE encodings; runtime block heights are
u64. `protocol/compute-v1-vectors.json` is shared Rust/Python evidence.
No old payload, threshold-unmask or audit-reveal subprotocol number changes.
Python clients accept spec51 only; update all daemons together. New compute
admission is enabled only by the explicit development genesis, not production.
Production economics policy is zero and issuance is unchanged. No network reset
or production migration is performed. See ADR0063 and COMPUTE_DESIGN_COVERAGE.

The same unreleased bundle now includes explicit identified-member governance
and an opt-in, fresh-genesis-only fixed-supply guard (ADR 0065). It retains
spec51/FL12; this is not a second released interface increment. Governance
calls 0–5 are propose, approve, execute, cancel, expire and execute_with_preimage.
The new `FLCHAIN_COMPUTE_GOVERNANCE_V1` domain binds typed actions, evidence,
recusals and frozen electorate/policy; existing receipt/quote and FL domains do
not change. Genesis `council_members`, `safety_members` and `track_policies` default
empty, so no candidate threshold, production electorate or issuance is adopted.

New ComputeGovernance storage holds the fail-closed authority latch, adopted
track policies, immutable proposal snapshots, total/per-track active counters,
emergency window/incident ceilings and upgrade/supply approval records. Live
capacity is bounded per track; terminal records are retained for audit. Typed
execution preserves existing contract terms and funded budget limits. Exact
upgrade preimages must match the approved BLAKE2-256 hash and pass checked
System::set_code; no arbitrary RuntimeCall dispatch is exposed. Once governance
activates, every Sudo call and raw System code path is filtered. Emergency
admission is an overlay: resume cannot clear baseline or legacy pauses, and
settlement exits remain available.

`ComputeSupply` is a protected raw-storage namespace, not pallet index 19.
`FreshGovernedGenesisV1` records a complete fresh-genesis account/issuance audit;
`FixedSupplyAdoptionV1` records one exact delayed supply-adoption action. Empty
governance genesis and legacy upgrades receive no provenance. Existing-network
adoption is therefore blocked pending a separate reviewed migration; no baseline
reset/import or production migration is implemented. Adoption mints nothing and
freezes known mint/forced-issuance entrances; burns never restore mint capacity.
Raw namespace forgery/deletion is rejected even before adoption. See
`COMPUTE_SUPPLY_GOVERNANCE.md` for the runtime-composition/upgrade authority limit.

No checked-in production genesis adopts governance or supply. Treat all new
storage as part of this unreleased source bundle: a live network needs an
explicit migration or controlled testnet reset and accepted-rights review, not
an assumption that default genesis initialization reconstructs legacy state.

The historical spec50 baseline below describes the prior interface.

### PR #133 corrections within the unreleased bundle (ADR 0066)

ComputeSettlement appends calls 20 `approve_role_contract` and 21
`withdraw_role_contract`, each with `(job, unit, role, quote_hash, liability)`.
`RoleApprovals` binds verifier/arbitrator consent to the offered quote and the
role's snapshotted liability; `accept` atomically consumes both approvals. Role
registration alone no longer authorizes any collateral lock. New
`MaxContractDuration` bounds `arbitrate_by` from reservation time (development
runtime: 43,200 blocks); existing financial exits remain ungated. Existing
Contract/Unit/receipt encoding, call indices and old error/event indices remain.
Previously accepted orders keep their terms and liabilities; this change does
not retroactively shorten them or fabricate consent. Earlier development chains
need an accepted-rights inventory and drain/reconciliation or an explicit reset.

Governance Action variants 0–8 retain their encoding. Append 9
`AttestCommercial`, 10 `AllocateTeam`, 11 `AttestSession`, 12
`SealDeliveryPeriod`, and 13 `ReconcileEconomicsCommitments`. These use the
delayed Treasury track and explicit object/evidence/amount commitments with
bounded recipient/job vectors and conflict checks. Runtime policy remains zero
outside explicit test configuration; adding an action does not adopt budgets.
Action-specific conservative weights include bounded underlying unit scans;
proposals whose execution would exceed normal-block limits are rejected before
storage. These bounds are not a substitute for production weight benchmarks.

ComputeEconomics adds aggregate commitment accounting and a genesis ledger
version marker, plus calls 11 `seal_delivery_period` and 12
`reconcile_commitments`. New storage is `CommitmentLedgerVersion`,
`TotalCommitted`, `DeliveryPeriods` and `DeliveryAllocations`; existing events
retain their indices. Earlier development storage without that marker must undergo
the explicit bounded, evidence-bound commitment reconciliation before new
commitments or spending; absent totals are never assumed zero. Existing grant
and session award encodings keep their approval year, which now remains their
budget year when mature claims cross a calendar boundary. Delivery rewards need
a sealed closed-year allocation; keeper calls can no longer pick a fresh scaling
denominator or permanently consume a zero-funded job's eligibility.

The local API preserves generation-1 chain IDs and adopts a domain-separated
deterministic ID for later generations. Immutable journal mappings retain every
generation. Legacy bindings/transaction intents with ambiguous reservation
ownership fail closed for reconciliation, rather than being silently rebound.
The workflow and chain-write journals retain historical generations separately;
they never delete chain Units or replay an old generation's receipt into a new
one. Existing JobSpec and native receipt/quote v1 canonical bytes are unchanged.

V1 artifact grants keep their wire encoding but now require an immutable durable
execution-output plan before issuance. Cancellation records and launch guards
are local durable state; all executors on one host must keep sharing the same
canonical workspace and GPU ledger. See ADR0066 for the threat model, explicit
governance completeness assumption and remaining hardware acceptance boundaries.

### PR #133 resident replacement correction (ADR 0067)

The same unreleased spec51/FL12 bundle now requires strictly increasing newly
adopted generations, with exact immutable-binding retries preserved. Admission
uses a durable per-logical-unit claim to serialize the maximum-generation check,
every other registered contract's finalized terminal-state checks,
control-authorization drain and new registration. External checks run without a
held database writer lock; the claim token fences stale validators at commit.
Filtering history to lower generations is insufficient. An adopted binding and
its delivery intent commit together in the API journal. Control ingestion is
idempotent across the separate control database; pending delivery survives
restart. Unknown chain broadcasts still require exact finalized reconciliation,
not another broadcast. Resident deployments configure `api_journal_db` to pump
the durable source journal continuously; a one-time callback cannot close the
cross-database crash gap.

Resident services refresh durable binding history and verify each candidate
against finalized chain terms before authorizing and requeuing it. Terminal
workflow rows do not suppress higher-generation discovery; old reservation
receipts and delivery intents remain archived separately. Manual `prepare()` is
not required to reveal an accepted replacement. Missing finality, a live different
binding or unresolved older rights continue to block execution.

Native development ranks preflight Torch, the distributed backend and reviewed
workload code origins using the actual absolute rank interpreter and restricted
rank environment. User-site and incidental parent import paths are excluded;
extra dependency roots require operator configuration. Static Torch rendezvous
preserves the reviewed node/global-rank identity; arrival-order rank reassignment
would invalidate checkpoint collector and rank-state ownership. Preflight dependency
failure remains infrastructure failure, never verification PASS or worker FAIL.
The local admission event ID uses `FLCHAIN_COMPUTE_ADMISSION_V1`; the generated
capability inventory records that local hash domain. These changes add local
recovery state without changing JobSpec/quote/receipt bytes, runtime storage or
dispatch indices. They do not constitute another
interface bump, production activation, GPU qualification or CI success claim.
See ADR0067 for the cross-database recovery contract and validation boundaries.

### PR #133 request identity and cleanup recovery (ADR 0068)

The API journal adds `api_request_claims` for the global
`(tenant, route, client_request_id)` identity. Acquisition is atomic with the
logical tenant/job/unit claim, so a different job or unit cannot bypass a request
fingerprint conflict. Registration and completion recheck global ownership;
completed responses are immutable. Exact unknown-broadcast and legacy pending
requests remain reconciliation-only, even without a new claim registry. These
are local journal corrections within spec51/FL12, not a Rust interface change.

Terminal cleanup adds `service_terminal_cleanups`, keyed by exact reservation
and generation, with an immutable binding/specification snapshot. Intent commits
before authorization drains; recovery rechecks fresh finalized extinguished
rights and idempotently releases that scope's resources, service slots and
artifact duties. Execution still requires a unique live contract. Settlement
recovery uses persistent exact scope rather than guessing the highest generation
when authorization is empty. Pending evidence duties remain recoverable even
after the financial queue settles; old cleanup cannot alter a newer binding.
Legacy recovery requires exact queue/admission ownership or fails closed.

Native execution derives only verified, already-loaded libpython directories
within the selected current interpreter's base installation for its loader path;
it does not copy ambient `LD_LIBRARY_PATH` or `LD_PRELOAD`. Alternate interpreter
binaries require their own loader installation. Import-free bounded parent/child
diagnostics precede Torch import, so prefix/import-path differences remain
observable on failure. Torch workloads explicitly include NumPy 2.3.5 and native
preflight exercises the real Torch-to-NumPy byte bridge required by checkpoint
serialization. CI installs into fresh per-job virtual environments. This preserves
the restricted import boundary and makes no assertion that a particular remote CI failure has been diagnosed or passed.

### PR #133 signer startup and runtime fixtures (ADR 0069)

Receipt signer initialization now applies one bounded monotonic contention budget
to WAL confirmation, schema creation and provider identity binding. Only SQLite
BUSY/LOCKED conditions retry with rollback, connection close and reopen; identity
conflicts and other errors remain failures. The existing receipt domain,
transactional sign-once intent, payload conflict rejection and signature replay
semantics do not change. These are local corrections within spec51/FL12 with no
Rust storage, dispatch or wire-format change. See ADR0069 for fixture isolation
and evidence limits; local validation does not complete a remote CI job.

Native runtime regression fixtures now isolate their working directory and prove
which installation was selected before testing rejection. The shared-library
fixture provides complete baseline/selected private prefixes and preserves
bounded failure diagnostics, rather than assuming a relocated interpreter's
compiled toolcache prefix exists. Production origin checks and dependency/NumPy
bridge checks remain intact. A fixture correction does not establish a historical
CI failure's cause or convert a cancelled calibration job into completed evidence.

The same unreleased source bundle adds remote worker JSON v1 and the separate
`FLCHAIN_COMPUTE_ARTIFACT_GRANT_V1` HMAC domain. Native receipt/quote encodings,
existing JobSpec v1 canonical bytes, runtime storage and call indices are
unchanged by this addition. A new workload manifest is committed through the
existing input-hash field before funding. Remote execution reports are unsigned
evidence; they do not replace verifier decisions or authorize another payment.
See ADR 0064 and `COMPUTE_REMOTE.md` for deployment boundaries.


Baseline snapshot for the production-testnet program (M0). **Every PR that
changes an interface listed here must update this file in the same commit.**

At that historical baseline, the interface boundary was runtime `spec_version`
50 and `FL_PROTOCOL_VERSION` 11 (ADR 0061). Its Python clients supported exactly
spec 50; the current source-release boundary is listed above.
Production proposals/finalization require nonzero DA commitments; production
verifiers abstain without verified DA. Vector preparation now requires a
registered worker's sr25519 signature in binary gRPC metadata, binding genesis
and all cohort parameters. Existing payload/threshold/receipt subprotocol
versions remain unchanged; no protobuf field or call index changed.

New maps: TaskRegistry `WorkerReliability`, FlPow `AuditLiableVerifiers` and
`OpenVerifierLiabilities`. New errors are appended. Registration preserves EMA
and replenishes bonds; verifier bonding is now idempotent and replenishes
shortfalls. New commitments and audit selection require actual minimum reserves.
Verifier unbond claims wait for terminal audit settlement, including challenges.
**Drain all audits, provisional verdicts, challenges, delayed selections,
reward duties and live aggregation attempts before upgrade, or reset the
testnet.** No backfill migration for outstanding liabilities is supplied.
Upgrade all daemons together and regenerate fleet fingerprints after freeze.
See [ADR 0061](adr/0061-security-admission-and-liability.md) for exact signing
bytes, local-mode scope, storage initialization and pending validation.

Historical spec-49 boundary and changes follow. The interface boundary was
runtime `spec_version` 49 and
`FL_PROTOCOL_VERSION` 10. Spec 49 (ADR 0060) breaks the V2 round/commitment
bootstrap cycle without bypassing the epoch barrier or finalized receipt
authority. An Assigned shard may open with verified work or a distinct assigned
cohort satisfying `MinWorkersPerShard`; ordinary opens freeze every qualifying
assigned/committed shard before any can finalize. No verified contribution means
no `close_commits`, proposal, checkpoint or reward. Empty bootstrap timeouts do
not slash a leader, and completion cannot bootstrap new work. The existing
grace-gated empty-epoch skip atomically closes live empty rounds and removes old
barrier state; archived old-round authority never becomes next-epoch authority.
Cleanup failure or epoch overflow rolls back the entire skip.

No existing storage/SCALE layout, call index, receipt/signature/proof domain or
protobuf change; `transaction_version` (2) and FL protocol are unchanged. The
bootstrap change itself needs no migration or reset (see the unbond guard
note below for its drain requirement). Existing deployment reset/drain rules
still apply. Runtime and Python clients must upgrade together: the supported
client window was exactly spec 49. Worker/verifier fingerprint declarations now
encode `H256` as canonical `0x` hex, checked against a shared Rust/Python SCALE
golden vector. Editing `chain_client.py` changes the locked runtime-source
fingerprint: regenerate fleet calibration after source/image/profile freeze.
Spec 49 also closes worker unbond-before-slash for audits that outlive
`UnbondingDelay`: task-registry call 11 `claim_unbonded_worker` consults a
new runtime `WorkerUnbondGuard` and fails with the appended error
`WorkerLiabilityOutstanding` while `FlPow::OpenAuditWorkByWorker` or
`Rewards::UnsettledEpochsByWorker` is non-zero; with a zero `UnbondingDelay`
(dev chains), `deregister_worker` parks a liable worker's bond as a pending
unbond instead of releasing it instantly. These are two new
per-worker counter maps (no existing storage/SCALE layout or call index
changes; existing error indices are stable). Upgrading a live spec-48 chain
must first drain open audits and unsettled reward epochs, or reset the
testnet, because pre-upgrade work is not counted. `complete_epoch_barrier`
now propagates a failed task-epoch advance instead of ignoring it.

The in-memory backend models declared shard membership, not scheduler/cohort,
bond or cryptographic admission; its tests cannot replace runtime or live smoke.

Spec 48 caps the worker-reported
`num_samples` at admission (ADR 0059): the field is the reward-side
contribution weight, yet it was bounded only by `MaxSamplesPerRound` and
the dataset commitment's `n_records` — nothing tied it to actual training
volume, since the PoTT audit re-executes selected steps but never recounts
samples. When the commitment carries the PoTT binding, `num_leaves`
provably equals `num_steps`, so `verify_commitment` now additionally
requires
`num_samples <= transcript_meta.num_leaves * MaxBatchSizePerStep`
(runtime: 256 — the `MAX_AUDIT_RECORDS_PER_ROUND` reveal budget; a round
whose per-step batch exceeds it could never build a reveal, so no
defensible commitment can claim more samples per step). The bound uses
the whole budget, not `budget / AuditedStepsPerRound`, because the audit
re-executes only `m` steps — an unaudited step may legitimately train on
a batch as large as the whole budget. Commitments WITHOUT
`transcript_meta` skip the check entirely (legacy acceptance on
non-`RequireTranscript` chains is unchanged). One new FlPow
`#[pallet::constant]` `MaxBatchSizePerStep` and one appended error
`NumSamplesExceedsStepBudget`; no storage, SCALE layout, call index,
event or wire-format change, so `transaction_version` (2) and
`FL_PROTOCOL_VERSION` are unchanged and every existing error index is
stable.

Operator-only follow-up originally introduced under spec 48 / protocol 10:
`scripts/auditor_settle_loop.py` now drives the existing FlPow call 20
`skip_empty_task_epoch` once per task before normal V1/V2 progression. A single
finalized snapshot preflights the on-chain gates; unknown state fails closed.
The positive `OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS` setting (default 20) rate-limits
attempts for an unchanged epoch/start frontier, including dispatch races and
ambiguous inclusion errors. No runtime, storage, SCALE, call, wire, receipt or
proof-domain change; no version bump, migration or reset is required. The
operator script is outside `runtime_profile.RUNTIME_SOURCE_FILES`, so this
change also leaves the PoTT calibration fingerprint unchanged.

Spec 47 makes a silent audit
attributable (ADR 0058): before it, an audit-selected worker that never
submitted `commit_audit_reveal` (FlPow call 19) always closed
`INCONCLUSIVE` at zero bond/reliability cost — the reveal digest is the
worker's own extrinsic, its window provably closed before
`close_audit_vote` may run, so withholding the reveal was a free
indefinite cheat. `close_audit_vote` now splits the inconclusive branch
in two: a MISSING `AuditRevealDigests` entry is a worker miss that
increments the new per-worker `MissedAuditReveals` map
(`AccountId -> u32`, saturating counter), feeds `note_worker_audit` a
failed-audit observation into the chain reliability EMA, and slashes
`MissedAuditRevealSlashBps` (runtime: 500 bps = 5%, strictly below the
1,000 bps audit-FAIL rate so silence stays cheaper than a proven FAIL but
is no longer free) of the worker's `WORKER_RESERVE_ID` reserve through
task-registry's new `slash_worker_bond` helper. A PRESENT digest whose
votes never reach quorum stays a pure inconclusive — the envelope fetch
and re-execution run over off-chain storage/transport, which is
infrastructure, never worker fault. New additive storage prefix
`FlPow.MissedAuditReveals` (pre-spec-47 workers read as zero; no
migration — drain-and-reset per the existing deployment posture),
appended events `FlPow.AuditRevealMissed` and
`TaskRegistry.WorkerBondSlashed`, and one new FlPow `#[pallet::constant]`.
Call indices, `transaction_version` (2), `FL_PROTOCOL_VERSION` and every
existing error/event index are unchanged.

Python-side deltas under the spec-47/48 boundary (worker/aggregator/verifier;
wire-compatible additive changes, no chain calls or layouts touched):

- **Authenticated worker registration**:
  `WorkerRegisterRequest.registration_signature` (field 6, `bytes`,
  append-only). Whenever `chain_pubkey` is declared, the worker must attach
  an sr25519 signature over the canonical `FLCHAIN-REGISTER-BINDING-V1`
  digest of `(worker_id, epoch, chain_pubkey, chain_shard_index)` — unset
  shard encodes as `0xFFFFFFFF` so it cannot collide with shard 0. The
  aggregator verifies proof-of-possession before storing the
  `worker_id → chain_pubkey` binding; a missing/invalid signature is
  `INVALID_ARGUMENT`, which closes worker-id squatting by key substitution
  (the immutable-pubkey rekey rule would otherwise lock the real worker
  out). Registrations with no `chain_pubkey` (in-memory/local backends)
  stay unsigned and unchanged; in production `chain_pubkey` itself was
  already required since spec 45. Old encoders leave field 6 empty — a
  declared key is then rejected rather than silently trusted.
- **PoTT-bound audits never degrade to DP-only reveals**: when a selected
  audit is bound to a claimed transcript (non-empty `selected_steps` in the
  V5 reveal context, or `transcript_meta` on the commitment) and the
  worker's transcript opening cannot be built, `publish_selected_audit_reveals`
  withholds the ENTIRE reveal — no digest commit, no envelope, no mailbox or
  object-store write, no disclosure charge. A bound-but-transcript-less
  envelope is scored `MALFORMED` (hard finding, votes FAIL, slashes); an
  absent reveal stays `INCONCLUSIVE` with committee abstention, and spec 47
  prices the silence through `MissedAuditReveals` instead.
- **Early audit-disclosure budget gate**: `PottSession.begin_round` accepts
  `audited_steps_per_round`; when `audited_steps_per_round × batch_size >
  MAX_AUDIT_RECORDS_PER_ROUND` (256) it raises
  `AuditDisclosureBudgetExceeded` before the trainer is mutated or a step
  trains — the reveal-time check in `build_audit_reveal` remains the
  authoritative gate.
- **Challenge-attempt unreadable ≠ attempt 0**:
  `AuditCommitteeVoter` treats a missing/failed/malformed
  `audit_challenge_attempt` read as UNKNOWN and abstains the challenge entry
  (`audit_vote_abstained` with an `audit_challenge_attempt_*` reason) rather
  than fabricating attempt 0, which could rotate a live nonce or bind a
  commit to the wrong attempt. Genuine 0 remains the base audit's first
  challenge.
- **Mask round id binds the cohort shard** (spec-45 Python twin): the
  `_secure_agg_round_id` digest is `flchain-secagg-round-v2` over
  `(task_id, epoch, shard)`. Callers pass their own shard only when masking
  groups are shard-partitioned (`FLCHAIN_SHARD_RANGES=1`, the same predicate
  as the aggregator's `_shard_partitioned`); the epoch-wide cohort uses the
  canonical shard 0 so cross-shard pairwise pads still cancel.
- **Step-budget pre-check for `num_samples`** (spec-48 Python twin, ADR
  0059): `chain_client._encode_transcript_meta` now takes the declared
  `num_samples` and, when the PoTT binding is present, rejects
  `num_samples > num_leaves * MAX_AUDIT_RECORDS_PER_ROUND` locally —
  the same ceiling the chain's `MaxBatchSizePerStep` (256) fixes — so an
  indefensible claim fails with an actionable error instead of a wasted
  `submit_commitment`. Without the binding the chain applies no step
  budget, so neither does the mirror. Honest workers never trip it: PoTT
  rounds already cap `AuditedStepsPerRound * batch_size <= 256` at
  `begin_round`, and the declared count is the actual trained total.

Spec 46 closes the `requireTranscript`
first-epoch deadlock (ADR 0057): `commit_task_dataset` coverage starts at
`task.epoch + 1` by design, so on a `requireTranscript` chain a fresh
task's first epoch could never admit a commitment — every submission was
refused as unauditable, `VerifiedV2CommitmentShards` stayed empty, the
spec-45 `ShardWithoutCommitments` gate could never open a round, and
`task.epoch` could never advance. Task-registry gains a new additive
storage map `TaskEpochStartedAt` (`TaskId -> BlockNumber`, OptionQuery):
stamped when a task flips to `Assigned` (manual `assign_task` and the
epoch observer's auto-assign alike), re-stamped on every successful
`advance_task_epoch_unchecked` — the one path shared by the fl-pow crank,
this rescue and the aggregation epoch barrier — and reclaimed with the
rest of the per-task index storage on `complete_task`. FlPow gains call
index 20 `skip_empty_task_epoch`, a permissionless crank that advances an
`Assigned` task whose CURRENT epoch carries ZERO verified commitments
once `now >= TaskEpochStartedAt + EmptyEpochGraceBlocks` (runtime: 100
blocks ≈ 5 min). The gate is deliberately the inverse of
`advance_task_epoch`'s — the skip can never move an epoch that produced
work, and for V2 tasks no round can be live in the skipped epoch since
`open_round` requires a verified-commitment shard. A task under a
completion request is refused (`TaskCompletionPending`): the drain
frontier owns the epoch, and an empty drain epoch already reports
`is_drained` and completes normally. New appended errors `EpochNotEmpty`,
`EpochGraceNotElapsed`, `EpochStartUnknown` (fail-closed when the stamp
is absent — tasks assigned before spec 46 are unstamped until their next
advance or a reset, matching the existing deployment posture) and the
`EmptyTaskEpochSkipped` event. Call indices, `transaction_version` (2)
and the `FL_PROTOCOL_VERSION` are otherwise unchanged; the additive
storage map needs no migration on a fresh testnet.
Spec 45 (ADR 0056) changes the
`ConflictingProposal` challenge-evidence signature domain — the leader now
signs `conflict_evidence_digest(round_context_hash ‖ alternative_hash)`
under `FLCHAIN-AGG-CONFLICT-V1` instead of the bare alternative hash, so a
replayed everyday receipt signature is no longer valid equivocation
evidence. The SCALE layout of `RoundChallengeEvidence` is unchanged (all
three discriminants keep their bytes); the *meaning* of the 64 signature
bytes changes, so protocol-9 and protocol-10 peers must refuse each other
on the evidence plane. Spec 45 also: snapshots the attestation committee
into the new `RoundAttestationRoster` storage map at round open (new
storage prefix; no migration — a spec-44 chain is drained and reset);
gives committee loss reports a fixed `LossReportWindowBlocks` (100)
post-finalization window that permissionless `settle_round` can no longer
close early; requires `open_round` shards to have ≥1 verified commitment
(new appended error `ShardWithoutCommitments`) and lets a shard that
terminally fails count toward the epoch barrier so a dead shard cannot
wedge a task; skips the withholding slash for attempts that never had
openings; rejects `create_task` with `epoch = 0` (new appended error
`InvalidEpoch`); refuses determinate audit verdicts (base and challenge)
unless the worker's `AuditRevealDigests` entry exists — missing reveal
material now resolves inconclusive, never PASS/FAIL; raises
`UnbondingDelayBlocks` to 33_600 (= `MaxSetIdSessionEntries` ×
`SessionPeriod`) so released bonds stay slashable for the whole
equivocation-provable window; refuses `submit_round_challenge` while
`Paused`; and adds `LossReportWindowBlocks` /
`MaxAttestationCommitteeSize` Config constants. Call indices and
`transaction_version` (2) are unchanged. The Python client floor moves to
spec 45 and every signed extrinsic now carries a mortal era (128 blocks).
Spec 44 removes VSS from the production profile
(ADR 0055). `GradientCommitmentData` loses `gradient_commitment`,
`range_proof`, `public_mod_proof`, `mod_proof` and `gradient_norm_quantized`;
FlPow call 0 `set_public_params`, storage `TaskPublicParams` and
`AllowDemoParams`, the `allowInsecureDemoParams` genesis field and the
`PublicParamsStored` event are removed. FlPow error indices are unchanged, but
removing the first event variant shifts every later FlPow event index down by
one, so index-based decoders must re-read metadata. Call index 0 stays unused
and must never be reused. `transaction_version` becomes 2. `VerifiedCommitments`
changes SCALE layout with **no migration**: a spec-43 chain cannot upgrade in
place. Drain every open round, settle rewards, then start a fresh spec-44
genesis. Protocol 8 and 9 peers refuse each other because a protocol-9
`GradientCommitment` has no VSS fields (proto fields 5, 6, 7 and 14 are
reserved). Task `params_id` is now an opaque, non-zero task tag
(`SketchConfig.params_id`); CRT primes remain a legacy task field that only
fixes the shard count.
Spec 43 changes no storage, SCALE layout, call or
event; it carries protocol 8, whose signed audit reveal holds PoTT v4
transcripts (ADR 0052): trainable-parameter states, a `frozen_root` in the
hyper preimage and a typed, lossless optimizer-state layout. v7 and v8 peers
refuse each other instead of a v7 auditor hashing a v4 reveal under v3 rules,
and `SelectiveOmissionV3` completion evidence keeps its protocol-6 meaning
under protocol 8 as well.
Spec 42 (ADR 0050) scopes tasks to one hardware
class: task-registry gains calls 19 `set_worker_runtime_fingerprints` and 20
`set_verifier_runtime_fingerprints`, storage maps `WorkerRuntimeFingerprints`
and `VerifierRuntimeFingerprints` (`AccountId -> BoundedVec<[u8; 32], 8>`),
events `WorkerRuntimeFingerprintsSet` / `VerifierRuntimeFingerprintsSet`, and
appended errors `InvalidRuntimeFingerprint` / `DuplicateRuntimeFingerprint`.
Existing storage layouts are unchanged, so there is no migration. Assignment
schedules only workers that declared the task policy's
`model_runtime_fingerprint` and pins the resolved policy id into
`FlPow.TaskAuditPolicies`; base and challenge committees draw only verifiers
that declared the snapshotted policy's fingerprint. Undeclared accounts are
ineligible, so workers and verifiers must run spec-42 daemons, which declare at
start and refuse to start when a declaration fails. Spec 41 changes no storage, SCALE layout, call or
event; it carries protocol 7, whose signed audit reveal gains the mandatory
PoTT v3 `optimizer_after` field (ADR 0049). v6 and v7 peers refuse each other
instead of a v6 auditor failing an honest v3 transcript as malformed, and the
aggregation pallet's `SelectiveOmissionV3` completion evidence keeps exactly
its protocol-6 meaning under protocol 7. Spec 40 stops verifying the VSS range/mod NIZKs on
chain (ADR 0047): at the production 2048-bit width they cost ~1.25 s of wasm32
execution per commitment, more than the normal-class block budget, and bound
only the spec-39 telemetry scalar. The proof bytes, SCALE layout, call index
and error variants are unchanged; proofs are still decoded and claim-checked
against the public fields, and `submit_commitment` weight drops from 120 ms to
20 ms of `ref_time`. Spec 39 keeps the existing norm commitment bytes but
classifies `gradient_norm_quantized` as untrusted worker telemetry: range/mod
proofs establish only boundedness and commitment consistency, and the scalar
no longer drives training/statistical admission, audit selection, rewards, or
slashing; its own encoding and proofs remain mandatory. Spec 38
makes the already-current protocol-6
threshold path reachable from legal chain state: every shard receives three
distinct worker assignments through a deterministic capacity-bounded matcher.
Spec 37 added the protocol-6 dual-secret threshold
unmask control plane: end-to-end encrypted Shamir shares cross a durable holder
ACK barrier, and one chain-authorized finalized plan permits a dealer's
pairwise-DH secret only when that dealer is dropped or its independent
self-mask seed only when it is a survivor. The two secret classes may never be
released for the same dealer and plan. Spec 36's exact remote audit-reveal
binding and spec 35's required masked-payload root remain enforced. The V5
audit-envelope schema/signature domain remain current, but their bound FL
protocol field is now 6, so exact signed bytes and digest roll over at spec 37.

Off-chain fleet-calibration artifacts use bundle schema 2 and
report/candidate/manifest schema 1 (`scripts/calibrate_audit_epsilon.py`, ADR
0033). That calibration-artifact change does not itself alter a chain or wire
interface. The public-testnet chain-spec builder accepts an optional
`FLCHAIN_AUDIT_POLICY_PATH` at genesis construction time; wrapped candidates
must be production-eligible and their five existing
`AuditExecutionPolicyData` fields are validated before insertion. The earlier
public-testnet authority input has also gained a public-only release path:
`FLCHAIN_TESTNET_SUDO_ACCOUNT_ID` is one strict non-zero `0x`-prefixed
32-byte AccountId and `FLCHAIN_TESTNET_VALIDATORS_JSON` is an array whose
entries contain exactly `account_id`, `aura_public_key`, and
`grandpa_public_key`, each a strict non-zero `0x`-prefixed 32-byte value.
Validator account IDs, Aura keys, and GRANDPA keys must each be unique, and
the sudo account must not also be a validator account. Partial public input,
or mixing it with the legacy `FLCHAIN_TESTNET_SUDO_SEED` /
`FLCHAIN_TESTNET_VALIDATOR_SEEDS` trusted-offline interface, fails closed.
Release CI therefore needs no mnemonic or SURI. This off-chain chain-spec
input change does not alter runtime storage, SCALE, wire formats,
`spec_version`, or `FL_PROTOCOL_VERSION`. Distribution manifest schema 1 now
requires ABI-qualified raw GNU/Linux node names:
`flchain-node-linux-gnu-glibc2.35-x86_64` and
`flchain-node-linux-gnu-glibc2.39-aarch64`. Native selection rejects musl,
unknown libc implementations, and older glibc before download; macOS node and
Python-wheel selectors are unchanged. This packaging interface change also
requires no runtime or FL protocol bump. The earlier
authenticated local audit-reveal lifecycle is recorded under spec 33 and ADR
0034 below; protocol 5 replaces its production transport boundary without
weakening bounded parsing, disclosure accounting or three-state verdicts.
The generated capability inventory includes `audited_steps_per_round` and
`min_workers_per_shard`, sourced from exported runtime constants; consumers
should regenerate rather than copying those values into another manifest.

- Runtime `spec_version`: **40** (`chain/runtime/src/lib.rs`). Spec 40 changes
  only `submit_commitment` admission and weight: `verify_commitment` no longer
  runs `verify_range_proof_with_context`/`verify_mod_proof_with_context`, so a
  well-formed but cryptographically invalid proof is admitted. Malformed
  big-integer encodings (`InvalidBigUintEncoding`) and claim mismatches
  (`RangeProofMismatch`, `ModProofMismatch`, `PublicValueOutOfRange`) are still
  rejected. `RangeProofInvalid`/`ModProofInvalid` keep their metadata indices
  and are never returned. `scripts/check_protocol_manifest.py` records
  `vss_nizk_onchain_verification: false` and fails if `verify_commitment`
  calls a NIZK verifier again. Python `MIN_SUPPORTED_SPEC_VERSION` and
  `MAX_SUPPORTED_SPEC_VERSION` are 40.

  **Spec-40 rollout rule:** same drain-and-upgrade as spec 39: stop new
  admission, let selected audits/challenges settle, then deploy runtime and
  sidecars together (spec-39 clients refuse spec 40 and vice versa). No
  storage migration or reset. `chain_client.py` is a fingerprinted runtime
  source, so existing ε calibration artifacts must be regenerated on the
  spec-40 image. See ADR 0047.

- Python package API (`flchain-fl` stays **0.4.0**; Python-only API break):
  the optional Flower compatibility surface is pinned to `flwr>=1.46,<1.47`; older/newer Flower APIs are unsupported until
  their contract job is updated. `FedAvgChain` remains import-compatible but
  is deprecated and simulation-only. Construction requires Flower plus
  server-owned `initial_parameters`, ordered `parameter_names`, and a matching
  model-version root. The adapter inherits concrete `FedAvg`, consumes only
  `FitRes.parameters`, returns `Parameters`, and freezes tensor count, order,
  shape, dtype, and vector length. Accepted parameter dtypes are float16,
  float32, and float64; non-finite and non-floating tensors are rejected. It
  uses uniform fit weights unless the server supplies a positive finite
  client-weight map. Worker-reported loss and `num_examples` are not fit
  weights.

  Legacy `chain_client`, `task_id`, `epoch`, `shard_index`, `worker_accounts`,
  and Shapley-heuristic constructor arguments are rejected. So are result
  metrics named `model_update`, `verified`, `update_root`, or
  `commitment_ref`. A normal Flower result cannot reconstruct the salted V2
  update root and therefore cannot be called chain-verified. Production mode
  rejects this adapter and continues to require the authenticated gRPC
  aggregator. This Python-only compatibility break changes no SCALE/protobuf
  field, runtime spec, or `FL_PROTOCOL_VERSION`.

- Spec 39 (previous boundary):
  `FL_PROTOCOL_VERSION` remains **6**. The SCALE/protobuf
  `gradient_norm_quantized` field, integer commitment, range/mod proofs,
  receipts, signatures, and domain separators do not change. The field is now
  explicitly untrusted telemetry because no deployed proof binds it to the
  worker's training execution. FlPow no longer compares it with a worker
  record, writes/scores cohort norms, or uses its numeric value for
  training/statistical rejection, audit selection, rewards, reputation, or
  slashing. Its own encoding/range/mod proofs remain mandatory. Legacy worker-
  norm fields, including `NO_BASELINE_STD_SENTINEL`, are inert compatibility
  telemetry; audit selection uses delayed-VRF sampling.

  `CohortState`, `CohortAnomaliesFlagged`, `StatisticalAnomaly`, and existing
  configuration/record fields retain their storage/metadata positions for
  decode compatibility. Spec-39 execution does not populate or act on cohort
  telemetry or the average/deviation/sentinel values; none is verified
  onboarding state or an audit-selection override.
  Task-epoch maintenance drains any old
  cohort entries. Python training, DP,
  quantization, proof preparation, and submission boundaries reject non-finite
  values before privacy spend/publication. RDP sigma, alpha orders and restored
  state are validated, and Torch/Opacus contract tests are mandatory in CI.
  Spec-39 Python clients accepted exactly spec 39;
  unknown newer runtimes fail closed until their policy bounds and commitment
  semantics have been reviewed.

  **Spec-39 rollout rule:** stop new admission and allow already-selected
  audits/challenges to settle, then deploy runtime and sidecars together. No
  storage migration or testnet reset is required; historical commitments stay
  decodable and legacy cohort entries are discarded without becoming audit
  evidence. A 39→38 rollback is unsupported while work is live because it
  would restore security decisions based on that telemetry; pause/drain,
  verify legacy cohort state is empty, and restart the whole fleet, or reset a
  testnet if that cannot be established. See ADR 0041.

- **Off-chain PoTT transcript opening v2** (no runtime or protocol bump;
  spec stays **39**, `FL_PROTOCOL_VERSION` stays **6**). The JSON a worker
  places under the reveal envelope's `transcript` key now has `version: 2`
  and a `trajectory` list: for each of the `num_leaves` committed steps, the
  hex `state_before`/`optimizer_before`/`state_after` digests and the integer
  `grad_norm_quantized` that `transcript_leaf` hashes. The leaf bytes,
  `transcript_root`, `training_commitment`, V5 envelope schema and
  signature/digest domains are unchanged, so exact signed envelope bytes differ
  only because the payload content differs. `TranscriptAuditor` rebuilds the
  root from the skeleton and requires parameter-hash continuity across every
  step (`trajectory_root_mismatch` / `trajectory_discontinuity` / malformed →
  FAIL), and requires the reveal's `task_id`/`epoch`/`shard_index` labels to
  match the audited scope once the chain binding matched
  (`reveal_context_mismatch` → FAIL). A v1 opening without a skeleton is
  `trajectory_unavailable` → INCONCLUSIVE (the committee abstains; never
  PASS). Rollout: upgrade verifiers and workers together. Old workers keep
  being audited but cannot earn PASS until they upgrade, and old verifiers
  ignore the extra field. No storage migration or reset. A later protocol bump
  should make the skeleton mandatory. See ADR 0042.
  The same v2 opening carries `training_beacon`, the hex beacon the round
  seed was derived from (ADR 0043). The auditor requires
  `derive_round_seed(training_beacon, task, epoch, shard) == seed`, and, when
  the envelope carries the DP `chain_beacon`, equality with it
  (`round_seed_mismatch` → FAIL). A missing beacon is `round_seed_unbound` →
  INCONCLUSIVE. Persisted transcripts gain an optional `beacon` field; older
  files load with `beacon = None`. `InMemoryChainClient.get_dp_noise_beacon`
  now returns a per-task constant, like production's immutable-key beacon.
- **Chain-pinned execution profile is enforced at audit** (ADR 0044; no
  runtime or protocol bump). Verifier policy providers may set
  `expected_hyper_params_chain_bound: True`; `scripts/verifier_loop.py` does
  so only when its runtime fingerprint equals the chain policy's. A committed
  profile outside it is then `execution_profile_mismatch` (FAIL) instead of an
  abstention. New client read `task_audit_policy(task_id)`
  (`TaskAuditPolicies` → `DefaultAuditPolicy` → `AuditPolicies`). With PoTT
  on, the worker runs a startup preflight: production refuses a fingerprint
  mismatch or a missing task policy, while `local`/`devnet` and the
  `[1;32]` seed placeholder only log. Rollout: deploy verifiers and workers
  together from the calibrated image.
- **PoTT v2 transcript format** (ADR 0045; no runtime or protocol bump,
  versioned in-band). Worker hyper preimages carry `"pott_version": 2`, which
  `hyper_hash` folds into `"version"`; v1 preimages are unchanged byte for
  byte. v2 parameter/optimizer state hashes are a `STATE_CHUNK = 16` chunked
  Merkle root bound to the vector length (`pott.state_hash(..., version=2)`),
  so every `transcript_root` and `training_commitment` a v2 worker commits
  differs from what a v1 worker would commit for the same run. The reveal gains
  `update_binding = {clip_scale, coordinates: [{index, value, salt, proof,
  start, final}]}` for the 16 coordinates `derive_update_coordinates(beacon,
  vector_len, 16)` selects. For v2, a missing `trajectory`, `training_beacon`
  or `update_binding` is FAIL. The chain-bound expected profile includes
  `pott_version: 2`, so a v1 transcript under a calibrated policy is
  `execution_profile_mismatch`. New client reads: `audit_beacon_for` and
  `update_binding_context` (beacon and `update_root` from the finalized v5
  context, `vector_meta.vector_len`, task `quantization_bits` and shard
  count; `{"has_update": False}` for a norm-only V1 commitment, which has
  nothing to bind); new `TorchStepReexecutor.parameter_layouts()`. PoTT now
  refuses non-dense (`FLCHAIN_COMPRESSION`) updates.
- **PoTT v4 transcript format** (ADR 0052; runtime spec 43,
  `FL_PROTOCOL_VERSION` 8). Worker hyper preimages carry `"pott_version": 4`
  and a mandatory `"frozen_root"` (64 lowercase hex digits: SHA-256 over the
  `requires_grad=False` parameters' names, dtypes, shapes and raw
  little-endian bytes, sorted by name); `hyper_hash` rejects `frozen_root`
  below v4, so v1–v3 preimage bytes are unchanged. Parameter states
  (`model_root`, `state_before`, `state_after`, update-binding openings) hold
  trainable parameters only, in `named_parameters()` order, hashed exactly as
  v2. Optimizer states use the typed layout
  `position, entry_count, (tag, length, values…)*` from
  `LocalTrainer.flatten_optimizer_state(..., typed=True)` and are hashed by
  the new `pott.optimizer_state_hash` as IEEE-754 bit patterns (tags: 1 f32,
  2 bf16, 3 f16, 4 f64, 5 u64 `step`); values that are not finite or not
  exactly representable in their tag's dtype are malformed. New
  `LocalTrainer.frozen_parameters_root()`,
  `TorchStepReexecutor.frozen_root()`, `pott.frozen_root_digest()`;
  `model_layouts()` gains a `frozen` name list and `map_update_coordinate()`
  a `trainable_only` flag, under which a frozen update coordinate maps to
  kind `frozen` and must be exactly 0 and an adapter-only update vector
  (`flatten_trainable_state` order) is bound onto the trainable state;
  `CoordinateTarget` gains `global_index` (trainable order) for the
  global-model start check. A v4 audit whose verifier model has a
  different `frozen_root` abstains (`not_reexecutable` on every step); a
  chain profile may pin `frozen_root` (now an allowed expected field), making
  a worker-side mismatch `execution_profile_mismatch`. Verifiers built from
  this source pin `pott_version: 4`. Calibration bundles move to schema 4;
  schema-3 bundles are rejected. Protocol constants (`audit_reveal_v5`
  `FL_PROTOCOL_VERSION`, `COMPLETION_RECEIPT_PROTOCOL_VERSION`, the
  threshold-unmask `protocol_version`) move to 8; completion receipts of
  protocols 6–8 stay prunable and submittable; `SubstrateRPCClient` supports
  exactly spec 43. The runtime constant `FL_PROTOCOL_VERSION` is bound into
  round contexts and receipts, so the bump needs the spec change even though
  the chain stores only transcript roots. Rollout as for v3: drain admission,
  deploy workers and verifiers together, then publish v4-calibrated policies.
- **PoTT v3 transcript format** (ADR 0049; versioned in-band, runtime spec
  41, `FL_PROTOCOL_VERSION` 7). Worker hyper preimages carry `"pott_version": 3`. State hashes,
  leaves, `transcript_root` and `training_commitment` are computed exactly as
  for v2. `PottSession.begin_round` clears the optimizer state, so a v3
  round's step-0 `optimizer_before` is `state_hash([])`. Every reveal step
  gains `optimizer_after`: the successor optimizer state (the preimage of
  leaf `i+1`'s `optimizer_before`) for `i < k−1`, `null` for the last step.
  For v3 a missing successor opening is FAIL. New
  `TorchStepReexecutor.step_candidates_with_optimizer()` and
  `transcript_audit.recompute_candidates_with_optimizer()`. New finding kinds
  `optimizer_state_not_reset`, `optimizer_successor_mismatch` and
  `optimizer_state_mismatch` (all FAIL). Verifiers built from this source
  pin `pott_version: 3`, so v1/v2 transcripts under a chain-bound profile are
  `execution_profile_mismatch`. Calibration bundles move to schema 3
  (`optimizer_after` per step); schema-2 bundles are rejected. The signed
  reveal now carries a mandatory field, so AGENTS.md invariant 9 bumps
  `FL_PROTOCOL_VERSION` 6 → 7 and the runtime to spec 41 in the same change.
  The Python constants that carry the protocol (`audit_reveal_v5`
  `FL_PROTOCOL_VERSION`, `COMPLETION_RECEIPT_PROTOCOL_VERSION`, the
  threshold-unmask `protocol_version`) move to 7, and `SubstrateRPCClient`
  supports exactly spec 41. Rollout: drain admission, deploy workers and verifiers together,
  then publish v3-calibrated policies (ADR 0049 Compatibility).
- **Verified global model** (ADR 0046; no runtime or protocol bump). New
  client read `get_finalized_epoch_rounds(task, epoch)` →
  `Aggregation.FinalizedEpochRounds` at the finalized head (`None` = never
  written). New `flchain_fl.global_model` and module-level
  `verifier.fetch_verified_checkpoint` / `fetch_manifest_checkpoint` /
  `checkpoint_window_is_shards`; `RoundVerifier` delegates to them with
  unchanged behaviour. New worker env `FLCHAIN_GLOBAL_DA_URL|DIR|BACKEND`,
  required for calibrated production workers, which also cannot disable
  `FLCHAIN_PULL_GLOBAL`. Production PoTT verifiers require `VERIFIER_DA_*`.
  `TranscriptAuditor(global_model=...)` adds `start_state_not_global` (FAIL)
  and `global_model_unavailable` (soft). `global_model.py` joins the
  runtime-fingerprint sources. Rollout: provision the worker DA replica
  before upgrading; a worker that cannot verify its base model sits out
  epochs.
  `fl/flchain_fl/update_binding.py` joins the runtime-fingerprint sources.
  Rollout: upgrade workers and verifiers together and regenerate calibration
  artifacts (the source digest changed).

- Runtime `spec_version`: **38** (`chain/runtime/src/lib.rs`, historical
  boundary).
  `FL_PROTOCOL_VERSION` remains **6**. `TaskAssignments` now contains exactly
  `num_shards * MinWorkersPerShard` records; the FLChain runtime fixes
  `MinWorkersPerShard = 3`. Each shard's three records have distinct worker
  identities, while one worker may cover different shards subject to its
  declared `max_concurrent_shards` capacity. Assignment uses deterministic
  bounded bipartite max flow, so heterogeneous capacity is not rejected by a
  greedy dead end. Manual and automatic paths discard partial matchings.

  The `TaskAssignments` element and bounded-vector SCALE layouts, call indices,
  protobuf fields, receipts, proof/signature bytes, and domain separators do
  not change. FlPow appends `InsufficientShardCohort` to its error metadata;
  existing error discriminants do not move. The Python minimum runtime is 38
  because a spec-37 singleton assignment cannot form the mandatory threshold
  cohort. Commitment admission re-checks the distinct same-shard cohort and
  fails closed on legacy state.

  **Spec-38 reset/rollout rule:** no migration rewrites live assignments. Stop
  new admission and drain or abandon aggregation, audit/challenge, reward, and
  prepared threshold state, then reset the testnet or recreate tasks. Adding
  holders to a live contribution cannot synthesize frozen key bundles,
  encrypted shares, holder ACKs, or the immutable finalized release plan. See
  ADR 0039.

- Runtime `spec_version`: **37** (`chain/runtime/src/lib.rs`, historical
  boundary).
  `FL_PROTOCOL_VERSION` is **6**. The append-only `worker.proto` additions are
  `PrepareThresholdUnmask`, `ExchangeThresholdShares`,
  `GetThresholdUnmaskPlan`, and `RevealThresholdShares`. One frozen same-shard
  cohort and cryptographic context belongs to each committed
  `(task, epoch, shard)` contribution and is reused across aggregation
  attempts. `PrepareThresholdUnmaskResponse.setup_chain_round_id` field 8 and
  `setup_attempt` field 9 identify the first setup attempt; later requests are
  authenticated against the current finalized receipt/assignment but return
  that original setup context and may not re-key the committed payload. The
  cohort binds each worker's chain identity, masking X25519 public key,
  Ed25519 share-signing public key, and separate relay X25519 public key to the
  genesis/task/epoch/shard/chain-round/attempt context. Canonical ordering
  assigns non-zero Shamir holder IDs; GF(2^8) limits the cohort to 255 holders.
  `ParticipantKeyBundle.key_binding_signature` is append-only bytes field 7:
  every holder verifies every returned bundle's original chain-account
  signature before accepting the full roster, preventing relay key
  substitution. `PrepareThresholdUnmaskRequest.self_mask_commitment` is
  append-only bytes field 13 and `ParticipantKeyBundle.self_mask_commitment` is
  append-only bytes field 8. The setup signature, returned roster and cohort
  hash bind the same domain-separated SHA-256 commitment to the dealer's
  independent self-mask seed. Setup idempotency compares that semantic bundle,
  not raw signature bytes: a different valid sr25519 signature over the exact
  same tuple is accepted as a retry, while the first accepted-and-persisted
  signature remains frozen and returned. Any signed-field change remains an
  immutable conflict.

  Each dealer signs and distributes shares of two independent secrets:
  `PAIRWISE_DH_SK` and `SELF_MASK_SEED`. Dealer-to-holder envelopes use the
  independent relay keys with domain-separated X25519 + HKDF and
  ChaCha20-Poly1305; immutable attribution/context is AEAD associated data, so
  the aggregator relays ciphertext without learning the share. A holder must
  decrypt and fsync an envelope before acknowledging its canonical hash, and
  masked input may not proceed until the frozen cohort's durable ACK barrier
  is complete. `ExchangeThresholdSharesRequest.request_signature` is
  append-only bytes field 10. It signs the exact upload/fetch/ACK request with
  that field cleared, including the full frozen cohort hash, and is verified
  against the caller's `AccountId32` in the frozen roster; the shared data-plane
  bearer credential cannot impersonate another dealer or holder, and the
  64-bit context id is not the sole cross-cohort replay boundary.

  Production `PrepareThresholdUnmask` additionally requires the current
  chain-refreshed finalized receipt `(round, attempt)` context. Missing context
  is gRPC `UNAVAILABLE` and fails closed without worker blame; a different
  round/attempt is rejected rather than substituted from best-head or local
  state.

  Protocol 6 also narrows `RoundChallengeEvidence::SelectiveOmissionV3` to a
  complete-contribution receipt. The receipt byte layout and V3 domain are
  unchanged, but valid current evidence must use `scope=chunk`,
  `chunk_index=u32::MAX`, protocol version 6, the exact committed
  `payload_root`, and `chunk_hash=masked_payload_hash` for the complete ordered
  upload. The aggregator returns this receipt through the append-only
  `SketchOpeningResponse` fields `completion_receipt` 7,
  `receipt_protocol_version` 8, `payload_root` 9 and
  `masked_payload_hash` 10 only after the full payload hash and durable opening
  are verified. Ordinary per-chunk receipts retain payload-protocol-5 transport
  semantics and cannot slash in protocol 6. The chain additionally requires
  the exact current `(round, attempt, shard)` `RoundOpening` before accepting
  the challenge, and rejects the unversioned legacy `SelectiveOmission`
  evidence at protocol 6. No storage layout, call index, or enum discriminant
  changes; the commitment provider DTO gains only a read-only full-payload
  hash field.

  `GetThresholdUnmaskPlan` returns only a chain-backed, GRANDPA-finalized,
  immutable survivor/dropped decision. Append-only
  `release_chain_round_id` field 9 and `release_attempt` field 10 plus the exact
  finalized block hash bind the release attempt; workers query that historical
  state and reject a non-canonical or future reference. The plan hash is
  included in holder-authenticated reveals. Every plan path requires
  `max(ceil(2n/3), share_threshold + 1)` survivors, preserving a full holder
  threshold after one post-plan survivor outage. Pairwise-DH reconstruction is
  legal only for a plan-authorized dropped dealer. A survivor reveals only its
  independent self-mask seed, directly when available or through threshold
  fallback after post-plan unavailability. For one dealer/plan, revealing both
  secret kinds is permanently rejected. Threshold recovery verifies context,
  dealer and holder attribution, signatures, duplicates, and that a recovered
  DH secret reproduces the frozen public key. Both a direct survivor self seed
  and a threshold-reconstructed self seed must open the frozen self-mask
  commitment. Scalar norms use the independent
  `FLCHAIN-SELF-MASK-SCALAR-V1` transcript rather than vector-stream coordinate
  zero, preventing the public norm path from exposing an individual dropped
  worker's first vector coordinate. Missing durable state, finalized receipt context, finality, ACKs,
  or sufficient valid shares fails closed and is not worker `FAIL`.

  Worker and aggregator threshold state are both settlement-gated, never
  deleted by a process-wide epoch high-water mark or
  `SESSION_RETENTION_EPOCHS`. Each contribution-scoped worker key/share journal
  and aggregator relay context is removed only after a GRANDPA-finalized
  `is_task_epoch_settled(task, epoch)` returns exactly true. False, malformed,
  missing or exceptional results retain everything; the worker identity key is
  retained. The aggregator atomically saves the complete retained journal
  before deleting in-memory contexts/secrets; persistence failure enters the
  fail-closed relay-fault state. The worker's raw quantized prepared payload,
  chunks, salts and replay envelope use the same settlement authority and a
  crash-convergent rename/fsync tombstone.

  Restart recovery is also part of the v6 boundary. The worker's prepared
  payload store persists `threshold_context_id` and atomically seals the exact
  commitment/result replay envelope before chain submission, then reloads and
  re-drives only those bytes after current finalized assignment/context checks.
  A dealer atomically stores the complete two-secret encrypted envelope batch
  before any RPC upload, preventing a crash from mixing Shamir polynomials.
  The aggregator separately journals validated scalar submissions, vector
  chunks, sketch openings, round seed and finalized survivor/drop phase before
  acknowledgement. Its two-phase finalization couples an applied-round marker
  in the model checkpoint with retirement of active inputs, so a crash cannot
  lose an admitted survivor payload or apply one aggregate twice.

  The Python `cryptography` X25519-object path and the recovered raw-key Rust
  path now use the same `expand_mask` HKDF info bytes:
  `flchain-mask-v2` followed by Rust `put_part` framing (u64-BE length plus
  bytes) for round, mask width and optional pair context. The earlier draft
  Python object path omitted that framing and could derive a different mask
  after raw-key threshold recovery. A fixed Rust/Python golden vector locks
  object-key, raw-key and recovered-key equivalence.

  The legacy `RevealUnmaskShares` value encoding and
  `RevealVectorUnmask` stream remain independently decodable historical RPCs;
  neither is a permitted v6 fallback. The runtime bump changes no SCALE
  storage layout, pallet call index, aggregation-receipt digest,
  audit-reveal schema or audit-reveal signature domain. It does change the
  audit envelope's bound FL protocol field from 5 to 6, so the exact signed
  bytes, signature and SHA-256 identity change. The pinned V5-envelope test
  digest rolls from
  `393deaec61476a5dc3e4b4791bc83dbaaaab3d49855ed70c8df1d0a82ecc0694`
  to
  `4eb4c97dfd0d6677f7cdc98ac01853b4280c4c492a59160c4848dbb76cace850`.
  Python `MIN_SUPPORTED_SPEC_VERSION` is 37.

  The capability manifest scans every `proto/*.proto` message field named
  `protocol_version` after masking comments/strings, records its message,
  field number, scalar type and protobuf read default, and rejects an
  unparsed occurrence. A descriptor-based freshness test independently proves
  that checked-in Python stubs expose the same inventory and the exact
  self-mask/setup/exchange security fields plus the setup/release attempt field
  numbers above. Cross-module golden vectors pin cohort, exchange, plan and
  self-mask transcript bytes. Protocol-6 fields retain
  proto3's implicit read default `0`; handlers require explicit v6 and must not
  treat that default as current-version negotiation.

  **Spec-37 reset/rollout rule:** stop new admission and drain protocol-5
  aggregation, audit/challenge, reward and prepared/unmask state. No migration
  can synthesize a v6 frozen cohort, encrypted envelopes, holder fsync ACKs, or
  immutable finality-authorized plan for an in-flight v5 round. Reset the
  testnet after draining and deploy runtime, worker and aggregator components
  together. Drain/abandon protocol-5 audits too: their signed V5-family bytes
  and committed digest bind protocol field 5 and cannot be reinterpreted with
  field 6. Regenerate calibration manifests because
  `RUNTIME_SOURCE_FILES` now includes `fl/flchain_fl/threshold_unmask.py`,
  changing the source closure used by the model-runtime fingerprint. Do not mix
  v5/v6 participants in one live round. A live-state migration or rollback
  requires separate review; none is supplied. See ADR 0038.

- Runtime `spec_version` **36** / `FL_PROTOCOL_VERSION` **5** (historical
  boundary). FlPow appends
  `AuditRevealDigests: audit_key -> [u8; 32]`, event
  `AuditRevealCommitted`, errors `InvalidAuditRevealDigest` and
  `AuditRevealDigestConflict`, and signed call 19
  `commit_audit_reveal(task_id, worker, epoch, shard_index, reveal_digest)`.
  Only the audited worker may write. The digest must be non-zero, the pending
  audit, frozen beacon/policy snapshot and non-empty base committee must exist,
  and a first write must land before `AuditVoteCommitDeadlines`. Once present,
  the identical digest is an idempotent reconciliation before re-checking the
  first-write committee/deadline conditions, while a different digest is
  always rejected. Terminal audit or
  challenge cleanup removes the digest with the other reveal bindings.

  Protocol 5 signs the finite `flchain-dp-audit-reveal-v3` envelope under
  `FLCHAIN-AUDIT-REVEAL-ENVELOPE-V2`. Its canonical context binds the chain
  genesis hash, raw worker `AccountId32`, audit key, task/epoch/shard,
  stored delayed beacon and `num_leaves`, derived selected step indices,
  audit-policy id and the policy's exact integer fields
  (`epsilon_quantized`, `epsilon_scale`, minimum re-executed steps, runtime
  fingerprint and calibration-manifest hash), plus `update_root`,
  `masked_payload_hash`, `transcript_root`, `training_commitment` and optional
  vector `payload_root`. `SHA256(exact signed envelope bytes)` is stored in
  `AuditRevealDigests`; a verifier or retry may not substitute a differently
  encoded object with the same apparent JSON meaning.

  At this historical boundary both the envelope and its canonical context
  carried FL protocol field 5, producing the pinned digest
  `393deaec61476a5dc3e4b4791bc83dbaaaab3d49855ed70c8df1d0a82ecc0694`.
  Spec 37 retains the V5 schema and signature domain but requires field 6,
  producing
  `4eb4c97dfd0d6677f7cdc98ac01853b4280c4c492a59160c4848dbb76cace850`;
  the two exact signed objects are not interchangeable.

  The Python chain client obtains the finalized head once and pins every
  storage and constant read used by `AuditRevealContext` to that exact block
  hash. Missing state returns no context; malformed, contradictory or
  unverifiable state raises a typed context error. Neither outcome is PASS.
  The S3-compatible production store namespaces objects by the connected
  chain's genesis hash and an opaque domain-separated worker prefix, and uses
  conditional create, expected-owner checks, TLS verification, exact SSE-KMS
  key checks, bounded reads and independent checksum/digest verification.
  IAM/KMS/S3 availability remains a deployment trust boundary: unavailable or
  invalid bytes make the verifier abstain and cannot by themselves prove
  worker fault.

  The same coordinated spec-36 cutover changed the masked-payload transport's
  `PAYLOAD_PROTOCOL_VERSION` from 4 to 5. Its
  `FLCHAIN-PAYLOAD-CHUNK-V1` Merkle domain and V3 receipt byte layout did not
  change, but the signed/hashed protocol field did; v4 prepared chunks,
  sessions and receipts are not valid v5 retries.

  At this historical boundary Python `MIN_SUPPORTED_SPEC_VERSION` was 36. New
  deployments had to configure the protocol-5 runtime, worker,
  verifier/operator processes and remote reveal store as one coordinated
  cutover. Local POSIX storage remains available only for an explicitly
  acknowledged single-host rehearsal.

  **Spec-36 reset/rollout rule:** `AuditRevealDigests` is an additive storage
  prefix and call 19 occupies a new index; no historical stored value changes
  SCALE layout, so there is no value migration. Nevertheless no migration can
  invent a protocol-5 digest or canonical remote object for an audit already
  in progress. Stop admission and drain or explicitly abandon pending audits,
  base/challenge votes and retained reveal objects, then reset the testnet and
  deploy all protocol-5 components together. Protocol-4 and protocol-5
  workers/verifiers must not overlap a live audit. A separately reviewed live
  migration would have to prove all pending reveal bindings and object
  retention; none is supplied here. See ADR 0037.

- Runtime `spec_version` **35** / `FL_PROTOCOL_VERSION` **4** (historical
  boundary). FlPow appends the genesis-backed
  `RequirePayloadRoot` storage flag; production and public-testnet genesis set
  it true, while dev/local explicitly set it false for historical fixtures.
  When enabled, V2.1 `vector_meta.payload_root` must be present and non-zero;
  V1 and rootless legacy V2 cannot be newly submitted. The field remains
  `Option<[u8; 32]>`, so historical `GradientCommitmentData` SCALE bytes and
  every occupied/retired call index are unchanged.

  Protocol 4 adds the `PrepareVectorUpload` RPC and appends protobuf fields for
  `payload_root`, canonical Merkle proofs, protocol version and verified-chunk
  resume bitmaps. The worker freezes all chain-assigned same-shard identities
  and DH keys before masking, fsyncs the exact chunks/opening material before
  chain submission, and reuses those bytes for every retry. The canonical
  Merkle leaf is domain-separated by `FLCHAIN-PAYLOAD-CHUNK-V1` and binds
  protocol/task/epoch/shard/vector length/total count/index plus
  `SHA256(chunk)`; nodes use `SHA256(0x01 || left || right)` and duplicate an
  odd final node. The checked-in Python vector locks leaves, paths and root.

  The aggregator resolves the exact finalized FlPow commitment for
  `(task, worker, epoch, shard)` before storage/signature, matching update
  root, payload root, vector dimensions and whole-payload hash. Unary and
  streaming frames use the same verifier. A stream token/query/ack is bound
  to one root/version and the returned little-bit-order bitmap marks only
  Merkle-verified indices. The aggregation transcript domain changes to
  `FLCHAIN-AGGREGATION-TRANSCRIPT-V2` and includes protocol 4 plus each
  participant payload root.

  Chunk receipts change from `FLCHAIN-AGG-RECEIPT-V2` to the additive
  `FLCHAIN-AGG-RECEIPT-V3` layout:

  ```text
  protocol_version:u32 LE || worker_pubkey:[u8;32] || task_id:u64 LE
  || shard_index:u16 LE || round_id:u32 LE || attempt:u32 LE || scope:u8
  || payload_root:[u8;32] || chunk_index:u32 LE || chunk_hash:[u8;32]
  ```

  Aggregation appends `RoundChallengeEvidence::SelectiveOmissionV3` at SCALE
  discriminant 2. Historical `ConflictingProposal` and
  `SelectiveOmission` remain 0 and 1; the enum is an extrinsic argument, not
  stored state. Existing challenge calls 11/24 and the existing omission
  double-jeopardy/slash path are reused. V3 additionally requires the signed
  root to match that worker's unique verified commitment for the round's
  task/epoch/shard. The V2 receipt/evidence path remains byte-for-byte valid.
  Rust and Python lock the V3 golden digest
  `b6bb003b0ee80ff389e1a836cc5a3e60cdd4612c4d871f86aec5590ef8addc8f`.

  At this historical boundary Python `MIN_SUPPORTED_SPEC_VERSION` was 35.
  Protobuf descriptors, domain
  inventory, production `RequirePayloadRoot`, runtime/protocol versions and
  the Python floor are generated/checked by the capability manifest.

  **Spec-35 reset/rollout rule:** no live migration reconstructs roots for
  pre-v4 commitments, prepared masked vectors, upload sessions, receipts or
  in-flight round evidence. Stop admission and drain or explicitly abandon
  active aggregation, audit/challenge and reward work, then start a replacement
  testnet with empty pre-v4 commitment/round state. Discard old in-flight
  worker payload/session state and deploy runtime, worker, aggregator, leader
  and verifier protocol-4 components together. Protocol-3 and protocol-4
  components must not overlap a live round. An existing live chain would read
  the additive `RequirePayloadRoot` key as false; silently continuing in that
  state is not an accepted production upgrade. Reset/rollback or ship a
  separately reviewed migration rather than weakening the gate. See ADR 0036.

  Spec 34 (historical boundary) replaces
  the pre-existing burn-and-IOU reward path with a currency-backed sovereign
  reward pot while keeping `FL_PROTOCOL_VERSION = 3`. Rewards owns the stable
  `PalletId(*b"fl/rewar")` account. When a verified contribution is admitted,
  task-registry removes only the actually available amount from the creator's
  `TASK_RESERVE_ID` reserve and resolves the returned negative imbalance into
  that account; the same amount reduces `TaskRewardEscrow` and credits
  `EpochRewardPool`. This preserves issuance and creates no reward liability
  without matching free balance in the pot. Because all of one creator's tasks
  share that named reserve id, additive `CreatorRewardEscrowTotal` records the
  sum of their live per-task ledgers; create/draw/complete preserve or require
  exact equality with the currency named reserve. A corrupt task ledger cannot
  consume or refund a sibling task's backing.

  Completion is now a two-phase public interface. The creator or Root calls
  new TaskRegistry call 18 `request_task_completion(task_id)`, which snapshots
  `drain_epoch`, records a 1,400-block `complete_after`, and immediately makes
  FlPow reject new commitments. Existing aggregation and audit transitions
  remain executable. Call 18 is transactional with `TaskCompletionObserver`:
  Aggregation snapshots every pre-request committed or already-live shard into
  the epoch barrier and writes bounded `CompletionDrainPendingShards` plus
  O(1) `CompletionDrainStatus`; a snapshot failure rolls the request back. Its
  declared weight is bounded by the runtime shard/assignment cap. After the
  snapshot, candidates are unioned into the existing `EpochActiveShards`; the
  observer never deletes carry-forward siblings, because doing so could let a
  single shard complete a multi-shard barrier. A carry-only sibling with no
  commitment/live round is not drain work and cannot open a shutdown round;
  only shards in `CompletionDrainPendingShards` may open/retry. Once that
  admitted frontier empties, an incomplete barrier is cached as terminal
  aggregation failure so Rewards withholds without worker fault rather than
  wedging task completion forever. After the cooldown, existing call 4
  `complete_task` is a permissionless signed/Root
  finalizer and succeeds only when the runtime guard proves aggregation,
  delayed/open audit/challenge, and reward contribution / epoch-pool work
  drained. The guard uses task-local counters/caches rather than repeatedly
  decoding proof-bearing commitments per reward recipient. The refund
  recipient is always the stored creator, never the finalizer. Completion
  invokes observer cleanup, transactionally unreserves the undrawn escrow, and
  emits `TaskRewardRefunded`; an escrow/reserve mismatch returns appended
  `EscrowInvariantViolated` without deleting recovery metadata.

  Deterministic settlement now appends each non-zero award to
  `PendingRewards` with a unique `RewardId` and an `unlock_at` one block after
  settlement. Additive `PendingRewardBalances`, `PendingSlashDebt`,
  `ClaimableRewards`, `NextRewardId`, `MaturityCursor`,
  `LastRewardUnlockAt`, `TotalEpochPoolLiability`, `TotalRewardLiability`,
  `TotalRewardsClaimed` and `TotalRewardsBurned` make maturity, slashing and
  pot solvency observable and bounded. Additive `BackedEpochRewardPool`
  attributes only spec-34 pot deposits to each epoch. Settlement requires
  exact equality with `EpochRewardPool`, decrements both during allocation,
  and clears both during residue burn; a mismatch returns appended
  `EpochRewardPoolBackingMismatch`. Thus old pool state cannot borrow backing
  deposited for another epoch or mixed into the same epoch. New call 10
  `mature_rewards(max_items)` permissionlessly advances at most the runtime
  cap through the FIFO queue; new call 11 `claim_rewards(amount)` transfers
  real pot currency only to the signed beneficiary and supports partial
  claims transactionally. The old `RewardBalances` prefix remains as a frozen,
  unbacked legacy ledger and is not a source for `ClaimableRewards`. Call 0
  `fund_account` retains its ABI/index as a tombstone: an authorized Root call
  returns the appended `LegacyRewardFundingRetired` error, while signed calls
  remain `BadOrigin`, so nobody can create a payable reward. Appended reward
  events are `RewardPending`, `RewardMatured`,
  `RewardsClaimed`, `BackedRewardsSlashed` and
  `EpochRewardResidueBurned`; appended reward errors are
  `LegacyRewardFundingRetired`, `InvalidMaturityBatch`, `ZeroClaimAmount`,
  `InsufficientClaimableRewards`, `RewardIdOverflow`, `RewardPotInsolvent` and
  `EpochRewardPoolBackingMismatch`. TaskRegistry appends
  `CreatorRewardEscrowTotal`, `TaskCompletionRequests`,
  `TaskCompletionRequested`, and `TaskCompletionAlreadyRequested`,
  `TaskCompletionNotRequested`, `TaskCompletionDelayActive`, and
  `TaskCompletionInFlight`. `TaskRewardDrawn` and `TaskRewardRefunded` expose
  the task-registry side of the same currency flow. Reward slashes and
  unallocated epoch-pool residue explicitly burn the matching pot currency and
  liability. Spec 34 appends Aggregation `CompletionDrainStatus` and
  `CompletionDrainPendingShards`, FlPow `VerifiedV2CommitmentShards` and
  `PendingSelectionsByTask`, and Rewards `UnsettledRewardEpochsByTask`.
  `VerifiedV2CommitmentShards` is the compact task/epoch shard source used to
  construct the request-time snapshot; the other task-local counters/caches
  make the completion guard and closing-epoch terminal marker O(1) without
  decoding proof-bearing commitments per reward recipient.

  **Spec-34 reset/rollout rule:** no migration is supplied for pre-spec-34
  `RewardBalances`, `CreatorRewardEscrowTotal`, `TaskCompletionRequests`,
  Aggregation `CompletionDrainStatus` / `CompletionDrainPendingShards`, FlPow
  `VerifiedV2CommitmentShards` / `PendingSelectionsByTask`, Rewards
  `UnsettledRewardEpochsByTask`, epoch pools/backing or in-flight settlement.
  Testnets reset. Before reset,
  request completion, stop admission, and drain or explicitly abandon active
  aggregation rounds, delayed/open audits and challenges, epoch pools, reward
  settlement and maturity queues. The new genesis starts with empty legacy,
  creator-total/completion/drain-cache, epoch-pool/backing, pending and
  claimable state.
  An accidental live upgrade is fail-closed: historical non-zero epoch pools
  have zero `BackedEpochRewardPool` and cannot settle even if another epoch
  funds the pot. A live `TaskCompletionRequests` entry without its
  transactional `CompletionDrainStatus` snapshot is treated as still having
  aggregation work; it is not inferred drained, and missing terminal status
  is not converted into worker failure. A missing FlPow compact shard index
  falls back to authoritative verified commitments instead of treating them
  as absent. Pause and reset/rollback; do not bypass the guards. A
  value-preserving live-chain upgrade would require a separately reviewed
  migration that reconstructs creator totals, first funds the reward pot, and
  never converts more legacy liability than that backing; it is not part of
  this release. Runtime 33 and 34 reward operators/clients must not be mixed
  across the reset. See
  `docs/adr/0035-backed-reward-pot-maturity-and-claims.md`.

  Spec 33 (historical boundary) added the
  permissionless FlPow `prune_settled_audit_votes` call at index 15, challenge
  committee commit/reveal calls at indices 16–17, the permissionless bounded
  `retry_audit_committee` call at index 18, and the bounded enumerable
  `OpenAuditChallenges` queue. It pairs them with protocol-3 sidecars: the finite tagged
  `flchain-dp-audit-reveal-v2` JSON envelope is canonicalized and signed by the
  worker account using sr25519 under
  `FLCHAIN-AUDIT-REVEAL-ENVELOPE-V1\0`. Production verifiers authenticate that
  account before replay; missing, malformed, unsigned or signature-invalid
  material is `INCONCLUSIVE` and causes abstention, never worker `FAIL` or
  `PASS`. No existing call index is reused and the new calls/storage do not
  change an existing stored value's SCALE layout. A determinate base vote is
  now provisional: it emits the appended `AuditVerdictSettled` event and is
  retained in additive `SettledAuditScores` / `SettledAuditCommittees` storage
  with `PendingAudits`, `SettledAuditVotes`, `AuditBeacons` and
  `AuditPolicySnapshots`; it does not notify Rewards or emit `AuditResolved`.
  Call 15 finalizes an unchallenged verdict exactly once after the deadline,
  then clears those bindings. A determinate challenge instead finalizes its
  second verdict exactly once, so an irreversible worker slash never has to be
  reversed.

  Spec 33 also retires the plaintext audit-vote ABI at call index 4 without
  reusing the index: `vote_audit` now always returns
  `LegacyAuditVoteRetired`. Bootstrap delegates are snapshotted into the same
  commit/reveal committee storage as bonded verifiers, while a missing
  committee leaves the audit pending and cannot fall back to plaintext voting.
  Any signed account may use call 18 to retry the draw for that exact pending
  audit after its immutable beacon and policy snapshot exist and only while no
  committee, vote deadline, provisional verdict or challenge exists. The draw
  reuses the stored audit beacon rather than entropy at the retry block. A
  temporary eligible-verifier shortage
  therefore remains recoverable: an unsuccessful retry records coverage
  unavailability and leaves the request pending, without scoring the worker as
  failed; a successful retry opens the standard two-phase window. Committee
  admission excludes the audited worker before applying the minimum-size check
  or closing the bootstrap-delegate latch, so production's minimum/maximum of
  seven means exactly seven eligible non-worker verifiers rather than a raw
  seven-account pool that can collapse to six after sampling.
  Additive `AuditVoteCommitDeadlines` stores `commit_end`; the existing
  `AuditVoteDeadlines` keeps its SCALE shape and now unambiguously stores
  `reveal_end`. `AuditCommitPhaseBlocks` makes the windows disjoint: commits
  are accepted only before `commit_end`, reveals only from `commit_end` until
  `reveal_end`, and close only at/after `reveal_end`. The same phase gate is
  enforced for base and challenge committees, so an observed reveal cannot be
  copied into a later commitment.

  Challenge selection uses the saved base beacon, excludes the worker,
  challenger and every member of the complete retained base committee
  (including non-revealers), and sizes the target from that complete committee.
  Additive `AuditChallengeAttempts` binds a successful-attempt counter into the
  draw. `MaxChallengeAttempts = 2`: the first inconclusive challenge clears
  only its live vote state, retains all replay evidence and permits one rotated
  retry; a second inconclusive challenge slashes neither challenger but
  terminally applies the stored base provisional verdict. This prevents a
  free, indefinitely renewable evidence lock. The appended
  `ChallengeAttemptsExhausted` error guards inconsistent legacy state.
  An inconclusive base vote has no challengeable verdict, so it terminates the
  pending request and clears replay bindings, but it is not economically
  neutral. The appended `FlPowObserver::on_audit_inconclusive` notification
  writes Rewards' additive `EpochAuditInconclusive(task, epoch, worker)` flag.
  Settlement withholds that task's contribution without recording PASS/FAIL,
  changing reliability, or slashing the worker; clean sibling tasks at the
  same epoch remain payable. The O(1) companion
  `EpochAuditInconclusivePresent(epoch, worker)` fails closed to zero payout
  without slashing if the existing bounded worker-task index overflowed and
  can no longer partition task components. This prevents a selected worker from obtaining
  the unaudited neutral multiplier merely by withholding its reveal while
  preserving the invariant that infrastructure uncertainty is never worker
  `FAIL`. Commitment pruning preserves evidence for any matching pending
  audit, live base vote, provisional verdict or open challenge.

  Reward settlement is now gated by two additive FL-PoW indexes:
  `PendingSelectionsByEpochWorker` covers the interval from delayed-selection
  queue insertion through entropy resolution, and
  `UnresolvedAuditsByEpochWorker` covers a newly scheduled audit through its
  terminal pending-request removal (including the full provisional/challenge
  lifecycle). The runtime-wired Rewards `AuditFinalityProvider` checks both in
  O(1) for every inspected batch candidate. An unresolved worker is deferred
  without deleting its contribution. Additive `EpochSettlementCursor` advances
  after every inspected entry and wraps at prefix end, so a permanently blocked
  prefix cannot starve ready recipients behind it; each call remains bounded by
  `max_recipients`. This is a settlement-semantics and additive-storage change,
  not a call-signature or existing SCALE-layout change. It prevents a
  permissionless early settlement from turning a terminal FAIL into a paid
  contribution followed by only the ordinary late-audit percentage slash.
  Per-recipient cleanup is also bounded: it visits the deduplicated union of
  `EpochWorkerTasks`, `EpochAuditFailedTasks`, and `EpochSketchTasks` (at most
  48 indexed tasks), never the global `EpochTouchedTasks` prefix. Admission
  that would overflow the 16-task worker index records only worker-level
  aggregate/overflow state and creates no unindexed live per-task state; that
  worker's epoch is discarded at settlement. An inconclusive unindexed task
  remains no-slash, while a determinate failure is proven by worker-level audit
  statistics and slashed once before the whole worker epoch is discarded.

  Protocol-3 sidecars also change restart-state semantics without changing a
  chain SCALE type. Worker private state records write-ahead
  `submission_state = prepared/submitting/confirmed` and
  `opening_published`; exact reconciliation uses the signer SS58 identity.
  The prepared opening is fsynced before the separate accountant charge, so
  even authoritative chain absence cannot prove whether that local write
  completed. Every retained state parks without new training or DP spend until
  the task epoch advances or an operator performs exact-material recovery.
  Selected publication carries a keyed disclosure journal whose baseline and
  target counters conservatively repair any may-have-published entry exactly
  once before pruning. Publication eligibility, task-epoch retirement and
  delayed-selection guards are read from one GRANDPA-finalized block snapshot;
  best-head reorgs and finality/RPC failures disclose nothing and retain local
  evidence. Committee
  pending-vote JSON adds
  `commit_may_be_on_chain`: the nonce is persisted before the commit RPC,
  identical commitment retries are safe, and reveal-phase probing retains that
  nonce unless the chain explicitly reports `AuditVoteNotCommitted`.
  Production now requires `FLCHAIN_AUDIT_VOTE_STATE`; unsafe/corrupt state is a
  startup error, the parent directory is fsynced after replacement, and a
  duplicate response is accepted only if chain bytes equal the retained
  commitment. Older
  protocol-3 draft state files must be discarded under the reset rule below;
  they are not rolling-upgrade compatible.

  Spec 33 also makes `TaskRegistry.commit_task_dataset` immutable for each
  `(task, worker)` after its first successful write. An exact retry of the same
  root and record count is an idempotent no-op; a changed root or count returns
  the appended `DatasetCommitmentImmutable` error and changed data must use a
  new task. This is a call-semantics change, not a call-index or stored-value
  SCALE-layout change: the legacy `previous` field and `replaced` event field
  remain decodable, but new writes leave `previous = None` and emit
  `replaced = false`. It closes the depth-one eviction path that otherwise made
  open audit/challenge evidence resolve as `INCONCLUSIVE`.

  **Reset/rollout rule:** this release supplies no live migration for open audit
  windows or sidecar files. Testnets reset. Before the reset, drain or abandon
  all pending/settled audit and challenge windows, including
  `OpenAuditChallenges`; discard v1/unsigned reveal mailbox entries plus
  pending base/challenge-vote and cleanup state, then start every worker,
  verifier and operator on protocol 3 together. Runtime/protocol-2 and
  runtime/protocol-3 audit sidecars must not overlap an audit window; a rolling
  mixed deployment is unsupported. Preserving a value-bearing chain instead
  would require a separately reviewed transition/migration that is not supplied
  here. See `docs/adr/0034-authenticated-audit-reveal-lifecycle.md`.

  Spec 32 introduced FL-001 protocol manifest, FL-002 tri-state PoTT audit policy storage
  (`AuditPolicies` / `TaskAuditPolicies` / `AuditPolicySnapshots`,
  `DefaultAuditPolicy`, call indices 13 and 14, appended events/errors),
  FL-007 chain-backed `num_samples <= n_records` gate, and
  `FL_PROTOCOL_VERSION = 2`. At that historical boundary no existing call
  index or storage layout was reused or changed; production genesis must now supply
  `flPow.defaultAuditPolicy` (checked by `scripts/check_prod_spec.py`).
  Python verifiers must understand `AuditVerdict.INCONCLUSIVE`; a v1
  sidecar that maps it to FAIL is protocol-incompatible. The audit vote
  commitment domain is now `FLCHAIN-AUDIT-VOTE-COMMIT-V2` and includes the
  snapshotted `policy_id`; PoTT failure evidence uses
  `FLCHAIN-POTT-EVIDENCE-V2` and also binds that id. The protocol-2
  `RoundContext` cross-language golden vector replaces the protocol-1 vector.
  Testnet reset, no migration: open v1 audit commitments, sidecar pending-vote
  files, policy-less audits, and protocol-1 round preimages do not cross the
  reset. See `docs/adr/0032-chain-owned-pott-audit-policy.md`.
  10 = M1
  consensus stack, 11 = M2 aggregation-round state machine, 12 = M3 V2.1
  on-chain vector-commitment binding, 13 = M4 attestation quorum +
  challenges/slashing + aggregator endpoint discovery, 14 = M5
  contribution-scoring finale: committee `report_round_loss` + completed
  ContributionWeight inputs, 15 = M6 task data-plane profile: trailing
  `TaskProfile` field appended to `TrainingTaskData`/`CreateTaskParams`,
  16 = M7 crypto-parameter ceremony binding + DP hardening:
  `set_public_params` gained a `transcript_hash` argument,
  `GradientCommitment` a trailing optional `dp_policy`, fl-pow the
  `DpBudgetLimit`/`DpBudgetSpentMilli` storage + `DpBudgetCharged` event +
  `CeremonyBindingInvalid`/`DpPolicyInvalid`/`DpBudgetExhausted` errors, and
  aggregation the finality-lagged round-seed derivation
  `FLCHAIN-ROUND-SEED-V2`,
  17 = M8 governance emergency pause: aggregation gained a genesis-configurable
  `Paused` storage flag, the `set_paused(bool)` Root extrinsic (call index 13),
  the `PausedSet` event and the `Paused` error. Purely additive — new call at a
  new index, all existing calls/layouts unchanged; spec-16 clients interoperate
  with a spec-17 chain and vice versa,
  18 = advance_task_epoch profile gate: `FlPow.advance_task_epoch` rejects
  V2Sketch tasks with the new appended `EpochAdvanceProfileMismatch` error —
  V2 epochs advance only via Aggregation round finalization (the ungated
  crank ran the task epoch ahead of the live round and stranded it in
  `Open`; found live by the three-daemon smoke). No layout/index change:
  the error is appended, so spec-17 clients interoperate — a V2Sketch
  caller of the crank now receives a deterministic module error instead of
  success, which the daemons no longer trigger and `run_experiment`
  tolerates as a best-effort fallback,
  19 = aggregation extrinsic weights: every aggregation call moved from
  placeholder nanosecond-scale inline weights to the new
  `pallet_aggregation::weights::WeightInfo` (hand-tuned conservative
  bounds with real ref_time + proof-size; `submit_openings` scales per
  opening). No call-index or layout change — only dispatch weights/fees
  differ, so spec-18 clients interoperate,
  20 = unbonding delay (A2 of docs/PRODUCTION_READINESS.md):
  task-registry gained the genesis-configurable `UnbondingDelay` storage
  (default `DefaultUnbondingDelayBlocks` = 0 → instant unreserve, the
  pre-spec-20 behaviour), `PendingWorkerUnbonds`/`PendingAggregatorUnbonds`
  maps, NEW calls `claim_unbonded_worker` (idx 11), `unbond_aggregator`
  (idx 12), `claim_unbonded_aggregator` (idx 13), appended
  `WorkerUnbonding`/`WorkerUnbonded`/`AggregatorUnbonding`/
  `AggregatorUnbonded` events and `NoPendingUnbond`/`UnbondingDelayActive`/
  `UnbondAlreadyPending` errors. With a non-zero delay,
  `deregister_worker` parks the bond (still slashable) instead of
  unreserving, and re-register/re-bond cancels a pending unbond.
  Additive (new indices, appended variants) — spec-19 clients
  interoperate; production genesis must set
  `taskRegistry.unbondingDelayBlocks > 0` (checked by
  `scripts/check_prod_spec.py`),
  21 = per-shard rounds phase 4 (docs/PER_SHARD_ROUNDS.md): the whole
  Aggregation round state is keyed `(task_id, shard_index: u16)` — `Rounds`
  became a DoubleMap, `AttemptHistory`/`RoundOutcomes`/`RoundOpenings`/
  `RoundLossReports`/`RoundLossValidationSet`/`OmissionClaims` NMaps with a
  shard component, `CanonicalCheckpoint`/`RoundParticipants`/
  `AttestationVotes`/`ConflictClaims` DoubleMaps. NEW `*_shard` call
  variants at indices 14–25 (legacy task-scoped calls remain = shard 0,
  the SAME code path). `task.epoch` now advances behind an all-shards
  barrier (`EpochActiveShards`/`EpochShardProgress` + appended
  `EpochBarrierCompleted` event and `TooManyActiveShards` error);
  `FinalizedEpochRounds` value became `(shard_index, round_id)` and is
  written only when the barrier completes (single-shard: every finalize,
  as before). `RoundOutcomeData` gained a `shard_index` field after
  `round_id` (SCALE layout change); every round event gained a
  `shard_index` field. Shard rounds scope participants to commitments with
  the matching `shard_index`; `round_context(task, shard)` now reads THAT
  shard's round; the receipt digest moved to `FLCHAIN-AGG-RECEIPT-V2` with
  `shard_index: u16` after `task_id` (cross-shard replay separation).
  NOT wire-compatible for round consumers (storage keying + outcome/event
  layouts) — testnet reset, no migration; Python client minimum raised to
  spec 21,
  22 = per-shard rounds phase 5 (cross-shard rewards follow-through):
  `EpochShardProgress` entries became `(shard_index, round_id)` and
  `FinalizedEpochRounds` values became
  `BoundedVec<(shard_index, round_id), MaxTaskShards>` listing EVERY shard
  round finalized for the epoch (written at barrier completion;
  single-shard: a one-entry list per finalize, the settlement gate
  `is_epoch_round_finalized` is unchanged). `epoch_round_loss_delta` — the
  rewards pallet's `RoundLossProvider` — now returns the SATURATING SUM of
  the per-shard committee medians (single-shard value identical to
  spec 21); pruning a shard round removes only ITS entry from the epoch
  index (the key goes with the last entry). Storage-layout change only —
  no call-index/extrinsic/event changes; nothing in the Python client
  decodes the changed values, so the client minimum stays spec 21 —
  testnet reset, no migration,
  23 = audit remediation (no call-index or extrinsic-argument changes;
  storage layout + validation only). Aggregation: `EpochActiveShards` /
  `EpochShardProgress` became DoubleMaps keyed `(task, epoch)` and barrier
  completion carries the finalized shard set forward as the next epoch's
  expectation set; `crank_round` gained the appended `EpochBarrierPending`
  error (a shard may not open its next round while a sibling still owes
  the current epoch). fl-pow: `submit_commitment` additionally requires a
  live `WorkerCapabilities` registration (appended `WorkerNotRegistered`
  error) and drops of VRF-selected audits emit the appended `AuditDropped`
  event. Rewards: NEW `SettledEpochs` (per-epoch settlement marker,
  replacing the global monotonic `LastSettledEpoch` gate — that value
  remains as informational telemetry) and `EpochSketchChainVerified`
  (chain-written V2.1 statuses, which `record_epoch_sketch_status` now
  refuses to overwrite — appended `SketchStatusChainVerified` error); a
  late audit failure whose contribution already settled now applies the
  AuditFailure slash directly; the reputation input is converted from
  Perbill parts to bps. Task-registry: NEW `EvictedAggregators` +
  appended `EvictionCooldownActive` error (an evicted aggregator waits out
  `UnbondingDelay` before re-listing). DPoS: `withdraw_unbonded` releases
  `min(reserved, matured)` instead of requiring an exact unreserve.
  Genesis: `--chain testnet` now sets `taskRegistry.unbondingDelayBlocks`
  (checked in CI by `scripts/check_prod_spec.py`); the runtime no longer
  advertises the empty `dev`/`local_testnet` GenesisBuilder presets (use
  `flchain-node build-spec`). Follow-up in the same spec: `propose_aggregate`
  weight scales with the participant set; audit votes tally over CURRENT
  committee members only; settlement caps each payout by the worker's own
  quality factor (batch-splitting no longer pays more); task-registry gained
  `Pallet::note_worker_audit`, which finally maintains
  `WorkerCapabilities.reliability_bps`. Testnet reset, no migration; Python
  client minimum stays spec 21)
  24 = FL-PoW Layer-4 train, Slice 0 (docs/FLPOW_SECURITY.md). fl-pow gained
  the appended `ExcessiveSteps` error: `num_steps` is self-reported and was
  previously UNBOUNDED (`MaxTrainSteps` was referenced only by difficulty
  adjustment, never as a submission gate), which the PoTT audit design
  cannot tolerate since it derives audited step indices modulo k.
  `VerificationContext` gained `max_train_steps`. Audit scheduling moved to
  a single best-effort `Pallet::schedule_audit` helper: a full per-task
  `PendingAudits` buffer previously made the forced no-baseline push `?` and
  REJECT an otherwise-valid commitment (one task's undrained audit queue
  denied service to every worker on it); it now schedules best-effort,
  deduplicates against an already-pending audit for the same
  `(worker, epoch, shard)`, and emits `AuditDropped` rather than failing
  silently or hard. Metadata-only change — no stored-value layout, call
  index, extrinsic argument or event index changed; spec-23 clients
  interoperate. NOTE: this is the first slice of a multi-slice train that
  WILL break storage layout (P1/P2a/P2b/P4 append fields to
  `GradientCommitmentData`, `AuditSelectionData` and `ContributionScore`);
  the whole train shares this single spec bump and one testnet reset).
  P1a — the audit-verifier registry: task-registry gained the
  `VERIFIER_RESERVE_ID` (`flverify`) named reserve, `VerifierBonds` /
  `VerifierList` / `PendingVerifierUnbonds` storage, the `MinVerifierBond` /
  `MaxVerifiers` Config constants, NEW calls `bond_verifier` (idx 14),
  `unbond_verifier` (idx 15), `claim_unbonded_verifier` (idx 16), appended
  `VerifierBonded`/`VerifierUnbonding`/`VerifierUnbonded`/`VerifierSlashed`
  events and `VerifierAlreadyBonded`/`NotBondedVerifier`/`TooManyVerifiers`
  errors, plus `Pallet::slash_verifier_bond`. Task-registry call indices 8
  and 9 stay RETIRED and were not reused. Unlike the worker/aggregator
  paths, `unbond_verifier` ALWAYS parks the bond in
  `PendingVerifierUnbonds` and keeps `VerifierBonds` until the claim, even
  when `UnbondingDelay` is 0 (the runtime default): a zero-delay release
  branch would make skipping an audit reveal free. New items only —
  nothing existing changes layout.
  P1b — sampled committees + commit-reveal: fl-pow gained `AuditCommittees`
  / `AuditVoteCommits` / `AuditVoteReveals` / `AuditVoteDeadlines` (keyed by
  `audit_key = blake2_256("FLCHAIN-AUDIT-KEY-V1" ‖ task ‖ worker ‖ epoch ‖
  shard)`), the `DelegateFallbackClosed` LATCH, the
  `AuditsWithoutCommittee`/`InconclusiveAudits` counters, the
  `MaxAuditCommittee`/`MinAuditCommitteeSize`/`AuditVoteDeadlineBlocks`/
  `MissedRevealSlashBps` Config constants, NEW calls `commit_audit_vote`
  (idx 8), `reveal_audit_vote` (idx 9), `close_audit_vote` (idx 10), and
  appended `AuditCommitteeDrawn`/`AuditCommitteeUnavailable`/
  `AuditInconclusive`/`AuditVoteCommitted` events plus
  `CommitRevealRequired`/`AuditVoteClosed`/`AuditVoteOpen`/
  `AuditVoteNotCommitted`/`AuditVoteMismatch` errors. At the historical
  spec-24 boundary, `vote_audit` (idx 4) kept its exact signature but rejected
  with `CommitRevealRequired` whenever a non-empty sampled committee existed;
  spec 33 retires it unconditionally as documented above. The vote
  commitment preimage carries an `evidence_hash: Option<[u8;32]>` from day
  one so P2b's re-execution evidence is commit-revealed too. Additive —
  spec-23 clients interoperate for everything except audit voting
  25–29 = Codex review-remediation releases after the Layer-4 train (storage
  migration hardening, economic-safety admission, per-shard epoch fixes);
  **30** = task-registry transactionality + WeightInfo wiring, aggregation
  shard-index admission (`UnknownShard`), fl-pow challenge-committee bound
  (`MaxChallengeCommittee`), and the production-safe runtime default
  `DefaultUnbondingDelayBlocks` (dev/local specs opt back to 0); **31** =
  follow-up task-scoping of rewards sketch/audit state (including the
  incompatible `record_epoch_sketch_status(task_id, epoch, worker, status)`
  call signature), pinned audit beacons and best-effort forced/cohort audit
  scheduling — testnet reset, no migration; **32** = protocol-manifest,
  tri-state chain-owned audit-policy and dataset-bound sample-count hardening
  described above; **33** = authenticated audit-reveal
  lifecycle and FlPow calls 15–18 described above; **34** = backed reward-pot
  custody, one-block pending maturity, signed claims, explicit reward/residue
  burns and undrawn task-escrow refunds described at the start of this
  inventory. Spec 34 keeps FL protocol 3 but is a testnet-reset boundary;
  **35** = required payload-root transport / FL protocol 4; **36** =
  chain-anchored remote audit reveals / FL protocol 5; **37** = dual-secret
  threshold-unmask gRPC lifecycle / FL protocol 6; **38** = chain-reachable
  three-worker shard cohorts with no wire-version change; **39** = unproven
  public gradient norm downgraded to telemetry, with finite/RDP fail-closed
  boundaries and no wire-version change; **40** = VSS NIZKs no longer verified
  on chain (block-budget fix, ADR 0047), no wire-version change. Specs 35–38
  are coordinated reset boundaries; specs 39 and 40 use the drain-and-upgrade
  rule above.
- Runtime `transaction_version`: **2** (bumped in spec 44; unchanged since)
- FL application protocol: `FL_PROTOCOL_VERSION = 10`
  (`chain/runtime/src/lib.rs`). Protocol 6 requires the dual-secret,
  encrypted-relay, durable-ACK and finalized-plan threshold-unmask lifecycle
  above. Protocol 5 introduced chain-anchored remote audit reveals; protocol 4
  introduced payload-root-bound transport; protocol 3 introduced the
  worker-authenticated audit-reveal v2 envelope. Protocols 7–10 (PoTT v3/v4
  reveals, the VSS-free commitment, domain-separated conflict evidence) are
  described at the start of this inventory. Protobuf envelopes still
  carry `protocol_version` (0 = legacy pre-versioning); receivers must reject
  versions they do not implement and must never reinterpret a historical
  value reveal as a v6 threshold share.
- Proto package: `flchain.v1` (`proto/*.proto`; Python stubs checked in at
  `fl/flchain_fl/proto/`, regenerate with grpcio-tools 1.78 / protobuf 6.31.1
  and rewrite imports to relative form).
- **Known limitation — proto↔SCALE width mismatch:** `proto/flchain.proto`
  is a compatibility *view* of chain state (production submissions go
  through the handwritten SCALE encoder in `flchain_fl/chain_client.py`,
  not protobuf), and several scalar fields are declared wider than their
  on-chain SCALE counterparts: `GradientCommitment.shard_index` and
  `ShardAssignment.shard_index` (uint32 ↔ u16),
  `VectorCommitmentMetaData.vector_len` (uint64 ↔ u32) and
  `quantization_version` (uint32 ↔ u16), `DpPolicyData.accountant_id`
  (uint32 ↔ u8), `TranscriptMetaData.scale_log2` (uint32 ↔ u8),
  `ModelSpec.num_shards`, `WorkerCapability.gpu_memory_gb` /
  `reliability_bps` / `max_concurrent_shards` and `SlashRecord.applied_bps`
  (uint32 ↔ u16), `SketchConfig.quantization_bits` (uint32 ↔ u16).
  `RewardDistribution.amount` / `SlashRecord.amount` are narrower than
  their u128 Balance counterparts, `SketchConfig.max_l2_norm` is a
  `double` view of the u128 `max_l2_norm_quantized`, and
  `GradientCommitmentData.submitted_at` (u64) has no proto field at all —
  the chain stamps it at admission. Retyping the proto fields would be a
  wire break, so the true SCALE width is annotated beside each field;
  clients generated from these schemas must not emit values the chain
  cannot represent.
- Python client supported runtime window:
  `SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION` and
  `MAX_SUPPORTED_SPEC_VERSION` (currently both 48;
  `fl/flchain_fl/chain_client.py`; the `CHAIN_MIN_SPEC_VERSION` override is
  for controlled development only). The current client requires the
  spec-48 `num_samples` step-budget admission rule
  (`MaxBatchSizePerStep`/`NumSamplesExceedsStepBudget`), the
  spec-47 attributable audit-reveal-miss surface
  (`MissedAuditReveals`/`AuditRevealMissed`/`MissedAuditRevealSlashBps`),
  the spec-46 `TaskEpochStartedAt`/`skip_empty_task_epoch` surface, the
  spec-45 domain-separated conflict evidence and mortal extrinsic era, the
  spec-44 VSS-free commitment layout,
  the spec-40 submission weight, the spec-39 norm-telemetry security boundary, protocol-6 threshold-unmask
  boundary, protocol-5 remote audit binding,
  protocol-4 payload roots and spec-34 backed reward calls 10/11; running it
  against an older or unknown newer runtime is rejected at startup. The client also queries the
  spec-21 shard-keyed round storage
  (`Rounds`/`CanonicalCheckpoint`/`RoundParticipants`/`RoundOpenings` take
  `[task_id, shard_index]`) and computes the RECEIPT-V2 digest, so it
  cannot read pre-21 round state; round-scoped methods take
  `shard_index=0` keywords, with shard 0 dispatched to the legacy call
  names and non-zero shards to the `*_shard` variants. It also speaks the
  spec-16 surface: the
  optional `dp_policy` commitment field, the always-encoded trailing
  `task_profile` field of `CreateTaskParams`, the V2.1 openings
  extrinsics, the `bond_aggregator(endpoint: Option<Vec<u8>>)` SCALE
  layout, the M4 attestation/challenge/endpoint calls and the spec-14
  `report_round_loss` committee call.

## Pallet extrinsics (call indices are consensus-relevant)

### TaskRegistry (index 5 in construct_runtime)
| idx | call | origin |
|---|---|---|
| 0 | `register_worker(gpu, bw, reliability, shards)` | signed (reserves `MinWorkerBond` under `WORKER_RESERVE_ID = b"flworker"`) |
| 1 | `set_worker_active(active)` | signed |
| 2 | `create_task(params, reward_budget)` | signed (reserves budget under `TASK_RESERVE_ID = b"fltaskrw"`, min `MinTaskRewardBudget`). **Spec 15**: `CreateTaskParams` (and the stored `TrainingTaskData`) gained a trailing `task_profile: TaskProfile { HorizontalAdapterFL (default), ModelParallelExperimental }` field (SCALE layout change — pre-spec-15 encoders must append `0x00`). `ModelParallelExperimental` tasks are flagged with the new `ExperimentalTaskProfile` event: activations cross node boundaries, a SEPARATE (weaker) privacy claim — see docs/THREAT_MODEL.md |
| 3 | `assign_task(task_id)` | task creator or Root |
| 4 | `complete_task(task_id)` | **Spec 34:** any signed / Root, but only after call 18's 1,400-block cooldown and the runtime aggregation+audit+reward drain proof. Transactionally refunds still-undrawn escrow to stored `TaskCreators[task_id]` (never the finalizer), updates `CreatorRewardEscrowTotal`, emits `TaskRewardRefunded`, and fails with `EscrowInvariantViolated` rather than deleting metadata if the named reserve and creator-total ledger disagree; funding already drawn into the reward pot is unaffected |
| 5 | `auto_assign_epoch_tasks(epoch, max_tasks)` | any signed / Root (bounded crank) |
| 6 | `deregister_worker()` | signed. **Spec 20**: with a non-zero `UnbondingDelay` the bond stays reserved (slashable) until `claim_unbonded_worker`; delay 0 keeps the legacy instant unreserve |
| 7 | `bond_aggregator(endpoint: Option<Vec<u8>>)` | signed (reserves `MinAggregatorBond` under `AGGREGATOR_RESERVE_ID = b"flaggreg"`, joins ordered `AggregatorList`). **Spec 13**: gained the optional advertised endpoint (≤ `MAX_AGGREGATOR_ENDPOINT_LEN = 128` bytes; SCALE layout change — old encoders must append `0x00`) |
| 8–9 | **removed in spec 11** (`record_round`, `rotate_aggregator` → Aggregation pallet; indices retired, not reused) |
| 10 | `set_aggregator_endpoint(endpoint)` | **new in spec 13** — bonded aggregator; writes `AggregatorEndpoints` (M4 endpoint discovery: workers resolve the round leader's gRPC endpoint from chain, `AGGREGATOR_URL` becomes the fallback) |
| 11 | `claim_unbonded_worker()` | **new in spec 20** — releases a matured worker unbond (whatever slashing left of the reserve) |
| 12 | `unbond_aggregator()` | **new in spec 20** — leaves `AggregatorList` + endpoint discovery immediately; bond parks (slashable) for the delay, or releases instantly at delay 0 |
| 13 | `claim_unbonded_aggregator()` | **new in spec 20** — releases a matured aggregator unbond and removes the bond record |
| 14 | `bond_verifier()` | **new in spec 24** — signed; reserves the independent audit-verifier bond |
| 15 | `unbond_verifier()` | **new in spec 24** — signed; leaves verifier eligibility immediately while retaining slashable reserve until claim |
| 16 | `claim_unbonded_verifier()` | **new in spec 24** — signed; releases the matured verifier reserve |
| 17 | `commit_task_dataset(task_id, data_root, n_records)` | **new in spec 24; immutable since spec 33** — assigned signed worker; changed data requires a new task |
| 18 | `request_task_completion(task_id)` | **new in spec 34** — task creator or Root; transactionally snapshots `requested_at`, `complete_after = requested_at + 1,400`, `drain_epoch`, and the bounded committed/live shard frontier through `TaskCompletionObserver`; immediately rejects new commitments and leaves admitted work executable for guarded call-4 finalization. Snapshot failure rolls back the request; weight is bounded by the runtime shard/assignment cap |
| 19 | `set_worker_runtime_fingerprints(fingerprints)` | **new in spec 42 (ADR 0050)** — active registered worker; replaces its declared set (≤ 8 distinct non-zero 32-byte fingerprints; empty clears). Cleared by `set_worker_active(false)` and `deregister_worker` |
| 20 | `set_verifier_runtime_fingerprints(fingerprints)` | **new in spec 42 (ADR 0050)** — signed account in `VerifierList`; same bounds. Cleared by `unbond_verifier` and `claim_unbonded_verifier` |

Spec 13 storage/helpers: `AggregatorEndpoints: AccountId -> BoundedVec<u8, 128>`;
`Pallet::slash_aggregator_bond(who, bps)` (slashes the `AGGREGATOR_RESERVE_ID`
named reserve, tracks the remaining bond, emits `AggregatorBondSlashed`) and
`Pallet::evict_aggregator(who)` (removes from `AggregatorList` only; bond
record + remaining reserve stay), both called by the aggregation pallet.

Spec 46 storage: `TaskEpochStartedAt: TaskId -> BlockNumber` (OptionQuery;
new prefix — the pre-M2 map of this name keyed round anchoring and was
deleted with it, so there is no migration). Written on `assign_task` /
auto-assign and inside `advance_task_epoch_unchecked`; removed by
`complete_task`. Read by FlPow call 20's grace-window check.

Spec 47 storage/helper: `Pallet::slash_worker_bond(who, bps)` slashes the
`WORKER_RESERVE_ID` named reserve (no `WorkerBonds` ledger exists — the
reserve itself is the record), emits `WorkerBondSlashed { account,
amount, remaining }`, and reaches a bond still parked in the unbonding
delay. Called only by fl-pow's `close_audit_vote` on the attributable
missing-reveal-digest miss (ADR 0058).

Spec 48 (ADR 0059): NO storage change. One new FlPow `#[pallet::constant]`
`MaxBatchSizePerStep` (runtime: 256 = `MAX_AUDIT_RECORDS_PER_ROUND`) and
one appended error `NumSamplesExceedsStepBudget`; `VerificationContext`
gains `max_batch_size_per_step` (not a storage item).

### Aggregation (appended in construct_runtime, spec 11 — M2 round state machine)
Rounds exist only for `V2Sketch` tasks while `Assigned`; V1 tasks keep the
fl-pow `advance_task_epoch` path. **Spec 21 (per-shard rounds)**: every
round below is keyed `(task, shard_index)` — the task-scoped calls at
indices 0–13 operate on shard 0, the `*_shard` variants at 14–25 take an
explicit `shard_index: u16` into the SAME code paths. Leader = hash of
(task, round) over `AggregatorList` for shard 0 (`FLCHAIN-AGG-LEADER-V2`,
bit-identical to pre-21) and of (task, shard, round) under
`FLCHAIN-AGG-LEADER-V3` for other shards, rotated by the attempt counter.
| idx | call | origin |
|---|---|---|
| 0 | `crank_round(task)` | any signed (opens Round 1 / times out stalled attempts after `PhaseTimeoutBlocks` = 40, rotating the leader via a new attempt, max 4/round / opens the next round after the per-task interval, default 10 blocks) |
| 1 | `close_commits(task)` | round leader (`Open → CommitClosed`) |
| 2 | `finalize_seed(task)` | round leader (`CommitClosed → SeedFinalized`; seed from recent block hashes — TODO finality-gated source) |
| 3 | `propose_aggregate(task, participant_root, transcript_root, aggregate_sketch_hash, checkpoint_cid, da_manifest_hash)` | round leader. **Spec 12**: V2.1 rounds propose from `OpeningsVerified` and the chain recomputes the aggregate sketch (wrapping-i128 sum of verified opening contributions, `sha256("flchain-v2-aggregate-sketch-v1" ‖ 16B-BE values)`) — a mismatch archives the attempt as `Challenged` (leader rotates); a match writes `Verified` sketch statuses into Rewards. Legacy V2.0 rounds (any commitment without `vector_meta`) still propose from `SeedFinalized`; when ALL commitments are V2.1 that skip fails `OpeningsRequired`. `AggregateProposed` stays reserved for M4 |
| 4 | `finalize_unattested(task)` | any signed, ONLY if genesis `allow_unattested_finalize`. **LEGACY dev bridge since spec 13**: `attest_round` quorum is the real finalization path; production chain specs MUST set `allow_unattested_finalize: false` (now viable). Same effects as an approved quorum: `CanonicalCheckpoint` (sole writer), outcome archive, epoch advance |
| 5 | `settle_round(task, round)` | any signed (`Finalized → Settled` bookkeeping) |
| 6 | `prune_round(task, round)` | Root, or any signed once `round + RetentionRounds(2) <= current round`; only `Settled`/`Closed`, never the current round |
| 7 | `set_round_interval(task, blocks)` | task creator or Root |
| 8 | `submit_openings(task, openings)` | **new in spec 12** — signed worker with a verified V2.1 commitment for the round's epoch (**spec 21**: for the round's SHARD — a commitment on another shard is `NotRoundParticipant`), while `SeedFinalized`. `openings` = BoundedVec (≤ `MaxOpenedCoords` = 256) of `{value: i128, salt: BoundedVec<u8,64>, siblings: BoundedVec<[u8;32],40>}` in derivation order; the chain derives the coordinate indices from `sha256("flchain-v2.1-opening-seed" ‖ round_seed ‖ RoundContext::hash(round's shard))` and verifies every Merkle path against the commitment's `update_root` (canonical for exactly `vector_len` leaves: `index < vector_len`, exactly `ceil(log2(vector_len))` siblings, self-paired odd nodes; any other proof length is `OpeningProofInvalid`) plus the `max_l2_norm_quantized` value bound. Full byte spec: docs/V2_DESIGN.md "V2.1 On-Chain Vector Binding" + golden vectors `fl/tests/vectors/v21_golden.json` |
| 9 | `close_openings(task, dropped)` | **new in spec 12** — round leader (`SeedFinalized → OpeningsVerified`): freezes the participant set; every epoch V2.1 commitment **of the round's shard (spec 21)** must have a verified opening or be in `dropped`; openers cannot be dropped (`CannotDropOpened`); accounts are deduplicated (one opening per account per shard round) |
| 10 | `attest_round(task, proposal_hash, approve)` | **new in spec 13** — attestation-committee member (active DPoS delegates, `Config::AttestationCommittee`). `proposal_hash` must equal the attempt's canonical binding hash `blake2_256("FLCHAIN-AGG-PROPOSAL-V1" ‖ RoundContext::hash(round's shard) ‖ participant_root ‖ transcript_root ‖ aggregate_sketch_hash ‖ blake2_256(checkpoint_cid) ‖ da_manifest_hash)` — a swapped proposal or rotated attempt invalidates votes (`ProposalHashMismatch`). ceil(2c/3) approvals → `Finalized` (full finalize effects, `unattested: false`); ceil(2c/3) rejections → attempt archived `Challenged`, leader slashed `WrongAggregateSlashBps` (30%) + evicted. Duplicate votes `DuplicateAttestation`; votes cleared on resolution and on every new attempt |
| 11 | `submit_round_challenge(task, evidence)` | **new in spec 13** — any signed. `ConflictingProposal` verifies the leader's alternative proposal signature → 30% slash + eviction (+ a live `Attesting` attempt is archived `Challenged`). Legacy `SelectiveOmission` (discriminant 1) requires global FL below 6. `SelectiveOmissionV3` (discriminant 2) requires a signed version equal to global FL and, from FL 6 on, within 6–8. Both omission variants are unavailable under FL 13 and 14. For supported completion versions the 20% penalty requires chunk scope, `index=u32::MAX`, the committed `payload_root`, `chunk_hash=masked_payload_hash`, absence from frozen `RoundParticipants` and a matching `RoundOpening` for that worker, round, attempt and shard. One accepted claim per (attempt[, worker]) (`ChallengeAlreadyClaimed`) |
| 13 | `set_paused(paused: bool)` | **new in spec 17** — Root/governance. M8 emergency pause: sets the `Paused` storage flag. While `true`, `crank_round` opens no new round and no new attempt (returns `Error::Paused`) — the round cadence is frozen — but already-live rounds still `settle_round` / `prune_round`, and the leader/committee phase calls still run, so an in-flight round drains to `Finalized`/`Settled`. Emits `PausedSet { paused }`. Idempotent. The rollback-safety control: pause → roll runtime back / resolve incident → unpause |
| 12 | `report_round_loss(task, round, loss_delta_milli: i32, validation_set_hash: [u8;32])` | **new in spec 14** — attestation-committee member. Accepted while the round is the task's current `Attesting` attempt OR its outcome is `Finalized` (pre-`Settled`, i.e. before settlement consumes it). One report per member per round (`DuplicateLossReport`, bounded by `MaxAttestationVotes`); the FIRST report pins `validation_set_hash` (`ValidationSetMismatch` otherwise); the committee MEDIAN (lower median for even counts) lands in `RoundOutcomes.loss_report: Option<(i32, [u8;32])>` (SCALE layout change of `RoundOutcomeData`) — reports during `Attesting` fold at finalize, later ones update the outcome in place; reports and the pinned hash are cleared on every new attempt (they bind the attempt's proposed checkpoint) and by `prune_round`. Positive delta = validation loss went DOWN. Exposed to Rewards via `Pallet::epoch_round_loss_delta(task, epoch)` (new storage `RoundLossReports` / `RoundLossValidationSet`); the verifier sidecar's `evaluate_loss_delta()` hook is a stub returning `None` until the Phase 6 data plane |
| 14 | `crank_round_shard(task, shard: u16)` | **new in spec 21** — `crank_round` for an explicit shard (any signed) |
| 15 | `close_commits_shard(task, shard)` | **new in spec 21** — shard round leader |
| 16 | `finalize_seed_shard(task, shard)` | **new in spec 21** — shard round leader |
| 17 | `propose_aggregate_shard(task, shard, participant_root, transcript_root, aggregate_sketch_hash, checkpoint_cid, da_manifest_hash)` | **new in spec 21** — shard round leader |
| 18 | `finalize_unattested_shard(task, shard)` | **new in spec 21** — any signed, dev bridge gate as idx 4 |
| 19 | `settle_round_shard(task, shard, round)` | **new in spec 21** — any signed |
| 20 | `prune_round_shard(task, shard, round)` | **new in spec 21** — Root / retention rule as idx 6 |
| 21 | `submit_openings_shard(task, shard, openings)` | **new in spec 21** — signed worker holding a verified V2.1 commitment for THIS shard |
| 22 | `close_openings_shard(task, shard, dropped)` | **new in spec 21** — shard round leader |
| 23 | `attest_round_shard(task, shard, proposal_hash, approve)` | **new in spec 21** — committee member |
| 24 | `submit_round_challenge_shard(task, shard, evidence)` | **new in spec 21** — any signed |
| 25 | `report_round_loss_shard(task, shard, round, loss_delta_milli, validation_set_hash)` | **new in spec 21** — committee member |

Spec 13 slashing (runtime constants, bps of the REMAINING bond; table from
docs/AGGREGATOR_DECENTRALIZATION.md §3.3): `WrongAggregateSlashBps = 3000`
(sketch mismatch in `propose_aggregate` — chain-detected — or attestation
rejection quorum; evicts), `ConflictingProposalSlashBps = 3000` (evicts),
`SelectiveOmissionSlashBps = 2000`, `WithholdingSlashBps = 200` per
timed-out attempt (chain-detected via `crank_round`; accumulates). An
`Attesting` deadline passing without quorum is archived as `Challenged`
(withholding slash), not `TimedOut`. If no leader can be elected for a
retry (e.g. all aggregators evicted), the round `Closed`s instead of
wedging.

Key storage (**spec 21**: everything round-scoped below is keyed by
`(task, shard_index)` — shard 0 is the legacy task-scoped round):
`Rounds` (live state per shard: round_id, attempt, phase, leader,
phase_deadline, seed, proposal), `RoundOpenings` (**spec 12**: per (task,
shard, worker) verified V2.1 opening record — round_id, attempt,
shard_index, vector_len, sketch contribution i128-vec; cleared when a new
attempt/round opens), `RoundParticipants` (**spec 12**: frozen participant
set per shard round, written by `close_openings`), `AttestationVotes`
(**spec 13**: per shard-round bounded `(voter, approve)` list for the
current attempt, cleared on resolution/new attempt), `ConflictClaims` /
`OmissionClaims` (**spec 13**: double-jeopardy guards for accepted
challenges), `AttemptHistory` (bounded, append-only failed attempts;
**spec 12** adds `Challenged` as a recorded failure classification for
on-chain sketch mismatches; **spec 13** also uses it for attestation
rejections/timeouts and accepted conflicting-proposal challenges),
`RoundOutcomes` (terminal record per shard round; **spec 21** adds a
`shard_index` field after `round_id`; carries `task_epoch: Option<u32>` —
the training epoch the round aggregated, `None` for `Closed` rounds),
`CanonicalCheckpoint` (per shard: round_id, cid — updated only on
`Finalized`), `FinalizedEpochRounds` (**spec 21**: `(task, task_epoch) ->
(shard_index, round_id)` of the shard round that COMPLETED the epoch
barrier, removed by `prune_round` of that round; backs the rewards
settlement gate via `Pallet::is_epoch_round_finalized`),
`EpochActiveShards` / `EpochShardProgress` (**spec 21**: the all-shards
epoch barrier — shards that opened / finalized a round in the current
training epoch; cleared when the barrier completes), `RoundInterval`
(still per task), `AllowUnattested` (genesis flag), `Paused` (**spec 17**:
genesis-configurable `bool` cadence pause, default `false`; set by
`set_paused`).

**Epoch ↔ round mapping**: aggregation is the V2 epoch driver. **Spec 21**:
`task.epoch` advances from E to E+1 when EVERY shard registered in
`EpochActiveShards` (populated by `open_round`) appears in
`EpochShardProgress` (populated by round finalization) — the all-shards
barrier, `EpochBarrierCompleted` event. Single-shard tasks (only shard 0
active) advance on every finalize, exactly the pre-21 behaviour. "The
round for epoch E" is the shard round whose finalize completed the barrier
while observing `task.epoch == E`, recorded in
`FinalizedEpochRounds(task, E) = (shard, round_id)`. A shard whose round
`Closed`s (attempts exhausted) has NOT finalized — the barrier holds the
epoch until that shard's next round finalizes (strict barrier; degraded
modes are future work, see docs/PER_SHARD_ROUNDS.md).

**`RoundContext`** (exported from `flchain-aggregation`): canonical domain
`(protocol_version, genesis_hash, task_id, round_id, attempt, shard_id,
model_hash, params_id, verification_profile)`; binding hash =
`blake2_256("FLCHAIN-ROUND-CTX-V1" ‖ SCALE(ctx))` (domain bytes raw, no
length prefix; `verification_profile` = SCALE variant index). Python
reimplementations must match byte-for-byte.

### FlPow (index 6)
| idx | call | origin |
|---|---|---|
| 0 | ~~`set_public_params(task, params, transcript_hash)`~~ | **Removed in spec 44** (ADR 0055) with `TaskPublicParams`, `AllowDemoParams` and `PublicParamsStored`. The index is retired and must never be reused. History: spec 16 added `transcript_hash` and the `FLCHAIN-PARAMS-V1` ceremony binding |
| 1 | `update_worker_record(worker, avg, std)` | Root (statistical baseline bootstrap) |
| 2 | `submit_commitment(commitment)` | signed worker (feeds Rewards via `FlPowObserver`). **Spec 44**: the commitment no longer carries the integer commitment, range proof, both mod proofs or `gradient_norm_quantized` (SCALE layout change; reset required, see header). Admission is structural, policy and binding checks only. **Spec 12**: `GradientCommitment` gained a trailing OPTIONAL `vector_meta: Option<{vector_len: u32, chunk_count: u32, quantization_version: u16 (=1), payload_root: Option<[u8;32]>}>` (SCALE layout change — old encoders must append `0x00`). `Some` opts the commitment into on-chain opening verification (V2.1); `None` keeps legacy V2.0 semantics. V1Norm commitments must not carry it (`VectorMetaInvalid`). **Spec 16 (M7)**: a second trailing OPTIONAL `dp_policy: Option<{sample_rate_milli: u32, clip_norm_quantized: u64, accountant_id: u8}>` (pre-spec-16 encoders append another `0x00`); `Some` binds the full DP policy into the `dp_noise_commitment` preimage and is checked non-degenerate (`DpPolicyInvalid`; accountant id 1 = RDP). Production-style chains with `DpBudgetLimit > 0` require `Some`; the legacy `None` form remains available only when the budget is disabled. Submissions also charge the conservative on-chain DP budget per (worker, task): storage `DpBudgetSpentMilli`, limit `DpBudgetLimit` (genesis `dpBudgetLimitMilli`, 0 = disabled — dev/local set 0), rejection error `DpBudgetExhausted`, event `DpBudgetCharged` (formula: docs/PRIVACY.md). **Spec 48 (ADR 0059)**: when `transcript_meta` is present, `num_samples` must not exceed `transcript_meta.num_leaves * MaxBatchSizePerStep` (runtime: 256 — the audit reveal record budget); over-budget claims fail with the appended `NumSamplesExceedsStepBudget` error. Commitments without the binding keep the pre-spec-48 `num_samples` rules |
| 3 | `register_vrf_key(key)` | signed. Spec 16 hardening: first registration records `VrfKeyRegisteredAt`; retrying the same key is idempotent, changing it is rejected (`VrfKeyAlreadyRegistered`) so a future delayed DP beacon cannot be key-ground |
| 4 | `vote_audit(task, worker, epoch, shard, passed, score_bps)` | **retired in spec 33** — ABI/index retained but every call returns `LegacyAuditVoteRetired`; bootstrap delegates now use calls 8–10 over a snapshotted committee |
| 5 | `prune_verified_commitments(task, before_epoch)` | Root, or any signed after `PruneRetentionEpochs` |
| 6 | `advance_task_epoch(task)` | any signed (gated on current-epoch verified commitment). **Spec 18**: V1Norm tasks ONLY — V2Sketch tasks reject with `EpochAdvanceProfileMismatch` (their epoch advances via Aggregation round finalization; the ungated crank ran the epoch ahead of the live round and stranded it — found live by the three-daemon smoke) |
| 7 | `prune_audit_results(task, before_epoch)` | Root, or any signed after retention |
| 8 | `commit_audit_vote(task, worker, epoch, shard, commitment)` | sampled audit-committee member; accepted only before `AuditVoteCommitDeadlines[key]` |
| 9 | `reveal_audit_vote(task, worker, epoch, shard, passed, score_bps, evidence_hash, nonce)` | sampled audit-committee member with a matching commitment; accepted only after commit phase and before `AuditVoteDeadlines[key]` |
| 10 | `close_audit_vote(task, worker, epoch, shard)` | any signed at/after the reveal deadline; stores a determinate PASS/FAIL as provisional `AuditVerdictSettled`, or closes without quorum as terminal `INCONCLUSIVE` and withholds the affected task contribution without worker punishment. **Spec 47 (ADR 0058)**: the inconclusive branch splits — a MISSING `AuditRevealDigests` entry is attributable worker silence (call 19 is worker-only and its whole first-write window is provably closed before this call may run), so the close now also increments `MissedAuditReveals[worker]` (saturating u32), feeds `note_worker_audit(false)` into the reliability EMA and slashes `MissedAuditRevealSlashBps` (runtime: 500 bps) of the `WORKER_RESERVE_ID` reserve, emitting `AuditRevealMissed`; a COMMITTED digest that never reaches quorum stays a pure penalty-free inconclusive (envelope fetch/re-execution is off-chain infrastructure) |
| 11 | `challenge_audit_verdict(task, worker, epoch, shard)` | bonded non-worker verifier before the challenge deadline; draws a larger committee from the retained base beacon, disjoint from the worker, challenger and complete base committee; at most two successfully opened attempts |
| 12 | `close_audit_challenge(task, worker, epoch, shard)` | any signed after the challenge-vote deadline; a determinate result uniquely finalizes the second verdict; the first inconclusive attempt retains evidence for one rotated retry, while the second uniquely finalizes the stored base verdict without slashing its challenger |
| 13 | `set_audit_execution_policy(policy)` | Root; stores an immutable validated execution policy |
| 14 | `assign_task_audit_policy(task, policy_id)` | Root or task creator while the task is `Pending` |
| 15 | `prune_settled_audit_votes(task, worker, epoch, shard)` | **new in spec 33** — any signed after the fraud-challenge deadline and only when no challenge is open; uniquely finalizes the provisional base verdict (including the Rewards observer), then removes `SettledAuditVotes`, `SettledAuditScores`, `SettledAuditCommittees`, `AuditChallengeAttempts`, `AuditBeacons`, `AuditPolicySnapshots` and the protocol-5 `AuditRevealDigests` entry so chain state does not grow without bound |
| 16 | `commit_audit_challenge_vote(task, worker, epoch, shard, commitment)` | **new in spec 33** — sampled second-opinion member before its commit deadline; commits under `challenge_key(base_audit_key)` so challenge votes cannot enter the settled base verdict |
| 17 | `reveal_audit_challenge_vote(task, worker, epoch, shard, passed, score_bps, evidence_hash, nonce)` | **new in spec 33** — matching challenge-domain commitment, accepted only during its disjoint reveal phase; uses the retained base policy snapshot |
| 18 | `retry_audit_committee(task, worker, epoch, shard)` | **new in spec 33** — any signed account, for the exact pending audit after its beacon/policy snapshot exists and only before any committee/deadline/provisional verdict/challenge exists; sampling reuses the frozen audit beacon, an unavailable draw leaves the audit pending without worker failure, and success opens the normal commit/reveal window |
| 19 | `commit_audit_reveal(task, worker, epoch, shard, reveal_digest)` | **new in spec 36 / FL protocol 5** — signed audited worker only; first write requires a non-zero SHA-256 digest, the exact pending audit, frozen beacon/policy, a non-empty base committee and a live commit phase. An identical digest retry is idempotent even after committee/deadline cleanup while the audit remains pending; any differing digest is permanently rejected. The digest remains through a provisional verdict and challenge attempts and is removed only at terminal resolution. **Spec 47**: never calling it before its deadline is the attributable miss that call 10 prices (`MissedAuditReveals` + reliability + `MissedAuditRevealSlashBps`) |
| 20 | `skip_empty_task_epoch(task)` | **new in spec 46** — any signed account. Advances an `Assigned` task whose CURRENT epoch carries zero verified commitments once `now >= TaskEpochStartedAt + EmptyEpochGraceBlocks` (runtime: 100 blocks). The exact inverse of `advance_task_epoch`'s gate — an epoch that produced work is refused (`EpochNotEmpty`), a completion-requested task is refused (`TaskCompletionPending`), a missing stamp fails closed (`EpochStartUnknown`), and inside the window the call is refused (`EpochGraceNotElapsed`). Emits `EmptyTaskEpochSkipped`; advances via the shared `advance_task_epoch_unchecked` so `TaskEpochObserver` runs as on any normal advance |

### Rewards (index 7)
| idx | call | origin |
|---|---|---|
| 0 | `fund_account(who, amount)` | **retired in spec 34** — ABI/index retained as a tombstone; an authorized Root call returns `LegacyRewardFundingRetired`, while signed callers remain `BadOrigin`. It cannot fund the frozen legacy ledger or create a claim |
| 3 | `slash_account(who, reason, epoch)` | Root (governance emergency) |
| 7 | `settle_epoch_rewards_batch(epoch, max_recipients)` | any signed / Root; after audit finality, converts funded `EpochRewardPool` amounts into one-block-delayed `PendingRewards`, never directly into a spendable balance |
| 9 | `record_epoch_sketch_status(task_id, epoch, worker, status)` | live round leader of a shard the worker committed to (`Config::LegacySketchReporter`, wired to `Aggregation::is_legacy_sketch_reporter`); rejected for any worker with a V2.1 commitment (`NotLegacySketchReporter`) and once the epoch's round is finalized or terminally failed (`SketchRoundTerminal`, both appended errors). Before this, any bonded aggregator could whitewash or slash any non-chain-verified worker. **DEPRECATED since spec 12 for V2.1 rounds**: the chain verifies openings + aggregate sketch directly and writes `Verified` itself (`Rewards::note_epoch_sketch_verified` via the `SketchStatusNotifier` runtime adapter). Kept ONLY for legacy V2.0 tasks (commitments without `vector_meta`); removed together with V2.0 support |
| 10 | `mature_rewards(max_items)` | **new in spec 34** — any signed / Root; bounded FIFO crank, rejects zero, stops at the first unripe entry, and moves only the post-slash remainder into `ClaimableRewards` |
| 11 | `claim_rewards(amount)` | **new in spec 34** — signed beneficiary only; atomically transfers real free balance from the `fl/rewar` sovereign account, supports partial claims, and rejects zero or over-claiming |
| — | indices 1, 2, 4, 5, 6, 8 removed in spec 9 (Root reward/contribution injection paths) |

Spec 34 adds `PendingRewards`, `PendingRewardBalances`, `PendingSlashDebt`,
`ClaimableRewards`, `NextRewardId`, `MaturityCursor`,
`LastRewardUnlockAt`, `TotalEpochPoolLiability`, `TotalRewardLiability`,
`TotalRewardsClaimed`, `TotalRewardsBurned` and `BackedEpochRewardPool`.
`RewardBalances` keeps its
existing storage prefix but is renamed conceptually to the frozen legacy IOU
ledger: it is deliberately not claimable. New events are `RewardPending`,
`RewardMatured`, `RewardsClaimed`, `BackedRewardsSlashed` and
`EpochRewardResidueBurned`; new errors are `LegacyRewardFundingRetired`,
`InvalidMaturityBatch`, `ZeroClaimAmount`,
`InsufficientClaimableRewards`, `RewardIdOverflow`, `RewardPotInsolvent` and
`EpochRewardPoolBackingMismatch`. `RewardMaturityDelay = 1` block and
`MaxMatureRewardsPerCall = 64` in the current runtime. The solvency check is
`reward_pot_free_balance >= TotalEpochPoolLiability + TotalRewardLiability`;
an insolvent pot rejects settlement, maturity and claim before their ledger
work, while the claim's ledger mutation and currency transfer are explicitly
transactional. Settlement additionally requires
`EpochRewardPool[epoch] == BackedEpochRewardPool[epoch]`; global pot solvency
cannot let one epoch subsidize an unbacked sibling.

Round-finalized settlement gate (spec 11 follow-up, no extrinsic change):
V2 (sketch-profile) contributions for epoch E settle only if every
contributing task's aggregation round for E is `Finalized`/`Settled`
(`Config::RoundFinalized: RoundFinalizedProvider`, wired in the runtime to
`Aggregation::is_epoch_round_finalized`; see the epoch↔round mapping in the
Aggregation section). An unfinalized round is treated exactly like a missing
sketch verification (`SlashReason::MissingSketchOpening`). Storage change:
`EpochRequiresSketch: bool` was replaced by `EpochSketchTasks:
BoundedVec<TaskId, 16>` per (epoch, worker). V1 tasks are unaffected. Devnet
consequence: the operator/aggregator MUST drive rounds to `Finalized` before
settling V2 epochs, or the workers' contributions slash instead of paying.

Spec 14 (M5) contribution-scoring finale (no extrinsic index change):
- **Rename**: `shapley.rs` → `contribution.rs`;
  `approximate_shapley_weights` → `contribution_weights(contributions,
  max_loss_delta_milli)`. A `#[deprecated]` alias with the old name and
  signature survives exactly one release. Docs wording:
  "ContributionWeight (Shapley-style approximation)".
- **`ContributionScore` gained** `audit_passes: u32`, `audit_failures: u32`,
  `reliability_bps: u16`, `loss_delta_milli: i32` (SCALE layout change;
  storage type of `EpochContributions`), filled at settlement time.
- **Scoring inputs**: (1) per-commitment `num_samples` cap
  (`Config::MaxSamplesPerCommitment` = 4 096 in the runtime) applied in the
  `FlPowObserver`; (2) audit pass/fail tallies in new storage
  `EpochAuditStats: (epoch, worker) -> (passed, failed)` (from
  `on_audit_resolved`, which now counts passes too) folded in as an
  `(1+p)/(1+p+f)` multiplier; (3) task-registry
  `WorkerCapabilities.reliability_bps` mapped to a `[0.5, 1.0]` factor;
  (4) sketch consistency unchanged (verified openings = full quality,
  missing/failed = the existing slash path); (5) the committee-median
  round loss delta via new trait `Config::RoundLoss: RoundLossProvider`,
  clipped to `±Config::MaxLossDeltaMilli` (= 1 000) and mapped to an
  α-dominant `[0.4, 1.6]` performance factor. The base coalition utility is
  UNCHANGED (already sqrt-concave ⇒ Sybil splits cannot gain; locked by a
  dedicated test + proptest suite).

### Dpos (index 4)
`register_candidate` (Root today; M1 moves to signed+session-keys), `unregister_candidate`,
`delegate`, `undelegate`, `run_election` (Root). M1 replaces the block-counter
election with `pallet_session::SessionManager`.

## Cross-pallet traits (runtime wiring)
- `flchain_dpos::EpochObserver` — `(TaskRegistry, Rewards, FlPow)`; epoch = 200-block counter today, session index after M1 (same u32 semantics).
- `flchain_fl_pow::FlPowObserver` — wired to `Rewards` (contribution + audit-failure derivation).
- `flchain_fl_pow::AuditCommitteeProvider` — wired to
  `DposAuditCommittee`; active delegates are only the pre-latch bootstrap
  fallback. Once at least seven eligible bonded verifiers exist, the one-way
  latch closes and each production base committee contains exactly seven
  eligible non-worker bonded verifiers.
- `flchain_rewards::RoundFinalizedProvider` — defined in flchain-rewards, wired in the runtime (`AggregationRoundFinalized`) to `flchain_aggregation::Pallet::is_epoch_round_finalized`; neither pallet crate depends on the other.
- `flchain_rewards::RoundLossProvider` — **new in spec 14**; defined in flchain-rewards, wired in the runtime (`AggregationRoundLoss`) to `flchain_aggregation::Pallet::epoch_round_loss_delta(task, epoch)` (committee-median `report_round_loss` value of the epoch's finalized round). Same dependency-free pattern as `RoundFinalizedProvider`.
- `flchain_aggregation::V2CommitmentProvider` — **new in spec 12**; wired in the runtime (`FlPowV2Commitments`) to `flchain_fl_pow::Pallet::v2_commitment_bindings(task, epoch)` (worker, shard, update_root, V2.1 vector_len). No crate dependency in either direction.
- `flchain_aggregation::SketchStatusNotifier` — **new in spec 12**; wired in the runtime (`RewardsSketchStatus`) to `flchain_rewards::Pallet::note_epoch_sketch_verified(task_id, epoch, worker)`.
- `flchain_aggregation::AttestationCommitteeProvider` — **new in spec 13**; wired in the runtime (`DposAttestationCommittee`) to the active DPoS delegate set for aggregation-round attestations. This is distinct from FlPow PoTT audits: those use active delegates only during the pre-7-verifier bootstrap fallback and use 7/7 bonded-verifier committees after the one-way latch closes.
- `flchain_aggregation::LeaderSignatureVerifier` — **new in spec 13**; wired in the runtime (`Sr25519LeaderSignature`) to `sp_io::crypto::sr25519_verify` against the `AccountId32` bytes (mocks inject deterministic verifiers).
- Task-registry admission constants (spec 12): `MIN_V2_SKETCH_DIM = 64`, `MAX_V2_SKETCH_DIM = 256` (≤ aggregation `MaxOpenedCoords`), `MAX_V2_OPENED_COORDS = 4096`, and `opened_coords_per_round >= sketch_dim` (see docs/V2_DESIGN.md "Sketch parameter admission"). Existing weaker configs are rejected at `create_task` (`InvalidSketchConfig`) — the Python client default `opened_coords_per_round` moved 32 → 128.
- `flchain_task_registry::Pallet::draw_task_reward(task, beneficiary, amount)`
  — called only by Rewards. It slashes at most the requested named reserve,
  resolves the returned imbalance into the Rewards sovereign account, reduces
  `TaskRewardEscrow` by the amount actually moved, and credits that same amount
  to `EpochRewardPool`; it no longer drops/burns the imbalance.
- `flchain_task_registry::Pallet::selected_aggregator` — **removed in spec 11**; use `flchain_aggregation::Pallet::round_leader(task, shard, round, attempt)` (**spec 21**: gained the shard parameter) / the `Rounds` storage (leader snapshot).
- `flchain-aggregation` `Config` supertraits `flchain_task_registry::Config` (reads `AggregatorBonds`/`AggregatorList`/`Tasks`, reuses `MaxCheckpointCidLen`); bond custody stays in task-registry because Rewards also gates on `AggregatorBonds`. On `Finalized` it calls `advance_task_epoch_unchecked` (V2 epoch driver).
- `flchain_task_registry::Config::RoundLeaderTimeoutBlocks` — deprecated no-op since spec 11 (kept for source compatibility).
- `flchain_task_registry::TaskRuntimeFingerprint` — **new in spec 42 (ADR
  0050)**; wired to `FlPow`. `pin_task_runtime_fingerprint(task)` resolves
  `TaskAuditPolicies[task]` else `DefaultAuditPolicy`, writes the resolved id
  into `TaskAuditPolicies` when absent, and returns the policy fingerprint
  (`Unrestricted` when the chain has no policy, `Unresolvable` when the id has
  no stored policy: the task then stays Pending).

## Runtime APIs (hand-rolled until M1)
`sp_session::SessionKeys`, `sp_consensus_aura::AuraApi` (reads
`Dpos::active_delegates()`, account-bytes==key-bytes mapping),
`sp_consensus_grandpa::GrandpaApi` (static set, `set_id = 0`, equivocation
stubs return `None`). **All three are replaced by standard pallets in M1
(spec 10) — any client depending on the fallback behaviours must migrate.**

## Python RPC client surface (fl/flchain_fl/chain_client.py)

- **Spec 44 / protocol 9 (ADR 0055):** `flchain_fl.vss_prover` and
  `flchain_fl.ceremony` are deleted, and so are `PublicParams`, `VSSConfig`,
  `VSSProver` and `load_public_params*`. Workers build their round bundle with
  `round_commitment.build_commitment_bundle` (`CommitmentBundle` is exported
  from the package root). The DP helpers (`DpPolicy`, `quantize_dp_clip_norm`,
  `DP_ACCOUNTANT_ID_RDP`, the `dp_noise_commitment` helpers) now live in
  `flchain_fl.dp`. `set_public_params` and the commitment proof/blob encoders
  are removed from the client. `chain_client.default_task_params_id(task_id,
  model_hash)` returns `blake2b-256(b"FLCHAIN-TASK-PARAMS-V1" ‖ task_id u64 BE ‖
  model_hash)`, the default `params_id` that `deploy_task.py --params-id` sends
  to `create_task`; `FLWorker.set_params_id` rejects an all-zero id.
  `VerificationConfig.rsa_params_id` is renamed `params_id`, and
  `PrivacyConfig.use_rust_vss` is removed. The supported spec window is exactly
  44. The production gate reports `USE_RUST_VSS`, `FLCHAIN_ALLOW_LEGACY_VSS`,
  `FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK`, `FLCHAIN_PARAMS_FILE`,
  `FLCHAIN_PARAMS_HOST_PATH`, `RSA_SETUP_TRANSCRIPT_PATH`,
  `FLCHAIN_RSA_SETUP_TRANSCRIPT_PATH` and `RSA_PARAMS_ID` as retired settings.
  Proto: `GradientCommitment` reserves fields 5, 6, 7 and 14,
  `WorkerRegisterResponse` reserves field 4 (`public_params`), and
  `SketchConfig.rsa_params_id` (field 5) is renamed `params_id`.
  `gradient_norm_quantized` (field 8) stays as off-chain telemetry. The
  aggregator takes its shard count from `AGGREGATOR_NUM_SHARDS` (default 4).
  Historical entries below that mention VSS describe spec 43 and earlier.
- **Spec 42 (ADR 0050):** `SubstrateRPCClient.set_worker_runtime_fingerprints(fps)`,
  `set_verifier_runtime_fingerprints(fps)` and `is_pooled_verifier(account=None)`
  (in-memory twins record the declaration). `normalize_runtime_fingerprints`
  applies the pallet's rules locally. The worker daemon calls
  `declare_worker_runtime_fingerprints` before shard resolution (its local
  fingerprint, plus the public-testnet seed placeholder when the task policy
  is that seed); `scripts/verifier_loop.py` declares one fingerprint per
  `VERIFIER_SCALE_LOG2S` scale (default `16`) when the account is pooled. Both
  refuse to start in production when the declaration fails. The client
  supports exactly spec 42.
Signed: `create_task(reward_budget=…)`, `assign_task` (via auto-assign crank),
`request_task_completion`, permissionless guarded `complete_task`,
`register_worker`, `submit_commitment`, `register_vrf_key`,
`advance_task_epoch`, `bond_aggregator`,
`resolve_audit(committee_uris=…)` (drives the chain-phased calls 8–10; never
casts retired call-4 plaintext votes), direct
`commit_audit_vote` / `reveal_audit_vote` / `close_audit_vote`, challenge
`commit_audit_challenge_vote` / `reveal_audit_challenge_vote` /
`close_audit_challenge`, `prune_settled_audit_votes` (call 15), and
`retry_audit_committee` (call 18). Read helpers include the distinct commit and
reveal deadlines, enumerable pending/challenge work, committee snapshots, and
`is_commitment_verified` for exact `(worker, task, epoch, shard)` recovery after
an ambiguous submission response. The worker passes the signer-backed audit
identity rather than its friendly deployment label to that lookup.
`settle_epoch_rewards_batch`, `mature_rewards`, `claim_rewards`,
`prune_verified_commitments`,
`prune_audit_results`. Root/sudo: `update_worker_record`,
and other explicitly governed calls. Rewards `fund_account` is a spec-34
retired tombstone and must not be used as faucet or funding tooling. Removed
in spec 9: `record_epoch_contribution`, `record_epoch_audit_failure`. Read
helper `get_task_completion_request` returns the snapshotted request/cooldown
boundary used by operators before attempting finalization.

Aggregation round flow (spec 11 migration DONE): `crank_round(task_id)`,
`close_commits(task_id)`, `finalize_seed(task_id)`,
`propose_aggregate(task_id, *, participant_root, transcript_root,
aggregate_sketch_hash, checkpoint_cid=b"", da_manifest_hash=b"\x00"*32)`,
`finalize_unattested(task_id)`, `settle_round(task_id, round_id)`,
`set_round_interval(task_id, interval_blocks)`; read helpers
`get_round(task_id)` (Aggregation.Rounds → dict incl. normalized `phase`
string, `round_id`, `attempt`, `leader`, `seed`, `proposal`) and
`get_canonical_checkpoint(task_id)` (`{"round_id", "checkpoint_cid"}`).
`record_round` / `rotate_aggregator` / `get_round_record` were REMOVED (no
back-compat wrappers; callers — `scripts/run_experiment.py`,
`scripts/auditor_settle_loop.py`, `fl/tests/test_round_anchor.py` — were
migrated). `InMemoryChainClient` mirrors the same round surface. The
operator loop (`auditor_settle_loop.py`) cranks the round machine each pass
for V2 tasks and keeps `advance_task_epoch` for V1 tasks only.
**Spec 21 (per-shard rounds phase 4)**: every round-scoped
`SubstrateRPCClient` method above (plus `submit_openings`,
`close_openings`, `attest_round`, `submit_round_challenge`,
`report_round_loss`, `get_round_participants`, `get_round_openings`,
`get_canonical_checkpoint`) gained a keyword-only `shard_index: int = 0`
matching the in-memory client, so `ShardScopedChain` now proxies the real
chain too — shard 0 dispatches to the legacy call names, non-zero shards
to the `*_shard` variants; storage reads always use the shard-keyed
layout (the client floor at that historical spec-21 release was 21; the current
protocol-3 client floor is 33 as recorded above).
`get_round_context_hash(task, shard_id)` /
`get_proposal_binding_hash(task, shard_id)` now read the SHARD's own
round, mirroring the pallet's `round_context` semantics.

Spec 12 (M3) additions: `submit_openings(task_id, openings)` /
`close_openings(task_id, dropped=[])` /
`get_round_context_hash(task_id, shard_id=0)` on `SubstrateRPCClient`
(mirrored permissively by `InMemoryChainClient`); new modules
`flchain_fl/round_context.py` (byte-exact `RoundContext` SCALE + blake2-256
hash) and `flchain_fl.sketch` helpers `derive_opening_seed` /
`wrap_i128` / `aggregate_sketches_wrapped` / `aggregate_sketch_hash`;
`worker.py` V2 commitments now carry `vector_meta` (V2.1) and
`run_experiment.py --v2-loop` submits chain openings between
`finalize_seed` and `propose_aggregate`. Cross-language golden vectors:
`fl/tests/vectors/v21_golden.json` (+ generator) with twins
`fl/tests/test_cross_lang_vectors.py` and the aggregation pallet's
`v21_golden_vectors_match_python`.

Spec 12 daemon path (post-M8, Python-only): the WORKER DAEMON now submits
the chain openings too — `flchain_fl/chain_openings.py`
(`ChainOpeningsSubmitter`) retains each committed epoch's vector + salts
and opens the chain-derived coordinates once the round is
`SeedFinalized`, once per round attempt (`DuplicateOpening` = done).
Enabled by default for V2Sketch tasks; opt out with
`FLCHAIN_CHAIN_OPENINGS=0`. Previously only `run_experiment.py --v2-loop`
submitted openings, so daemon deployments could never reach
`OpeningsVerified`. The LEADER-ONLY transitions have a daemon too:
`flchain_fl/leader.py` (`RoundLeader`) + `scripts/leader_loop.py` (compose
profile `leader`, bonded aggregator signer) drive
`close_commits`/`finalize_seed`/`close_openings`/`propose_aggregate`,
recompute the chain-side aggregate sketch hash, emit the CANONICAL
participant root and publish the round DA objects (shared
`da_publisher`), so operator + leader + verifier daemons close the V2
loop without the experiment driver.

Spec 13 (M4) additions: `attest_round(task_id, proposal_hash, approve)`,
`submit_round_challenge(task_id, evidence)`, `get_round_participants`,
`get_round_openings`, `get_proposal_binding_hash(task_id)` (client-side
recomputation of the canonical binding hash),
`bond_aggregator(endpoint=None)` (SIGNATURE CHANGE),
`set_aggregator_endpoint(endpoint)`, `get_aggregator_endpoint(account)`;
new import-light modules `flchain_fl/receipts.py` (receipt/proposal
digests — blake2b-256 twins of the pallet — plus the bounded JSONL
`ReceiptStore`; worker persists receipts when `FLCHAIN_RECEIPT_DIR` is
set) and `flchain_fl/verifier.py` (`RoundVerifier` sidecar logic) with
the `scripts/verifier_loop.py` daemon (compose profile `verifier`, one per
validator, env `CHAIN_RPC_URL` + `CHAIN_SIGNER_URI` +
`VERIFIER_TASK_IDS`). `worker.py` resolves the round leader's endpoint
from chain when `FLCHAIN_ENDPOINT_FROM_CHAIN=1` (AGGREGATOR_URL stays the
fallback/devnet default). Proto: `GradientChunkResponse` gained optional
`receipt_signature`/`receipt_signer`/`receipt_round_id`/`receipt_attempt`
(fields 3–6), `SketchOpeningResponse` the same (fields 2–5); the
aggregator signs them with `CHAIN_SIGNER_URI` when configured (bind the
on-chain round via `AggregatorWorkerService.set_receipt_context`).
Aggregator gRPC hardening knobs: `AGGREGATOR_MAX_CHUNKS_PER_WORKER`
(default 4096) and `AGGREGATOR_MAX_CHUNK_BYTES` (default 2 MiB);
out-of-range sequence numbers now fail `OUT_OF_RANGE` with explicit
messages. Full protocol fuzzing remains deferred (docs/THREAT_MODEL.md).

Spec 14 (M5) additions: `report_round_loss(task_id, round_id,
loss_delta_milli, validation_set_hash)` on `SubstrateRPCClient` (committee
signer), mirrored by `InMemoryChainClient` (dedup / window / pinned
validation set / median into `round_outcomes[...]["loss_report"]`);
`RoundVerifier.evaluate_loss_delta()` hook (a stub returning `None` until
the data plane landed — see below; when it yields a value, an approving
`run_once` submits `report_round_loss` alongside its vote).
`MIN_SUPPORTED_SPEC_VERSION` 13 → 14.

Post-spec-17 additions (proto-additive, no runtime change) — streaming
receipts:
- **Proto (`proto/worker.proto`)**: NEW message `ChunkReceipt`
  (`chunk_index`, `payload_hash`, `receipt_signature`, `receipt_signer`,
  `receipt_round_id`, `receipt_attempt` — same M4 receipt digest as the
  unary `GradientChunkResponse`, scope byte 0) plus trailing
  `repeated ChunkReceipt receipts` on `UploadAck` (field 5) and
  `UploadStatus` (field 4). Wire-additive: old clients ignore the field,
  old servers send it empty. The final `UploadAck` (and `QueryUpload`)
  carry re-signed receipts for EVERY stored chunk of the worker's
  (task, epoch) round vector — an aborted stream never returns its ack, so
  receipts must be recoverable from the resume stream / status query.
- **Aggregator**: `AggregatorWorkerService.chunk_receipts_for(worker_id,
  task_id, epoch)`; `WorkerDataPlaneV2Service` attaches the receipts to
  `UploadAck`/`UploadStatus` (empty without a signing key or registered
  chain pubkey).
- **Worker**: `AggregatorClient._stream_v2_chunks` persists the streamed
  receipts to `FLCHAIN_RECEIPT_DIR` (from the ack after streaming; from
  `QueryUpload` when the vector already completed), closing the M6
  "streaming receipts are follow-up work" gap.

Spec 14 data plane (post-M7, Python-only — no chain change): the DA
checkpoint payload is now version 2 (`flchain_fl/da_checkpoint.py`,
`RoundCheckpoint`): on top of the v1 metadata it carries the aggregator's
`accumulated_delta` (global mean-delta AFTER the round; global model =
deterministic init + accumulated delta, the pipeline-wide contract) and
`round_delta` (post − pre), so one object pins both the proposed and the
previous model. v1 metadata-only payloads still parse (delta fields
`None`) and are skipped by evaluation. `RoundVerifier.evaluate_loss_delta`
is real: it fetches `checkpoint.json` from the INDEPENDENT verifier store
through the manifest hash chain (proposal `da_manifest_hash` → manifest
blake2b → entry sha256/size) and delegates to the torch-optional
`flchain_fl/loss_eval.py` evaluator (`CheckpointLossEvaluator`), enabled
via `VERIFIER_EVAL_MODEL` (`demo`|`demo-v2`|`mnist-cnn`|`lora`; unset = old stub
behaviour), `VERIFIER_EVAL_SEED` (default 1337), `VERIFIER_EVAL_SAMPLES`
(default 256); the lora family additionally pins
`VERIFIER_EVAL_LORA_BASE/R/ALPHA` into the hashed identity and evaluates
over the ADAPTER-only flatten. The reported `validation_set_hash` commits
to the canonical validation-set DESCRIPTOR —
`sha256("flchain-validation-set-v1" ‖ canonical-JSON{family, seed,
num_samples, version[, params]})` — not raw tensor
bytes, so every committee member configured identically derives the same
pinned hash; the chain's first-report-pins rule then rejects verifiers
running a different validation set. Loss reporting is best-effort: any
fetch/verify/eval failure logs `verifier_loss_eval_error` and never blocks
the attestation vote. The publish side is the shared
`flchain_fl/da_publisher.py` (`publish_round_da` / `build_round_checkpoint`
— used by `run_experiment.py`, reusable by a leader daemon), and a
successful report increments the `loss_reports_submitted` ops counter
(exported by `scripts/monitor.py` as `flchain_loss_reports_total`).

Worker aggregator failover (Python-only): `AGGREGATOR_URL` accepts a
comma-separated ordered failover list (single URLs unchanged). Startup
tries the chain-advertised leader endpoint (`FLCHAIN_ENDPOINT_FROM_
CHAIN=1`) then each candidate; mid-run connectivity failures (gRPC
`UNAVAILABLE`/`DEADLINE_EXCEEDED`/ready-timeout only) re-resolve the
leader endpoint or rotate to the next candidate, rebuild the client and
re-register (`aggregator_failover` event). Protocol-level rejections
never trigger endpoint hopping.

Chunk-level DA (manifest-format use, no schema change): large checkpoint
payloads may be stored as `checkpoint.json.part-NNNN` objects under the
existing manifest kind `"chunks"` (per-part sha256/size entries, cid
lexicographic order = reassembly order, ≤ 10,000 parts) with NO single
`checkpoint.json` object; the `"checkpoint"` entry commits to the full
concatenation. New verifiers reassemble transparently (corrupt part →
`mismatch`/reject, missing part → `unverified`/abstain). OLD verifiers
encountering a chunked round fail the checkpoint fetch and report the da
dimension `unverified` (abstain) — safe but non-participating; upgrade
verifiers before enabling chunked publishing in a mixed committee, or
publish with `chunk_size<=0`. Producers that never exceed `chunk_size`
(default 8 MiB post-gzip) emit byte-identical manifests to before.

Per-shard DA layout (per-shard rounds phase 5, Python-only): a shard > 0
round's object set lives under
`da/task-{t}/shard-{s}/round-{r}/attempt-{a}/…`; shard 0 keeps the legacy
prefix byte-for-byte (existing single-shard verifiers/probes unchanged).
The manifest gains an OPTIONAL `shard_index` key (emitted only when
non-zero — shard-0 canonical bytes and manifest hashes are unchanged) and
shard verifiers reject a hash-matching manifest declaring another shard
(`da: mismatch`). The v2 checkpoint gains optional
`shard_index`/`window_offset`/`window_length` keys (again omitted for
unwindowed shard-0 payloads): a windowed checkpoint's `round_delta` MUST
be zero outside `[window_offset, window_offset+window_length)` —
`RoundCheckpoint.from_json` enforces it, so a shard round provably moved
only its own window while `accumulated_delta` stays full-length (the
global-model contract is untouched). The window is derived by the shard
leader from the aggregator's extended `RoundAnchorResponse`
(`vector_length` + `shard_ranges`, proto fields 6/7, additive — old
aggregators yield unwindowed checkpoints); gRPC receipts on a
shard-partitioned data plane bind each worker's shard round
(`set_receipt_context` keyed `(task, shard)`, digest `shard_index` = the
worker's shard group). Daemon fan-out: `LEADER_SHARDS`/`VERIFIER_SHARDS`/
`OPERATOR_SHARDS` (comma lists, default `0`) run one
leader/verifier/operator instance per shard;
`SMOKE_SHARD_RANGES=1 scripts/three_daemon_smoke.sh` drives concurrent
per-shard rounds and requires the epoch barrier to fire.

lora revision pinning (Python-only): `FLCHAIN_LORA_REVISION` (trainer)
and `VERIFIER_EVAL_LORA_REVISION` (verifier evaluator) pin the hub base
snapshot; the verifier folds a set revision into the hashed
validation-set descriptor as params key `revision`, so pinned and
unpinned committees derive DIFFERENT `validation_set_hash` values and
the chain's first-report-pins rule rejects the mismatch instead of
mixing losses across different base weights. Unset preserves existing
hashes byte-for-byte.

Worker daemon round-resume (Python-only): after the on-chain commitment
lands the daemon caches the round materials for the current epoch; a
same-epoch retry after an aggregator-leg failure emits `round_resumed`
and replays the legs with identical bytes (all three legs accept
byte-identical re-submissions idempotently) instead of re-training and
re-committing. `DuplicateCommitment` still parks the epoch — that path
now only fires after a process restart. `InMemoryChainClient.
submit_commitment` enforces the pallet's (who, task, epoch, shard)
uniqueness with a `DuplicateCommitment`-marked `ValueError`; in-memory
drivers that re-submit for the same key must handle it like the live
chain's 0x22.

Worker↔aggregator registration (proto, wire-compatible):
`WorkerRegisterRequest.chain_shard_index` (field 5, proto3 `optional`)
declares the worker's chain-resolved shard. When present the aggregator
adopts it as the worker's expected shard for every coordination check
(commitment/chunk/opening `shard_index`) and echoes it in the response's
`ShardAssignment`; when absent the legacy registration-order assignment
applies unchanged. Out-of-range declarations are `INVALID_ARGUMENT`; a
changed declaration on re-register is `ALREADY_EXISTS` once the epoch
has masked payloads (same rule as DH re-key). Old aggregators ignore
the field (workers then still need `FLCHAIN_TRUST_WORKER_SHARD=1` on
multi-worker deployments); old workers interoperate untouched. The
chain's `verify_commitment` remains the binding shard check.

Worker↔aggregator registration identity (proto, NOT backward compatible for
account-key workers): `WorkerRegisterRequest.registration_signature` (bytes
field 6) is an sr25519 signature by `chain_pubkey` over
`SHA-256("FLCHAIN-AGGREGATOR-WORKER-REGISTRATION-V1\0" || epoch:u32be ||
len:u64be || worker_id || len:u64be || chain_pubkey || has_shard:u8 ||
[chain_shard_index:u32be])` (`flchain_fl._encoding.worker_registration_digest`).
A 32-byte `chain_pubkey` without a valid signature is `PERMISSION_DENIED`;
any other non-empty value that is not the worker_id bytes is
`INVALID_ARGUMENT`; an empty or worker_id-derived identity is
`FAILED_PRECONDITION` when payload commitments are required (production).
A worker_id registered in any retained epoch stays bound to that identity:
another identity, an unsigned claim, or filling an empty slot is
`PERMISSION_DENIED`. `AggregatorClient.register_worker` signs with the chain
client's `sign_audit_reveal` (or an explicit `registration_signer`). Old
substrate-backed workers are rejected by new aggregators and must upgrade
together; in-memory/local workers are unaffected. Aggregator-only: no chain,
receipt or `FL_PROTOCOL_VERSION` change (ADR 0056).

DA checkpoint encoding (Python-only, no chain change): the stored
`checkpoint.json` object MAY be gzip bytes — `publish_round_da`
compresses payloads above its `compress_threshold` (default 64 KiB) with
`mtime=0` so the stored bytes are deterministic, and the manifest
entry's sha256/size commit to the COMPRESSED bytes as stored.
`RoundCheckpoint.from_json` sniffs the `\x1f\x8b` magic transparently,
so any spec-14 data-plane consumer parses both encodings with no
configuration; producers that never compress remain byte-identical to
before. Aggregator durability: `AGGREGATOR_STATE_FILE` (default
`$CHECKPOINT_PATH/v2_global_model.json`) persists the accumulated V2
global model after every fold and restores it on startup; unset-able by
setting it to an empty string. Worker preflight: startup and every
adopted params update check `MAX_GRADIENT_NORM * 2^quantization_bits <
p_min`; production (`FLCHAIN_DEPLOYMENT_MODE=production`) refuses to
start on violation, dev emits a `dp_vss_range_incoherent` event carrying
`max_safe_clip`.

Spec 16 (M7) additions — crypto-parameter ceremony binding + DP hardening:
- **Ceremony binding (Python)**: NEW module `flchain_fl/ceremony.py`
  (`build_ceremony_transcript` / `verify_ceremony_transcript` /
  `load_ceremony_transcript` / `transcript_hash` / `ceremony_params_id` —
  byte spec in docs/CRYPTO_SETUP.md, cross-language golden vectors vs the
  Rust `flchain_fl_pow::ceremony_params_id`).
  `scripts/gen_params.py --ceremony-transcript <path>` writes the
  single-party transcript and embeds its path + binding into the params JSON;
  it refuses to label locally generated keys as distributed. Production
  `vss_prover.load_public_params_with_ceremony` / `deploy_task.py` load and
  validate the referenced external multi-party transcript, compare the full
  public parameters, and read back chain state.
- **Chain client**: `set_public_params(..., transcript_hash=None)` (all-zero
  default for demo chains); `submit_commitment` payloads accept
  `dp_policy={sample_rate_milli, clip_norm_quantized, accountant_id}`
  (encoded as the trailing `Option` commitment field);
  `MIN_SUPPORTED_SPEC_VERSION` 15 → 16.
- **DP hardening (Python)**: `vss_prover.DpPolicy` (+
  `quantize_dp_clip_norm`, `DP_ACCOUNTANT_ID_RDP`), policy-bound
  `_dp_noise_commitment`/`verify_dp_noise_commitment(dp_policy=...)`,
  `dp_audit.audit_dp_attestation(dp_policy=...)`;
  `dp.derive_dp_noise_seed(vrf_output, chain_beacon, task_id, epoch, shard)`;
  the beacon is the finalized hash at the immutable VRF key's registration
  block plus the configured delay, and the selected audit verifies the VRF
  proof. At spec 16 `AuditRevealStore` used a private consume-on-read mailbox;
  protocol 3 supersedes that transport with the authenticated v2 envelope,
  non-destructive committee reads and terminal cleanup described above. Missing
  or unauthenticated material is `INCONCLUSIVE`, not a worker failure.
  `RDPAccountant` charges actual `num_steps` and
  persists via required production `FLCHAIN_DP_STATE_FILE`; the immutable VRF
  seed persists via `FLCHAIN_VRF_SEED_FILE`.
- **Ops**: `scripts/check_prod_spec.py` asserts the checked-in production
  genesis patch disables demo params/unattested finalization and explicitly
  enables a non-zero DP budget; CI and release workflows run the gate. Dev and
  local chain specs intentionally set `flPow.dpBudgetLimitMilli: 0`.

Spec 15 (M6) additions — 7B LoRA data plane + dual-layer DA:
- **Chain client**: `create_task(..., task_profile="HorizontalAdapterFL")`
  (always encoded; SCALE trailing append) and `get_task_profile(task_id)`
  on `SubstrateRPCClient` + `InMemoryChainClient`;
  `MIN_SUPPORTED_SPEC_VERSION` 14 → 15.
- **Proto (`proto/worker.proto`)**: NEW service `WorkerDataPlaneV2`
  (`StreamGradientChunks(stream ChunkFrame) returns UploadAck`,
  `QueryUpload(UploadQuery) returns UploadStatus`) — the unary
  `WorkerService` is unchanged and remains the default. Frames carry a
  strictly-increasing `sequence` and a client-chosen `idempotency_token`;
  resume = re-send from `QueryUpload().last_sequence + 1`; backpressure =
  serial consumption + `AGGREGATOR_MAX_STREAM_FRAMES` per-stream budget
  (out-of-budget/out-of-order → `RESOURCE_EXHAUSTED`/`OUT_OF_RANGE`).
  Every frame's inner `GradientChunkRequest` goes through the SAME unary
  validation/receipt path. Workers opt in with `FLCHAIN_STREAMING=1`
  (`AggregatorClient.submit_v2_vector`). (Streaming acks originally carried
  no per-chunk receipts; closed post-spec-17 — see the streaming-receipts
  entry above.)
- **LoRA/adapter path**: `model_zoo` family `lora`
  (`pip install flchain-fl[lora]`; base model `FLCHAIN_LORA_BASE`, default
  `sshleifer/tiny-gpt2`; `FLCHAIN_LORA_R`/`FLCHAIN_LORA_ALPHA`). Only LoRA
  adapter weights enter the committed update vector via
  `model_vector.flatten_trainable_state` — deterministic ordering:
  `requires_grad` parameters only, sorted by parameter NAME, each flattened
  row-major. `FLCHAIN_LORA_DENSE=1` keeps the dense full-state delta
  (benchmarks only).
- **Compression**: `flchain_fl/compression.py` — versioned update
  compression (`COMPRESSION_NONE = 0`, `COMPRESSION_TOPK_EF_V1 = 1`:
  top-k magnitude selection, LOWER-index tie-break, error-feedback
  residual carry). Worker opt-in `FLCHAIN_COMPRESSION=topk_ef` +
  `FLCHAIN_TOPK`. The on-chain `vector_meta.quantization_version` stays
  `1` (the committed object is still a full-length quantized integer
  vector); the compression version rides in the off-chain update metadata
  (`v2_update["compression"]`) and the DA transcript.
  **Spec-39 safety boundary:** that historical metadata path was not actually
  chain-bound or restart-durable. The worker now rejects top-k compression in
  production. Local/dev preparation is shard-first and transactional, carries
  clipping/quantization error in the residual, and advances it only after an
  explicitly confirmed submission. Production support requires a future
  protocol version that binds and journals the transform and prior residual.
- **Real-sharding groundwork**: `model_sharding.shard_coordinate_range` /
  `shard_slice` / `scatter_shard_delta` — shard `i` owns the fixed uniform
  window `[i*w, (i+1)*w)`, `w = ceil(len/num_shards)` (last shard
  zero-padded so all commitments share one `vector_meta.vector_len`, which
  the aggregation pallet requires). Worker opt-in `FLCHAIN_SHARD_RANGES=1`
  (multi-shard tasks commit/upload only their window); the aggregator
  scatters single-shard rounds into the full-length global vector
  (`AGGREGATOR_FULL_VECTOR_LENGTH`). Rounds mixing shard windows cannot be
  separated under one masking group — per-shard rounds/`ShardRoundRecord`
  and per-shard masking committees are the M6 follow-up.
- **Dual-layer DA**: `flchain_fl/object_store.py`
  (`S3ObjectStore` — boto3 optional `s3` extra, credentials ONLY from the
  boto3 env chain, presigned GET `FLCHAIN_S3_PRESIGN_SECONDS`; and
  `LocalDirObjectStore`; factory env `FLCHAIN_OBJECT_STORE=s3|local`,
  `FLCHAIN_S3_BUCKET/ENDPOINT/REGION/PREFIX/LABEL`, `FLCHAIN_DA_DIR`).
  Deletes are refused inside `FLCHAIN_DA_RETENTION_SECONDS` (default 7 d);
  canonical checkpoints keep the newest `FLCHAIN_CHECKPOINT_KEEP_LAST`
  (default 5). `flchain_fl/da_manifest.py` defines the REAL object behind
  the proposal's `da_manifest_hash`: canonical-JSON manifest
  (`{"version":1, task_id, round_id, attempt, epoch, entries:[{kind:
  transcript|checkpoint|chunks, cid, size, sha256, replicas}]}`, entries
  sorted by (kind, cid), compact separators, sort_keys) hashed with
  blake2b-256; storage key layout
  `da/task-{t}/round-{r}/attempt-{a}/{manifest.json,transcript.json,checkpoint.json}`.
  `run_experiment.py --v2-loop` publishes transcript+checkpoint+manifest
  and binds the real hash in `propose_aggregate` when a store is
  configured (zeros otherwise, pre-M6 semantics); the aggregator mirrors
  every persisted checkpoint into the store. The verifier sidecar gained
  the `da` verdict dimension: it fetches the manifest from an INDEPENDENT
  store (`VERIFIER_DA_URL` / `VERIFIER_DA_DIR`), recomputes the blake2b
  hash and every listed sha256 — mismatch → reject; unfetchable (while
  the proposal commits to a manifest) → ABSTAIN + log. `monitor.py`
  exposes `flchain_da_manifest_readable` / `flchain_da_manifest_hash_match`
  gauges (probe task `FLCHAIN_DA_PROBE_TASK`).

## Known toolchain constraints
- `rust-toolchain.toml` pin: see file (updated by Phase 0 after ICE fix
  validation). rustc 1.93.0 ICEs on the runtime WASM build
  (check_mod_deathness); pallet tests run with `SKIP_WASM_BUILD=1`.
- Python stubs: protobuf gencode 6.31.1; runtime protobuf must be ≥ gencode.

## Local general-compute foundation (ADR 0062)

Adds Python-only local trainer registration, `byte-lm` construction, standalone
pretraining CLI and offline placement planning. No wire, proof, receipt, SCALE,
runtime spec or FL protocol change; no migration. New models do not acquire
production audit eligibility. Existing model builders remain compatible.

The source inventory now includes `model_registry.py` and `pretraining.py`.
As with other runtime source changes, fingerprints change for existing model
families too: regenerate declarations and calibrations before upgrading a
production fleet. This does not add a new runtime-profile schema or model
identity validation rule.


Follow-up review: terminal INCONCLUSIVE audits retain `InconclusiveAuditKeys`
until the owning verified commitment is pruned. Statistical requests cannot
resurrect an immutable audit scope with a new beacon. Every terminal close
following the evidence gate marks the task epoch non-payable, including a bad
leader proposal; independent leader misconduct remains punishable without
framing workers. The calibration reporter clears numeric deviations on an
inconclusive rollout and records the exact checkpoint regime in local reports.
These remain part of the unreleased spec52 / FL13 candidate and require the
same drain/reset upgrade discipline.

Spec52 integration follow-up: the existing retry_audit_committee call now also
closes committee-unavailable audits at the fixed request-time entropy + vote +
challenge horizon, returning collateral without worker punishment and retaining
a terminal INCONCLUSIVE key. The wire/call index is unchanged; live spec51
audits still require the documented drain/reset migration discipline.

## Operator CPU gang preflight (2026-11-02)

An optional guarded deployment entry point checks the fixed homogeneous Linux
amd64 CPU/Gloo profile before using the existing funded mTLS gang transport.
It adds no receipt/wire/storage/runtime fields and changes no numerical tolerances.
`PASS_RUNTIME_COMPATIBILITY_ONLY` is not network, training or settlement acceptance.
See [the two-host deployment guide](COMPUTE_TWO_HOST_DEPLOYMENT.md). The measured
Mac mini/WSL encrypted path failed the unchanged default bandwidth gate; native
funded gang deployment is not certified by the controlled SSH training runs.

### 2026-11-02 — separate FL modes and DDP communication budgets

Python/operator-only change: `IslandTrainingPolicy.communication_budget` optionally
selects workload-bound DDP admission instead of the legacy speed profile. Added
policy field changes canonical serialized policy digests; regenerate descriptors
and policy hashes with coordinated controller/agent code, never mix upgraded and
frozen agents in a gang. Old policies without the field retain speed thresholds;
old artifacts and CUDA baselines are not rewritten. No chain/protobuf/receipt
format or numerical tolerance changes. `FLCHAIN_AGGREGATION_MODE` is explicitly
sync-only on the chain-secure server. The new local sync/async API has its own
version-1 SQLite journal and no settlement/secure-aggregation claim. See
[FEDERATED_MODES.md](FEDERATED_MODES.md).

# Production Readiness Plan

Status: **accepted plan**. Current implementation facts are tracked in
`protocol/current-capabilities.json` and `docs/COMPAT.md`; smoke evidence is
revision-scoped in B3, not automatically inherited by later specs.
This document is the authoritative classification of remaining work against
the bar of a FINAL production-grade network — a public chain carrying real
value, real stake and real training workloads. Items are classified by
necessity, not by interest. Every future "what should we build next"
discussion starts here.

Context: the engineering program through spec 37 delivered the full
V2Sketch round pipeline (commit → seed → openings → propose → attest →
finalize → settle), the four-dimension verifier
(`da`/`participant_root`/`sketch`/`transcript_root`), DP budget
enforcement, ceremony-bound parameters (removed with VSS in spec 44),
DA layer with gzip + chunking, worker resilience (round-resume, aggregator
failover, DP/VSS preflight, also removed in spec 44),
protocol-6 threshold unmasking and WeightInfo-backed dispatch weights. Spec 38
adds a deterministic three-distinct-workers-per-shard assignment rule so the
threshold path is reachable from ordinary chain assignment. The earlier
two-worker smoke predates that rule and is not evidence for a protocol-6
cohort. A historical green single-host smoke is recorded (B3:
Live smoke run 37449075352 on `c9d132b`); even so, multiple accounts and
processes on one machine prove functional reachability, not independent
operators, holders or failure domains.
Spec 39 additionally removes the worker-selected public norm from admission,
audit, reward and slashing decisions; it remains compatibility telemetry, not
evidence of training.

## A. Production-blocking security gaps (code, do first)

### Audit availability and committee gate (spec 55)

Spec 55 closes the worker-only present-digest exit: a bare digest or minority
signed vote-reveal receipts cannot release K. The outcome remains
`INCONCLUSIVE` without worker bond/reliability fault, while that commitment's
collateral is forfeited. Threshold split votes release K because accountable
committee members attest availability without manufacturing a verdict. Their
receipt tuples and exact digest/context remain on chain, and the remote object
remains in the operator cleanup queue, until the bounded retention deadline.

Committee collusion/blocking and second-vote challenges remain
**Open-with-launch-assumption**. Require permissioned, independently controlled
verifiers with monitored participation and sufficient eligible disjoint challenge
capacity. Three silent members of seven can block quorum for free if they never
commit. A challenge is a second vote, not a fraud proof; pools below 21 have
unchallengeable verdicts, and 21 can still be insufficient after excluding the
challenger and incompatible fingerprints. These operational assumptions are not
evidence of adversarial open-admission safety. See ADR 0087.

These are exploitable or trust-breaking on a value-bearing network.

### A1. GRANDPA voter set must follow the DPoS election
**Status: already implemented in code** — this item was opened against
a stale CLAUDE.md claim. Verified in `chain/runtime/src/lib.rs`:
`SessionKeys { aura, grandpa }` rotate atomically per session,
`pallet_session::Config::SessionManager =
historical::NoteHistoricalRoot<Runtime, Dpos>` sources every session's
validator set from the DPoS election, and the session handler
(`<SessionKeys as OpaqueKeys>::KeyTypeIdProviders`) feeds the GRANDPA
authority set; `Historical` + `Offences` + `ReportLongevity` back
equivocation proofs. What REMAINS for production is verification, not
development: a live multi-validator run demonstrating that an election
change rotates the GRANDPA voter set and finality continues (part of
the B2 multi-machine campaign).

### A2. Unbonding delay for workers and aggregators
**Status: landed (spec 20).** `deregister_worker` /
`unbond_aggregator` now start a pending unbond when the
genesis-configurable `UnbondingDelay` is non-zero: the account leaves
active service (and leader election) immediately, but the named
reserve stays reserved — and slashable — until
`claim_unbonded_worker` / `claim_unbonded_aggregator` after the delay.
Re-registration/re-bonding cancels a pending unbond without
double-reserving. Dev chains keep delay 0 (instant, pre-spec-20
behaviour); the production genesis patch sets 201,600 blocks (~7 days)
and `scripts/check_prod_spec.py` rejects production specs without a
positive delay. Because an audit has no hard resolution deadline (a
short verifier pool leaves it pending and escrowed), spec 49 also gates
`claim_unbonded_worker` on the runtime `WorkerUnbondGuard`: the claim
fails with `WorkerLiabilityOutstanding` while the worker has any delayed
selection or scheduled/provisional/challenged audit
(`FlPow::OpenAuditWorkByWorker`) or any unsettled epoch contribution
(`Rewards::UnsettledEpochsByWorker`). The bond can therefore no longer
leave before an audit-failure or sketch slash is applied, regardless of
how long resolution takes.

### A3. Multi-party RSA parameter generation
**Status: no longer required (spec 44, ADR 0055).** The RSA group only served
the VSS integer commitment to a worker-chosen norm scalar. Spec 40 (ADR 0047)
stopped verifying those proofs on chain, and spec 44 removed the commitment,
`set_public_params`, the ceremony tooling (`scripts/verify_ceremony.py`,
`scripts/verify_rsa_ceremony.py`, `scripts/gen_params.py`) and the
`AllowDemoParams` genesis flag. No production trust now rests on an RSA
modulus, so there is no ceremony to run.

### A4. FL-PoW training-correctness verification
**2026-09-10 research correction:** the local `aeb4faa` campaign reproduced
auditor-side parameter/optimizer-splice acceptance with valid Merkle paths,
including an adjacent-step diagnostic control. This reopens trajectory binding
as a research/security gate; the earlier closure classification below does not
establish continuous training or final-update correctness. See
[`reports/audit_campaign_v1/README.md`](../reports/audit_campaign_v1/README.md).
No protocol repair or live-chain exploit confirmation is included in that campaign.
**Follow-up (ADR 0042/0043, off-chain reveal v2):** the auditor now checks
parameter-hash continuity across all committed steps and binds the round seed
to the audited epoch. This closes the splice and cross-epoch replay
counterexamples at the auditor API. PoTT v2 (ADR 0045) additionally binds the
submitted update to the trajectory's final state, so every campaign contract
now holds at the auditor API. ADR 0046 also binds the start state to the
chain-canonical global model and stops workers trusting the aggregator's
copy. PoTT v3 (ADR 0049) binds optimizer-state continuity at the auditor
API. Still open: v3's own calibration (B4) and the real-chain admission /
V5 envelope evidence named in `docs/research/audit_binding_followup.md`.

**Status: core verification mechanism CLOSED in code (spec 24–36); fleet
measurement and remote-publication acceptance remain launch blockers — see B4
and A5.**
When this plan was written the chain could not distinguish real training
from a well-formed fabrication: `num_steps` was self-reported, there was no
dataset commitment, the audit verdict was a committee boolean with no
re-execution, and the committee was the validator set.

All of that shipped. `docs/FLPOW_SECURITY.md` carries the design and the
honest bounds; in brief:

* **P1** — before seven eligible bonded verifiers remain after excluding the
  audited worker, active DPoS delegates are the audit bootstrap fallback. The
  one-way latch then closes and exact 7/7 eligible non-worker base committees
  are sampled from the bonded verifier pool, voting commit–reveal. That
  conditionally separates roles; it does not prove the operators are
  independent.
  Registration count alone is not capacity: the base draw needs seven after
  excluding the audited worker, and a 14-member challenge draw needs fourteen
  additional eligible accounts after excluding that worker, the challenger and
  the complete seven-member base committee. Deployment admission and alerts
  must size for those exclusions; account count still does not prove physical
  operator independence.
* **P2** — Proof of Training Transcript + dataset pre-commitment; an audit
  re-executes a beacon-selected slice and compares recomputed state under ε.
  Cost ~0.6% of a round.
* **P3** — `MinWorkerBond ≥ λ · C_round / (P_audit · f_slash)` enforced at
  task creation and asserted on production genesis; `AuditProbability`
  raised 5% → 25%; wrong verdicts are challengeable and slashable.
* **P4/S5** — per-worker contribution uses independently evaluated
  leave-one-out alignment. The former S4 norm detector is retired because its
  input was worker-selected rather than training-proven.
* **S6a/S6b** — robust outlier statistic on the opened projection, and
  enforced exclusion of flagged workers from the aggregate.
* **S7** — privacy tier is an explicit task field; T2/T3 rejected rather
  than silently downgraded.

**What is genuinely NOT closed**, and must not be read as closed:

1. **ε has never been measured across heterogeneous hardware** — this is
   B4 below, and it is a launch blocker, not a nicety.
2. **Exclusion is fail-closed in production, at a liveness cost.** Production
   aggregators enforce S6b unconditionally and abandon (never fold) a round
   whose chain verdict misses the abort cap; a persistently late verdict
   therefore stalls aggregation and must be alerted on
   (`flchain_rounds_abandoned_exclusion_verdict_missing_total`).
3. **The public norm is not training-proven.** Spec 39 confines it to labelled
   telemetry; a future exact round-statistic proof would require a new protocol
   design and version.
4. **The economics rest on a creator-declared `C_round`** and a conventional
   λ = 3, neither derived from a measured attacker model.
5. **P6 (T2 enclave / T3 ZK verifiers)** remains unimplemented — the reason
   `create_task` rejects those tiers.
6. **Production multi-host reveal acceptance remains incomplete.** Protocol 5
   implements a chain-anchored, role-scoped S3-compatible path; reviewed
   bucket/IAM/KMS policy, retention/versioning and real multi-host failure/soak
   evidence are still missing. The store cannot cryptographically attribute an
   absent object to the worker. See A5.
7. **Optimizer-state continuity: PoTT v3 implemented, calibration pending
   (P1).** ADR 0049 option (i) was chosen. PoTT v3 starts every round from
   an empty optimizer state. The audit binds each audited step's successor
   optimizer state and compares it with re-execution under the policy ε
   (weighted by `lr`). The campaign's forged-momentum and injected-`o_0`
   contracts now FAIL as required. Still open:
   * The launch / calibration profile stays restricted to stateless
     optimizers (`demo` / `demo-v2`) until B4 runs on the v3 auditor. Only
     then may `mnist-cnn` (SGD momentum) receive a production policy.
   * `lora` trains with SGD with momentum, so it falls under the same v3
     check as `mnist-cnn`. AdamW stays INCONCLUSIVE, and
     `validate_runtime_profile` rejects it, so no AdamW task can receive a
     calibration policy until a separate optimizer-state quantization ADR
     exists.
   * A forger that touches a single edge is caught only when that edge's
     preceding step is sampled (≈ m/k per round). No deterrence argument
     prices this poisoning channel yet.
   * The `FL_PROTOCOL_VERSION` 6 → 7 bump (runtime spec 41) ships with
     PoTT v3, so B4 runs on the final fingerprints.
   * PoTT v4 (ADR 0052, protocol 8 / spec 43) restricts transcript states to
     trainable parameters, binds frozen ones by `frozen_root`, and hashes
     optimizer state losslessly. Without it a 1B-base LoRA worker could not
     commit at all. It changes every runtime fingerprint, so the in-flight
     cpu-v4 mnist evidence validates the audit method only; production
     policies are calibrated on the final release candidate.
   * Removing VSS (ADR 0055, protocol 9 / spec 44) changes `worker.py`,
     `chain_client.py`, `config.py` and the runtime source inventory, so it
     also changes every runtime fingerprint. It lands before B4 for that
     reason: spec 44 is the freeze line B4 calibrates.

### A5. Multi-host audit-reveal DA (LAUNCH BLOCKER)

**Status: transport and chain anchoring landed in FL protocol 5 / runtime spec
36; production control review and multi-host acceptance evidence remain.**

The worker now fsyncs one exact sr25519-signed
`flchain-dp-audit-reveal-v3` envelope whose canonical context includes the
genesis hash, raw worker account, audit key, frozen beacon/policy/selected
steps and every commitment root used by replay. FlPow call 19 stores the
non-zero SHA-256 of those exact bytes. A first write must precede
`AuditVoteCommitDeadlines`, so verifiers still have time to submit a verdict;
an already stored identical digest remains an idempotent reconciliation after
the first-write committee/deadline checks no longer pass, while a different
digest is always rejected. The worker waits until the exact digest is visible
in one GRANDPA-finalized context before remote publication.

The S3-compatible store conditionally creates a genesis-scoped,
opaque-worker-keyed object and verifies the expected bucket owner, HTTPS/TLS,
provider checksum, independent digest metadata, exact SSE-KMS key and bounded
readback. Writer, reader and janitor operations are separated in the client;
bucket/IAM policy must enforce the same separation against credentials used
outside it. Verifiers fetch non-destructively and require chain digest,
finality-pinned context and worker signature equality before replay. The
operator retains evidence through the challenge window/open challenge, and
only the janitor path requests version-specific deletion after terminal state.
Its reference IAM policy has only `s3:GetObject` and
`s3:DeleteObjectVersion`, never `s3:DeleteObject` or a delete-marker path.
COMPLIANCE retention is expected to return 403 until expiry; cleanup must stay
queued and retry rather than add an unversioned delete marker, which hides GET
but retains the locked version. Missing, malformed, wrong-digest, unsigned or
unavailable material is `INCONCLUSIVE`; storage, network, RPC or KMS failure is
never PASS or worker FAIL.

This closes the missing transport implementation, not the committee launch
gate. SSE-KMS is
server-side encryption rather than committee-only client encryption, so the
S3/KMS control plane and every authorized reader remain trusted with raw
records. The provider supplies no cryptographic receipt or fault attribution
for absence; spec 55 instead requires threshold signed verifier receipts before
collateral release. Before real launch, review and test bucket-owner/KMS policy,
conditional-write enforcement using both `s3:if-none-match` and
`s3:ObjectCreationOperation`, credential separation, versioning/retention,
backup/restore, terminal cleanup and WAN/failure behavior on the intended
provider. Fake-S3 unit tests and a local single-host run do not provide that
evidence. For the AWS path, production worker/verifier/operator environments select `s3`,
pin a 12-digit expected owner, region, customer-managed KMS key ARN and a
1..3650-day minimum retention target; custom endpoints require HTTPS plus an
explicit CA bundle. Even then, S3-compatible API shape or fake-S3/MinIO tests
do not prove AWS-compatible `If-None-Match`, current-version or policy-key
behavior; the endpoint needs independent acceptance for those semantics, and
the current production gate does not certify it.

The AWS reference deploys
`scripts/audit-reveal-s3-cloudformation.json` once per chain/region with actual
and distinct `ReaderRoleName` and `JanitorRoleName` (the base stack rejects
equality), then a uniquely named
`scripts/audit-reveal-s3-writer-cloudformation.json` stack per worker using
only `BaseStackName`, `WriterRoleName` and `WorkerPrefix`. The writer imports
bucket, owner, KMS key, genesis and audit-reveal prefix from the base and is
scoped to one prefix. The writer role cannot be reused as the reader, janitor
or another worker role; acceptance must audit actual policy attachments because
the separate stacks cannot compare role names. CloudFormation exports are
same-account/same-region only; cross-account roles require a separately
reviewed KMS key policy and are not supported by these templates.
`scripts/check_audit_reveal_s3.py` provides a read-only preflight, but offline
template validation is not cloud, IAM, endpoint-semantic or multi-machine
evidence. POSIX/NFS and same-named Docker volumes remain rehearsal-only.

#### Native GCP path (implemented; operator evidence outstanding)

The `gcs` backend is an alternative for audit reveals, not for the separate
checkpoint/round object store. It pins project number and UBLA, checks exact
versioned CMEK on reads, and uses generation-conditional writes/deletes.
Writer IAM grants create/get but never delete; locked bucket retention is the
COMPLIANCE analogue. Only the GCS service agent receives direct KMS decrypt.
See [ADR 0086](adr/0086-gcs-audit-reveal-backend.md) and the
[GCP operator guide](AUDIT_REVEAL_GCS.md).

Deploy `scripts/audit-reveal-gcs-base.tf.json` in one Terraform root per
chain/location and `scripts/audit-reveal-gcs-writer.tf.json` in a separate root
per worker. Audit actual/default/inherited IAM and impersonation before use.
Offline checks:

```bash
python scripts/check_audit_reveal_gcs.py --offline-template-only
```

Run the live preflight, then mutating acceptance with **dedicated** service
accounts and reserved task coordinates. Substitute real pins, accounts and
protected key paths; preflight uses ADC or optional `--credentials`:

```bash
python scripts/check_audit_reveal_gcs.py \
  --bucket BUCKET --project-number NUMBER --kms-key-name KEY_NAME \
  --location LOCATION --prefix audit-reveals --genesis-hash GENESIS_HEX \
  --min-retention-days 30
python scripts/accept_audit_reveal_gcs.py \
  --bucket BUCKET --project-number NUMBER --kms-key-name KEY_NAME \
  --location LOCATION --prefix audit-reveals --genesis-hash GENESIS_HEX \
  --min-retention-days 30 --worker-a ACCOUNT_A --worker-b ACCOUNT_B \
  --writer-credentials /protected/worker-a.json \
  --other-writer-credentials /protected/worker-b.json \
  --reader-credentials /protected/reader.json \
  --janitor-credentials /protected/janitor.json \
  --output docs/evidence/gcs-a5-UNIQUE_RUN.json
```

**An operator must run this with real credentials. No live result is checked
in or claimed.** The default task ID is the reserved `u64::MAX` sentinel and
each run chooses unique epoch coordinates; do not use real task IDs. Evidence
belongs under `docs/evidence/` after review, never with credential files or
raw production reveals. Full PASS requires both writer identities and every
required probe. Preflight errors block mutations; 403 must specifically prove
retention for janitor PASS. CSEK outcomes are recorded; accepted non-pinned
objects must be rejected by the reader. Test objects persist until retention
expiry, including CSEK probes; normal adapter cleanup rejects non-CMEK
objects, so reserve a separately reviewed administrative cleanup procedure
after expiry. Default CMEK does not enforce encryption-only uploads.

This evidence is **single-operator**, not multi-host WAN/failure, restore or
soak acceptance. Those A5 launch gates and independent inherited-IAM review
remain. B4 must calibrate the exact final commit/image: adding GCS changes the
runtime-source fingerprint and does not inherit earlier calibration.

### A6. Currency-backed reward claims

**Status: landed (spec 34); testnet reset and operational monitoring are part
of rollout.** Creator task escrow now moves into the stable `fl/rewar`
sovereign reward pot before an epoch-pool liability is recorded. Settlement
still waits for terminal audit/challenge state, then creates a delayed pending
reward; a bounded permissionless maturity crank makes it claimable, and only
the signed beneficiary can transfer real pot currency out. Slashing burns the
same actual pot backing removed from pending/claimable liability, epoch residue
is explicitly burned, and task completion refunds undrawn creator escrow.
`BackedEpochRewardPool` additionally proves each epoch's local funding; exact
pool/backing equality is required before settlement, preventing a solvent new
epoch from subsidizing historical state. `CreatorRewardEscrowTotal` similarly
ties every creator's shared named reserve to the sum of its task ledgers, so a
corrupt task cannot take a sibling task's escrow.

Completion is not an owner-triggered immediate refund. Creator/Root call 18
announces shutdown, rejects new commitments immediately, snapshots the drain
epoch, and starts the runtime's 1,400-block cooldown. The request and
Aggregation's bounded committed/live-shard snapshot are one transaction; a
snapshot failure cannot leave admission closed with an incomplete barrier.
The snapshot is sourced from FlPow `VerifiedV2CommitmentShards` and stored in
Aggregation `CompletionDrainPendingShards` / `CompletionDrainStatus`;
`PendingSelectionsByTask` and Rewards `UnsettledRewardEpochsByTask` supply the
other task-local guards. Call 18 charges the observer scan with a
`MaxAssignmentsPerTask` bound. A live request missing its Aggregation snapshot
is conservatively undrained, and missing terminal status cannot become worker
failure.
The snapshot preserves every carry-forward `EpochActiveShards` member, but a
carry-only sibling is not added to the actionable pending frontier and cannot
open a shutdown round. If the admitted shards drain without satisfying that
preserved multi-shard barrier, the cached terminal state makes Rewards abstain
and permits the remaining guards to quiesce instead of fabricating a worker
failure or an endless round cadence.
Afterward any signer may drive call 4, but the runtime refuses finalization
until aggregation rounds, delayed/open audits and challenges, and reward
contributions/epoch-pool state are all empty. Task-local FlPow/Rewards counters
and Aggregation's pending-shard plus terminal-failure cache make this hot path
O(1) without repeatedly decoding proof-bearing commitments. The stored creator
is the fixed refund recipient, and successful completion cleans the snapshot.
A stalled committee or aggregator therefore delays completion without being
scored as worker failure.

The historical `RewardBalances` prefix remains frozen and unclaimable. Root
call 0 is an ABI tombstone: an authorized Root call returns
`LegacyRewardFundingRetired`, while a signed call remains `BadOrigin`. There is
no storage migration that invents backing for old entries or reconstructs
creator totals or the spec-34 `TaskCompletionRequests`,
`CompletionDrainStatus`, `CompletionDrainPendingShards`,
`VerifiedV2CommitmentShards`, `PendingSelectionsByTask`, and
`UnsettledRewardEpochsByTask` state. Spec 34 is therefore a
testnet-reset boundary: before reset,
request task completion, stop admission, and drain or explicitly abandon active
aggregation, audit/challenge, epoch-pool, settlement, and maturity work. Start
the replacement chain with empty legacy, creator-total/completion,
epoch-pool/backing, pending, and claimable state. An accidental live upgrade
fails closed on the first old non-zero epoch pool; pause and reset/rollback
rather than weakening the equality guard. At spec 34 this reward change did not
alter wire encodings, so the protocol version remained 3. Spec 35's separate
payload-root interface advanced it to 4; spec 36's chain-anchored exact audit
envelope advanced it to 5; and spec 37 introduced protocol 6 threshold
unmasking and completion receipts. Spec 38 changes assignment semantics without
changing receipt/proof/wire bytes, so the FL protocol version remains 6.

For operation, alert on a negative reward solvency margin:

```text
reward_pot_free_balance
  - (TotalEpochPoolLiability + TotalRewardLiability)
```

Settlement and maturity are both bounded cranks and must be kept live; a stale
crank is a liveness incident, not permission to bypass audit finality or mint a
payout. Claims, reward burns, task refunds, and both liabilities must be
reconciled during deployment acceptance.

### A7. Chain-bound masked-payload transport

**Status: implementation and targeted process-restart recovery landed in FL
protocol 4 / runtime spec 35; protocol 6 / spec 37 added completion evidence,
and spec 38 makes the required same-shard cohort chain-reachable. The
historical spec-39 single-host live smoke is green (B3); current-spec and real multi-host
restart/partition validation remains.** Production genesis sets `RequirePayloadRoot=true`, so every new vector
commitment must contain valid vector metadata and a non-zero `payload_root`.
Dev/test genesis may explicitly disable the flag. The on-chain metadata field
remains `Option<Hash>` to preserve the historical SCALE layout; that
compatibility is not a production fail-open path.

The upload now has one fail-closed binding path:

1. `PrepareVectorUpload` reads the authoritative same-shard assignees, waits
   for all assigned DH public keys, and then freezes the cohort, keys, protocol
   version, vector length and chunk count. A later attempt to shrink the cohort
   or change a key/dimension is rejected. Chunk 0 must supply unmask-stream
   commitments for exactly the frozen peers. The returned `cohort_hash`
   identifies the frozen response for worker-side persistence, but it is not
   carried on each chunk or stored as a separate chain field; the aggregator's
   frozen prepare state remains part of this boundary.
2. `fl-pow` permits only one commitment for `(worker, task, epoch, shard)`.
   Each payload-Merkle leaf commits protocol/task/epoch/shard, vector length,
   total chunks, chunk index and `SHA256(chunk)`. The aggregator verifies the
   proof and requires the unique commitment's `payload_root`, `update_root`,
   dimensions and final `masked_payload_hash` to match before it accepts the
   completed vector. The resolver first obtains one GRANDPA-finalized head and
   pins the storage read to that exact hash. Missing, multiple or unreadable
   chain state never selects an arbitrary candidate.
3. Exact duplicate chunks are idempotent; changed bytes at an occupied index,
   a root/version change under an existing stream token, and out-of-order
   sequence numbers are rejected. `QueryUpload` exposes the bound root/version,
   verified-chunk bitmap and signed receipts so an interrupted RPC can resume
   while the aggregator process remains live.
4. Payload-protocol-5 per-chunk V3 receipts are transport/recovery
   acknowledgements. Protocol 6 already implements separate slashable
   completion evidence after the complete ordered upload matches the finalized
   commitment and the worker opening is durable. That V3 receipt uses chunk
   scope, `chunk_index=u32::MAX`, protocol version 6, the exact `payload_root`
   and full `masked_payload_hash`; it is not a future format. On-chain
   `SelectiveOmissionV3` additionally requires the unique commitment and exact
   current-attempt `RoundOpening`; legacy evidence remains decodable but cannot
   be reinterpreted to slash.
   This is currently defensive evidence rather than a reachable live omission
   slash: `close_openings` forces a worker with that opening into the participant
   set, while the challenge also requires participant absence. It does not
   prove that the off-chain aggregate consumed every accepted payload. The
   challenge remains callable after `Settled`, but worker receipt cleanup uses
   finalized reward settlement; define one common challenge/evidence-retention
   cutoff before claiming operational omission accountability.

The retry boundary is crash-consistent but remains fail closed. A production
worker persists the exact prepared masked chunks, quantized values/salts,
Merkle data and root, then atomically seals the commitment/result replay
envelope before chain submission. Daemon restart reloads and re-drives only
that payload after current finalized assignment and frozen contribution-context
checks; ambiguous chain inclusion is reconciled rather than retrained,
remasked or spent again. The aggregator persists admitted inputs and round
phase before acknowledgement, and its global-model checkpoint records an
applied-round marker before the active journal retires the inputs. Targeted
unit/integration restart and fault-injection tests cover both crash windows.
The spec-39 cohort-enabled live process smoke is recorded in B3. It does not
establish acceptance for later specs; real multi-host partition/restart
acceptance remains unmeasured.

Production `submit_commitment` does not return after best-head inclusion alone.
It waits until the exact `(worker, task, epoch, shard)` key is visible through
the finalized resolver, preventing an immediate upload from authorizing bytes
against an unfinalized fork. Finality/RPC timeout remains an ambiguous
infrastructure outcome that is parked for reconciliation, never scored as
worker failure.

This item protects the masked worker-to-aggregator payload. Protocol 5's A5
path separately transports selected audit material; it does not replace A7's
masked-payload recovery. Current evidence includes targeted unit/integration
coverage and the historical green cohort-enabled spec-39 single-host
matrix (B3); no real multi-machine result is claimed.

### A4-followup / B4. Fleet ε calibration (LAUNCH BLOCKER)
The audit's tolerance ε is what separates "floating-point reassociation
across different hardware" from "this worker fabricated its update". It has
been measured at **0 false positives in-process on one machine**, which
proves the encode/restore path is exact and proves nothing about a fleet.

The tooling now separates selection from evidence:

```bash
# worker A: private calibration reveal shard
python scripts/calibrate_audit_epsilon.py --phase calibration \
  --campaign-id cpu-v1 --host-id host-a --model mnist-cnn \
  --rounds 400 --steps 50 --audited-steps 5 \
  --emit-reveals calibration.json.gz

# verifier B: cross-machine calibration report
python scripts/calibrate_audit_epsilon.py --host-id host-b \
  --audit-reveals calibration.json.gz --report-out calibration.report.json
```

Calibration reports select and upward-quantize a frozen candidate. A disjoint
`validation` partition then evaluates that candidate by whole audit round,
not by correlated step. Finalization requires a one-sided exact binomial
confidence upper bound below 0.1% in every directed environment stratum,
rejects duplicate trials and any `INCONCLUSIVE` result, and emits canonical
hashed manifest/policy artifacts. At 95% confidence, one zero-failure stratum
needs 2,995 independent held-out rounds; multiple strata use Bonferroni
adjustment. The operator must also pre-commit an epsilon safety ceiling so a
numerically permissive but detection-useless policy cannot pass by construction.

Host identity and execution profile are separate: different anonymous host IDs
establish the campaign claim of physical separation, while an exact source,
Python, PyTorch/backend, architecture, thread, model, optimizer and dtype
fingerprint locks the supported runtime. The first supported profile is
CPU-only `demo`/`demo-v2`/`mnist-cnn` on the repository synthetic fixture. GPU, LoRA,
mixed architectures and private data are outside the evidence profile. The
chain does not enforce that data classification at admission, so an operator
attestation and permissioned task/host inventory remain required.

The current emitter starts a fresh trainer for each statistical trial and a
candidate binds one trajectory length `k`; it does not demonstrate later
global-checkpoint states or every value of adaptive `CurrentDifficultyK`.
Production must either be operationally restricted to the calibrated
lifecycle/range or extend the campaign with representative evidence. The
finalizer requires this scope attestation but cannot prove it cryptographically.

Task/commitment admission also does not yet bind every calibrated execution
hyperparameter. The policy fingerprint does pin the whole profile before
training. Since ADR 0044, a fingerprint-matched verifier FAILs (slashable) a
self-consistent off-profile transcript instead of abstaining, and a production
worker refuses to start off-profile. Previously such work was never slashed
and was paid whenever unaudited. Off-profile commitments are still paid when
not selected, like any undetected cheat that S8 prices. The initial profile
keeps a permissioned worker/task allowlist, and open admission still wants
admission-time profile binding (a next-protocol candidate). Likewise, the worker-signed protocol-5 envelope plus chain digest
proves exact content authenticity, and spec 55's threshold signed vote reveals
govern collateral release. Missing/unreadable/authentication-invalid data
therefore remains INCONCLUSIVE rather than being attributed to the worker;
without threshold receipts, only that commitment's collateral is forfeited.
A5's production IAM/KMS/retention review and multi-host evidence remain
unsatisfied.

See `docs/FLEET_CALIBRATION.md` for sharding, privacy handling, candidate
freeze, held-out validation, chain-spec injection and provenance verification.
Until real machines produce an eligible manifest, this remains a launch
blocker. Shipping the seed default would still mean nobody has bounded honest
false positives on the deployed fleet.

## B. Production-required measurement & validation (not new features)

### B0. Audit remediation (DONE)
A nine-dimension review of the chain, privacy crate, Python stack, scripts
and docs produced 45 findings (11 high). Its spec-23 remediation list was fixed
and regression-tested. A5 acceptance and B4 are later release gates and are not erased by
that historical closure. The B-section work below needs target hardware and
real machines; B2 now exercises the landed A5 transport as part of acceptance.

### B1. On-hardware weight benchmarks
**2026-09-26 measurement (historical; VSS removed in spec 44): `submit_commitment` was NOT over-estimated.** At
the production 2048-bit width its VSS verification (one range proof and two
mod proofs) takes about 1.25 s in wasm32 and about 0.24 s natively. The weight
charges 120 ms, and the default normal-class block budget is 750 ms. The
weight therefore under-counts by about 10×, and an honest weight would not fit
in any block. The live smoke never saw this because it uses the 143-bit demo
parameters. See `docs/BENCHMARKING.md` for the numbers and reproduction.

**Resolved in spec 40 (ADR 0047).** The verified scalar has been untrusted
telemetry since spec 39, so the runtime no longer verifies the NIZKs. It still
decodes and claim-checks the proof fields (~1.1 ms in wasm32), and the
submission's non-storage weight is 20 ms. Spec 44 (ADR 0055) removed the proof
fields altogether. A pallet test holds at least ten
submissions inside the normal-class budget.

For the other extrinsics: fl-pow and aggregation dispatch weights are
hand-tuned conservative over-estimates (safe direction, throughput-costing). Before mainnet,
run `frame-benchmarking` on target hardware and swap the generated
constants in (the `WeightInfo` traits are already pluggable; dpos is
already benchmark-generated). See `docs/BENCHMARKING.md`.

### B2. Multi-machine validation campaign
Every smoke PASS so far is single-host loopback. Production needs the
same round pipeline validated across real machines: WAN latency, NAT,
TLS on every gRPC/RPC hop, clock skew, node restarts mid-round.
Three or six separately keyed worker processes on one CI host are still one
operator and one failure domain; they cannot establish holder/operator
independence even when every protocol assertion passes.
This campaign must use the protocol-5 S3-compatible audit-reveal path with the
intended production IAM/KMS/bucket policy; testing an NFS bridge cannot close
that release gate. The remaining work is deployment/validation rather than
another consensus-code slice.

### B3. Test-coverage closure
The nightly live-smoke workflow has a three-variant matrix — default,
`SMOKE_STREAMING=1` (WorkerDataPlaneV2 streaming upload plus persisted receipt
verification) and `SMOKE_SHARD_RANGES=1` (concurrent per-shard rounds + epoch
barrier) — plus the in-memory 3-worker `test_e2e.py` suite (excluded from
per-push CI, wired into the nightly). Under spec 38, the default/streaming
variants need one three-account shard cohort, while the shard-range acceptance
variant needs at least two shards with two disjoint three-account cohorts. All
of those processes still run on one host.

Payload-root Merkle, chain binding, V3 receipt and resume behavior have targeted
unit/integration coverage. Streaming acceptance must verify the exact declared
digest/root/version/shard fields and require, for every worker, both at least
one current payload-protocol-5 transport receipt and at least one protocol-6
completion receipt using `chunk_index=u32::MAX`. Merely counting or printing a
possibly zero `completion_v6` value is not acceptance. Worker prepared-payload
replay and aggregator admitted-input/two-phase-fold recovery have targeted
process-restart tests.

**Recorded (2026-10-07):** the spec-39 matrix is green on `c9d132b`. Live
smoke run
[37449075352](https://github.com/PatrickEleeve/FLChain/actions/runs/37449075352)
(scheduled, 2026-10-06) passed all four jobs — `default`, `streaming`,
`shard-ranges` and the in-memory 3-worker e2e — and the nightly has been green
for six consecutive days on that revision (2026-10-01 through 2026-10-06; the
2026-09-29/30 nightlies failed). `scripts/three_daemon_smoke.sh` at that
revision asserts three-account finalized cohorts per shard and, per worker, a
payload-root-bound protocol-6 completion receipt whose sr25519 signature
verifies; the `smoke-logs-*` artifacts are retained until 2027-01-04.
Re-record this evidence when the runtime spec or FL protocol changes.

**Recorded (2026-10-29 UTC):** the runtime-spec-49 / FL-protocol-10 matrix is
green on functional commit
[`bc4a901`](https://github.com/PatrickEleeve/FLChain/commit/bc4a90187628598ff91373546517f87e5f79393c).
[Run 40795747831](https://github.com/PatrickEleeve/FLChain/actions/runs/40795747831)
passed default, streaming, two-shard/six-worker shard-ranges, and in-memory
e2e. The real-chain variants finalized every shard, advanced the task to epoch
2, recorded loss reports, and verified each worker's signed protocol-6
completion receipt. This repairs the spec-48 startup failure without bypassing
the shard barrier or worker finality gates.

**Remaining:** re-record the matrix for a changed release candidate, then
complete B2. The recorded green matrix is one CI
host: it closes functional regression coverage only for its revision, not
fleet or operator-independence evidence. CI infrastructure failures and
incomplete runs establish neither PASS nor a source-code regression.

The self-hosted WSL machine runs multiple runner agents, but the smoke harness
uses fixed localhost ports. The matrix is serialized (`max-parallel: 1`), and
the workflow concurrency group is shared across refs without cancelling an
active run. Separate workspaces alone do not isolate RPC/gRPC/P2P services;
overlapping runs can mutate the wrong chain, so their results are invalid
acceptance evidence.

Spec 49 (ADR 0060) repairs the V2 bootstrap dependency cycle found in the spec-48
smoke: workers needed finalized round authority before commitment, but the
runtime required a commitment to open. A qualifying assigned cohort can now
bootstrap preparation authority; verified work is still required to close
commits, and unopened assigned siblings are frozen into the epoch barrier.
Empty-epoch rescue atomically closes old live rounds instead of relabelling
their authority. Fingerprint declarations supply the one-field bounded vector
from node metadata, with shared Rust and Python SCALE golden coverage. Unit/runtime tests cover
negative admission, empty attempts and atomic rollback; the separate process
evidence above establishes live bootstrap only for its recorded revision.
The in-memory backend does not implement scheduler/cohort or cryptographic
admission, so its green tests cannot establish those runtime gates. Fleet
calibration under the new source fingerprint and multi-host acceptance remain
separate requirements.

The standard operator also drives the spec-46 empty-epoch rescue (ADR 0057).
It checks one finalized task-level snapshot before normal V1/V2 progression;
the grace window, zero-work gate and completion-drain exclusion remain
authoritative on chain. Unit/operator-loop tests cover those gates, dispatch
races and restart/reconnect behavior. The `empty-epoch` variant uses
a fresh development genesis with `RequireTranscript=true` and
`RequirePayloadRoot=true`. It declares actual runtime fingerprints before
assignment and signs a dataset precommit in epoch one. Acceptance requires
`DatasetCommitmentMissing` in epoch one, a finalized skip after the grace
deadline, the same dataset becoming eligible in epoch two, and
`TranscriptMetaMissing` for a submission without its transcript binding.
Both gates must stay enabled. No verified contribution or checkpoint may
appear. An RPC failure or unreadable evidence fails the run.

Run `SMOKE_EMPTY_EPOCH=1 SMOKE_TIMEOUT_SECONDS=600 bash scripts/three_daemon_smoke.sh`
with a local source build as in the live workflow. Stop it with
`bash scripts/three_daemon_smoke.sh down`. The regular successful round
variants use permissive development genesis.

The positive control is `SMOKE_STRICT_POTT=1 SMOKE_TIMEOUT_SECONDS=750 bash scripts/three_daemon_smoke.sh`.
Use a separate fresh run after stopping the previous one. This variant
uses a zero reward budget, a halted chain and separate worker state.
It requires three bound epoch-two submissions plus an attested checkpoint,
loss report and signed receipts. Each demo worker has 128 records and trains
50 steps of two records. The total sample count must fit the on-chain
record count. For a deployment, select a calibrated profile and a large
enough dataset for the entire difficulty range before assignment. A worker
that cannot prove dataset eligibility waits before training. Never erase
pending privacy or submission state to bypass recovery.

The strict development policy carries an uncalibrated manifest marker.
A calibrated policy and independent audit committee still need separate
acceptance. See [ADR 0089](adr/0089-spec54-revalidation.md).

## C. Launch-shape dependent

### C1. Per-shard rounds (phases 2–5 of docs/PER_SHARD_ROUNDS.md)
Required ONLY for the 7B+ dense pipeline-parallel scenario (multiple
shard windows progressing concurrently). The repository's default task
profile is `HorizontalAdapterFL` (LoRA adapters, few-MB single-window
vectors) — a LoRA-first production launch does not need per-shard
rounds at all, and phase 1 (mixed-window rejection) already fails the
unsupported case loudly instead of corrupting state.

**DECIDED (operator, 2026-10-14): LoRA-first launch; dense 7B
pipeline-parallel is an experimental profile, not the launch shape.**
This supersedes the 2026-07 "dense 7B pipeline-parallel launch" decision,
which contradicted the code: `TaskProfile::HorizontalAdapterFL` is the only
production-claimed data-plane profile (`ModelParallelExperimental` carries a
weaker privacy claim), and the B4 calibration scope is CPU-only. The launch
profile is therefore `HorizontalAdapterFL` with one condition attached:

* **Production LoRA tasks use SGD with momentum, not AdamW, until an AdamW
  optimizer-state quantization is designed.** PoTT v3 (ADR 0049, #101)
  defines optimizer-state continuity only for SGD; for AdamW the second
  moment `v ≈ g²` sits below the `2^-16` state-hash grid, so its audit can
  only ever return INCONCLUSIVE, never FAIL. An inconclusive audit makes the
  contribution non-payable, so an AdamW LoRA worker would forfeit ~25% of
  payouts (the audit rate) with no deterrence in return. The `lora` trainer
  already uses SGD with momentum (`fl/flchain_fl/model_zoo.py`), and
  `runtime_profile.AUDITABLE_OPTIMIZERS` admits only SGD for a valid execution
  profile (ADR 0044). No optimizer switch remains to implement. This does not
  constitute fleet calibration or evidence for long-running checkpoints.
* B4 then calibrates `lora` + SGD-momentum as its own stratum (one more
  ~2,995 zero-failure held-out rounds at 95%), CPU-only like the rest of the
  first profile.
* AdamW auditing remains a tracked research item (ADR 0049 follow-up); it
  does not block launch.

Per-shard rounds (phases 2-5 of docs/PER_SHARD_ROUNDS.md) are landed and
stay maintained for the experimental profile — phase 2 (aggregator
per-shard masking groups, LANDED), phase 3 (in-memory per-shard rounds +
daemon loops, LANDED), phase 4 (chain-keyed rounds + epoch barrier,
spec 21, LANDED), phase 5 (shard DA layout + windowed checkpoints +
cross-shard rewards aggregation + multi-shard smoke, spec 22, LANDED).
**Implementation status: COMPLETE; current live revalidation: OPEN.** The
per-shard state machine, DA/checkpoint layout, reward aggregation and epoch
barrier are landed. The former `SMOKE_SHARD_RANGES=1` result predates the
mandatory protocol-6 cohort scheduler and cannot by itself validate the current spec 39.
Closure of the current-revision regression gate requires a green run with at
least two concurrent shards, three distinct capacity-1 accounts per shard,
per-shard attested finalizations/loss reports, and the all-shards epoch barrier.
Running all six worker processes on one machine validates C1 functionality but
does not satisfy B2 or prove independent operators/failure domains.

## D. Explicitly NOT production-required (research / alternatives exist)

* **Vector commitments with zero-knowledge range proofs** — vector privacy
  is Layer-2 secure aggregation, integrity is sketch openings + probabilistic
  audit. A proof system over the full vector would be new design work, not a
  revival of the removed norm-scalar VSS (ADR 0055). Research upside only.
* **IPFS/Filecoin-specific integration** — the DA layer's
  S3-compatible object store (with retention + replica labels) is a
  production-viable transport; IPFS remains an optional backend, and
  what remains there is deployment configuration, not development.

## Operational prerequisites (no development)

* Record a green current-revision GitHub Actions run for every smoke variant
  and retain the logs. Historical spec-39 evidence is recorded for `c9d132b`
  (B3, run 37449075352); repeat on every spec/protocol bump. A timeout or assertion failure is a
  product/harness result, not a billing/quota waiver.
* GitHub Actions has twice stopped starting jobs for billing reasons (run
  36258715381 after `c9d132b`: "recent account payments have failed or your
  spending limit needs to be increased"; again from 2026-10-14 01:54 UTC).
  Such runs carry no test signal either way; re-run CI once billing is
  restored before treating any affected commit as CI-verified. The per-push
  CI on `main` was green again on 2026-10-13 (run 38476928357).
* Public testnet genesis + bootnode infrastructure, external security
  review, key-management runbooks (`docs/RELEASE.md` checklist), and
  [independent-validator / external-observer acceptance](TESTNET_VALIDATOR_ACCEPTANCE.md)
  for the reward-free public testnet (rehearsals do not count).
* For the spec-34 testnet reset, issue completion requests, stop admission,
  resolve or explicitly abandon in-flight aggregation/audit/reward state, and
  start with empty `CreatorRewardEscrowTotal`, `TaskCompletionRequests`,
  `CompletionDrainStatus`, `CompletionDrainPendingShards`,
  `VerifiedV2CommitmentShards`, `PendingSelectionsByTask`,
  `UnsettledRewardEpochsByTask`, and reward/backing ledgers. Verify
  the per-epoch backing equality, reward-pot solvency margin, and
  settlement/maturity/completion crank alerts before reopening admission.
* Treat spec 35 / FL protocol 4 as the next coordinated reset boundary: do not
  carry pre-v4 sidecars, prepared uploads, stream sessions or receipt evidence
  into a production-required `RequirePayloadRoot=true` chain. Restart chain,
  worker and aggregator components on one manifest/version, verify the
  production spec flag, and discard or explicitly archive pre-v4 in-flight
  payload work rather than translating it into V4 evidence.
* Treat spec 36 / FL protocol 5 as a subsequent coordinated audit boundary.
  `AuditRevealDigests` and call 19 are additive and change no historical value's
  SCALE layout, but no migration can invent a canonical digest/object for an
  in-flight protocol-4 audit. Drain or explicitly abandon pending audits and
  challenge retention, reset the testnet, and deploy runtime, workers,
  verifiers and janitor together. Do not mix v4/v5 readers in one live audit.
* Treat spec 37 / FL protocol 6 as the coordinated threshold-unmask boundary.
  Drain or abandon live v5 aggregation/unmask, audit/challenge, reward and
  prepared state, then reset and deploy runtime, workers and aggregator
  together. No migration can synthesize v6 key bindings, encrypted shares,
  holder ACKs, finalized plans or completion receipts for an in-flight v5
  contribution.
* Treat spec 38 as an assignment-semantics reset boundary. The SCALE element
  layout is unchanged, but a legacy one-worker shard assignment cannot be
  converted safely into a frozen three-account threshold cohort. Stop
  admission, drain or abandon active work, reset the testnet or recreate every
  affected task, and do not claim readiness from a singleton assignment that
  commitment admission now rejects.

## Execution order

Historical A1/A2/A3/A4/A6/C1 implementation work and A7 targeted restart
recovery are landed. The current release order is:

1. obtain a green current-spec default/streaming/shard-range nightly with
   complete three-account cohorts and mandatory protocol-6 completion-receipt
   checks (historical spec-39 evidence: `c9d132b`, B3; single host only) →
2. complete A5 IAM/KMS/retention review and protocol-5 multi-host acceptance →
3. run B1 target-hardware weights and B4 held-out fleet ε calibration →
4. run B2 real multi-machine acceptance, then finish external review,
   governance/key-management and public-testnet operational gates.

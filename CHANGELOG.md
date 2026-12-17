# Changelog

All notable changes to Syngrad (formerly FLChain) are documented in this file.

Version tags use the `vX.Y.Z` format.

## [Unreleased]

### Runtime spec 59 / FL 14 — global worker capacity (ADR 0096)

* Account for all retained shard positions across tasks. Manual and
  automatic scheduling share one capacity check. A blocked task stays
  eligible for later queue rotation. Preserve reservations through epoch
  changes, exit, re-registration and draining.
* Release actual placements once on guarded completion, including the
  escrow rollback path. Backfill legacy counts in bounded pages before
  admitting work. Check the [migration procedure](docs/COMPAT.md).
* Charge for occupancy reads, reservation, release and migration. Add
  runtime, Wasm and signed development-chain tests. Keep rewards halted.
  The Python client requires spec 59. Recompute the execution fingerprint.
  All existing signature domains and SCALE call formats are unchanged.

### Runtime spec 58 / FL 14 — five-worker shard capacity (ADR 0095)

* Include the verifier loop in the FL wheel and source distribution.
  Verify all 46 PoTT inputs after an isolated installation. Deploy matching
  clients and recompute the fingerprint before switching audit policies.
* Fix the Python SDK's batch call encoding for the runtime's single-field
  `BoundedVec` metadata. Exercise the Rust golden vector and 1, 5, 20 and 32
  signed leaves against a real node before the default smoke run.
* Pin LF checkout attributes for Python inputs to the runtime fingerprint.
  A fresh Windows checkout now preserves the exact source bytes used by Linux.
* Measure signed commitment admission and audit settlement on private nodes.
  Check interrupted relays, separate worker process exits before and after
  retry, scheduling, disjoint committees on appeal and overlapping tasks.
  See [signed trials](docs/testing/signed-capacity.md).
* Check single-submit eligibility before the batch privacy charge. Persist
  the signed intent before handing it to a relay and verify all business
  fields at finality on restart. Check the page, deduplication key, task,
  unique assignment and VRF key at one finalized head before a live or
  recovered fallback. An opt-in owner retry may send the same
  update once with a fresh VRF without retraining or a second charge.

- Schedule five distinct holders per shard with up to 320 registered active
  workers, 80 placements per task and eight matching attempts per call.
  Rotate blocked work and meter the session observer.
- Keep one 80-entry commitment page per task epoch and at most three
  archived pages. Protect unresolved evidence and prune independently of
  reward settlement. Clients read history at a single finalized head.
- Require conclusive cohort replay for undersized opening sets and keep
  their MAD status unscored. The existing threshold release policy remains.
- Upgrade the exact-spec Python client alongside the node. Drain old tasks
  or reset disposable chains as described in [COMPAT](docs/COMPAT.md).
  Rewards remain halted. Earlier throughput projections need remeasurement.

- Match signed audit mailbox labels to the runtime's SS58 prefix.
  Wait for a finalized audit beacon before signing an opening, including
  on development chains. Give an observed finalized replay hold a separate
  bounded wait. Exercise seven-voter replay on a strict dev node and
  distinguish missing local vote state from a confirmed abstention.
  Avoid sending repeated round cranks while finalized replay evidence is pending.
  Register the unscored cohort and statistical abort counters so reporting
  cannot interrupt those paths. Recognize retired base committees during
  the challenge window without inferring a final verdict.
  Keep the existing vector upload while the same finalized attempt is
  held for replay. After release, require finalized progress within the
  same phase to keep polling without rearming the watchdog. Revalidate
  the original live attempt before using the seed. Check uninterrupted
  delivery and one signed receipt per chunk in the rehearsal.
  Serialize the aggregator's admission and receipt reads on its shared
  Substrate client so concurrent requests cannot race runtime initialization
  or consume each other's WebSocket responses.
  See [committee replay](docs/testing/committee-replay.md).

### Runtime spec 57 / FL 14: worker-signed commitment batches (ADR 0094)

- Add `FlPow.submit_commitment_batch` (call 21): a worker assigned to the
  task posts up to 32 commitments of other workers in one call. Each leaf
  carries its worker's signature over a domain-separated digest bound to the
  genesis hash and every field of the commitment; the leaf digest takes the
  place of the VRF in the delayed audit selection.
- Every leaf goes through the same admission, dedup, collateral, DP charge,
  audit queue and reward observer as `submit_commitment`, which now shares
  those helpers. The call is all or nothing.
- A full batch is charged about 2.71 ms per commitment against about 6.33 ms
  for a single submission. With voting and uncontested terminal cleanup the
  normal-class projection is about 69.7 vs 52.2 per block before overhead.
- Bind sr25519 batch leaves to FL 14 in one SCALE tuple. Add a shared V2
  vector and the conditional cost model in `BatchRoot.lean`.
- The spec 57 client can sign, relay and batch leaves, verify finalized
  commitment bytes and fall back to single submissions. Relay transport is
  opt-in. Drain live contexts before upgrading.

### Runtime spec 56: verifier fingerprint index for committee draws (ADR 0093)

- Add `VerifiersByFingerprint` to `pallet-task-registry`: for each runtime
  fingerprint, the verifiers that could replay an audit pinned to it, in
  `VerifierList` order. Bond, unbond, unbond claim, slash and fingerprint
  declaration refresh it; the spec 56 upgrade builds it once from the
  registry (`VerifierFingerprintIndexBuilt`).
- fl-pow draws base and challenge committees from that entry instead of
  reading four items for every pooled verifier. The candidate list, its
  order and therefore every committee are the same as before; tests compare
  live draws with a draw written against the old scan.
- The committee draw drops from about 13.5 ms to about 3.6 ms declared, and
  `open_audit_challenge` and `retry_audit_committee` lose 4 reads per
  pooled verifier. A verifier slash now also pays for leaving the index, so
  the worst-case declared `close_audit_vote` rises from about 44 ms to about
  83 ms (still refunded) and `close_audit_challenge` from about 58 ms to
  about 137 ms. Bootstrap draws keep their additional allowance. An index
  overflow rolls back the dispatch instead of dropping a member.
- New Lean file `formal/lean/FlchainFormal/VerifierIndex.lean`.
- The Python client requires spec 56. No call, event or client-read storage
  changed.

### Runtime spec 55: measured weights and no per-block commitment cap (ADR 0092)

- Meter bootstrap liability registration and bounded retries for rejected
  anomaly requests. Halt on missing FIFO data or pinned entropy.
- Price storage access: `DbWeight` is now `RocksDbWeight` (25 us per read,
  100 us per write) instead of `()`, which charged every read and write as
  free.
- Set the hot-path weights of `pallet-fl-pow` and `pallet-aggregation` from
  `frame-omni-bencher` runs of the runtime WASM, with a 3x compute margin.
  `submit_commitment` drops from 20 ms to about 6.3 ms including storage
  (measured with the reward observer on its live path);
  `submit_openings`, `close_openings` and `propose_aggregate` drop 3-4x;
  `crank_round`, `close_commits` and `finalize_seed` were under-charged and
  rise. New benchmarks cover these calls and the audit queue.
- Replace the 64-per-block audit-selection bucket with an append-only queue
  that `on_initialize` drains within a 250 ms budget and `on_idle` continues.
  Entropy is pinned per resolve height, so late resolution cannot re-roll a
  draw. New selections fail with `AuditQueueCongested` (appended error)
  while the oldest is over 50 blocks overdue. Storage migration v0 to v1
  moves legacy buckets.
- Benchmark the audit vote. `commit_audit_vote` and `reveal_audit_vote` take
  measured weights; `close_audit_vote` declares its worst case (about 44 ms)
  and refunds to the committee, slashed non-revealers and liabilities it
  actually closed (about 3 ms settled, about 10 ms inconclusive for 7
  members).
- Lower rewards `MaxRewardRecipients` from 32 to 16: with storage priced a
  32-recipient settlement batch declared about 937 ms, over the per-extrinsic
  limit. The Python settlement driver defaults to 16. A runtime test checks
  every bounded call at its configured bound.
- The Python client requires spec 55. No call, event field or client-read
  storage changed.

## [v0.5.0] - 2026-12-12

### Testnet candidate scope

- This is an **uncalibrated, no-reward software and rehearsal release** for
  synthetic workloads, local verification, and operational rehearsals. **No
  standing 24/7 public testnet bootnodes are operated for `v0.5.0`.** The chain
  enforces no-reward mode via `ComputeGovernance.RewardsHalted`, set at
  candidate genesis and by the upgrade migration; do not enable production
  compute incentives. The seed audit policy does not form audit committees; it
  is not a switch that disables rewards. Reward-bearing operation requires a
  spec verified against an eligible B4 fleet calibration manifest and matching
  bonded verifiers.
- The release requires runtime spec **54** and FL protocol **13**. The Python
  client accepts spec 54 only. Move the node and all daemons together; for an
  existing testnet, drain outstanding audits, contributions and rounds before
  upgrading, or explicitly reset the chain. Regenerate fingerprints and use
  schema-2 calibration evidence for this protocol (see `docs/COMPAT.md`).
- Compute and settlement results below are development evidence, not approval
  to enable production admission or payments.

### Developer onboarding, governance & research reproducibility

- Add a single-command 5-outcome CPU PyTorch verifiable training demo
  (`scripts/demo_verifiable_training.py`) exercising honest training (`PASS`),
  fabricated steps (`FAIL: reexecution_mismatch`), post-commit tampered
  transcripts (`FAIL: transcript_path_invalid`), verifier infrastructure faults
  (`INCONCLUSIVE: not_reexecutable`, zero slash), and the ADR 0088 reward halt
  (`DISABLED`), paired with a core mechanism diagram (`docs/assets/core-mechanism.svg`)
  and automated regression tests.
- Add `MAINTAINERS.md`, `GOVERNANCE.md`, `ROADMAP.md`, `CITATION.cff`, and a
  unified `docs/RESEARCH_REPRODUCIBILITY.md` verification portal covering formal
  Lean 4 / TLA+ models, adversarial campaigns, cross-hardware CPU/GPU
  calibration boundaries, and independent reproduction steps.
- Update grouped Rust (`#175`), Python (`#189`, `#185`), and GitHub Actions
  (`#182`) dependencies and refine `.github/dependabot.yml`.

### Deployment and audit verification

- Align the Linux CPU compute lock with Python 3.12 and check the offline
  general image and the Windows replay fixture in CI.
- Fix runtime declarations for worker and verifier accounts using the
  node's bounded-vector metadata. Wait for finalized dataset eligibility and
  sample capacity before new PoTT V2 work. Run CUDA tie routing on the model device.
  Rebuild and requalify profiles before use.
- Check strict development-chain admission across the empty first epoch,
  selective disclosure, spec 54 arithmetic and bounded lifecycle invariants.
  Keep the protocol, replay tolerances and no-reward genesis unchanged.

### Dependency security

- Upgrade the node to Wasmtime 36.0.24, Hickory 0.26.4 and patched networking
  dependencies. Update PyO3 to 0.29.3 and rpassword to 7.5.5.
- Replace python-ecdsa in the Substrate client and upgrade cryptography,
  Flower, Transformers and CPU PyTorch. See [compatibility notes](docs/COMPAT.md)
  for the client import change, CPU qualification and calibration requirements.
- Check known affected versions in the Cargo, Python and Docker locks in CI.
  Source the CPU wheel from PyTorch and updated support packages from PyPI.
- Pin Node 24 actions, update trie-db to 0.30.1 and point the WASM builder
  at the workspace lock when the target directory is outside the checkout.

### Source quick start and release checks

- Document a Python-only dropout demo and separate local builds from
  unpublished binaries. The demo now requires the specific commitment rejection
  and propagates transport failures.
- Fix parsing of the reusable macOS wheel check. CI lints workflows, verifies
  the lock and runs the demo against minimum dependencies on Windows and Linux.
- Keep schema and lock bytes at LF on checkout, handle older CRLF locks in the
  distribution self-test and require protobuf 6.31.1 or newer. Refresh the lock
  to include the GCS extra.
- Check installer and publisher identities together. Validate the no-reward
  genesis and protocol before tagging. No runtime or wire changes. The updated
  wheel guidance in `secure_agg.py` affects the source fingerprint, so derive
  calibration evidence from the exact build being deployed.

### Audit-risk fixes (runtime 53 / FL 13)

- Enforce MaxTrainSteps at commitment admission and task creation; require
  whole-base-reward budgets and withhold contribution credit for legacy
  partial funding.
- Close committee-unavailable audits at their fixed horizon even without
  policy/beacon prerequisites; release K without a worker penalty.
- Atomically re-lock K for anomaly audits; unfunded requests fail without
  clearing the aggregation evidence barrier.
- Clip peer coordinates before leave-one-out alignment; round reliability
  upward on PASS so full reliability is reachable; correct upper-median wording.
- Add regression tests and update the collateral lifecycle model. No storage,
  SCALE, call, error/event index, wire, receipt or domain changes. Python accepts
  spec53 only; see ADR 0087 and COMPAT for the drain/legacy-task upgrade plan.
- Keep digest-only withholding, committee collusion/blocking and second-vote
  challenges Open-with-launch-assumption: permissioned workers and independent
  permissioned verifiers are required, not implemented by these fixes.

### GCS audit-reveal transport

- Add native GCS generation-pinned, write-once audit reveals with project/UBLA
  pinning, exact Cloud KMS CMEK checks, bounded checksum-verified reads and
  generation-specific janitor deletion; production gates accept `s3` or `gcs`.
- Add split Terraform JSON templates, read-only IAM/KMS preflight and a
  mutating, evidence-producing single-operator A5 acceptance harness. Live
  operator evidence, inherited-IAM review, multi-host soak and B4 calibration
  of the final source/image remain outstanding. Default CMEK is not an
  encryption-only upload policy. See ADR 0086 and `docs/AUDIT_REVEAL_GCS.md`.
- The runtime-source closure now includes the GCS adapter; regenerate fleet
  fingerprints/calibration. No runtime/protocol bump or chain migration.

### Audit replay

- Replace breadth-first continuous audit replay with deterministic best-first
  minimax search, bit-identical sibling deduplication and a 64-expansion budget
  (ADR 0085). Guided matches remain admissible; guided misses and unavailable
  replay remain INCONCLUSIVE. Calibration records guided status and search work.
  Includes a local single-machine overflow measurement harness, not fleet
  acceptance. Runtime/SCALE/wire/protocol versions are unchanged; runtime source
  fingerprints change and final-fingerprint B4 calibration must be rerun.

### Tooling

- Weight generation (B1) now works end to end: the runtime implements the
  `Benchmark` runtime API behind a new `runtime-benchmarks` feature, and
  `scripts/benchmark_weights.sh` drives it with the SDK-matched
  `frame-omni-bencher` 0.17.3. `pallet_dpos::Config` gains a
  `runtime-benchmarks`-only `BenchmarkHelper` so `run_election` benchmarks
  against the real session-key filter (previously `NoCandidates`). No change
  to default builds, storage, call indices or `spec_version`. Generated
  numbers are host-specific and are not committed; the data gap on target
  hardware remains. Also benchmarked: fl-pow `update_worker_record` and
  `register_vrf_key`, aggregation `set_paused`. `submit_commitment`, audit
  and round-lifecycle calls cannot be set up inside the wasm runtime (no VRF
  signing host function, no fixtures) and keep their hand-tuned weights. An ignored
  test, `measure_submit_commitment_cost`, gives a host-side native timing
  sample of `submit_commitment` using a fresh current-protocol fixture per
  dispatch; it is not a weight or target-hardware calibration.

### On-chain reward kill switch

- Add governance Emergency-track halt and Recovery-track resume, preserving
  pre-halt rights while refusing reward settlement, maturation, claims and
  new reward liabilities. Halted verified commitments draw no task escrow;
  zero-budget tasks bypass the normal reward minimum only while halted.
- Require halted production specs; upgrades from <54 halt via storage-version
  migration. Pending liabilities still block unbonding. The production patch
  needs governed genesis/upgrade provisioning before it can resume; Python
  accepts spec 54 only and fails closed. See ADR 0088.

### Mathematical review (included in runtime 54 / FL 13; introduced in 52)

- Share attributable reveal-miss and failed-audit offence escalation without
  manufacturing a fraud verdict; include unearned rewards in economic admission.
- Pay the funded neutral base before reliability/performance discounts, and
  normalize alignment against own magnitude with a cohort floor.
- Make MAD trigger cohort-wide audits only. Freeze aggregation until final
  evidence; abort unresolved/failed rounds without statistical slashing or
  individual mask recovery. Explicitly withhold aborted-epoch rewards.
- Preserve three uniform audit anchors and add a continuous three-step replay
  window using five authenticated openings; bound branching and raw disclosure.
- Calibrate the same rollout metric on warmed/scaled or exact model/optimizer
  checkpoints; bind regimes and require new schema-2 calibration evidence.
- Preserve false-positive targets: reputation helper, Shapley utility and
  cohort size/capacity defaults. Partial replay is not full training proof.
- Reserve per-commitment audit collateral, forfeited only by that commitment's
  own final FAIL or missing reveal, so concurrency cannot dilute deterrence.
  Selections without an audit slot withhold their contribution.
- See ADR 0084 and MATH_REVIEW_2026-11-12 for verified claims and rollout limits.

### Experimental general two-host GPU candidate

- Add private rank checkpoint exchange, distinct replay mTLS gangs and immutable
  reference binding through existing delivery and settlement interfaces.
- Restrict the unqualified adapter to local-dev; missing/tampered replay abstains.
  Two physical RTX 3090 hosts passed tiny GPT-2 training/replay, checkpoint restore,
  mTLS/OCI signing and Development-chain payment; five failed cases fully refunded.
  Forged 49-as-50 CUDA output abstained; duplicate payment and cleanup audits passed.
- Fix verified-byte input staging, measured fabric metadata and resumable deployment
  budgets. Document internal overlay anchors and GPU control-container stability.
- Preserve fixed CUDA baseline, numerical tolerances and chain/receipt protocols.

### General CPU configured service

- Add opt-in pinned model profiles, exact manifest/resource admission and bounded
  rank-local delivery to the remote service and worker.
- Add independent same-image OCI replay and dedicated-journal expiry recovery;
  reuse existing mTLS grants, durable signatures and finalized settlement.
- Add a real PostgreSQL/mTLS/OCI development-chain acceptance driver. Original
  CUDA baseline, tolerances and receipt/runtime protocols remain unchanged.

### General-model settlement fault acceptance

- Extend the real CPU development-chain driver with signer-process SIGKILL and
  journal recovery, cancellation preserving Pending payment rights, dispute to
  Inconclusive refund, and Reserved cancellation/real-block expiry.
- Require exact rejection errors, conserved ledgers and terminal local cleanup;
  preserve production admission, receipt formats and numerical tolerances.
  See ADR0080 and the source-pinned fault evidence.

### Finalized general-model development settlement

- Add a concrete CPU development signing gate binding finalized chain terms to
  accepted CAS output and the current durable attempt, including lease expiry
  during slow RPC reads. Add contract substitution/cancel/takeover regressions.
- Add a real finalized development-chain driver for resumed GPT2/Llama CPU DDP,
  fresh replay, journal restart, single claim, full/partial refunds, duplicate
  receipt/payment protection and terminal control/artifact cleanup. See ADR0079.
  Production generic admission and GPU/FSDP v2 qualification remain separate gates.

### Rank-local checkpoints and development receipt adapter

- Add opt-in per-rank model/Adam/RNG snapshots, strict same-layout recovery and
  full fresh replay across all rank files. Preserve v1 default and byte/tolerance
  limits; FSDP v2 hardware qualification remains NOT_RUN.
- Bind complete v2 outputs and attempts through existing checkpoint CAS to CPU
  development replay, durable sr25519 receipts and ordinary settlement delivery.
  Add corrupt/partial/forged-step and lost-response/duplicate-signing regressions.
  Real CPU development-chain settlement is covered by ADR0079; production
  admission remains gated.

### Experimental general causal-model execution

- Add an offline, hash-pinned Transformers/safetensors training CLI with explicit
  single/DDP/FSDP topology, FP32 execution and per-rank evidence. GPT-2 and Llama
  CPU training regressions pass; tiny full-state dual-3090 qualification is recorded
  under docs/evidence/dual-gpu-2026-11-12; large-model acceptance remains NOT_RUN.
  This runner does not grant paid verification or modify the fixed CUDA policy.
- Add complete atomic snapshots, strict same-contract resume, fresh-process CPU
  replay and supervised descendant cleanup. Missing/tampered/incompatible evidence
  and replay failures abstain; CUDA qualification and paid integration stay gated.

### Compute fault recovery

- Keep cancelled, not-yet-authorized local units in financial reconciliation
  until the settlement port confirms closure; do not abandon funded reservations.

- Recover stale compute WebSocket reads once without replaying ambiguous
  submissions; preserve durable journal reconciliation after lease takeover.
- Generate strict-validation-compatible development certificate chains without
  disabling TLS verification or peer pins.
- Archive finalized transaction headers/events before development-state pruning,
  retaining known transaction outcomes when evidence reads fail. See ADR0075.

### Bounded funded CPU DDP replay

- Add independent full two-rank CPU replay and exact workload/policy routing;
  compare all training state, rank RNG/cursors and completion bindings.
- Add configured gang orchestration with actual two-node resource admission,
  existing mTLS/chain/PG fences, v2 output and ordinary signer/settlement gates.
  Existing 13M CUDA baseline and tolerances are unchanged. See ADR0074.
- Separate capacity reservation horizons from the unchanged 30-second finalized
  admission cache; fix the gang Substrate RPC constructor keyword. Real GCP
  two-host 50-step CPU DDP, independent replay, mTLS, signed receipt, development-
  chain payment, replay protection and refund passed on 2026-11-11.

### CPU/Gloo deployment

- Add `--check-executor` to inspect each local Docker daemon and pinned image
  before funding. Funded runs automatically perform these checks.
- Allow CPU/Gloo jobs to select a shorter communication timeout within their
  declared execution window. See ADR0073.

### Local federated weight transport

- Add opt-in lossless XOR/Zstd packets to local sync/async snapshot and update
  transfer, with exact base/context/target binding, byte-size-based full fallback,
  one full retry after receiver cache loss, and unchanged aggregation/replay checks.
  CPU encoding needs no GPU-specific decompression or Rust build. See ADR0072.

### Fixed training result verification

- Add separately funded `byte-lm-13m-cuda-replay-v2`: supervised, independently
  seeded CUDA replay compares the complete model, optimizer and loss at the
  unchanged v1 tolerances. Keep the original CUDA baseline and v1 CPU policy
  intact. Static operator configuration shares GPU ownership with worker
  executions and requires at least 600-second leases; unavailable references
  abstain. See ADR0071 and the hardware acceptance evidence.

- Add opt-in `byte-lm-13m-replay-v1` for the fixed 13M/50-step byteLM fixture:
  bounded independent CPU replay checks all model/optimizer state and result
  bindings before the existing remote observation/signing path. Missing evidence
  and numerical disagreement abstain. This feature left wire formats unchanged
  on its original spec51/FL12 baseline. Real two-host chain settlement for this
  fixed fixture remains outstanding. See ADR0070.
- Provide an offline-bundle WSL2 verification runner with historical checkpoint
  checksum validation, isolated CPU dependencies and preserved verdict/provenance
  reports; it never changes the original CUDA baseline or submits receipts.

### Compute PR review corrections

- Retry signer-journal initialization contention within one bounded budget,
  closing failed connections and preserving atomic provider identity binding and
  the existing sign-once receipt semantics. Retain spec51/FL12; see ADR0069.
- Isolate wrong-installation tests from the checkout working directory; make the
  shared-library fixture use complete private baseline/selected installations and
  preserve bounded subprocess diagnostics without weakening runtime guards.
- Declare NumPy for Torch checkpoint serialization, validate the actual byte bridge
  before native launch, and install CI dependencies into isolated job environments.
- Protect global tenant/route/request-id identity together with logical admission;
  fence registration and response completion, preserving the original response
  and recovery-only behavior for unknown broadcasts. See ADR0068.
- Persist exact reservation/generation cleanup intent before authorization drain,
  then recover resource, validation-slot and artifact duties independently of
  live-contract selection or a newer generation's workflow.
- Derive native libpython loader paths from the selected interpreter's verified
  installation and record bounded diagnostics before Torch import, without
  inheriting ambient loader variables or relaxing restricted imports.
- Require strictly increasing replacement generations with exact retries,
  all-history finalized-rights checks and atomic admission; durably deliver adopted
  bindings across the API/control database boundary.
- Let resident workers discover accepted replacement bindings, verify finalized
  terms and requeue a drained task while retaining prior reservation history.
- Preflight native ranks with their actual Python interpreter and restricted
  environment, including Torch/backend imports and reviewed code origins. Missing
  dependencies remain infrastructure failures. Use static rendezvous to preserve
  authenticated node ranks and checkpoint ownership. Retain spec51/FL12; see ADR0067.
- Require verifier/arbitrator consent to each exact quote and liability before
  provider acceptance can lock their collateral; cap the full contract horizon.
- Make cancellation durable across the OCI launch boundary and retain unconfirmed
  resource claims. Persist v1 output plans before grants so lost results and late
  uploads remain discoverable for obligation-aware cleanup.
- Give replacement generations independent chain units and retain contract,
  receipt and service-journal history instead of reusing old settlement keys.
- Keep delayed grants/session awards charged to their approval-year budgets and
  reserve aggregate commitments across years. Seal funded closed-year delivery
  allocations before public keepers can settle them.
- Connect commercial, team, session and sealed-period operations to bounded
  delayed governance actions while retaining the Sudo ban. Add CI rank diagnostics
  and a local real-chain timeout/replacement acceptance driver. See ADR0066.

### Compute governance and optional fixed supply

- Append identified-member ComputeGovernance at index 18 with immutable
  electorate/policy snapshots, multiparty role separation, related-party recusal,
  per-track live proposal bounds, timelocks, expiry and atomic execution.
- Add admission-only emergency overlays and delayed recovery; normal settlement
  exits and previously locked order terms remain available. Exact-hash bounded
  runtime upgrades use a separate checked execution path.
- Add one-time, typed fixed-supply adoption only for fresh governed genesis after
  a complete raw account/reference/issuance audit. Legacy adoption is blocked
  pending a separate migration. Adoption issues nothing; known mint, raw-storage
  and privileged bypass routes are filtered, and burns never reopen minting.
- Keep governance membership/policies and supply adoption disabled by default.
  Candidate 1B CMP/pool allocations remain unapproved; the entire source bundle
  remains unreleased runtime51/FL12. See ADR0065 and
  `docs/COMPUTE_SUPPLY_GOVERNANCE.md` for upgrade-authority and migration limits.

### Remote compute execution

- Add certificate-pinned HTTPS worker pull, durable assignment/result journals,
  scoped expiring artifact transfers, and a local development PKI generator.
- Add trusted pinned-image workload registration, CPU batch execution and
  byte-level language-model training, checkpoint resume and inference. Model
  execution does not automatically authorize payment or verification PASS.
- Add explicit NVIDIA GPU UUID allocation, architecture/capability checks and
  durable device exclusion shared by managed worker processes. Real GPU and
  cross-host acceptance remain separate validation work.
- Add immutable provider receipt signing intents and cross-process signature
  replay protection after authoritative output acceptance.
- Add a non-root workload image and actual HTTPS/OCI integration harness;
  see `docs/COMPUTE_REMOTE.md` for limits and configuration.

### Native compute market (development)

- Append native funded compute settlement and budgeting pallets, independent
  collateral/escrow/dispute balances, signed immutable receipts, bounded disputes,
  cancellation draining, direct exits and commercially reviewed incentive caps.
- Add PostgreSQL control/inventory, gang leases, authenticated Job API, immutable
  artifacts, pinned OCI execution and independent crash-recovery lease reaper.
- Coordinate runtime51/FL envelope12; production compute and incentive spending
  remain disabled. See `docs/COMPUTE_DESIGN_COVERAGE.md` for acceptance evidence.

### Local compute development

- Add explicit local trainer registration, from-scratch byte-LM text pretraining
  with evaluation/checkpoint recovery, and offline resource/topology-aware gang
  placement planning. These are local foundations, not generic on-chain jobs or
  production-calibrated model support; see `docs/GENERAL_COMPUTE.md`.

### Operations

- Calibration gzip artifacts are decompressed in bounded chunks instead of
  requesting an allocation at the full 8 GiB artifact cap, which could raise
  `MemoryError` even for a tiny valid bundle on a small VM. Compressed and
  expanded size limits and artifact hash/format checks remain unchanged.
- Live smoke serializes the fixed-port matrix on the shared self-hosted WSL
  machine, and serializes workflow runs across refs. Separate runner agents
  and workspaces do not isolate localhost services; overlapping variants
  could register workers or assign tasks on another variant's chain.
- Live smoke adds an `SMOKE_EMPTY_EPOCH=1` variant: it records a finalized
  Assigned epoch-1 baseline before the grace deadline, starts only the
  operator role daemon, and requires a finalized `EmptyTaskEpochSkipped`
  transition from 1 to 2 after the deadline with zero verified
  contributions and no checkpoint. Missing or unreadable evidence fails
  the job. This dev-chain test does not close the
  RequireTranscript-specific production acceptance gate.
- The standard operator now automatically rescues entirely empty task epochs
  through the existing permissionless `skip_empty_task_epoch` call (spec 46),
  including the RequireTranscript first-epoch case. It preflights all gates at
  one finalized block, runs once per task rather than per shard, and bounds
  retries with `OPERATOR_EMPTY_EPOCH_RETRY_BLOCKS` (default 20). Unknown state
  does not authorize a skip; runtime gates remain authoritative. This operator-loop
  change alone needs no runtime/protocol bump or calibration fingerprint change;
  the spec-49 bootstrap/client changes below have their own upgrade boundary.

### Security

- Spec 50 / FL protocol 11: require production DA commitments and abstain when
  DA cannot be verified; bind manifest checkpoint CID to the proposal.
- Require actual worker/verifier minimum reserves for new work; allow bond
  replenishment and retain worker reliability across registration changes.
- Retain verifier/challenger liabilities until terminal audit settlement;
  unbond timers alone no longer release liable reserves. Live upgrades require
  a full drain or testnet reset (ADR 0061).
- Authenticate vector preparation with a genesis-bound worker signature and
  authenticate threshold setup before bounded, expiring bootstrap polling.
- Regression tests added but not executed; compilation/live acceptance pending.

- Spec 49: a worker can no longer release its bond while an audit or reward
  settlement that may slash it is outstanding. `claim_unbonded_worker` fails
  with `WorkerLiabilityOutstanding` until `FlPow::OpenAuditWorkByWorker` and
  `Rewards::UnsettledEpochsByWorker` are zero; previously an audit left
  pending past `UnbondingDelay` (e.g. by a short verifier pool) let the
  worker unbond and escape the later audit-failure slash. Upgrading a live
  spec-48 chain requires draining open audits/settlements or a reset.
- Aggregation `complete_epoch_barrier` propagates a failed task-epoch advance
  instead of discarding it.

- Aggregator `Register` now requires a 32-byte `chain_pubkey` to carry an
  sr25519 `registration_signature` over the worker_id, epoch, key and declared
  shard, and keeps a worker_id bound to its chain identity across retained
  epochs. A holder of the shared `AGGREGATOR_AUTH_TOKEN` can no longer claim
  another worker's worker_id or chain key and lock it out of a round.
  Production (payload commitments required) rejects registrations without a
  signed account key. Substrate-backed workers and aggregators must upgrade
  together (`WorkerRegisterRequest` field 6, see `docs/COMPAT.md`).

### Protocol

- Runtime spec 49 / FL protocol 10 (unchanged), ADR 0060: V2 shards with a
  qualifying assigned cohort can bootstrap finalized preparation authority
  before commitment. Opening freezes unopened assigned siblings into the epoch
  barrier; closing commits still needs verified work. Empty attempts never mint
  a checkpoint/reward or slash a leader, completion cannot bootstrap new work,
  and empty-epoch rescue atomically archives live empty rounds. No storage,
  SCALE, call or receipt-domain change. Upgrade runtime and clients together.
- Worker/verifier fingerprint declarations use canonical H256 hex accepted by
  the actual Substrate SCALE codec, with shared Rust/Python golden coverage.
  This client-source change invalidates old calibration fingerprints; rerun
  fleet calibration after the final source/image/profile freeze.

- Runtime spec 48 / FL protocol 10 (unchanged): closes the `num_samples`
  reward-inflation channel (ADR 0059). The field is the reward-side
  contribution weight, yet admission bounded it only by
  `MaxSamplesPerRound` and the dataset commitment's `n_records` — nothing
  tied the claim to actual training volume, because the PoTT audit
  re-executes selected steps and never recounts samples. A worker could
  declare `num_samples = n_records` while training tiny batches and
  inflate its contribution score. When the commitment carries the PoTT
  binding, `num_leaves` provably equals `num_steps`, so
  `verify_commitment` now also requires
  `num_samples <= transcript_meta.num_leaves * MaxBatchSizePerStep` —
  new FlPow constant, runtime value 256 = `MAX_AUDIT_RECORDS_PER_ROUND`
  (a round whose per-step batch exceeds the reveal budget could never
  open an audit, so no defensible commitment can claim more samples per
  step). The whole budget is used rather than `budget /
  AuditedStepsPerRound` because the audit re-executes only `m` steps and
  an unaudited step may legitimately train on a full-budget batch.
  Commitments without `transcript_meta` skip the check, preserving legacy
  acceptance on non-`RequireTranscript` chains. New appended error
  `NumSamplesExceedsStepBudget`; no storage, SCALE layout, call index,
  event or wire-format change — `transaction_version` (2) and the
  protocol version are unchanged and every existing error index is
  stable. The Python client supports exactly spec 48 and mirrors the
  bound in `_encode_transcript_meta` so an indefensible claim fails
  locally instead of burning a submission.
- Runtime spec 47 / FL protocol 10 (unchanged): an audit-selected worker
  that never submits `commit_audit_reveal` is no longer a free
  `INCONCLUSIVE` (ADR 0058). `close_audit_vote` splits the inconclusive
  branch: a MISSING `AuditRevealDigests` entry is attributable worker
  silence — only the worker can write the digest and its whole
  first-write window is provably closed by the time the tally runs — so
  it now increments the new per-worker `MissedAuditReveals` map
  (saturating u32), feeds `note_worker_audit` a failed-audit observation
  into the chain reliability EMA, and slashes
  `MissedAuditRevealSlashBps` (500 bps) of the worker's
  `WORKER_RESERVE_ID` reserve via task-registry's new
  `slash_worker_bond`. A committed digest whose votes never reach quorum
  stays a pure inconclusive — envelope fetch/re-execution is off-chain
  infrastructure, never worker fault, so both hard invariants hold: the
  miss is priced but never becomes a fabricated FAIL, and the
  transport-failure path is untouched. New additive storage prefix
  `MissedAuditReveals` (drain-and-reset), appended events
  `FlPow.AuditRevealMissed` / `TaskRegistry.WorkerBondSlashed`, one new
  FlPow constant. Call indices, `transaction_version` (2) and the
  protocol version are unchanged. The Python client supports exactly
  spec 47.
- Runtime spec 46 / FL protocol 10 (unchanged): closes the
  `requireTranscript` first-epoch deadlock (ADR 0057). Dataset
  pre-commitments take effect at `task.epoch + 1` by design, so a fresh
  task's first epoch could never admit a commitment — every submission
  was refused as unauditable, `VerifiedV2CommitmentShards` stayed empty,
  `open_round` could never mint a participant set, and `task.epoch`
  could never advance. Task-registry adds `TaskEpochStartedAt`, stamped
  on assignment (manual and auto-assign) and re-stamped inside the
  single `advance_task_epoch_unchecked` path every advance shares, then
  reclaimed on `complete_task`. FlPow call index 20
  `skip_empty_task_epoch` is a permissionless crank that advances an
  `Assigned` task whose CURRENT epoch carries zero verified commitments
  once `EmptyEpochGraceBlocks` (runtime: 100 blocks ≈ 5 min) has
  elapsed — the exact inverse of `advance_task_epoch`'s gate, so it can
  never move an epoch that produced work and never bypasses a
  completion-request drain (`TaskCompletionPending`). New errors
  `EpochNotEmpty` / `EpochGraceNotElapsed` / `EpochStartUnknown` (a
  missing stamp fails closed — pre-spec-46 tasks are unstamped until
  their next advance) and the `EmptyTaskEpochSkipped` event. Call
  indices, `transaction_version` (2) and the protocol version are
  otherwise unchanged; the additive storage map needs no migration on a
  fresh testnet. The Python client supports exactly spec 46.
- Runtime spec 45 / FL protocol 10: evidence-domain and liveness hardening
  (ADR 0056). `ConflictingProposal` challenge evidence signs
  `conflict_evidence_digest` (`FLCHAIN-AGG-CONFLICT-V1` ‖ round context ‖
  alternative hash) — replayed receipt signatures are no longer valid
  equivocation evidence; the SCALE layout and all three evidence
  discriminants are unchanged. `open_round` requires a
  verified-commitment shard and dead shards now count toward the epoch
  barrier instead of wedging it; zero-opening attempts skip the
  withholding slash. Attestation committees are snapshotted at round open
  (new `RoundAttestationRoster` storage; drain-and-reset, no migration).
  Loss reports keep a 100-block post-finalization window that
  `settle_round` cannot close early. `create_task` rejects epoch 0.
  Determinate audit verdicts require the worker's `AuditRevealDigests`
  entry — missing reveal material closes inconclusive.
  `UnbondingDelayBlocks` is 33_600 (full equivocation-provable window);
  challenges refuse while `Paused`. Python: extrinsics carry a 128-block
  mortal era; malformed SS58/hex identities fail closed;
  `FLCHAIN_TRUST_WORKER_SHARD` is production-forbidden; DA fetches cap at
  64 MiB; the unverified legacy reveal peek is disabled in production;
  registrations must declare `chain_pubkey` in production; the legacy
  secure-agg round id binds the shard (`flchain-secagg-round-v2`);
  `generate_dh_keypair` returns `Result` instead of panicking. The Python
  client supports exactly spec 45.
- Runtime spec 44 / FL protocol 9 removes VSS from the production profile
  (ADR 0055). `GradientCommitment` drops the integer commitment, range proof,
  both mod proofs and the on-chain `gradient_norm_quantized`; FlPow call 0
  `set_public_params`, `TaskPublicParams`, `AllowDemoParams`,
  `allowInsecureDemoParams` and `PublicParamsStored` are gone;
  `transaction_version` is 2. There is no migration: drain and reset a
  spec-43 chain. The `privacy` crate keeps only `dp` and `secure_agg`;
  `vss_prover.py`, `ceremony.py`, `gen_params.py` and both ceremony verifiers
  are deleted, and the RSA ceremony (A3) is no longer a launch gate. Task
  `params_id` is an opaque task tag (`default_task_params_id`). Proto
  `GradientCommitment` reserves fields 5, 6, 7 and 14. The DP budget and
  `quantize_vector` stay; the DP helpers move to `flchain_fl.dp`. The Python
  client supports exactly spec 44. This lands before B4 calibration and is
  the new freeze line.
- Runtime spec 42 scopes tasks to one hardware class (ADR 0050). Workers
  and verifiers declare up to eight runtime fingerprints
  (`set_worker_runtime_fingerprints`, `set_verifier_runtime_fingerprints`).
  Assignment only schedules workers that declared the task policy's
  fingerprint and pins the resolved policy to the task; audit and challenge
  committees only draw verifiers that declared it, and the delegate-fallback
  latch counts matching verifiers only. Undeclared accounts are ineligible.
  The worker daemon and `verifier_loop` declare at start and refuse to start
  in production when that fails. The Python client supports exactly spec 42.
  Changes fingerprinted runtime sources: recalibrate.

### Security

- `Rewards::record_epoch_sketch_status` now accepts a legacy V2.0 sketch
  status only from the bonded leader of the live round on a shard the worker
  committed to, only for a worker with no V2.1 commitment, and only before the
  epoch's round is finalized or terminally failed. Before this, any account
  that posted an aggregator bond could mark any worker without on-chain
  verification `Verified` (dodging the missing-opening slash) or
  `SketchMismatch` (slashing an honest worker). New rewards `Config` item
  `LegacySketchReporter` (runtime: `Aggregation::is_legacy_sketch_reporter`)
  and appended errors `NotLegacySketchReporter` / `SketchRoundTerminal`. No
  storage or call-signature change.

### Release

- Release defaults move from the never-published `v0.4.0` to `v0.5.0`, the
  release whose freeze target resolves to the runtime spec / FL protocol in
  `protocol/current-capabilities.json` on the tag commit (see
  `docs/RELEASE.md` for the current posture):
  `scripts/lib/release-assets.sh`, `scripts/setup.ps1`, every Compose image
  default, `docker/compose.env.example` and `flchain-fl` 0.5.0. The package
  version is part of the runtime fingerprint, so this lands before B4
  calibration. README, CLAUDE.md, `docs/RELEASE.md`, `docs/DEPLOYMENT.md` and
  `docs/ARCHITECTURE.md` drop the stale "spec 40 line" / "fixed v0.4.0
  release" wording.

### Research

- Add a source-pinned, local CPU audit campaign with complete-round costs,
  controlled skip/splice/fault fixtures, private reveal replay, and public
  evidence-integrity checks. The initial 20-round honest pilot and 16-case
  counterexample smoke are L0 evidence only. The baseline auditor accepts
  locally valid spliced trajectories even with their adjacent steps selected.
  The seven expected-failure contracts it recorded are now all fixed and run
  as ordinary regression tests: the splice and error-label contracts by
  ADR 0042, epoch-bound seeds by ADR 0043 and update-root binding by ADR 0045
  (`experiments/audit_campaign/test_campaign.py` has no remaining `xfail`).
  The L0 numbers still describe only the locked `aeb4faa` baseline. See
  `reports/audit_campaign_v1/README.md`.

### Security

- `RoundCheckpoint.from_json` no longer calls an unbounded `gzip.decompress`
  on leader-written DA checkpoints. Decompression streams through
  `zlib.decompressobj(wbits=31)` with `max_length` and rejects output above
  `MAX_CHECKPOINT_BYTES` (512 MiB, `FLCHAIN_DA_CHECKPOINT_MAX_BYTES`), so a
  small gzip bomb can no longer exhaust a verifier's or leader's memory.
  `fetch_manifest_checkpoint` checks the manifest's declared checkpoint and
  chunk sizes against the same cap before fetching; an over-cap checkpoint
  is `unavailable` (verifier abstains), never a DA `mismatch`.
- `binding::verify_coordinate_opening` (pallet-aggregation
  `submit_openings`) and its Python twin `sketch.verify_coordinate_opening`
  now take `vector_len` and require a canonical path: `index < vector_len`,
  exactly `ceil(log2(vector_len))` siblings (`merkle_proof_depth`) and a
  self-paired odd node's sibling equal to itself. They used to walk a
  sibling list of any length, so a worker could build an `update_root` that
  embeds one coordinate index at several depths and choose which value to
  open after the opening coordinates were derived. Honest proofs from
  `coordinate_merkle_proof` are unchanged; no wire, storage or golden-vector
  change.
- `scripts/check_prod_spec.py` now rejects the public-testnet seed audit
  policy (`[1;32]` runtime fingerprint, `[2;32]` manifest hash) instead of
  warning about it. Since spec 42 no verifier declares the seed fingerprint,
  so a chain launched with it can never draw an audit committee and withholds
  every audited round's reward. `--allow-seed-audit-policy` downgrades it to a
  warning; CI, smoke and the pre-B4 release gate pass it until a calibrated
  policy replaces the seeds. `validate_deployment_env.py --mode production`
  uses the strict default.
- The aggregator reads `FLCHAIN_DEPLOYMENT_MODE` in one place
  (`_deployment_mode` / `_is_production`), validated by
  `normalize_deployment_mode`. A typo such as `prod` used to read as "not
  production" and skip every production gate; the aggregator now refuses to
  start instead. `leader_loop.py`, `auditor_settle_loop.py` and
  `deploy_task.py` validate the mode the same way. Exception handlers that
  turn an infrastructure fault into a gRPC status, a retry or a silent
  fallback now log the original exception type and message.
- **Breaking: PoTT v4 (ADR 0052), `FL_PROTOCOL_VERSION` 8, runtime spec 43.**
  Transcript states now hold only trainable (`requires_grad=True`)
  parameters; frozen parameters are bound once per round by a `frozen_root`
  in the hyper preimage. Before this a 1B-base LoRA round needed ~1 TB of
  retained state, so it claimed no transcript and a `RequireTranscript`
  chain rejected every commitment. Optimizer states are hashed losslessly
  (typed IEEE-754 bit patterns, `step` as u64), which closes the fixed-point
  free cell and lets the auditor restore them exactly. A verifier whose own
  frozen parameters differ from the committed `frozen_root` abstains, and
  the production verifier pins its own `frozen_root` in the chain-bound
  profile so a worker's made-up base FAILs.
  AdamW is still not auditable (ADR 0051). Changes fingerprinted sources:
  recalibrate; calibration bundles move to schema 4.
- The runtime profile supports a deterministic CUDA execution device
  (ADR 0050 CUDA section, first target NVIDIA L4). `FLCHAIN_EXECUTION_DEVICE`
  (`cpu` default, or `cuda`) chooses the device; it is never auto-detected and
  a `cuda` host without a GPU refuses to start. On CUDA every process turns
  on `torch.use_deterministic_algorithms`, cuDNN deterministic/no-benchmark,
  TF32 off for matmul and cuDNN and `highest` float32 matmul precision, and
  needs `CUBLAS_WORKSPACE_CONFIG=:4096:8`. The fingerprint records the exact
  GPU name (not only its compute capability), CUDA and cuDNN versions and the
  driver major version, and `validate_runtime_profile` rejects a CUDA profile
  with any of those switches off. The first trainer of each configuration
  runs one step twice from the same state and must match bit for bit.
  CPU profiles keep their previous shape. LoRA profiles bind their base
  model identity (`model_identity`).
- The calibration harness now applies the numeric profile for every model.
  It used to build `mnist-cnn` without it, so under portable numerics the
  harness ran with oneDNN on while workers and verifiers ran with it off.
  Changes fingerprinted sources: recalibrate.
- Step replay also enumerates *standalone gate ties* (ADR 0048): an
  element of a ReLU input within tolerance of zero, in a ReLU no max-pool
  follows, is replayed both as computed and with its gate on the other side
  of zero. The `cpu-v3` fleet validation failed one honest round on exactly
  this (`mnist-cnn` classifier, Intel +4.8e-8 vs AMD −1.0e-7, deviation
  2.88e-4 > ε 1.23e-4). Changes fingerprinted replay sources: recalibrate.
- Step replay enumerates *gate ties* (ADR 0048): an all-zero max-pool
  window behind a ReLU whose input is within tolerance of zero is replayed
  both as computed and with that position passing its ReLU and winning.
  The `cpu-v2` fleet validation failed one honest round on exactly this
  (Intel +9.3e-8 vs AMD −7.5e-8 pre-activation, deviation 1.97e-4 > ε
  1.23e-4). Behind a ReLU the tie tolerance now scales with the larger of
  the pool input and the pre-activation. Changes fingerprinted replay
  sources: recalibrate.
- The `lora` model family now trains with SGD with momentum instead of
  AdamW, so PoTT v3 can audit its optimizer-state continuity (ADR 0049).
  The default learning rate moves from `5e-4` to `3e-2`. A runtime profile
  that names any optimizer outside `AUDITABLE_OPTIMIZERS` (`SGD`) is
  rejected, so no calibration policy can be issued for AdamW. A production
  worker whose optimizer is not auditable refuses to train.
- The Python package (still 0.4.0) removes the Flower adapter's pseudo-verification gate. A
  normal `FitRes` cannot reproduce the salted V2 update Merkle root, so
  `FedAvgChain` now rejects production mode, all legacy chain lookup arguments,
  and worker metrics named `model_update`, `verified`, `update_root`, or
  `commitment_ref`. Security- and reward-bearing rounds must use the
  authenticated gRPC aggregator.
- The simulation adapter freezes a server-owned positional parameter schema
  from `initial_parameters`, ordered names, shape, dtype, vector length, and a
  matching model-version root. Missing/extra tensors, schema mismatches,
  unsupported dtypes, NaN/Inf, malformed counts, stale roots, and non-finite
  evaluation values reject the complete client result.
- **PoTT v3 binds optimizer-state continuity (ADR 0049).** Before this, a
  worker using a stateful optimizer (`mnist-cnn` SGD momentum) could steer
  its submitted update anywhere while every audited step re-executed
  exactly. It did this by choosing the momentum buffer before each step, or
  the round's starting buffer. Workers now clear the optimizer state at the
  start of every PoTT round, and each audited step's reveal opens the
  successor optimizer state that the next leaf already commits. The auditor
  FAILs a round whose step 0 optimizer state is not empty
  (`optimizer_state_not_reset`), whose successor opening is missing or does
  not hash to the next leaf (`malformed_reveal`,
  `optimizer_successor_mismatch`), or whose re-executed optimizer state is
  off by more than `ε / lr` or has another layout (`optimizer_state_mismatch`).
  AdamW continuity stays INCONCLUSIVE. Leaf format, roots, SCALE and runtime
  spec are unchanged. The calibration bundle moves to schema 3, which records
  the successor state and measures the combined deviation. The two
  strict-xfail optimizer contracts in `experiments/audit_campaign` now pass.
  `pott.py`, `pott_session.py`, `step_reexec.py` and `transcript_audit.py`
  are fingerprinted runtime sources, so every ε calibration must be
  regenerated on this auditor.
- **Breaking: `FL_PROTOCOL_VERSION` 7, runtime spec 41.** The v3 reveal's
  mandatory `optimizer_after` field would make a v6 auditor FAIL an honest
  v3 worker as `malformed_reveal`, so the protocol version moves with it and
  v6/v7 peers now refuse each other. Completion receipts, threshold-unmask
  messages and audit reveals are stamped 7; the Python client supports only
  spec 41. The aggregation pallet accepts `SelectiveOmissionV3` completion
  evidence under protocol 7 with its protocol-6 meaning; protocol 8+ still
  fails closed.
- **Breaking (production aggregators): S6b exclusion is now fail-closed in
  `FLCHAIN_DEPLOYMENT_MODE=production`.** Enforcement no longer depends on
  `AGGREGATOR_ENFORCE_EXCLUSION`: production always enforces it, and setting
  that variable to anything other than `1` is a startup error, as are
  `AGGREGATOR_RECEIPT_CONTEXT=0` (the refresher is the only writer of the
  verdict cache) and a non-positive `AGGREGATOR_ROUND_ABORT_SECONDS`. A round
  whose chain verdict misses `AGGREGATOR_EXCLUSION_WAIT_SECONDS` is no longer
  folded unexcluded; it keeps waiting and is abandoned at the hard abort cap
  (new counter `rounds_abandoned_exclusion_verdict_missing`, exported as
  `flchain_rounds_abandoned_exclusion_verdict_missing_total`). The production
  aggregator overlay pins both flags to `1`, and
  `scripts/validate_deployment_env.py` rejects production aggregator envs
  that disable them. Local/devnet behaviour is unchanged: opt-in, and a late
  verdict still degrades to observe-only.

  The verdict cache is bound to the round attempt it was read for: switching
  receipt context drops it, and a verdict read for a different attempt is
  stored as unknown. The refresher reads `RoundExcluded` at the same
  finalized head as the round/attempt authority (production stays unknown
  when no finalized head is available), and the hard abort cap is checked
  before the soft verdict wait, so a wait longer than the cap cannot outlive
  it. Non-finite abort caps (`inf`, `nan`) are rejected by the aggregator and
  by the deployment validator. A cohort S6a could not score (`RoundExcluded`
  absent: fewer than `MinRobustCohort` = 5 workers, while `MinWorkersPerShard`
  is 3) is still folded, but now counted as `rounds_folded_unscored_cohort`
  and logged as `exclusion_cohort_unscored`, so the coverage gap is visible.

- Past the exhaustive tie cap (4 windows / 16 branches), step replay runs a
  bounded search guided by the worker's claimed state (up to 16 windows,
  96 replays; ADR 0048). The portable-numerics probe hit an honest step
  with 5 tied windows / 256 branches twice in 240 audited steps. A claim
  within epsilon of any replay tried passes (under PoTT v3 with the
  optimizer state of that same replay) and counts as re-executed; a search
  miss still abstains and never fails. Changes fingerprinted replay sources: recalibrate.
- Step replay enumerates near-tied max-pool winners (ADR 0048). A window
  whose top two inputs are a few float32 ulps apart can pick a different
  winner on AVX-512 and AVX2 hosts. This made one honest step in the first
  fleet calibration deviate by 2.3e-4 against at most 1.8e-7 for the others,
  which blocked ε. The auditor and the calibration harness now accept the
  closest genuine branch. Positions equal in every channel (flat background)
  are not ties. Past the cap the coordinates upstream of the tied pools
  abstain (invariant 5), while every branch-independent coordinate must
  still match, so a fabricated step still FAILs. Runtime fingerprints
  change; recalibrate.
- The runtime fingerprint no longer hashes torch's host-detected
  `CPU capability usage` line, so one image fingerprints identically on
  Intel and AMD hosts.

- **Runtime spec 40: the VSS range/mod NIZKs are no longer verified on
  chain (ADR 0047).** Measured at the production 2048-bit width, one
  submission's verification took ~1.25 s in wasm32 against a 120 ms weight and
  a 750 ms normal-class block budget. That was a launch blocker in either
  direction: under-charged it lets any worker stall blocks, and charged
  honestly no commitment fits a block. The proofs bind only the spec-39
  telemetry scalar that no security or reward decision reads, so removing the
  check loses nothing. Proof bytes, SCALE layout, call indices and error
  variants are unchanged. Proofs are still decoded and claim-checked, and the
  `submit_commitment` non-storage weight drops to 20 ms. Python clients now
  accept exactly spec 40. The protocol manifest records
  `vss_nizk_onchain_verification: false` and fails CI if verification returns.
  Existing ε calibration artifacts must be regenerated on the spec-40 image.

- PoTT audits now check trajectory continuity (ADR 0042). A worker's
  transcript opening (reveal v2) carries the hash-only preimage of every
  committed leaf. The auditor rebuilds `transcript_root` from it and requires
  each step to start from the previous step's committed parameter state. This
  closes the campaign's Merkle-splice counterexamples, which previously passed
  even with adjacent steps audited, for every sampled step set. Mislabelled
  reveals now fail once the chain binding matched. A pre-v2 reveal can no
  longer PASS; it is INCONCLUSIVE. Leaf format, roots, runtime spec 39 and FL
  protocol 6 are unchanged. Final-state/update binding and optimizer-state
  continuity remain open.
- The PoTT round seed is now bound to the audited epoch (ADR 0043). The
  reveal opens the seed's beacon; the auditor recomputes the seed for the
  audited task/epoch/shard and requires the beacon to equal the DP envelope's
  validated chain beacon. An old round's transcript re-committed for a new
  epoch now fails, which closes the campaign's `replay_new_epoch`
  counterexample.
- Training off the chain-pinned execution profile is now slashable
  (ADR 0044). Before, a self-consistent transcript with cheaper
  hyperparameters (for example a smaller batch) made verifiers abstain, so it
  was never slashed and was paid whenever unaudited. A fingerprint-matched
  verifier now returns FAIL, and a production worker refuses to start when
  its runtime fingerprint differs from the task's chain policy.

- The submitted update is now bound to the audited trajectory (PoTT v2,
  ADR 0045). State hashes become coordinate-openable, and an audit opens 16
  beacon-selected coordinates of the committed update and of the start/final
  states, then checks `update ≈ clip · (θ_k − θ_0)`. An honestly trained worker
  that submits a different update now fails the audit, which closes the
  campaign's last open contract (`final_update_mismatch`). For v2 transcripts
  a missing skeleton, beacon or update opening is a FAIL, not an abstention,
  and a v1 transcript under a calibrated policy is off-profile.

- Workers no longer take the global model on the aggregator's word
  (ADR 0046). Each epoch's starting model is rebuilt from the chain
  (`FinalizedEpochRounds`, round outcome, DA manifest hash chain) and loaded
  as `init + verified delta`. Production skips an epoch it cannot verify.
  Audits now FAIL a round whose opened start state is not the canonical
  global model, so starting from a stale or poisoned base model is no longer
  a way to pass. New production settings: `FLCHAIN_GLOBAL_DA_URL|DIR` for
  workers; `VERIFIER_DA_*` is now also required for PoTT verifiers.

### Operations

- `scripts/gcp/fleet_calibration.sh` automates the two-host ε calibration
  campaign (B4) on Google Compute Engine: an Intel/AMD host pair, both
  directions, a digest-pinned image, IAP-only VMs with a pull-only service
  account, and private bundles that never leave the VMs.
- Runtime spec 39 reclassifies `gradient_norm_quantized` as untrusted
  worker telemetry. Its existing VSS proofs still bind and bound the chosen
  scalar, but FlPow no longer uses it for self-history rejection, cohort audit
  selection, rewards, reputation, or slashing. Legacy cohort storage is
  retained only for decode compatibility and drained without action; FL wire
  protocol 6 is unchanged.
- Local training, DP noise, scalar/vector quantization, VSS proof preparation,
  and direct submission now reject NaN/Inf loss, gradients, parameters, norms,
  sigma, and vector values before privacy spend or publication.
- Python RDP accounting now validates positive finite sigma, a non-empty strictly
  increasing finite alpha set, non-negative integer steps, and finite
  non-negative restored state before mutating the live privacy budget.
- V2 round inputs are validated before training or payload preparation. Top-k
  error feedback is now shard-local and transactional, carries clipping and
  quantization loss forward, and advances only after the chain commitment is
  accepted. The later aggregator delivery receipt is not yet part of that
  experimental state transition.
  Because its transform/residual state is not yet protocol-bound and durable,
  production workers now reject top-k compression instead of presenting the
  experimental path as auditable.

### Changed

- The `flchain-fl` Flower extra now supports Flower `>=1.27,<1.28` only.
  The deprecated `FedAvgChain` name remains a concrete `FedAvg` subclass for
  simulations, reads `FitRes.parameters`, and returns Flower `Parameters`.
  Fit aggregation is uniform by default or uses an explicit server-owned
  client-weight map; worker-reported loss and sample counts never choose model
  weights. A dependency-complete Flower 1.27 CI job enforces this API contract.
- The honest worker telemetry is defined precisely as the DP-noised,
  fixed-point arithmetic mean of per-optimizer-step post-clipping gradient L2
  norms; it is not sample-weighted and is not proof of full-round training.
- Python clients accept exactly runtime spec 39 by default, failing closed on
  both older and unknown newer policy semantics. Sampling-rate declarations
  round upward to milli-units and only the supported RDP accountant id is
  accepted. Torch trainer tests
  and the Opacus conservatism comparison run in a dependency-complete CI job
  against the published Torch 2.10.0 combination instead of being silently
  skipped.
- Privacy documentation and reports now distinguish default scalar-policy
  bookkeeping from optional, explicitly executed Opacus DP-SGD; neither the
  attestation nor its budget counter proves that DP-SGD ran.
- Worker and round-leader defaults now use the 256-coordinate `demo-v2`
  fixture, which satisfies the runtime V2 sketch floor. Fleet calibration and
  deployment preflight support the same model; the 9-coordinate `demo` fixture
  remains available only when selected explicitly.

## [v0.4.0] - 2026-08-31

> **Not published.** This section was prepared for v0.4.0, but no `v0.4.0`
> tag, GitHub Release or GHCR image exists yet; the latest published release
> is `v0.3.0`. Until v0.4.0 is cut, the defaults that point at it (setup
> scripts, Compose image tags) cannot be used, and the source build in
> `docs/DEPLOYMENT.md` is the deployment path. The heading format is kept
> because `release.yml` matches it when the tag is eventually pushed.

### Distribution

- Ordinary setup now consumes manifest-listed, SHA-256-verified release assets
  for a fixed version. It no longer installs Rust or invokes Cargo/Maturin
  unless a developer explicitly sets `FLCHAIN_BUILD_FROM_SOURCE=1`.
- Default and per-host Compose files now use the four versioned GHCR runtime
  images and contain no source-build metadata. Dedicated build overlays retain
  the developer workflow, while production remains digest-pinned.
- One release workflow now gates and assembles Linux/macOS node binaries,
  Python 3.11--3.13 privacy wheels, multi-architecture role images, a canonical
  public-testnet raw chain spec, compatibility metadata, and checksums before
  creating the GitHub Release. Mutable `latest` artifacts are not published or
  consumed.
- Release CI now generates that raw chain spec from strict public repository
  variables only: one non-zero sudo AccountId plus validator account, Aura,
  and GRANDPA public keys. Duplicate identities, an all-zero value, a sudo /
  validator role overlap, partial input, and mixed public/legacy input all fail
  closed without echoing operator values. Legacy mnemonic/SURI variables
  remain available only for trusted offline generation, so the release job
  never receives private chain authority material.
- Native Linux node assets now encode their GNU libc floor in the filename:
  glibc 2.35 for x86_64 and glibc 2.39 for aarch64. Release CI verifies the
  exact build-runner baseline, while setup rejects musl, unknown libc, and an
  older glibc before download instead of selecting an incompatible Ubuntu GNU
  binary. Unsupported hosts use the digest-pinned node image.
- Node-only Unix setup now creates no Python environment and its checksum-only
  resolver is fixed to the release declared by the checkout. Native Python
  roles require an explicit convenience acknowledgement, consume a
  manifest-listed `uv.lock`, install exact hash-locked wheel dependencies, and
  write a release/role/asset-hash receipt. Aggregators reject Torch; workers
  pin CPU-only Torch 2.10.0 and reject CUDA. The Torch wheel is explicitly not
  claimed as cross-platform manifest/hash-verified, so production remains the
  role OCI image pinned by digest.

### Fixed

- Multi-shard protocol-6 rounds now compare each finalized threshold release
  plan with that shard's projection of the task/epoch survivor union. Healthy
  sibling-shard participants no longer cause a false cohort mismatch, scalar
  readiness is likewise cohort-scoped, while current-attempt authentication
  and the frozen contribution context remain unchanged.
- Live daemon submissions now preserve and decode the structured pallet/error
  identity of an executed `ExtrinsicFailed` event across SCALE wrapper shapes.
  Only an exact FlPow `VrfProofInvalid` rejection is retried with a freshly
  bound VRF; other deterministic rejections remain fail-closed. Bounded worker
  logs retain the complete actionable error, and a Rust/Python golden vector
  locks the submission-context hash shared by both implementations.
- The live V2 smoke uses a deterministic 256-coordinate `demo-v2` fixture and
  preflights each per-shard vector width against the task's `sketch_dim` before
  starting daemons. The original 9-parameter demo was correctly rejected as
  `VectorMetaInvalid` by the production sketch-admission bound.
- Runtime spec 38 makes protocol-6 threshold unmasking reachable from ordinary
  task assignment. Every shard is scheduled to three distinct worker
  identities, capacity is solved with a deterministic bounded max-flow matcher,
  and both manual and automatic assignment reject partial cohorts. Commitment
  admission fails closed for legacy singleton assignment state. The existing
  `TaskAssignments` SCALE layout and FL protocol version 6 are unchanged;
  persistent testnets require the ADR 0039 drain/reset procedure. The live
  smoke matrix now preflights finalized three-worker cohorts (six workers for
  two shards) and requires a signature-valid protocol-6 completion receipt
  from every worker.

### Runtime spec 37 / FL protocol 6: dual-secret threshold unmasking

- Added the append-only `PrepareThresholdUnmask`, `ExchangeThresholdShares`,
  `GetThresholdUnmaskPlan`, and `RevealThresholdShares` RPC lifecycle. One
  frozen same-shard cohort/context is scoped to the committed
  `(task, epoch, shard)` contribution and is reused across aggregation retries.
  Append-only `PrepareThresholdUnmaskResponse.setup_chain_round_id` field 8 and
  `setup_attempt` field 9 return the original setup attempt while every later
  request still authenticates the current finalized receipt and assignment;
  a committed payload cannot silently re-key. The cohort binds each worker's
  chain account, masking X25519 key,
  Ed25519 share-signing key, independent relay X25519 key, chain round/attempt,
  threshold and canonical non-zero holder ID. The GF(2^8) Shamir backend caps a
  cohort at 255 holders. Append-only
  `ParticipantKeyBundle.key_binding_signature` field 7 carries the original
  chain-account binding so every holder verifies the full roster and rejects
  relay key substitution. The setup request's append-only
  `self_mask_commitment` field 13, roster field 8, setup signature and cohort
  hash bind the same domain-separated commitment to the dealer's independent
  self-mask seed. Setup retries compare semantic bundle fields rather than raw
  sr25519 signature bytes: another valid signature over the unchanged tuple is
  idempotent, the first accepted-and-persisted signature remains frozen, and
  any signed-field change is rejected.
- Each dealer independently shares its pairwise masking X25519 secret and
  self-mask seed. Dealer signatures bind protocol, genesis, task, epoch, shard,
  chain round, attempt, cohort, threshold, secret kind, dealer and intended
  holder. Rust/Python cross-language vectors lock the v2 transcript and reject
  wrong context, kind, attribution, signature, duplicate ID and insufficient
  threshold.
- Fixed cross-language pairwise-mask derivation for Python `cryptography`
  X25519 objects. Its HKDF info now matches Rust `expand_mask` exactly by using
  Rust `put_part` framing for round, mask width and context; previously the
  object-key path could disagree with the recovered raw-key path. A fixed
  Rust/Python golden vector locks object, raw and threshold-recovered key
  equivalence.
- Dealer-to-holder distribution is end-to-end encrypted using a relay X25519
  key that is distinct from the masking key, domain-separated HKDF, and
  ChaCha20-Poly1305 with immutable attribution/context as associated data. The
  aggregator sees only opaque envelopes. Each holder decrypts and fsyncs its
  share before ACKing the canonical envelope hash; masked input cannot cross
  the frozen cohort's durable ACK barrier early. Append-only
  `ExchangeThresholdSharesRequest.request_signature` field 10 binds each exact
  upload/fetch/ACK request and full frozen cohort hash to the caller's frozen
  `AccountId32`, so a shared bearer token cannot impersonate another dealer or
  holder and a truncated context-id collision cannot replay across cohorts.
- Reveal authorization now comes from one chain-backed GRANDPA-finalized,
  immutable survivor/dropped plan. Append-only
  `GetThresholdUnmaskPlanResponse.release_chain_round_id` field 9 and
  `release_attempt` field 10 bind the actual release attempt together with its
  exact finalized block hash; workers resolve that historical canonical state
  instead of racing the latest head. Pairwise-DH recovery
  is legal only for a dropped dealer. Plan admission requires
  `max(ceil(2n/3), share_threshold + 1)` survivors, retaining enough other
  holders to reconstruct after one post-plan survivor outage. A survivor releases only its independent
  self-mask seed, directly when available or through threshold fallback after
  post-plan unavailability. The coordinator permanently rejects releasing both
  secret classes for the same dealer/plan and verifies that a reconstructed DH
  secret reproduces the frozen public key. Direct and threshold-reconstructed
  self seeds must both open the dealer's frozen self-mask commitment. Scalar
  self masks use the independent `FLCHAIN-SELF-MASK-SCALAR-V1` transcript
  instead of vector coordinate zero, closing a dropped-worker coordinate leak
  through the public norm path.
- A worker now submits and receives a durable ACK for its exact seed-bound
  sketch opening before polling or revealing the immutable threshold plan. The
  aggregator independently refuses to freeze that plan until every proposed
  survivor in the frozen cohort has a durable opening. A process that dies
  before its opening can therefore still be excluded; it cannot become an
  unrecoverable plan survivor in the upload/opening gap.
- Protocol 6 makes omission evidence completion-scoped. Per-chunk V3 signatures
  retain payload-protocol-5 transport/recovery semantics and are not slashable
  under the current runtime. Only after every ordered chunk is durable, their
  SHA-256 matches the finalized commitment's `masked_payload_hash`, and the
  same worker's opening is durable does `SubmitSketchOpening` return a V3
  completion receipt (`scope=chunk`, `chunk_index=u32::MAX`, full payload hash,
  exact `payload_root`, protocol 6). The worker persists that explicit receipt
  before proceeding. `SelectiveOmissionV3` at protocol 6 accepts only this
  sentinel form, joins the unique commitment and exact current-attempt on-chain
  `RoundOpening`, and rejects the unversioned legacy omission variant. A worker
  can therefore neither frame a leader with one accepted chunk nor by
  withholding its own opening. This completion evidence is currently a
  defensive consistency path: legal `close_openings` transitions already put a
  worker with that opening into `RoundParticipants`, while the omission
  challenge requires participant absence. Direct proof that every accepted
  payload influenced the off-chain aggregate, plus one explicit post-settlement
  challenge/receipt-retention cutoff, remains follow-up work.
- Production recovery fails closed when cohort, envelope, holder ACK, plan or
  reveal state is unavailable or contradictory. Production setup also requires
  the current chain-refreshed finalized receipt `(round, attempt)` context;
  absence returns gRPC `UNAVAILABLE`, while mismatch is rejected. Production
  authoritative admission also requires a usable `CHAIN_SIGNER_URI`; missing
  signer material or a runtime signing failure aborts before any scalar,
  chunk, opening, or finalization mutation is acknowledged. The
  historical value-based `RevealUnmaskShares` and vector-stream
  `RevealVectorUnmask` messages remain separately decodable but are not
  protocol-6 fallbacks.
- Worker durable state records exact contribution metadata and uses
  contribution-scoped mask/relay keys and self seeds. Worker and aggregator
  threshold state are both pruned only after GRANDPA-finalized
  `is_task_epoch_settled(task, epoch)` returns exactly true; process-wide epoch
  high-water marks and `SESSION_RETENTION_EPOCHS` are not threshold deletion
  authority. False, malformed or failed reads retain state. The long-lived
  identity key remains, and the aggregator persists the complete retained
  journal before removing memory/secrets; persistence failure faults the relay
  closed. Raw prepared vectors, chunks, salts and replay metadata are likewise
  retired only after exact finalized settlement through a crash-convergent
  rename/fsync tombstone. The aggregator deletes large settled inputs and
  secret-bearing relay state but retains a compact, integrity-checked
  `(task, epoch)` tombstone so restart cannot admit or fold that contribution
  again.
- Restart recovery now covers the irreversible commitment and admitted data
  plane. Workers persist `threshold_context_id`, atomically seal a complete
  prepared-payload replay envelope before chain submission, reload it at daemon
  startup, and re-drive only after current finalized assignment/context checks.
  Each dealer atomically stores the complete two-secret encrypted envelope
  batch before uploading any member, so a crash cannot combine shares from two
  Shamir polynomials. Aggregators journal validated scalar submissions, vector
  chunks, sketch openings, seed and survivor/drop phase before acknowledging
  them. Two-phase finalization records an applied-round marker in the model
  checkpoint before active inputs are retired, preventing both lost survivor
  payloads and duplicate model application after a crash.
- Runtime `spec_version` is 37, `FL_PROTOCOL_VERSION` is 6, and Python clients
  require spec 37. No SCALE storage layout, pallet call index,
  aggregation-receipt byte layout/domain, audit-reveal schema or audit
  signature-domain change occurs; the existing V3 receipt fields gain the
  protocol-6 completion-only interpretation above. The still-V5 audit envelope
  family now binds FL protocol field
  6 instead of 5, so its pinned exact digest rolls from
  `393deaec61476a5dc3e4b4791bc83dbaaaab3d49855ed70c8df1d0a82ecc0694`
  to
  `4eb4c97dfd0d6677f7cdc98ac01853b4280c4c492a59160c4848dbb76cace850`.
  No migration can synthesize encrypted envelopes, durable ACKs, a finalized v6
  plan or rewritten audit object for a live v5 round: drain, reset the testnet,
  and upgrade all runtime/worker/aggregator components together. The calibrated
  runtime source closure now includes `fl/flchain_fl/threshold_unmask.py`, so
  regenerate runtime fingerprints/manifests. Do not mix v5/v6 participants in a
  live round. See ADR 0038.
- The protocol manifest now parses every real `protocol_version` field across
  all `proto/*.proto` files, records message/field/type/default inventory, and
  rejects comment-based or otherwise unparsed occurrences. Freshness tests
  compare that source inventory with the checked-in Python descriptors and pin
  the setup/roster self-mask commitments, exchange request signature, and
  setup/release attempt field numbers. Shared golden vectors compare worker,
  aggregator and relay cohort/plan encodings plus exchange and self-mask
  digests, so a one-sided transcript or generated-stub drift cannot silently
  pass.
- Repository tests cover protocol and restart/fail-closed behavior; no real
  multi-machine holder-independence, partition, availability or soak result is
  claimed.

### FL-006 / runtime spec 36 / FL protocol 5: chain-anchored remote audit reveals

- FlPow adds `AuditRevealDigests`, event `AuditRevealCommitted` and signed call
  19 `commit_audit_reveal`. A first non-zero digest may be written only by the
  audited worker for a fully bound pending audit before
  `AuditVoteCommitDeadlines`, while verifiers can still commit a verdict. An
  existing identical digest is an idempotent reconciliation after the
  first-write committee/deadline checks; a different digest is always
  `AuditRevealDigestConflict`. Terminal base/challenge cleanup removes the
  digest with the other immutable audit bindings.
- Protocol 5 replaces the production reveal boundary with the finite
  `flchain-dp-audit-reveal-v3` envelope signed under
  `FLCHAIN-AUDIT-REVEAL-ENVELOPE-V2`. The canonical context binds chain genesis,
  raw worker `AccountId32`, audit key, stored beacon/leaf count and selected
  steps, exact integer audit policy, and update, masked-payload, transcript,
  training and optional vector-payload roots. The chain stores
  `SHA256(exact signed envelope bytes)`; re-encoding equivalent-looking JSON is
  not an interchangeable retry.
- Python chain clients expose strict 32-byte `get_genesis_hash`, immutable
  `AuditRevealContext`, digest lookup and digest commit APIs. Substrate obtains
  one GRANDPA-finalized head and pins every context read to that exact hash;
  missing state returns no context and malformed/contradictory state raises a
  typed error. Neither outcome can become PASS or worker FAIL.
- Workers fsync the exact signed envelope before call 19, wait until its digest
  is visible at a finalized head and only then publish those same bytes.
  Verifiers fetch non-destructively and require chain digest, context and
  signature equality before re-execution. Disclosure accounting is journaled
  before a possibly visible remote write, and exact retries never re-sign.
- Added a role-scoped S3-compatible reveal store. Objects are namespaced by the
  connected genesis hash and a domain-separated opaque worker prefix, created
  conditionally and checked for expected bucket owner, HTTPS/TLS, bounded
  length, provider checksum, independent digest metadata and one exact SSE-KMS
  key. Worker, verifier and janitor operations are separate roles. S3/IAM/KMS
  remain trusted control planes; SSE-KMS is not committee-only client-side
  encryption, and absence has no cryptographic fault attribution. Store/RPC/KMS
  failure remains `INCONCLUSIVE`/abstention.
- The production bucket policy enforces conditional creation with both
  `s3:if-none-match` and `s3:ObjectCreationOperation`. COMPLIANCE Object Lock
  intentionally makes a version-specific janitor delete return 403 until
  retention expires; cleanup remains queued and retries later. An unversioned
  delete marker is not accepted as early deletion because it only hides the
  retained version from ordinary GET.
- Split the AWS reference deployment into one shared base stack per
  chain/region and one uniquely named writer stack per worker. The base attaches
  policies to distinct `ReaderRoleName` and `JanitorRoleName` values and rejects
  equality; each writer stack uses only `BaseStackName`, `WriterRoleName` and
  one `WorkerPrefix` to import the same bucket, owner, KMS key, genesis and
  audit-reveal prefix. Writer roles cannot be reused by readers, janitors or
  other workers; deployment acceptance must audit cross-stack policy
  attachments. CloudFormation exports are same-account/same-region only;
  cross-account roles need a separately reviewed KMS key policy and are not
  supported by the reference templates. The janitor policy has no
  `s3:DeleteObject` permission.
- Production worker/verifier/operator environments now require
  `FLCHAIN_AUDIT_REVEAL_STORE=s3`, a DNS-compatible bucket, 12-digit expected
  owner, explicit region, customer-managed KMS key ARN and a canonical
  1..3650-day minimum retention target. Custom endpoints require HTTPS and an
  explicit CA bundle. The read-only S3/KMS preflight and checked-in
  base/writer CloudFormation templates validate the intended control shape;
  offline checks do not claim cloud permissions, durability, multi-host
  acceptance or soak. HTTPS/CA and fake-S3/MinIO compatibility also do not
  certify a custom endpoint's `If-None-Match`, current-version or policy-key
  semantics; those require independent acceptance, which the current
  production gate does not provide.
- Runtime `spec_version` is 36, `FL_PROTOCOL_VERSION` is 5 and Python clients
  require spec 36. Storage/call changes are additive and do not alter any
  historical stored value's SCALE layout, but no migration can invent a V5
  digest/object for an in-flight V4 audit. Drain or abandon pending audits,
  reset the testnet and deploy runtime, workers, verifiers and janitor together;
  do not mix protocol-4 and protocol-5 readers in one live audit. See ADR 0037.
  The masked-payload transport's `protocol_version` also moved from 4 to 5 at
  this coordinated boundary while retaining the `FLCHAIN-PAYLOAD-CHUNK-V1`
  tree/domain; exact prepared payloads and per-chunk V3 receipts therefore do
  not cross the v4/v5 reset.

### FL-005 / runtime spec 35 / FL protocol 4: payload-root-bound uploads

- Workers now freeze the authoritative task/shard DH cohort before posting a
  commitment, mask the vector once, and derive a canonical Merkle root over
  the exact upload chunks. Leaves bind protocol version, task, epoch, shard,
  vector length, chunk count/index and `SHA256(chunk)` under
  `FLCHAIN-PAYLOAD-CHUNK-V1`; odd nodes duplicate themselves. The checked-in
  manifest vector locks generation and verification, including malformed
  proof, reorder, substitution and cross-context rejection.
- Added `PrepareVectorUpload`. It waits for every chain-assigned same-shard
  worker and DH key, freezes that cohort and its dimensions, and returns the
  exact peer keys plus a `FLCHAIN-MASK-COHORT-V1` hash. A late registration,
  dimension change or DH re-key cannot mutate an already prepared cohort.
- Prepared chunks, quantized opening values, salts and the manifest are stored
  in a private immutable fsync-backed worker directory before DP/submission
  state advances. Reload recomputes both the Merkle tree and concatenated
  payload hash; an exact retry is idempotent and changed material fails closed.
- `GradientChunkRequest`, unary responses, streaming frames, resume queries,
  acknowledgements and persisted chunk receipts now carry protocol version 4
  and `payload_root`; chunks additionally carry their Merkle path. Resume
  sessions bind the token to that root/version and return a verified-chunk
  bitmap. Unary and streaming transports call the same proof/chain admission
  path and produce the same root.
- The aggregator resolves the exact finalized `VerifiedCommitments` record for
  `(task, worker account, epoch, shard)` before accepting bytes. It matches the
  on-chain update root, payload root, whole-payload hash and dimensions,
  verifies each chunk hash/path, and checks the ordered concatenated hash when
  the final chunk arrives. A rejected final chunk is neither stored nor signed;
  chain/RPC unavailability is retryable infrastructure failure.
- Payload-bound receipts use `FLCHAIN-AGG-RECEIPT-V3` and sign protocol
  version, payload root, chunk index/hash and the existing worker/task/shard/
  round/attempt context. The Rust/Python golden digest is
  `b6bb003b0ee80ff389e1a836cc5a3e60cdd4612c4d871f86aec5590ef8addc8f`;
  historical receipt V2 remains independently verifiable. The aggregation
  transcript moves to `FLCHAIN-AGGREGATION-TRANSCRIPT-V2` and binds every
  participant payload root.
- FlPow adds genesis-backed `RequirePayloadRoot`. Production and public
  testnet specs set it true, rejecting V1/rootless V2 submissions; dev/local
  specs explicitly leave it false for historical fixtures. The existing
  `Option<[u8; 32]>` field and historical SCALE encodings remain unchanged.
  Production-spec validation and the generated capability manifest cover the
  new flag.
- Runtime `spec_version` is 35, `FL_PROTOCOL_VERSION` is 4, and Python clients
  require spec 35. This is a coordinated testnet-reset/sidecar boundary: no
  migration reconstructs roots for pre-v4 commitments, prepared payloads,
  upload sessions or receipts. Stop admission and drain/abandon live protocol-3
  work, reset, then deploy runtime and every sidecar together; mixed protocol-3
  and protocol-4 components must not share a live round. See ADR 0036 and
  `docs/COMPAT.md`.

### Public-testnet genesis builder

- Fixed the nested audit-policy serde names used by the built-in
  public-testnet chain spec. `AuditExecutionPolicyData` now decodes the
  camelCase JSON emitted by `chain_spec.rs`; SCALE/storage interfaces and
  runtime spec 34 are unchanged.
- Added a Rust regression test that merges the actual public-testnet genesis
  patch into the runtime defaults, deserializes `RuntimeGenesisConfig`, and
  builds storage. Ordinary PR CI now also builds the embedded WASM/node,
  emits `--chain testnet --raw`, and applies `check_prod_spec.py` to it.

### FL-003 / runtime spec 34: backed reward pot, maturity and claims

- Replaced the burn-and-unredeemable-IOU reward path with a stable Rewards
  sovereign account derived from `PalletId(*b"fl/rewar")`. A verified
  contribution now moves the creator's actual `TASK_RESERVE_ID` imbalance
  directly into that account with `resolve_creating`; only the amount moved
  reduces `TaskRewardEscrow` and enters `EpochRewardPool`, preserving issuance
  and preventing an unfunded reward liability.
- Settlement still waits for terminal audit/challenge state. Each non-zero
  award now becomes a uniquely indexed `PendingRewards` entry with a
  one-block maturity delay rather than an immediately credited accounting
  balance. Permissionless call 10 `mature_rewards(max_items)` advances a
  bounded FIFO cursor and moves only the unslashed amount to
  `ClaimableRewards`.
- Added signed call 11 `claim_rewards(amount)`. It supports partial claims and
  transactionally transfers real free balance from the sovereign pot to the
  beneficiary; zero, over-claim and insolvent-pot paths fail without consuming
  the claim. The Python client exposes settlement, maturity, claim and
  backed-liability queries plus task completion request/finalize/read helpers,
  and raises its minimum runtime floor to spec 34.
- Call index 0 remains occupied but `fund_account` is retired: an authorized
  Root call returns `LegacyRewardFundingRetired`, while signed callers still
  fail origin authorization. The pre-spec-34
  `RewardBalances` storage prefix is frozen as an unbacked legacy ledger and
  is deliberately excluded from `ClaimableRewards`; legacy IOUs cannot be
  silently converted into spendable currency.
- Added `PendingRewardBalances`, lazy `PendingSlashDebt`, `NextRewardId`,
  `MaturityCursor`, `LastRewardUnlockAt`, `TotalEpochPoolLiability`,
  `TotalRewardLiability`, `TotalRewardsClaimed`, `TotalRewardsBurned`, and
  epoch-local `BackedEpochRewardPool`.
  Reward and epoch-pool liabilities are checked against the pot free balance.
  Settlement also requires exact equality between each `EpochRewardPool` and
  its spec-34 backing, so a historical unbacked pool cannot borrow currency
  deposited for another epoch or newly mixed into the same epoch; mismatch is
  `EpochRewardPoolBackingMismatch`.
  New lifecycle events cover pending, maturity, claims, backed slashes and
  burned epoch residue; new errors cover the retired funding call, invalid
  maturity/claim input, id overflow and insolvency.
- Reward slashing now reduces effective pending/claimable liability and burns
  the same actual amount from the pot. `PendingSlashDebt` prevents a slashed
  gross queue entry from reappearing when it matures. Any unallocated
  `EpochRewardPool` residue is likewise explicitly slashed/burned rather than
  disappearing from only the liability side.
- Because a creator's tasks share `TASK_RESERVE_ID`, new
  `CreatorRewardEscrowTotal` tracks their aggregate ledger. Draw and completion
  require it to equal the creator's named reserve, preventing a corrupt task
  ledger from taking or refunding a sibling task's backing.
- Task completion is now two-phase. Creator/Root call 18
  `request_task_completion` snapshots the task epoch, closes new commitment
  admission immediately, and starts a 1,400-block cooldown. The request is
  transactional with `TaskCompletionObserver`: Aggregation freezes the bounded
  committed/live shard frontier in new `CompletionDrainPendingShards` and
  `CompletionDrainStatus` storage; snapshot failure rolls back the request.
  The snapshot unions admitted shards into `EpochActiveShards` without
  deleting carry-forward siblings, preventing partial multi-shard barrier
  finality. A carry-only sibling is not pending and gains no shutdown round
  right; if the admitted frontier drains without the complete barrier, the
  cached terminal failure makes Rewards withhold without worker fault.
  FlPow's new `VerifiedV2CommitmentShards` compact index supplies the bounded
  shard set, while `PendingSelectionsByTask`, Rewards'
  `UnsettledRewardEpochsByTask`, and the Aggregation cache provide task-local
  completion state. Missing compact-index state falls back to authoritative
  commitments, while a live request missing its Aggregation snapshot fails
  closed as undrained. The request weight is parameterized by
  `MaxAssignmentsPerTask` and includes the observer scan. Existing
  call 4 becomes a permissionless signed/Root finalizer after both that
  cooldown and the runtime aggregation+audit+reward drain proof pass. Task-local
  FlPow/Rewards counters and the Aggregation cache avoid repeatedly decoding
  proof-bearing commitments. Finalization cleans the cache, transactionally
  refunds still-undrawn escrow to the stored creator (never the finalizer),
  emits `TaskRewardRefunded`, and returns `EscrowInvariantViolated` without
  cleanup on a reserve/ledger mismatch.
- Runtime `spec_version` is 34 and `FL_PROTOCOL_VERSION` remains 3 because no
  protobuf, receipt, proof or signature domain changed. This is a testnet-reset
  boundary with no migration for legacy reward IOUs, creator aggregate
  ledgers, `TaskCompletionRequests`, `CompletionDrainStatus`,
  `CompletionDrainPendingShards`, `VerifiedV2CommitmentShards`,
  `PendingSelectionsByTask`, `UnsettledRewardEpochsByTask`, or in-flight reward
  state. An accidental live upgrade fails closed on non-zero legacy epoch
  pools or a completion request without its snapshot; neither condition is
  made drainable by new funding. Spec-33 and spec-34 reward clients/operators
  must not be mixed.
  See ADR 0035 and `docs/COMPAT.md`.

### FL protocol 3 / runtime spec 33: authenticated audit-reveal lifecycle

- Audit-reveal files use the finite, tagged
  `flchain-dp-audit-reveal-v2` envelope. The worker account signs the canonical
  unsigned payload with sr25519 under a domain-separated signature preimage;
  production verifiers resolve that worker identity from chain state before
  replaying the reveal.
- Missing, malformed, unsigned or signature-invalid reveal material is
  `INCONCLUSIVE`, so a verifier abstains. Authentication or storage failure is
  not evidence that a worker fabricated training and is never converted to
  `FAIL` or `PASS`.
- The plaintext `vote_audit` ABI remains reserved at call index 4 but now
  always returns `LegacyAuditVoteRetired`; a missing sampled committee cannot
  reopen it. Additive `AuditVoteCommitDeadlines` separates `commit_end` from
  the existing `AuditVoteDeadlines` `reveal_end` for both base and challenge
  committees. Reveals before commit close are rejected, eliminating the
  same-window reveal-copy attack. Protocol-3 sidecars fail closed if either
  deadline is unavailable and invoke a voter only once per task per polling
  pass.
- A scheduled audit that could not draw the minimum committee no longer stays
  permanently stuck: permissionless `retry_audit_committee` at call index 18
  retries the exact pending coordinates after their immutable beacon/policy
  bindings exist, samples from that frozen beacon (never retry-time block
  entropy), and cannot re-roll an opened or provisionally settled lifecycle.
  Failed retries preserve pending reward escrow and emit coverage
  unavailability. Committee admission now excludes the audited worker before
  applying the minimum or closing the bootstrap latch, so the deployed 7/7
  setting cannot silently collapse to six when the worker is also bonded as a
  verifier.
- The operator durably rate-limits unsuccessful call-18 attempts, yields
  reward settlement after a small per-tick batch budget, and skips settlement
  while that task/epoch has unresolved audit work. Restart recovery reads the
  task-scoped on-chain settlement marker instead of replaying epoch zero.
- Signed reveals are still untrusted input. In addition to the 64 MiB cap, the
  reader bounds JSON nesting/nodes/separators, mapping size, tensor rank, total
  tensor elements and accepted dtypes before allocation. Limit violations are
  transport-unavailable `INCONCLUSIVE` outcomes, preventing compact signed JSON
  from exhausting a 512 MiB verifier.
- Committee members now read the mailbox non-destructively. The operator
  persists a bounded cleanup queue before closing a vote, retains reveal
  material throughout the fraud-challenge window and any open challenge, then
  removes the terminal mailbox entry. The new permissionless FlPow call
  `prune_settled_audit_votes` uses call index 15. A determinate base vote now
  emits `AuditVerdictSettled` and remains provisional in `PendingAudits` plus
  additive `SettledAuditScores` / `SettledAuditCommittees`; it does not notify
  Rewards. After its deadline and while no challenge is open, call 15 uniquely
  finalizes that verdict and only then removes the retained vote, score,
  committee, beacon and policy binding. The operator checks settled state
  before the still-pending queue entry so it can drive that finalization.
- `OpenAuditChallenges` now exposes bounded original audit coordinates to the
  second-opinion committee. Its members use the distinct
  `commit_audit_challenge_vote` and `reveal_audit_challenge_vote` calls at
  indices 16 and 17, voting under the challenge key while reusing the retained
  base audit beacon and policy snapshot. The draw excludes the worker,
  challenger and complete base committee (including non-revealers), and its
  target uses the complete base size. A determinate adjudication uniquely
  applies the second verdict, avoiding any attempt to reverse an irreversible
  Rewards slash.
- Challenge committee entropy is fixed to the retained base beacon and mixed
  with additive `AuditChallengeAttempts`. `MaxChallengeAttempts = 2`: a first
  `INCONCLUSIVE` attempt retains every replay binding and rotates one retry; a
  second remains non-punitive to the challenger but terminally applies the
  stored base provisional verdict. This bounds zero-cost liveness griefing
  without misclassifying infrastructure failure as worker FAIL.
- Permissionless reward settlement now escrows a worker while either its
  delayed VRF decision or a scheduled/provisional audit is unresolved.
  Additive O(1) indexes `PendingSelectionsByEpochWorker` and
  `UnresolvedAuditsByEpochWorker` cover queue insertion through entropy
  resolution and schedule through terminal pending removal respectively; the
  runtime-wired Rewards gate skips only blocked candidates in the bounded
  batch. `EpochSettlementCursor` advances across inspected blocked and ready
  entries, so an unresolved hash prefix cannot starve later recipients while
  every call remains bounded. This closes both the pre-draw race and the challenge-window race where
  a terminal FAIL could otherwise retain a clean payout minus only a 10% late
  slash.
- Reward cleanup no longer scans the global `EpochTouchedTasks` prefix once
  per recipient. It deduplicates three 16-entry worker indexes (at most 48
  task IDs). A seventeenth task records only worker-level aggregate/overflow
  state and creates no unindexed live per-task value; settlement discards that
  worker epoch fail-closed. INCONCLUSIVE remains no-slash, while a separately
  proven FAIL is applied at most once before cleanup.
- Terminal base `INCONCLUSIVE` now emits a Rewards observer notification that
  records `EpochAuditInconclusive` and withholds only the affected task
  contribution. It does not increment FAIL statistics, reduce reliability or
  slash the worker; clean sibling tasks remain payable. Thus missing evidence
  cannot earn the neutral never-audited multiplier, but infrastructure
  uncertainty is still not treated as worker misconduct.
- Workers atomically persist unpublished/pending audit-reveal material with
  private permissions and a write-ahead
  `prepared → submitting → confirmed` state. The transition to `submitting` is
  fsynced before the RPC; restart reconciliation queries the exact signer SS58
  key. The opening is persisted as `prepared` before the separate local RDP
  charge; because a crash cannot prove which durable write survived, every
  retained state—including prepared plus chain absence—parks without
  retraining, additional DP spend or opening overwrite. Successful selected
  publication records an `opening_published` tombstone and keyed disclosure
  journal; restart reconciliation repairs may-have-published accounting exactly
  once before pruning. The same-epoch guard remains until epoch advance plus
  completed selection.
- Verifier pending-vote state fsyncs its nonce and
  `commit_may_be_on_chain` before the commit RPC. A lost response retries the
  identical commitment during commit phase and probes inclusion by revealing
  the original nonce after the boundary; only an explicit
  `AuditVoteNotCommitted` permits rotation. Production requires the private
  state path; corrupt/unsafe state fails startup, atomic replacement fsyncs the
  parent directory, and `DuplicateAuditVote` is accepted only when the exact
  on-chain commitment matches the retained nonce. Infrastructure ambiguity
  therefore cannot erase a possibly live commitment and cause a missed-reveal
  slash.
- Verified-commitment pruning retains the exact evidence used by matching
  `PendingAudits`, live base votes, provisional verdicts and open challenges;
  even Root pruning cannot erase material inside an accountability window.
- A worker's first dataset commitment for a task is now immutable for that task
  lifetime. Exact retries are idempotent; changed roots or record counts return
  `DatasetCommitmentImmutable` and require a new task. This replaces depth-one
  supersession, which let repeated updates evict evidence while an audit or
  challenge was still open; missing evidence is correctly `INCONCLUSIVE`, so
  eviction was not the self-punishing FAIL assumed by the older design.
- The shared POSIX mailbox is admitted only for an explicitly acknowledged,
  trusted single-host/co-located rehearsal. It does not provide remote
  availability, confidentiality or role ACLs. A real multi-host production
  launch remains blocked on an authenticated and confidential remote DA
  transport with per-worker write ACLs and verifier read ACLs.
- This is an incompatible sidecar/protocol transition: runtime
  `spec_version` is 33 and `FL_PROTOCOL_VERSION` is 3. Testnets reset; open
  base/challenge windows (including `OpenAuditChallenges`) and v1/unsigned
  mailbox, pending-vote or cleanup state must be drained or discarded, and
  workers, verifiers and operators must restart together. A
  mixed v2/v3 rolling deployment is unsupported. See ADR 0034 and
  `docs/COMPAT.md`.

### Fleet PoTT calibration evidence and genesis-policy wiring

- Replaced the circular in-sample ε check with a versioned two-phase campaign:
  calibration selects and upward-quantizes a hashed candidate; disjoint
  held-out rounds evaluate it as whole-audit false-positive trials with exact
  one-sided Clopper–Pearson bounds and Bonferroni adjustment across directed
  environment strata. Duplicate/inconclusive trials, an unbound candidate, or
  a value above the pre-committed detection-sensitivity ceiling block policy
  generation.
- Reveal bundles are canonical hashed JSON, gzip-shardable, atomically written
  mode 0600 and strictly schema/finite-value checked. Anonymous physical host
  IDs are separate from a source/model/Python/PyTorch/backend/runtime-package
  fingerprint, which production verifiers derive locally rather than accepting
  from an environment variable. The harness supports only CPU
  `demo`/`mnist-cnn` synthetic/public fixtures; LoRA, GPU and private data stay
  outside the evidence profile and require an externally enforced launch scope
  because task admission does not enforce dataset classification.
- The frozen candidate precommits the complete held-out round corpus and every
  environment stratum. Finalization re-derives sampled steps, round outcomes,
  report summaries and duplicate identities from primary observations, emits
  an ineligible tombstone instead of leaving a stale policy, and requires
  attestations for both physical independence and the production profile scope.
- Added calibrated compose overlays that pull one digest-qualified image for
  every worker/verifier plus the leader/settlement control daemons and support
  `up --no-build`, closing the gap between a documented image digest and the
  actual deployed runtime. Role-specific production overlays keep the
  aggregator TLS private key/public parameters off worker-only hosts, mount a
  worker CA, require bonded worker/verifier/aggregator signers, replace the
  single-host dev node identity, and persist aggregator checkpoint/state.
- The production preflight now binds the deployment to the manifest's exact
  model-runtime fingerprint, image digest, trajectory length, batch size,
  clipping, dtype, quantization scale and single-thread numerical environment.
  It validates signer/TLS/spec paths for only the enabled roles and rejects
  profiles whose `audited_steps * batch_size` exceeds the runtime's 256-record
  audit-reveal cap.
- The one-validator, single-host secure-mode rehearsal now includes explicit
  leader and permissionless settlement/operator profiles. It exercises the
  service topology after explicit on-chain bootstrap, but is not described as
  a Byzantine/finality-secure production cluster. The generated multi-host
  bundle remains devnet-only; a production authority/control-plane bundle and
  WAN/failure soak remain launch blockers.
- `FLCHAIN_AUDIT_POLICY_PATH` now injects either a strict five-field policy or
  an eligible generated candidate into `build-spec --chain testnet` before the
  deployment raw spec is frozen. The public-testnet seed remains the fallback,
  and the builder's DP ceiling now matches the checked-in production patch.
- A verifier-side NaN/Inf or incompatible re-executed state is explicitly
  `INCONCLUSIVE`; IEEE `NaN > epsilon == false` can no longer turn failed
  numerical execution into PASS. Honest transcripts whose hyperparameters do
  not match the calibrated policy are also `INCONCLUSIVE` rather than worker
  `FAIL`. A dedicated CPU-Torch CI job prevents the calibration/replay tests
  from being silently skipped.
- The selected-reveal mailbox now round-trips the PoTT transcript (including
  tensor-backed records) instead of silently serializing only its DP fields.
  Production operators no longer consume the multi-reader reveal while it is
  live; sampled verifier voters non-destructively peek it, and the operator
  persists cleanup work before closing a window and deletes only terminal
  entries after challenge retention. A missing remote reveal is `INCONCLUSIVE` because the
  current shared-filesystem transport cannot prove worker withholding versus
  infrastructure failure.
- Added the full two-temporary-host runbook and ADR 0033. The calibration
  artifact and genesis-injection work itself does not change SCALE or protocol
  interfaces; the subsequent authenticated reveal lifecycle above does.
  Real fleet measurements remain a launch gate.

### FL-001 / FL-002 / FL-007: protocol manifest, tri-state PoTT verdicts, chain policy ε, dataset-backed samples

- `protocol/current-capabilities.json` is now the machine-checked protocol
  fact manifest, generated by `scripts/check_protocol_manifest.py` and
  checked in CI. README/ARCHITECTURE/CONSENSUS current-implementation tables
  are generated by `scripts/update_docs_from_manifest.py`; `AGENTS.md` no
  longer copies protocol constants.
- PoTT audit results are three-state (`PASS`/`FAIL`/`INCONCLUSIVE`).
  `PASS` requires every selected step to be re-executed within tolerance;
  `INCONCLUSIVE` causes the committee voter to abstain instead of voting
  worker FAIL.
- ε moves on-chain: `FlPow.AuditPolicies`, `TaskAuditPolicies`,
  `AuditPolicySnapshots`, `DefaultAuditPolicy`, plus `set_audit_execution_policy`
  (call 13) and `assign_task_audit_policy` (call 14). Production genesis must
  provide `flPow.defaultAuditPolicy`. `VERIFIER_POTT_EPSILON` is a dev-only
  override behind `FLCHAIN_DEV_ALLOW_LOCAL_EPSILON=1`.
- `num_samples` is now bounded by the worker's on-chain dataset
  commitment `n_records`; production `RequireTranscript` rejects submissions
  with no dataset commitment. `FL_PROTOCOL_VERSION` is 2 and runtime
  `spec_version` is 32.
- Audit-policy lookup keys and committee vote commitments now have matching
  Rust/Python golden vectors. The V2 vote and PoTT evidence domains bind the
  snapshotted policy id, preventing a vote from being replayed under a
  different execution policy.
- This interface bump uses a documented testnet reset: open V1 audit votes,
  pending voter files, and old audit-policy storage are not migrated. The
  security decision and remaining fleet-calibration gate are recorded in
  `docs/adr/0032-chain-owned-pott-audit-policy.md`.

### Audit-disclosure ledger + threat-model correction

**The T1 leak is now a tracked quantity.** The audit reveal was bounded and
enforced at both ends but invisible — `PRIVACY.md` said plainly that the RDP
accountant did not cover it. `dp.AuditDisclosureLedger` now counts, per
worker and across restarts, how many raw records have actually been revealed
and in how many audits. The worker derives the count from the exact payload
and durably journals the ledger baseline/target immediately before publication.
Once that publication-intent journal exists, a crash or transport error cannot
prove that the mailbox write did not become visible, so restart reconciliation
conservatively charges the disclosure exactly once. This avoids both
under-counting a may-have-published payload and double charging it; the count is
still based on the payload rather than the nominal
`AuditedStepsPerRound × batch_size` — a partial opening leaks less, and the
nominal figure would overstate the leak for exactly the workers who leaked
least.

It is composed into `RDPAccountant`, not merged with it: `privacy_report()`
returns both quantities separately labelled with
`audit_disclosure_covered_by_epsilon: false`, and a test pins that
disclosing records leaves ε untouched. **That separation is the point.**
DP-SGD noise is a Gaussian mechanism and composes as one; an audit reveal is
a full disclosure of a subsample with no σ to charge. A single combined
number would read as an end-to-end privacy guarantee and would not be one —
worse than reporting neither. State schema v1 → v2, with v1 files loading as
zero disclosure rather than being rejected, so a worker upgrading mid-task
does not lose its ε history over a field that did not exist yet.

**`docs/THREAT_MODEL.md` was stale in the dangerous direction.** Five of its
ranked risks still described the pre-remediation state — item 7 called
training-correctness "the single largest open risk, and a mainnet blocker"
for something the P1–P3 train closed, which would misdirect whoever plans
next. Items 4 (residual), 5, 7, 8 and 9 rewritten to what shipped, each with
its REAL residual kept rather than dropped; the audit reveal added as a
first-class open risk; and a lead-in stating what is genuinely open, so a
reader does not have to parse strikethroughs. Three rows of the defense
table were stale too (audit still described as a 5% DPoS-delegate boolean
vote, worker unbonding as a known gap, GRANDPA as a static set).

### S6b + S7: enforced exclusion and explicit privacy tiers (spec 28)

**S6b — flagged workers actually leave the aggregate.** S6a published who
the robust statistic flagged; they still folded in. The blocker was never
the filter, it was the ordering, and the reason is worth stating: the
aggregate is a sum of MASKED vectors, and pairwise masks cancel only over
the exact survivor set. Dropping a term leaves the excluded worker's masks
uncancelled and corrupts every coordinate. Exclusion therefore had to be a
RETROACTIVE DROP, reusing the dropout reveal protocol — and a drop can only
be applied while the round is still assembling, before the sketch seed is
fixed. The old `Open`-phase gate waited on the aggregator's FOLD before
closing commits, so the verdict was always one full phase too late to act
on. All four unblock conditions resolved:

1. The seed wait drives `chain_openings.poll()` on every idle iteration.
   Without it the last worker to upload parks waiting for a seed the
   aggregator withholds pending an exclusion the chain cannot compute
   without that worker's openings — a three-way deadlock only it can break.
2. The `Open` gate became commit-QUIESCENCE (close once the committer set
   stops growing, hard cap so one absent worker cannot stall forever; never
   close an empty set). The anchor-readiness check moved to `_propose`,
   where the requirement actually is — and which fixed a latent bug:
   `_propose` used to fall back to a ZERO transcript hash on an unready
   anchor and publish an aggregate the data plane had not produced.
3. Exclusion is cached per `(task, shard)` with an all-shards barrier, fed
   by the existing chain refresher OUTSIDE the service lock — an RPC under
   that lock serialises the whole data plane. ABSENT and EMPTY are kept
   distinct: "not scored yet" waits, "scored, nobody flagged" folds.
   Collapsing them folds every round unexcluded.
4. The drain stays inside its armed watchdog window.

Bounded at every edge. A verdict that never arrives degrades to observe-only
and meters `exclusion_verdict_missing` rather than wedging the round; the
on-chain reward consequence applies either way. Mass exclusion below the
dropout quorum stalls instead of folding a rump — a statistic flagging most
of the cohort is likelier miscalibrated than correct. Enforcement is opt-in
(`AGGREGATOR_ENFORCE_EXCLUSION`). Two enforcement holes found while wiring
and pinned by tests: the chain names ss58 accounts while registrations carry
raw pubkeys (a string compare would have matched nothing while looking
wired up), and a worker registering no chain pubkey can never be excluded.

**S7 — the trilemma choice is now an explicit field.** `PrivacyTier` on the
task, readable by workers before they join. `create_task` REJECTS T2
(enclave) and T3 (zero-knowledge) rather than accepting them and running
them as T1: a creator who believes no raw record leaves their silo, on a
chain whose audit path reveals records exactly as it does for T1, is worse
off than one who was told no. Both tiers stay in the type so the roadmap is
legible; P6 is now scoped to the verifiers alone.

**The T1 leak is bounded — and the documented bound was wrong.** Both
`PRIVACY.md` and `FLPOW_SECURITY.md` promised "≤ 64 records per audit" by
reusing the legacy `AUDIT_SAMPLE_SIZE`. The deployed audit reveals
`AuditedStepsPerRound × batch_size` records — 192 at `m = 3` and batch 64,
three times the claim. It cannot be sampled down: check 4 re-executes an
optimizer step and needs the WHOLE batch that produced it. So the real
quantity is bounded instead: `MAX_AUDIT_RECORDS_PER_ROUND = 256`, checked in
two places doing different jobs — the worker refuses to BUILD an over-budget
reveal (the only point where the leak can be prevented), and the auditor
REJECTS one (so ignoring the cap fails the audit rather than leaking for
free). `PRIVACY.md` now carries the real number and says plainly what is
still missing: the disclosure is not folded into the RDP accountant, and it
does not compose like a Gaussian mechanism.

**S9** — `CLAUDE.md` still opened by implying training secures the chain. It
does not. Chain safety is entirely DPoS + Aura + GRANDPA; rewriting history
costs stake, not training compute.

### Cross-hardware ε calibration: the flags the docstring already promised

`calibrate_audit_epsilon.py` told operators to run `--emit-reveals` on
worker hardware and `--audit-reveals` on verifier hardware. Neither flag
existed — and that split is the tooling for the one measurement
`FLPOW_SECURITY.md` §0 names as a production prerequisite. Implemented:
`emit()` trains honest rounds and writes a self-contained bundle (states,
optimizer states, the exact batch records, hyper-parameter preimage);
`audit()` re-executes it wherever it is invoked. `measure()` is now just
`audit(emit(...))`, so the single-machine path is unchanged.

Two things that would silently corrupt a fleet measurement are handled and
tested. The record encoder is STRUCTURAL — demo/mnist loaders yield dicts
of tensors, others yield tuples, and the first attempt assumed
`(features, label)` and crashed — and preserves dtype, because
re-materialising a float32 tensor as float64 changes the arithmetic and
would be measured as hardware spread. And the report derives
`single_machine` by comparing host fingerprints (platform, processor, torch
build, thread count) rather than trusting the operator, so a bundle audited
where it was emitted cannot be mistaken for the fleet number.

`PRODUCTION_READINESS.md` A4 was stale — it still described the FL-PoW
verification gap as "open, the largest remaining mainnet blocker" after the
whole train had shipped. Rewritten to what is actually closed, with the four
things that are NOT closed listed explicitly, and fleet ε calibration
promoted to its own launch-blocker entry (B4) with the exact commands.


### FL-PoW Layer 4 complete: S6a, P4, P3 (spec 27)

Closes every phase of the docs/FLPOW_SECURITY.md remediation train except
the two it defers by design (S6b, P6). Layer 4 now detects fabricated
training, prices it, and holds the parties who judge it accountable.

**P2b closed — ε measured.** `scripts/calibrate_audit_epsilon.py` runs
honest rounds, re-executes every step the way a committee member would, and
reports the `‖θ_recomputed − θ_claimed‖_∞` distribution. Measured 0.0
deviation / 0% false positives for `demo` (100 samples) and `mnist-cnn`
(24 samples, SGD+momentum). Stated plainly in the doc and in CLAUDE.md: that
proves the flatten/restore path is EXACT, and is NOT the fleet number —
floating-point reassociation is why ε exists, so the audit half must be run
on different hardware before production.

**S6a — robust exclusion, observe-only.** Secure aggregation forecloses
Krum/trimmed-mean over full updates, but the chain sees every participant's
opened coordinates — a projection chosen AFTER commitment. Per-coordinate
median/MAD flags workers exceeding τ on more than a budget of coordinates;
`RoundExcluded` publishes them. They still fold into the aggregate: removing
them is S6b, deferred behind a real data-plane deadlock. An ABSENT entry
means "not scored" (cohort < 5), never "clean" — median/MAD are not
estimators on 2–4 samples. Caught in review: the MAD floor
`median_abs · bps / 10_000` truncates to 0 in integer arithmetic at small
magnitudes, which silently disabled the check on any small-magnitude
projection; floored at 1.

**P4/S5 — the reward's α-term now carries individual information.**
`ContributionScore.loss_delta_milli` is the committee median for the ROUND,
identical for every worker, so free-riding with a well-formed near-zero
update earned exactly as much as real training. Leave-one-out alignment
(`agg[c] − open_i[c]`, magnitude-carrying, cohort-normalised) now scales it.
Both properties are load-bearing and both were wrong in the design's first
draft: self-normalisation makes a tiny correctly-directed update score like
full work, and a self-inclusive aggregate lets a worker grade itself.

**P4/S4 — cohort-relative anomaly.** The deployed check compares a worker to
its OWN history, which a consistently-fabricating worker passes trivially. A
lean `CohortState` index (`(AccountId, u128)` only — reading
`VerifiedCommitments` would put hundreds of KB of range proofs in every
block's PoV) supports a robust-z against same-shard peers. FLAG-ONLY, never
reject: the cohort does not exist until peers submit, so a rejection rule
would let the adversary escape by submitting first. That same asymmetry is
why the deferred whole-cohort sweep at the epoch boundary exists — without
it the first submitters of every shard are structurally unauditable.

**P3/S8 — the economic condition is enforced, not just stated.**
`expected_round_cost` on the task; `create_task` refuses any task where
`P_audit · f_slash · MinWorkerBond ≤ λ · C_round`, because accepting it
means running a task where cheating is positive-EV by construction.
`AUDIT_PROBABILITY` rose 5% → 25% — affordable only because P2b made an
audit cost ~0.6% of a round — which cuts the required bond 5× for identical
deterrence. Production genesis must set `allowUnpricedTasks: false`
(`check_prod_spec.py` asserts it). New `docs/TOKENOMICS.md` carries the
worked numbers AND what they rest on: the checked-in bond secures round
costs up to 8 units, so the 7B reference workload needs ~120 000.

**P3/S3.3 — verdicts are challengeable.** `challenge_audit_verdict` lets a
bonded verifier dispute a settled verdict; a LARGER second committee,
excluding the original voters, adjudicates. Overturned ⇒ the original
majority is slashed and dissenters are not (an honest minority must be safe
to be); upheld ⇒ the challenger is slashed (a costless wrong challenge
griefs every honest committee); inconclusive ⇒ nobody, because failing
quorum is a liveness problem, not evidence. Required retaining the settled
votes past `close_audit_vote`, which cleared them — a fraud proof that
cannot name who voted wrongly cannot slash anyone.


### FL-PoW Layer-4 train, P2b: audits that re-execute (spec 26)

The chain can now tell real training from a well-formed fabrication. Before
this, every guarantee in Layer 4 rested on a committee vote over whether a
reveal showed up.

**Status: mechanism complete, ε NOT calibrated.** `default_epsilon` returns
a floor (8 quantization units), not a measured value, and P2b's own exit
criterion is a measured honest false-positive rate < 0.1% on target
hardware. Until that is done, a too-tight ε slashes honest workers and a
too-loose one hands the adversary per-coordinate freedom.

**Step selection.** `FlPow::AuditBeacons` pins `(beacon, num_leaves)` per
audit in the pass that draws the committee; `audit_step_indices` derives the
probed steps, with a Rust/Python twin pinned by shared cross-language
vectors — drift means an honest worker reveals steps nobody asked for and is
slashed. The entropy must be the DELAYED beacon: a forced (no-baseline)
audit is deterministic, so indices derivable at commitment-build time would
let a worker fabricate everything except the probed steps. And it is STORED,
not recomputed — `AuditEntropy` keeps moving, and a verifier deriving
different steps than the worker would reject honest reveals.

**Reveal.** `PottSession.build_audit_reveal` opens the transcript leaf and
batch records with Merkle paths, carrying `θ_{i-1}`, `optimizer_{i-1}`,
`θ_i`, the seed, the salt, and the **hyper preimage** — `hyper` is opaque,
so an auditor given only the hash would take `batch_size` on trust from the
party under audit.

**Retention.** Check 1 is an exact hash match and the audited steps are only
known after training, so the worker retains the vectors it hashed rather
than re-deriving them. A round over `max_state_bytes` retains nothing and
**claims no transcript at all**: advertising a `transcript_root` it cannot
open promises an audit answer that never comes, which is worse than
advertising nothing. For large models this budget is the binding
constraint — the refusal is what keeps that visible instead of silent.

**Verdict.** `TranscriptAuditor` runs checks 0–4 (chain-resolved `data_root`
→ recomputed `training_commitment` → leaf opening → record openings →
`PRF(seed,i)` batch → single-step re-execution under L∞ tolerance) and
`AuditCommitteeVoter` votes it, committing `evidence_hash(findings)` — a
digest, never the payload, which contains training records. A verifier
without a re-executor still runs checks 0–3 but scores 5000 bps, so
"checked" and "could not check" stay distinguishable.

**Transport.** The mailbox cap moved 16 KiB → 64 MiB (a transcript opening
is `O(m·|θ|)`, not a few scalars) and compose gained a shared
`audit-reveal-data` volume — workers write, the verifier reads it
read-only. This is a shared FILESYSTEM: it works co-located, and a
multi-machine deployment needs the reveal on the DA layer with its hash on
chain. Not built.

### FL-PoW Layer-4 train, P2a: Proof of Training Transcript plumbing (spec 25)

The commitments and the recorder that make a round *spot-checkable*. This
slice does not yet verify anything — P2b's re-execution does — it lands the
byte formats and the on-chain surface, so P2b never forces a second testnet
reset.

**Frozen encodings** (`fl/flchain_fl/pott.py`). Consensus-relevant: an
independent reimplementation must produce identical bytes.

* The transcript leaf is `(i, state_hash_{i-1}, opt_hash_{i-1}, state_hash_i,
  grad_norm_i)`, chained so step *i+1*'s input is step *i*'s output.
  **`opt_hash` is not optional**: `mnist-cnn` uses SGD with momentum and
  `lora` uses AdamW, so `θ_{i-1} → θ_i` is not reproducible from parameters
  alone. Chaining parameters only would have made PoTT verifiable for the
  `demo` family and nothing else.
* States hash through the repo's fixed-point encoding, not raw floats — a
  float hash is neither reproducible across hardware nor comparable.
  `quantize_vector` uses `int(round(...))` (round-half-to-even), so a Rust
  twin must not use `f64::round()`. **Perturbations below `2^-scale_log2`
  are invisible to the hash, so P2b's ε can never sit below one quantization
  unit.**
* `canonical_record_bytes` handles `{"input": Tensor, "target": Tensor}` —
  the shape every loader in the repo actually yields, and not
  JSON-serialisable.

**Reproducible batches** (`data_loader.PrfIndexLoader`). The stock path is
`TorchDataLoader(shuffle=True)` cycled by `train_steps`, so batch composition
was torch-RNG driven and the seed inside `training_commitment` would have
committed to nothing. The seed is derived PER ROUND from the chain beacon; a
process-lifetime seed would also have trained every epoch on an identical
batch sequence, which is a training-quality regression as much as an audit
one.

**On-chain surface**

* `task-registry`: `commit_task_dataset` (call 17) + `WorkerDatasetCommitments`.
  A commitment takes effect at the task's **next** epoch, never the current
  one — otherwise a worker selected for audit could publish a fabricated
  dataset that retroactively covers the round being audited. Re-committing
  retains the superseded entry (depth 1) so an audit of the previous epoch
  still resolves. Gated on live registration AND presence in
  `TaskAssignments`, because this codebase has no "join task" step.
* `fl-pow`: one trailing `Option<TrainingTranscriptMetaData>` on
  `GradientCommitmentData`. `num_leaves` is checked equal to `num_steps` —
  the audit derives step indices modulo the leaf count, so a worker paid for
  500 steps while recording 5 leaves would silently be probed over only those
  5. `scale_log2` is bounded to `[8, 40]` so the tolerance floor cannot be
  argued away.
* `FlPow::RequireTranscript` (genesis, default `false` for rollout). Production
  genesis sets it `true` and `check_prod_spec.py` now asserts it: a chain
  running with it `false` **has no compute-integrity guarantee at all**, and
  the audit path must score such a round as a failure rather than a pass.

**Worker side**, gated on `FLCHAIN_POTT=1`: `pott_session.PottSession` owns
the per-task dataset commitment (persisted salt, revealed only under audit)
and the per-round recorder; `LocalTrainer` gained an optional
`transcript_recorder`. PoTT setup failures degrade the round to an
unauditable-but-valid submission rather than discarding real training — the
accept/reject decision belongs on-chain in `RequireTranscript`, the only
place that can enforce it uniformly.

### FL-PoW Layer-4 train, P1c: the verifier-side voter (historical spec 24; superseded by spec 33)

Closes P1. Two of these are the difference between the mechanism working and
it **slashing honest workers**:

* **`AuditRevealStore.peek()`** — non-destructive read. `consume()` unlinks,
  so with a sampled committee of seven the first poller deleted the mailbox
  entry and the other six saw nothing and voted FAIL: six spurious failures
  clear ceil(2c/3) and slash an honest worker. `consume` stays for the
  legacy single-operator loop, which genuinely owns the mailbox.
* **`AuditCommitteeVoter` never commits early.** A worker publishes its
  reveal only after seeing itself in `PendingAudits`, so "no reveal yet" is
  the normal state for the first blocks of an audit. Under commit–reveal a
  FAIL committed then is irrevocable — that is what a commitment IS. The
  voter defers until the reveal arrives or the grace window expires, and a
  missing reveal past the window is still a failure, never an auto-pass.
* Pending commitments are persisted and replayed across restarts: an
  unrevealed commitment is slashed on-chain (indistinguishable from
  withholding), so a crash between the extrinsic and the state write must
  not cost the verifier its bond.
  **Spec-33 note:** missing/unverifiable reveal material is now
  `INCONCLUSIVE`/abstention with task-level reward withholding, never worker
  FAIL. Pending votes now use pre-RPC write-ahead nonce persistence and
  response-ambiguity recovery as documented in the current Unreleased section.
* `scripts/monitor.py` exports audit COVERAGE from chain storage —
  `flchain_verifier_pool_size`, `flchain_audits_without_committee`,
  `flchain_inconclusive_audits`. Rising counts mean the effective audit rate
  is decaying toward zero, a silent loss of the only check on fabricated
  training, so it must be alertable rather than inferred from silence.

Note on the production-spec gate: P1 needs no new genesis flag. The delegate
fallback is a LATCH driven by pool size, not a configured boolean, so there
is nothing for `check_prod_spec.py` to assert — which is the point of
choosing a latch over a switch.

### FL-PoW Layer-4 train, P1b: sampled committees + commit-reveal (spec 24)

Completes P1. The audit verdict is no longer decided by the block producers
voting in plaintext.

* **Committees are SAMPLED from the bonded verifier pool**, drawn once when
  the delayed beacon resolves the audit selection — so the beacon picks the
  committee, never a voter — and the audited worker never sits on its own.
  The draw covers FORCED (no-baseline) audits too, which are queued at
  submission time and would otherwise never acquire one.
* **Commit–reveal voting** (`commit_audit_vote` / `reveal_audit_vote` /
  `close_audit_vote`). Plaintext sequential voting let a later voter copy an
  earlier one, so the ceil(2c/3) threshold assumed an independence it did
  not have. `vote_audit` still exists but rejects with
  `CommitRevealRequired` once a committee has been sampled.
* **The delegate fallback is a LATCH, not a switch** (blocker B5). A plain
  genesis boolean has no bootstrap: with the fallback off, a fresh
  production chain has no bonded verifiers and therefore a 0% effective
  audit rate. The fallback now applies only while the pool has never reached
  `MinAuditCommitteeSize`, and closes permanently the first time it does —
  even if the pool later shrinks.
* **"No committee" is a coverage failure, not a pass.** A pool-short audit
  with the latch closed stays PENDING, emits `AuditCommitteeUnavailable` and
  increments a counter. Likewise a short quorum closes `AuditInconclusive`
  rather than passing, and members that committed a vote without revealing
  it are slashed — commit-without-reveal is indistinguishable from
  withholding.
* The vote-commitment preimage carries `evidence_hash` from day one, so
  P2b's re-execution evidence is commit-revealed too rather than becoming a
  second, copyable vote path.

### FL-PoW Layer-4 train, P1a: the audit-verifier registry (spec 24)

First half of P1 (docs/FLPOW_SECURITY.md S3.1): a bonded verifier pool that
is **independent of the block-producing set**, which is the property the
whole phase exists to deliver — today `DposAuditCommittee` reads
`Dpos::active_delegates()`, so the same 2/3 that produce blocks decide
audits.

* task-registry: `VERIFIER_RESERVE_ID` named reserve, `VerifierBonds` /
  `VerifierList` / `PendingVerifierUnbonds`, `bond_verifier` (14) /
  `unbond_verifier` (15) / `claim_unbonded_verifier` (16), and
  `slash_verifier_bond` for the missed-reveal and overturned-verdict
  penalties P1b will apply. Bonding is open to any account with the bond:
  being a validator neither grants nor blocks verifier status.
* **`unbond_verifier` always parks the bond**, even at
  `UnbondingDelay = 0` — which is the runtime default and the value in
  every mock. This is blocker B4 from the implementation review: a
  zero-delay "release now" branch (the pattern the worker and aggregator
  paths use) would drop `VerifierBonds` at unbond time, after which
  `slash_verifier_bond` finds nothing and skipping a reveal costs nothing.
  Regression-tested.

### FL-PoW Layer-4 train, Slice 0: audit-path hardening (spec 24)

First code slice of docs/FLPOW_SECURITY.md. Carved out of P1/P2b/P4 during
implementation review, because three planned slices independently tripped
over the same two defects and each proposed to fix its own copy.

* **A full audit buffer no longer rejects honest commitments.** The forced
  (no-baseline) audit push ended in `?`, so once a task's `PendingAudits`
  filled, `submit_commitment` REJECTED otherwise-valid commitments — one
  worker's undrained audit queue denied service to every worker on the task.
  Both scheduling paths (forced-at-submit and delayed VRF selection) now go
  through one best-effort `Pallet::schedule_audit`: it deduplicates against
  an already-pending audit for the same `(worker, epoch, shard)`, never
  errors, and emits `AuditDropped` instead of failing silently or hard.
* **`num_steps` gained an upper bound** (appended `ExcessiveSteps` error).
  It is self-reported and was previously unbounded — `MaxTrainSteps` existed
  but was referenced only by difficulty adjustment, never as a submission
  gate. Beyond implausibility this blocks PoTT, which derives audited step
  indices modulo k: an absurd k dilutes the audited fraction m/k to nothing.

Metadata-only: no stored-value layout, call index, extrinsic argument or
event index changed, so spec-23 clients interoperate. The spec bump is
shared with the rest of the train (P1/P2a/P2b/P4 do append fields to
`GradientCommitmentData`, `AuditSelectionData` and `ContributionScore`) —
one bump, one testnet reset, not five.

### Design corrections to docs/FLPOW_SECURITY.md

Adversarial implementation review of all five planned slices returned
**every one of them not-implementable as written**, including two real
design errors of mine. Corrected in the document before writing any code:

* **S5's alignment formula did not deliver its own property.** It was
  scale-invariant, so a free-rider submitting a correctly-directed but tiny
  update scored identically to full-magnitude honest work — exactly the
  free-riding the section exists to price. It was also self-referential
  (the aggregate includes the worker's own contribution). Corrected to a
  leave-one-out, magnitude-carrying, cohort-normalised score.
* **The transcript leaf omitted optimizer state.** Two of the three model
  families this repo ships use stateful optimizers (`mnist-cnn` SGD with
  momentum, `lora` AdamW), so `θ_{i-1} → θ_i` is not reproducible from
  parameters alone and single-step re-execution would have been unverifiable
  for them. Added `opt_hash_{i-1}`, plus a precise fixed-point encoding for
  the state hash (a raw float hash is neither reproducible nor comparable) —
  with the consequence recorded that ε can never be set below one
  quantization unit.
* S4's cohort check cannot reject at submit time (the cohort does not exist
  yet; a rejection rule is order-dependent and lets the first submitter
  escape), needs a lean index rather than reading `VerifiedCommitments`
  (hundreds of KB of range proofs per entry), needs a MAD floor (honest
  workers all clip to the same norm, so MAD is frequently zero) and a
  minimum cohort size; and "replace the self-history check" must not be read
  as "delete it" — its `else` branch is what forces the pre-baseline audit.
* S3: the audit reveal transport is consume-on-read (`path.unlink()`), so a
  committee larger than one cannot verify anything; commit–reveal makes a
  premature FAIL irrevocable; `UnbondingDelay` defaults to 0 everywhere, so
  a no-reveal slash is escapable; and a fresh production chain would have a
  0% audit rate with no bootstrap path.
* S6 splits: the chain-side statistic ships, but enforcing exclusion on the
  data plane hits a genuine three-way deadlock (worker drain ↔ aggregator
  fold gate ↔ chain openings) and is deferred with explicit unblock
  conditions.

The phase order is also corrected: P1 must precede P2b and P4 (both ship
detectors whose only consequence is to invoke a committee this document
classifies as Critical-broken), and S6a must precede P4 (it partitions the
participant set P4 scores, or excluded workers silently score neutral).


### FL-PoW security analysis + remediation design (docs only)

`docs/FLPOW_SECURITY.md` — the authoritative analysis of what the useful-work
layer actually guarantees, and a complete protocol design to close the gaps.
No code changes; this is the design that phases P1–P3 will implement.

The finding that motivated it: **the chain cannot distinguish real training
from a well-formed fabrication.** `num_steps` is self-reported and compared
only to a minimum; no dataset commitment exists; the audit verdict is a
committee boolean (`vote_audit`) with no re-execution anywhere in the tree —
the cosine-similarity re-execution described in CLAUDE.md and
docs/CONSENSUS.md was never implemented; and the audit committee IS the
validator set, so useful-work integrity rests on trusting the same 2/3 that
produce blocks.

Design contents: Proof of Training Transcript (commit the trajectory as a
hash chain, prove a VRF-selected slice — audit cost ~0.6% of a round instead
of 100%, which is what lets the audit rate rise enough for the economics to
close); dataset pre-commitment; an independent verifier registry with
commit–reveal voting and verdict fraud proofs; cohort-relative anomaly
detection replacing the self-referential baseline; a real per-worker
contribution signal from the already-on-chain coordinate openings (the
α = 0.6 term is currently a per-round CONSTANT, identical for every worker,
so free-riding pays the same as honest work); robust statistics on the
chain-visible projection to bound poisoning under secure aggregation; three
privacy tiers making the privacy/verifiability/cost trilemma an explicit
per-task choice; and the bond/slash/audit-rate inequality that "cheating is
negative-EV" always depended on but which was never stated or enforced.

Also lands phase P0 (truth in documentation): CLAUDE.md and
docs/CONSENSUS.md no longer describe re-execution and a cosine threshold
that no code implements, docs/THREAT_MODEL.md carries the three new top
risks, and docs/PRODUCTION_READINESS.md records this as blocker A4 —
outranking the remaining B1/B2 measurement work.


### Audit remediation part 3: remaining findings closed (spec 23)

The tail of the 45-finding audit — every remaining actionable item, so the
list is now empty except what needs hardware or an external campaign (B1/B2).

* **Range proofs work with production parameters.** The Boudot four-square
  decomposition used nested O(sqrt(n)) enumeration, which returns for the
  demo CRT primes (`P_min` ~ 2^18) and simply NEVER RETURNS for real ones
  (`P_min` ~ 2^192, so the descent starts near 2^96) — proof generation hung
  rather than failing. Added a deterministic Rabin–Shallit path
  (PRNG-seeded-from-the-witness search for a helper prime `p ≡ 1 mod 4`, then
  Hermite–Serret via `sqrt(-1) mod p` + Euclidean descent) that decomposes
  2^192-scale values in ~1s and stays reproducible for audit replay; the
  exhaustive path still serves small values unchanged.
* **Batch-splitting no longer beats honest settlement.** ContributionWeights
  normalize within a batch, so `settle_epoch_rewards_batch(epoch, 1)` gave a
  singleton `Perbill::one()` and paid full base reward with NO quality
  multiplier — and the crank is permissionless. Each payout is now capped by
  the worker's OWN quality factor (audit pass rate x reliability x clipped
  loss delta), which no batching can raise.
* `propose_aggregate`'s weight now charges for the per-participant
  `RoundOpenings` reads and sketch summation it actually performs.
* Audit integrity: votes are tallied over CURRENT committee members only (an
  audit spanning a session rotation counted departed delegates); forced
  no-baseline audits emit `AuditScheduled` and report the real
  `should_audit`; a commitment that is both force-audited and VRF-selected is
  no longer queued twice (which double-counted its pass/fail tallies).
* `reliability_bps` is finally chain-maintained (EMA over audit verdicts) —
  it was validated at registration, discarded, and then documented as a live
  scoring input while sitting at a constant forever.
* dpos `queue_unbond` merges into the newest chunk when the queue is full
  instead of silently dropping the amount (which stranded a slashed
  offender's entire remaining stake with no release path).
* The runtime no longer advertises `dev`/`local_testnet` genesis presets it
  served as empty defaults — a chain that builds, starts, and can never
  author a block. Genesis docs now state plainly that
  `allow_unattested_finalize` defaults to the PERMISSIVE dev value.
* Privacy: the RDP accountant fails CLOSED on a non-finite sampling rate (it
  charged zero epsilon, erasing the step from the budget); `PublicParams`
  validates the paper's `p_0 * L < P_min` lift bound, without which
  externally supplied parameters make `prove_secret` reject-sample forever.
* Python: streaming retries re-query their resume point (a retry after
  partial progress could never succeed); shard resolution retries with
  backoff instead of silently pinning the worker to shard 0 for its
  lifetime; the loss report is bound to the verdict's round (a post-vote
  state re-read could attribute another round's checkpoint, and the chain's
  first-report-pins rule would make that the committee's answer); a
  deterministically-rejected `attest_round` marks the attempt voted instead
  of resubmitting every pass; `InMemoryChainClient` gained the
  `list_pending_audits` mirror the worker's reveal path always called.

### Audit remediation: full-repository review of 9 subsystems (spec 23)

A nine-dimension audit of the chain, privacy crate, Python stack, scripts
and docs produced 45 findings. Every one was re-verified against the source
before any change; the 11 high-severity and the actionable medium/low items
are fixed here, each with a regression test.

**Consensus / epoch accounting**
* Epoch barrier keyed `(task, epoch)` with carry-forward + a crank gate: a
  fast shard could otherwise run a round ahead and complete the NEXT
  epoch's barrier alone, advancing `task.epoch` past an epoch its siblings
  never contributed to (silent reward/loss mis-bucketing).

**Slashing / economics — every one of these made cheating cheaper**
* `submit_commitment` now requires a live registration: task assignments
  outlive `deregister_worker`, so a worker could keep earning after its
  bond was released — the exact escape A2 closed.
* Late audit verdicts slash directly when the epoch already settled.
  Settlement is permissionless with no audit horizon, so a worker could
  settle one block after submitting and the AuditFailure penalty was
  simply skipped.
* `record_epoch_sketch_status` (legacy, callable by any bonded aggregator)
  can no longer overwrite a status the chain verified itself — it could
  both fabricate a 25% slash and whitewash a failed worker.
* Per-epoch `SettledEpochs` marker replaces the global monotonic
  watermark, which permanently stranded any task starting below the
  highest-ever-settled epoch (escrow already burned).
* Reputation was fed Perbill parts on a bps scale and saturated for every
  contributor; evicted aggregators could re-enter leader election
  immediately; `withdraw_unbonded` demanded an exact unreserve and could
  lock matured funds after a rounded slash; dropped VRF audits now emit
  `AuditDropped` instead of vanishing.
* `--chain testnet` genesis was missing `unbondingDelayBlocks` while its
  doc comment claimed parity with the production patch — now set, and CI
  actually runs `check_prod_spec.py` against the built spec.

**Data plane**
* Signed receipts were bound to `(0, 0)` in every shipped deployment
  (`set_receipt_context` was called only by tests), so the on-chain
  selective-omission challenge they exist for could never verify. The
  aggregator now tracks the live round from chain state; live-verified
  receipts carry the real round, and the smoke fails if they do not.
* Cross-shard-group dropout no longer stalls a round forever (demotion is
  scoped to same-group peers, matching how masking works).
* Verifier DA now binds manifest AND transcript to the round under
  verification and requires a transcript entry — a replayed manifest or an
  empty one previously scored "ok". Shard checkpoints must declare their
  own coordinate window, which is what the phase-5 confinement guarantee
  always claimed.
* Inclusion-timeout retries consult the transaction pool before
  resubmitting, so a congested chain no longer double-executes
  non-idempotent extrinsics; the inclusion waiter walks every block back to
  the pre-submission head instead of sampling the head.
* Workers re-register after an aggregator restart (previously an
  epoch-long fleet livelock), resolve THEIR shard's leader endpoint, and
  no longer fail over on a protocol-level seed-wait timeout.
* Leader: the round-delta baseline advances only on observed finalization
  (a challenged attempt used to corrupt every later round), chunked
  checkpoints are recovered on restart, and the last shard's window is
  clamped rather than dropped.
* Any bare `//x` signer URI is now rejected without `CHAIN_ALLOW_DEV_KEYS`
  — the gate previously matched six exact names while every other dev-phrase
  derivation passed.

**Docs corrected to match code**: the V2.1 opening-seed spec (shard 0 vs
the round's real shard, in the Rust module doc and both Python twins),
CLAUDE.md's inverted difficulty formula, and its manual-seal note.

### B3 test-coverage closure: streaming live-smoke variant + nightly matrix + e2e wiring

* **`SMOKE_STREAMING=1` three-daemon smoke variant**: workers upload
  their masked vectors over the M6 streaming data plane
  (`WorkerDataPlaneV2.StreamGradientChunks`) and persist the
  aggregator's signed per-chunk receipts; the smoke then requires — on
  top of the attested-finalization + loss-report criteria — that every
  worker actually streamed (new `v2_streamed` worker event, the
  discriminator against the byte-equivalent unary path) and that every
  persisted receipt's sr25519 signature verifies over the locally
  recomputed spec-21 digest under the aggregator's key. Streaming
  receipts previously had unit coverage only; this is their live proof.
* The smoke now always exports `CHAIN_SIGNER_URI` to the aggregator so
  it signs M4 submission receipts (mirrors the production compose
  posture; inert for workers without `FLCHAIN_RECEIPT_DIR`).
* **Nightly workflow matrix** (`.github/workflows/smoke.yml`): default /
  streaming / shard-ranges variants run in parallel jobs (per-variant
  log artifacts), plus a light `e2e-inmemory` job running the 3-worker
  `fl/tests/test_e2e.py` suite that per-push CI deliberately excludes.

### Per-shard rounds phase 5: shard DA layout + windowed checkpoints + cross-shard rewards (spec 22)

The final phase of docs/PER_SHARD_ROUNDS.md — the data plane, verifier,
rewards and smoke follow-through for concurrent per-shard rounds:

* **Shard DA layout**: shard > 0 round objects publish under
  `da/task-{t}/shard-{s}/round-{r}/attempt-{a}/…`; shard 0 keeps the
  legacy prefix byte-for-byte. The DA manifest gains an optional
  `shard_index` (omitted when 0 — shard-0 manifest hashes unchanged) and
  shard verifiers reject a hash-matching manifest that declares another
  shard.
* **Windowed v2 checkpoints**: `RoundCheckpoint` gains
  `shard_index`/`window_offset`/`window_length`; a windowed checkpoint's
  `round_delta` must be zero outside the shard's window
  (`from_json` enforces it — verifiers prove a shard round moved only its
  own coordinate window) while `accumulated_delta` stays full-length, so
  the global-model contract (deterministic init + accumulated delta) is
  untouched. `build_round_checkpoint` confines the delta and the leader
  derives the window from the aggregator's extended `RoundAnchorResponse`
  (`vector_length` + `shard_ranges`, additive proto fields 6/7).
* **Cross-shard rewards aggregation** (the piece explicitly deferred from
  phase 4): `EpochShardProgress` and `FinalizedEpochRounds` now carry
  `(shard_index, round_id)` entries for EVERY shard round of the epoch,
  and `epoch_round_loss_delta` — the rewards pallet's
  `RoundLossProvider` — returns the saturating SUM of the per-shard
  committee medians (single-shard tasks unchanged). Pruning a shard round
  removes only its own entry from the epoch index. Runtime
  `spec_version` 21 → 22 (storage layout only; no call/event changes,
  Python client minimum stays 21).
* **Per-shard receipt contexts**: `set_receipt_context` is keyed
  `(task, shard)` and a shard-partitioned data plane signs each worker's
  receipts with its shard group's round context (`receipt_digest
  shard_index` — an omission challenge needs the shard the worker was
  actually dropped from).
* **Daemon fan-out completion**: the worker daemon scopes its spec-12
  openings submitter to its resolved shard (built after shard
  resolution, via `ShardScopedChain`); the operator loop cranks/settles
  per `OPERATOR_SHARDS`; compose passes `LEADER_SHARDS`/
  `VERIFIER_SHARDS` through.
* **Multi-shard smoke**: `SMOKE_SHARD_RANGES=1
  scripts/three_daemon_smoke.sh` now drives CONCURRENT per-shard rounds
  (one leader/verifier/operator instance per worker shard) and passes
  only when every shard reaches an attested finalization with a
  committee loss report AND the all-shards barrier advanced
  `task.epoch` — live-verified against the spec-22 node, alongside the
  unchanged single-shard default smoke.

### Per-shard rounds phase 4: chain pallet keyed rounds + epoch barrier (spec 21)

The Aggregation pallet now mirrors the phase-3 in-memory semantics
on-chain — every model shard runs its own concurrent round state machine
and the task training epoch advances behind an all-shards barrier:

* **Storage keyed `(task, shard_index)`**: `Rounds` and
  `CanonicalCheckpoint`/`RoundParticipants`/`AttestationVotes`/
  `ConflictClaims` became DoubleMaps; `AttemptHistory`/`RoundOutcomes`/
  `RoundOpenings`/`RoundLossReports`/`RoundLossValidationSet`/
  `OmissionClaims` NMaps with a shard component. Testnet reset, no
  migration (established convention).
* **New `*_shard` extrinsics at call indices 14–25** (`crank_round_shard`
  … `report_round_loss_shard`); the legacy task-scoped calls remain at
  their indices and operate on shard 0 through the SAME internal code
  path, so single-shard tasks are bit-identical to spec 20.
* **All-shards epoch barrier**: `open_round` registers its shard in
  `EpochActiveShards`; finalization records `EpochShardProgress`; when
  every active shard finalized, `task.epoch` advances once
  (`EpochBarrierCompleted` event), both sets clear, and
  `FinalizedEpochRounds(task, epoch)` records the completing
  `(shard, round_id)` — the rewards settlement gate therefore waits for
  the WHOLE epoch in multi-shard tasks.
* **Shard-scoped participants**: `submit_openings`/`close_openings`/the
  legacy-V2.0 skip gate consider only commitments whose `shard_index`
  matches the round's shard (`NotRoundParticipant` otherwise).
* **Replay separation**: `round_context(task, shard)` reads the shard's
  OWN round (seed, opening coordinates and the proposal binding hash all
  fold the shard-bound context); leader election for shards > 0 hashes
  `(task, shard, round)` under `FLCHAIN-AGG-LEADER-V3`; the receipt
  digest moved to `FLCHAIN-AGG-RECEIPT-V2` with `shard_index: u16` after
  `task_id` (a receipt from one shard's data plane cannot back an
  omission challenge against another shard's round) — Python twin +
  golden vectors regenerated.
* **`RoundOutcomeData` gained `shard_index`** (the design's
  `ShardRoundRecord`); every round event carries `shard_index`.
* `SubstrateRPCClient` round methods gained the same keyword-only
  `shard_index: int = 0` as the in-memory client (legacy call names for
  shard 0, `*_shard` variants otherwise; storage reads always
  shard-keyed), so `ShardScopedChain` now drives the real chain;
  `MIN_SUPPORTED_SPEC_VERSION` raised to 21.
* Pallet tests: concurrent shard rounds with independent state and
  seeds, barrier advancing the epoch exactly once, legacy/shard-0 call
  aliasing, and shard-scoped participant filtering (51 aggregation
  tests).

### Per-shard rounds phase 3: keyed in-memory rounds + shard-scoped daemons

The executable spec for the phase-4 pallet keying:

* `InMemoryChainClient` round state is keyed `(task, shard)` end to end —
  `rounds`, `round_outcomes`/`round_loss_reports`/`round_loss_validation`
  (`(task, shard, round)`), `canonical_checkpoints`, attestation votes —
  and every round method takes `shard_index` (keyword, default 0, so all
  existing single-shard flows are unchanged).
* **All-shards epoch barrier**: `crank_round` registers its shard as
  active for the current task epoch; the task epoch advances only once
  every active shard's round finalized. Single-shard flows (only shard 0
  active) advance immediately — the pre-phase-3 behaviour, byte-for-byte.
* `ShardScopedChain` proxy scopes a chain client to one shard by
  injecting the shard keyword into every round-scoped call — daemon call
  sites stay unchanged, and shard 0 passes the RAW client so the
  pre-phase-4 `SubstrateRPCClient` surface is untouched.
* `RoundLeader` / `RoundVerifier` gain `shard_index`;
  `leader_loop`/`verifier_loop` build one instance per (task, shard)
  from `LEADER_SHARDS` / `VERIFIER_SHARDS` (default "0").
* Closed-loop tests: two shards' rounds progress CONCURRENTLY with
  independent state machines, contexts, proposals and attestation; the
  epoch advances exactly once at the barrier; the full leader+verifier
  daemon loop closes a round on shard 1 while shard 0 has no round at
  all. (`ChainOpeningsSubmitter` dropped its hardcoded positional
  shard 0 so the proxy supplies the shard.)

### Ceremony cryptographic verification (A3 of the production plan)

The parameter-ceremony trust surface now reduces to exactly one
machine-uncheckable fact — that no party knows the factorization of N.
Everything else is enforced:

* **Canonical generators**: g and h must equal the nothing-up-my-sleeve
  hash-to-QR_N derivation from N (`flchain-g-v1`/`flchain-h-v1` domain
  labels). A ceremony operator who substituted a pair with a KNOWN
  discrete-log relation could equivocate Pedersen openings while
  passing every legacy structural check; the substitution is now
  rejected in Rust production admission
  (`validate_with_policy`/`validate_external_modulus`, new appended
  `ParamError` variants), the Python production load path
  (`load_public_params_with_ceremony`), and the new validator command
  `scripts/verify_ceremony.py`. The Python port of the derivation is
  byte-parity golden-tested against Rust's `select_generators`.
* **Modulus structure**: odd, composite (MR-64), not a perfect power,
  no small factors (< 100,000), at least the declared bit length.
* **Policy**: `verify_ceremony.py` requires a recognised multi-party
  generation method, ≥ 2 distinct participants and attestation evidence
  for MPC methods (`--allow-single-party` is the explicit dev escape).
* `PublicParams::insecure_wide_for_tests` now produces a REAL
  two-prime composite with canonical generators (deterministic public
  next-primes — insecure by construction, structure-valid), so tests
  exercise the strict admission path. Demo-scale moduli (< 2048 bits)
  skip strict checks with a loud notice; production chains reject them
  at admission anyway. The N-generation MPC itself remains external by
  design — see docs/PRODUCTION_READINESS.md A3.

### Unbonding delay — spec_version 20 (A2 of the production plan)

`docs/PRODUCTION_READINESS.md` records the production-necessity
classification (A: security gaps, B: measurement/validation, C:
launch-shape dependent, D: explicitly not required). A2 lands now:
instant unreserve let a cheating worker exit with its full bond before
the probabilistic audit resolved, and aggregators had NO unbond path at
all. With the genesis-configurable `UnbondingDelay` (dev 0 = legacy
instant; production patch 201,600 blocks ≈ 7 days, enforced by
`check_prod_spec.py`), deregistration/unbond removes the account from
service and leader election immediately but parks the named reserve —
still fully slashable — until `claim_unbonded_worker` /
`claim_unbonded_aggregator` after the delay. Re-registration/re-bonding
cancels a pending unbond without double-reserving (post-slash
shortfalls are topped up). Seven new pallet tests cover instant/delayed
paths, early/double claims, mid-window slashes reducing the claim, and
cancel-by-rebond. A1 (GRANDPA rotation by DPoS) was verified ALREADY
IMPLEMENTED via pallet-session (`NoteHistoricalRoot<Runtime, Dpos>` +
atomic `SessionKeys{aura, grandpa}`) — the stale "fixed devnet voter
set" claims in CLAUDE.md are corrected.

### Streaming receipts + gRPC fuzz hardening (cross-phase leftovers)

- **Streaming receipts (closes the M6 gap)**: the streaming data plane now
  returns M4 signed per-chunk receipts. `proto/worker.proto` gains a
  `ChunkReceipt` message and trailing `repeated ChunkReceipt receipts`
  fields on `UploadAck`/`UploadStatus` (wire-additive). The ack carries
  re-signed receipts for EVERY stored chunk of the worker's round vector —
  an aborted stream never returns its ack, so receipts from before the
  abort are recovered by the resume stream's ack, and a fully-uploaded
  restarted worker recovers them from `QueryUpload`.
  `AggregatorClient._stream_v2_chunks` persists them to
  `FLCHAIN_RECEIPT_DIR` like the unary path.
- **gRPC surface fuzzing (closes the M8 deferral)**: new
  `fl/tests/test_grpc_fuzz.py` — seeded, reproducible descriptor-driven
  fuzz pass over every `WorkerService`/`WorkerDataPlaneV2` RPC (boundary
  ints, NaN/inf floats, weird strings, random bytes/maps/nested messages),
  random streaming frame bursts, and raw non-protobuf wire bytes. The
  invariant is that the server only ever answers with deliberate status
  codes (never `UNKNOWN`/`INTERNAL` = unhandled exception) and keeps
  serving well-formed requests afterwards. The fuzz pass found no
  validation gaps; the stale "fuzzing deferred" notes in
  `aggregator.py`/`THREAT_MODEL.md` are updated.

### Per-shard rounds: design accepted, phase 1 landed

`docs/PER_SHARD_ROUNDS.md` specifies the M6 follow-up that unlocks
concurrent multi-shard training: rounds keyed `(task, shard)` with
`ShardRoundRecord`, per-shard leader election and masking committees,
an all-shards epoch barrier, a shard-segmented DA layout, and a
5-phase migration plan (additive spec bump; single-shard tasks stay
bit-identical). Phase 1 ships now: a shard-range round whose survivors
span MULTIPLE shard windows is rejected loudly
(`shard_mixed_round_rejected` event + `FAILED_PRECONDITION`; the round
times out and rotates) instead of silently mis-folding — pairwise
masks only cancel over the full survivor sum, so mixed windows
previously scattered mask-polluted garbage into the global model. The
fold decision is the new pure `_resolve_shard_fold`
(`MixedShardRoundError`); non-shard-range behaviour is unchanged.

### Worker aggregator failover: multi-endpoint + leader re-discovery

A dead aggregator endpoint no longer takes the worker down with it:

* `AGGREGATOR_URL` is now an ordered failover list (comma-separated).
  At startup the worker tries the chain-advertised leader endpoint
  (when `FLCHAIN_ENDPOINT_FROM_CHAIN=1`) first, then each static
  candidate in turn (`aggregator_unreachable` events), instead of
  blocking on one dead target.
* Mid-run, a CONNECTIVITY failure (gRPC `UNAVAILABLE` /
  `DEADLINE_EXCEEDED` / ready-timeout — never a protocol rejection from
  a healthy aggregator) triggers failover: the worker re-resolves the
  current round leader's advertised endpoint from the chain (the leader
  may have rotated to a different bonded aggregator), falls back to the
  next static candidate, rebuilds the client (`aggregator_failover`
  event) and forces re-registration on the new target. The round-resume
  cache keeps the epoch's materials for replay, so an already-committed
  epoch continues on the successor without re-training or
  re-committing.
* Single-endpoint deployments behave exactly as before.

### Aggregation pallet weights — spec_version 19

Every aggregation extrinsic moved off its placeholder inline weight
(nanosecond-scale ref_time, zero proof size — `submit_openings`' per-
opening Merkle verification was under-counted by ~3 orders of magnitude,
letting a caller stuff blocks with expensive verification) onto the new
`pallet_aggregation::weights::WeightInfo` trait, mirroring fl-pow/DPoS:
hand-tuned conservative `DbWeight`-scaled bounds with real ref_time and
proof-size components, `submit_openings(n)` scaling per opening
(~200 µs each) and `close_openings` carrying a flat 256-opener bound.
Pluggable for `frame-benchmarking`-generated constants once benchmarks
run on target hardware (docs/BENCHMARKING.md). Runtime wires
`SubstrateWeight<Runtime>`; tests use `()`. No call-index or layout
change — spec-18 clients interoperate. Runtime `spec_version` 18 → 19.

### Chunk-level DA: bounded object sizes for gigabyte-scale checkpoints

Checkpoint payloads exceeding `publish_round_da`'s `chunk_size` (default
8 MiB, applied AFTER gzip) are now stored as `checkpoint.json.part-NNNN`
objects — the long-declared-but-unused manifest kind `"chunks"`, one
entry per part committing to that part's sha256/size — and no single
`checkpoint.json` object is written. The `"checkpoint"` entry still
commits to the full concatenation, so the hash chain is unweakened: the
verifier hash-verifies every part, reassembles in cid order (cids are
zero-padded so lexicographic order IS reassembly order, capped at
10,000 parts), and checks the whole against the checkpoint entry before
gzip-sniffing and evaluating. A corrupted part is a DA `mismatch`
(reject); a missing part is `unverified` (abstain — a syncing store is
not proof of a fault). Small checkpoints keep the single-object layout
byte-identically; the `_check_da` dimension now fully verifies chunked
payloads instead of skipping the `chunks` kind.

### lora base revision pinning + nightly live-smoke CI

* **lora revision pinning.** A floating hub base ("main") can silently
  change between workers/verifiers, breaking the deterministic-adapter
  contract and making committee loss reports incomparable. The trainer
  now honours `FLCHAIN_LORA_REVISION` and the verifier evaluator
  `VERIFIER_EVAL_LORA_REVISION` (tag / branch / commit hash), passed to
  `from_pretrained(revision=...)` and — verifier-side — folded into the
  hashed validation-set identity so mixed committees fail loudly at the
  chain's first-report-pins check. Unset keeps pre-revision hashes
  byte-identical (full back-compat); local-path bases ignore the
  revision. Compose passes both through (worker + verifier services).
* **Nightly live smoke in CI** (`.github/workflows/smoke.yml`): the
  three-daemon 2-worker smoke — release node, real gRPC aggregator,
  committee attestation ON — runs nightly and on demand with
  release-profile cargo caching, CPU torch, and the PyO3 privacy wheel;
  daemon logs are uploaded on failure. Per-push CI (unit suites, wheel,
  chaos, compose, audit) is unchanged.

### Worker round-resume cache: mid-round failures no longer deadlock the epoch

Liveness fix for the failure chain the 2-worker smoke exposed: after the
on-chain commitment lands, a failure in any aggregator leg (masked
gradient, chunks, sketch opening) used to make the next iteration
re-train and re-commit — the chain rejects the re-commit with
`DuplicateCommitment` and the daemon then marked the epoch done WITHOUT
ever delivering its data plane. With every worker in that state the
round could never complete and the epoch never advanced. The daemon now
caches `(epoch, result)` the moment the chain commitment lands and a
same-epoch retry replays the aggregator legs with those exact materials
(`round_resumed` event) — every leg accepts byte-identical
re-submissions idempotently. This also stops retries from re-charging
the DP accountant (previously each retry burned another full round of
epsilon). At that historical point the `DuplicateCommitment` → park-epoch
fallback remained for process restarts, where the cache (and the original
materials) was genuinely lost. **Superseded by spec 33:** the worker now
persists pre-RPC write-ahead opening/submission state, reconciles exact
inclusion and never treats `DuplicateCommitment` as successful completion.
Fidelity: `InMemoryChainClient.submit_commitment` now
enforces the pallet's `SubmittedCommitments` uniqueness key
(who, task, epoch, shard) with a `DuplicateCommitment`-marked error, so
in-memory runs exercise the same failure surface as the live chain.

### Shard assignment unified: workers declare their chain shard at registration

Root-cause fix for the multi-worker coordination bug the 2-worker smoke
found (previously worked around with `FLCHAIN_TRUST_WORKER_SHARD=1`):
the aggregator assigned shards by registration order while workers
follow the on-chain scheduler, and the two orderings disagree. The
registration request now carries the worker's chain-resolved shard
(`WorkerRegisterRequest.chain_shard_index`, proto3 `optional` — fully
wire-compatible: old aggregators ignore it, old workers omit it and
keep the legacy registration-order behaviour). The aggregator adopts
the declaration as the worker's expected shard for all coordination
checks (commitments, chunks, openings) and echoes it in the register
response's `ShardAssignment`; out-of-range declarations are rejected,
and a CHANGED declaration on re-register follows the DH rekey rule
(allowed only before any masked payload exists for the epoch). The
chain's `verify_commitment` remains the binding shard check.
`FLCHAIN_TRUST_WORKER_SHARD=1` still exists for legacy clients; the
smoke no longer needs it.

Verified live: the 2-worker smoke PASSED on the declared-shard path
with no trust flag — workers on chain-assigned shards 0 and 1, zero
shard mismatches or round errors, round 1 finalized via committee
attestation with the loss report on-chain and all four verifier
dimensions `ok`.

### Scale hardening: preflight, aggregator recovery, gzip DA checkpoints, multi-worker smoke

Four deployment-readiness gaps closed in one batch:

* **DP/VSS range preflight** (`FLWorker._check_dp_vss_coherence`). The
  committed value is `min(clip(privatized_norm), C) * 2^bits` against the
  group's `p_min`; when `C * 2^bits >= p_min` a DP noise draw —
  deterministic per (worker, task, epoch) — overflows the range and every
  retry of that epoch fails identically while burning DP budget (found
  live by the three-daemon smoke). The worker now checks the triangle at
  startup AND whenever it adopts aggregator-served params: production
  refuses to start; dev prints a `dp_vss_range_incoherent` event with the
  exact `max_safe_clip` so the operator can size `C` or the group.
* **Aggregator global-model persistence** (`AGGREGATOR_STATE_FILE`,
  default `$CHECKPOINT_PATH/v2_global_model.json`). The accumulated V2
  global model (rounds / vector_length / delta) is atomically persisted
  after every fold and restored on startup — previously an aggregator
  restart silently reset the federation's model to zero, a single point
  of failure. Corrupt or inconsistent state files are loud
  (`aggregator_state_load_error`) but never brick startup; compose mounts
  the file on the durable `checkpoint-data` volume.
* **Gzip DA checkpoints.** `publish_round_da` compresses `checkpoint.json`
  payloads above 64 KiB (`compress_threshold` arg; `mtime=0` keeps the
  bytes — and therefore the manifest sha256 — deterministic).
  `RoundCheckpoint.from_json` sniffs the gzip magic transparently, so
  verifiers need no configuration and the manifest hash chain covers the
  compressed bytes as stored. JSON delta vectors compress ~4-6x, which is
  what keeps million-parameter dense checkpoints tractable in the DA
  store.
* **Multi-worker smoke.** `scripts/three_daemon_smoke.sh` now runs
  `SMOKE_WORKERS` (default 2, up to 4) workers on distinct dev signers
  (`//Bob`..`//Eve`), pre-creating each worker record, and the run is
  hermetic (a stale global-model state file from a previous run is
  removed before launch). The first 2-worker run found a real
  coordination bug: the aggregator's registration-order shard assignment
  disagreed with the on-chain scheduler's, so BOTH workers were rejected
  with `shard_index mismatch` and their epoch retries died on
  `DuplicateCommitment`. The smoke now runs with the documented
  `FLCHAIN_TRUST_WORKER_SHARD=1` posture (the chain's
  `verify_commitment` remains the binding shard check); unifying the two
  assignment sources is follow-up work.
* **Decoded dispatch errors.** `_assert_block_success` now appends the
  metadata-decoded pallet error name to extrinsic failures
  (`{'Module': {'index': 15, 'error': '0x08000000'}}` →
  `... (DeadlineNotReached)`), so daemon marker matching recognises
  expected outcomes (the operator loop was printing full tracebacks for
  routine `DeadlineNotReached` cranks) and humans can read the logs.
  Decoding is best-effort and never masks the underlying error.

Verified live: the 2-worker smoke PASSED on the real local testnet —
both workers on distinct chain-assigned shards (0 and 1) with zero
round errors, round 1 finalized via committee attestation, loss report
+84 milli on-chain, the verifier verdict carrying all four dimensions
(`da` / `participant_root` / `sketch` / `transcript_root`) `ok`, and
the aggregator's new state file live with two folded rounds.

### transcript_root is now verifiable — all four verdict dimensions close

The last unverifiable verifier dimension is real: the leader now binds
the proposal's `transcript_root` to the blake2b-256 of the EXACT
canonical bytes of the `transcript.json` it publishes to the DA store
(declared in-payload via `"binding": "flchain-transcript-root-v1"`; the
aggregator's internal anchor hash stays committed as the
`aggregator_transcript_hash` field). The verifier — which already
fetches and manifest-sha256-verifies the transcript payload — recomputes
the root over those bytes: match → `transcript_root: ok`, mismatch from
a binding-declaring leader → rejection, legacy transcripts (no binding)
→ `unverified` as before, so old proposals are never falsely challenged.
`run_experiment`'s DA publish binds identically. With this, an approving
verdict can carry `sketch` / `participant_root` / `da` /
`transcript_root` ALL verified. No chain change (`transcript_root` was
always an opaque leader-chosen commitment).

### Chain hardening: advance_task_epoch profile gate — spec_version 18

`FlPow.advance_task_epoch` now rejects V2Sketch tasks with the new
(appended) `EpochAdvanceProfileMismatch` error: V2 epochs advance ONLY
through Aggregation round finalization. The ungated crank let any signed
origin with a current-epoch verified commitment run the task epoch ahead
of the live round and strand it in `Open` — found live by the
three-daemon smoke and until now only mitigated client-side (the worker
stopped calling it for V2 tasks). The chain must not rely on client
behaviour. No layout/index change (error appended) → spec-17/18 clients
interoperate. `run_experiment`'s fallback crank is now best-effort
(prints the rejection instead of dying). Pallet test: a V2Sketch task is
rejected before the epoch-completeness check; V1 behaviour unchanged.
Runtime `spec_version` 17 → 18.

Verified live: the three-daemon smoke PASSED against the spec-18 node
(round 1 finalized via committee attestation, loss report on-chain) —
the gate does not disturb the daemons. Re-running to green surfaced one
more REAL product bug: `FLWorker._build_prover` dropped
`max_gradient_norm` when constructing `VSSConfig`, so the quantizer
silently used its 10.0 dataclass default — `MAX_GRADIENT_NORM` tightened
the DP policy clip and noise scale but never the VSS range check, making
the committed privatized norm overflow the group range as a
per-(worker, task, epoch)-deterministic coin flip that burned the whole
DP budget on unlucky seeds. The clip is now passed through, so an
operator can size `C * 2^quantization_bits` under the group's `p_min`
for structural (dice-free) safety; the smoke pins `C=0.04` (2621 < 3599
on the demo group).

### Three-daemon smoke PASSED on a real local chain — live-found fixes

`scripts/three_daemon_smoke.sh` (release node, real gRPC aggregator,
worker + leader + verifier + operator daemons, unattested dev bridge
OFF) drives a full production V2 round with zero `run_experiment`
involvement: worker trains (DP-SGD, VSS proof, on-chain commit, chunked
vector upload, spec-12 chain openings — 9 coordinates), leader closes
commits/seed/openings, publishes the DA object set and proposes with the
real manifest hash, the verifier approves with `sketch`/`participant_root`/
`da` all ok and reports **+7136 milli** committee loss on-chain, the
round Finalizes via attestation and round 2 starts by itself (epoch
advanced through round finalization; worker round-2 loss 3.97 → 0.21 —
the closed-loop global pull genuinely learns).

Reaching PASS surfaced and fixed real product bugs the in-memory tests
could not see:

- **`_assert_block_success` misattribution** (`chain_client.py`): the
  block-success check took the NEWEST extrinsic in the block instead of
  locating ours by hash — under concurrent daemons a foreign
  deterministic rejection killed our successful submission. Now located
  by raw `chain_getBlock` + local blake2b-256 (all wire shapes:
  int-list / bytes / hex), events checked for OUR index only.
- **Fresh-nonce resubmission**: shared-signer daemons can replace each
  other's transactions in the pool; `_submit_call` now rebuilds with a
  fresh nonce on never-executed failures (inclusion timeout, temporary
  ban, outdated/priority) and never retries executed dispatch failures.
- **scale-info BoundedVec wrapping** (`submit_openings`): the runtime
  metadata renders the openings/salt/siblings BoundedVecs as 1-field
  composites scalecodec doesn't special-case — each needs an extra list
  nesting (plain-encoding fallback kept for older metadata).
- **Worker epoch crank gated to V1** (`worker.py`): the daemon cranked
  `FlPow.advance_task_epoch` after every round; for V2Sketch tasks this
  ran the task epoch ahead of the live round and stranded rounds in
  Open (previously masked by the operator dev bridge).
- **Worker V2 data plane completed** (`worker.py`): the daemon never
  uploaded the chunked vector nor the delayed-seed sketch opening
  (only `run_experiment` did), so no aggregator round ever finalized;
  new `_submit_v2_data_plane` runs phases 2-3 after the masked gradient.
- **Leader identity across ss58 prefixes** (`leader.py`): the round
  leader is rendered in the runtime's ss58 prefix, the client in its
  default — `_same_account` now compares decoded public keys.

### lora family checkpoint loss evaluation

Closes the "lora deferred" gap in the verifier's loss evaluator
(`flchain_fl/loss_eval.py`):

- **`ValidationSetSpec.params`**: family-specific identity pairs folded
  into the hashed canonical descriptor. For `lora` the EFFECTIVE base
  model + adapter shape (`base`, `lora_r`, `lora_alpha`, defaults merged
  at construction) are pinned, so verifiers with different configurations
  derive DIFFERENT `validation_set_hash`es and the chain's
  first-report-pins rule separates them. demo/mnist-cnn hashes are
  unchanged (the field is omitted when empty).
- **`lora` eval task**: rebuilds the PEFT-wrapped causal LM exactly as
  `model_zoo.build_lora_trainer` (same `manual_seed(0)` → `from_pretrained`
  → `get_peft_model` draw order; parity-tested), evaluates over the
  ADAPTER-only flatten (`flatten_trainable_state`, partial
  `load_state_dict(strict=False)`) — matching the worker's M6
  adapter-only committed vector. The validation set replays
  `synthetic_lm_batches`' class prototypes (generator seed 0) with
  held-out samples from the spec seed. Env:
  `VERIFIER_EVAL_MODEL=lora` + `VERIFIER_EVAL_LORA_BASE/R/ALPHA`.
- Tests build a LOCAL deterministic tiny GPT-2 (no network): hash
  pinning, worker-trainer parity, zero-delta = 0 milli, and a genuinely
  trained adapter reporting a positive delta (+23 milli locally).

### In-memory spec-12 fidelity + full-dependency test sweep

- **`InMemoryChainClient.get_round_context_hash`**: the in-memory client
  now carries the spec-12 round-context surface (synthetic, deterministic
  — same role as its synthetic proposal binding hash, NOT byte-compatible
  with the pallet). `ChainOpeningsSubmitter.for_chain` and
  `run_experiment`'s dry-run therefore exercise the on-chain openings
  path against the in-memory client too; the test-local `_CtxChain`
  subclasses are gone.
- Verified the daemon slices under the REAL data plane: with grpcio,
  cryptography, opacus, substrate-interface and a locally built
  `flchain_privacy` wheel installed, the previously-skipped gRPC / secure
  aggregation / VSS / deployment suites all run — 443 passed (was 367
  with the heavy deps skipped).

### Committee-posture hardening + leader observability

- **Operator dev bridge is now gated** (`scripts/auditor_settle_loop.py`):
  `OPERATOR_UNATTESTED_FINALIZE` controls the `finalize_unattested` call —
  with verifier sidecars attesting for real, the bridge would race the
  committee and finalize rounds before any vote lands. Default stays ON in
  local/dev mode (legacy single-daemon behaviour) and is OFF in
  `FLCHAIN_DEPLOYMENT_MODE=production` (where the chain's genesis
  `allow_unattested_finalize=false` rejects it anyway). The startup line
  logs the effective mode; `settle_round` bookkeeping is unaffected.
- **Leader ops metrics** (`flchain_fl/leader.py`): `RoundLeader` writes
  `leader_rounds_proposed` (per successful `propose_aggregate`) and
  `leader_dropped_openers` (per worker dropped at `close_openings`) to the
  shared ops report; `scripts/monitor.py` exports them as
  `flchain_leader_rounds_proposed_total` /
  `flchain_leader_dropped_openers_total`. The compose `leader` service now
  mounts the ops-report volume so the metrics actually flow.

### Round-leader daemon closes the production V2 loop

Second half of removing the demo driver from the round path (the first
half — worker-daemon chain openings — is below). The bonded aggregator
now has a leader sidecar, so the three daemons together (operator:
crank/settle; leader: leader-only transitions; verifiers: attest) run V2
rounds end-to-end without `run_experiment.py`.

- **`flchain_fl/leader.py`** (new): `RoundLeader` drives one idempotent
  pass per call: `Open` → `close_commits` once the aggregator's gRPC
  round anchor is ready; `CommitClosed` → `finalize_seed`;
  `SeedFinalized` → wait for the workers' spec-12 openings, closing as
  soon as every verified V2.1 committer opened, or after a grace window
  (default 60 s) with the laggards in `dropped` — never before at least
  one opening; `OpeningsVerified` → recompute the chain-side aggregate
  sketch hash (wrapping-i128 sum over the frozen participants'
  `RoundOpenings` — the exact computation the chain and verifier
  perform), derive the CANONICAL participant root
  (`participant_root_from_accounts`, so the verifier's advisory dimension
  now verifies), publish the round DA objects (v2 checkpoint via the
  shared `da_publisher`) and `propose_aggregate` binding the real
  `da_manifest_hash`. Skips rounds led by another aggregator. On restart
  the previous accumulated delta is recovered from the leader's own DA
  store so `round_delta` stays post − pre across restarts.
- **`scripts/leader_loop.py`** (new): the runner — bonded aggregator
  signer (`CHAIN_SIGNER_URI`), its own aggregator's gRPC endpoint
  (`AGGREGATOR_URL`), optional object store; reconnect-on-death,
  deterministic chain rejections tolerated. Compose service `leader`
  (profile `leader`).
- Closed-loop test: worker commits + opens (`chain_openings`), leader
  drives every transition + DA publish, verifier fetches the leader's DA
  objects and approves with ALL dimensions ok (`sketch`,
  `participant_root`, `da`) and the loss report landing — zero
  `run_experiment` involvement.

### Worker daemon submits spec-12 chain openings

First half of closing the production V2 round loop (the demo driver was
the only thing submitting on-chain coordinate openings, so daemon
deployments could never reach `OpeningsVerified` — a round leader had
nothing to close over).

- **`flchain_fl/chain_openings.py`** (new): `ChainOpeningsSubmitter`
  retains each committed epoch's quantized vector + salts (the exact
  leaves under the on-chain `update_root`) and, whenever the task's
  aggregation round sits in `SeedFinalized` for a retained epoch, derives
  the chain-side signed coordinates (`derive_opening_seed(seed,
  RoundContext::hash)` → `derive_signed_coordinates`) and submits the
  Merkle-proved openings with the worker's own signer — once per round
  attempt (a timed-out attempt re-finalizes a NEW seed, so a new attempt
  resubmits). `DuplicateOpening` (e.g. a restarted worker) marks the
  attempt done. Import-light; requires the client's spec-12 surface
  (`get_round_context_hash` etc.), silently disabled otherwise.
- **Worker daemon wiring**: V2Sketch tasks construct the submitter
  (opt out with `FLCHAIN_CHAIN_OPENINGS=0`), retain the committed vector
  right after the round processor (BEFORE the aggregator gRPC leg, so a
  failed upload never loses the openings), and poll once per loop pass —
  including idle passes, since the leader finalizes the seed on its own
  clock. Events: `chain_openings_submitted` / `chain_openings_error`.

The second half — a leader loop driving
`close_commits`/`finalize_seed`/`close_openings`/`propose_aggregate` with
the shared DA publisher — is the next slice.

### Verifier loss evaluation: deployment surface

Follow-up to the spec-14 data plane below — makes the loss-report path
deployable and observable outside the demo driver.

- **Shared DA round publisher** (`flchain_fl/da_publisher.py`): the round
  DA publish routine (transcript + v2 checkpoint + manifest, canonical
  bytes, replica label from the store) is extracted out of
  `run_experiment.py` into `publish_round_da` /
  `build_round_checkpoint` (zero-pads a grown tracked vector, rejects a
  shrunk one), so any future aggregator-leader daemon publishes the
  byte-identical object set the verifier sidecar fetches. The experiment
  script now delegates. Cross-module contract test: published objects →
  verifier DA dimension "ok" → evaluator → `report_round_loss`.
- **Loss-report ops metric**: the verifier increments
  `loss_reports_submitted` in its ops report after a successful
  `report_round_loss`; `scripts/monitor.py` exports it as the
  `flchain_loss_reports_total` counter (M8 metric set).
- **Compose wiring**: the `verifier` service passes
  `VERIFIER_EVAL_MODEL` / `VERIFIER_EVAL_SEED` / `VERIFIER_EVAL_SAMPLES`
  through (worker image already ships CPU torch), so enabling committee
  loss reporting is a one-variable deployment change.

### Verifier real loss evaluation (spec 14 data plane)

Fills the `RoundVerifier.evaluate_loss_delta()` stub — the last unwired
piece of the spec-14 committee loss-report surface. Python-only; no chain
change.

- **DA checkpoint format v2** (`flchain_fl/da_checkpoint.py`): the round's
  `checkpoint.json` DA object now carries the model-delta vectors on top of
  the v1 metadata — `accumulated_delta` (the aggregator's tracked global
  mean-delta AFTER the round; the pipeline-wide contract is global model =
  deterministic init + accumulated delta) and `round_delta` (post − pre),
  plus the `model` registry family. One object therefore pins both the
  proposed and the previous model — no cross-round DA fetches. v1
  metadata-only payloads still parse (delta fields `None`) and are skipped.
  `run_experiment.py --v2-loop` publishes the v2 payload (tracks the
  previous accumulated delta across rounds).
- **Torch-optional evaluator** (`flchain_fl/loss_eval.py`):
  `CheckpointLossEvaluator` rebuilds the deterministic initial model
  (byte-for-byte the worker's init draw sequence; parity-tested), applies
  the checkpoint deltas, and measures the validation-loss delta on a fixed
  held-out set. `validation_set_hash` commits to the canonical validation
  SET DESCRIPTOR (`sha256(domain ‖ {family, seed, num_samples, version})`),
  not raw tensor bytes — identically configured committee members derive
  the same pinned hash, and the chain's first-report-pins rule rejects
  divergent configurations. Families: `demo`, `mnist-cnn` (lora deferred).
- **Verifier wiring** (`flchain_fl/verifier.py`):
  `evaluate_loss_delta()` fetches the checkpoint from the INDEPENDENT
  verifier store through the manifest hash chain (proposal
  `da_manifest_hash` → manifest blake2b → entry sha256/size) before
  trusting it; an approving `run_once` then submits `report_round_loss`
  alongside its vote. Env-gated via `VERIFIER_EVAL_MODEL` /
  `VERIFIER_EVAL_SEED` / `VERIFIER_EVAL_SAMPLES` (unset keeps the old
  stub behaviour). Best-effort: any fetch/verify/eval failure logs
  `verifier_loss_eval_error` and never blocks the attestation vote.

### M1-soak follow-ups + faucet hardening

Closes the remaining open items from docs/SOAK_M1_RESULTS.md (merged onto
main from `docs/m1-soak-results`, statuses re-audited) and fixes three
defects found reviewing the M8 faucet.

- **Soak gate connectivity window** (`flchain_fl/soak.py`): the connectivity
  criterion is now a *window* check — fail only when a contiguous
  peers-below-`--min-peers` stretch exceeds `--max-peer-outage` (default
  300 s) — so a single-sample reconnect blip no longer voids a multi-day run
  (the run-3 manual waiver), while a sustained partition (run-2) still fails.
- **Operator signer separation** (SOAK §7.5): `deployment.DEV_WORKER_SIGNER_URIS`
  starts at `//Bob` (`//Alice` stays reserved for sudo/operator; the local
  chain spec now endows `//Ferdie` so all five worker slots are funded) and
  `auditor_settle_loop.py` honors a dedicated `OPERATOR_SIGNER_URI`
  (fallback: `CHAIN_SIGNER_URI`, then `//Alice`).
- **Closed federated loop in the worker daemon** (SOAK §7.6): for V2Sketch
  tasks the worker now pulls the aggregator's accumulated global mean-delta
  at each new epoch (paged `fetch_global_model`) and loads init+delta into
  its local model — the same base+delta scheme `run_experiment --v2-loop`
  already used. Best-effort and non-fatal; opt out with
  `FLCHAIN_PULL_GLOBAL=0`.
- **Faucet fixes** (`scripts/faucet.py`): the per-address cooldown is keyed
  on the decoded 32-byte account id (new `ss58_account_id`), so re-encoding
  the same key under another ss58 network prefix no longer bypasses the
  limit; the signing nonce lock now spans `submit_extrinsic` (two overlapping
  drips no longer produce a colliding nonce and a spurious 502); expired
  cooldown entries are pruned so the state file stays bounded.
- Housekeeping: `cargo fmt` drift (toolchain 1.96.1 / edition 2024) applied
  across `chain/`; unused imports and placeholder-less f-strings removed
  from `fl/`, `scripts/`, `simulation/` (generated proto stubs untouched).

### Phase 8 (M8): production-testnet release surface — spec_version 17

- **Governance emergency pause (chain, spec 17)**: the aggregation pallet gained
  a genesis-configurable `Paused` storage flag (default `false`), the
  `set_paused(bool)` Root/governance extrinsic (call index 13), the `PausedSet`
  event, and the `Paused` error. While paused, `crank_round` opens no new round
  and no new attempt (the round cadence is frozen), but already-live rounds still
  `settle_round` / `prune_round` and their leader/committee phase calls run, so
  in-flight work drains cleanly. This is the rollback-safety lever — pause, swap
  the runtime, unpause. Purely additive (new call at a new index; no existing
  call/event/error/storage layout changed) → spec-16/17 interoperate. Pallet unit
  tests cover: signed origin rejected, pause blocks the first crank + no round
  created, unpause restores the cadence, and settle/prune still drain while
  paused. Runtime `spec_version` 16 → 17.
- **Testnet faucet (`scripts/faucet.py` + `fl/tests/test_faucet.py`)**: a
  rate-limited token dispenser — small HTTP endpoint (`GET/POST /drip`) that
  sends a fixed signed `Balances` transfer from a funded account, with a
  persisted per-address cooldown (default 1 / 12 h) and a global sliding-window
  cap (default 200 / h). Import-light (no torch; the `substrate-interface` import
  is deferred), pure-Python ss58 checksum validation, reuses the `chain_client`
  signing pattern. 15 unit tests (cooldown, global cap, rollback, persistence,
  address validation, dispense against a fake chain).
- **M8 monitoring metrics (`scripts/monitor.py` + `docker/grafana-dashboard.json`)**:
  new on-chain gauges (`flchain_aggregation_active_rounds`,
  `flchain_fl_pow_dp_budget_limit_milli`, defensively sourced from chain storage)
  plus the M8 operational metric set (round timeouts/retries/challenges,
  attestation participation, aggregator failover/slash counts, sketch mismatches,
  chunk throughput, S3/IPFS availability, checkpoint recovery, reward/slash
  accounting, DP budget consumed, per-phase round durations) read from an
  ops-report JSON (`FLCHAIN_OPS_REPORT_PATH`, same pattern as the phase-4
  reports). New "M8 Release Surface" Grafana panel row. Monitor unit tests
  extended.
- **M8 monitoring producers (`flchain_fl.ops_report` +
  `scripts/ops_health.py`)**: the aggregator and verifier now write the metrics
  they can authoritatively observe (chunk throughput, phase durations, round
  timeouts/challenges, sketch mismatches, checkpoint recovery, and DA/store
  availability) into the shared report. Concurrent processes merge updates
  under a cross-platform advisory lock and publish snapshots atomically. The
  independent storage probe supports one-shot and watch modes; Compose shares
  the report volume between aggregator, verifier, and monitor.
- **Monitoring hardening**: the packaged `flchain-ops-health` sidecar now runs
  in the monitoring profile against the aggregator's shared storage settings
  and persistent checkpoint volume. Ops-report schema v2 adds per-observation
  freshness timestamps, role-scoped backend labels, and stale-gauge eviction;
  chunk throughput writes are throttled off the per-chunk hot path.
- **Windows Docker build portability**: copied shell entrypoints are normalized
  before execution and `.gitattributes` pins `*.sh` to LF.
- **Node telemetry worker**: chain-spec telemetry endpoints now create and run
  the `sc-telemetry` background worker and feed its handle through the client,
  Aura import/authoring, GRANDPA import/voter, and standard service tasks.
- **Multi-arch release workflow (`.github/workflows/release.yml`)**: the
  tag-triggered node-binary build now matrixes `x86_64-unknown-linux-gnu` +
  `aarch64-unknown-linux-gnu` (apt cross-linker for aarch64), with the ci.yml
  disk-cleanup + protoc setup, and uploads both binaries plus a `SHA256SUMS` to
  the GitHub Release.
- **Public-testnet chain spec + node-operator docs**: `chain/node/src/chain_spec.rs`
  gained `public_testnet_config()` (`--chain testnet`) — production security flags
  (`allowInsecureDemoParams=false`, `allowUnattestedFinalize=false`,
  `dpBudgetLimitMilli=100000`, matching `chain/specs/production-genesis-patch.json`
  / `scripts/check_prod_spec.py`) with env-driven bootnodes (`FLCHAIN_BOOTNODES`)
  and telemetry (`FLCHAIN_TELEMETRY_URL`). New "Public Testnet Node Operators (M8)"
  section in docs/DEPLOYMENT.md (validator onboarding via `author_rotateKeys` →
  `session.setKeys` → `dpos.register_candidate`, aggregator + verifier sidecar,
  env matrix, faucet, monitoring, emergency pause/rollback).
- **Deprecation & rollback strategy (docs/RELEASE.md)**: production
  `AllowV1Tasks=false` + the `V1Norm` removal timeline, per-milestone
  `spec_version` rollback (17→16 is layout-safe), the pause control as the
  rollback lever, and the emergency multisig+timelock governance intent.
- Docs: docs/COMPAT.md (spec 17 + `set_paused`/`Paused`), docs/THREAT_MODEL.md
  (pause control + faucet abuse surface, spec 17 baseline).

### Phase 7 (M7): crypto-parameter ceremony binding + DP hardening — spec_version 16

- **Ceremony-bound RSA parameters (chain, spec 16)**:
  `FlPow::set_public_params` gained a `transcript_hash: [u8; 32]` argument.
  Production chains (`AllowDemoParams = false`) require
  `params_id == blake2b-256("FLCHAIN-PARAMS-V1" ‖ transcript_hash ‖
  length-prefixed canonical N/g/h ‖ ordered CRT primes ‖ lift_prime(8B BE)
  ‖ threshold(2B BE) ‖ randomness_bound_l(8B BE))` — new error
  `CeremonyBindingInvalid`; demo
  chains keep the existing permissive behavior. Byte-level spec + transcript
  schema (`flchain-ceremony-transcript-v1`) in docs/CRYPTO_SETUP.md;
  Python twin `flchain_fl/ceremony.py`, transcript emitter
  `scripts/gen_params.py --ceremony-transcript`, cross-language golden
  vectors in both test suites. Workers read the authoritative task params id
  from `FlPow::TaskPublicParams` so production V2 commitments carry the
  ceremony-bound id rather than the legacy group-only hash. Boneh-Franklin
  distributed generation stays an external ceremony dependency. Production
  deployment now validates the actual referenced multi-party transcript and
  reads the full stored payload back; a self-consistent embedded hash is not
  trusted.
- **DP policy attestation hardening (spec 16)**: `GradientCommitment` gained
  a trailing OPTIONAL `dp_policy: Option<DpPolicyData { sample_rate_milli:
  u32, clip_norm_quantized: u64, accountant_id: u8 }>` (SCALE append, like
  `vector_meta`; `None` = legacy on budget-disabled dev/local chains).
  Budget-enabled production-style chains require `Some`; it is checked
  on-chain for the supported RDP accountant (`DpPolicyInvalid`) and bound
  into the `dp_noise_commitment`
  preimage: `H(seed ‖ sigma_q(8B BE) ‖ "%.6f" sigma ‖ sample_rate_milli(4B
  BE) ‖ clip_norm_quantized(8B BE) ‖ accountant_id(1B))` (docs/PRIVACY.md).
- **Chain-mixed DP noise seed + selected reveal (Python/chain)**: a worker's
  VRF key is immutable after registration (`VrfKeyRegisteredAt`,
  `VrfKeyAlreadyRegistered`). DP entropy is the verifiable sr25519 VRF output
  over the finalized future block at `registered_at + AuditEntropyDelayBlocks`,
  then `SHA-256("flchain-dp-seed-v1" ‖ vrf_output ‖ beacon ‖
  task/epoch/shard)`. This fixes the previous latest-block/key choice and is
  auditable. Full seed material remains in memory until the exact commitment
  is selected; `AuditRevealStore` publishes a private atomic consume-on-read
  record, and the operator verifies chain commitment/policy/beacon/VRF before
  voting. Missing reveals never auto-pass and historically failed after a
  grace period. **Superseded by spec 33:** missing or unverifiable material is
  `INCONCLUSIVE`/abstention; a terminal no-quorum withholds only that task's
  contribution without worker FAIL or slash.
- **On-chain DP budget (spec 16)**: per `(worker, task)` storage
  `DpBudgetSpentMilli` accrues a conservative no-subsampling zCDP epsilon
  estimate per verified commitment (`round_epsilon_milli`; formula and
  δ=1e-5 constant in docs/PRIVACY.md); exceeding the active
  `DpBudgetLimit` (genesis `dpBudgetLimitMilli`, runtime default 100000
  milli-ε, 0 = disabled — dev/local chain specs set 0) rejects with
  `DpBudgetExhausted`; event `DpBudgetCharged`. The Python RDPAccountant
  remains the tight tracker and gained monotone persisted state
  (`state_dict`/`save_state`/`load_state`, worker env
  `FLCHAIN_DP_STATE_FILE`, required in production). Workers now charge the
  actual commitment `num_steps` rather than one synthetic step. The chain
  remains the rollback-resistant budget authority; the local file preserves
  tight accounting across normal restarts. The immutable VRF seed is likewise
  persisted through required production `FLCHAIN_VRF_SEED_FILE`.
- **Finality-gated round seed (spec 16, closes the M2 TODO)**: aggregation
  `finalize_seed` entropy now comes from the block hash
  `SeedFinalityLagBlocks` (runtime: 5) below the head, folded with the
  `RoundContext` (`FLCHAIN-ROUND-SEED-V2` domain). Residual trust documented
  honestly (heuristic finality depth, not an on-chain finality proof).
- **CI production-spec gate**: runtime test
  `production_genesis_policy_enforces_m7_invariants` (production genesis
  rejects demo params, rejects unbound params, accepts a ceremony-bound
  payload, refuses `finalize_unattested`) + new `scripts/check_prod_spec.py`
  (raw & patch chain-spec flag checker, pure-python twox128) with unit tests;
  CI/release run it against `chain/specs/production-genesis-patch.json`, where
  demo params and unattested finalization are false and the DP budget is
  explicitly non-zero.

### Phase 6 (M6): 7B LoRA data plane + dual-layer DA — spec_version 15

Code deliverables for the M6 data plane (plan items 1–5; the
10/50/100-worker 7B scale ACCEPTANCE runs need a GPU fleet and are
explicitly out of scope). Interface deltas in docs/COMPAT.md.

- **Task profile separation (chain, spec 15)**: new enum
  `TaskProfile { HorizontalAdapterFL (default), ModelParallelExperimental }`
  appended as the TRAILING field of `TrainingTaskData` and
  `CreateTaskParams` (SCALE append; pre-spec-15 encoders append `0x00`).
  `ModelParallelExperimental` tasks emit the new `ExperimentalTaskProfile`
  event and carry a SEPARATE privacy claim (activations cross node
  boundaries — docs/THREAT_MODEL.md). Python `create_task` passes
  `task_profile`; `get_task_profile` reads it back.
- **LoRA/adapter training path (Python)**: `WORKER_MODEL=lora` — HF
  transformers + PEFT wrapper (optional `lora` extra), base model
  `FLCHAIN_LORA_BASE` (CI default `sshleifer/tiny-gpt2`). ONLY the LoRA
  adapter weights enter the committed update vector
  (`model_vector.flatten_trainable_state`: requires_grad params sorted by
  name, row-major flatten); dense mode stays behind `FLCHAIN_LORA_DENSE=1`
  for benchmarks. New `flchain_fl/compression.py`: versioned top-k +
  error-feedback compression (`COMPRESSION_TOPK_EF_V1`, residual carry,
  deterministic lower-index tie-break), worker opt-in
  `FLCHAIN_COMPRESSION=topk_ef`; the version rides in the update metadata
  and DA transcript (on-chain `quantization_version` unchanged at 1).
- **Real-sharding groundwork**: each shard owns a fixed uniform coordinate
  window of the update vector (`shard_coordinate_range`/`shard_slice`,
  last shard zero-padded so all round openings share one `vector_len`);
  with `FLCHAIN_SHARD_RANGES=1` workers train the full adapter but commit
  and upload only their window, and the aggregator scatters single-shard
  rounds into the full-length global model. Aggregation stays
  single-round: per-shard rounds / `ShardRoundRecord` / per-shard masking
  committees are the noted M6 follow-up.
- **gRPC streaming data plane**: NEW versioned service `WorkerDataPlaneV2`
  (client-streaming `StreamGradientChunks` with strictly-increasing
  sequence numbers + idempotency token, `QueryUpload` resume,
  `AGGREGATOR_MAX_STREAM_FRAMES` backpressure budget); the unary
  `WorkerService` is unchanged. Server frames reuse the exact unary
  `SubmitGradientChunk` validation/receipt path; workers opt in with
  `FLCHAIN_STREAMING=1`.
- **S3 + IPFS dual-layer DA**: new `flchain_fl/object_store.py`
  (S3-compatible via optional boto3 `s3` extra — credentials ONLY from the
  env chain, short-lived presigned GETs; `LocalDirObjectStore` fallback;
  retention-window-gated deletes, keep-last-N canonical checkpoints) and
  `flchain_fl/da_manifest.py` (canonical-JSON `DataAvailabilityManifest`,
  blake2b-256 `manifest_hash` — the proposal's `da_manifest_hash` is now
  the hash of a REAL manifest). `run_experiment --v2-loop` publishes
  transcript/checkpoint/manifest at propose time; the aggregator mirrors
  checkpoints into the store; the verifier sidecar verifies the manifest +
  payload sha256s from an INDEPENDENT store (`VERIFIER_DA_URL`/`_DIR`) and
  ABSTAINS on unverifiable DA; `monitor.py` gained
  `flchain_da_manifest_readable`/`flchain_da_manifest_hash_match` gauges.
  Compose carries commented MinIO/S3 env examples (no MinIO service in the
  default profile).

### Phase 5 (M5): contribution-scoring finale — spec_version 14

The reward weighting is completed and honestly named: `Shapley` becomes
`ContributionWeight` (Shapley-style approximation), the missing scoring
inputs land, and the incentive properties are locked by property tests.
Interface deltas in docs/COMPAT.md.

- **Rename**: `chain/pallets/rewards/src/shapley.rs` →
  `contribution.rs`; `approximate_shapley_weights` →
  `contribution_weights(contributions, max_loss_delta_milli)`. A
  `#[deprecated]` alias with the old name/signature remains for exactly one
  release. ARCHITECTURE/CONSENSUS wording aligned to "ContributionWeight
  (Shapley-style approximation)".
- **Scoring inputs completed** (`ContributionScore` gained `audit_passes`,
  `audit_failures`, `reliability_bps`, `loss_delta_milli`):
  - capped accepted samples: `Config::MaxSamplesPerCommitment` (4 096 in
    the runtime) clamps self-reported `num_samples` per commitment at
    observer time;
  - audit pass rate: `on_audit_resolved` now tallies passes AND failures
    (new storage `EpochAuditStats`); settlement folds an
    `(1+p)/(1+p+f)` multiplier into the weight (failures still
    hard-exclude via the existing slash gate);
  - sketch consistency: unchanged semantics — verified V2.1 openings
    (`note_epoch_sketch_verified`) keep full quality, missing/failed stays
    the existing slash path;
  - reliability: task-registry `WorkerCapabilities.reliability_bps`
    (chain-maintained) read directly through the Config supertrait and
    mapped to a `[0.5, 1.0]` factor;
  - clipped loss delta: new aggregation extrinsic 12
    `report_round_loss(task, round, loss_delta_milli, validation_set_hash)`
    (attestation-committee members, while `Attesting`/`Finalized`;
    first report pins the validation set; bounded, deduped; committee
    MEDIAN stored in `RoundOutcomes.loss_report` and cleared per attempt) —
    exposed to rewards via new trait `RoundLossProvider` (runtime adapter
    `AggregationRoundLoss` → `epoch_round_loss_delta`), clipped to
    `±Config::MaxLossDeltaMilli` (1 000) and folded as the α-dominant
    performance factor (`[0.4, 1.6]`, α = 0.6 per the reward formula).
    The verifier sidecar gained the `evaluate_loss_delta()` hook — a stub
    returning `None` until the Phase 6 data plane provides checkpoint +
    pinned-validation-set access.
- **Weighting function**: the base coalition utility is UNCHANGED — it was
  already sqrt-concave in samples/steps/commitments (and additive in shard
  coverage), so a Sybil split cannot increase total payout; the new
  per-identity multipliers are split-neutral. Locked by
  `sybil_split_does_not_increase_total_reward`.
- **Property tests** (new `proptest` dev-dependency on flchain-rewards):
  reward conservation (payouts never exceed the funded pool), weight
  normalization (Perbill weights sum ≤ 1.0), slash accounting
  (`remaining + slashed == original`; `applied_bps` monotone in repeat
  offences, capped at 80%).
- **Python**: `chain_client.report_round_loss` (+ `InMemoryChainClient`
  mirror with median/window/dedup semantics), `MIN_SUPPORTED_SPEC_VERSION`
  13 → 14.

### Phase 4 (M4): attestation quorum, receipts, challenges, slashing, endpoint discovery — spec_version 13

The round-finalization trust moves from the permissionless dev bridge to a
verifier-committee quorum, and every slash condition in the
docs/AGGREGATOR_DECENTRALIZATION.md table is wired to the aggregator bond.
Interface deltas in docs/COMPAT.md; threat-model rows updated.

- **Attestation quorum** (aggregation extrinsic 10 `attest_round(task,
  proposal_hash, approve)`): committee = active DPoS delegates (new trait
  `AttestationCommitteeProvider`, runtime adapter `DposAttestationCommittee`
  — same pattern as fl-pow audits). Votes bind to the canonical proposal
  binding hash `blake2_256("FLCHAIN-AGG-PROPOSAL-V1" ‖ RoundContext::hash
  (shard 0) ‖ proposal fields ‖ blake2_256(cid) ‖ da_manifest)` so a swapped
  proposal or rotated attempt invalidates votes. ceil(2c/3) approvals →
  `Finalized` (shared `do_finalize_round` with the full checkpoint/epoch
  effects, `unattested: false`); ceil(2c/3) rejections → attempt archived
  `Challenged` + 30% leader slash + eviction; an `Attesting` deadline
  passing without quorum is now archived as `Challenged` (withholding
  slash) by `crank_round`. `finalize_unattested` is downgraded to a LEGACY
  genesis-gated dev bridge — production chain specs set
  `aggregation.allow_unattested_finalize = false` (now viable).
- **Verifier sidecar**: new import-light `fl/flchain_fl/verifier.py`
  (`RoundVerifier`: recomputes the aggregate sketch from on-chain
  `RoundOpenings` × frozen `RoundParticipants`, advisory participant-root
  comparison, transcript root explicitly unverifiable until Phase 6 DA;
  approve/reject only on verified dimensions, abstain otherwise) +
  `scripts/verifier_loop.py` daemon (operator-loop skeleton) + compose
  profile `verifier` (one per validator, its own `CHAIN_SIGNER_URI`).
- **Signed receipts**: `GradientChunkResponse`/`SketchOpeningResponse`
  gained optional `receipt_signature`/`receipt_signer`/`receipt_round_id`/
  `receipt_attempt`; the aggregator signs
  `blake2_256("FLCHAIN-AGG-RECEIPT-V1" ‖ worker pubkey ‖ task ‖ round ‖
  attempt ‖ scope ‖ index ‖ payload_hash)` with its bonded key
  (`CHAIN_SIGNER_URI` env plumbing; round context via
  `set_receipt_context`). Workers persist receipts to a bounded JSONL store
  (new `fl/flchain_fl/receipts.py`, `FLCHAIN_RECEIPT_DIR`). Cross-language
  golden digests locked (Rust `m4_digest_layouts_match_python_golden_vectors`
  ↔ `fl/tests/test_receipts.py`).
- **Challenges** (aggregation extrinsic 11 `submit_round_challenge`):
  `ConflictingProposal` (leader-signed second binding hash; sr25519 verified
  via new `LeaderSignatureVerifier` trait → runtime `Sr25519LeaderSignature`)
  and `SelectiveOmission` (leader-signed receipt for a worker absent from
  the frozen participant set). Slash table wired as runtime constants
  (30/30/20/2% bps of the remaining bond) through new task-registry helpers
  `slash_aggregator_bond(who, bps)` / `evict_aggregator(who)`; 30%-tier
  slashes evict from `AggregatorList`; wrong aggregates (spec-12 sketch
  mismatch) and withholding (timeout crank, accumulating 2%) slash without
  a challenge. Double-jeopardy guards (`ConflictClaims`/`OmissionClaims`);
  a round whose retry cannot elect a leader (all evicted) closes instead of
  wedging.
- **Endpoint discovery** (task-registry): `bond_aggregator` gained an
  optional bounded `endpoint` (≤128 B, SCALE layout change), new extrinsic
  10 `set_aggregator_endpoint`, new storage `AggregatorEndpoints`;
  `worker.py` resolves the round leader's endpoint from chain under
  `FLCHAIN_ENDPOINT_FROM_CHAIN=1` (AGGREGATOR_URL stays the devnet
  default).
- **gRPC hardening (bounded scope)**: per-worker chunk budget + per-chunk
  byte cap + explicit out-of-order sequence errors on the aggregator;
  malformed-input tests added. Full protocol fuzzing deferred to Phase 8.
- Python client: `MIN_SUPPORTED_SPEC_VERSION` 12 → 13; new methods
  `attest_round` / `submit_round_challenge` / `get_round_participants` /
  `get_round_openings` / `get_proposal_binding_hash` /
  `set_aggregator_endpoint` / `get_aggregator_endpoint`;
  `bond_aggregator(endpoint=None)` signature change. `InMemoryChainClient`
  mirrors the attestation flow (configurable `committee_size`).

### Phase 3 (M3): V2.1 on-chain vector-commitment binding — spec_version 12

Binds the scalar norm proof to the actual aggregated vector: salted
coordinate Merkle openings and the aggregate-sketch consistency check now
verify ON-CHAIN. Full byte-level spec in docs/V2_DESIGN.md ("V2.1 On-Chain
Vector Binding"); interface deltas in docs/COMPAT.md.

- **fl-pow V2.1 commitment surface**: `GradientCommitment` gained a trailing
  OPTIONAL `vector_meta: Option<VectorCommitmentMetaData { vector_len,
  chunk_count, quantization_version (=1), payload_root: Option<[u8;32]> }>`
  (new fields — V1Norm and existing V2 fields untouched; `None` = legacy
  V2.0). `update_root` is now documented/enforced as the salted coordinate
  Merkle root (leaf = `H(0x00 ‖ len ‖ (index ‖ i128 value ‖ salt_len ‖
  salt))`, SHA-256, node `H(0x01 ‖ l ‖ r)`); `payload_root` stays optional
  until the off-chain chunk-root lands (TODO). New error
  `VectorMetaInvalid`; new helper `v2_commitment_bindings(task, epoch)` for
  the runtime adapter.
- **Aggregation pallet openings pipeline** (new extrinsics 8/9): the round
  seed lives here, so the openings do too. `submit_openings` — the CHAIN
  derives the opened indices from `sha256("flchain-v2.1-opening-seed" ‖
  round_seed ‖ RoundContext::hash(shard 0))` (worker cannot choose),
  verifies each Merkle path against the worker's committed `update_root`
  and the `max_l2_norm_quantized` value bound, and stores the sketch
  contribution (`sign·value`, i128). `close_openings` freezes the
  participant set (openers cannot be dropped) and enters the previously
  reserved `OpeningsVerified` phase. `propose_aggregate` (V2.1 path) then
  recomputes the aggregate sketch as the wrapping-i128 sum and hashes it —
  a mismatch archives the attempt as **`Challenged`** (new failure branch,
  objective on-chain evidence; leader rotates via the retry machinery);
  a match reports per-participant `Verified` sketch status to Rewards.
  Legacy V2.0 rounds keep the `SeedFinalized → Attesting` skip; when every
  commitment is V2.1 the skip fails `OpeningsRequired`. New storage
  `RoundOpenings` / `RoundParticipants` (cleared on every new attempt);
  new Config `MaxOpenedCoords(256)` / `MaxOpeningProofDepth(40)` /
  `MaxOpeningSaltBytes(64)` / `MaxRoundParticipants(64)` /
  `CommitmentSource` / `SketchStatus`; new runtime-wired traits
  `V2CommitmentProvider` (→ fl-pow) and `SketchStatusNotifier` (→ rewards).
- **Rewards**: `record_epoch_sketch_status` DEPRECATED for V2.1 rounds
  (kept for legacy V2.0 tasks); the chain writes `Verified` itself via the
  new `Pallet::note_epoch_sketch_verified`. The spec-11 round-finalized
  settlement gate is unchanged.
- **Task-creation parameter admission**: weak sketch configs are rejected
  per the documented miss-probability bound `P_miss(f) ≤ (1-f)^min(dim,
  len)` — `64 ≤ sketch_dim ≤ 256`, `sketch_dim ≤ opened_coords_per_round ≤
  4096` (new task-registry consts `MIN_V2_SKETCH_DIM` / `MAX_V2_SKETCH_DIM`
  / `MAX_V2_OPENED_COORDS`).
- **Cross-language golden vectors**: `fl/tests/vectors/v21_golden.json`
  (+ `gen_v21_golden.py`) lock the RoundContext hash, opening seed, derived
  signed coordinates, salted Merkle roots/paths, sketch contributions and
  aggregate hash byte-for-byte; asserted by both
  `fl/tests/test_cross_lang_vectors.py` and the aggregation pallet test
  `v21_golden_vectors_match_python`. Tampering (wrong value / salt / path /
  index / root / count / sketch hash) is covered on both sides.
- **Python**: new `flchain_fl/round_context.py` (byte-exact RoundContext);
  `sketch.py` gained `derive_opening_seed` / `wrap_i128` /
  `aggregate_sketches_wrapped` / `aggregate_sketch_hash` (fixed Z_2^128
  domain, explicit wrap); `chain_client` gained `submit_openings` /
  `close_openings` / `get_round_context_hash`, encodes `vector_meta`, and
  bumped `MIN_SUPPORTED_SPEC_VERSION` 11 → 12 (default
  `opened_coords_per_round` 32 → 128); `worker.py` V2 commitments carry
  `vector_meta`; `run_experiment.py --v2-loop` submits the chain openings
  between `finalize_seed` and `propose_aggregate` and proposes the
  chain-recomputable sketch hash.
- Known M3 limits: one opening set per ACCOUNT per round (multi-shard
  accounts bind their first commitment until M6 per-shard rounds);
  `payload_root` optional pending the off-chain chunk root.

### Phase 2 follow-up: Python round-flow migration + rewards round-finalized gate

Completes the two M2 leftovers (spec_version stays 11; no extrinsic surface
change).

- **Python migration to the Aggregation round flow** (BREAKING for the
  client API): `SubstrateRPCClient` gained `crank_round` / `close_commits` /
  `finalize_seed` / `propose_aggregate(participant_root, transcript_root,
  aggregate_sketch_hash, checkpoint_cid, da_manifest_hash)` /
  `finalize_unattested` / `settle_round` / `set_round_interval` plus read
  helpers `get_round` (Rounds storage → dict with normalized phase string)
  and `get_canonical_checkpoint`; `record_round` / `rotate_aggregator` /
  `get_round_record` were deleted (callers updated, no wrappers).
  `MIN_SUPPORTED_SPEC_VERSION` bumped 9 → 11. `InMemoryChainClient` now
  mirrors the round state machine (bond/leader gate, forward-only phases,
  checkpoint written only on Finalized, finalize advances the task epoch);
  `fl/tests/test_round_anchor.py` rewritten against it.
  `scripts/run_experiment.py --v2-loop` anchors each aggregator round through
  crank → close → seed → propose → finalize (epoch advance now comes from the
  finalized round; fl-pow `advance_task_epoch` is only the fallback), and
  `scripts/auditor_settle_loop.py` is the permissionless round driver for V2
  tasks (crank each pass + dev-bridge finalize + settle_round bookkeeping),
  keeping the legacy epoch advance for V1 tasks only.
- **Rewards round-finalized settlement gate** (plan Phase 2 exit criterion):
  V2 sketch contributions for epoch E only settle once every contributing
  task's aggregation round for E is `Finalized`/`Settled`; otherwise the
  contribution is treated exactly like a missing sketch verification
  (existing `MissingSketchOpening` slash path — no new slashing). New trait
  `flchain_rewards::RoundFinalizedProvider` (rewards `Config::RoundFinalized`),
  implemented by the runtime adapter `AggregationRoundFinalized` over the new
  `flchain-aggregation` storage `FinalizedEpochRounds` (`(task, task_epoch) →
  round_id`, written only on `Finalized`, cleaned up by `prune_round`;
  `RoundOutcomeData` gained `task_epoch: Option<u32>`). Epoch↔round mapping:
  the round for epoch E is the one whose finalize observed `task.epoch == E`
  (advancing the task into E+1). Rewards storage `EpochRequiresSketch: bool`
  replaced by `EpochSketchTasks: BoundedVec<TaskId, 16>` so settlement knows
  WHICH tasks to gate. V1 tasks unaffected; devnet reset (no migration).

### Phase 2 (M2): on-chain aggregation-round state machine (spec_version 11)

New pallet **`flchain-aggregation`** (`chain/pallets/aggregation`, runtime
pallet `Aggregation`) moves the aggregation-round lifecycle from the
aggregator's Python memory onto the chain. Requires a devnet reset (no
storage migration).

- **Round state machine**: `RoundPhase { Open, CommitClosed, SeedFinalized,
  OpeningsVerified, AggregateProposed, Attesting, Finalized, Settled }` +
  failure branches (`TimedOut/Challenged/Rejected/Retrying/Closed`). Per-task
  `round_id` + `attempt`, per-phase deadlines, states only move forward;
  retries open a NEW attempt (bounded `MaxAttemptsPerRound = 4`) and archive
  the failed one (`AttemptHistory`), never overwriting history.
- **Permissionless crank** (`crank_round`): auto-opens Round 1 for Assigned
  V2 tasks, times out stalled attempts (leader rotation = attempt bump over
  the bonded `AggregatorList`), closes rounds after attempt exhaustion, and
  opens the next round per the per-task cadence (`set_round_interval`,
  default `DefaultRoundIntervalBlocks = 10`; stored per task instead of
  extending `SketchConfig` so existing task-creation encodings are
  unchanged).
- **Leader transitions**: `close_commits` → `finalize_seed` (randomness from
  recent block hashes; TODO: finality-gated source) → `propose_aggregate
  (participant_root, transcript_root, aggregate_sketch_hash, checkpoint_cid,
  da_manifest_hash)` lands the round in `Attesting`. Temporary permissionless
  `finalize_unattested` (genesis flag `allow_unattested_finalize`, dev chains
  only) bridges until Phase 4 attestation; a `Finalized` round updates the
  canonical checkpoint pointer (the only writer) and drives
  `advance_task_epoch_unchecked` for V2 tasks. `settle_round` +
  `prune_round` (retention-gated, `RetentionRounds = 2`) bound storage.
- **`RoundContext`** domain type `(FL_PROTOCOL_VERSION, genesis_hash,
  task_id, round_id, attempt, shard_id, model_hash, params_id,
  verification_profile)` with canonical SCALE encoding and
  `blake2_256("FLCHAIN-ROUND-CTX-V1" ‖ SCALE(ctx))` hash helper, exported for
  fl-pow/Python reuse (M3 binds submissions to it).
- **task-registry migration removals** (BREAKING): storage `RoundRecords`,
  `RoundLeaderRotation`, `TaskEpochStartedAt`; extrinsics `record_round`
  (call 8) and `rotate_aggregator` (call 9, indices retired); helper
  `selected_aggregator`; type `RoundRecordData`. Aggregator bonding
  (`bond_aggregator`, `AggregatorBonds`, `AggregatorList`,
  `AGGREGATOR_RESERVE_ID`) stays in task-registry because the rewards pallet
  gates on it; the aggregation pallet consumes it via the
  `flchain_task_registry::Config` supertrait. `Config::RoundLeaderTimeoutBlocks`
  is deprecated (kept for source compatibility only). Python callers of
  `record_round`/`rotate_aggregator`/round-record queries must migrate to the
  aggregation pallet (follow-up task; see docs/COMPAT.md).

### Phase 0 (M0): toolchain fix + protocol versioning scaffolding

- **Toolchain**: rustc 1.93.0/1.94.0 ICE deterministically compiling the
  runtime for wasm32v1-none (check_mod_deathness); pin bumped to **1.96.1**
  and `chain/runtime/build.rs` now appends `-C link-arg=--allow-undefined`
  (1.96's lld no longer implicitly allows the Substrate host-function wasm
  imports). Runtime WASM builds end-to-end again.
- **Protocol versioning**: `FL_PROTOCOL_VERSION = 1` in the runtime;
  `protocol_version` fields on the protobuf envelopes (GradientCommitment,
  TrainingTask, AggregatedResult; stubs regenerated with grpcio-tools 1.78 /
  protobuf 6.31.1); the Python client refuses runtimes older than
  `MIN_SUPPORTED_SPEC_VERSION = 9` (`CHAIN_MIN_SPEC_VERSION` overrides).
- **Docs**: new `docs/COMPAT.md` (interface inventory, updated per PR) and
  `docs/THREAT_MODEL.md` (honest per-layer guarantees + ranked open risks);
  README security-semantics section rewritten.

### Phase 1 (M1): standard Session/Aura/GRANDPA consensus (spec_version 10)

Runtime now runs the standard consensus stack: pallet-timestamp/-authorship/
-session(+historical)/-aura/-grandpa/-offences wired with
`impl_opaque_keys!(SessionKeys { aura, grandpa })`; the DPoS election is the
`SessionManager` (validator set rotates atomically with GRANDPA authority
changes at 200-block sessions; chain epoch == session index, observer API
unchanged). The entire hand-rolled layer (raw Aura/Grandpa authority
storages, hardcoded dev keys, account==key mapping, hand-written
SessionKeys/AuraApi/GrandpaApi) was deleted; GRANDPA equivocation reporting
is live end-to-end (Historical key-ownership proofs → Offences → DPoS bond
slash). Chain specs seed `session.keys` from dev seeds; requires a devnet
reset (new genesis). Node release build verified on rustc 1.96.1.

#### dpos as SessionManager (details)

flchain-dpos now implements `pallet_session::SessionManager` (+ historical,
unit identification): sessions plan the elected, session-key-filtered
validator set one session ahead (`None` on an empty set — the previous set
is retained), `start_session` drives the epoch counter (epoch == session
index) and the EpochObserver fanout; the on_initialize block-counter
election was removed. Unregistering/undelegating now queues funds through an
unbonding delay (`withdraw_unbonded` releases matured chunks; stake stays
slashable meanwhile), and `sp_staking::OnOffenceHandler` slashes candidate
bonds (including unbonding chunks) on GRANDPA equivocation offences.
Runtime wiring (pallet-session/aura/grandpa/timestamp, spec_version 10) is
the next step — see the implementation plan.

### Permission convergence + funded rewards + aggregator election (M4/M5)

Runtime `spec_version` 9 — a breaking-runtime milestone toward the
production testnet plan: the normal protocol path (task creation → training
→ verification → audit → settlement → pruning) no longer uses Root anywhere.
Requires a devnet reset (new genesis); no storage migration is provided.

- **Funded, permissionless task creation** (`task-registry`): `create_task`
  is now a signed call taking a `reward_budget`, escrowed from the creator
  under the new `TASK_RESERVE_ID` named reserve (minimum
  `MinTaskRewardBudget`). `assign_task`/`complete_task` accept the task
  creator or Root; `auto_assign_epoch_tasks` is a permissionless bounded
  crank. New storage: `TaskCreators`, `TaskRewardEscrow`,
  `TaskEpochStartedAt`.
- **Reward conservation** (`rewards`): the per-epoch reward pool
  (`EpochRewardPool`) is credited exclusively by drawing
  `BaseRewardPerCommitment` from the submitting task's escrow (burning the
  creator's reserved funds); settlement pays out at most the funded pool.
  Root can no longer mint or allocate rewards: `distribute_rewards`,
  `apply_epoch_reputation`, `record_epoch_commitment`,
  `record_epoch_contribution`, `record_epoch_v2_contribution` and
  `record_epoch_audit_failure` were **removed**.
- **Contributions derived from chain facts** (`fl-pow` → `rewards`): a new
  `FlPowObserver` trait is wired in the runtime so every verified
  commitment records its contribution (samples/steps/shard coverage, deduped
  per worker/task/epoch/shard by the existing `SubmittedCommitments` gate)
  and every audit verdict marks failures — no off-chain mirror, no Root.
- **Audit committee** (`fl-pow`): Root-only `resolve_audit` was **replaced**
  by `vote_audit` — a threshold vote (`ceil(2c/3)`) of the audit committee,
  wired to the active DPoS delegate set (validators double as the
  verification committee). Votes are recorded on-chain (`AuditVotes`),
  duplicate votes rejected, and the winning side's average score is
  recorded.
- **Aggregator leader election + rotation** (`task-registry`, M4-lite): the
  bonded-aggregator registry (`AggregatorList`) now drives deterministic
  per-round leader selection (`selected_aggregator`,
  `blake2_256(domain‖task‖epoch)` over the ordered list); `record_round`
  only accepts the selected leader, and the permissionless
  `rotate_aggregator` moves leadership to the next candidate after
  `RoundLeaderTimeoutBlocks` without a round record. Workers retransmit
  idempotently after a rotation. Endpoint metadata on-chain and slashing
  remain future work (Phase B/C).
- **Sketch statuses are accountable claims** (`rewards`):
  `record_epoch_sketch_status` now requires a bonded aggregator signature
  instead of Root.
- **Permissionless settlement & pruning**: `settle_epoch_rewards_batch` is
  callable by any signed account; `prune_verified_commitments` /
  `prune_audit_results` are permissionless once the epoch is older than
  `PruneRetentionEpochs` (Root may still prune early in emergencies).
- **Python**: `chain_client.create_task` is signed and takes
  `reward_budget`; `assign_task` uses the permissionless crank (no
  `NotTaskOwner` startup races); `resolve_audit` casts committee
  `vote_audit` votes (`committee_uris`, devnet operator defaults to
  `//Alice,//Bob,//Charlie` via `OPERATOR_COMMITTEE_URIS`); settlement and
  prune calls are signed; new `get_aggregator_list` / `rotate_aggregator`
  helpers; `SettlementDriver.record_contributions` is now a logging counter
  (contributions auto-derive on-chain) and pruning tolerates
  `RetentionNotElapsed`.

### Devnet peer self-healing — reserved nodes (fix)

`gen_deployment.py` now emits `--reserved-nodes` (persistent, continuously
redialed peers, exempt from peer-slot limits) for every other host alongside
`--bootnodes` (startup discovery only). A validator link dropped after a
transient ban — e.g. the clock-skew bans seen on the heterogeneous
macOS+Windows fleet — previously never re-formed, stranding the node at a
reduced peer count (the "machine-b stuck at peers=1" symptom). Reserved is
additive; `--reserved-only` is intentionally not set. Applying it requires
regenerating each host `.env` and restarting the nodes.

### Worker RPC resilience — bound wedged websockets (fix)

The FL worker could freeze silently for tens of minutes when its node's
websocket went TCP half-open (correlated with a degraded single-peer libp2p
node): `SubstrateInterface` was created with no read timeout, so a chain RPC
blocked forever inside a socket `recv()` that never raised, and `_retry_rpc`'s
retry loop only advances on a *raised* exception. The container stayed
"running" with `RestartCount=0`. Pure Python client change — no runtime
upgrade.

- **Socket layer** (`chain_client.py`): the websocket now gets a finite recv
  timeout (`CHAIN_WS_TIMEOUT_SECONDS`, default 30s) plus TCP keepalive via
  `ws_options`, so a wedged `recv()` raises `WebSocketTimeoutException`
  instead of hanging forever. `_retry_rpc` detects stale-connection errors and
  rebuilds `SubstrateInterface` before retrying, recovering in-process without
  a container restart; non-connection errors retry in place as before.
- **Backstop** (`round_watchdog.py` + `worker.py`): a `RoundWatchdog` bounds
  each epoch round with a hard wall-clock deadline
  (`FL_WORKER_ROUND_WATCHDOG_SECONDS`, default 180s on substrate; 0 disables
  it for the in-memory backend). On expiry it force-exits (`EX_TEMPFAIL`) so
  `restart: unless-stopped` yields a fresh process that resumes at the
  chain-derived epoch with no double-submission.

### GRANDPA finality (M2)

The chain now has provable finality instead of longest-chain probabilistic
finality — the last M2 item:

- **Runtime** (spec_version 8): hand-rolled `GrandpaApi` mirroring the
  existing Aura integration — a raw `Grandpa/Authorities` storage value with
  a hardcoded dev fallback (Alice/Bob/Charlie ed25519, derived and verified
  against the substrate dev HDKD, not copied from memory). The set is static
  (set id stays 0); rotating the voter set with DPoS elections is M3.
  `generate_session_keys` now also creates the ed25519 `gran` key and
  `decode_session_keys` accepts both the new two-key and legacy one-key
  encodings.
- **Node**: GRANDPA block/justification import wrapped around the client,
  the GRANDPA notification protocol registered before network build, the
  voter task spawned on every node (voting only with a `gran` key in the
  keystore), and dev-seed insertion of the voter key so `--alice` etc.
  finalize out of the box.
- **Verified live**: a 3-node local net finalizes within seconds of the
  third voter joining (GRANDPA needs strictly more than 2/3 of 3 voters —
  2 nodes author but do not finalize) and finality then tracks the best
  block within ~2 blocks on all nodes.
- **Soak gate**: the collector records `finalized_number`
  (`get_finalized_block_number` on the chain client) and the gate gains a
  `finality` criterion — finalized head must advance and best-to-finalized
  lag stay ≤ 120 blocks (`--max-finality-lag`, waivable with
  `--no-finality-check` for pre-GRANDPA sample files).


### Paged global-model distribution (M2)

`GetGlobalModel` previously returned the entire accumulated delta in one
gRPC message — a hard wall around ~500k parameters (4 MB default message
limit). The request now takes `offset`/`limit` (limit=0 keeps the legacy
whole-vector behavior), the response echoes the slice offset alongside the
full `vector_length`, and the client gains `fetch_global_model`, which
pages through arbitrarily large vectors and restarts automatically if a
round finalizes mid-fetch (detected via `rounds_aggregated`/length drift).


### Phase A: on-chain aggregation round anchoring (M2)

First implementation phase of docs/AGGREGATOR_DECENTRALIZATION.md — the
aggregate becomes a chain-visible claim by a bonded identity:

- **task-registry pallet**: `bond_aggregator` reserves `MinAggregatorBond`
  under the new `AGGREGATOR_RESERVE_ID` named reserve (future phases slash
  it on proven misbehaviour); `record_round` lets a bonded aggregator anchor
  exactly one `RoundRecord` per (task, epoch) — participant-set hash,
  transcript hash, aggregate-sketch hash, checkpoint CID — with future
  epochs, duplicates, unknown tasks and oversized CIDs rejected.
  spec_version 6 → 7.
- **Aggregator**: `_finalize_v2_round_locked` computes the anchor material
  (participant hash over survivors, full aggregation-transcript hash,
  aggregate-sketch hash) before round state is consumed; new
  `GetRoundAnchor` RPC exposes it so the bonded operator can post the
  record without the aggregator process holding a chain key.
- **Chain client**: `bond_aggregator` / `record_round` / `get_round_record`
  on both the substrate and in-memory backends; the in-memory backend
  mirrors the pallet's gate semantics.
- **`run_experiment.py --v2-loop`** posts and verifies the round record
  every round before advancing the epoch.

### Aggregator decentralization design (M2)

`docs/AGGREGATOR_DECENTRALIZATION.md` — the accepted design for removing
the network's last unaccountable component. Threat analysis of today's
single aggregator (silent censorship, withholding, unanchored participant
sets — while masking already prevents it reading any individual update),
then four cumulative, independently shippable phases: **A anchor** (bonded
aggregator posts `RoundRecord` — transcript/participant/sketch hashes +
checkpoint CID — on-chain; makes wrong aggregates and censorship provable),
**B attest** (verifier set recomputes the O(sketch_dim) audit against
on-chain commitments, t-of-c finalizes; settlement only pays finalized
rounds), **C rotate** (VRF leader election, timeout rotation, slashing
table incl. receipt-based censorship proofs), **D shard committees** (one
committee per model shard — the M3 network-axis unlock). Worker
cryptography is unchanged in every phase.

### Streaming masked-vector aggregation (M2)

The V2 unmasking hot path no longer sums per-coordinate Python big-ints.
Since every unmasking step is arithmetic mod 2^64 followed by one
center-lift, `flchain_fl/vector_agg.py` computes the exact aggregate on
uint64 *residues* (the low 8 bytes of each encoded coordinate) with
wrapping numpy adds — including dropout-reveal subtraction — and
reinterprets the accumulator as two's-complement for the center-lift.
`encode_int_vector`/`decode_int_vector` gain byte-identical numpy fast
paths (decode falls back to the exact big-int path for beyond-i64 values
such as reveal streams). A pure-Python fallback keeps numpy optional and
is tested for equivalence against the original big-int semantics.
~28× faster at 1M coordinates × 3 workers (0.9 s → 32 ms); this clears
the first model-axis blocker in docs/SCALING.md (~10M-parameter rounds).

### First real model: WORKER_MODEL=mnist-cnn + scaling roadmap (M2)

The worker daemon previously hardcoded a 9-parameter demo regressor; the
model is now a deployment choice:

- **`flchain_fl/model_zoo.py`**: `WORKER_MODEL` env selects the trainer —
  `demo` (unchanged default) or `mnist-cnn`, a ~103k-parameter CNN. MNIST
  loads from IDX files (plain or gzipped) under `MNIST_DATA_DIR`
  (`scripts/fetch_mnist.py` downloads them); without data it falls back to
  a deterministic, learnable synthetic MNIST-shaped task so containers and
  CI never need network access. The V2 pipeline is unchanged — it flattens
  whatever module the trainer holds (~1.6 MB masked upload per round at
  this scale).
- **`docs/SCALING.md`**: the anchor document for the end goal ("model
  capacity grows with the network"): the three scaling axes (verification
  already O(sketch_dim) and model-size independent; network → committee
  aggregation; model → compressed updates + DiLoCo outer loop + real
  sharding), the dense-delta bandwidth physics, the distributed-MoE thesis
  for capacity ∝ network size, the structural-blocker checklist, and the
  M2→M4 milestone ladder with today's practical limits.

### Multi-machine devnet deployment + 72h soak gate (M1)

Tooling to take the devnet from one machine to 3+ real machines, and the
acceptance checker for the M1 soak gate:

- **`scripts/gen_deployment.py`** (`flchain_fl.deployment`): generates a
  per-host bundle — unique ed25519 libp2p node key, `.env` with the
  authority flag (`local` genesis Aura set), `--bootnodes` multiaddrs of
  every other host, role profiles, shared aggregator auth token, and
  per-worker dev signer accounts. Peer ids are derived locally from the
  generated keys (verified against Substrate's well-known dev node key), so
  there is no start-once-to-learn-the-peer-id bootstrap step.
- **`docker/docker-compose.host.yml`**: one compose file every machine runs;
  roles selected by `COMPOSE_PROFILES` in the generated `.env`. Mounts the
  per-host node key, binds p2p to the network (RPC stays loopback), and
  enables the V2 round-dropout deadline by default.
- **`scripts/soak_check.py`** (`flchain_fl.soak`): `collect` appends chain
  samples (best block, peers, task epoch, verified commitments, reward and
  slash totals) to JSONL for the whole run; `gate` replays the file against
  the M1 criteria — ≥72h continuous samples, no collector gap, no block
  stall, peers always connected, epochs advanced, rewards grew — and exits
  non-zero on failure. `SubstrateRPCClient` gains `get_block_number` /
  `get_peer_count` for the collector.
- **`docs/DEPLOYMENT.md`**: the 3-machine procedure — bundle generation,
  firewall expectations, startup, churn testing, and the soak gate — plus
  the explicit list of what a public testnet adds on top (M2).

### V2 vector-path dropout recovery (M1)

The V2 masked-vector round previously deadlocked if any registered worker
vanished: pairwise masks vs the dead peer never cancelled and the seed never
fixed. Rounds now survive dropouts at both phases when a deadline is
configured (`AGGREGATOR_V2_ROUND_DEADLINE_SECONDS` /
`v2_round_deadline_seconds`):

- **Survivor freezing**: if not all chunks are in by the deadline (measured
  from the round's first chunk), the seed fixes with the ≥2/3 quorum of
  complete workers as the frozen survivor set; late chunks/openings from
  dropped workers are rejected. A second deadline (from seed fix) drops
  survivors that never submit their sketch opening.
- **Hash-bound mask-stream reveals**: with chunk 0 — before anyone can know
  who will drop — each worker precommits
  `H(signed per-coordinate mask stream vs peer)` for every peer
  (`unmask_stream_hashes`). If a peer drops, survivors reveal the stream via
  the new `RevealVectorUnmask` RPC; the aggregator verifies it against the
  precommitted hash (a poisoned reveal is rejected) and subtracts the
  uncancelled masks from the aggregate before the sketch audit and FedAvg.
- Survivors learn the dropped set from `GetRoundSketchSeed`
  (`dropped_worker_ids`); the client gains `wait_for_round_sketch` and
  `reveal_vector_unmask`. FedAvg divides by the survivor count and the round
  result records `survivors` / `dropped`.
- Tests: recovery to the exact survivor sum after a pre-chunk dropout,
  tampered reveal rejected by the hash binding, and recovery from a
  post-chunk / pre-opening dropout.

### Auditor daemon + epoch settlement — the on-chain economics now run (M1)

The pallets exposed `resolve_audit` / `record_epoch_contribution` /
`settle_epoch_rewards_batch`, but nothing drove them: audits sat pending
forever and rewards stayed zero on every live run. Two off-chain drivers
close the loop (`fl/flchain_fl/settlement.py`):

- **`AuditorDaemon`**: reads `PendingAudits` (which materialize automatically
  via the entropy-delayed selection in `on_initialize`), re-executes each
  worker's DP attestation from its revealed `(seed, sigma)` via
  `dp_audit.audit_dp_attestation`, and submits `resolve_audit`. A worker that
  refuses to reveal fails the audit — refusing must not be cheaper than
  failing. Failures are recorded as slashable `EpochAuditFailures`.
- **`SettlementDriver`**: records every verified commitment of the epoch as a
  reward contribution, settles the epoch (rewards + reputation + slash
  execution), and prunes settled epochs from the bounded on-chain
  verified-commitment buffer so long-running tasks never brick.
- Workers retain their DP audit material per commitment
  (`FLWorker.audit_reveals`, bounded) so they can answer audits.
- `run_experiment.py --settle` drives the economics each round;
  `--byzantine-shard N` corrupts that shard's revealed sigma to prove the
  slashing path.
- Root/sudo-driven for the devnet milestone; promoting these into
  pallet-to-pallet hooks or a permissioned auditor set is a documented
  mainnet follow-up.

Verified live (3 rounds x 4 shards, closed loop + settlement): honest run —
audits all pass, reward balance 400→800→1200, reputation 7900→8971, bond
intact; Byzantine run (`--byzantine-shard 2`) — one audit failure per round,
rewards zeroed, slash count 1→2, reserved bond genuinely burned
(1,001,000 → 1,000,900 → 1,000,788).


### On-chain task epoch progression (M1)

Removes the "one task per training round" workaround: a task now advances
through epochs on-chain, so a single task carries a whole training run.

- **fl-pow `advance_task_epoch` extrinsic (permissionless)**: any signed
  account may crank a task to its next epoch, but only once the *current*
  epoch has at least one verified commitment — the gate is on-chain state, so
  no trust in the caller is required. A premature call can at worst skip a
  round, never forge one. Runtime `spec_version` 5 → 6.
- task-registry `advance_task_epoch_unchecked` helper (+ `TaskEpochAdvanced`
  event; `TaskNotAssignable`/`EpochOverflow` errors) performs the mutation;
  the gating lives in fl-pow, which owns the verified-commitment records
  (dependency direction: fl-pow → task-registry).
- Python: `SubstrateRPCClient.get_task_epoch` / `advance_task_epoch` (with
  in-memory equivalents); `run_experiment.py` (both modes) now runs all rounds
  against a single task, reading the epoch from chain and cranking it after
  each round. Verified live: `--v2-loop --rounds 3` on one task, epochs 1→3,
  same convergence as before (loss 3.94 → 0.023); chain-only mode likewise.
- Pallet tests: advance blocked before any current-epoch commitment, advances
  after, per-epoch duplicate keys allow resubmission in the new epoch,
  assigned-state requirement, unknown-task error.


### V2 vector-aggregation closed loop (round driver)

The largest documented functional gap is now closed at single-machine demo
scale: the full masked-vector federated round runs end-to-end against the live
chain and aggregator.

- **Aggregator round driver** (`fl/flchain_fl/aggregator.py`):
  - `GetRoundSketchSeed` implemented with delayed-seed gating: the shared audit
    seed is fixed only once every registered worker's masked chunks are fully
    uploaded, so workers cannot adapt their submissions to the audited
    coordinates; openings that use any other seed are rejected.
  - Vector unmasking: each worker's chunks are reassembled and the
    coordinate-wise sum over Z_{2^64} cancels the pairwise DH masks, yielding
    the true sum of quantized model deltas.
  - Sketch audit binding masked submissions to on-chain commitments: at the
    shared-seed coordinates, the sum of the workers' Merkle-verified opened
    values must equal the unmasked aggregate — a worker whose masked vector
    differs from its committed vector aborts the round.
  - FedAvg: the dequantized mean delta folds into a tracked global model,
    served back to workers via the new `GetGlobalModel` RPC.
- **Worker client** (`fl/flchain_fl/worker.py`): `submit_v2_vector` (mask via
  the Rust per-coordinate stream, chunk, upload), `wait_for_round_sketch_seed`,
  `get_global_model`, and a reusable `build_sketch_opening` (clamped to the
  aggregator's `min(sketch_dim, vector_length)` rule); v2 update metadata now
  retains `quantized_values`/`salts` so the opening can be rebuilt for the
  delayed shared seed.
- **Proto**: `GetGlobalModel` RPC + `total_chunks`/`vector_length` on
  `GradientChunkRequest` (regenerated stubs).
- **Experiment driver**: `run_experiment.py --v2-loop` drives N workers (one
  per shard) through the whole loop each round against the live chain.
  Verified live: 3 rounds x 4 workers — global-model loss 3.94 -> 0.216 ->
  0.023 across rounds (workers genuinely train from the redistributed FedAvg
  model), all rounds finalized, all commitments verified on-chain.
- **Tests**: `test_v2_closed_loop.py` — two-worker unmask+FedAvg correctness
  over a real gRPC server, a cheating worker (masked vector != committed
  vector) caught by the sketch audit, and self-chosen-seed openings rejected.
- Known limitations (documented): vector-path dropout recovery not wired (a
  mid-round dropout stalls the round), global delta ships inline over gRPC
  (CID/IPFS transport for large models pending), single-machine only.

## [v0.3.0] - 2026-07-05

Runnability & tooling release: the live chain path actually works end-to-end
now (block production, multi-validator networking, worker V2Sketch
submission), with a local dashboard, a multi-epoch experiment driver,
one-command setup on macOS / Linux / WSL2 / native Windows, multi-platform
`flchain_privacy` wheels, and a redundancy-audit cleanup. Runtime
`spec_version` is **5** (bumped from 4 earlier in this cycle).
**Genesis-breaking** for dev/local chains (fl-pow genesis flag, worker bond) —
wipe volumes before restarting an existing chain.

### Native Windows (PowerShell) support + multi-platform wheels

- **New `.github/workflows/wheels.yml`**: builds `flchain_privacy` wheels for
  Linux (manylinux x86_64), macOS (arm64), and Windows (win_amd64) on Python
  3.11/3.12; wheels are attached to the GitHub release on every version tag,
  published as artifacts on manual dispatch, and the matrix self-validates on
  PRs touching the workflow. The Windows job also parse-checks `setup.ps1`.
- **New `scripts/setup.ps1`**: native-Windows setup (the node itself runs in
  Docker Desktop — Substrate cannot be built on native Windows). Creates
  `.venv`, installs the FL package + extras, and resolves the privacy wheel
  from `dist\`, a local maturin build, or the latest GitHub release.
- `run_experiment.py` / `dashboard.py` venv re-exec now handles the Windows
  venv layout (`Scripts\python.exe`, spawn instead of execv).
- README documents the PowerShell + Docker Desktop flow.

### Redundancy cleanup (from a full-project duplication audit)

- **Fixed a latent overflow bug**: the Python bindings' copy-pasted
  `is_prime_u64` used unchecked `i * i` (overflow near `u64::MAX`; the
  canonical copy in `privacy/src/commitment/params.rs` was already
  overflow-safe). The bindings now import `is_prime_u64` /
  `largest_demo_lift_prime` / `biguint_bytes` from the privacy crate instead
  of carrying diverged copies; fl-pow's test-local `encode_biguint` also now
  reuses `biguint_bytes`.
- **New `fl/flchain_fl/_encoding.py`** consolidates byte/int helpers that were
  copy-pasted across worker/aggregator/chain_client (`int_to_bytes` ×3,
  `bytes_to_int` ×2, `mapping_get` ×2, `model_hash_bytes` ×2, and the
  signed-i64 codec pair, which previously lived split across two files with
  the encode half dead).
- Remaining (unapplied) audit findings are tracked in the PR description:
  monitor/dashboard query-helper overlap, proof-serializer near-duplication,
  retry-loop and int-coercion variants, shared test fixtures/conftest, and the
  per-pallet mock-runtime boilerplate (intentionally idiomatic).

### Cross-platform developer setup (macOS / Linux / Windows-WSL2)

- **New `scripts/setup.sh`**: one-command, idempotent environment setup —
  installs system build deps (apt/brew), the Rust toolchain via rustup
  (version pinned by `rust-toolchain.toml`), creates `.venv` with the FL
  package + `substrate`/`torch` extras, and builds/installs the
  `flchain_privacy` PyO3 wheel. `setup.sh doctor` checks without installing.
  Warns when a WSL checkout lives on a slow `/mnt/*` Windows mount. Native
  Windows (outside WSL) is documented as unsupported for node builds — WSL2
  or Docker.
- `local_testnet.sh` now auto-uses `.venv` (override: `FLCHAIN_PYTHON`) and
  gains `experiment` and `dashboard` subcommands as one-command entry points.
- `run_experiment.py` / `dashboard.py` re-exec into `.venv` when invoked with
  a bare system Python that lacks the dependencies.
- README Quick Start rewritten around the per-platform flow.

### Multi-epoch experiment driver

- **New `scripts/run_experiment.py`**: drives an N-round local experiment under
  today's chain semantics (task epochs are fixed at creation): one task per
  round created with `epoch = round`, a persistent demo model trained across
  rounds (so the gradient-norm curve reflects real convergence), and a V2Sketch
  commitment submitted per shard. Auto-sizes the RDP epsilon budget to the
  planned submission count at the chosen `--dp-sigma` (local demo only;
  production keeps the strict default). Watch it live on the dashboard.
- Dashboard chart margin widened so 6-digit y-axis tick labels are not clipped.

### Local dashboard + live-path fixes (single-machine experiments)

End-to-end local experiments (`scripts/local_testnet.sh smoke` against a live
node) surfaced that the shipped worker loop could not get a commitment accepted
on-chain at all; each fix below was verified against a running chain, and a new
read-only dashboard makes the pipeline state visible.

- **New `scripts/dashboard.py` + `dashboard.html`**: a self-contained local
  dashboard (no external assets, light/dark, read-only, binds 127.0.0.1) that
  polls chain storage and renders the FL-PoW pipeline live: block/epoch/difficulty
  KPIs, submitted→verified→audit counts, per-epoch verified-commitment and
  mean-gradient-norm charts, worker roster (submissions/reputation/rewards/
  slashes), tasks and DPoS delegates. `python3 scripts/dashboard.py` →
  http://127.0.0.1:8090/.
- **Worker submits the profile the task requires.** Since the V2 hardening the
  runtime only allows V2Sketch tasks (`AllowV1Tasks=false`) and `create_task`
  defaults to V2Sketch, but the worker training loop only ever built V1Norm
  commitments — every live submission failed `VerificationProfileMismatch`.
  The loop now reads the task's on-chain profile and, for V2Sketch, builds the
  V2 update metadata from the real local model delta (flatten → L2-clip →
  deterministic quantize → coordinate Merkle root) via the existing
  `process_v2_vector_round` path.
- **Worker signs the audit VRF over the correct context.** The audit-entropy
  hardening changed the chain to verify the submission VRF over
  `blake2_256(SCALE(label, inclusion-block parent hash, inclusion-block
  number))`, but the Python worker still signed the raw parent hash of the
  current head — every live submission failed `VrfProofInvalid`. The worker now
  mirrors `audit_submission_context_hash` (both SCALE layers), signs for the
  predicted next block, and re-signs/retries up to 3 times if inclusion slips
  past it (fail-closed otherwise).
- `SubstrateRPCClient.get_task_verification_profile` / in-memory equivalent.

Verified live: `local_testnet.sh smoke` passes again (worker trains 50 steps,
submits a V2Sketch commitment, on-chain NIZK + VRF verification accepts it),
plus multi-shard and second-task submissions observed through the dashboard.


### Fixed — block production and multi-validator networking

End-to-end validation of the node revealed that the chain never advanced past
genesis and that the multi-validator topology could not form. Three defects,
none caught by CI (which only runs `cargo check`/`clippy` and checks that RPC
responds, never block height), are fixed and each verified against running
nodes:

- **The chain produced no blocks at all.** The node runs Aura authoring, but the
  runtime's `SessionKeys` is a stub, so `sc_service`'s standard dev-key
  insertion (`generate_initial_session_keys` → runtime `generate_session_keys`)
  inserted nothing. A keyring authority (`--alice`/`--bob`) therefore started as
  an AUTHORITY with an empty keystore and could never sign an Aura slot — every
  node sat at `#0` forever (single-node, Docker, and multi-validator alike).
  `service::new_full` now inserts the Aura authoring key from `config.dev_key_seed`
  so keyring nodes author out of the box; production validators still supply
  their own key via `flchain-node key insert --key-type aura`. Verified: a plain
  `--alice` node now authors a block every ~3s. (`chain/node/src/service.rs`.)
- **The `local` chain spec shipped an empty genesis.** `local_testnet_config`
  called `.with_genesis_config_patch(...)` (Alice sudo, endowed balances, the
  Alice/Bob/Charlie DPoS candidates) and then `.with_genesis_config_preset_name(...)`,
  which overrode the patch with `RuntimeGenesisConfig::default()` — no sudo key,
  no balances, no candidates. `local` thus had an empty active-delegate set (only
  the single-Alice Aura fallback) and broken sudo/task bootstrap. Removed the
  preset override so the patch is used (matching `development_config`). Verified
  on a running `local` chain: `CandidateCount=3`, `Sudo.Key` set, three Aura
  authorities, and Alice **and** Bob both author. (`chain/node/src/chain_spec.rs`.)
- **The multi-validator bootnode peer id was wrong.** node-bob/charlie/dave
  dialed `/dns/node/tcp/30333/p2p/12D3KooWEyoppNCUx8Yx66oV9fJnriXwCZXwDxQMrnShe1NZJhQL`,
  but that peer id does not correspond to any key the primary node uses (the
  authoritative peer id for the well-known dev node key `0x0…01` is
  `12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp`), and the primary ran
  with `--unsafe-force-node-key-generation` (a random key) regardless. Corrected
  the bootnode peer id and pinned the primary node key in
  `docker/compose.lowmem.env` (the multi-node path via
  `scripts/local_multinode_lowmem.sh`) so its peer id is deterministic and
  matches. Verified: Bob connects and syncs from Alice. Updated the compose
  header so the multi-validator usage is accurate.
  (`docker/docker-compose.yml`, `docker/compose.lowmem.env`.)

### Project-status review remediation

(See `docs/` and the plan.) Runtime
`spec_version` bumped to **5**. **Genesis-breaking**: the local/dev chain genesis
changed (fl-pow genesis flag, worker bond) — wipe volumes (`docker compose down
-v`) before restarting an existing chain.

### Docs honesty & reproducible evaluation

- **Historical changelog entry (superseded since M1/GRANDPA integration):**
  Corrected every "GRANDPA / BFT / instant finality" claim across `docs/`,
  the whitepaper, `CLAUDE.md`, `AGENTS.md`, and the chain READMEs: at that
  time the node was Aura over DPoS-elected authorities + longest-chain fork
  choice with **no finality gadget** (probabilistic finality; GRANDPA was
  future work). The current implementation runs Aura + GRANDPA with
  DPoS-rotated session keys; see `docs/CONSENSUS.md`.
- Rewrote the whitepaper evaluation section: removed the fabricated
  A100/OpenWebText/7B "measurements"; tables are now generated from reproducible
  CSVs (`scripts/make_whitepaper_tables.py`) and labelled measured / simulation /
  analytic. Added `scripts/gen_params.py`, `--csv` to all simulations, a new
  `simulation/sim_secagg_overhead.py`, and fixed `scripts/benchmark.py` (e2e
  duplicate-worker crash, `--params-file`, component breakdown). Fixed an
  inverted adaptive-difficulty law in `simulation/sim_consensus.py`.

### Runnability (single machine)

- Fixed `chain_spec.rs` local preset that discarded the genesis patch (no
  authorities/funds). Implemented `SessionKeys::generate_session_keys` (Aura
  sr25519 keygen) so `--alice` / `key insert` / `author_rotateKeys` work.
- Made the insecure-demo-params policy a **genesis flag** (`fl-pow`), so dev/local
  chains accept demo params (smoke works without minutes-long RSA generation)
  while production stays strict.
- Fixed the multi-validator Docker Compose topology (unified chain spec, fixed
  primary node key matching the bootnode peer id, env-driven bootnode).
- Consistent public-params pipeline (`gen_params` JSON → `deploy_task
  --params-file` → aggregator `FLCHAIN_PARAMS_FILE` → worker chain-first with
  `params_id` cross-check); added `chain_pubkey` to worker registration so a
  substrate-backed worker's `proof_worker` matches without the escape hatch.

### Security hardening

- **ZK hiding**: widened the range/mod-proof first-move blindings to
  `rsa_bits+512` (was a single 256-bit hash) so responses no longer leak the
  commitment randomness (Appendix A Theorem 3).
- **Rust RDP accountant** now uses the full Mironov subsampled-Gaussian binomial
  bound (matching the Python accountant) instead of the under-counting
  leading-order term; added cross-language parity tests.
- **Real stake & slashing**: workers reserve a bond (`NamedReservableCurrency`,
  reserve id `flworker`) at registration; the rewards pallet slashes/burns the
  reserved stake proportionally, so cheating is negative-EV even at zero reward
  balance.
- **Audit-selection entropy** delayed by `AuditEntropyDelayBlocks` (default 5)
  and folded from several recent block hashes (documented residual trust).
- **FL-PoW weights** behind a `WeightInfo` trait with a realistic conservative
  `submit_commitment` weight (was a hardcoded 2 ms that under-counted the NIZK
  verification and enabled block-stuffing).

### V2 vector aggregation (foundations)

- Per-coordinate secure-aggregation mask stream (`privacy` masking.rs +
  `mask_vector` / `derive_x25519_mask_stream` PyO3 bindings), keyed to the global
  coordinate index so chunk boundaries do not shift masks.
- FL-side building blocks: `model_vector.py` (deterministic flatten / unflatten /
  apply_mean_delta), vector quantization + L2 clipping in `gradient_quantizer.py`,
  and Rust-backed `DHMaskingProtocol.mask_vector`. The full gRPC round-driver
  closed loop (unmask → sketch-verify → model update → checkpoint redistribution)
  and the multi-machine topology remain in progress.

## [v0.2.0] - 2026-07-01

Security-hardening release: two full security-audit rounds, their follow-ups, and
completion of the remaining roadmap items, all since `v0.1.0`.

### Weights, benchmarking & docs

- **DPoS pallet benchmarks** (`chain/pallets/dpos/src/benchmarking.rs`):
  `frame-benchmarking` v2 benchmarks for every extrinsic, executed on-hardware in
  CI via `cargo test -p flchain-dpos --features runtime-benchmarks`. Weights stay
  behind the conservative `WeightInfo` trait; `docs/BENCHMARKING.md` documents
  generating production weights on validator hardware.
- **Docs refresh**: `README.md` status/phases/tech-stack plus
  `docs/{ARCHITECTURE,PRIVACY,CONSENSUS}.md` updated to match the current code
  (full-width modular secure aggregation, on-chain DP-sigma floor, fresh-worker
  forced audit, optional Opacus DP-SGD path).
- **Runtime `spec_version` bumped to 4** to reflect the accumulated runtime
  changes since `v0.1.0`.

### Completeness / follow-ups

Closes the two design-choice follow-ups flagged in the completion review:

- **Opacus DP-SGD integration.** `dp.DPConfig` + `dp.attach_dp_to_model` wrap a
  PyTorch model/optimizer/data-loader with Opacus per-sample-clipping DP-SGD
  (the roadmap's "Opacus DP-SGD in the training loop"), distinct from the
  scalar-norm attestation the VSS layer commits to. Opacus is imported lazily so
  the lightweight paths keep no hard torch/opacus dependency; tests are gated on
  the privacy extras. (`fl/flchain_fl/dp.py`.)
- **Benchmark-ready DPoS weights.** Extrinsic and `on_initialize` weights now go
  through a `weights::WeightInfo` trait (`SubstrateWeight<T>` derives them from
  `DbWeight` scaled by the pallet bounds), so they are centralized, overridable,
  and ready to be replaced with `frame-benchmarking`-generated constants without
  further refactoring. (`chain/pallets/dpos/src/{weights,lib}.rs`,
  `chain/runtime/src/lib.rs`.)

Closes the remaining follow-up items flagged during the security audit:

- **DP audit re-execution is now implemented** (was a TODO). `dp_audit.audit_dp_attestation`
  verifies the `dp_noise_commitment` binds the revealed `(seed, sigma)`, that the
  committed `dp_sigma_quantized` matches, that the sigma meets the on-chain floor,
  and — given a re-executed clipped norm — reproduces the exact noised norm from
  the seed (`dp.reproduce_privatized_norm`) and compares it, flagging mismatches
  as slashable `AuditFailure`s. (`fl/flchain_fl/dp_audit.py`, `fl/flchain_fl/dp.py`.)
- **Masked-sum transport overflow is now caught, not silently wrapped.**
  `secure_agg.assert_weighted_norm_fits` reserves `log2(max_workers)` headroom bits
  and raises a clear `OverflowError` at submission when `quantized_norm × num_samples`
  would exceed the centered `2^(k-1)` transport bound. (`fl/flchain_fl/{secure_agg,worker}.py`.)
- **Worker validates aggregator-supplied VSS params.** The semi-honest aggregator's
  `Register` params are now validated before use (production rejects the demo group),
  so degenerate params fail fast rather than wasting a training round; the chain
  still re-validates independently. (`fl/flchain_fl/worker.py`.)

### CI / Testing

- **Production VSS path is now covered in CI.** The `flchain_privacy` PyO3 wheel
  (required by the production deployment gate, `USE_RUST_VSS=1`) was never built
  in CI, so every Rust-backend test — `privacy/python/tests/` and the
  `importorskip`-guarded cases in `fl/tests/` (e.g.
  `test_rust_backend_bundle_verifies`) — was silently skipped. A new
  `privacy-wheel` CI job builds the wheel with `maturin` and runs those suites,
  un-skipping 16 production-path tests. This surfaced a stale binding test that
  called `fp.commit_integer` / `fp.prove_secret` instead of the actual exported
  names `fp.py_commit_integer` / `fp.py_prove_secret` (the names the worker uses
  via `vss_prover.py`); the test is corrected.
  (`.github/workflows/ci.yml`, `privacy/python/tests/test_bindings.py`.)

### Security

Follow-up audit round (2026-06) — additional defects found while sweeping the
chain pallets, runtime, and Python/scripts surfaces:

- **(High) `validate_deployment_env.py` no longer crashes on a missing RSA
  transcript.** Only `ValueError` was caught, so a nonexistent
  `RSA_SETUP_TRANSCRIPT_PATH` raised an uncaught `FileNotFoundError`, crashing
  the production deployment gate instead of emitting a clean finding. Now catches
  `OSError` too. (`scripts/validate_deployment_env.py`.)
- **(Medium) Worker VRF no longer signs over a constant block hash.** `_sign_vrf`
  silently fell back to an all-zero parent hash when the RPC fetch failed, even on
  the real chain — letting a worker grind `shard_index`/`epoch` to dodge the
  probabilistic audit. It now raises instead of signing over a known input.
  (`fl/flchain_fl/worker.py`.)
- **(Medium) DP attestation seed is now genuine and reproducible.** The seed was
  `H(nonce:clipped:sigma:noise)` — low-entropy and `%.6f`-rounded, so an auditor
  could never reproduce the noise. It is now a real 256-bit random seed from which
  the Gaussian noise is derived deterministically. (`fl/flchain_fl/dp.py`.)
- **(Medium) `VerifiedCommitments` storage exhaustion has a recovery path.** The
  append-only per-task buffer was never drained, so a long-running task filled the
  cap and permanently rejected new commitments. Added a root-only
  `prune_verified_commitments(task_id, before_epoch)` extrinsic and made
  `EpochSubmissionRange` self-clearing at epoch settlement.
  (`chain/pallets/fl-pow/src/{lib,tests}.rs`.)
- **(Medium) DPoS `on_initialize` weight is now realistic.** The epoch-boundary
  hook under-declared a flat ~50k weight while iterating up to `MaxCandidates`
  and running an election + observers; it now derives a `DbWeight`-based,
  bound-scaled weight. (`chain/pallets/dpos/src/lib.rs`.)
- **(Low) Hardening:** integer-only difficulty adjustment (no float in the WASM
  runtime); `saturating_mul` in the statistical-anomaly bound; `checked_mul` in
  `is_prime_u64`; centered (`reduce_centered`) masked value in the `simple`
  aggregation branch for sint64-transport consistency; and explicit-truthy parsing
  of `CHAIN_AUTO_SEAL`.
  (`chain/pallets/fl-pow/src/{difficulty,verification}.rs`,
  `privacy/src/commitment/params.rs`, `fl/flchain_fl/worker.py`.)

---

Security-audit remediation (2026-06), one fix per finding:

- **(High) Secure-aggregation masking is now full-width and modular.** Pairwise
  masks were only 48 bits (`DEFAULT_MASK_BYTES = 6`) and were combined in plain
  `i128`/`i64` space with no modular reduction, leaking the high bits/neighborhood
  of each worker's value to an honest-but-curious aggregator. Masking now operates
  over the output group `Z_{2^k}` (default `k = 64`, configurable via
  `mask_modulus_bits` / `SecureAggConfig`): masks are full `k`-bit values combined
  modulo `2^k`, so a single masked value is uniformly random. `sum_masked_values`
  and dropout recovery cancel residual masks in the same modular space and
  centered-lift the result. (`privacy/src/secure_agg/{masking,protocol,recovery}.rs`,
  `fl/flchain_fl/{secure_agg,worker,aggregator}.py`; Rust property tests + Python
  regression tests.)
- **(High) DP noise attestation is now enforced on-chain.** Verification only
  checked that `dp_noise_commitment` had ≥8 distinct bytes, so a worker could skip
  DP entirely. Added a committed, integer-quantized `dp_sigma_quantized` field to
  the on-chain commitment and a `MinDpSigmaQuantized` runtime floor (new
  `DpSigmaTooLow` error); the worker binds the quantized sigma into the
  `dp_noise_commitment` preimage (`verify_dp_noise_commitment` provides the
  audit-replay check; live re-execution wiring is a marked TODO).
  (`chain/pallets/fl-pow/*`, `chain/runtime/src/lib.rs`,
  `fl/flchain_fl/{vss_prover,worker,chain_client}.py`.)
- **(Medium) RDP accountant no longer under-counts subsampled-Gaussian budget.**
  Replaced the leading-order `q^2·α/(2σ²)` term with the full Mironov integer-order
  binomial upper bound (log-sum-exp, dependency-free), correctly handling the
  `q → 1` boundary. Regression test asserts conservativeness vs. the Opacus
  reference, finiteness, and monotonicity. (`fl/flchain_fl/dp.py`.)
- **(Medium) Docker Compose is secure-by-default and gated at startup.** Flipped
  the insecure defaults (`FLCHAIN_ALLOW_INSECURE_GRPC → 0`,
  `FLCHAIN_DEPLOYMENT_MODE → production`, `CHAIN_ALLOW_DEV_KEYS → 0`) so the stack
  fails closed; local dev opts down via the now banner-marked `compose.env.example`.
  Added a self-contained aggregator startup preflight that refuses to launch in
  production with insecure opt-ins or a plaintext public bind.
  (`docker/docker-compose.yml`, `docker/compose.env.example`,
  `fl/flchain_fl/aggregator.py`.)
- **(Medium) Removed a potential `on_initialize` panic.** `resolve_audit_selections`
  copied a fixed `[..32]` slice from the parent hash, which would panic (halting
  block production) for a shorter hash; the copy is now length-safe, and
  `vrf::evaluate` uses a non-panicking fixed-buffer conversion.
  (`chain/pallets/fl-pow/src/{lib,vrf}.rs`.)
- **(Low) Statistical-anomaly baseline is no longer a no-op for fresh workers.**
  A placeholder/sentinel std baseline made the deviation test admit nearly any
  norm. Fresh workers (no calibrated baseline) now fall back to the absolute
  reconstruction bound and are forced into the audit set instead of trusting them.
  (`chain/pallets/fl-pow/src/{types,verification,lib}.rs`.)
- **(Low) `chain_client` no longer silently retargets the caller's account.**
  `_resolve_account_id` substituted `self.account_id` for any non-`0x`, short
  `worker_id`; it now raises `ValueError` for unresolvable ids while keeping
  `worker_id=None → self.account_id`. (`fl/flchain_fl/chain_client.py`.)

### Added

- **GitHub Actions CI** (`.github/workflows/ci.yml`): Rust check + clippy + tests, Python tests,
  Phase 4 ops tests (chaos + convergence), Docker Compose config validation, and deployment
  security audit — triggered on pushes to main and feature branches, and on pull requests.
- **GitHub Actions release workflow** (`.github/workflows/release.yml`): On tag push, runs all
  test gates, builds the `flchain-node` release binary, and creates a GitHub Release with
  CHANGELOG-extracted notes and the binary attached.

### Fixed

- Resolved all `cargo clippy --workspace` warnings and the one `deny`-level error
  (`clippy::never_loop` in `privacy/src/commitment/rsa_group.rs::random_in_range` — the
  `loop { return ...; }` pattern was replaced with a plain body). Other fixes:
  `sort_by_key` in task-registry scheduler; `div_ceil` idioms throughout the privacy crate;
  inner module doc (`//!`) for `dp/accountant.rs`; redundant imports removed from runtime;
  `#[allow]` annotations for intentional high-arity cryptographic functions and large pallet
  call enum variants.
- Fixed regex mismatch in `fl/tests/test_vss_prover.py::test_demo_params_are_not_production_valid`
  (expected `"minimum is 2048"`, actual message contains `"2048"`).

### Verified



- **Verifiable t-of-n dropout recovery for secure aggregation** (closes the
  README "DH dropout recovery … malicious-share validation and threshold-verified
  unmask shares remain future hardening work" gap). Replaces the semi-honest,
  value-based unmask path (where survivors simply *reported* their pairwise mask
  contributions) with a cryptographically verified Shamir + Ed25519 scheme:
  - `privacy/src/secure_agg/shamir.rs`: Shamir secret sharing over GF(2^8) for
    32-byte X25519 private keys (split + Lagrange reconstruction at x=0).
  - `privacy/src/secure_agg/identity.rs`: per-worker Ed25519 identity keys; each
    dropped worker signs every key share, binding it to `(round, dealer,
    holder, x25519 pubkey, identity pubkey)` so forged, tampered, replayed, and
    re-attributed shares are all rejected.
  - `privacy/src/secure_agg/recovery.rs`: `reconstruct_dropped_key`,
    `dropped_worker_residual`, and `recover_aggregate` — verify signatures,
    require ≥ `ceil(2n/3)` distinct valid shares, reconstruct the dropped key,
    confirm it regenerates the registered X25519 public key, and cancel the
    residual pairwise masks.
  - PyO3 bindings (`privacy/python/src/lib.rs`): `generate_identity_keypair`,
    `identity_public_key`, `shamir_split_key`, `sign_key_shares`,
    `verify_key_share`, `reconstruct_dropped_key`, `recover_aggregate`, and
    `minimum_threshold`.
  - `fl/flchain_fl/secure_agg.py`: `ThresholdUnmaskCoordinator` and
    `split_and_sign_key_shares`, which reject forged/duplicate/wrong-round/
    re-attributed shares and only reconstruct once the share threshold is met.
- **Aura consensus** in `chain/node/src/service.rs` and runtime: replaced manual-seal with
  slot-based Aura block authoring, enabling real multi-validator networks. Aura authorities
  are seeded from the dev/local-testnet genesis preset.
- **`model_sharding.py`**: full pipeline-parallelism implementation replacing the stub.
  Added `ShardConfig`, `ModelShard`, and `PipelineParallelism` with shard creation,
  forward execution, shard parameter access, gradient norm measurement, model partitioning,
  and worker assignment helpers.
- **`docs/CONSENSUS.md`**: full consensus protocol specification covering epoch lifecycle,
  DPoS election and Aura slot rotation, FL-PoW verification, adaptive difficulty, slashing,
  rewards, and security arguments.
- **`docker/docker-compose.yml`**: multi-node, multi-worker, and monitoring profiles with
  additional validators, workers, Prometheus, and Grafana.
- Docker hardening for the local stack: non-root containers, read-only service filesystems,
  bounded logs, localhost-bound published ports, a monitor service, and Grafana provisioning.
- `scripts/local_testnet.sh` now supports `FLCHAIN_SKIP_NODE_BUILD=1` and
  `FLCHAIN_NODE_BIN=/path/to/flchain-node` so repeated local smoke runs can reuse an
  existing node binary.
- DPoS genesis candidates can now be seeded from the chain spec, and dev/local configs
  start with active delegates elected at genesis.
- **Whitepaper evaluation benchmarks** in `docs/whitepaper/sections/evaluation.tex`.

### Changed

- Added `[dependency-groups] dev` in `fl/pyproject.toml` (PEP 735) so `uv sync`
  always installs pytest, hypothesis, and grpcio-tools. Previously, `uv run pytest`
  fell back to the global pytest tool (Python 3.11), causing the cryptography / grpc
  test files to be skipped incorrectly.
- Removed unused `VrfOutput` import from `chain/pallets/fl-pow/src/tests.rs`.
- Rewrote `docs/ARCHITECTURE.md` as a complete architecture reference covering component
  maps, data flow, consensus, cryptographic stack, deployment, and technology rationale.
- Rewrote `docs/PRIVACY.md` as a full privacy architecture reference covering defence
  layers, trust model, implementation status, limitations, and security parameters.
- Refreshed README and the CLAUDE.md tree comment to match the current codebase: test
  counts, executor, dev consensus, and protoc/WASM build prerequisites.
- `fl/flchain_fl/chain_client.py` now waits for inclusion on newly authored blocks when
  `CHAIN_AUTO_SEAL=0`, instead of relying on `substrate-interface` inclusion receipts.
- `scripts/run_worker.sh`, `scripts/local_testnet.sh`, `scripts/deploy_task.py`, and direct
  `flchain_fl.worker` substrate runs now default to `CHAIN_AUTO_SEAL=0`; `CHAIN_AUTO_SEAL=1`
  remains the explicit legacy manual-seal override.
- `proto/worker.proto` now encodes `masked_norm` as a signed integer so pairwise masks that
  go negative do not crash worker submission after the on-chain commitment succeeds.
- `README.md` now reflects the current `WasmExecutor`-based node path, DPoS/Aura dev
  authoring, and the faster repeat-smoke workflow.

### Fixed

- Removed spurious `unused import: VrfOutput` warnings from
  `chain/pallets/fl-pow/src/tests.rs` and `chain/runtime/src/lib.rs`.
- Updated `chain/runtime/build.rs` to use explicit `WasmBuilder` API to
  suppress the `wasm32v1-none` informational warnings from substrate-wasm-builder.
- Marked production RSA parameter-generation smoke tests as ignored by default so
  `cargo test --workspace` does not spend minutes generating 2048-bit safe primes.
- Corrected the stale assertion in
  `fl/tests/test_vss_prover.py::test_demo_params_are_not_production_valid`
  (the `PublicParams` validation message drifted from "2048 bits" to
  "… minimum is 2048"). Surfaced when rebuilding the `flchain_privacy` wheel.
- **Boudot proof Fiat–Shamir mismatch in the gRPC aggregator verifier**
  (`fl/flchain_fl/aggregator.py`). The Python re-implementation of the on-chain
  verifier recomputed the challenge differently from the Rust prover, so
  `test_grpc_server.py::test_aggregator_grpc_server_accepts_rust_vss_commitment`
  failed with "Boudot range proof verification failed". Two causes: (1)
  `_hash_biguint_parts` concatenated transcript parts without the 8-byte
  big-endian length prefix that Rust `hash_to_biguint` uses, and omitted the
  proof-context transcript when no context was supplied (now uses the
  `ProofContext::empty()` encoding); (2) `_verify_boudot_mod_proof` omitted
  `claimed_value` from the hashed challenge inputs. Pure-Python fix; no Rust
  source changed.

### Verified

- `CARGO_TARGET_DIR=/tmp/flchain-cargo-target cargo test --workspace` — 139 passed, 2 ignored
- `CARGO_TARGET_DIR=/tmp/flchain-cargo-target cargo test -p flchain-privacy secure_agg` — 15 passed
- `maturin build -m privacy/python/Cargo.toml --release` + wheel reinstall
- `cd fl && python3 -m pytest` — 139 passed, 0 failed
- `docker compose -f docker/docker-compose.yml config`
- `docker compose -f docker/docker-compose.yml --profile multi-validator --profile multi-worker --profile monitoring config`

## [v0.1.0] - 2026-03-21

### Added

- First deployable single-node FLChain stack via `scripts/local_testnet.sh`, `scripts/run_worker.sh`, and `scripts/deploy_task.py`.
- End-to-end validated Substrate dev-node integration for worker registration, task bootstrap, task deployment, and commitment submission.
- Python worker runtime with real local training, multi-round execution, gRPC aggregation, and Rust-backed VSS proof generation.
- PyO3 bindings for the Rust privacy crate, including the integer commitment and range/mod proof path used by the worker.
- Runtime-integrated DPoS pallet, FL-PoW pallet, task registry pallet, and rewards pallet.

### Changed

- The Python chain client now treats a submission as successful only after a sealed block reports `ExtrinsicSuccess`.
- The dev runtime now uses a lenient nonce transaction extension so first-use accounts can submit signed extrinsics without a balances pallet.
- Docker assets were aligned to the current first-deployable single-node stack layout.

### Verified

- `cargo check -p flchain-runtime`
- `cargo check -p flchain-node`
- `cd fl && uv run pytest` -> `48 passed, 6 skipped`
- `maturin build -m privacy/python/Cargo.toml --release`
- `scripts/local_testnet.sh smoke`

### Operator two-host CPU preflight (2026-11-02)

- Add read-only, pinned SSH inspection of the homogeneous Linux amd64 CPU/Gloo
  runtime and a guarded entry point to the existing funded mTLS gang runner.
- Reject missing runtime fields, mixed image/source/runtime profiles and unchanged
  native topology qualification failures before launch. No CUDA tolerance or
  public protocol changes. See `docs/COMPUTE_TWO_HOST_DEPLOYMENT.md` for acceptance
  boundaries and the currently unqualified measured two-host network.

### Local FL modes and workload-specific network admission (2026-11-02)

- Audit and document secure synchronous rounds, simulation Flower, local buffered
  async aggregation and per-step DDP as separate capabilities.
- Add local durable sync/async model aggregation with pinned schemas/base roots,
  stale-version bounds, deduplication and atomic restart recovery; reject it in
  production and on the chain-secure gRPC entry point.
- Add operator-owned communication/deadline budgets, bound DDP estimates to actual
  workloads, preserve topology/authorization/checkpoint checks and legacy gang
  performance profiles. No universal gigabit requirement for FL.

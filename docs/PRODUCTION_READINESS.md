# Production Readiness Plan

Status: **accepted plan** (2026-07). This document is the authoritative
classification of remaining work against the bar of a FINAL
production-grade network — a public chain carrying real value, real
stake and real training workloads. Items are classified by necessity,
not by interest. Every future "what should we build next" discussion
starts here.

Context: the engineering program through spec 19 delivered the full
V2Sketch round pipeline (commit → seed → openings → propose → attest →
finalize → settle), the four-dimension verifier
(`da`/`participant_root`/`sketch`/`transcript_root`), DP budget
enforcement, ceremony-bound parameters, DA layer with gzip + chunking,
worker resilience (round-resume, aggregator failover, DP/VSS preflight)
and WeightInfo-backed dispatch weights — all live-verified by the
2-worker three-daemon smoke on a real local chain.

## A. Production-blocking security gaps (code, do first)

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
positive delay. The delay must stay ≥ the audit-resolution horizon.

### A3. Multi-party RSA parameter generation
**Status: verification machinery landed; the MPC itself is external by
design.** The trust surface is now reduced to exactly ONE fact no
machine can check — that no party knows the factorization of N — and
everything else is enforced:

* Generators are trustless-by-derivation: g and h MUST equal the
  canonical nothing-up-my-sleeve hash-to-QR_N derivation from N
  (enforced in Rust `validate_with_policy` production admission, the
  Python production load path, and `scripts/verify_ceremony.py`; a
  substituted pair with a known discrete-log relation — which passed
  every legacy check — is rejected). Cross-language byte-parity is
  golden-tested on both sides.
* The modulus is structurally screened: odd, composite (MR-64), not a
  perfect power, no factor < 100,000, at least the declared bits.
* `scripts/verify_ceremony.py` is the validator's one-command check:
  binding → cryptography → policy (multi-party method required,
  ≥ 2 distinct participants, attestation evidence for MPC methods;
  `--allow-single-party` is the explicit dev-only escape).

The N-generation MPC itself (Boneh-Franklin style) is deliberately NOT
reimplemented in-repo — hand-rolled MPC crypto without external review
would weaken, not strengthen, the ceremony. Production runs a vetted
external multi-party generation and records its evidence in the
transcript's `participants` + `attestations`, which the tooling above
verifies and the chain binds via the spec-16 `params_id`. **Class
Groups remain NOT required** (research upgrade).

### A4. FL-PoW training-correctness verification
**Status: core verification mechanism CLOSED in code (spec 24–33); fleet
measurement and remote publication remain launch blockers — see B4 and A5.**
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
* **P4/S4/S5** — per-worker contribution signal and cohort-relative anomaly
  detection.
* **S6a/S6b** — robust outlier statistic on the opened projection, and
  enforced exclusion of flagged workers from the aggregate.
* **S7** — privacy tier is an explicit task field; T2/T3 rejected rather
  than silently downgraded.

**What is genuinely NOT closed**, and must not be read as closed:

1. **ε has never been measured across heterogeneous hardware** — this is
   B4 below, and it is a launch blocker, not a nicety.
2. **Exclusion is opt-in and best-effort** (`AGGREGATOR_ENFORCE_EXCLUSION`),
   degrading to observe-only if the chain verdict is late.
3. **The economics rest on a creator-declared `C_round`** and a conventional
   λ = 3, neither derived from a measured attacker model.
4. **P6 (T2 enclave / T3 ZK verifiers)** remains unimplemented — the reason
   `create_task` rejects those tiers.
5. **Production multi-host reveal DA remains unimplemented.** The signed v2
   envelope authenticates worker content, but shared POSIX is only a trusted
   single-host rehearsal and does not provide accountable remote availability,
   confidentiality or per-role ACLs. See A5.

### A5. Multi-host audit-reveal DA (LAUNCH BLOCKER)

Protocol 3 signs the finite tagged reveal envelope with the worker's sr25519
account. Missing, malformed, unsigned or signature-invalid input is
`INCONCLUSIVE`, so the verifier abstains; storage/auth failure is never worker
FAIL. Signed input is still resource-untrusted: byte, JSON structure, mapping,
tensor rank/element and dtype caps run before allocation, and excess is also
`INCONCLUSIVE` rather than a 512 MiB verifier OOM. Committee reads are
non-destructive. A persistent operator cleanup queue
retains evidence through the challenge window and open challenges. FlPow call
15 finalizes/prunes an unchallenged base verdict, call 12 adjudicates an
elapsed challenge, calls 16/17 carry challenge votes, and call 18 retries a
missing base committee from its frozen beacon without re-rolling an opened or
provisionally settled window. Retry cooldown and bounded-per-tick settlement
keep an unavailable verifier pool from monopolizing the operator signer.

That closes authenticity and lifecycle bugs, not remote publication. The POSIX
mailbox is admitted only with an explicit single-host-rehearsal flag. Before any
real multi-host launch, implement and validate an authenticated and confidential
remote DA transport with per-worker write ACLs, verifier read ACLs, durable
availability semantics and terminal cleanup. NFS/EFS or same-named Docker
volumes are not an accepted production substitute.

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
rather than weakening the equality guard. This runtime change does not alter
wire encodings, so protocol version remains 3.

For operation, alert on a negative reward solvency margin:

```text
reward_pot_free_balance
  - (TotalEpochPoolLiability + TotalRewardLiability)
```

Settlement and maturity are both bounded cranks and must be kept live; a stale
crank is a liveness incident, not permission to bypass audit finality or mint a
payout. Claims, reward burns, task refunds, and both liabilities must be
reconciled during deployment acceptance.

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
  --rounds 400 --steps 50 --audited-steps 3 \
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
CPU-only `demo`/`mnist-cnn` on the repository synthetic fixture. GPU, LoRA,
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
hyperparameter. A self-consistent off-profile transcript forces an honest
verifier to abstain. The affected task contribution is then withheld without a
worker slash or reliability penalty; it is not paid with the neutral
never-audited multiplier. The initial profile nevertheless requires a
permissioned worker/task allowlist because repeated off-profile submissions can
still waste audit capacity; open admission is blocked on a chain-level profile
binding. Likewise, the worker-signed v2 envelope proves content
authenticity but the temporary shared-filesystem transport has no accountable
availability receipt. Missing/unreadable/authentication-invalid data therefore
remains INCONCLUSIVE rather than being attributed to the worker. Shared POSIX
is a trusted single-host rehearsal only; A5's remote confidentiality and ACL
requirements remain unsatisfied.

See `docs/FLEET_CALIBRATION.md` for sharding, privacy handling, candidate
freeze, held-out validation, chain-spec injection and provenance verification.
Until real machines produce an eligible manifest, this remains a launch
blocker. Shipping the seed default would still mean nobody has bounded honest
false positives on the deployed fleet.

## B. Production-required measurement & validation (not new features)

### B0. Audit remediation (DONE)
A nine-dimension review of the chain, privacy crate, Python stack, scripts
and docs produced 45 findings (11 high). Its spec-23 remediation list was fixed
and regression-tested. A5 and B4 are later release gates and are not erased by
that historical closure. The B-section work below needs target hardware and
real machines; B2 can start only after A5's remote transport exists.

### B1. On-hardware weight benchmarks
fl-pow and aggregation dispatch weights are hand-tuned conservative
over-estimates (safe direction, throughput-costing). Before mainnet,
run `frame-benchmarking` on target hardware and swap the generated
constants in (the `WeightInfo` traits are already pluggable; dpos is
already benchmark-generated). See `docs/BENCHMARKING.md`.

### B2. Multi-machine validation campaign
Every smoke PASS so far is single-host loopback. Production needs the
same round pipeline validated across real machines: WAN latency, NAT,
TLS on every gRPC/RPC hop, clock skew, node restarts mid-round.
This campaign begins only after A5 supplies the remote audit-reveal transport;
testing an NFS bridge cannot close that release gate. Once A5 lands, this is a
deployment/validation campaign rather than another consensus-code slice.

### B3. Test-coverage closure
**Code side DONE**: the nightly live-smoke workflow now runs a
three-variant matrix — default, `SMOKE_STREAMING=1` (WorkerDataPlaneV2
streaming upload live-verified end-to-end: the worker's `v2_streamed`
event gates the variant and every persisted per-chunk receipt's sr25519
signature is re-verified over the locally recomputed spec-21 digest) and
`SMOKE_SHARD_RANGES=1` (concurrent per-shard rounds + epoch barrier) —
plus the in-memory 3-worker `test_e2e.py` suite (excluded from per-push
CI, wired into the nightly). Remaining: CI/nightly re-enabled once the
Actions billing block is lifted (see below) — the workflows are ready.

## C. Launch-shape dependent

### C1. Per-shard rounds (phases 2–5 of docs/PER_SHARD_ROUNDS.md)
Required ONLY for the 7B+ dense pipeline-parallel scenario (multiple
shard windows progressing concurrently). The repository's default task
profile is `HorizontalAdapterFL` (LoRA adapters, few-MB single-window
vectors) — a LoRA-first production launch does not need per-shard
rounds at all, and phase 1 (mixed-window rejection) already fails the
unsupported case loudly instead of corrupting state.

**DECIDED (operator, 2026-07): dense 7B pipeline-parallel launch.**
C1 is elevated to top priority: phases 2-5 of
docs/PER_SHARD_ROUNDS.md are the active track — phase 2 (aggregator
per-shard masking groups, LANDED), phase 3 (in-memory per-shard rounds +
daemon loops, LANDED), phase 4 (chain-keyed rounds + epoch barrier,
spec 21, LANDED), phase 5 (shard DA layout + windowed checkpoints +
cross-shard rewards aggregation + multi-shard smoke, spec 22, LANDED).
**C1 is COMPLETE** — concurrent per-shard rounds are live-verified by
the `SMOKE_SHARD_RANGES=1` three-daemon smoke (per-shard attested
finalizations + loss reports + the all-shards epoch barrier).

## D. Explicitly NOT production-required (research / alternatives exist)

* **Full-gradient-vector VSS commitments** — the architecture is
  coherent with norm-scalar VSS: vector privacy is Layer-2 secure
  aggregation, integrity is sketch openings + probabilistic audit.
  Research upside only.
* **Class Groups migration** — superseded as a requirement by A3
  (multi-party ceremony); remains the long-term transparency upgrade.
* **IPFS/Filecoin-specific integration** — the DA layer's
  S3-compatible object store (with retention + replica labels) is a
  production-viable transport; IPFS remains an optional backend, and
  what remains there is deployment configuration, not development.

## Operational prerequisites (no development)

* GitHub Actions billing/quota restored and the red run history
  re-validated (the wall of failures since 2026-07-19 is a platform
  execution block — 3-second no-runner no-log failures — not code).
* Public testnet genesis + bootnode infrastructure, external security
  review, key-management runbooks (`docs/RELEASE.md` checklist).
* For the spec-34 testnet reset, issue completion requests, stop admission,
  resolve or explicitly abandon in-flight aggregation/audit/reward state, and
  start with empty `CreatorRewardEscrowTotal`, `TaskCompletionRequests`,
  `CompletionDrainStatus`, `CompletionDrainPendingShards`,
  `VerifiedV2CommitmentShards`, `PendingSelectionsByTask`,
  `UnsettledRewardEpochsByTask`, and reward/backing ledgers. Verify
  the per-epoch backing equality, reward-pot solvency margin, and
  settlement/maturity/completion crank alerts before reopening admission.

## Execution order

1. A2 (clearest scope: pallet-local, testable) →
2. A1 (runtime consensus wiring) →
3. A3 (ceremony path; scope decided after a capability audit of
   `flchain_fl/ceremony.py` + `docs/CRYPTO_SETUP.md`) →
4. B1/B3 as they unblock; B2 scheduled with the operator; C1 upon the
   launch-shape decision.

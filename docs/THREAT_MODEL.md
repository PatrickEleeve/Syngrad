# FLChain Threat Model (Testnet Program Baseline)

Honest statement of what each mechanism does and does not defend against, as
implemented at runtime spec_version 36 / FL protocol 5. Updated per milestone;
claims here must never be stronger than the code.

## Task profiles and privacy claims (spec 15)

Every task carries a `TaskProfile` (spec 15) that scopes ALL privacy claims
in docs/PRIVACY.md:

* **`HorizontalAdapterFL`** (default) — the only production-claimed
  profile. Workers hold the base model and their data locally; ONLY
  adapter/update vectors (LoRA weights, compressed deltas) cross node
  boundaries, protected by the masking + commitment layers below.
* **`ModelParallelExperimental`** — pipeline/tensor-parallel training where
  **ACTIVATIONS CROSS NODE BOUNDARIES**. This is a SEPARATE, materially
  weaker privacy claim: activations are rich functions of the raw inputs,
  and peer shard holders (or anyone on the activation path) can mount
  reconstruction/inversion attacks that the update-masking layers do NOT
  defend against. Tasks with this profile are flagged on-chain with the
  `ExperimentalTaskProfile` event and must not be sold as
  privacy-preserving. Devnet/experiments only until a dedicated activation
  privacy layer is designed and reviewed.

## Actors and assets

| Actor | Controls | Wants |
|---|---|---|
| Worker | Own data, own keys, own gradient submissions | Rewards without (full) work; peer data |
| Aggregator (round leader) | Round data plane, transcript, checkpoint publication | Skip work, censor workers, corrupt the model |
| Validator / delegate | Block production, round-attestation votes, and audit votes only during the pre-7-verifier bootstrap fallback | Censorship, biased bootstrap audits, reward capture |
| Bonded verifier | PoTT base/challenge committee re-execution and commit–reveal votes | False verdicts, abstention/availability griefing, reveal disclosure |
| Task creator | Task definition, reward escrow | Free training; targeted model corruption |
| Outsider | Network access to public endpoints | DoS, spam, key theft |

Assets: worker private data; global model integrity; reward pool solvency;
chain safety/liveness.

## Defense layers (current status)

| Layer | Defends against | Status / honest limits |
|---|---|---|
| VSS norm commitment + NIZKs (V1) | Out-of-range gradient *norms*; commitment/shard inconsistency | **Scalar norm only** — proves nothing about the full gradient vector. Research-prototype profile; dev/local only. |
| V2 sketch profile | Aggregate ≠ committed updates | **Chain-verified since spec 12 (V2.1)**: salted-Merkle coordinate openings at chain-derived indices + on-chain aggregate-sketch recomputation; a mismatch objectively challenges the attempt and (spec 13) slashes the leader 30%. Legacy V2.0 commitments remain an accountable off-chain claim. |
| Payload-root transport (FL protocol 4, spec 35) | Chunk substitution, truncation, reordering, cross-round replay, or an off-chain payload that differs from the worker's commitment | Production requires a non-zero `payload_root`. Each Merkle leaf binds protocol/task/epoch/shard, vector length, chunk count/index and the chunk hash. The aggregator verifies the proof and then the ordered whole-payload hash against the one exact on-chain commitment for `(worker, task, epoch, shard)` read from one explicitly pinned GRANDPA-finalized state. `PrepareVectorUpload` first freezes the finalized authoritative assigned DH cohort, keys and dimensions. Exact duplicate chunks are idempotent; a different chunk at an occupied index, a reused stream token with another root, or an out-of-order sequence is rejected. Honest limits: cohort/upload session state at the aggregator is process-local, and this transport carries masked updates, not audit reveals. |
| Round attestation quorum (M4, spec 13) | A lying leader finalizing a bad round | `attest_round` by the DPoS delegate committee, ceil(2c/3), votes bound to the canonical proposal binding hash (swap/rotation invalidates votes). Inherits DPoS trust; the verifier sidecar only recomputes what is on-chain (sketch, advisory participant root) — transcript_root is byte-bound to the published DA transcript (the aggregator's anchor hash is a field inside it) and the verifier replays every stored byte — per-part sha256 for chunked payloads, then the reassembled whole. Deadline without quorum → `Challenged` + withholding slash. `finalize_unattested` is a genesis-gated legacy dev bridge (`allow_unattested_finalize=false` in production). |
| Signed submission receipts (M4, spec 13; V3 digest in protocol 4) | Silent selective censorship by the leader | For protocol-4 chunks, the aggregator sr25519-signs the V3 receipt digest over protocol version, worker/task/shard, round/attempt, scope, `payload_root`, chunk index and chunk hash, after Merkle, cohort and chain-binding checks and, when the vector becomes complete, the whole-payload check. The chain round/attempt plus the unique task/shard commitment establish the challenged epoch; the receipt digest does not carry a separate epoch field. Workers persist receipts locally (`FLCHAIN_RECEIPT_DIR`). Historical receipt encodings/domains remain independently decodable. Limits: receipts require a chain identity and configured aggregator signing key. |
| Challenge extrinsic (M4, spec 13; V3 evidence in protocol 4) | Conflicting proposals / provable omission | `submit_round_challenge` verifies the leader signature + mismatch (30% slash, eviction) or receipt + participant-set absence (20%). `SelectiveOmissionV3` additionally verifies the V3 domain/signature and requires its `payload_root` to equal the exact on-chain commitment; historical evidence variants retain their SCALE discriminants. Double-jeopardy is guarded per attempt. Withholding (2%/timeout, accumulating) and wrong aggregates (30%) are chain-detected without a challenge. |
| DP attestation | Norm-level privacy leakage; sigma/policy under-reporting | **Policy attestation, not enforced DP-SGD.** Clips/noises the scalar norm; per-sample Opacus exists but is not wired into the committed pipeline. Spec 16 binds sample rate, clip norm, sigma and RDP accountant id; budget-enabled chains require it. Entropy is a verifiable VRF under an immutable pre-registered key over one exact delayed finalized beacon, preventing the old worker-selected beacon/key grind. The selected-only protocol-5 reveal is worker-sr25519-authenticated and binds the chain-pinned commitment/policy, beacon, VRF and attestation context. Missing, unreadable, malformed or authentication-invalid material is `INCONCLUSIVE` and causes abstention, never worker FAIL. Honest limit: authorized reveal readers learn the full seed and can remove noise from that audited scalar norm; unselected seeds stay private. The chain's conservative per-(worker,task) budget is authoritative; the local tight accountant is persistent but host-file rollback is not cryptographically prevented. |
| Ceremony-bound public params (M7, spec 16) | Untraceable / operator-chosen RSA groups on production chains | `set_public_params` carries `transcript_hash`; with `AllowDemoParams=false`, `params_id` binds the transcript plus full canonical `N/g/h`, ordered CRT prime set, lift bound, threshold and randomness bound. Production tooling validates the referenced multi-party transcript and reads chain state back. Honest limit: the chain verifies the BINDING, not ceremony quality; distributed generation remains an external governance/deployment dependency validated by `scripts/verify_rsa_ceremony.py`. |
| Finality-lagged round seed (M7, spec 16) | Head-author grinding of round randomness | `finalize_seed` entropy = the block hash `SeedFinalityLagBlocks` (5) below the head, folded with the RoundContext — the author including the extrinsic cannot also choose the entropy block. Residual: a heuristic finality depth, not an on-chain finality proof; ≥lag consecutive colluding authors, or a >lag reorg during a finality stall, can still bias it. |
| Secure aggregation (pairwise masking) | Aggregator reading individual updates | Semi-honest; O(n²) DH bounds scale (~100 workers). |
| Probabilistic audit + **re-execution** (P1–P3, spec 24–33) | Fabricated training | **25%** VRF selection. Before seven eligible bonded verifiers remain after excluding the audited worker, active DPoS delegates are the bootstrap fallback; the latch then closes permanently and exact 7/7 eligible non-worker committees are sampled from the verifier pool. This is conditional role separation, not proof of operator independence. Base and enumerable larger challenge committees vote in distinct commit–reveal domains (calls 8/9 and 16/17); call 18 permissionlessly retries a missing base draw without re-rolling an open window. An audit re-executes `AuditedStepsPerRound` (3) steps of the worker's pre-committed transcript against a pre-committed dataset and compares state under ε. Signed input remains untrusted: 64 MiB plus JSON structure/mapping/tensor-rank/element/dtype caps are checked before allocation, and any excess is `INCONCLUSIVE`/abstention. Honest limits: a SPOT CHECK, not a proof; real fleet calibration remains a launch gate; economics use creator-declared `C_round` and conventional λ = 3; beacon entropy remains grindable by consecutive colluding authors. |
| Chain-anchored remote audit reveal (FL protocol 5, spec 36) | Cross-chain/context replay, worker equivocation between verifier readers, mutable remote bytes, and best-head context mixing | One GRANDPA-finalized snapshot supplies genesis, raw worker account, audit key, beacon/leaf count/selected steps, exact policy and all commitment roots. The worker fsyncs one signed v3 envelope, commits its non-zero SHA-256 through FlPow call 19, waits for that exact digest at a finalized head, then conditionally creates the S3 object. Verifiers require exact digest/context/signature equality and read non-destructively. Honest limits: S3/IAM/KMS are trusted control planes; SSE-KMS is not committee-only client-side encryption; authorized reader principals can see raw records; a missing/unavailable object has no cryptographic fault attribution and therefore causes abstention. Bucket policy, retention/versioning, credential separation and multi-host failure evidence remain production gates. |
| Backed reward pot + guarded completion (spec 34) | Reward inflation, sibling-escrow theft, premature refunds, Root injection, unbacked/double claims | A verified contribution moves only the amount actually drawn from the creator's named task reserve into the `fl/rewar` sovereign pot; it does not burn currency and recreate an IOU. `CreatorRewardEscrowTotal` must equal the creator's shared named reserve, so one corrupt per-task ledger cannot consume a sibling task's backing. Every epoch pool must exactly equal its spec-34 `BackedEpochRewardPool`; cross-epoch or same-epoch subsidy of legacy state fails closed. Settlement waits for terminal audit/challenge state, creates a one-block-delayed pending entitlement, and a bounded crank makes it claimable before the beneficiary claims real pot funds. Completion requires a transactional creator/Root request (call 18), immediately rejects new commitments, snapshots committed/live shards through `VerifiedV2CommitmentShards` into Aggregation `CompletionDrainStatus` / `CompletionDrainPendingShards`, waits at least 1,400 blocks, then lets any signer finalize only after aggregation, audit/challenge and reward state drains; the refund always goes to the stored creator. The snapshot preserves barrier carry but only pending admitted shards may run, preventing both partial multi-shard finality and unbounded shutdown cadence. `PendingSelectionsByTask` and `UnsettledRewardEpochsByTask` keep the cross-pallet guard task-local. A missing live-request snapshot fails closed as undrained, and infrastructure or terminal barrier failure keeps rewards withheld, never worker FAIL. Call 0 is a tombstone, frozen legacy `RewardBalances` is not claimable, and spec 34 requires a testnet reset of all new caches/counters rather than bypassing these guards. |
| Slashing (named reserves) | Cheap cheating | Real reserved-currency burns for workers AND (spec 13) aggregators: `AGGREGATOR_RESERVE_ID` slashed 30/30/20/2% (wrong aggregate / conflicting proposal / proven omission / per-timeout withholding), 30%-tier slashes evict from the leader registry. Worker and aggregator unbonding go through `UnbondingDelay` (A2, spec 20): the account leaves service immediately but the named reserve stays reserved and fully slashable by late-landing audits and challenges until claimed. Production genesis must set it positive (`check_prod_spec.py` asserts it) and it MUST exceed the audit-resolution horizon. |
| Consensus (Aura + GRANDPA) | Chain safety | The GRANDPA voter set is rotated per session from the DPoS election (`SessionManager = historical::NoteHistoricalRoot<Runtime, Dpos>`, atomic `SessionKeys{aura, grandpa}`); equivocation slashing landed at M1. Residual: multi-validator rotation is verified in tests, not yet on a live multi-machine network (B2). Clock skew is a hard liveness requirement (3s slots). |
| Aggregator leader election | Fixed-aggregator SPOF | Deterministic (hash-based) selection + timeout rotation (spec 11) + on-chain endpoint discovery (spec 13, worker opt-in `FLCHAIN_ENDPOINT_FROM_CHAIN=1`) + attestation quorum (spec 13). Still **not stake-weighted** (M5 scoring). |
| Aggregator gRPC input hardening | Malformed/oversized inputs, sequence abuse | Per-worker chunk budget (`AGGREGATOR_MAX_CHUNKS_PER_WORKER`), per-chunk byte cap (`AGGREGATOR_MAX_CHUNK_BYTES`), unknown-worker rejection and auth token for non-loopback binds remain enforced. Protocol 4 adds contextual Merkle proofs, a root/version-bound stream token, strictly increasing frame sequence, exact-duplicate idempotency, mutation rejection, and `QueryUpload` bitmap/receipt recovery for an interrupted RPC while the aggregator process remains live. Systematic descriptor-driven fuzzing covers every RPC including streaming and raw wire bytes. Honest limit: server upload sessions/chunks are not yet durably restored after an aggregator restart. |
| Governance emergency pause (M8, spec 17) | A live incident / bad runtime with no clean stop point; unsafe rollback | `aggregation.set_paused(true)` (Root) freezes the round cadence — `crank_round` opens no new round/attempt — while in-flight rounds still settle/prune, so the chain quiesces before a WASM rollback (`docs/RELEASE.md`). Honest limits: it does NOT halt block production, transfers, or already-live rounds' leader/committee calls (it is a cadence brake, not a chain halt); and Root is a **single sudo key** on the bootstrap testnet — the multisig+timelock with a fast emergency-pause track is a pre-mainnet governance change, not yet implemented. |
| Faucet rate limiting (M8) | Testnet-token drain / faucet-account depletion by an outsider | `scripts/faucet.py` enforces a persisted per-address cooldown + a global sliding-window cap and validates the ss58 checksum before any transfer. Honest limits: address-based limits are **Sybil-bypassable** (an attacker generates fresh addresses up to the global cap) — the global cap bounds the bleed rate but not a determined drainer; put the endpoint behind a proxy/CAPTCHA and fund conservatively. Testnet tokens have no value, so this is a spam/availability control, not a security boundary. |

### Protocol-4 masked-payload boundary

The protocol-4 transport closes a specific equivocation window: the worker can
no longer commit only metadata and later choose different masked vector bytes
for the aggregator. Its boundaries are:

* **Freeze before commitment.** `PrepareVectorUpload` resolves the complete
  same-shard assignee set from chain state and waits for every assigned DH key.
  Once ready, the aggregator rejects changes to the cohort, keys, vector
  dimensions or chunk count. Chunk 0 must also commit an unmask stream for
  exactly every frozen peer. The returned `cohort_hash` identifies the frozen
  response for worker-side persistence, but it is neither carried on each
  chunk nor stored as a separate on-chain field; the server's frozen prepare
  state remains part of the enforcement boundary.
* **One chain identity, one payload.** `fl-pow` rejects a second commitment for
  `(worker, task, epoch, shard)`. Production genesis sets
  `RequirePayloadRoot=true`, requiring `vector_meta`, a present non-zero
  `payload_root`, and valid vector metadata. The historical
  `VectorCommitmentMetaData.payload_root: Option<Hash>` SCALE layout is retained
  only so pre-v4 state remains decodable. Before accepting bytes, the aggregator
  resolves one GRANDPA-finalized head, requires exactly one matching commitment
  from storage at that immutable hash, and checks its
  `payload_root`, `update_root`, chunk count, vector length and final
  `masked_payload_hash`; absent, duplicate or unreadable chain state fails
  closed as a retryable/precondition error. Production submission likewise
  waits until its exact uniqueness key is visible through this finalized
  resolver before allowing the worker to start upload; finality/RPC failure is
  temporarily unverifiable, not worker failure.
* **Integrity, order and replay.** A leaf commits
  `protocol_version || task_id || epoch || shard || vector_len || total_chunks ||
  chunk_index || SHA256(chunk)`, with domain-separated leaf and internal-node
  hashes. Proof verification prevents substitution and cross-context replay;
  index-ordered reassembly plus `masked_payload_hash` prevents truncation or
  permutation. Exact retransmission is idempotent, mutation at the same index
  is rejected, and one streaming session token cannot be rebound to another
  root/version.
* **Accountable omission.** A protocol-4 chunk receipt uses the V3 receipt
  digest and binds the accepted root, index and chunk hash as well as the chain
  and round context. `SelectiveOmissionV3` verifies that receipt against the
  same on-chain `payload_root` before applying omission evidence; it does not
  reinterpret historical receipt/evidence variants.
* **Persistent retry boundary.** In production the worker persists the exact
  prepared masked chunks, quantized values/salts, Merkle data and root before
  chain submission and refuses a differing overwrite. Ambiguous chain inclusion
  is parked and reconciled instead of regenerating or spending again. Within a live
  aggregator process, `QueryUpload` returns the root/version, verified bitmap
  and receipts needed to resume an interrupted stream. The aggregator's upload
  sessions/chunks are currently memory-only, and the worker's durable prepared
  payload is not yet wired into a complete automatic daemon-restart replay
  loop; restart recovery therefore remains an operational/code gap rather than
  a claimed guarantee.

This remains **masked-update payload transport**, not audit-reveal data
availability. Protocol 5 supplies the separate chain-anchored S3-compatible
reveal path described above; the two transports do not substitute for one
another. The reveal path provides exact-byte integrity and deployable role
separation, but not a cryptographic availability receipt or fault attribution
for an absent object.

## Top open risks (ranked, drive the roadmap)

**Read this first.** Items 1–9 are closed or mitigated; they are kept
struck-through because the RESIDUALS under each are the part that still
  matters. As of spec 36 / FL protocol 5 the genuinely open items are:

* **A launch blocker that is not a code gap**: ε — the audit's tolerance —
  has never been measured across heterogeneous hardware (7b). Everything
  else in item 7 shipped; this has not, and a mis-set ε slashes honest
  workers.
* **The T1 audit reveal** (item 10): bounded, enforced and counted, but a
  real disclosure of raw records, and deliberately not folded into ε.
* **Volumetric DoS** (item 11): deployment-level.
* **Remote audit-reveal production acceptance is a launch blocker**: the
  protocol-5 S3 path and chain digest are implemented, but production still
  needs reviewed IAM/KMS/bucket controls, retention/versioning, credential
  separation and multi-host failure/soak evidence. Storage absence remains
  unattributable and therefore cannot justify worker FAIL.
* Plus the standing residuals under 4, 7, 8 and 9 — read them, not the
  strikethroughs.

1. ~~Consensus identity~~ — closed at M1 (session/Aura/GRANDPA + offences).
2. ~~Round lifecycle off-chain~~ — closed at M2 (aggregation pallet).
3. ~~Vector binding~~ — V2.1 on-chain openings/sketch closed aggregate binding
   at M3; FL protocol 4/spec 35 additionally closes masked-payload byte
   substitution with a required chain-bound `payload_root`, frozen prepare
   cohort and V3 omission evidence. Residuals are the process-local aggregator
   upload state and incomplete automatic daemon-restart replay described above;
   neither is supplied by the separate protocol-5 audit-reveal path.
4. ~~Single-verdict aggregation / unprovable censorship~~ — closed at M4
   (attestation quorum, receipts, challenges, slashing). The audit-committee
   trust residual is conditionally mitigated: after seven eligible bonded
   verifiers remain once the audited worker is excluded and the one-way
   bootstrap latch closes, the AUDIT committee is sampled from that bonded
   pool rather than the DPoS delegate set. Before then DPoS is the
   explicit fallback, and neither path proves operator independence. DA
   verification replays every stored byte —
   per-part sha256 + size for chunked payloads, then the reassembled whole
   against the manifest entry (`_fetch_manifest_checkpoint`). Remaining
   residual: the ATTESTATION committee (round finalization, distinct from
   audits) still inherits DPoS trust.
5. ~~Worker unbond-before-slash~~ — closed at A2 (spec 20):
   `UnbondingDelay` keeps the named reserve slashable after the worker
   leaves service, and production genesis must set it positive
   (`check_prod_spec.py`).
6. ~~Demo RSA params on dev chains reaching production specs~~ — closed at M7
   (spec 16): ceremony-transcript binding enforced by
   `validate_public_params_payload` when `AllowDemoParams=false`, plus the
   `scripts/check_prod_spec.py` CI gate on chain-spec flags. Residual:
   ceremony *quality* (distributed generation) is off-chain governance.
7. ~~Training correctness is not verified at all~~ (G1/G2/G3) — closed by
   the P1–P3 train and protocol-3 lifecycle follow-up (spec 24–33). An audit now re-executes
   `AuditedStepsPerRound` steps of the worker's pre-committed training
   transcript against a pre-committed dataset and compares the recomputed
   parameter state under an L∞ tolerance ε; the committee is bonded,
   sampled, votes commit–reveal, and its verdicts are challengeable
   (`challenge_audit_verdict`); `OpenAuditChallenges` plus calls 16/17 give the
   second committee enumerable, domain-separated commit–reveal work. **The
   following residuals are all real:**
   *(a)* detection is a SPOT CHECK — skipping `j/k` steps evades all `m`
   probes with probability `((k−j)/k)^m`;
   *(b)* **production ε evidence has not been collected across the supported
   fleet profile** — the in-process 0% false-positive rate bounds the
   encode/restore path, not the fleet's floating-point spread. The harness now
   freezes ε from calibration and applies per-stratum exact confidence bounds
   only on disjoint held-out rounds, but real execution remains a LAUNCH
   BLOCKER (`PRODUCTION_READINESS.md` B4), because a mis-set ε slashes honest
   workers;
   *(c)* the economic condition is enforced but against a creator-declared
   `C_round` and a conventional λ = 3;
   *(d)* data AUTHENTICITY stays unprovable — the commitment shows records
   predate audit selection, never that they are real rather than plausible
   synthetic. A permanent limit of FL, not a roadmap item;
   *(e)* the calibration harness supports a synthetic/public data profile but
   task admission does not enforce dataset classification, so permissioned
   deployment governance must keep private/unsupported tasks out;
   *(f)* a candidate binds one `k` and fresh-initialization trajectories,
   while production can adapt `CurrentDifficultyK` and train from later global
   checkpoints. Extrapolating beyond the measured lifecycle/range is not
   evidence and remains a launch-scope decision;
   *(g)* host IDs and the permissioned hardware inventory are operator
   attestations. Artifact hashes prove content integrity, not that labels are
   distinct physical machines or that an unapproved host never joined;
   *(h)* task/commitment admission does not chain-enforce every calibrated
   hyperparameter. An off-profile but self-consistent worker transcript causes
   the verifier to abstain (correctly, because mismatch is not proof of
   cheating). A terminal inconclusive audit now withholds that task component
   without worker punishment, so it cannot collect the neutral unaudited
   multiplier; permissioned profile admission is still a first-launch
   assumption because off-profile traffic can waste bounded audit capacity.
   Open worker admission remains blocked on an on-chain profile binding;
   *(i)* protocol 5 anchors one exact worker-signed v3 envelope digest on chain
   and conditionally creates a role-scoped, SSE-KMS S3 object. It prevents
   cross-context replay and post-anchor byte substitution, but has no signed
   availability receipt: a missing object still cannot distinguish worker
   withholding from S3/IAM/KMS or network failure. Verifiers abstain rather
   than slash on that ambiguity. Shared POSIX remains a trusted single-host
   rehearsal; reviewed remote IAM/KMS/bucket controls and multi-host evidence
   remain launch dependencies. The
   operator's persistent cleanup queue plus call 15 finalization/pruning, call
   12 challenge adjudication, calls 16/17 challenge voting and call 18 missing-
   committee retry (from the frozen beacon, with durable operator backoff)
   bound the lifecycle but do not create remote availability.
8. ~~Rewards carry no per-worker contribution signal~~ (G5) — closed at
   P4/S5. `ContributionScore.loss_delta_milli` is still the round's
   committee median, but it is now SCALED by a per-worker leave-one-out
   alignment over the on-chain `RoundOpenings`, so a free-rider submitting
   well-formed near-zero updates earns measurably less. Residual: the
   signal lives on the opened projection only, so it inherits that
   projection's resolution.
9. ~~Byzantine-robust aggregation is foreclosed~~ (G6) — mitigated at
   S6a+S6b. Secure aggregation still forecloses Krum/trimmed-mean over
   full vectors, so the mitigation runs where the chain CAN see: a
   per-coordinate median/MAD statistic over the opened projection, with
   flagged workers masked out of the aggregate by treating them as dropped
   (pairwise masks cancel only over the exact survivor set, so exclusion
   has to be a drop). **Residuals:** enforcement is opt-in
   (`AGGREGATOR_ENFORCE_EXCLUSION`) and degrades to observe-only if the
   chain verdict is late; a worker that registered no chain pubkey cannot
   be joined to a chain account and so can never be excluded; and this
   bounds PER-ROUND influence, never a patient sub-threshold campaign.
10. **The audit reveals raw training records** (T1 tier, S7) — the
   deliberate hole in the privacy story. `AuditedStepsPerRound ×
   batch_size` records (~192 deployed) go to the sampled committee per
   audited round. It cannot be sampled down: re-executing a step needs the
   WHOLE batch that produced it. Bounded and enforced
   (`MAX_AUDIT_RECORDS_PER_ROUND = 256`, refused at build AND rejected at
   audit) and now counted per worker by the disclosure ledger — but NOT
   folded into ε, because full disclosure of a subsample does not compose
   like a Gaussian mechanism. Silos that cannot accept this need T2/T3,
   which `create_task` currently rejects for want of a verifier.
11. **Public-endpoint DoS** of the aggregator gRPC surface: spec 13 added
   bounded input guards, and the deferred systematic protocol fuzzing landed
   post-spec-17 as `fl/tests/test_grpc_fuzz.py` (seeded, reproducible).
   Residual: volumetric DoS (rate limiting / connection quotas) remains
   deployment-level (reverse proxy) rather than in-process.

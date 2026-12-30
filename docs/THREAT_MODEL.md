# FLChain Threat Model (Testnet Program Baseline)

## Fixed compute training replay (ADR 0070, spec51/FL12)

The opt-in `byte-lm-13m-replay-v1` policy reexecutes the exact 13M fixture from
bound inputs and compares all model/optimizer tensors. Missing evidence,
infrastructure failures and numerical disagreement abstain. It verifies output
equivalence within a fixed tolerance, not provider execution provenance, GPU use,
fresh computation or model quality. Cross-job reuse of identical deterministic
outputs is possible; existing reservation/generation/signing fences prevent reuse
of receipts across contracts. Real CPU/CUDA calibration and two-host settlement
remain unvalidated. See [ADR0070](adr/0070-fixed-byte-lm-training-replay.md).

Spec 50 / FL protocol 11 security admission and outstanding-liability rules are
specified in [ADR 0061](adr/0061-security-admission-and-liability.md): production
DA fails closed, cohort preparation is signed by the worker, slashed reserves
must be replenished for new work, reliability survives exits, and verifier
withdrawals wait for all audit/challenge obligations. The upgrade requires a
drained chain or reset; source changes are not live acceptance evidence.

Honest statement of what each mechanism does and does not defend against, as
implemented at runtime spec_version 48 / FL protocol 10. Updated per milestone;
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
| Aggregator (round leader) | Round data plane, encrypted threshold-share relay, transcript, checkpoint publication | Read individual updates, relabel survivors as dropped, skip work, censor workers, corrupt the model |
| Validator / delegate | Block production, round-attestation votes, and audit votes only during the pre-14-verifier bootstrap fallback | Censorship, biased bootstrap audits, reward capture |
| Bonded verifier | PoTT base/challenge committee re-execution and commit–reveal votes | False verdicts, abstention/availability griefing, reveal disclosure |
| Task creator | Task definition, reward escrow | Free training; targeted model corruption |
| Outsider | Network access to public endpoints | DoS, spam, key theft |

Assets: worker private data and unmask secrets; global model integrity; reward
pool solvency; chain safety/liveness.

## Defense layers (current status)

| Layer | Defends against | Status / honest limits |
|---|---|---|
| ~~VSS scalar-telemetry commitment + NIZKs (V1)~~ | — | **Removed in spec 44 (ADR 0055).** The proofs bound only a worker-selected scalar that had been excluded from every security and reward decision since spec 39. |
| V2 sketch profile | Aggregate ≠ committed updates | **Chain-verified since spec 12 (V2.1)**: salted-Merkle coordinate openings at chain-derived indices + on-chain aggregate-sketch recomputation; a mismatch objectively challenges the attempt and (spec 13) slashes the leader 30%. Legacy V2.0 commitments remain an accountable off-chain claim. |
| Payload-root transport (FL protocol 4, spec 35) | Chunk substitution, truncation, reordering, cross-round replay, or an off-chain payload that differs from the worker's commitment | Production requires a non-zero `payload_root`. Each Merkle leaf binds protocol/task/epoch/shard, vector length, chunk count/index and the chunk hash. The aggregator verifies the proof and then the ordered whole-payload hash against the one exact on-chain commitment for `(worker, task, epoch, shard)` read from one explicitly pinned GRANDPA-finalized state. `PrepareVectorUpload` first freezes the finalized authoritative assigned DH cohort, keys and dimensions. Exact duplicate chunks are idempotent; a different chunk at an occupied index, a reused stream token with another root, or an out-of-order sequence is rejected. Protocol 6 adds worker replay and aggregator active-round journals so acknowledged state survives restart. This transport carries masked updates, not audit reveals. |
| Verified global model (ADR 0046) | An aggregator feeding workers a stale or poisoned base model; a worker starting a round from a model of its choosing | The worker rebuilds each epoch's start state from the chain: `FinalizedEpochRounds[e−1]` → finalized round outcome → proposal `da_manifest_hash` → DA manifest → checkpoint sha256 → `accumulated_delta`, assembled per shard window, then loads `init + delta`. It never uses the aggregator's `GetGlobalModel` values in production and skips an epoch it cannot verify. Audits compare the opened start-state coordinates with the same reconstruction (`start_state_not_global` FAIL; unavailable abstains). Limits: 16 sampled coordinates; layouts with buffers and adapter-only vectors skip the comparison; worker liveness depends on its DA replica. |
| Round attestation quorum (M4, spec 13) | A lying leader finalizing a bad round | `attest_round` by the DPoS delegate committee, ceil(2c/3), votes bound to the canonical proposal binding hash (swap/rotation invalidates votes). Inherits DPoS trust; the verifier sidecar only recomputes what is on-chain (sketch, advisory participant root) — transcript_root is byte-bound to the published DA transcript (the aggregator's anchor hash is a field inside it) and the verifier replays every stored byte — per-part sha256 for chunked payloads, then the reassembled whole. Deadline without quorum → `Challenged` + withholding slash. `finalize_unattested` is a genesis-gated legacy dev bridge (`allow_unattested_finalize=false` in production). |
| Signed submission receipts (M4, spec 13; completion semantics in protocol 6) | Silent selective censorship by the leader | Per-chunk V3 signatures retain payload-protocol-5 transport/recovery semantics. Protocol 6 issues slashable evidence only after the complete ordered vector matches the finalized commitment and the worker's opening is durable: the V3 receipt uses protocol 6, chunk scope, `chunk_index=u32::MAX`, the exact `payload_root`, and the full `masked_payload_hash`. Workers persist the explicit completion receipt locally (`FLCHAIN_RECEIPT_DIR`). Historical receipt encodings/domains remain independently decodable, but are not reinterpreted as current evidence. Limits: receipts require a chain identity and configured aggregator signing key. |
| Challenge extrinsic (M4, spec 13; completion evidence in protocol 6) | Conflicting proposals / provable omission | `submit_round_challenge` verifies the leader signature + mismatch (30% slash, eviction) or completion receipt + participant-set absence (20%). Current `SelectiveOmissionV3` additionally requires the protocol-6 sentinel/full-payload fields, the unique matching commitment, and the worker's exact current-attempt on-chain `RoundOpening`; the unversioned legacy omission variant is disabled for protocol 6. This prevents a worker from framing a leader with one chunk or a deliberately withheld opening. Honest limit: `close_openings` already forces every worker with that exact current opening into `participants`, so the V3 omission slash predicate is a defensive consistency check and is not reachable through the legal round transitions. It does not independently prove that every accepted payload influenced the off-chain aggregate. The call also remains phase-valid after `Settled`, while workers may prune completion receipts once reward settlement is finalized; the challenge cutoff and evidence-retention cutoff still need one explicit common rule. Historical evidence retains its SCALE discriminant without acquiring current semantics. Double-jeopardy is guarded per attempt. Withholding (2%/timeout, accumulating) and wrong aggregates (30%) are chain-detected without a challenge. |
| DP attestation | Scalar-telemetry leakage; sigma/policy under-reporting | **Policy attestation, not enforced DP-SGD or proof of the telemetry's origin.** Clips/noises the worker-selected scalar; per-sample Opacus exists but is not wired into the committed pipeline. Spec 16 binds sample rate, clip norm, sigma and RDP accountant id; budget-enabled chains require it. Entropy is a verifiable VRF under an immutable pre-registered key over one exact delayed finalized beacon, preventing the old worker-selected beacon/key grind. The selected-only V5-family reveal is worker-sr25519-authenticated and binds the chain-pinned commitment/policy, beacon, VRF and attestation context; at spec 37 its otherwise unchanged schema/domain bind current FL protocol field 6. Missing, unreadable, malformed or authentication-invalid material is `INCONCLUSIVE` and causes abstention, never worker FAIL. Honest limit: authorized reveal readers learn the full seed and can remove noise from the disclosed scalar; unselected seeds stay private. The chain's conservative per-(worker,task) budget is authoritative; the local tight accountant is persistent but host-file rollback is not cryptographically prevented. |
| Finite training/privacy boundary (spec 39) | NaN/Inf being clamped or quantized into an apparently valid contribution; poisoned RDP state | Loss, gradients before and after clipping, optimizer output, round statistics, model delta, DP parameters, scalar/vector quantization and direct submission are finite-checked before privacy spend/publication. RDP sigma/orders/restored values and steps are validated before state mutation. This prevents malformed numeric state from being accepted; it does not prove honest training. |
| ~~Ceremony-bound public params (M7, spec 16)~~ | — | **Removed in spec 44 (ADR 0055)** together with `set_public_params`, `AllowDemoParams` and the ceremony tooling; no production trust rests on an RSA modulus. |
| Finality-lagged round seed (M7, spec 16) | Head-author grinding of round randomness | `finalize_seed` entropy = the block hash `SeedFinalityLagBlocks` (5) below the head, folded with the RoundContext — the author including the extrinsic cannot also choose the entropy block. Residual: a heuristic finality depth, not an on-chain finality proof; ≥lag consecutive colluding authors, or a >lag reorg during a finality stall, can still bias it. |
| Dual-secret threshold secure aggregation (FL protocol 6, spec 37; chain-reachable cohorts in spec 38) | Aggregator reading individual updates, falsely relabelling a survivor as dropped, substituting self seeds or roster keys, impersonating upload/fetch/ACK through a bearer token, cross-cohort replay through a truncated context-id collision, premature secret deletion, plaintext-share collection, cross-round/share-kind replay, and restart-time share loss | Spec 38 assigns three distinct chain accounts per shard and rejects legacy under-replicated cohorts before commitment admission. One contribution-scoped frozen chain-bound cohort gives each worker a non-zero holder ID (maximum 255) and binds masking/identity/relay keys plus a self-seed commitment in the setup signature, full roster and cohort hash; retries authenticate the current attempt but cannot re-key the committed payload. Every exchange request is signed by the caller's frozen `AccountId32` over the exact request and full 32-byte cohort hash, not only its derived 64-bit `context_id`; every direct or reconstructed self seed must open the frozen commitment. Dealers independently share the pairwise X25519 secret and self-mask seed; a distinct relay X25519 key plus domain-separated HKDF and ChaCha20-Poly1305 encrypts each dealer-to-holder envelope end to end, and the complete batch is atomic before upload. Holder fsync ACKs form a barrier before masked input. Production setup requires the current finalized receipt round/attempt; absence is `UNAVAILABLE`. One chain-backed GRANDPA-finalized immutable release attempt and exact historical block reference authorizes pairwise-secret recovery only for dropped dealers and self-seed release only for survivors (direct or threshold fallback); both classes for one dealer/plan are rejected. Worker and aggregator contexts are deleted only after positive GRANDPA-finalized task/epoch settlement, with unknown/error retaining state and durable replacement preceding memory deletion. Worker replay plus aggregator active-round/two-phase model journals close restart loss and double-apply windows. Dealer/holder signatures, plan/context binding, duplicate checks and recovered-DH-public-key verification reject forgery/replay. Honest limits: confidentiality assumes fewer than threshold colluding holders; production state must be private and durable; missing receipt context, settlement, ACK, share or finality fails closed; O(n²) distribution and real multi-host availability/independence remain operational gates. |
| Probabilistic audit + **re-execution** (P1–P3, spec 24–33) | Fabricated training | **25%** VRF selection. Before fourteen eligible bonded verifiers remain after excluding the audited worker, active DPoS delegates are the bootstrap fallback; the latch then closes permanently and exact 7/7 eligible non-worker committees are sampled while one disjoint replacement remains. This is conditional role separation, not proof of operator independence. Base and enumerable larger challenge committees vote in distinct commit–reveal domains (calls 8/9 and 16/17); call 18 permissionlessly retries a missing or no-quorum base draw without re-rolling an open window. An audit re-executes `AuditedStepsPerRound` (3) steps of the worker's pre-committed transcript against a pre-committed dataset and compares state under ε. Signed input remains untrusted: 64 MiB plus JSON structure/mapping/tensor-rank/element/dtype caps are checked before allocation, and any excess is `INCONCLUSIVE`/abstention. Honest limits: a SPOT CHECK, not a proof; real fleet calibration remains a launch gate; economics use creator-declared `C_round` and conventional λ = 3; beacon entropy remains grindable by consecutive colluding authors. |
| Chain-anchored remote audit reveal (V5 envelope introduced at spec 36; the bound FL protocol field is currently 8) | Cross-chain/context replay, worker equivocation between verifier readers, mutable remote bytes, and best-head context mixing | One GRANDPA-finalized snapshot supplies genesis, raw worker account, audit key, beacon/leaf count/selected steps, exact policy and all commitment roots. The worker fsyncs one signed v3 envelope, commits its non-zero SHA-256 through FlPow call 19, waits for that exact digest at a finalized head, then conditionally creates the S3 object. Spec 37 keeps the V5 schema and signature domain but changes the bound protocol field from 5 to 6, so exact signed bytes/digest roll over and live v5 objects must be drained rather than reinterpreted. Verifiers require exact digest/context/signature equality and read non-destructively. Honest limits: S3/IAM/KMS are trusted control planes; SSE-KMS is not committee-only client-side encryption; authorized reader principals can see raw records; a missing/unavailable object has no cryptographic fault attribution and therefore causes abstention. Bucket policy, retention/versioning, credential separation and multi-host failure evidence remain production gates. |
| Backed reward pot + guarded completion (spec 34) | Reward inflation, sibling-escrow theft, premature refunds, Root injection, unbacked/double claims | A verified contribution moves only the amount actually drawn from the creator's named task reserve into the `fl/rewar` sovereign pot; it does not burn currency and recreate an IOU. `CreatorRewardEscrowTotal` must equal the creator's shared named reserve, so one corrupt per-task ledger cannot consume a sibling task's backing. Every epoch pool must exactly equal its spec-34 `BackedEpochRewardPool`; cross-epoch or same-epoch subsidy of legacy state fails closed. Settlement waits for terminal audit/challenge state, creates a one-block-delayed pending entitlement, and a bounded crank makes it claimable before the beneficiary claims real pot funds. Completion requires a transactional creator/Root request (call 18), immediately rejects new commitments, snapshots committed/live shards through `VerifiedV2CommitmentShards` into Aggregation `CompletionDrainStatus` / `CompletionDrainPendingShards`, waits at least 1,400 blocks, then lets any signer finalize only after aggregation, audit/challenge and reward state drains; the refund always goes to the stored creator. The snapshot preserves barrier carry but only pending admitted shards may run, preventing both partial multi-shard finality and unbounded shutdown cadence. `PendingSelectionsByTask` and `UnsettledRewardEpochsByTask` keep the cross-pallet guard task-local. A missing live-request snapshot fails closed as undrained, and infrastructure or terminal barrier failure keeps rewards withheld, never worker FAIL. Call 0 is a tombstone, frozen legacy `RewardBalances` is not claimable, and spec 34 requires a testnet reset of all new caches/counters rather than bypassing these guards. |
| Slashing (named reserves) | Cheap cheating | Real reserved-currency burns for workers AND (spec 13) aggregators: `AGGREGATOR_RESERVE_ID` slashed 30/30/20/2% (wrong aggregate / conflicting proposal / proven omission / per-timeout withholding), 30%-tier slashes evict from the leader registry. Worker and aggregator unbonding go through `UnbondingDelay` (A2, spec 20): the account leaves service immediately but the named reserve stays reserved and fully slashable by late-landing audits and challenges until claimed. Production genesis must set it positive (`check_prod_spec.py` asserts it) and it MUST exceed the audit-resolution horizon. |
| Consensus (Aura + GRANDPA) | Chain safety | The GRANDPA voter set is rotated per session from the DPoS election (`SessionManager = historical::NoteHistoricalRoot<Runtime, Dpos>`, atomic `SessionKeys{aura, grandpa}`); equivocation slashing landed at M1. Residual: multi-validator rotation is verified in tests, not yet on a live multi-machine network (B2). Clock skew is a hard liveness requirement (3s slots). |
| Aggregator leader election | Fixed-aggregator SPOF | Deterministic (hash-based) selection + timeout rotation (spec 11) + on-chain endpoint discovery (spec 13, worker opt-in `FLCHAIN_ENDPOINT_FROM_CHAIN=1`) + attestation quorum (spec 13). Still **not stake-weighted** (M5 scoring). |
| Aggregator gRPC input hardening | Malformed/oversized inputs, sequence abuse | Per-worker chunk budget (`AGGREGATOR_MAX_CHUNKS_PER_WORKER`), per-chunk byte cap (`AGGREGATOR_MAX_CHUNK_BYTES`), unknown-worker rejection and auth token for non-loopback binds remain enforced. Protocol 4 adds contextual Merkle proofs, a root/version-bound stream token, strictly increasing frame sequence, exact-duplicate idempotency, mutation rejection, and `QueryUpload` bitmap/receipt recovery for an interrupted RPC while the aggregator process remains live. Protocol 6 journals validated chunks/cohorts/openings before acknowledgement and restores them after restart; a restarted streaming RPC uses a new session token and idempotently replays exact chunks because the token/sequence cursor itself is process-local. Systematic descriptor-driven fuzzing covers every RPC including streaming and raw wire bytes. |
| Governance emergency pause (M8, spec 17) | A live incident / bad runtime with no clean stop point; unsafe rollback | `aggregation.set_paused(true)` (Root) freezes the round cadence — `crank_round` opens no new round/attempt — while in-flight rounds still settle/prune, so the chain quiesces before a WASM rollback (`docs/RELEASE.md`). Honest limits: it does NOT halt block production, transfers, or already-live rounds' leader/committee calls (it is a cadence brake, not a chain halt); and Root is a **single sudo key** on the bootstrap testnet — the multisig+timelock with a fast emergency-pause track is a pre-mainnet governance change, not yet implemented. |
| Faucet rate limiting (M8) | Testnet-token drain / faucet-account depletion by an outsider | `scripts/faucet.py` enforces a persisted per-address cooldown + a global sliding-window cap and validates the ss58 checksum before any transfer. Honest limits: address-based limits are **Sybil-bypassable** (an attacker generates fresh addresses up to the global cap) — the global cap bounds the bleed rate but not a determined drainer; put the endpoint behind a proxy/CAPTCHA and fund conservatively. Testnet tokens have no value, so this is a spam/availability control, not a security boundary. |

### Payload-root masked-payload boundary (introduced in protocol 4)

The tree/root boundary introduced with protocol 4 closes a specific
equivocation window: the worker can no longer commit only metadata and later
choose different masked vector bytes for the aggregator. The current transport
field is payload protocol 5. Its boundaries are:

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
* **Completion evidence and defensive omission check.** Payload-protocol-5 per-chunk V3 receipts remain
  durable transport acknowledgements. Under protocol 6 the aggregator signs slashable
  evidence only after the complete ordered upload hashes to the finalized
  commitment and the worker's opening is durable. The receipt uses the
  `u32::MAX` completion sentinel and full `masked_payload_hash`.
  `SelectiveOmissionV3` joins that receipt to the same commitment and exact
  current-attempt on-chain opening; one chunk or a self-withheld opening cannot
  frame the leader. In the legal state machine, however, that opening also
  forces the worker into `RoundParticipants`, so participant absence cannot be
  reached normally. The current challenge is therefore a fail-safe consistency
  path, not a live proof that the off-chain aggregate used the payload.
  Historical variants are not reinterpreted. Receipt pruning follows finalized
  reward settlement even though the call has no separate post-`Settled`
  cutoff; those lifecycle boundaries remain follow-up work.
* **Persistent retry boundary.** In production the worker persists the exact
  prepared masked chunks, quantized values/salts, Merkle data and root before
  chain submission and refuses a differing overwrite. Ambiguous chain inclusion
  is parked and reconciled instead of regenerating or spending again. The
  worker replay envelope is loaded on daemon restart and re-driven only after
  finalized assignment/context checks. `QueryUpload` returns the root/version,
  verified bitmap and receipts needed to resume an interrupted stream. The
  aggregator persists each admitted record before acknowledgement and couples
  two-phase finalization to a durable applied-round model marker.

This remains **masked-update payload transport**, not audit-reveal data
availability. The V5 audit-envelope family, now binding FL protocol field 6,
supplies the separate chain-anchored S3-compatible reveal path described above;
the two transports do not substitute for one another. The reveal path provides
exact-byte integrity and deployable role separation, but not a cryptographic
availability receipt or fault attribution for an absent object.

### Open audit availability and committee-independence boundary (spec 55)

The fixed-timeout present-digest INCONCLUSIVE exit eventually releases K without
worker penalty when every replacement attempt lacks quorum. A worker can post a
nonzero digest and withhold its envelope; honest verifiers explicitly abstain,
so replacement does not create fault evidence. This defeats the selected-
fabrication deterrence premise. **Open worker admission is unsafe until an
availability receipt with fault attribution exists. The first launch requires
permissioned worker admission.** This is an operational launch gate, not an
on-chain permission check added by spec 53.

Committee collusion remains **Open-with-launch-assumption**: permissioned,
independently controlled verifiers and monitored participation are required.
Spec 55 closes the silent never-commit variant: the sampled committee is the
participation ledger, present-digest silent non-revealers are slashed even
without a commit row, and all-zero records legitimate `INCONCLUSIVE` abstention
without a verdict or slash. The base audit retains evidence for a disjoint
replacement draw until its fixed timeout. A pool without seven fresh fingerprint-compatible
members can still time out neutral, and permissioning still does not prove
operator independence. The challenge remains a second vote, not a fraud proof;
**pools below 21 have unchallengeable verdicts**, and even 21 may be insufficient
because the challenger and incompatible fingerprints are excluded. Provision
eligible disjoint challenge and replacement capacity; do not treat permissioning
as a cryptographic solution. See ADR 0090 and OPEN_ISSUES_2026-11-12, sections 7.1–7.2.

### Protocol-6 threshold-unmask boundary

Protocol 6 closes the plaintext/value-reveal trust gap only within the
following boundary:

* **Purpose-separated secrets and keys.** The mask X25519 private key,
  independent self-mask seed, Ed25519 share-signing key, and relay X25519 key
  have distinct purposes. Relay encryption is X25519 + domain-separated HKDF +
  ChaCha20-Poly1305 with immutable attribution/context as associated data; an
  honest holder, not the aggregator, sees the plaintext before reveal.
* **Committed self masks and authenticated exchange.** The chain-signed setup,
  returned roster and cohort hash bind each dealer's self-seed commitment.
  Direct and reconstructed survivor seeds must open it. A byte-different valid
  sr25519 setup retry is idempotent only when the semantic bundle is unchanged;
  the first accepted-and-persisted signature remains frozen. Upload, inbox
  fetch and ACK requests are signed by the frozen `AccountId32` over the full
  frozen cohort hash as well as the request. The derived 64-bit context id is
  not the sole cross-cohort replay boundary, and the shared bearer token is not
  participant identity.
* **Signed registration.** `Register` accepts a 32-byte `chain_pubkey` only
  with an sr25519 signature over the worker_id, epoch, key and declared shard,
  and a worker_id stays bound to that key in every retained epoch; production
  rejects unsigned identities. Residual: the first registration of a worker_id
  on a fresh aggregator process (or after its epochs leave the retention
  window) is trust-on-first-use, so a token holder that registers a not-yet-seen
  worker_id under its own key first still denies that name. It cannot claim an
  identity it does not hold, and the chain still checks commitment signatures.
* **Durability before admission.** An uploaded envelope is not evidence that a
  holder can recover it. Every intended holder decrypts, fsyncs, and ACKs the
  canonical envelope hash before the distribution barrier opens. A missing or
  inconsistent durable journal blocks progress; regenerating shares or
  changing the cohort after commitment is not recovery.
* **Contribution and finalized-attempt binding.** One threshold context belongs
  to the committed `(task, epoch, shard)` contribution and is reused across
  aggregation attempts; the original setup attempt is returned explicitly and
  a retry may not re-key the payload. The unmask plan is derived from a
  chain-backed GRANDPA-finalized release attempt and binds its exact
  survivor/dropped sets, release round/attempt and finalized block hash. The
  worker resolves that historical canonical state. Best-head state, a
  latest-head race, in-memory timeout, or the aggregator's assertion cannot
  authorize disclosure.
  Production setup likewise requires the current chain-refreshed finalized
  receipt round/attempt; its absence is `UNAVAILABLE`, not worker fault or
  permission to construct a local cohort.
* **One secret class per dealer.** Only a dropped dealer's pairwise-DH secret
  may be reconstructed. A survivor releases only its independent self-mask
  seed, directly or by threshold fallback after it becomes unavailable. Once a
  class is selected for a dealer/plan, any reveal of the other class is
  rejected. This is the control that prevents a coordinator from removing all
  masks around one admitted update.
* **Scalar/vector self-mask separation.** A self seed feeds distinct scalar and
  vector HKDF transcripts. The public raw norm plus masked scalar therefore
  cannot disclose vector coordinate zero when a dropped dealer's pairwise key
  is reconstructed under the authorized plan.
* **Threshold is not trustlessness.** Share and reveal signatures prevent
  forgery, replay and reattribution, but a malicious reconstruction threshold
  of holders can disclose a secret. The GF(2^8) implementation also caps a
  cohort at 255 non-zero holder IDs. Operator separation and multi-host
  availability remain deployment assumptions, not repository test results.
  Plan admission additionally requires
  `max(ceil(2n/3), reconstruction_threshold + 1)` survivors, so any one
  post-plan survivor outage still leaves a reconstruction threshold of other
  holders. Each proposed survivor's exact sketch opening must be durably
  accepted before the plan freezes, closing the plan-before-opening crash
  window. It does not claim resilience to two outages or a correlated holder
  failure.
* **Finalized settlement is the only retention authority.** Worker and
  aggregator state is contribution-scoped. Neither
  `SESSION_RETENTION_EPOCHS` nor a different task's higher epoch may erase it;
  false, malformed, missing or failed settlement reads preserve it. Only a
  positive GRANDPA-finalized task/epoch settlement permits exact atomic durable
  deletion before memory/secrets. A failed save faults the role closed.
* **Crash consistency spans commitment and aggregation.** The worker seals the
  exact prepared-payload replay envelope before chain submission and persists
  a complete dealer envelope batch before any member is uploaded. The
  aggregator journals each admitted input and phase before acknowledgement and
  records an applied-round model marker before retiring inputs. These orderings
  prevent mixed Shamir polynomials, lost post-plan survivor data and duplicate
  model application after restart; malformed or incomplete journals park/fail
  closed rather than inventing state. Prepared raw vectors and replay metadata
  use the same exact-settlement rule and crash-convergent tombstones. Large
  settled inputs and relay secrets may be removed, but a compact durable
  `(task, epoch)` tombstone remains as the restart replay barrier.

## Top open risks (ranked, drive the roadmap)

**Read this first.** Items 1–9 are closed or mitigated; they are kept
struck-through because the RESIDUALS under each are the part that still
  matters. As of spec 48 / FL protocol 10 the genuinely open items are:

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
* **Threshold-unmask production acceptance is a launch blocker**: protocol 6
  implements encrypted relay, durable ACK and finalized-plan semantics, but
  holder independence, durable-state recovery, partitions and threshold
  availability still need real multi-host failure/soak evidence. Missing
  infrastructure remains a fail-closed round outcome, not worker fault.
* Plus the standing residuals under 4, 7, 8 and 9 — read them, not the
  strikethroughs.

1. ~~Consensus identity~~ — closed at M1 (session/Aura/GRANDPA + offences).
2. ~~Round lifecycle off-chain~~ — closed at M2 (aggregation pallet).
3. ~~Vector binding~~ — V2.1 on-chain openings/sketch closed aggregate binding
   at M3; FL protocol 4/spec 35 additionally closes masked-payload byte
   substitution with a required chain-bound `payload_root`, frozen prepare
   cohort and V3 omission evidence. Protocol 6 adds crash-consistent worker
   replay and aggregator active-round/two-phase finalize state. The remaining
   residual is real multi-host partition/restart acceptance evidence; the
   separate protocol-5 audit-reveal path does not supply it.
4. ~~Single-verdict aggregation / unprovable censorship~~ — closed at M4
   (attestation quorum, receipts, challenges, slashing). The audit-committee
   trust residual is conditionally mitigated: after fourteen eligible bonded
   verifiers remain once the audited worker is excluded and the one-way
   bootstrap latch closes, the seven-member AUDIT committee is sampled from
   that bonded pool with one replacement set rather than the DPoS delegate set. Before then DPoS is the
   explicit fallback, and neither path proves operator independence. DA
   verification replays every stored byte —
   per-part sha256 + size for chunked payloads, then the reassembled whole
   against the manifest entry (`_fetch_manifest_checkpoint`). Remaining
   residual: the ATTESTATION committee (round finalization, distinct from
   audits) still inherits DPoS trust.
5. ~~Worker unbond-before-slash~~ — closed at A2 (spec 20):
   `UnbondingDelay` keeps the named reserve slashable after the worker
   leaves service, and production genesis must set it positive
   (`check_prod_spec.py`). Spec 49 closes the remaining gap where an audit
   or settlement outlived the delay: `claim_unbonded_worker` also requires
   no open audit work and no unsettled epoch contribution for the worker.
6. ~~Demo RSA params on dev chains reaching production specs~~ — closed at M7
   (spec 16): ceremony-transcript binding enforced by
   `validate_public_params_payload` when `AllowDemoParams=false`, plus the
   `scripts/check_prod_spec.py` CI gate on chain-spec flags. Spec 44
   (ADR 0055) removed the RSA parameters altogether, so the threat no
   longer exists.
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
   hyperparameter, but the task's policy fingerprint pins the whole execution
   profile before training. A fingerprint-matched verifier FAILs a transcript
   whose committed profile leaves it (ADR 0044), and a production worker
   preflight refuses to run off-profile. Off-profile work is therefore
   slashable when audited, not a free abstention. It is still *paid when
   unaudited*, like any other undetected cheat priced by S8. Admission-time
   rejection would stop that and let open admission reject honest
   misconfiguration without spending an audit. It remains a next-protocol
   candidate, and permissioned admission remains a first-launch assumption;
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
   has to be a drop). Protocol 6 permits the corresponding pairwise-DH
   recovery only after that exclusion appears in the immutable finalized
   unmask plan; a late or merely local verdict cannot authorize it.
   **Residuals:** outside production enforcement is opt-in
   (`AGGREGATOR_ENFORCE_EXCLUSION`) and degrades to observe-only if the chain
   verdict is late; production enforces it and abandons rather than folds a
   verdict-less round, trading liveness for safety; a worker that
   registered no chain pubkey cannot be joined to a chain account and so can
   never be excluded; and this bounds PER-ROUND influence, never a patient
   sub-threshold campaign.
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

## Native compute market (controlled development)

The general compute contracts in runtime spec 51 have independent escrow,
collateral, dispute deposits and funded budget accounts. They do not change
the legacy FL proof or consensus trust model. See
[ADR 0063](adr/0063-native-compute-market.md) and the
[design coverage ledger](COMPUTE_DESIGN_COVERAGE.md).

Receipt signatures bind the genesis, job, unit, reservation generation, quote,
image, input and output. Epoch/attempt fencing prevents stale coordinators from
publishing an authoritative output; it cannot prevent an isolated machine from
continuing physical computation. An independently supervised deadline reaper
must stop expired containers. Re-execution after a lost lease is possible;
on-chain receipt and claim transitions bound the fixed-price payment to once.

V0 validators and arbitrators are identified, bonded trust roles. Independent
deterministic re-execution supports the included CPU fixture, not arbitrary
GPU training correctness. Operator-reported identity, topology and hardware
measurements do not prove independent ownership or trusted hardware. Missing
evidence remains inconclusive, and fixed deadlines permit financial closure
without an available coordinator. A permanent consensus halt still prevents
all chain transactions.

The API pilot holds configured signing keys and authenticates tenants with
mutual TLS; compromise of that service compromises its custodial wallets.
PostgreSQL and the local artifact store are trusted infrastructure. Artifact
obligations prevent ordinary cleanup while claims remain open, but do not
provide remote availability against storage destruction. Docker isolation on
an admitted host does not protect workloads from the host administrator.

Commercial eligibility relies on explicit review of external rebates and
affiliations. A signature, fee payment or self-reported utilization cannot
prove independent demand. Production admission and incentive spending remain
disabled; provisional weights, governance origins, candidate token supply and
fee-split adapters require separate production implementation/acceptance.

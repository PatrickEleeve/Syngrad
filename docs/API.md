# FLChain API

This document summarizes the externally visible interfaces used by the local
FLChain stack.

## Worker ↔ Aggregator gRPC

Defined in [worker.proto](../proto/worker.proto).

- `Register(WorkerRegisterRequest) -> WorkerRegisterResponse`
  Registers a worker for an epoch and returns shard assignment and peer worker
  IDs. (Field 4, `public_params`, is reserved since FL protocol 9, ADR 0055.)
- `Heartbeat(WorkerHeartbeat) -> HeartbeatAck`
  Allows the aggregator to observe training progress and update the minimum step
  target for the current epoch.
- `ShareKey(KeyShareRequest) -> KeyShareResponse`
  Exchanges X25519 public keys for pairwise masking.
- `PrepareVectorUpload(VectorPrepareRequest) -> VectorPrepareResponse`
  Resolves the authoritative same-shard assignees and freezes their DH keys,
  protocol version, vector length, and chunk count before a payload-root-bound
  chain commitment is built. The current transport version is 5 and retains
  the V4 tree format. `ready=false` means assigned peers/keys are still missing;
  a ready cohort cannot later be changed.
- `SubmitMaskedGradient(MaskedGradientRequest) -> MaskedGradientResponse`
  Sends the legacy masked scalar plus the full on-chain commitment bundle.
- `SubmitGradientChunk(GradientChunkRequest) -> GradientChunkResponse`
  Uploads one payload-protocol-5 masked-vector chunk with its contextual Merkle proof,
  chain `update_root` reference, `payload_root`, dimensions, and (on chunk 0)
  exact frozen-peer unmask-stream commitments. A successful response may carry
  a protocol-5 V3 transport receipt bound to the root, index, and chunk hash;
  protocol 6 never treats one chunk receipt as slashable omission evidence.
- `SubmitSketchOpening(SketchOpeningRequest) -> SketchOpeningResponse`
  Submits the V2 sketch opening used by the aggregation round. For protocol 6,
  `completion_receipt=true` is returned only after the opening is durable, all
  ordered chunks are durable, and the full SHA-256 matches the finalized chain
  commitment. The returned V3 signature uses `scope=chunk`,
  `chunk_index=u32::MAX`, the exact `payload_root`, and the full
  `masked_payload_hash`; the worker durably stores it before continuing.
- `RevealUnmaskShares(UnmaskRequest) -> UnmaskResponse`
  Historical value-based scalar dropout reveal. It remains wire-decodable but
  is not accepted as a fallback for a protocol-6 round.
- `RevealVectorUnmask(VectorUnmaskRequest) -> VectorUnmaskResponse`
  Historical per-coordinate mask-stream reveal. It is not a protocol-6
  threshold-share message.
- `PrepareThresholdUnmask(PrepareThresholdUnmaskRequest) -> PrepareThresholdUnmaskResponse`
  Binds chain, masking, share-signing and independent relay public keys plus the
  dealer's self-mask commitment, then freezes the canonical same-shard cohort
  and its `1..255` holder IDs against the current finalized receipt context.
  Runtime spec 38 supplies three distinct assignees per shard; fewer than three
  remains a hard precondition failure.
- `ExchangeThresholdShares(ExchangeThresholdSharesRequest) -> ExchangeThresholdSharesResponse`
  Relays opaque dealer-to-holder encrypted shares, fetches the caller's
  envelopes, and records envelope hashes only after the holder durably
  persists them. Upload, fetch and ACK are signed by the caller's frozen chain
  account. `barrier_ready` is false until the frozen cohort's holder ACK barrier
  is complete.
- `GetThresholdUnmaskPlan(GetThresholdUnmaskPlanRequest) -> GetThresholdUnmaskPlanResponse`
  Returns the immutable chain-finalized survivor/dropped decision, plan hash,
  and finality reference that authorize reveals.
- `RevealThresholdShares(RevealThresholdSharesRequest) -> RevealThresholdSharesResponse`
  Reveals plan-bound, holder-authenticated threshold shares or a survivor's
  direct self-mask seed. It never authorizes both secret classes for one
  dealer and plan.

### Streaming masked-vector data plane

`WorkerDataPlaneV2` exposes the payload-protocol-5 streaming equivalents:

- `StreamGradientChunks(stream ChunkFrame) -> UploadAck`
  Sends strictly increasing frame sequences under a session token bound to one
  `payload_root` and protocol version. Exact retransmission is idempotent;
  mutation, reordering, or token rebinding is rejected.
- `QueryUpload(UploadQuery) -> UploadStatus`
  Returns the live session's bound root/version, last contiguous sequence,
  verified-chunk bitmap, and protocol-5 transport receipts so an interrupted
  RPC can resume. These per-chunk acknowledgements are not protocol-6 slashing
  evidence.

The aggregator verifies every chunk through the same unary validation path and
requires the unique on-chain commitment for the worker/task/epoch/shard. The
resolver obtains one GRANDPA-finalized head and pins the storage read to that
exact hash; production `SubmitCommitment` waits until this finalized resolver
can see the exact key before upload begins. Finality/RPC failure is temporarily
unverifiable, not a worker failure. A streaming session's token and sequence
cursor remain process-local, so `QueryUpload` can report that cursor only while
the same aggregator process is live. Validated chunks, frozen cohorts and
openings are durable: after restart the worker opens a new session and exact
payload replay is idempotent. The worker atomically seals the exact prepared
payload and its commitment/result replay envelope before chain submission;
daemon startup reloads and re-drives only that immutable payload after current
finalized assignment and contribution-context validation. The aggregator
journals admitted round inputs before acknowledgement and uses a two-phase
applied-round marker so restart neither loses a survivor payload nor applies an
aggregate twice.

This data plane transports masked updates only. The V5 audit-envelope family
uses the separate audit-reveal interface below; a payload upload is never a
reveal publication.

## Protocol-6 Threshold Unmasking

Protocol 6 uses two independent 32-byte secrets per dealer. `PAIRWISE_DH_SK`
is the X25519 masking secret and may be reconstructed only for a dealer in the
immutable plan's dropped set. `SELF_MASK_SEED` removes a survivor's independent
self mask: the survivor normally sends it directly, while holder shares may
reconstruct that same seed if the survivor becomes unavailable after the plan
freezes. Revealing or reconstructing both kinds for the same dealer/plan is a
hard error.

The lifecycle is:

1. `PrepareThresholdUnmask` verifies the worker's chain-key binding and freezes
   one `(genesis, task, epoch, shard, setup_chain_round_id, setup_attempt,
   cohort_hash, threshold)` context for the committed contribution. Canonical
   worker order assigns the non-zero Shamir x-coordinate;
   the GF(2^8) backend rejects cohorts larger than 255. The original chain-key
   signature is returned as `ParticipantKeyBundle.key_binding_signature` field
   7, and every holder verifies every bundle before accepting the full roster;
   the relay cannot substitute a peer's masking, identity, relay key, or
   self-mask commitment. The setup request's
   `PrepareThresholdUnmaskRequest.self_mask_commitment` field 13, roster
   `ParticipantKeyBundle.self_mask_commitment` field 8, setup signature and
   cohort hash all bind the same
   `SHA256("FLCHAIN-SELF-MASK-COMMITMENT-V1\0" || seed)` value. In production,
   the requested round/attempt must match the current chain-refreshed finalized
   receipt context; an absent context returns gRPC `UNAVAILABLE` and fails
   closed rather than using best-head/local state. Retrying the same semantic
   setup tuple with another valid sr25519 signature is idempotent; the first
   accepted-and-persisted signature remains in the frozen durable roster. A
   retry that changes any signed bundle field is rejected. A later aggregation
   attempt must still match the current finalized receipt and assignment, but
   reuses the same contribution keys/context and receives the original
   `PrepareThresholdUnmaskResponse.setup_chain_round_id` field 8 and
   `setup_attempt` field 9.
2. Each dealer signs shares of both secret kinds and encrypts each share for
   its intended holder using a dedicated relay X25519 key, domain-separated
   HKDF, and ChaCha20-Poly1305. Immutable context/attribution is AEAD associated
   data. The aggregator can route the envelope but cannot decrypt it.
3. `ExchangeThresholdShares` remains idempotent by canonical envelope hash.
   `ExchangeThresholdSharesRequest.request_signature` field 10 signs the exact
   request with that field cleared, including the caller, full frozen cohort
   hash, context, upload batch, fetch flag and persisted hashes. The server
   verifies it with the caller's frozen `AccountId32`, so a shared bearer
   credential cannot upload, fetch or ACK as another worker. A holder decrypts
   and fsyncs its assigned envelope before returning that hash in
   `persisted_envelope_hashes`. The full 32-byte cohort hash, not only the
   derived 64-bit `context_id`, is the cross-cohort replay boundary. Masked
   input cannot proceed until the complete frozen distribution reports
   `barrier_ready=true`.
4. `GetThresholdUnmaskPlan` is ready only for a chain-backed
   GRANDPA-finalized decision. `immutable=true`, `plan_hash`,
   `release_chain_round_id` field 9, `release_attempt` field 10, and the exact
   finalized block hash bind the survivor and dropped sets. The worker resolves
   that historical canonical state at the supplied reference; a best-head,
   latest-head race or coordinator-local classification is not authorization.
   Every plan path requires at least
   `max(ceil(2 * cohort_size / 3), share_threshold + 1)` survivors, reserving
   one post-plan outage without dropping below the reconstruction threshold.
   Before polling this RPC, a worker must submit its exact seed-bound sketch
   opening and receive an explicit durable acceptance. The aggregator also
   requires durable openings from every proposed survivor before freezing the
   plan; a pre-opening outage remains excludable instead of becoming a
   permanently missing plan survivor.
5. `RevealThresholdShares` binds every reveal to `context_id` and `plan_hash`.
   Threshold shares retain the dealer signature and add a holder signature;
   duplicate, reattributed, stale, wrong-kind, or insufficient shares are
   rejected. A recovered pairwise secret must reproduce the dealer's frozen
   masking public key. A survivor's direct seed and a threshold-reconstructed
   self seed must each open that dealer's frozen self-mask commitment before
   either is accepted. The scalar norm derives its self mask with the
   `FLCHAIN-SELF-MASK-SCALAR-V1` transcript, independently of the
   `FLCHAIN-SELF-MASK-PRG-V1` vector stream; observing the public norm path
   therefore reveals no vector coordinate.

Production workers and aggregators must restore private durable cohort,
contribution-scoped keys, prepared payload, admitted data-plane, ACK, plan and
reveal state after restart. A dealer stores the complete two-secret encrypted
envelope batch atomically before uploading any member; partial random Shamir
splits are never mixed across a restart. Missing or contradictory durable state
fails closed; it cannot enable a legacy RPC or turn infrastructure failure into
worker `FAIL`. Both roles remove one exact contribution only after a
GRANDPA-finalized `is_task_epoch_settled(task, epoch)` result is exactly true.
`SESSION_RETENTION_EPOCHS`, another task's epoch and false/malformed/failed
settlement reads are not deletion authority. The complete retained aggregator
journal is atomically persisted before memory/secrets are deleted, and
persistence failure faults the relay closed. The worker's raw quantized
prepared payload and replay journal are also contribution-scoped and removed
through a crash-convergent tombstone only after that same positive settlement.
The active-round store retains a compact integrity-checked settled-round
tombstone after large inputs are retired, preventing restart replay or a second
model fold for the same `(task, epoch)`.

## Protocol-5 Audit Reveal

FlPow call 19,
`commit_audit_reveal(task_id, worker, epoch, shard_index, reveal_digest)`, is a
signed worker call. `reveal_digest` is a non-zero SHA-256 of the exact signed
`flchain-dp-audit-reveal-v3` bytes. A first write requires the pending audit,
stored beacon/policy, non-empty base committee and a block strictly before
`AuditVoteCommitDeadlines`. Once present, retrying the same digest is
idempotent before the first-write committee/deadline validation; a different
digest is always `AuditRevealDigestConflict`.
`FlPow.AuditRevealDigests[audit_key]` is retained
with the audit bindings until terminal base/challenge cleanup.

At runtime spec 37 the envelope used schema
`flchain-dp-audit-reveal-v3` and signature domain
`FLCHAIN-AUDIT-REVEAL-ENVELOPE-V2`. The envelope and canonical context both
bound `protocol_version=6`. This changed the signed bytes and the pinned
digest from
`393deaec61476a5dc3e4b4791bc83dbaaaab3d49855ed70c8df1d0a82ecc0694` to
`4eb4c97dfd0d6677f7cdc98ac01853b4280c4c492a59160c4848dbb76cace850`.
Runtime spec 41 binds `protocol_version=7` (PoTT v3, ADR 0049) with the same
schema and domain, so the pinned digest rolls again to
`cf3fec0e8913dc755755c56d81c1ce078d48e6f1df03942c05e8170a64ac87e0`.
Runtime spec 43 binds `protocol_version=8` (PoTT v4, ADR 0052), rolling it to
`c39f95e54f3103bbbb2325b20350911e38df4a81679a000645698bc696916f27`.
The V5 audit reveal envelope and its canonical context still bind
`protocol_version=8`, as defined in [audit_reveal_v5.py](../fl/flchain_fl/audit_reveal_v5.py).
Runtime spec 44 raised the network protocol to 9 (ADR 0055) without changing
this field. Use the [capability manifest](../protocol/current-capabilities.json)
for the network version and [receipts.py](../fl/flchain_fl/receipts.py) for
the version emitted on a full-payload completion receipt.

The Python chain clients expose:

- `get_genesis_hash() -> bytes`, returning the strict 32-byte block-0 hash;
- `get_audit_reveal_context(...) -> AuditRevealContext | None`, which obtains
  one GRANDPA-finalized head and pins every storage/constant read to that hash;
- `get_audit_reveal_digest(...) -> bytes | None`; and
- `commit_audit_reveal_digest(..., digest)`, which accepts only a non-zero
  32-byte digest.

`AuditRevealContext` is frozen and includes the finalized block hash, genesis,
raw worker `AccountId32`, audit key, beacon/leaf count/selected steps, exact
integer policy, update/masked/transcript/training commitments, optional vector
payload root and any anchored reveal digest. Absent state returns `None`;
malformed or contradictory state raises `AuditRevealContextError`. Callers must
treat both as unverifiable, never PASS.

Production supports both `S3AuditRevealStore` (`FLCHAIN_AUDIT_REVEAL_STORE=s3`)
and `GcsAuditRevealStore` (`FLCHAIN_AUDIT_REVEAL_STORE=gcs`) using
genesis-scoped, opaque-worker object keys and exact encoded-byte operations.
`publish_encoded` conditionally creates and then reads back the object;
`peek_encoded` is non-destructive; `delete` is janitor-only. Both clients
require HTTPS verification, explicit project/account owner pinning, integrity
checksums plus digest metadata, bounded bodies and customer-managed KMS
encryption (SSE-KMS on S3; CMEK + UBLA + locked retention on GCS). These checks
provide exact-byte integrity and role separation when matched by bucket/IAM
policy; they do not provide a cryptographic availability receipt or
committee-only encryption. Store/RPC/KMS failure is `INCONCLUSIVE`/abstention.

The production S3 bucket policy must enforce conditional creation with both
`s3:if-none-match` and `s3:ObjectCreationOperation`; client-side
`IfNoneMatch="*"` is not sufficient against direct credential use. `delete`
passes the observed `VersionId` (or GCS object generation with
`if_generation_match`). With locked retention (S3 COMPLIANCE Object Lock or
GCS locked retention policy) deletion is expected to fail until retention
expires, and the durable janitor queue must retry later. On S3, omitting
`VersionId` would only add a delete marker (ordinary GET then returns 404) and
is not permanent deletion of the retained version.

## Chain Bridge gRPC

Defined in [chain.proto](../proto/chain.proto).

- `SubmitCommitment`
  Submits a `GradientCommitment` to the `fl-pow` pallet verification pipeline.
- `GetVerifiedCommitments`
  Returns commitments already accepted on chain for a task / epoch.
- `GetWorkerRecord`
  Returns legacy norm-record fields plus the registered VRF identity. Under
  runtime spec 39 the norm values are compatibility telemetry only: they do not
  drive anomaly rejection, audit selection, rewards, reputation, or slashing.
- `RegisterWorker`
  Registers worker capability metadata and initial stake context.
- `GetRewardBalance`
  Returns the worker's reward balance, reputation, and slash count.
- `GetReputation`
  Returns the latest reputation score only.
- `GetDelegates`
  Returns the active DPoS delegate set.
- `SubscribeEvents`
  Streams commitment, reward, slash, task, and election events.

## Task Lifecycle gRPC

Defined in [task.proto](../proto/task.proto).

- `CreateTask`
  Creates a training task with shard count, CRT primes, and minimum step count.
- `GetTask`
  Returns task status, shard assignments, and verified commitment totals.
- `ListTasks`
  Lists tasks with optional status filtering.
- `AssignTask`
  Triggers atomic shard assignment. In runtime spec 38 every shard receives
  three distinct worker accounts; capacity shortfall leaves the task Pending
  and stores no partial schedule.
- `CompleteTask`
  Marks a task complete and returns the aggregated result.
- `GetEpochInfo`
  Returns the current epoch, remaining blocks, active delegates, and worker/task counts.

## Python Entry Points

- `python -m flchain_fl.worker`
  Starts a worker daemon.
- `python -m flchain_fl.aggregator`
  Starts the aggregator gRPC server.
- `python scripts/monitor.py`
  Prints a current status snapshot.
- `python scripts/monitor.py --serve-metrics`
  Exposes a Prometheus scrape endpoint.
- `python scripts/benchmark.py`
  Runs focused benchmark scenarios for quantization, aggregation, and e2e flow.

## Runtime / Node Notes

- The local node exposes Substrate RPC on `ws://127.0.0.1:9944` by default.
- The local monitoring stack exposes:
  - Prometheus on `http://127.0.0.1:9090`
  - Grafana on `http://127.0.0.1:3000`
  - monitor exporter on `http://127.0.0.1:9108/metrics`

# FLChain API

This document summarizes the externally visible interfaces used by the local
FLChain stack.

## Worker ↔ Aggregator gRPC

Defined in [worker.proto](../proto/worker.proto).

- `Register(WorkerRegisterRequest) -> WorkerRegisterResponse`
  Registers a worker for an epoch and returns shard assignment, peer worker IDs,
  and the task's public VSS parameters.
- `Heartbeat(WorkerHeartbeat) -> HeartbeatAck`
  Allows the aggregator to observe training progress and update the minimum step
  target for the current epoch.
- `ShareKey(KeyShareRequest) -> KeyShareResponse`
  Exchanges X25519 public keys for pairwise masking.
- `PrepareVectorUpload(VectorPrepareRequest) -> VectorPrepareResponse`
  Resolves the authoritative same-shard assignees and freezes their DH keys,
  protocol version, vector length, and chunk count before a protocol-4 chain
  commitment is built. `ready=false` means assigned peers/keys are still
  missing; a ready cohort cannot later be changed.
- `SubmitMaskedGradient(MaskedGradientRequest) -> MaskedGradientResponse`
  Sends the legacy masked scalar plus the full on-chain commitment bundle.
- `SubmitGradientChunk(GradientChunkRequest) -> GradientChunkResponse`
  Uploads one protocol-4 masked-vector chunk with its contextual Merkle proof,
  chain `update_root` reference, `payload_root`, dimensions, and (on chunk 0)
  exact frozen-peer unmask-stream commitments. A successful response may carry
  a V3 signed omission receipt bound to the root, index, and chunk hash.
- `SubmitSketchOpening(SketchOpeningRequest) -> SketchOpeningResponse`
  Submits the V2 sketch opening used by the aggregation round.
- `RevealUnmaskShares(UnmaskRequest) -> UnmaskResponse`
  Reveals legacy scalar dropout recovery shares.
- `RevealVectorUnmask(VectorUnmaskRequest) -> VectorUnmaskResponse`
  Reveals a previously committed per-coordinate mask stream for a dropped peer.

### Streaming masked-vector data plane

`WorkerDataPlaneV2` exposes the protocol-4 streaming equivalents:

- `StreamGradientChunks(stream ChunkFrame) -> UploadAck`
  Sends strictly increasing frame sequences under a session token bound to one
  `payload_root` and protocol version. Exact retransmission is idempotent;
  mutation, reordering, or token rebinding is rejected.
- `QueryUpload(UploadQuery) -> UploadStatus`
  Returns the live session's bound root/version, last contiguous sequence,
  verified-chunk bitmap, and signed receipts so an interrupted RPC can resume.

The aggregator verifies every chunk through the same unary validation path and
requires the unique on-chain commitment for the worker/task/epoch/shard. The
resolver obtains one GRANDPA-finalized head and pins the storage read to that
exact hash; production `SubmitCommitment` waits until this finalized resolver
can see the exact key before upload begins. Finality/RPC failure is temporarily
unverifiable, not a worker failure. `QueryUpload` is not durable server-side
recovery: upload/cohort state is currently in memory and is not restored after
an aggregator process restart. The worker persists exact prepared payload bytes
before chain submission, but automatic daemon-restart reload/re-drive is still
incomplete.

This data plane transports masked updates only. Protocol 5 uses the separate
audit-reveal interface below; a payload upload is never a reveal publication.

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

Production `S3AuditRevealStore` uses genesis-scoped, opaque-worker object keys
and exact encoded-byte operations. `publish_encoded` conditionally creates and
then reads back the object; `peek_encoded` is non-destructive; `delete` is
janitor-only. The client requires HTTPS verification, expected bucket owner,
provider checksum plus digest metadata, bounded bodies and the configured
SSE-KMS key. These checks provide exact-byte integrity and role separation when
matched by bucket/IAM policy; they do not provide a cryptographic availability
receipt or committee-only encryption. Store/RPC/KMS failure is
`INCONCLUSIVE`/abstention.

The production bucket policy must enforce conditional creation with both
`s3:if-none-match` and `s3:ObjectCreationOperation`; client-side
`IfNoneMatch="*"` is not sufficient against direct credential use. `delete`
passes the observed `VersionId`. With COMPLIANCE Object Lock it is expected to
fail with 403 until retention expires, and the durable janitor queue must retry
later. Omitting `VersionId` would only add a delete marker (ordinary GET then
returns 404) and is not permanent deletion of the retained version.

## Chain Bridge gRPC

Defined in [chain.proto](../proto/chain.proto).

- `SubmitCommitment`
  Submits a `GradientCommitment` to the `fl-pow` pallet verification pipeline.
- `GetVerifiedCommitments`
  Returns commitments already accepted on chain for a task / epoch.
- `GetWorkerRecord`
  Returns the worker's historical norm statistics used by anomaly checks.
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
  Triggers shard assignment.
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
  Runs focused benchmark scenarios for VSS, aggregation, and e2e flow.

## Runtime / Node Notes

- The local node exposes Substrate RPC on `ws://127.0.0.1:9944` by default.
- The local monitoring stack exposes:
  - Prometheus on `http://127.0.0.1:9090`
  - Grafana on `http://127.0.0.1:3000`
  - monitor exporter on `http://127.0.0.1:9108/metrics`

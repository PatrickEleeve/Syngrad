# ADR 0036: Payload-root-bound masked vector uploads

- Status: Accepted for runtime spec 35 / FL protocol 4
- Date: 2026-08-25
- Scope: `pallet-fl-pow`, `pallet-aggregation`, Python worker/aggregator,
  worker gRPC data plane and production chain specs

## Context and invariant

Before protocol 4, a V2.1 commitment bound `masked_payload_hash`, but its
`VectorCommitmentMetaData.payload_root` was normally absent. The worker also
constructed pairwise masks after submitting the irreversible chain
commitment. A whole-payload hash could detect a completed-vector mismatch, but
could not independently prove a chunk's position, declared count, task/epoch/
shard scope, or relationship to a signed omission receipt. Resume state was
bound only to an idempotency token.

Protocol 4 enforces this invariant:

```text
freeze exact assigned cohort and DH keys
  -> construct exact masked chunks
  -> fsync chunks, openings and manifest
  -> commit (update_root, masked_payload_hash, payload_root, dimensions)
  -> verify every chunk proof against that exact finalized chain record
  -> persist/sign receipt
  -> propose/attest/settle through the existing round loop
```

No production upload may be prepared by shrinking the scheduler-assigned
cohort to the peers that happen to be online. No accepted chunk may be signed
or stored before its chunk hash, Merkle proof, frozen cohort context, chain
commitment and (when complete) concatenated payload hash have all passed.
Unavailable chain/RPC/storage infrastructure is a retryable infrastructure
outcome, never evidence that a worker submitted a bad payload.

## Threat model

The design must reject:

- chunk substitution, reordering, duplication and a false total count;
- replay across protocol version, task, epoch, shard, vector length or index;
- rebinding an upload token or signed receipt to another payload root;
- an aggregator accepting bytes that differ from the finalized worker
  commitment, or signing a chunk that later exposes a whole-payload mismatch;
- a worker restart that re-trains or re-masks an already committed logical
  round under a different root;
- a late registrant or DH re-key changing a cohort after any worker prepared
  its committed vector;
- interpreting an absent/unavailable authoritative lookup as successful
  verification.

The pallet still does not put the full vector on chain. The chain verifies the
commitment policy and objective receipt evidence; the off-chain data plane
verifies the O(payload) bytes and Merkle paths.

## Decision

### Canonical payload Merkle tree

For chunk `i`:

```text
chunk_hash = SHA256(chunk_bytes)
leaf_payload =
    "FLCHAIN-PAYLOAD-CHUNK-V1"
    || protocol_version:u32 BE
    || task_id:u64 BE
    || epoch:u32 BE
    || shard_index:u16 BE
    || vector_len:u32 BE
    || total_chunks:u32 BE
    || chunk_index:u32 BE
    || chunk_hash:[u8;32]
leaf = SHA256(0x00 || len(leaf_payload):u64 BE || leaf_payload)
node = SHA256(0x01 || left:[u8;32] || right:[u8;32])
```

Every unpaired final node is paired with itself. Verification checks that the
supplied sibling equals the current odd node; a caller cannot choose a
different odd-node rule. The checked-in vector in
`fl/tests/vectors/payload_chunks_v4.json` locks context, leaf hashes, paths and
root.

### Pre-commit preparation and crash safety

`PrepareVectorUpload` reads the chain's exact task/shard assignments, waits
until every assigned worker is registered with a DH key, then freezes the
worker ids, keys, dimensions and protocol version. The response contains the
peer keys and a `FLCHAIN-MASK-COHORT-V1` commitment. A changed key or dimension
after freeze is rejected.

The worker masks once, chunks once, derives every proof, and persists one
immutable directory keyed by the logical worker/task/epoch/shard round. Chunk bytes,
quantized opening values, salts and the manifest are written with file and
directory fsync before DP state or chain submission advances. Loading
recomputes the Merkle tree and whole-payload hash. An exact retry is
idempotent; a different root or any other different material under the same
logical key fails closed and cannot create a second directory.

### Chain and data-plane binding

`pallet-fl-pow` appends the genesis-backed `RequirePayloadRoot` policy. When
enabled, V2.1 commitments require a present, non-zero payload root; V1 and
rootless legacy V2 submissions are rejected. Production and public-testnet
specs enable it; dev/local specs explicitly leave it disabled for historical
fixtures. The existing `Option<[u8; 32]>` field and all historical SCALE bytes
are unchanged.

Before accepting a chunk, the aggregator resolves the exact finalized
`VerifiedCommitments` record for `(task, worker account, epoch, shard)` and
matches `update_root`, `masked_payload_hash`, `payload_root`, vector length and
chunk count. It verifies `SHA256(chunk)`, the canonical path, the pre-frozen
cohort and, on completion, `SHA256(concat(chunks in index order))`. Only then
may it store the chunk and issue a receipt.

Unary and streaming requests carry the same root, proof and protocol version.
Streaming session/query/ack state is root-bound and exposes a little-bit-order
bitmap whose bit `i` means chunk `i` passed the same verification path. Both
transports call the same unary admission implementation and therefore derive
the same root.

### Receipt V3 and omission evidence

Protocol-4 chunk receipts use:

```text
blake2_256(
  "FLCHAIN-AGG-RECEIPT-V3"
  || protocol_version:u32 LE
  || worker_pubkey:[u8;32]
  || task_id:u64 LE || shard_index:u16 LE
  || round_id:u32 LE || attempt:u32 LE
  || scope:u8 || payload_root:[u8;32]
  || chunk_index:u32 LE || chunk_hash:[u8;32]
)
```

The Python/Rust golden digest is
`b6bb003b0ee80ff389e1a836cc5a3e60cdd4612c4d871f86aec5590ef8addc8f`.
Historical V2 receipts keep their original domain and verification path.
Protocol-4 selective-omission evidence includes the root and version, so the
chain can trace the signed chunk to the participant's on-chain commitment
instead of accepting a free-standing `(index, hash)` claim.

The aggregation transcript moves to
`FLCHAIN-AGGREGATION-TRANSCRIPT-V2`, includes protocol 4 and folds every
participant's payload root. Proposal/attestation therefore bind the same root
that authorized storage and receipts.

## Compatibility and rollout

- Runtime `spec_version`: 34 -> 35.
- `FL_PROTOCOL_VERSION`: 3 -> 4.
- Protobuf changes are additive fields plus `PrepareVectorUpload`; protocol-4
  servers nevertheless reject absent/unknown root semantics rather than
  guessing a legacy interpretation.
- `RequirePayloadRoot` is additive storage. `VectorCommitmentMetaData` retains
  its historical SCALE layout and call indices are not reused.
- Receipt V2 verification remains available; V3 is a new domain/layout.
- Python clients require runtime spec 35.

No live migration is supplied to reconstruct roots for existing commitments,
prepared vectors, upload sessions or receipts. Spec 35 is a testnet-reset and
coordinated-sidecar boundary. Before reset, stop admission and drain or abandon
active aggregation/audit/reward work. Start the replacement chain with no
pre-v4 commitments or live rounds; discard old in-flight upload/prepared state,
then deploy runtime, worker, aggregator, leader and verifier protocol-4
components together. Protocol-3 and protocol-4 data-plane components must not
share a live round. Roll back/reset on an accidental mixed deployment; do not
disable `RequirePayloadRoot` to make it proceed.

## Rejected alternatives

- **Keep only `masked_payload_hash`.** It authenticates a completed byte
  string but cannot prove an independently receipted chunk's location/count.
- **Build the root before masking.** That binds the private update, not the
  exact bytes accepted by the aggregator, and does not close omission replay.
- **Mask after chain submission.** A retry/restart can produce different
  bytes for an irreversible commitment.
- **Let each worker choose currently online peers.** This silently shrinks the
  privacy cohort and makes honest pairwise masks disagree.
- **Trust receipt fields without a Merkle proof or chain lookup.** A signature
  authenticates what an aggregator said; it does not by itself prove that the
  receipt belongs to the committed payload.
- **Change `payload_root` from `Option` to a mandatory field.** That would
  rewrite historical SCALE layout. A production policy gives fail-closed new
  admission while preserving decode compatibility.

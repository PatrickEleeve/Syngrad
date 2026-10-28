# FLChain V2 Design

> **Spec 44 / FL protocol 9 (ADR 0055):** VSS was removed from the production
> profile. References below to VSS commitments, NIZKs, CRT-prime shard binding,
> RSA setup or `rsa_params_id` describe spec 43 and earlier. `params_id` is now
> an opaque task tag, and CRT primes only fix the shard count.

FLChain V2 turns the current norm-only prototype into a production-oriented
protocol with three explicit guarantees:

1. DPoS keeps block production independent from FL round duration.
2. FL-PoW proves contribution eligibility and schedules audits.
3. A delayed-randomness sketch binds committed updates to aggregated payloads
   with low overhead.

The important correction from V1 is that a scalar norm proof is not a proof of
training correctness. V2 treats norm VSS as a boundedness primitive, then adds
vector payload commitments, random openings, aggregate sketch checks, and stake
slashing to make cheating expensive and detectable.

## Protocol Profile

Every production task declares `verification_profile = V2_SKETCH` and stores:

- `quantization_bits`: fixed-point precision for gradient vector entries.
- `max_l2_norm`: vector/norm clipping bound; optional DP-SGD may use it too.
- `sketch_dim`: number of signed random coordinates used in each sketch.
- `opened_coords_per_round`: number of committed coordinates opened after the
  delayed chain seed is known.
- `rsa_params_id`: hash of the accepted RSA setup transcript and public params.
- `min_worker_stake`: stake required before a worker can receive assignments.

Parameter generation must size the secret space from the actual norm bound:

```text
secret_bits = ceil(log2(max_l2_norm)) + quantization_bits + 16
```

The 16-bit margin is a protocol default. It prevents the common failure mode
where a 32-bit secret space cannot hold a `max_l2_norm * 2^quantization_bits`
value.

## Epoch Flow

1. The task scheduler assigns model shards and publishes the task profile.
2. Workers train locally (optionally with profile-enabled DP-SGD), quantize
   their gradient shard, ask the aggregator to freeze the complete
   chain-assigned same-shard DH cohort, and compute:
   - `update_root`: Merkle root of salted quantized coordinate leaves.
   - `payload_root`: canonical protocol-4 Merkle root over the exact ordered
     DH-masked upload chunks.
   - `masked_payload_hash`: hash of those ordered chunk bytes concatenated.
   - `norm_commitment`: integer commitment to the quantized L2 norm.
3. Workers fsync the exact chunks/root/opening material, then submit the
   metadata and norm NIZKs on-chain before the sketch seed is available.
4. The next block derives `sketch_seed` from post-submission entropy.
5. Workers submit `SketchOpening` records for the coordinates selected by the
   delayed seed.
6. Validators or the verification service check Merkle openings and per-worker
   sketch bounds.
7. The aggregator securely sums vector chunks and publishes an aggregate
   checkpoint plus `aggregation_transcript_hash`.
8. The chain finalizes the epoch only if:
   - all accepted participants have valid sketch openings,
   - the aggregate sketch equals the sum of participant sketches,
   - dropout recovery met the survivor threshold,
   - pending audit failures are absent or already slashed.

## V2.1 On-Chain Vector Binding (spec 12 / M3)

V2.0 anchored `update_root` on-chain but only checked it structurally
(non-zero); openings and the sketch audit lived in the aggregator. V2.1 moves
opening verification and aggregate-sketch consistency on-chain. A commitment
opts in by carrying `vector_meta` (new OPTIONAL SCALE field appended to
`GradientCommitment`): `{vector_len: u32, chunk_count: u32,
quantization_version: u16 (= 1), payload_root: Option<[u8;32]>}`. Protocol 4
constructs `payload_root` before chain submission from the exact masked chunks;
production `RequirePayloadRoot` rejects the historical absence. The `Option`
is retained only to decode legacy SCALE bytes and for explicit dev fixtures.
Commitments without `vector_meta` are legacy V2.0 and keep the
bonded-aggregator `record_epoch_sketch_status` path (deprecated and not
admitted by production protocol 4).

### Masked-payload chunk tree (protocol 4; locked in
`fl/tests/vectors/payload_chunks_v4.json`)

For chunk `i`, let `chunk_hash = SHA256(chunk_bytes)` and encode:

```text
"FLCHAIN-PAYLOAD-CHUNK-V1"
|| protocol_version:u32 BE || task_id:u64 BE || epoch:u32 BE
|| shard_index:u16 BE || vector_len:u32 BE || total_chunks:u32 BE
|| chunk_index:u32 BE || chunk_hash:[u8;32]
```

The leaf is `SHA256(0x00 || payload_len:u64 BE || payload)` and an internal
node is `SHA256(0x01 || left || right)`; an odd final node pairs with itself.
Every unary/streaming frame carries the sibling path. Before storing a chunk,
the aggregator matches its root, update root and dimensions to the exact
finalized FlPow commitment; once every ordered chunk is present it also matches
the whole-payload hash. Per-chunk V3 signatures retain payload-protocol-5 transport
acknowledgements. Protocol 6 produces slashable evidence only after the full
hash and durable sketch opening are verified, using the V3 completion sentinel
and full payload hash; see ADR 0036 for the byte layout and ADR 0038 for current
evidence semantics.

### Byte-level specification (locked; golden vectors:
`fl/tests/vectors/v21_golden.json`, Rust twin in
`chain/pallets/aggregation/src/tests.rs::v21_golden_vectors_match_python`)

All hashes SHA-256 except the RoundContext hash (Substrate `blake2_256`).

- **Coordinate leaf payload** (one leaf per coordinate of the FULL update
  vector, `i = 0..vector_len-1`):
  `i (u64 BE, 8B) ‖ value_i (i128 two's-complement BE, 16B) ‖
   salt_len (u32 BE, 4B) ‖ salt_i`
- **Merkle tree**: leaf = `H(0x00 ‖ payload_len (u64 BE, 8B) ‖ payload)`,
  node = `H(0x01 ‖ left ‖ right)`, odd nodes pair with themselves; the empty
  root is `H("flchain-v2-empty-merkle")`. `update_root` is the root over all
  `vector_len` coordinate leaves. Paths verify bottom-up by leaf-index
  parity.
- **RoundContext hash** (unchanged from spec 11):
  `blake2_256("FLCHAIN-ROUND-CTX-V1" ‖ SCALE(ctx))`.
- **Opening seed**:
  `H("flchain-v2.1-opening-seed" ‖ round_seed(32) ‖ ctx_hash(32))` with
  `ctx_hash = RoundContext::hash` at `shard_id = 0` for the round's current
  attempt. The round seed is the on-chain `finalize_seed` output — workers
  cannot choose or predict the opened coordinates before their commitments
  are on chain.
- **Signed coordinates** (identical to the V2.0 off-chain derivation):
  `d_k = H("flchain-v2-sketch-coordinate" ‖ seed ‖ k (u64 BE))`,
  `index = u64BE(d_k[0..8]) mod vector_len` (duplicates skipped),
  `sign = +1` iff `d_k[8] & 1 == 0`, until `min(sketch_dim, vector_len)`
  distinct indices are chosen (on-chain the rejection loop is bounded by
  `64·target + 64` iterations).
- **Sketch domain**: contributions and sums live in Z_2^128, represented as
  two's-complement `i128` with explicit wrapping add/neg. A worker's
  contribution is `sign_k · value_k` in derivation order.
- **Aggregate sketch hash** (unchanged domain from V2.0):
  `H("flchain-v2-aggregate-sketch-v1" ‖ sum_k (i128 BE, 16B) …)`.

### On-chain flow (aggregation pallet, spec 12)

1. `SeedFinalized`: each worker with a verified V2.1 commitment calls
   `submit_openings(task, openings)`. The chain derives the coordinate list
   itself; entry `k` opens derived coordinate `k` as
   `{value, salt, siblings}`. Checks: Merkle path against the commitment's
   `update_root` (the leaf embeds the derived index, so an opening of any
   other coordinate fails; the path must be canonical for the tree over
   exactly `vector_len` leaves — `index < vector_len`, exactly
   `ceil(log2(vector_len))` siblings, and a self-paired odd node's sibling
   equal to itself — so a worker-built tree cannot hide alternative leaves
   for one index at different depths), `|value| <= sketch_config.max_l2_norm_quantized`
   (quantization range), one opening set per account per attempt,
   vector-length uniformity across the attempt.
2. `close_openings(task, dropped)` (leader): every epoch commitment must
   have a verified opening or be listed as dropped; openers cannot be
   dropped (no censorship); participant set frozen; round →
   `OpeningsVerified` (the reserved phase).
3. `propose_aggregate` (leader, from `OpeningsVerified`): the chain sums the
   frozen participants' contributions (wrapping i128) and hashes them; a
   mismatch with the proposed `aggregate_sketch_hash` archives the attempt
   as `Challenged` (objective evidence, leader rotates); a match reports
   `Verified` sketch status per participant to the rewards pallet, replacing
   `record_epoch_sketch_status` for V2.1 rounds.

Limitation (M3): one opening set per ACCOUNT per round; an account holding
several shard commitments binds only its first listed commitment (per-shard
round instantiation is M6).

### Sketch parameter admission (task creation, spec 12)

Let `d = min(sketch_dim, vector_len)` be the number of uniformly derived
opened coordinates. An adversary whose committed vector differs from the
aggregated payload in a fraction `f` of coordinates escapes the opening
audit with probability at most

```text
P_miss(f) <= (1 - f)^d
```

(conservative independent-sampling bound; the on-chain aggregate-sum
equality additionally catches ANY net deviation at the opened coordinates
deterministically). Chosen thresholds, enforced by task-registry at
creation (`InvalidSketchConfig`):

- `MIN_V2_SKETCH_DIM = 64 <= sketch_dim <= MAX_V2_SKETCH_DIM = 256`
  (`d = 64` gives `P_miss <= 0.9^64 ≈ 1.2e-3` at `f = 10%`; 256 caps the
  per-opening extrinsic size — must stay `<=` the aggregation pallet's
  `MaxOpenedCoords`),
- `sketch_dim <= opened_coords_per_round <= MAX_V2_OPENED_COORDS = 4096`
  (the declared opening budget must cover the sketch audit).

## Security Semantics

V2 uses precise claims:

- `R_range` proves the committed norm is within the configured integer range.
- `R_mod` proves the committed norm is consistent with the CRT/lift residue.
- `update_root` and sketch openings probabilistically bind the vector payload to
  the worker's committed update.
- Secure aggregation hides individual vectors from the aggregator and peers.
- Probabilistic audits and slashing address free-riding, poisoned updates, and
  false DP attestations.

The semi-honest assumption applies only to privacy of the aggregation service.
It does not make malicious worker input checks unnecessary.

## Cryptographic Setup

Near term, V2 keeps RSA groups of unknown order because the current privacy
crate already implements integer commitments and Sigma-protocol proofs over
that abstraction.

Production requirements:

- RSA modulus is at least 2048 bits.
- `AllowInsecureDemoParams = false`.
- A distributed-RSA setup transcript validates with
  `scripts/verify_rsa_ceremony.py`, and its `params_id` is stored before tasks
  accept V2 commitments.
- `randomness_bound_l` must be large enough to provide lifting randomness; if it
  collapses to `1`, production parameter admission fails.

Long term, the group abstraction should migrate to class groups of imaginary
quadratic fields. The public API should keep a `params_id` indirection so V2
tasks do not depend on RSA-specific identifiers forever.

## Phase 4 Operations

Phase 4 handoff is documented in `docs/PHASE4_OPERATIONS.md` and includes:

- `scripts/phase4_chaos.py` for dropout, delayed unmasking, and tamper rejection.
- `scripts/long_run_convergence.py` for deterministic long-run convergence gates.
- Grafana panels backed by `scripts/monitor.py` report metrics.

## Data Interfaces

`GradientCommitment` remains the on-chain commitment envelope, with V2 fields:

- `verification_profile`
- `update_root`
- `masked_payload_hash`
- `sketch_config`
- `params_id`

Workers also submit `GradientChunk` records to the aggregator:

- `task_id`, `epoch`, `worker_id`, `shard_index`, `chunk_index`
- `masked_chunk`
- `payload_hash`
- `commitment_ref`

Sketch openings contain:

- vector length used to derive delayed-randomness coordinates
- selected coordinate index
- signed quantized value
- chunk index for payload transport
- Merkle proof
- coordinate salt

## Reward And Slashing

Rewards are paid only to workers in `Verified + SketchConsistent + AuditClear`
state. Contribution scoring can continue to use Shapley-style approximation, but
its input must be an external contribution score derived from:

- validation loss delta,
- accepted sample count,
- sketch consistency,
- audit pass rate,
- reputation.

Slashing must target stake, not only reward balance. At minimum, V2 adds
slashable reasons for `SketchMismatch`, `PayloadInconsistency`, and
`MissingSketchOpening`.

## Rollout

1. Keep V1 available for demo/local tasks only.
2. Add V2 protobuf and runtime metadata without changing V1 behavior.
3. Implement vector chunk transport and aggregate checkpoint hashing.
4. Enforce delayed sketch openings before rewards.
5. Move production task creation to V2 only.

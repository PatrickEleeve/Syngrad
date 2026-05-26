# FLChain V2 Design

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
- `max_l2_norm`: clipping bound used by DP-SGD and norm proofs.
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
2. Workers train locally with DP-SGD, quantize their gradient shard, and compute:
   - `update_root`: Merkle root of salted quantized coordinate leaves.
   - `masked_payload_hash`: hash of the encrypted or DH-masked vector payload.
   - `norm_commitment`: integer commitment to the quantized L2 norm.
3. Workers submit the metadata and norm NIZKs on-chain before the sketch seed is
   available.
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

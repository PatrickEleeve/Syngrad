# ADR 0094: Worker-signed commitment batches

Status: proposed (runtime spec 57, FL protocol 14)

## Context

ADR 0092 prices storage and ADR 0093 indexes the verifier pool. Submission
alone costs about 6.325 ms. The ordinary class also pays for votes and
finalizing provisional verdicts. Queue draining runs under a separate hook
budget. See the conditional cost comparison below.

Most of the submission cost does not depend on the commitment. Every
`submit_commitment` reads the task, its assignments, its flags, the parent
hash, the verified-commitment list and the epoch range, and rewrites the
list and the range. It also verifies one sr25519 VRF proof (charged at
0.35 ms before the x3 margin).

## Decision

* New call `FlPow.submit_commitment_batch(task_id, epoch, leaves)`
  (call index 21). `leaves` holds 1 to `MaxBatchLeaves` (32 in the runtime)
  `SignedLeafData { commitment, signature }`.
* The sender (the leader) must be a worker assigned to the task. It cannot
  change a leaf: each leaf carries its own worker's signature over
  `batch_leaf_message`, the blake2_256 digest of
  one SCALE tuple `(domain: &[u8], protocol: u32, genesis: &[u8], commitment)`.
  Domain is ASCII `FLCHAIN-BATCH-LEAF-V1`, protocol 14 little-endian.
  Both slices have compact byte lengths. No outer length is accepted.
  Verify the digest directly against the named account. Accept only the
  benchmarked `MultiSignature::Sr25519` variant. Other schemes need weights
  and a protocol review. The single VRF format remains unchanged.
* Each leaf must name the batch's task and epoch, and must leave
  `submitted_at` at 0 and `vrf_output` at its default (the chain sets the
  first and the second is not used on this path).
* Every leaf goes through the same admission as a single submission: the
  same dedup key, assignment and cohort, capabilities, bond, DP policy and
  budget, dataset, transcript and payload checks, the same per-commitment
  collateral reserve from the leaf's worker, the same queued audit
  selection and the same reward observer. `submit_commitment` and
  `submit_commitment_batch` now share these helpers
  (`ensure_not_submitted`, `submission_scope`, `admit_commitment`,
  `store_verified_commitments`, `record_commitment`), and the manifest
  check requires both paths to call them.
* The leaf digest takes the place of the VRF pre-output in the leaf's
  delayed audit selection. The leaf joins the existing selection queue as an
  ordinary entry, so the queue, its drain and its integrity budget are
  unchanged.
* The call is `#[transactional]`. Each leaf is recorded before the next is
  checked, so a key repeated inside a batch, or already stored by either
  path, fails the whole batch.
* The task-level reads and writes happen once per batch: the verified list
  and the V2 shard index are rewritten once.

## Security argument

* **Framing.** A leaf counts only if its worker signed exactly that
  commitment on this chain. The domain tag separates it from every other
  signed message; the genesis hash stops replay on another chain; every
  field of the commitment is under the signature.
* **Replay on this chain.** The signed commitment names its task and epoch,
  and the dedup key is the same as on the single path, so a leaf can be
  stored once. A second posting of the same leaf, by any leader, fails.
* **Leader power.** A leader can choose which signed leaves to include and
  when, but cannot alter one. A worker it leaves out submits alone with
  `submit_commitment`. A leader can grief only by not posting, which a
  worker answers the same way.
* **Audit selection.** The selection mixes the leaf digest with entropy
  pinned `AuditEntropyDelayBlocks` (5 blocks) after inclusion. The digest is
  fixed before that entropy exists, exactly as the VRF pre-output is on the
  single path, so varying the commitment's bytes does not let a worker or a
  leader steer which leaves are audited. Each leaf keeps its own entry, so
  two leaves never share one draw.
* **Money.** Collateral, the DP charge and the reward observer stay per
  commitment and are charged to the leaf's worker; the leader pays only the
  transaction fee.

## Proof and tests

`formal/lean/FlchainFormal/BatchRoot.lean` proves, in core Lean with no
`sorry`: accepted leaves are signed by the worker they name
(`accepted_signed`, `unsigned_rejected`); one failing leaf leaves the state
unchanged (`batch_fails_if_any_leaf_fails`, `commit_unchanged_on_failure`,
`batch_ok_all_pass`); no key is stored twice under any interleaving of
single and batch submissions (`accept_nodup`), a batch with a stored or a
repeated key is rejected whole (`batch_stored_rejected`,
`batch_dup_rejected`), and an omitted worker can still submit alone
(`omitted_can_submit`); distinct leaves get distinct draw inputs when the
digest is injective (`draw_inputs_distinct`) and a batch queues at most one
audit per leaf (`selected_le`); and the per-block figures below follow from
the measured inputs. It also proves the invariant of a standing bond
(`bond_invariant`, `bond_covers`), which is a follow-up and not in spec 57.

Unforgeable signatures, a collision-resistant hash and the delayed entropy
are assumptions. The fl-pow tests check the Rust against the model:
`a_signed_batch_lands_every_leaf_like_a_single_submission`,
`a_batch_leaf_must_carry_its_own_workers_signature_over_the_exact_commitment`,
`a_batch_is_all_or_nothing_and_dedups_within_and_across_paths`,
`a_batch_rejects_malformed_leaves_and_outside_leaders`,
`batched_leaves_resolve_one_by_one_through_the_audit_queue`,
`a_batch_leaf_needs_a_registered_worker_record` and
`batch_leaf_digest_is_bound_to_genesis_and_every_field`.

## Measurements

`frame-omni-bencher` on the runtime WASM, `submit_commitment_batch` for
1 to 32 leaves (32 steps, 20 repeats), every leaf a real sr25519 signature,
reward escrow funded, DP budget charged, transcript and payload roots
required, `VerifiedCommitments` prefilled to its bound:

| | Compute | Reads | Writes | Proof |
|---|---|---:|---:|---|
| Measured | 206-233 us + 221-239 us per leaf | 29 + 15 b | 16 + 15 b | 19.9 KB + 406 B per leaf |
| Charged | 3 x (250 us + 245 us per leaf) | 29 + 15 b | 17 + 15 b | 32 KiB + 2 KiB per leaf |

The table records the original sr25519 benchmark. Re-run the versioned
call on release hardware before treating it as a final measurement.
At these prices, submission costs 2.610 + 3.175/b ms per leaf with b leaves,
or 3.245 ms for five and 2.709 ms for 32. A five-person shard alone cannot
supply a full batch. Collect across shards within one task and epoch.

Assume 25% audits, all determinate and uncontested. Add 2.730 ms of voting
and 5.325 ms of terminal cleanup per commitment (ADR 0092). At 750 ms of
normal calls per block, 14.380 ms single and 10.764 ms batched imply about
52.2 and 69.7 commitments per block (1.34×). For 24,975 commitments that is
about 24 and 18 minutes of ordinary work at three seconds per block.
Initialization, packing, other calls and traffic impose further constraints.
The 805-block minimum to uncontested finality overlaps other submissions.
Earlier 133/block and 9.4 minute estimates omitted cleanup and used the
whole block. The scratch 2.2× path also omitted per-leaf accounting.

## Consequences

* New call 21, errors `EmptyCommitmentBatch`, `InvalidLeafSignature`,
  `BatchLeafMismatch`, `BatchLeaderNotAssigned`, event
  `CommitmentBatchSubmitted` and constant `MaxBatchLeaves`. No new storage.
* A new signing domain requires FL 14 under repository invariant 9. Upgrade
  clients together even when only using singles. Drain live rounds, open
  challenges and old intents or reset the testnet. Never reuse a cached
  signature across protocol changes. See COMPAT for the receipt boundary.
* The worker uses its existing journal before any relay. The optional
  `SubstrateRPCClient(batch_relay=...)` callback receives a signed leaf,
  returns an inclusion reference or None and must bound its own transport
  time. A leader calls `submit_commitment_batch(leaves)`. Workers require
  matching finalized business bytes before upload. A lost response or
  omission triggers reconciliation, then only that worker can use the
  existing single VRF path. Retry the same update and privacy spend.
* Delayed selection uses the signed leaf digest. A subsequent anomaly audit
  uses the stored zero pre-output plus account, task, epoch, shard, request
  block and fresh delayed entropy. The first selection is never replayed.

## Follow-ups

* Deploy a bounded authenticated relay transport and test cross-host
  collection, restart, reorg, rejection and races on the dev chain.
* Measure terminal cleanup and price safe refunds before optimizing queues
  or aggregating votes. A standing bond needs independent liability tests.

## Alternatives rejected

* **One Merkle root per batch, leaves revealed on audit.** Cheaper to store
  but every leaf still needs its own dedup key, collateral and reward
  record, and the reward observer needs each commitment on chain.
* **Leader-signed batches without worker signatures.** A leader could post
  commitments in a worker's name and lock that worker's collateral.

# Aggregator Decentralization — Design Document (M2 → M3)

> **Spec 44 / FL protocol 9 (ADR 0055):** VSS was removed from the production
> profile. References below to VSS commitments, NIZKs, CRT-prime shard binding,
> RSA setup or `rsa_params_id` describe spec 43 and earlier. `params_id` is now
> an opaque task tag, and CRT primes only fix the shard count.

Status (spec_version 13, M4): **Phases A, B and C implemented**; Phase D
(shard committees) remains open for M6.

> This section records the original M4 design boundary. At the current
> protocol-6/spec-38 boundary (transport introduced at spec 37), an individual
> chunk signature is only a transport acknowledgement. Slashable omission
> evidence is the V3 completion
> receipt returned after the full ordered payload matches its finalized
> commitment and the worker opening is durable; the chain also joins the exact
> current-attempt `RoundOpening`. See ADR 0038 and `docs/COMPAT.md`.

* **Phase A** (spec 9–11): round anchoring via the aggregation pallet's
  round state machine (`propose_aggregate` supersedes `record_round`),
  bonded aggregators, deterministic per-round leader election with
  permissionless timeout rotation (`crank_round` attempt bumps).
* **Phase B** (spec 13): committee attestation is live —
  `Aggregation::attest_round(proposal_hash, approve)` with the active DPoS
  delegate set as the verifier committee, ceil(2c/3) quorum, votes bound to
  the canonical proposal binding hash. The per-validator verifier sidecar
  (`fl/flchain_fl/verifier.py` + `scripts/verifier_loop.py`, compose
  profile `verifier`) recomputes the aggregate sketch from the on-chain
  `RoundOpenings`/`RoundParticipants` and votes. `finalize_unattested` is
  now a genesis-gated LEGACY dev bridge; production chain specs set
  `aggregation.allow_unattested_finalize = false`.
* **Phase C** (spec 13): the slashing table below is wired
  (`AGGREGATOR_RESERVE_ID` named reserve, runtime constants
  `*SlashBps` = 3000/3000/2000/200; 30%-tier slashes evict from
  `AggregatorList`); signed submission receipts (§3.5) are issued over
  gRPC and are on-chain `SelectiveOmission` challenge evidence
  (`submit_round_challenge`); on-chain endpoint discovery is live
  (`bond_aggregator(endpoint)` / `set_aggregator_endpoint` /
  `AggregatorEndpoints`, worker opt-in `FLCHAIN_ENDPOINT_FROM_CHAIN=1`
  with `AGGREGATOR_URL` fallback). Still open: stake×reputation weighting
  of the leader election (M5 scoring) and libp2p rendezvous (§5.3).

Related: sketch statuses (`record_epoch_sketch_status`) are deprecated for
V2.1 rounds — the chain writes `Verified` itself after the on-chain sketch
recomputation (spec 12).

## 1. Problem

Everything below the chain in FLChain's stack is decentralized or verified —
VSS commitments, NIZK proofs, sketch audits, probabilistic re-execution,
slashing. The aggregator is neither. Today it is **one process, chosen by
deployment, with no bond, no election, and no on-chain accountability**.

It is the single component whose failure or corruption the protocol cannot
currently detect or punish, and it is simultaneously the network-axis
scalability bottleneck (O(n·d) in one process — see docs/SCALING.md).
This document specifies how it becomes elected, accountable, rotatable, and
eventually sharded — while changing the worker protocol as little as
possible.

## 2. What the aggregator can and cannot do today

Capabilities of a malicious or faulty aggregator under the current design:

| Attack | Possible today? | Existing mitigation |
|---|---|---|
| Read an individual worker's update | **No** | pairwise masking: it only ever sees masked vectors and the unmasked *sum* |
| Publish a wrong aggregate | Partially | the sketch audit binds the aggregate to the workers' on-chain `update_root`s — but only *clients of the aggregator* check it; the chain never sees the transcript |
| Selectively drop (censor) a worker | **Yes, silently** | none — a worker cannot prove its submission was received |
| Withhold the round entirely (DoS) | **Yes** | none — no rotation, no timeout, deployment must intervene |
| Lie about who participated | **Yes** | `participant_set_hash` exists but is never anchored on-chain |
| Grind the sketch seed | **Yes in principle** | seed is `os.urandom` on the aggregator; workers cannot verify its provenance |

Two properties are already strong and must be preserved: **privacy**
(masking means committee members never see more than today's aggregator
does) and **aggregate integrity relative to commitments** (the sketch audit
mechanism itself — it just needs more verifiers and an on-chain anchor).

## 3. Design overview

Four cumulative phases. Each phase is independently shippable and
independently valuable; each strictly reduces the trust in section 2's
table.

```
Phase A  Anchor      aggregator publishes round transcript hash on-chain
Phase B  Attest      elected verifier set re-checks and attests the round
Phase C  Rotate      leader election + timeout rotation + slashing
Phase D  Shard       one committee per model shard (M3 scale-out)
```

### 3.1 Phase A — on-chain round anchoring (M2)

The Python aggregator already computes everything needed:
`aggregation_transcript_hash` (chunk payload hashes, commitment refs,
opening bytes, aggregate sketch, checkpoint CID) and
`participant_set_hash`. Neither ever reaches the chain.

New storage + extrinsic in a new `aggregation` pallet (or fl-pow extension):

```rust
pub struct RoundRecord<AccountId, BlockNumber> {
    pub aggregator: AccountId,          // bonded aggregator identity
    pub task_id: TaskId,
    pub epoch: u32,
    pub participant_set_hash: H256,
    pub transcript_hash: H256,
    pub aggregate_sketch_hash: H256,    // H(aggregate sketch values)
    pub checkpoint_cid: BoundedVec<u8, ConstU32<64>>,  // IPFS CID of global model
    pub submitted_at: BlockNumber,
}
// StorageMap: (task_id, epoch) -> RoundRecord
// Extrinsic: record_round(origin: bonded aggregator, ...)
```

Rules:

- Only an account holding an **aggregator bond** (new
  `NamedReservableCurrency` reason `flaggr`, same pattern as the worker
  bond) may call `record_round`.
- Exactly one record per `(task_id, epoch)`; conflicting resubmission is a
  slashable event.
- Workers, after a round, fetch the record and verify it matches what they
  observed (their own opening bytes are in the transcript preimage). A
  worker that finds itself **omitted** despite a chunk receipt (§3.5) can
  submit a censorship challenge.

What this buys immediately: the aggregate becomes a chain-visible claim by
a bonded identity, wrong-aggregate and participant-set lies become
*provable* after the fact, and the global model checkpoint (CID) gains a
canonical on-chain pointer — which also replaces the oversized
`GetGlobalModel` gRPC response with IPFS distribution.

### 3.2 Phase B — verifier attestation (M2 design, M3 default-on)

A small verifier set (initially: the DPoS delegates already elected; later:
a dedicated VRF-sampled set) re-derives the cheap half of the round:

1. fetch the `RoundRecord` and the round transcript data (served by the
   aggregator over the existing gRPC surface; transcripts are small —
   hashes, openings, sketch values, not the vectors);
2. recompute `transcript_hash`, recompute the expected aggregate sketch
   from the workers' **on-chain verified commitments** (the openings verify
   against `update_root`s the chain already has), and compare;
3. submit `attest_round(task_id, epoch, vote)`.

A round is **finalized** when ≥ t of c verifiers attest (t = ⌈2c/3⌉).
Rewards for the epoch (the settlement driver, M1-B) only settle rounds that
finalized. A failed attestation quorum marks the round disputed → the
aggregator's bond is at stake pending the challenge game in Phase C.

Verifier work is O(sketch_dim + n·log d) per round — independent of model
size, by design (docs/SCALING.md axis 1).

### 3.3 Phase C — election, rotation, slashing (M3)

- **Election**: aggregator candidates bond `MinAggregatorBond` and register.
  Each epoch, a VRF seed (same entropy pipeline as audit selection) picks
  the round leader among candidates, weighted by stake × reputation.
  Workers resolve "who do I submit to" from the chain, not from
  configuration — `AGGREGATOR_URL` becomes a per-epoch on-chain lookup of
  the leader's advertised endpoint.
- **Rotation on withholding**: if no `record_round` lands within
  `RoundTimeoutBlocks` of the round's last permissible submission block,
  leadership passes to the next VRF-ranked candidate; workers resubmit
  (the V2 round state is per-round and deterministic to re-derive:
  same masks, same commitments — resubmission is idempotent by
  construction). Repeated timeouts slash a small fraction and decay
  reputation.
- **Slashing conditions** (extends the existing `SlashReason` enum):

| Condition | Proof | Fraction |
|---|---|---|
| Wrong aggregate | failed attestation quorum + one verifier's counter-transcript | 30% |
| Conflicting `record_round` | two signed records for one (task, epoch) | 30% |
| Proven censorship | worker's signed chunk receipt (§3.5) vs omitting transcript | 20% |
| Round withheld (timeout) | absence, objective from block numbers | 2%/occurrence |

### 3.4 Phase D — per-shard committees (M3, the scale-out)

Phase C machinery, instantiated once per model shard: shard i's committee
(leader + verifiers) aggregates only shard i's coordinate range, with the
shard's own CRT prime binding shard-level VSS consistency (the reason the
VSS scheme was chosen — see CLAUDE.md A.5). Cross-shard assembly is
concatenation, anchored by one `RoundRecord` per shard plus a parent record
hashing the shard records. This multiplies aggregate throughput by the
shard count and is the network-axis unlock for 100+ workers
(docs/SCALING.md).

### 3.5 Supporting change: signed submission receipts

To make censorship provable (Phase A challenge, Phase C slashing), the
aggregator's `SubmitGradientChunk`/`SubmitSketchOpening` responses gain an
optional signature over `(worker_id, task_id, epoch, chunk_index,
payload_hash)` by the aggregator's bonded key. Workers persist receipts for
the retention window. A receipt for a chunk whose worker is absent from the
anchored `participant_set_hash` preimage is a censorship proof: submitted,
provably received, silently dropped.

That paragraph describes the historical M4 receipt. Protocol 6 does not accept
it as current slashing evidence: a partial uploader could otherwise obtain one
signature and frame an honest leader. Current `SelectiveOmissionV3` requires a
protocol-6 completion sentinel (`chunk_index=u32::MAX`), the committed full
`masked_payload_hash` and `payload_root`, plus the same worker's exact
current-attempt on-chain opening. Per-chunk receipts remain useful for upload
recovery only.

## 4. What does NOT change

- The worker's cryptographic protocol: masking, commitments, openings,
  dropout recovery (M1-C) are untouched in every phase. Committees see
  exactly what today's aggregator sees.
- The sketch-audit mechanism: it *is* the attestation content; Phase B just
  gives it more independent executors and an on-chain verdict.
- The settlement pipeline (M1-B): it gains one precondition
  (round finalized) and one new slash source.

## 5. Open questions (tracked, not blocking)

1. **Transcript data availability**: Phase B assumes the aggregator serves
   transcript data when asked; a withholding aggregator times out (Phase C)
   rather than being proven wrong. Erasure-coding transcripts to the
   verifier set pre-attestation is the stronger design — evaluate cost at
   M3.
2. **Verifier collusion**: t-of-c attestation with the DPoS delegate set
   inherits DPoS trust. Acceptable for testnet; mainnet wants the
   VRF-sampled rotating verifier set.
3. **Leader endpoint discovery**: on-chain endpoint strings are simple but
   leak topology; a rendezvous over libp2p is cleaner and can reuse the
   node's existing p2p identity. Decide during Phase C implementation.

## 6. Milestone mapping

| Phase | Milestone | Depends on |
|---|---|---|
| A — anchor | M2 (next implementation item after this doc) | nothing new |
| B — attest | M3 entry | A |
| C — rotate/slash | M3 | A, B, receipts (§3.5) |
| D — shard committees | M3 exit criteria | C |

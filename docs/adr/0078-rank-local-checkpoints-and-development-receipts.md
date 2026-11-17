# ADR 0078: Rank-local checkpoints and development receipt integration

Status: implemented for CPU regression; FSDP v2 hardware NOT_RUN. Subsequent
real CPU development-chain settlement is recorded in [ADR0079](0079-finalized-general-model-settlement.md).
No paid machines were provisioned for these CPU changes.

## Invariants and scope

Keep the original 13M CUDA configuration, artifacts, policies and numerical
tolerances unchanged. Generic replay still uses RTOL=1e-5 and ATOL=1e-6; unknown
or failed infrastructure abstains. No new funded descriptor is registered.
The new adapter requires explicit `local-dev`, CPU single/DDP, exact operator
specification, receipt terms, attempt and fresh finalized authorization.

## Storage and recovery

`--checkpoint-version 2` opts into local training snapshot v2 (distinct from
existing checkpoint-v2 transport). The default remains full snapshot v1.
Every rank writes plain tensor/container `state-N.pt` and RNG/cursor `rank-N.pt`.
Model parameters, buffers and Adam moments/counters are included. With FSDP
`use_orig_params=True`, named parameters expose local shard views between
iterations; saving copies those views without entering FULL_STATE_DICT or
summoning full parameters. DDP stores replicas, not partitioned parameters.
No DCP metadata pickle or ShardedTensor objects are deserialized; loading uses
`torch.load(weights_only=True)`. This is not an untrusted execution sandbox.

A barrier precedes publication. Rank 0 hashes the exact file set, writes and
fsyncs the manifest, then atomically renames `.partial` to the committed step.
Manifest binds spec (initial model/data), runtime/source, world size and step;
rank state binds rank/layout/optimizer. Load rejects layout/rank/step/counter/
moment mismatch before model copies. Resume is same-topology only; no resharding
or cross-version source migration. Old source fingerprints are intentionally
not accepted by a changed runtime. Keep old artifacts and their original code.
A failed write leaves the previous commit intact; retries use fresh output dirs.

The initial model loader still materializes the complete initial model on each
rank. Total snapshot budgets remain 8 GiB for resume and 256 MiB for replay;
no capacity admission is implied and no budget was raised. Capacity planner
continues to describe the default full-state v1 path. FSDP shard v2 needs a new
hardware qualification; historical dual-3090 full-state results do not cover it.

## Verification and receipt binding

The verifier detects committed format and starts fresh replay in that format,
then compares every rank state and RNG file at the existing tolerance. Replay
never starts from candidate weights. CUDA/FSDP public verification still abstains.

`general_lm_settlement.publish_output` wraps only a complete v2 result in the
existing bounded CAS checkpoint transport. Its binding includes policy, all
receipt contract fields (except output/evidence computed later), and attempt.
The root binds all snapshot/rank/config hashes and lengths through the existing
transport index. Materialization checks children before exposing a complete
candidate; no partial root is completion evidence.

`GeneralModelReceiptAdapter` materializes the authorized root, checks exact
profile/runtime/file set/attempt/contract, runs CPU replay, and durably publishes
a report binding the root, contract, spec and verifier/adapter source. Only then
can the existing `ReceiptSignerJournal` sign the unchanged v1 receipt bytes.
The required trusted `authorize(receipt, attempt)` port must check current
finalized terms, attempt fence, cancel/expiry and accepted CAS publication; it
is called before and after replay under journal authorization. Caller-supplied
PASS flags and CUDA output cannot enable signing. The adapter is not installed
in the production dispatcher or workload registry.

Delivery uses the existing settlement port: reconcile the exact finalized
receipt ID before retransmission. The journal replays identical signed bytes
across restart and rejects another payload in the same reservation/generation.
A persisted intent can be delivered after a lost response without signing again;
this does not create a new payment entitlement. Retention obligations remain
owned by ordinary settlement cleanup; no early evidence deletion is added.

## Validation boundary

Tests cover GPT2/Llama v2 resume with optimizer/RNG/cursor, corrupt/missing/extra/
unpublished shards, runtime/budget/layout/rank mismatch, disk-write interruption,
49-as-50 forgery, Linux two-rank Gloo resume/replay, a nested two-rank FSDP
CPU/Gloo local-view recovery surrogate (not a CUDA profile), CAS materialization, real
sr25519 journal signing, stale-attempt rejection, conflicting charge, restart
and lost settlement response. The chain transport in the new receipt regression
is a test replacement; existing `ConfiguredOCIPort.deliver_receipt` runs, but
this is not finalized chain payment/claim evidence. Existing journal/settlement
regressions also run. See ADR0079 for the subsequent real finalized chain campaign.
New generic production dispatch, full live-chain fault matrix,
CUDA/FSDP v2 qualification and peak-memory measurement remain separate gates.

## Rejected alternatives and compatibility

Rejected: gathering a full FSDP checkpoint then merely splitting its bytes;
loading worker-controlled arbitrary DCP pickle; increasing tolerance/budgets;
a parallel payment ledger; silently enabling a generic GPU paid policy.
No runtime spec, FL protocol, receipt domain, SCALE layout or transport encoding
changes. Local snapshot format 2 is explicit; no chain migration is needed.

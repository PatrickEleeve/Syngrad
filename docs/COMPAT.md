# FLChain Interface & Compatibility Inventory

Baseline snapshot for the production-testnet program (M0). **Every PR that
changes an interface listed here must update this file in the same commit.**

- Runtime `spec_version`: **11** (`chain/runtime/src/lib.rs`; 10 = M1
  consensus stack, 11 = M2 aggregation-round state machine)
- Runtime `transaction_version`: **1**
- FL application protocol: `FL_PROTOCOL_VERSION = 1` (`chain/runtime/src/lib.rs`);
  protobuf envelopes carry `protocol_version` (0 = legacy pre-versioning).
- Proto package: `flchain.v1` (`proto/*.proto`; Python stubs checked in at
  `fl/flchain_fl/proto/`, regenerate with grpcio-tools 1.78 / protobuf 6.31.1
  and rewrite imports to relative form).
- Python client minimum supported runtime:
  `SubstrateRPCClient.MIN_SUPPORTED_SPEC_VERSION = 11`
  (`fl/flchain_fl/chain_client.py`; override `CHAIN_MIN_SPEC_VERSION`). The
  client only speaks the spec-11 Aggregation round flow (the TaskRegistry
  round-anchoring calls no longer exist).

## Pallet extrinsics (call indices are consensus-relevant)

### TaskRegistry (index 5 in construct_runtime)
| idx | call | origin |
|---|---|---|
| 0 | `register_worker(gpu, bw, reliability, shards)` | signed (reserves `MinWorkerBond` under `WORKER_RESERVE_ID = b"flworker"`) |
| 1 | `set_worker_active(active)` | signed |
| 2 | `create_task(params, reward_budget)` | signed (reserves budget under `TASK_RESERVE_ID = b"fltaskrw"`, min `MinTaskRewardBudget`) |
| 3 | `assign_task(task_id)` | task creator or Root |
| 4 | `complete_task(task_id)` | task creator or Root |
| 5 | `auto_assign_epoch_tasks(epoch, max_tasks)` | any signed / Root (bounded crank) |
| 6 | `deregister_worker()` | signed (no unbonding delay yet — M1 adds one for validators; worker delay is future work) |
| 7 | `bond_aggregator()` | signed (reserves `MinAggregatorBond` under `AGGREGATOR_RESERVE_ID = b"flaggreg"`, joins ordered `AggregatorList`) |
| 8–9 | **removed in spec 11** (`record_round`, `rotate_aggregator` → Aggregation pallet; indices retired, not reused) |

### Aggregation (appended in construct_runtime, spec 11 — M2 round state machine)
Rounds exist only for `V2Sketch` tasks while `Assigned`; V1 tasks keep the
fl-pow `advance_task_epoch` path. Leader = hash of (task, round) over
`AggregatorList`, rotated by the attempt counter.
| idx | call | origin |
|---|---|---|
| 0 | `crank_round(task)` | any signed (opens Round 1 / times out stalled attempts after `PhaseTimeoutBlocks` = 40, rotating the leader via a new attempt, max 4/round / opens the next round after the per-task interval, default 10 blocks) |
| 1 | `close_commits(task)` | round leader (`Open → CommitClosed`) |
| 2 | `finalize_seed(task)` | round leader (`CommitClosed → SeedFinalized`; seed from recent block hashes — TODO finality-gated source) |
| 3 | `propose_aggregate(task, participant_root, transcript_root, aggregate_sketch_hash, checkpoint_cid, da_manifest_hash)` | round leader (`SeedFinalized → Attesting`; `OpeningsVerified`/`AggregateProposed` reserved for M3/M4) |
| 4 | `finalize_unattested(task)` | any signed, ONLY if genesis `allow_unattested_finalize` (dev chains; TEMPORARY until Phase 4 attestation). `Attesting → Finalized`: sets `CanonicalCheckpoint` (sole writer) and advances the task training epoch |
| 5 | `settle_round(task, round)` | any signed (`Finalized → Settled` bookkeeping) |
| 6 | `prune_round(task, round)` | Root, or any signed once `round + RetentionRounds(2) <= current round`; only `Settled`/`Closed`, never the current round |
| 7 | `set_round_interval(task, blocks)` | task creator or Root |

Key storage: `Rounds` (live state: round_id, attempt, phase, leader,
phase_deadline, seed, proposal), `AttemptHistory` (bounded, append-only
failed attempts), `RoundOutcomes` (terminal record per round; carries
`task_epoch: Option<u32>` — the training epoch the round aggregated, `None`
for `Closed` rounds), `CanonicalCheckpoint` (round_id, cid — updated only on
`Finalized`), `FinalizedEpochRounds` (`(task, task_epoch) -> round_id`,
written only on `Finalized`, removed by `prune_round`; backs the rewards
settlement gate via `Pallet::is_epoch_round_finalized`), `RoundInterval`,
`AllowUnattested` (genesis flag).

**Epoch ↔ round mapping**: aggregation is the V2 epoch driver — finalizing a
round advances `task.epoch` from E to E+1. "The round for epoch E" is the
round whose finalize observed `task.epoch == E` (i.e. advanced the task INTO
E+1), recorded at finalize time in `FinalizedEpochRounds(task, E)`.

**`RoundContext`** (exported from `flchain-aggregation`): canonical domain
`(protocol_version, genesis_hash, task_id, round_id, attempt, shard_id,
model_hash, params_id, verification_profile)`; binding hash =
`blake2_256("FLCHAIN-ROUND-CTX-V1" ‖ SCALE(ctx))` (domain bytes raw, no
length prefix; `verification_profile` = SCALE variant index). Python
reimplementations must match byte-for-byte.

### FlPow (index 6)
| idx | call | origin |
|---|---|---|
| 0 | `set_public_params(task, params)` | Root (M7 binds params to ceremony transcript) |
| 1 | `update_worker_record(worker, avg, std)` | Root (statistical baseline bootstrap) |
| 2 | `submit_commitment(commitment)` | signed worker (feeds Rewards via `FlPowObserver`) |
| 3 | `register_vrf_key(key)` | signed |
| 4 | `vote_audit(task, worker, epoch, shard, passed, score_bps)` | audit-committee member (active DPoS delegates); resolves at ceil(2c/3) |
| 5 | `prune_verified_commitments(task, before_epoch)` | Root, or any signed after `PruneRetentionEpochs` |
| 6 | `advance_task_epoch(task)` | any signed (gated on current-epoch verified commitment) |
| 7 | `prune_audit_results(task, before_epoch)` | Root, or any signed after retention |

### Rewards (index 7)
| idx | call | origin |
|---|---|---|
| 0 | `fund_account(who, amount)` | Root (testnet faucet tooling) |
| 3 | `slash_account(who, reason, epoch)` | Root (governance emergency) |
| 7 | `settle_epoch_rewards_batch(epoch, max_recipients)` | any signed / Root |
| 9 | `record_epoch_sketch_status(epoch, worker, status)` | bonded aggregator |
| — | indices 1, 2, 4, 5, 6, 8 removed in spec 9 (Root reward/contribution injection paths) |

Round-finalized settlement gate (spec 11 follow-up, no extrinsic change):
V2 (sketch-profile) contributions for epoch E settle only if every
contributing task's aggregation round for E is `Finalized`/`Settled`
(`Config::RoundFinalized: RoundFinalizedProvider`, wired in the runtime to
`Aggregation::is_epoch_round_finalized`; see the epoch↔round mapping in the
Aggregation section). An unfinalized round is treated exactly like a missing
sketch verification (`SlashReason::MissingSketchOpening`). Storage change:
`EpochRequiresSketch: bool` was replaced by `EpochSketchTasks:
BoundedVec<TaskId, 16>` per (epoch, worker). V1 tasks are unaffected. Devnet
consequence: the operator/aggregator MUST drive rounds to `Finalized` before
settling V2 epochs, or the workers' contributions slash instead of paying.

### Dpos (index 4)
`register_candidate` (Root today; M1 moves to signed+session-keys), `unregister_candidate`,
`delegate`, `undelegate`, `run_election` (Root). M1 replaces the block-counter
election with `pallet_session::SessionManager`.

## Cross-pallet traits (runtime wiring)
- `flchain_dpos::EpochObserver` — `(TaskRegistry, Rewards, FlPow)`; epoch = 200-block counter today, session index after M1 (same u32 semantics).
- `flchain_fl_pow::FlPowObserver` — wired to `Rewards` (contribution + audit-failure derivation).
- `flchain_fl_pow::AuditCommitteeProvider` — wired to `DposAuditCommittee` (active delegates).
- `flchain_rewards::RoundFinalizedProvider` — defined in flchain-rewards, wired in the runtime (`AggregationRoundFinalized`) to `flchain_aggregation::Pallet::is_epoch_round_finalized`; neither pallet crate depends on the other.
- `flchain_task_registry::Pallet::draw_task_reward(task, amount)` — called by Rewards to burn escrow into `EpochRewardPool`.
- `flchain_task_registry::Pallet::selected_aggregator` — **removed in spec 11**; use `flchain_aggregation::Pallet::round_leader(task, round, attempt)` / the `Rounds` storage (leader snapshot).
- `flchain-aggregation` `Config` supertraits `flchain_task_registry::Config` (reads `AggregatorBonds`/`AggregatorList`/`Tasks`, reuses `MaxCheckpointCidLen`); bond custody stays in task-registry because Rewards also gates on `AggregatorBonds`. On `Finalized` it calls `advance_task_epoch_unchecked` (V2 epoch driver).
- `flchain_task_registry::Config::RoundLeaderTimeoutBlocks` — deprecated no-op since spec 11 (kept for source compatibility).

## Runtime APIs (hand-rolled until M1)
`sp_session::SessionKeys`, `sp_consensus_aura::AuraApi` (reads
`Dpos::active_delegates()`, account-bytes==key-bytes mapping),
`sp_consensus_grandpa::GrandpaApi` (static set, `set_id = 0`, equivocation
stubs return `None`). **All three are replaced by standard pallets in M1
(spec 10) — any client depending on the fallback behaviours must migrate.**

## Python RPC client surface (fl/flchain_fl/chain_client.py)
Signed: `create_task(reward_budget=…)`, `assign_task` (via auto-assign crank),
`register_worker`, `submit_commitment`, `register_vrf_key`,
`advance_task_epoch`, `bond_aggregator`,
`resolve_audit(committee_uris=…)` (casts `vote_audit` votes),
`settle_epoch_rewards_batch`, `prune_verified_commitments`,
`prune_audit_results`. Root/sudo: `set_public_params`, `update_worker_record`,
`fund_account`-class tooling. Removed in spec 9: `record_epoch_contribution`,
`record_epoch_audit_failure`.

Aggregation round flow (spec 11 migration DONE): `crank_round(task_id)`,
`close_commits(task_id)`, `finalize_seed(task_id)`,
`propose_aggregate(task_id, *, participant_root, transcript_root,
aggregate_sketch_hash, checkpoint_cid=b"", da_manifest_hash=b"\x00"*32)`,
`finalize_unattested(task_id)`, `settle_round(task_id, round_id)`,
`set_round_interval(task_id, interval_blocks)`; read helpers
`get_round(task_id)` (Aggregation.Rounds → dict incl. normalized `phase`
string, `round_id`, `attempt`, `leader`, `seed`, `proposal`) and
`get_canonical_checkpoint(task_id)` (`{"round_id", "checkpoint_cid"}`).
`record_round` / `rotate_aggregator` / `get_round_record` were REMOVED (no
back-compat wrappers; callers — `scripts/run_experiment.py`,
`scripts/auditor_settle_loop.py`, `fl/tests/test_round_anchor.py` — were
migrated). `InMemoryChainClient` mirrors the same round surface. The
operator loop (`auditor_settle_loop.py`) cranks the round machine each pass
for V2 tasks and keeps `advance_task_epoch` for V1 tasks only.

## Known toolchain constraints
- `rust-toolchain.toml` pin: see file (updated by Phase 0 after ICE fix
  validation). rustc 1.93.0 ICEs on the runtime WASM build
  (check_mod_deathness); pallet tests run with `SKIP_WASM_BUILD=1`.
- Python stubs: protobuf gencode 6.31.1; runtime protobuf must be ≥ gencode.

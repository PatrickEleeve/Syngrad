# General compute control plane

This package is separate from legacy FL execution and rewards. PostgreSQL is
the durable backend. All writes currently serialize with one transaction-scoped
advisory lock; this implements correctness, not a throughput claim. SQLite is a
local reference backend. Install `psycopg>=3` to use PostgreSQL.

Compose a scheduler with `PostgreSQLControlPlane`,
`compute_chain.FinalizedAuthorizationReader`, `FinalizedAdmissionCache`, and
`DurableInventory`. The binding reader must return immutable, authenticated
`AuthorizationBinding` records adopted from signed quote/job contracts. The
chain reader validates contract bindings and finalized provider identity; an
RPC submission result never grants execution rights.

1. Submit the immutable JobSpec and acquire a coordinator epoch.
2. Register authenticated inventory and configured service capacity. Each
   `ServiceCapacity` binds a verifier/arbitrator identity to a slot limit,
   minimum collateral, evidence commitment, and validity cutoff. An evidence
   hash is a commitment to operator-reviewed evidence, not an independent
   hardware or performance proof.
3. Once the reservation is actually funded and accepted on chain, call
   `FinalizedAdmissionCache.refresh(reservation_id)` outside scheduling DB
   transactions. It reads one finalized snapshot and checks registration,
   contract funding, actual provider/service liability coverage and on-chain
   service roles. It atomically reserves verifier/arbitrator service slots.
   The current integration deliberately requires finalized `Reserved` state;
   speculative local placement before chain acceptance is not implemented by
   this adapter.
4. `DurableInventory(control, admission_reader=cache)` enables resource checks.
   Reserve the whole gang using its stable chain reservation ID, then authorize
   the unit and start an attempt. Both steps recheck the bounded local admission
   cache, hardware measurements and resource lease. Refresh stale admission
   outside these transactions. No RPC runs inside their serialized DB lock.
   If the gang expires during funding finality, reacquire the same immutable
   resource contract before executing. Execution is bounded by both leases.
5. Publish a verified immutable artifact and its authoritative hash. Apply an
   independently trusted `VerificationObservation`; an infrastructure error is
   inconclusive. Only accepted predecessor outputs release DAG dependencies.
   Verification does not imply chain payment maturity.
6. Cancellation blocks new reservations and drains accepted contracts. Call
   `drain_unit` and `cache.release_terminal` only after finalized storage proves
   receipt, dispute and payment rights extinguished. Service slots remain
   occupied until this explicit terminal release, even after cache/config TTL
   expiry; cache expiry never releases dispute capacity automatically.

`python -m flchain_fl.compute.inventory_probe --help` measures OS/cgroup CPU and
RAM capacity. `--gpu` runs bounded `nvidia-smi` and rejects unknown/heterogeneous
GPU inventory. It reports measured evidence separately from operator-declared
location/trust metadata. It never generates GPU capability when no GPU was
measured. Single-host placement needs no network benchmark; multi-node tightly
coupled gangs require a fresh common measured fabric. Hardware observation is
not remote attestation.

`tests/test_compute_control_postgres.py` uses
`COMPUTE_TEST_POSTGRES_DSN` and isolated schemas. It tests actual independent
PostgreSQL sessions, atomic job/budget/resource/service-slot competition,
rollback, fencing and immutable outputs. The live dev composition is
`scripts/compute_cluster_smoke.py`; its two logical islands on one Docker host
are explicitly simulated topology, not multi-host acceptance.

## Durable unattended loop

`compute.service.WorkerLoop` consumes the transactional outbox into a durable
workflow queue. Its queue intent and outbox acknowledgement commit in the same
transaction. It acquires/renews a unique coordinator-instance lease, evaluates
DAG dependencies, adopts finalized funding through the configured port,
reserves resources, starts a bounded attempt, dispatches OCI work, publishes an
immutable artifact, verifies it, and persists the exact signed receipt before
any delivery. A restarted process must use a new owner identity. It waits for
an existing execution lease to expire before retrying with a new attempt.

Receipt delivery ports must query the exact receipt ID at finalized chain
storage before every idempotent submission. A lost response never generates a
new signed receipt intent. The queue separately records receipt finalization
and terminal settlement; the settlement callback must reconcile challenge,
finalize, claim and drain rights using the contract's actual deadlines.
Outbox and queue processing do not constitute payment maturity.

The CLI `python -m flchain_fl.compute.service --config CONFIG.json` uses the
explicit built-in OCI composition; configuration cannot import executable
Python modules. `--once` performs one reconciliation pass. Deploy with private
wallet files, the configured RPC/genesis/runtime checks, authenticated quote
bindings, a reachable PostgreSQL database, audited service-capacity evidence,
a supported OCI supervisor and writable artifact storage. Run one provider
identity per approved service configuration. The built-in workload/verifier
adapter defines the supported workload subset; the loop does not verify
arbitrary program semantics. A supervisor should restart the service on
process or database failure. A chain/RPC outage or stale admission safely
leaves work queued without issuing new execution authorization.

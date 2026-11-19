# Funded two-host CPU DDP acceptance

Implementation: [ADR0074](adr/0074-funded-cpu-ddp-replay.md). This document is a
runbook, not a PASS report. A fresh GCP allocation requires the user's budget
approval. Preserve original 13M CUDA configuration/checkpoint and tolerances.
Never build Rust on the user's Mac.

The [2026-11-11 GCP evidence](evidence/funded-ddp-gcp-2026-11-11/README.md)
records a completed bounded 50-step paid CPU DDP development-chain run. It also
distinguishes unfunded startup/failure calibration and offline adversarial replay
from actual on-chain negative-job acceptance.

## Required composition

Use two actual Linux x86-64 hosts and one identical digest-pinned CPU image.
Install matching Python/Torch/source on the coordinator's independent replay
process. Submit the fixed 149-byte `fl/examples/compute-workloads/train.txt`,
context4/width8/heads2/layers1/seed7, batch2/lr0.01/clip1.0, 50 steps, CPU/Gloo,
world2/nodes2/ranks-per-node1. Policy is `byte-lm-ddp-cpu-replay-v1`.

The immutable `WorkloadManifest` includes checkpoint-v2 delivery (`version: 2`,
`max_total_bytes`, `shard_bytes`). Register the installed DDP descriptor with the
operator's measured `IslandTrainingPolicy` before computing the manifest digest.
Each host must have a distinct measured NodeProfile, a current common fabric
measurement, and an explicitly allocated CPU/RAM share. ResourceProfile is per
replica. Inventory must select both approved node IDs exactly once.

`configured_remote_port` retains its existing version1 coordinator configuration
and accepts an optional `gang` object. That object uses the same trusted fields as
`configured_gang_transport` version2: `policy`, `rpc_url`,
`expected_genesis_hash`, `expected_spec_version`, `control_dsn_env`,
`control_allowed_cidrs`, and `nodes` (each node's HTTPS origin, client cert/key/CA
paths, and pinned server fingerprint). Job, binding, artifact root, input cache,
image and device are populated from the authoritative current service contract,
not accepted from workers. `native_development` must be absent/false for physical
acceptance. Keep `coordinator_ttl`, `attempt_ttl` and `resource_lease_seconds` at
least 600 seconds; 1200 is recommended for the 180-second training limit plus two
120-second verifier limits and chain finality.

Resource reservations use the minimum of the requested TTL, contract cutoff and
both audited service-capacity cutoffs. The finalized admission cache still expires
after 30 seconds; reserving capacity does not extend that cache or authorize new
work from a stale chain snapshot. Agents independently check current finalized
authorization and the PostgreSQL attempt fence. Set communication volume and
exchange estimates for the actual funded step count, and use the scheduler's
island label consistently in allowed_islands, bindings, profiles and policy.

Start each node with `configured_gang_agent` / `compute_gang_transport serve`, its
own node identity and TLS server certificate, a pinned coordinator client
certificate, the same immutable funded manifest/data, and a private PostgreSQL
connection. Agents independently check finalized chain authorization and the
current PostgreSQL attempt fence; no fake admission callback or direct SQL lease
injection is allowed. The ordinary WorkerLoop on the coordinator then performs
prepare, execution, authoritative output CAS, verification, signer journal,
receipt delivery and settlement reconciliation.

## Evidence checklist

1. Fund/accept a real development-chain Compute contract via ordinary accounts;
   record exact source/image/runtime/genesis/spec and finalized transactions.
2. Run both actual hosts through mTLS gang endpoints. Record process/rank bindings,
   measured topology, execution timing and all stop confirmations.
3. Transfer the full checkpoint-v2 output. Check global completion, candidate and
   all rank hashes; record the independent full replay observation and its digest.
4. Verify the sr25519 receipt and its job/unit/reservation/generation/quote/image/
   input/output/evidence/charge binding. Confirm signer journal re-verification.
5. Observe actual Verified(Pass), Settled(pay=true), Claimed events and ledger.
   Replay the identical receipt, reject a second claim, refund unspent budget,
   and confirm zero outstanding liabilities/resource leases.
6. Run actual 49 steps forged as 50, missing rank/completion, changed optimizer/RNG,
   cross-contract output and execution failure negatives: none may receive a
   signed PASS or payout. Infrastructure failure must abstain, never worker FAIL.
7. Archive logs, raw finalized events, journals, checkpoint and hashes before
   deleting only this experiment's VMs/disks/network. Report estimated versus
   final billed cost separately. Auto-STOP does not delete disks.

Linux localhost tests, GCP two-host observations and remote CI are separate
acceptance boundaries. No result may be promoted from one category to another.

# Funded two-host CPU DDP acceptance — 2026-11-11

**PASS for the bounded development-chain CPU profile.** Two separate GCP Linux
x86-64 VMs completed 50 DDP steps through authenticated gang agents, transferred
checkpoint-v2, passed a fresh independent full replay, produced one durable
sr25519 receipt, and settled/claimed 1 CMP. The identical receipt did not pay
again; a second claim was rejected. The remaining 2 CMP was refunded, all three
parties' liabilities were zero, and no resource leases remained.

This is not arbitrary-model/GPU DDP, production-mainnet, or hardware-attested work
attribution. Original 13M CUDA artifacts and rtol=1e-5/atol=1e-6 were not changed.
No Rust compilation ran on a Mac. A previously compiled Linux development-node
binary was reused (SHA256
`804233b4c1ec348303dfb7c22d0107c533243198d95bcf8f989b5537e1a227f4`).

## Reproducible profile and deployed source

- Policy `byte-lm-ddp-cpu-replay-v1`; CPU/Gloo, two physical hosts, one rank each.
- Model context4/width8/heads2/layers1/seed7; batch2, learning_rate0.01,
  max_grad_norm1.0, 50 steps, float32; SGD momentum0.9 and StepLR(5,0.9).
- Repository fixture `fl/examples/compute-workloads/train.txt`, 149 bytes,
  SHA256 `7629e8146dde773a12c2a5d0d59dcecaf594bbee8da2ed1ae74a998e29758b70`.
- Immutable worker image:
  `10.240.10.3:31981/runtime@sha256:4be5bc2a376032c0eafbdbaf221f12036a67a3abf8afcf36669a1d3084ad1b21`.
  It contains source `eb835fd109f71a09b82743d014f00577ce960ec6`, Torch2.10.0+cpu,
  Python3.12.16, and the prior hash-locked CPU dependencies. The temporary registry
  is deleted with the experiment, so this address is provenance, not a download.
- Both control hosts used that source plus the RPC-keyword and resource-horizon
  fixes in this PR. Exact file SHA256 values are in
  [deployment-provenance.json](deployment-provenance.json). These changes do not
  change rank training, model, verifier or tolerance code; do not describe the
  original immutable image as containing the subsequent control fixes.
- Each measured VM had 4 vCPU/16GiB. The operator admitted only a 1 CPU/2GiB
  training share per VM, retaining the rest for chain, replay, PostgreSQL and
  agent services. Inventory selected each approved node exactly once.
- Encrypted, internal Swarm overlay, actual container MTU1280. Measured bandwidth
  included an approximately 823 Mbps direction; workload-based communication
  admission accepted this profile without a universal 1000 Mbps condition.
- The scheduler island label `gcp-a` contains nodes `gcp-a` and `gcp-b`; this label
  maps to the registered on-chain island hash. It is not a claim that both ranks
  ran on node A. The funded JobSpec and quote remained unchanged during recovery.

## Results and exact boundaries

| Check | Result | Scope |
|---|---|---|
| Forward / reverse / 30-second delayed startup | PASS | Real two-host OCI/Gloo, unfunded two-step calibration |
| Checkpoint transfer / fresh reference / corruption and truncation rejection | PASS | All three calibration cases; independent reference on the other VM |
| Missing peer / terminated peer | PASS | Actual rank failure; workload containers stopped; no completed candidate published |
| mTLS absent client certificate | Rejected | Actual TLS handshake |
| Trusted CA, unregistered client certificate | HTTP401 | Actual gang endpoint pin check |
| Funded 50-step DDP + checkpoint-v2 + independent replay | PASS | Actual two-host mTLS agents, finalized chain and PostgreSQL fences |
| Signer journal / receipt signature | PASS | One durable intent; exact delivered signature; signer re-verification path |
| Receipt field substitution | Rejected | Job/unit/reservation/generation, quote, image, inputs, outputs, evidence and charge |
| Claim / identical receipt / second claim / refund | PASS | Actual finalized development-chain events and ledger |
| Actual two-host49, forged as50 with truthful50 metadata | INCONCLUSIVE | Offline independent replay of copied actual outputs; no new chain job |
| Model / optimizer / RNG tampering; missing rank / COMPLETE | INCONCLUSIVE | Offline copied-output replay, no tolerance changes |
| Focused Linux regression after control fixes | 42 passed, 0 skipped | CPU replay, RPC constructor, admission and inventory tests |

The numerical negative keeps only the actual 49-step model and momentum tensors,
replaces metadata with truthful 50-step state, and recomputes unsigned hashes. Its
rejection therefore does not depend only on a stale step counter. These forged
copies were not submitted as additional on-chain jobs; this run does not claim a
separate full funded failure/refund campaign for every adversarial mutation.

## Settlement evidence

- Job `0xa88c40523ef184feda2e4ed277b8abc8cfea8bc9f81fe1064b2f1c1a914ca685`.
- Receipt `0xdf690d4bf845c00d3950933baa5b6ba1c4f7200ad6c704587bd7770cb1820274`.
- Full checkpoint SHA256
  `17edf0d27b0867f00325617c7a37822a774f81cb4c680e8134ca85b169ec0e2f`.
- Loss `4.42613410949707`; both ranks step50/epoch5/cursor10. The workload's own
  `result.json` correctly remains `UNVERIFIED`; independent verification and
  chain events provide acceptance, not the provider's status field.
- [paid-result.json](paid-result.json), [receipt](paid-receipt.json),
  [raw finalized blocks](paid-finalized-blocks.json),
  [receipt/journal audit](receipt-binding-audit.json),
  [negative replay](negative-replay.json), [mTLS negatives](mtls-negative.json).

Integration recovered on the same funded job after startup and admission errors:
wrong Substrate constructor keyword; two-step communication estimates reused for
50 steps; inconsistent scheduler island label; and the actual 30-second resource
lease bug. No authorization row, output CAS, finality or signature gate was bypassed.
The resulting operator communication estimate is 4MiB each way, 2048 exchanges,
30s compute plus30s reserve and2x network margin. The 180s execution limit and
1200s configured service leases were retained. Historical queue error counters
remain in the report; the final phase, ledger and liabilities establish completion.

## Archive and cleanup

Local full archives, including checkpoints, logs, PostgreSQL state and SQLite
journal backups, reside under
`/Users/patrick/Developer/FLChain-ddp-paid-20261111/` in the two host directories.
[Archive hashes](archive-checksums.json) and
[local validation](local-archive-validation.json) were checked before deletion.
Private PKI keys and DSNs were excluded. This directory contains selected public
summaries and finalized events rather than the full local archives.

The approved cap was USD5 for two e2-standard-4/50GiB standard-disk VMs, with
native 8-hour automatic STOP. See cleanup.json for verified resource absence and
cost-estimate.json for elapsed-resource estimates; the estimate is not a billing
invoice. Exact-head remote CI is reported on PR #134 separately from physical
acceptance.

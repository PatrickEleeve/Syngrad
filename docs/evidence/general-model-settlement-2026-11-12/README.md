# General-model CPU development-chain settlement — 2026-11-12

**PASS: final source, 3 cases, 43 finalized transactions including 6 expected
InvalidState claim rejections.** This is actual development-chain payment and
refund evidence, not a replacement chain transport. No GPU was rented.

| Case | Training/replay | Paid CMP | Refunded CMP | Terminal cleanup |
|---|---|---:|---:|---|
| GPT2 Pass | Two local CPU/Gloo ranks, v2 resume 20→50, fresh replay | 1 | 2 | PASS |
| Llama Pass | Two local CPU/Gloo ranks, v2 resume 20→50, fresh replay | 1 | 2 | PASS |
| GPT2 Inconclusive | Valid signed candidate; designated verifier fresh replay timeout | 0 | 3 | PASS |

CMP here is the private development chain token, not fiat or mainnet payment.
Each job deposited 3 CMP; 1 CMP = 10^12 raw units. Final global escrow obligation
and all role liabilities are zero. Each successful beneficiary balance grew by
999891842830 raw units after its claim transaction fee.

## Executed checks

- Explicit public development keys; signed provider registration and role
  approvals; no Sudo, balance injection or chain mocks.
- Actual two-rank native CPU training, rank-local model/Adam/RNG resume, bounded
  checkpoint CAS publication/materialization, fresh-process independent replay.
- Concrete finalized terms + epoch/attempt/lease/publication authorization;
  stale attempt refused, real sr25519 signature, exactly one signer-journal intent.
- Lost delivery acknowledgement then signer restart and persisted intent recovery:
  finalized receipt reconciliation emits no second extrinsic. Conflicting charge
  rejected. Explicit duplicate receipt submissions while Pending and after Paid
  do not change the ledger.
- Premature claim, duplicate successful claim and claim after Inconclusive refund
  rejected with actual finalized InvalidState dispatch errors. These six failures
  are expected and archived; no unexpected failed transaction occurred.
- Challenge window observed; claim once; partial or full refund as appropriate;
  repeat refund leaves the ledger unchanged. Every recorded snapshot conserves
  deposited = available + locked + pending + claimable + withdrawn + refunded.
- Finalized terminal proof drives drain_unit twice without double-counting spend.
  Authorization is null, lease zero, settlement closed. Only then are checkpoint
  and ordinary settlement obligations closed; all evidence bytes remain retained.

## Reproduction and provenance

Run [the driver](../../../scripts/general_lm_chain_smoke.py) against an isolated
loopback Development node, with `--allow-dev-keys --root NEW_DIRECTORY` and a
bounded `--max-seconds`. Keep the node alive until all payment rights reconcile.
See [ADR0079](../../adr/0079-finalized-general-model-settlement.md).

Host: existing WSL2 Linux x86-64; Python 3.12, PyTorch 2.10.0+cu128 with
CUDA_VISIBLE_DEVICES empty and device=cpu; Transformers 4.57.6, FP32, two local
Gloo ranks. Each tiny model has width16, heads2, layers1; context4, batch2,
steps50, learning_rate0.001, max_grad_norm1, seed7. The original 13M CUDA workload
was not rewritten or run with these settings.

Reused Linux node binary SHA256:
`804233b4c1ec348303dfb7c22d0107c533243198d95bcf8f989b5537e1a227f4`.
Runtime WASM SHA256: `307085fa69d14a8dff34a6c6a4e01902716c4709543345fde6b0f13c35f3efa8`.
Genesis: `0x13ef516639f60b8a6d546738ffcf918f7dc988fbdc37186fc9c8760070d24b20`.
Exact Python source hashes, job/unit/receipt IDs, transaction hashes, finalized
headers/events, per-stage ledgers and training specifications: [result.json](result.json).
The final source matches those hashes. A preliminary campaign also passed but
is not used as evidence for the final authorization/cleanup revision.

Full local archive (both campaigns, checkpoints, CAS, journals and node logs):
`/Users/patrick/Developer/FLChain-general-settlement-20261112/evidence-final.tar.gz`.
SHA256: `c9208ef6cbaddc7f11c270333bc10320e0eb0d5054729c658b85c57f5de411a7` (verified against the remote archive before stopping the node).
[Cleanup](cleanup.json) confirms the private node stopped and its RPC/P2P
listeners are absent. WSL/shared runners were not restarted or relabeled.
[Baseline preservation](baseline-preservation.json) compares fixed CUDA/DDP and
new generic verifier bytes against the preceding commit 1f24e6f.

Local focused tests: 59 passed, 3 Linux-specific skips. Remote Linux CI results
are tracked on PR #134's exact final head; local skips are not acceptance.
Protocol manifest/generated docs, production-spec structure and F-class lint pass;
the production-spec check retains its documented seed-calibration warning.
No Rust compilation ran on Mac; no chain/runtime source changed.

## Remaining boundary

This exercises native CPU execution and SQLite coordinator fencing, not generic
multi-host mTLS, OCI isolation, production admission, or a permissionless-verifier
security claim. The image receipt field explicitly binds a native CPU environment
fingerprint. Generic GPU/FSDP v2 replay, large-model capacity/peak memory, arbitrary
resharding and a full live-chain fault/reorg matrix remain NOT_RUN. Tolerances,
receipt domains, runtime spec and the original CUDA baseline are unchanged.

# General-model development-chain fault acceptance — 2026-11-12

**PASS: 4/4 fault cases, 60 finalized transactions, 10 expected dispatch rejections.**
Native CPU, two local Gloo ranks, resumed rank-local v2 snapshots and real finalized
development-chain contracts. No GPU rental, production admission or chain mocks.

| Case | Injected fault | Result | Paid / refunded development CMP |
|---|---|---|---|
| GPT2 signer SIGKILL | Kill separate signer after durable intent, before submission | Exit -9; recover identical journal intent; claim once | 1 / 2 |
| Llama cancel Pending | Cancel chain/local job after receipt finalization | Available funds refund; pending rights preserved; premature drain rejected; normal claim; job closes | 1 / 2 |
| GPT2 dispute | Signed challenge after Pass; arbitrator fresh replay times out | Claim rejected during dispute; Inconclusive refunds; challenge deposit returned | 0 / 3 |
| GPT2 cancel Reserved / expiry | Withhold durable signed receipt; cancel; wait actual block deadline | Early finalization and late receipt rejected Deadline; terminal refund; job closes | 0 / 3 |

Each job deposited 3 CMP; 1 CMP = 10^12 raw units. These are private development
tokens, not fiat or mainnet payments. All snapshots conserve funds. Final global
escrow obligation and role liabilities are zero. Every signer has one journal
intent. Repeated claims, delivery and refunds cannot duplicate payments. Final
local authorizations/leases and settlement artifact obligations are cleared only
after finalized terminal proof; evidence files remain retained.

The dispute's 1000-raw challenge deposit return is verified against actual
Balances.Transfer events, independently of the job ledger. See [checks.json](checks.json).
The SIGKILL applies only to the driver-owned signer child after its durable
ready marker; training/replay already completed. It is a real process termination,
not just closing/reopening a database or simulating an exception.

## Failure discovered and recovered

An initial attempt stopped before signing because the new child had not initialized
runtime metadata before using the chain's SS58 format. Fixed by calling
`rpc.init_runtime()` before key derivation; the final four-case campaign uses the
corrected source. The failed job remained funded and was not erased. A separate
recovery used ordinary cancellation, actual submission expiry, finalization and
refund to return all 3 CMP and close its local/CAS obligations. Its first refund
RPC collided with another fixture's public-account nonce and was rejected before
inclusion; recovery was serialized into the final case's block-wait window.
An idle recovery WebSocket also closed before a read; the recovery client was
reopened after the wait, without replaying an ambiguous submission.
[initial-recovery.json](initial-recovery.json) records the successful finalized
recovery. Initial failed logs/report are retained in the full archive; they are
not counted as acceptance of the corrected source.

## Provenance and reproduction

Run `PYTHONPATH=fl python scripts/general_lm_chain_smoke.py --allow-dev-keys
--suite faults --root NEW_DIRECTORY --max-seconds 1800` against an isolated,
already-running loopback Development node. Do not share its public dev accounts
with concurrent fixture submitters; serialize recovery transactions. Keep the
node running until all funded jobs reconcile. See
[ADR0080](../../adr/0080-general-model-settlement-faults.md).

Existing WSL2 Linux x86-64, Python 3.12, PyTorch 2.10.0+cu128 with CUDA disabled,
Transformers 4.57.6, FP32 CPU, two local Gloo ranks. Tiny GPT2/Llama: width16,
heads2, layers1, context4, batch2, steps50, lr0.001, max_grad_norm1, seed7.
Original 13M CUDA artifacts/configuration are unchanged. Exact specifications,
source hashes, child PID/exit code, transaction hashes, finalized headers/events
and ledgers: [result.json](result.json).

Reused prebuilt Linux node SHA256:
`804233b4c1ec348303dfb7c22d0107c533243198d95bcf8f989b5537e1a227f4`.
Runtime WASM SHA256: `307085fa69d14a8dff34a6c6a4e01902716c4709543345fde6b0f13c35f3efa8`.
Full archive: `/Users/patrick/Developer/FLChain-general-faults-20261112/fault-evidence-final.tar.gz`.
SHA256: `f116da13af98f4672b3f5a8536ef571502e4a690133613b0d4df98daacf44ffd`; local/remote bytes verified before node shutdown.
[Cleanup](cleanup.json) confirms the owned node/listeners stopped; WSL and runner
labels unchanged. [Verifier preservation](baseline-preservation.json) compares
unchanged fixed CUDA, fixed DDP and generic verifier bytes against dab9ae4.

Syntax/F-class lint, CLI rejection of implicit dev keys/non-loopback RPC and
protocol/docs/production-spec structural checks pass; the last check retains the
existing seed-calibration warning. Remote CI is recorded on PR #134's exact head.

## Remaining gates

These cases close CPU development recovery branches only. Generic multi-host
mTLS/OCI service integration and production descriptor admission, reorg/network
partition cases, GPU/FSDP v2 replay, large-model peak-memory capacity and resharding
remain unqualified. No registry entry, payment policy, receipt format, runtime
version, numerical tolerance or original CUDA baseline was changed.

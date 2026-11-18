# General models through the configured service — 2026-11-12

**PASS for the stated CPU Development-chain service scope.** GPT-2 and Llama
completed 50 steps with two local Gloo ranks through the real configured
PostgreSQL coordinator, pinned-client mTLS/HTTPS grants, digest-pinned OCI worker,
independent same-image OCI replay, durable sr25519 journal and finalized chain
verification/settlement. This is one existing Linux x86-64 WSL host, not a
multi-host, large-model, CUDA/FSDP-v2 or mainnet certification.

| Case | Final chain state | Paid | Refunded | Durable signed intents |
|---|---|---:|---:|---:|
| GPT-2 final, including paid-service restart | Paid | 1 CMP | 2 CMP | 1 |
| Llama final | Paid | 1 CMP | 2 CMP | 1 |
| Initial no-network rendezvous failure | Refunded | 0 | 3 CMP | 0 |
| Initial hard-link delivery failure | Refunded | 0 | 3 CMP | 0 |

Amounts are development-chain units. The final GPT-2/Llama reports contain **24
finalized transactions**, including **three expected InvalidState duplicate-claim
rejections**. Restarting GPT-2 after Paid did not create another receipt or pay
again. Each live endpoint rejected a missing client certificate and a valid CA
certificate absent from the worker pin set. Funded model/input/resource changes
and unsupported GPU profiles are covered by the focused admission regressions.

## Exact evidence

- `gpt2-final/result.json`, `llama-final/result.json`: profiles, image pin, finalized
  transaction headers/events, checks, ledgers and restart history.
- `*/workflow.json`: durable signed intent and settled workflow; `*-executions.json`:
  actual worker/reference OCI journals.
- `cleanup-audit.json`: all four jobs locally closed; execution authorization,
  resource leases, service slots, admission cache, service artifact duties and
  terminal cleanup records fully discharged. Both signed intents independently
  verify as sr25519. Total escrow obligation and Bob/Dave/Eve liabilities are zero.
- `source-hashes.json` equals `image-source-hashes.json`: every top-level installed
  runtime Python module matches the reviewed image. `image4.txt` records its pin.
- `preserved-baseline.json`: original fixed 13M verifier, CUDA reference,
  pretraining implementation and 149-byte input are byte-identical to `071c73a`.
  General replay RTOL/ATOL are unchanged; only the single-host torchrun loopback
  argument changed in its existing launcher/verifier.
- `gpt2-recovery.json`, `gpt2-v2-recovery.json`: normal cancel, real block expiry,
  reconciliation and full refund. The second recovery observed InvalidState
  because the original service had already finalized the expired unit; it read
  finalized Refunded state before refunding, without replaying an ambiguous call.
- `resources-stopped.json`: owned node/watchdogs stopped, PostgreSQL and local
  registry containers/anonymous volumes removed after evidence verification,
  no managed workload containers left. No rented resources or Mac Rust build.

The complete local evidence archive also retains synthetic checkpoints, failure
logs and a private PostgreSQL dump. Archive SHA256 before resource shutdown:
`e0d99eddf7e7136b4e8d5e88aa847110cd387edf696e24a1976551e4f09392bf`.
Private CA keys, runtime grant secrets and database dumps are not published here.

## Repairs found by actual execution

1. No-network containers could not resolve torchrun's chosen hostname. Pin the
   single-host rendezvous to `127.0.0.1` in training and reference launchers.
2. The offline runner hard-links its root checkpoint manifest. The service CLI
   creates an identical standalone root manifest; transport still refuses hard
   links and ships the required root alongside rank-local state.
3. An idle SDK WebSocket decoded an empty frame as JSON. Retry only whitelisted
   reads once; never replay mutation/subscription requests or malformed nonempty
   JSON. Regression tests cover the distinction.
4. A residual test listener blocked startup after funding. The driver now checks
   ports before funding and resumes the saved job/schema without creating a new
   financial contract. The original GPT-2 contract succeeded through this path.

No tolerance relaxation, altered 50-step specification, Sudo, synthetic finality
or direct SQL payment-state editing was used.

## Validation limits and records

Linux service/worker/RPC/profile suite: **52 passed, zero skips** before the final
additional admission tests. Local final focused admission/RPC suite: **27 passed**.
The full generic suite initially produced **103 passed, one dependency failure**:
a subprocess deliberately replaced PYTHONPATH and could not find Transformers in
the external dependency directory. An isolated environment exposing the same
installed packages through site-packages fixed this; the actual two-rank FSDP CPU
save/restore test then **passed**. Both logs are retained. The full remote CI
repeats the complete suite on its standard installed environment, including the
49-as-50 rejection. Final-head CI is recorded separately in the PR/checks.

The registry is opt-in, exact-profile and CPU only, with a 256 MiB evidence cap.
Fresh replay is an independent execution of the installed implementation, not an
independent mathematical proof. Cross-host generic service faults, public-network
rollout, GPU/FSDP-v2 and large-model capacity remain separate acceptance gates.

The published generic test log trims trailing whitespace; the local archive preserves original bytes.

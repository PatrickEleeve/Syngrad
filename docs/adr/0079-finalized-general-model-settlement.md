# ADR 0079: Finalized general-model development settlement

Status: implemented; real development-chain acceptance recorded separately in
[the evidence report](../evidence/general-model-settlement-2026-11-12/README.md).

## Contract

Preserve the 13M CUDA baseline, fixed verifiers and all numerical tolerances.
No GPU rental, runtime upgrade, Rust build on macOS, or production generic
workload registration is required. The existing chain binary is reused.

`FinalizedGeneralModelAuthorization` concretely implements ADR0078's trusted
signing callback. It reads terms and cancellation state at the authorization
reader's finalized block, validates genesis/key/quote/image/input/price and
reservation/generation, and requires the unit to remain Reserved. It joins these
to the coordinator's durable epoch/attempt, active job, unexpired execution lease,
published CAS output and accepted verification. Under the transaction fence it
rechecks time after potentially slow RPC reads. Exceptions, stale heads,
takeovers, cancellation, unknown state and expired leases refuse new signing.
The development policy permits only nonce=0 and usage_counter=0.

The receipt adapter still performs fresh independent replay and binds exact
specification, checkpoint root, rank state, attempt, contract and verifier
source to its durable evidence. A previously journaled identical signature may
be recovered after a lost acknowledgement; that does not authorize another
payment. A changed payload in the same reservation/generation conflicts.

## Real-chain acceptance

`scripts/general_lm_chain_smoke.py` requires explicit public development-key
opt-in, loopback RPC and system_chainType=Development. It records actual finalized
extrinsic hashes, headers, events and ledger snapshots. No Sudo calls, root
balance manipulation or replacement chain are used. GPT2 and Llama train with
two local CPU/Gloo ranks, pause at 20 steps, resume to 50 using rank-local v2,
and replay independently from the original model/data.

The image field is an explicitly labeled native CPU environment fingerprint,
not a claim that an OCI sandbox was exercised. This acceptance uses SQLite
control fencing, CAS, sr25519 and the ordinary ConfiguredOCIPort delivery path;
it does not certify generic production dispatch or multi-host mTLS.

Each job deposits 3 development CMP and authorizes a 1 CMP unit. Pass becomes
Claimable only after the challenge window, pays once, and refunds the remaining
2 CMP. An independent verifier timeout records Inconclusive, pays zero, and
refunds all 3 CMP. Premature, duplicate and refunded-unit claims must fail with
InvalidState. Identical receipt submissions while Pending and after Paid and
repeated refunds must leave the ledger unchanged. Beneficiary balance increases
by the claim amount minus its transaction fee. Every snapshot conserves funds.

After terminal finalized proof, drain_unit clears the execution authorization
and lease and records spent value once, even when called twice. Only then are
checkpoint-child and remaining settlement retention obligations closed. Evidence
bytes remain retained. Final escrow obligation and role liabilities must be zero.
The script has a wall-clock deadline; interrupted runs preserve state for
reconciliation rather than pretending that timeout cancels payment rights.

## Validation and limits

Unit tests cover contract substitution, cancellation, missing acceptance, stale
attempt/epoch/finality, receipt counters, RPC failure and expiry during RPC.
The Linux CPU CI job runs these alongside generic recovery/replay regressions,
including 49 steps falsely reported as 50. Consult the evidence report for exact
hardware, source hashes and real-chain outcomes.

This is small CPU development-chain acceptance using known development identities.
It does not prove production permissionless verifier security, generic GPU/FSDP
v2 replay, large-model capacity, arbitrary topology recovery, multi-host generic
execution, or a full chain-reorg/fault campaign. Those remain separate gates.
Rejected alternatives: weakening replay tolerances, treating missing chain state
as authorization, or adding a parallel payment ledger. Existing finalized chain
state remains authoritative. No receipt/wire/SCALE/runtime spec or tolerance
changes; no migration.

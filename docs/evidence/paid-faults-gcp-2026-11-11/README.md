# Paid two-host fault campaign — 2026-11-11

Status: **PASS for the bounded physical fault campaign; dedicated resources deleted**. This is a development-chain functional experiment, not
production/mainnet or hardware-attestation acceptance. The original 13M CUDA
baseline and verification tolerances are unchanged. No Rust was compiled on Mac.

Two GCP e2-standard-4 Linux x86-64 hosts use real CPU/Gloo training, mTLS, a
PostgreSQL control plane, independent CPU replay, sr25519 signer journal and
finalized spec51 development-chain settlement. The fixed 50-step tiny CPU profile
is the same as the preceding funded DDP acceptance. CMP amounts are development
chain units, not GCP charges.

## Results

All 17 required cases passed. The first `crash-matrix` row is historical and is
not counted among the 17; `crash-matrix-v2` supplies its complete replacement.

| Case | Status |
|---|---|
| crash-matrix | PASS_FINANCIAL_RECOVERY |
| crash-matrix-v2 | PASS |
| negative49 | PASS |
| cancel-output | PASS |
| postgres-partition | PASS |
| rpc-partition | PASS |
| start-response | PASS |
| rank-network | PASS |
| crash-executed | PASS |
| cancel-before | PASS |
| cancel-running | PASS |
| cancel-running-both | PASS |
| invalid-binding | PASS |
| verify-timeout | PASS |
| dispute-timeout | PASS |
| arbitrate-pass | PASS |
| arbitrate-inconclusive | PASS |
| network | PASS |

PASS is scoped to each attached record; no result is inferred for a pending case.
Each multi-cut run shares one funded job across its cuts; all other cases use
separate jobs. The historical first multi-cut run lacked its first systemd signal
observation and some archived raw events. The v2 repeat supersedes that gap: all
six cuts have SIGKILL/process-absence evidence, the signed intent remains identical,
and all 11 finalized transactions have archived headers/events. Database/chain
records and physical container absence are separate checks.

The 49-step negative uses model and momentum from an actual independent two-host
49-step execution, substituted into the funded run's output with rewritten
unsigned metadata. The funded run itself executed 50 steps before adversarial
substitution; this tests rejection of the fraudulent output, not provider compute
savings. Normal independent verification returned INCONCLUSIVE, with no success
signature or payment and a full refund.

## Fault scope

`cancel-running` cancels after node A starts: the revoked local execution fence
blocks node B and stops node A. This requires zero signatures/payments and a full
refund after the original deadline, not successful payment. The original driver's
payment expectation was wrong; audit-only recovery reconciled the same funded job
without launching training again. `cancel-running-both` additionally requires real
OCI process observations and nonterminal status from both nodes before cancellation.

`rank-network` disabled the real rank container network namespace during launch.
It does not establish a particular completed training step at the instant of loss.
The scheduled restore found that namespace already destroyed by cleanup; recovery
used a new namespace on attempt 2. The restore command itself did not succeed.
The successful retry, one payment and absence of residual containers are separately
recorded.

Arbitration cases start from a normally trained and independently accepted receipt,
then issue real customer challenge and designated-arbitrator extrinsics. Pass uses
an additional independent replay; Inconclusive is an explicit authorized abstention
to exercise refund/deposit/liability handling. It is not a forged worker failure
or evidence that the underlying valid model failed replay. Development keys and
designated services are trusted for this V0 scope.

The first standalone dispute-verification action omitted coordinator context when
registering its independently replayed evidence. The original fence rejected it
before any verifier extrinsic. The driver now confirms the old SIGKILL process is
absent, binds the still-unexpired original owner/epoch, and retries verification
for the same funded job. It does not extend the lease or alter production guards.

## Repairs discovered during physical recovery

- Cancellation before local authorization could close the queue while an accepted
  chain reservation retained locked funds. The new draining state preserves
  reconciliation and recovers old cancelled cursors without manual SQL edits.
  The same funded task recovered from its old terminal cursor, waited the original
  deadline and refunded all 3 CMP with zero executions/signatures.
- After a real coordinator lease wait, the SDK repeatedly raised BrokenPipeError
  on an idle RPC socket. Bounded read reconnect repairs the channel; ambiguous
  mutations are never blindly replayed. The same funded cancellation case then
  recovered without changing contracts, leases, output or numerical tolerances.
- Strict TLS validation exposed missing certificate key identifiers. New dev
  certificates include SKI/AKI; peer pins and certificate verification remain on.
- The development chain prunes historical state. New acceptance transactions
  archive headers/events immediately. Older case evidence contains contemporaneous
  ledger snapshots and finalized transaction records; missing historical raw
  events are not reconstructed or claimed to have been recovered.

Full remote logs, SQLite backups, PostgreSQL dumps and artifact archives were
exported and hash-checked before deleting both dedicated VMs, boot disks,
firewalls, subnet and network. Controller scripts and invocation snapshots have
an independently checked archive. See `evidence-collection.json`,
`full-archive-hashes.json`, `controller-script-hashes.json` and `cleanup.json`.

The global audit matches each required case to its actual genesis/job and current
ledger, re-verifies each durable signature and its on-chain receipt hash, and
checks all jobs including the rejected setup and historical first crash run.
EscrowObligation, summed outstanding job balances and the escrow account balance
are zero. Role liabilities and the dispute pot are zero; registered development
bonds remain intact. See `campaign-summary.json` and `chain-obligations-final.json`.

The immutable rank/verifier image remains based on `0ff642b`; host control repairs
were deployed during the campaign, ending at `884db62` (104 host files compared
to that commit). Early preparation records retained the original image-source
label after host-only repairs; that label does not establish an exact per-case
host checkout hash. Image and host-source evidence must be read separately. The six-cut run was repeated on the final control candidate;
the cancellation defect was recovered on that candidate using its original funded
job. This is not a claim that every historical run started at the final commit.
No Rust or training-verifier source changed relative to `a13523b` in this campaign.
Exact final documentation-head CI is recorded in PR #134; implementation-head CI
records are preserved separately.

Current implementation head: `884db62ba1266760e78c6c5ea2d282c6b6c393bf`. Report generated 2026-11-11T11:29:59.361534+00:00.

Estimated compute/disk/IPv4 cost: $1.099 plus small egress; not a billing invoice. Dedicated resource deletion verified at 2026-11-11T11:29:18.800325+00:00.

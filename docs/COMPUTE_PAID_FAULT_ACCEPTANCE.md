# Paid two-host fault acceptance

Status: **PASS for 17 required fault cases on two physical GCP hosts**. All 19
chain jobs, including the historical first crash run and rejected setup, have
zero outstanding escrow balances. Full evidence was exported and hash-checked;
both VMs, boot disks and dedicated network resources were deleted and absence
verified. This is bounded CPU development-chain acceptance. Per-case evidence,
source-version boundaries and scope limitations are recorded in
[evidence/paid-faults-gcp-2026-11-11/README.md](evidence/paid-faults-gcp-2026-11-11/README.md).
The previous normal funded CPU/Gloo acceptance is in
`evidence/funded-ddp-gcp-2026-11-11/README.md`. Unit tests and fault-injector
subprocess tests do not establish physical fault acceptance.

## Fixed conditions

Use the existing bounded `byte-lm-ddp-cpu-replay-v1` contract and two separate
Linux x86-64 hosts with mTLS agents, PostgreSQL fences, the real signer journal,
and finalized development-chain transactions. Original 13M CUDA configuration,
checkpoint and rtol=1e-5/atol=1e-6 remain unchanged. No Mac Rust compilation.
Reusing a Linux node binary requires verifying that its runtime source is still
the same. This campaign uses the approved $5 envelope and an 8-hour native
automatic STOP. The user subsequently authorized autonomous budgeting. Archive
and verify the evidence, then promptly stop/delete dedicated resources; do not
keep the hosts running while waiting for PR CI.

## Required cases and assertions

| Case | Injection | Required terminal evidence |
|---|---|---|
| Funded under-execution | Actual two-host49 weights and momentum presented as50 with rewritten unsigned metadata | Independent INCONCLUSIVE; zero successful receipt/signature/payment; normal deadline finalization and full refund |
| Invalid result binding | Wrong result session binding (other binding permutations remain regression-test scope) | Rejection or INCONCLUSIVE as specified by policy; no success signature/payment; no replacement of committed output |
| Crash after execution | Kill before output CAS | Old attempt fenced; no replacement launch until old execution is confirmed stopped or covered by the existing recovery rules |
| Crash after output CAS | Kill before queue phase update | Same committed output; no repeated training; successful independent verification after recovery |
| Crash after verification | Kill before observation commit | Re-verification permitted, no assumed PASS from the fault marker |
| Crash after durable signing | Kill before queue intent commit | Journal returns the identical signed receipt; no conflicting second intent |
| Crash after delivery | Kill before delivery cursor commit | Reconcile finalized receipt before resend; at most one payment |
| Network loss | Drop gang start response; disconnect running rank; interrupt PostgreSQL/RPC | Infrastructure failure never becomes worker FAIL; unconfirmed stops retain resource claims; restoration permits bounded cleanup/recovery |
| Cancellation | Cancel before execution, after one/both real rank processes launch, after output, and with receipt pending | No new admission; existing obligations drain; no premature refund of locked/pending amounts; late old-attempt publication rejected |
| Verification timeout | Receipt Pending, verifier unavailable until verify_by | Permissionless finalization, no payment, refund and liability release |
| Dispute timeout | Real customer challenge, arbitrator unavailable until arbitrate_by | No payment and no unsupported worker slashing; dispute deposit and liabilities settled |
| Arbitration | Real challenge followed by designated arbitrator Pass/non-Pass | Correct contractual maturity/payment/refund, no duplicate challenge or claim effects |

Every independently funded case uses a separate job and evidence directory;
a successive multi-cut recovery case explicitly records its shared job scope.
Do not mutate authoritative
SQL rows or bypass signing/verification to reach a desired state. For a chain-only
dispute branch, obtain a normal independently verified receipt first, interrupt
automatic reconciliation, then use the actual customer/arbitrator extrinsics.
Label that scope separately from an adversarial training-verification experiment.
Deadlines are chosen in the original quote; never change chain block time or
rewrite deadlines after acceptance to make a timeout pass.

## Crash driver

`scripts/compute_fault_worker.py` operates an already configured, dedicated
single-unit remote/gang job. It retains all actual port authorization gates.
It supports `executed`, `output`, `verified`, `signed`, `delivered`, `receipt_pending` and
`receipt_finalized` cuts. Phase cuts happen before the corresponding queue write;
method cuts happen after the delegated method returns. A `delivered` marker
does not assert finality: inspect the actual finalized chain independently.

Example on the Linux coordinator (DSN environment already supplied securely):

```sh
python scripts/compute_fault_worker.py --allow-dev-keys \
  --config /path/to/private/coordinator.json --job JOB --unit unit \
  --cut signed --marker /path/to/evidence/signed-cut.json \
  --report /path/to/evidence/workflow.json --seconds 900
```

The process must exit by SIGKILL. The marker is fsynced before the cut and records
only identifiers, stage, PID and timestamp. Restart with the same configuration
and marker; the cut fires only once. The new process must respect the previous
coordinator lease before takeover. Never delete the journal or adjust leases to
force progress. Confirm process/container absence separately, and check the chain
ledger after recovery; the driver deliberately reports financial acceptance as
`NOT_CHECKED` even when the workflow reaches `settled`.

The default fresh owner exercises lease-expiry takeover. An explicit `--owner`
can exercise restart of the same service identity only after independently
confirming the previous process is dead. Record these as different recovery
scopes. The `executed` cut is before output CAS, so a bounded retry may run again;
the `output` cut is after CAS and must not repeat training. Fund enough original
contract time for lease expiry, any necessary re-execution, both verifier passes,
and finality; never lengthen accepted terms to repair an experiment.

## Evidence gate

For every case archive exact source/image/binary hashes, immutable contract and
quote, injection trigger and actual process/network observations, rank logs,
artifact hashes, control rows, signer intent/signature counts, finalized blocks,
and ledger snapshots. Verify
`deposited = available + locked + pending + claimable + withdrawn + refunded`.
At final drain, verify zero residual locked/pending/claimable amounts, zero
per-case role liabilities, no live workload containers, and no unreleased case
resource leases/service slots. An inspection failure is not a successful cleanup.

After evidence is copied and hash-checked, remove only this campaign's resources.
Record actual source scope of all results, remaining skips, final PR head and its
remote CI. A passing normal case or local fault fixture cannot stand in for a
missing physical fault case.

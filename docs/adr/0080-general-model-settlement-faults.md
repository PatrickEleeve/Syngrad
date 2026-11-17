# ADR 0080: General-model development settlement fault acceptance

Status: acceptance driver implemented; exact run outcomes are recorded in
[the evidence report](../evidence/general-model-faults-2026-11-12/README.md).

## Invariant and threat model

Cancellation stops new execution/signing authorization. It does not retroactively
revoke existing signed receipt rights or refund locked/pending/claimable money.
Process death after journal commit must recover identical signed bytes without
creating another payable intent. Unknown verification and arbitration abstain.
Original CUDA baseline, numerical tolerances and production admission stay fixed.

## Acceptance design

The existing development-chain driver has `--suite faults`; default `baseline`
retains the three ADR0079 cases. No chain state is mocked or force-advanced.
Four fresh jobs exercise real two-local-rank CPU training, 20-to-50 rank-local
resume, CAS publication and independent replay before the fault boundary:

- **Signer SIGKILL:** a separate interpreter reopens control/CAS, reads actual
  finalized authorization and commits the sr25519 journal. The parent waits for
  the durable intent marker, kills that exact child with SIGKILL before receipt
  submission, then reopens the journal and delivers the persisted intent. Claim
  occurs once; conflicting signatures and duplicate claims remain rejected.
- **Cancel Pending:** after receipt finalization, cancel the chain and local job.
  Refund only unoccupied funds; pending payment and `draining` remain. Premature
  local drain must fail. Independent Pass settles normally, allowing one claim;
  only finalized terminal proof closes the cancelled job and retention obligations.
- **Dispute:** record valid verification, raise a signed challenge within the
  declared window, reject a claim while Disputed, then submit Inconclusive
  arbitration backed by an actual fresh-replay timeout. Refund without payment.
- **Cancel Reserved / expire:** persist a signature but withhold its submission.
  Cancellation refuses new signing and refunds only available funds. Early
  finalization fails Deadline. Wait for real finalized blocks beyond submit_by;
  late submission fails Deadline, finalization refunds the locked unit, and no
  subsequent claim succeeds. No shortened original training or tolerance change.

The signing helper is a private development fixture, requires explicit public
key opt-in and a loopback Development chain, and accepts only trusted operator
request files. It has no RPC listener and is not a production signing service.
The acceptance node is prebuilt Linux, isolated, bounded by a stop watchdog and
stopped after evidence archival. No GPU rental or Mac Rust compilation.

## Evidence and limits

Record source hashes, finalized transaction headers/events, per-stage conserved
ledgers, exact child termination status, journal count and terminal CAS/control
cleanup. Expected dispatch failures require their specific error category.
A harness timeout preserves funded state and reports Inconclusive; it does not
turn off liabilities. Reconcile before stopping a node with unresolved jobs.

This closes the stated CPU development fault cases only. Multi-host generic
mTLS/OCI and production descriptor admission, reorg and network-partition faults,
GPU/FSDP v2, arbitrary large-model capacity and resharding remain separate gates.
Rejected alternatives: a parallel refund ledger, treating cancel as immediate
revocation of signed receipts, database edits to fake terminal state, or adding
wildcard production admission based on tiny CPU evidence. No public protocol,
runtime/storage/receipt interface, registry or tolerance change; no migration.

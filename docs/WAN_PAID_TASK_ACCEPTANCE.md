# Coupled WAN checkpoint recovery and Development settlement

This campaign uses the actual Mac/Windows-WSL Tailscale path. Native CPU GPT-2
DDP ranks run inside WSL; checkpoint bytes cross an opaque Mac TCP relay and
return to the authenticated WSL collector. The relay has no TLS private keys.
Fresh replay runs separately from training on WSL, using the received output.
This qualifies a bounded **native CPU / Development-chain** path, not WAN DDP,
a physically independent verifier, OCI production service, production FL,
mainnet, or confirmed two-ISP/CGNAT operation.

## Recorded result

[Finalized evidence](evidence/wan-paid-2026-11-13/acceptance.json): **PASS for this
bounded path**, 27 finalized transactions across two tasks. The recovery task
transferred 171,218 midpoint bytes with one retry, then 516,472 final-output bytes.
It paid 1 CMP and refunded 2 CMP. The persistent-outage task paid zero and refunded
3 CMP after four actual cuts and three retries. Escrow, role liabilities, local
leases and artifact obligations are zero. Earlier failed funded runs separately
refunded 6 CMP and paid zero; they are not counted as successful cases.

34 checkpoint/admission tests and a separate overlapping 13-test RPC/bridge batch
passed. Actual partial snapshot restoration was rejected with `snapshot rank/file
set mismatch`, and the persistent-outage signer journal was absent. Private raw
logs and PKI stay in the local archive; public test log copies trim whitespace.

## Same-task evidence

The recovering task trains to step 20, transfers the real snapshot over pinned
mTLS, suffers an actual mid-response TCP cut, retries within the original lease,
and resumes only the received snapshot to step 50. The final output crosses the
same path before publication and independent full-state replay. The driver then
closes the actual chain RPC socket before signing; the existing bounded read
reconnect policy obtains fresh finalized authorization. No authorization rule,
model setting or numerical tolerance is relaxed.

The durable sr25519 signer creates one intent. Finalized chain checks cover
lost delivery acknowledgement reconciliation, conflicting-intent rejection,
duplicate pending receipt submission, premature claim rejection, one successful
claim, rejected duplicate claim, receipt replay after payment and repeated refund.
The separate persistent-outage task suffers four TCP cuts, exhausts three read
retries, creates no receipt, cancels and waits for its original submission deadline
before refund. Partial checkpoint restoration is rejected. Local leases, retained
artifact obligations and chain role liabilities must all reach zero.

## Reproduction and boundaries

Use [the operator instructions](../experiments/network_acceptance/README.md)
and `scripts/general_lm_chain_smoke.py --suite wan`. The transfer bridge reuses
production mTLS and immutable read retry logic, but is an installed development
harness, not a production gang endpoint. It pins expected file hashes and binds
each transfer to job, unit, reservation, generation, attempt and coordinator epoch.
No training inputs, commands or TLS keys are installed on the Mac relay.

Earlier failed runs remain in the private archive. An unlisted Mac
Python interpreter's inbound relay stalled; the existing firewall-listed
`/usr/bin/python3` passed without changing firewall rules. Reusing a pruned chain
also exposed a harness provenance lookup at genesis; runtime version and WASM
hash now come from the same current finalized block, while genesis remains the
chain identity. A later signing authorization rejection was not explained by its
original boolean-only diagnostic. That task expired and was fully refunded,
without signature or payment. Its attempted manual resumption was not accepted
and is not shipped. The final campaign uses the existing read-only RPC recovery
and explicitly tests a real socket close before signing, with failure diagnostics.

Original CUDA baseline and all 16 pinned model/verifier modules remain unchanged.
No Rust was compiled on Mac, no paid machine was rented, and WSL/runner labels
were not changed. Only the dedicated development node was restarted after earlier
funded attempts were refunded; its data and chain identity were retained.

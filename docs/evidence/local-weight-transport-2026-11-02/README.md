# Local weight transfer acceptance — 2026-11-02

Implementation: `7adbe147cdc696ded2ef8c1ac55c436983faa321`.

Five real Mini ARM64 / WSL x86_64 CPU scenarios passed: synchronous forward,
reverse with delayed arrival, asynchronous stale-base delayed arrival, receiver
cache eviction with full retry, and no-common-base full transfer. Each worker
performed three local training steps. Uploads and snapshot downloads used SSH
through an operator relay; this is not direct-link throughput calibration.
All aggregate tensors matched the full-model reference exactly. Independent
negative cases rejected synchronous stale, asynchronous over-stale and wrong
training-root updates even when full packets were supplied. Corrupt packets
left the journal unchanged and exact retries were idempotent across processes.

Full Python regression on the pre-final-freeze snapshot: **2336 passed,
39 skipped**, excluding the project's separate e2e/IPFS suites. The final
`transfer_weights` target/context-freeze hardening and all related transport,
local aggregation, admission and manifest tests passed **75/75**. The two-host
snapshot preceded that last freeze-only hardening; the concurrent caller mutation
case is a unit regression, not a new real-device training claim. Skip details
are retained; optional service/GPU cases are not counted as passes.

The original CUDA checkpoint was read only. Its actual 50-to-51-step model
weights passed byte-exact encoding/decoding with the new codec: 47,714,261 bytes
full vs 27,897,201 bytes delta. This tests transport, not training verification.
Original checkpoint/config/data and rtol=1e-5 / atol=1e-6 were unchanged.
The under-execution (49 steps reported as 50) regression still passed.

These files are historical acceptance evidence, not a remote CI result.
Production asynchronous secure aggregation/settlement remains unsupported;
funded compute checkpoint v2 and FL12 are unchanged. No Mac Rust compilation was
invoked. PRs carrying `no-macos-rust` omit Mac wheel matrix entries; Linux and
Windows checks still run and omitted Mac platforms are not validated.

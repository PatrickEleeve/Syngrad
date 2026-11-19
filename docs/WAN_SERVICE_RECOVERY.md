# Worker polling and GPU rank recovery

This follow-up is based on PR #134 at `4dd6ce4f120eabf026034e55237f6f2c597ccf3b`.
It does not change the CUDA baseline, verifier tolerances, wire schemas, receipt
binding or settlement rules.

The production worker previously exited when its lease poll lost a connection.
The daemon now retries connection failures, timeouts and truncated successful
HTTP responses with exponential backoff capped at 30 seconds. It retains the
durable poll request ID, so a lost reply cannot silently acquire another attempt.
Each iteration still performs cancellation and expiry maintenance. Retry does
not extend an execution lease. An interrupted running execution still uses the
existing fail-closed heartbeat and cancellation rules.

Certificate, permission and protocol errors are not classified as transient
outages. A bounded HTTP response with fewer bytes than its declared length is
classified as transport failure; complete invalid JSON remains a protocol error.
The service acceptance harness uses the same daemon entry point as the CLI.

Regression coverage includes a lost lease reply with exactly one CPU execution,
bounded backoff with stable request identity, fatal security/protocol errors,
and a real local mutual-TLS connection returning a truncated HTTP 200 response.
These tests are not proof of a household-network production settlement run.

## Two-host GPU recovery

The opt-in CUDA resume mode lets torchrun restart both ranks once inside the
original OCI execution window. Each rank validates the same committed v2
midpoint snapshot. A fresh rendezvous store prevents a retry from joining the
previous process group. Half the configured execution budget bounds the first
continuation, including NCCL communicator startup. Only a completed continuation
publishes the final output directory. Missing or invalid checkpoints and expired
execution authority still fail closed. Independent replay starts from the
original inputs and retains the existing comparison policy.

On 2026-11-17, two Vast.ai RTX 3090 hosts each ran one NCCL rank. After both
persisted step 25 of the 50-step tiny GPT-2 task, a rank data link was cut for 91
seconds and dropped 130 TCP packets. Both ranks resumed from the same checkpoint
and completed step 50. Independent replay accepted the result. The Development
chain finalized one signed payment of 1 CMP, returned the 2 CMP balance, and
rejected a duplicate claim. An earlier outage exhausted the execution window.
That job received a full 3 CMP refund and produced no payment or signed intent.
The cleanup audit found zero outstanding obligations and both rentals were
destroyed after evidence capture.

See the [evidence summary](evidence/vast-gpu-disconnect-2026-11-17/acceptance.json)
for source and image digests, rank observations, finalized transaction hashes,
and the private archive checksums. This covers a controlled GPU data link fault
and Development-chain settlement. Household broadband, host loss, and production
asynchronous FL settlement remain outside the measured scope.

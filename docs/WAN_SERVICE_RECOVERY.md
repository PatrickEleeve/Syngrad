# Production worker polling recovery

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

Remaining acceptance: exercise a funded task through the production coordinator,
OCI worker, checkpoint recovery, independent replay, signed receipt and finalized
payment under network faults; separately exercise deadline refund and duplicate
payment rejection. Existing native WAN acceptance does not establish this full
production-service path. Production asynchronous FL settlement remains unsupported;
it requires a separately reviewed aggregation and audit protocol, not a shortcut
from the local asynchronous aggregator to payment.

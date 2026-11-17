# Network admission and recovery acceptance

This matrix separates network reachability, training correctness and entitlement
to payment. A reachable endpoint, a transferred checkpoint, or local aggregation
is never sufficient evidence to sign a training receipt.

| Path | Network admission | Disconnect behavior | Payment eligibility |
|---|---|---|---|
| Secure synchronous FL | Reachable authenticated aggregator and chain endpoints; complete updates/openings within round deadlines. No DDP gigabit floor. | Retry using the original identities and commitments; survivor/dropout and epoch rules remain authoritative. | Existing commit → mask → opening → propose → attest → settle loop only. |
| Experimental asynchronous FL | Whole-update budget, bounded staleness, durable update IDs; no per-step peer connectivity. | An acknowledged-lost update is resubmitted with the same ID; conflicting reuse is rejected. | **Unsupported** in production; the secure service rejects async mode. Local aggregation does not earn chain rewards. |
| DDP | All peers on an explicitly approved private fabric, authenticated control path, measured bidirectional data connectivity and exact workload budget. | Collective loss fails the gang; stop/fence before releasing resources. A new attempt may restore a bound checkpoint; joining an old collective is not recovery. | Independent re-execution and signed receipt under original funded terms, followed by chain settlement. Infrastructure failures remain inconclusive. |

The legacy 1000 Mbps / 5 ms performance profile is DDP-specific. Exact funded
ByteLM DDP communication budgets can admit slower links when the conservative
full-transfer and compute estimate fits the original lease and collective
limits. The budget does not grant public-IP, unreviewed tunnel or stale-topology
permission. Use the slower measured upload/download rate for the current
symmetric DDP measurement field; do not substitute advertised ISP download speed.

## Household and NAT scenarios

- An outbound-only FL worker can reach an accessible aggregator without accepting
  inbound peer connections. This still needs actual authenticated upload and
  protocol completion evidence; an SSH connection alone is not FL qualification.
- DDP behind NAT needs a reviewed private tunnel/relay connecting **every** peer.
  Reaching rank zero alone is insufficient. Raw public addresses and unreviewed
  network scopes continue to be rejected. CGNAT is not automatically supported
  merely because a cloud-to-cloud private overlay passed.
- Measure the actual routed path, including relay latency, packet loss and both
  bandwidth directions. Budget uncompressed fallback, checkpoint collection and
  independent verification; never rely on XOR compression savings for admission.
- A temporary checkpoint read disconnect may retry the same immutable offset.
  This does not restart a rank, renew a lease or authorize payment.
- A partition beyond the original lease requires stop/fence reconciliation and
  expiry/refund handling, not extending funded terms locally.

## Bounded checkpoint read recovery

The v2 collector shares three transient read retries across the entire collection,
with 0.25/0.5/1 second backoff. It checks the coordinator fence and original lease
before and after every request and before backoff. Existing per-request socket
timeouts still bound blocking I/O; a response arriving after lease expiry is
rejected. No response is promoted to a final training result by this mechanism.

Premature HTTP EOF is distinguished from a complete malformed JSON response using
Content-Length. Authentication/HTTP rejection, oversized responses, certificate
failure, malformed responses and chunk/member hash mismatches do not retry.
Every successful chunk retains task, member, offset and hash binding; whole-file
hashes and global checkpoint completeness remain mandatory.

## Evidence labels

`test_checkpoint_socket_recovery.py` exercises real TCP interruption of encrypted
mTLS checkpoint responses, real native torchrun/Gloo processes and two logical
agents. Funding and fence authorizers in that fixture are explicit test ports.
It is **not** a physical two-host, household NAT or real-chain payment test.

`test_checkpoint_network_recovery.py` covers shared retry exhaustion, lost fence,
lease expiry and nonretryable authentication/protocol errors. The existing
federated and admission suites cover durable update deduplication, staleness,
low-bandwidth budgets and rejection of production async settlement.

Record Linux namespace/netem experiments as **emulated**, actual household paths
as **measured**, and chain campaigns separately. Do not combine independent
successes into a claim that the full faulted network → training → receipt →
payment path passed. Real two-household CGNAT/relay operation remains NOT_RUN
until endpoints and actual route evidence are available.

The netem Gloo fixture retains explicit synthetic authorization/topology inputs;
its throughput shaping is not a scheduler measurement certificate. The NAT
probe uses synthetic bytes with the production read collector and cannot sign.
The finalized-chain reconciliation probe closes real RPC sockets only after
the training cases finish; it does not prove payment over a faulted household
training data path. These boundaries must survive summaries and PR descriptions.

## Recorded development campaign

[Machine-readable evidence](evidence/wan-recovery-2026-11-12/acceptance.json)
records the campaign against the unchanged baseline modules:

- 31 final focused checkpoint/admission tests; separate 63-test round-state,
  signer/RPC/admission batch. Counts overlap and are not summed.
- Five actual native Gloo/mTLS logical-agent tests passed with namespace netem
  (75 ms egress delay, 10 Mbps), including reverse startup and TCP interruption.
- The emulated NAT probe blocked unsolicited inbound traffic, showed nine SNAT
  flows, and transferred 600,000 exact bytes. With 5 Mbps shaping, 75 ms egress
  delay and an injected two-second TCP-reset rule, the same collection recovered
  after one repeated read in 17.97 seconds. The rule intercepted a real packet.
- Four real Development-chain general-model fault cases passed with 66 finalized
  transactions: signer SIGKILL, cancellation while pending, dispute/refund and
  reserved-expiry refund. Total payment was 2 CMP and refunds 10 CMP; escrow and
  role liabilities were zero.
- Eight actual RPC socket closes across those four terminal jobs recovered
  finalized reads. Eight further finalized transactions confirmed duplicate
  claims fail with `InvalidState` and repeated refunds leave the ledger unchanged.

Overall status remains **PARTIAL**, because these are separate bounded tests.
A later [coupled native CPU WAN campaign](WAN_PAID_TASK_ACCEPTANCE.md) now verifies
one actual faulted checkpoint/recovery task through independent replay, receipt
signing and payment, plus an outage/refund task. This does not qualify the OCI
production service path, real two-household CGNAT/relay routes, or a production
secure FL round under WAN faults; those remain **NOT_RUN**. Production asynchronous FL settlement
is **unsupported**, not a passing or merely skipped payment test. No new paid
instances were created; original CUDA settings and numerical tolerances were
unchanged and no Rust was compiled on Mac.

The first candidate's full CI exposed an existing reverse-start fixture race:
rank zero could not bind its rendezvous port (`EADDRINUSE`) before training.
The socket owner was not captured, but the fixture selected and immediately
released a port from the outgoing ephemeral pool. Tests now choose ports outside
that pool and retain per-user advisory reservations across concurrent pytest
processes. Two concurrent Linux processes each passed reverse startup and real
TCP-cut recovery; two allocator tests passed. This changes test infrastructure
only, without relaxing production timeouts, CUDA settings or verifier tolerances.
[Failure and regression evidence](evidence/wan-recovery-2026-11-12/ci-port-regression/).

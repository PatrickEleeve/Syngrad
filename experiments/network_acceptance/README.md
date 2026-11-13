# Network fault acceptance (development only)

Run on a Linux Docker host with the existing reviewed operator image and the
small `flchain-c-linux-net:20261102` tooling image. No Rust build is required.
The harness creates one dedicated bridge with Docker masquerading disabled and two forced routed address groups, a NAT router, a
synthetic mTLS source and an outbound-only client. No ports are published.

```sh
export FLCHAIN_NETWORK_PROBE_SOURCE=/absolute/checkout
export FLCHAIN_NETWORK_PROBE_ROOT=/absolute/new-empty-evidence-directory
timeout --signal=TERM --kill-after=15 500 \
  bash "$FLCHAIN_NETWORK_PROBE_SOURCE/experiments/network_acceptance/run_nat.sh"
```

The router installs binary Alpine `iproute2`/`iptables` packages. Its namespace
has NET_ADMIN, but the host namespace, firewall and qdiscs are untouched. Each
container expires after ten minutes; the script additionally removes its own
containers and networks on normal completion or a handled signal. On uncatchable
host/caller failure, inspect/remove only `flchain-wan-probe-*` networks after the
containers expire. The harness refuses existing names, rather than taking over
another run. Check the fixed 10.247.0.0/16 subnet are not in use before running.

Retain `nat-transfer.json`, inbound rejection, NAT/filter packet counters and
qdisc output. PKI/private keys under the evidence directory stay private.

**Scope:** real TCP and mTLS with the production v2 collector over emulated
stateful NAT, 75 ms delay per direction and 5 Mbps shaping. The data source and
checkpoint bytes are synthetic. No training, independent verifier, signature
or payment is present. A PASS here establishes transport reachability and byte
integrity only. See `docs/WAN_NETWORK_ACCEPTANCE.md` for the separate admission,
training and settlement requirements.

The pytest socket-recovery test separately runs real native CPU Gloo processes
and cuts an encrypted checkpoint response in transit. Its chain authorization
ports are fixtures; do not combine the two tests into a full paid WAN claim.

The one-bridge topology uses explicit /32 routes through the router and source NAT.
It avoids Docker inter-bridge isolation, without changing host firewall rules.
Server-to-client unsolicited traffic is forced through the same router and denied.
This is a controlled routed NAT simulation, not two physical residential routers.

After the existing `scripts/general_lm_chain_smoke.py --suite faults` campaign
has completed on a loopback Development node, check real socket reconnection
against its terminal jobs (never run two drivers with the same dev accounts):

```sh
python experiments/network_acceptance/reconcile_chain.py --allow-dev-keys \
  --url ws://127.0.0.1:29949 --cases /absolute/chain-faults/result.json \
  --output /absolute/new-reconnect-result.json
```

This closes the actual RPC socket before finalized reads, checks reconnection
preserves the terminal ledger, submits a duplicate claim expecting `InvalidState`,
and verifies repeated refund has no monetary effect. It does not inject a lost
transaction acknowledgement or claim that the training ran across the NAT probe.

Set `FLCHAIN_NETWORK_PROBE_DROP=1` for the combined NAT + netem + disconnect case.
After the first authenticated read arrives, the router rejects the flow with
TCP reset for two seconds. The probe must observe a repeated identical read and
still reconstruct all bytes exactly; `fault-counters.txt` records the injected
rule's packet counter. This does not relax certificate or hash checks.

## Coupled checkpoint recovery and Development settlement

`scripts/general_lm_chain_smoke.py --suite wan --wan-plan /private/plan.json`
adds two cases to the existing real-chain driver. The recovering case trains to
step 20, transfers that actual snapshot through the installed opaque relay,
resumes **only the received snapshot** to step 50, transfers the final output,
and supplies **only the received final output** to fresh replay and the durable
sr25519 signer. The normal finalized duplicate-submit, lost acknowledgement,
conflicting-intent, duplicate-claim and repeated-refund checks remain active.
The persistent-outage case exhausts the same three-read retry budget at step 20,
creates no receipt, cancels, waits for the original chain submission deadline,
and checks full refund plus rejected claims and repeated refund.

The acceptance bridge uses production `GangHTTPSClient` and its immutable-read
retry policy with the actual SQLite attempt/coordinator fence and original lease.
It pins the exact expected member list and hashes before transmission, binds the
transfer ID to job/unit/reservation/generation/attempt/epoch, and runs mTLS through
a relay which has no certificates or plaintext. This is an **operator harness**,
not a new production checkpoint API or a production gang launcher.

Run `experiments/network_acceptance/wan_relay.py` on the Mac using only stdlib
Python. Give it exact tailnet bind, allowed peer and upstream IPs, distinct
`--once-port` and `--always-port`, and a bounded `--seconds` (maximum 3600).
It logs actual encrypted-response TCP cuts; it does not change system routing,
firewall rules or qdiscs. The first port cuts once after 16 KB downstream; the
second cuts every large response. Capture its JSON log and verify one cut for
the recovery and four for retry exhaustion. Check connectivity before funding.

Install a private plan on the Linux training/verification host with `bind`,
`port`, `once_origin`, `always_origin`, `allowed_cidrs`, `server_cert`,
`server_key`, `client_cert`, `client_key`, `ca`, `server_sha256` and
`client_sha256`. Use fresh development PKI with the relay IP in the server SAN,
pin both certificates, and permit only the relay's exact `/32` control endpoint.
The certificate private keys stay on Linux; never upload the private plan/PKI.
Use an existing matching prebuilt Development node, `--allow-dev-keys`, a
loopback RPC URL and an external timeout. Run only one driver per dev account.

Scope: native CPU ranks and independent fresh replay run on Linux; the real
checkpoint data takes the two-host WAN path. This is not two-host WAN DDP, OCI
service admission, a separate physical verifier, production FL, real CGNAT
classification, or mainnet acceptance. Preserve source hashes, all transaction
receipts, checkpoint transfer hashes, relay cuts, final ledger/liabilities and
cleanup evidence; do not treat a reachable SSH connection as a passing task.

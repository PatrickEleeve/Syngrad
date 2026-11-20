# Public-testnet network/consensus acceptance

PASS covers **network/consensus acceptance only**, not safety for rewards.
Verdict and input-check outputs declare `scope: network-consensus-acceptance`
and `reward_bearing_admission: not assessed: separate operator restriction`.
Reward-bearing tasks stay restricted by operators; opening them requires B4
calibration plus matching verifiers. Neither the seed audit policy nor
`ComputeSettlement::Enabled == false` is a chainwide reward kill switch.

This read-only tool does not deploy nodes, provision keys, sign transactions,
enable rewards, or contact validators. It uses only the external observer's
HTTP(S) RPC. Delete its JSON files to undo the tooling. Never send it a keystore,
private key, seed, SURI, mnemonic, credential-bearing URL, or environment file.
Secret-looking JSON is rejected without printing its values; do not submit
secrets in the first place. No private material is needed or derived at runtime.

## Collect public inputs

At least **three independently operated validators** must agree on one frozen
raw genesis and fixed public TCP bootnodes. Each operator sends only:

* operator identity and public DNS hostname;
* account ID, Aura public key and GRANDPA public key, each `0x` + 64 hex digits;
* public libp2p peer ID.

The coordinator supplies the raw spec SHA-256 (hex without `0x`), expected
genesis block hash (not the file hash), bootnode multiaddrs, and a public approval
URL, approver, timezone-qualified approval timestamp and `real-acceptance`
purpose. The manifest requires `network.reward_bearing_admission` to be
`operator-restricted`: an operator declaration, not a chain-enforced control.
The independent
observer supplies its operator identity and stable peer ID. Preserve its node
identity and database across restart; do not submit its identity key to this tool.
Names are operator declarations, not cryptographic proof of independent control.
Review ownership and authorization out of band; different strings alone do not
establish independence. Single-operator setups do not count.

## Run from the external non-authority observer

Use a node built from the supported checkout, on the agreed raw spec, with the
fixed bootnodes. Provision it separately, outside this tooling. Restrict RPC
access; do not expose unsafe methods publicly. These commands require Python
and the checkout only (no additional packages):

```sh
python scripts/testnet_validator_acceptance.py template --out acceptance-manifest.json
# Replace every placeholder with the reviewed public values above.
python scripts/testnet_validator_acceptance.py check-inputs \
  --manifest acceptance-manifest.json --raw-spec chain-raw.json

python scripts/testnet_validator_acceptance.py observe \
  --manifest acceptance-manifest.json --rpc http://127.0.0.1:9944 \
  --label before --out before.json
# Restart the observer yourself, keeping its identity and data. Wait for resync
# and enough GRANDPA-finalized blocks to exceed min_finality_advance.
python scripts/testnet_validator_acceptance.py observe \
  --manifest acceptance-manifest.json --rpc http://127.0.0.1:9944 \
  --label after --out after.json
python scripts/testnet_validator_acceptance.py verdict \
  --manifest acceptance-manifest.json --raw-spec chain-raw.json \
  --observation before.json --observation after.json \
  --restart-between before,after --out acceptance-evidence.json
```

`check-inputs` without `--raw-spec` checks declarations only. For operational
acceptance, archive its **raw-spec** check output alongside the raw file,
manifest, observations and verdict. `verdict` requires the archived raw spec,
reruns its input/security checks, and records its SHA-256, which must match the
manifest. It binds observations to the canonical JSON manifest SHA-256 and
checks the actual observed genesis hash against the same manifest's expected
genesis hash. It does not derive a genesis block hash from raw storage.
Do not substitute a file hash for a
genesis block hash. The raw and observed `ComputeSettlement::Enabled` storage
values are recorded as informational only: missing, unknown or enabled values
do not gate network/consensus PASS. The production-spec checker still checks
all other policies, allowing the seed audit policy for this restricted testnet.
This is not reward-bearing admission approval or hardware calibration evidence.

## Acceptance criteria and limits

A PASS requires valid real-acceptance inputs, an independent non-authority
observer on the expected Live genesis, sufficient peers and no syncing at every
sample, all declared accounts in the finalized Session validator set (at least
three), exact finalized Aura and GRANDPA public-key sets matching the manifest
with no development keys, and increasing GRANDPA finality
between chronological samples. Thresholds cannot lower the three-validator
floor or allow zero peer/finality progress. RPC failures, missing data and
unknown required consensus data yield INCONCLUSIVE, not worker FAIL. Optional `system_peers`
may be unavailable; the required peer count comes from `system_health`.

Restart is **operator-declared**, not remotely proven. A verdict without
`--restart-between` covers discovery and finality only, not restart acceptance;
the full operational acceptance procedure above requires the declaration.
After the declared restart, the observer must retain its peer identity, finish
syncing, meet the peer threshold and exceed the pre-restart finalized height.
Retain operator restart logs separately. Observations are public, unsigned
evidence, not tamper-proof attestations or a continuous uptime/soak guarantee.

Disposable rehearsals, including the release-preflight Docker rehearsal, can
never produce acceptance: `purpose: rehearsal` yields NOT_ACCEPTANCE. Do not
relabel rehearsal identities as real operators. Well-known development accounts
and session keys, private/loopback/link-local bootnode IPs, duplicate operators
or identities, and an observer sharing validator identity are rejected.

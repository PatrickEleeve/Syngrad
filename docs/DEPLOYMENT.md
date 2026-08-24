# Multi-Machine Devnet Deployment (M1)

This guide takes FLChain from a single-machine Docker Compose stack to a
**private multi-machine devnet**: 3+ physical machines, each running a
validator node, with one aggregator and workers spread across the hosts —
and the 72-hour soak gate that closes the M1 milestone.

Scope note: this is the *devnet* configuration. It uses the `local` chain
spec's dev Aura authorities (Alice/Bob/Charlie) on a private, firewalled
network segment, with unique libp2p node keys per machine. A public testnet
additionally requires a custom chain spec with fresh authority keys, keystore
provisioning (`author_rotateKeys`/`session.setKeys`), TLS on the aggregator, and
non-dev worker accounts — all covered in **"Public Testnet Node Operators (M8)"**
at the end of this document.

## Topology

The reference 3-machine layout:

| Machine | Roles | Runs |
|---|---|---|
| machine-a | validator + aggregator + worker | node (`--alice`), aggregator, worker |
| machine-b | validator + worker | node (`--bob`), worker |
| machine-c | validator + worker | node (`--charlie`), worker |

Every machine runs the same compose file (`docker/docker-compose.host.yml`);
roles are selected per host by `COMPOSE_PROFILES` in its generated `.env`.

### Heterogeneous hardware (macOS + Windows)

The stack is Docker-only per host, so mixed operating systems and CPU
architectures work: the base images (`rust`, `debian`, `python` official
images) are multi-arch and each host **builds its own image natively** —
arm64 on Apple Silicon, amd64 on Windows/WSL2. A worked mapping for a
Mac mini + Windows PC + MacBook Pro fleet:

| Machine | Assign as | Why |
|---|---|---|
| Mac mini | machine-a (`--alice` + aggregator + worker) | most likely to be always-on; aggregator belongs on the most reliable host |
| Windows PC | machine-b (`--bob` + worker) | Docker Desktop with the WSL2 backend; run the compose command from a WSL2 shell against a repo checkout **inside the WSL2 filesystem** (bind mounts from `/mnt/c` are slow and break file modes) |
| MacBook Pro | machine-c (`--charlie` + worker) | fine as the third voter, but see the sleep warning below |

Per-OS notes:

- **macOS (both Macs)**: install Docker Desktop (or Colima). The machine
  must not sleep for the entire soak: either System Settings → Energy →
  "Prevent automatic sleeping", or run `caffeinate -dims` in a spare
  terminal for the duration. On the MacBook specifically, closed-lid
  operation requires connected power; simplest is lid open + `caffeinate`.
- **Windows**: Docker Desktop with WSL2 backend. Add a Windows Defender
  Firewall inbound rule for 30333/tcp restricted to the other two machines'
  IPs, and disable sleep in Power settings. Copy the host bundle into the
  WSL2 home directory (`\\wsl$\...` or `scp` into WSL2), not onto `C:`.
- **All three voters must stay up**: GRANDPA finality needs >2/3 of the
  3 genesis voters, so *any one machine sleeping stalls finality
  chain-wide* (blocks keep being authored — only the soak gate's
  `finality` criterion makes this visible). During churn testing, restart
  **worker** containers, never the node containers.

### One raw chain spec for mixed architectures (required)

WASM runtime builds are **not reproducible across CPU architectures**: the
same commit compiled natively on arm64 (Apple Silicon) and on x86 produces
byte-different runtime WASM, hence **different genesis hashes**, and nodes
built on different architectures refuse to peer ("genesis mismatch" /
zero peers even with correct bootnodes). This bit the real macOS + Windows
deployment above.

The fix is to freeze genesis once: **one host** exports the raw chain spec
and **every host** (including the exporter) starts from that file instead
of regenerating `--chain local` locally.

On one machine, after its image is built:

```bash
docker compose -f flchain/docker/docker-compose.host.yml --env-file .env \
  run --rm --no-deps --entrypoint flchain-node node \
  build-spec --chain local --raw > local-raw.json
```

Copy `local-raw.json` next to each host's `.env` (same directory as
`node.key`), then start every host with the
`docker/docker-compose.spec.yml` overlay, which mounts the file at
`/spec/local-raw.json`, and point `FLCHAIN_CHAIN_SPEC` at it (in the
`.env` or inline):

```bash
FLCHAIN_CHAIN_SPEC=/spec/local-raw.json \
docker compose -f flchain/docker/docker-compose.host.yml \
  -f flchain/docker/docker-compose.spec.yml --env-file .env up -d --build
```

A raw spec embeds the runtime WASM, so all hosts also run the *exporter's*
runtime build regardless of local architecture. If a node already synced
with a mismatched genesis, wipe its chain data first
(`docker compose ... down -v` on that host) before restarting with the
shared spec.

## 1. Generate per-host bundles (one machine, once)

```bash
python scripts/gen_deployment.py --out deploy \
    --host machine-a=10.0.0.1:vaw \
    --host machine-b=10.0.0.2:vw \
    --host machine-c=10.0.0.3:vw
```

Roles: `v` validator, `a` aggregator (exactly one host), `w` worker.
Addresses are whatever the *other* machines can reach — private IPs, VPN
addresses, or DNS names.

This writes, per host:

- `deploy/<host>/node.key` — a unique ed25519 libp2p node key (mode 0600);
- `deploy/<host>/.env` — chain spec, authority flag, `--node-key-file`,
  `--bootnodes` **and** `--reserved-nodes` multiaddrs of every **other** host
  (peer ids are derived locally from the generated keys, so no start-once
  bootstrap step), role profiles, the shared `AGGREGATOR_AUTH_TOKEN`, and
  per-worker dev signer accounts;

> **Peer resilience.** `--bootnodes` only seeds discovery at startup; a link
> that drops later (e.g. after a transient ban) is not redialed and the node
> can sit at a reduced peer count (the "machine-b stuck at peers=1" symptom).
> Every other host is therefore also declared a `--reserved-node` — a
> persistent peer Substrate continuously redials and exempts from peer-slot
> limits — so the fixed devnet mesh self-heals. Changing the reserved set
> requires regenerating each `.env` and restarting the nodes. Because the
> clock-skew bans that trigger this are worsened by drift on a heterogeneous
> fleet, also run NTP/`w32time` on every machine.
- `deploy/manifest.json` — names, addresses, peer ids (no secrets).

Treat each host directory as secret material (the node key and the shared
aggregator token): copy it only to its machine, e.g.
`scp -r deploy/machine-b user@10.0.0.2:~/flchain-host/`.

## 2. Firewall

Before starting anything, on every machine:

- **p2p port** (default 30333/tcp): allow **only** the other devnet machines.
- **aggregator port** (default 8080/tcp, machine-a only): allow only the
  worker machines. The devnet default runs gRPC without TLS
  (`FLCHAIN_ALLOW_INSECURE_GRPC=1`), which is acceptable **only** behind
  this firewall; set `TLS_CERT_PATH`/`TLS_KEY_PATH` to remove the exception.
- **RPC** (9944) and node metrics (9615) stay loopback-bound; use SSH
  tunnels (`ssh -L 9944:127.0.0.1:9944 machine-a`) for remote access.

## 3. Start each host

On each machine, from the directory holding that host's `.env` and
`node.key` (clone the repo alongside or point `-f` at a checkout):

```bash
docker compose -f flchain/docker/docker-compose.host.yml --env-file .env up -d --build
```

Verify from any machine (tunnelled RPC):

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"system_health","params":[]}' \
  http://127.0.0.1:9944
# expect "peers": 2 on a 3-machine devnet
```

GRANDPA finality needs **more than 2/3** of the three genesis voters
(Alice/Bob/Charlie) online: with all 3 machines up, `chain_getFinalizedHead`
tracks the best block within a few blocks; with only 2 of 3, blocks keep
being authored but finality stalls — the soak gate's `finality` criterion
catches exactly this.

Then deploy the training task once (any machine, against its local node):

```bash
python scripts/gen_params.py --out params.json          # shared VSS params
python scripts/deploy_task.py --rpc ws://127.0.0.1:9944 --params-file params.json
```

The aggregator must serve the same params: set `FLCHAIN_PARAMS_FILE` for the
aggregator container to a mounted copy of `params.json`.

## 4. The 72-hour soak gate

M1 closes when the devnet survives 72 hours of continuous operation —
including worker churn — with blocks always progressing, epochs advancing,
and rewards actually settling.

**Collector** — run for the whole soak, on any machine (survives node
restarts; a failed poll retries rather than exiting):

```bash
python scripts/soak_check.py collect \
    --rpc ws://127.0.0.1:9944 --task-id 0 \
    --workers //Alice //Bob //Charlie \
    --interval 60 --out soak.jsonl
```

**Churn testing** — during the run, periodically stop and restart worker
containers (`docker compose stop worker` / `start worker`) on different
machines. The V2 round deadline (`AGGREGATOR_V2_ROUND_DEADLINE_SECONDS`,
default 120 in the host compose) lets rounds finalize over the surviving
2/3 quorum while a worker is down.

**Gate** — after (or at any point during) the run:

```bash
python scripts/soak_check.py gate --file soak.jsonl --min-hours 72
```

The 72-hour threshold closes the local M1 gate. Before promoting a public
testnet release, keep the same collector running for seven days and apply the
stricter handoff gate:

```bash
python scripts/soak_check.py gate --file public-testnet-soak.jsonl --min-hours 168
```

Exit code 0 means the gate passes. Criteria, each reported explicitly:

| Criterion | Pass condition |
|---|---|
| duration | ≥ 72h of samples |
| sampling-continuity | no collector gap > 600s (the run was actually observed) |
| block-production | best block never stalls > 300s |
| connectivity | connected peers never below 1 |
| finality | GRANDPA finalized head advanced; best-to-finalized lag ≤ 120 blocks |
| epoch-progress | the task epoch advanced during the run |
| economics | total worker reward balance grew (settlement ran) |
| slashes | informational — churn legitimately produces slashes |

**M1 was passed on 2026-07-12** (73 h run, 4401 samples). For the full verdict,
the three-run history, every incident + fix, the self-healing architecture, and
the carried-forward issues, see [SOAK_M1_RESULTS.md](SOAK_M1_RESULTS.md). Read it
before a future soak — it documents the DHCP/finality void, the websocket-wedge
freeze class, and why the acceptance runner must run detached from any session.

## Troubleshooting

- **Peers stay at 0**: check the firewall on 30333 and that
  `--bootnodes` in `FLCHAIN_NODE_EXTRA_ARGS` carries the other machines'
  *reachable* addresses; peer ids are printed by
  `gen_deployment.py` and recorded in `deploy/manifest.json`.
- **Node refuses to start with authority flags**: the entrypoint's
  production preflight rejects dev authorities — the generated `.env` sets
  `FLCHAIN_DEPLOYMENT_MODE=devnet` on purpose; do not set `production` with
  this configuration.
- **Workers can't reach the aggregator**: `AGGREGATOR_URL` in each worker
  host's `.env` points at the aggregator machine's address — verify the
  8080 firewall allowance and that both sides share the same
  `AGGREGATOR_AUTH_TOKEN` (regenerate the whole deployment rather than
  editing tokens by hand).
- **Gate fails on economics**: confirm the settlement driver is running
  (`scripts/run_experiment.py --settle` cadence, or your operator loop) —
  rewards only move when epochs are settled, not merely when commitments
  verify.

---

# Public Testnet Node Operators (M8)

The devnet above uses the fixed dev authority set (`--chain local`). A **public
testnet** replaces those with operator-supplied validators, a production
security posture, and open peering. This section covers onboarding a validator,
running the aggregator + verifier sidecar, the faucet, monitoring, and the
emergency pause/rollback lever. See `docs/RELEASE.md` for the deprecation &
rollback strategy and `docs/DEPLOYMENT_SECURITY.md` for the hardening checklist.

## 1. Production chain spec

Build the public-testnet spec from the in-code builder, which already carries
the production security flags (strict RSA params, no unattested-finalize bridge,
an explicit on-chain DP budget) and reads bootnodes + telemetry from the
environment:

```bash
# REQUIRED (HIGH-1): the builder refuses well-known dev seeds, published
# BIP39 fixtures, and every `//`-prefixed SURI, and fails closed without
# operator-supplied keys. Use `0x$(openssl rand -hex 32)` or a fresh
# unused mnemonic — never `test test … junk` / `abandon … about`.
export FLCHAIN_TESTNET_SUDO_SEED="<sudo mnemonic or 0x-hex SURI>"
export FLCHAIN_TESTNET_VALIDATOR_SEEDS="<validator-0 seed>,<validator-1 seed>,<validator-2 seed>"

# Optional: bake bootnodes + telemetry into the spec (also settable per-node
# on the CLI). Comma-separated multiaddrs; telemetry verbosity 0..=9.
export FLCHAIN_BOOTNODES="/dns/boot-0.testnet.flchain.io/tcp/30333/p2p/12D3Koo...,/dns/boot-1.testnet.flchain.io/tcp/30333/p2p/12D3Koo..."
export FLCHAIN_TELEMETRY_URL="wss://telemetry.polkadot.io/submit/"
export FLCHAIN_TELEMETRY_VERBOSITY=0

flchain-node build-spec --chain testnet --raw > testnet-raw.json
```

`--chain testnet` (alias `public_testnet`) resolves to
`chain_spec::public_testnet_config()`. Unlike the dev/local specs, the builder
**rejects** the well-known dev seeds (`//Alice`, `//Bob`, ...), the Substrate
dev phrase, and published BIP39 test vectors (`test test … junk`,
`abandon … about`, and the other Trezor/spec fixtures). Those private keys
are public, so a `ChainType::Live` genesis governed by them could be
upgraded or stalled by anyone. Generate operator keys with
`openssl rand -hex 32` (prefix `0x`) or a fresh unused mnemonic — never a
phrase from a BIP39 test file. The deployer supplies the sudo and validator
keys via the environment variables above; the resulting raw spec carries the
rotated production keys directly. Freeze **one** raw spec and ship it to every
node (same reasoning as the devnet "one raw chain spec for mixed architectures"
section above). Each validator node inserts its own key with
`flchain-node key insert --key-type aura|gran --suri <its seed>`.

> **Bootnodes and telemetry wiring.** `FLCHAIN_BOOTNODES` is fully honored — the
> network layer dials the spec's boot nodes at startup (and `--bootnodes` on the
> CLI still works as before). When the resolved chain spec contains telemetry
> endpoints, `chain/node/src/service.rs` starts a telemetry worker and connects
> the client, Aura, GRANDPA, and standard service tasks to it. No worker is
> started when the endpoint list is empty.

**Validate the production policy before shipping** — CI runs this on
`chain/specs/production-genesis-patch.json`, and you should run it on your
spec's genesis patch too:

```bash
python scripts/check_prod_spec.py testnet-raw.json
# exit 0 = structurally valid production security posture. It enforces:
#   flPow.allowInsecureDemoParams  == false (or absent → strict default)
#   aggregation.allowUnattestedFinalize == false (MUST be present + false)
#   flPow.dpBudgetLimitMilli       present and > 0
#   flPow.defaultAuditPolicy       present with non-degenerate fields
```

A raw spec stores these as SCALE values at the `FlPow/AllowDemoParams`,
`Aggregation/AllowUnattested`, and `FlPow/DpBudgetLimit` storage keys; the
checker validates both the patch and raw layouts.

The checker validates structure, not provenance: it cannot prove that PoTT
epsilon or the two fingerprints came from representative fleet calibration.
The checked-in patch contains a public-testnet seed policy. Replace it with
the measured deployment policy described by the fleet-calibration launch
blocker in `docs/PRODUCTION_READINESS.md` before treating the generated spec
as production-ready.

## 2. Validator onboarding

A new validator joins in three steps (node running against the shared spec):

1. **Generate session keys in the node keystore** (Aura sr25519 + GRANDPA
   ed25519), via the local RPC:

   ```bash
   curl -s -H 'Content-Type: application/json' \
     --data '{"jsonrpc":"2.0","id":1,"method":"author_rotateKeys","params":[]}' \
     http://127.0.0.1:9944
   # returns 0x<aura||grandpa> — the concatenated public session keys
   ```

2. **Associate the keys with your account on-chain** — sign `session.setKeys`
   from your validator (stash) account with the `rotateKeys` output and an empty
   proof:

   ```
   session.setKeys(keys = 0x<from rotateKeys>, proof = 0x)
   ```

3. **Register as a DPoS candidate** so the election can pick you up — self-signed
   `dpos.register_candidate`; a self-registration MUST pass `reputation = 0`
   (self-reported reputation is rejected), and `stake >= MinCandidateStake`:

   ```
   dpos.register_candidate(delegate_id = <your AccountId>, stake = <planck>, reputation = 0)
   ```

   Delegators can then `dpos.delegate(...)` to you; the top-N by stake are
   elected each session (`dpos.run_election` / the periodic session rotation
   promotes candidates into the Aura+GRANDPA authority set). Leave gracefully
   with `dpos.unregister_candidate` → `dpos.withdraw_unbonded` after the
   unbonding delay.

Keep the keystore (`--keystore-path`) and the stash key offline-backed; losing
the session keys just means re-running `rotateKeys` + `setKeys`, but losing the
stash key loses the stake.

## 3. Aggregator + verifier sidecar

Exactly one bonded aggregator leads each round; additional bonded aggregators
provide failover (leader rotates on timeout/challenge). Per aggregator host:

- **Bond + advertise**: `task_registry.bond_aggregator(endpoint = Some(<gRPC
  url>))` reserves `MinAggregatorBond` and publishes the endpoint workers resolve
  from chain. Serve gRPC over TLS in production (`TLS_CERT_PATH`/`TLS_KEY_PATH`);
  the devnet insecure exception (`FLCHAIN_ALLOW_INSECURE_GRPC=1`) must be unset.
- **Run the aggregator** (`docker/Dockerfile.aggregator`) with the shared VSS
  params (`FLCHAIN_PARAMS_FILE`), the round-deadline env, and its signer.
- **Run the verifier sidecar** (`scripts/verifier_loop.py`) — it independently
  re-derives the round seed, fetches the DA manifest from the object store, and
  re-checks the aggregate sketch, submitting `attest_round` votes and
  `submit_round_challenge` evidence. Pair it with `scripts/auditor_settle_loop.py`
  to drive `settle_round`.

## 4. Environment matrix

| Variable | Used by | Meaning |
|---|---|---|
| `CHAIN_RPC_URL` | all clients | node RPC (`ws://node:9944`) |
| `CHAIN_SIGNER_URI` | worker/aggregator/verifier | account seed/URI; required, dev keys gated by `CHAIN_ALLOW_DEV_KEYS=1` |
| `FLCHAIN_BOOTNODES` | chain spec / node | comma-separated `--bootnodes` multiaddrs |
| `FLCHAIN_TELEMETRY_URL` / `FLCHAIN_TELEMETRY_VERBOSITY` | chain spec / node | telemetry submit endpoint + verbosity 0..=9 |
| `FLCHAIN_PARAMS_FILE` | aggregator/worker | shared VSS public params (`scripts/gen_params.py`) |
| `FAUCET_SIGNER_URI` | faucet | funded faucet account (falls back to `CHAIN_SIGNER_URI`) |
| `FAUCET_AMOUNT_PLANCKS`, `FAUCET_COOLDOWN_SECONDS`, `FAUCET_GLOBAL_LIMIT`, `FAUCET_GLOBAL_WINDOW_SECONDS`, `FAUCET_STATE_PATH` | faucet | dispense amount + rate limits + persistence |
| `FLCHAIN_OPS_REPORT_PATH` | aggregator/verifier/storage-health/monitor | Shared JSON ops report feeding the M8 Prometheus metrics |
| `VERIFIER_DA_BACKEND` | verifier | Optional metric label for `VERIFIER_DA_URL` (defaults to `s3`; directory fetchers use `local`) |

## 5. Faucet

`scripts/faucet.py` dispenses testnet tokens with a persisted per-address
cooldown (default 1 / 12 h) and a global sliding-window cap (default 200 / h). It
is import-light (no torch), guards the `substrate-interface` import, and reuses
the `chain_client` signing pattern:

```bash
FAUCET_SIGNER_URI="//FaucetAcct" CHAIN_ALLOW_DEV_KEYS=1 \
CHAIN_RPC_URL="ws://127.0.0.1:9944" \
python scripts/faucet.py --serve --host 0.0.0.0 --port 9109
# request:  curl -s "http://<host>:9109/drip?address=<ss58>"
#           curl -s -X POST http://<host>:9109/drip -d '{"address":"<ss58>"}'
```

Rate-limit state persists to `FAUCET_STATE_PATH` so cooldowns survive restarts.
Fund the faucet account generously and put the endpoint behind a reverse proxy /
CAPTCHA for a public deployment.

## 6. Monitoring

`scripts/monitor.py --serve-metrics` exposes Prometheus metrics on `:9108`
(`docker/prometheus.yml` scrapes it; `docker/grafana-dashboard.json` includes an
"M8 Release Surface" panel row). On-chain gauges (active rounds, DP budget cap)
come straight from chain storage. The richer M8 operational metrics — round
timeouts/retries/challenges, attestation participation, aggregator
failover/slash counts, sketch mismatches, chunk throughput, S3/IPFS
availability, checkpoint recovery, reward/slash accounting, DP budget consumed —
are read from an **ops-report JSON** written by the aggregator/verifier/object-
store health sidecars and pointed to by `FLCHAIN_OPS_REPORT_PATH` (schema:
`_M8_COUNTER_FIELDS` / `_M8_GAUGE_FIELDS` in `scripts/monitor.py`).

The writers are live rather than placeholders. The aggregator records accepted
chunk throughput, upload/opening phase durations, deadline timeouts, sketch
mismatches, checkpoint recovery, and the availability observed during
checkpoint/DA writes. The verifier records rejected sketch proposals, exactly
observed challenge transitions, and independent DA-read availability.
Production challenge totals still come from the chain-event indexer because an
RPC submission returns only its extrinsic hash; post-state inference would
double-count concurrent votes. The writers merge their partial snapshots under
an advisory cross-process lock and publish with an atomic rename, so the
monitor never reads a half-written document. Schema v2 records a timestamp for
every scalar or labeled observation. The exporter omits gauges older than
`FLCHAIN_OPS_GAUGE_STALE_SECONDS` (120 seconds by default), allowing Prometheus
to mark a dead producer's last value stale while preserving cumulative
counters. Keys that a component cannot authoritatively observe remain absent
instead of being filled with synthetic zeroes.

Run the independent storage probe once or as a sidecar to keep availability
fresh even when no round is writing a checkpoint:

```bash
export FLCHAIN_OPS_REPORT_PATH=/var/lib/flchain-ops/ops.json
flchain-ops-health
flchain-ops-health --watch --interval 30
```

The Docker `monitoring` profile starts this as the `ops-health` service and
mounts `ops-report-data` read-write there alongside the aggregator/verifier;
the monitor mounts the same report read-only. Configure `FLCHAIN_OBJECT_STORE`
and its `FLCHAIN_S3_*` settings and/or `CHECKPOINT_BACKEND` + `IPFS_API_URL`
once; Compose passes the same environment to the aggregator and sidecar. The
default `auto` checkpoint backend uses the shared persistent
`checkpoint-data` volume when IPFS is unavailable. Filesystem-local DA stores
still need their data directory mounted at the same path in both containers.
Probe labels include their role, for example
`storage-health:object-store:s3` and `storage-health:checkpoint:ipfs`, so two
backends with the same implementation name cannot overwrite each other.

Counters that require historical chain-event indexing (retries, failovers,
slashing/reward totals, and DP-budget consumption) remain optional report keys
until the production indexer is deployed.

## 7. Emergency pause & rollback

The aggregation pallet ships a governance kill-switch for the round cadence
(spec 17):

```
aggregation.set_paused(true)    # Root/governance — freeze new rounds
aggregation.set_paused(false)   # resume
```

While paused, `crank_round` opens **no new round and no new attempt** (returns
`Error::Paused`), so no fresh training round starts — but already-live rounds
still run their leader/committee phase calls and can `settle_round` /
`prune_round`, so in-flight work drains cleanly. This is the first action of any
incident response or runtime rollback: pause, let the chain quiesce, enact the
WASM swap (`system.setCode` / `authorizeUpgrade`), confirm the head advances on
the target `spec_version`, then unpause. Because M8 is purely additive, a
17→16 rollback is layout-safe (see `docs/RELEASE.md` → "Per-milestone
spec_version rollback"). Before mainnet, move Root behind a multisig+timelock
with `set_paused` on a fast emergency track (see `docs/RELEASE.md` → "Emergency
governance").

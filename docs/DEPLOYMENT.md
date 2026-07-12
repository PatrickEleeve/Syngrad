# Multi-Machine Devnet Deployment (M1)

This guide takes FLChain from a single-machine Docker Compose stack to a
**private multi-machine devnet**: 3+ physical machines, each running a
validator node, with one aggregator and workers spread across the hosts —
and the 72-hour soak gate that closes the M1 milestone.

Scope note: this is the *devnet* configuration. It uses the `local` chain
spec's dev Aura authorities (Alice/Bob/Charlie) on a private, firewalled
network segment, with unique libp2p node keys per machine. A public testnet
additionally requires a custom chain spec with fresh authority keys,
keystore provisioning (`key insert`), TLS on the aggregator, and non-dev
worker accounts — tracked as M2 work.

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

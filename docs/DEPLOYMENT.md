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

For the reward-free public network's independent-validator and external-observer
gate, use [Testnet validator acceptance](TESTNET_VALIDATOR_ACCEPTANCE.md).

> **Release status:** The compose files and setup scripts pin `v0.5.0`, the
> release prepared for the runtime spec 54 / FL protocol 13 no-reward candidate
> (ADR 0088, matching `protocol/current-capabilities.json`). Prebuilt pulls
> require the published `v0.5.0` GitHub Release and public GHCR images; when
> running from source before the release is published or when testing local
> changes, build images on each host as described in
> [Building from source](#building-from-source-current-deployment-path) and
> omit `pull` from the commands below.

## Topology

The reference 3-machine layout:

| Machine | Roles | Runs |
|---|---|---|
| machine-a | validator + aggregator + worker + verifier | node (`--alice`), aggregator, worker, verifier |
| machine-b | validator + worker + verifier | node (`--bob`), worker, verifier |
| machine-c | validator + worker + verifier | node (`--charlie`), worker, verifier |

Every machine runs the same compose file (`docker/docker-compose.host.yml`);
roles are selected per host by `COMPOSE_PROFILES` in its generated `.env`.

This multi-host guide uses the multi-architecture node image and is therefore
the portable Linux path. The optional standalone GNU/Linux node asset has an
explicit minimum ABI: glibc 2.35 on x86_64 and glibc 2.39 on aarch64. The
installer rejects musl, unknown libc implementations, and older glibc before
download; do not copy an Ubuntu-built raw binary around that check.

### Heterogeneous hardware (macOS + Windows)

The development stack is Docker-only per host, so mixed operating systems and
CPU architectures work. Every host pulls the same fixed FLChain release tag;
the registry selects its arm64 or amd64 image, and the host does not compile
the project. Do not add the developer build overlay to this deployment once a
release is published; until then it is the only way to obtain images (see
[Building from source](#building-from-source-current-deployment-path)). A
calibrated production PoTT profile goes further: production workers and
verifiers use the same digest-qualified image through the calibrated compose
overlays described below. A worked development mapping for a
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

On one machine, after pulling the fixed release image:

```bash
FLCHAIN_NODE_KEY_HOST_PATH="$PWD/node.key" \
docker compose -f flchain/docker/docker-compose.host.yml --env-file .env \
  pull node

FLCHAIN_NODE_KEY_HOST_PATH="$PWD/node.key" \
docker compose -f flchain/docker/docker-compose.host.yml --env-file .env \
  run --rm --no-deps --entrypoint flchain-node node \
  build-spec --chain local --raw > local-raw.json
```

Copy `local-raw.json` next to each host's `.env` (same directory as
`node.key`), then start every host with the
`docker/docker-compose.spec.yml` overlay, which mounts the file at
`/spec/chain-raw.json`. Set `FLCHAIN_CHAIN_SPEC_HOST_PATH` to the file's
absolute host path; Compose-relative paths otherwise resolve against the
Compose project and are easy to misdirect:

```bash
FLCHAIN_CHAIN_SPEC_HOST_PATH="$PWD/local-raw.json" \
FLCHAIN_NODE_KEY_HOST_PATH="$PWD/node.key" \
FLCHAIN_CHAIN_SPEC=/spec/chain-raw.json \
docker compose -f flchain/docker/docker-compose.host.yml \
  -f flchain/docker/docker-compose.spec.yml --env-file .env \
  up -d --no-build
```

A raw spec embeds the runtime WASM, so all hosts also run the *exporter's*
runtime build regardless of local architecture. If a node already synced
with a mismatched genesis, wipe its chain data first
(`docker compose ... down -v` on that host) before restarting with the
shared spec.

## Building from source (current deployment path)

**The source / local-image build is the currently supported deployment
path.** No release is published, so every host builds its own images from the
same checkout with the build overlay. Local builds get `flchain-local-*:dev`
tags, so they can never shadow a verified release image.

```bash
# Single host (node + aggregator + worker), from the repository root.
# Build one image at a time (see the memory note below).
for service in node aggregator worker; do
  docker compose --env-file docker/compose.env.example \
    -f docker/docker-compose.yml -f docker/docker-compose.build.yml \
    build "$service"
done
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml -f docker/docker-compose.build.yml \
  up -d --no-build node aggregator worker

# Multi-host devnet: same idea with the per-host files.
docker compose -f flchain/docker/docker-compose.host.yml \
  -f flchain/docker/docker-compose.host.build.yml --env-file .env build
```

Build the node and Python images one at a time on small Docker VMs: the
node's release build is the memory peak, and Compose otherwise builds the
services in parallel. Because a raw spec embeds the runtime WASM, hosts that
built on different CPU architectures must still share one exported raw chain
spec (see above).

Notes for the single-host stack:

- **Chain spec.** `docker/compose.env.example` selects `FLCHAIN_CHAIN_SPEC=dev`.
  The `local` spec has three Aura authorities (Alice/Bob/Charlie) and the node
  runs with `force_authoring=false`, so a lone `local` node with 0 peers treats
  itself as offline and never authors (it idles at block #0). Use `local` only
  with `--profile multi-validator` (or `scripts/local_multinode_lowmem.sh`,
  whose env file already sets it), where the validators peer with each other.
- **Ports.** `FLCHAIN_RPC_PORT`, `FLCHAIN_P2P_PORT` and
  `FLCHAIN_NODE_PROMETHEUS_PORT` choose only the host-published ports; inside
  the Compose network the node always listens on 9944/30333/9615.
- **Project name.** Compose names the project after the directory holding the
  first compose file, which is `docker` for every FLChain checkout. Two
  checkouts on one machine therefore share containers *and volumes*: an `up`
  from the second checkout recreates the first one's containers and reuses its
  chain data. Give each checkout or experiment its own name with
  `docker compose -p <name> ...` (and the same `-p` on every later command).
  The default is unchanged so existing deployments keep their volumes.

### Restricted-network image builds

Where Docker Hub, `static.crates.io` or `files.pythonhosted.org` are
unreachable, these opt-in build arguments point the builds at mirrors. They
are passed through both build overlays and are **empty by default**; empty
values write no Cargo config and export no pip index, so default, CI and
release builds are unchanged.

| Variable | Effect | Format |
|---|---|---|
| `FLCHAIN_CARGO_REGISTRY_MIRROR` | Replaces crates.io in the builder stage's `$CARGO_HOME/config.toml` | `sparse+https://…` or `https://…` |
| `FLCHAIN_CARGO_BUILD_JOBS` | Caps Cargo parallelism (`build.jobs`) to bound builder memory | positive integer |
| `FLCHAIN_PIP_INDEX_URL` | Exported as `PIP_INDEX_URL` for every `pip install` | `https://…/simple` |
| `PYTORCH_EXTRA_INDEX_URL` | Index for the amd64 CPU Torch wheel, which `FLCHAIN_PIP_INDEX_URL` does **not** cover (that install passes `--index-url` explicitly). Default `https://download.pytorch.org/whl/cpu`; set it to a reachable mirror of that index when the host is blocked | `https://…/whl/cpu` |

The Cargo settings exist only in builder stages, which never reach a runtime
image. Debian packages already use the `DEBIAN_MIRROR` /
`DEBIAN_SECURITY_MIRROR` build arguments. Example with mirrors reachable from
mainland China (substitute your own):

```bash
export FLCHAIN_CARGO_REGISTRY_MIRROR=sparse+https://rsproxy.cn/index/
export FLCHAIN_CARGO_BUILD_JOBS=4
export FLCHAIN_PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple
for service in node aggregator worker; do
  docker compose --env-file docker/compose.env.example \
    -f docker/docker-compose.yml -f docker/docker-compose.build.yml \
    build "$service"
done
```

The base images (`rust:1.96.1-bookworm`, `python:3.13-slim-bookworm`,
`debian:bookworm-slim`) must still come from a registry the Docker daemon can
reach. Configure a registry mirror in Docker's daemon settings, or
`docker pull` / `docker load` them from a host that can. Do not substitute a
different Rust version: `rust-toolchain.toml` pins 1.96.1 because older
compilers ICE on the runtime WASM.

## 1. Generate per-host bundles (one machine, once)

```bash
python scripts/gen_deployment.py --out deploy \
    --host machine-a=10.0.0.1:vawr \
    --host machine-b=10.0.0.2:vwr \
    --host machine-c=10.0.0.3:vwr
```

Roles: `v` validator, `a` aggregator (exactly one host), `w` worker, and `r`
verifier. In generated devnet bundles `r` requires `v`; the generator assigns
the verifier its co-located validator identity and chooses worker identities
from the remaining funded accounts so independent processes do not race one
account nonce.
Addresses are whatever the *other* machines can reach — private IPs, VPN
addresses, or DNS names.

> **Devnet-only local PoTT bridge; not a production design.** Docker networking
> does not supply reveal availability. The default `audit-reveal-data` volume
> is local to one host, so it supports only
> that host's co-located worker/verifier pair. Before enabling PoTT across
> machines in this private devnet, mount the same encrypted, access-controlled POSIX filesystem
> (for example a private NFS/EFS mount) at an absolute path on every worker and
> verifier host, then set `FLCHAIN_AUDIT_REVEAL_VOLUME=/mnt/flchain-audit` in
> every private `.env`. A Docker named volume with the same name on multiple
> machines is still multiple unrelated volumes. Protect the shared mount in
> transit and at rest because reveal bundles contain raw batches and optimizer
> state. This POSIX bridge does not prove remote availability or enforce
> protocol-level role ACLs. It must not be promoted to production: protocol 5
> provides a chain-anchored S3-compatible store, which must be configured with
> separate writer/reader/janitor credentials and reviewed bucket/KMS policy. If a
> selected verifier cannot read a remote reveal, the result is
> `INCONCLUSIVE` and the verifier abstains; infrastructure absence must never
> be reported as worker `FAIL`.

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
FLCHAIN_NODE_KEY_HOST_PATH="$PWD/node.key" \
docker compose -f flchain/docker/docker-compose.host.yml --env-file .env pull

FLCHAIN_NODE_KEY_HOST_PATH="$PWD/node.key" \
docker compose -f flchain/docker/docker-compose.host.yml --env-file .env \
  up -d --no-build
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
python scripts/deploy_task.py --rpc ws://127.0.0.1:9944 --num-shards 4
```

The aggregator must use the same shard count: set `AGGREGATOR_NUM_SHARDS`
(default 4) for the aggregator container. Since FL protocol 9 (ADR 0055) there
are no VSS public parameters to generate or share.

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
# REQUIRED: use only public identities when generating a spec in release CI.
# Every value is exactly 0x + 64 hexadecimal characters. Entries and public
# keys must be unique; no extra JSON fields are accepted.
export FLCHAIN_TESTNET_SUDO_ACCOUNT_ID="0x<32-byte sudo AccountId>"
export FLCHAIN_TESTNET_VALIDATORS_JSON='[
  {"account_id":"0x<validator-0 AccountId>","aura_public_key":"0x<validator-0 Aura public key>","grandpa_public_key":"0x<validator-0 GRANDPA public key>"},
  {"account_id":"0x<validator-1 AccountId>","aura_public_key":"0x<validator-1 Aura public key>","grandpa_public_key":"0x<validator-1 GRANDPA public key>"},
  {"account_id":"0x<validator-2 AccountId>","aura_public_key":"0x<validator-2 Aura public key>","grandpa_public_key":"0x<validator-2 GRANDPA public key>"}
]'

# Optional: bake bootnodes + telemetry into the spec (also settable per-node
# on the CLI). Comma-separated multiaddrs; telemetry verbosity 0..=9.
export FLCHAIN_BOOTNODES="/dns/boot-0.testnet.flchain.io/tcp/30333/p2p/12D3Koo...,/dns/boot-1.testnet.flchain.io/tcp/30333/p2p/12D3Koo..."
export FLCHAIN_TELEMETRY_URL="wss://telemetry.polkadot.io/submit/"
export FLCHAIN_TELEMETRY_VERBOSITY=0

flchain-node build-spec --chain testnet --raw > testnet-raw.json
```

`--chain testnet` (alias `public_testnet`) resolves to
`chain_spec::public_testnet_config()`. The preferred path consumes only the
public values exported by offline key provisioning; the resulting raw spec
contains no private material. It rejects a partial public configuration,
unknown JSON fields, malformed/short keys, duplicate validator accounts,
duplicate Aura keys, duplicate GRANDPA keys, and any attempt to combine the
public variables with legacy seed variables. Freeze **one** raw spec and ship
it to every node (same reasoning as the devnet "one raw chain spec for mixed
architectures" section above). Each validator inserts the corresponding
private session keys into its persistent keystore. The commands prompt for the
private SURI, keeping it out of shell history:

For trusted offline compatibility only, the builder still accepts
`FLCHAIN_TESTNET_SUDO_SEED` plus comma-separated
`FLCHAIN_TESTNET_VALIDATOR_SEEDS`. It rejects public dev seeds and published
BIP39 fixtures, and every error redacts the supplied value. Never expose that
legacy path to release CI, and never set legacy and public inputs together.

```bash
flchain-node key insert \
  --base-path /data \
  --chain /spec/chain-raw.json \
  --scheme sr25519 \
  --key-type aura

flchain-node key insert \
  --base-path /data \
  --chain /spec/chain-raw.json \
  --scheme ed25519 \
  --key-type gran
```

Use the paths mounted inside the node container (or the corresponding absolute
host paths for a native node). The Aura and GRANDPA public keys must match the
session keys associated with that validator account on chain.

> **Bootnodes and telemetry wiring.** `FLCHAIN_BOOTNODES` is fully honored — the
> network layer dials the spec's boot nodes at startup (and `--bootnodes` on the
> CLI still works as before). When the resolved chain spec contains telemetry
> endpoints, `chain/node/src/service.rs` starts a telemetry worker and connects
> the client, Aura, GRANDPA, and standard service tasks to it. No worker is
> started when the endpoint list is empty.

**Validate the no-reward testnet candidate.** CI runs the following structural
check on the checked-in patch and the raw spec built from it. For a rehearsal,
run it on the exact raw spec you will distribute as well.

```bash
python scripts/check_prod_spec.py --allow-seed-audit-policy chain/specs/production-genesis-patch.json
```

The seed warning is expected. The checker still requires
`computeGovernance.rewardsHalted` to be explicitly true. This flag stops reward
settlement, maturation and claims independently of audit selection. Contributions
verified while halted receive no retroactive credit ([ADR 0088](adr/0088-onchain-reward-kill-switch.md)).

**For a calibrated spec**, first run the default check without the exception.

```bash
python scripts/check_prod_spec.py testnet-raw.json
# exit 0 = the structural checks passed, including these requirements
#   computeGovernance.rewardsHalted == true
#   flPow.allowInsecureDemoParams  absent (retired in spec 44, ADR 0055)
#   aggregation.allowUnattestedFinalize == false (MUST be present + false)
#   flPow.dpBudgetLimitMilli       present and > 0
#   flPow.defaultAuditPolicy       present with non-degenerate fields,
#                                  and NOT the public-testnet seed policy
```

A raw spec stores these as SCALE values at the `FlPow/AllowDemoParams`,
`Aggregation/AllowUnattested`, and `FlPow/DpBudgetLimit` storage keys; the
checker validates both the patch and raw layouts.

The default checker invocation validates structure, not provenance: it cannot
prove that PoTT epsilon or the two fingerprints came from representative fleet
calibration. It does reject one known-bad policy. The checked-in patch and an
unconfigured `--chain testnet` builder contain an explicit public-testnet seed
policy (`[1;32]` runtime fingerprint, `[2;32]` manifest hash). Since spec 42
(ADR 0050) no verifier declares that fingerprint, so a chain launched with it
cannot draw an audit committee. The separate on-chain halt applies to all rounds.
The checker therefore fails on the seed policy. `--allow-seed-audit-policy`
downgrades it to a warning for CI structure checks and rehearsal builds before
B4 calibration; never pass it for a network that must pay rewards.

After the campaign in [Fleet calibration](FLEET_CALIBRATION.md) produces an eligible policy,
inject it **before** generating the raw spec. This removes the previous wiring
gap where updating the JSON patch did not change the Rust testnet builder:

```bash
export FLCHAIN_AUDIT_POLICY_PATH="$PWD/deploy/calibration/cpu-v1/audit-policy-candidate.json"
flchain-node build-spec --chain testnet --raw > testnet-raw.json

python scripts/check_prod_spec.py testnet-raw.json \
  --require-calibration-provenance \
  --calibration-manifest deploy/calibration/cpu-v1/calibration-manifest.json \
  --epsilon-candidate deploy/calibration/cpu-v1/epsilon-candidate.json \
  --audit-policy-candidate deploy/calibration/cpu-v1/audit-policy-candidate.json \
  --calibration-reports \
    deploy/calibration/cpu-v1/reports/calibration/*.report.json \
    deploy/calibration/cpu-v1/reports/validation/*.report.json
```

`FLCHAIN_AUDIT_POLICY_PATH` accepts either the generated eligible candidate or
a direct five-field policy object. A wrapped candidate must have
`production_eligible: true`; malformed, zero, oversized or ineligible values
make `build-spec` fail closed. The strict checker hashes the manifest again,
matches the complete artifact chain, and compares its policy with the patch or decoded
raw `AuditPolicies[0]` value. Freeze and distribute that one verified raw spec.
Passing this check does not resume rewards. Independent verifier capacity,
deployment evidence and the governance recovery decision remain separate gates.

The same evidence campaign also freezes the worker/verifier image digest. Set
`FLCHAIN_CAL_IMAGE=registry/name@sha256:<digest>` on every approved host and
add `docker/docker-compose.calibrated.yml` (or
`docker/docker-compose.host.calibrated.yml` for the per-host stack). First run
`docker compose ... pull --policy always`, then start those roles with
`up --no-build --pull always`. This prevents a host-local rebuild from
silently diverging from the runtime fingerprint recorded in the chain policy;
the exact commands are in `docs/FLEET_CALIBRATION.md`.

The calibrated digest is only one part of the production image set. Resolve
the `node`, `aggregator`, `worker`, and `monitor` OCI digests from the matching
release manifest and set `FLCHAIN_NODE_IMAGE`, `FLCHAIN_AGGREGATOR_IMAGE`,
`FLCHAIN_WORKER_IMAGE`, and `FLCHAIN_MONITOR_IMAGE` to full `@sha256:`
references. A semantic-version tag is acceptable for a private local devnet;
`latest`, branch tags, and a production command containing either build
overlay are not accepted deployment inputs.

Production data-plane startup also requires the role-specific secret
overlays. Add `docker/docker-compose.aggregator-production.yml` only on the
aggregator host; it mounts the TLS certificate/private key and non-demo public
parameters and requires the bonded aggregator signer. Add
`docker/docker-compose.worker-production.yml` on worker hosts; it mounts only
the aggregator CA certificate and passes the authentication token. A
single-machine production-like stack adds both plus
`docker/docker-compose.leader-production.yml`, and starts the `leader` and
`operator` profiles along with worker/verifier. Those daemons drive proposal,
crank, audit resolution, and settlement; omitting them leaves the FL state
machine incomplete even if containers are healthy. Omitting a required
overlay makes the documented TLS path incomplete, so it is not an accepted
launch command.
That single-host base stack must also add
`docker/docker-compose.node-production.yml`; it replaces the base file's dev
Alice default with explicit production node arguments and mounts the host's
libp2p key. The generated per-host stack already has that node-key mount and
does not add this overlay. In both cases, provision real Aura/GRANDPA session
keys in the persistent node keystore—never restore `--alice` to make startup
convenient.

These overlays make a trusted one-host stack fail closed; they do not by
themselves configure production audit-reveal storage. A multi-host deployment
must set `FLCHAIN_AUDIT_REVEAL_STORE=s3` for worker, verifier and audit cleanup
processes, supply role-separated credentials, and pin the expected bucket
owner, region, customer-managed KMS key ARN and minimum retention. Run the
read-only `scripts/check_audit_reveal_s3.py` preflight against the provisioned
bucket/KMS policy. The code derives its namespace from the connected chain
genesis and rejects a conflicting configured genesis. Local
POSIX is admitted only with `FLCHAIN_AUDIT_REVEAL_STORE=local` and
`FLCHAIN_SINGLE_HOST_REHEARSAL=1`. Production acceptance still requires
reviewed IAM/bucket/KMS retention controls and multi-host failure testing; the
implemented transport does not make an absent object attributable to a worker.

For the reference AWS layout, deploy
`scripts/audit-reveal-s3-cloudformation.json` exactly once per chain and region
in the target account. Pass the actual IAM role names as `ReaderRoleName` and
`JanitorRoleName`; the stack attaches their policies, rejects equal role names
and exports the bucket, owner, KMS key, genesis and prefix. Then deploy a
uniquely named
`scripts/audit-reveal-s3-writer-cloudformation.json` stack once per worker.
Its only parameters are `BaseStackName`, `WriterRoleName` (not
`WorkerRoleName`) and that worker's domain-separated `WorkerPrefix`. The
writer stack imports the base bucket, owner, KMS key, genesis and audit-reveal
prefix and scopes that role to one worker prefix. `WriterRoleName` must not be
the reader role, janitor role or any other worker's role. CloudFormation cannot
compare names across independently deployed stacks, so deployment acceptance
must inspect actual managed-policy attachments and reject role reuse.
CloudFormation exports are account- and region-local, so these reference
templates support only same-account, same-region roles. A cross-account layout
requires a separately reviewed KMS key policy and template design; it is not
supported by changing only a role ARN.

The digest alone is not a production environment. The private env must also
enable both PoTT paths, pin matching worker/verifier model and batch settings,
set all numerical thread variables, provide real signer/TLS/chain-spec
configuration, set `FLCHAIN_CALIBRATION_MANIFEST` to the archived
eligible manifest, and leave the development epsilon override unset. The gate
re-hashes that finite JSON and requires its recorded container image to equal
`FLCHAIN_CAL_IMAGE`; enabling either PoTT side also activates the gate, so
omitting the image cannot bypass it.
Run `python scripts/validate_deployment_env.py --mode production .env` before
Compose; enabling the calibrated image or either PoTT side makes this check
fail closed on a missing/mutable image or incomplete runtime settings.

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
- **Run the aggregator** (`docker/Dockerfile.aggregator`) with the task's shard
  count (`AGGREGATOR_NUM_SHARDS`), the round-deadline env, and its signer.
- **Hold the entire cohort during evidence collection.** Production
  requires `AGGREGATOR_ENFORCE_EXCLUSION` unset or `1`, enabled receipt
  context, and a positive, finite `AGGREGATOR_ROUND_ABORT_SECONDS`. The
  finalized chain authorizes release. Individual MAD flags cannot authorize
  participant removal. Alert on
  `flchain_rounds_abandoned_exclusion_verdict_missing_total`. Check
  `flchain_rounds_abandoned_statistical_anomaly_total` for stale labels and
  `flchain_rounds_abandoned_below_quorum_total` for lost recovery quorum.
  `flchain_rounds_folded_unscored_cohort_total` counts rounds when the
  aggregator fixes the survivor set without a MAD score. Verify completion
  separately using the finalized checkpoint and signed receipts. Allow time for
  delayed selection, voting, challenge expiry and finality. Ordinary
  waits default to 600 seconds. Only a finalized `RoundAuditPending`
  for the active attempt switches the evidence wait to the positive,
  finite `AGGREGATOR_REPLAY_ABORT_SECONDS` (default 5,400 seconds from
  first upload). Repeated polls never renew this budget. Expiry abandons
  the aggregate without blaming a worker. Check elapsed time against
  actual block production and finality delays. See the
  [replay procedure](testing/committee-replay.md) before choosing timeouts.
- **Run the verifier sidecar** (`scripts/verifier_loop.py`) — it independently
  re-derives the round seed, fetches the DA manifest from the object store, and
  re-checks the aggregate sketch, submitting `attest_round` votes and
  `submit_round_challenge` evidence. Pair it with `scripts/auditor_settle_loop.py`
  to drive `settle_round`.

## 4. Environment matrix

| Variable | Used by | Meaning |
|---|---|---|
| `CHAIN_RPC_URL` | all Python clients | node RPC (`ws://node:9944` inside the trusted Compose network) |
| `CHAIN_SIGNER_URI` | worker; aggregator container after overlay mapping | bonded account URI. For the aggregator this is the receipt-signing identity and authoritative admission fails startup if it is missing or unusable |
| `AGGREGATOR_SIGNER_URI` | aggregator + leader | bonded aggregator account used for receipts and round-leader calls; the production aggregator overlay maps it to `CHAIN_SIGNER_URI` inside the container |
| `VERIFIER_SIGNER_URI` | verifier | sidecar account; must be an active DPoS delegate to submit aggregation attestations, and separately bonded to participate in the PoTT verifier pool |
| `OPERATOR_SIGNER_URI` | operator | funded non-Root account for permissionless cranks, vote close/prune and settlement |
| `FLCHAIN_CHAIN_SPEC_HOST_PATH` / `FLCHAIN_CHAIN_SPEC` | node | absolute frozen raw-spec host path and exact container path `/spec/chain-raw.json` |
| `FLCHAIN_NODE_KEY_HOST_PATH` / `FLCHAIN_NODE_EXTRA_ARGS` | node | mode-0600 libp2p node key and production validator/node-key arguments; never restore dev authority flags |
| `FLCHAIN_RPC_CORS` | node | explicit trusted operator origin; production rejects empty or `all` |
| `FLCHAIN_BOOTNODES` | chain spec / node | comma-separated `--bootnodes` multiaddrs |
| `FLCHAIN_TELEMETRY_URL` / `FLCHAIN_TELEMETRY_VERBOSITY` | chain spec / node | telemetry submit endpoint + verbosity 0..=9 |
| `FLCHAIN_CAL_IMAGE` / `FLCHAIN_CALIBRATION_MANIFEST` | worker + verifier + leader + operator | immutable digest-qualified calibrated image and absolute eligible-manifest path |
| `FLCHAIN_UID` / `FLCHAIN_GID` | image build | on native Linux, map only `FLCHAIN_UID` to the owner of mode-0600 binds when needed; keep service GID 10001 and never copy macOS GID 20 into the Linux image |
| `AGGREGATOR_NUM_SHARDS` | aggregator | shard count of the task the aggregator serves (default 4); must match the on-chain task |
| ~~`USE_RUST_VSS`, `RSA_SETUP_TRANSCRIPT_PATH`, `RSA_PARAMS_ID`, `FLCHAIN_PARAMS_FILE`, `FLCHAIN_PARAMS_HOST_PATH`~~ | — | retired with VSS in FL protocol 9 (ADR 0055); the production gate names any that remain |
| `FLCHAIN_AGGREGATOR_TLS_CERT_HOST_PATH`, `FLCHAIN_AGGREGATOR_TLS_KEY_HOST_PATH` | aggregator production overlay | absolute server certificate/key paths; the certificate SAN must match the service DNS name, and the key never goes to worker-only hosts |
| `FLCHAIN_AGGREGATOR_CA_CERT_HOST_PATH` | worker + leader production overlays | absolute CA path used to verify aggregator TLS |
| `AGGREGATOR_URL` / `LEADER_AGGREGATOR_URL` | worker / leader | TLS endpoint (base-stack service DNS is `aggregator:8080`) |
| `AGGREGATOR_AUTH_TOKEN` | aggregator + worker + leader | private data-plane credential; production validation requires at least 32 characters |
| `FLCHAIN_OBJECT_STORE=s3`, `FLCHAIN_S3_BUCKET`, `FLCHAIN_S3_ENDPOINT`, `FLCHAIN_S3_REGION`, `FLCHAIN_S3_PREFIX`, `FLCHAIN_S3_LABEL` | aggregator + leader | production checkpoint/round DA configuration; the leader fails closed without S3 |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | aggregator + leader + audit-reveal writer/reader/janitor | role-specific object-store credentials supplied only by the secret manager/environment; never share one principal across reveal roles |
| `VERIFIER_DA_URL` or `VERIFIER_DA_DIR` | verifier | independently operated aggregate-checkpoint DA replica; absence makes production validation fail. This is separate from `FLCHAIN_AUDIT_REVEAL_STORE`, which carries protocol-5 PoTT reveals. A production PoTT verifier also uses it to check that audited rounds started from the global model (ADR 0046) |
| `FLCHAIN_GLOBAL_DA_URL` or `FLCHAIN_GLOBAL_DA_DIR` | worker | replica of the same chain-anchored round checkpoints; the worker verifies each epoch's starting model against the chain (ADR 0046) and skips an epoch it cannot verify. Required for calibrated production workers, which also cannot set `FLCHAIN_PULL_GLOBAL=0` |
| `FLCHAIN_DP_STATE_FILE`, `FLCHAIN_VRF_SEED_FILE` | worker | durable private accountant and immutable VRF-key state |
| `FLCHAIN_THRESHOLD_UNMASK=1` | worker + aggregator | mandatory production protocol-6 threshold-unmask gate; production must not silently fall back to legacy value/per-coordinate reveal RPCs |
| `FLCHAIN_THRESHOLD_UNMASK_STATE_DIR` | worker | absolute private durable directory for dealer keys/shares, holder-decrypted shares and ACK/reveal journals; production requires it, with directory/file permissions enforced as 0700/0600 |
| `FLCHAIN_RECEIPT_DIR` | worker | absolute private durable directory for signed submission receipts. Protocol-6 completion receipts are slashable evidence, are never evicted by the transport-receipt record bound, and are removed only after a positive GRANDPA-finalized settlement read; production requires this directory and it must be distinct from threshold key/share state |
| `SESSION_RETENTION_EPOCHS` | worker | legacy/non-threshold session-memory bound (default 2, minimum 1). It is **not** deletion authority for protocol-6 contribution keys, seeds or share journals; threshold state is removed only after positive finalized task/epoch settlement |
| `FLCHAIN_UNMASK_RELAY_STATE_FILE` | aggregator | absolute private fsync-backed JSON state file for frozen cohorts, opaque envelopes, holder ACKs, finalized plans and reveal-class locks; production requires it. Keep it on its own private volume and never reuse `AGGREGATOR_STATE_FILE`, which is only the model-checkpoint state. Aggregator contexts are not TTL-pruned: the periodic finalized-chain refresher removes them only after `is_task_epoch_settled(task, epoch)` is true |
| `FLCHAIN_AGGREGATOR_ROUND_STATE_FILE` | aggregator | absolute private SQLite journal for admitted scalar/vector/opening inputs and round phases; production requires it, with private 0700 parent and 0600 database/WAL/SHM files. It must be distinct from both `FLCHAIN_UNMASK_RELAY_STATE_FILE` and `AGGREGATOR_STATE_FILE` |
| `FLCHAIN_PREPARED_PAYLOAD_DIR` | worker | private fsync-backed payload-protocol-5 masked-payload and replay store; required in production (defaults beside `FLCHAIN_DP_STATE_FILE` when omitted). It contains raw quantized updates, chunks and salts, must survive worker restarts, and must not be shared with other roles. Exact contribution data is removed with a crash-convergent tombstone only after positive finalized settlement |
| `FLCHAIN_AUDIT_REVEAL_STATE_FILE` | worker | optional explicit path for private pre-selection reveal plus write-ahead submission state; defaults to `audit-reveal-state/pending.json` beside `FLCHAIN_DP_STATE_FILE`. Production requires this derived or explicit durable path; directory/file are enforced as 0700/0600. Never delete it to clear `round_submission_recovery_parked` |
| `FLCHAIN_PREPARED_AUDIT_REVEAL_DIR` | worker | private fsync-backed store for the one exact signed protocol-5 envelope committed by call 19; defaults to a durable location beside the audit-reveal state. Never share it with verifier or janitor roles |
| `FLCHAIN_AUDIT_VOTE_STATE` | verifier | mandatory production nonce/commit journal on the verifier-only `verifier-vote-data` volume (not the shared ops volume); directory/file are 0700/0600, corruption fails startup, and duplicate recovery verifies exact on-chain commitment bytes before reveal |
| `FLCHAIN_AUDIT_REVEAL_STORE=local\|s3\|gcs` | worker + verifier + audit operator | explicit reveal backend; production multi-host uses `s3` or `gcs`, while `local` requires the single-host acknowledgement |
| `FLCHAIN_AUDIT_REVEAL_ROLE=writer\|reader\|janitor` | reveal-store clients | explicit remote-store role when not supplied by the role-specific process; IAM must independently restrict each principal to its operation |
| `FLCHAIN_AUDIT_REVEAL_GENESIS_HASH` | reveal-store clients | optional 32-byte hex cross-check; the namespace always comes from block 0 of the connected chain and a mismatch fails startup |
| `FLCHAIN_AUDIT_REVEAL_S3_BUCKET`, `FLCHAIN_AUDIT_REVEAL_S3_EXPECTED_BUCKET_OWNER`, `FLCHAIN_AUDIT_REVEAL_S3_REGION` | reveal-store clients | mandatory bucket identity and explicit region; expected owner must be the 12-digit account id to prevent cross-account bucket confusion |
| `FLCHAIN_AUDIT_REVEAL_S3_KMS_KEY_ID` | reveal-store clients | mandatory customer-managed KMS key ARN in the same account/region; the exact key is required on put/head/get responses and its policy must be scoped to reveal roles |
| `FLCHAIN_AUDIT_REVEAL_S3_MIN_RETENTION_DAYS` | production gate + S3 preflight | mandatory canonical integer in `1..3650`; bucket lifecycle/object-lock policy must retain challenge evidence for at least this target |
| `FLCHAIN_AUDIT_REVEAL_S3_PREFIX`, `FLCHAIN_AUDIT_REVEAL_S3_ENDPOINT`, `FLCHAIN_AUDIT_REVEAL_S3_CA_BUNDLE` | reveal-store clients | optional safe object prefix; a custom endpoint must be an HTTPS origin and requires an explicit absolute CA-bundle path. This is necessary but not production equivalence: independently accept its conditional-write/current-version behavior and `s3:if-none-match` / `s3:ObjectCreationOperation`-equivalent policy keys. Static, fake-S3 or MinIO tests and the current production gate do not certify those semantics |
| `FLCHAIN_AUDIT_REVEAL_GCS_BUCKET`, `FLCHAIN_AUDIT_REVEAL_GCS_PROJECT_NUMBER` | GCS reveal-store clients | required bucket and numeric project owner pin; UBLA is required before first use |
| `FLCHAIN_AUDIT_REVEAL_GCS_KMS_KEY_NAME` | GCS reveal-store clients | full `projects/P/locations/L/keyRings/R/cryptoKeys/K`, never a version; object reads require this key plus its version suffix |
| `FLCHAIN_AUDIT_REVEAL_GCS_LOCATION` | production validator only | required explicit location matching the KMS location; the store does not consume it |
| `FLCHAIN_AUDIT_REVEAL_GCS_MIN_RETENTION_DAYS` | production gate + GCS preflight | required canonical integer `1..3650`; retention must be locked and at least this long |
| `FLCHAIN_AUDIT_REVEAL_GCS_PREFIX` | GCS reveal-store clients | optional safe prefix, default `audit-reveals`; do not mix active GCS configuration with S3 settings or single-host rehearsal |
| `GOOGLE_APPLICATION_CREDENTIALS` / workload identity ADC | GCS reveal-store clients | distinct writer/reader/janitor service accounts; prefer workload identity, never commit key files; only the GCS service agent gets direct KMS encrypt/decrypt |
| `FLCHAIN_DP_AUDIT_REVEAL_DIR`, `FLCHAIN_AUDIT_REVEAL_REQUIRE_AUTH` | worker + verifier + operator | directory applies only to local rehearsal; production remote reveals require `FLCHAIN_AUDIT_REVEAL_REQUIRE_AUTH=1` and authenticated envelopes. POSIX is not a production multi-host bridge |
| `OPERATOR_AUDIT_CLEANUP_STATE` | operator | durable bounded cleanup queue and call-18 retry watermark; retain reveals through the challenge window, use call 15 for unchallenged finalization/pruning and call 12 for challenge adjudication. The S3 janitor has only `s3:GetObject` plus `s3:DeleteObjectVersion`, never delete markers; GCS uses get/delete with generation + generation-match. Both retry deletion after locked retention |
| `AUDIT_COMMITTEE_RETRY_BLOCKS` | operator | minimum durable block interval between call-18 attempts for the same missing committee (default 50); provisional/challenged audits are never retried |
| `OPERATOR_SETTLE_BATCHES_PER_TICK` | operator | fee-paying reward-settlement calls allowed before yielding back to audit close/retry work (default 2); task epochs with known unresolved audits submit none |
| `OPERATOR_START_EPOCH` | operator recovery only | optional manual settlement frontier override; normally omit it because restart recovery reads `Rewards.TaskSettledEpochs` and resumes from the newest contiguous task marker |
| `FLCHAIN_POTT=1` / `VERIFIER_POTT=1` | worker / verifier | enables transcript publication/re-execution; production uses chain policy, never a local epsilon override |
| `WORKER_MODEL`, `VERIFIER_EVAL_MODEL`, `LOCAL_STEPS`, `BATCH_SIZE`, `VERIFIER_EVAL_BATCH_SIZE`, `MAX_GRADIENT_NORM` | worker + verifier | values must exactly match the eligible calibration manifest |
| `OMP_NUM_THREADS`, `MKL_NUM_THREADS`, `OPENBLAS_NUM_THREADS` | worker + verifier | all `1` for the admitted CPU profile; extra numerical env keys must exactly match the manifest |
| `FLCHAIN_SINGLE_HOST_REHEARSAL=1` | trusted one-host rehearsal only | explicit acknowledgement required to use local POSIX reveals in production mode; forbidden as evidence of multi-host readiness |
| `COMPOSE_PROFILES` | Compose + preflight | exact enabled roles; an explicitly empty value is node-only |
| `FAUCET_SIGNER_URI` | faucet | funded faucet account (falls back to `CHAIN_SIGNER_URI`) |
| `FAUCET_AMOUNT_PLANCKS`, `FAUCET_COOLDOWN_SECONDS`, `FAUCET_GLOBAL_LIMIT`, `FAUCET_GLOBAL_WINDOW_SECONDS`, `FAUCET_STATE_PATH` | faucet | dispense amount + rate limits + persistence |
| `FLCHAIN_OPS_REPORT_PATH` | aggregator/verifier/storage-health/monitor | Shared JSON ops report feeding the M8 Prometheus metrics |
| `VERIFIER_DA_BACKEND` | verifier | Optional metric label for `VERIFIER_DA_URL` (defaults to `s3`; directory fetchers use `local`) |

## 5. Faucet

`scripts/faucet.py` dispenses testnet tokens with a persisted per-address
cooldown (default 1 / 12 h) and a global sliding-window cap (default 200 / h). It
is import-light (no torch), guards the optional Substrate client import, and reuses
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
come straight from chain storage. `flchain_round_timeouts_total`,
`flchain_round_retries_total`, and `flchain_round_challenges_total` use a complete,
paginated scan of Aggregation `AttemptHistory`, `Rounds`, and `RoundOutcomes`
at the displayed block hash. Timeouts/challenges count archived failure phases;
retries count the highest observed attempt minus one per shard round (a failure
does not necessarily open a retry). These are retained-storage totals, not
lifetime event counts: pruning a round can reduce them. An unavailable or
interrupted scan falls back to individual sidecar values if present, otherwise
omits them; a complete empty scan confirms zero. The gauge
`flchain_round_metric_source{metric="round_timeouts|round_retries|round_challenges",source="chain|sidecar"}`
identifies the chosen source for each exported metric.
The richer M8 operational metrics — attestation participation, aggregator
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
Sidecar production challenge totals come from the chain-event indexer because an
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

## 7. Spec-34 task shutdown and spec-35 payload reset boundary

Normal shutdown is a two-phase on-chain workflow, not an immediate creator
refund:

1. The stored task creator (or Root) submits TaskRegistry call 18
   `request_task_completion(task_id)`. `SubstrateRPCClient` exposes
   `request_task_completion` and `get_task_completion_request`; record the
   returned `requested_at`, `complete_after`, and `drain_epoch`. The call is
   transactional with Aggregation's bounded shard snapshot: it freezes every
   committed or already-live shard into the drain barrier and writes
   `CompletionDrainPendingShards` / `CompletionDrainStatus`, using FlPow's
   compact `VerifiedV2CommitmentShards` source. A failed snapshot means no
   completion request was recorded; investigate rather than assuming admission
   closed. The declared weight charges this observer scan up to
   `MaxAssignmentsPerTask`. The union snapshot preserves existing
   `EpochActiveShards` carry, but only `CompletionDrainPendingShards` members
   may open/retry during shutdown; a dormant carry-only sibling does not gain
   new work.
2. From that request onward FlPow rejects new commitments. Keep the existing
   aggregation/audit operators running: rounds already admitted, delayed audit
   selections, base/challenge votes, and reward settlement must still drain.
3. Keep permissionless aggregation, audit retry/finalization, reward
   settlement, and maturity cranks live. Infrastructure unavailability keeps
   completion pending; never convert it into worker `FAIL` merely to unblock a
   refund. Once every admitted pending shard is terminal, an unsatisfied
   preserved multi-shard barrier is a cached aggregation terminal failure:
   Rewards abstains/withholds, and operators do not open work for a carry-only
   sibling.
4. At or after `complete_after` (currently 1,400 blocks after the request), any
   funded signer may call `SubstrateRPCClient.complete_task(task_id)`. Call 4
   remains guarded by the live aggregation + audit/challenge + reward drain
   proof, so `TaskCompletionInFlight` means operators must continue draining.
   A successful call always refunds the undrawn reserve to the stored creator,
   not the crank signer, and removes the temporary completion-drain cache.

Alert on all three funding invariants before and after shutdown:

```text
named TASK_RESERVE_ID balance per creator == CreatorRewardEscrowTotal
EpochRewardPool[e] == BackedEpochRewardPool[e]              for every e
reward pot free >= TotalEpochPoolLiability + TotalRewardLiability
```

Spec 34 supplies no live-state migration. For the testnet reset, stop new task
creation, request completion where drainable, resolve or explicitly abandon
aggregation/audit/reward work, and start the replacement chain with empty
`CreatorRewardEscrowTotal`, `TaskCompletionRequests`, legacy reward,
Aggregation `CompletionDrainStatus` / `CompletionDrainPendingShards`, FlPow
`VerifiedV2CommitmentShards` / `PendingSelectionsByTask`, Rewards
`UnsettledRewardEpochsByTask`, epoch-pool/backing, pending, and claimable state.
If spec 34 is accidentally installed over a chain with a historical non-zero
epoch pool, settlement fails closed with `EpochRewardPoolBackingMismatch` even
when another epoch funds the pot. Missing `VerifiedV2CommitmentShards` falls
back to authoritative commitments; a live completion request missing
`CompletionDrainStatus` is always undrained, and absent terminal status is not
worker failure. Creator-total mismatches also block refund. Pause and
reset/rollback; do not edit counters or bypass the guard. A
value-preserving upgrade requires a separately reviewed, fully funded
migration.

Runtime spec 35 / FL protocol 4 is a second coordinated reset boundary. Before
posting a V2 commitment, each worker now asks the aggregator to freeze the
complete chain-assigned shard cohort, constructs the exact masked chunks and
payload Merkle root, and fsyncs them under `FLCHAIN_PREPARED_PAYLOAD_DIR`.
Production aggregators require `CHAIN_RPC_URL`: every chunk is matched to the
exact finalized FlPow commitment before it is stored or signed. The production
and public-testnet specs set `FlPow.RequirePayloadRoot=true`; disabling it is
not an upgrade procedure.

No migration can reconstruct the missing root/proofs for protocol-3
commitments or in-memory upload sessions. After completing the spec-34 drain
steps above, reset the testnet, discard only obsolete in-flight protocol-3
prepared/upload state, and deploy the spec-35 runtime plus protocol-4 worker,
aggregator, leader and verifier images together. Do not mix v3 and v4 data
planes in a live round. Preserve the new prepared-payload directory across
ordinary worker restarts: deleting it after the commitment lands removes the
only exact bytes that can complete that round. On a mixed deployment or an
existing chain that reads the new additive policy key as false, pause and
reset/rollback; do not weaken the gate to regain liveness. See ADR 0036.

Runtime spec 36 / FL protocol 5 is a coordinated audit boundary.
`AuditRevealDigests` and call 19 are additive and do not change historical
stored SCALE values, but no migration can reconstruct the exact signed v3
envelope or remote object for an already open protocol-4 audit. Drain or
explicitly abandon pending base/challenge work and retained reveal objects,
then reset the testnet and deploy runtime, workers, verifiers, audit operator
and janitor together. Preserve both the worker's private reveal state and
`FLCHAIN_PREPARED_AUDIT_REVEAL_DIR` across ordinary restarts. Do not mix v4/v5
readers in one live audit or publish bytes before their call-19 digest is
visible at a GRANDPA-finalized head. See ADR 0037.

Runtime spec 37 / FL protocol 6 is the coordinated threshold-unmask boundary.
It adds no pallet storage or call index, but an in-flight protocol-5 round has
none of the v6 cohort/key bindings, independently encrypted pairwise/self
shares, durable holder ACKs, or immutable finalized plan. After the drains
above, stop new admission, drain or explicitly abandon remaining v5
aggregation/unmask, audit/challenge, reward and prepared state, reset the
testnet, and deploy the runtime, every worker and the aggregator together. Do
not mix v5/v6 participants in a live round. See ADR 0038.

For every v6 round, start and monitor the control plane in this order:

1. Freeze the chain-bound same-shard cohort and its non-zero holder IDs. Reject
   more than 255 members; never reuse an ID to fit a larger cohort. A setup
   retry may use byte-different valid sr25519 randomness only when every
   semantic bundle field is unchanged; retain and return the first
   accepted-and-persisted signature rather than treating the retry as a re-key.
2. Keep masking X25519, Ed25519 identity, and relay X25519 private keys in
   private worker storage. Each holder decrypts and fsyncs its assigned
   ChaCha20-Poly1305 envelope before ACKing the envelope hash. Do not admit
   masked input until the complete frozen distribution reports the durable ACK
   barrier ready.
3. Set `FLCHAIN_THRESHOLD_UNMASK=1`, persist worker dealer/holder state under
   the absolute `FLCHAIN_THRESHOLD_UNMASK_STATE_DIR`, persist signed completion
   evidence under the distinct absolute `FLCHAIN_RECEIPT_DIR`, and persist aggregator
   relay/context/ACK state at the absolute
   `FLCHAIN_UNMASK_RELAY_STATE_FILE`. Persist admitted aggregator inputs and
   phases at the distinct absolute `FLCHAIN_AGGREGATOR_ROUND_STATE_FILE`, and
   the applied-round/model checkpoint at `AGGREGATOR_STATE_FILE`. Keep all
   three files on private durable storage; active input, model checkpoint and
   secret-bearing unmask state are not interchangeable. On restart, reconcile
   exact hashes and context; missing or contradictory state is a fail-closed
   round, not a reason to regenerate shares, mutate the cohort, enable a legacy
   RPC, or blame a worker. Both roles retain contribution-scoped state on
   false/malformed/missing/error settlement reads and remove it only after a
   GRANDPA-finalized `is_task_epoch_settled(task, epoch)` result is exactly
   true. `SESSION_RETENTION_EPOCHS` and another task's higher epoch are not
   threshold deletion authority; the worker identity key is retained. The
   aggregator atomically saves the retained full journal before deleting
   in-memory contexts/secrets, and either role faults threshold work closed on
   a persistence failure. Provision private storage for the longest unresolved
   recovery horizon and alert on growth rather than deleting by age.
4. Fetch the unmask plan from a GRANDPA-finalized chain decision. A best-head
   view, local timeout or operator edit cannot authorize a reveal. Recover only
   a dropped dealer's pairwise-DH secret. A survivor releases only its
   independent self-mask seed, directly or by threshold fallback, and the
   aggregator must reject both classes for one dealer/plan. Admit the plan only
   with `max(ceil(2n/3), share_threshold + 1)` survivors so one post-plan outage
   does not strand self-seed reconstruction. Each proposed survivor must first
   receive a durable ACK for its exact seed-bound sketch opening; the
   aggregator must observe all of those durable openings before freezing the
   plan. Missing current receipt authority, receipt signer material, or a
   signer failure is `UNAVAILABLE` before mutation, never a reason to issue an
   unsigned production ACK.

The reference single-host and generated devnet paths can exercise this order,
but they do not prove independent holders, WAN partition recovery, restart
ordering, or threshold availability. Record those as unmeasured until a real
multi-machine failure/soak run supplies evidence.

Runtime spec 39 keeps FL protocol 6 and every existing SCALE/protobuf layout,
but removes worker-selected norm telemetry from training/statistical rejection
and audit selection. Stop new admission, settle already-selected audit and
challenge windows, and deploy the spec-39 runtime plus spec-39 worker/verifier
sidecars together; the Python client intentionally refuses older runtimes.
Normal task-epoch maintenance drains legacy `CohortState` entries without
acting on them. No storage reset is required for the 38→39 upgrade. See ADR
0041.

Runtime spec 38 keeps FL protocol 6 and the existing `TaskAssignments` SCALE
element layout, but changes a complete schedule to three distinct accounts per
shard. No migration can turn a legacy singleton assignment into the frozen
keys, encrypted shares, holder ACKs and finalized plan of an already active
cohort. Before upgrading a persistent testnet, stop admission and drain or
abandon active aggregation, audit/challenge, reward and prepared threshold
state; reset the testnet or recreate every affected task. Commitment admission
fails closed for a legacy under-sized cohort.

For spec 58 follow the [upgrade procedure](COMPAT.md) and use the matching
Python client. Run the signed history pruner even while rewards are halted.
Check the page directory and outstanding audit evidence before retrying a
submission blocked by full history.

A single-host functional deployment may run each five-account cohort as five
processes on one machine (ten processes for a two-shard capacity-1 smoke), but
each process needs its own chain key, worker ID, receipt directory, threshold
state directory, DP state and prepared-payload state. This verifies protocol
reachability only. It does not establish independent operators, holders or
failure domains and cannot replace multi-host acceptance. See ADR 0039.

## 8. Emergency pause & rollback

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
the target `spec_version`, then unpause. This generic drain procedure does not
make every version pair rollback-compatible. In particular, spec 39 / FL
protocol 6 changes the security meaning of the unchanged norm fields. A 39→38
rollback is not supported while work is live: spec 38 would resume making
decisions from attacker-controlled telemetry. Pause and drain first, ensure
legacy cohort state is empty, and restart runtime and sidecars as one unit;
reset a testnet if that condition cannot be established. Spec 34 / FL protocol
3, spec 35 / FL protocol 4, spec 36 / FL protocol 5, spec 37 / FL
protocol 6 and spec 38's assignment semantics require testnet resets and
coordinated sidecar restarts; no mixed spec-33/spec-34 reward deployment, v3/v4
live round, v4/v5 live audit, v5/v6 live unmask round, legacy-singleton/spec-38
cohort task, 39→38 semantic rollback, 38→37 assignment rollback, 37→36 threshold-unmask rollback, 36→35
audit rollback, 35→34 data-plane rollback, or 34→33 reward rollback is
supplied. The boundaries are documented in `docs/COMPAT.md` and ADRs 0034–0041.
Before mainnet, move Root behind a multisig+timelock
with `set_paused` on a fast emergency track (see `docs/RELEASE.md` → "Emergency
governance").

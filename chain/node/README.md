# Chain Node

The `flchain-node` Substrate node binary is implemented. It wires:

- **CLI** (`src/cli.rs`): standard `sc_cli::RunCmd` plus the `key` subcommand.
- **Service** (`src/service.rs`): Aura block authoring and GRANDPA finality
  over the DPoS-elected authority set; session keys (Aura + GRANDPA) rotate
  atomically with the DPoS election.
- **RPC** (`src/rpc.rs`): the standard system/state/author RPC surface.
- **Chain spec** (`src/chain_spec.rs`): `dev` (single Alice authority) and
  `local` (Alice + Bob + Charlie authorities) presets, seeding DPoS candidates
  and endowed balances at genesis.

## Operator Path: Prebuilt v0.4.0

Operators do not need Cargo, a Rust toolchain, or a repository `target/`
directory. The standalone node binary is in the tens-of-megabytes class; the
container image additionally contains only its minimal operating-system runtime.

On macOS, Linux, or WSL2, the local helper downloads the node fixed by this
checkout and verifies its exact Release `SHA256SUMS` entry without Python:

```bash
export FLCHAIN_VERSION=v0.4.0
bash scripts/setup.sh
bash scripts/local_testnet.sh node
```

On Docker-supported hosts, a node-only operator can avoid downloading the larger
PyTorch worker image:

```bash
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml pull node
docker compose --env-file docker/compose.env.example \
  -f docker/docker-compose.yml up -d --no-build node
```

The published node runtime contains no compiler or Cargo cache. Source builds
are never an automatic fallback when a release asset is missing.

## Developer Source Build (Explicit Opt-In)

Only protocol developers should compile the node locally. This can create many
gigabytes of Substrate build output:

```bash
export FLCHAIN_BUILD_FROM_SOURCE=1
cargo build --release -p flchain-node

# Single dev node (Alice authors; ephemeral state)
./target/release/flchain-node --dev --tmp

# Local 3-validator spec: launch one process per authority with its dev key.
./target/release/flchain-node --chain local --alice --tmp
./target/release/flchain-node --chain local --bob   --tmp
./target/release/flchain-node --chain local --charlie --tmp
```

## Authoring keys

Aura authoring requires the delegate's sr25519 key in the node keystore. The
`--alice` / `--bob` / `--charlie` shortcut flags insert the well-known dev keys
that match the genesis authority set. For non-dev keys use the `key insert`
subcommand (the runtime's `SessionKeys::generate_session_keys` generates an Aura
key under key type `aura`, so `author_rotateKeys` also works):

```bash
./target/release/flchain-node key insert \
  --chain local --key-type aura --scheme sr25519 --suri "<secret-uri>"
```

See `docs/DEPLOYMENT.md` for multi-machine key/network provisioning.

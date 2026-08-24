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

## Build

```bash
cargo build --release -p flchain-node
```

## Run

```bash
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

See `docs/DEPLOYMENT_MULTINODE.md` for multi-machine key/network provisioning.

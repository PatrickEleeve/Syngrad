# Runtime

The WASM runtime (`flchain-runtime`) composes the four custom pallets
(`dpos`, `task-registry`, `fl-pow`, `rewards`) together with `frame_system`,
`pallet_balances`, `pallet_transaction_payment`, and `pallet_sudo` via
`construct_runtime!` (`src/lib.rs`).

Consensus surface:

- **Block production**: Aura slots. `AuraApi::authorities()` derives the authority
  set from the DPoS-elected delegates (`Dpos::active_delegates()`), falling back to
  on-chain Aura storage and then the dev key.
- **Fork choice**: longest chain (in the node service). There is **no finality
  gadget** integrated yet — GRANDPA/BFT finality is future work.
- **Session keys**: `SessionKeys::generate_session_keys` generates an sr25519 Aura
  key (key type `aura`) so `author_rotateKeys`/`key insert` work.

Build the WASM blob as part of `cargo build -p flchain-runtime` (see `build.rs`).

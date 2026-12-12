# SDK dependency backports

These path patches keep the SDK's public crate interfaces and runtime versions
while updating the node's execution and networking dependencies. They are
private build inputs. Do not publish them to a registry. Remove each patch once
the upstream SDK consumes the fixed version. Check `cargo tree --locked -p flchain-node`
and run hosted Linux builds, networking and live smoke before deployment.

Sources are the crates.io archives below. Preserve upstream copyright headers.
The SHA-256 values cover the original .crate archives before changes.

| Crate | License | Upstream SHA-256 |
| --- | --- | --- |
| [litep2p 0.13.3](https://crates.io/crates/litep2p/0.13.3) | MIT | `cbf3924cf539a761465543592b34c4198d60db2cda16594769edd43451e5ab41` |
| [libp2p 0.54.1](https://crates.io/crates/libp2p/0.54.1) | MIT | `bbbe80f9c7e00526cd6b838075b9c171919404a4732cb2fa8ece0a093223bfc4` |
| [libp2p-dns 0.45.0](https://crates.io/crates/libp2p-dns/0.45.0) | MIT | `18694695e98ff9ce26ee245fdede7cd0b4186cb793b25da3258d9c053400a291` |
| [libp2p-identify 0.45.0](https://crates.io/crates/libp2p-identify/0.45.0) | MIT | `1711b004a273be4f30202778856368683bd9a83c4c7dcc8f848847606831a4e3` |
| [libp2p-mdns 0.49.0](https://crates.io/crates/libp2p-mdns/0.49.0) | MIT | `9e82fb6db53f8ba1642bc0695ee589f7bcc1ff9028a9d068a88ee0db5b94667f` |
| [libp2p-swarm 0.45.1](https://crates.io/crates/libp2p-swarm/0.45.1) | MIT | `d7dd6741793d2c1fb2088f67f82cf07261f25272ebe3c0b0c311e0c6b50e851a` |
| [libp2p-yamux 0.48.0](https://crates.io/crates/libp2p-yamux/0.48.0) | MIT | `308e4033fd1ac9312c827405d3bf568ae335a7d8248071dc7c75c8c0b64977f9` |
| [sc-executor-wasmtime 0.43.0](https://crates.io/crates/sc-executor-wasmtime/0.43.0) | GPL-3.0-or-later WITH Classpath-exception-2.0 | `825b33fc35931913d1308797321d65b4ef5eedd6b412af920c92d67d352dd388` |
| [sp-wasm-interface 24.0.0](https://crates.io/crates/sp-wasm-interface/24.0.0) | Apache-2.0 | `dd177d0658f3df0492f28bd39d665133a7868db5aa66c8642c949b6265430719` |

## Changes to upstream

- `sc-executor-wasmtime` and `sp-wasm-interface` use the same patched Wasmtime
  36 LTS line. Keep their Rust code unchanged, including memory limits,
  host functions and deterministic execution settings. The [GPL text](../node/LICENSE)
  applies to the executor with the [Classpath exception](https://spdx.org/licenses/Classpath-exception-2.0.html).
- The libp2p facade retains the transports used by the SDK. Drop unused QUIC
  and standalone TLS dependencies and the optional builder and tutorials.
  WebSocket security still uses its own TLS stack. Keep libp2p-core, swarm
  and peer identity types unified with the SDK.
- Use the upstream DNS and mDNS transports for Hickory 0.26 and the upstream
  Yamux adapter for 0.14. Align their core, swarm and identity dependencies
  with this SDK. The mDNS queue uses the SDK handler's input type and
  exhaustively matches the uninhabited output event type. Update swarm's LRU dependency and drop identify's
  unused LRU dependency. Only library sources and build metadata are retained.
- Backport the Hickory 0.26 resolver builder and initialization error handling
  to `litep2p` 0.13.3. Keep the original system DNS selection, default DNS
  provider, address family strategy and SDK multiaddr/peer ID types. The newer
  litep2p 0.15 line changes both peer ID and multihash types. The build script
  and schemas are required for Prost. Omit standalone examples, test targets and QUIC test certificates.

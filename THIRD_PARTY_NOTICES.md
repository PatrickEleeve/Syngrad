# Syngrad third-party notices

Preserve the applicable upstream notices when redistributing source, binaries or images.
This index covers source bundled in this repository. For each release, add the notices
of the dependencies actually shipped, including linked libraries and image contents.

| Path | Upstream and terms |
| --- | --- |
| [chain/vendor/libp2p and related crates](chain/vendor/README.md) | libp2p, DNS, identify, mDNS, swarm and Yamux. MIT. See [copyright notices and terms](compliance/vendor-notices.txt). |
| [chain/vendor/litep2p](chain/vendor/litep2p/LICENSE) | litep2p, MIT. Preserve file-level notices, including the dual-licensed Yamux code. |
| [chain/vendor/sc-executor-wasmtime](chain/vendor/sc-executor-wasmtime/Cargo.toml) | Parity Technologies (UK) Ltd. [GPL-3.0-or-later](chain/node/LICENSE) WITH [Classpath-exception-2.0](https://spdx.org/licenses/Classpath-exception-2.0.html). This exception is specific to the component. |
| [chain/vendor/sp-wasm-interface](chain/vendor/sp-wasm-interface/Cargo.toml) | Parity Technologies (UK) Ltd. [Apache-2.0](LICENSE). Modified manifest. |
| [fl/flchain_fl/_substrate](fl/flchain_fl/_substrate/README.md) | substrate-interface 1.8.1, Stichting Polkascan and contributors. [Apache-2.0](fl/flchain_fl/_substrate/LICENSE). The private subset includes local modifications. |

[Crate versions, original archive digests and changes](chain/vendor/README.md) and
[Python provenance](fl/flchain_fl/_substrate/README.md) accompany the source.
The [node](chain/node/Cargo.toml) itself is GPL-3.0-or-later.
Consult the [release checklist](docs/OPEN_SOURCE_POLICY.md) and [inventory](compliance/licenses.tsv).

[Historical notice supplement](compliance/history.tar.gz) covers the four
published tags through v0.5.0. Read [its scope](docs/OPEN_SOURCE_AUDIT.md)
and [current intake decisions](docs/DEPENDENCY_DECISIONS.md) separately.

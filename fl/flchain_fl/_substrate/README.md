# Private Substrate RPC client

Derived from [substrate-interface 1.8.1](https://pypi.org/project/substrate-interface/1.8.1/),
Apache-2.0, copyright Stichting Polkascan and contributors. Original wheel SHA-256
`07737b0dc86fb8962ec09c3518577556534f9ffa58ef1164fc70ffe8a5c54837`.
See [LICENSE](LICENSE) and file headers.

Syngrad keeps the RPC and keypair modules in a private namespace. It omits
contracts and bundled light-client chainspecs, narrows exports, adjusts imports
and removes unused bindings. The optional RPC dependencies live in the
`substrate` extra. The signing and SCALE interfaces used by Syngrad are unchanged.
The BIP32 helper uses the cryptography secp256k1 backend for point derivation,
serialization and group order, removing the python-ecdsa dependency affected by
[GHSA-wj6h-64fc-37mp](https://github.com/advisories/GHSA-wj6h-64fc-37mp).

Track upstream security fixes. Remove this copy when upstream drops the affected
dependency. On refresh, update the provenance, native installer roots and the
client version in runtime_profile.py, and test the built wheel with the
substrate extra, test_substrate_backend.py and the chain client suite.

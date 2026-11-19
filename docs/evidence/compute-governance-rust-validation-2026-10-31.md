# Governance / fixed-supply Rust integration validation

Date: 2026-10-31 UTC. Unreleased source boundary: runtime spec 51, FL envelope 12.
No commit, publication, deployment, supply adoption or production mint occurred.

| Command | Result |
| --- | --- |
| `cargo fmt --all` followed by `cargo fmt --all -- --check` | Passed |
| `SKIP_WASM_BUILD=1 cargo test --workspace` | Passed: 549 tests, 0 failed, 0 ignored, across 23 unit/doc-test result groups |
| `SKIP_WASM_BUILD=1 cargo clippy --workspace --all-targets -- -D warnings` | Passed |
| `python scripts/check_protocol_manifest.py --update` then `--check` | Updated and passed; includes ComputeGovernance index18 and governance v1 domain |
| `python scripts/update_docs_from_manifest.py --update` then `--check` | Updated and passed for README, ARCHITECTURE and CONSENSUS generated blocks |
| `python scripts/check_prod_spec.py --allow-seed-audit-policy chain/specs/production-genesis-patch.json` | Production security structure passed; seed calibration provenance explicitly not verified |
| `PYTHONPATH=fl python -m pytest fl/tests/test_protocol_manifest.py fl/tests/test_check_prod_spec.py -q` | Passed: 94 tests |

Rust logs for this execution are retained in the session workspace as
`/workspace/flchain-rust-workspace-validation.log` and
`/workspace/flchain-rust-clippy-validation.log`. Those absolute session files are
not portable repository artifacts. Commands used the existing managed Rust
activation script and the installed Python validation environment.

Coverage includes the new governance pallet, concrete runtime adapters, guarded
supply adoption/privileged-call filtering, fresh-governed-genesis account audit,
legacy rejection, dynamic admission pause, funded settlement/economics and the
existing workspace. Corrupt-storage tests deliberately log decode errors while
verifying fail-closed behavior. The dependency trie-db emits an existing future-
incompatibility notice; strict source clippy still passes.

## Fresh WASM/node and raw-spec follow-up

The follow-up ran `env -u SKIP_WASM_BUILD cargo build -p flchain-node` using the
existing local toolchain and cache. The first attempt exited 101 with E0277:
ComputeGovernance Track/TrackPolicy had std-only serde derives, while the no_std
WASM genesis API also needs Serialize/Deserialize. The derives now work in
no_std using the existing alloc/derive serde dependency. The corrected build
passed in 46.26 seconds. No dependency/network failure or fallback was observed.
A concise initial-failure record is `/workspace/flchain-fresh-node-first-failure.txt`;
the full first-attempt log was overwritten by the retry, so that file explicitly
records that it is reconstructed from the inspected compiler diagnostics.

| Follow-up operation | Result |
| --- | --- |
| Fresh node + runtime WASM build with SKIP_WASM_BUILD removed | Passed |
| `flchain-node build-spec --chain dev --raw --disable-default-bootnode` | Passed; Development raw spec generated locally |
| `flchain-node build-spec --chain testnet --raw --disable-default-bootnode` with newly generated public-only offline fixture identities | Passed; production-profile Live raw spec generated locally; no network launched |
| Production raw checker with `--allow-seed-audit-policy` | Production security structure passed; calibration provenance unverified |
| Development raw checked against production requirements | Expected exit 1; negative control confirms development flags/keys are not production-safe |
| Direct raw-storage checks | Dev compute=true, production-profile compute=false; both governance=false, no adopted policies, no supply adoption or fresh-governed provenance |
| Embedded runtime byte comparison | Both raw specs contain exactly the fresh WASM bytes, 3,652,340 bytes; SHA256 `3b9619e96c12fc21b3c8ac16cd8d6147774bb8abc9e463ce6c43b66acccbf567` |
| Post-fix workspace tests | 549 passed, 0 failed, 0 ignored |
| Post-fix workspace/all-targets strict clippy, fmt-check, manifest/generated-doc checks | Passed |

Public fixture identities only are stored in
`/workspace/flchain-prod-spec-validation-public-identities.json`; no private
material is retained, and these identities are not approved operator identities.
Raw specs are `/workspace/flchain-dev-raw-governance-validation.json` and
`/workspace/flchain-prod-raw-governance-validation.json`. The node/WASM build log
is `/workspace/flchain-fresh-node-build-validation.log`. These session-local
files are not deployed chain configuration. Compact portable hashes and result
metadata are in `compute-governance-raw-spec-summary-2026-10-31.json` beside this
report.

No node or production network was started, and nothing was deployed/published.
The full Python fleet/compute suite remains owned by parallel validation and is
not claimed here. No real GPU, multi-host fleet, production calibration, external
supply-history audit, legacy migration rehearsal or live governance/supply
activation was run by this task. The seed-policy exception does not satisfy
calibration provenance acceptance. A raw production-profile spec generated with
public offline fixtures is structural evidence, not approval to run production.

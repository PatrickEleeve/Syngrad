# Release Process

FLChain releases are versioned with annotated Git tags in the `vX.Y.Z` format.
Every release must have:

- a committed `CHANGELOG.md` entry
- a pushed Git tag
- a short validation record

## Standard Workflow

1. Finalize code on the branch you want to release.
2. Move the relevant `Unreleased` notes in `CHANGELOG.md` into a new `## [vX.Y.Z] - YYYY-MM-DD` section.
3. Update `README.md` if the release changes deploy or usage expectations.
4. Run the validation set for the release.
5. Commit the release notes and any remaining release metadata.
6. Run `scripts/release.sh vX.Y.Z`.
7. Copy the matching `CHANGELOG.md` section into the GitHub Release body if you want a release page in addition to the tag.

## Validation Baseline

For code releases, run this baseline unless the change is strictly docs-only:

```bash
cargo check --workspace
cd fl && uv run pytest
maturin build -m privacy/python/Cargo.toml --release
scripts/local_testnet.sh smoke
```

If you intentionally skip any step, record that decision in the release notes.

## Policy

- Do not create a release from a dirty working tree.
- Do not release without updating `CHANGELOG.md`.
- Keep one `Unreleased` section at the top of `CHANGELOG.md`.
- Prefer one release commit followed by one annotated tag.
- Push both the branch head and the tag for every release.

## Deprecation & Rollback Strategy (M8)

### V1 (`V1Norm`) task deprecation

The scalar-norm V1 verification profile is superseded by the V2/V2.1 vector
path. Production is already V2-only:

- The runtime sets `pallet_task_registry::Config::AllowV1Tasks = ConstBool<false>`
  (`chain/runtime/src/lib.rs`), so `create_task` with `VerificationProfile::V1Norm`
  returns `V1TaskNotAllowed` on any production/public-testnet chain. Only the
  dev/local mocks keep `AllowV1Tasks = true` for legacy regression coverage.
- **Removal timeline**: V1 stays *decodable* (the `V1Norm` enum variant and the
  fl-pow `advance_task_epoch` path remain) through the M8 public-testnet program
  so historical tasks and pre-spec-11 state still read. The variant + its
  handlers are scheduled for physical removal **one minor release after mainnet
  launch** (a SCALE-layout change → a spec-version bump of its own), once no live
  task uses it. Until then, keep `AllowV1Tasks=false` in every non-dev spec.

### Per-milestone `spec_version` rollback

`spec_version` increases by exactly one per milestone (see the map in
`docs/COMPAT.md`): 10 = M1 … 16 = M7, **17 = M8**, **30 = review-remediation
train**. Runtime upgrades are forkless
(WASM), and each step is designed to be independently reversible:

- **Backward rollback** (17 → 16) is safe because M8 is *purely additive* — a new
  extrinsic at a new call index (`set_paused`, index 13) plus one genesis-default
  storage flag (`Paused`). No existing call, event, error, or storage layout
  changed, so a spec-16 runtime decodes all spec-17-era state (the extra
  `Paused` key is simply ignored) and spec-16/17 clients interoperate.
- **General procedure**: to roll back milestone N, `set_paused(true)` (freeze the
  round cadence), enact the `authorizeUpgrade`/`applyAuthorizedUpgrade` (or
  `system.setCode`) for the target WASM, confirm the head advances on the older
  `spec_version`, then `set_paused(false)`.
- Rollbacks that would cross a **SCALE-layout** boundary (e.g. the future V1
  removal, or the spec-15 `TaskProfile`/spec-16 `dp_policy` field additions) are
  NOT free: downgrading past them requires either draining affected state first
  or a migration. Treat those spec steps as one-way unless a tested migration
  exists.

### Emergency pause control (the M8 rollback-safety lever)

`Aggregation::set_paused(true)` (Root/governance, spec 17) is the intended first
action of any incident or rollback: it stops `crank_round` from opening new
rounds/attempts while letting in-flight rounds finish and settle/prune, so the
chain reaches a quiescent state before a runtime swap. See
`docs/DEPLOYMENT.md` → "Emergency pause & rollback".

### Emergency governance (intent)

The public-testnet Root key is a **single sudo key** today (bootstrap). Before
mainnet it MUST migrate to a **multisig behind a timelock**:

- Routine parameter changes (`set_round_interval`, `set_public_params`, task
  admin) → multisig with a short (e.g. 24 h) timelock so the community can react.
- **Emergency pause is the deliberate fast path**: `set_paused` should be
  reachable via a lower-threshold / zero-timelock emergency track (a dedicated
  `EnsureRootOrEmergencyMultisig` origin), because the whole point of a pause is
  to act faster than an attacker — while every *destructive* action (upgrades,
  slashing-parameter edits, treasury moves) stays behind the full timelock.
- This origin split is a runtime change tracked for the mainnet-hardening
  milestone; M8 ships `set_paused` gated on plain `EnsureRoot` as the substrate.

## Restricted / sandbox environments

Some execution environments (e.g. the Claude Code sandbox git relay) authorize
pushes **only to a designated working branch** and reject tag/ref pushes with
`HTTP 403`. In that case the release content can still be committed and merged to
`main`, but the annotated tag must be created from an environment with tag-push
permission (or via the GitHub UI). Do not attempt to bypass the denial.

## Tagged Releases

- `v0.1.0` — 2026-03-21: first deployable local FLChain stack.
- `v0.2.0` — 2026-07-01: security-hardening release. Two full security-audit
  rounds and their follow-ups, on-hardware DPoS pallet benchmarks, Opacus DP-SGD
  integration, and a docs refresh. Runtime `spec_version = 4`. See
  `CHANGELOG.md` `[v0.2.0]`.
  - Release content merged to `main` in PR #8 (merge commit `f4f1c101`).
  - **Pending tag push**: the `v0.2.0` tag was not pushed from the sandbox (git
    relay returned `403` for tag refs — see "Restricted / sandbox environments"
    above). Create it from an authorized environment:

    ```bash
    git fetch origin main
    git tag -a v0.2.0 f4f1c101 -m "FLChain v0.2.0"
    git push origin v0.2.0
    # or, from a clean checkout of main: scripts/release.sh v0.2.0
    ```

    Pushing the tag triggers `.github/workflows/release.yml` (gates + node binary
    build + GitHub Release from the CHANGELOG section).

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

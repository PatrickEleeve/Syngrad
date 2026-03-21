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

## First Tagged Release

- `v0.1.0`: first deployable local FLChain stack

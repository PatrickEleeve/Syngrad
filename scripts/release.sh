#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/release.sh vX.Y.Z [--dry-run]

Creates an annotated release tag after verifying:
  - the working tree is clean
  - CHANGELOG.md contains a matching version section
  - every ordinary-user installer and Compose default selects the same version
  - protocol, generated docs, no-reward genesis and distribution checks pass

By default the script pushes the current branch and the tag to origin.
Use --dry-run to validate inputs and print the release notes without tagging.
EOF
}

die() {
  echo "release: $*" >&2
  exit 1
}

extract_notes() {
  local version="$1"
  awk -v version="$version" '
    index($0, "## [" version "]") == 1 { in_section = 1 }
    in_section {
      if ($0 ~ /^## \[/ && index($0, "## [" version "]") != 1) {
        exit
      }
      print
    }
  ' CHANGELOG.md
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage
  exit 1
fi

version="$1"
dry_run="false"

if [[ $# -eq 2 ]]; then
  if [[ "$2" != "--dry-run" ]]; then
    usage
    exit 1
  fi
  dry_run="true"
fi

[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must match vX.Y.Z"

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "not inside a git repository"
git diff --quiet || die "working tree has unstaged changes"
git diff --cached --quiet || die "index has staged but uncommitted changes"

branch="$(git branch --show-current)"
[[ -n "$branch" ]] || die "detached HEAD is not supported for release tagging"

git remote get-url origin >/dev/null 2>&1 || die "remote 'origin' is not configured"
git rev-parse "refs/tags/$version" >/dev/null 2>&1 && die "tag $version already exists"
grep -q "^## \\[$version\\]" CHANGELOG.md || die "CHANGELOG.md is missing a section for $version"
PYTHONDONTWRITEBYTECODE=1 python3 scripts/check_distribution.py \
  check-composes --root . --expected-release "$version" \
  || die "distribution defaults do not match $version"
python3 scripts/check_protocol_manifest.py --check
python3 scripts/update_docs_from_manifest.py --check
python3 scripts/check_distribution.py self-test
# Match the release workflow. This candidate must keep on-chain rewards halted.
python3 scripts/check_prod_spec.py --allow-seed-audit-policy \
  chain/specs/production-genesis-patch.json

notes="$(extract_notes "$version")"
[[ -n "$notes" ]] || die "failed to extract release notes for $version"

echo "Preparing release $version from branch $branch"
echo
echo "$notes"
echo

if [[ "$dry_run" == "true" ]]; then
  echo "Dry run only; no tag created."
  exit 0
fi

git tag -a "$version" -m "Release $version"
git push origin "$branch"
git push origin "$version"

echo "Release $version pushed successfully."

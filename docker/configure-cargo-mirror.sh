#!/bin/sh
# Opt-in Cargo settings for builds on restricted networks (builder stages only).
#
#   configure-cargo-mirror "<registry-or-empty>" "<jobs-or-empty>"
#
# With both arguments empty this writes nothing, so default builds are
# unchanged. The resulting config lives in the builder stage's CARGO_HOME and
# never reaches a runtime image. See docs/DEPLOYMENT.md "Restricted-network
# image builds".
set -eu

registry="${1:-}"
jobs="${2:-}"
config="${CARGO_HOME:?CARGO_HOME is required}/config.toml"

if [ -n "$registry" ]; then
    case "$registry" in
        sparse+https://*|https://*)
            ;;
        *)
            echo "FLCHAIN_CARGO_REGISTRY_MIRROR must be sparse+https:// or https://, got: $registry" >&2
            exit 1
            ;;
    esac
    case "$registry" in
        *'"'*|*"'"*|*"\\"*|*" "*|*'$'*|*'`'*)
            echo "FLCHAIN_CARGO_REGISTRY_MIRROR contains unsafe characters" >&2
            exit 1
            ;;
    esac
    cat >>"$config" <<EOF
[source.crates-io]
replace-with = "flchain-mirror"

[source.flchain-mirror]
registry = "$registry"
EOF
    echo "cargo: crates-io replaced with $registry"
fi

if [ -n "$jobs" ]; then
    case "$jobs" in
        *[!0-9]*|0)
            echo "FLCHAIN_CARGO_BUILD_JOBS must be a positive integer, got: $jobs" >&2
            exit 1
            ;;
    esac
    printf '\n[build]\njobs = %s\n' "$jobs" >>"$config"
    echo "cargo: build.jobs = $jobs"
fi

#!/bin/sh
set -eu

umask "${FLCHAIN_UMASK:-027}"

if [ -n "${FLCHAIN_NODE_EXTRA_ARGS:-}" ]; then
    # shellcheck disable=SC2086
    set -- "$@" ${FLCHAIN_NODE_EXTRA_ARGS}
fi

if [ "$(id -u)" -eq 0 ]; then
    mkdir -p /data
    chown -R flchain:flchain /data
    exec gosu flchain "$@"
fi

exec "$@"

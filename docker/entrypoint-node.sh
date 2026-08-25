#!/bin/sh
set -eu

umask "${FLCHAIN_UMASK:-027}"

all_args="$* ${FLCHAIN_NODE_EXTRA_ARGS:-}"
if [ "${FLCHAIN_DEPLOYMENT_MODE:-local}" = "production" ]; then
    chain_spec=""
    expect_chain_value=0
    # shellcheck disable=SC2086
    for arg in "$@" ${FLCHAIN_NODE_EXTRA_ARGS:-}; do
        if [ "$expect_chain_value" -eq 1 ]; then
            if [ -n "$chain_spec" ]; then
                echo "Refusing production start with multiple --chain arguments" >&2
                exit 1
            fi
            chain_spec="$arg"
            expect_chain_value=0
            continue
        fi
        case "$arg" in
            --chain)
                expect_chain_value=1
                ;;
            --chain=*)
                if [ -n "$chain_spec" ]; then
                    echo "Refusing production start with multiple --chain arguments" >&2
                    exit 1
                fi
                chain_spec="${arg#--chain=}"
                ;;
        esac
    done
    if [ "$expect_chain_value" -eq 1 ] || [ "$chain_spec" != "/spec/chain-raw.json" ]; then
        echo "Refusing production start unless --chain is exactly /spec/chain-raw.json" >&2
        exit 1
    fi
    case " $all_args " in
        *" --alice "*|*" --bob "*|*" --charlie "*|*" --dave "*|*" --eve "*|*" --ferdie "*|*" --unsafe-force-node-key-generation "*)
            echo "Refusing production start with local dev authority flags or unsafe node key generation" >&2
            exit 1
            ;;
    esac
    case " $all_args " in
        *" --chain dev "*|*" --chain=dev "*|*" --rpc-methods Unsafe "*|*" --rpc-methods=Unsafe "*|*" --rpc-cors=all "*)
            echo "Refusing production start with dev chain, Unsafe RPC, or rpc-cors=all" >&2
            exit 1
            ;;
    esac
    if [ "${FLCHAIN_ALLOW_PUBLIC_BIND:-0}" != "1" ]; then
        for bind_pair in \
            "FLCHAIN_RPC_BIND_HOST=${FLCHAIN_RPC_BIND_HOST:-127.0.0.1}" \
            "FLCHAIN_P2P_BIND_HOST=${FLCHAIN_P2P_BIND_HOST:-127.0.0.1}" \
            "FLCHAIN_NODE_PROMETHEUS_BIND_HOST=${FLCHAIN_NODE_PROMETHEUS_BIND_HOST:-127.0.0.1}"
        do
            bind_var="${bind_pair%%=*}"
            bind_value="${bind_pair#*=}"
            case "$bind_value" in
                0.0.0.0|::)
                    echo "Refusing production start with public $bind_var=$bind_value; set FLCHAIN_ALLOW_PUBLIC_BIND=1 only behind an explicit firewall" >&2
                    exit 1
                    ;;
            esac
        done
    fi
fi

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

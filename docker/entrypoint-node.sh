#!/bin/sh
set -eu

umask "${FLCHAIN_UMASK:-027}"

if [ "${FLCHAIN_DEPLOYMENT_MODE:-local}" = "production" ]; then
    chain_spec=""
    expect_chain_value=0
    expect_rpc_cors_value=0
    expect_rpc_methods_value=0
    set -f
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
        if [ "$expect_rpc_cors_value" -eq 1 ]; then
            case "$arg" in
                all|ALL|*,all|all,*|*,all,*|*,ALL|ALL,*|*,ALL,*|*'*'*)
                    echo "Refusing production start with permissive --rpc-cors $arg" >&2
                    exit 1
                    ;;
            esac
            expect_rpc_cors_value=0
            continue
        fi
        if [ "$expect_rpc_methods_value" -eq 1 ]; then
            case "$arg" in
                Unsafe|unsafe|UNSAFE)
                    echo "Refusing production start with --rpc-methods $arg" >&2
                    exit 1
                    ;;
            esac
            expect_rpc_methods_value=0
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
            --dev|--alice|--bob|--charlie|--dave|--eve|--ferdie|--unsafe-force-node-key-generation)
                echo "Refusing production start with local dev authority flags or unsafe node key generation" >&2
                exit 1
                ;;
            --unsafe-rpc-external|--unsafe-ws-external)
                echo "Refusing production start with unsafe external RPC flag: $arg" >&2
                exit 1
                ;;
            --rpc-external|--prometheus-external)
                if [ "${FLCHAIN_ALLOW_PUBLIC_BIND:-0}" != "1" ]; then
                    echo "Refusing production start with $arg without FLCHAIN_ALLOW_PUBLIC_BIND=1" >&2
                    exit 1
                fi
                ;;
            --rpc-cors)
                expect_rpc_cors_value=1
                ;;
            --rpc-cors=*)
                cors_value="${arg#--rpc-cors=}"
                case "$cors_value" in
                    all|ALL|*,all|all,*|*,all,*|*,ALL|ALL,*|*,ALL,*|*'*'*)
                        echo "Refusing production start with permissive --rpc-cors=$cors_value" >&2
                        exit 1
                        ;;
                esac
                ;;
            --rpc-methods)
                expect_rpc_methods_value=1
                ;;
            --rpc-methods=*)
                methods_value="${arg#--rpc-methods=}"
                case "$methods_value" in
                    Unsafe|unsafe|UNSAFE)
                        echo "Refusing production start with --rpc-methods=$methods_value" >&2
                        exit 1
                        ;;
                esac
                ;;
        esac
    done
    set +f
    if [ "$expect_chain_value" -eq 1 ] || [ "$chain_spec" != "/spec/chain-raw.json" ]; then
        echo "Refusing production start unless --chain is exactly /spec/chain-raw.json" >&2
        exit 1
    fi
    if [ "$expect_rpc_cors_value" -eq 1 ] || [ "$expect_rpc_methods_value" -eq 1 ]; then
        echo "Refusing production start with incomplete --rpc-cors or --rpc-methods argument" >&2
        exit 1
    fi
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
    set -f
    # shellcheck disable=SC2086
    set -- "$@" ${FLCHAIN_NODE_EXTRA_ARGS}
    set +f
fi

if [ "$(id -u)" -eq 0 ]; then
    mkdir -p /data
    chown -R flchain:flchain /data
    exec gosu flchain "$@"
fi

exec "$@"

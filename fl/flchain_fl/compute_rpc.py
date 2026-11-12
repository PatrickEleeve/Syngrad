"""Bounded read recovery for the compute service's Substrate WebSocket transport.

Do not retry submissions or subscriptions: their outcome may already be visible
on chain. The existing durable transaction journal reconciles those outcomes.
HTTP transports and injected non-WebSocket test adapters are unchanged.
"""

import json
import threading

READ_METHODS = frozenset(
    {
        "chain_getBlock",
        "chain_getBlockHash",
        "chain_getHeader",
        "chain_getFinalizedHead",
        "chain_getFinalisedHead",
        "state_getRuntimeVersion",
        "state_getMetadata",
        "state_getStorage",
        "state_getStorageAt",
        "state_getKeys",
        "state_getKeysPaged",
        "state_queryStorageAt",
        "state_getReadProof",
        "state_call",
        "system_chain",
        "system_chainType",
        "system_properties",
        "system_health",
        "system_name",
        "system_version",
        "system_accountNextIndex",
        "rpc_methods",
    }
)


def enable_read_reconnect(rpc):
    transport = getattr(rpc, "transport", None)
    if transport is None or not hasattr(transport, "auto_reconnect"):
        return rpc
    if getattr(transport, "_flchain_read_reconnect", False):
        return rpc
    from websocket import WebSocketConnectionClosedException, WebSocketTimeoutException

    connection_errors = (
        OSError,
        WebSocketConnectionClosedException,
        WebSocketTimeoutException,
    )
    request = transport.rpc_request
    lock = threading.RLock()
    # SDK automatic recursion does not distinguish reads from submissions.
    transport.auto_reconnect = False

    def reconnect():
        try:
            transport.close()
        except connection_errors:
            pass
        transport.connect()

    def rpc_request(payload, result_handler=None):
        with lock:
            try:
                return request(payload, result_handler=result_handler)
            except (*connection_errors, json.JSONDecodeError) as exc:
                # Some SDK versions decode recv()=="" on a closed WebSocket
                # before reporting connection loss. Malformed nonempty JSON is
                # still a protocol error, never a reconnect success shortcut.
                if isinstance(exc, json.JSONDecodeError) and exc.doc != "":
                    raise
                if (
                    payload.get("method") not in READ_METHODS
                    or result_handler is not None
                ):
                    # Repair the channel for the *next* reconciliation read, but
                    # leave the ambiguous mutation failed for the journal caller.
                    try:
                        reconnect()
                    except connection_errors:
                        pass
                    raise
                reconnect()
                # A second failure propagates. Never recurse without a bound.
                return request(payload, result_handler=result_handler)

    transport.rpc_request = rpc_request
    transport._flchain_read_reconnect = True
    return rpc

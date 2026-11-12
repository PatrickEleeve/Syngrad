from types import SimpleNamespace

import pytest
from flchain_fl.compute_rpc import enable_read_reconnect

pytest.importorskip("websocket")


class Transport:
    auto_reconnect = True

    def __init__(self, failures=1):
        self.failures = failures
        self.calls = []
        self.connections = 0

    def close(self):
        pass

    def connect(self):
        self.connections += 1

    def rpc_request(self, payload, result_handler=None):
        self.calls.append(dict(payload))
        if self.failures:
            self.failures -= 1
            raise BrokenPipeError("stale socket after coordinator lease wait")
        return {"result": "finalized-head"}


def test_stale_read_reconnects_once_and_preserves_request():
    transport = Transport()
    rpc = enable_read_reconnect(SimpleNamespace(transport=transport))
    payload = {"id": 17, "method": "chain_getFinalizedHead", "params": []}
    assert rpc.transport.rpc_request(payload) == {"result": "finalized-head"}
    assert transport.calls == [payload, payload]
    assert transport.connections == 1
    assert transport.auto_reconnect is False


@pytest.mark.parametrize(
    "method",
    [
        "author_submitExtrinsic",
        "author_submitAndWatchExtrinsic",
        "system_addReservedPeer",
    ],
)
def test_ambiguous_mutation_is_not_replayed_and_next_read_can_reconcile(method):
    transport = Transport()
    rpc = enable_read_reconnect(SimpleNamespace(transport=transport))
    mutation = {"id": 1, "method": method, "params": ["signed-bytes"]}
    with pytest.raises(BrokenPipeError):
        rpc.transport.rpc_request(mutation)
    assert transport.calls == [mutation]
    read = {"id": 2, "method": "state_getStorage", "params": ["receipt-key"]}
    assert rpc.transport.rpc_request(read) == {"result": "finalized-head"}
    assert transport.calls == [mutation, read]
    assert transport.connections == 1


def test_repeated_failure_and_double_install_cannot_create_unbounded_retries():
    transport = Transport(failures=10)
    rpc = SimpleNamespace(transport=transport)
    enable_read_reconnect(rpc)
    enable_read_reconnect(rpc)
    with pytest.raises(BrokenPipeError):
        transport.rpc_request({"method": "state_getRuntimeVersion"})
    assert len(transport.calls) == 2
    assert transport.connections == 1


def test_subscription_handler_is_never_replayed():
    transport = Transport()
    enable_read_reconnect(SimpleNamespace(transport=transport))
    with pytest.raises(BrokenPipeError):
        transport.rpc_request(
            {"method": "chain_getHeader"}, result_handler=lambda *a: None
        )
    assert len(transport.calls) == 1


def test_non_connection_error_is_not_retried():
    transport = Transport()

    def invalid(*args, **kwargs):
        raise ValueError("invalid RPC response")

    transport.rpc_request = invalid
    enable_read_reconnect(SimpleNamespace(transport=transport))
    with pytest.raises(ValueError):
        transport.rpc_request({"method": "state_getStorage"})
    assert transport.connections == 0


@pytest.mark.parametrize(
    "method,expected_calls",
    [("chain_getFinalizedHead", 2), ("author_submitExtrinsic", 1)],
)
def test_empty_websocket_frame_recovers_reads_without_replaying_mutations(
    method, expected_calls
):
    import json

    transport = Transport(failures=0)
    original = transport.rpc_request
    seen = []

    def request(payload, result_handler=None):
        seen.append(payload)
        if len(seen) == 1:
            json.loads("")
        return original(payload, result_handler)

    transport.rpc_request = request
    enable_read_reconnect(SimpleNamespace(transport=transport))
    if expected_calls == 1:
        with pytest.raises(json.JSONDecodeError):
            transport.rpc_request({"method": method})
    else:
        assert transport.rpc_request({"method": method})["result"] == "finalized-head"
    assert len(seen) == expected_calls
    assert transport.connections == 1


def test_nonempty_malformed_json_is_not_retried():
    import json

    transport = Transport()

    def invalid(*args, **kwargs):
        json.loads("bad response")

    transport.rpc_request = invalid
    enable_read_reconnect(SimpleNamespace(transport=transport))
    with pytest.raises(json.JSONDecodeError):
        transport.rpc_request({"method": "chain_getFinalizedHead"})
    assert transport.connections == 0

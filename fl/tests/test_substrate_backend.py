"""Fixed public test vectors for the bundled Substrate client."""

import pytest

client = pytest.importorskip("flchain_fl._substrate")


def test_sr25519_alice_sign_and_verify():
    alice = client.Keypair.create_from_uri("//Alice")
    assert alice.ss58_address == "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
    signature = alice.sign(b"syngrad")
    assert alice.verify(b"syngrad", signature)
    assert not alice.verify(b"changed", signature)


def test_secp256k1_public_key_and_bip32_derivation():
    from flchain_fl._substrate.utils.ecdsa_helpers import (
        PublicKey, mnemonic_to_ecdsa_private_key,
    )

    generator = PublicKey((1).to_bytes(32, "big"))
    assert bytes(generator).hex() == (
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    )
    assert generator.address() == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    # Public BIP39 test mnemonic, Ethereum path m/44'/60'/0'/0/0.
    key = mnemonic_to_ecdsa_private_key("abandon " * 11 + "about")
    assert key.hex() == "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"
    with pytest.raises(ValueError):
        PublicKey(bytes(32))


def test_encrypt_message_generates_fresh_nonce_each_call():
    sender = client.Keypair.create_from_seed(
        b"\x11" * 32, crypto_type=client.KeypairType.ED25519
    )
    recipient = client.Keypair.create_from_seed(
        b"\x22" * 32, crypto_type=client.KeypairType.ED25519
    )

    ct1 = sender.encrypt_message(b"same-plaintext", recipient.public_key)
    ct2 = sender.encrypt_message(b"same-plaintext", recipient.public_key)

    assert ct1[:24] != ct2[:24]
    assert ct1 != ct2
    assert recipient.decrypt_message(ct1, sender.public_key) == b"same-plaintext"
    assert recipient.decrypt_message(ct2, sender.public_key) == b"same-plaintext"


def test_verify_rejects_wrapped_payload_by_default():
    alice = client.Keypair.create_from_uri("//Alice")
    wrapped_sig = alice.sign(b"<Bytes>syngrad</Bytes>")

    assert not alice.verify(b"syngrad", wrapped_sig)
    assert alice.verify(b"syngrad", wrapped_sig, allow_wrapped=True)


def test_websocket_transport_queue_bound_eof_and_reconnect_cap(monkeypatch):
    import json
    from websocket import WebSocketConnectionClosedException
    from flchain_fl._substrate.transport import websocket as ws_mod

    # 1. Queue bound: flood unrelated messages before the real response arrives.
    unrelated = [
        json.dumps({"jsonrpc": "2.0", "method": "sub", "params": {"subscription": "other", "result": i}})
        for i in range(12)
    ]
    unrelated.append(json.dumps({"jsonrpc": "2.0", "id": 1, "result": "ok"}))

    class _FloodSocket:
        def __init__(self, frames):
            self._frames = list(frames)
            self.closed = False

        def send(self, _data):
            pass

        def recv(self):
            return self._frames.pop(0)

        def close(self):
            self.closed = True

    sock = _FloodSocket(unrelated)
    transport = ws_mod.WebsocketTransport(websocket=sock, max_queue_size=4)
    resp = transport.rpc_request({"jsonrpc": "2.0", "id": 1, "method": "x", "params": []})
    assert resp["result"] == "ok"
    assert len(transport._WebsocketTransport__rpc_message_queue) <= 4

    # 2. EOF (empty frame) raises WebSocketConnectionClosedException cleanly.
    eof_sock = _FloodSocket([""])
    eof_transport = ws_mod.WebsocketTransport(websocket=eof_sock)
    with pytest.raises(WebSocketConnectionClosedException):
        eof_transport.rpc_request({"jsonrpc": "2.0", "id": 2, "method": "x", "params": []})
    assert eof_sock.closed

    # 3. Reconnect closes old socket and caps retries iteratively (no infinite recursion).
    created = []

    class _AlwaysClosedSocket:
        def __init__(self):
            self.closed = False

        def send(self, _data):
            raise WebSocketConnectionClosedException("closed")

        def close(self):
            self.closed = True

    def fake_create_connection(_url, **_kwargs):
        s = _AlwaysClosedSocket()
        created.append(s)
        return s

    monkeypatch.setattr(ws_mod, "create_connection", fake_create_connection)
    reconnecting = ws_mod.WebsocketTransport(
        url="ws://127.0.0.1:9944", auto_reconnect=True, max_reconnect_attempts=2
    )
    with pytest.raises(WebSocketConnectionClosedException):
        reconnecting.rpc_request({"jsonrpc": "2.0", "id": 3, "method": "x", "params": []})
    # Initial connect + 2 reconnect attempts = 3 sockets total, all closed.
    assert len(created) == 3
    assert all(s.closed for s in created)


def test_http_transport_timeout_close_and_invalid_json():
    from flchain_fl._substrate.exceptions import SubstrateRequestException
    from flchain_fl._substrate.transport.http import HttpTransport

    transport = HttpTransport("http://127.0.0.1:9933")
    assert transport.timeout == 30

    captured = {}

    class _FakeResponse:
        status_code = 200

        def json(self):
            raise ValueError("not json")

    def fake_request(method, url, **kwargs):
        captured.update(kwargs)
        return _FakeResponse()

    transport.session.request = fake_request
    with pytest.raises(SubstrateRequestException, match="invalid JSON"):
        transport.rpc_request({"jsonrpc": "2.0", "id": 1, "method": "x", "params": []})
    assert captured["timeout"] == 30

    closed = {"flag": False}
    transport.session.close = lambda: closed.__setitem__("flag", True)
    transport.close()
    assert closed["flag"] is True
    with pytest.raises(SubstrateRequestException, match="closed"):
        transport.rpc_request({"jsonrpc": "2.0", "id": 2, "method": "x", "params": []})


def test_substrate_interface_atomic_supports_rpc_method_and_init_runtime():
    from flchain_fl._substrate.base import SubstrateInterface
    from flchain_fl._substrate.exceptions import SubstrateRequestException

    iface = object.__new__(SubstrateInterface)
    iface.config = {"rpc_methods": None}
    calls = {"count": 0}

    def flaky_rpc(method, params, result_handler=None):
        calls["count"] += 1
        if calls["count"] == 1:
            raise SubstrateRequestException("transient")
        return {"result": {"methods": ["chain_getHead"]}}

    iface.rpc_request = flaky_rpc
    with pytest.raises(SubstrateRequestException):
        iface.supports_rpc_method("chain_getHead")
    assert iface.config["rpc_methods"] is None
    assert iface.supports_rpc_method("chain_getHead") is True

    # init_runtime must not mutate cached block_hash/runtime_version on failure.
    iface.block_hash = "0xold"
    iface.block_id = 10
    iface.runtime_version = 1
    iface.transaction_version = 1
    iface.metadata = object()
    iface.cache_region = None
    iface._SubstrateInterface__metadata_cache = {}
    iface.debug_message = lambda _msg: None
    iface.rpc_request = lambda method, params, result_handler=None: (
        {"result": {"parentHash": "0xparent"}}
        if method == "chain_getHeader"
        else {}
    )
    iface.get_block_runtime_version = lambda block_hash: {"specVersion": 2, "transactionVersion": 2}

    def fail_metadata(block_hash=None, decode=True):
        raise SubstrateRequestException("metadata fetch failed")

    iface.get_block_metadata = fail_metadata
    with pytest.raises(SubstrateRequestException, match="metadata fetch failed"):
        iface.init_runtime(block_hash="0xnew")
    assert iface.block_hash == "0xold"
    assert iface.block_id == 10
    assert iface.runtime_version == 1


def test_substrate_interface_nmap_key_indexing_and_watch_terminal_statuses():
    from types import SimpleNamespace
    from scalecodec.types import GenericExtrinsic
    from flchain_fl._substrate.base import SubstrateInterface
    from flchain_fl._substrate.exceptions import SubstrateRequestException

    # Verify NMap key extraction for TripleMap with 0 params and 1 param.
    for given_params, expected_keys in [
        ([], ("k0", "k1", "k2")),
        (["p0"], ("k1", "k2")),
    ]:
        iface = object.__new__(SubstrateInterface)
        iface.init_runtime = lambda block_hash=None: None
        iface.runtime_config = None
        storage_item = SimpleNamespace(
            value={"name": "TriMap"},
            get_value_type_string=lambda: "u32",
            get_params_type_string=lambda: ["u32", "u32", "u32"],
            get_param_hashers=lambda: ["Blake2_128Concat", "Blake2_128Concat", "Blake2_128Concat"],
        )
        pallet = SimpleNamespace(get_storage_function=lambda _name: storage_item)
        iface.metadata = SimpleNamespace(get_metadata_pallet=lambda _mod: pallet)

        from flchain_fl._substrate import base as base_mod

        orig_create = base_mod.StorageKey.create_from_storage_function
        try:
            base_mod.StorageKey.create_from_storage_function = staticmethod(
                lambda *a, **kw: SimpleNamespace(to_hex=lambda: "0xaa")
            )
            iface.rpc_request = lambda method, params: (
                {"result": ["0xaa00"]}
                if method == "state_getKeysPaged"
                else {"result": [{"changes": [["0xaa00", "0x01"]]}]}
            )

            def fake_decode(type_string, scale_bytes, return_scale_obj=False, block_hash=None):
                if type_string == "u32":
                    return SimpleNamespace(value=42)
                # Build alternating (hash, key) tuple matching expected_keys.
                objs = []
                for k in expected_keys:
                    objs.extend([b"hash", k])
                return SimpleNamespace(value_object=tuple(objs))

            iface.decode_scale = fake_decode
            qmr = iface.query_map("P", "TriMap", params=given_params, block_hash="0x01", ignore_decoding_errors=False)
            assert qmr.records[0][0] == expected_keys
        finally:
            base_mod.StorageKey.create_from_storage_function = orig_create

    # Verify submit_extrinsic watch handles invalid, usurped, finalityTimeout, dropped.
    class _FakeExtrinsic(GenericExtrinsic):
        def __init__(self):
            self.data = "0xdeadbeef"

        @property
        def extrinsic_hash(self):
            return b"\xab" * 32

    for terminal_payload in [
        "invalid",
        "dropped",
        {"usurped": "0x1234"},
        {"finalityTimeout": "0x5678"},
    ]:
        unwatched = []
        iface = object.__new__(SubstrateInterface)

        def fake_watch_rpc(method, params, result_handler=None):
            if method == "author_unwatchExtrinsic":
                unwatched.append(params[0])
                return {"result": True}
            assert method == "author_submitAndWatchExtrinsic"
            return result_handler(
                {"params": {"subscription": "sub-1", "result": terminal_payload}},
                0,
                "sub-1",
            )

        iface.rpc_request = fake_watch_rpc
        with pytest.raises(SubstrateRequestException, match="Submit extrinsic failed"):
            iface.submit_extrinsic(_FakeExtrinsic(), wait_for_finalization=True)
        assert unwatched == ["sub-1"]

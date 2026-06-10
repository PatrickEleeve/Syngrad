import threading

import pytest

from flchain_fl.chain_client import (
    SubstrateRPCClient,
    _blob,
    _bounded_vec,
    _encode_vrf_output,
    _params_id_from_public_params,
    _runtime_mod_proof,
    _runtime_range_proof,
    _verification_profile_value,
    _validate_signer_uri,
)
from flchain_fl.vss_prover import PublicParams, VSSConfig, VSSProver


def _make_rust_bundle():
    pytest.importorskip("flchain_privacy")
    params = PublicParams.demo((59, 61, 67, 71), threshold=2)
    prover = VSSProver(
        params=params,
        config=VSSConfig(
            quantization_bits=16,
            crt_primes=params.crt_primes,
            use_rust_backend=True,
        ),
    )
    bundle = prover.commit_and_prove(
        gradient_norm=0.05,
        shard_index=0,
        dp_noise_seed=b"chain-client-test",
        dp_sigma=0.8,
    )
    return params, bundle


def test_bounded_vec_helpers_wrap_inner_sequence():
    assert _bounded_vec([1, 2, 3]) == [[1, 2, 3]]
    assert _blob(b"\x01\x02\x03") == [[1, 2, 3]]


def test_runtime_vss_payload_uses_blob_wrappers_but_keeps_fixed_arrays():
    _, bundle = _make_rust_bundle()

    runtime_range = _runtime_range_proof(bundle.range_proof, bundle.quantized_norm)
    runtime_mod = _runtime_mod_proof(bundle.mod_proof, bundle.quantized_norm)

    assert len(runtime_range["lower"]) == 4
    assert len(runtime_range["upper"]) == 4
    assert runtime_range["lower"][0]["value"][0]
    assert isinstance(runtime_range["lower"][0]["value"][0][0], int)
    assert len(runtime_mod["commitment_t"]) == 1
    assert len(runtime_mod["response_zk"]) == 1
    assert len(runtime_mod["response_zr"]) == 1


def test_encode_vrf_output_uses_real_vrf_pre_output_shape():
    encoded = _encode_vrf_output(
        {
            "pre_output": "11" * 32,
            "proof": "22" * 64,
            "output": "33" * 32,
        }
    )

    assert encoded["pre_output"] == [0x11] * 32
    assert encoded["proof"] == [0x22] * 64


def test_v2_params_id_is_deterministic_for_public_params():
    params = PublicParams.demo((59, 61, 67, 71), threshold=2)

    assert _params_id_from_public_params(params) == _params_id_from_public_params(params)
    assert len(_params_id_from_public_params(params)) == 32


def test_verification_profile_normalization_accepts_proto_and_runtime_names():
    assert _verification_profile_value("V2_SKETCH") == "V2Sketch"
    assert _verification_profile_value("VERIFICATION_PROFILE_V1_NORM") == "V1Norm"


def test_validate_signer_uri_rejects_public_dev_keys_unless_explicitly_allowed(monkeypatch):
    monkeypatch.delenv("CHAIN_ALLOW_DEV_KEYS", raising=False)
    with pytest.raises(RuntimeError, match="public dev key"):
        _validate_signer_uri("CHAIN_SIGNER_URI", "//Alice")

    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "1")
    _validate_signer_uri("CHAIN_SIGNER_URI", "//Alice")


def test_validate_signer_uri_rejects_empty_values():
    with pytest.raises(RuntimeError, match="required"):
        _validate_signer_uri("CHAIN_SIGNER_URI", "")


def test_substrate_rpc_client_requires_explicit_signer_uri():
    with pytest.raises(RuntimeError, match="CHAIN_SIGNER_URI"):
        SubstrateRPCClient()


class _FakeValue:
    def __init__(self, value):
        self.value = value


class _FakeReceipt:
    def __init__(self, extrinsic_hash: str) -> None:
        self.extrinsic_hash = extrinsic_hash


class _FakeEvent:
    def __init__(self, value):
        self.value = value


class _FakeKeypair:
    def __init__(self, address: str) -> None:
        self.ss58_address = address


class _FlakySubstrate:
    def __init__(self) -> None:
        self.query_failures = 1
        self.submit_failures = 1
        self.submitted_extrinsics = []

    def query(self, *, module, storage_function, params):
        if self.query_failures > 0:
            self.query_failures -= 1
            raise RuntimeError("temporary query failure")
        assert module == "FlPow"
        assert storage_function == "WorkerRecords"
        return _FakeValue({"avg_norm_quantized": 1})

    def get_chain_head(self):
        return "0xabc"

    def get_account_nonce(self, address):
        assert address == "5Alice"
        return 0

    def create_signed_extrinsic(self, *, call, keypair, nonce):
        return {"call": call, "keypair": keypair.ss58_address, "nonce": nonce}

    def submit_extrinsic(self, extrinsic, wait_for_inclusion=False):
        self.submitted_extrinsics.append(extrinsic)
        if self.submit_failures > 0:
            self.submit_failures -= 1
            raise RuntimeError("temporary submit failure")
        return _FakeReceipt("0xdeadbeef")

    def rpc_request(self, method, params):
        assert method == "engine_createBlock"
        assert params == [False, True, None]
        return {"result": {"created": True}}

    def get_events(self, block_hash):
        assert block_hash == "0xabc"
        return [
            _FakeEvent(
                {
                    "phase": "ApplyExtrinsic",
                    "extrinsic_idx": 0,
                    "module_id": "Balances",
                    "event_id": "Transfer",
                    "attributes": {},
                }
            )
        ]


def _make_test_client(substrate):
    client = object.__new__(SubstrateRPCClient)
    client._rpc_url = "ws://127.0.0.1:9944"
    client._auto_seal = True
    client._task_parameter_count = 7_000_000_000
    client._default_worker_stats = {
        "avg_norm_quantized": 0,
        "std_norm_quantized": 1_000_000_000,
    }
    client._max_retries = 1
    client._initial_backoff_seconds = 0.0
    client._backoff_multiplier = 2.0
    client._max_backoff_seconds = 0.0
    client._sleep = lambda _seconds: None
    client._nonce_lock = threading.Lock()
    client._cached_nonces = {}
    client._substrate = substrate
    client._signer = _FakeKeypair("5Alice")
    client._sudo_signer = client._signer
    return client


def test_resolve_account_id_none_targets_self():
    client = _make_test_client(_FlakySubstrate())
    assert client._resolve_account_id(None) == client.account_id


def test_resolve_account_id_passes_through_explicit_targets():
    client = _make_test_client(_FlakySubstrate())
    ss58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
    hex_id = "0x" + "ab" * 32
    assert client._resolve_account_id(ss58) == ss58
    assert client._resolve_account_id(hex_id) == hex_id


def test_resolve_account_id_rejects_unparseable_label():
    client = _make_test_client(_FlakySubstrate())
    # A short, non-hex label cannot be resolved to an account id and must NOT
    # silently fall back to the caller's own account.
    with pytest.raises(ValueError, match="cannot resolve worker_id"):
        client._resolve_account_id("worker-0")


def test_query_value_retries_transient_failures():
    client = _make_test_client(_FlakySubstrate())
    result = client._query_value("FlPow", "WorkerRecords", ["5Alice"])
    assert result == {"avg_norm_quantized": 1}


def test_submit_call_retries_same_extrinsic_after_transport_failure():
    substrate = _FlakySubstrate()
    client = _make_test_client(substrate)

    result = client._submit_call({"module": "FlPow"}, keypair=client._signer)

    assert result == "0xdeadbeef"
    assert len(substrate.submitted_extrinsics) == 2
    assert substrate.submitted_extrinsics[0] is substrate.submitted_extrinsics[1]

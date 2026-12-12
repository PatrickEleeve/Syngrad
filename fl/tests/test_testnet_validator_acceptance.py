"""Public testnet acceptance gates using an external fake HTTP observer."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "fl"))

from scripts import testnet_validator_acceptance as acceptance  # noqa: E402
from scripts.check_prod_spec import _audit_policy_map_storage_key, _encode_scale_audit_policy  # noqa: E402


def base58(data):
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, digit = divmod(number, 58)
        encoded = acceptance.BASE58[digit] + encoded
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + encoded


def peer(n):
    # Identity multihash wrapping a protobuf ed25519 public key.
    return base58(b"\x00\x24\x08\x01\x12\x20" + bytes([n]) * 32)


def key(n):
    return "0x" + f"{n:02x}" * 32


@pytest.fixture
def manifest(tmp_path):
    m = acceptance.template()
    m["network"].update(expected_genesis_hash=key(99), raw_spec_sha256="ab" * 32)
    m["authorization"].update(approved_by="Network council", approval_reference="https://approval.org/123",
                              approved_at="2026-11-01T12:00:00Z")
    m["validators"] = [dict(operator=f"Operator {i}", host=f"validator{i}.public.org",
                            account_id=key(i), aura_public_key=key(i+10), grandpa_public_key=key(i+20),
                            peer_id=peer(i)) for i in range(1, 4)]
    m["bootnodes"] = [f"/dns4/boot.public.org/tcp/30333/p2p/{peer(1)}"]
    m["observer"] = {"operator": "External observer", "peer_id": peer(4)}
    top = {"0x" + acceptance.storage_key(pallet, item): value for pallet, item, value in (
        ("Aggregation", "AllowUnattested", "0x00"), ("FlPow", "DpBudgetLimit", "0xa086010000000000"),
        ("TaskRegistry", "UnbondingDelay", "0x8013030000000000"),
        ("TaskRegistry", "AllowUnpriced", "0x00"), ("FlPow", "RequireTranscript", "0x01"),
        ("FlPow", "RequirePayloadRoot", "0x01"), ("FlPow", "AuditPolicyCount", "0x01000000"),
        ("FlPow", "DefaultAuditPolicy", "0x00000000"), ("ComputeSettlement", "Enabled", "0x00"),
        ("ComputeGovernance", "RewardsHalted", "0x01"),
    )}
    top["0x" + _audit_policy_map_storage_key(0)] = "0x" + _encode_scale_audit_policy({
        "epsilonQuantized": 8_000_000, "epsilonScale": 6, "minReexecutedSteps": 5,
        "modelRuntimeFingerprint": [3] * 32, "calibrationManifestHash": [4] * 32,
    }).hex()
    raw = tmp_path / "raw.json"
    raw.write_text(json.dumps({"id": "flchain-testnet", "chainType": "Live", "bootNodes": m["bootnodes"],
                               "genesis": {"raw": {"top": top}}}))
    m["network"]["raw_spec_sha256"] = acceptance.hashlib.sha256(raw.read_bytes()).hexdigest()
    return m


@pytest.fixture
def raw_spec(manifest, tmp_path):
    return tmp_path / "raw.json"


@pytest.fixture
def rpc_server(manifest):
    state = {"height": 10, "error": None, "compute": "0x00", "compute_error": False,
             "authority_override": {}}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = request["method"]
            values = {
                "chain_getBlockHash": manifest["network"]["expected_genesis_hash"],
                "system_chain": "FLChain Public Testnet", "system_chainType": "Live",
                "system_nodeRoles": ["Full"], "system_localPeerId": manifest["observer"]["peer_id"],
                "system_health": {"peers": 3, "isSyncing": False}, "system_peers": [],
                "chain_getFinalizedHead": key(state["height"]),
                "chain_getHeader": {"number": hex(state["height"])},
                "state_getStorage": "0x0c" + "".join(v["account_id"][2:] for v in manifest["validators"]),
            }
            compute_request = method == "state_getStorage" and request["params"][0] == "0x" + acceptance.storage_key("ComputeSettlement", "Enabled")
            if compute_request:
                values[method] = state["compute"]
            if method == "state_getStorage":
                for pallet, field in (("Aura", "aura_public_key"), ("Grandpa", "grandpa_public_key")):
                    if request["params"][0] == "0x" + acceptance.storage_key(pallet, "Authorities"):
                        assert request["params"][1] == key(state["height"])
                        values[method] = state["authority_override"].get(pallet, "0x0c" + "".join(
                            v[field][2:] + ("0100000000000000" if pallet == "Grandpa" else "")
                            for v in manifest["validators"]))
            body = {"jsonrpc": "2.0", "id": 1}
            if state["error"] == method or compute_request and state["compute_error"]:
                body["error"] = {"code": -32601, "message": "unavailable"}
            else:
                body["result"] = values[method]
            encoded = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", state
    server.shutdown()
    server.server_close()
    thread.join()


def snapshots(manifest, rpc_server):
    url, state = rpc_server
    a = acceptance.observe(manifest, url, "before")
    state["height"] = 15
    b = acceptance.observe(manifest, url, "after")
    return [a, b]


def test_happy_path(manifest, rpc_server, raw_spec):
    assert acceptance.check_inputs(manifest) == ([], [])
    obs = snapshots(manifest, rpc_server)
    result = acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])
    assert result["verdict"] == "PASS", result
    assert result["restart"]["status"] == "declared"
    assert result["raw_spec_sha256"] == manifest["network"]["raw_spec_sha256"]
    assert result["scope"] == "network-consensus-acceptance"
    assert result["reward_bearing_admission"] == "not assessed: separate operator restriction"
    assert result["compute_settlement_enabled"] == "0x00"


def test_rehearsal_not_acceptance(manifest, rpc_server, raw_spec):
    manifest["authorization"]["purpose"] = "rehearsal"
    assert acceptance.verdict(manifest, snapshots(manifest, rpc_server), raw_spec, ["before", "after"])["verdict"] == "NOT_ACCEPTANCE"


@pytest.mark.parametrize("public_key", list(acceptance.DEV_ACCOUNT_NAMES) + sorted(acceptance.DEV_GRANDPA_KEYS))
def test_dev_key_rejected(manifest, public_key):
    manifest["validators"][0]["grandpa_public_key"] = "0x" + public_key
    assert "well-known development key rejected" in acceptance.check_inputs(manifest)[0]


def test_documented_dev_key_constants():
    assert len(acceptance.DEV_GRANDPA_KEYS) == 16
    # Substrate Alice/Bob GRANDPA public keys (sp_keyring Ed25519Keyring).
    assert "88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee" in acceptance.DEV_GRANDPA_KEYS
    assert "d17c2d7823ebf260fd138f2d7e27d114c0145d968b5ff5006125f2414fadae69" in acceptance.DEV_GRANDPA_KEYS


@pytest.mark.parametrize("field,value", [("private_key", "do-not-echo"), ("extra", "//do-not-echo"),
                                         ("extra", " ".join(["sensitive"] * 12))])
def test_secrets_not_echoed(manifest, tmp_path, monkeypatch, capsys, field, value):
    manifest[field] = value
    path = tmp_path / "m.json"
    path.write_text(json.dumps(manifest))
    monkeypatch.setattr(sys, "argv", ["acceptance", "check-inputs", "--manifest", str(path)])
    assert acceptance.main() != 0
    output = capsys.readouterr().out
    assert value not in output
    assert "secret-looking" in output


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.1", "169.254.1.1", "192.168.1.1", "::1", "fc00::1", "localhost"])
def test_private_bootnodes(manifest, host):
    kind = "ip6" if ":" in host else "dns" if host == "localhost" else "ip4"
    manifest["bootnodes"] = [f"/{kind}/{host}/tcp/30333/p2p/{peer(1)}"]
    assert acceptance.check_inputs(manifest)[0]


def test_duplicate_operator(manifest):
    manifest["validators"][1]["operator"] = " OPERATOR 1 "
    assert "duplicate validator operator" in acceptance.check_inputs(manifest)[0]


@pytest.mark.parametrize("mutation,expected", [("genesis", "FAIL"), ("height", "FAIL"),
                                             ("missing", "INCONCLUSIVE"), ("authority", "FAIL"),
                                             ("validators", "FAIL"), ("syncing", "FAIL")])
def test_bad_evidence(manifest, rpc_server, raw_spec, mutation, expected):
    obs = snapshots(manifest, rpc_server)
    if mutation == "genesis":
        obs[0]["genesis"] = key(98)
    elif mutation == "height":
        obs[1]["finalized_height"] = obs[0]["finalized_height"]
    elif mutation == "missing":
        del obs[0]["health"]
    elif mutation == "authority":
        obs[0]["roles"] = ["Authority"]
    elif mutation == "validators":
        obs[0]["validators"] = []
    elif mutation == "syncing":
        obs[0]["health"]["isSyncing"] = True
    assert acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])["verdict"] == expected


def test_rpc_error_inconclusive(manifest, rpc_server, raw_spec):
    rpc_server[1]["error"] = "system_health"
    obs = snapshots(manifest, rpc_server)
    assert acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])["verdict"] == "INCONCLUSIVE"


def test_optional_peers_unavailable(manifest, rpc_server, raw_spec):
    rpc_server[1]["error"] = "system_peers"
    obs = snapshots(manifest, rpc_server)
    assert obs[0]["peers"] == "unavailable"
    assert acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])["verdict"] == "PASS"


def test_empty_and_restart(manifest, rpc_server, raw_spec):
    assert acceptance.verdict(manifest, [], raw_spec, ["before", "after"])["verdict"] == "INCONCLUSIVE"
    obs = snapshots(manifest, rpc_server)
    assert acceptance.verdict(manifest, obs, raw_spec)["verdict"] == "PASS"
    assert acceptance.verdict(manifest, obs, raw_spec, ["after", "before"])["verdict"] == "INCONCLUSIVE"


def test_twox128_vector():
    assert (acceptance.twox128(b"System") + acceptance.twox128(b"Number")).hex() == (
        "26aa394eea5630e07c48ae0c9558cef702a5c1b19ab7a04f536c519aca4983ac")


@pytest.mark.parametrize("encoded", [None, "0x", "0x03", "0x04", "0x0000"])
def test_scale_invalid(encoded):
    with pytest.raises((ValueError, AttributeError, IndexError)):
        acceptance.decode_validators(encoded)


def test_raw_spec_gates(manifest, tmp_path, monkeypatch):
    raw = {"id": "flchain-testnet", "chainType": "Live", "bootNodes": manifest["bootnodes"],
           "genesis": {"raw": {"top": {"0x" + acceptance.storage_key("ComputeSettlement", "Enabled"): "0x00"}}}}
    path = tmp_path / "raw.json"
    path.write_text(json.dumps(raw))
    manifest["network"]["raw_spec_sha256"] = acceptance.hashlib.sha256(path.read_bytes()).hexdigest()
    called = []
    def check(spec, **kwargs):
        called.append(kwargs)
        return [], []
    monkeypatch.setattr(acceptance, "check_spec", check)
    assert acceptance.check_inputs(manifest, path) == ([], [])
    assert called == [{"allow_seed_audit_policy": True}]
    del raw["genesis"]["raw"]["top"]["0x" + acceptance.storage_key("ComputeSettlement", "Enabled")]
    path.write_text(json.dumps(raw))
    information = {}
    errors, unknown = acceptance.check_inputs(manifest, path, information=information)
    assert "raw spec sha256 mismatch" in errors
    assert unknown == []
    assert information == {"compute_settlement_enabled": "unknown"}


def test_production_check_not_bypassed(manifest, tmp_path):
    path = tmp_path / "raw.json"
    path.write_text(json.dumps({"genesis": {"raw": {"top": {"0x00": "0x00"}}}}))
    assert any("FlPow" in e for e in acceptance.check_inputs(manifest, path)[0])


def test_placeholder_template():
    assert acceptance.check_inputs(acceptance.template())[0]


def test_manifest_hash_binding(manifest, rpc_server, raw_spec):
    obs = snapshots(manifest, rpc_server)
    altered = deepcopy(manifest)
    altered["authorization"]["approved_by"] = "Other council"
    assert acceptance.verdict(altered, obs, raw_spec, ["before", "after"])["verdict"] == "FAIL"


def test_out_of_order(manifest, rpc_server, raw_spec):
    obs = snapshots(manifest, rpc_server)
    obs[1]["time"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    assert acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])["verdict"] == "FAIL"


@pytest.mark.parametrize("field", ["host", "account_id", "aura_public_key", "grandpa_public_key", "peer_id"])
def test_duplicate_identity(manifest, field):
    manifest["validators"][1][field] = manifest["validators"][0][field]
    assert "duplicate validator " + field in acceptance.check_inputs(manifest)[0]


@pytest.mark.parametrize("field", ["genesis", "chain_type", "roles", "peer_id", "health", "validators",
                                 "time", "errors"])
def test_unknown_never_passes(manifest, rpc_server, raw_spec, field):
    obs = snapshots(manifest, rpc_server)
    obs[1][field] = None
    assert acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])["verdict"] == "INCONCLUSIVE"


def test_cli_roundtrip(manifest, rpc_server, raw_spec, tmp_path, monkeypatch):
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps(manifest))
    for label, height in (("before", 10), ("after", 20)):
        rpc_server[1]["height"] = height
        monkeypatch.setattr(sys, "argv", ["acceptance", "observe", "--manifest", str(m),
                                         "--rpc", rpc_server[0], "--label", label,
                                         "--out", str(tmp_path / (label + ".json"))])
        assert acceptance.main() == 0
    output = tmp_path / "verdict.json"
    monkeypatch.setattr(sys, "argv", ["acceptance", "verdict", "--manifest", str(m),
                                     "--raw-spec", str(raw_spec),
                                     "--observation", str(tmp_path / "before.json"),
                                     "--observation", str(tmp_path / "after.json"),
                                     "--restart-between", "before,after", "--out", str(output)])
    assert acceptance.main() == 0
    assert json.loads(output.read_text())["verdict"] == "PASS"


@pytest.mark.parametrize("change,expected", [("hash", "FAIL"), ("policy", "FAIL"),
                                           ("missing", "INCONCLUSIVE"), ("unknown", "PASS")])
def test_verdict_requires_valid_archived_spec(manifest, rpc_server, raw_spec, change, expected):
    obs = snapshots(manifest, rpc_server)
    if change == "hash":
        raw_spec.write_text(raw_spec.read_text() + "\n")
    elif change == "missing":
        raw_spec.unlink()
    else:
        spec = json.loads(raw_spec.read_text())
        top = spec["genesis"]["raw"]["top"]
        if change == "policy":
            top["0x" + acceptance.storage_key("Aggregation", "AllowUnattested")] = "0x01"
        else:
            del top["0x" + acceptance.storage_key("ComputeSettlement", "Enabled")]
        raw_spec.write_text(json.dumps(spec))
        manifest["network"]["raw_spec_sha256"] = acceptance.hashlib.sha256(raw_spec.read_bytes()).hexdigest()
        for observation in obs:
            observation["manifest_sha256"] = acceptance.digest(manifest)
    result = acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])
    assert result["verdict"] == expected, result
    assert result["raw_spec_sha256"] == (None if change == "missing" else
                                         acceptance.hashlib.sha256(raw_spec.read_bytes()).hexdigest())


def test_cli_requires_raw_spec(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["acceptance", "verdict", "--manifest", "m.json",
                                     "--observation", "before.json", "--out", "out.json"])
    with pytest.raises(SystemExit) as error:
        acceptance.main()
    assert error.value.code == 2
    assert "--raw-spec" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0x00", "0x01", None, "0xgg"])
def test_compute_storage_informational(manifest, rpc_server, raw_spec, value):
    spec = json.loads(raw_spec.read_text())
    top = spec["genesis"]["raw"]["top"]
    storage = "0x" + acceptance.storage_key("ComputeSettlement", "Enabled")
    if value is None:
        del top[storage]
    else:
        top[storage] = value
    raw_spec.write_text(json.dumps(spec))
    manifest["network"]["raw_spec_sha256"] = acceptance.hashlib.sha256(raw_spec.read_bytes()).hexdigest()
    rpc_server[1]["compute"] = value
    obs = snapshots(manifest, rpc_server)
    result = acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])
    assert result["verdict"] == "PASS", result
    assert obs[0]["compute_settlement_enabled"] == value
    assert result["compute_settlement_enabled"] == ("unknown" if value is None else value)


def test_compute_rpc_error_informational(manifest, rpc_server, raw_spec):
    rpc_server[1]["compute_error"] = True
    obs = snapshots(manifest, rpc_server)
    assert obs[0]["compute_settlement_enabled"] is None
    assert acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])["verdict"] == "PASS"


@pytest.mark.parametrize("value", ["open", False, None])
def test_operator_restriction_required(manifest, value):
    manifest["network"]["reward_bearing_admission"] = value
    assert "reward-bearing admission must be declared operator-restricted" in acceptance.check_inputs(manifest)[0]


def test_input_output_scope(manifest, raw_spec, tmp_path, monkeypatch, capsys):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    monkeypatch.setattr(sys, "argv", ["acceptance", "check-inputs", "--manifest", str(path),
                                     "--raw-spec", str(raw_spec)])
    assert acceptance.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["scope"] == "network-consensus-acceptance"
    assert result["reward_bearing_admission"] == "not assessed: separate operator restriction"
    assert result["compute_settlement_enabled"] == "0x00"


@pytest.mark.parametrize("pallet", ["Aura", "Grandpa"])
@pytest.mark.parametrize("value,expected", [(None, "INCONCLUSIVE"), ("0x04", "INCONCLUSIVE"),
                                           ("other", "FAIL"), ("dev", "FAIL")])
def test_finalized_authority_sets(manifest, rpc_server, raw_spec, pallet, value, expected):
    is_dev = value == "dev"
    if value in ("other", "dev"):
        public_key = key(88)[2:] if value == "other" else (
            next(iter(acceptance.DEV_ACCOUNT_NAMES)) if pallet == "Aura" else sorted(acceptance.DEV_GRANDPA_KEYS)[0])
        value = "0x04" + public_key + ("0100000000000000" if pallet == "Grandpa" else "")
    rpc_server[1]["authority_override"][pallet] = value
    obs = snapshots(manifest, rpc_server)
    result = acceptance.verdict(manifest, obs, raw_spec, ["before", "after"])
    assert result["verdict"] == expected, result
    if is_dev:
        assert "well-known on-chain development authority key rejected" in result["violations"]


def test_grandpa_scale_weight():
    assert acceptance.decode_grandpa_authorities("0x04" + key(22)[2:] + "0200000000000000") == [
        {"public_key": key(22), "weight": 2}]


@pytest.mark.parametrize("value", ["1" * 32, "0OIl", "", base58(b"\x12\x20" + b"a" * 31),
                                  base58(b"\x13\x20" + b"a" * 32), base58(b"\x00\x00"),
                                  base58(b"\x00\x25" + b"a" * 36)])
def test_invalid_peer_multihash(manifest, value):
    assert not acceptance.valid_peer_id(value)
    manifest["observer"]["peer_id"] = value
    assert "invalid observer peer_id" in acceptance.check_inputs(manifest)[0]
    assert acceptance.boot_peer(f"/dns4/boot.public.org/tcp/30333/p2p/{value}") is None


def test_valid_peer_multihashes():
    assert acceptance.valid_peer_id(peer(1))
    assert acceptance.valid_peer_id(base58(b"\x12\x20" + b"a" * 32))
    # Public Alice ed25519 key encoded as libp2p's inline protobuf public key.
    assert acceptance.valid_peer_id(base58(b"\x00\x24\x08\x01\x12\x20" + bytes.fromhex(
        "88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee")))


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.1", "169.254.1.1", "192.168.1.1",
                                 "[::1]", "[fc00::1]", "localhost", "approval.localhost"])
def test_nonpublic_approval_reference(manifest, host):
    manifest["authorization"]["approval_reference"] = f"http://{host}/approval"
    assert "approval_reference must be a public URL" in acceptance.check_inputs(manifest)[0]


@pytest.mark.parametrize("host", ["approval.public.org", "8.8.8.8", "[2606:4700:4700::1111]"])
def test_public_approval_reference(manifest, host):
    manifest["authorization"]["approval_reference"] = f"https://{host}/approval"
    assert acceptance.check_inputs(manifest) == ([], [])

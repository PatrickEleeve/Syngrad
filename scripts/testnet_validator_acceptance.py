#!/usr/bin/env python3
"""Public-only network/consensus acceptance; PASS does not mean safe for rewards.

Reward-bearing tasks stay operator-restricted. Opening them requires B4
calibration and matching verifiers, assessed separately from this tool.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

try:
    from scripts.check_prod_spec import DEV_ACCOUNT_NAMES, check_spec, twox128
except ImportError:  # direct script execution
    from check_prod_spec import DEV_ACCOUNT_NAMES, check_spec, twox128


# sp_core ed25519::Pair::from_string("//<name>", None), for DEV_SEED_NAMES
# in chain/node/src/chain_spec.rs, in that order. Aura uses DEV_ACCOUNT_NAMES.
# These are public development fixtures, not inputs or usable private material.
DEV_GRANDPA_KEYS = set("""
88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee
d17c2d7823ebf260fd138f2d7e27d114c0145d968b5ff5006125f2414fadae69
439660b36c6c03afafca027b910b4fecf99801834c62a5e6006f27d978de234f
5e639b43e0052c47447dac87d6fd2b6ec50bdd4d0f614e4299c665249bbd09d9
1dfe3e22cc0d45c70779c1095f7489a8ef3cf52d62fbd8c2fa38c9f1723502b5
568cb4a574c6d178feb39c27dfc8b3f789e5f5423e19c71633c748b9acf086b5
16f97016bbea8f7b45ae6757b49efc1080accc175d8f018f9ba719b60b0815e4
5079bcd20fd97d7d2f752c4607012600b401950260a91821f73e692071c82bf5
ecccf9cddf1b329b7c6554e78b0a34ba760de390e351b0ee450a42955fb18470
98bf054a827193b21d7127e4ee53ba9a4992aa09c0acced93cf5ca5da1ff7468
3f7f2fc8829c649501a0fb72a79abf885aa89e6c4ee2d00c6041dfa85e320980
11e6cb467a7528e861732c473b3a66c6701f38d35b894da8a1337f68708aa0eb
26a1ee0c10b459633ba360d7dcc0b09c1edb510b2451289d9513227cfd4acaba
9614f0c2b59322cccde38be9ed6ad4b96b3a149e2bceb1813d6cbf57cf531ce0
2baef7683f27a1f9891122a43cc326eca20e5a4f11c7b351603e0864f1f6a2fa
0d019dc808608c7bc80f3111e2b020d4b2e8c77ae5438c293e3da7e805d6a433
""".split())
HEX32 = re.compile(r"0x[0-9a-fA-F]{64}\Z")
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SCOPE = {"scope": "network-consensus-acceptance",
         "reward_bearing_admission": "not assessed: separate operator restriction"}


def storage_key(pallet, item):
    return (twox128(pallet.encode()) + twox128(item.encode())).hex()


def valid_peer_id(value):
    if not isinstance(value, str) or not 2 <= len(value) <= 128:
        return False
    number = 0
    for char in value:
        if char not in BASE58:
            return False
        number = number * 58 + BASE58.index(char)
    data = b"\x00" * (len(value) - len(value.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(data) < 3 or data[0] not in (0x00, 0x12) or data[1] != len(data) - 2:
        return False
    return data[1] == 32 if data[0] == 0x12 else 0 < data[1] <= 42


def secret_like(value):
    if isinstance(value, dict):
        return any(re.search(r"seed|suri|mnemonic|secret|private", str(k), re.I)
                   or secret_like(v) for k, v in value.items())
    if isinstance(value, list):
        return any(secret_like(v) for v in value)
    return isinstance(value, str) and (len(value.split()) >= 12 or
           ("//" in value and not re.fullmatch(r"https?://[^\s]+", value)))


def load(path):
    value = json.loads(Path(path).read_text())
    if secret_like(value):
        raise ValueError("secret-looking input rejected (value not echoed)")
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def digest(manifest):
    return hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def public_host(host):
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return (isinstance(host, str) and len(host) <= 253 and "." in host
                and not host.lower().rstrip(".").endswith(("localhost", ".local", ".invalid", ".example"))
                and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", p)
                        for p in host.rstrip(".").split(".")))


def boot_peer(addr):
    if not isinstance(addr, str):
        return None
    m = re.fullmatch(r"/(dns|dns4|dns6|ip4|ip6)/([^/]+)/tcp/([0-9]+)/p2p/([^/]+)", addr)
    if not m:
        return None
    kind, host, port, peer = m.groups()
    if not public_host(host) or not 0 < int(port) < 65536 or not valid_peer_id(peer):
        return None
    if kind.startswith("ip"):
        try:
            if ipaddress.ip_address(host).version != int(kind[-1]):
                return None
        except ValueError:
            return None
    return peer


def template():
    return {
        "network": {"chain_id": "flchain-testnet", "expected_genesis_hash": "REPLACE",
                    "raw_spec_sha256": "REPLACE", "reward_bearing_admission": "operator-restricted"},
        "authorization": {"approved_by": "REPLACE", "approval_reference": "REPLACE",
                          "approved_at": "REPLACE", "purpose": "real-acceptance"},
        "validators": [{k: "REPLACE" for k in ("operator", "host", "account_id", "aura_public_key",
                                                "grandpa_public_key", "peer_id")} for _ in range(3)],
        "bootnodes": ["REPLACE"], "observer": {"operator": "REPLACE", "peer_id": "REPLACE"},
        "thresholds": {"min_validators": 3, "min_observer_peers": 3, "min_finality_advance": 1},
    }


def check_inputs(m, raw_spec=None, *, information=None):
    errors, unknown = [], []
    if information is None:
        information = {}
    information["compute_settlement_enabled"] = "unknown"
    if secret_like(m):
        return ["secret-looking input rejected (value not echoed)"], []
    def require(ok, message):
        if not ok:
            errors.append(message)
    try:
        def fields(value):
            if isinstance(value, dict):
                return all(fields(v) for v in value.values())
            if isinstance(value, list):
                return bool(value) and all(fields(v) for v in value)
            return value is not None and (not isinstance(value, str) or
                   bool(value.strip()) and not re.search(r"REPLACE|TODO|PLACEHOLDER|<|>", value, re.I))
        require(fields(m), "missing values or placeholders")
        n, a, vs, o, t = (m[k] for k in ("network", "authorization", "validators", "observer", "thresholds"))
        require(n["chain_id"] == "flchain-testnet", "wrong chain_id")
        require(n["reward_bearing_admission"] == "operator-restricted",
                "reward-bearing admission must be declared operator-restricted")
        require(bool(HEX32.fullmatch(n["expected_genesis_hash"])), "invalid genesis hash")
        require(bool(re.fullmatch(r"[0-9a-fA-F]{64}", n["raw_spec_sha256"])), "invalid raw spec sha256")
        require(a["purpose"] == "real-acceptance", "not acceptance: purpose must be real-acceptance")
        require(isinstance(a["approved_by"], str) and bool(a["approved_by"].strip()), "missing approver")
        u = urlsplit(a["approval_reference"])
        require(u.scheme in ("http", "https") and bool(u.hostname) and public_host(u.hostname)
                and not u.username and not u.password,
                "approval_reference must be a public URL")
        approved = datetime.fromisoformat(a["approved_at"].replace("Z", "+00:00"))
        require(approved.tzinfo is not None, "approved_at must include timezone")
        for k, floor in (("min_validators", 3), ("min_observer_peers", 1), ("min_finality_advance", 1)):
            require(type(t[k]) is int and t[k] >= floor, "invalid threshold " + k)
        require(len(vs) >= max(3, t["min_validators"]), "at least three validators required")
        for k in ("operator", "host", "account_id", "aura_public_key", "grandpa_public_key", "peer_id"):
            vals = [v[k].strip().lower().rstrip(".") if k != "peer_id" else v[k] for v in vs]
            require(len(set(vals)) == len(vals), "duplicate validator " + k)
        for v in vs:
            require(public_host(v["host"]) and ":" not in v["host"] and not re.fullmatch(r"[0-9.]+", v["host"]), "validator host must be public DNS")
            require(valid_peer_id(v["peer_id"]), "invalid validator peer_id")
            for k in ("account_id", "aura_public_key", "grandpa_public_key"):
                require(bool(HEX32.fullmatch(v[k])), "invalid 32-byte hex " + k)
                require(v[k][2:].lower() not in set(DEV_ACCOUNT_NAMES) | DEV_GRANDPA_KEYS,
                        "well-known development key rejected")
        peers = [boot_peer(b) for b in m["bootnodes"]]
        require(bool(peers) and all(peers), "bootnodes must be public TCP multiaddrs with peer IDs")
        require(len(set(m["bootnodes"])) == len(m["bootnodes"]), "duplicate bootnode")
        require(valid_peer_id(o["peer_id"]), "invalid observer peer_id")
        require(o["peer_id"] not in peers + [v["peer_id"] for v in vs], "observer must have independent peer_id")
        require(o["operator"].strip().casefold() not in [v["operator"].strip().casefold() for v in vs],
                "observer operator must be independent")
        if raw_spec is not None:
            data = Path(raw_spec).read_bytes()
            spec = load(raw_spec)
            require(hashlib.sha256(data).hexdigest() == n["raw_spec_sha256"].lower(), "raw spec sha256 mismatch")
            require(spec.get("id") == "flchain-testnet" and spec.get("chainType") == "Live", "raw spec must be flchain-testnet Live")
            top = spec.get("genesis", {}).get("raw", {}).get("top")
            require(isinstance(top, dict) and bool(top), "raw genesis missing")
            require(set(spec.get("bootNodes", [])) == set(m["bootnodes"]), "raw spec bootnodes mismatch")
            enabled = (top or {}).get("0x" + storage_key("ComputeSettlement", "Enabled"))
            information["compute_settlement_enabled"] = enabled if enabled is not None else "unknown"
            # This gate assesses consensus, not compute admission. Preserve the
            # original value as evidence while checking all other spec policies.
            security_spec = json.loads(json.dumps(spec))
            if isinstance(top, dict):
                security_spec["genesis"]["raw"]["top"]["0x" + storage_key("ComputeSettlement", "Enabled")] = "0x00"
            violations, _ = check_spec(security_spec, allow_seed_audit_policy=True)
            errors.extend(violations)
    except (KeyError, TypeError, ValueError, AttributeError, OSError):
        errors.append("missing, malformed, or unreadable input (values not echoed)")
    return errors, unknown


def decode_records(value, record_size):
    data = bytes.fromhex(value.removeprefix("0x"))
    mode = data[0] & 3
    if mode == 3:
        raise ValueError("oversized SCALE vector")
    size = (1, 2, 4)[mode]
    count = int.from_bytes(data[:size], "little") >> 2
    if len(data) != size + count * record_size:
        raise ValueError("invalid SCALE vector")
    return [data[i:i+record_size] for i in range(size, len(data), record_size)]


def decode_validators(value):
    return ["0x" + record.hex() for record in decode_records(value, 32)]


def decode_grandpa_authorities(value):
    return [{"public_key": "0x" + record[:32].hex(),
             "weight": int.from_bytes(record[32:], "little")}
            for record in decode_records(value, 40)]


def observe(m, rpc_url, label):
    u = urlsplit(rpc_url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError("RPC must be HTTP(S) without credentials, query or fragment")
    result = {"label": label, "time": datetime.now(timezone.utc).isoformat(),
              "manifest_sha256": digest(m), "errors": []}
    def rpc(method, *params, optional=False):
        try:
            req = Request(rpc_url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                               "params": params}).encode(), {"Content-Type": "application/json"})
            with urlopen(req, timeout=15) as response:
                body = json.load(response)
            if "error" in body or "result" not in body:
                raise ValueError("RPC error")
            return body["result"]
        except Exception:
            if not optional:
                result["errors"].append(method + ": unavailable")
            return None
    for field, method, params in (
        ("genesis", "chain_getBlockHash", [0]), ("chain", "system_chain", []),
        ("chain_type", "system_chainType", []), ("roles", "system_nodeRoles", []),
        ("peer_id", "system_localPeerId", []), ("health", "system_health", []),
        ("finalized_hash", "chain_getFinalizedHead", []),
    ):
        result[field] = rpc(method, *params)
    for field, params in (("finalized_height", [result["finalized_hash"]]), ("best_height", [])):
        try:
            if params == [None]:
                raise ValueError("missing finalized head")
            result[field] = int(rpc("chain_getHeader", *params)["number"], 16)
        except (TypeError, KeyError, ValueError):
            result[field] = None
            result["errors"].append(field + ": unavailable")
    try:
        if result["finalized_hash"] is None:
            raise ValueError("missing finalized head")
        result["validators"] = decode_validators(rpc("state_getStorage", "0x" + storage_key("Session", "Validators"), result["finalized_hash"]))
    except (ValueError, TypeError, AttributeError, IndexError):
        result["validators"] = None
        result["errors"].append("Session.Validators: unavailable")
    for field, pallet, decoder in (("aura_authorities", "Aura", decode_validators),
                                   ("grandpa_authorities", "Grandpa", decode_grandpa_authorities)):
        try:
            if result["finalized_hash"] is None:
                raise ValueError("missing finalized head")
            result[field] = decoder(rpc("state_getStorage", "0x" + storage_key(pallet, "Authorities"),
                                        result["finalized_hash"]))
        except (ValueError, TypeError, AttributeError, IndexError):
            result[field] = None
            result["errors"].append(pallet + ".Authorities: unavailable")
    result["peers"] = rpc("system_peers", optional=True) or "unavailable"
    result["compute_settlement_enabled"] = rpc(
        "state_getStorage", "0x" + storage_key("ComputeSettlement", "Enabled"), result["finalized_hash"], optional=True)
    if secret_like(result):
        raise ValueError("secret-looking RPC response rejected (value not echoed)")
    return result


def verdict(m, observations, raw_spec, restart_between=None):
    information = {}
    errors, unknown = check_inputs(m, raw_spec, information=information)
    try:
        raw_spec_sha256 = hashlib.sha256(Path(raw_spec).read_bytes()).hexdigest()
    except OSError:
        raw_spec_sha256 = None
        unknown.append("raw spec sha256: unavailable")
    if raw_spec_sha256 is not None and raw_spec_sha256 != m.get("network", {}).get("raw_spec_sha256", "").lower():
        errors.append("raw spec sha256 mismatch")
    out = {"manifest_sha256": digest(m), "observations": observations,
           **SCOPE, **information,
           "raw_spec_sha256": raw_spec_sha256,
           "violations": errors, "unknown": unknown, "restart": "not declared"}
    if m.get("authorization", {}).get("purpose") != "real-acceptance":
        out["verdict"] = "NOT_ACCEPTANCE"
        return out
    if errors:
        out["verdict"] = "INCONCLUSIVE" if unknown else "FAIL"
        return out
    t, previous = m["thresholds"], None
    if len(observations) < 2:
        unknown.append("at least two observations required")
    labels = [o.get("label") for o in observations]
    if any(not isinstance(label, str) or not label.strip() for label in labels):
        unknown.append("missing or malformed observation labels")
        labels = [label if isinstance(label, str) else None for label in labels]
    if len(set(labels)) != len(labels):
        unknown.append("observation labels must be unique")
    for o in observations:
        try:
            if not isinstance(o["errors"], list):
                raise ValueError("unknown RPC error status")
            if o["errors"]:
                unknown.append("RPC errors in observation")
            required = ("genesis", "chain", "chain_type", "roles", "peer_id", "health", "finalized_hash",
                        "finalized_height", "best_height", "validators", "time", "manifest_sha256",
                        "aura_authorities", "grandpa_authorities")
            if any(o[k] is None for k in required):
                raise ValueError("missing data")
            if not HEX32.fullmatch(o["genesis"]) or not HEX32.fullmatch(o["finalized_hash"]):
                raise ValueError("invalid hash")
            if not isinstance(o["validators"], list) or not all(HEX32.fullmatch(v) for v in o["validators"]):
                raise ValueError("invalid validators")
            if not isinstance(o["aura_authorities"], list) or not all(HEX32.fullmatch(v) for v in o["aura_authorities"]):
                raise ValueError("invalid Aura authorities")
            if not isinstance(o["grandpa_authorities"], list) or not all(
                    HEX32.fullmatch(v["public_key"]) and type(v["weight"]) is int and 0 < v["weight"] < 2**64
                    for v in o["grandpa_authorities"]):
                raise ValueError("invalid GRANDPA authorities")
            aura_keys = [v.lower() for v in o["aura_authorities"]]
            grandpa_keys = [v["public_key"].lower() for v in o["grandpa_authorities"]]
            if not isinstance(o["roles"], list) or not o["roles"] or not all(r in ("Full", "Light", "Authority") for r in o["roles"]):
                raise ValueError("unknown roles")
            if type(o["health"]["peers"]) is not int or type(o["health"]["isSyncing"]) is not bool:
                raise ValueError("unknown health")
            if any(type(o[k]) is not int or o[k] < 0 for k in ("best_height", "finalized_height")):
                raise ValueError("unknown height")
            now = datetime.fromisoformat(o["time"])
            if now.tzinfo is None:
                raise ValueError("unknown timestamp")
            checks = [
                (len(aura_keys) == len(set(aura_keys)) and set(aura_keys) ==
                 {v["aura_public_key"].lower() for v in m["validators"]}, "Aura authority set mismatch"),
                (len(grandpa_keys) == len(set(grandpa_keys)) and set(grandpa_keys) ==
                 {v["grandpa_public_key"].lower() for v in m["validators"]}, "GRANDPA authority set mismatch"),
                (not any(v[2:] in set(DEV_ACCOUNT_NAMES) | DEV_GRANDPA_KEYS for v in aura_keys + grandpa_keys),
                 "well-known on-chain development authority key rejected"),
                (o["manifest_sha256"] == digest(m), "observation manifest mismatch"),
                (o["genesis"].lower() == m["network"]["expected_genesis_hash"].lower(), "genesis mismatch"),
                (o["chain_type"] == "Live", "chain is not Live"),
                ("Authority" not in o["roles"], "observer is authority"),
                (o["peer_id"] == m["observer"]["peer_id"], "observer peer_id mismatch"),
                (o["health"]["peers"] >= t["min_observer_peers"], "insufficient observer peers"),
                (o["health"]["isSyncing"] is False, "observer is syncing"),
                (o["best_height"] >= o["finalized_height"], "invalid best height"),
                (len(set(o["validators"])) >= t["min_validators"] and
                 {v["account_id"].lower() for v in m["validators"]} <= {v.lower() for v in o["validators"]}, "validator set mismatch"),
            ]
            if previous is not None:
                checks += [(o["finalized_height"] - previous["finalized_height"] >= t["min_finality_advance"], "no sufficient finality advance"),
                           (now > datetime.fromisoformat(previous["time"]), "observations not chronological")]
            errors.extend(msg for ok, msg in checks if not ok)
            previous = o
        except (KeyError, ValueError, TypeError, AttributeError):
            unknown.append("missing or malformed observation data")
    if restart_between:
        out["restart"] = {"status": "declared", "between": restart_between}
        if len(restart_between) != 2 or not all(x in labels for x in restart_between) or labels.index(restart_between[1]) != labels.index(restart_between[0]) + 1:
            unknown.append("restart declaration must name consecutive observation labels")
        else:
            a, b = (observations[labels.index(x)] for x in restart_between)
            if a.get("peer_id") != b.get("peer_id"):
                errors.append("observer peer changed after declared restart")
    out["verdict"] = "INCONCLUSIVE" if unknown else "FAIL" if errors else "PASS"
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("template")
    s.add_argument("--out", required=True)
    for command in ("check-inputs", "observe", "verdict"):
        s = sub.add_parser(command)
        s.add_argument("--manifest", required=True)
        if command == "check-inputs":
            s.add_argument("--raw-spec")
        else:
            s.add_argument("--out", required=True)
        if command == "observe":
            s.add_argument("--rpc", required=True)
            s.add_argument("--label", required=True)
        if command == "verdict":
            s.add_argument("--raw-spec", required=True)
            s.add_argument("--observation", action="append", required=True)
            s.add_argument("--restart-between", help="Consecutive observation labels A,B; operator-declared")
    args = p.parse_args()
    try:
        if args.command == "template":
            result = template()
        else:
            m = load(args.manifest)
            if args.command == "check-inputs":
                information = {}
                errors, unknown = check_inputs(m, args.raw_spec, information=information)
                print(json.dumps({**SCOPE, **information, "violations": errors, "unknown": unknown,
                                  "verdict": "NOT_ACCEPTANCE" if m.get("authorization", {}).get("purpose") != "real-acceptance" else
                                  "INCONCLUSIVE" if unknown else "FAIL" if errors else "PASS"}, indent=2))
                return int(bool(errors or unknown))
            if args.command == "observe":
                result = observe(m, args.rpc, args.label)
            else:
                result = verdict(m, [load(f) for f in args.observation],
                                 args.raw_spec,
                                 args.restart_between.split(",") if args.restart_between else None)
        if secret_like(result):
            raise ValueError("secret-looking evidence rejected")
        Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
        return int(args.command == "verdict" and result["verdict"] != "PASS")
    except (OSError, ValueError, TypeError, AttributeError):
        print("input/output rejected: unreadable, malformed or secret-looking data (values not echoed)")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

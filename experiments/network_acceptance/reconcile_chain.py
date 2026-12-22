#!/usr/bin/env python3
"""Reconcile completed development-chain cases after a real RPC socket close.

No new funding/signing/training; replayed claims must fail and refunds must be
idempotent. Run after general_lm_chain_smoke finishes, never concurrently with
another driver using the same development accounts.
"""

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import tempfile

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / x) for x in ("fl", "scripts")]
from compute_cluster_smoke import FinalizingTransport
from flchain_fl.compute_chain import ComputeSettlementClient
from flchain_fl.compute_rpc import enable_read_reconnect
from flchain_fl._substrate import Keypair, SubstrateInterface

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--allow-dev-keys", action="store_true")
p.add_argument("--url", required=True)
p.add_argument("--cases", type=Path, required=True)
p.add_argument("--output", type=Path, required=True)
a = p.parse_args()
if not a.allow_dev_keys or not a.url.startswith("ws://127.0.0.1:"):
    p.error("explicit development keys and loopback RPC required")
source = json.loads(a.cases.read_text())
if (
    not source.get("cases")
    or source["status"] != "PASS"
    or any(c["status"] != "PASS" for c in source["cases"])
):
    raise RuntimeError("all source cases must be terminal PASS first")
if a.output.exists():
    raise FileExistsError(a.output)
report = {
    "status": "RUNNING",
    "scope": "actual finalized Development-chain state after socket disconnect; not a household network or training test",
    "transactions": [],
    "cases": [],
}


def save():
    a.output.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, indent=2, default=str) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{a.output.name}.", suffix=".tmp", dir=str(a.output.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, a.output)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def timeout(*_):
    raise TimeoutError("bounded reconciliation deadline")


signal.signal(signal.SIGALRM, timeout)
signal.alarm(420)
rpc = enable_read_reconnect(SubstrateInterface(url=a.url, ws_options={"timeout": 10}))
try:
    if rpc.rpc_request("system_chainType", [])["result"] != "Development":
        raise PermissionError("development chain required")
    if not getattr(rpc.transport, "_flchain_read_reconnect", False):
        raise RuntimeError("installed SDK has no qualified read-reconnect transport")
    rpc.init_runtime()
    original = rpc.rpc_request

    def normalized(method, params, *args, **kwargs):
        response = original(method, params, *args, **kwargs)
        if method == "chain_getBlock" and response.get("result"):
            b = response["result"]["block"]
            b["extrinsics"] = [
                "0x" + bytes(x).hex() if isinstance(x, list) else x
                for x in b["extrinsics"]
            ]
        return response

    rpc.rpc_request = normalized
    transport = FinalizingTransport(rpc, report["transactions"], save)
    customer = ComputeSettlementClient(
        transport, Keypair.create_from_uri("//Alice", ss58_format=rpc.ss58_format)
    )
    provider = ComputeSettlementClient(
        transport, Keypair.create_from_uri("//Bob", ss58_format=rpc.ss58_format)
    )
    for case in source["cases"]:
        job, unit = case["job"], case["unit"]
        before = customer.snapshot(job, [unit])
        rpc.transport.close()  # actual socket, no mocked RPC return values
        after = customer.snapshot(job, [unit])
        assert after["ledger"] == before["ledger"]
        assert after["units"][unit]["state"] == before["units"][unit]["state"]
        calls = len(report["transactions"])
        try:
            provider.claim(job, unit)
        except RuntimeError as exc:
            if "InvalidState" not in str(exc):
                raise
        else:
            raise AssertionError("terminal job paid twice")
        assert (
            len(report["transactions"]) == calls + 1
            and not report["transactions"][-1]["success"]
        )
        customer.refund(job)
        rpc.transport.close()
        final = customer.snapshot(job, [unit])
        assert final["ledger"] == before["ledger"]
        report["cases"].append(
            {
                "name": case["name"],
                "job": job,
                "unit": unit,
                "state": final["units"][unit]["state"],
                "ledger": final["ledger"],
                "socket_closes": 2,
                "duplicate_claim": "InvalidState",
                "repeat_refund": "NO_CHANGE",
                "status": "PASS",
            }
        )
        save()
    report["status"] = "PASS"
    save()
except BaseException as exc:
    report.update(status="INCONCLUSIVE", error=repr(exc))
    save()
    raise
finally:
    rpc.close()

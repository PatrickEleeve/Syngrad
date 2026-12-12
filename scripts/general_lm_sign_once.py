#!/usr/bin/env python3
"""Private dev acceptance child: commit one signature, then await injected SIGKILL.

Not a public signing server. Request files are trusted operator inputs; only
loopback Development chains and the public Bob//compute development key are used.
"""

import argparse
import json
from pathlib import Path
import signal
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-dev-keys", action="store_true")
    parser.add_argument("--request", type=Path, required=True)
    args = parser.parse_args()
    if not args.allow_dev_keys:
        parser.error("explicit development-key opt-in required")
    request = json.loads(args.request.read_text())
    if not request["url"].startswith("ws://127.0.0.1:"):
        raise ValueError("loopback development RPC required")
    from flchain_fl._substrate import SubstrateInterface, Keypair
    from flchain_fl.compute import JobSpec, SQLiteControlPlane
    from flchain_fl.compute_chain import (
        AuthorizationBinding,
        FinalizedAuthorizationReader,
    )
    from flchain_fl.compute_artifacts import LocalArtifactStore
    from flchain_fl.compute_protocol import ComputeReceipt
    from flchain_fl.general_lm_checkpoint import atomic_json
    from flchain_fl.general_lm_settlement import (
        GeneralModelReceiptAdapter,
        FinalizedGeneralModelAuthorization,
    )

    rpc = SubstrateInterface(url=request["url"])
    if rpc.rpc_request("system_chainType", [])["result"] != "Development":
        raise PermissionError("development chain required")
    rpc.init_runtime()
    clock = lambda: int(time.time())
    raw = request["contract"]
    contract = AuthorizationBinding(**{**raw, "spec": JobSpec.from_dict(raw["spec"])})
    reader = FinalizedAuthorizationReader(
        rpc, binding_reader={contract.reservation_id: contract}.__getitem__, clock=clock
    )
    work = args.request.resolve().parent
    control = SQLiteControlPlane(
        work / "control.sqlite", clock=clock, authorization_reader=reader
    )
    store = LocalArtifactStore(work / "artifacts")
    authority = FinalizedGeneralModelAuthorization(
        rpc=rpc,
        control=control,
        contract=contract,
        owner=request["owner"],
        epoch=request["epoch"],
        clock=clock,
    )
    adapter = GeneralModelReceiptAdapter(
        deployment="local-dev",
        store=store,
        tenant="general-dev",
        spec=request["training"],
        model=work / "model",
        tokens=work / "tokens.npy",
        receipt=ComputeReceipt.from_dict(request["receipt"]),
        attempt=request["attempt"],
        output_hash=request["output_hash"],
        signer=Keypair.create_from_uri("//Bob//compute", ss58_format=rpc.ss58_format),
        journal_path=work / "signer.sqlite",
        authorize=authority,
        settlement_port=None,
        timeout=180,
    )
    # receipt_intent commits the durable signer journal before this ready marker.
    atomic_json(work / "receipt-intent.json", adapter.receipt_intent())
    # Do not close cleanly: parent kills this exact child before any transmission.
    signal.alarm(240)
    signal.pause()


if __name__ == "__main__":
    main()

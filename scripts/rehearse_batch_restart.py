"""Private development-chain process-loss regression for the signed SDK.

Each stage starts a new interpreter. Only the private trial directory and
the local node survive the simulated failures. Use the same trusted node
and local-only environment as scripts.signed_capacity.
No endpoint option. No worker state or signed leaf is exported.
"""

import argparse
import json
import os
from hashlib import sha256
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import signed_capacity as sc
from scripts.rehearse_upgrade import finalized, require, storage
from scripts.staggered_load import prepare_copy

# Abrupt exit points must be distinguishable from ordinary Python failures.
OFFERED = 73
ACCEPTED = 74
CLAIMED = 75


def put(path, value):
    """Private trial handoff, never a network protocol."""
    with path.open("xb") as f:
        f.write(json.dumps(value, sort_keys=True, allow_nan=False).encode())
        f.flush()
        os.fsync(f.fileno())


def get(path):
    return json.loads(path.read_bytes())


def journal(root, i):
    from flchain_fl.prepared_payload import _decode_replay

    [p] = (root / f"CapacityWorker-{i}" / "payload").glob("*/replay.json")
    return _decode_replay(str(p))


def expected_park(error, *, claimed):
    from flchain_fl.prepared_payload import PreparedPayloadRecoveryError

    cause = error.__cause__
    if claimed:
        return (
            isinstance(cause, PreparedPayloadRecoveryError)
            and str(cause) == "cannot repeat a batch recovery send"
        )
    return (
        isinstance(cause, ConnectionError)
        and str(cause) == "no finalized record for the signed batch"
    )


def run_child(url, root, i, mode):
    """Crash only this disposable child, leaving the supervising process intact."""
    from flchain_fl.prepared_payload import PreparedPayloadRecoveryError

    sc.environment(root)
    name = sc.workers(5)[i]
    client = sc.SubstrateRPCClient(url, signer_uri="//Bob", auto_seal=False)
    try:
        client.wait_until_ready()
        chain = client._substrate
        wave = sc.Wave(chain)
        if mode in ("relay", "finish"):
            member = sc.actor(client, name, wave)
            del member._submit_call
            leaves = [
                get(root / f"offer-{j}") for j in (range(4) if mode == "relay" else [4])
            ]
            tx = member.submit_commitment_batch(leaves)
            put(root / mode, tx)
            return
        worker, local = sc.build_worker(client, wave, root, name, 0, 0)
        wave.flush("register-after-start")
        member = worker.chain_client
        del member._submit_call
        member._cached_nonces.clear()
        if mode == "offer":

            def offer(leaf):
                # Exit in the callback. No return, exception cleanup or confirmation.
                data = journal(root, i)
                require(
                    data["state"] == "submitting" and data["batch_leaf"] == leaf,
                    "disk journal not durable before relay",
                )
                put(root / f"offer-{i}", leaf)
                os._exit(OFFERED)

            member.batch_relay = offer
            worker.process_v2_training_round(local, 0, 2)
            raise RuntimeError("no relay")
        send = member._submit_call

        def checked(call, *, keypair, sudo=False):
            require(
                not sudo
                and mode in ("retry", "claim")
                and i == 4
                and call.value["call_module"] == "FlPow"
                and call.value["call_function"] == "submit_commitment"
                and bytes(keypair.public_key) == bytes(sc.key(name).public_key),
                "unexpected new submission during recovery",
            )
            require(
                journal(root, i).get("batch_retry_started") is True,
                "retry not persisted",
            )
            if mode == "claim":
                os._exit(CLAIMED)
            tx = send(call, keypair=keypair)
            put(root / mode, tx)
            os._exit(ACCEPTED)

        member._submit_call = checked
        try:
            restored = worker.recover_prepared_v2_round(
                epoch=2,
                shard_index=0,
                retry_missing_batch=mode not in ("observe", "park"),
            )
        except PreparedPayloadRecoveryError as exc:
            if mode not in ("park", "park-claimed"):
                raise
            require(
                expected_park(exc, claimed=mode == "park-claimed"),
                "unrelated recovery error, expected the explicit no-send guard",
            )
            return
        require(
            mode in ("observe", "resume") and restored is not None,
            "missing or premature recovery",
        )
    finally:
        client._substrate.close()


def transactions(chain, first, last):
    """Match every successful commitment event to the finalized block body."""
    entries = []
    for height in range(first, last + 1):
        head = chain.get_block_hash(height)
        events = [e.value for e in chain.get_events(head)]
        matching = [
            e
            for e in events
            if e["module_id"] == "FlPow" and e["event_id"] == "CommitmentVerified"
        ]
        if not matching:
            continue
        raw = chain.rpc_request("chain_getBlock", [head])
        matched = 0
        for index, tid, size in sc.raw_transactions(raw):
            accepted = [e for e in matching if e["extrinsic_idx"] == index]
            if not accepted:
                continue
            matched += len(accepted)
            same = [e for e in events if e.get("extrinsic_idx") == index]
            dispatch = sc.dispatch(same, False)
            batches = [
                e["attributes"]["leaves"]
                for e in same
                if e["module_id"] == "FlPow"
                and e["event_id"] == "CommitmentBatchSubmitted"
            ]
            require(
                batches == [len(accepted)] or (not batches and len(accepted) == 1),
                "wrong batch event count",
            )
            entries.append(
                {
                    "head": head,
                    "block": height,
                    "index": index,
                    "tx": tid,
                    "size": size,
                    "leaves": len(accepted),
                    "batch": bool(batches),
                    "weight": dispatch["weight"],
                }
            )
        require(matched == len(matching), "orphan commitment event")
    return entries


def exercise(node_path, root, scenario):
    require(scenario in ("response-loss", "claim-loss"), "unknown scenario")
    sc.environment(root)
    with sc.node(node_path, root / "dev.json", root / "db", root / "restart.log") as (
        _,
        url,
    ):
        client = sc.SubstrateRPCClient(url, signer_uri="//Bob", auto_seal=False)
        try:
            client.wait_until_ready()
            chain = client._substrate
            head = finalized(chain)
            first = chain.get_block_number(head)
            names = sc.workers(5)
            sc.assigned(chain, head, 0, names)
            source = sc.provenance(node_path, client)
            source["driver_sha256"] = sha256(Path(__file__).read_bytes()).hexdigest()
            stages = []

            def stage(i, mode, code=0):
                child = get_context("spawn").Process(
                    target=run_child, args=(url, root, i, mode)
                )
                child.start()
                child.join(150)
                if child.is_alive():
                    child.terminate()
                    child.join(10)
                    raise TimeoutError(mode)
                require(
                    child.exitcode == code,
                    f"{mode} process {i} exited {child.exitcode}",
                )
                stages.append({"worker": i, "mode": mode, "exit_code": child.exitcode})
                sc.emit("process-check", **stages[-1])

            def check_count(n):
                end = finalized(chain, chain.get_block_number(chain.get_chain_head()))
                records = storage(chain, end, "FlPow", "VerifiedCommitments", 0)
                require(
                    len(records) == n
                    and {r["worker"] for r in records}
                    == {sc.key(name).ss58_address for name in names[:n]},
                    "unexpected owner set",
                )
                return end, records

            def snapshots():
                return [
                    sha256(
                        (root / f"CapacityWorker-{i}" / "dp.json").read_bytes()
                    ).hexdigest()
                    for i in range(5)
                ]

            for i in range(5):
                stage(i, "offer", OFFERED)
            before = snapshots()
            check_count(0)
            stage(0, "relay")
            batch_head, _ = check_count(4)
            for i in range(4):
                stage(i, "observe")
            stage(4, "park")
            require(
                "batch_retry_started" not in journal(root, 4),
                "read-only consumed recovery",
            )
            if scenario == "response-loss":
                stage(4, "retry", ACCEPTED)
                expected = [get(root / "relay"), get(root / "retry")]
            else:
                stage(4, "claim", CLAIMED)
                stage(4, "park-claimed")
                check_count(4)
                stage(0, "finish")
                expected = [get(root / "relay"), get(root / "finish")]
            require(
                journal(root, 4)["state"] == "submitting",
                "unexpected local acknowledgement",
            )
            check_count(5)
            stage(4, "resume")
            end, records = check_count(5)
            by_id = {r["worker"]: r for r in records}
            ctx = client._batch_context()
            for i, name in enumerate(names):
                data = journal(root, i)
                leaf = get(root / f"offer-{i}")
                require(
                    data["batch_leaf"] == leaf
                    and data["state"] == "committed"
                    and bool(data.get("batch_retry_started")) == (i == 4),
                    "journal mismatch",
                )
                addr = sc.key(name).ss58_address
                digest = client._batch_digest(leaf["commitment"], ctx)
                client._verify_batch_signature(leaf, digest)
                require(
                    client._batch_digest(client._batch_fields(by_id[addr]), ctx)
                    == digest
                    and storage(
                        chain, end, "FlPow", "SubmittedCommitments", addr, 0, 2, 0
                    )
                    is True,
                    "unverified final bytes or missing uniqueness bit",
                )
            require(snapshots() == before, "accounting was replayed")
            sc.check_gates(client, end)
            entries = transactions(chain, first + 1, chain.get_block_number(end))
            require(
                [t["tx"] for t in entries] == expected
                and [t["leaves"] for t in entries] == [4, 1]
                and [t["batch"] for t in entries]
                == [True, scenario != "response-loss"],
                "missing, duplicated or unexpected extrinsics",
            )
            return {
                "environment": source,
                "scenario": scenario,
                "stages": stages,
                "workers": 5,
                "first": first,
                "head": end,
                "batch_head": batch_head,
                "dp_unchanged": True,
                "verified_signatures": 5,
                "finalized_digests": 5,
                "transactions": entries,
            }
        finally:
            client._substrate.close()


def run(binary, source, output):
    for label in ("response-loss", "claim-loss"):
        with TemporaryDirectory() as path:
            root = Path(path)
            prepare_copy(source, root)
            data = exercise(binary, root, label)
            put(output / (label + ".json"), data)
            sc.emit("verified", scenario=label, transactions=len(data["transactions"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    binary = args.node.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "expected executable node")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with TemporaryDirectory(prefix="syngrad-restart-") as path:
        sc.enroll(binary, Path(path), 5)
        run(binary, Path(path), args.output)


if __name__ == "__main__":
    main()

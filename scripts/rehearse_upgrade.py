"""Exercise Syngrad's spec 54 to 59 cutover on private, disposable dev nodes.

Only the runtime code installation uses the development upgrade authority.
Every fixture and post-upgrade operation is a normal signed transaction.
The harness never accepts an external RPC URL or a live database.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

from flchain_fl._substrate import Keypair, SubstrateInterface
from flchain_fl._substrate.utils.hasher import xxh128
from flchain_fl.chain_client import SubstrateRPCClient, _find_extrinsic_index

ROOT = Path(__file__).resolve().parents[1]
WORKERS = ("Charlie", "Dave", "Eve", "Ferdie", "One")
VOTERS = ("Two", "Three")
DECLARED = (bytes([1]) * 32, bytes([2]) * 32)
STAGED = (55, 56, 57, 58, 59)
CODE = "0x3a636f6465"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def key(name: str):
    return Keypair.create_from_uri("//" + name, ss58_format=0)


def account(name: str) -> str:
    return key(name).ss58_address


def digest(data: str) -> str:
    return sha256(bytes.fromhex(data.removeprefix("0x"))).hexdigest()


def prefix(pallet: str, item: str) -> str:
    return "0x" + (xxh128(pallet.encode()) + xxh128(item.encode())).hex()


def development_spec(binary: Path) -> dict:
    result = subprocess.run(
        [str(binary), "build-spec", "--chain", "dev", "--disable-default-bootnode"],
        check=True,
        capture_output=True,
        timeout=100,
    )
    spec = json.loads(result.stdout)
    require(
        spec.get("chainType") == "Development" and spec.get("id") == "flchain-dev",
        "only built-in development genesis is supported",
    )
    require(not spec.get("bootNodes"), "development node must be isolated")
    patch = spec["genesis"]["runtimeGenesis"]["patch"]
    require(
        patch["sudo"]["key"] == Keypair.create_from_uri("//Alice").ss58_address,
        "unknown development upgrade authority",
    )
    # Use the uncalibrated seed policy explicitly. No economic activation.
    seed = json.loads((ROOT / "chain/specs/production-genesis-patch.json").read_text())
    require(
        bytes(seed["flPow"]["defaultAuditPolicy"]["modelRuntimeFingerprint"])
        == DECLARED[0],
        "seed policy changed, review rehearsal fixtures",
    )
    patch["computeGovernance"]["rewardsHalted"] = True
    patch["flPow"].update(
        requireTranscript=True,
        requirePayloadRoot=True,
        defaultAuditPolicy=seed["flPow"]["defaultAuditPolicy"],
    )
    return spec


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def node(binary: Path, spec: Path, db: Path, log: Path):
    port = free_port()
    peer = free_port()
    while peer == port:
        peer = free_port()
    url = f"ws://127.0.0.1:{port}"
    with log.open("xb") as stream:
        process = subprocess.Popen(
            [
                str(binary),
                "--chain",
                str(spec),
                "--base-path",
                str(db),
                "--alice",
                "--unsafe-force-node-key-generation",
                "--force-authoring",
                "--no-mdns",
                "--no-telemetry",
                "--no-prometheus",
                "--rpc-methods",
                "Safe",
                "--listen-addr",
                f"/ip4/127.0.0.1/tcp/{peer}",
                "--rpc-port",
                str(port),
            ],
            stdout=stream,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 75
            while time.monotonic() < deadline:
                require(process.poll() is None, f"node terminated, inspect {log.name}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.25)
            else:
                raise TimeoutError(f"node startup timed out, inspect {log.name}")
            chain = SubstrateInterface(url=url, ws_options={"timeout": 45})
            try:
                require(
                    chain.rpc_request("system_chainType", [])["result"]
                    == "Development",
                    "unexpected RPC chain type",
                )
                yield chain, url
            finally:
                chain.close()
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=40)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
    require(process.returncode == 0, f"unclean database shutdown, inspect {log.name}")


def finalized(chain, minimum=1, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        head = chain.get_chain_finalised_head()
        if head and chain.get_block_number(head) >= minimum:
            return head
        time.sleep(0.6)
    raise TimeoutError(f"no finalized block at height {minimum}")


def storage(chain, head: str, pallet: str, item: str, *params):
    obj = chain.query(pallet, item, list(params), block_hash=head)
    return getattr(obj, "value", obj)


def constant(chain, head: str, pallet: str, item: str):
    result = chain.get_constant(pallet, item, block_hash=head)
    require(result is not None, f"{pallet}.{item} absent")
    return result.value


def verify_version(chain, head: str, expected: int, code_hash: str) -> dict:
    version = chain.get_block_runtime_version(head)
    require(
        version["specName"] == "flchain" and version["specVersion"] == expected,
        f"expected Syngrad spec {expected} at {head}",
    )
    code = chain.get_storage_by_key(head, CODE)
    require(code and digest(code) == code_hash, f"deployed :code mismatch at {head}")
    fl = constant(chain, head, "Aggregation", "FlProtocolVersion")
    require(fl == (13 if expected < 57 else 14), "incorrect global signature version")
    require(
        storage(chain, head, "ComputeGovernance", "RewardsHalted") is True,
        "rewards must stay halted",
    )
    for item in ("RequireTranscript", "RequirePayloadRoot"):
        require(storage(chain, head, "FlPow", item) is True, f"lost {item}")
    batch = chain.get_metadata_call_function(
        "FlPow", "submit_commitment_batch", block_hash=head
    )
    require((batch is not None) == (expected >= 57), "unexpected batch interface")
    return {
        "block": chain.get_block_number(head),
        "head": head,
        "spec": expected,
        "fl": fl,
        "code_sha256": code_hash,
        "rewards_halted": True,
    }


def encoded_call(chain, module, function, params):
    return chain.compose_call(
        call_module=module, call_function=function, call_params=params
    )


def signed(chain, signer, call):
    return chain.create_signed_extrinsic(
        call=call, keypair=key(signer), era={"period": 128}
    )


def install(chain, code: str) -> tuple[str, int]:
    call = encoded_call(chain, "System", "set_code", {"code": code})
    upgrade = encoded_call(chain, "Sudo", "sudo", {"call": call.value})
    receipt = chain.submit_extrinsic(
        signed(chain, "Alice", upgrade), wait_for_finalization=True
    )
    data = chain.rpc_request("chain_getBlock", [receipt.block_hash])
    index = _find_extrinsic_index(data, receipt.extrinsic_hash)
    require(index is not None, "upgrade extrinsic missing from finalized block")
    events = {
        (e.value["module_id"], e.value["event_id"]): e.value["attributes"]
        for e in chain.get_events(receipt.block_hash)
        if e.value["extrinsic_idx"] == index
    }
    require(
        ("System", "ExtrinsicSuccess") in events
        and ("Sudo", "Sudid") in events
        and ("System", "CodeUpdated") in events,
        f"failed upgrade: {events}",
    )
    block = chain.get_block_number(receipt.block_hash)
    # Executive runs migrations on the first child of the code-change block.
    return finalized(chain, block + 2), block


def submit_group(chain, calls):
    """Send one extrinsic per signer and verify inclusion at finalized heads."""
    start = chain.get_block_number(chain.get_chain_head())
    waiting = set()
    for signer, function, params in calls:
        tx = signed(
            chain, signer, encoded_call(chain, "TaskRegistry", function, params)
        )
        receipt = chain.submit_extrinsic(tx)
        require(receipt.extrinsic_hash not in waiting, "duplicate setup extrinsic")
        waiting.add(receipt.extrinsic_hash)
    for number in range(start + 1, start + 26):
        finalized(chain, number)
        block_hash = chain.get_block_hash(number)
        data = chain.rpc_request("chain_getBlock", [block_hash])
        included = {
            i: tx
            for tx in waiting
            if (i := _find_extrinsic_index(data, tx)) is not None
        }
        if not included:
            continue
        for event in chain.get_events(block_hash):
            index = event.value.get("extrinsic_idx")
            tx_hash = included.get(index)
            if tx_hash in waiting and event.value["module_id"] == "System":
                if event.value["event_id"] == "ExtrinsicFailed":
                    raise RuntimeError(
                        f"setup failed at {number}: {event.value['attributes']}"
                    )
                if event.value["event_id"] == "ExtrinsicSuccess":
                    waiting.remove(tx_hash)
        if not waiting:
            return block_hash
    raise TimeoutError("setup calls failed to finalize")


def declared(fingerprints):
    return {"fingerprints": [[list(item) for item in fingerprints]]}


def populate(chain):
    submit_group(
        chain,
        [
            (
                name,
                "register_worker",
                dict(
                    gpu_memory_gb=16,
                    bandwidth_mbps=1000,
                    reliability_bps=9500,
                    max_concurrent_shards=1,
                ),
            )
            for name in WORKERS
        ]
        + [(name, "bond_verifier", {}) for name in VOTERS],
    )
    return submit_group(
        chain,
        [
            (name, "set_worker_runtime_fingerprints", declared(DECLARED[:1]))
            for name in WORKERS
        ]
        + [
            (name, "set_verifier_runtime_fingerprints", declared(DECLARED[: i + 1]))
            for i, name in enumerate(VOTERS)
        ],
    )


EMPTY_MAPS = (
    ("TaskRegistry", "Tasks"),
    ("TaskRegistry", "TaskAssignments"),
    ("TaskRegistry", "PendingTasksByEpoch"),
    ("Aggregation", "Rounds"),
    ("Aggregation", "RoundAuditPending"),
    ("Rewards", "UnsettledRewardEpochsByTask"),
    ("FlPow", "PendingAuditSelections"),
    ("FlPow", "VerifiedCommitments"),
    ("FlPow", "PendingAudits"),
    ("FlPow", "SettledAuditVotes"),
    ("FlPow", "OpenAuditChallenges"),
    ("FlPow", "PendingSelectionsByTask"),
    ("FlPow", "PendingSelectionsByEpochWorker"),
    ("FlPow", "UnresolvedAuditsByEpochWorker"),
    ("FlPow", "OpenAuditWorkByWorker"),
)
QUEUE = ("AuditSelectionQueue", "AuditSelectionQueueLen", "AuditSelectionEntropy")


def keys_under(chain, head, pallet, name, count=1):
    require(
        chain.get_metadata_storage_function(pallet, name, block_hash=head) is not None,
        f"unknown storage item {pallet}.{name}",
    )
    result = chain.rpc_request(
        "state_getKeysPaged", [prefix(pallet, name), count, None, head]
    )
    rows = result.get("result")
    require(isinstance(rows, list), f"cannot inspect {pallet}.{name}")
    return rows


def occupancy_state(chain, head):
    marker = chain.get_storage_by_key(
        head, prefix("TaskRegistry", ":__STORAGE_VERSION__:")
    )
    cursor = storage(chain, head, "TaskRegistry", "AssignmentMigrateCursor")
    blocked = storage(chain, head, "TaskRegistry", "AssignmentMigrationBlocked")
    require(
        marker in {"0x0100", "0x0200"} and blocked is False,
        "unknown or blocked worker occupancy migration",
    )
    ready = marker == "0x0200"
    require(
        (cursor is None if ready else type(cursor) is int and cursor >= 0),
        "occupancy cursor does not match the version",
    )
    return {"marker": marker, "cursor": cursor, "ready": ready}


def checked_occupancy(chain, head, workers, expected):
    require(occupancy_state(chain, head)["ready"], "missing occupancy migration")
    counters = {
        who: storage(chain, head, "TaskRegistry", "WorkerAssignedShards", who)
        for who in workers
    }
    require(
        counters
        and all(type(used) is int and used == expected for used in counters.values())
        and len(
            keys_under(
                chain, head, "TaskRegistry", "WorkerAssignedShards", len(counters) + 1
            )
        )
        == len(counters),
        "occupancy differs from retained legacy assignments",
    )
    return counters


def legacy_task():
    """Frozen zero-reward spec-58 SCALE arguments for a single dev shard."""
    return {
        "params": {
            "epoch": 1,
            "model_name": [list(b"legacy")],
            "parameter_count": 1024,
            "num_shards": 1,
            "model_hash": list(DECLARED[0]),
            "min_train_steps": 50,
            "crt_primes": [[59]],
            "verification_profile": "V2Sketch",
            "sketch_config": {
                "quantization_bits": 24,
                "max_l2_norm_quantized": 10 << 24,
                "sketch_dim": 128,
                "opened_coords_per_round": 128,
                "params_id": list(DECLARED[1]),
                "min_worker_stake": 1000,
            },
            "task_profile": "HorizontalAdapterFL",
            "expected_round_cost": 0,
            "privacy_tier": "SpotCheck",
        },
        "reward_budget": 0,
    }


def rehearse_occupied(binaries, specs, code, hashes, output, work):
    """Upgrade a separate spec-58 database with nine retained tasks per worker."""
    genesis = work / "occupied.json"
    genesis.write_text(json.dumps(specs[58]))
    db = work / "occupied"
    crank = [("Bob", "auto_assign_epoch_tasks", {"epoch": 1, "max_tasks": 8})]
    with node(binaries[58], genesis, db, output / "occupied-source.log") as (
        chain,
        url,
    ):
        finalized(chain)
        start = populate(chain)
        verify_version(chain, start, 58, hashes[58])
        verify_client_refusal(url, 58)
        state = registry(chain, start)
        workers = state["workers"]
        for _ in range(9):
            submit_group(chain, [("Bob", "create_task", legacy_task())])
        submit_group(chain, crank)
        initial = submit_group(chain, crank)
        rows = [
            storage(chain, initial, "TaskRegistry", "TaskAssignments", i)
            for i in range(9)
        ]
        require(
            all(
                len(task) == len(workers) == 5
                and {r["worker_id"] for r in task} == set(workers)
                and all(r["task_id"] == i and r["shard_index"] == 0 for r in task)
                for i, task in enumerate(rows)
            ),
            "legacy overcommit was not reproduced",
        )
        source = snapshot_witness(chain, initial)
        require(
            chain.get_storage_by_key(
                initial, prefix("TaskRegistry", ":__STORAGE_VERSION__:")
            )
            == "0x0100",
            "unexpected spec-58 registry marker",
        )
    with node(binaries[59], genesis, db, output / "occupied-upgrade.log") as (
        chain,
        url,
    ):
        finalized(chain, source["block"])
        require(snapshot_witness(chain, initial) == source, "legacy snapshot changed")
        _, changed = install(chain, code)
        history = []
        for height in range(changed + 1, changed + 9):
            finalized(chain, height)
            head = chain.get_block_hash(height)
            page = occupancy_state(chain, head)
            counts = [
                storage(chain, head, "TaskRegistry", "WorkerAssignedShards", who)
                for who in workers
            ]
            previous = history[-1]["used"] if history else 0
            require(
                all(type(n) is int for n in counts)
                and len(set(counts)) == 1
                and previous < counts[0] <= min(9, previous + (4 if not history else 2))
                and page["ready"] == (counts[0] == 9),
                "migration skipped, duplicated or overran a bounded page",
            )
            history.append(dict(block=height, head=head, used=counts[0], **page))
            if page["ready"]:
                break
        require(history[-1]["ready"] and len(history) >= 4, "missing migration pages")
        verify_version(chain, head, 59, hashes[59])
        checked_occupancy(chain, head, workers, 9)
        submit_group(chain, [("Bob", "create_task", legacy_task())])
        confirmed = submit_group(chain, crank)
        require(
            storage(chain, confirmed, "TaskRegistry", "PendingTasksByEpoch", 1) == [9]
            and storage(chain, confirmed, "TaskRegistry", "TaskAssignments", 9) == []
            and storage(chain, confirmed, "FlPow", "TaskAuditPolicies", 9) is None,
            "overloaded workers received new work or a failed attempt pinned policy",
        )
        last = chain.get_block_number(confirmed)
    with node(binaries[59], genesis, db, output / "occupied-restart.log") as (chain, _):
        head = finalized(chain, last + 1)
        verify_version(chain, head, 59, hashes[59])
        require(
            chain.get_block_hash(last) == confirmed
            and registry(chain, head) == state
            and [
                storage(chain, head, "TaskRegistry", "TaskAssignments", i)
                for i in range(9)
            ]
            == rows
            and storage(chain, head, "TaskRegistry", "PendingTasksByEpoch", 1) == [9],
            "retained assignments or pending queue changed on restart",
        )
        counts = checked_occupancy(chain, head, workers, 9)
    return {
        "source": source,
        "installed_at": changed,
        "pages": history,
        "assignments": rows,
        "pending": [9],
        "attempted": confirmed,
        "restarted_at": head,
        "occupancy": counts,
    }


def verify_drain(chain, head, spec):
    # This deliberately tests a fresh, empty workload plus nonempty registries.
    # No scan or migration of arbitrary production tasks is implied.
    require(
        storage(chain, head, "TaskRegistry", "NextTaskId") == 0
        and storage(chain, head, "TaskRegistry", "ActiveTaskCount") == 0,
        "unexpected task history",
    )
    maps = list(EMPTY_MAPS)
    if spec >= 55:
        maps += [("FlPow", item) for item in QUEUE]
        cursor = storage(chain, head, "FlPow", "AuditSelectionCursor")
        require(
            cursor == (chain.get_block_number(head) + 1, 0),
            "empty queue failed to advance",
        )
    if spec >= 59:
        require(occupancy_state(chain, head)["ready"], "incomplete occupancy index")
        maps.append(("TaskRegistry", "WorkerAssignedShards"))
    if spec >= 58:
        maps += [
            ("FlPow", item)
            for item in ("ArchivedCommitmentEpochs", "ArchivedCommitmentPages")
        ]
    for pallet, name in maps:
        require(not keys_under(chain, head, pallet, name), f"nonempty {pallet}.{name}")
    marker = chain.get_storage_by_key(head, prefix("FlPow", ":__STORAGE_VERSION__:"))
    if spec == 54:
        require(marker == "0x0000", "unexpected v54 FlPow marker")
    else:
        require(marker == "0x0100", "FlPow storage migration did not complete")
    return marker


def registry(chain, head):
    def get(item, *params):
        return storage(chain, head, "TaskRegistry", item, *params)

    workers = get("ActiveWorkers")
    voters = get("VerifierList")
    for names, actual in ((WORKERS, workers), (VOTERS, voters)):
        require(
            len(actual) == len(names) and set(actual) == {account(n) for n in names},
            "wrong registry members",
        )
    capabilities = {w: get("WorkerCapabilities", w) for w in workers}
    worker_profiles = {w: get("WorkerRuntimeFingerprints", w) for w in workers}
    verifier_profiles = {v: get("VerifierRuntimeFingerprints", v) for v in voters}
    verifier_bonds = {v: get("VerifierBonds", v) for v in voters}
    reserves = {
        w: storage(chain, head, "Balances", "Reserves", w) for w in workers + voters
    }
    for worker in workers:
        require(
            capabilities[worker]["worker_id"] == worker
            and capabilities[worker]["active"] is True,
            "unexpected worker record",
        )
        require(
            worker_profiles[worker] == ["0x" + DECLARED[0].hex()], "lost worker profile"
        )
        require(
            any(
                r["id"] == "0x666c776f726b6572" and r["amount"] > 0
                for r in reserves[worker]
            ),
            "lost worker bond",
        )
    for i, name in enumerate(VOTERS):
        voter = account(name)
        require(
            verifier_profiles[voter] == ["0x" + p.hex() for p in DECLARED[: i + 1]],
            "lost voter profile",
        )
        require(
            verifier_bonds[voter] > 0
            and any(
                r["id"] == "0x666c766572696679" and r["amount"] == verifier_bonds[voter]
                for r in reserves[voter]
            ),
            "lost verifier bond",
        )
    return dict(
        workers=workers,
        voters=voters,
        worker_profiles=worker_profiles,
        verifier_profiles=verifier_profiles,
        capabilities=capabilities,
        verifier_bonds=verifier_bonds,
        reserves=reserves,
    )


def verify_index(chain, head, state):
    require(
        storage(chain, head, "TaskRegistry", "VerifierFingerprintIndexBuilt") is True,
        "uninitialized fingerprint index",
    )
    profiles = state["verifier_profiles"]
    expected = {
        fp: [v for v in state["voters"] if fp in profiles[v]]
        for fp in {p for row in profiles.values() for p in row}
    }
    require(
        len(
            keys_under(
                chain, head, "TaskRegistry", "VerifiersByFingerprint", len(expected) + 1
            )
        )
        == len(expected),
        "unexpected number of fingerprint buckets",
    )
    for fp, members in expected.items():
        bucket = storage(chain, head, "TaskRegistry", "VerifiersByFingerprint", fp)
        require(
            bucket == members, "index membership or order differs from the old scan"
        )
    return expected


def verify_client_refusal(url: str, spec: int):
    try:
        client = SubstrateRPCClient(
            url, signer_uri="//Bob", sudo_uri="//Alice", auto_seal=False
        )
    except ConnectionError as exc:
        require(
            f"spec_version {spec} is older than the minimum supported 59" in str(exc),
            f"unrelated failure during old client check: {exc}",
        )
    else:
        client._substrate.close()
        raise RuntimeError(f"spec 59 Python client accepted runtime {spec}")


def fingerprint(obj):
    return sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def exercise_new_task(chain, url, expected_workers):
    client = SubstrateRPCClient(
        url, signer_uri="//Bob", sudo_uri="//Alice", auto_seal=False
    )
    try:
        created = client.create_task(
            0,
            "upgrade-fixture",
            crt_primes=(59,),
            threshold=1,
            parameter_count=1024,
            reward_budget=0,
        )
        assigned = client.assign_task(0)
    finally:
        client._substrate.close()
    head = finalized(chain, chain.get_block_number(chain.get_chain_head()))
    rows = storage(chain, head, "TaskRegistry", "TaskAssignments", 0)
    task = storage(chain, head, "TaskRegistry", "Tasks", 0)
    require(
        task
        and task["status"] == "Assigned"
        and task["verification_profile"] == "V2Sketch",
        "new zero-reward V2 task is not assigned",
    )
    require(
        len(rows) == 5
        and {r["worker_id"] for r in rows} == set(expected_workers)
        and all(r["task_id"] == 0 and r["shard_index"] == 0 for r in rows),
        "fresh task did not receive five distinct workers",
    )
    require(
        storage(chain, head, "ComputeGovernance", "RewardsHalted") is True,
        "rewards resumed",
    )
    require(
        storage(chain, head, "TaskRegistry", "ActiveTaskCount") == 1,
        "active task count is not one",
    )
    require(
        storage(chain, head, "TaskRegistry", "PendingTasksByEpoch", 1) == [],
        "work left queued",
    )
    occupancy = checked_occupancy(chain, head, expected_workers, 1)
    return {
        "head": head,
        "block": chain.get_block_number(head),
        "occupancy": occupancy,
        "create": created,
        "assign": assigned,
        "roster": rows,
    }


def checkpoints(chain, url, head, spec, hashes, initial=None):
    record = verify_version(chain, head, spec, hashes[spec])
    record["storage_marker"] = verify_drain(chain, head, spec)
    state = registry(chain, head)
    if initial is not None:
        require(state == initial, f"registry, fingerprint or bond drift at spec {spec}")
    record["registry_sha256"] = fingerprint(state)
    if spec >= 59:
        record["task_registry_marker"] = occupancy_state(chain, head)["marker"]
    if spec >= 55:
        record["cursor"] = storage(chain, head, "FlPow", "AuditSelectionCursor")
    if spec >= 56:
        record["index_sha256"] = fingerprint(verify_index(chain, head, state))
    if spec < 59:
        verify_client_refusal(url, spec)
        record["candidate_client_refused"] = True
    else:
        limits = {
            "MaxActiveWorkers": 320,
            "MinWorkersPerShard": 5,
            "MaxAssignmentsPerTask": 80,
            "MaxPendingTasksPerEpoch": 64,
        }
        for name, value in limits.items():
            require(
                constant(chain, head, "TaskRegistry", name) == value, f"wrong {name}"
            )
        record["limits"] = limits
    print(json.dumps(record, sort_keys=True), flush=True)
    return state, record


def snapshot_witness(chain, head):
    height = chain.get_block_number(head)
    header = chain.rpc_request("chain_getHeader", [head])["result"]
    require(
        header["stateRoot"] and head == chain.get_block_hash(height),
        "snapshot header mismatch",
    )
    return {
        "head": head,
        "block": height,
        "state_root": header["stateRoot"],
        "genesis": chain.get_block_hash(0),
    }


def rehearse(nodes: Path, output: Path, work: Path) -> dict:
    binaries = {v: nodes / f"node-{v}" for v in (54, *STAGED)}
    specs = {v: development_spec(binary) for v, binary in binaries.items()}
    codes = {v: spec["genesis"]["runtimeGenesis"]["code"] for v, spec in specs.items()}
    hashes = {v: digest(code) for v, code in codes.items()}
    require(len(set(hashes.values())) == 6, "six distinct runtime images required")
    report = {
        "node_sha256": {
            v: sha256(binary.read_bytes()).hexdigest() for v, binary in binaries.items()
        },
        "wasm_sha256": hashes,
        "routes": {},
    }
    genesis = work / "legacy.json"
    genesis.write_text(json.dumps(specs[54]))
    snapshot = work / "source"
    with node(binaries[54], genesis, snapshot, output / "source.log") as (chain, url):
        finalized(chain)
        start = populate(chain)
        state, report["source"] = checkpoints(chain, url, start, 54, hashes)
        report["snapshot"] = snapshot_witness(chain, start)
    # The source database is closed before either copy. Run the forks
    # sequentially, with the same final node host and isolated networking.
    for label, route in (("direct", (59,)), ("staged", STAGED)):
        db = work / label
        shutil.copytree(snapshot, db)
        rows = []
        with node(binaries[59], genesis, db, output / f"{label}.log") as (chain, url):
            require(
                snapshot_witness(chain, start) == report["snapshot"],
                "different source snapshot",
            )
            current = finalized(chain, report["snapshot"]["block"])
            checkpoints(chain, url, current, 54, hashes, state)
            for version in route:
                head, changed = install(chain, codes[version])
                _, record = checkpoints(chain, url, head, version, hashes, state)
                record["installed_at"] = changed
                rows.append(record)
            assigned = exercise_new_task(chain, url, state["workers"])
        with node(binaries[59], genesis, db, output / f"{label}-restart.log") as (
            chain,
            url,
        ):
            height = assigned["block"]
            head = finalized(chain, height + 1)
            verify_version(chain, head, 59, hashes[59])
            require(
                chain.get_block_hash(height) == assigned["head"],
                "finalized block lost after restart",
            )
            require(
                storage(chain, head, "TaskRegistry", "TaskAssignments", 0)
                == assigned["roster"],
                "placement changed on restart",
            )
            verify_index(chain, head, state)
            checked_occupancy(chain, head, state["workers"], 1)
        report["routes"][label] = {
            "upgrades": rows,
            "assignment": assigned,
            "restarted_at": head,
        }
    direct = report["routes"]["direct"]
    staged = report["routes"]["staged"]
    for field in (
        "storage_marker",
        "task_registry_marker",
        "registry_sha256",
        "index_sha256",
        "code_sha256",
        "limits",
        "fl",
    ):
        require(
            direct["upgrades"][-1][field] == staged["upgrades"][-1][field],
            f"inconsistent route result: {field}",
        )
    require(
        direct["assignment"]["roster"] == staged["assignment"]["roster"],
        "routes assigned different rosters",
    )
    # As a control, compare a fresh genesis with the same signed registry
    # fixture. Independent transaction ordering can affect vector order.
    fresh = work / "fresh.json"
    fresh.write_text(json.dumps(specs[59]))
    with node(binaries[59], fresh, work / "fresh", output / "fresh.log") as (
        chain,
        url,
    ):
        finalized(chain)
        head = populate(chain)
        clean, report["fresh"] = checkpoints(chain, url, head, 59, hashes)
        for field in ("workers", "voters"):
            clean[field] = sorted(clean[field])
        require(
            clean
            == {
                **state,
                "workers": sorted(state["workers"]),
                "voters": sorted(state["voters"]),
            },
            "upgraded and fresh registry differ",
        )
        report["fresh"]["assignment"] = exercise_new_task(chain, url, clean["workers"])
    report["occupied"] = rehearse_occupied(
        binaries, specs, codes[59], hashes, output, work
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--nodes",
        required=True,
        type=Path,
        help="trusted Linux binaries named node-54 through node-59",
    )
    parser.add_argument(
        "--output", required=True, type=Path, help="new evidence directory"
    )
    args = parser.parse_args()
    require(
        os.getenv("FLCHAIN_DEPLOYMENT_MODE") == "local"
        and os.getenv("CHAIN_ALLOW_DEV_KEYS") == "1",
        "explicit local development mode required",
    )
    require(
        "CHAIN_MIN_SPEC_VERSION" not in os.environ,
        "refusing client compatibility overrides",
    )
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with TemporaryDirectory(prefix="syngrad-dev-cutover-") as tmp:
        result = rehearse(args.nodes.resolve(), args.output, Path(tmp))
    path = args.output / "evidence.json"
    path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            {
                "event": "upgrade_rehearsal_complete",
                "report": str(path),
                "sha256": sha256(path.read_bytes()).hexdigest(),
            }
        )
    )


if __name__ == "__main__":
    main()

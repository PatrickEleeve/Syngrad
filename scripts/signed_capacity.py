"""Exercise signed admission and audit settlement on an isolated spec 59 node.

This fixture owns a fresh loopback-only development node. It never accepts
an RPC endpoint, imports live identities, or turns rewards on. A transaction
pool acknowledgement is not a measurement. Each wave advances only after
matching the signed bytes and dispatch outcomes in finalized blocks.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import copy
from dataclasses import dataclass
from hashlib import blake2b, sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from flchain_fl._substrate import Keypair
from flchain_fl.chain_client import SubstrateRPCClient
from scripts.rehearse_upgrade import (
    development_spec,
    finalized,
    key,
    keys_under,
    node,
    occupancy_state,
    require,
    storage,
)
from scripts.strict_pott_smoke import check_gates, fingerprint

PRIMES = (59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131)
VOTERS = tuple(f"CapacityVoter//{i}" for i in range(7))
MODEL = "demo-v2"


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def workers(count):
    return [f"CapacityWorker//{i}" for i in range(count)]


def make_spec(binary, count, fp):
    spec = development_spec(binary)
    patch = spec["genesis"]["runtimeGenesis"]["patch"]
    patch["flPow"]["defaultAuditPolicy"]["modelRuntimeFingerprint"] = list(fp)
    patch["balances"]["balances"].extend(
        [Keypair.create_from_uri("//" + name).ss58_address, 10**15]
        for name in [*workers(count), *VOTERS]
    )
    return spec


def raw_transactions(block):
    for i, raw in enumerate(block["result"]["block"]["extrinsics"]):
        data = (
            bytes.fromhex(raw.removeprefix("0x"))
            if isinstance(raw, str)
            else bytes(raw)
        )
        yield i, "0x" + blake2b(data, digest_size=32).hexdigest(), len(data)


def dispatch(events, privileged):
    outcomes = [
        e
        for e in events
        if e["module_id"] == "System"
        and e["event_id"] in ("ExtrinsicSuccess", "ExtrinsicFailed")
    ]
    require(len(outcomes) == 1, "missing or ambiguous dispatch result")
    result = outcomes[0]
    require(
        result["event_id"] == "ExtrinsicSuccess",
        f"signed dispatch rejected: {result['attributes']}",
    )
    if privileged:
        inner = [
            e["attributes"]["sudo_result"]
            for e in events
            if e["module_id"] == "Sudo" and e["event_id"] == "Sudid"
        ]
        require(inner == [{"Ok": ()}], f"development worker enrollment failed: {inner}")
    return result["attributes"]["dispatch_info"]


@dataclass
class Submitted:
    method: str
    signer: str
    privileged: bool
    sent: float


class Wave:
    """Serialize nonce allocation, pipeline submissions and pin the evidence."""

    def __init__(self, chain):
        self.chain = chain
        self.pending = {}
        self.nonces = {}
        self.rows = []
        self.blocks = {}

    def send(self, call, *, keypair, sudo=False):
        if not self.pending:
            self.start = self.chain.get_block_number(self.chain.get_chain_head())
        method = call.value["call_module"] + "." + call.value["call_function"]
        if sudo:
            require(
                method == "FlPow.update_worker_record",
                "only dev worker enrollment may use sudo",
            )
            call = self.chain.compose_call(
                call_module="Sudo",
                call_function="sudo",
                call_params={"call": call.value},
            )
        address = keypair.ss58_address
        # A development signer and the chain can display the same account
        # with different SS58 prefixes. Both spend one nonce sequence.
        identity = bytes(keypair.public_key)
        require(len(identity) == 32, "expected an AccountId32 signer")
        if identity not in self.nonces:
            self.nonces[identity] = self.chain.get_account_nonce(address)
        tx = self.chain.create_signed_extrinsic(
            call=call, keypair=keypair, nonce=self.nonces[identity], era={"period": 128}
        )
        sent = time.monotonic()
        txid = self.chain.submit_extrinsic(tx).extrinsic_hash
        require(
            txid == "0x" + blake2b(bytes(tx.data.data), digest_size=32).hexdigest(),
            "pool hash differs from signed bytes",
        )
        require(txid not in self.pending, "duplicate transaction")
        self.pending[txid] = Submitted(method, address, sudo, sent)
        self.nonces[identity] += 1
        return txid

    def flush(self, label):
        require(self.pending, f"no signed transactions for {label}")
        begin = len(self.rows)
        for height in range(self.start + 1, self.start + 129):
            finalized(self.chain, height)
            head = self.chain.get_block_hash(height)
            block = self.chain.rpc_request("chain_getBlock", [head])
            matches = [row for row in raw_transactions(block) if row[1] in self.pending]
            if not matches:
                continue
            events = defaultdict(list)
            for e in self.chain.get_events(head):
                events[e.value.get("extrinsic_idx")].append(e.value)
            self.blocks[height] = block_evidence(self.chain, head)
            for index, txid, size in matches:
                tx = self.pending.pop(txid)
                try:
                    info = dispatch(events[index], tx.privileged)
                except (KeyError, RuntimeError) as exc:
                    raise RuntimeError(
                        f"{label} {tx.method} at {height}/{index} {txid}: {exc}"
                    ) from exc
                self.rows.append(
                    dict(
                        stage=label,
                        method=tx.method,
                        signer=tx.signer,
                        tx=txid,
                        block=height,
                        index=index,
                        size=size,
                        dispatch=info,
                        observed_s=round(time.monotonic() - tx.sent, 3),
                    )
                )
            if not self.pending:
                rows = self.rows[begin:]
                emit(
                    label,
                    calls=dict(Counter(r["method"] for r in rows)),
                    first=rows[0]["block"],
                    last=height,
                )
                return head
        raise TimeoutError(f"{label} did not finalize {len(self.pending)} transactions")


def actor(base, name, wave):
    # The isolated harness serializes all access to one metadata cache.
    member = copy.copy(base)
    member._signer = key(name)
    member._sudo_signer = None
    member._submit_call = wave.send
    member.__dict__.pop("_audit_signer_address", None)
    return member


def register(base, wave, names, fp, page):
    for name in names:
        member = actor(base, name, wave)
        member.register_worker(
            name, gpu_memory_gb=8, bandwidth_mbps=100 + page, max_concurrent_shards=1
        )
        member.set_worker_runtime_fingerprints([fp])
    wave.flush("worker-registration")
    operator = copy.copy(base)
    operator._submit_call = wave.send
    for name in names:
        operator.update_worker_record(worker_account=key(name).ss58_address)
    return wave.flush("dev-records")


def committee(base, wave, fp):
    for name in VOTERS:
        member = actor(base, name, wave)
        bond = wave.chain.compose_call(
            call_module="TaskRegistry", call_function="bond_verifier", call_params={}
        )
        wave.send(bond, keypair=member._signer)
        member.set_verifier_runtime_fingerprints([fp])
    return wave.flush("committee-enrollment")


def trainer():
    from flchain_fl.model_zoo import build_trainer

    return build_trainer(MODEL, batch_size=2, max_grad_norm=0.0008)


def assigned(chain, head, task, names):
    identities = {key(name).ss58_address: name for name in names}
    rows = storage(chain, head, "TaskRegistry", "TaskAssignments", task)
    require(
        len(rows) == len(identities) == len(names)
        and {r["worker_id"] for r in rows} == identities.keys(),
        "scheduler reused accounts across controlled cohorts",
    )
    placements = {identities[r["worker_id"]]: int(r["shard_index"]) for r in rows}
    require(
        Counter(placements.values()) == {i: 5 for i in range(len(names) // 5)},
        "incomplete five-worker assignments",
    )
    return placements


def build_worker(base, wave, root, name, task, shard):
    from flchain_fl.worker import FLWorker
    from flchain_fl.config import FLConfig

    state = root / name.replace("//", "-")
    state.mkdir(mode=0o700, exist_ok=True)
    os.environ.update(
        FLCHAIN_DP_STATE_FILE=str(state / "dp.json"),
        FLCHAIN_VRF_SEED_FILE=str(state / "vrf.seed"),
        FLCHAIN_AUDIT_REVEAL_STATE_FILE=str(state / "reveals.json"),
        FLCHAIN_PREPARED_PAYLOAD_DIR=str(state / "payload"),
        FLCHAIN_PREPARED_AUDIT_REVEAL_DIR=str(state / "envelopes"),
    )
    config = FLConfig()
    config.chain.model_hash = MODEL
    config.chain.task_id = task
    config.worker.worker_id = name.replace("//", "-")
    config.worker.local_steps = 50
    config.worker.batch_size = 2
    config.privacy.dp_target_epsilon = 1000
    config.privacy.max_gradient_norm = 0.0008
    config.verification.opened_coords_per_round = 128
    member = actor(base, name, wave)
    worker = FLWorker(config, member)
    session = worker.enable_pott(shard, state_dir=str(state / "pott"))
    local = trainer()
    data_root, n = session.compute_data_root(local.data_loader)
    if not member.get_dataset_commitment(task, None):
        member.commit_task_dataset(task, data_root, n)
    return worker, local


class HeldForRelay(Exception):
    """Simulate a worker exit after persisting a signed batch intent."""


@dataclass
class Intent:
    worker: object
    shard: int
    leaf: dict

    @property
    def account(self):
        return self.worker.chain_client.account_id

    @property
    def task(self):
        return self.leaf["commitment"]["task_id"]


def prepare(worker, local, shard):
    sent = []

    def park(leaf):
        sent.append(leaf)
        raise HeldForRelay()

    member = worker.chain_client
    member.batch_relay = park
    try:
        worker.process_v2_training_round(local, shard, 2)
    except HeldForRelay:
        require(len(sent) == 1, "ambiguous signing intent")
        return Intent(worker, shard, sent[0])
    finally:
        member.batch_relay = None
    raise RuntimeError("worker did not reach the relay")


def groups(items, size):
    for start in range(0, len(items), size):
        yield items[start : start + size]


def singles(wave, pages):
    """Re-sign the prepared update against a fresh inclusion block per wave."""
    from flchain_fl.chain_client import _encode_vrf_output
    from flchain_fl.worker import _sign_vrf

    for group in groups([item for page in pages for item in page], 48):
        previous = wave.chain.get_chain_head()
        deadline = time.monotonic() + 30
        while wave.chain.get_chain_head() == previous:
            if time.monotonic() >= deadline:
                raise TimeoutError("no fresh block for VRF")
            time.sleep(0.08)
        for item in group:
            member = item.worker.chain_client
            vrf = _sign_vrf(item.worker._vrf_keypair, item.task, 2, item.shard, member)
            record = dict(item.leaf["commitment"], vrf_output=_encode_vrf_output(vrf))
            call = wave.chain.compose_call(
                call_module="FlPow",
                call_function="submit_commitment",
                call_params={"commitment": record},
            )
            wave.send(call, keypair=member._signer)
    return wave.flush("single")


def relay(wave, pages, size):
    for page in pages:
        leader = page[0].worker.chain_client
        for group in groups(page, size):
            leader.submit_commitment_batch([item.leaf for item in group])
    return wave.flush("batch")


def reconcile(chain, head, page):
    task = page[0].task
    rows = storage(chain, head, "FlPow", "VerifiedCommitments", task)
    require(len(rows) == len(page), "unexpected number of finalized commitments")
    records = {(r["worker"], r["shard_index"]): r for r in rows}
    for x in page:
        member = x.worker.chain_client
        ctx = member._batch_context()
        record = records[(x.account, x.shard)]
        require(
            record["epoch"] == 2
            and record["task_id"] == task
            and record["transcript_meta"]
            and record["vector_meta"]["payload_root"],
            "unbound commitment",
        )
        digest = member._batch_digest(member._batch_fields(record), ctx)
        require(
            digest == member._batch_digest(x.leaf["commitment"], ctx),
            "finalized bytes differ from signed intent",
        )
        restored = x.worker.recover_prepared_v2_round(epoch=2, shard_index=x.shard)
        require(restored is not None, "missing recoverable payload")
    emit("reconciled", task=task, count=len(page))


def quantiles(values):
    """Nearest-rank statistics. An empty selection has no observed latency."""
    data = sorted(values)
    if not data:
        return None
    return {
        **{f"p{p}": data[(p * len(data) - 1) // 100] for p in (50, 95)},
        "max": data[-1],
    }


class Collateral:
    """Follow every lock in finalized event order, including initialization releases."""

    def __init__(self, keys):
        self.owners = {k: scope[1] for scope, k in keys.items()}
        require(len(self.owners) == len(keys), "duplicate collateral key")
        self.entries = {}
        self.current = self.peak = self.held = self.peak_count = 0

    def consume(self, height, events):
        from flchain_fl.chain_client import _hash32_bytes

        for event in events:
            if event["module_id"] != "FlPow":
                continue
            kind = event["event_id"]
            if kind not in (
                "CommitmentCollateralLocked",
                "CommitmentCollateralReleased",
                "CommitmentCollateralForfeited",
            ):
                continue
            a = event["attributes"]
            k = "0x" + _hash32_bytes(a["key"]).hex()
            amount = a["amount"]
            require(
                type(amount) is int
                and amount > 0
                and self.owners.get(k) == a["worker"],
                "invalid collateral key, owner or amount",
            )
            if kind == "CommitmentCollateralLocked":
                require(k not in self.entries, "duplicate collateral lock")
                self.entries[k] = {"locked": height, "amount": amount}
                self.current += amount
                self.held += 1
                self.peak = max(self.peak, self.current)
                self.peak_count = max(self.peak_count, self.held)
            else:
                row = self.entries.get(k)
                require(
                    kind == "CommitmentCollateralReleased"
                    and row
                    and "released" not in row
                    and amount == row["amount"]
                    and row["locked"] < height,
                    "unmatched collateral release or penalty",
                )
                row["released"] = height
                self.current -= amount
                self.held -= 1

    def verify_selection(self, selected):
        require(self.owners.keys() == self.entries.keys(), "missing collateral lock")
        require(
            {k for k, v in self.entries.items() if "released" not in v}
            == set(selected),
            "collateral retention disagrees with selection",
        )

    def finish(self, selected, blocks):
        self.verify_selection([])
        require(self.held == self.current == 0, "outstanding collateral")
        selected = set(selected)

        def latency(k):
            row = self.entries[k]
            return (
                blocks[row["released"]]["timestamp_ms"]
                - blocks[row["locked"]]["timestamp_ms"]
            )

        require(all(latency(k) > 0 for k in self.entries), "invalid chain timestamps")
        return {
            "peak_locked": self.peak,
            "peak_commitments": self.peak_count,
            "selected_ms": quantiles(latency(k) for k in selected),
            "unselected_ms": quantiles(
                latency(k) for k in self.entries if k not in selected
            ),
            "entries": self.entries,
        }


def block_evidence(chain, head):
    stamp = storage(chain, head, "Timestamp", "Now")
    weight = storage(chain, head, "System", "BlockWeight")
    require(
        type(stamp) is int
        and stamp > 0
        and all(
            type(weight[name][field]) is int and weight[name][field] >= 0
            for name in ("normal", "mandatory", "operational")
            for field in ("ref_time", "proof_size")
        ),
        "missing timestamp or block weight",
    )
    return {"head": head, "weight": weight, "timestamp_ms": stamp}


def verify_reserves(chain, head, keys, selected, ledger):
    for scope, k in keys.items():
        owner = scope[1]
        expected = ledger.entries[k]["amount"] if k in selected else 0
        stake = storage(chain, head, "FlPow", "CommitmentCollaterals", k)
        reserves = storage(chain, head, "Balances", "Reserves", owner)
        require(isinstance(reserves, list), "missing reserve list")
        held = [r["amount"] for r in reserves if r["id"] == "0x666c636f6c6c6174"]
        open_work = storage(chain, head, "FlPow", "OpenAuditWorkByWorker", owner)
        require(
            held == ([expected] if expected else [])
            and (tuple(stake) == (owner, expected) if expected else stake is None)
            and type(open_work) is int
            and open_work == int(k in selected),
            "unexpected collateral or open worker liability",
        )


def check_liabilities(chain, head, count):
    for voter in VOTERS:
        value = storage(
            chain, head, "FlPow", "OpenVerifierLiabilities", key(voter).ss58_address
        )
        require(
            type(value) is int and value == count, "unexpected open verifier liability"
        )


def wait_selection(wave, tasks, ledger):
    chain = wave.chain
    admissions = [
        row["block"] for row in wave.rows if row["stage"] in {"single", "batch"}
    ]
    first, last = min(admissions), max(admissions)
    for height in range(first, last + 105):
        finalized(chain, height)
        head = chain.get_block_hash(height)
        if height not in wave.blocks:
            wave.blocks[height] = block_evidence(chain, head)
        require(wave.blocks[height]["head"] == head, "changed finalized head")
        ledger.consume(height, (e.value for e in chain.get_events(head)))
        outstanding = [
            storage(chain, head, "FlPow", "PendingSelectionsByTask", t) for t in tasks
        ]
        require(
            all(type(n) is int and n >= 0 for n in outstanding),
            "missing selection counters",
        )
        wave.blocks[height]["queue"] = sum(outstanding)
        wave.blocks[height]["held"] = ledger.current
        if height < last or any(outstanding):
            continue
        pending = [
            item
            for t in tasks
            for item in storage(chain, head, "FlPow", "PendingAudits", t)
        ]
        emit("selection", block=height, count=len(pending), peak=ledger.peak)
        return head, pending
    raise TimeoutError("audit queue failed to drain")


def publish(wave, selected):
    from flchain_fl.worker import _build_worker_audit_reveal_store

    stores = [
        _build_worker_audit_reveal_store(x.worker.chain_client, deployment_mode="local")
        for x in selected
    ]
    first = sum(
        x.worker.publish_selected_audit_reveals(s)
        for x, s in zip(selected, stores, strict=True)
    )
    head = wave.flush("digest")
    second = sum(
        x.worker.publish_selected_audit_reveals(s)
        for x, s in zip(selected, stores, strict=True)
    )
    require(
        not wave.pending and first + second == len(selected),
        f"publication count mismatch {first}+{second} vs {len(selected)}",
    )
    emit("publication", count=first + second)
    return head


def environment(root):
    require(
        os.getenv("FLCHAIN_DEPLOYMENT_MODE") == "local"
        and os.getenv("CHAIN_ALLOW_DEV_KEYS") == "1",
        "explicit local development mode required",
    )
    require(
        not any(
            k in os.environ
            for k in ("CHAIN_MIN_SPEC_VERSION", "CHAIN_SUDO_URI", "CHAIN_SIGNER_URI")
        ),
        "refusing inherited signer or version overrides",
    )
    store = root / "mailboxes"
    store.mkdir(mode=0o700, exist_ok=True)
    os.environ.update(
        FLCHAIN_SINGLE_HOST_REHEARSAL="1",
        VERIFIER_POTT="1",
        VERIFIER_EVAL_MODEL=MODEL,
        VERIFIER_EVAL_BATCH_SIZE="2",
        MAX_GRADIENT_NORM="0.0008",
        VERIFIER_SCALE_LOG2S="16",
        FLCHAIN_AUDIT_REVEAL_STORE="local",
        FLCHAIN_DP_AUDIT_REVEAL_DIR=str(store),
    )
    for name in (
        "SMOKE_STRICT_DATA",
        "VERIFIER_POTT_EPSILON",
        "FLCHAIN_COMPRESSION",
        "FLCHAIN_SHARD_RANGES",
        "FLCHAIN_DEV_ALLOW_LOCAL_EPSILON",
    ):
        os.environ.pop(name, None)


class CheckedReplay:
    def __init__(self, inner):
        self.inner = inner
        self.steps = {}

    def audit(self, **scope):
        result = self.inner.audit(**scope)
        count = len(scope["steps"] or ())
        require(
            count > 0
            and count == result.steps_checked == result.steps_reexecuted
            and result.verdict.value == "pass",
            "incomplete or negative transcript replay",
        )
        identity = (
            scope["task_id"],
            scope["worker"],
            scope["epoch"],
            scope["shard_index"],
        )
        require(identity not in self.steps, "unexpected duplicate replay")
        self.steps[identity] = count
        return result


def voters(base, wave, root):
    from scripts.verifier_loop import build_audit_voter

    members = []
    for i, name in enumerate(VOTERS):
        os.environ["FLCHAIN_AUDIT_VOTE_STATE"] = str(root / f"votes-{i}.json")
        member = actor(base, name, wave)
        voter = build_audit_voter(member)
        require(
            voter and voter._auditor and voter._evaluator, "missing verifier components"
        )
        voter._auditor = CheckedReplay(voter._auditor)
        members.append(voter)
    if wave.pending:
        wave.flush("verifier-declarations")
    return members


def scopes(base, selected):
    from flchain_fl.audit_committee import audit_key

    return {
        (x.task, x.account, 2, x.shard): "0x"
        + audit_key(x.task, base.account_pubkey(x.account), 2, x.shard).hex()
        for x in selected
    }


def vote(wave, members, keys, phase):
    tasks = sorted({k[0] for k in keys})
    needed = "audit_vote_" + phase
    for voter in members:
        events = [e for task in tasks for e in voter.run_once(task)]
        relevant = [e for e in events if e["event"] == needed]
        require(
            len(relevant) == len(keys)
            and {"0x" + e["audit_key"] for e in relevant} == set(keys.values()),
            f"missing {needed}: {Counter((e['event'], e.get('reason')) for e in events)}",
        )
        require(
            set(voter._auditor.steps) == keys.keys(),
            "missing independently replayed steps",
        )
        if phase == "committed":
            require(
                all(e["passed"] is True for e in relevant),
                "unexpected negative verdict",
            )
    return wave.flush(phase)


def wait_until(chain, height):
    now = chain.get_block_number(chain.get_chain_finalised_head())
    emit("waiting", current=now, minimum=height)
    return finalized(chain, height, timeout=max(90, (height - now) * 5 + 90))


def audit(base, wave, members, selected, head):
    chain = wave.chain
    keys = scopes(base, selected)

    def field(name, key):
        return storage(chain, head, "FlPow", name, key)

    accounts = {key(name).ss58_address for name in VOTERS}
    for k in keys.values():
        committee = field("AuditCommittees", k)
        require(
            len(committee) == len(accounts) == 7 and set(committee) == accounts,
            "committee drift",
        )
        require(field("AuditRevealDigests", k) is not None, "missing audit digest")
    commit_end = max(field("AuditVoteCommitDeadlines", k) for k in keys.values())
    reveal_end = max(field("AuditVoteDeadlines", k) for k in keys.values())
    head = vote(wave, members, keys, "committed")
    steps = sum(sum(v._auditor.steps.values()) for v in members)
    emit("checked", total_steps=steps)
    wait_until(chain, commit_end)
    head = vote(wave, members, keys, "revealed")
    for k in keys.values():
        require(
            len(votes := field("AuditVoteReveals", k)) == len(accounts)
            and {who for who, passed, _ in votes if passed is True} == accounts,
            "missing finalized vote",
        )
    wait_until(chain, reveal_end + 1)
    operator = actor(base, "Bob", wave)
    for scope in keys:
        operator.close_audit_vote(*scope)
    head = wave.flush("close")
    deadlines = {}
    for k in keys.values():
        passed, votes, end = field("SettledAuditVotes", k)
        require(
            passed is True
            and len(votes) == len(accounts)
            and {who for who, yes in votes if yes is True} == accounts,
            "incomplete provisional verdict",
        )
        deadlines[k] = end
    wait_until(chain, max(deadlines.values()))
    for scope in keys:
        operator.prune_settled_audit_votes(*scope)
    head = wave.flush("finalize")
    results = {}
    for task in {s[0] for s in keys}:
        require(
            storage(chain, head, "FlPow", "PendingAudits", task) == [],
            "unfinished audit",
        )
        for r in storage(chain, head, "FlPow", "AuditResults", task):
            scope = (r["task_id"], r["worker"], r["epoch"], r["shard_index"])
            require(
                r["task_id"] == task and scope not in results,
                "duplicate or misfiled final result",
            )
            results[scope] = r
    require(results.keys() == keys.keys(), "incomplete final audit results")
    for scope, k in keys.items():
        require(
            results[scope]["passed"] is True
            and results[scope]["resolved_at"] >= deadlines[k],
            "missing or early final verdict",
        )
        require(
            all(
                field(name, k) is None
                for name in (
                    "SettledAuditVotes",
                    "SettledAuditScores",
                    "SettledAuditCommittees",
                    "CommitmentCollaterals",
                    "AuditRevealDigests",
                    "AuditBeacons",
                    "AuditPolicySnapshots",
                    "AuditCommittees",
                )
            )
            and field("AuditLiableVerifiers", k) == [],
            "audit evidence not released",
        )
    check_liabilities(chain, head, 0)
    return (
        head,
        steps,
        {
            k: {"deadline": deadlines[k], "resolved_at": results[scope]["resolved_at"]}
            for scope, k in keys.items()
        },
    )


def enroll(binary, root, count, *, pool_only=False):
    environment(root)
    fp = fingerprint(MODEL)
    spec = root / "dev.json"
    spec.write_text(json.dumps(make_spec(binary, count, fp)))
    with node(binary, spec, root / "db", root / "enroll.log") as (chain, url):
        base = SubstrateRPCClient(
            url, signer_uri="//Bob", sudo_uri="//Alice", auto_seal=False
        )
        try:
            base.wait_until_ready()
            chain = base._substrate
            check_gates(base, finalized(chain))
            wave = Wave(chain)
            committee(base, wave, fp)
            ready = 0
            pages = list(groups(workers(count), 80))
            if pool_only:
                # Scheduling starts from 320 free slots. Other scenarios
                # retain their original four disjoint assigned cohorts.
                for task, names in enumerate(pages):
                    head = register(base, wave, names, fp, task)
                require(
                    storage(chain, head, "TaskRegistry", "NextTaskId") == 0,
                    "expected a fresh worker pool",
                )
                (root / "enroll.json").write_text(
                    json.dumps(
                        {"head": head, "transactions": wave.rows, "blocks": wave.blocks}
                    )
                )
                return
            parameters = sum(p.numel() for p in trainer().model.parameters())
            for task, names in enumerate(pages):
                register(base, wave, names, fp, task)
                base.create_task(
                    task,
                    MODEL,
                    crt_primes=PRIMES[: len(names) // 5],
                    threshold=1,
                    parameter_count=parameters,
                    reward_budget=0,
                    expected_round_cost=75,
                )
                base.assign_task(task)
                head = finalized(chain, chain.get_block_number(chain.get_chain_head()))
                roster = assigned(chain, head, task, names)
                emit("assigned", task=task, workers=len(roster), shards=len(names) // 5)
                for name, shard in roster.items():
                    build_worker(base, wave, root, name, task, shard)
                head = wave.flush("register-vrf-and-dataset")
                ready = max(
                    ready,
                    storage(chain, head, "TaskRegistry", "TaskEpochStartedAt", task)
                    + 100,
                )
            head = wait_until(chain, ready)
            for task in range(len(pages)):
                base.skip_empty_task_epoch(task)
            head = finalized(chain, chain.get_block_number(chain.get_chain_head()))
            require(
                len(storage(chain, head, "TaskRegistry", "ActiveWorkers")) == count,
                "active worker count mismatch",
            )
            for task, names in enumerate(pages):
                assigned(chain, head, task, names)
                require(
                    storage(chain, head, "TaskRegistry", "Tasks", task)["epoch"] == 2,
                    "dataset not yet effective",
                )
            emit(
                "enrolled", workers=count, head=head, block=chain.get_block_number(head)
            )
            (root / "enroll.json").write_text(
                json.dumps(
                    {"head": head, "transactions": wave.rows, "blocks": wave.blocks}
                )
            )
        finally:
            base._substrate.close()


def stages(rows):
    """Measure inclusion bursts separately from whole-block and hook weights."""
    data = {}
    for name in sorted({row["stage"] for row in rows}):
        included = [r for r in rows if r["stage"] == name]
        heights = [r["block"] for r in included]
        counts = Counter(heights)
        data[name] = dict(
            calls=len(included),
            first=min(heights),
            last=max(heights),
            occupied_blocks=len(counts),
            inclusive_blocks=max(heights) - min(heights) + 1,
            max_calls_per_block=max(counts.values()),
            bytes=sum(r["size"] for r in included),
            normal_ref_time=sum(
                r["dispatch"]["weight"]["ref_time"]
                for r in included
                if r["dispatch"]["class"] == "Normal"
            ),
            observed_upper_bound_s=quantiles(r["observed_s"] for r in included),
        )
    return data


def provenance(binary, base):
    import platform
    import torch
    from flchain_fl.runtime_profile import source_digests
    from flchain_fl.chain_client import _hash32_bytes

    head = finalized(base._substrate)
    check_gates(base, head)
    version = base._substrate.rpc_request("state_getRuntimeVersion", [head])["result"]
    fl, genesis = base._batch_context()
    require(version["specVersion"] == 59 and fl == 14, "expected spec 59 / FL 14")
    policy_id = storage(base._substrate, head, "FlPow", "DefaultAuditPolicy")
    policy = storage(base._substrate, head, "FlPow", "AuditPolicies", policy_id)
    profile = fingerprint(MODEL)
    require(
        policy and _hash32_bytes(policy["model_runtime_fingerprint"]) == profile,
        "incompatible development policy",
    )
    return dict(
        genesis="0x" + genesis.hex(),
        spec=version["specVersion"],
        fl=fl,
        node_sha256=sha256(binary.read_bytes()).hexdigest(),
        script_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
        profile=profile.hex(),
        source_sha256=source_digests(),
        python=platform.python_version(),
        torch=str(torch.__version__),
        torch_threads=int(torch.get_num_threads()),
        torch_interop_threads=int(torch.get_num_interop_threads()),
        torch_default_dtype=str(torch.get_default_dtype()),
        machine=platform.machine(),
        system=platform.system(),
        model=MODEL,
        local_steps=50,
        batch_size=2,
        replay_voters=7,
        rewards_halted=True,
        require_transcript=True,
        require_payload_root=True,
    )


def confirmed_rejection(chain, first, last, signer):
    """Require the decoded duplicate dispatch itself on the finalized fork."""
    from flchain_fl.chain_client import _module_dispatch_error_details
    from scalecodec.base import ScaleBytes

    failures = []
    for height in range(first + 1, last + 1):
        head = chain.get_block_hash(height)
        for event in chain.get_events(head):
            ev = event.value
            if ev["module_id"] != "System" or ev["event_id"] != "ExtrinsicFailed":
                continue
            detail = _module_dispatch_error_details(
                chain, ev["attributes"]["dispatch_error"]
            )
            require(
                detail and detail[0] == 6 and detail[2] == "DuplicateCommitment",
                "unexpected failed call",
            )
            block = chain.rpc_request("chain_getBlock", [head])
            idx = ev["extrinsic_idx"]
            raw = block["result"]["block"]["extrinsics"][idx]
            ext = (
                bytes(raw)
                if not isinstance(raw, str)
                else bytes.fromhex(raw.removeprefix("0x"))
            )
            decoded = chain.create_scale_object(
                "Extrinsic", data=ScaleBytes(ext)
            ).decode()
            require(
                decoded["address"] == signer
                and decoded["call"]["call_module"] == "FlPow"
                and decoded["call"]["call_function"] == "submit_commitment_batch",
                "wrong failed batch signer or call",
            )
            failures.append(
                dict(
                    head=head,
                    block=height,
                    index=idx,
                    tx="0x" + blake2b(ext, digest_size=32).hexdigest(),
                    error=detail[2],
                )
            )
    require(len(failures) == 1, "missing or ambiguous finalized duplicate rejection")
    return failures[0]


def exercise(binary, root, count, size):
    environment(root)
    with node(binary, root / "dev.json", root / "db", root / "measure.log") as (
        chain,
        url,
    ):
        base = SubstrateRPCClient(url, signer_uri="//Bob", auto_seal=False)
        try:
            base.wait_until_ready()
            chain = base._substrate
            head = finalized(chain)
            check_gates(base, head)
            wave = Wave(chain)
            source = provenance(binary, base)
            members = voters(base, wave, root)
            pages = []
            rosters = []
            for task, names in enumerate(groups(workers(count), 80)):
                roster = assigned(chain, head, task, names)
                rosters.append(
                    [
                        (build_worker(base, wave, root, name, task, shard), shard)
                        for name, shard in roster.items()
                    ]
                )
                wave.flush("restart")
            for roster in rosters:
                pages.append([prepare(w, t, shard) for (w, t), shard in roster])
                emit("signed", workers=len(roster))
            tasks = range(len(pages))
            intents = [x for page in pages for x in page]
            keys = scopes(base, intents)
            require(
                len(keys) == count == len({x.account for x in intents}),
                "duplicate controlled holder",
            )
            ledger = Collateral(keys)
            head = relay(wave, pages, size) if size else singles(wave, pages)
            for page in pages:
                reconcile(chain, head, page)
            head, pending = wait_selection(wave, tasks, ledger)
            selected_ids = {
                (entry["task_id"], entry["worker"], entry["shard_index"])
                for entry in pending
                if entry["epoch"] == 2
            }
            selected = [
                x
                for page in pages
                for x in page
                if (x.task, x.account, x.shard) in selected_ids
            ]
            require(len(selected) == len(pending), "unknown audit request")
            selected_keys = set(scopes(base, selected).values())
            ledger.verify_selection(selected_keys)
            verify_reserves(chain, head, keys, selected_keys, ledger)
            check_liabilities(chain, head, len(selected))
            steps = 0
            verdicts = {}
            if selected:
                head = publish(wave, selected)
                head, steps, verdicts = audit(base, wave, members, selected, head)
                for height in sorted(
                    {r["block"] for r in wave.rows if r["stage"] == "finalize"}
                ):
                    block_head = wave.blocks[height]["head"]
                    ledger.consume(
                        height, (e.value for e in chain.get_events(block_head))
                    )
                    wave.blocks[height]["held"] = ledger.current
                verify_reserves(chain, head, keys, set(), ledger)
                require(
                    all(
                        ledger.entries[k]["released"] == item["resolved_at"]
                        for k, item in verdicts.items()
                    ),
                    "release height differs from final verdict",
                )
            check_gates(base, head)
            report = dict(
                workers=count,
                batch_size=size,
                selected=len(selected),
                selected_keys=sorted(selected_keys),
                verdicts=verdicts,
                steps=steps,
                head=head,
                collateral=ledger.finish(selected_keys, wave.blocks),
                environment=source,
                stages=stages(wave.rows),
                transactions=wave.rows,
                blocks=wave.blocks,
            )
            (root / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
            emit(
                "complete",
                workers=count,
                batch_size=size,
                selected=len(selected),
                steps=steps,
                head=head,
            )
            return report
        finally:
            base._substrate.close()


def handoff(binary, root):
    """Exercise actual SDK timeout, tail rollback, restart and owner-only retry."""
    from flchain_fl.chain_client import _ExtrinsicDispatchFailure
    from flchain_fl.prepared_payload import PreparedPayloadRecoveryError

    environment(root)
    with node(binary, root / "dev.json", root / "db", root / "handoff.log") as (_, url):
        base = SubstrateRPCClient(url, signer_uri="//Bob", auto_seal=False)
        try:
            base.wait_until_ready()
            chain = base._substrate
            head = finalized(chain)
            check_gates(base, head)
            source = provenance(binary, base)
            wave = Wave(chain)
            roster = assigned(chain, head, 0, workers(5))
            pool = [build_worker(base, wave, root, name, 0, 0) for name in roster]
            wave.flush("restart")
            for worker, _ in pool:
                del worker.chain_client._submit_call

            sent = []

            def timeout(leaf):
                sent.append(leaf)
                raise TimeoutError("lost relay response")

            first, local = pool[0]
            member = first.chain_client
            member.batch_relay = timeout
            result = first.process_v2_training_round(local, 0, 2)
            require(result.submission_index and len(sent) == 1, "timeout retry failed")
            member.batch_relay = None
            original = Intent(first, 0, sent[0])
            rest = [prepare(w, local, 0) for w, local in pool[1:]]
            page = [original, *rest]
            emit("prepared-after-timeout", count=len(page))

            def spends():
                return [
                    json.loads(Path(x.worker._dp_state_file).read_bytes()) for x in page
                ]

            def snapshot(h):
                return [
                    (
                        storage(
                            chain,
                            h,
                            "FlPow",
                            "SubmittedCommitments",
                            x.account,
                            0,
                            2,
                            0,
                        ),
                        storage(chain, h, "FlPow", "CommitmentCollaterals", k),
                        storage(chain, h, "Balances", "Reserves", x.account),
                    )
                    for x, k in zip(rest, scopes(base, rest).values(), strict=True)
                ]

            before = spends()
            stable = finalized(chain)
            pending = snapshot(stable)
            require(
                all(seen is False and stake is None for seen, stake, _ in pending),
                "premature relay state",
            )
            try:
                member.submit_commitment_batch([x.leaf for x in [*rest, original]])
            except _ExtrinsicDispatchFailure as exc:
                require(
                    exc.module_index == 6 and exc.error_name == "DuplicateCommitment",
                    f"unexpected tail rejection: {exc}",
                )
            else:
                raise RuntimeError("accepted duplicate tail")
            head = finalized(chain, chain.get_block_number(chain.get_chain_head()))
            rows = storage(chain, head, "FlPow", "VerifiedCommitments", 0)
            require(
                len(rows) == 1
                and rows[0]["worker"] == original.account
                and snapshot(head) == pending,
                "partial writes after tail rejection",
            )
            rejection = confirmed_rejection(
                chain,
                chain.get_block_number(stable),
                chain.get_block_number(head),
                original.account,
            )
            emit("tail-rolled-back", **rejection)

            member.submit_commitment_batch([x.leaf for x in rest[:-1]])
            batch_head = finalized(
                chain, chain.get_block_number(chain.get_chain_head())
            )
            require(
                len(storage(chain, batch_head, "FlPow", "VerifiedCommitments", 0)) == 4,
                "relay missed accepted prefix",
            )
            wave.nonces.clear()
            restarted = [
                build_worker(base, wave, root, name, 0, 0)[0] for name in roster
            ]
            wave.flush("reloaded")
            for worker in restarted:
                del worker.chain_client._submit_call
                worker.chain_client._cached_nonces.clear()
            for worker in restarted[:-1]:
                require(
                    worker.recover_prepared_v2_round(epoch=2, shard_index=0)
                    is not None,
                    "restart failed to recover a finalized leaf",
                )
            last = restarted[-1]
            try:
                last.recover_prepared_v2_round(epoch=2, shard_index=0)
            except PreparedPayloadRecoveryError:
                pass
            else:
                raise RuntimeError("unconfirmed record permitted upload")
            require(
                last.recover_prepared_v2_round(
                    epoch=2, shard_index=0, retry_missing_batch=True
                )
                is not None,
                "owner could not retry the missing leaf",
            )
            head = finalized(chain)
            reconcile(chain, head, page)
            require(spends() == before, "changed privacy spend on restart")
            check_gates(base, head)
            report = dict(
                workers=5,
                timeout_single=1,
                duplicate_tail_rollback=4,
                relayed=3,
                recovered_single=1,
                dp_unchanged=True,
                head=head,
                batch_head=batch_head,
                rejection=rejection,
                environment=source,
            )
            (root / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
            emit("handoff-complete", head=head, dp_unchanged=True)
            return report
        finally:
            base._substrate.close()


def placement_snapshot(chain, head, registry, tasks, live):
    """Compare finalized rows to the occupancy index, including empty accounts."""
    expected = set(live)
    assignments = {}
    used = Counter()
    for task in tasks:
        rows = storage(chain, head, "TaskRegistry", "TaskAssignments", task)
        if task not in expected:
            require(rows == [], f"unexpected retained rows for task {task}")
            continue
        ids = {row["worker_id"] for row in rows}
        require(
            len(rows) == len(ids) == 80
            and ids <= registry
            and all(row["task_id"] == task for row in rows)
            and Counter(row["shard_index"] for row in rows)
            == {i: 5 for i in range(16)},
            "incomplete or duplicate placement",
        )
        used.update(ids)
        assignments[str(task)] = [
            [row["shard_index"], row["worker_id"]] for row in rows
        ]
    require(max(used.values(), default=0) <= 1, "global single-slot capacity exceeded")
    counters = {
        who: storage(chain, head, "TaskRegistry", "WorkerAssignedShards", who)
        for who in sorted(registry)
    }
    require(
        all(type(n) is int and n == used[who] for who, n in counters.items()),
        "retained rows do not match per-account occupancy",
    )
    require(
        occupancy_state(chain, head)["ready"]
        and len(
            keys_under(
                chain, head, "TaskRegistry", "WorkerAssignedShards", len(registry) + 1
            )
        )
        == len(used),
        "unexpected occupancy key count or incomplete migration",
    )
    return {
        "head": head,
        "block": chain.get_block_number(head),
        "placements": assignments,
        "occupancy": counters,
    }


def scheduling(binary, root):
    """Fill 320 slots, rotate 60 blocked tasks, drain one and admit one."""
    environment(root)
    with node(binary, root / "dev.json", root / "db", root / "scheduling.log") as (
        _,
        url,
    ):
        base = SubstrateRPCClient(url, signer_uri="//Bob", auto_seal=False)
        try:
            base.wait_until_ready()
            chain = base._substrate
            source = provenance(binary, base)
            head = finalized(chain)
            registry = set(storage(chain, head, "TaskRegistry", "ActiveWorkers"))
            require(
                len(registry) == 320
                and all(
                    storage(chain, head, "TaskRegistry", "WorkerCapabilities", w)[
                        "max_concurrent_shards"
                    ]
                    == 1
                    for w in registry
                ),
                "expected 320 single-slot workers",
            )
            wave = Wave(chain)
            owner = actor(base, "Bob", wave)
            tasks = list(range(64))
            count = sum(p.numel() for p in trainer().model.parameters())

            # The signed create call has no task ID. Stage the same model
            # parameters under 64 successive nonces and check every ID the
            # chain allocated before asking it to schedule anything.
            def queue_page(call, *, keypair):
                require(
                    call.value["call_module"] == "TaskRegistry"
                    and call.value["call_function"] == "create_task",
                    "unexpected admission call",
                )
                for _ in tasks:
                    wave.send(call, keypair=keypair)
                return "queued"

            owner._submit_call = queue_page
            owner.create_task(
                tasks[0],
                MODEL,
                crt_primes=PRIMES,
                threshold=1,
                epoch=1,
                parameter_count=count,
                reward_budget=0,
                expected_round_cost=75,
            )
            head = wave.flush("queue")

            def pending(h):
                return storage(chain, h, "TaskRegistry", "PendingTasksByEpoch", 1)

            require(pending(head) == tasks, "unexpected pre-crank queue")
            progress = []
            queues = []
            snapshots = {}
            queue = tasks[:]

            def crank():
                call = chain.compose_call(
                    call_module="TaskRegistry",
                    call_function="auto_assign_epoch_tasks",
                    call_params={"epoch": 1, "max_tasks": 64},
                )
                wave.send(call, keypair=owner._signer)
                return wave.flush("schedule")

            # First page consumes the four complete tasks that fit. The
            # remaining entries must keep rotating even at zero headroom.
            for n in range(8):
                head = crank()
                queue = queue[8:] + queue[4 if n == 0 else 0 : 8]
                require(pending(head) == queue, "wrong eight-task continuation")
                progress.append(len(queue))
                queues.append(queue)
                if n == 0:
                    snapshots["full"] = placement_snapshot(
                        chain, head, registry, tasks, range(4)
                    )
            check_gates(base, head)
            for account in registry:
                require(
                    storage(chain, head, "Rewards", "EpochWorkerTasks", 1, account)
                    == []
                    and storage(
                        chain, head, "Rewards", "EpochWorkerTasksOverflow", 1, account
                    )
                    is False,
                    "assignment must not create rewards or task overflow",
                )
            actor(base, "Bob", wave).request_task_completion(0)
            head = wave.flush("request-drain")
            request = storage(chain, head, "TaskRegistry", "TaskCompletionRequests", 0)
            require(
                request["requested_at"] == chain.get_block_number(head)
                and request["complete_after"] - request["requested_at"] == 1400,
                "unexpected completion cooldown",
            )
            head = crank()
            during_drain = pending(head)
            require(
                during_drain == queue[8:] + queue[:8],
                "draining slots were reused or queue rotation stalled",
            )
            snapshots["draining"] = placement_snapshot(
                chain, head, registry, tasks, range(4)
            )
            require(
                snapshots["draining"]["placements"] == snapshots["full"]["placements"],
                "completion request reshuffled retained rows",
            )
            wait_until(chain, request["complete_after"])
            actor(base, VOTERS[0], wave).complete_task(0)
            head = wave.flush("complete")
            queue = pending(head)
            require(
                sorted(queue) == tasks[4:]
                and storage(chain, head, "TaskRegistry", "Tasks", 0)["status"]
                == "Completed",
                "unexpected task state after cooldown",
            )
            snapshots["released"] = placement_snapshot(
                chain, head, registry, tasks, range(1, 4)
            )
            head = crank()
            successor = queue[0]
            require(
                pending(head) == queue[8:] + queue[1:8],
                "one successful completion must admit exactly one replacement",
            )
            snapshots["resumed"] = placement_snapshot(
                chain, head, registry, tasks, [1, 2, 3, successor]
            )
            for task in ("1", "2", "3"):
                require(
                    snapshots["full"]["placements"][task]
                    == snapshots["released"]["placements"][task]
                    == snapshots["resumed"]["placements"][task],
                    "unchanged task lost its workers",
                )
            check_gates(base, head)
            report = dict(
                environment=source,
                head=head,
                reward_index_empty=True,
                active=len(registry),
                tasks=len(tasks),
                total_placements=sum(snapshots["full"]["occupancy"].values()),
                unique_assignees=sum(
                    v > 0 for v in snapshots["full"]["occupancy"].values()
                ),
                max_tasks_per_assignee=max(snapshots["full"]["occupancy"].values()),
                pending_after_each_call=progress,
                queues=queues,
                pending_during_drain=during_drain,
                pending_after_release=queue,
                completion=request,
                successor=successor,
                pending_after_resume=pending(head),
                snapshots=snapshots,
                transactions=wave.rows,
                blocks=wave.blocks,
                stages=stages(wave.rows),
            )
            (root / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
            emit(
                "scheduling-complete",
                unique=report["unique_assignees"],
                max_tasks=report["max_tasks_per_assignee"],
                remaining=progress,
                successor=successor,
            )
            return report
        finally:
            base._substrate.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--node",
        type=Path,
        required=True,
        help="Trusted local Linux release node for spec 59",
    )
    parser.add_argument("--workers", type=int, choices=(5, 80, 160, 320), required=True)
    parser.add_argument(
        "--case", choices=("capacity", "handoff", "scheduling"), default="capacity"
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        choices=(0, 1, 5, 20, 32),
        help="Use 0 for owner-signed singles",
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="New directory for public evidence"
    )
    args = parser.parse_args()
    if args.case == "capacity":
        if args.batch_size is None or args.batch_size > args.workers:
            parser.error("choose a batch size no larger than the cohort")
    elif args.batch_size is not None or args.workers != (
        5 if args.case == "handoff" else 320
    ):
        parser.error(
            "handoff uses five workers, scheduling uses 320, both omit --batch-size"
        )
    binary = args.node.resolve(strict=True)
    require(
        binary.is_file() and os.access(binary, os.X_OK),
        "expected executable release node",
    )
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    with TemporaryDirectory(prefix="syngrad-signed-capacity-") as tmp:
        root = Path(tmp)
        if args.case == "scheduling":
            enroll(binary, root, args.workers, pool_only=True)
        else:
            enroll(binary, root, args.workers)
        if args.case == "handoff":
            handoff(binary, root)
        elif args.case == "scheduling":
            scheduling(binary, root)
        else:
            exercise(binary, root, args.workers, args.batch_size)
        for name in ("enroll.json", "evidence.json"):
            raw = (root / name).read_bytes()
            (args.output / name).write_bytes(raw)
            emit("report", name=name, sha256=sha256(raw).hexdigest())


if __name__ == "__main__":
    main()

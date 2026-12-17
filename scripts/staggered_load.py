"""Private, finite, staggered signed traffic at one known offered load.

Use the matching scripts.signed_capacity checkout. Each of the 32 tasks
has ten unique development accounts, nonoverlapping with every other task.
Report the central interval separately from warm-up and drain. Never treat
this controlled rate as a maximum or this one host as a WAN deployment.
"""

from __future__ import annotations

import argparse
import heapq
import json
import os
import shutil
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import signed_capacity as sc
from scripts.rehearse_upgrade import finalized, key, node, require, storage

SIZE = 10
TASKS = 32
STRIDE = 72
WARMUP = 12
TOTAL = SIZE * TASKS


def groups():
    return list(sc.groups(sc.workers(TOTAL), SIZE))


def enroll(binary, root):
    sc.environment(root)
    fp = sc.fingerprint(sc.MODEL)
    spec = root / "dev.json"
    spec.write_text(json.dumps(sc.make_spec(binary, TOTAL, fp)))
    with node(binary, spec, root / "db", root / "enroll.log") as (_, url):
        base = sc.SubstrateRPCClient(
            url, signer_uri="//Bob", sudo_uri="//Alice", auto_seal=False
        )
        try:
            base.wait_until_ready()
            chain = base._substrate
            sc.check_gates(base, finalized(chain))
            wave = sc.Wave(chain)
            sc.committee(base, wave, fp)
            pages = groups()
            ready = 0
            size = sum(p.numel() for p in sc.trainer().model.parameters())
            for task, names in enumerate(pages):
                sc.register(base, wave, names, fp, task)
                base.create_task(
                    task,
                    sc.MODEL,
                    crt_primes=sc.PRIMES[: SIZE // 5],
                    threshold=1,
                    parameter_count=size,
                    reward_budget=0,
                    expected_round_cost=75,
                )
                base.assign_task(task)
                head = finalized(chain, chain.get_block_number(chain.get_chain_head()))
                roster = sc.assigned(chain, head, task, names)
                for name, shard in roster.items():
                    sc.build_worker(base, wave, root, name, task, shard)
                head = wave.flush("register-vrf-and-dataset")
                ready = max(
                    ready,
                    storage(chain, head, "TaskRegistry", "TaskEpochStartedAt", task)
                    + 100,
                )
                sc.emit("assigned", task=task, registered=(task + 1) * SIZE)
            sc.wait_until(chain, ready)
            for task in range(TASKS):
                base.skip_empty_task_epoch(task)
            head = finalized(chain, chain.get_block_number(chain.get_chain_head()))
            require(
                len(storage(chain, head, "TaskRegistry", "ActiveWorkers")) == TOTAL,
                "worker count",
            )
            all_names = set()
            for task, names in enumerate(pages):
                roster = sc.assigned(chain, head, task, names)
                require(not all_names.intersection(roster), "overlapping workers")
                all_names.update(roster)
                require(
                    storage(chain, head, "TaskRegistry", "Tasks", task)["epoch"] == 2,
                    "activation failed",
                )
            require(len(all_names) == TOTAL, "missing active identities")
            info = {
                "tasks": TASKS,
                "workers": TOTAL,
                "head": head,
                "block": chain.get_block_number(head),
                "environment": sc.provenance(binary, base),
                "transactions": wave.rows,
                "blocks": wave.blocks,
            }
            (root / "enroll.json").write_text(json.dumps(info, indent=2) + "\n")
            sc.emit("enrolled", workers=TOTAL, head=head, block=info["block"])
        finally:
            base._substrate.close()


def prepare_copy(source, root):
    for item in source.iterdir():
        if item.is_dir() and (
            item.name.startswith("CapacityWorker") or item.name == "db"
        ):
            shutil.copytree(item, root / item.name)
    shutil.copy2(source / "dev.json", root / "dev.json")
    shutil.copy2(source / "enroll.json", root / "enroll.json")


@dataclass
class Page:
    task: int
    wave: sc.Wave
    intents: list
    keys: dict
    ledger: sc.Collateral
    selected: dict
    deadlines: dict
    results: dict
    timings: dict


def prepare(base, root):
    chain = base._substrate
    head = finalized(chain)
    pages = []
    for task, names in enumerate(groups()):
        wave = sc.Wave(chain)
        roster = sc.assigned(chain, head, task, names)
        trainers = [
            (*sc.build_worker(base, wave, root, n, task, i), i)
            for n, i in roster.items()
        ]
        wave.flush("restart")
        intents = [sc.prepare(worker, local, i) for worker, local, i in trainers]
        keys = sc.scopes(base, intents)
        require(len(keys) == SIZE, "duplicate admission key")
        pages.append(
            Page(task, wave, intents, keys, sc.Collateral(keys), {}, {}, {}, {})
        )
        sc.emit("prepared", task=task, workers=SIZE)
    owners = [s[1] for p in pages for s in p.keys]
    require(len(set(owners)) == len(owners) == TOTAL, "shared owner")
    return pages


def votes(wave, members, page, action):
    """Require a new complete replay per selected worker, once per voter."""
    expected = set(page.selected.values())
    require(
        action in ("committed", "revealed")
        and expected
        and len(members) == 7
        and len(expected) == len(page.selected),
        "expected a nonempty draw and seven voters",
    )
    for voter in members:
        old = set(voter._auditor.steps)
        events = voter.run_once(page.task)
        expected_kind = "audit_vote_" + action
        relevant = [e for e in events if e["event"] == expected_kind]
        require(
            len(relevant) == len(expected)
            and {"0x" + e["audit_key"] for e in relevant} == expected
            and all(e["challenge"] is False for e in relevant),
            "missing committee vote",
        )
        new = set(voter._auditor.steps) - old
        if action == "committed":
            require(
                new == set(page.selected)
                and all(voter._auditor.steps[s] == 5 for s in new)
                and all(e["passed"] is True for e in relevant),
                "incomplete or negative vote",
            )
        else:
            require(not new and set(page.selected) <= old, "different reveal coverage")
    return wave.flush(action)


def summarize_window(records, blocks, begin, end):
    """Count settled and still open commitments across a half-open interval."""
    require(begin < end and begin in blocks and end in blocks, "missing boundary")
    elapsed = blocks[end]["timestamp_ms"] - blocks[begin]["timestamp_ms"]
    require(type(elapsed) is int and elapsed > 0, "invalid elapsed time")
    seen = set()
    admitted = released = audited = initial = remaining = 0
    for row in records:
        entries = row["collateral"]["entries"]
        resolved = row["results"]
        require(
            len(row["selected"]) == len(resolved)
            and set(row["selected"]) == resolved.keys()
            and resolved.keys() <= entries.keys()
            and not seen.intersection(entries),
            "missing or duplicate settlement",
        )
        seen.update(entries)
        for key_id, event in entries.items():
            start = event["locked"]
            stop = event.get("released")
            require(
                type(start) is int
                and type(stop) is int
                and start < stop
                and (key_id not in resolved or resolved[key_id] == stop),
                "incorrect terminal release",
            )
            initial += start < begin <= stop
            remaining += start < end <= stop
            admitted += begin <= start < end
            if begin <= stop < end:
                released += 1
                audited += key_id in resolved
    require(initial + admitted == remaining + released, "interval balance mismatch")
    return {
        "elapsed_ms": elapsed,
        "open_at_start": initial,
        "open_at_end": remaining,
        "admitted": admitted,
        "released": released,
        "audited_releases": audited,
        "unselected_releases": released - audited,
        "admissions_per_hour": round(admitted * 3_600_000 / elapsed, 3),
        "releases_per_hour": round(released * 3_600_000 / elapsed, 3),
        "audit_finals_per_hour": round(audited * 3_600_000 / elapsed, 3),
    }


def schedule(binary, root, base, mode):
    chain = base._substrate
    source = sc.provenance(binary, base)
    source["load_script_sha256"] = sha256(Path(__file__).read_bytes()).hexdigest()
    require(mode in ("single", "batch"), "unknown admission path")
    wave = sc.Wave(chain)
    members = sc.voters(base, wave, root)
    committee = {key(n).ss58_address for n in sc.VOTERS}
    require(len(members) == len(committee) == 7, "incomplete verifier pool")
    operator = sc.actor(base, "Bob", wave)
    pages = prepare(base, root)
    anchor = chain.get_block_number(finalized(chain)) + 3
    todo = [(anchor + p.task * STRIDE, p.task, "admit") for p in pages]
    # Read timestamps when finalized, before the node prunes historical state.
    begin = anchor + WARMUP * STRIDE
    end = anchor + TASKS * STRIDE
    todo.extend([(begin, -1, "boundary"), (end, -1, "boundary")])
    heapq.heapify(todo)
    open_count = 0
    high_count = 0
    tags = []
    poll_head = None
    while todo:
        due, task, stage = heapq.heappop(todo)
        if stage == "boundary":
            sc.wait_until(chain, due)
            wave.blocks[due] = sc.block_evidence(chain, chain.get_block_hash(due))
            continue
        p = pages[task]
        start = len(wave.rows)
        head = sc.wait_until(chain, due)
        at = chain.get_block_number(head)
        sc.emit("due", task=task, stage=stage, due=due, observed=at)
        if stage == "admit":
            group = [p.intents]
            head = (
                sc.singles(p.wave, group)
                if mode == "single"
                else sc.relay(p.wave, group, SIZE)
            )
            sc.reconcile(chain, head, p.intents)
            head, requests = sc.wait_selection(p.wave, [task], p.ledger)
            req = {
                (r["task_id"], r["worker"], r["epoch"], r["shard_index"])
                for r in requests
            }
            p.selected = {s: k for s, k in p.keys.items() if s in req}
            require(len(p.selected) == len(requests), "unknown selected scope")
            p.ledger.verify_selection(p.selected.values())
            sc.verify_reserves(chain, head, p.keys, set(p.selected.values()), p.ledger)
            open_count += len(p.selected)
            high_count = max(high_count, open_count)
            sc.check_liabilities(chain, head, open_count)
            if p.selected:
                sel = [x for x in p.intents if (task, x.account, 2, x.shard) in req]
                head = sc.publish(p.wave, sel)
                starts, ends = [], []
                for k in p.selected.values():
                    who = storage(chain, head, "FlPow", "AuditCommittees", k)
                    require(
                        len(who) == 7
                        and set(who) == committee
                        and storage(chain, head, "FlPow", "AuditRevealDigests", k)
                        is not None,
                        "missing digest or committee",
                    )
                    starts.append(
                        storage(chain, head, "FlPow", "AuditVoteCommitDeadlines", k)
                    )
                    ends.append(storage(chain, head, "FlPow", "AuditVoteDeadlines", k))
                head = votes(wave, members, p, "committed")
                heapq.heappush(todo, (max(starts), task, "reveal"))
                heapq.heappush(todo, (max(ends) + 1, task, "close"))
            p.intents.clear()
        elif stage == "reveal":
            head = votes(wave, members, p, "revealed")
            for k in p.selected.values():
                listed = storage(chain, head, "FlPow", "AuditVoteReveals", k)
                require(
                    len(listed) == 7
                    and {v for v, yes, _ in listed if yes is True} == committee,
                    "missing finalized reveal",
                )
        elif stage == "close":
            for scope in p.selected:
                operator.close_audit_vote(*scope)
            head = wave.flush("close")
            for k in p.selected.values():
                yes, ballots, deadline = storage(
                    chain, head, "FlPow", "SettledAuditVotes", k
                )
                require(
                    yes is True
                    and len(ballots) == 7
                    and {v for v, ok in ballots if ok is True} == committee,
                    "missing provisional verdict",
                )
                p.deadlines[k] = deadline
            require(
                storage(chain, head, "FlPow", "AuditResults", task) == [],
                "provisional verdict escaped",
            )
            sc.verify_reserves(chain, head, p.keys, set(p.selected.values()), p.ledger)
            heapq.heappush(todo, (max(p.deadlines.values()), task, "finalize"))
        elif stage == "finalize":
            for scope in p.selected:
                operator.prune_settled_audit_votes(*scope)
            head = wave.flush("finalize")
            for height in sorted({r["block"] for r in wave.rows[start:]}):
                bh = wave.blocks[height]["head"]
                p.ledger.consume(height, (e.value for e in chain.get_events(bh)))
            rows = storage(chain, head, "FlPow", "AuditResults", task)
            require(
                len(rows) == len(p.selected)
                and storage(chain, head, "FlPow", "PendingAudits", task) == [],
                "incomplete settlement",
            )
            for row in rows:
                k = p.selected[
                    (row["task_id"], row["worker"], row["epoch"], row["shard_index"])
                ]
                height = row["resolved_at"]
                require(
                    k not in p.results
                    and row["passed"] is True
                    and height == p.ledger.entries[k]["released"]
                    and height >= p.deadlines[k],
                    "missing or duplicate final verdict",
                )
                p.results[k] = height
                require(
                    storage(chain, head, "FlPow", "AuditLiableVerifiers", k) == []
                    and all(
                        storage(chain, head, "FlPow", name, k) is None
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
                    ),
                    "residual evidence",
                )
            open_count -= len(p.selected)
            sc.verify_reserves(chain, head, p.keys, set(), p.ledger)
            sc.check_liabilities(chain, head, open_count)
        else:
            raise RuntimeError("unsupported stage")
        for row in wave.rows[start:]:
            row["task"] = task
        require(stage not in p.timings, "duplicate stage")
        p.timings[stage] = {"due": due, "at": at, "end": chain.get_block_number(head)}
        tags.append(dict(task=task, stage=stage, open=open_count, **p.timings[stage]))
        poll_head = head
        sc.emit(
            "finished-stage",
            task=task,
            stage=stage,
            open=open_count,
            selected=len(p.selected),
        )
    require(poll_head is not None and open_count == 0, "unfinished audits")
    sc.check_gates(base, poll_head)
    sc.check_liabilities(chain, poll_head, 0)
    all_rows = list(wave.rows)
    blocks = dict(wave.blocks)
    for p in pages:
        for height, obs in p.wave.blocks.items():
            if height in blocks:
                require(blocks[height]["head"] == obs["head"], "fork mismatch")
            blocks[height] = obs
        all_rows.extend(dict(row, task=p.task) for row in p.wave.rows)
    all_rows.sort(key=lambda r: (r["block"], r["index"]))
    require(len({r["tx"] for r in all_rows}) == len(all_rows), "duplicate signed bytes")
    total_steps = sum(sum(v._auditor.steps.values()) for v in members)
    audits = sum(len(p.selected) for p in pages)
    require(
        total_steps == 35 * audits > 0 and high_count > 0,
        "incomplete positive coverage",
    )
    require(
        begin == anchor + WARMUP * STRIDE
        and end - begin == (TASKS - WARMUP) * STRIDE
        and begin in blocks
        and end in blocks,
        "missing measurement boundaries",
    )
    records = [
        {
            "task": p.task,
            "keys": [
                {"worker": s[1], "epoch": s[2], "shard": s[3], "key": k}
                for s, k in p.keys.items()
            ],
            "selected": sorted(p.selected.values()),
            "deadlines": p.deadlines,
            "results": p.results,
            "collateral": p.ledger.finish(p.selected.values(), blocks),
            "timings": p.timings,
        }
        for p in pages
    ]
    enrolled = (root / "enroll.json").read_bytes()
    require(
        json.loads(enrolled)["environment"]["profile"] == source["profile"],
        "enrollment profile mismatch",
    )
    result = {
        "enrollment_sha256": sha256(enrolled).hexdigest(),
        "environment": source,
        "mode": mode,
        "workers": TOTAL,
        "tasks": TASKS,
        "period": STRIDE,
        "first_target": anchor,
        "measurement_start": begin,
        "measurement_end": end,
        "interval": summarize_window(records, blocks, begin, end),
        "selected": audits,
        "steps": total_steps,
        "peak_open": high_count,
        "blocks": blocks,
        "transactions": all_rows,
        "timeline": tags,
        "pages": records,
        "head": poll_head,
    }
    return result


def run(binary, root, mode):
    sc.environment(root)
    with node(binary, root / "dev.json", root / "db", root / "measure.log") as (_, url):
        base = sc.SubstrateRPCClient(url, signer_uri="//Bob", auto_seal=False)
        try:
            base.wait_until_ready()
            report = schedule(binary, root, base, mode)
        finally:
            base._substrate.close()
    (root / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
    sc.emit(
        "complete",
        mode=mode,
        workers=TOTAL,
        selected=report["selected"],
        peak_open=report["peak_open"],
        head=report["head"],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--mode",
        choices=("both", "single", "batch"),
        default="both",
        help="Run both arms from a common snapshot or only the requested arm.",
    )
    args = parser.parse_args()
    binary = args.node.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "expected executable node")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with TemporaryDirectory(prefix="syngrad-staggered-") as tmp:
        base = Path(tmp) / "source"
        base.mkdir(mode=0o700)
        enroll(binary, base)
        shutil.copy2(base / "enroll.json", args.output / "enroll.json")
        modes = ("single", "batch") if args.mode == "both" else (args.mode,)
        for mode in modes:
            root = Path(tmp) / mode
            root.mkdir(mode=0o700)
            prepare_copy(base, root)
            run(binary, root, mode)
            shutil.copy2(root / "evidence.json", args.output / (mode + ".json"))


if __name__ == "__main__":
    main()

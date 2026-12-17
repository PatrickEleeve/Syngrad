"""Rehearse committee independence on a fresh, private spec-58 development node.

The only keys are isolated development accounts. Require a signed rejection
at 21 matching verifiers, then a successful 7 + 14 replay with a distinct
challenger at 22. No inference of physical, organizational or WAN independence.
"""

from __future__ import annotations

import argparse
import json
import os
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from flchain_fl.audit_committee import challenge_key
from flchain_fl.chain_client import _module_dispatch_error_details

from scripts import signed_capacity as sc
from scripts.rehearse_upgrade import finalized, key, node, require, storage
from scripts.replay_smoke import identities

WORKERS = 20
EXTRA = tuple(f"ChallengeVerifier//{i}" for i in range(15))


def accounts(names):
    return {key(n).ss58_address for n in names}


def register_more(base, wave, names, fp):
    for name in names:
        # Ordinary test account funding. These identities start with zero balance.
        call = wave.chain.compose_call(
            call_module="Balances",
            call_function="transfer_keep_alive",
            call_params={"dest": key(name).ss58_address, "value": 10**12},
        )
        wave.send(call, keypair=base._signer)
    wave.flush("fund-verifiers")
    for name in names:
        member = sc.actor(base, name, wave)
        bond = wave.chain.compose_call(
            call_module="TaskRegistry", call_function="bond_verifier", call_params={}
        )
        wave.send(bond, keypair=member._signer)
        member.set_verifier_runtime_fingerprints([fp])
    return wave.flush("additional-verifiers")


def verifier_reserve(chain, head, account):
    reserves = storage(chain, head, "Balances", "Reserves", account)
    [amount] = [r["amount"] for r in reserves if r["id"] == "0x" + b"flverify".hex()]
    return amount


def check_pool(chain, head, names, fp):
    members = storage(chain, head, "TaskRegistry", "VerifierList")
    bucket = storage(
        chain, head, "TaskRegistry", "VerifiersByFingerprint", "0x" + fp.hex()
    )
    require(
        members == bucket
        and set(members) == accounts(names)
        and len(members) == len(names),
        "incomplete fingerprint pool",
    )
    bonds = {
        m: storage(chain, head, "TaskRegistry", "VerifierBonds", m) for m in members
    }
    require(
        all(type(b) is int and b == 1000 for b in bonds.values()), "missing full bond"
    )
    return bonds


def reject_short_pool(wave, call, signer):
    """Check the exact signed bytes and the dispatch error on the finalized fork."""
    require(not wave.pending, "unflushed work")
    chain = wave.chain
    tx = wave.send(call, keypair=signer)
    for height in range(wave.start + 1, wave.start + 129):
        finalized(chain, height)
        head = chain.get_block_hash(height)
        block = chain.rpc_request("chain_getBlock", [head])
        found = [(i, size) for i, h, size in sc.raw_transactions(block) if h == tx]
        if not found:
            continue
        [(index, size)] = found
        [event] = [
            e.value
            for e in chain.get_events(head)
            if e.value.get("extrinsic_idx") == index
            and e.value["module_id"] == "System"
            and e.value["event_id"] in ("ExtrinsicSuccess", "ExtrinsicFailed")
        ]
        require(event["event_id"] == "ExtrinsicFailed", "short committee accepted")
        detail = _module_dispatch_error_details(
            chain, event["attributes"]["dispatch_error"]
        )
        require(
            detail and detail[0] == 6 and detail[2] == "ChallengeCommitteeUnavailable",
            "unexpected challenge rejection",
        )
        wave.pending.pop(tx)
        wave.blocks[height] = sc.block_evidence(chain, head)
        return {
            "block": height,
            "head": head,
            "tx": tx,
            "index": index,
            "size": size,
            "signer": signer.ss58_address,
            "error": detail[2],
        }
    raise TimeoutError("missing finalized challenge rejection")


def vote_phase(wave, head, members, scopes, expected):
    chain = wave.chain

    def field(name, k):
        return storage(chain, head, "FlPow", name, k)

    require(len(members) == len(expected), "duplicate voter")
    commits, reveals = [], []
    for k in scopes.values():
        group = field("AuditCommittees", k)
        require(
            len(group) == len(expected) and set(group) == expected,
            "unexpected committee",
        )
        commits.append(field("AuditVoteCommitDeadlines", k))
        reveals.append(field("AuditVoteDeadlines", k))
    head = sc.vote(wave, members, scopes, "committed")
    sc.wait_until(chain, max(commits))
    head = sc.vote(wave, members, scopes, "revealed")
    for k in scopes.values():
        votes = field("AuditVoteReveals", k)
        require(
            len(votes) == len(expected)
            and {who for who, yes, _ in votes if yes is True} == expected,
            "missing positive finalized reveal",
        )
    steps = sum(sum(v._auditor.steps.values()) for v in members)
    require(steps == 5 * len(scopes) * len(members), "partial replay")
    sc.emit("replay-verified", votes=len(members) * len(scopes), steps=steps)
    sc.wait_until(chain, max(reveals) + 1)
    return steps


def second_voters(root, base, wave, names):
    from scripts.verifier_loop import build_audit_voter

    members = []
    for i, name in enumerate(names):
        os.environ["FLCHAIN_AUDIT_VOTE_STATE"] = str(root / f"second-{i}.json")
        voter = build_audit_voter(sc.actor(base, name, wave))
        require(voter and voter._auditor and voter._evaluator, "missing second voter")
        voter._auditor = sc.CheckedReplay(voter._auditor)
        members.append(voter)
    if wave.pending:
        wave.flush("challenge-declarations")
    return members


def check_separation(first, second, challenger, worker):
    require(
        len(first) == 7
        and len(second) == 14
        and len(identities([*first, *second, challenger, worker])) == 23,
        "committees and interested parties must be disjoint",
    )


def adjudicate(root, base, wave, scope, k, selected_keys, keys, ledger, deadlines):
    chain = wave.chain
    fp = sc.fingerprint(sc.MODEL)
    challenger = key(EXTRA[0])
    who = challenger.ss58_address
    ck = "0x" + challenge_key(bytes.fromhex(k[2:])).hex()
    head = register_more(base, wave, EXTRA[:-1], fp)
    check_pool(chain, head, sc.VOTERS + EXTRA[:-1], fp)
    task, worker, epoch, shard = scope
    call = chain.compose_call(
        call_module="FlPow",
        call_function="challenge_audit_verdict",
        call_params={
            "task_id": task,
            "worker": worker,
            "epoch": epoch,
            "shard_index": shard,
        },
    )

    def field(name, lookup=k):
        return storage(chain, head, "FlPow", name, lookup)

    def retained():
        return {
            name: field(name)
            for name in (
                "SettledAuditVotes",
                "SettledAuditScores",
                "SettledAuditCommittees",
                "AuditLiableVerifiers",
                "AuditPolicySnapshots",
                "AuditRevealDigests",
                "AuditBeacons",
                "CommitmentCollaterals",
            )
        }

    snapshot = retained()
    require(all(v is not None for v in snapshot.values()), "missing base evidence")
    rejected = reject_short_pool(wave, call, challenger)
    head = rejected["head"]
    require(
        retained() == snapshot
        and field("AuditChallengeAttempts") == 0
        and field("AuditChallenges") is None
        and field("AuditCommittees", ck) is None
        and field("OpenAuditChallenges", task) == []
        and field("AuditResults", task) == [],
        "failed challenge changed state",
    )
    sc.emit("insufficient-pool-verified", **rejected)
    head = register_more(base, wave, EXTRA[-1:], fp)
    names = sc.VOTERS + EXTRA
    bonds = check_pool(chain, head, names, fp)
    wave.send(call, keypair=challenger)
    head = wave.flush("open-challenge")
    opened = chain.get_block_number(head)
    first = field("SettledAuditCommittees")
    second = field("AuditCommittees", ck)
    check_separation(first, second, who, worker)
    require(
        set(first) == accounts(sc.VOTERS)
        and set(second) == accounts(EXTRA[1:])
        and opened < deadlines[k]
        and field("AuditChallengeAttempts") == 1
        and tuple(field("AuditChallenges")) == (who, True)
        and len(field("OpenAuditChallenges", task)) == 1
        and field("AuditResults", task) == []
        and set(field("AuditLiableVerifiers")) == set(bonds)
        and len(field("AuditLiableVerifiers")) == len(bonds)
        and field("AuditRevealDigests") == snapshot["AuditRevealDigests"],
        "challenge lost replay evidence or liability",
    )
    sc.verify_reserves(chain, head, keys, selected_keys, ledger)
    members = second_voters(root, base, wave, EXTRA[1:])
    steps = vote_phase(wave, head, members, {scope: ck}, set(second))
    operator = sc.actor(base, "Bob", wave)
    operator.close_audit_challenge(*scope)
    head = wave.flush("adjudicate")
    height = chain.get_block_number(head)
    [event] = [
        e.value["attributes"]
        for e in chain.get_events(head)
        if e.value["module_id"] == "FlPow"
        and e.value["event_id"] == "AuditChallengeResolved"
    ]
    require(
        event["upheld"] is True
        and event["worker"] == worker
        and event["challenger"] == who,
        "unexpected challenge result",
    )
    after = {v: storage(chain, head, "TaskRegistry", "VerifierBonds", v) for v in bonds}
    require(after == {**bonds, who: 900}, "unexpected verifier bond change")
    order = storage(chain, head, "TaskRegistry", "VerifierList")
    bucket = storage(
        chain, head, "TaskRegistry", "VerifiersByFingerprint", "0x" + fp.hex()
    )
    require(
        len(order) == 22
        and bucket == [v for v in order if v != who]
        and len(bucket) == 21
        and verifier_reserve(chain, head, who) == 900,
        "slashed challenger remained eligible or reserve drifted",
    )
    require(
        len(field("AuditResults", task)) == 1
        and field("OpenAuditChallenges", task) == []
        and field("AuditChallenges") is None
        and field("AuditChallengeAttempts") == 0
        and all(
            field(name, ck) is None
            for name in (
                "AuditCommittees",
                "AuditVoteCommitDeadlines",
                "AuditVoteDeadlines",
            )
        )
        and field("AuditVoteReveals", ck) == [],
        "incomplete challenge cleanup",
    )
    sc.emit("independent-verdict", block=height, head=head, second_steps=steps)
    return head, {
        "worker": worker,
        "challenger": who,
        "first": first,
        "second": second,
        "key": k,
        "challenge_key": ck,
        "rejected": rejected,
        "opened": opened,
        "resolved_at": height,
        "upheld": True,
        "before": bonds,
        "after": after,
        "eligible_after_slash": bucket,
        "steps": steps,
    }


def verify_terminal(chain, head, keys, scopes, ledger, deadlines, challenge):
    def get(name, k):
        return storage(chain, head, "FlPow", name, k)

    rows = get("AuditResults", 0)
    by_key = {
        (r["task_id"], r["worker"], r["epoch"], r["shard_index"]): r for r in rows
    }
    require(
        len(rows) == len(scopes)
        and by_key.keys() == scopes.keys()
        and get("PendingAudits", 0) == []
        and get("OpenAuditChallenges", 0) == [],
        "missing, repeated or open audit",
    )
    for scope, k in scopes.items():
        result = by_key[scope]
        height = result["resolved_at"]
        require(
            result["passed"] is True and height == ledger.entries[k]["released"],
            "collateral did not follow final result",
        )
        if k == challenge["key"]:
            require(height == challenge["resolved_at"], "adjudication mismatch")
        else:
            require(height >= deadlines[k], "unchallenged result finalized early")
        require(
            get("AuditLiableVerifiers", k) == []
            and all(
                get(field, k) is None
                for field in (
                    "SettledAuditVotes",
                    "SettledAuditCommittees",
                    "SettledAuditScores",
                    "AuditRevealDigests",
                    "AuditPolicySnapshots",
                    "AuditBeacons",
                    "CommitmentCollaterals",
                    "AuditCommittees",
                )
            ),
            "residual evidence or liabilities",
        )
    for account in accounts(sc.VOTERS + EXTRA):
        value = get("OpenVerifierLiabilities", account)
        require(type(value) is int and value == 0, "verifier liability still live")
    sc.verify_reserves(chain, head, keys, set(), ledger)
    return {
        k: {"deadline": deadlines[k], "resolved_at": by_key[scope]["resolved_at"]}
        for scope, k in scopes.items()
    }


def exercise(binary, root):
    sc.environment(root)
    with node(binary, root / "dev.json", root / "db", root / "challenge.log") as (
        _,
        url,
    ):
        base = sc.SubstrateRPCClient(url, signer_uri="//Bob", auto_seal=False)
        try:
            base.wait_until_ready()
            return challenge_case(binary, root, base)
        finally:
            base._substrate.close()


def challenge_case(binary, root, base):
    chain = base._substrate
    head = finalized(chain)
    source = sc.provenance(binary, base)
    source["challenge_script_sha256"] = sha256(Path(__file__).read_bytes()).hexdigest()
    wave = sc.Wave(chain)
    members = sc.voters(base, wave, root)
    check_pool(chain, head, sc.VOTERS, sc.fingerprint(sc.MODEL))
    roster = sc.assigned(chain, head, 0, sc.workers(WORKERS))
    pool = [
        (*sc.build_worker(base, wave, root, name, 0, shard), shard)
        for name, shard in roster.items()
    ]
    wave.flush("restart")
    page = [sc.prepare(w, local, shard) for w, local, shard in pool]
    keys = sc.scopes(base, page)
    require(len(keys) == WORKERS, "missing worker")
    ledger = sc.Collateral(keys)
    head = sc.relay(wave, [page], WORKERS)
    sc.reconcile(chain, head, page)
    head, pending = sc.wait_selection(wave, [0], ledger)
    requested = {
        (p["task_id"], p["worker"], p["epoch"], p["shard_index"]) for p in pending
    }
    selected = [x for x in page if (x.task, x.account, 2, x.shard) in requested]
    require(
        selected and len(selected) == len(pending), "zero or unrecognized audit draw"
    )
    scopes = sc.scopes(base, selected)
    selected_keys = set(scopes.values())
    ledger.verify_selection(selected_keys)
    sc.verify_reserves(chain, head, keys, selected_keys, ledger)
    sc.check_liabilities(chain, head, len(selected))
    head = sc.publish(wave, selected)
    first = accounts(sc.VOTERS)
    steps = vote_phase(wave, head, members, scopes, first)
    operator = sc.actor(base, "Bob", wave)
    for scope in scopes:
        operator.close_audit_vote(*scope)
    head = wave.flush("close")
    deadlines = {}
    for k in selected_keys:
        passed, votes, end = storage(chain, head, "FlPow", "SettledAuditVotes", k)
        require(
            passed is True
            and len(votes) == 7
            and {who for who, yes in votes if yes is True} == first,
            "missing provisional result",
        )
        deadlines[k] = end
    require(
        storage(chain, head, "FlPow", "AuditResults", 0) == [],
        "premature final verdict",
    )
    scope, k = min(scopes.items(), key=lambda item: item[1])
    head, challenge = adjudicate(
        root, base, wave, scope, k, selected_keys, keys, ledger, deadlines
    )

    def consume_release(h):
        height = chain.get_block_number(h)
        ledger.consume(height, (e.value for e in chain.get_events(h)))
        wave.blocks[height]["held"] = ledger.current

    consume_release(head)
    remaining = selected_keys - {k}
    ledger.verify_selection(remaining)
    sc.verify_reserves(chain, head, keys, remaining, ledger)
    if remaining:
        sc.wait_until(chain, max(deadlines[v] for v in remaining))
        for other, v in scopes.items():
            if v in remaining:
                operator.prune_settled_audit_votes(*other)
        head = wave.flush("finalize")
        for height in sorted(
            {row["block"] for row in wave.rows if row["stage"] == "finalize"}
        ):
            consume_release(wave.blocks[height]["head"])
    verdicts = verify_terminal(chain, head, keys, scopes, ledger, deadlines, challenge)
    rebond = chain.compose_call(
        call_module="TaskRegistry", call_function="bond_verifier", call_params={}
    )
    wave.send(rebond, keypair=key(EXTRA[0]))
    head = wave.flush("restore-bond")
    require(
        check_pool(chain, head, sc.VOTERS + EXTRA, sc.fingerprint(sc.MODEL))
        == challenge["before"]
        and verifier_reserve(chain, head, challenge["challenger"]) == 1000,
        "top up did not restore verifier pool",
    )
    challenge["eligible_after_topup"] = storage(
        chain, head, "TaskRegistry", "VerifierList"
    )
    sc.check_gates(base, head)
    report = {
        "workers": WORKERS,
        "environment": source,
        "head": head,
        "selected": len(scopes),
        "base_steps": steps,
        "challenge": challenge,
        "verdicts": verdicts,
        "collateral": ledger.finish(selected_keys, wave.blocks),
        "transactions": wave.rows,
        "blocks": wave.blocks,
    }
    (root / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
    sc.emit("complete", head=head, base_steps=steps, second_steps=challenge["steps"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    binary = args.node.resolve(strict=True)
    require(
        binary.is_file() and os.access(binary, os.X_OK),
        "expected executable release node",
    )
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    with TemporaryDirectory(prefix="syngrad-committee-challenge-") as tmp:
        root = Path(tmp)
        sc.enroll(binary, root, WORKERS)
        exercise(binary, root)
        for name in ("enroll.json", "evidence.json"):
            raw = (root / name).read_bytes()
            (args.output / name).write_bytes(raw)
            sc.emit("report", name=name, sha256=sha256(raw).hexdigest())


if __name__ == "__main__":
    main()

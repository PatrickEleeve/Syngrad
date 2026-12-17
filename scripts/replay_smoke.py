"""Real, signed committee rehearsal on a disposable loopback dev chain.

All verifier processes run the normal DP evaluator and PoTT reexecutor. The
fixture varies local samples only. No injected verdict, committee or MAD flag.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from flchain_fl._substrate import Keypair
from flchain_fl.chain_client import SubstrateRPCClient, _account_identity_bytes
from scripts.strict_pott_smoke import check_gates

MODEL = "smoke-replay-demo-v2"
RPC = "ws://127.0.0.1:9944"
MEMBERS = tuple(f"//SmokeReplay//{i}" for i in range(1, 8))


def replay_case() -> str:
    case = os.getenv("SMOKE_REPLAY_CASE", "honest")
    if case not in {"honest", "four", "invalid", "offline", "unavailable"}:
        raise RuntimeError("unknown committee replay case")
    return case


def require_dev() -> None:
    if (
        os.getenv("FLCHAIN_DEPLOYMENT_MODE") != "local"
        or os.getenv("FLCHAIN_STRICT_DEV_GENESIS") != "1"
        or os.getenv("CHAIN_RPC_URL") != RPC
        or os.getenv("SMOKE_STRICT_POTT") != "1"
        or os.getenv("SMOKE_STRICT_DATA") != "replay"
        or os.getenv("TASK_ID", "0") != "0"
    ):
        raise RuntimeError(
            "replay rehearsal requires fresh strict local development genesis"
        )


def verifier_accounts() -> set[str]:
    return {Keypair.create_from_uri(uri).ss58_address for uri in MEMBERS}


def identities(accounts) -> set[bytes]:
    keys = {_account_identity_bytes(a) for a in accounts}
    if any(len(k) != 32 for k in keys):
        raise RuntimeError("invalid verifier or worker account")
    return keys


def fund_dev_committee(spec: dict) -> None:
    require_dev()
    if spec.get("chainType") != "Development":
        raise RuntimeError("only disposable development nodes may fund replay accounts")
    balances = spec["genesis"]["runtimeGenesis"]["patch"]["balances"]["balances"]
    for who in sorted(verifier_accounts()):
        balances.append([who, 10**15])


def replay_trainer(*, batch_size: int, max_grad_norm: float):
    """Four sites share a signal, one has another legitimate local signal."""
    from flchain_fl.data_loader import TorchDataLoader
    from flchain_fl.model_zoo import build_trainer

    trainer = build_trainer(
        "demo-v2", batch_size=batch_size, max_grad_norm=max_grad_norm
    )
    original = trainer.data_loader.records
    site = 1 if os.getenv("WORKER_ID") == "smoke-worker-5" else 0
    if site == 1 and replay_case() == "invalid":
        # Disposable negative control. A broken optimizer alternates a
        # large bias error after each step. The real recorder commits the
        # actual trajectory. No signature or evidence is synthesized.
        require_dev()
        import torch

        bias = trainer.model.linear.bias
        direction = 1

        def faulty_step(*_):
            nonlocal direction
            with torch.no_grad():
                bias[0].add_(direction * 16.0)
            direction = -direction

        trainer.optimizer.register_step_post_hook(faulty_step)
    sample = original[site]
    trainer.data_loader = TorchDataLoader(
        [
            {
                "input": sample["input"].clone(),
                "target": sample["target"] + i / 1024.0,
            }
            for i in range(len(original))
        ],
        batch_size=batch_size,
        shuffle=True,
    )
    return trainer


def register_fixture() -> str:
    from flchain_fl.model_registry import register_trainer, registered_trainers

    require_dev()
    if MODEL not in registered_trainers():
        register_trainer(MODEL, replay_trainer)
    return MODEL


def emit(**event) -> None:
    print(json.dumps(event, sort_keys=True), flush=True)


class TracedAuditor:
    """Observe only counts and public identities. Never persist exposed data."""

    def __init__(self, inner):
        self.inner = inner

    def audit(self, **context):
        result = self.inner.audit(**context)
        emit(
            event="transcript_replay",
            worker=context["worker"],
            epoch=context["epoch"],
            task_id=context["task_id"],
            shard=context["shard_index"],
            selected=len(context["steps"] or ()),
            checked=result.steps_checked,
            replayed=result.steps_reexecuted,
            verdict=result.verdict.value,
            findings=[f.kind for f in result.findings],
        )
        return result


def run_voter(index: int) -> None:
    from scripts.verifier_loop import build_audit_voter

    os.environ["VERIFIER_EVAL_MODEL"] = register_fixture()
    if replay_case() == "unavailable":
        # Leave publication and on-chain digest submission intact. The
        # readers have only an isolated empty replica throughout this run.
        directory = Path(os.environ["FLCHAIN_DP_AUDIT_REVEAL_DIR"])
        replica = directory.with_name(f"empty-replica-{index}")
        replica.mkdir(mode=0o700, exist_ok=False)
        os.environ["FLCHAIN_DP_AUDIT_REVEAL_DIR"] = str(replica)
    chain = SubstrateRPCClient(RPC, signer_uri=MEMBERS[index - 1], auto_seal=False)
    chain.wait_until_ready()
    check_gates(chain, chain._get_finalized_head_hash())
    if not chain.is_pooled_verifier():
        call = chain._substrate.compose_call(
            call_module="TaskRegistry", call_function="bond_verifier", call_params={}
        )
        chain._submit_call(call, keypair=chain._signer)
    voter = build_audit_voter(chain)
    if voter is None or voter._auditor is None or voter._evaluator is None:
        raise RuntimeError("rehearsal requires both PoTT and DP verification")
    voter._auditor = TracedAuditor(voter._auditor)
    emit(event="voter_ready", voter=chain.account_id)
    if replay_case() == "offline" and index > 4:
        # These accounts remain eligible after their processes go offline.
        emit(event="voter_offline", voter=chain.account_id)
        return
    while True:
        for event in voter.run_once(0):
            emit(**event)
        time.sleep(4)


def wait_for_pool() -> None:
    from scripts.strict_pott_smoke import fingerprint

    require_dev()
    chain = SubstrateRPCClient(RPC, signer_uri="//Alice", auto_seal=False)
    expected = verifier_accounts()
    digest = fingerprint("demo-v2")
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        head = chain._get_finalized_head_hash()
        check_gates(chain, head)
        pool = chain._query_value("TaskRegistry", "VerifierList", [], block_hash=head)
        if len(pool) == 7 and identities(pool) == identities(expected):
            if all(
                chain._query_value(
                    "TaskRegistry",
                    "VerifierRuntimeFingerprints",
                    [who],
                    block_hash=head,
                )
                == ["0x" + digest.hex()]
                for who in pool
            ):
                emit(
                    event="replay_pool_ready",
                    size=7,
                    fingerprint=digest.hex(),
                    head=head,
                )
                return
        time.sleep(3)
    raise RuntimeError("seven bonded verifiers did not finalize their declarations")


def verify_abstentions(log_dir: Path, audit_keys: set[str]) -> None:
    expected = {key.removeprefix("0x") for key in audit_keys}
    for i in range(1, 8):
        seen = set()
        for line in (log_dir / f"replay-voter-{i}.log").read_text().splitlines():
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event.get("audit_key") not in expected:
                continue
            if event["event"] in {"audit_vote_committed", "audit_vote_revealed"}:
                raise RuntimeError("voted without access to evidence")
            if (
                event["event"] == "audit_vote_abstained"
                and event["reason"] == "audit_inconclusive"
            ):
                seen.add(event["audit_key"])
        if seen != expected:
            raise RuntimeError(f"missing explicit abstention by voter {i}")


def require_complete_replay(
    log_dir: Path,
    workers: set[str],
    voters: set[str],
    invalid: str | None = None,
) -> int:
    from flchain_fl.transcript_audit import FINDING_STEP_MISMATCH

    observed_voters: set[str] = set()
    total = 0
    for i in range(1, 8):
        actor = None
        verified = set()
        incorrect = set()
        for line in (log_dir / f"replay-voter-{i}.log").read_text().splitlines():
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event.get("event") == "voter_ready":
                actor = event["voter"]
            if event.get("event") != "transcript_replay" or event["epoch"] != 2:
                continue
            if (event["task_id"], event["shard"]) != (0, 0):
                continue
            if event["verdict"] == "pass":
                if (event["selected"], event["checked"], event["replayed"]) != (
                    5,
                    5,
                    5,
                ):
                    raise RuntimeError("PASS without complete PoTT replay")
                verified.add(event["worker"])
            elif (
                event["verdict"] == "fail"
                and FINDING_STEP_MISMATCH in event["findings"]
            ):
                if event["replayed"] < 1:
                    raise RuntimeError("fault diagnosis without any reexecution")
                incorrect.add(event["worker"])
        if (
            actor is None
            or not identities([actor]) <= identities(voters)
            or identities([actor]) & identities(observed_voters)
            or identities(verified) != identities(workers - {invalid})
            or identities(incorrect) != (identities([invalid]) if invalid else set())
        ):
            raise RuntimeError(f"incomplete or duplicate replay log for voter {i}")
        observed_voters.add(actor)
        total += 5 * len(verified)
    return total


class ReplayEvidence:
    """Require a real MAD gate, signed ballots, expiry and finalized results."""

    def __init__(self, chain):
        from flchain_fl.audit_committee import audit_key

        self.chain = chain
        self.head = chain._get_finalized_head_hash()
        self.seats = verifier_accounts()
        self.keys = {
            row["worker_id"]: "0x"
            + audit_key(0, bytes(chain.account_pubkey(row["worker_id"])), 2, 0).hex()
            for row in self.query("TaskRegistry", "TaskAssignments", [0])
        }
        if len(self.keys) != 5 or identities(self.seats) & identities(self.keys):
            raise RuntimeError("expected five workers and seven separate voters")
        self.case = replay_case()
        self.inconclusive = self.case in {"unavailable", "offline"}
        self.invalid = None
        if self.case in {"four", "invalid"}:
            site = bytes(Keypair.create_from_uri("//One").public_key)
            fifth = next(w for w in self.keys if _account_identity_bytes(w) == site)
            if self.case == "four":
                del self.keys[fifth]
            else:
                self.invalid = fifth
        self.pending_at = None
        self.expires = None
        self.witnessed = set()
        self.deadlines: dict[str, int] = {}
        self.resolved: set[str] = set()
        self.last_head = None

    def query(self, pallet, storage, params=None):
        return self.chain._query_value(pallet, storage, params, block_hash=self.head)

    def verify_trigger(self, height: int) -> None:
        # Polling can skip a head. Search only the finalized opening window.
        for number in range(height, max(0, height - 40), -1):
            block_hash = self.chain._substrate.get_block_hash(number)
            if not block_hash:
                raise RuntimeError("missing finalized block for MAD telemetry")
            for event in self.chain._substrate.get_events(block_hash):
                value = event.value
                if (value.get("module_id"), value.get("event_id")) != (
                    "Aggregation",
                    "RoundOutliersScored",
                ):
                    continue
                attrs = value["attributes"]
                if isinstance(attrs, (list, tuple)):
                    attrs = dict(
                        zip(
                            (
                                "task_id",
                                "shard_index",
                                "round_id",
                                "attempt",
                                "applicable",
                                "excluded",
                                "cohort",
                            ),
                            attrs,
                            strict=True,
                        )
                    )
                if (attrs["task_id"], attrs["shard_index"], attrs["round_id"]) != (
                    0,
                    0,
                    2,
                ):
                    continue
                if self.case == "four":
                    if (
                        attrs["cohort"] != 4
                        or attrs["applicable"] is not False
                        or attrs["excluded"]
                    ):
                        raise RuntimeError(
                            "MAD must remain unscored for four actual openings"
                        )
                elif (
                    attrs["cohort"] != 5
                    or attrs["applicable"] is not True
                    or not 1 <= attrs["excluded"] <= 5
                ):
                    raise RuntimeError("expected an applicable five-worker MAD flag")
                emit(
                    event="mad_scored",
                    applicable=attrs["applicable"],
                    count=attrs["excluded"],
                    block=number,
                    head=block_hash,
                )
                return
        raise RuntimeError("missing finalized MAD event")

    def observe(self) -> None:
        self.head = self.chain._get_finalized_head_hash()
        if self.head == self.last_head:
            return
        self.last_head = self.head
        block = self.query("System", "Number")
        pending = self.chain.get_round_audit_pending(
            0, shard_index=0, block_hash=self.head
        )
        if pending and self.pending_at is None:
            opened = self.query("Aggregation", "RoundParticipants", [0, 0])
            if len(opened) != len(self.keys) or set(opened) != set(self.keys):
                raise RuntimeError("the cohort must retain every worker who opened")
            self.expires = self.query("Aggregation", "Rounds", [0, 0])["phase_deadline"]
            self.verify_trigger(block)
            self.pending_at = block
            emit(event="cohort_replay_required", block=block, head=self.head)
        if self.pending_at is None:
            if self.query("Aggregation", "CanonicalCheckpoint", [0, 0]) is not None:
                raise RuntimeError("test did not trigger cohort re-audit")
            return
        if self.inconclusive:
            self.observe_inconclusive(block, pending)
            return
        for worker, key in self.keys.items():
            if worker in self.deadlines:
                continue
            provisional = self.query("FlPow", "SettledAuditVotes", [key])
            if provisional is None:
                continue
            verdict, votes, deadline = provisional
            members = self.query("FlPow", "SettledAuditCommittees", [key])
            digest = self.query("FlPow", "AuditRevealDigests", [key])
            expected = worker != self.invalid
            if (
                verdict is not expected
                or not digest
                or len(members) != 7
                or identities(members) != identities(self.seats)
                or len(votes) != 7
                or identities(v for v, passed in votes if passed is expected)
                != identities(self.seats)
                or not pending
                or block >= deadline
            ):
                raise RuntimeError("unsubstantiated or early provisional audit verdict")
            self.deadlines[worker] = deadline
            emit(
                event="provisional",
                worker=worker,
                voters=7,
                deadline=deadline,
                passed=expected,
                block=block,
            )
        for result in self.query("FlPow", "AuditResults", [0]):
            if (result["task_id"], result["epoch"], result["shard_index"]) != (0, 2, 0):
                continue
            worker = result["worker"]
            if (
                result["passed"] is not (worker != self.invalid)
                or result["resolved_at"] < self.deadlines[worker]
            ):
                raise RuntimeError("incorrect or premature final verdict")
            self.resolved.add(worker)
        if self.resolved != set(self.keys) and self.invalid not in self.resolved:
            if (
                not pending
                or self.query("Aggregation", "CanonicalCheckpoint", [0, 0]) is not None
            ):
                raise RuntimeError(
                    "checkpoint or barrier release without every final verdict"
                )
        if (
            self.case == "four"
            and self.query("Aggregation", "RoundExcluded", [0, 0]) is not None
        ):
            raise RuntimeError("successful replay incorrectly marked MAD as clean")

    def observe_inconclusive(self, block: int, pending: bool) -> None:
        if self.query("Aggregation", "CanonicalCheckpoint", [0, 0]) is not None:
            raise RuntimeError("unverified aggregate became canonical")
        if any(row["epoch"] == 2 for row in self.query("FlPow", "AuditResults", [0])):
            raise RuntimeError("inconclusive audit created a worker verdict")
        if block <= self.expires and not pending:
            raise RuntimeError("lost the barrier before the evidence deadline")
        for worker, key in self.keys.items():
            if worker in self.witnessed:
                continue
            members = self.query("FlPow", "AuditCommittees", [key])
            if not members or not self.query("FlPow", "AuditRevealDigests", [key]):
                continue
            if len(members) != 7 or identities(members) != identities(self.seats):
                raise RuntimeError("invalid committee")
            if self.case == "offline":
                reveals = self.query("FlPow", "AuditVoteReveals", [key])
                expected = [
                    Keypair.create_from_uri(uri).ss58_address for uri in MEMBERS[:4]
                ]
                if identities(w for w, ok, _ in reveals if ok is True) != identities(
                    expected
                ):
                    continue
            self.witnessed.add(worker)

    def aborted(self) -> bool:
        if self.pending_at is None or not (self.inconclusive or self.invalid):
            return False
        if self.query("Aggregation", "CanonicalCheckpoint", [0, 0]) is not None:
            raise RuntimeError("aborted cohort produced a checkpoint")
        outcome = self.query("Aggregation", "RoundOutcomes", [0, 0, 2])
        if outcome is None:
            return False
        check_gates(self.chain, self.head)
        block = self.query("System", "Number")
        if (
            outcome["phase"] != "Closed"
            or outcome["proposal"] is not None
            or self.query("Aggregation", "AbortedAuditEpochs", [0, 2]) is not True
            or self.query("Aggregation", "RoundLossReports", [0, 0, 2])
        ):
            raise RuntimeError("missing terminal abort evidence")
        if self.inconclusive:
            if (
                self.witnessed != set(self.keys)
                or outcome["ended_at"] <= self.expires
                or self.query("FlPow", "InconclusiveAudits") != len(self.keys)
            ):
                raise RuntimeError("expected five anchored but inconclusive audits")
            if self.case == "unavailable":
                verify_abstentions(
                    Path(os.environ["SMOKE_REPLAY_LOG_DIR"]), set(self.keys.values())
                )
        else:
            if self.resolved != set(self.keys):
                return False
            require_complete_replay(
                Path(os.environ["SMOKE_REPLAY_LOG_DIR"]),
                set(self.keys),
                self.seats,
                self.invalid,
            )
        # Compare named reserves, never free balances (which include fees).
        for worker in self.keys:
            reserves = self.query("Balances", "Reserves", [worker])
            bond = next(
                (r["amount"] for r in reserves if r["id"] == "0x666c776f726b6572"), 0
            )
            if self.query("FlPow", "MissedAuditReveals", [worker]) != 0:
                raise RuntimeError("anchored digest counted as worker silence")
            if worker != self.invalid and bond != 15000:
                raise RuntimeError("infrastructure failure penalized an honest worker")
        if self.query("TaskRegistry", "AggregatorBonds", [outcome["leader"]]) != 5000:
            raise RuntimeError("review failure penalized the leader")
        emit(event="cohort_abort_verified", case=self.case, block=block, head=self.head)
        return True

    def complete(self) -> bool:
        self.observe()
        checkpoint = self.query("Aggregation", "CanonicalCheckpoint", [0, 0])
        if self.invalid or self.inconclusive:
            raise RuntimeError("negative replay reached the positive completion path")
        if not checkpoint or self.query("TaskRegistry", "Tasks", [0])["epoch"] < 3:
            return False
        if (
            self.pending_at is None
            or self.resolved != set(self.keys)
            or checkpoint[0] != 2
            or self.chain.get_round_audit_pending(0, block_hash=self.head)
            or not self.query("Aggregation", "RoundLossReports", [0, 0, 2])
        ):
            raise RuntimeError("missing finalized round-two replay or loss evidence")
        replayed = require_complete_replay(
            Path(os.environ["SMOKE_REPLAY_LOG_DIR"]), set(self.keys), self.seats
        )
        emit(
            event="cohort_replay_complete",
            started=self.pending_at,
            block=self.query("System", "Number"),
            head=self.head,
            workers=len(self.resolved),
            voters=len(self.seats),
            steps=replayed,
        )
        return True


def drop_after_setup(prepare):
    """Exit one local fixture after all five holders finish the share barrier."""

    def run(client, **scope):
        require_dev()
        if (
            replay_case() != "four"
            or os.getenv("CHAIN_SIGNER_URI") != "//One"
            or scope.get("worker_id") != "smoke-worker-5"
            or (scope.get("task_id"), scope.get("epoch"), scope.get("shard_index"))
            != (0, 2, 0)
        ):
            raise RuntimeError("unexpected dropout scope")
        state = prepare(client, **scope)
        if (
            state["barrier_ready"] is not True
            or len(state["participants"]) != 5
            or len(state["received"]) != 8
        ):
            raise RuntimeError("incomplete five-worker threshold setup")
        emit(event="offline_after_share_barrier", epoch=2, holders=5, received=8)
        raise SystemExit(0)

    return run


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["voter", "worker", "pool"])
    parser.add_argument("--index", choices=range(1, 8), type=int)
    args = parser.parse_args()
    require_dev()
    if args.role == "worker":
        from flchain_fl.worker import main as worker_main

        os.environ["WORKER_MODEL"] = register_fixture()
        if replay_case() == "four" and os.getenv("WORKER_ID") == "smoke-worker-5":
            from unittest.mock import patch

            from flchain_fl.worker import AggregatorClient

            with patch.object(
                AggregatorClient,
                "prepare_threshold_unmask",
                drop_after_setup(AggregatorClient.prepare_threshold_unmask),
            ):
                raise SystemExit(worker_main())
        raise SystemExit(worker_main())
    if args.role == "pool":
        wait_for_pool()
    elif args.index is not None:
        run_voter(args.index)
    else:
        parser.error("voter requires --index")


if __name__ == "__main__":
    main()

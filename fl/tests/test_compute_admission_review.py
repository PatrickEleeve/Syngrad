"""Independent review regressions for logical-unit admission.

These tests run the actual API, durable SQLite control and API journals, including
separate spawned processes. The finalized chain port is an explicit SQLite-backed
fixture, not evidence of real RPC/chain finality or production settlement.
"""

from __future__ import annotations

from dataclasses import asdict
import json
import multiprocessing
from pathlib import Path
import sqlite3

import pytest

from flchain_fl.compute import FinalizedAuthorization, JobSpec, SQLiteControlPlane
from flchain_fl.compute_api import (
    ComputeAPI,
    IdempotencyJournal,
    Principal,
    Quote,
    chain_unit_id,
    namespaced_id,
)
from flchain_fl.compute_chain import Submission
from flchain_fl.compute_protocol import canonical_quote_hash, reservation_id
from test_compute_control import spec
from test_compute_protocol import vector

TENANT = "tenant"
PUBLIC_JOB = "job"
UNIT = "unit"
GENESIS = "0x" + "01" * 32
ROUTE = "/v1/quotes/accept"


def _quote(generation):
    job = namespaced_id(TENANT, "job", PUBLIC_JOB)
    unit = chain_unit_id(TENANT, PUBLIC_JOB, UNIT, generation)
    terms = dict(vector()["quote_example"]["terms"], generation=generation, price=10)
    terms["quote_hash"] = canonical_quote_hash(GENESIS, job, unit, terms)
    return Quote(TENANT, PUBLIC_JOB, UNIT, terms)


class ChainFixture:
    def __init__(self, path, *, entered=None, release=None, unknown=None):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS chain_units(id TEXT PRIMARY KEY, terms TEXT NOT NULL, state TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS broadcasts(id INTEGER PRIMARY KEY, generation INTEGER NOT NULL)"
        )
        self.entered, self.release, self.unknown = entered, release, unknown

    def is_customer(self, ledger):
        return True

    def snapshot(self, job, units=()):
        values = {}
        for unit in units:
            row = self.db.execute(
                "SELECT terms,state FROM chain_units WHERE id=?", (unit,)
            ).fetchone()
            if row:
                values[unit] = {"terms": json.loads(row[0]), "state": row[1]}
        return {
            "finalized": True,
            "block_hash": "0x" + "ab" * 32,
            "ledger": {"available": 100},
            "units": values,
        }

    def reserve(self, job, unit, terms):
        if self.entered:
            self.entered.set()
            if not self.release.wait(15):
                raise RuntimeError("test did not release first broadcast")
        self.db.execute(
            "INSERT INTO broadcasts(generation) VALUES(?)", (terms["generation"],)
        )
        if self.unknown != "before_commit":
            self.install(terms["generation"], "Reserved", terms)
        if self.unknown:
            raise TimeoutError("explicit lost response fixture")
        return Submission("0x" + "cd" * 32)

    def install(self, generation, state, terms=None):
        terms = _quote(generation).terms if terms is None else terms
        unit = chain_unit_id(TENANT, PUBLIC_JOB, UNIT, generation)
        self.db.execute(
            "INSERT OR REPLACE INTO chain_units VALUES(?,?,?)",
            (unit, json.dumps(terms, sort_keys=True), state),
        )

    def broadcasts(self):
        return [
            row[0]
            for row in self.db.execute("SELECT generation FROM broadcasts ORDER BY id")
        ]

    def close(self):
        self.db.close()


def _open(root, *, entered=None, release=None, unknown=None):
    root = Path(root)
    control = SQLiteControlPlane(
        root / "control.sqlite", clock=lambda: 100, authorization_reader=lambda _: None
    )
    journal = IdempotencyJournal(root / "api.sqlite")
    chain = ChainFixture(
        root / "chain.sqlite", entered=entered, release=release, unknown=unknown
    )
    principal = Principal(
        TENANT, "customer", frozenset({"compute:read", "compute:write"})
    )
    api = ComputeAPI(
        control=control,
        authenticate=lambda _: principal,
        settlement_for=lambda _: chain,
        quote_reader=lambda tenant, key: _quote(int(key[1:])),
        journal=journal,
    )
    return api, control, journal, chain


def _close(parts):
    _, control, journal, chain = parts
    chain.close()
    journal.close()
    control.close()


def _accept(api, generation, request=None):
    return api.handle(
        "POST",
        ROUTE,
        {},
        {
            "job_id": PUBLIC_JOB,
            "quote_id": f"q{generation}",
            "client_request_id": request or f"accept-{generation}",
        },
    )


@pytest.fixture
def adopted(tmp_path):
    parts = _open(tmp_path)
    internal = namespaced_id(TENANT, "job", PUBLIC_JOB)
    parts[1].submit_job(spec(job_id=internal), "create-review-fixture")
    yield tmp_path, parts
    _close(parts)


def _process_accept(root, generation, request, result, entered=None, release=None):
    parts = _open(root, entered=entered, release=release)
    try:
        result.put(_accept(parts[0], generation, request))
    except BaseException as exc:
        result.put(("PROCESS_ERROR", type(exc).__name__))
    finally:
        _close(parts)


@pytest.mark.parametrize("prior_state", ["Reserved", "Refunded"])
def test_review_reverse_generation_rejected_even_if_later_generation_is_terminal(
    adopted,
    prior_state,
):
    _, (api, _, journal, chain) = adopted
    first = _accept(api, 2)
    assert first[0] == 202
    chain.install(2, prior_state)
    assert _accept(api, 1, "new-lower-request")[0] == 409
    assert chain.broadcasts() == [2]
    assert [
        record["generation"] for record in journal.contracts(TENANT, PUBLIC_JOB, UNIT)
    ] == [2]
    assert _accept(api, 2) == first
    assert chain.broadcasts() == [2]


@pytest.mark.parametrize("authorized_generation", [1, 3, 7])
def test_review_any_other_control_authorization_blocks_new_binding(
    adopted, authorized_generation
):
    _, (api, control, journal, chain) = adopted
    internal = namespaced_id(TENANT, "job", PUBLIC_JOB)
    stored = JobSpec.from_dict(
        json.loads(
            control.db.execute(
                "SELECT spec FROM jobs WHERE job_id=?", (internal,)
            ).fetchone()[0]
        )
    )
    q = _quote(authorized_generation)
    rid = (
        "0x"
        + reservation_id(
            internal,
            chain_unit_id(TENANT, PUBLIC_JOB, UNIT, authorized_generation),
            authorized_generation,
        ).hex()
    )
    # Even an equal generation is a distinct auth: bind it to a different quote.
    auth = FinalizedAuthorization(
        rid,
        authorized_generation,
        "provider",
        "island",
        "0x" + "99" * 32,
        10,
        200,
        "0x" + "ab" * 32,
        100,
        True,
        internal,
        UNIT,
        stored.spec_hash,
        1000,
        900,
    )
    assert q.terms["quote_hash"] != auth.quote_hash
    control.db.execute(
        "UPDATE units SET auth=? WHERE job_id=? AND unit_id=?",
        (json.dumps(asdict(auth)), internal, UNIT),
    )
    assert _accept(api, 3)[0] == 409
    assert chain.broadcasts() == []
    assert journal.contracts(TENANT, PUBLIC_JOB, UNIT) == []


def test_review_all_registered_history_checked_not_only_latest(adopted):
    _, (api, _, journal, chain) = adopted
    for generation, state in [(1, "Reserved"), (2, "Refunded")]:
        journal.register_contract(_quote(generation), f"q{generation}")
        chain.install(generation, state)
    assert _accept(api, 3)[0] == 409
    assert chain.broadcasts() == []


def test_review_exact_completed_request_replays_without_quote_reader_or_authority_recheck(
    adopted,
):
    _, (api, control, _, chain) = adopted
    first = _accept(api, 2)
    assert first[0] == 202
    control.db.execute(
        "UPDATE units SET auth=?,output=?",
        (
            json.dumps({"generation": 7, "reservation_id": "other"}),
            "sha256:" + "44" * 32,
        ),
    )
    api.quote_reader = lambda *_: (_ for _ in ()).throw(
        RuntimeError("quote registry unavailable")
    )
    assert _accept(api, 2) == first
    changed = {"job_id": PUBLIC_JOB, "quote_id": "q1", "client_request_id": "accept-2"}
    assert api.handle("POST", ROUTE, {}, changed)[0] == 409
    assert chain.broadcasts() == [2]


@pytest.mark.parametrize("unknown", ["before_commit", "after_commit"])
def test_review_unknown_broadcast_survives_reopen_and_never_rebroadcasts(
    adopted, unknown
):
    root, initial = adopted
    api, _, _, chain = initial
    chain.unknown = unknown
    assert _accept(api, 2)[0] == 503
    assert chain.broadcasts() == [2]
    reopened = _open(root)
    try:
        other_api, _, _, other_chain = reopened
        result = _accept(other_api, 2)
        if unknown == "before_commit":
            assert result[0] == 409
            assert _accept(other_api, 3)[0] == 409
            assert other_chain.broadcasts() == [2]
            # Independently observed late inclusion enables exact recovery only.
            other_chain.install(2, "Reserved")
            result = _accept(other_api, 2)
        assert result[0] == 202 and result[1]["submission"]["reconciled"] is True
        assert _accept(other_api, 2) == result
        assert other_chain.broadcasts() == [2]
    finally:
        _close(reopened)


def test_review_two_processes_cannot_claim_distinct_generations_concurrently(adopted):
    root, initial = adopted
    ctx = multiprocessing.get_context("spawn")
    entered, release = ctx.Event(), ctx.Event()
    first_results, second_results = ctx.Queue(), ctx.Queue()
    first = ctx.Process(
        target=_process_accept,
        args=(str(root), 2, "first-process", first_results, entered, release),
    )
    second = ctx.Process(
        target=_process_accept, args=(str(root), 3, "second-process", second_results)
    )
    first.start()
    try:
        assert entered.wait(10), "first process did not reach chain fixture"
        second.start()
        second_result = second_results.get(timeout=10)
        assert second_result[0] == 409
    finally:
        release.set()
        first.join(20)
        if second.pid is not None:
            second.join(20)
        for process in (first, second):
            if process.is_alive():
                process.terminate()
                process.join(5)
    assert first.exitcode == 0 and second.exitcode == 0
    assert first_results.get(timeout=5)[0] == 202
    assert initial[3].broadcasts() == [2]


def test_review_two_process_exact_request_replay_broadcasts_only_once(adopted):
    root, initial = adopted
    ctx = multiprocessing.get_context("spawn")
    entered, release = ctx.Event(), ctx.Event()
    first_results, second_results = ctx.Queue(), ctx.Queue()
    first = ctx.Process(
        target=_process_accept,
        args=(str(root), 2, "shared-request", first_results, entered, release),
    )
    second = ctx.Process(
        target=_process_accept, args=(str(root), 2, "shared-request", second_results)
    )
    first.start()
    try:
        assert entered.wait(10)
        second.start()
        pending = second_results.get(timeout=10)
        assert pending[0] == 409
    finally:
        release.set()
        first.join(20)
        if second.pid is not None:
            second.join(20)
        for process in (first, second):
            if process.is_alive():
                process.terminate()
                process.join(5)
    assert first.exitcode == 0 and second.exitcode == 0
    first_answer = first_results.get(timeout=5)
    assert first_answer[0] == 202
    assert _accept(initial[0], 2, "shared-request") == first_answer
    assert initial[3].broadcasts() == [2]


def test_review_old_binding_new_request_is_readonly_and_cannot_replace_current_claim(
    adopted,
):
    _, (api, control, journal, chain) = adopted
    first = _accept(api, 1)
    assert first[0] == 202
    chain.install(1, "Refunded")
    assert _accept(api, 2)[0] == 202
    before_claim = journal.db.execute("SELECT * FROM api_admission_claims").fetchall()
    before_events = journal.db.execute(
        "SELECT * FROM api_admissions ORDER BY event_id"
    ).fetchall()
    result = _accept(api, 1, "readonly-old-binding-alias")
    assert result[0] == 202 and result[1]["submission"]["reconciled"] is True
    assert result[1]["generation"] == 1
    assert (
        journal.db.execute("SELECT * FROM api_admission_claims").fetchall()
        == before_claim
    )
    assert (
        journal.db.execute("SELECT * FROM api_admissions ORDER BY event_id").fetchall()
        == before_events
    )
    assert chain.broadcasts() == [1, 2]
    assert _accept(api, 1) == first


@pytest.mark.parametrize("registry_state", ["unavailable", "replaced"])
def test_review_pending_exact_recovery_uses_retained_quote_not_changed_operator_file(
    adopted, registry_state
):
    root, (api, _, _, chain) = adopted
    chain.unknown = "after_commit"
    assert _accept(api, 2)[0] == 503
    reopened = _open(root)
    try:
        other_api, _, _, other_chain = reopened
        if registry_state == "unavailable":

            def missing(*_):
                raise FileNotFoundError("operator quote file unavailable")

            other_api.quote_reader = missing
        else:
            other_api.quote_reader = lambda *_: _quote(7)
        result = _accept(other_api, 2)
        assert result[0] == 202 and result[1]["generation"] == 2
        assert result[1]["submission"]["reconciled"] is True
        assert other_chain.broadcasts() == [2]
    finally:
        _close(reopened)


def _process_accept_paused_during_validation(root, entered, release, result):
    parts = _open(root)
    api, control, _, _ = parts
    original = control.get_job
    visits = 0

    def read_job(job):
        nonlocal visits
        visits += 1
        if visits == 2:
            entered.set()
            if not release.wait(15):
                raise RuntimeError("test did not release stale admission validator")
        return original(job)

    control.get_job = read_job
    try:
        result.put(_accept(api, 2, "checking-request"))
    finally:
        _close(parts)


def test_review_stale_exact_request_validator_cannot_broadcast_after_claim_takeover(
    adopted,
):
    root, initial = adopted
    ctx = multiprocessing.get_context("spawn")
    entered, release = ctx.Event(), ctx.Event()
    first_results, second_results = ctx.Queue(), ctx.Queue()
    first = ctx.Process(
        target=_process_accept_paused_during_validation,
        args=(str(root), entered, release, first_results),
    )
    second = ctx.Process(
        target=_process_accept, args=(str(root), 2, "checking-request", second_results)
    )
    first.start()
    try:
        assert entered.wait(10)
        second.start()
        second_answer = second_results.get(timeout=10)
        assert second_answer[0] == 202
        # Make the now-registered contract terminal before the old validator
        # resumes, so the durable claim token (rather than live chain rights)
        # must prevent its second reserve broadcast.
        initial[3].install(2, "Refunded")
    finally:
        release.set()
        first.join(20)
        if second.pid is not None:
            second.join(20)
        for process in (first, second):
            if process.is_alive():
                process.terminate()
                process.join(5)
    assert first.exitcode == 0 and second.exitcode == 0
    assert first_results.get(timeout=5)[0] == 409
    assert initial[3].broadcasts() == [2]
    assert _accept(initial[0], 2, "checking-request") == second_answer

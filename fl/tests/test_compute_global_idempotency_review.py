"""Independent global-idempotency review using real API and durable SQLite.

Chain finality/reserve are explicit local fixtures, not live-chain evidence.
The optional baseline module is loaded from a read-only exported source snapshot;
production files are never replaced to reproduce the historical failure.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import sys

import pytest

from flchain_fl.compute import LogicalTask, SQLiteControlPlane
from flchain_fl.compute_chain import Submission
from flchain_fl.compute_protocol import canonical_quote_hash
from test_compute_control import spec
from test_compute_protocol import vector

TENANT = "global-review-tenant"
ROUTE = "/v1/quotes/accept"
REQUEST = "shared-global-key"
BASELINE_ENV = "COMPUTE_GLOBAL_IDEMPOTENCY_BASELINE"


def _api_module(source=None):
    source = source or os.environ.get(BASELINE_ENV)
    if source is None:
        import flchain_fl.compute_api as live

        return live
    name = (
        "flchain_fl._global_idempotency_review_"
        + hashlib.sha256(str(source).encode()).hexdigest()[:12]
    )
    if name not in sys.modules:
        imported = importlib.util.spec_from_file_location(name, source)
        module = importlib.util.module_from_spec(imported)
        sys.modules[name] = module
        imported.loader.exec_module(module)
    return sys.modules[name]


def _scopes(mode):
    return (
        (("job", "unit-a"), ("job", "unit-b"))
        if mode == "different-units"
        else (("job-a", "unit"), ("job-b", "unit"))
    )


def _quote(module, mode, which):
    job, unit = _scopes(mode)[0 if which == "a" else 1]
    internal = module.namespaced_id(TENANT, "job", job)
    chain_unit = module.chain_unit_id(TENANT, job, unit, 1)
    terms = dict(vector()["quote_example"]["terms"], generation=1, price=10)
    terms["quote_hash"] = canonical_quote_hash(
        "0x" + "01" * 32, internal, chain_unit, terms
    )
    return module.Quote(TENANT, job, unit, terms)


def _body(mode, which, request=REQUEST):
    return {
        "job_id": _scopes(mode)[0 if which == "a" else 1][0],
        "quote_id": "quote-" + which,
        "client_request_id": request,
    }


class Chain:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS units(job TEXT,unit TEXT,terms TEXT,state TEXT,PRIMARY KEY(job,unit))"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS sends(id INTEGER PRIMARY KEY,job TEXT,unit TEXT)"
        )
        self.before_return = None

    def is_customer(self, ledger):
        return True

    def snapshot(self, job, units=()):
        values = {}
        for unit in units:
            row = self.db.execute(
                "SELECT terms,state FROM units WHERE job=? AND unit=?", (job, unit)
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
        self.db.execute("INSERT INTO sends(job,unit) VALUES(?,?)", (job, unit))
        self.db.execute(
            "INSERT INTO units VALUES(?,?,?,?)",
            (job, unit, json.dumps(terms, sort_keys=True), "Reserved"),
        )
        if self.before_return:
            self.before_return(job, unit, terms)
        return Submission("0x" + "cd" * 32)

    def sends(self):
        return self.db.execute("SELECT job,unit FROM sends ORDER BY id").fetchall()

    def close(self):
        self.db.close()


def _open(root, mode, *, source=None, entered=None, release=None):
    module = _api_module(source)
    root = Path(root)
    control = SQLiteControlPlane(
        root / "control.sqlite", clock=lambda: 100, authorization_reader=lambda _: None
    )
    journal = module.IdempotencyJournal(root / "api.sqlite")
    chain = Chain(root / "chain.sqlite")
    if entered is not None:
        original = control.get_job
        visits = 0

        def paused(job):
            nonlocal visits
            visits += 1
            if visits == 2:
                entered.set()
                if not release.wait(20):
                    raise RuntimeError("review did not release validator")
            return original(job)

        control.get_job = paused
    principal = module.Principal(
        TENANT, "customer", frozenset({"compute:read", "compute:write"})
    )
    api = module.ComputeAPI(
        control=control,
        authenticate=lambda _: principal,
        settlement_for=lambda _: chain,
        quote_reader=lambda tenant, key: _quote(module, mode, key[-1]),
        journal=journal,
    )
    return module, api, control, journal, chain


def _close(parts):
    _, _, control, journal, chain = parts
    chain.close()
    journal.close()
    control.close()


def _request(parts, mode, which, request=REQUEST):
    return parts[1].handle("POST", ROUTE, {}, _body(mode, which, request))


def _initialize(root, mode):
    parts = _open(root, mode)
    scopes = _scopes(mode)
    for job in dict.fromkeys(job for job, unit in scopes):
        tasks = tuple(LogicalTask(unit) for j, unit in scopes if j == job)
        internal = parts[0].namespaced_id(TENANT, "job", job)
        parts[2].submit_job(
            spec(job_id=internal, tenant_id=TENANT, tasks=tasks, budget_raw=100),
            "seed-" + job,
        )
    return parts


def _paused_process(root, mode, source, entered, release, result):
    parts = _open(root, mode, source=source, entered=entered, release=release)
    try:
        result.put(_request(parts, mode, "a"))
    except BaseException as error:
        result.put(("PROCESS_ERROR", type(error).__name__))
    finally:
        _close(parts)


def _plain_process(root, mode, source, result):
    parts = _open(root, mode, source=source)
    try:
        result.put(_request(parts, mode, "b"))
    except BaseException as error:
        result.put(("PROCESS_ERROR", type(error).__name__))
    finally:
        _close(parts)


def _join(process):
    process.join(20)
    if process.is_alive():
        process.terminate()
        process.join(5)
    assert process.exitcode == 0


@pytest.mark.parametrize("mode", ["different-units", "different-jobs"])
def test_global_key_claim_cross_scope_process_race_has_one_stable_winner(
    tmp_path, mode
):
    parts = _initialize(tmp_path, mode)
    context = multiprocessing.get_context("spawn")
    entered, release = context.Event(), context.Event()
    a_results, b_results = context.Queue(), context.Queue()
    source = os.environ.get(BASELINE_ENV)
    a = context.Process(
        target=_paused_process,
        args=(str(tmp_path), mode, source, entered, release, a_results),
    )
    b = context.Process(
        target=_plain_process, args=(str(tmp_path), mode, source, b_results)
    )
    a.start()
    try:
        assert entered.wait(10)
        b.start()
        b_answer = b_results.get(timeout=10)
    finally:
        release.set()
        _join(a)
        if b.pid is not None:
            _join(b)
    a_answer = a_results.get(timeout=5)
    try:
        assert sorted([a_answer[0], b_answer[0]]) == [202, 409], {
            "a": a_answer,
            "b": b_answer,
            "sends": parts[4].sends(),
        }
        assert len(parts[4].sends()) == 1
        winner = "a" if a_answer[0] == 202 else "b"
        loser = "b" if winner == "a" else "a"
        winning_answer = a_answer if winner == "a" else b_answer
        assert _request(parts, mode, winner) == winning_answer
        assert _request(parts, mode, loser)[0] == 409
        assert _request(parts, mode, loser, "fresh-valid-key")[0] == 202
        assert len(parts[4].sends()) == 2
        # A successful winner stays unchanged after the loser's legal new key.
        assert _request(parts, mode, winner) == winning_answer
    finally:
        _close(parts)


@pytest.mark.parametrize("mode", ["different-units", "different-jobs"])
def test_register_rechecks_global_commit_and_releases_losing_logical_claim(
    tmp_path, mode
):
    parts = _initialize(tmp_path, mode)
    context = multiprocessing.get_context("spawn")
    entered, release = context.Event(), context.Event()
    result = context.Queue()
    a = context.Process(
        target=_paused_process,
        args=(
            str(tmp_path),
            mode,
            os.environ.get(BASELINE_ENV),
            entered,
            release,
            result,
        ),
    )
    a.start()
    old_writer = None
    try:
        assert entered.wait(10)
        # A public generic journal writer deliberately bypasses admission's
        # new global claim, injecting the reviewed B-first cache commit. This
        # tests final registration CAS; it is not another supported API route.
        old_writer = _open(tmp_path, mode)
        module, _, _, journal, chain = old_writer
        quote = _quote(module, mode, "b")
        internal = module.namespaced_id(TENANT, "job", quote.job_id)
        unit = module.chain_unit_id(TENANT, quote.job_id, quote.unit_id, 1)

        def commit_b():
            return {
                "submission": chain.reserve(internal, unit, quote.terms).to_dict(),
                "provider_acceptance_required": True,
                "role_approvals_required": True,
                "chain_unit_id": unit,
                "generation": 1,
            }

        b_answer = (
            202,
            journal.execute(TENANT, ROUTE, REQUEST, _body(mode, "b"), commit_b),
        )
    finally:
        release.set()
        _join(a)
        if old_writer:
            _close(old_writer)
    try:
        a_answer = result.get(timeout=5)
        assert a_answer[0] == 409, {"a": a_answer, "sends": parts[4].sends()}
        assert len(parts[4].sends()) == 1
        assert _request(parts, mode, "b") == b_answer
        assert _request(parts, mode, "a", "released-loser-new-key")[0] == 202
        assert len(parts[4].sends()) == 2
        assert _request(parts, mode, "b") == b_answer
    finally:
        _close(parts)


def test_complete_never_overwrites_a_previously_completed_exact_response(tmp_path):
    mode = "different-units"
    parts = _initialize(tmp_path, mode)
    other = None
    winner = {}
    try:
        other = _open(tmp_path, mode)

        def independently_complete(job, unit, terms):
            assert parts[4].snapshot(job, [unit])["units"][unit]["terms"] == terms
            response = {
                "submission": {
                    "transaction_hash": None,
                    "finalized": True,
                    "reconciled": True,
                    "block_hash": "0x" + "ab" * 32,
                },
                "provider_acceptance_required": False,
                "role_approvals_required": False,
                "chain_unit_id": unit,
                "generation": 1,
            }

            def must_not_send():
                raise AssertionError("pending reconciliation cannot send")

            winner["response"] = other[3].execute(
                TENANT,
                ROUTE,
                REQUEST,
                _body(mode, "a"),
                must_not_send,
                reconcile=lambda: response,
            )

        parts[4].before_return = independently_complete
        result = _request(parts, mode, "a")
        assert result == (202, winner["response"])
        assert _request(parts, mode, "a") == result
        assert len(parts[4].sends()) == 1
    finally:
        if other:
            _close(other)
        _close(parts)

"""Real spawn initialization contention and bounded failure/connection cleanup."""

from dataclasses import replace
import multiprocessing
import sqlite3
import time

import pytest

import flchain_fl.compute_receipt_signer as module
from flchain_fl.compute_receipt_signer import ReceiptSignerJournal
from test_compute_receipt_signer import Signer, receipt


def _initialize_and_sign(path, counter, barrier, results, alternate=False):
    value = receipt()
    if alternate:
        value = replace(value, provider_key=b"z" * 32)
    signer = Signer(value.provider_key, count_file=counter)
    try:
        barrier.wait(timeout=20)  # Synchronize BEFORE the constructor, not sign().
        with ReceiptSignerJournal(path, signer, acceptance=lambda _: True) as journal:
            signature = journal.sign(value)
        results.put(("ok", signature.hex(), value.provider_key.hex()))
    except BaseException as error:
        results.put(("error", type(error).__name__, str(error)))


def _run_initializers(tmp_path, count, *, conflicting=False):
    context = multiprocessing.get_context("spawn")
    barrier, results = context.Barrier(count), context.Queue()
    path, counter = tmp_path / "new.sqlite", tmp_path / "signer-calls"
    workers = [
        context.Process(
            target=_initialize_and_sign,
            args=(
                str(path),
                str(counter),
                barrier,
                results,
                conflicting and index % 2 == 1,
            ),
        )
        for index in range(count)
    ]
    try:
        for worker in workers:
            worker.start()
        answers = [results.get(timeout=40) for _ in workers]
        for worker in workers:
            worker.join(10)
            assert worker.exitcode == 0
        return answers, counter
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(5)
        results.close()
        results.join_thread()


@pytest.mark.parametrize("round_number", range(3))
def test_eight_spawn_processes_initialize_fresh_journal_before_signing(
    tmp_path, round_number
):
    answers, counter = _run_initializers(tmp_path, 8)
    assert all(answer[0] == "ok" for answer in answers), answers
    assert len({answer[1] for answer in answers}) == 1
    assert counter.read_bytes() == b"signed\n"


def test_concurrent_different_keys_never_rebind_identity(tmp_path):
    answers, counter = _run_initializers(tmp_path, 8, conflicting=True)
    successes = [answer for answer in answers if answer[0] == "ok"]
    failures = [answer for answer in answers if answer[0] == "error"]
    assert len(successes) == len(failures) == 4, answers
    assert len({answer[2] for answer in successes}) == 1
    assert len({answer[1] for answer in successes}) == 1
    assert all(
        answer[1:] == ("ValueError", "journal is locked to another provider key")
        for answer in failures
    )
    assert counter.read_bytes() == b"signed\n"


class ObservedConnection:
    def __init__(self, connection, fail=None):
        self.connection, self.fail, self.closed = connection, fail, False

    @property
    def in_transaction(self):
        return self.connection.in_transaction

    def execute(self, statement, *args):
        if self.fail:
            self.fail(statement)
        return self.connection.execute(statement, *args)

    def rollback(self):
        return self.connection.rollback()

    def close(self):
        self.closed = True
        self.connection.close()


def observe_connections(monkeypatch, fail=None):
    original = sqlite3.connect
    observed = []

    def connect(*args, **kwargs):
        connection = ObservedConnection(original(*args, **kwargs), fail)
        observed.append(connection)
        return connection

    monkeypatch.setattr(module.sqlite3, "connect", connect)
    return observed


@pytest.mark.parametrize(
    "stage", ["PRAGMA journal_mode", "CREATE TABLE", "SELECT public_key"]
)
@pytest.mark.parametrize("code", [sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED])
def test_initialization_retries_whole_unit_and_closes_failed_connections(
    tmp_path, monkeypatch, stage, code
):
    failures = []

    def fail_once(statement):
        if statement.startswith(stage) and not failures:
            failures.append(statement)
            error = sqlite3.OperationalError("injected initialization contention")
            error.sqlite_errorcode = code
            raise error

    observed = observe_connections(monkeypatch, fail_once)
    with ReceiptSignerJournal(
        tmp_path / "journal.sqlite",
        Signer(receipt().provider_key),
        acceptance=lambda _: True,
        timeout=0.5,
    ) as journal:
        assert len(observed) == 2 and observed[0].closed
        assert journal._db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert journal._db.execute("PRAGMA busy_timeout").fetchone() == (500,)
    assert all(connection.closed for connection in observed)


def test_real_lock_timeout_is_bounded_and_closes_every_attempt(tmp_path, monkeypatch):
    path = tmp_path / "locked.sqlite"
    locker = sqlite3.connect(path, isolation_level=None)
    locker.execute("PRAGMA journal_mode=WAL")
    locker.execute("BEGIN IMMEDIATE")
    observed = observe_connections(monkeypatch)
    started = time.monotonic()
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            ReceiptSignerJournal(
                path,
                Signer(receipt().provider_key),
                acceptance=lambda _: True,
                timeout=0.04,
            )
        assert 0.03 <= time.monotonic() - started < 1
        assert observed and all(connection.closed for connection in observed)
    finally:
        locker.rollback()
        locker.close()


def test_identity_conflict_closes_without_retry(tmp_path, monkeypatch):
    path = tmp_path / "identity.sqlite"
    with ReceiptSignerJournal(
        path, Signer(receipt().provider_key), acceptance=lambda _: True
    ):
        pass
    observed = observe_connections(monkeypatch)
    with pytest.raises(ValueError, match="another provider"):
        ReceiptSignerJournal(path, Signer(b"z" * 32), acceptance=lambda _: True)
    assert len(observed) == 1 and observed[0].closed


@pytest.mark.parametrize("timeout", [-1, float("inf"), float("nan"), True])
def test_invalid_timeout_does_not_open_connection(tmp_path, monkeypatch, timeout):
    observed = observe_connections(monkeypatch)
    with pytest.raises(ValueError, match="timeout"):
        ReceiptSignerJournal(
            tmp_path / "invalid.sqlite",
            Signer(receipt().provider_key),
            acceptance=lambda _: True,
            timeout=timeout,
        )
    assert observed == []

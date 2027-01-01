from dataclasses import replace
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3

import pytest

from flchain_fl.compute_protocol import ComputeReceipt
from flchain_fl.compute_receipt_signer import (
    ReceiptAuthorizationError,
    ReceiptConflictError,
    ReceiptSignerJournal,
    decode_signing_payload,
)


def receipt():
    vector = json.loads(
        (Path(__file__).parents[2] / "protocol/compute-v1-vectors.json").read_text()
    )
    return replace(ComputeReceipt.from_dict(vector["receipt"]), usage_counter=0)


class Signer:
    crypto_type = 1

    def __init__(self, key, *, count_file=None, inspect_journal=None, fail=False):
        self.public_key = key
        self.calls = 0
        self.count_file, self.inspect_journal, self.fail = (
            count_file,
            inspect_journal,
            fail,
        )

    def sign(self, payload):
        self.calls += 1
        if self.inspect_journal is not None:
            connection = sqlite3.connect(self.inspect_journal)
            row = connection.execute("SELECT payload,signature FROM intents").fetchone()
            connection.close()
            assert row == (payload, None), (
                "intent must be visible to an independent reader before signing"
            )
        if self.count_file:
            with open(self.count_file, "ab") as stream:
                stream.write(b"signed\n")
        if self.fail:
            raise RuntimeError("simulated signer failure after durable intent")
        return os.urandom(64)


def _concurrent_sign(path, counter, start, queue):
    signer = Signer(receipt().provider_key, count_file=counter)
    with ReceiptSignerJournal(path, signer, acceptance=lambda _: True) as journal:
        start.wait(10)
        queue.put(journal.sign(receipt()).hex())


def test_retry_returns_identical_persisted_signature_and_conflicting_payload_never_signs(
    tmp_path,
):
    r = receipt()
    signer = Signer(r.provider_key)
    path = tmp_path / "receipts.sqlite"
    with ReceiptSignerJournal(path, signer, acceptance=lambda _: True) as journal:
        first = journal.sign(r)
        assert journal.sign(r) == first and signer.calls == 1
        for field in ("output_manifest_hash", "evidence_hash", "quote_hash"):
            with pytest.raises(ReceiptConflictError):
                journal.sign(replace(r, **{field: b"x" * 32}))
        with pytest.raises(ReceiptConflictError):
            journal.sign(replace(r, nonce=r.nonce + 1))
    retry = Signer(r.provider_key)
    with ReceiptSignerJournal(path, retry, acceptance=lambda _: False) as journal:
        assert journal.sign(r) == first and retry.calls == 0


def test_provider_key_is_locked_and_mutation_rejected(tmp_path):
    r = receipt()
    signer = Signer(r.provider_key)
    path = tmp_path / "journal.sqlite"
    with ReceiptSignerJournal(path, signer, acceptance=lambda _: True) as journal:
        signer.public_key = b"z" * 32
        with pytest.raises(ValueError, match="identity changed"):
            journal.sign(r)
    with pytest.raises(ValueError, match="another provider"):
        ReceiptSignerJournal(path, Signer(b"z" * 32), acceptance=lambda _: True)


@pytest.mark.parametrize("answer", [False, None, 1, "yes"])
def test_unknown_or_false_acceptance_never_signs(tmp_path, answer):
    r = receipt()
    signer = Signer(r.provider_key)
    with ReceiptSignerJournal(
        tmp_path / "journal.sqlite", signer, acceptance=lambda _: answer
    ) as journal:
        with pytest.raises(ReceiptAuthorizationError):
            journal.sign(r)
        assert signer.calls == 0
        assert journal._db.execute("SELECT count(*) FROM intents").fetchone() == (0,)


def test_acceptance_failure_is_not_approval(tmp_path):
    def unavailable(_):
        raise OSError("finalized terms unavailable")

    signer = Signer(receipt().provider_key)
    with ReceiptSignerJournal(
        tmp_path / "journal.sqlite", signer, acceptance=unavailable
    ) as journal:
        with pytest.raises(ReceiptAuthorizationError, match="unavailable"):
            journal.sign(receipt())
    assert signer.calls == 0


def test_crash_after_intent_cannot_release_payload_binding(tmp_path):
    r = receipt()
    path = tmp_path / "journal.sqlite"
    signer = Signer(r.provider_key, inspect_journal=path, fail=True)
    with ReceiptSignerJournal(path, signer, acceptance=lambda _: True) as journal:
        with pytest.raises(RuntimeError, match="simulated"):
            journal.sign(r)
    with ReceiptSignerJournal(
        path, Signer(r.provider_key), acceptance=lambda _: True
    ) as journal:
        with pytest.raises(ReceiptConflictError):
            journal.sign(replace(r, output_manifest_hash=b"x" * 32))
        signature = journal.sign(r)
        assert len(signature) == 64


def test_signer_adapter_only_accepts_exact_canonical_receipt_payload(tmp_path):
    r = receipt()
    signer = Signer(r.provider_key)
    with ReceiptSignerJournal(
        tmp_path / "journal.sqlite", signer, acceptance=lambda _: True
    ) as journal:
        adapter = journal.signer_adapter()
        assert r.sign(adapter) == journal.sign(r)
        assert signer.calls == 1
        assert decode_signing_payload(r.signing_payload()) == r
        for payload in (
            b"arbitrary extrinsic",
            r.signing_payload() + b"x",
            r.signing_payload()[:-1],
        ):
            with pytest.raises(ValueError):
                adapter.sign(payload)


def test_cross_processes_share_serialized_signature(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    start = ctx.Event()
    queue = ctx.Queue()
    path = str(tmp_path / "journal.sqlite")
    counter = str(tmp_path / "counter")
    workers = [
        ctx.Process(target=_concurrent_sign, args=(path, counter, start, queue))
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    start.set()
    signatures = [queue.get(timeout=20) for _ in workers]
    for worker in workers:
        worker.join(timeout=20)
        assert worker.exitcode == 0
    assert signatures[0] == signatures[1]
    assert Path(counter).read_bytes() == b"signed\n"


def test_real_sr25519_signature_roundtrip_when_available(tmp_path):
    sr25519 = pytest.importorskip("sr25519")
    pair = sr25519.pair_from_seed(bytes([7]) * 32)

    class NativeSigner:
        crypto_type = 1
        public_key = pair[0]

        def sign(self, payload):
            return sr25519.sign(pair, payload)

    r = replace(receipt(), provider_key=pair[0])
    with ReceiptSignerJournal(
        tmp_path / "real.sqlite", NativeSigner(), acceptance=lambda _: True
    ) as journal:
        signature = journal.sign(r)
        assert sr25519.verify(signature, r.signing_payload(), pair[0])
        assert journal.sign(r) == signature


def test_acceptance_is_rechecked_after_durable_intent_before_signing(tmp_path):
    r = receipt()
    signer = Signer(r.provider_key)
    answers = iter((True, False))
    path = tmp_path / "journal.sqlite"
    with ReceiptSignerJournal(
        path, signer, acceptance=lambda _: next(answers)
    ) as journal:
        with pytest.raises(ReceiptAuthorizationError):
            journal.sign(r)
        assert signer.calls == 0
        assert journal._db.execute("SELECT count(*) FROM intents").fetchone() == (1,)
    with ReceiptSignerJournal(path, signer, acceptance=lambda _: True) as journal:
        with pytest.raises(ReceiptConflictError):
            journal.sign(replace(r, nonce=r.nonce + 1))
        assert len(journal.sign(r)) == 64


def test_nonzero_usage_counter_rejected_and_authorize_runs_outside_tx(tmp_path):
    import stat

    r = receipt()
    signer = Signer(r.provider_key)
    path = tmp_path / "journal.sqlite"
    in_tx_states = []

    def check_outside_tx(_receipt):
        in_tx_states.append(journal._db.in_transaction)
        return True

    with ReceiptSignerJournal(path, signer, acceptance=check_outside_tx) as journal:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        with pytest.raises(ValueError, match="usage_counter=0"):
            journal.sign(replace(r, usage_counter=1))
        assert signer.calls == 0
        sig = journal.sign(r)
        assert len(sig) == 64
        assert in_tx_states == [False, False]

    link = tmp_path / "symlink.sqlite"
    link.symlink_to(path)
    with pytest.raises((ValueError, OSError)):
        ReceiptSignerJournal(link, signer, acceptance=lambda _: True)

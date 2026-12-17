"""Evidence boundaries for local signed admission and settlement rehearsals."""

from __future__ import annotations

import sys
from hashlib import blake2b
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

pytest.importorskip("scalecodec")
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import signed_capacity as cap


def event(kind, module="System", **fields):
    return {"module_id": module, "event_id": kind, "attributes": fields}


OK = event("ExtrinsicSuccess", dispatch_info={"weight": {"ref_time": 41}})
INNER = event("Sudid", "Sudo", sudo_result={"Ok": ()})


def test_raw_hash_includes_compact_length_and_uses_blake2_256():
    raw = [b"\x04x", b"\x08xy"]
    block = {"result": {"block": {"extrinsics": ["0x0478", [8, 120, 121]]}}}
    assert list(cap.raw_transactions(block)) == [
        (i, "0x" + blake2b(b, digest_size=32).hexdigest(), len(b))
        for i, b in enumerate(raw)
    ]
    assert (
        cap.dispatch([OK], False)
        == cap.dispatch([OK, INNER], True)
        == {"weight": {"ref_time": 41}}
    )


@pytest.mark.parametrize(
    ("events", "sudo"),
    [
        ([], False),
        ([OK, OK], False),
        ([event("ExtrinsicFailed")], False),
        ([event("ExtrinsicSuccess", "Other")], False),
        ([OK], True),
        ([OK, INNER, INNER], True),
        ([OK, event("Sudid", "Sudo", sudo_result={"Err": "rejected"})], True),
    ],
)
def test_dispatch_is_not_an_ack_or_unchecked_privileged_result(events, sudo):
    with pytest.raises(RuntimeError):
        cap.dispatch(events, sudo)


def test_only_disposable_enrollment_can_use_sudo():
    wave = cap.Wave(Mock())
    call = SimpleNamespace(
        value={"call_module": "FlPow", "call_function": "close_audit_vote"}
    )
    with pytest.raises(RuntimeError, match="only dev"):
        wave.send(call, keypair=Mock(), sudo=True)
    wave.chain.submit_extrinsic.assert_not_called()


def test_wrong_rpc_hash_cannot_match_signed_bytes():
    chain = Mock()
    chain.create_signed_extrinsic.return_value = SimpleNamespace(
        data=SimpleNamespace(data=b"tx")
    )
    chain.submit_extrinsic.return_value.extrinsic_hash = "0x" + "01" * 32
    wave = cap.Wave(chain)
    call = SimpleNamespace(
        value={"call_module": "FlPow", "call_function": "submit_commitment"}
    )
    with pytest.raises(RuntimeError, match="pool hash"):
        wave.send(
            call, keypair=SimpleNamespace(ss58_address="alice", public_key=bytes(32))
        )
    assert not wave.pending


def test_one_nonce_sequence_across_ss58_prefixes():
    chain = Mock()
    chain.get_account_nonce.return_value = 8
    seen = []

    def sign(*, keypair, nonce, **kwargs):
        seen.append(nonce)
        raw = bytes(keypair.public_key) + bytes([nonce])
        return SimpleNamespace(data=SimpleNamespace(data=raw))

    def submit(tx):
        digest = blake2b(tx.data.data, digest_size=32).hexdigest()
        return SimpleNamespace(extrinsic_hash="0x" + digest)

    chain.create_signed_extrinsic.side_effect = sign
    chain.submit_extrinsic.side_effect = submit
    wave = cap.Wave(chain)
    call = SimpleNamespace(
        value={"call_module": "FlPow", "call_function": "close_audit_vote"}
    )
    bob = cap.key("Bob")
    alias = cap.Keypair.create_from_uri("//Bob", ss58_format=42)
    assert bob.ss58_address != alias.ss58_address and bob.public_key == alias.public_key
    for pair in (bob, alias, cap.key("Charlie"), bob):
        wave.send(call, keypair=pair)
    assert seen == [8, 9, 8, 10]
    assert chain.get_account_nonce.call_count == 2


def test_no_synthetic_replay_or_latency_for_an_empty_draw():
    assert cap.quantiles([]) is None
    assert cap.quantiles(list(reversed(range(1, 21)))) == {
        "p50": 10,
        "p95": 19,
        "max": 20,
    }
    first = {
        "stage": "single",
        "block": 2,
        "dispatch": {"class": "Normal", "weight": {"ref_time": 5}},
        "size": 7,
        "observed_s": 0.5,
    }
    end = dict(first, block=6, observed_s=2.0)
    data = cap.stages([first, first, end])["single"]
    assert (
        data["occupied_blocks"],
        data["inclusive_blocks"],
        data["max_calls_per_block"],
    ) == (2, 5, 2)
    assert (data["calls"], data["bytes"], data["normal_ref_time"]) == (3, 21, 15)


@pytest.mark.parametrize(
    ("verdict", "checked", "reexecuted", "selected"),
    [
        ("pass", 5, 4, 5),
        ("pass", 4, 5, 5),
        ("pass", 0, 0, 0),
        ("fail", 5, 5, 5),
        ("inconclusive", 5, 0, 5),
    ],
)
def test_every_selected_step_must_reexecute(verdict, checked, reexecuted, selected):
    inner = Mock()
    inner.audit.return_value = SimpleNamespace(
        verdict=SimpleNamespace(value=verdict),
        steps_checked=checked,
        steps_reexecuted=reexecuted,
    )
    replay = cap.CheckedReplay(inner)
    with pytest.raises(RuntimeError, match="incomplete"):
        replay.audit(steps=list(range(selected)))
    assert replay.steps == {}


def test_replay_scope_is_unique():
    inner = Mock()
    inner.audit.return_value = SimpleNamespace(
        verdict=SimpleNamespace(value="pass"), steps_checked=5, steps_reexecuted=5
    )
    replay = cap.CheckedReplay(inner)
    scope = {
        "task_id": 3,
        "worker": "worker",
        "epoch": 2,
        "shard_index": 1,
        "steps": list(range(5)),
    }
    replay.audit(**scope)
    with pytest.raises(RuntimeError, match="duplicate"):
        replay.audit(**scope)
    assert replay.steps == {(3, "worker", 2, 1): 5}


def collateral_event(kind="Locked", worker="alice", idx=1, amount=900):
    return event(
        "CommitmentCollateral" + kind,
        "FlPow",
        worker=worker,
        key="0x" + f"{idx:02x}" * 32,
        amount=amount,
    )


A = "0x" + "01" * 32
B = "0x" + "02" * 32


def test_peak_follows_event_order_across_initialization_and_signed_calls():
    ledger = cap.Collateral({(1, "alice", 2, 0): A, (1, "bob", 2, 0): B})
    ledger.consume(1, [collateral_event()])
    ledger.consume(
        6, [collateral_event("Released"), collateral_event(worker="bob", idx=2)]
    )
    ledger.verify_selection([B])
    ledger.consume(812, [collateral_event("Released", "bob", 2)])
    report = ledger.finish([B], {n: {"timestamp_ms": n * 3000} for n in (1, 6, 812)})
    assert report["peak_locked"] == 900 and report["peak_commitments"] == 1
    assert report["selected_ms"]["max"] == 806 * 3000
    assert report["unselected_ms"]["max"] == 15000


@pytest.mark.parametrize(
    "bad",
    [
        collateral_event(),
        collateral_event("Forfeited"),
        collateral_event("Released", amount=899),
        collateral_event("Released", "bob"),
        collateral_event("Released", idx=2),
    ],
)
def test_no_partial_or_punitive_release_in_honest_workload(bad):
    ledger = cap.Collateral({(1, "alice", 2, 0): A})
    with pytest.raises(RuntimeError, match="missing"):
        ledger.verify_selection([])
    ledger.consume(1, [collateral_event()])
    with pytest.raises(RuntimeError):
        ledger.consume(6, [bad])
    with pytest.raises(RuntimeError, match="retention"):
        ledger.finish([A], {})


def test_missing_reserve_or_liability_is_not_zero(monkeypatch):
    k = {(0, "alice", 2, 0): A}
    ledger = cap.Collateral(k)
    monkeypatch.setattr(cap, "storage", lambda *args: None)
    with pytest.raises(RuntimeError):
        cap.verify_reserves(None, "head", k, set(), ledger)
    with pytest.raises(RuntimeError):
        cap.check_liabilities(None, "head", 0)


@pytest.mark.parametrize("mode,keys", [("production", "1"), ("local", "0"), ("", "1")])
def test_private_rehearsal_requires_explicit_local_keys(
    tmp_path, monkeypatch, mode, keys
):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", mode)
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", keys)
    with pytest.raises(RuntimeError, match="local development"):
        cap.environment(tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "size,groups", [(1, [1] * 80), (5, [5] * 16), (20, [20] * 4), (32, [32, 32, 16])]
)
def test_relay_never_takes_a_tail_from_the_next_task(size, groups):
    wave = Mock()
    leaders = [Mock(), Mock()]
    pages = [
        [
            SimpleNamespace(
                worker=SimpleNamespace(chain_client=leader), leaf={"task": n}
            )
            for _ in range(80)
        ]
        for n, leader in enumerate(leaders)
    ]
    cap.relay(wave, pages, size)
    for n, leader in enumerate(leaders):
        sent = [c.args[0] for c in leader.submit_commitment_batch.call_args_list]
        assert list(map(len, sent)) == groups
        assert all(leaf["task"] == n for group in sent for leaf in group)
    wave.flush.assert_called_once_with("batch")


def test_reserve_check_distinguishes_a_keyed_stake_from_an_unrelated_balance(
    monkeypatch,
):
    keys = {(0, "alice", 2, 0): A}
    ledger = cap.Collateral(keys)
    ledger.consume(1, [collateral_event()])
    values = {
        "CommitmentCollaterals": ("alice", 900),
        "Reserves": [
            {"id": "0x666c636f6c6c6174", "amount": 900},
            {"id": "0x666c776f726b6572", "amount": 15000},
        ],
        "OpenAuditWorkByWorker": 1,
    }
    monkeypatch.setattr(
        cap, "storage", lambda chain, head, pallet, name, *args: values[name]
    )
    cap.verify_reserves(None, "head", keys, {A}, ledger)
    values["OpenAuditWorkByWorker"] = True
    with pytest.raises(RuntimeError):
        cap.verify_reserves(None, "head", keys, {A}, ledger)
    values["OpenAuditWorkByWorker"] = 1
    values["Reserves"].pop(0)
    with pytest.raises(RuntimeError):
        cap.verify_reserves(None, "head", keys, {A}, ledger)


@pytest.mark.parametrize(
    "override", ["CHAIN_SIGNER_URI", "CHAIN_SUDO_URI", "CHAIN_MIN_SPEC_VERSION"]
)
def test_rehearsal_will_not_use_ambient_authorities(monkeypatch, tmp_path, override):
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("CHAIN_ALLOW_DEV_KEYS", "1")
    monkeypatch.setenv(override, "not-used")
    with pytest.raises(RuntimeError, match="inherited"):
        cap.environment(tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "options",
    [
        ["--workers", "5", "--batch-size", "32"],
        ["--workers", "80", "--case", "scheduling"],
        ["--workers", "160", "--case", "handoff"],
        ["--workers", "320"],
        ["--workers", "5", "--case", "handoff", "--batch-size", "0"],
    ],
)
def test_rejects_ambiguous_experiment_before_launching(monkeypatch, tmp_path, options):
    monkeypatch.setattr(
        sys,
        "argv",
        ["probe", "--node", "missing", "--output", str(tmp_path / "output"), *options],
    )
    with pytest.raises(SystemExit) as exc:
        cap.main()
    assert exc.value.code == 2
    assert not list(tmp_path.iterdir())


def test_only_public_evidence_survives_a_successful_cli_run(monkeypatch, tmp_path):
    target = tmp_path / "public"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "probe",
            "--node",
            sys.executable,
            "--output",
            str(target),
            "--workers",
            "5",
            "--case",
            "handoff",
        ],
    )
    paths = []

    def enroll(_, root, count):
        assert count == 5
        paths.append(root)
        (root / "enroll.json").write_text("{}")
        (root / "private").mkdir()
        (root / "private" / "seed").write_bytes(b"test")

    def handoff(_, root):
        (root / "evidence.json").write_text("{}")

    monkeypatch.setattr(cap, "enroll", enroll)
    monkeypatch.setattr(cap, "handoff", handoff)
    cap.main()
    assert not paths[0].exists()
    assert {f.name for f in target.iterdir()} == {"enroll.json", "evidence.json"}
    with pytest.raises(FileExistsError):
        cap.main()


def test_provenance_observes_runtime_threads_without_changing_them(
    tmp_path, monkeypatch
):
    torch = pytest.importorskip("torch")
    binary = tmp_path / "node"
    binary.write_bytes(b"test-only")
    chain = Mock()
    chain.rpc_request.return_value = {"result": {"specVersion": 59}}
    base = Mock(_substrate=chain)
    base._batch_context.return_value = (14, bytes(32))
    fp = b"p" * 32
    monkeypatch.setattr(cap, "finalized", lambda _: "0xfinal")
    monkeypatch.setattr(cap, "check_gates", lambda *args: None)
    monkeypatch.setattr(cap, "fingerprint", lambda model: fp)
    monkeypatch.setattr(
        cap, "storage", Mock(side_effect=[0, {"model_runtime_fingerprint": fp}])
    )
    state = (
        torch.get_num_threads(),
        torch.get_num_interop_threads(),
        torch.get_default_dtype(),
    )
    report = cap.provenance(binary, base)
    assert report["profile"] == fp.hex()
    assert (
        report["torch_threads"],
        report["torch_interop_threads"],
        report["torch_default_dtype"],
    ) == (*state[:2], str(state[2]))
    assert state == (
        torch.get_num_threads(),
        torch.get_num_interop_threads(),
        torch.get_default_dtype(),
    )


def test_restart_park_rejects_unrelated_failures():
    from flchain_fl.prepared_payload import PreparedPayloadRecoveryError

    from scripts.rehearse_batch_restart import expected_park

    e = PreparedPayloadRecoveryError("cannot reconcile")
    assert not expected_park(e, claimed=False)
    for cause in (
        ConnectionError("RPC unavailable"),
        PreparedPayloadRecoveryError("disk unavailable"),
    ):
        e.__cause__ = cause
        assert not expected_park(e, claimed=False)
        assert not expected_park(e, claimed=True)
    e.__cause__ = ConnectionError("no finalized record for the signed batch")
    assert expected_park(e, claimed=False)
    assert not expected_park(e, claimed=True)
    e.__cause__ = PreparedPayloadRecoveryError("cannot repeat a batch recovery send")
    assert expected_park(e, claimed=True)
    assert not expected_park(e, claimed=False)


@pytest.mark.parametrize("fault", ["orphan", "wrong-count", "failed", None])
def test_restart_evidence_is_tied_to_successful_finalized_extrinsics(fault):
    from scripts.rehearse_batch_restart import transactions

    chain = Mock()
    chain.get_block_hash.return_value = "0x" + "ab" * 32
    chain.rpc_request.return_value = {"result": {"block": {"extrinsics": ["0x0478"]}}}
    verified = event("CommitmentVerified", "FlPow")
    events = [
        event("ExtrinsicFailed") if fault == "failed" else OK,
        verified,
        verified,
        event(
            "CommitmentBatchSubmitted",
            "FlPow",
            leaves=1 if fault == "wrong-count" else 2,
        ),
    ]
    chain.get_events.return_value = [
        SimpleNamespace(value=dict(e, extrinsic_idx=0)) for e in events
    ]
    if fault == "orphan":
        chain.get_events.return_value.append(
            SimpleNamespace(value=dict(verified, extrinsic_idx=5))
        )
    if fault:
        with pytest.raises(RuntimeError):
            transactions(chain, 7, 7)
        return
    [t] = transactions(chain, 7, 7)
    assert (t["block"], t["index"], t["leaves"], t["batch"]) == (7, 0, 2, True)
    assert t["tx"] == "0x" + blake2b(b"\x04x", digest_size=32).hexdigest()


def test_process_loss_exports_only_public_reports(monkeypatch, tmp_path):
    from scripts import rehearse_batch_restart as trial

    public = tmp_path / "public"
    monkeypatch.setattr(
        sys, "argv", ["restart", "--node", sys.executable, "--output", str(public)]
    )
    private = []

    def enroll(binary, path, count):
        assert count == 5
        private.append(path)
        (path / "enroll.json").write_bytes(b"{}")
        (path / "dev.json").write_bytes(b"{}")
        (path / "CapacityWorker-0").mkdir()
        (path / "CapacityWorker-0" / "vrf.seed").write_bytes(b"test")

    def exercise(binary, path, label):
        assert (path / "CapacityWorker-0" / "vrf.seed").read_bytes() == b"test"
        private.append(path)
        return {"scenario": label, "transactions": ["first", "last"]}

    monkeypatch.setattr(trial.sc, "enroll", enroll)
    monkeypatch.setattr(trial, "exercise", exercise)
    trial.main()
    assert sorted(p.name for p in public.iterdir()) == [
        "claim-loss.json",
        "response-loss.json",
    ]
    assert len(private) == 3 and all(not p.exists() for p in private)
    with pytest.raises(FileExistsError):
        trial.main()
    assert len(private) == 3


def test_capacity_snapshot_rejects_cross_task_reuse_and_dropped_or_stale_counters(
    monkeypatch,
):
    registry = {str(i) for i in range(161)}
    rows = {
        task: [
            {"task_id": task, "shard_index": i // 5, "worker_id": str(i + 80 * task)}
            for i in range(80)
        ]
        for task in (0, 1)
    }
    rows[2] = []
    used = {who: int(who != "160") for who in registry}

    def fetch(chain, head, pallet, item, index):
        assert (pallet, head) == ("TaskRegistry", "final")
        return {"TaskAssignments": rows, "WorkerAssignedShards": used}[item][index]

    monkeypatch.setattr(cap, "storage", fetch)
    keys = list(range(160))
    state = {"ready": True}
    monkeypatch.setattr(cap, "keys_under", lambda *_: keys)
    monkeypatch.setattr(cap, "occupancy_state", lambda *_: state)
    chain = Mock()
    chain.get_block_number.return_value = 4

    def check():
        return cap.placement_snapshot(chain, "final", registry, [0, 1, 2], [0, 1])

    assert check()["occupancy"] == used
    keys.append(160)
    with pytest.raises(RuntimeError, match="key count"):
        check()
    keys.pop()
    state["ready"] = False
    with pytest.raises(RuntimeError, match="incomplete migration"):
        check()
    state["ready"] = True
    rows[1][0]["worker_id"] = "0"
    with pytest.raises(RuntimeError, match="global single-slot"):
        check()
    rows[1][0]["worker_id"] = "80"
    for invalid in (None, True, 0, 2):
        used["0"] = invalid
        with pytest.raises(RuntimeError, match="occupancy"):
            check()
    used["0"] = used["160"] = 1
    with pytest.raises(RuntimeError, match="occupancy"):
        check()
    rows[2] = rows[0]
    with pytest.raises(RuntimeError, match="unexpected retained"):
        check()

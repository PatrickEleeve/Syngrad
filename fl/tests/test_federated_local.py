import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pytest
from flchain_fl.federated_local import LocalFederatedAggregator


def model(x=0):
    return {"weight": np.array([x, x + 1], dtype=np.float32)}


def engine(tmp_path, **kw):
    return LocalFederatedAggregator(
        tmp_path / "state.sqlite",
        model(),
        **(
            {
                "workers": ["a", "b", "c"],
                "mode": "federated-async",
                "deployment_mode": "local",
            }
            | kw
        ),
    )


def submit(e, id, worker, base, x):
    return e.submit(
        update_id=id,
        worker=worker,
        base_version=base["version"],
        base_root=base["root"],
        model=model(x),
    )


def test_sync_waits_for_roster_and_rejects_old_base(tmp_path):
    e = engine(tmp_path, mode="federated-sync")
    base = e.snapshot()
    assert submit(e, "1", "a", base, 1)["state"] == "BUFFERED"
    assert submit(e, "2", "b", base, 3)["state"] == "BUFFERED"
    assert e.snapshot()["version"] == 0
    assert submit(e, "3", "c", base, 5)["state"] == "APPLIED"
    np.testing.assert_array_equal(e.snapshot()["model"]["weight"], model(3)["weight"])
    with pytest.raises(PermissionError):
        submit(e, "old", "a", base, 7)
    e.close()


def test_async_advances_without_all_workers_and_weights_staleness(tmp_path):
    e = engine(tmp_path, max_staleness=1)
    base = e.snapshot()
    submit(e, "1", "a", base, 2)
    submit(e, "2", "b", base, 6)  # stale by 1: half old current, half client
    np.testing.assert_array_equal(e.snapshot()["model"]["weight"], model(4)["weight"])
    with pytest.raises(PermissionError):
        submit(e, "3", "c", base, 10)
    e.close()


def test_durable_buffer_retry_conflict_and_schema(tmp_path):
    e = engine(tmp_path, buffer_size=2)
    base = e.snapshot()
    submit(e, "1", "a", base, 2)
    e.close()
    e = engine(tmp_path, buffer_size=2)
    assert submit(e, "1", "a", base, 2)["state"] == "BUFFERED"
    with pytest.raises(ValueError, match="conflicting"):
        submit(e, "1", "a", base, 4)
    with pytest.raises(PermissionError):
        submit(e, "another", "a", base, 2)
    for bad in [
        {"weight": np.array([1], dtype=np.float32)},
        {"weight": np.array([np.nan, 1], dtype=np.float32)},
        {"weight": np.array([1, 2], dtype=np.int32)},
        {"other": model()["weight"]},
    ]:
        with pytest.raises(ValueError):
            e.submit(
                update_id="bad",
                worker="b",
                base_version=0,
                base_root=base["root"],
                model=bad,
            )
    assert submit(e, "2", "b", base, 4)["state"] == "APPLIED"
    e.close()
    e = engine(tmp_path, buffer_size=2)
    assert submit(e, "1", "a", base, 2)["version"] == 1
    assert e.snapshot()["version"] == 1
    np.testing.assert_array_equal(e.snapshot()["model"]["weight"], model(3)["weight"])
    e.close()


def test_parallel_connections_apply_duplicate_once(tmp_path):
    e = engine(tmp_path)
    base = e.snapshot()
    e.close()

    def call(_):
        a = engine(tmp_path)
        try:
            return submit(a, "one", "a", base, 2)
        finally:
            a.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(call, range(8)))
    assert all(v == results[0] for v in results)
    e = engine(tmp_path)
    assert e.snapshot()["version"] == 1
    e.close()


def test_real_process_exit_after_commit_recovers(tmp_path):
    code = """import os,sys,numpy as np
from flchain_fl.federated_local import LocalFederatedAggregator
m={'weight':np.array([0,1],dtype=np.float32)}
e=LocalFederatedAggregator(sys.argv[1],m,workers=['a','b','c'],mode='federated-async',deployment_mode='local')
b=e.snapshot();e.submit(update_id='one',worker='a',base_version=0,base_root=b['root'],model={'weight':np.array([2,3],dtype=np.float32)})
os._exit(73)
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path / "state.sqlite")],
        env=os.environ.copy(),
        check=False,
    )
    assert result.returncode == 73
    e = engine(tmp_path)
    assert e.snapshot()["version"] == 1
    with sqlite3.connect(tmp_path / "state.sqlite") as db:
        assert db.execute("select count(*) from updates").fetchone()[0] == 1
    e.close()


@pytest.mark.parametrize(
    "kw",
    [
        {"deployment_mode": "production"},
        {"mode": "ddp"},
        {"alpha": float("nan")},
        {"alpha": 0},
        {"buffer_size": True},
        {"workers": ["a", "a"]},
        {"max_staleness": -1},
    ],
)
def test_bad_modes_and_config_rejected(tmp_path, kw):
    with pytest.raises((PermissionError, ValueError)):
        engine(tmp_path, **kw)


def test_production_env_and_changed_journal_rejected(tmp_path, monkeypatch):
    e = engine(tmp_path)
    e.close()
    with pytest.raises(ValueError, match="configuration"):
        engine(tmp_path, alpha=0.5)
    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "production")
    with pytest.raises(PermissionError):
        engine(tmp_path)


def test_future_wrong_root_and_unknown_worker_rejected(tmp_path):
    e = engine(tmp_path)
    b = e.snapshot()
    for base, w in [
        (b, "unknown"),
        (dict(b, version=2), "a"),
        (dict(b, root="0" * 64), "a"),
    ]:
        with pytest.raises(PermissionError):
            submit(e, "x", w, base, 1)
    assert e.snapshot()["version"] == 0
    e.close()


def test_capacity_and_model_corruption_fail_closed(tmp_path):
    e = engine(tmp_path, max_updates=1)
    b = e.snapshot()
    submit(e, "x", "a", b, 1)
    with pytest.raises(PermissionError, match="capacity"):
        submit(e, "y", "b", b, 2)
    e.db.execute("update models set root='bad' where version=1")
    with pytest.raises(ValueError, match="integrity"):
        e.snapshot()
    e.close()


def test_process_death_before_commit_leaves_no_partial_update(tmp_path):
    e = engine(tmp_path)
    base = e.snapshot()
    e.close()
    code = """import os,sys,numpy as np
from contextlib import contextmanager
from flchain_fl.federated_local import LocalFederatedAggregator
m={'weight':np.array([0,1],dtype=np.float32)}
e=LocalFederatedAggregator(sys.argv[1],m,workers=['a','b','c'],mode='federated-async',deployment_mode='local')
original=e._transaction
@contextmanager
def interrupted():
 with original():
  yield
  os._exit(74)
e._transaction=interrupted
b=e.snapshot();e.submit(update_id='one',worker='a',base_version=0,base_root=b['root'],model={'weight':np.array([2,3],dtype=np.float32)})
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path / "state.sqlite")], check=False
    )
    assert result.returncode == 74
    e = engine(tmp_path)
    assert e.snapshot()["version"] == 0
    assert e.db.execute("SELECT COUNT(*) FROM updates").fetchone()[0] == 0
    submit(e, "one", "a", base, 2)
    assert e.snapshot()["version"] == 1
    assert (
        e.db.execute("SELECT length(payload) FROM models WHERE version=0").fetchone()[0]
        == 0
    )
    e.close()


def test_cli_snapshot_and_network_gated_update(tmp_path):
    import json
    import time

    np.savez(tmp_path / "initial.npz", **model())
    np.savez(tmp_path / "update.npz", **model(2))
    config = {
        "journal": str(tmp_path / "cli.sqlite"),
        "initial_model": str(tmp_path / "initial.npz"),
        "workers": ["a"],
        "mode": "federated-async",
        "deployment_mode": "local",
    }
    (tmp_path / "config.json").write_text(json.dumps(config))

    def call(*args):
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "flchain_fl.federated_local",
                "--config",
                str(tmp_path / "config.json"),
                *args,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    snapshot = call("snapshot", "--output", str(tmp_path / "snapshot.npz"))
    assert snapshot.returncode == 0, snapshot.stderr
    base = json.loads(snapshot.stdout)
    (tmp_path / "update.json").write_text(
        json.dumps(
            {
                "update_id": "one",
                "worker": "a",
                "base_version": base["version"],
                "base_root": base["root"],
            }
        )
    )
    now = int(time.time())
    budget = {
        "mode": "federated-async",
        "upload_bytes": 1000,
        "download_bytes": 1000,
        "exchanges": 2,
        "compute_seconds": 1,
        "deadline": now + 100,
    }
    measurement = {
        "upload_mbps": 1,
        "download_mbps": 1,
        "rtt_ms": 100,
        "measured_at": now,
        "measurement_ttl": 60,
    }
    network = tmp_path / "network.json"
    network.write_text(json.dumps({"budget": budget, "measurement": measurement}))
    args = (
        "submit",
        "--update",
        str(tmp_path / "update.json"),
        "--weights",
        str(tmp_path / "update.npz"),
        "--network",
        str(network),
    )
    result = call(*args)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["state"] == "APPLIED"
    budget["mode"] = "ddp"
    network.write_text(json.dumps({"budget": budget, "measurement": measurement}))
    assert call(*args).returncode != 0


def test_npz_false_huge_shape_rejected_before_allocation(tmp_path):
    import io
    import zipfile

    from flchain_fl.federated_local import load_model_file

    header = io.BytesIO()
    np.lib.format.write_array_header_1_0(
        header, {"descr": "<f4", "fortran_order": False, "shape": (2**40,)}
    )
    path = tmp_path / "oversized.npz"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("weight.npy", header.getvalue())
    with pytest.raises(ValueError, match="byte size"):
        load_model_file(path, 1024)

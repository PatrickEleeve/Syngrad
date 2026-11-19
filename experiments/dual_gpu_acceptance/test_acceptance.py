import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from budget import plan
from build_bundle import build
from guard import evidence_ready, target
from qualification import compare_outputs, fixture, forge_49, preflight
from verify_bundle import verify


@pytest.fixture
def quote():
    return {
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "num_gpus": 2,
        "rented": False,
        "rentable": True,
        "verification": "verified",
        "gpu_name": "RTX 3090",
        "cpu_ram": 64000,
        "gpu_ram": 24576,
        "dph_total": 0.3822222222,
        "dph_base": 0.36,
        "storage_cost": 0.4,
        "inet_down_cost": 0.0026041667,
        "inet_up_cost": 0.00390625,
        "id": 123,
    }


def test_whole_machine_cost(quote):
    p = plan(quote)
    assert 0.3822 < float(p["hourly_usd"]) < 0.3823
    assert float(p["total_with_reserves_usd"]) < 1.21
    assert p["max_lifetime_seconds"] == 5400
    assert p["created_instance"] is False


@pytest.mark.parametrize(
    "field,value",
    [
        ("dph_total", 1.01),
        ("dph_base", 1),
        ("inet_up_cost", 2),
        ("dph_total", "NaN"),
        ("num_gpus", 1),
        ("rented", True),
        ("cpu_ram", 16000),
        ("gpu_ram", 12000),
    ],
)
def test_reject_cost_or_hardware(quote, field, value):
    quote[field] = value
    with pytest.raises(ValueError):
        plan(quote)


def test_reject_stale(quote):
    quote["observed_at"] = (
        datetime.now(timezone.utc) - timedelta(minutes=16)
    ).isoformat()
    with pytest.raises(ValueError, match="refreshed"):
        plan(quote)


def test_guard_identity_and_receipt(tmp_path):
    assert target([], 1, "experiment") is None
    with pytest.raises(ValueError, match="refusing"):
        target([{"id": 1, "label": "unrelated", "num_gpus": 2}], 1, "experiment")
    p = tmp_path / "receipt.json"
    assert not evidence_ready(p, 1)
    data = b"collected"
    (tmp_path / "evidence.tar.gz").write_bytes(data)
    p.write_text(
        json.dumps(
            {
                "instance_id": 1,
                "archive": "evidence.tar.gz",
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    )
    assert evidence_ready(p, 1)
    (tmp_path / "evidence.tar.gz").write_bytes(b"corrupt")
    with pytest.raises(ValueError, match="corrupt"):
        evidence_ready(p, 1)


def test_bundle_integrity(tmp_path):
    import tarfile

    archive = tmp_path / "bundle.tar.gz"
    build(archive)
    with tarfile.open(archive) as tar:
        tar.extractall(tmp_path, filter="data")
    root = tmp_path / "dual-gpu-acceptance"
    info = verify(root)
    assert info["gpu_status"] == "NOT_RUN"
    assert not any(name.endswith((".pt", ".pem")) for name in info["files"])
    (root / "fl/flchain_fl/general_lm.py").write_text("changed")
    with pytest.raises(ValueError, match="digest"):
        verify(root)


@pytest.mark.parametrize("architecture", ["gpt2", "llama"])
def test_cpu_helpers_real_49_vs_50_and_resume(tmp_path, architecture):
    # Exercises the harness mechanics on CPU; never reports GPU qualification.
    import torch
    from flchain_fl.general_lm import run

    torch.set_num_threads(1)
    spec = fixture(tmp_path, architecture)
    spec.update(device="cpu", world_size=1, parallelism="single")
    model, tokens = tmp_path / "model", tmp_path / "tokens.npy"
    run(spec, model, tokens, tmp_path / "honest")
    run(spec, model, tokens, tmp_path / "reference")
    assert (
        compare_outputs(spec, tmp_path / "honest", tmp_path / "reference")["comparison"]
        == "MATCH"
    )
    run(spec, model, tokens, tmp_path / "paused", stop_after=20)
    run(
        spec,
        model,
        tokens,
        tmp_path / "resumed",
        resume=tmp_path / "paused/step-00000020",
    )
    assert (
        compare_outputs(spec, tmp_path / "resumed", tmp_path / "reference")[
            "comparison"
        ]
        == "MATCH"
    )
    run(spec, model, tokens, tmp_path / "forged", stop_after=49)
    forge_49(tmp_path / "forged")
    comparison = compare_outputs(spec, tmp_path / "forged", tmp_path / "reference")
    assert comparison["comparison"] == "MISMATCH"
    assert "checkpoint.pt" in comparison["mismatches"]
    assert comparison["paid_eligible"] is False


def test_no_cpu_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr("qualification.platform.system", lambda: "Darwin")
    with pytest.raises(RuntimeError, match="Linux"):
        preflight(tmp_path)


def test_guard_deadline_deletes_only_target_even_with_corrupt_receipt(
    tmp_path, quote, monkeypatch
):
    import guard
    import requests

    quote_path = tmp_path / "quote.json"
    quote_path.write_text(json.dumps(quote))
    receipt = tmp_path / "receipt.json"
    receipt.write_text("broken")
    journal = tmp_path / "guard.jsonl"
    now = datetime.now(timezone.utc)
    item = {
        "id": 99,
        "label": "unique-experiment",
        "num_gpus": 2,
        "start_date": now.timestamp() - 5401,
    }

    class Response:
        def __init__(self, payload):
            self.payload = payload

        def raise_for_status(self):
            pass

        def json(self):
            return self.payload

    class Session:
        def __init__(self):
            self.headers = {}
            self.deleted = []

        def get(self, url, timeout):
            return Response({"instances": [] if self.deleted else [item]})

        def delete(self, url, timeout):
            self.deleted.append(url)
            return Response({"success": True})

    session = Session()
    monkeypatch.setattr(requests, "Session", lambda: session)
    monkeypatch.setenv("VAST_API_KEY", "test-only")
    monkeypatch.setattr(guard.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        "sys.argv",
        [
            "guard.py",
            "--quote",
            str(quote_path),
            "--arm",
            "--instance-id",
            "99",
            "--label",
            "unique-experiment",
            "--created-at",
            now.isoformat(),
            "--journal",
            str(journal),
            "--evidence-receipt",
            str(receipt),
        ],
    )
    guard.main()
    assert session.deleted == [guard.API + "/instances/99/"]
    events = [json.loads(line)["event"] for line in journal.read_text().splitlines()]
    assert events == [
        "armed",
        "invalid_evidence_receipt",
        "delete_requested",
        "absence_verified",
    ]


def test_guard_default_never_calls_api(tmp_path, quote, monkeypatch):
    import guard
    import requests

    path = tmp_path / "quote.json"
    path.write_text(json.dumps(quote))

    def forbidden():
        raise AssertionError("default must remain offline")

    monkeypatch.setattr(requests, "Session", forbidden)
    monkeypatch.setattr("sys.argv", ["guard.py", "--quote", str(path)])
    guard.main()

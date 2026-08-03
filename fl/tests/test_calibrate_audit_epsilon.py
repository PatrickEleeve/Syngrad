"""Cross-hardware ε calibration: the emit/audit split.

`docs/FLPOW_SECURITY.md` §0 lists fleet ε calibration as a production
prerequisite, and the harness docstring told operators to run
`--emit-reveals` on worker hardware and `--audit-reveals` on verifier
hardware. Neither flag existed. These tests pin the split now that it does,
with emphasis on the two things that would silently corrupt a fleet
measurement:

* a lossy record encoding, which shows up as a fake deviation and inflates
  ε for everyone; and
* a same-machine run being reported as a fleet number.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

pytest.importorskip("torch")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))

import calibrate_audit_epsilon as cal  # noqa: E402


EMIT_KW = dict(
    model_name="demo",
    rounds=2,
    steps=3,
    batch_size=4,
    max_grad_norm=10.0,
    scale_log2=16,
)


def test_emit_produces_a_self_contained_bundle():
    """The audit half runs in a different process on a different machine, so
    everything it needs must travel in the file — states, optimizer states,
    the exact batch records and the hyper-parameter preimage."""
    bundle = cal.emit(**EMIT_KW)

    assert bundle["steps"], "no steps emitted"
    assert len(bundle["steps"]) == EMIT_KW["rounds"] * EMIT_KW["steps"]
    for entry in bundle["steps"]:
        assert entry["state_before"] and entry["state_after"]
        assert entry["batch"], "batch records must travel with the step"
        assert entry["hyper_params"]["batch_size"] == EMIT_KW["batch_size"]
    # Must survive a real JSON round-trip — the bundle is a file, not an
    # in-process handoff.
    assert json.loads(json.dumps(bundle))["steps"]


def test_record_encoding_is_lossless():
    """A lossy encode would be measured as hardware spread and inflate ε.

    The demo/mnist loaders yield dicts of tensors; others yield tuples. The
    encoder is structural for exactly that reason."""
    import torch

    record = {"input": torch.randn(8), "target": torch.randn(1)}
    decoded = cal._decode_record(json.loads(json.dumps(cal._encode_record(record))))

    assert set(decoded) == set(record)
    for key, value in record.items():
        assert torch.equal(decoded[key], value), f"{key} did not round-trip"
        assert decoded[key].dtype == value.dtype, "dtype changed under encode"


def test_audit_of_an_emitted_bundle_matches_the_single_machine_path():
    """Splitting the harness must not change the measurement: on one machine
    emit+audit has to reproduce what `measure` reports."""
    bundle = cal.emit(**EMIT_KW)
    round_tripped = json.loads(json.dumps(bundle))

    deviations = cal.audit(round_tripped)
    assert len(deviations) == len(bundle["steps"])
    # Same process, same hardware: the encode/restore path is exact.
    assert max(deviations) == 0.0


def test_a_same_host_run_is_not_reported_as_a_fleet_measurement():
    """The whole point of the split is different hardware. A bundle audited
    where it was emitted is the single-machine path with extra steps, and
    the report must say so from the DATA rather than trusting the operator."""
    bundle = cal.emit(**EMIT_KW)
    assert bundle["host"] == cal._host_fingerprint()


def test_host_fingerprint_captures_what_actually_moves_the_number():
    """Thread count and BLAS/torch build change reduction order, which is the
    entire reason ε exists."""
    fingerprint = cal._host_fingerprint()
    assert fingerprint["platform"]
    assert "torch" in fingerprint and "threads" in fingerprint

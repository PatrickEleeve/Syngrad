"""T1 audit-disclosure accounting (S7).

The audit reveals raw training records to the committee. That leak is
bounded (`MAX_AUDIT_RECORDS_PER_ROUND`) and enforced at both ends, but
until now it was invisible: `PRIVACY.md` stated plainly that the RDP
accountant does not cover it.

These tests pin the accounting AND — more importantly — pin the fact that
it is kept structurally separate from epsilon. Summing a disclosure count
into an epsilon would produce a number that LOOKS like an end-to-end
privacy guarantee and is not one, which is worse than reporting neither.
"""

from __future__ import annotations

import json
import os

import pytest
from flchain_fl.dp import AuditDisclosureLedger, RDPAccountant


def test_disclosure_is_counted_per_reveal():
    ledger = AuditDisclosureLedger()
    assert (ledger.disclosed_records, ledger.audits) == (0, 0)

    ledger.record_disclosure(192)
    ledger.record_disclosure(64)

    assert ledger.disclosed_records == 256
    assert ledger.audits == 2


def test_a_negative_count_is_rejected():
    with pytest.raises(ValueError):
        AuditDisclosureLedger().record_disclosure(-1)


def test_disclosure_never_enters_epsilon():
    """The load-bearing separation. Disclosing records must move the
    disclosure count and leave epsilon untouched — they measure different
    things and compose differently."""
    accountant = RDPAccountant()
    accountant.record_step(sigma=1.1, sampling_rate=0.01)
    before = accountant.projected_epsilon(additional_steps=0, sigma=1.0, delta=1e-5)

    accountant.audit_disclosure.record_disclosure(192)
    after = accountant.projected_epsilon(additional_steps=0, sigma=1.0, delta=1e-5)

    assert after == before
    report = accountant.privacy_report(target_epsilon=8.0, delta=1e-5)
    assert report["audit_disclosed_records"] == 192
    assert report["audit_disclosure_covered_by_epsilon"] is False
    assert report["epsilon"] == before


def test_disclosure_survives_persistence(tmp_path):
    path = str(tmp_path / "dp.json")
    accountant = RDPAccountant()
    accountant.record_step(sigma=1.1)
    accountant.audit_disclosure.record_disclosure(192)
    accountant.save_state(path)

    restored = RDPAccountant.load_state(path)
    assert restored.audit_disclosure.disclosed_records == 192
    assert restored.audit_disclosure.audits == 1


def test_a_rolled_back_state_cannot_lower_the_count():
    """Same discipline as the RDP values: a restart must not be able to
    forget disclosure that already happened."""
    accountant = RDPAccountant()
    accountant.audit_disclosure.record_disclosure(256)

    accountant.audit_disclosure.load_state_dict(
        {"disclosed_records": 8, "audits": 1}
    )

    assert accountant.audit_disclosure.disclosed_records == 256


def test_a_pre_ledger_state_file_still_loads(tmp_path):
    """A worker upgrading mid-task must not lose its epsilon history over a
    field that did not exist when the file was written."""
    path = tmp_path / "old.json"
    accountant = RDPAccountant()
    accountant.record_step(sigma=1.1)
    legacy = accountant.state_dict()
    legacy["schema"] = "flchain-rdp-accountant-state-v1"
    legacy.pop("audit_disclosure")
    path.write_text(json.dumps(legacy))
    if os.name == "posix":
        path.chmod(0o600)

    restored = RDPAccountant.load_state(str(path))
    assert restored.steps == 1
    assert restored.audit_disclosure.disclosed_records == 0


def test_an_unknown_schema_is_still_rejected():
    accountant = RDPAccountant()
    with pytest.raises(ValueError):
        accountant.load_state_dict(
            {"schema": "something-else", "alphas": list(accountant.alphas)}
        )

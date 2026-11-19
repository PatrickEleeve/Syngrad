from dataclasses import replace
from types import SimpleNamespace
import json
from pathlib import Path

import pytest

from flchain_fl.compute import (
    JobSpec,
    LogicalTask,
    ResourceProfile,
    SQLiteControlPlane,
    VerificationObservation,
    FinalizedAuthorization,
)
from flchain_fl.compute_chain import AuthorizationBinding
from flchain_fl.compute_protocol import ComputeReceipt
from flchain_fl.general_lm_settlement import POLICY, FinalizedGeneralModelAuthorization


@pytest.fixture
def gate(tmp_path):
    vector = json.loads(
        (Path(__file__).parents[2] / "protocol/compute-v1-vectors.json").read_text()
    )
    r = replace(ComputeReceipt.from_dict(vector["receipt"]), nonce=0, usage_counter=0)
    job, unit = "0x" + r.job_id.hex(), "0x" + r.unit_id.hex()
    output = "sha256:" + r.output_manifest_hash.hex()
    spec = JobSpec(
        job,
        "tenant",
        (LogicalTask("train"),),
        POLICY,
        "sha256:" + r.image_digest.hex(),
        ("sha256:" + r.input_manifest_hash.hex(),),
        "general-lm-v2",
        ResourceProfile(1, 128),
        ("local",),
        "identified",
        3 * r.charge_raw,
        "drain",
        "bounded",
    )
    contract = AuthorizationBinding(
        spec,
        "train",
        unit,
        r.generation,
        "0x" + r.quote_hash.hex(),
        "0x" + r.input_manifest_hash.hex(),
        "local",
        "0x" + "ab" * 32,
        200,
    )
    now = [100]
    auth = [
        FinalizedAuthorization(
            contract.reservation_id,
            r.generation,
            "provider",
            "local",
            contract.quote_hash,
            r.charge_raw,
            200,
            "0x" + "aa" * 32,
            100,
            True,
            job,
            "train",
            spec.spec_hash,
            1000,
            900,
        )
    ]
    control = SQLiteControlPlane(
        tmp_path / "control",
        clock=lambda: now[0],
        authorization_reader=lambda _: auth[0],
    )
    control.submit_job(spec, "create")
    epoch = control.acquire_coordinator("owner", 100)
    control.authorize_unit("owner", epoch, job, "train", contract.reservation_id)
    attempt = control.start_attempt("owner", epoch, job, "train", 80)
    control.publish_output("owner", epoch, job, "train", attempt, r.generation, output)
    control.verify_output(
        "owner",
        epoch,
        job,
        "train",
        observation=VerificationObservation(
            job, "train", output, POLICY, "sha256:" + r.evidence_hash.hex(), "accepted"
        ),
    )
    chain = {
        "Jobs": {"cancelled": False},
        "Units": {
            "state": "Reserved",
            "terms": {
                "signing_key": "0x" + r.provider_key.hex(),
                "quote_hash": "0x" + r.quote_hash.hex(),
                "image_digest": "0x" + r.image_digest.hex(),
                "input_manifest_hash": "0x" + r.input_manifest_hash.hex(),
                "price": r.charge_raw,
            },
        },
    }
    reads = []

    def query(module, name, params, block_hash):
        reads.append(block_hash)
        return SimpleNamespace(value=chain[name])

    rpc = SimpleNamespace(
        query=query, get_block_hash=lambda _: "0x" + r.genesis_hash.hex()
    )
    check = FinalizedGeneralModelAuthorization(
        rpc=rpc,
        control=control,
        contract=contract,
        owner="owner",
        epoch=epoch,
        clock=lambda: now[0],
    )
    yield check, r, attempt, chain, auth, now, control, reads
    control.close()


def test_finalized_terms_and_attempt_accept(gate):
    check, r, attempt, chain, auth, now, control, reads = gate
    assert check(r, attempt) is True
    assert reads == [auth[0].finalized_block_hash] * 2


@pytest.mark.parametrize(
    "failure",
    [
        "cancelled_chain",
        "cancelled_local",
        "expired",
        "stale_finality",
        "not_finalized",
        "pending",
        "stale_attempt",
        "takeover",
        "wrong_output",
        "wrong_charge",
        "wrong_key",
        "missing_acceptance",
        "rpc_down",
    ],
)
def test_authority_failures_never_sign(gate, failure):
    check, r, attempt, chain, auth, now, control, reads = gate
    if failure == "cancelled_chain":
        chain["Jobs"]["cancelled"] = True
    elif failure == "cancelled_local":
        control.cancel_job(check.contract.spec.job_id)
    elif failure == "expired":
        now[0] = 181
    elif failure == "stale_finality":
        auth[0] = replace(auth[0], observed_at=0)
    elif failure == "not_finalized":
        auth[0] = replace(auth[0], finalized=False)
    elif failure == "pending":
        chain["Units"]["state"] = "Pending"
    elif failure == "stale_attempt":
        attempt += 1
    elif failure == "takeover":
        now[0] = 201
        control.acquire_coordinator("another", 100)
        now[0] = 100
    elif failure == "wrong_output":
        r = replace(r, output_manifest_hash=b"z" * 32)
    elif failure == "wrong_charge":
        r = replace(r, charge_raw=r.charge_raw + 1)
    elif failure == "wrong_key":
        r = replace(r, provider_key=b"z" * 32)
    elif failure == "missing_acceptance":
        control.db.execute("UPDATE units SET verification='pending'")
        control.db.commit()
    else:

        def unavailable(*args, **kwargs):
            raise OSError("RPC unavailable")

        check.rpc.query = unavailable
    assert check(r, attempt) is False


@pytest.mark.parametrize(
    "field", ["quote_hash", "input_manifest_hash", "image_digest", "genesis_hash"]
)
def test_receipt_contract_substitution_rejected(gate, field):
    check, receipt, attempt, *_ = gate
    assert check(replace(receipt, **{field: b"z" * 32}), attempt) is False


@pytest.mark.parametrize("field", ["nonce", "usage_counter"])
def test_noncanonical_fixed_price_counters_rejected(gate, field):
    check, receipt, attempt, *_ = gate
    assert check(replace(receipt, **{field: 1}), attempt) is False


def test_rpc_read_crossing_attempt_expiry_is_rejected(gate):
    check, receipt, attempt, chain, auth, now, control, _ = gate
    control.db.execute("UPDATE units SET lease_until=101")
    control.db.commit()
    original = check.rpc.query

    def delayed(*args, **kwargs):
        now[0] = 102
        return original(*args, **kwargs)

    check.rpc.query = delayed
    assert check(receipt, attempt) is False

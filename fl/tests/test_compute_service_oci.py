from types import SimpleNamespace
import pytest
from flchain_fl.compute_service_oci import (
    ConfiguredOCIPort,
    configured_port,
    APPROVED_IMAGE,
)
from flchain_fl.compute_protocol import ComputeReceipt
from test_compute_protocol import vector


def test_configuration_refuses_unapproved_deployment_and_remote_keys():
    with pytest.raises(ValueError, match="local-dev"):
        configured_port(
            {"version": 1, "deployment": "production", "allow_dev_keys": True}
        )
    with pytest.raises(ValueError, match="local development RPC"):
        configured_port(
            {
                "version": 1,
                "deployment": "local-dev",
                "allow_dev_keys": True,
                "url": "wss://remote.example",
            }
        )


def test_receipt_reconciles_finalized_exact_intent_without_resubmission():
    receipt = ComputeReceipt.from_dict(vector()["receipt"])
    port = object.__new__(ConfiguredOCIPort)
    port._binding = lambda job, unit: port.units[(job, unit)]
    port._settlement_binding = port._binding
    sends = []
    unit = {"receipt_hash": receipt.receipt_id}
    port.relayer = SimpleNamespace(
        snapshot=lambda *a: {"units": {"0x" + receipt.unit_id.hex(): unit}},
        submit_receipt=lambda *a: sends.append(a),
    )
    intent = {
        "receipt": receipt.to_dict(),
        "signature": "0x" + "00" * 64,
        "receipt_id": receipt.receipt_id,
    }
    assert port.deliver_receipt(intent)
    assert not sends
    unit["receipt_hash"] = "0x" + "ab" * 32
    with pytest.raises(PermissionError, match="different authoritative"):
        port.deliver_receipt(intent)
    assert not sends
    intent["receipt_id"] = "0x" + "cd" * 32
    with pytest.raises(ValueError, match="digest mismatch"):
        port.deliver_receipt(intent)


@pytest.mark.parametrize(
    "state,deadline",
    [
        ("Offered", "submit_by"),
        ("Reserved", "submit_by"),
        ("Pending", "verify_by"),
        ("Disputed", "arbitrate_by"),
    ],
)
def test_timeout_states_request_financial_finalization_without_execution(
    state, deadline
):
    port = object.__new__(ConfiguredOCIPort)
    port._binding = lambda job, unit: port.units[(job, unit)]
    port._settlement_binding = port._binding
    binding = SimpleNamespace(
        chain_unit_id="0x" + "aa" * 32, reservation_id="old-reservation"
    )
    port.units = {("job", "unit"): binding}
    unit = {
        "state": state,
        "terms": {"submit_by": 100, "verify_by": 100, "arbitrate_by": 100},
    }
    writes = []
    port.relayer = SimpleNamespace(
        snapshot=lambda *a: {
            "block_hash": "head",
            "units": {binding.chain_unit_id: unit},
        }
    )
    port.substrate = SimpleNamespace(get_block_number=lambda _: 101)
    port._write_once = lambda j, u, a, send, **scope: writes.append(
        (j, u, a, scope["reservation_id"])
    )
    assert port.reconcile_settlement("job", "unit") is False
    assert writes == [("job", "unit", "finalize", "old-reservation")]


def test_unsupported_image_or_policy_never_requests_admission():
    for image, policy in [
        ("sha256:" + "aa" * 32, "sum-v0-v1"),
        ("sha256:" + APPROVED_IMAGE.split("sha256:")[1], "arbitrary-compute"),
    ]:
        port = object.__new__(ConfiguredOCIPort)
        port._binding = lambda job, unit: port.units[(job, unit)]
        port._settlement_binding = port._binding
        spec = SimpleNamespace(
            image_digest=image,
            verification_policy_id=policy,
            resource_profile=SimpleNamespace(gpu_count=0),
        )
        port.units = {("job", "unit"): SimpleNamespace(spec=spec)}
        with pytest.raises(ValueError, match="reviewed CPU"):
            port.prepare("owner", 1, "job", "unit")


@pytest.mark.parametrize(
    "service", ["Audit", "ProtocolFee", "ValidatorFee", "Risk", "Storage"]
)
def test_non_compute_services_cannot_execute_or_earn_fixture_attestation(service):
    port = object.__new__(ConfiguredOCIPort)
    port._binding = lambda job, unit: port.units[(job, unit)]
    port._settlement_binding = port._binding
    spec = SimpleNamespace(
        image_digest="sha256:" + APPROVED_IMAGE.split("sha256:")[1],
        verification_policy_id="sum-v0-v1",
        resource_profile=SimpleNamespace(gpu_count=0),
    )
    port.units = {("job", "unit"): SimpleNamespace(spec=spec)}
    port._chain_unit = lambda binding: {"terms": {"service": service}}
    with pytest.raises(PermissionError, match="service kind"):
        port.execute("job", "unit", 1, 100)
    with pytest.raises(PermissionError, match="service kind"):
        port.verify("job", "unit", "sha256:" + "aa" * 32)
    with pytest.raises(PermissionError, match="service kind"):
        port.receipt_intent("job", "unit", "sha256:" + "aa" * 32)


def test_cleanup_cursor_does_not_starve_later_expired_evidence(tmp_path):
    from flchain_fl.compute import SQLiteControlPlane

    control = SQLiteControlPlane(
        tmp_path / "control", clock=lambda: 100, authorization_reader=lambda _: None
    )
    epoch = control.acquire_coordinator("owner", 600)
    control.db.execute(
        "CREATE TABLE service_artifacts(reservation_id TEXT,manifest_hash TEXT,closed INTEGER,PRIMARY KEY(reservation_id,manifest_hash))"
    )
    for index in range(101):
        control.db.execute(
            "INSERT INTO service_artifacts VALUES(?,?,1)",
            ("reservation", f"{index:064x}"),
        )
    collected = []

    def cleanup(identifier, *, now):
        if identifier == f"{100:064x}":
            collected.append(identifier)
            return True
        return False

    port = object.__new__(ConfiguredOCIPort)
    port._binding = lambda job, unit: port.units[(job, unit)]
    port._settlement_binding = port._binding
    port.control, port.artifacts, port.clock = (
        control,
        SimpleNamespace(cleanup=cleanup),
        lambda: 100,
    )
    port.bindings = {}
    port.set_context("owner", epoch)
    port.maintenance()
    assert not collected
    port.maintenance()
    assert collected == [f"{100:064x}"]
    assert (
        control.db.execute("SELECT COUNT(*) FROM service_artifacts").fetchone()[0]
        == 100
    )
    control.close()


def test_lost_submission_response_preserves_durable_backoff(tmp_path):
    from flchain_fl.compute import SQLiteControlPlane

    control = SQLiteControlPlane(
        tmp_path / "control", clock=lambda: 100, authorization_reader=lambda _: None
    )
    epoch = control.acquire_coordinator("owner", 600)
    now = [100]
    calls = []

    def lost():
        calls.append(1)
        raise TimeoutError("response lost")

    port = object.__new__(ConfiguredOCIPort)
    port._binding = lambda job, unit: port.units[(job, unit)]
    port._settlement_binding = port._binding
    port.control, port.clock = control, lambda: now[0]
    port.set_context("owner", epoch)
    with pytest.raises(TimeoutError):
        port._write_once(
            "job", "unit", "receipt", lost, reservation_id="old-reservation"
        )
    # A new port instance reconstructs the same pending outward write.
    replacement = object.__new__(ConfiguredOCIPort)
    replacement.control, replacement.clock = control, lambda: now[0]
    replacement.set_context("owner", epoch)
    now[0] = 159
    replacement._write_once(
        "job", "unit", "receipt", lost, reservation_id="old-reservation"
    )
    assert len(calls) == 1
    now[0] = 160
    with pytest.raises(TimeoutError):
        replacement._write_once(
            "job", "unit", "receipt", lost, reservation_id="old-reservation"
        )
    assert len(calls) == 2
    control.close()


def test_expired_inventory_is_reprobed_then_reused(tmp_path, monkeypatch):
    import hashlib, json, sqlite3
    from flchain_fl.compute.inventory import NodeProfile
    import flchain_fl.compute_service_oci as module

    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE compute_inventory(node_id TEXT PRIMARY KEY,profile TEXT)")
    node = "local-" + hashlib.sha256(b"island").hexdigest()[:20]
    db.execute(
        "INSERT INTO compute_inventory VALUES(?,?)",
        (node, json.dumps({"measured_at": 0, "measurement_ttl": 1})),
    )
    control = SimpleNamespace(
        db=db,
        authorization_reader=lambda _: SimpleNamespace(
            provider_id="provider", maximum_raw=10
        ),
        authorize_unit=lambda *a: None,
    )
    resource = SimpleNamespace(gpu_count=0, cpus=1, ram_mib=64, architecture="amd64")
    image = "sha256:" + APPROVED_IMAGE.split("sha256:")[1]
    spec = SimpleNamespace(
        image_digest=image,
        resource_profile=resource,
        verification_policy_id="sum-v0-v1",
        tenant_id="t",
        trust_policy="identified",
    )
    binding = SimpleNamespace(
        spec=spec, island_id="island", reservation_id="r", submit_until=2000
    )
    port = object.__new__(ConfiguredOCIPort)
    port._binding = lambda job, unit: port.units[(job, unit)]
    port._settlement_binding = port._binding
    port.units = {("job", "unit"): binding}
    port.bindings = {"r": binding}
    port.control = control
    port.service_capacity = ()
    port.clock = lambda: 1000
    port.backend = SimpleNamespace(workspace_root=tmp_path)
    port._chain_unit = lambda b: {"terms": {"service": "Compute"}}
    port.substrate = SimpleNamespace(
        get_chain_finalised_head=lambda: "head",
        query=lambda *a, **k: SimpleNamespace(value=True),
    )
    port.admission = SimpleNamespace(refresh=lambda _: None)
    calls = []

    def measured(**kw):
        calls.append(kw)
        return NodeProfile(
            node,
            "island",
            "provider",
            "amd64",
            4,
            1024,
            0,
            "",
            0,
            "local",
            1,
            ("sum-v0-v1",),
            ("t",),
            (image,),
            1000,
            600,
        ), {}

    def registered(owner, epoch, profile):
        from dataclasses import asdict

        db.execute(
            "UPDATE compute_inventory SET profile=? WHERE node_id=?",
            (json.dumps(asdict(profile)), node),
        )

    monkeypatch.setattr(module, "probe_local_node", measured)
    port.inventory = SimpleNamespace(
        register_node=registered, reserve_gang=lambda *a: None
    )
    port.prepare("owner", 1, "job", "unit")
    port.prepare("owner", 1, "job", "unit")
    assert len(calls) == 1
    db.close()


def test_missing_finality_cannot_close_artifact_obligations():
    port = object.__new__(ConfiguredOCIPort)
    port._binding = lambda job, unit: port.units[(job, unit)]
    port._settlement_binding = port._binding
    calls = []
    port.substrate = SimpleNamespace(
        get_chain_finalised_head=lambda: None, query=lambda *a, **k: calls.append(k)
    )
    with pytest.raises(ConnectionError, match="retain evidence"):
        port._close_artifacts(SimpleNamespace())
    assert not calls


def test_verify_uses_measured_artifact_image_digest_not_spec_digest(tmp_path):
    from flchain_fl.compute_artifacts import LocalArtifactStore

    store = LocalArtifactStore(tmp_path / "artifacts")
    inp = store.publish(
        b"10 20 30",
        tenant="t",
        readers=("verifier",),
        obligations=(),
        retain_until=2000,
        safety_period=7,
    )
    wrong_image = "sha256:" + "9" * 64
    out = store.publish(
        b"60",
        tenant="t",
        readers=("verifier",),
        obligations=(),
        retain_until=2000,
        safety_period=7,
        environment_digest=wrong_image,
    )
    expected_image = "sha256:" + APPROVED_IMAGE.split("sha256:")[1]
    spec = SimpleNamespace(
        job_id="job",
        tenant_id="t",
        image_digest=expected_image,
        verification_policy_id="sum-v0-v1",
        resource_profile=SimpleNamespace(gpu_count=0),
    )
    binding = SimpleNamespace(
        spec=spec,
        unit_id="unit",
        reservation_id="r",
        input_manifest_hash="0x" + inp.manifest_hash,
        submit_until=2000,
    )
    port = object.__new__(ConfiguredOCIPort)
    port.artifacts = store
    port._binding = lambda job, unit: binding
    port._require_compute = lambda b: None
    port._obligations = lambda b: ("settlement",)
    port._track_artifact = lambda b, h: None
    obs = port.verify("job", "unit", "sha256:" + out.manifest_hash)
    assert obs.decision == "inconclusive"
    good_out = store.publish(
        b"60",
        tenant="t",
        readers=("verifier",),
        obligations=(),
        retain_until=2000,
        safety_period=7,
        environment_digest=expected_image,
    )
    assert port.verify("job", "unit", "sha256:" + good_out.manifest_hash).decision == "accepted"


def test_read_bounded_output_rejects_symlink_and_oversized(tmp_path):
    secret = tmp_path / "secret"
    secret.write_bytes(b"42")
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    (outputs / "result").symlink_to(secret)
    with pytest.raises((OSError, ValueError)):
        ConfiguredOCIPort._read_bounded_output(outputs, "result")
    (outputs / "result").unlink()
    (outputs / "result").write_bytes(b"x" * 100)
    with pytest.raises(ValueError):
        ConfiguredOCIPort._read_bounded_output(outputs, "result", limit=50)

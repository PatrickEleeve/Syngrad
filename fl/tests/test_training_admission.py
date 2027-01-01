from dataclasses import asdict, replace

import pytest
from flchain_fl.compute_distributed import IslandTrainingPolicy
from flchain_fl.training_admission import CommunicationBudget, workload_digest


def assess(b, **kwargs):
    return b.assess(
        **(
            {
                "upload_mbps": 10,
                "download_mbps": 20,
                "rtt_ms": 150,
                "measured_at": 100,
                "measurement_ttl": 60,
                "now": 101,
            }
            | kwargs
        )
    )


@pytest.mark.parametrize("mode", ["federated-sync", "federated-async"])
def test_home_link_accepts_full_updates_without_gang(mode):
    b = CommunicationBudget(mode, 10**6, 10**6, 4, 10, 200)
    assert assess(b)["status"] == "ADMITTED_ESTIMATE_ONLY"
    with pytest.raises(PermissionError, match="budget needs"):
        assess(replace(b, upload_bytes=10**10))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"upload_mbps": 0},
        {"upload_mbps": float("nan")},
        {"rtt_ms": float("inf")},
        {"now": True},
        {"measurement_ttl": 0},
        {"measured_at": 102},
        {"now": 160},
        {"lease_until": 102},
    ],
)
def test_invalid_stale_or_insufficient_measurements(kwargs):
    with pytest.raises((ValueError, PermissionError)):
        assess(CommunicationBudget("federated-sync", 1000, 1000, 1, 1, 200), **kwargs)


def fixture():
    c = {
        "workload": "byte-lm-ddp-train-v1",
        "device": "cpu",
        "dataset": {"name": "train.txt", "sha256": "a" * 64},
        "model": {"width": 8, "heads": 2, "layers": 1, "context": 4, "seed": 7},
        "training": {
            "steps": 2,
            "batch_size": 2,
            "learning_rate": 0.01,
            "max_grad_norm": 1,
        },
        "distributed": {
            "nodes": 2,
            "ranks_per_node": 1,
            "world_size": 2,
            "backend": "gloo",
            "parallelism": "ddp",
            "timeout_seconds": 60,
        },
    }
    b = CommunicationBudget(
        "ddp", 200000, 200000, 102, 1, 160, workload_sha256=workload_digest(c)
    )
    p = IslandTrainingPolicy(
        "island",
        ("a", "b"),
        ("island", "island"),
        "gang",
        200,
        100,
        60,
        2,
        10,
        "a" * 64,
        communication_budget=asdict(b),
    )
    return c, b, p


def test_slow_ddp_budget_binds_workload_and_timeout():
    c, b, p = fixture()
    assert p.validate_training(c, now=101) is p
    with pytest.raises(PermissionError, match="network does not qualify"):
        replace(p, communication_budget=None).validate_training(c, now=101)
    for changes in [
        {"mode": "federated-sync"},
        {"upload_bytes": 1},
        {"exchanges": 1},
        {"workload_sha256": "0" * 64},
        {"compute_seconds": 100},
    ]:
        with pytest.raises(PermissionError):
            replace(
                p, communication_budget=asdict(replace(b, **changes))
            ).validate_training(c, now=101)
    c["training"]["steps"] = 3
    with pytest.raises(PermissionError, match="bind"):
        p.validate_training(c, now=101)


def test_parameter_formula_matches_byte_lm():
    from flchain_fl.pretraining import ByteLM, LMConfig

    for width, layers, context in [(8, 1, 4), (16, 2, 8), (512, 4, 128)]:
        actual = sum(
            p.numel()
            for p in ByteLM(
                LMConfig(width=width, heads=2, layers=layers, context=context)
            ).parameters()
        )
        assert (
            actual
            == (512 + context) * width
            + layers * (12 * width**2 + 13 * width)
            + 2 * width
        )


def test_grpc_does_not_silently_enable_async_or_ddp(monkeypatch):
    from flchain_fl.aggregator import AggregatorWorkerService

    for mode in ["federated-async", "ddp", "async", "typo"]:
        monkeypatch.setenv("FLCHAIN_AGGREGATION_MODE", mode)
        with pytest.raises((PermissionError, ValueError)):
            AggregatorWorkerService()


def test_federated_mode_never_reads_island_policy(monkeypatch):
    from flchain_fl.aggregator import AggregatorWorkerService

    monkeypatch.setenv("FLCHAIN_DEPLOYMENT_MODE", "local")
    monkeypatch.setenv("FLCHAIN_AGGREGATION_MODE", "federated-sync")
    monkeypatch.setenv("FLCHAIN_DISTRIBUTED_POLICY", "invalid and low bandwidth")
    monkeypatch.setattr(
        IslandTrainingPolicy,
        "validate",
        lambda *a, **kw: pytest.fail("FL must not use gang admission"),
    )
    AggregatorWorkerService()


@pytest.mark.parametrize(
    "scope,cidrs,address",
    [
        ("public", (), "8.8.8.8"),
        ("private-island", ("0.0.0.0/0",), "8.8.8.8"),
        ("private-island", ("10.0.0.0/24",), "192.168.1.2"),
    ],
)
def test_slow_link_budget_never_grants_unreviewed_nat_or_public_fabric(
    scope, cidrs, address
):
    c, _, p = fixture()
    changed = replace(
        p,
        network_scope=scope,
        allowed_private_cidrs=cidrs,
        rendezvous_address=address,
        node_data_addresses=(address, "10.0.0.2"),
        docker_network="reviewed-fixture",
        interface="eth0",
    )
    with pytest.raises(PermissionError):
        changed.validate_training(c, now=101)


def test_household_asymmetry_uses_upload_budget_and_full_fallback():
    # A high advertised download rate cannot hide a saturated household uplink.
    b = CommunicationBudget("federated-sync", 10**7, 10**6, 4, 10, 200)
    assert (
        assess(b, upload_mbps=3, download_mbps=100)["status"]
        == "ADMITTED_ESTIMATE_ONLY"
    )
    with pytest.raises(PermissionError, match="budget needs"):
        assess(b, upload_mbps=0.5, download_mbps=1000)


@pytest.mark.parametrize(
    "section,field,bad_value",
    [
        ("distributed", "world_size", 1),
        ("distributed", "world_size", 0),
        ("distributed", "world_size", -2),
        ("distributed", "world_size", True),
        ("distributed", "world_size", False),
        ("distributed", "world_size", 2.0),
        ("model", "width", 0),
        ("model", "width", -8),
        ("model", "width", True),
        ("model", "layers", 0),
        ("model", "layers", -1),
        ("model", "layers", False),
        ("model", "context", 0),
        ("model", "context", -4),
        ("model", "context", True),
        ("training", "steps", 0),
        ("training", "steps", -1),
        ("training", "steps", True),
    ],
)
def test_validate_ddp_rejects_invalid_world_size_model_or_steps(
    section, field, bad_value
):
    c, b, _ = fixture()
    c[section][field] = bad_value
    bound = replace(b, workload_sha256=workload_digest(c))
    with pytest.raises(ValueError):
        bound.validate_ddp(c)

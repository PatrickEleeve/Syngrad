import pytest
from flchain_fl.general_lm_capacity import GIB, estimate


def test_7b_does_not_fit_two_24g_fp32_or_current_checkpoint_limits():
    r = estimate(
        parameters=7_000_000_000,
        world_size=2,
        parallelism="fsdp",
        gpu_bytes=24 * GIB,
        host_bytes=128 * GIB,
    )
    assert r["per_gpu_state_lower_bound_bytes"] == 56_000_000_000
    assert r["full_snapshot_lower_bound_bytes"] == 84_000_000_000
    assert set(r["blockers"]) == {
        "gpu_training_state",
        "host_full_state",
        "resume_snapshot_limit",
        "verifier_snapshot_limit",
    }
    assert r["status"] == "BLOCKED" and r["paid_eligible"] is False


def test_more_gpus_do_not_shard_the_current_full_checkpoint():
    r = estimate(
        parameters=7_000_000_000,
        world_size=8,
        parallelism="fsdp",
        gpu_bytes=80 * GIB,
        host_bytes=1024 * GIB,
    )
    assert "gpu_training_state" not in r["blockers"]
    assert "resume_snapshot_limit" in r["blockers"]
    assert "verifier_snapshot_limit" in r["blockers"]


def test_small_profile_never_becomes_admission_or_paid_eligibility():
    r = estimate(
        parameters=1_000_000,
        world_size=2,
        parallelism="ddp",
        gpu_bytes=24 * GIB,
        host_bytes=64 * GIB,
    )
    assert r["status"] == "REQUIRES_MEASUREMENT"
    assert not r["blockers"] and r["unmeasured"] and not r["paid_eligible"]


def test_ddp_replicates_state_while_fsdp_shards_state_only():
    args = {
        "parameters": 1_000_001,
        "world_size": 3,
        "gpu_bytes": 24 * GIB,
        "host_bytes": 64 * GIB,
    }
    a = estimate(**args, parallelism="ddp")
    b = estimate(**args, parallelism="fsdp")
    assert a["per_gpu_state_lower_bound_bytes"] == 16_000_016
    assert b["per_gpu_state_lower_bound_bytes"] == 5_333_339
    assert a["full_snapshot_lower_bound_bytes"] == b["full_snapshot_lower_bound_bytes"]


@pytest.mark.parametrize("value", [0, -1, True, 1.1, float("inf")])
def test_reject_invalid_counts(value):
    with pytest.raises(ValueError):
        estimate(
            parameters=value,
            world_size=2,
            parallelism="fsdp",
            gpu_bytes=24 * GIB,
            host_bytes=64 * GIB,
        )


def test_generic_gpu_qualification_cannot_select_a_funded_workload():
    from flchain_fl.compute_workloads import builtin_registry

    registry = builtin_registry(
        "example/runtime@sha256:" + "a" * 64, device="cuda", architecture="amd64"
    )
    for name in ("general-lm-ddp-train-v1", "general-lm-fsdp-train-v1"):
        with pytest.raises(ValueError, match="not installed"):
            registry.resolve(name)

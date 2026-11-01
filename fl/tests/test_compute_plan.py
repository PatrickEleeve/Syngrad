import pytest
from flchain_fl.compute_plan import (
    ComputeNode,
    ComputeRequest,
    Assignment,
    InsufficientCapacity,
    plan_placement,
)


def node(name, **kwargs):
    return ComputeNode(name, 8, 32000, 2, 24000, "cuda-a", **kwargs)


def request(**kwargs):
    return ComputeRequest(2, 4, 16000, 2, 20000, "cuda-a", **kwargs)


def test_gang_placement_requires_known_fabric():
    with pytest.raises(InsufficientCapacity):
        plan_placement(request(), [node("a"), node("b")])
    nodes = [node("b", fabric="rack-1"), node("a", fabric="rack-1")]
    assert plan_placement(request(), nodes) == (Assignment("a", 1), Assignment("b", 1))
    assert plan_placement(request(), nodes[::-1]) == plan_placement(request(), nodes)


def test_independent_work_can_span_fabrics():
    assert (
        len(plan_placement(request(tightly_coupled=False), [node("a"), node("b")])) == 2
    )


def test_resources_readiness_and_duplicate_inventory():
    with pytest.raises(InsufficientCapacity):
        plan_placement(request(), [node("a", ready=False), node("b")])
    with pytest.raises(ValueError, match="duplicate"):
        plan_placement(request(), [node("a"), node("a")])
    with pytest.raises(InsufficientCapacity):
        plan_placement(ComputeRequest(1, 4, 1000, 1, 30000, "cuda-a"), [node("a")])
    with pytest.raises(InsufficientCapacity):
        plan_placement(ComputeRequest(1, 4, 1000, 1, 20000, "other"), [node("a")])
    with pytest.raises(InsufficientCapacity):
        plan_placement(ComputeRequest(1, 20, 1000), [node("a")])
    with pytest.raises(InsufficientCapacity):
        plan_placement(ComputeRequest(1, 2, 40000), [node("a")])


def test_single_host_unknown_fabric_is_usable():
    assert plan_placement(
        ComputeRequest(2, 2, 1000, 1, 20000, "cuda-a"), [node("a")]
    ) == (Assignment("a", 2),)


@pytest.mark.parametrize("replicas", [0, -1, True, 1.5])
def test_invalid_requests(replicas):
    with pytest.raises(ValueError):
        ComputeRequest(replicas, 1, 1000)

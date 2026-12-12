import itertools

import pytest

from flchain_fl.step_reexec import TieOverflowError
from flchain_fl.transcript_audit import continuous_rollout_search


HYPER = {"optimizer": "SGD", "learning_rate": 0.1}


def entries(claims=(0.2, 1.3, 2.7)):
    return [dict(index=i, state_before=[0.0], state_after=[claim],
                 optimizer_before=[0.0], optimizer_after=[0.0], batch=[])
            for i, claim in enumerate(claims)]


def test_exact_minimax_matches_brute_force_over_125_paths():
    class Branching:
        def step_candidates_with_optimizer(self, *, state_before, **kwargs):
            return [([state_before[0] + delta], [0.0], ()) for delta in range(5)]

    claimed = (0.2, 1.3, 2.7)
    brute = min(max(abs(sum(path[:depth + 1]) - claimed[depth]) for depth in range(3))
                for path in itertools.product(range(5), repeat=3))
    result = continuous_rollout_search(Branching(), entries(claimed), HYPER)
    assert result.deviation == pytest.approx(brute)
    assert not result.guided
    assert result.expansions <= 31
    assert result.replays == 5 * result.expansions


def test_equal_priority_uses_insertion_order_and_enforces_expansion_budget():
    calls = []

    class Branching:
        def step_candidates_with_optimizer(self, *, state_before, **kwargs):
            calls.append(state_before)
            return [([i / 4, 1.0], [0.0], ()) for i in range(-4, 5)]

    window = entries((0, 0, 0))
    for entry in window:
        entry["state_before"] = entry["state_after"] = [0.0, 0.0]
    with pytest.raises(ValueError, match="expansion budget exceeded"):
        continuous_rollout_search(Branching(), window, HYPER)
    assert len(calls) == 64
    assert calls[1:10] == [[i / 4, 1.0] for i in range(-4, 5)]


def test_epsilon_cutoff_is_rejecting_lower_bound_not_exact_value():
    class Drift:
        def step_candidates_with_optimizer(self, *, state_before, **kwargs):
            return [([state_before[0] + 1], [0.0], ())]

    exact = continuous_rollout_search(Drift(), entries((0, 0, 0)), HYPER)
    cutoff = continuous_rollout_search(Drift(), entries((0, 0, 0)), HYPER, epsilon=0.1)
    assert 0.1 < cutoff.deviation <= exact.deviation
    assert cutoff.expansions == 1
    assert exact.deviation == 3


@pytest.mark.parametrize("claim", [0.0, 1.0])
def test_guided_children_propagate_and_mark_result(claim):
    class Guided:
        def step_candidates_with_optimizer(self, **kwargs):
            raise TieOverflowError("overflow", primary=[0.0], routed=[True],
                                   candidates=[([0.0], [0.0], ())])

    result = continuous_rollout_search(Guided(), entries((claim,) * 3), HYPER)
    assert result.guided
    assert result.deviation == claim
    assert result.expansions == result.replays == 3


def test_guided_overflow_without_candidates_stays_unavailable():
    class Unknown:
        def step_candidates_with_optimizer(self, **kwargs):
            raise TieOverflowError("too many ties", primary=[0.0], routed=[True])

    with pytest.raises(TieOverflowError, match="too many ties"):
        continuous_rollout_search(Unknown(), entries(), HYPER)


def test_empty_candidates_and_nonfinite_state_never_pass():
    class Empty:
        def step_candidates_with_optimizer(self, **kwargs):
            return []

    with pytest.raises(ValueError, match="no rollout candidates"):
        continuous_rollout_search(Empty(), entries(), HYPER)

    class Nonfinite:
        def step_candidates_with_optimizer(self, **kwargs):
            return [([float("nan")], [0.0], ())]

    with pytest.raises(ValueError, match="non-finite"):
        continuous_rollout_search(Nonfinite(), entries(), HYPER)


def test_deduplication_preserves_signed_zero_bits():
    class Signed:
        def step_candidates_with_optimizer(self, **kwargs):
            return [([0.0], [0.0], ()), ([-0.0], [0.0], ())] * 3

    result = continuous_rollout_search(Signed(), entries((0, 0, 0)), HYPER)
    assert result.expansions == 7
    assert result.replays == 42


@pytest.mark.parametrize("epsilon", [-1, float("inf"), float("nan")])
def test_invalid_epsilon_is_unavailable(epsilon):
    with pytest.raises(ValueError, match="epsilon"):
        continuous_rollout_search(None, entries(), HYPER, epsilon=epsilon)

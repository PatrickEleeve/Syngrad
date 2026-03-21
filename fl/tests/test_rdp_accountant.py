"""Tests for the RDPAccountant class in flchain_fl.dp."""

import pytest

from flchain_fl.dp import RDPAccountant


class TestRDPEpsilonIncreasesWithSteps:
    """Multiple record_step calls should cause epsilon to grow."""

    def test_rdp_epsilon_increases_with_steps(self):
        accountant = RDPAccountant()
        delta = 1e-5
        sigma = 1.0

        epsilons = []
        for _ in range(10):
            accountant.record_step(sigma=sigma)
            epsilons.append(accountant.get_epsilon(delta))

        # Each successive epsilon must be strictly larger than the previous.
        for i in range(1, len(epsilons)):
            assert epsilons[i] > epsilons[i - 1], (
                f"epsilon did not increase at step {i}: {epsilons[i - 1]} -> {epsilons[i]}"
            )

    def test_epsilon_is_positive_after_one_step(self):
        accountant = RDPAccountant()
        accountant.record_step(sigma=1.0)
        eps = accountant.get_epsilon(delta=1e-5)
        assert eps > 0.0

    def test_steps_counter_tracks_correctly(self):
        accountant = RDPAccountant()
        assert accountant.steps == 0
        for i in range(5):
            accountant.record_step(sigma=1.0)
            assert accountant.steps == i + 1


class TestRDPTighterThanSimple:
    """RDP epsilon should be less than naive per-step composition."""

    def test_rdp_tighter_than_simple(self):
        """Compute per-step (epsilon, delta)-DP and compose naively via n steps.

        Under basic composition, running n copies of an (eps_0, delta_0)-DP
        mechanism yields (n * eps_0, n * delta_0)-DP.  The RDP accountant
        should produce a tighter bound by optimizing over alpha orders.
        """
        sigma = 1.0
        delta = 1e-5
        num_steps = 50

        # RDP accounting across all steps.
        accountant = RDPAccountant()
        for _ in range(num_steps):
            accountant.record_step(sigma=sigma)
        rdp_eps = accountant.get_epsilon(delta)

        # Simple composition baseline: compute per-step (epsilon, delta)-DP
        # using the same RDP machinery for 1 step, then multiply by n.
        single = RDPAccountant()
        single.record_step(sigma=sigma)
        per_step_eps = single.get_epsilon(delta / num_steps)
        simple_eps = num_steps * per_step_eps

        assert rdp_eps < simple_eps, (
            f"RDP epsilon ({rdp_eps:.4f}) should be tighter than simple composition ({simple_eps:.4f})"
        )


class TestSubsamplingReducesEpsilon:
    """A smaller sampling rate should produce less epsilon."""

    def test_subsampling_reduces_epsilon(self):
        delta = 1e-5
        sigma = 1.0
        num_steps = 20

        # Full-batch (sampling_rate=1.0)
        full_accountant = RDPAccountant()
        for _ in range(num_steps):
            full_accountant.record_step(sigma=sigma, sampling_rate=1.0)
        eps_full = full_accountant.get_epsilon(delta)

        # Subsampled (sampling_rate=0.01)
        sub_accountant = RDPAccountant()
        for _ in range(num_steps):
            sub_accountant.record_step(sigma=sigma, sampling_rate=0.01)
        eps_sub = sub_accountant.get_epsilon(delta)

        assert eps_sub < eps_full, (
            f"Subsampled epsilon ({eps_sub:.4f}) should be less than full-batch ({eps_full:.4f})"
        )

    def test_smaller_sampling_rate_means_less_epsilon(self):
        delta = 1e-5
        sigma = 1.0
        num_steps = 10

        epsilons = []
        for rate in [1.0, 0.5, 0.1, 0.01]:
            acc = RDPAccountant()
            for _ in range(num_steps):
                acc.record_step(sigma=sigma, sampling_rate=rate)
            epsilons.append(acc.get_epsilon(delta))

        # epsilons should be in strictly decreasing order
        for i in range(1, len(epsilons)):
            assert epsilons[i] < epsilons[i - 1], (
                f"Epsilon at rate index {i} should be smaller: {epsilons}"
            )


class TestCanContinueRespectsBudget:
    """can_continue should return False when the budget is exhausted."""

    def test_can_continue_respects_budget(self):
        target_epsilon = 1.0
        delta = 1e-5
        sigma = 0.5  # Low sigma => fast epsilon accumulation

        accountant = RDPAccountant()

        # Initially, budget is not exhausted.
        assert accountant.can_continue(target_epsilon, delta) is True

        # Record many steps until budget is exhausted.
        for _ in range(1000):
            accountant.record_step(sigma=sigma)
            if not accountant.can_continue(target_epsilon, delta):
                break

        assert accountant.can_continue(target_epsilon, delta) is False

    def test_can_continue_true_with_generous_budget(self):
        accountant = RDPAccountant()
        accountant.record_step(sigma=1.0)
        # Very generous budget -- should still have room.
        assert accountant.can_continue(target_epsilon=1000.0, delta=1e-5) is True


class TestRemainingBudgetDecreases:
    """remaining_budget should decrease with each step."""

    def test_remaining_budget_decreases(self):
        target_epsilon = 10.0
        delta = 1e-5
        sigma = 1.0

        accountant = RDPAccountant()
        prev_remaining = accountant.remaining_budget(target_epsilon, delta)

        for _ in range(5):
            accountant.record_step(sigma=sigma)
            current_remaining = accountant.remaining_budget(target_epsilon, delta)
            assert current_remaining < prev_remaining, (
                f"Remaining budget did not decrease: {prev_remaining} -> {current_remaining}"
            )
            prev_remaining = current_remaining

    def test_remaining_budget_goes_negative_when_exhausted(self):
        target_epsilon = 0.5
        delta = 1e-5
        sigma = 0.3

        accountant = RDPAccountant()
        for _ in range(500):
            accountant.record_step(sigma=sigma)

        remaining = accountant.remaining_budget(target_epsilon, delta)
        assert remaining < 0.0, f"Expected negative remaining budget, got {remaining}"

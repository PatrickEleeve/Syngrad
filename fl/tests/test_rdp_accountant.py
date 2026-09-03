"""Tests for the RDPAccountant class in flchain_fl.dp."""

import math

import pytest

from flchain_fl.dp import DEFAULT_ALPHAS, RDPAccountant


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


class TestSubsampledRdpIsConservative:
    """The subsampled-Gaussian bound must over-estimate (never under-count)
    the true privacy spend, and must stay finite and monotonic in steps.

    Regression guard for the under-counting bug: the old accountant used only
    the leading-order ``q^2 * alpha / (2 sigma^2)`` term, which reports *less*
    spend than the true subsampled-Gaussian RDP, silently overspending budget.
    """

    QS = (0.001, 0.01, 0.1, 0.5)
    SIGMAS = (0.5, 1.0, 2.0)

    def test_finite_and_monotonic_in_steps(self):
        delta = 1e-5
        for q in self.QS:
            for sigma in self.SIGMAS:
                acc = RDPAccountant()
                prev = -math.inf
                for _ in range(25):
                    acc.record_step(sigma=sigma, sampling_rate=q)
                    eps = acc.get_epsilon(delta)
                    assert math.isfinite(eps), (
                        f"epsilon not finite (q={q}, sigma={sigma})"
                    )
                    assert eps > prev, (
                        f"epsilon not strictly increasing (q={q}, sigma={sigma}): "
                        f"{prev} -> {eps}"
                    )
                    prev = eps

    def test_at_least_as_conservative_as_opacus(self):
        # Cross-check against Opacus when available. The dedicated privacy CI
        # job pre-imports this exact module/API, so a skip there cannot pass.
        rdp_analysis = pytest.importorskip("opacus.accountants.analysis.rdp")
        compute_rdp = rdp_analysis.compute_rdp
        get_privacy_spent = rdp_analysis.get_privacy_spent

        delta = 1e-5
        fractional_orders = [1 + x / 10.0 for x in range(1, 100)]
        orders = sorted(set(fractional_orders).union(DEFAULT_ALPHAS))
        for q in self.QS:
            for sigma in self.SIGMAS:
                for steps in (1, 10, 50):
                    acc = RDPAccountant()
                    for _ in range(steps):
                        acc.record_step(sigma=sigma, sampling_rate=q)
                    ours = acc.get_epsilon(delta)

                    rdp = compute_rdp(
                        q=q, noise_multiplier=sigma, steps=steps, orders=orders
                    )
                    ref_eps, _ = get_privacy_spent(orders=orders, rdp=rdp, delta=delta)

                    assert ours + 1e-9 >= ref_eps, (
                        f"accountant under-counts vs Opacus (q={q}, sigma={sigma}, "
                        f"steps={steps}): ours={ours:.6f} < opacus={ref_eps:.6f}"
                    )

    def test_q_near_one_does_not_undercount_full_batch(self):
        # q = 0.999 must spend essentially as much as full-batch (q = 1.0),
        # not collapse to the tiny leading-order term.
        delta = 1e-5
        sigma = 1.0
        near = RDPAccountant()
        full = RDPAccountant()
        for _ in range(20):
            near.record_step(sigma=sigma, sampling_rate=0.999)
            full.record_step(sigma=sigma, sampling_rate=1.0)
        eps_near = near.get_epsilon(delta)
        eps_full = full.get_epsilon(delta)
        assert eps_near == pytest.approx(eps_full, rel=0.05), (
            f"q=0.999 ({eps_near:.4f}) should track full-batch ({eps_full:.4f})"
        )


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


class TestInvalidPrivacyInputsFailClosed:
    @pytest.mark.parametrize("sigma", [0.0, -1.0, float("nan"), float("inf")])
    def test_invalid_sigma_is_rejected_without_mutating_state(self, sigma):
        accountant = RDPAccountant()
        before = accountant.state_dict()

        with pytest.raises(ValueError, match="sigma"):
            accountant.record_step(sigma=sigma, sampling_rate=0.1)

        assert accountant.state_dict() == before

    @pytest.mark.parametrize(
        "alphas",
        [
            None,
            "2,3",
            (),
            (1.0, 2.0),
            (2.0, 2.0),
            (3.0, 2.0),
            (2.0, float("nan")),
            (2.0, float("inf")),
            (2.0, 513.0),
            (2.0, True),
            (2.0, "3"),
        ],
    )
    def test_invalid_alpha_orders_are_rejected(self, alphas):
        with pytest.raises(ValueError, match="alphas"):
            RDPAccountant(alphas)

    def test_numeric_failure_does_not_partially_charge_alpha_vector(self):
        accountant = RDPAccountant((2.0, 512.0))
        before = accountant.state_dict()

        with pytest.raises(ValueError, match="numeric range"):
            accountant.record_step(sigma=1e-308, sampling_rate=1.0)

        assert accountant.state_dict() == before

    @pytest.mark.parametrize("additional_steps", [-1, 1.5, True])
    def test_projected_steps_must_be_non_negative_integers(self, additional_steps):
        with pytest.raises(ValueError, match="additional_steps"):
            RDPAccountant().projected_epsilon(
                additional_steps=additional_steps,
                sigma=1.0,
                delta=1e-5,
            )

    @pytest.mark.parametrize("sampling_rate", [float("nan"), float("inf"), -0.1, 0.0])
    def test_projected_epsilon_charges_invalid_sampling_as_full_batch(
        self, sampling_rate
    ):
        accountant = RDPAccountant()
        projected = accountant.projected_epsilon(
            additional_steps=1,
            sigma=1.0,
            delta=1e-5,
            sampling_rate=sampling_rate,
        )
        full_batch = accountant.projected_epsilon(
            additional_steps=1,
            sigma=1.0,
            delta=1e-5,
            sampling_rate=1.0,
        )

        assert projected == full_batch

    @pytest.mark.parametrize("sampling_rate", [False, True, "0.1"])
    def test_sampling_rate_rejects_non_real_values(self, sampling_rate):
        accountant = RDPAccountant()

        with pytest.raises(ValueError, match="sampling_rate"):
            accountant.record_step(sigma=1.0, sampling_rate=sampling_rate)

    @pytest.mark.parametrize("delta", [float("nan"), float("inf"), 0.0, 1.0, 2.0])
    def test_invalid_delta_returns_infinite_epsilon(self, delta):
        accountant = RDPAccountant()

        assert math.isinf(accountant.get_epsilon(delta))

    def test_conversion_never_returns_negative_epsilon(self):
        assert RDPAccountant._rdp_to_dp(0.0, 2.0, 0.9) == 0.0

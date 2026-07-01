from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import secrets

# Width of the genuine random DP noise seed committed on-chain.
DP_SEED_BYTES = 32


def gaussian_from_seed(seed: bytes, mean: float, std: float) -> float:
    """Deterministically derive one Gaussian sample from a 32-byte seed.

    Uses a SHA-256 counter stream to produce two uniforms + the Box-Muller
    transform. Because it is a pure function of ``(seed, mean, std)``, an
    auditor who learns the committed seed (and the public sigma / clip bound)
    can reproduce the exact DP noise during audit re-execution — which the old
    `%.6f`-rounded, independently-drawn noise made impossible.
    """

    def _uniform(counter: int) -> float:
        block = hashlib.sha256(seed + counter.to_bytes(8, "big")).digest()
        # 53-bit mantissa from the first 8 bytes -> uniform in (0, 1).
        val = (int.from_bytes(block[:8], "big") >> 11) / (1 << 53)
        return val or 1e-308

    u1 = _uniform(0)
    u2 = _uniform(1)
    z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
    return mean + std * z


@dataclass(slots=True)
class DifferentialPrivacy:
    max_gradient_norm: float
    sigma: float

    def noise_std(self) -> float:
        return self.sigma * max(self.max_gradient_norm, 1e-9)

    def privatize_norm(self, gradient_norm: float) -> tuple[float, bytes]:
        """Clip the norm and add calibrated Gaussian noise.

        Returns ``(privatized_norm, seed)`` where ``seed`` is a genuine 256-bit
        random value that DETERMINISTICALLY produced the noise. The on-chain
        ``dp_noise_commitment`` is taken over this seed, so the attestation is
        actually reproducible at audit time (unlike the previous low-entropy
        ``H(nonce:clipped:sigma:noise)`` seed derived *from* the noise).
        """
        clipped = max(0.0, min(gradient_norm, self.max_gradient_norm))
        seed = secrets.token_bytes(DP_SEED_BYTES)
        noise = gaussian_from_seed(seed, 0.0, self.noise_std())
        privatized = max(0.0, clipped + noise)
        return privatized, seed


def reproduce_privatized_norm(
    dp_noise_seed: bytes,
    *,
    dp_sigma: float,
    max_gradient_norm: float,
    clipped_norm: float,
) -> float:
    """Recompute the privatized norm an honest worker would have produced.

    Pure function of the committed DP seed plus public parameters, so an auditor
    that re-derives ``clipped_norm`` (by re-executing the worker's clipped
    gradient statistic) can reproduce the exact noised value and compare it to
    the worker's submission. This is the gradient-statistic half of the DP audit
    re-execution (see ``dp_audit.audit_dp_attestation``).
    """
    std = dp_sigma * max(max_gradient_norm, 1e-9)
    noise = gaussian_from_seed(dp_noise_seed, 0.0, std)
    return max(0.0, clipped_norm + noise)


@dataclass(slots=True)
class DPConfig:
    """DP-SGD configuration for Opacus-backed per-sample gradient privacy."""

    max_grad_norm: float = 1.0        # per-sample clipping bound C
    noise_multiplier: float = 1.1     # sigma (fallback when target_epsilon is None)
    target_epsilon: float | None = 8.0
    target_delta: float = 1e-5
    accountant_type: str = "rdp"      # RDP gives tighter bounds than basic composition


def attach_dp_to_model(model, optimizer, data_loader, config: DPConfig, *, epochs: int = 1):
    """Wrap a PyTorch ``model``/``optimizer``/``data_loader`` with Opacus DP-SGD.

    This is the real per-sample-clipping DP-SGD training path (distinct from the
    scalar-norm attestation in :class:`DifferentialPrivacy`, which is what the
    VSS layer commits to). Opacus is imported lazily so this module stays free of
    a hard torch/opacus dependency for the lightweight code paths.

    Returns ``(model, optimizer, data_loader, privacy_engine)``. Use
    ``privacy_engine.get_epsilon(delta)`` to read the spent budget.
    """
    from opacus import PrivacyEngine  # lazy: heavy optional dependency

    privacy_engine = PrivacyEngine(accountant=config.accountant_type)
    if config.target_epsilon is not None:
        model, optimizer, data_loader = privacy_engine.make_private_with_epsilon(
            module=model,
            optimizer=optimizer,
            data_loader=data_loader,
            epochs=epochs,
            target_epsilon=config.target_epsilon,
            target_delta=config.target_delta,
            max_grad_norm=config.max_grad_norm,
        )
    else:
        model, optimizer, data_loader = privacy_engine.make_private(
            module=model,
            optimizer=optimizer,
            data_loader=data_loader,
            noise_multiplier=config.noise_multiplier,
            max_grad_norm=config.max_grad_norm,
        )
    return model, optimizer, data_loader, privacy_engine


# Default alpha orders for RDP moments accounting.
#
# Integer orders are required for the closed-form subsampled-Gaussian binomial
# bound below (the moment-generating function of the sampled Gaussian mechanism
# only has a tractable closed form at integer orders). Using a dense integer
# grid keeps the (epsilon, delta) conversion close to the optimum while
# guaranteeing the bound stays an over-estimate of the true privacy loss.
DEFAULT_ALPHAS: tuple[float, ...] = tuple(float(a) for a in range(2, 65))


class RDPAccountant:
    """Renyi Differential Privacy moments accountant.

    Tracks cumulative RDP epsilon at multiple Renyi orders (alphas) and
    converts to standard (epsilon, delta)-DP using the optimal conversion
    formula.

    RDP formulas used:
      - Per-step at order alpha for the Gaussian mechanism:
            epsilon(alpha) = alpha / (2 * sigma^2)
      - With Poisson subsampling at rate q, the *full* Mironov et al. (2019)
        upper bound on the Renyi divergence of the Sampled Gaussian Mechanism
        is used instead of the leading-order ``q^2 * alpha / (2 sigma^2)``
        term, which under-counts privacy spend (and silently overspends the
        budget) for anything but the smallest sampling rates.
      - RDP to (epsilon, delta)-DP conversion (optimize over alpha):
            epsilon = rdp_epsilon - log(delta) / (alpha - 1) + log(1 - 1/alpha)

    Reference: I. Mironov, K. Talwar, L. Zhang, "Renyi Differential Privacy of
    the Sampled Gaussian Mechanism", 2019 (the integer-order binomial bound).
    The same bound underlies Opacus's ``RDPAccountant``; this implementation is
    a dependency-free reimplementation that is provably conservative relative to
    it (it omits the tighter fractional orders, so its reported epsilon is an
    upper bound on Opacus's).
    """

    def __init__(self, alphas: tuple[float, ...] | list[float] = DEFAULT_ALPHAS) -> None:
        self.alphas: tuple[float, ...] = tuple(alphas)
        # Cumulative RDP epsilon at each alpha order.
        self._rdp_epsilons: list[float] = [0.0] * len(self.alphas)
        self._steps: int = 0

    @property
    def steps(self) -> int:
        """Total number of steps recorded so far."""
        return self._steps

    @property
    def rdp_epsilons(self) -> list[float]:
        """Current cumulative RDP epsilon at each alpha order."""
        return list(self._rdp_epsilons)

    # ------------------------------------------------------------------
    # Core accounting
    # ------------------------------------------------------------------

    @staticmethod
    def _gaussian_rdp(alpha: float, sigma: float) -> float:
        """Per-step RDP epsilon at order *alpha* for the Gaussian mechanism.

        For the Gaussian mechanism with noise multiplier *sigma*:
            epsilon(alpha) = alpha / (2 * sigma^2)
        """
        if sigma <= 0.0:
            return float("inf")
        return alpha / (2.0 * sigma * sigma)

    @staticmethod
    def _subsampled_gaussian_rdp(alpha: float, sigma: float, sampling_rate: float) -> float:
        """Per-step RDP epsilon for the subsampled Gaussian mechanism.

        Implements the full integer-order binomial upper bound of Mironov et al.
        (2019) on the Renyi divergence of the Sampled Gaussian Mechanism::

            R_alpha <= 1/(alpha-1) *
                log( sum_{k=0}^{alpha} C(alpha, k) (1-q)^{alpha-k} q^k
                                       * exp( (k^2 - k) / (2 sigma^2) ) )

        rather than the leading-order ``q^2 * alpha / (2 sigma^2)`` term, which
        materially under-counts privacy spend as ``q`` grows toward 1. The sum
        is evaluated in log-space (log-sum-exp) for numerical stability.

        At ``q == 1`` only the ``k == alpha`` term survives and the bound
        collapses to the exact Gaussian RDP ``alpha / (2 sigma^2)``, so the
        ``q ~ 1`` boundary is handled correctly without a special case.
        """
        if sigma <= 0.0:
            return float("inf")
        q = sampling_rate
        if q <= 0.0:
            return 0.0
        if q >= 1.0:
            return RDPAccountant._gaussian_rdp(alpha, sigma)

        # The closed-form bound is defined for integer orders; round up to the
        # next integer (RDP is monotonic in the order, so this stays an upper
        # bound) when a non-integer alpha is supplied via a custom order set.
        a_int = int(alpha) if float(alpha).is_integer() else int(math.ceil(alpha))
        if a_int < 2:
            a_int = 2

        log_q = math.log(q)
        log_1mq = math.log1p(-q)
        two_sigma_sq = 2.0 * sigma * sigma

        log_terms: list[float] = []
        for k in range(a_int + 1):
            log_binom = (
                math.lgamma(a_int + 1)
                - math.lgamma(k + 1)
                - math.lgamma(a_int - k + 1)
            )
            log_term = (
                log_binom
                + (a_int - k) * log_1mq
                + k * log_q
                + (k * k - k) / two_sigma_sq
            )
            log_terms.append(log_term)

        log_a = RDPAccountant._log_sum_exp(log_terms)
        return log_a / (a_int - 1.0)

    @staticmethod
    def _log_sum_exp(values: list[float]) -> float:
        """Numerically stable ``log(sum(exp(values)))``."""
        finite = [v for v in values if v != float("-inf")]
        if not finite:
            return float("-inf")
        m = max(finite)
        if m == float("inf"):
            return float("inf")
        total = 0.0
        for v in values:
            total += math.exp(v - m)
        return m + math.log(total)

    def record_step(self, sigma: float, sampling_rate: float = 1.0) -> None:
        """Record one DP-SGD step and accumulate RDP epsilon.

        Parameters
        ----------
        sigma:
            Noise multiplier for this step (noise_std / clipping_norm).
        sampling_rate:
            Poisson subsampling rate q = batch_size / dataset_size.
            When 1.0 (the default), no subsampling amplification is applied.
        """
        sampling_rate = max(0.0, min(sampling_rate, 1.0))
        for i, alpha in enumerate(self.alphas):
            if sampling_rate >= 1.0:
                step_eps = self._gaussian_rdp(alpha, sigma)
            else:
                step_eps = self._subsampled_gaussian_rdp(alpha, sigma, sampling_rate)
            self._rdp_epsilons[i] += step_eps
        self._steps += 1

    def projected_epsilon(
        self,
        *,
        additional_steps: int,
        sigma: float,
        delta: float,
        sampling_rate: float = 1.0,
    ) -> float:
        """Return epsilon after hypothetically adding more Gaussian steps."""
        if additional_steps <= 0:
            return self.get_epsilon(delta)
        sampling_rate = max(0.0, min(sampling_rate, 1.0))
        best_epsilon = float("inf")
        for rdp_eps, alpha in zip(self._rdp_epsilons, self.alphas):
            if sampling_rate >= 1.0:
                step_eps = self._gaussian_rdp(alpha, sigma)
            else:
                step_eps = self._subsampled_gaussian_rdp(alpha, sigma, sampling_rate)
            candidate = self._rdp_to_dp(
                rdp_eps + additional_steps * step_eps,
                alpha,
                delta,
            )
            if candidate < best_epsilon:
                best_epsilon = candidate
        return best_epsilon

    # ------------------------------------------------------------------
    # Conversion to (epsilon, delta)-DP
    # ------------------------------------------------------------------

    @staticmethod
    def _rdp_to_dp(rdp_epsilon: float, alpha: float, delta: float) -> float:
        """Convert a single (alpha, rdp_epsilon) pair to (epsilon, delta)-DP.

        Uses the tight conversion:
            epsilon = rdp_epsilon - log(delta) / (alpha - 1) + log(1 - 1/alpha)
        """
        if alpha <= 1.0:
            return float("inf")
        if delta <= 0.0:
            return float("inf")
        # log(1 - 1/alpha) is always negative, tightening the bound.
        return rdp_epsilon - math.log(delta) / (alpha - 1.0) + math.log(1.0 - 1.0 / alpha)

    def get_epsilon(self, delta: float) -> float:
        """Compute the best (smallest) epsilon for a given delta.

        Optimizes the RDP-to-DP conversion over all tracked alpha orders
        and returns the minimum epsilon.

        Parameters
        ----------
        delta:
            The delta parameter for (epsilon, delta)-DP.

        Returns
        -------
        The minimum epsilon such that the mechanism is (epsilon, delta)-DP.
        Returns ``float('inf')`` if no finite epsilon exists.
        """
        if delta <= 0.0:
            return float("inf")

        best_epsilon = float("inf")
        for rdp_eps, alpha in zip(self._rdp_epsilons, self.alphas):
            candidate = self._rdp_to_dp(rdp_eps, alpha, delta)
            if candidate < best_epsilon:
                best_epsilon = candidate
        return best_epsilon

    def remaining_budget(self, target_epsilon: float, delta: float) -> float:
        """Return how much epsilon budget remains before reaching *target_epsilon*.

        Returns
        -------
        Remaining epsilon.  Non-negative when budget is not yet exhausted;
        negative when the budget has been exceeded.
        """
        current = self.get_epsilon(delta)
        return target_epsilon - current

    def can_continue(self, target_epsilon: float, delta: float) -> bool:
        """Check whether the cumulative privacy spend is still within budget.

        Returns ``True`` if the current epsilon is strictly below
        *target_epsilon*.
        """
        return self.remaining_budget(target_epsilon, delta) > 0.0

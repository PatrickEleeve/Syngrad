from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import math
import secrets
import struct


@dataclass(slots=True)
class DifferentialPrivacy:
    max_gradient_norm: float
    sigma: float
    _nonce: int = field(init=False, repr=False, default=0)

    def _csprng_gauss(self, mean: float, std: float) -> float:
        """Generate a Gaussian sample using the Box-Muller transform with
        cryptographically secure random bytes (``secrets.token_bytes``)."""
        # Draw two uniform (0, 1) floats from OS entropy.
        u1 = (struct.unpack(">Q", secrets.token_bytes(8))[0] >> 11) / (1 << 53) or 1e-308
        u2 = (struct.unpack(">Q", secrets.token_bytes(8))[0] >> 11) / (1 << 53)
        z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
        return mean + std * z

    def privatize_norm(self, gradient_norm: float) -> tuple[float, bytes]:
        clipped = max(0.0, min(gradient_norm, self.max_gradient_norm))
        noise = self._csprng_gauss(0.0, self.sigma * max(self.max_gradient_norm, 1e-9))
        privatized = max(0.0, clipped + noise)
        self._nonce += 1
        attestation_seed = hashlib.sha256(
            f"{self._nonce}:{clipped:.6f}:{self.sigma:.6f}:{noise:.6f}".encode()
        ).digest()
        return privatized, attestation_seed


# Default alpha orders for RDP moments accounting.
DEFAULT_ALPHAS: tuple[float, ...] = (1.5, 2.0, 3.0, 4.0, 5.0, 8.0, 16.0, 32.0, 64.0)


class RDPAccountant:
    """Renyi Differential Privacy moments accountant.

    Tracks cumulative RDP epsilon at multiple Renyi orders (alphas) and
    converts to standard (epsilon, delta)-DP using the optimal conversion
    formula.

    RDP formulas used:
      - Per-step at order alpha for the Gaussian mechanism:
            epsilon(alpha) = alpha / (2 * sigma^2)
      - With Poisson subsampling at rate q (small q approximation):
            epsilon_sub(alpha) ~ q^2 * alpha / (2 * sigma^2)
      - RDP to (epsilon, delta)-DP conversion (optimize over alpha):
            epsilon = rdp_epsilon - log(delta) / (alpha - 1) + log(1 - 1/alpha)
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

        Uses the small-q approximation:
            epsilon_sub(alpha) ~ q^2 * alpha / (2 * sigma^2)

        This is the leading-order term of the subsampled RDP bound and is
        tight when *sampling_rate* is small relative to 1.
        """
        if sigma <= 0.0:
            return float("inf")
        return sampling_rate * sampling_rate * alpha / (2.0 * sigma * sigma)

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

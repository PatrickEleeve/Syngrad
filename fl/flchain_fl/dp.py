from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import tempfile
from dataclasses import dataclass

# Width of the genuine random DP noise seed committed on-chain.
DP_SEED_BYTES = 32

#: Domain-separation label for the M7 chain-mixed DP noise seed derivation.
DP_SEED_DOMAIN = b"flchain-dp-seed-v1"


def derive_dp_noise_seed(
    local_entropy: bytes,
    chain_beacon: bytes,
    *,
    task_id: int,
    epoch: int,
    shard_index: int,
) -> bytes:
    """Mix worker randomness with chain randomness into the DP noise seed (M7).

    ::

        seed = SHA-256( b"flchain-dp-seed-v1"
                        ‖ local_entropy          # 32B registered-key VRF output
                        ‖ chain_beacon           # 32B delayed finalized hash
                        ‖ task_id  (8B BE)
                        ‖ epoch    (4B BE)
                        ‖ shard    (2B BE) )

    The immutable key is registered before the future beacon block exists;
    auditors verify the VRF proof and exact canonical beacon. Only a selected
    audit reveals the derived seed.
    """
    if len(local_entropy) != 32:
        raise ValueError("local_entropy must be exactly 32 bytes")
    if len(chain_beacon) != 32 or not any(chain_beacon):
        raise ValueError("chain_beacon must be a non-zero 32-byte hash")
    hasher = hashlib.sha256()
    hasher.update(DP_SEED_DOMAIN)
    hasher.update(bytes(local_entropy))
    hasher.update(bytes(chain_beacon))
    hasher.update(int(task_id).to_bytes(8, "big"))
    hasher.update(int(epoch).to_bytes(4, "big"))
    hasher.update(int(shard_index).to_bytes(2, "big"))
    return hasher.digest()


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

    def privatize_norm(
        self, gradient_norm: float, *, seed: bytes | None = None
    ) -> tuple[float, bytes]:
        """Clip the norm and add calibrated Gaussian noise.

        Returns ``(privatized_norm, seed)`` where ``seed`` is a 256-bit value
        that DETERMINISTICALLY produced the noise. The on-chain
        ``dp_noise_commitment`` is taken over this seed, so the attestation is
        actually reproducible at audit time (unlike the previous low-entropy
        ``H(nonce:clipped:sigma:noise)`` seed derived *from* the noise).

        ``seed`` is REQUIRED and MUST be the M7 chain-mixed seed from
        :func:`derive_dp_noise_seed` — a SHA-256 mix of the registered-key VRF
        output and the delayed finalized chain beacon. The legacy
        ``seed=None`` fresh-random path was removed (HIGH-1): it let a caller
        inject a self-chosen seed and thereby pick the noise independently of
        the beacon/VRF binding the commitment is later judged against.
        """
        clipped = max(0.0, min(gradient_norm, self.max_gradient_norm))
        if seed is None:
            raise ValueError(
                "privatize_norm requires the M7 chain-derived DP noise seed; "
                "call derive_dp_noise_seed(...) and pass the result"
            )
        if len(seed) != DP_SEED_BYTES:
            raise ValueError(f"seed must be exactly {DP_SEED_BYTES} bytes")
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


class AuditDisclosureLedger:
    """Counts raw training records disclosed under audit (S7 tier T1).

    **This is deliberately NOT part of the RDP accounting, and the two must
    never be summed.** The DP-SGD noise on a published gradient is a
    Gaussian mechanism and composes as one. An audit reveal is a *full
    disclosure of a subsample*: the committee sees the records themselves,
    in the clear, with Merkle paths proving they are the committed ones.
    There is no sigma to charge. Folding a count into an epsilon would
    produce a number that looks like an end-to-end privacy guarantee and is
    not one — which is strictly worse than reporting the two separately.

    So the ledger reports a COUNT, and `privacy_report` presents it beside
    epsilon with both labelled. What an operator does with it is a policy
    decision (cap total lifetime disclosure per worker, route
    high-sensitivity silos to T2/T3); what the code guarantees is that the
    quantity is tracked rather than invisible.

    Monotone under `load`, for the same reason the RDP values are: a
    restart must not be able to forget disclosure that already happened.
    """

    def __init__(self) -> None:
        self._records: int = 0
        self._audits: int = 0

    @property
    def disclosed_records(self) -> int:
        """Total raw records revealed to audit committees so far."""
        return self._records

    @property
    def audits(self) -> int:
        """How many audit reveals this worker has published."""
        return self._audits

    def record_disclosure(self, records: int) -> None:
        """Charge one audit reveal of ``records`` raw training records."""
        count = int(records)
        if count < 0:
            raise ValueError("disclosed record count must be non-negative")
        self._records += count
        self._audits += 1

    def state_dict(self) -> dict:
        return {"disclosed_records": self._records, "audits": self._audits}

    def load_state_dict(self, state: dict | None) -> None:
        """Restore, keeping the LARGER of stored and current.

        A missing key reads as zero so pre-ledger state files load cleanly;
        the maximum makes a rolled-back file unable to lower the count
        within a live process. As with epsilon, a fresh process cannot
        detect host-level rollback — the on-chain audit record is the
        rollback-resistant authority."""
        if not state:
            return
        self._records = max(self._records, int(state.get("disclosed_records", 0)))
        self._audits = max(self._audits, int(state.get("audits", 0)))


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
        # Composed, not inherited or summed: see AuditDisclosureLedger. It
        # shares this object's persistence so the two numbers cannot drift
        # apart across restarts, and nothing else.
        self.audit_disclosure = AuditDisclosureLedger()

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
        self.record_steps(1, sigma=sigma, sampling_rate=sampling_rate)

    def record_steps(
        self,
        steps: int,
        *,
        sigma: float,
        sampling_rate: float = 1.0,
    ) -> None:
        """Record ``steps`` identical DP-SGD mechanisms in one update."""
        steps = int(steps)
        if steps < 0:
            raise ValueError("steps must be non-negative")
        if steps == 0:
            return
        sampling_rate = self._normalize_sampling_rate(sampling_rate)
        for i, alpha in enumerate(self.alphas):
            if sampling_rate >= 1.0:
                step_eps = self._gaussian_rdp(alpha, sigma)
            else:
                step_eps = self._subsampled_gaussian_rdp(alpha, sigma, sampling_rate)
            self._rdp_epsilons[i] += steps * step_eps
        self._steps += steps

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
        sampling_rate = self._normalize_sampling_rate(sampling_rate)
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
    def _normalize_sampling_rate(sampling_rate: float) -> float:
        """Clamp valid rates and charge invalid values as full sampling."""
        if not math.isfinite(sampling_rate) or sampling_rate < 0.0:
            return 1.0
        return min(sampling_rate, 1.0)

    @staticmethod
    def _rdp_to_dp(rdp_epsilon: float, alpha: float, delta: float) -> float:
        """Convert a single (alpha, rdp_epsilon) pair to (epsilon, delta)-DP.

        Uses the tight conversion:
            epsilon = rdp_epsilon - log(delta) / (alpha - 1) + log(1 - 1/alpha)
        """
        if not math.isfinite(rdp_epsilon) or not math.isfinite(alpha) or alpha <= 1.0:
            return float("inf")
        if not math.isfinite(delta) or not 0.0 < delta < 1.0:
            return float("inf")
        # log(1 - 1/alpha) is always negative, tightening the bound.
        epsilon = (
            rdp_epsilon
            - math.log(delta) / (alpha - 1.0)
            + math.log(1.0 - 1.0 / alpha)
        )
        return max(0.0, epsilon)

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
        if not math.isfinite(delta) or not 0.0 < delta < 1.0:
            return float("inf")

        best_epsilon = float("inf")
        for rdp_eps, alpha in zip(self._rdp_epsilons, self.alphas):
            candidate = self._rdp_to_dp(rdp_eps, alpha, delta)
            if candidate < best_epsilon:
                best_epsilon = candidate
        return best_epsilon

    # ------------------------------------------------------------------
    # Persistence (M7): conservative merge and atomic local restart state
    # ------------------------------------------------------------------

    STATE_SCHEMA = "flchain-rdp-accountant-state-v2"
    #: v1 files carry no audit-disclosure block; they load as zero rather
    #: than being rejected, since a worker upgrading mid-task must not lose
    #: its epsilon history over a field that did not exist yet.
    LEGACY_STATE_SCHEMAS = ("flchain-rdp-accountant-state-v1",)

    def state_dict(self) -> dict:
        """JSON-serializable snapshot of the accountant state."""
        return {
            "schema": self.STATE_SCHEMA,
            "alphas": list(self.alphas),
            "rdp_epsilons": list(self._rdp_epsilons),
            "steps": int(self._steps),
            "audit_disclosure": self.audit_disclosure.state_dict(),
        }

    def privacy_report(self, target_epsilon: float, delta: float) -> dict:
        """Both privacy quantities, side by side and separately labelled.

        `epsilon` covers the DP-SGD noise on published gradients ONLY. It
        does not and cannot cover `audit_disclosed_records` — see
        AuditDisclosureLedger for why summing them would be wrong."""
        return {
            # additional_steps=0 makes this the CURRENT spend, not a
            # projection — the accountant exposes no separate accessor.
            "epsilon": self.projected_epsilon(
                additional_steps=0, sigma=1.0, delta=delta
            ),
            "epsilon_covers": "DP-SGD noise on published gradients only",
            "target_epsilon": float(target_epsilon),
            "delta": float(delta),
            "steps": int(self._steps),
            "audit_disclosed_records": self.audit_disclosure.disclosed_records,
            "audit_reveals": self.audit_disclosure.audits,
            "audit_disclosure_covered_by_epsilon": False,
        }

    def load_state_dict(self, state: dict) -> None:
        """Restore accountant state, enforcing monotonicity.

        Within a running process, loading a state whose cumulative RDP values
        are lower is folded conservatively by elementwise maximum. A fresh
        process cannot detect host-level rollback of the file; production uses
        the on-chain DP budget as the rollback-resistant authority.
        """
        schema = state.get("schema")
        if schema not in (None, self.STATE_SCHEMA, *self.LEGACY_STATE_SCHEMAS):
            raise ValueError(f"unsupported accountant state schema: {schema!r}")
        alphas = tuple(float(a) for a in state["alphas"])
        if alphas != self.alphas:
            raise ValueError("accountant state has a different alpha order set")
        loaded = [float(v) for v in state["rdp_epsilons"]]
        if len(loaded) != len(self._rdp_epsilons):
            raise ValueError("accountant state has a mismatched epsilon vector")
        self._rdp_epsilons = [
            max(current, incoming)
            for current, incoming in zip(self._rdp_epsilons, loaded)
        ]
        self._steps = max(self._steps, int(state.get("steps", 0)))
        # Absent on v1 files; the ledger reads a missing block as zero.
        self.audit_disclosure.load_state_dict(state.get("audit_disclosure"))

    def save_state(self, path: str | os.PathLike[str]) -> None:
        """Durably and atomically persist private accountant state.

        A successful return means both the replacement file and its directory
        entry have reached the filesystem.  This matters to callers that write
        a second completion marker after this method: merely calling
        ``os.replace`` could otherwise let the marker survive a power loss
        while this accountant update disappears.
        """
        raw_path = os.fspath(path)
        if not raw_path.strip():
            raise ValueError("accountant state path must not be empty")
        state_path = os.path.abspath(raw_path)
        directory = os.path.dirname(state_path)
        self._validate_state_directory(directory)
        if os.path.lexists(state_path):
            self._validate_state_file(state_path)

        encoded = json.dumps(
            self.state_dict(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        descriptor, temporary_name = tempfile.mkstemp(
            dir=directory,
            prefix=".dp-accountant-",
            suffix=".tmp",
        )
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, state_path)
            if os.name == "posix":
                os.chmod(state_path, 0o600)
            self._fsync_state_directory(directory)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass

    @staticmethod
    def _validate_state_directory(directory: str) -> None:
        if os.path.islink(directory):
            raise RuntimeError("accountant state directory must not be a symlink")
        try:
            info = os.stat(directory)
        except OSError as exc:
            raise RuntimeError("accountant state directory is unavailable") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("accountant state parent must be a directory")
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise RuntimeError("accountant state directory must be owner-only (0700)")
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise RuntimeError("accountant state directory must be owned by the worker")

    @staticmethod
    def _validate_state_file(state_path: str) -> None:
        if os.path.islink(state_path):
            raise RuntimeError("accountant state file must not be a symlink")
        try:
            info = os.stat(state_path)
        except OSError as exc:
            raise RuntimeError("accountant state file is unavailable") from exc
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("accountant state path must be a regular file")
        if os.name == "posix":
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise RuntimeError("accountant state file must be private (0600)")
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise RuntimeError("accountant state file must be owned by the worker")

    @staticmethod
    def _fsync_state_directory(directory: str) -> None:
        if os.name != "posix":
            return
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        descriptor = os.open(directory, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @classmethod
    def load_state(
        cls,
        path: str | os.PathLike[str],
        alphas: tuple[float, ...] | list[float] = DEFAULT_ALPHAS,
    ) -> "RDPAccountant":
        """Load a persisted accountant; a missing file yields a fresh one."""
        accountant = cls(alphas)
        raw_path = os.fspath(path)
        if not raw_path.strip():
            raise ValueError("accountant state path must not be empty")
        state_path = os.path.abspath(raw_path)
        if not os.path.lexists(state_path):
            return accountant
        directory = os.path.dirname(state_path)
        cls._validate_state_directory(directory)
        cls._validate_state_file(state_path)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(state_path, flags)
        with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
            accountant.load_state_dict(json.load(handle))
        return accountant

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

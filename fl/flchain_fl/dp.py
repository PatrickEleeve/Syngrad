from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import tempfile
from dataclasses import dataclass
from numbers import Real

from .config import DP_POLICY_QUANT_SCALE

# Width of the genuine random DP noise seed committed on-chain.
DP_SEED_BYTES = 32

#: Domain-separation label for the M7 chain-mixed DP noise seed derivation.
DP_SEED_DOMAIN = b"flchain-dp-seed-v1"


def _positive_finite(value: float, name: str) -> float:
    """Return ``value`` as a float, rejecting unsafe numeric policies."""
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{name} must be a positive finite value")
    try:
        normalized = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive finite value") from exc
    if not math.isfinite(normalized) or normalized <= 0.0:
        raise ValueError(f"{name} must be a positive finite value")
    return normalized


def _nonnegative_integer(value: int, name: str) -> int:
    """Accept real integer values without silently truncating floats/bools."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a non-negative integer")
    if value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


# --- DP policy attestation --------------------------------------------------
#
# These helpers lived in ``vss_prover.py`` until spec 44 removed VSS
# (ADR 0055). They have nothing to do with VSS: the chain charges the
# declared sigma against the on-chain DP budget, and the probabilistic audit
# checks a revealed (seed, sigma, policy) against the committed attestation.


# Fixed-point scale used to quantize the DP noise multiplier (sigma) into the
# integer ``dp_sigma_quantized`` field that is committed on-chain. Must match
# the on-chain minimum-sigma floor (pallet_fl_pow::Config::MinDpSigmaQuantized).
DP_SIGMA_QUANT_SCALE = DP_POLICY_QUANT_SCALE

# Fixed-point scale for the per-sample clipping bound committed in the M7
# DP policy (``DpPolicyData::clip_norm_quantized`` on-chain).
DP_CLIP_QUANT_SCALE = DP_POLICY_QUANT_SCALE

#: Accountant identifier for the RDP moments accountant
#: (``flchain_fl_pow::DP_ACCOUNTANT_ID_RDP`` on-chain).
DP_ACCOUNTANT_ID_RDP = 1


def quantize_dp_sigma(dp_sigma: float) -> int:
    """Quantize the DP noise multiplier to the fixed-point integer scale used
    on-chain."""
    value = _positive_finite(dp_sigma, "dp_sigma")
    scaled = value * DP_SIGMA_QUANT_SCALE
    if not math.isfinite(scaled):
        raise ValueError("dp_sigma is outside the on-chain u64 range")
    # The chain's charge decreases as sigma increases. Rounding down ensures
    # the billed public value is never larger (and therefore never cheaper)
    # than the multiplier used locally.
    quantized = math.floor(scaled)
    if quantized <= 0 or quantized > (1 << 64) - 1:
        raise ValueError("dp_sigma is outside the on-chain u64 range")
    return quantized


def quantize_dp_clip_norm(clip_norm: float) -> int:
    """Quantize the per-sample clipping bound to the on-chain fixed-point
    scale."""
    value = _positive_finite(clip_norm, "clip_norm")
    scaled = value * DP_CLIP_QUANT_SCALE
    if not math.isfinite(scaled):
        raise ValueError("clip_norm is outside the on-chain u64 range")
    quantized = round(scaled)
    if quantized <= 0 or quantized > (1 << 64) - 1:
        raise ValueError("clip_norm is outside the on-chain u64 range")
    return quantized


@dataclass(slots=True, frozen=True)
class DpPolicy:
    """Full DP policy bound into the M7 noise attestation preimage.

    Mirror of the on-chain ``flchain_fl_pow::DpPolicyData``. All fields are
    committed, so an auditor can detect a reveal that differs from the on-chain
    declaration. The commitment alone does **not** prove that local training
    executed DP-SGD or actually used the declared policy.
    """

    #: Poisson subsampling rate q in milli-units (``ceil(q * 1000)``).
    sample_rate_milli: int
    #: Per-sample clipping bound C at :data:`DP_CLIP_QUANT_SCALE`.
    clip_norm_quantized: int
    #: Accountant type id (:data:`DP_ACCOUNTANT_ID_RDP`).
    accountant_id: int = DP_ACCOUNTANT_ID_RDP

    def __post_init__(self) -> None:
        for name, value in (
            ("sample_rate_milli", self.sample_rate_milli),
            ("clip_norm_quantized", self.clip_norm_quantized),
            ("accountant_id", self.accountant_id),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer")
        if not 1 <= self.sample_rate_milli <= 1_000:
            raise ValueError("sample_rate_milli must be in [1, 1000]")
        if not 1 <= self.clip_norm_quantized <= (1 << 64) - 1:
            raise ValueError("clip_norm_quantized must be a positive u64")
        if self.accountant_id != DP_ACCOUNTANT_ID_RDP:
            raise ValueError(f"accountant_id must be {DP_ACCOUNTANT_ID_RDP} (RDP)")

    @classmethod
    def from_floats(
        cls,
        *,
        sample_rate: float,
        clip_norm: float,
        accountant_id: int = DP_ACCOUNTANT_ID_RDP,
    ) -> "DpPolicy":
        if isinstance(sample_rate, bool) or not isinstance(sample_rate, Real):
            raise ValueError("sample_rate must be a finite value in (0, 1]")
        rate = float(sample_rate)
        if not math.isfinite(rate) or not 0.0 < rate <= 1.0:
            raise ValueError("sample_rate must be a finite value in (0, 1]")
        # A policy commitment must never advertise a LOWER sampling rate than
        # the accountant charged. Ceiling is conservative at the wire's
        # milli-unit precision; every valid positive q remains encodable.
        sample_rate_milli = math.ceil(rate * 1_000)
        return cls(
            sample_rate_milli=sample_rate_milli,
            clip_norm_quantized=quantize_dp_clip_norm(clip_norm),
            accountant_id=accountant_id,
        )

    def as_dict(self) -> dict[str, int]:
        return {
            "sample_rate_milli": int(self.sample_rate_milli),
            "clip_norm_quantized": int(self.clip_norm_quantized),
            "accountant_id": int(self.accountant_id),
        }


def _dp_noise_commitment(
    dp_noise_seed: bytes, dp_sigma: float, dp_policy: DpPolicy | None = None
) -> str:
    """Bind the (public) quantized sigma — and, with an M7 policy, the FULL
    DP policy — into the DP noise attestation.

    Byte-level preimage spec (SHA-256; documented in docs/PRIVACY.md):

    Legacy (``dp_policy is None``)::

        H( seed ‖ sigma_quantized(8B BE) ‖ ascii("%.6f" % sigma) )

    Policy-bound (M7)::

        H( seed ‖ sigma_quantized(8B BE) ‖ ascii("%.6f" % sigma)
             ‖ sample_rate_milli(4B BE) ‖ clip_norm_quantized(8B BE)
             ‖ accountant_id(1B) )

    Including the fields in the preimage ties later disclosure to the on-chain
    declaration. It does not authenticate how the worker actually trained;
    that requires independent re-execution or a future training proof.
    """
    if len(dp_noise_seed) != DP_SEED_BYTES:
        raise ValueError(f"dp_noise_seed must be exactly {DP_SEED_BYTES} bytes")
    sigma_quantized = quantize_dp_sigma(dp_sigma)
    hasher = hashlib.sha256()
    hasher.update(dp_noise_seed)
    hasher.update(sigma_quantized.to_bytes(8, "big"))
    # Retain the legacy float-precision component for backwards continuity.
    hasher.update(f"{dp_sigma:.6f}".encode())
    if dp_policy is not None:
        hasher.update(int(dp_policy.sample_rate_milli).to_bytes(4, "big"))
        hasher.update(int(dp_policy.clip_norm_quantized).to_bytes(8, "big"))
        hasher.update(int(dp_policy.accountant_id).to_bytes(1, "big"))
    return hasher.hexdigest()


def verify_dp_noise_commitment(
    *,
    dp_noise_seed: bytes,
    dp_sigma: float,
    dp_noise_commitment: str | bytes,
    dp_policy: DpPolicy | None = None,
) -> bool:
    """Recompute the DP noise attestation from a revealed ``(seed, sigma[,
    policy])`` and compare it to the on-chain commitment.

    Used by the probabilistic audit path to verify disclosure consistency. A
    worker that reveals a different sigma, seed, or policy fails this check;
    the check does not prove which values were used during private training.
    ``dp_policy=None`` verifies a legacy pre-M7 attestation.

    ``flchain_fl.dp_audit.audit_dp_attestation`` also exposes an optional
    scalar-consistency helper. That comparison is sound only if an independent
    source supplies the same full-round statistic; current sampled PoTT does
    not do so.
    """
    try:
        expected = _dp_noise_commitment(dp_noise_seed, dp_sigma, dp_policy)
    except (OverflowError, TypeError, ValueError):
        return False
    actual = (
        dp_noise_commitment.hex()
        if isinstance(dp_noise_commitment, (bytes, bytearray))
        else str(dp_noise_commitment)
    )
    return expected == actual.lower()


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

    This pure derivation validates widths, not entropy provenance. The
    production worker supplies a registered-key VRF output and auditors verify
    that proof plus the exact canonical beacon before accepting a reveal.
    """
    if not isinstance(local_entropy, (bytes, bytearray)) or len(local_entropy) != 32:
        raise ValueError("local_entropy must be exactly 32 bytes")
    if (
        not isinstance(chain_beacon, (bytes, bytearray))
        or len(chain_beacon) != 32
        or not any(chain_beacon)
    ):
        raise ValueError("chain_beacon must be a non-zero 32-byte hash")
    task_id = _nonnegative_integer(task_id, "task_id")
    epoch = _nonnegative_integer(epoch, "epoch")
    shard_index = _nonnegative_integer(shard_index, "shard_index")
    if task_id > (1 << 64) - 1:
        raise ValueError("task_id must fit uint64")
    if epoch > (1 << 32) - 1:
        raise ValueError("epoch must fit uint32")
    if shard_index > (1 << 16) - 1:
        raise ValueError("shard_index must fit uint16")
    hasher = hashlib.sha256()
    hasher.update(DP_SEED_DOMAIN)
    hasher.update(bytes(local_entropy))
    hasher.update(bytes(chain_beacon))
    hasher.update(task_id.to_bytes(8, "big"))
    hasher.update(epoch.to_bytes(4, "big"))
    hasher.update(shard_index.to_bytes(2, "big"))
    return hasher.digest()


def gaussian_from_seed(seed: bytes, mean: float, std: float) -> float:
    """Deterministically derive one Gaussian sample from a 32-byte seed.

    Uses a SHA-256 counter stream to produce two uniforms + the Box-Muller
    transform. Because it is a pure function of ``(seed, mean, std)``, an
    auditor who learns the committed seed (and the public sigma / clip bound)
    can reproduce the exact scalar noise during an attestation consistency
    check — which the old `%.6f`-rounded, independently-drawn noise made
    impossible. Reproducing this scalar does not prove how private training ran.
    """

    if not isinstance(seed, (bytes, bytearray)) or len(seed) != DP_SEED_BYTES:
        raise ValueError(f"seed must be exactly {DP_SEED_BYTES} bytes")
    if isinstance(mean, bool) or not isinstance(mean, Real):
        raise ValueError("mean must be finite")
    if isinstance(std, bool) or not isinstance(std, Real):
        raise ValueError("std must be a finite non-negative value")

    try:
        normalized_mean = float(mean)
        normalized_std = float(std)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError("mean and std must fit finite floating-point values") from exc
    if not math.isfinite(normalized_mean):
        raise ValueError("mean must be finite")
    if not math.isfinite(normalized_std) or normalized_std < 0.0:
        raise ValueError("std must be a finite non-negative value")
    normalized_seed = bytes(seed)

    def _uniform(counter: int) -> float:
        block = hashlib.sha256(normalized_seed + counter.to_bytes(8, "big")).digest()
        # 53-bit mantissa from the first 8 bytes -> uniform in (0, 1).
        val = (int.from_bytes(block[:8], "big") >> 11) / (1 << 53)
        return val or 1e-308

    u1 = _uniform(0)
    u2 = _uniform(1)
    z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
    result = normalized_mean + normalized_std * z
    if not math.isfinite(result):
        raise ValueError("Gaussian sample is outside the supported numeric range")
    return result


@dataclass(slots=True)
class DifferentialPrivacy:
    max_gradient_norm: float
    sigma: float

    def __post_init__(self) -> None:
        self.max_gradient_norm = _positive_finite(
            self.max_gradient_norm, "max_gradient_norm"
        )
        self.sigma = _positive_finite(self.sigma, "sigma")

    def noise_std(self) -> float:
        std = self.sigma * self.max_gradient_norm
        if not math.isfinite(std):
            raise ValueError("DP noise standard deviation is not finite")
        return std

    def privatize_norm(
        self, gradient_norm: float, *, seed: bytes | None = None
    ) -> tuple[float, bytes]:
        """Clip the norm and add calibrated Gaussian noise.

        Returns ``(privatized_norm, seed)`` where ``seed`` is a 256-bit value
        that DETERMINISTICALLY produced the noise. The on-chain
        ``dp_noise_commitment`` is taken over this seed, so the attestation is
        actually reproducible at audit time (unlike the previous low-entropy
        ``H(nonce:clipped:sigma:noise)`` seed derived *from* the noise).

        ``seed`` is required. :class:`~flchain_fl.worker.FLWorker` supplies the
        M7 chain-mixed seed from :func:`derive_dp_noise_seed`; this low-level
        method can validate only its width, not provenance. The legacy
        ``seed=None`` fresh-random path was removed so callers cannot
        accidentally bypass an explicit seed policy.
        """
        if isinstance(gradient_norm, bool) or not isinstance(gradient_norm, Real):
            raise ValueError("gradient_norm must be finite")
        try:
            normalized_norm = float(gradient_norm)
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError("gradient_norm must be finite") from exc
        if not math.isfinite(normalized_norm):
            raise ValueError("gradient_norm must be finite")
        if normalized_norm < 0.0:
            raise ValueError("gradient_norm must be non-negative")
        clipped = min(normalized_norm, self.max_gradient_norm)
        if seed is None:
            raise ValueError(
                "privatize_norm requires the M7 chain-derived DP noise seed; "
                "call derive_dp_noise_seed(...) and pass the result"
            )
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != DP_SEED_BYTES:
            raise ValueError(f"seed must be exactly {DP_SEED_BYTES} bytes")
        seed = bytes(seed)
        noise = gaussian_from_seed(seed, 0.0, self.noise_std())
        privatized = max(0.0, clipped + noise)
        if not math.isfinite(privatized):
            raise ValueError("privatized gradient norm is not finite")
        return privatized, seed


def reproduce_privatized_norm(
    dp_noise_seed: bytes,
    *,
    dp_sigma: float,
    max_gradient_norm: float,
    clipped_norm: float,
) -> float:
    """Recompute the privatized norm an honest worker would have produced.

    Pure function of the committed DP seed plus public parameters. A comparison
    against the worker submission is sound only when an independent source
    supplies the same full-round ``clipped_norm`` statistic. Current sampled
    PoTT does not reconstruct that statistic; see ``dp_audit``.
    """
    if isinstance(clipped_norm, bool) or not isinstance(clipped_norm, Real):
        raise ValueError("clipped_norm must be finite")
    try:
        normalized_clipped_norm = float(clipped_norm)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError("clipped_norm must be finite") from exc
    if not math.isfinite(normalized_clipped_norm):
        raise ValueError("clipped_norm must be finite")
    sigma = _positive_finite(dp_sigma, "dp_sigma")
    clip_bound = _positive_finite(max_gradient_norm, "max_gradient_norm")
    if normalized_clipped_norm < 0.0 or normalized_clipped_norm > clip_bound:
        raise ValueError("clipped_norm must be within [0, max_gradient_norm]")
    std = sigma * clip_bound
    if not math.isfinite(std):
        raise ValueError("DP noise standard deviation is not finite")
    noise = gaussian_from_seed(dp_noise_seed, 0.0, std)
    result = max(0.0, normalized_clipped_norm + noise)
    if not math.isfinite(result):
        raise ValueError("reproduced privatized norm is not finite")
    return result


@dataclass(slots=True)
class DPConfig:
    """DP-SGD configuration for Opacus-backed per-sample gradient privacy."""

    max_grad_norm: float = 1.0  # per-sample clipping bound C
    noise_multiplier: float = 1.1  # sigma (fallback when target_epsilon is None)
    target_epsilon: float | None = 8.0
    target_delta: float = 1e-5
    accountant_type: str = "rdp"  # RDP gives tighter bounds than basic composition

    def __post_init__(self) -> None:
        self.max_grad_norm = _positive_finite(self.max_grad_norm, "max_grad_norm")
        self.noise_multiplier = _positive_finite(
            self.noise_multiplier, "noise_multiplier"
        )
        if self.target_epsilon is not None:
            self.target_epsilon = _positive_finite(
                self.target_epsilon, "target_epsilon"
            )
        if isinstance(self.target_delta, bool) or not isinstance(
            self.target_delta, Real
        ):
            raise ValueError("target_delta must be a finite value between 0 and 1")
        try:
            self.target_delta = float(self.target_delta)
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError(
                "target_delta must be a finite value between 0 and 1"
            ) from exc
        if not math.isfinite(self.target_delta) or not 0.0 < self.target_delta < 1.0:
            raise ValueError("target_delta must be a finite value between 0 and 1")
        if not isinstance(self.accountant_type, str):
            raise ValueError("accountant_type must be one of: rdp, gdp, prv")
        self.accountant_type = self.accountant_type.strip().lower()
        if self.accountant_type not in {"rdp", "gdp", "prv"}:
            raise ValueError("accountant_type must be one of: rdp, gdp, prv")


def attach_dp_to_model(
    model,
    optimizer,
    data_loader,
    config: DPConfig,
    *,
    epochs: int = 1,
    secure_mode: bool = False,
):
    """Wrap a PyTorch ``model``/``optimizer``/``data_loader`` with Opacus DP-SGD.

    This is the real per-sample-clipping DP-SGD training path (distinct from the
    scalar-norm attestation in :class:`DifferentialPrivacy`, whose policy the
    commitment attests). Opacus is imported lazily so this module stays free of
    a hard torch/opacus dependency for the lightweight code paths.

    Only ``accountant_type == "rdp"`` is accepted here so the local Opacus
    accountant matches FLChain's on-chain RDP DP policy (``DP_ACCOUNTANT_ID_RDP``).
    Pass ``secure_mode=True`` when ``torchcsprng`` is installed for CSPRNG-backed
    noise generation; the default is ``False`` because ``torchcsprng`` is an
    optional dependency.

    Returns ``(model, optimizer, data_loader, privacy_engine)``. Use
    ``privacy_engine.get_epsilon(delta)`` to read the spent budget.
    """
    if isinstance(epochs, bool) or not isinstance(epochs, int) or epochs <= 0:
        raise ValueError("epochs must be a positive integer")
    if config.accountant_type != "rdp":
        raise ValueError(
            "attach_dp_to_model requires accountant_type='rdp' to match "
            "on-chain DP policy accounting"
        )
    if not isinstance(secure_mode, bool):
        raise ValueError("secure_mode must be a boolean")

    from opacus import PrivacyEngine  # lazy: heavy optional dependency

    privacy_engine = PrivacyEngine(
        accountant=config.accountant_type,
        secure_mode=secure_mode,
    )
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
MAX_SUPPORTED_ALPHA = 512.0


class AuditDisclosureLedger:
    """Counts raw training records disclosed under audit (S7 tier T1).

    **This is deliberately NOT part of the RDP accounting, and the two must
    never be summed.** When a deployment actually runs the optional DP-SGD
    mechanism, its Gaussian releases compose through RDP. An audit reveal is a *full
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
        count = _nonnegative_integer(records, "disclosed record count")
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
        if state is None:
            return
        if not isinstance(state, dict):
            raise ValueError("audit disclosure state must be an object")
        records = _nonnegative_integer(
            state.get("disclosed_records", 0), "disclosed record count"
        )
        audits = _nonnegative_integer(state.get("audits", 0), "audit count")
        self._records = max(self._records, records)
        self._audits = max(self._audits, audits)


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

    def __init__(
        self, alphas: tuple[float, ...] | list[float] = DEFAULT_ALPHAS
    ) -> None:
        self.alphas = self._validate_alphas(alphas)
        # Cumulative RDP epsilon at each alpha order.
        self._rdp_epsilons: list[float] = [0.0] * len(self.alphas)
        self._steps: int = 0
        # Composed, not inherited or summed: see AuditDisclosureLedger. It
        # shares this object's persistence so the two numbers cannot drift
        # apart across restarts, and nothing else.
        self.audit_disclosure = AuditDisclosureLedger()

    @staticmethod
    def _validate_alphas(
        alphas: tuple[float, ...] | list[float],
    ) -> tuple[float, ...]:
        if not isinstance(alphas, (tuple, list)):
            raise ValueError("alphas must be a non-empty ordered list")
        if any(
            isinstance(alpha, bool) or not isinstance(alpha, (int, float))
            for alpha in alphas
        ):
            raise ValueError("alphas must contain only real numeric values")
        try:
            normalized = tuple(float(alpha) for alpha in alphas)
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError(
                "alphas must contain finite floating-point values"
            ) from exc
        if not normalized:
            raise ValueError("alphas must not be empty")
        if any(
            not math.isfinite(alpha) or alpha <= 1.0 or alpha > MAX_SUPPORTED_ALPHA
            for alpha in normalized
        ):
            raise ValueError(
                "alphas must contain only finite values in "
                f"(1, {MAX_SUPPORTED_ALPHA:g}]"
            )
        if any(left >= right for left, right in zip(normalized, normalized[1:])):
            raise ValueError("alphas must be strictly increasing without duplicates")
        return normalized

    @staticmethod
    def _validate_sigma(sigma: float) -> float:
        return _positive_finite(sigma, "sigma")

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
        if not math.isfinite(alpha) or not 1.0 < alpha <= MAX_SUPPORTED_ALPHA:
            raise ValueError(
                f"alpha must be a finite value in (1, {MAX_SUPPORTED_ALPHA:g}]"
            )
        sigma = RDPAccountant._validate_sigma(sigma)
        result = (alpha / 2.0) / sigma / sigma
        if not math.isfinite(result):
            raise ValueError(
                "Gaussian RDP spend is outside the supported numeric range"
            )
        return result

    @staticmethod
    def _subsampled_gaussian_rdp(
        alpha: float, sigma: float, sampling_rate: float
    ) -> float:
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
        if not math.isfinite(alpha) or not 1.0 < alpha <= MAX_SUPPORTED_ALPHA:
            raise ValueError(
                f"alpha must be a finite value in (1, {MAX_SUPPORTED_ALPHA:g}]"
            )
        sigma = RDPAccountant._validate_sigma(sigma)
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
        if two_sigma_sq == 0.0:
            raise ValueError("sigma is below the supported numeric range")

        log_terms: list[float] = []
        for k in range(a_int + 1):
            log_binom = (
                math.lgamma(a_int + 1) - math.lgamma(k + 1) - math.lgamma(a_int - k + 1)
            )
            log_term = (
                log_binom
                + (a_int - k) * log_1mq
                + k * log_q
                + (k * k - k) / two_sigma_sq
            )
            log_terms.append(log_term)

        log_a = RDPAccountant._log_sum_exp(log_terms)
        result = log_a / (a_int - 1.0)
        if not math.isfinite(result):
            raise ValueError(
                "subsampled Gaussian RDP spend is outside the supported numeric range"
            )
        return result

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
        """Record one declared Gaussian step and accumulate projected RDP.

        The accountant is mathematical bookkeeping; calling it does not attest
        that the corresponding DP-SGD mechanism actually executed.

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
        """Record ``steps`` identical declared Gaussian mechanisms."""
        steps = _nonnegative_integer(steps, "steps")
        sigma = self._validate_sigma(sigma)
        if steps == 0:
            return
        sampling_rate = self._normalize_sampling_rate(sampling_rate)
        updated: list[float] = []
        for current, alpha in zip(self._rdp_epsilons, self.alphas):
            if sampling_rate >= 1.0:
                step_eps = self._gaussian_rdp(alpha, sigma)
            else:
                step_eps = self._subsampled_gaussian_rdp(alpha, sigma, sampling_rate)
            increment = steps * step_eps
            candidate = current + increment
            if (
                not math.isfinite(increment)
                or increment < 0.0
                or not math.isfinite(candidate)
            ):
                raise ValueError("RDP update is outside the supported numeric range")
            updated.append(candidate)
        self._rdp_epsilons = updated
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
        additional_steps = _nonnegative_integer(additional_steps, "additional_steps")
        sigma = self._validate_sigma(sigma)
        if additional_steps == 0:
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
        if isinstance(sampling_rate, bool) or not isinstance(sampling_rate, Real):
            raise ValueError("sampling_rate must be a real numeric value")
        try:
            normalized = float(sampling_rate)
        except (OverflowError, TypeError, ValueError):
            return 1.0
        if not math.isfinite(normalized) or normalized <= 0.0:
            return 1.0
        return min(normalized, 1.0)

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
            rdp_epsilon - math.log(delta) / (alpha - 1.0) + math.log(1.0 - 1.0 / alpha)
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
    MAX_STATE_BYTES = 1 * 1024 * 1024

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

        `epsilon` is the declared-policy RDP projection. It is interpretable as
        a DP guarantee only if the caller actually executed the matching
        mechanism, which this state cannot attest. It does not and cannot cover
        `audit_disclosed_records` — see AuditDisclosureLedger for why summing
        them would be wrong.
        """
        return {
            # additional_steps=0 makes this the CURRENT spend, not a
            # projection — the accountant exposes no separate accessor.
            "epsilon": self.projected_epsilon(
                additional_steps=0, sigma=1.0, delta=delta
            ),
            "epsilon_covers": (
                "declared DP policy projection; mechanism execution not attested"
            ),
            "target_epsilon": float(target_epsilon),
            "delta": float(delta),
            "steps": int(self._steps),
            "audit_disclosed_records": self.audit_disclosure.disclosed_records,
            "audit_reveals": self.audit_disclosure.audits,
            "audit_disclosure_covered_by_epsilon": False,
        }

    def load_state_dict(
        self,
        state: dict,
        *,
        allow_unversioned_legacy: bool = False,
    ) -> None:
        """Restore accountant state, enforcing monotonicity.

        Within a running process, loading a state whose cumulative RDP values
        are lower is folded conservatively by elementwise maximum. A fresh
        process cannot detect host-level rollback of the file; production uses
        the on-chain DP budget as the rollback-resistant authority.
        """
        if not isinstance(state, dict):
            raise ValueError("accountant state must be an object")
        schema = state.get("schema")
        if schema is None:
            if not allow_unversioned_legacy:
                raise ValueError("accountant state is missing required schema")
        elif schema not in (self.STATE_SCHEMA, *self.LEGACY_STATE_SCHEMAS):
            raise ValueError(f"unsupported accountant state schema: {schema!r}")
        try:
            alphas = self._validate_alphas(state["alphas"])
            raw_rdp = state["rdp_epsilons"]
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                "accountant state contains invalid numeric fields"
            ) from exc
        if not isinstance(raw_rdp, (list, tuple)) or any(
            isinstance(value, bool) or not isinstance(value, (int, float))
            for value in raw_rdp
        ):
            raise ValueError("accountant state RDP values must be real numbers")
        try:
            loaded = [float(value) for value in raw_rdp]
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError(
                "accountant state RDP values must be finite and non-negative"
            ) from exc
        if alphas != self.alphas:
            raise ValueError("accountant state has a different alpha order set")
        if len(loaded) != len(self._rdp_epsilons):
            raise ValueError("accountant state has a mismatched epsilon vector")
        if any(not math.isfinite(value) or value < 0.0 for value in loaded):
            raise ValueError(
                "accountant state RDP values must be finite and non-negative"
            )
        loaded_steps = _nonnegative_integer(state.get("steps", 0), "state steps")
        audit_state = state.get("audit_disclosure")
        if schema == self.STATE_SCHEMA and (
            not isinstance(audit_state, dict)
            or not {"disclosed_records", "audits"}.issubset(audit_state)
        ):
            raise ValueError(
                "v2 accountant state must contain complete audit_disclosure state"
            )
        AuditDisclosureLedger().load_state_dict(audit_state)
        self._rdp_epsilons = [
            max(current, incoming)
            for current, incoming in zip(self._rdp_epsilons, loaded)
        ]
        self._steps = max(self._steps, loaded_steps)
        # Absent on v1 files; the ledger reads a missing block as zero.
        self.audit_disclosure.load_state_dict(audit_state)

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
                raise RuntimeError(
                    "accountant state directory must be owner-only (0700)"
                )
            if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                raise RuntimeError(
                    "accountant state directory must be owned by the worker"
                )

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
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError("accountant state path must be a regular file")
            if os.name == "posix":
                if stat.S_IMODE(info.st_mode) & 0o077:
                    raise RuntimeError("accountant state file must be private (0600)")
                if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                    raise RuntimeError("accountant state file must be owned by the worker")
            if info.st_size > cls.MAX_STATE_BYTES:
                raise ValueError(
                    f"accountant state exceeds {cls.MAX_STATE_BYTES} byte limit"
                )
            with os.fdopen(descriptor, "rb") as handle:
                descriptor = -1
                raw = handle.read(cls.MAX_STATE_BYTES + 1)
            if len(raw) > cls.MAX_STATE_BYTES:
                raise ValueError(
                    f"accountant state exceeds {cls.MAX_STATE_BYTES} byte limit"
                )
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        accountant.load_state_dict(json.loads(raw.decode("utf-8")))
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

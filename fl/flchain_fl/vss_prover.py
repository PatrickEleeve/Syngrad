from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
from numbers import Real
import os
import secrets
from typing import Any

from .config import (
    DP_POLICY_QUANT_SCALE,
    MAX_QUANTIZATION_BITS,
    normalize_deployment_mode,
)
from .dp import DP_SEED_BYTES
from .gradient_quantizer import GradientQuantizer

try:
    import flchain_privacy as _rust_privacy
except ImportError:  # pragma: no cover - exercised when the wheel is not installed
    _rust_privacy = None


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


def _positive_finite_real(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{name} must be a positive finite value")
    try:
        normalized = float(value)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive finite value") from exc
    if not math.isfinite(normalized) or normalized <= 0.0:
        raise ValueError(f"{name} must be a positive finite value")
    return normalized


def quantize_dp_sigma(dp_sigma: float) -> int:
    """Quantize the DP noise multiplier to the fixed-point integer scale used
    on-chain."""
    value = _positive_finite_real(dp_sigma, "dp_sigma")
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
    value = _positive_finite_real(clip_norm, "clip_norm")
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


def _challenge(label: bytes, *values: int | bytes) -> int:
    """Fiat-Shamir challenge over ``label ‖ context ‖ values``.

    Every part is length-prefixed with a u64 BE length before hashing, which
    makes the encoding injective: a bare concatenation of variable-width
    integers is not (``(1, 2)`` and ``(258,)`` would collide). The byte layout
    mirrors the Rust twin's ``hash_to_biguint`` (``privacy/src/commitment/
    rsa_group.rs``), which length-prefixes each transcript part the same way,
    so no Rust-side change is needed — the Rust encoding is already injective.
    """
    hasher = hashlib.sha256()
    for part in _challenge_parts(label, *values):
        hasher.update(len(part).to_bytes(8, "big"))
        hasher.update(part)
    return int.from_bytes(hasher.digest(), "big")


def _challenge_parts(label: bytes, *values: int | bytes):
    """Yield the part bytes fed to :func:`_challenge`.

    Integers encode as minimal big-endian bytes (``b"\\x00"`` for zero),
    matching the Rust ``biguint_bytes``; bytes pass through unchanged.
    """
    yield label
    for value in values:
        if isinstance(value, bytes):
            yield bytes(value)
        else:
            yield _int_to_bytes(int(value))


def _mod_inverse(value: int, modulus: int) -> int:
    return pow(value, -1, modulus)


def _int_to_bytes(value: int) -> bytes:
    width = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(width, "big")


def _bytes_to_int(value: bytes) -> int:
    return int.from_bytes(value, "big")


@dataclass(slots=True)
class PublicParams:
    rsa_modulus: int
    generator_g: int
    generator_h: int
    lift_prime: int
    crt_primes: tuple[int, ...]
    p_min: int
    threshold: int
    randomness_bound_l: int = 1

    @classmethod
    def demo(
        cls,
        crt_primes: tuple[int, ...],
        threshold: int | None = None,
    ) -> "PublicParams":
        smallest = sorted(crt_primes)
        threshold = threshold if threshold is not None else len(crt_primes)
        if threshold < 1 or threshold > len(crt_primes):
            raise ValueError("threshold must be between 1 and len(crt_primes)")
        p_min = 1
        for prime in smallest[:threshold]:
            p_min *= prime
        lift_prime = _largest_demo_lift_prime(p_min, crt_primes)
        return cls(
            rsa_modulus=9516311845790656153499716760847001433441357,
            generator_g=5,
            generator_h=7,
            lift_prime=lift_prime,
            crt_primes=crt_primes,
            p_min=p_min,
            threshold=threshold,
            randomness_bound_l=max(1, (p_min - 1) // lift_prime),
        )

    @classmethod
    def generate(
        cls,
        *,
        rsa_bits: int = 2048,
        num_shards: int = 4,
        privacy_threshold: int = 2,
        secret_bits: int = 32,
    ) -> "PublicParams":
        if _rust_privacy is None:
            raise ImportError(
                "production parameter generation requires the flchain_privacy Rust extension"
            )
        rust_params = _rust_privacy.PublicParams.generate(
            rsa_bits,
            num_shards,
            privacy_threshold,
            secret_bits,
        )
        return cls.from_rust(rust_params)

    @classmethod
    def from_rust(cls, rust_params: Any) -> "PublicParams":
        return cls(
            rsa_modulus=_bytes_to_int(rust_params.rsa_modulus),
            generator_g=_bytes_to_int(rust_params.generator_g),
            generator_h=_bytes_to_int(rust_params.generator_h),
            lift_prime=rust_params.lift_prime,
            crt_primes=tuple(rust_params.crt_primes),
            p_min=_bytes_to_int(rust_params.p_min),
            threshold=rust_params.threshold,
            randomness_bound_l=rust_params.randomness_bound_l,
        )

    def is_demo(self) -> bool:
        return self.rsa_modulus.bit_length() < 2048

    def validate(self, *, allow_insecure_demo: bool = False) -> bool:
        if _rust_privacy is not None and hasattr(
            _rust_privacy.PublicParams, "from_components"
        ):
            _to_rust_public_params(self).validate(allow_insecure_demo)
            return True
        if not allow_insecure_demo and self.is_demo():
            raise ValueError(
                "RSA modulus must be at least 2048 bits for production parameters"
            )
        if self.generator_g <= 1 or self.generator_h <= 1:
            raise ValueError("generators must be non-trivial")
        if self.generator_g == self.generator_h:
            raise ValueError("generators must be distinct")
        if self.threshold < 1 or self.threshold > len(self.crt_primes):
            raise ValueError("threshold must be between 1 and len(crt_primes)")
        return True

    def params_id(self) -> bytes:
        """Canonical 32-byte identifier binding all public parameters.

        This is the single source of truth for the V2 ``params_id`` used in
        ``TrainingTask.sketch_config`` and cross-checked by workers between the
        chain-served and aggregator-served parameters. ``chain_client`` delegates
        here so on-chain and off-chain ids never drift.
        """
        hasher = hashlib.sha256()
        hasher.update(b"flchain-v2-public-params-v1")
        for value in (self.rsa_modulus, self.generator_g, self.generator_h):
            raw = _int_to_bytes(int(value))
            hasher.update(len(raw).to_bytes(4, "big"))
            hasher.update(raw)
        for prime in self.crt_primes:
            hasher.update(int(prime).to_bytes(8, "big"))
        hasher.update(int(self.threshold).to_bytes(4, "big"))
        hasher.update(int(self.lift_prime).to_bytes(8, "big"))
        hasher.update(int(self.randomness_bound_l).to_bytes(8, "big"))
        return hasher.digest()

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict (hex-encoded big integers).

        The ``params_id`` field is derived, not authoritative — :meth:`from_dict`
        recomputes and verifies it so a hand-edited file cannot silently ship a
        mismatched identifier.
        """
        return {
            "schema": "flchain-public-params-v1",
            "rsa_modulus": format(self.rsa_modulus, "x"),
            "generator_g": format(self.generator_g, "x"),
            "generator_h": format(self.generator_h, "x"),
            "lift_prime": self.lift_prime,
            "crt_primes": list(self.crt_primes),
            "p_min": format(self.p_min, "x"),
            "threshold": self.threshold,
            "randomness_bound_l": self.randomness_bound_l,
            "is_demo": self.is_demo(),
            "params_id": self.params_id().hex(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PublicParams":
        schema = data.get("schema")
        if schema not in (None, "flchain-public-params-v1"):
            raise ValueError(f"unsupported public-params schema: {schema!r}")
        params = cls(
            rsa_modulus=int(str(data["rsa_modulus"]), 16),
            generator_g=int(str(data["generator_g"]), 16),
            generator_h=int(str(data["generator_h"]), 16),
            lift_prime=int(data["lift_prime"]),
            crt_primes=tuple(int(p) for p in data["crt_primes"]),
            p_min=int(str(data["p_min"]), 16),
            threshold=int(data["threshold"]),
            randomness_bound_l=int(data["randomness_bound_l"]),
        )
        expected_id = data.get("params_id")
        if (
            expected_id is not None
            and params.params_id().hex() != str(expected_id).lower()
        ):
            raise ValueError("params_id does not match the serialized parameters")
        return params


def save_public_params(params: PublicParams, path: str) -> None:
    """Write ``params`` to ``path`` as JSON (see :meth:`PublicParams.to_dict`)."""
    import json

    with open(path, "w", encoding="utf-8") as handle:
        json.dump(params.to_dict(), handle, indent=2, sort_keys=True)
        handle.write("\n")


def load_public_params(path: str) -> PublicParams:
    """Load a :class:`PublicParams` JSON file produced by ``scripts/gen_params.py``.

    Shared by ``deploy_task.py``, the aggregator, ``benchmark.py`` and the worker
    so every component consumes byte-identical parameters.
    """
    import json

    with open(path, "r", encoding="utf-8") as handle:
        return PublicParams.from_dict(json.load(handle))


def load_public_params_with_ceremony(
    path: str,
) -> tuple[PublicParams, dict[str, Any] | None]:
    """Load params plus the optional M7 ``ceremony`` block (spec 16).

    Returns ``(params, ceremony)`` where ``ceremony`` is the embedded
    ``{"transcript_hash": hex, "params_id": hex, ...}`` binding written by
    ``scripts/gen_params.py --ceremony-transcript``, verified against the
    loaded parameters (the ceremony ``params_id`` must be derivable from the
    stored ``transcript_hash`` and the parameter fields), or ``None`` for
    legacy/demo files.
    """
    import json

    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    params = PublicParams.from_dict(data)
    ceremony = data.get("ceremony")
    if ceremony is None:
        return params, None
    from .ceremony import params_ceremony_id

    transcript_hash = bytes.fromhex(str(ceremony["transcript_hash"]))
    expected_id = params_ceremony_id(params, transcript_hash)
    if expected_id.hex() != str(ceremony["params_id"]).lower():
        raise ValueError(
            "ceremony params_id does not bind these parameters to the recorded transcript"
        )
    transcript_path = ceremony.get("transcript_path")
    if transcript_path:
        from pathlib import Path

        from .ceremony import load_ceremony_transcript

        resolved = Path(path).resolve().parent / str(transcript_path)
        transcript, verified_hash, verified_id = load_ceremony_transcript(str(resolved))
        if verified_hash != transcript_hash or verified_id != expected_id:
            raise ValueError(
                "embedded ceremony binding does not match the referenced transcript"
            )
        # A3 strict cryptographic checks (canonical generators + modulus
        # structure). Demo-scale moduli report a skip notice rather than
        # violations; production-scale moduli must pass outright.
        from .ceremony import STRICT_CRYPTO_MIN_MODULUS_BITS, verify_ceremony_crypto

        if params.rsa_modulus.bit_length() >= STRICT_CRYPTO_MIN_MODULUS_BITS:
            crypto_violations = verify_ceremony_crypto(transcript)
            if crypto_violations:
                raise ValueError(
                    "ceremony transcript failed cryptographic verification: "
                    + "; ".join(crypto_violations)
                )
    return params, dict(ceremony)


@dataclass(slots=True)
class VSSConfig:
    quantization_bits: int = 16
    crt_primes: tuple[int, ...] = (59, 61, 67, 71)
    use_rust_backend: bool = False
    max_gradient_norm: float = 10.0

    def __post_init__(self) -> None:
        if (
            isinstance(self.quantization_bits, bool)
            or not isinstance(self.quantization_bits, int)
            or not 0 <= self.quantization_bits <= MAX_QUANTIZATION_BITS
        ):
            raise ValueError(
                f"quantization_bits must be an integer in [0, {MAX_QUANTIZATION_BITS}]"
            )
        if not isinstance(self.crt_primes, (tuple, list)) or not self.crt_primes:
            raise ValueError("crt_primes must be a non-empty sequence")
        normalized_primes: list[int] = []
        for prime in self.crt_primes:
            if (
                isinstance(prime, bool)
                or not isinstance(prime, int)
                or not 2 <= prime <= (1 << 64) - 1
            ):
                raise ValueError("crt_primes must contain uint64 values >= 2")
            normalized_primes.append(prime)
        if len(set(normalized_primes)) != len(normalized_primes):
            raise ValueError("crt_primes must be distinct")
        for index, left in enumerate(normalized_primes):
            if any(
                math.gcd(left, right) != 1 for right in normalized_primes[index + 1 :]
            ):
                raise ValueError("crt_primes must be pairwise coprime")
        self.crt_primes = tuple(normalized_primes)
        if type(self.use_rust_backend) is not bool:
            raise ValueError("use_rust_backend must be a boolean")
        self.max_gradient_norm = _positive_finite_real(
            self.max_gradient_norm, "max_gradient_norm"
        )


@dataclass(slots=True)
class ProofContext:
    task_id: int
    epoch: int
    shard_index: int
    worker: bytes
    model_hash: bytes

    def __post_init__(self) -> None:
        for name, value, upper in (
            ("task_id", self.task_id, (1 << 64) - 1),
            ("epoch", self.epoch, (1 << 32) - 1),
            ("shard_index", self.shard_index, (1 << 16) - 1),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= upper
            ):
                raise ValueError(f"{name} is outside its unsigned protocol range")
        if not isinstance(self.worker, (bytes, bytearray)) or not self.worker:
            raise ValueError("worker must be non-empty bytes")
        if (
            not isinstance(self.model_hash, (bytes, bytearray))
            or len(self.model_hash) != 32
        ):
            raise ValueError("model_hash must be exactly 32 bytes")
        self.worker = bytes(self.worker)
        self.model_hash = bytes(self.model_hash)

    def as_rust_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "epoch": self.epoch,
            "shard_index": self.shard_index,
            "worker": self.worker,
            "model_hash": self.model_hash,
        }

    def transcript_parts(self) -> tuple[bytes, ...]:
        return (
            b"flchain-proof-context-v1",
            self.task_id.to_bytes(8, "big"),
            self.epoch.to_bytes(4, "big"),
            self.shard_index.to_bytes(2, "big"),
            self.worker,
            self.model_hash,
        )


@dataclass(slots=True)
class RangeProof:
    claimed_value: int
    commitment_t: int
    response_z: int


@dataclass(slots=True)
class ModProof:
    claimed_value: int
    shard_prime: int
    shard_residue: int
    commitment_t: int
    response_zk: int
    response_zr: int


@dataclass(slots=True)
class CommitmentBundle:
    quantized_norm: int
    commitment: int
    randomness: int
    range_proof: RangeProof | dict[str, Any]
    public_mod_proof: ModProof | dict[str, Any] | None
    mod_proof: ModProof | dict[str, Any]
    dp_noise_commitment: str
    shard_index: int
    dp_sigma_quantized: int = 0
    backend: str = "python"
    vss_bundle: dict[str, Any] | None = None
    proof_context: ProofContext | None = None
    #: M7 committed DP policy bound into ``dp_noise_commitment`` (None =
    #: legacy attestation preimage).
    dp_policy: DpPolicy | None = None

    def verify(self, params: PublicParams) -> bool:
        if self.vss_bundle is not None:
            if _rust_privacy is None:
                return False
            rust_params = _to_rust_public_params(params)
            if self.quantized_norm != _bytes_to_int(self.vss_bundle["secret"]):
                return False
            if self.commitment != _bytes_to_int(self.vss_bundle["commitment_value"]):
                return False
            context = self.proof_context.as_rust_dict() if self.proof_context else None
            return bool(
                _rust_privacy.py_verify_bundle(rust_params, self.vss_bundle, context)
            )

        if self.range_proof.claimed_value != self.quantized_norm:
            return False
        if (
            self.public_mod_proof is not None
            and self.public_mod_proof.claimed_value != self.quantized_norm
        ):
            return False
        if self.mod_proof.claimed_value != self.quantized_norm:
            return False
        if (
            self.quantized_norm >= params.p_min
            or self.quantized_norm >= params.lift_prime
        ):
            return False

        adjusted_range = (
            self.commitment
            * _mod_inverse(
                pow(params.generator_g, self.quantized_norm, params.rsa_modulus),
                params.rsa_modulus,
            )
        ) % params.rsa_modulus
        range_challenge = _challenge(
            b"flchain-range-v1",
            *(self.proof_context.transcript_parts() if self.proof_context else ()),
            params.rsa_modulus,
            params.generator_g,
            params.generator_h,
            self.commitment,
            self.quantized_norm,
            self.range_proof.commitment_t,
        )
        lhs = pow(params.generator_h, self.range_proof.response_z, params.rsa_modulus)
        rhs = (
            self.range_proof.commitment_t
            * pow(adjusted_range, range_challenge, params.rsa_modulus)
        ) % params.rsa_modulus
        if lhs != rhs:
            return False

        # The shard modulus must be one of the task's CRT primes (MED-4): a
        # proof over an out-of-set prime would let a worker claim a residue
        # modulo a modulus nobody assigned to this shard.
        if self.mod_proof.shard_prime not in params.crt_primes:
            return False
        residue = self.quantized_norm % self.mod_proof.shard_prime
        if residue != self.mod_proof.shard_residue:
            return False
        adjusted_mod = (
            self.commitment
            * _mod_inverse(
                pow(params.generator_g, residue, params.rsa_modulus), params.rsa_modulus
            )
        ) % params.rsa_modulus
        g_tilde = pow(
            params.generator_g, self.mod_proof.shard_prime, params.rsa_modulus
        )
        mod_challenge = _challenge(
            b"flchain-mod-v1",
            *(self.proof_context.transcript_parts() if self.proof_context else ()),
            params.rsa_modulus,
            params.generator_g,
            params.generator_h,
            self.commitment,
            self.quantized_norm,
            self.mod_proof.commitment_t,
            self.mod_proof.shard_prime,
            residue,
        )
        lhs = (
            pow(g_tilde, self.mod_proof.response_zk, params.rsa_modulus)
            * pow(params.generator_h, self.mod_proof.response_zr, params.rsa_modulus)
        ) % params.rsa_modulus
        rhs = (
            self.mod_proof.commitment_t
            * pow(adjusted_mod, mod_challenge, params.rsa_modulus)
        ) % params.rsa_modulus
        return lhs == rhs


class VSSProver:
    def __init__(self, params: PublicParams, config: VSSConfig) -> None:
        if tuple(config.crt_primes) != tuple(params.crt_primes):
            raise ValueError("VSSConfig crt_primes must match PublicParams")
        self.params = params
        self.config = config
        if _rust_vss_required() and not config.use_rust_backend:
            raise RuntimeError(
                "production VSS requires the Rust backend; set USE_RUST_VSS=1 "
                "and do not enable the Python fallback"
            )
        self.quantizer = GradientQuantizer(
            quantization_bits=config.quantization_bits,
            max_gradient_norm=config.max_gradient_norm,
        )

    def quantize_gradient_norm(self, gradient_norm: float) -> int:
        return self.quantizer.quantize_norm(gradient_norm)

    def _quantize_and_validate_gradient_norm(self, gradient_norm: float) -> int:
        quantized_norm = self.quantize_gradient_norm(gradient_norm)
        if quantized_norm >= self.params.p_min:
            raise ValueError(
                "quantized gradient norm exceeds VSS range; adjust crt_primes, "
                "threshold, or quantization_bits"
            )
        if quantized_norm >= self.params.lift_prime:
            raise ValueError(
                "quantized gradient norm exceeds lift_prime; increase the demo secret-space modulus"
            )
        return quantized_norm

    def commit_and_prove(
        self,
        gradient_norm: float,
        shard_index: int,
        dp_noise_seed: bytes,
        dp_sigma: float,
        proof_context: ProofContext | None = None,
        dp_policy: DpPolicy | None = None,
    ) -> CommitmentBundle:
        # Validate the public DP policy before generating any modular proof.
        # Otherwise an unencodable sigma fails only after expensive proving.
        quantize_dp_sigma(dp_sigma)
        if (
            isinstance(shard_index, bool)
            or not isinstance(shard_index, int)
            or not 0 <= shard_index < len(self.config.crt_primes)
        ):
            raise ValueError("shard_index is outside the configured CRT shard set")
        quantized_norm = self._quantize_and_validate_gradient_norm(gradient_norm)
        if proof_context is not None and proof_context.shard_index != shard_index:
            raise ValueError(
                "proof context shard_index does not match commitment shard_index"
            )
        # This low-level API can validate only the wire width. FLWorker derives
        # the seed from the M7 beacon/registered-key VRF, and the audit path
        # separately checks that derivation. Do not mistake this length check
        # for provenance authentication.
        if (
            not isinstance(dp_noise_seed, (bytes, bytearray))
            or len(dp_noise_seed) != DP_SEED_BYTES
        ):
            raise ValueError(f"dp_noise_seed must be exactly {DP_SEED_BYTES} bytes")
        dp_noise_seed = bytes(dp_noise_seed)

        if self.config.use_rust_backend:
            return self._commit_and_prove_with_rust_backend(
                quantized_norm=quantized_norm,
                shard_index=shard_index,
                dp_noise_seed=dp_noise_seed,
                dp_sigma=dp_sigma,
                proof_context=proof_context,
                dp_policy=dp_policy,
            )
        if _rust_vss_required():
            raise RuntimeError(
                "production VSS requires USE_RUST_VSS=1; the pure Python VSS "
                "fallback is local-development only"
            )

        shard_prime = self.config.crt_primes[shard_index]
        # MED-8: this pure-Python VSS fallback is local-development only
        # (production forces the Rust backend via _rust_vss_required) and its
        # statistical hiding is weaker than the Rust backend's rsa_bits+128
        # blinding. Bump the blinding to 256 bits so a demo cannot silently
        # ship with 64-bit hiding. Do NOT rely on this path for production.
        randomness = secrets.randbits(256) + 2
        commitment = (
            pow(self.params.generator_g, quantized_norm, self.params.rsa_modulus)
            * pow(self.params.generator_h, randomness, self.params.rsa_modulus)
        ) % self.params.rsa_modulus

        range_blinding = secrets.randbits(256) + 3
        range_t = pow(self.params.generator_h, range_blinding, self.params.rsa_modulus)
        range_challenge = _challenge(
            b"flchain-range-v1",
            *(proof_context.transcript_parts() if proof_context else ()),
            self.params.rsa_modulus,
            self.params.generator_g,
            self.params.generator_h,
            commitment,
            quantized_norm,
            range_t,
        )
        range_proof = RangeProof(
            claimed_value=quantized_norm,
            commitment_t=range_t,
            response_z=range_blinding + range_challenge * randomness,
        )

        residue = quantized_norm % shard_prime
        quotient = (quantized_norm - residue) // shard_prime
        blind_k = secrets.randbits(256) + 5
        blind_r = secrets.randbits(256) + 7
        g_tilde = pow(self.params.generator_g, shard_prime, self.params.rsa_modulus)
        mod_t = (
            pow(g_tilde, blind_k, self.params.rsa_modulus)
            * pow(self.params.generator_h, blind_r, self.params.rsa_modulus)
        ) % self.params.rsa_modulus
        mod_challenge = _challenge(
            b"flchain-mod-v1",
            *(proof_context.transcript_parts() if proof_context else ()),
            self.params.rsa_modulus,
            self.params.generator_g,
            self.params.generator_h,
            commitment,
            quantized_norm,
            mod_t,
            shard_prime,
            residue,
        )
        mod_proof = ModProof(
            claimed_value=quantized_norm,
            shard_prime=shard_prime,
            shard_residue=residue,
            commitment_t=mod_t,
            response_zk=blind_k + mod_challenge * quotient,
            response_zr=blind_r + mod_challenge * randomness,
        )
        dp_noise_commitment = _dp_noise_commitment(dp_noise_seed, dp_sigma, dp_policy)

        return CommitmentBundle(
            quantized_norm=quantized_norm,
            commitment=commitment,
            randomness=randomness,
            range_proof=range_proof,
            public_mod_proof=mod_proof,
            mod_proof=mod_proof,
            dp_noise_commitment=dp_noise_commitment,
            shard_index=shard_index,
            dp_sigma_quantized=quantize_dp_sigma(dp_sigma),
            proof_context=proof_context,
            dp_policy=dp_policy,
        )

    def _commit_and_prove_with_rust_backend(
        self,
        *,
        quantized_norm: int,
        shard_index: int,
        dp_noise_seed: bytes,
        dp_sigma: float,
        proof_context: ProofContext | None,
        dp_policy: DpPolicy | None = None,
    ) -> CommitmentBundle:
        if _rust_privacy is None:
            raise ImportError(
                "Rust VSS backend requested but flchain_privacy is not installed"
            )

        rust_params = _to_rust_public_params(self.params)
        # Seed is ignored by the Rust backend (it uses OsRng internally),
        # but we still pass a value for API compatibility.
        seed = secrets.randbits(64)
        context = proof_context.as_rust_dict() if proof_context else None
        bundle = _rust_privacy.py_prove_secret(
            rust_params,
            _int_to_bytes(quantized_norm),
            seed,
            context,
        )
        dp_noise_commitment = _dp_noise_commitment(dp_noise_seed, dp_sigma, dp_policy)

        return CommitmentBundle(
            quantized_norm=quantized_norm,
            commitment=_bytes_to_int(bundle["commitment_value"]),
            randomness=_bytes_to_int(bundle["randomness"]),
            range_proof=bundle["range_proof"],
            public_mod_proof=bundle["public_mod_proof"],
            mod_proof=bundle["mod_proofs"][shard_index],
            dp_noise_commitment=dp_noise_commitment,
            shard_index=shard_index,
            dp_sigma_quantized=quantize_dp_sigma(dp_sigma),
            backend="rust",
            vss_bundle=bundle,
            proof_context=proof_context,
            dp_policy=dp_policy,
        )


def _to_rust_public_params(params: PublicParams):
    threshold = max(1, min(params.threshold, len(params.crt_primes)))
    if hasattr(_rust_privacy.PublicParams, "from_components"):
        return _rust_privacy.PublicParams.from_components(
            _int_to_bytes(params.rsa_modulus),
            _int_to_bytes(params.generator_g),
            _int_to_bytes(params.generator_h),
            params.lift_prime,
            list(params.crt_primes),
            threshold,
            params.randomness_bound_l,
            params.is_demo(),
        )
    return _rust_privacy.PublicParams.demo(list(params.crt_primes), threshold)


def _is_prime(value: int) -> bool:
    if value < 2:
        return False
    if value < 4:
        return True
    if value % 2 == 0 or value % 3 == 0:
        return False
    factor = 5
    while factor * factor <= value:
        if value % factor == 0 or value % (factor + 2) == 0:
            return False
        factor += 6
    return True


def _largest_demo_lift_prime(p_min: int, crt_primes: tuple[int, ...]) -> int:
    candidate = p_min - 1
    if candidate % 2 == 0:
        candidate -= 1
    while candidate >= 3:
        if _is_prime(candidate) and candidate not in crt_primes:
            return candidate
        candidate -= 2
    return 2


def _rust_vss_required() -> bool:
    raw_deployment_mode = os.getenv("FLCHAIN_DEPLOYMENT_MODE", "").strip()
    deployment_mode = (
        normalize_deployment_mode(raw_deployment_mode)
        if raw_deployment_mode
        else "local"
    )
    env_mode = os.getenv("FLCHAIN_ENV", "").strip().lower()
    if (
        os.getenv("FLCHAIN_REQUIRE_RUST_VSS", "0") == "1"
        or deployment_mode == "production"
        or env_mode == "production"
    ):
        return True
    if os.getenv("FLCHAIN_ALLOW_PYTHON_VSS_FALLBACK", "0") == "1":
        return False
    return os.getenv("USE_RUST_VSS", "0") == "1"

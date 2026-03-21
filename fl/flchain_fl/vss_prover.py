from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any

from .gradient_quantizer import GradientQuantizer

try:
    import flchain_privacy as _rust_privacy
except ImportError:  # pragma: no cover - exercised when the wheel is not installed
    _rust_privacy = None


def _challenge(label: bytes, *values: int) -> int:
    hasher = hashlib.sha256()
    hasher.update(label)
    for value in values:
        width = max(1, (value.bit_length() + 7) // 8)
        hasher.update(value.to_bytes(width, "big"))
    return int.from_bytes(hasher.digest(), "big")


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
    crt_primes: tuple[int, ...]
    p_min: int
    threshold: int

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
        return cls(
            rsa_modulus=9516311845790656153499716760847001433441357,
            generator_g=5,
            generator_h=7,
            crt_primes=crt_primes,
            p_min=p_min,
            threshold=threshold,
        )


@dataclass(slots=True)
class VSSConfig:
    quantization_bits: int = 16
    crt_primes: tuple[int, ...] = (59, 61, 67, 71)
    use_rust_backend: bool = False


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
    mod_proof: ModProof | dict[str, Any]
    dp_noise_commitment: str
    shard_index: int
    backend: str = "python"
    vss_bundle: dict[str, Any] | None = None

    def verify(self, params: PublicParams) -> bool:
        if self.vss_bundle is not None:
            if _rust_privacy is None:
                return False
            rust_params = _to_rust_public_params(params)
            if self.quantized_norm != _bytes_to_int(self.vss_bundle["secret"]):
                return False
            if self.commitment != _bytes_to_int(self.vss_bundle["commitment_value"]):
                return False
            return bool(_rust_privacy.py_verify_bundle(rust_params, self.vss_bundle))

        if self.range_proof.claimed_value != self.quantized_norm:
            return False
        if self.mod_proof.claimed_value != self.quantized_norm:
            return False
        if self.quantized_norm >= params.p_min:
            return False

        adjusted_range = (
            self.commitment
            * _mod_inverse(pow(params.generator_g, self.quantized_norm, params.rsa_modulus), params.rsa_modulus)
        ) % params.rsa_modulus
        range_challenge = _challenge(
            b"flchain-range-v1",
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

        residue = self.quantized_norm % self.mod_proof.shard_prime
        if residue != self.mod_proof.shard_residue:
            return False
        adjusted_mod = (
            self.commitment
            * _mod_inverse(pow(params.generator_g, residue, params.rsa_modulus), params.rsa_modulus)
        ) % params.rsa_modulus
        g_tilde = pow(params.generator_g, self.mod_proof.shard_prime, params.rsa_modulus)
        mod_challenge = _challenge(
            b"flchain-mod-v1",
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
        self.params = params
        self.config = config
        self.quantizer = GradientQuantizer(config.quantization_bits)

    def quantize_gradient_norm(self, gradient_norm: float) -> int:
        return self.quantizer.quantize_norm(gradient_norm)

    def _quantize_and_validate_gradient_norm(self, gradient_norm: float) -> int:
        quantized_norm = self.quantize_gradient_norm(gradient_norm)
        if quantized_norm >= self.params.p_min:
            raise ValueError(
                "quantized gradient norm exceeds VSS range; adjust crt_primes, "
                "threshold, or quantization_bits"
            )
        return quantized_norm

    def commit_and_prove(
        self,
        gradient_norm: float,
        shard_index: int,
        dp_noise_seed: bytes,
        dp_sigma: float,
    ) -> CommitmentBundle:
        quantized_norm = self._quantize_and_validate_gradient_norm(gradient_norm)

        if self.config.use_rust_backend:
            return self._commit_and_prove_with_rust_backend(
                quantized_norm=quantized_norm,
                shard_index=shard_index,
                dp_noise_seed=dp_noise_seed,
                dp_sigma=dp_sigma,
            )

        shard_prime = self.config.crt_primes[shard_index]
        randomness = int.from_bytes(
            hashlib.sha256(dp_noise_seed + shard_index.to_bytes(2, "big")).digest()[:8],
            "big",
        ) + 2
        commitment = (
            pow(self.params.generator_g, quantized_norm, self.params.rsa_modulus)
            * pow(self.params.generator_h, randomness, self.params.rsa_modulus)
        ) % self.params.rsa_modulus

        range_blinding = int.from_bytes(
            hashlib.sha256(dp_noise_seed + b"range").digest()[:8], "big"
        ) + 3
        range_t = pow(self.params.generator_h, range_blinding, self.params.rsa_modulus)
        range_challenge = _challenge(
            b"flchain-range-v1",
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
        blind_k = int.from_bytes(hashlib.sha256(dp_noise_seed + b"modk").digest()[:8], "big") + 5
        blind_r = int.from_bytes(hashlib.sha256(dp_noise_seed + b"modr").digest()[:8], "big") + 7
        g_tilde = pow(self.params.generator_g, shard_prime, self.params.rsa_modulus)
        mod_t = (
            pow(g_tilde, blind_k, self.params.rsa_modulus)
            * pow(self.params.generator_h, blind_r, self.params.rsa_modulus)
        ) % self.params.rsa_modulus
        mod_challenge = _challenge(
            b"flchain-mod-v1",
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
        dp_noise_commitment = hashlib.sha256(
            dp_noise_seed + f"{dp_sigma:.6f}".encode()
        ).hexdigest()

        return CommitmentBundle(
            quantized_norm=quantized_norm,
            commitment=commitment,
            randomness=randomness,
            range_proof=range_proof,
            mod_proof=mod_proof,
            dp_noise_commitment=dp_noise_commitment,
            shard_index=shard_index,
        )

    def _commit_and_prove_with_rust_backend(
        self,
        *,
        quantized_norm: int,
        shard_index: int,
        dp_noise_seed: bytes,
        dp_sigma: float,
    ) -> CommitmentBundle:
        if _rust_privacy is None:
            raise ImportError(
                "Rust VSS backend requested but flchain_privacy is not installed"
            )

        rust_params = _to_rust_public_params(self.params)
        seed = int.from_bytes(
            hashlib.sha256(dp_noise_seed + shard_index.to_bytes(2, "big")).digest()[:8],
            "big",
        )
        bundle = _rust_privacy.py_prove_secret(
            rust_params,
            _int_to_bytes(quantized_norm),
            seed,
        )
        dp_noise_commitment = hashlib.sha256(
            dp_noise_seed + f"{dp_sigma:.6f}".encode()
        ).hexdigest()

        return CommitmentBundle(
            quantized_norm=quantized_norm,
            commitment=_bytes_to_int(bundle["commitment_value"]),
            randomness=_bytes_to_int(bundle["randomness"]),
            range_proof=bundle["range_proof"],
            mod_proof=bundle["mod_proofs"][shard_index],
            dp_noise_commitment=dp_noise_commitment,
            shard_index=shard_index,
            backend="rust",
            vss_bundle=bundle,
        )


def _to_rust_public_params(params: PublicParams):
    threshold = max(1, min(params.threshold, len(params.crt_primes)))
    return _rust_privacy.PublicParams.demo(list(params.crt_primes), threshold)

from __future__ import annotations

import hashlib
import os
import struct
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field

try:
    import flchain_privacy as _rust_privacy
except ImportError:  # pragma: no cover - exercised when the wheel is not installed
    _rust_privacy = None


UNMASK_SHARE_NONCE_BYTES = 32
UNMASK_SHARE_PAYLOAD_VERSION = 1
UNMASK_SHARE_PAYLOAD_BYTES = 1 + 8 + UNMASK_SHARE_NONCE_BYTES

# Secure-aggregation output group Z_{2^k}. Pairwise masks are drawn uniformly
# over the full k bits and combined with the value MODULO 2^k, so a single
# masked value is uniformly random over the group (Bonawitz et al.). 64 bits
# covers the quantized value range plus log2(n) summation headroom.
MASK_MODULUS_BITS = 64
DH_MASK_BYTES = MASK_MODULUS_BITS // 8  # full-width pairwise masks (8 bytes)

# Bound temporary Python lists and PyO3 allocations well below the Rust
# MAX_MASK_STREAM_COUNT per-call cap. This is independent of wire chunking.
_MASK_BATCH_SIZE = 65_536


def _mask_batches(start_index: int, count: int) -> Iterator[tuple[int, int]]:
    """Validate the full global coordinate range before doing any work."""
    if not 0 <= start_index < 1 << 64 or not 0 <= count < 1 << 64:
        raise OverflowError("mask start_index and count must fit u64")
    if start_index + count > 1 << 64:
        raise OverflowError("mask coordinate index would overflow u64")
    if not count:
        # Preserve key and modulus validation by the backend for empty input.
        yield 0, 0
    for offset in range(0, count, _MASK_BATCH_SIZE):
        yield offset, min(_MASK_BATCH_SIZE, count - offset)


def reduce_centered(value: int, *, bits: int = MASK_MODULUS_BITS) -> int:
    """Reduce ``value`` modulo ``2^bits`` and lift it to a centered signed
    integer in ``[-2^(bits-1), 2^(bits-1))``."""
    modulus = 1 << bits
    reduced = value % modulus
    if reduced >= (1 << (bits - 1)):
        reduced -= modulus
    return reduced


def recover_masked_sum(masked_values, *, bits: int = MASK_MODULUS_BITS) -> int:
    """Sum masked values over ``Z_{2^bits}`` (masks cancel mod 2^bits) and
    return the centered plaintext sum."""
    return reduce_centered(sum(int(v) for v in masked_values), bits=bits)


# Aggregation recovers the true sum only if it fits the centered signed group
# (``|sum| < 2^(bits-1)``). Reserve ``ceil(log2(max_workers))`` bits of headroom
# so the SUM across all workers cannot silently wrap; a per-worker value above
# this bound would corrupt the aggregate, so we fail loudly at submission time
# instead.
def assert_weighted_norm_fits(
    weighted_norm: int,
    *,
    bits: int = MASK_MODULUS_BITS,
    max_workers: int = 1024,
) -> None:
    headroom_bits = max(1, (max(1, max_workers) - 1).bit_length())
    limit_bits = bits - 1 - headroom_bits
    if limit_bits < 1:
        raise ValueError("mask_modulus_bits too small for the worker headroom")
    limit = 1 << limit_bits
    if abs(int(weighted_norm)) >= limit:
        raise OverflowError(
            f"weighted gradient norm {weighted_norm} exceeds the secure-aggregation "
            f"transport bound 2^{limit_bits} (mask_modulus_bits={bits}, "
            f"max_workers={max_workers}); reduce quantization_bits or batch size, "
            f"or widen mask_modulus_bits/transport width"
        )


@dataclass(slots=True)
class SecureAggConfig:
    """Configuration for the DH secure-aggregation masking layer."""

    mask_modulus_bits: int = MASK_MODULUS_BITS

    def __post_init__(self) -> None:
        if not (8 <= self.mask_modulus_bits <= 64) or self.mask_modulus_bits % 8 != 0:
            raise ValueError("mask_modulus_bits must be a multiple of 8 in [8, 64]")

    @property
    def mask_bytes(self) -> int:
        return self.mask_modulus_bits // 8


class SimpleMaskingProtocol:
    """Hash-based pairwise masking (no real key exchange).

    This is the original simple masking protocol, kept as a fallback
    when the ``cryptography`` package is not available.  Masks are
    derived deterministically from (worker_id, peer_id, round_id) via
    SHA-256, so they cancel on summation across all participants.

    **This provides NO privacy guarantee (LOW-11).** Every mask is a public
    function of ``(worker_id, peer_id, round_id)``, so any observer can
    recompute all masks and strip them from the aggregate. It is DISABLED by
    default and only runs when ``FLCHAIN_ALLOW_SIMPLE_AGG=1`` is set
    explicitly — never enable it for real privacy-sensitive workloads.
    """

    @staticmethod
    def _pairwise_mask(worker_id: str, peer_id: str, round_id: int) -> int:
        left, right = sorted((worker_id, peer_id))
        digest = hashlib.sha256(f"{left}:{right}:{round_id}".encode()).digest()
        magnitude = int.from_bytes(digest[:4], "big") % 10_000
        return magnitude if worker_id <= peer_id else -magnitude

    @classmethod
    def mask_contribution(
        cls,
        worker_id: str,
        private_key: object,
        peer_id: str,
        peer_public_key_bytes: bytes,
        round_id: int,
    ) -> int:
        if os.getenv("FLCHAIN_ALLOW_SIMPLE_AGG", "0") != "1":
            raise RuntimeError("simple masking is disabled unless FLCHAIN_ALLOW_SIMPLE_AGG=1")
        return cls._pairwise_mask(worker_id, peer_id, round_id)

    @classmethod
    def mask_value(
        cls,
        worker_id: str,
        peer_ids: list[str],
        round_id: int,
        value: int,
    ) -> int:
        if os.getenv("FLCHAIN_ALLOW_SIMPLE_AGG", "0") != "1":
            raise RuntimeError("simple masking is disabled unless FLCHAIN_ALLOW_SIMPLE_AGG=1")
        masked = value
        for peer_id in peer_ids:
            masked += cls._pairwise_mask(worker_id, peer_id, round_id)
        return masked


# Backward-compatible alias -- existing code imports PairwiseMaskingProtocol.
PairwiseMaskingProtocol = SimpleMaskingProtocol


class DHMaskingProtocol:
    """Diffie-Hellman based pairwise masking using X25519.

    Each worker generates an ephemeral X25519 keypair per epoch.  Shared
    secrets are derived via ECDH and then expanded through HKDF-SHA256 to
    produce deterministic masks for a given round.  Because DH is
    symmetric the masks cancel when all participants sum their masked
    values.

    Requires the ``cryptography`` package (``pip install cryptography``).
    """

    # Lazy-import helpers so the module can be imported even when
    # ``cryptography`` is not installed -- only DHMaskingProtocol
    # usage will fail.

    @staticmethod
    def _get_x25519():  # noqa: ANN205
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        return X25519PrivateKey, X25519PublicKey

    @staticmethod
    def _get_hkdf():  # noqa: ANN205
        from cryptography.hazmat.primitives.hashes import SHA256
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        return HKDF, SHA256

    # ------------------------------------------------------------------
    # Key generation
    # ------------------------------------------------------------------

    @classmethod
    def generate_keypair(cls) -> tuple[object, bytes]:
        """Generate an X25519 keypair.

        Returns
        -------
        (private_key, public_key_bytes) where *public_key_bytes* is the
        32-byte raw public key suitable for sharing with peers.
        """
        try:
            X25519PrivateKey, _ = cls._get_x25519()
            from cryptography.hazmat.primitives.serialization import (
                Encoding,
                PublicFormat,
            )
            private_key = X25519PrivateKey.generate()
            public_key_bytes = private_key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw
            )
            return private_key, public_key_bytes
        except ImportError:
            if _rust_privacy is None or not hasattr(_rust_privacy, "generate_x25519_keypair"):
                raise
            private_key, public_key_bytes = _rust_privacy.generate_x25519_keypair()
            return bytes(private_key), bytes(public_key_bytes)

    # ------------------------------------------------------------------
    # Vector masking (V2)
    # ------------------------------------------------------------------

    @staticmethod
    def raw_private_bytes(private_key: object) -> bytes:
        """Extract the raw 32-byte X25519 private scalar for the Rust backend."""
        if isinstance(private_key, (bytes, bytearray, memoryview)):
            raw = bytes(private_key)
            if len(raw) != 32:
                raise ValueError("X25519 private key must be exactly 32 bytes")
            return raw
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
        )

        return private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )

    @staticmethod
    def public_key_bytes(private_key: object) -> bytes:
        """Return the raw 32-byte X25519 public key for ``private_key``."""
        if isinstance(private_key, (bytes, bytearray, memoryview)):
            if _rust_privacy is None or not hasattr(
                _rust_privacy, "x25519_public_key_from_private"
            ):
                raise ImportError(
                    "Rust secure-aggregation backend is required to derive an "
                    "X25519 public key from a raw private key"
                )
            return bytes(
                _rust_privacy.x25519_public_key_from_private(bytes(private_key))
            )
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
        )

        return private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

    @staticmethod
    def _pair_context_transcript(
        own_worker_id: str,
        own_public_key: bytes,
        peer_worker_id: str,
        peer_public_key: bytes,
    ) -> bytes:
        """Length-prefixed pair transcript, byte-identical to
        `privacy/src/secure_agg/masking.rs::pair_context_transcript`."""
        parts = []
        if own_worker_id < peer_worker_id:
            parts.extend(
                (
                    own_worker_id.encode(),
                    own_public_key,
                    peer_worker_id.encode(),
                    peer_public_key,
                )
            )
        else:
            parts.extend(
                (
                    peer_worker_id.encode(),
                    peer_public_key,
                    own_worker_id.encode(),
                    own_public_key,
                )
            )
        out = bytearray()
        for part in parts:
            out.extend(len(part).to_bytes(8, "big"))
            out.extend(part)
        return bytes(out)

    @staticmethod
    def mask_vector(
        values: list[int],
        worker_id: str,
        private_key: bytes,
        own_public_key: bytes,
        peer_public_keys: dict[str, bytes],
        round_id: int,
        *,
        start_index: int = 0,
        mask_modulus_bits: int = MASK_MODULUS_BITS,
    ) -> list[int]:
        """Mask a quantized coordinate vector against every peer over Z_{2^k}.

        Delegates to the Rust ``mask_vector`` binding, which is the single source
        of truth for the per-coordinate mask stream (keyed to the global
        coordinate index so chunk boundaries do not shift masks). The masked
        vectors from all participants sum coordinate-wise to the plaintext sum.

        The Rust backend is required on the production path; there is no pure-Python vector-mask fallback, to avoid a second
        implementation silently diverging in its byte layout.
        """
        if _rust_privacy is None or not hasattr(_rust_privacy, "mask_vector"):
            raise ImportError(
                "vector secure aggregation requires the flchain_privacy Rust "
                "backend (mask_vector). See the Developer Source Build in "
                "README.md or install a matching published privacy wheel "
                "with scripts/setup.sh (scripts/setup.ps1 on Windows)"
            )
        start_index = int(start_index)
        peers = {pid: bytes(pk) for pid, pk in peer_public_keys.items()}
        masked = []
        for offset, size in _mask_batches(start_index, len(values)):
            batch = _rust_privacy.mask_vector(
                [int(v) for v in values[offset : offset + size]],
                worker_id,
                bytes(private_key),
                bytes(own_public_key),
                peers,
                int(round_id),
                start_index + offset,
                int(mask_modulus_bits),
            )
            masked.extend(batch)
        return masked

    @staticmethod
    def derive_mask_stream(
        private_key: bytes,
        own_worker_id: str,
        own_public_key: bytes,
        peer_worker_id: str,
        peer_public_key: bytes,
        round_id: int,
        start_index: int,
        count: int,
        *,
        mask_modulus_bits: int = MASK_MODULUS_BITS,
    ) -> list[int]:
        """Re-derive ``count`` pairwise masks for dropout recovery (Rust backend)."""
        if _rust_privacy is None or not hasattr(_rust_privacy, "derive_x25519_mask_stream"):
            raise ImportError(
                "dropout mask-stream recovery requires the flchain_privacy Rust backend"
            )
        start_index = int(start_index)
        masks = []
        for offset, size in _mask_batches(start_index, int(count)):
            batch = _rust_privacy.derive_x25519_mask_stream(
                bytes(private_key),
                own_worker_id,
                bytes(own_public_key),
                peer_worker_id,
                bytes(peer_public_key),
                int(round_id),
                start_index + offset,
                size,
                int(mask_modulus_bits),
            )
            masks.extend(batch)
        return masks

    # ------------------------------------------------------------------
    # Shared mask derivation
    # ------------------------------------------------------------------

    @classmethod
    def derive_shared_mask(
        cls,
        private_key: object,
        peer_public_key_bytes: bytes,
        round_id: int,
        *,
        mask_bytes: int = DH_MASK_BYTES,
        own_worker_id: str | None = None,
        own_public_key: bytes | None = None,
        peer_worker_id: str | None = None,
    ) -> int:
        """Derive a deterministic integer mask from a DH shared secret.

        The raw ECDH shared secret is expanded via HKDF-SHA256 with the
        SAME ``flchain-mask-v2`` info layout as the Rust implementation
        (`privacy/src/secure_agg/masking.rs::expand_mask`), so different
        rounds and mask widths yield independent, cross-language-identical
        masks.

        Parameters
        ----------
        private_key:
            The worker's X25519 private key object.
        peer_public_key_bytes:
            The peer's 32-byte raw public key.
        round_id:
            Current FL round / epoch identifier.
        mask_bytes:
            Number of bytes to derive (default 8 -> full 64-bit mask). The mask
            is combined with the value modulo ``2^(8*mask_bytes)`` so a single
            masked value is uniformly random over the whole output group.

        Returns
        -------
        A non-negative integer mask of ``mask_bytes`` bytes.
        """
        # LOW-12: reject malformed / all-zero / low-order peer public keys.
        # A low-order point makes the ECDH shared secret all-zero, so the
        # attacker could force a mask to a known value and break the pairwise
        # cancellation guarantee. RFC 7748 requires dropping an all-zero
        # shared secret.
        context_args = (own_worker_id, own_public_key, peer_worker_id)
        context_requested = any(value is not None for value in context_args)
        if context_requested and not all(value is not None for value in context_args):
            raise ValueError(
                "context-bound masks require own_worker_id, own_public_key "
                "and peer_worker_id together"
            )
        if context_requested:
            if not own_worker_id or not peer_worker_id or own_worker_id == peer_worker_id:
                raise ValueError("mask context worker ids must be distinct and non-empty")
            if len(own_public_key or b"") != 32 or len(peer_public_key_bytes) != 32:
                raise ValueError("X25519 public keys must be exactly 32 bytes")
            if cls.public_key_bytes(private_key) != bytes(own_public_key):
                raise ValueError("private key does not match own_public_key")

        peer_public_key_bytes = bytes(peer_public_key_bytes)
        if len(peer_public_key_bytes) != 32:
            raise ValueError("X25519 public keys must be exactly 32 bytes")
        if not any(peer_public_key_bytes):
            raise ValueError("all-zero X25519 public key rejected")

        if isinstance(private_key, (bytes, bytearray, memoryview)):
            if _rust_privacy is None or not hasattr(
                _rust_privacy, "derive_x25519_mask"
            ):
                raise ImportError(
                    "Rust secure aggregation backend is unavailable; install flchain_privacy"
                )
            if context_requested:
                if not hasattr(_rust_privacy, "derive_x25519_mask_for_pair"):
                    raise ImportError(
                        "Rust secure aggregation backend is too old for "
                        "context-bound masks"
                    )
                return int(
                    _rust_privacy.derive_x25519_mask_for_pair(
                        bytes(private_key),
                        own_worker_id,
                        bytes(own_public_key),
                        peer_worker_id,
                        peer_public_key_bytes,
                        round_id,
                        mask_bytes,
                    )
                )
            return int(
                _rust_privacy.derive_x25519_mask(
                    bytes(private_key),
                    peer_public_key_bytes,
                    round_id,
                    mask_bytes,
                )
            )

        _, X25519PublicKey = cls._get_x25519()
        HKDF, SHA256 = cls._get_hkdf()
        peer_pk = X25519PublicKey.from_public_bytes(peer_public_key_bytes)
        shared_secret: bytes = private_key.exchange(peer_pk)
        if not any(shared_secret):
            raise ValueError("peer X25519 public key is a low-order point")

        # Byte-exact twin of privacy/src/secure_agg/masking.rs::expand_mask:
        # info = "flchain-mask-v2"
        #        || put_part(round(u64 BE))
        #        || put_part(mask_bytes(u64 BE))
        #        || put_part(context)
        # with the shared HKDF salt "flchain-secure-agg-mask-v1".
        context = (
            cls._pair_context_transcript(
                own_worker_id,
                bytes(own_public_key),
                peer_worker_id,
                peer_public_key_bytes,
            )
            if context_requested
            else b""
        )
        round_bytes = struct.pack(">Q", round_id)
        width_bytes = struct.pack(">Q", mask_bytes)
        info = b"flchain-mask-v2" + b"".join(
            (
                struct.pack(">Q", len(round_bytes)),
                round_bytes,
                struct.pack(">Q", len(width_bytes)),
                width_bytes,
                struct.pack(">Q", len(context)),
                context,
            )
        )
        derived = HKDF(
            algorithm=SHA256(),
            length=mask_bytes,
            salt=b"flchain-secure-agg-mask-v1",
            info=info,
        ).derive(shared_secret)

        return int.from_bytes(derived, "big")

    @classmethod
    def mask_contribution(
        cls,
        worker_id: str,
        private_key: object,
        peer_id: str,
        peer_public_key_bytes: bytes,
        round_id: int,
    ) -> int:
        own_public_key = cls.public_key_bytes(private_key)
        mask = cls.derive_shared_mask(
            private_key,
            peer_public_key_bytes,
            round_id,
            own_worker_id=worker_id,
            own_public_key=own_public_key,
            peer_worker_id=peer_id,
        )
        # Combine modulo 2^k and center-lift: +mask if own id sorts first, else
        # -mask. The two peers' centered contributions sum to 0 (mod 2^k).
        signed = mask if worker_id < peer_id else -mask
        return reduce_centered(signed)

    @staticmethod
    def encode_unmask_share(contribution: int, nonce: bytes) -> bytes:
        """Encode a dropout-recovery opening for a precommitted mask share."""
        if contribution < -(2**63) or contribution > 2**63 - 1:
            raise OverflowError("unmask contribution out of signed 64-bit range")
        if len(nonce) != UNMASK_SHARE_NONCE_BYTES:
            raise ValueError(f"unmask nonce must be {UNMASK_SHARE_NONCE_BYTES} bytes")
        return (
            bytes([UNMASK_SHARE_PAYLOAD_VERSION])
            + int(contribution).to_bytes(8, "big", signed=True)
            + bytes(nonce)
        )

    @staticmethod
    def decode_unmask_share(payload: bytes | bytearray | memoryview) -> tuple[int, bytes]:
        """Decode a dropout-recovery opening created by :meth:`encode_unmask_share`."""
        raw = bytes(payload)
        if len(raw) != UNMASK_SHARE_PAYLOAD_BYTES:
            raise ValueError(
                f"authenticated unmask share must be exactly {UNMASK_SHARE_PAYLOAD_BYTES} bytes"
            )
        if raw[0] != UNMASK_SHARE_PAYLOAD_VERSION:
            raise ValueError("unsupported unmask share payload version")
        contribution = int.from_bytes(raw[1:9], "big", signed=True)
        nonce = raw[9:]
        return contribution, nonce

    @staticmethod
    def unmask_share_commitment(
        *,
        task_id: int,
        epoch: int,
        revealer_id: str,
        dropped_peer_id: str,
        revealer_public_key: bytes,
        dropped_peer_public_key: bytes,
        contribution: int,
        nonce: bytes,
    ) -> bytes:
        """Commit to a future dropout unmask share before the dropout set is known."""
        payload = DHMaskingProtocol.encode_unmask_share(contribution, nonce)
        hasher = hashlib.sha256()
        hasher.update(b"flchain-dh-unmask-share-commitment-v1")
        hasher.update(int(task_id).to_bytes(8, "big"))
        hasher.update(int(epoch).to_bytes(4, "big"))
        for text in (revealer_id, dropped_peer_id):
            encoded = text.encode("utf-8")
            hasher.update(len(encoded).to_bytes(4, "big"))
            hasher.update(encoded)
        for value in (revealer_public_key, dropped_peer_public_key, payload):
            raw = bytes(value)
            hasher.update(len(raw).to_bytes(4, "big"))
            hasher.update(raw)
        return hasher.digest()

    @staticmethod
    def unmask_stream_commitment(
        *,
        task_id: int,
        epoch: int,
        revealer_id: str,
        dropped_peer_id: str,
        stream_bytes: bytes,
    ) -> bytes:
        """Commit to the V2 signed per-coordinate mask stream vs one peer.

        Sent with chunk 0 of the masked vector — before the worker can know
        which peers will drop — so a later :meth:`derive_mask_stream` reveal
        is bound to what was actually applied and cannot poison the round."""
        hasher = hashlib.sha256()
        hasher.update(b"flchain-v2-unmask-stream-commitment-v1")
        hasher.update(int(task_id).to_bytes(8, "big"))
        hasher.update(int(epoch).to_bytes(4, "big"))
        for text in (revealer_id, dropped_peer_id):
            encoded = text.encode("utf-8")
            hasher.update(len(encoded).to_bytes(4, "big"))
            hasher.update(encoded)
        raw = bytes(stream_bytes)
        hasher.update(len(raw).to_bytes(8, "big"))
        hasher.update(raw)
        return hasher.digest()

    # ------------------------------------------------------------------
    # Masking a value
    # ------------------------------------------------------------------

    @classmethod
    def mask_value(
        cls,
        worker_id: str,
        private_key: object,
        peer_keys: dict[str, bytes],
        round_id: int,
        value: int,
    ) -> int:
        """Mask *value* using DH-derived pairwise masks.

        For each peer the mask is added if ``worker_id < peer_id`` and
        subtracted otherwise, ensuring that masks cancel across all
        participants when their masked values are summed.

        Parameters
        ----------
        worker_id:
            This worker's identifier string.
        private_key:
            This worker's X25519 private key.
        peer_keys:
            Mapping of ``{peer_id: peer_public_key_bytes}`` for every
            other participant in this round.
        round_id:
            Current FL round / epoch identifier.
        value:
            The integer value to mask.

        Returns
        -------
        The masked value, centered modulo ``2^MASK_MODULUS_BITS``. Recover the
        plaintext sum across participants with :func:`recover_masked_sum`.
        """
        masked = value
        for peer_id, peer_pk_bytes in peer_keys.items():
            masked += cls.mask_contribution(
                worker_id,
                private_key,
                peer_id,
                peer_pk_bytes,
                round_id,
            )
        return reduce_centered(masked)


# ---------------------------------------------------------------------------
# Verifiable t-of-n dropout recovery (V1 LEGACY path)
#
# The classes below drive the *V1* signed-share transcript
# (``flchain-secure-agg-keyshare-v1``), which binds only
# ``(round, dealer, holder)`` — no task/epoch/shard/genesis/cohort/threshold
# context. Production threshold unmasking (ADR 0038, protocol >= 6) uses the
# V2 share path implemented in ``flchain_fl.threshold_unmask`` and the
# ``*_v2`` Rust bindings. These helpers are retained for offline/tests only;
# do NOT wire them into a production round.
# ---------------------------------------------------------------------------


class ShareRejected(ValueError):
    """Raised when a submitted unmask share fails verification."""


@dataclass
class DealerRegistration:
    """Public description of a dropped worker that secret-shared its key.

    ``threshold`` is the minimum number of distinct, signature-valid shares
    required to reconstruct ``x25519_public_key``'s private counterpart.
    """

    worker_id: str
    x25519_public_key: bytes
    identity_public_key: bytes
    threshold: int

    def as_dict(self) -> dict:
        return {
            "worker_id": self.worker_id,
            "x25519_public_key": bytes(self.x25519_public_key),
            "identity_public_key": bytes(self.identity_public_key),
        }


def split_and_sign_key_shares(
    *,
    round_id: int,
    worker_id: str,
    x25519_private_key: bytes,
    x25519_public_key: bytes,
    identity_signing_key: bytes,
    identity_public_key: bytes,
    holder_ids: list[int],
    threshold: int,
    backend=None,
) -> list[dict]:
    """Dealer-side setup: Shamir-split a worker's X25519 private key and sign
    each share with its Ed25519 identity key.

    .. deprecated:: V1 legacy path — the per-share signature binds only
       ``(round, dealer, holder)`` with no adversarial context binding
       (threshold/task/shard/genesis/cohort). Do not use in production; use
       the V2 share path in ``flchain_fl.threshold_unmask`` instead.

    Returns a list of signed-share dicts ``{holder_id, share, signature}``,
    one per entry of ``holder_ids``, ready to distribute to the holders.
    """
    warnings.warn(
        "split_and_sign_key_shares uses the V1 legacy share transcript with "
        "no adversarial context binding; it is retained for tests only and "
        "must not be used in production (use the V2 threshold-unmask path)",
        DeprecationWarning,
        stacklevel=2,
    )
    backend = backend or _rust_privacy
    if backend is None:
        raise RuntimeError(
            "verifiable dropout recovery requires the flchain_privacy Rust backend"
        )
    dealer = {
        "worker_id": worker_id,
        "x25519_public_key": bytes(x25519_public_key),
        "identity_public_key": bytes(identity_public_key),
    }
    shares = backend.shamir_split_key(bytes(x25519_private_key), threshold, list(holder_ids))
    return list(
        backend.sign_key_shares(bytes(identity_signing_key), round_id, dealer, shares)
    )


@dataclass
class ThresholdUnmaskCoordinator:
    """Verifiable t-of-n dropout recovery for DH secure aggregation.

    .. deprecated:: V1 LEGACY-ONLY — the underlying signed-share transcript
       binds only ``(round, dealer, holder)`` with no
       threshold/task/shard/genesis/cohort context. Do not use in production:
       the protocol >= 6 path is ``flchain_fl.threshold_unmask`` with the V2
       ``sign_key_share_v2`` / ``reconstruct_threshold_secret_v2`` bindings.
       This coordinator is retained for offline/tests only.

    Unlike the semi-honest value-based unmask path (where survivors simply
    *report* their pairwise mask contributions and the aggregator trusts the
    reported integers), this coordinator only accepts Shamir shares of a
    dropped worker's X25519 private key that carry a valid Ed25519 signature
    from that worker. It then requires at least ``threshold`` distinct valid
    shares per dropped worker before the Rust backend reconstructs the key,
    re-derives the residual pairwise masks, and cancels them.

    Malicious-share defences (all enforced here *and* re-checked in Rust):
      * forged / tampered shares  -> signature verification fails
      * replayed shares           -> signature is bound to ``round_id``
      * re-attributed shares       -> signature is bound to the dealer + holder
      * duplicate shares           -> deduplicated by ``holder_id``
      * insufficient shares        -> reconstruction refuses below threshold
      * wrong reconstructed key     -> X25519 public-key check aborts recovery
    """

    round_id: int
    backend: object = None
    _dealers: dict[str, DealerRegistration] = field(default_factory=dict)
    _shares: dict[str, dict[int, dict]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        warnings.warn(
            "ThresholdUnmaskCoordinator uses the V1 legacy share transcript "
            "with no adversarial context binding; it is retained for tests "
            "only and must not be used in production (use the V2 "
            "threshold-unmask path)",
            DeprecationWarning,
            stacklevel=2,
        )
        if self.backend is None:
            self.backend = _rust_privacy
        if self.backend is None:
            raise RuntimeError(
                "verifiable dropout recovery requires the flchain_privacy Rust backend"
            )

    def register_dropped_worker(
        self,
        worker_id: str,
        *,
        x25519_public_key: bytes,
        identity_public_key: bytes,
        threshold: int,
    ) -> None:
        """Register a dropped worker whose masks must be cancelled.

        Registration is IMMUTABLE (MED-10): re-registering the same worker
        with the same public keys and threshold is an idempotent no-op, but a
        different key or threshold is rejected rather than silently
        overwriting the dealer the shares were verified against. The threshold
        is fixed by the protocol at registration time.
        """
        if threshold < 1:
            raise ValueError("threshold must be at least 1")
        registration = DealerRegistration(
            worker_id=worker_id,
            x25519_public_key=bytes(x25519_public_key),
            identity_public_key=bytes(identity_public_key),
            threshold=int(threshold),
        )
        existing = self._dealers.get(worker_id)
        if existing is not None:
            if (
                existing.x25519_public_key != registration.x25519_public_key
                or existing.identity_public_key != registration.identity_public_key
                or existing.threshold != registration.threshold
            ):
                raise ValueError(
                    f"dropped worker {worker_id} is already registered with "
                    "different public keys or threshold; registration is immutable"
                )
            return
        self._dealers[worker_id] = registration
        self._shares.setdefault(worker_id, {})

    def submit_share(self, dropped_worker_id: str, signed_share: dict) -> bool:
        """Verify and record one survivor's signed share of a dropped key.

        Raises :class:`ShareRejected` for an unknown dealer, a signature that
        does not verify (forged, tampered, replayed, or re-attributed), or a
        duplicate holder id. Returns ``True`` when the share is accepted.
        """
        dealer = self._dealers.get(dropped_worker_id)
        if dealer is None:
            raise ShareRejected(f"unknown dropped worker: {dropped_worker_id}")

        holder_id = int(signed_share["holder_id"])
        existing = self._shares[dropped_worker_id]
        if holder_id in existing:
            raise ShareRejected(
                f"duplicate share from holder {holder_id} for {dropped_worker_id}"
            )

        valid = self.backend.verify_key_share(
            self.round_id, dealer.as_dict(), signed_share
        )
        if not valid:
            raise ShareRejected(
                f"signature verification failed for holder {holder_id} "
                f"(dropped worker {dropped_worker_id}, round {self.round_id})"
            )

        existing[holder_id] = {
            "holder_id": holder_id,
            "share": bytes(signed_share["share"]),
            "signature": bytes(signed_share["signature"]),
        }
        return True

    def shares_for(self, dropped_worker_id: str) -> list[dict]:
        return list(self._shares.get(dropped_worker_id, {}).values())

    def is_ready(self, dropped_worker_id: str) -> bool:
        """True when enough valid shares exist to reconstruct this worker."""
        dealer = self._dealers.get(dropped_worker_id)
        if dealer is None:
            return False
        return len(self._shares.get(dropped_worker_id, {})) >= dealer.threshold

    def pending(self) -> list[str]:
        """Dropped workers that do not yet have enough valid shares."""
        return [wid for wid in self._dealers if not self.is_ready(wid)]

    def recover(
        self,
        *,
        survivor_masked_values: dict[str, int],
        survivor_public_keys: dict[str, bytes],
    ) -> int:
        """Reconstruct the true survivor aggregate, cancelling every dropped
        worker's pairwise masks.

        Raises :class:`ShareRejected` if any registered dropped worker is
        still below its share threshold. The Rust backend also raises
        ``ValueError`` when ``survivor_masked_values`` and
        ``survivor_public_keys`` cover different worker ids or overlap a
        registered dropped worker — an inconsistent participant set is an
        error, never a silently wrong aggregate.
        """
        not_ready = self.pending()
        if not_ready:
            raise ShareRejected(
                "insufficient shares to recover dropped workers: "
                + ", ".join(sorted(not_ready))
            )

        dropped = [
            {
                "dealer": dealer.as_dict(),
                "threshold": dealer.threshold,
                "shares": self.shares_for(worker_id),
            }
            for worker_id, dealer in self._dealers.items()
        ]
        return int(
            self.backend.recover_aggregate(
                self.round_id,
                {k: int(v) for k, v in survivor_masked_values.items()},
                {k: bytes(v) for k, v in survivor_public_keys.items()},
                dropped,
            )
        )

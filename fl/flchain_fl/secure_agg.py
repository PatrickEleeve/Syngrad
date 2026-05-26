from __future__ import annotations

import hashlib
import os
import struct

try:
    import flchain_privacy as _rust_privacy
except ImportError:  # pragma: no cover - exercised when the wheel is not installed
    _rust_privacy = None


UNMASK_SHARE_NONCE_BYTES = 32
UNMASK_SHARE_PAYLOAD_VERSION = 1
UNMASK_SHARE_PAYLOAD_BYTES = 1 + 8 + UNMASK_SHARE_NONCE_BYTES


class SimpleMaskingProtocol:
    """Hash-based pairwise masking (no real key exchange).

    This is the original simple masking protocol, kept as a fallback
    when the ``cryptography`` package is not available.  Masks are
    derived deterministically from (worker_id, peer_id, round_id) via
    SHA-256, so they cancel on summation across all participants.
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
    # Shared mask derivation
    # ------------------------------------------------------------------

    @classmethod
    def derive_shared_mask(
        cls,
        private_key: object,
        peer_public_key_bytes: bytes,
        round_id: int,
        *,
        mask_bytes: int = 6,
    ) -> int:
        """Derive a deterministic integer mask from a DH shared secret.

        The raw ECDH shared secret is expanded via HKDF-SHA256 with
        ``info = b"flchain-mask:" + round_id_bytes`` so that different
        rounds yield independent masks.

        Parameters
        ----------
        private_key:
            The worker's X25519 private key object.
        peer_public_key_bytes:
            The peer's 32-byte raw public key.
        round_id:
            Current FL round / epoch identifier.
        mask_bytes:
            Number of bytes to derive (default 6 -> 48-bit mask), sized to
            remain well within the signed 64-bit transport range.

        Returns
        -------
        A non-negative integer mask.
        """
        if isinstance(private_key, (bytes, bytearray, memoryview)):
            if _rust_privacy is None or not hasattr(_rust_privacy, "derive_x25519_mask"):
                raise ImportError(
                    "Rust secure aggregation backend is unavailable; install flchain_privacy"
                )
            return int(
                _rust_privacy.derive_x25519_mask(
                    bytes(private_key),
                    bytes(peer_public_key_bytes),
                    round_id,
                    mask_bytes,
                )
            )

        _, X25519PublicKey = cls._get_x25519()
        HKDF, SHA256 = cls._get_hkdf()

        peer_pk = X25519PublicKey.from_public_bytes(peer_public_key_bytes)
        shared_secret: bytes = private_key.exchange(peer_pk)

        info = b"flchain-mask:" + struct.pack(">Q", round_id)
        derived = HKDF(
            algorithm=SHA256(),
            length=mask_bytes,
            salt=None,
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
        mask = cls.derive_shared_mask(private_key, peer_public_key_bytes, round_id)
        return mask if worker_id < peer_id else -mask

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
        The masked integer value.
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
        return masked

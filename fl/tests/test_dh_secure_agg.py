"""Tests for DHMaskingProtocol in flchain_fl.secure_agg."""

import pytest

# DHMaskingProtocol requires the cryptography package.
pytest.importorskip("cryptography")

import pytest as _pytest

from flchain_fl.secure_agg import (
    MASK_MODULUS_BITS,
    DHMaskingProtocol,
    assert_weighted_norm_fits,
    recover_masked_sum,
)


class TestWeightedNormTransportGuard:
    """A weighted norm that would overflow the transport group must fail loudly."""

    def test_in_range_value_is_accepted(self):
        assert_weighted_norm_fits(2**40)  # well within 2^53 for 1024 workers

    def test_overflowing_value_raises(self):
        # With 64-bit modulus and 1024-worker headroom the bound is 2^53.
        with _pytest.raises(OverflowError, match="transport bound"):
            assert_weighted_norm_fits(2**60)

    def test_headroom_scales_with_worker_count(self):
        # With a single worker the bound is 2^62 (one reserved headroom bit), so
        # 2^61 fits; with 1024 workers the bound drops to 2^53 and it does not.
        assert_weighted_norm_fits(2**61, max_workers=1)
        with _pytest.raises(OverflowError):
            assert_weighted_norm_fits(2**61, max_workers=1024)


class TestDHKeypairGeneration:
    """Key generation should produce valid X25519 keys."""

    def test_dh_keypair_generation(self):
        private_key, public_key_bytes = DHMaskingProtocol.generate_keypair()
        assert private_key is not None
        assert isinstance(public_key_bytes, bytes)
        assert len(public_key_bytes) == 32

    def test_distinct_keypairs(self):
        _, pk1 = DHMaskingProtocol.generate_keypair()
        _, pk2 = DHMaskingProtocol.generate_keypair()
        # Extremely unlikely to collide.
        assert pk1 != pk2


class TestDHMasksCancel:
    """Sum of masked values across all participants must equal sum of originals."""

    def test_dh_masks_cancel(self):
        # Generate keypairs for 3 workers.
        sk_a, pk_a = DHMaskingProtocol.generate_keypair()
        sk_b, pk_b = DHMaskingProtocol.generate_keypair()
        sk_c, pk_c = DHMaskingProtocol.generate_keypair()

        round_id = 42
        values = {"alice": 100, "bob": 200, "carol": 300}

        # Each worker masks their value using the other two workers' public keys.
        masked_a = DHMaskingProtocol.mask_value(
            "alice", sk_a, {"bob": pk_b, "carol": pk_c}, round_id, values["alice"]
        )
        masked_b = DHMaskingProtocol.mask_value(
            "bob", sk_b, {"alice": pk_a, "carol": pk_c}, round_id, values["bob"]
        )
        masked_c = DHMaskingProtocol.mask_value(
            "carol", sk_c, {"alice": pk_a, "bob": pk_b}, round_id, values["carol"]
        )

        # Masks cancel modulo 2^k: the centered sum equals the plaintext sum.
        assert recover_masked_sum([masked_a, masked_b, masked_c]) == sum(values.values())
        # A single masked value is centered uniformly over the group and must
        # not leak the (small) plaintext via its magnitude.
        assert any(
            m != v for m, v in zip(
                (masked_a, masked_b, masked_c), values.values()
            )
        )

    def test_dh_masks_cancel_two_workers(self):
        sk_a, pk_a = DHMaskingProtocol.generate_keypair()
        sk_b, pk_b = DHMaskingProtocol.generate_keypair()

        round_id = 7
        val_a, val_b = 42, 58

        masked_a = DHMaskingProtocol.mask_value("a", sk_a, {"b": pk_b}, round_id, val_a)
        masked_b = DHMaskingProtocol.mask_value("b", sk_b, {"a": pk_a}, round_id, val_b)

        assert recover_masked_sum([masked_a, masked_b]) == val_a + val_b

    def test_dh_masks_cancel_five_workers(self):
        workers = ["w0", "w1", "w2", "w3", "w4"]
        keypairs = {w: DHMaskingProtocol.generate_keypair() for w in workers}
        values = {w: (i + 1) * 111 for i, w in enumerate(workers)}

        round_id = 99
        masked_values = []
        for w in workers:
            sk, _ = keypairs[w]
            peer_keys = {p: keypairs[p][1] for p in workers if p != w}
            masked = DHMaskingProtocol.mask_value(w, sk, peer_keys, round_id, values[w])
            masked_values.append(masked)

        assert recover_masked_sum(masked_values) == sum(values.values())


class TestDHMaskIsFullWidth:
    """Regression: the pad must span the full output group, not 48 bits.

    The old scheme used 48-bit masks added in plain integer space, leaking the
    neighborhood of small values. With full-width modular masking, a fixed small
    value's masked output should set bits above 48 across random peer keys.
    """

    def test_single_masked_value_uses_full_width(self):
        sk_a, _ = DHMaskingProtocol.generate_keypair()
        value = 1234
        saw_high_bits = False
        for _ in range(64):
            _, pk_b = DHMaskingProtocol.generate_keypair()
            masked = DHMaskingProtocol.mask_value(
                "a", sk_a, {"zzz": pk_b}, 5, value
            )
            # Interpret the centered value in the unsigned group.
            unsigned = masked % (1 << MASK_MODULUS_BITS)
            if unsigned >> 48 != 0:
                saw_high_bits = True
                break
        assert saw_high_bits, "masked output never set bits above 48 (not full-width)"


class TestDHDifferentRoundsDifferentMasks:
    """Same peers with different round_ids should produce different masks."""

    def test_dh_different_rounds_different_masks(self):
        sk_a, pk_a = DHMaskingProtocol.generate_keypair()
        sk_b, pk_b = DHMaskingProtocol.generate_keypair()

        value = 1000

        masked_round_1 = DHMaskingProtocol.mask_value(
            "alice", sk_a, {"bob": pk_b}, 1, value
        )
        masked_round_2 = DHMaskingProtocol.mask_value(
            "alice", sk_a, {"bob": pk_b}, 2, value
        )

        # Different rounds should produce different masked values
        # (the underlying mask changes with round_id).
        assert masked_round_1 != masked_round_2


def test_unmask_share_commitment_binds_context_and_nonce():
    sk_a, pk_a = DHMaskingProtocol.generate_keypair()
    _, pk_b = DHMaskingProtocol.generate_keypair()
    contribution = DHMaskingProtocol.mask_contribution("alice", sk_a, "bob", pk_b, 9)
    nonce = b"n" * 32

    payload = DHMaskingProtocol.encode_unmask_share(contribution, nonce)
    decoded_contribution, decoded_nonce = DHMaskingProtocol.decode_unmask_share(payload)
    assert decoded_contribution == contribution
    assert decoded_nonce == nonce

    commitment = DHMaskingProtocol.unmask_share_commitment(
        task_id=1,
        epoch=2,
        revealer_id="alice",
        dropped_peer_id="bob",
        revealer_public_key=pk_a,
        dropped_peer_public_key=pk_b,
        contribution=contribution,
        nonce=nonce,
    )
    changed_nonce = DHMaskingProtocol.unmask_share_commitment(
        task_id=1,
        epoch=2,
        revealer_id="alice",
        dropped_peer_id="bob",
        revealer_public_key=pk_a,
        dropped_peer_public_key=pk_b,
        contribution=contribution,
        nonce=b"x" * 32,
    )
    changed_task = DHMaskingProtocol.unmask_share_commitment(
        task_id=3,
        epoch=2,
        revealer_id="alice",
        dropped_peer_id="bob",
        revealer_public_key=pk_a,
        dropped_peer_public_key=pk_b,
        contribution=contribution,
        nonce=nonce,
    )

    assert len(commitment) == 32
    assert changed_nonce != commitment
    assert changed_task != commitment


def test_dh_protocol_uses_rust_backend_when_cryptography_is_unavailable(monkeypatch):
    pytest.importorskip("flchain_privacy")

    def _raise_import_error():
        raise ImportError("cryptography intentionally disabled for test")

    monkeypatch.setattr(DHMaskingProtocol, "_get_x25519", staticmethod(_raise_import_error))

    sk_a, pk_a = DHMaskingProtocol.generate_keypair()
    sk_b, pk_b = DHMaskingProtocol.generate_keypair()

    masked_a = DHMaskingProtocol.mask_value("alice", sk_a, {"bob": pk_b}, 11, 123)
    masked_b = DHMaskingProtocol.mask_value("bob", sk_b, {"alice": pk_a}, 11, 456)

    assert isinstance(sk_a, bytes)
    assert isinstance(pk_a, bytes)
    assert len(sk_a) == 32
    assert len(pk_a) == 32
    assert recover_masked_sum([masked_a, masked_b]) == 579


def test_raw_private_key_uses_the_same_context_bound_mask():
    """Recovered raw keys must reproduce the original pairwise contribution."""
    pytest.importorskip("flchain_privacy")

    sk_a, pk_a = DHMaskingProtocol.generate_keypair()
    _, pk_b = DHMaskingProtocol.generate_keypair()
    raw_a = DHMaskingProtocol.raw_private_bytes(sk_a)

    object_key_contribution = DHMaskingProtocol.mask_contribution(
        "alice", sk_a, "bob", pk_b, 17
    )
    recovered_key_contribution = DHMaskingProtocol.mask_contribution(
        "alice", raw_a, "bob", pk_b, 17
    )

    assert DHMaskingProtocol.public_key_bytes(raw_a) == pk_a
    assert recovered_key_contribution == object_key_contribution


def test_context_bound_mask_matches_rust_golden_vector():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    alice_raw = bytes(range(1, 33))
    bob_raw = bytes(range(33, 65))
    alice = X25519PrivateKey.from_private_bytes(alice_raw)
    bob = X25519PrivateKey.from_private_bytes(bob_raw)
    alice_public = DHMaskingProtocol.public_key_bytes(alice)
    bob_public = DHMaskingProtocol.public_key_bytes(bob)

    assert DHMaskingProtocol.derive_shared_mask(
        alice,
        bob_public,
        17,
        mask_bytes=8,
        own_worker_id="alice",
        own_public_key=alice_public,
        peer_worker_id="bob",
    ) == 0x4594_E97D_2E32_E3B7

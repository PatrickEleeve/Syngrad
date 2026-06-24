import pytest

import flchain_privacy as fp


def test_demo_rejects_duplicate_crt_primes():
    with pytest.raises(ValueError):
        fp.PublicParams.demo([59, 59], threshold=2)


def test_biguint_inputs_must_be_canonical():
    params = fp.PublicParams.demo([59, 61, 67], threshold=2)
    with pytest.raises(ValueError):
        fp.py_commit_integer(params, b"\x00\x01", b"\x01")


def test_context_requires_32_byte_model_hash():
    params = fp.PublicParams.demo([59, 61, 67], threshold=2)
    with pytest.raises(ValueError):
        fp.py_prove_secret(
            params,
            b"\x05",
            0,
            {
                "task_id": 1,
                "epoch": 2,
                "shard_index": 0,
                "worker": b"worker-a",
                "model_hash": b"\x01" * 31,
            },
        )


def test_secret_must_fit_lift_prime():
    params = fp.PublicParams.demo([59, 61, 67], threshold=2)
    too_large = params.lift_prime
    encoded = too_large.to_bytes((too_large.bit_length() + 7) // 8, "big")
    with pytest.raises(ValueError):
        fp.py_prove_secret(params, encoded, 0)


def test_context_bound_x25519_mask_binding():
    alice_private, alice_public = fp.generate_x25519_keypair()
    bob_private, bob_public = fp.generate_x25519_keypair()

    alice_mask = fp.derive_x25519_mask_for_pair(
        alice_private,
        "alice",
        alice_public,
        "bob",
        bob_public,
        7,
    )
    bob_mask = fp.derive_x25519_mask_for_pair(
        bob_private,
        "bob",
        bob_public,
        "alice",
        alice_public,
        7,
    )
    replayed = fp.derive_x25519_mask_for_pair(
        alice_private,
        "alice",
        alice_public,
        "carol",
        bob_public,
        7,
    )

    assert alice_mask == bob_mask
    assert alice_mask != replayed

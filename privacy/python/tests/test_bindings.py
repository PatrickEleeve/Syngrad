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


def test_rust_rdp_matches_python_accountant():
    """The Rust RdpAccountant must agree with the pure-Python RDPAccountant
    (both use the Mironov integer-order binomial subsampled-Gaussian bound and
    the dense 2..=64 order grid). Guards against the two implementations drifting.
    """
    pytest.importorskip("flchain_fl")
    from flchain_fl.dp import RDPAccountant as PyAccountant

    for sigma in (0.8, 1.1, 4.0):
        for q in (0.01, 0.1, 0.5, 1.0):
            rust = fp.RdpAccountant()
            py = PyAccountant()
            for _ in range(25):
                rust.record_step(sigma, q)
                py.record_step(sigma, q)
            r_eps = rust.epsilon_spent(1e-5)
            p_eps = py.get_epsilon(1e-5)
            assert r_eps == pytest.approx(p_eps, rel=1e-6, abs=1e-9), (
                f"sigma={sigma} q={q}: rust {r_eps} != python {p_eps}"
            )


def test_sr25519_vrf_verifier_binds_key_context_and_proof():
    seed = bytes(range(32))
    public_key, restored_seed = fp.generate_sr25519_vrf_keypair(seed)
    assert bytes(restored_seed) == seed
    beacon = b"b" * 32
    signed = fp.sign_sr25519_vrf(seed, 7, 3, 2, beacon)

    output = fp.verify_sr25519_vrf(
        public_key,
        7,
        3,
        2,
        beacon,
        signed["pre_output"],
        signed["proof"],
    )
    assert bytes(output) == bytes(signed["output"])

    assert (
        fp.verify_sr25519_vrf(
            public_key,
            7,
            4,  # replayed in a different epoch
            2,
            beacon,
            signed["pre_output"],
            signed["proof"],
        )
        is None
    )
    tampered = bytearray(signed["proof"])
    tampered[-1] ^= 1
    assert (
        fp.verify_sr25519_vrf(
            public_key,
            7,
            3,
            2,
            beacon,
            signed["pre_output"],
            bytes(tampered),
        )
        is None
    )

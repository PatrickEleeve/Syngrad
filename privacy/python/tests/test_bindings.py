import copy
import hashlib

import flchain_privacy as fp
import pytest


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


def _v2_context(signing_key, secret_kind="pairwise_dh_sk"):
    return {
        "protocol_version": 6,
        "genesis_hash": b"\x01" * 32,
        "task_id": 0x0102030405060708,
        "epoch": 0x11121314,
        "shard_index": 0x2122,
        "chain_round_id": 0x31323334,
        "attempt": 0x41424344,
        "cohort_hash": b"\x02" * 32,
        "threshold": 2,
        "secret_kind": secret_kind,
        "dealer": {
            "worker_id": "dealer-alpha",
            "account": b"\x03" * 32,
            "mask_public_key": b"\x04" * 32,
            "identity_public_key": bytes(fp.identity_public_key(signing_key)),
        },
    }


def _v2_share(holder_id=9, value=b"\x06" * 32):
    return {
        "holder": {
            "worker_id": "holder-beta",
            "account": b"\x05" * 32,
            "holder_id": holder_id,
        },
        "share": value,
    }


def test_v2_key_share_transcript_and_signature_bind_every_field():
    signing_key = b"\x07" * 32
    context = _v2_context(signing_key)
    share = _v2_share()
    transcript = bytes(fp.key_share_transcript_v2(context, share))
    assert hashlib.sha256(transcript).hexdigest() == (
        "f8fe8dfa1c9001070b6abbc65f29c047c34f183cd343577c6354dabac6f8ff95"
    )
    signature = bytes(fp.sign_key_share_v2(signing_key, context, share))
    assert signature == bytes(fp.sign_key_share_v2(signing_key, context, share))
    assert fp.verify_key_share_v2(context, share, signature)

    changed_packages = []
    for field in (
        "protocol_version",
        "task_id",
        "epoch",
        "shard_index",
        "chain_round_id",
        "attempt",
        "threshold",
    ):
        changed = copy.deepcopy(context)
        changed[field] += 1
        changed_packages.append((changed, share))
    for field in ("genesis_hash", "cohort_hash"):
        changed = copy.deepcopy(context)
        changed[field] = bytes([changed[field][0] ^ 1]) + changed[field][1:]
        changed_packages.append((changed, share))
    for field in ("worker_id", "account", "mask_public_key"):
        changed = copy.deepcopy(context)
        if field == "worker_id":
            changed["dealer"][field] += "x"
        else:
            value = changed["dealer"][field]
            changed["dealer"][field] = bytes([value[0] ^ 1]) + value[1:]
        changed_packages.append((changed, share))
    changed = copy.deepcopy(context)
    changed["dealer"]["identity_public_key"] = bytes(
        fp.identity_public_key(b"\x08" * 32)
    )
    changed_packages.append((changed, share))

    for field in ("worker_id", "account", "holder_id"):
        changed_share = copy.deepcopy(share)
        if field == "worker_id":
            changed_share["holder"][field] += "x"
        elif field == "holder_id":
            changed_share["holder"][field] += 1
        else:
            value = changed_share["holder"][field]
            changed_share["holder"][field] = bytes([value[0] ^ 1]) + value[1:]
        changed_packages.append((context, changed_share))
    changed_share = copy.deepcopy(share)
    changed_share["share"] = bytes([share["share"][0] ^ 1]) + share["share"][1:]
    changed_packages.append((context, changed_share))

    # Cross-kind replay is rejected independently from every other field.
    changed = copy.deepcopy(context)
    changed["secret_kind"] = "self_mask_seed"
    changed_packages.append((changed, share))

    for changed_context, changed_share in changed_packages:
        assert not fp.verify_key_share_v2(changed_context, changed_share, signature)


def test_reconstruct_threshold_secret_v2_verifies_before_recovery():
    signing_key = b"\x07" * 32
    context = _v2_context(signing_key, secret_kind="self_mask_seed")
    secret = b"\x2a" * 32
    split = fp.shamir_split_key(secret, 2, [9, 10, 11])
    signed = []
    for index, raw_share in enumerate(split):
        package = _v2_share(raw_share["holder_id"], bytes(raw_share["share"]))
        package["holder"]["worker_id"] = f"holder-{index}"
        package["holder"]["account"] = bytes([index]) + b"\x05" * 31
        package["signature"] = bytes(
            fp.sign_key_share_v2(signing_key, context, package)
        )
        signed.append(package)

    assert bytes(fp.reconstruct_threshold_secret_v2(context, signed[:2])) == secret
    with pytest.raises(ValueError, match="insufficient key shares"):
        fp.reconstruct_threshold_secret_v2(context, signed[:1])
    with pytest.raises(ValueError, match="duplicate holder id"):
        fp.reconstruct_threshold_secret_v2(context, [signed[0], signed[0]])

    tampered = copy.deepcopy(signed[:2])
    tampered[0]["share"] = bytes([tampered[0]["share"][0] ^ 1]) + tampered[0][
        "share"
    ][1:]
    with pytest.raises(ValueError, match="invalid ed25519 signature"):
        fp.reconstruct_threshold_secret_v2(context, tampered)

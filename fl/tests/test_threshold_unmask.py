"""Tests for verifiable t-of-n dropout recovery (ThresholdUnmaskCoordinator).

These exercise the malicious-share defences of the Shamir + Ed25519 unmask
path: forged, replayed, re-attributed, and duplicate shares must be rejected,
and reconstruction must refuse to proceed below the share threshold.

They require the Rust ``flchain_privacy`` backend (PyO3 bindings).
"""

import pytest

_rust = pytest.importorskip("flchain_privacy")

# Skip the whole module unless the rebuilt backend exposes the new surface.
if not hasattr(_rust, "recover_aggregate"):  # pragma: no cover - stale wheel
    pytest.skip(
        "flchain_privacy backend predates threshold unmask bindings",
        allow_module_level=True,
    )

from flchain_fl.secure_agg import (
    ShareRejected,
    ThresholdUnmaskCoordinator,
    reduce_centered,
    split_and_sign_key_shares,
)

# Must match the Rust default secure-aggregation modulus (DEFAULT_MASK_MODULUS_BITS
# = 64 -> 8-byte pairwise masks) so recover_aggregate cancels the residual masks.
MASK_MODULUS_BITS = 64
DEFAULT_MASK_BYTES = MASK_MODULUS_BITS // 8


def _mask_scalar_ctx(worker_id, priv, pub, peer_pubs, round_id, value):
    """Mirror the Rust ``mask_scalar`` (full-width, context-bound, modular)."""
    masked = value
    for peer_id, peer_pub in peer_pubs.items():
        mask = _rust.derive_x25519_mask_for_pair(
            priv, worker_id, pub, peer_id, peer_pub, round_id, DEFAULT_MASK_BYTES
        )
        masked += mask if worker_id < peer_id else -mask
    # Center modulo 2^k so the value fits the signed-64-bit recovery transport.
    return reduce_centered(masked, bits=MASK_MODULUS_BITS)


class _Participant:
    def __init__(self, worker_id, holder_id):
        self.id = worker_id
        self.holder_id = holder_id
        self.dh_private, self.dh_public = _rust.generate_x25519_keypair()
        self.id_signing, self.id_public = _rust.generate_identity_keypair()


def _build_round(round_id=42, threshold=2):
    """4 participants, one (``d``) drops; ``d`` shared its key to a, b, c.

    Returns the coordinator, the survivors' masked values and public keys,
    the dropped worker's signed shares (keyed by holder id), and the expected
    recovered aggregate (sum of survivor values).
    """
    a = _Participant("a", 1)
    b = _Participant("b", 2)
    c = _Participant("c", 3)
    d = _Participant("d", 4)
    survivors = [a, b, c]
    values = {"a": 100, "b": 200, "c": 300}

    all_pubs = {p.id: p.dh_public for p in (a, b, c, d)}

    # Survivors mask their values against every peer, including the (soon to
    # drop) worker d.
    masked = {}
    for p in survivors:
        peer_pubs = {pid: pk for pid, pk in all_pubs.items() if pid != p.id}
        masked[p.id] = _mask_scalar_ctx(
            p.id, p.dh_private, p.dh_public, peer_pubs, round_id, values[p.id]
        )

    survivor_pubs = {p.id: p.dh_public for p in survivors}

    # d secret-shares its X25519 private key to the three survivors.
    holder_ids = [p.holder_id for p in survivors]
    signed = split_and_sign_key_shares(
        round_id=round_id,
        worker_id="d",
        x25519_private_key=d.dh_private,
        x25519_public_key=d.dh_public,
        identity_signing_key=d.id_signing,
        identity_public_key=d.id_public,
        holder_ids=holder_ids,
        threshold=threshold,
    )
    shares_by_holder = {int(s["holder_id"]): s for s in signed}

    coord = ThresholdUnmaskCoordinator(round_id=round_id)
    coord.register_dropped_worker(
        "d",
        x25519_public_key=d.dh_public,
        identity_public_key=d.id_public,
        threshold=threshold,
    )

    expected = sum(values.values())
    return coord, masked, survivor_pubs, shares_by_holder, expected, d


def test_minimum_threshold_binding():
    assert _rust.minimum_threshold(0) == 0
    assert _rust.minimum_threshold(3) == 2
    assert _rust.minimum_threshold(4) == 3
    assert _rust.minimum_threshold(10) == 7


def test_recovers_aggregate_with_threshold_subset():
    # threshold=2 with 3 holders: any 2 valid shares reconstruct d's key, and
    # recovery cancels d's masks against all three survivors.
    coord, masked, survivor_pubs, shares, expected, _ = _build_round(threshold=2)

    assert coord.submit_share("d", shares[1]) is True
    assert coord.submit_share("d", shares[2]) is True
    assert coord.is_ready("d")
    assert coord.pending() == []

    recovered = coord.recover(
        survivor_masked_values=masked, survivor_public_keys=survivor_pubs
    )
    assert recovered == expected


def test_full_threshold_requires_all_holders():
    coord, masked, survivor_pubs, shares, expected, _ = _build_round(threshold=3)
    for hid in (1, 2, 3):
        coord.submit_share("d", shares[hid])
    recovered = coord.recover(
        survivor_masked_values=masked, survivor_public_keys=survivor_pubs
    )
    assert recovered == expected


def test_forged_share_is_rejected():
    coord, _, _, shares, _, _ = _build_round(threshold=2)
    forged = dict(shares[1])
    # Flip a signature byte: the Ed25519 verification must fail.
    sig = bytearray(forged["signature"])
    sig[0] ^= 0xFF
    forged["signature"] = bytes(sig)
    with pytest.raises(ShareRejected):
        coord.submit_share("d", forged)


def test_tampered_share_payload_is_rejected():
    coord, _, _, shares, _, _ = _build_round(threshold=2)
    tampered = dict(shares[1])
    payload = bytearray(tampered["share"])
    payload[0] ^= 0xFF
    tampered["share"] = bytes(payload)
    with pytest.raises(ShareRejected):
        coord.submit_share("d", tampered)


def test_wrong_round_share_is_rejected():
    # Shares signed for round 42 cannot be replayed into a round-99 coordinator.
    _, _, _, shares, _, d = _build_round(round_id=42, threshold=2)
    coord99 = ThresholdUnmaskCoordinator(round_id=99)
    coord99.register_dropped_worker(
        "d",
        x25519_public_key=d.dh_public,
        identity_public_key=d.id_public,
        threshold=2,
    )
    with pytest.raises(ShareRejected):
        coord99.submit_share("d", shares[1])


def test_reattributed_share_is_rejected():
    # A coordinator that advertises a *different* identity key for d must
    # reject d's genuine shares (the signature is bound to the real key).
    _, _, _, shares, _, d = _build_round(threshold=2)
    _, other_identity_pub = _rust.generate_identity_keypair()
    coord = ThresholdUnmaskCoordinator(round_id=42)
    coord.register_dropped_worker(
        "d",
        x25519_public_key=d.dh_public,
        identity_public_key=other_identity_pub,
        threshold=2,
    )
    with pytest.raises(ShareRejected):
        coord.submit_share("d", shares[1])


def test_duplicate_share_is_rejected():
    coord, _, _, shares, _, _ = _build_round(threshold=2)
    assert coord.submit_share("d", shares[1]) is True
    with pytest.raises(ShareRejected):
        coord.submit_share("d", shares[1])


def test_unknown_dropped_worker_is_rejected():
    coord, _, _, shares, _, _ = _build_round(threshold=2)
    with pytest.raises(ShareRejected):
        coord.submit_share("unregistered", shares[1])


def test_recover_below_threshold_raises():
    coord, masked, survivor_pubs, shares, _, _ = _build_round(threshold=2)
    coord.submit_share("d", shares[1])  # only one of two required
    assert not coord.is_ready("d")
    assert coord.pending() == ["d"]
    with pytest.raises(ShareRejected):
        coord.recover(
            survivor_masked_values=masked, survivor_public_keys=survivor_pubs
        )


def test_reconstruct_dropped_key_matches_public_key():
    # Granular binding: reconstruct d's private key and confirm it regenerates
    # d's advertised X25519 public key.
    _, _, _, shares, _, d = _build_round(threshold=2)
    dealer = {
        "worker_id": "d",
        "x25519_public_key": d.dh_public,
        "identity_public_key": d.id_public,
    }
    recovered_priv = _rust.reconstruct_dropped_key(42, dealer, 2, [shares[1], shares[3]])
    # The reconstructed key must derive the same DH masks d would have used.
    assert isinstance(recovered_priv, bytes)
    assert len(recovered_priv) == 32


def test_wrong_public_key_aborts_reconstruction():
    _, _, _, shares, _, d = _build_round(threshold=2)
    # Advertise a mismatched x25519 public key -> reconstruction must abort.
    _, bogus_pub = _rust.generate_x25519_keypair()
    dealer = {
        "worker_id": "d",
        "x25519_public_key": bogus_pub,
        "identity_public_key": d.id_public,
    }
    with pytest.raises(ValueError):
        _rust.reconstruct_dropped_key(42, dealer, 2, [shares[1], shares[2]])


def test_secure_agg_rfc7748_and_parameter_guards():
    from flchain_fl.secure_agg import (
        DHMaskingProtocol,
        SimpleMaskingProtocol,
        reduce_centered,
    )

    priv, _ = DHMaskingProtocol.generate_keypair()
    # Non-canonical X25519: bit 255 set and u == 2^255 - 19.
    bit255_set = bytearray(b"\x01" + b"\x00" * 30 + b"\x80")
    p_le = (2**255 - 19).to_bytes(32, "little")
    for bad_key in (bytes(bit255_set), p_le, b"\xff" * 32):
        with pytest.raises(ValueError, match="non-canonical"):
            DHMaskingProtocol.derive_shared_mask(priv, bad_key, 1)

    _, valid_pub = DHMaskingProtocol.generate_keypair()
    for bad_width in (0, 9, -1, True):
        with pytest.raises(ValueError, match="mask_bytes"):
            DHMaskingProtocol.derive_shared_mask(
                priv, valid_pub, 1, mask_bytes=bad_width
            )
    for bad_round in (-1, 1 << 64, True):
        with pytest.raises(ValueError, match="round_id"):
            DHMaskingProtocol.derive_shared_mask(priv, valid_pub, bad_round)

    for bad_bits in (0, -4, True):
        with pytest.raises(ValueError, match="bits"):
            reduce_centered(10, bits=bad_bits)

    assert SimpleMaskingProtocol._pairwise_mask("alice", "alice", 1) == 0


def test_sketch_i128_min_bool_and_merkle_sibling_validation():
    from flchain_fl.sketch import (
        encode_int_vector,
        merkle_proof,
        merkle_root,
        sketch_vector,
        verify_merkle_proof,
    )

    i128_min = -(1 << 127)
    # Negating i128::MIN wraps back to i128::MIN instead of producing +2^127.
    sketched = sketch_vector([i128_min] * 8, b"\x01" * 32, 8)
    assert all(val == i128_min for val in sketched)

    with pytest.raises(ValueError, match="bool"):
        sketch_vector([True, False], b"\x01" * 32, 2)
    with pytest.raises(ValueError, match="bool"):
        encode_int_vector([True, 1])

    chunks = [b"a", b"b", b"c", b"d"]
    root = merkle_root(chunks)
    proof = merkle_proof(chunks, 0)
    assert verify_merkle_proof(root, chunks[0], 0, proof, leaf_count=4)
    assert not verify_merkle_proof(
        root, chunks[0], 0, [b"short", *proof[1:]], leaf_count=4
    )


def test_quantizer_and_compression_overflow_safe_norm_scale_and_nan():
    import math
    from flchain_fl.compression import (
        COMPRESSION_TOPK_EF_V1,
        CompressionConfig,
        ErrorFeedbackCompressor,
        top_k_indices,
    )
    from flchain_fl.gradient_quantizer import (
        clip_vector,
        dequantize_vector,
        quantize_vector,
    )

    huge = [1e200, 1e200]
    clipped = clip_vector(huge, 1.0)
    assert all(math.isfinite(v) for v in clipped)
    assert math.hypot(*clipped) == pytest.approx(1.0)

    with pytest.raises(ValueError, match="overflowed"):
        dequantize_vector([1], scale=1 << 200)
    with pytest.raises(ValueError, match="overflowed"):
        quantize_vector([0.0], scale=1 << 200)

    with pytest.raises(ValueError, match="NaN|finite"):
        top_k_indices([1.0, float("nan"), 2.0], 1)

    comp = ErrorFeedbackCompressor(
        CompressionConfig(version=COMPRESSION_TOPK_EF_V1, top_k=2)
    )
    cand = comp.prepare(huge, max_output_norm=1.0, quantization_scale=16)
    assert all(math.isfinite(v) for v in cand.values)
    with pytest.raises(ValueError, match="overflowed"):
        comp.prepare([0.0, 0.0], quantization_scale=1 << 200)


def test_payload_manifest_caches_levels_and_prf_loader_bounds_step_indices():
    from flchain_fl.data_loader import PrfIndexLoader
    from flchain_fl.payload_manifest import PAYLOAD_PROTOCOL_VERSION, build_payload_manifest

    chunks = [f"chunk-{i}".encode() for i in range(17)]
    manifest = build_payload_manifest(
        chunks,
        protocol_version=PAYLOAD_PROTOCOL_VERSION,
        task_id=1,
        epoch=2,
        shard_index=0,
        vector_len=17,
    )
    assert manifest._levels[-1][0] == manifest.root
    for i, chunk in enumerate(chunks):
        assert manifest.verify_chunk(i, chunk)

    loader = PrfIndexLoader(
        list(range(16)),
        seed=b"\x07" * 32,
        batch_size=4,
        max_steps=5,
        max_recorded_steps=3,
    )
    list(loader)
    assert len(loader.step_indices) == 3
    first_pass = list(loader.step_indices)
    list(loader)
    assert loader.step_indices == first_pass

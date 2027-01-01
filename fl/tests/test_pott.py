"""PoTT canonical encodings + transcript recorder (docs/FLPOW_SECURITY.md S1/S2).

These formats are consensus-relevant: changing any of them after launch
costs a testnet reset, so the tests below pin the properties an independent
reimplementation must reproduce, not just "it runs".
"""

from __future__ import annotations

import pytest

from flchain_fl.pott import (
    DEFAULT_SCALE_LOG2,
    TrainingTranscript,
    TranscriptRecorder,
    TranscriptStateStore,
    canonical_record_bytes,
    dataset_leaf,
    dataset_root,
    derive_audit_steps,
    derive_batch_indices,
    derive_round_seed,
    hyper_hash,
    merkle_path,
    merkle_root,
    state_hash,
    transcript_leaf,
    training_commitment,
    verify_merkle_path,
)

HYPER = hyper_hash(
    learning_rate=0.01,
    batch_size=4,
    num_steps=8,
    optimizer="sgd",
    clip_norm=1.0,
    dp_sigma=1.1,
    dtype="float32",
)


def _recorder(state_before=(0.0,), **kwargs):
    # LOW-13: step 0's state_before must hash to the committed model_root, so
    # a recorder constructed with a placeholder root can no longer start the
    # chain anywhere else. Derive the anchor from the initial state.
    model_root = kwargs.pop("model_root", None)
    if model_root is None:
        model_root = state_hash(list(state_before))
    return TranscriptRecorder(
        task_id=0,
        epoch=1,
        shard_index=0,
        seed=b"\x01" * 32,
        data_root=b"\x02" * 32,
        model_root=model_root,
        hyper=HYPER,
        **kwargs,
    )


# --- canonicalisation ----------------------------------------------------


def test_canonical_record_handles_the_shape_the_loaders_actually_yield():
    # Regression for review blocker 2: the repo's loaders yield
    # {"input": Tensor, "target": Tensor}, which is NOT JSON-serialisable —
    # a JSON-only encoder would have failed on every model in the zoo.
    torch = pytest.importorskip("torch")
    record = {"input": torch.tensor([[1.0, 2.0], [3.0, 4.0]]), "target": torch.tensor([1])}
    encoded = canonical_record_bytes(record)
    assert isinstance(encoded, bytes) and encoded

    # Deterministic, and sensitive to the values AND the shape.
    assert encoded == canonical_record_bytes(
        {"input": torch.tensor([[1.0, 2.0], [3.0, 4.0]]), "target": torch.tensor([1])}
    )
    assert encoded != canonical_record_bytes(
        {"input": torch.tensor([[1.0, 2.0], [3.0, 5.0]]), "target": torch.tensor([1])}
    )
    assert encoded != canonical_record_bytes(
        {"input": torch.tensor([1.0, 2.0, 3.0, 4.0]), "target": torch.tensor([1])}
    )


def test_canonical_record_is_torch_free_for_plain_data():
    assert canonical_record_bytes({"a": 1, "b": "x"}) == canonical_record_bytes(
        {"b": "x", "a": 1}
    ), "key order must not matter"
    assert canonical_record_bytes([1, 2]) != canonical_record_bytes([2, 1])


def test_dataset_root_binds_the_salt_and_every_record():
    records = [{"a": 1}, {"a": 2}, {"a": 3}]
    root = dataset_root(records, salt=b"\x09" * 16)
    assert root != dataset_root(records, salt=b"\x0a" * 16), "salt must bind"
    assert root != dataset_root([{"a": 1}, {"a": 2}, {"a": 4}], salt=b"\x09" * 16)
    assert root != dataset_root(records[:2], salt=b"\x09" * 16)
    assert merkle_root([]) == b"\x00" * 32


# --- transcript ----------------------------------------------------------


def test_leaf_binds_the_optimizer_state():
    # THE correction that makes PoTT work at all for mnist-cnn (SGD momentum)
    # and lora (AdamW): theta_{i-1} -> theta_i is not reproducible from
    # parameters alone, so the optimizer state must be in the chain.
    before = state_hash([1.0, 2.0])
    after = state_hash([1.1, 2.1])
    opt_a = state_hash([0.0, 0.0])
    opt_b = state_hash([0.5, 0.5])
    assert transcript_leaf(0, before, opt_a, after, 10) != transcript_leaf(
        0, before, opt_b, after, 10
    )


def test_state_hash_uses_the_fixed_point_grid():
    # Sub-quantum perturbations are invisible — which is exactly why P2b's
    # epsilon can never be set below one quantization unit.
    quantum = 2.0 ** -DEFAULT_SCALE_LOG2
    assert state_hash([1.0]) == state_hash([1.0 + quantum / 8])
    assert state_hash([1.0]) != state_hash([1.0 + quantum * 4])


def test_recorder_builds_a_chain_and_rejects_a_break():
    recorder = _recorder(state_before=[0.0, 0.0])
    recorder.record_step(
        index=0,
        state_before=[0.0, 0.0],
        optimizer_before=[0.0, 0.0],
        state_after=[0.1, 0.1],
        grad_norm_quantized=5,
    )
    recorder.record_step(
        index=1,
        state_before=[0.1, 0.1],
        optimizer_before=[0.1, 0.1],
        state_after=[0.2, 0.2],
        grad_norm_quantized=6,
    )
    assert len(recorder.transcript.leaves) == 2

    # Step 2 must start where step 1 ended. A recorder that accepted a break
    # would emit a transcript no auditor could ever validate.
    with pytest.raises(ValueError, match="chain broken"):
        recorder.record_step(
            index=2,
            state_before=[9.9, 9.9],
            optimizer_before=[0.2, 0.2],
            state_after=[0.3, 0.3],
            grad_norm_quantized=7,
        )


def test_transcript_root_and_commitment_bind_every_input():
    recorder = _recorder()
    recorder.record_step(
        index=0,
        state_before=[0.0],
        optimizer_before=[0.0],
        state_after=[0.1],
        grad_norm_quantized=1,
    )
    transcript = recorder.transcript
    base_root = transcript.root()
    base_commit = transcript.commitment()

    # A different trajectory changes the root...
    other = _recorder()
    other.record_step(
        index=0,
        state_before=[0.0],
        optimizer_before=[0.0],
        state_after=[0.2],
        grad_norm_quantized=1,
    )
    assert other.transcript.root() != base_root

    # ...and each commitment input changes the commitment.
    assert base_commit != training_commitment(
        data_root=b"\x99" * 32, model_root=b"\x03" * 32, hyper=HYPER, seed=b"\x01" * 32
    )
    assert base_commit != training_commitment(
        data_root=b"\x02" * 32, model_root=b"\x99" * 32, hyper=HYPER, seed=b"\x01" * 32
    )
    assert base_commit != training_commitment(
        data_root=b"\x02" * 32, model_root=b"\x03" * 32, hyper=HYPER, seed=b"\x99" * 32
    )


def test_hyper_hash_binds_the_state_hash_grid():
    # scale_log2 decides what a state hash can even see, so it must not be a
    # local convention the worker can loosen after committing.
    base = hyper_hash(
        learning_rate=0.01,
        batch_size=4,
        num_steps=8,
        optimizer="sgd",
        clip_norm=1.0,
        dp_sigma=1.1,
        dtype="float32",
    )
    loosened = hyper_hash(
        learning_rate=0.01,
        batch_size=4,
        num_steps=8,
        optimizer="sgd",
        clip_norm=1.0,
        dp_sigma=1.1,
        dtype="float32",
        scale_log2=4,
    )
    assert base != loosened


# --- batch selection -----------------------------------------------------


def test_batch_indices_are_reproducible_distinct_and_step_local():
    seed = derive_round_seed(b"\x07" * 32, task_id=0, epoch=3, shard_index=0)
    batch = derive_batch_indices(seed, step=0, batch_size=4, dataset_size=32)
    assert batch == derive_batch_indices(seed, step=0, batch_size=4, dataset_size=32)
    assert len(batch) == len(set(batch)) == 4
    assert all(0 <= i < 32 for i in batch)
    # Regression for review blocker 3: the index is ROUND-LOCAL, so the same
    # step number in a different round must not reuse the same batch.
    other_round = derive_round_seed(b"\x07" * 32, task_id=0, epoch=4, shard_index=0)
    assert derive_batch_indices(other_round, step=0, batch_size=4, dataset_size=32) != batch
    assert derive_batch_indices(seed, step=1, batch_size=4, dataset_size=32) != batch


def test_batch_size_is_clamped_to_the_dataset():
    seed = derive_round_seed(b"\x00" * 32, 0, 1, 0)
    assert len(derive_batch_indices(seed, 0, batch_size=99, dataset_size=3)) == 3
    assert derive_batch_indices(seed, 0, batch_size=4, dataset_size=0) == []


# --- durable storage -----------------------------------------------------


def test_transcript_store_round_trips_and_rejects_a_tampered_root(tmp_path):
    # Regression for review blocker 4: the transcript must NOT live in the
    # audit-reveal mailbox, which is consume-on-read and drops unknown keys —
    # it would be silently discarded and then popped exactly when an audit
    # needed it.
    store = TranscriptStateStore(str(tmp_path))
    recorder = _recorder()
    recorder.record_step(
        index=0,
        state_before=[0.0],
        optimizer_before=[0.0],
        state_after=[0.1],
        grad_norm_quantized=1,
    )
    store.put(recorder.transcript)

    loaded = store.get(0, 1, 0)
    assert loaded is not None
    assert loaded.root() == recorder.transcript.root()
    assert loaded.commitment() == recorder.transcript.commitment()
    # Reading it does NOT delete it — an audit may come later.
    assert store.get(0, 1, 0) is not None

    payload = recorder.transcript.to_json()
    payload["transcript_root"] = ("00" * 32)
    with pytest.raises(ValueError, match="transcript_root"):
        TrainingTranscript.from_json(payload)


def test_transcript_store_prunes_old_epochs(tmp_path):
    store = TranscriptStateStore(str(tmp_path))
    for epoch in (1, 2, 3):
        recorder = TranscriptRecorder(
            task_id=0,
            epoch=epoch,
            shard_index=0,
            seed=b"\x01" * 32,
            data_root=b"\x02" * 32,
            model_root=b"\x03" * 32,
            hyper=HYPER,
        )
        store.put(recorder.transcript)
    assert store.prune(keep_epochs=[3], task_id=0, shard_index=0) == 2
    assert store.get(0, 3, 0) is not None
    assert store.get(0, 1, 0) is None


# --- Merkle openings + audited step selection (P2b) ----------------------


def test_merkle_paths_verify_at_every_index_and_reject_a_wrong_one():
    for size in (1, 2, 3, 5, 7, 8, 16):
        leaves = [bytes([index % 256]) * 32 for index in range(size)]
        root = merkle_root(leaves)
        for index in range(size):
            assert verify_merkle_path(leaves[index], index, merkle_path(leaves, index), root)
        if size > 1:
            # The side of each sibling comes from the INDEX, never the proof,
            # so replaying a valid path at the wrong index must fail — that is
            # what stops a prover opening one leaf as another.
            assert not verify_merkle_path(leaves[0], 1, merkle_path(leaves, 0), root)
            assert not verify_merkle_path(b"\xee" * 32, 0, merkle_path(leaves, 0), root)


def test_dataset_leaf_openings_verify_against_the_committed_root():
    records = [{"a": index} for index in range(6)]
    salt = b"\x09" * 16
    root = dataset_root(records, salt=salt)
    leaves = [dataset_leaf(record, salt=salt) for record in records]
    assert merkle_root(leaves) == root
    for index in range(6):
        assert verify_merkle_path(leaves[index], index, merkle_path(leaves, index), root)
    # A record the worker did not commit cannot be opened.
    assert not verify_merkle_path(
        dataset_leaf({"a": 99}, salt=salt), 0, merkle_path(leaves, 0), root
    )


def test_audit_steps_match_the_rust_twin():
    # CROSS-LANGUAGE VECTORS, asserted identically in
    # chain/pallets/fl-pow/src/tests.rs::audit_step_indices_match_the_python_twin.
    # The worker builds its reveal from this function and the chain decides
    # what was in scope; drift means an honest worker reveals steps nobody
    # asked for and is slashed.
    assert derive_audit_steps(b"\x01" * 32, 50, 3) == [20, 23, 34]
    assert derive_audit_steps(b"\xab" * 32, 500, 3) == [192, 358, 479]
    assert derive_audit_steps(b"\x00" * 32, 7, 5) == [0, 1, 2, 4, 5]
    assert derive_audit_steps(b"\xff" * 32, 1, 3) == [0]


def test_audit_steps_are_distinct_and_unpredictable_without_the_beacon():
    steps = derive_audit_steps(b"\x11" * 32, 500, 5)
    assert len(steps) == len(set(steps)) == 5
    assert steps == sorted(steps)
    assert derive_audit_steps(b"\x12" * 32, 500, 5) != steps
    # Degenerate inputs return nothing rather than raising: a commitment with
    # no transcript has no steps to probe, and the caller must treat that as
    # UNAUDITABLE — a failure, never a pass.
    assert derive_audit_steps(b"\x00" * 32, 0, 3) == []
    assert derive_audit_steps(b"\x00" * 32, 10, 0) == []


# --- PoTT v4 (ADR 0052) ----------------------------------------------------

import hashlib  # noqa: E402
import struct  # noqa: E402

from flchain_fl.pott import (  # noqa: E402
    OPTIMIZER_TAG_BF16,
    OPTIMIZER_TAG_F32,
    OPTIMIZER_TAG_U64,
    frozen_root_digest,
    optimizer_state_hash,
)

_V4_HYPER = dict(
    learning_rate=0.1,
    batch_size=2,
    num_steps=4,
    optimizer="SGD",
    clip_norm=1.0,
    dp_sigma=0.0,
    dtype="torch.float32",
)


def _f32(value: float) -> float:
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _sgd_layout(*buffer: float) -> list[float]:
    """One parameter (position 1) with a float32 momentum buffer."""
    return [1.0, 1.0, float(OPTIMIZER_TAG_F32), float(len(buffer)), *buffer]


def test_v4_optimizer_hash_up_to_v3_is_the_state_hash():
    values = [1.0, 0.25, -0.5]
    for version in (1, 2, 3):
        assert optimizer_state_hash(values, version=version) == state_hash(
            values, version=version
        )


def test_v4_optimizer_hash_pins_the_canonical_bytes():
    # An independent implementation must produce exactly these bytes.
    layout = _sgd_layout(0.5, -2.0)
    domain = b"flchain-pott-optimizer-v4"
    expected = hashlib.sha256(
        len(domain).to_bytes(4, "big")
        + domain
        + (1).to_bytes(8, "big")
        + (1).to_bytes(4, "big")
        + (1).to_bytes(4, "big")
        + bytes([OPTIMIZER_TAG_F32])
        + (2).to_bytes(8, "big")
        + struct.pack("<2f", 0.5, -2.0)
    ).digest()
    assert optimizer_state_hash(layout, version=4) == expected
    empty = hashlib.sha256(
        len(domain).to_bytes(4, "big") + domain + (0).to_bytes(8, "big")
    ).digest()
    assert optimizer_state_hash([], version=4) == empty


def test_v4_optimizer_hash_closes_the_grid_cell():
    # Two float32 buffers inside one 2^-16 cell: v3 cannot tell them apart,
    # v4 can (ADR 0051 / ADR 0052).
    small, smaller = _f32(1e-7), _f32(2e-7)
    assert state_hash([small], version=3) == state_hash([smaller], version=3)
    assert optimizer_state_hash(_sgd_layout(small), version=4) != (
        optimizer_state_hash(_sgd_layout(smaller), version=4)
    )


def test_v4_optimizer_hash_encodes_bf16_and_u64_exactly():
    layout = [
        3.0,
        2.0,
        float(OPTIMIZER_TAG_BF16),
        2.0,
        1.5,
        -0.15625,
        float(OPTIMIZER_TAG_U64),
        1.0,
        7.0,
    ]
    digest = optimizer_state_hash(layout, version=4)
    assert len(digest) == 32
    with pytest.raises(ValueError):
        # 0.1 has no exact bfloat16 representation.
        optimizer_state_hash(layout[:4] + [0.1] + layout[5:], version=4)
    with pytest.raises(ValueError):
        optimizer_state_hash(layout[:-1] + [7.5], version=4)


@pytest.mark.parametrize(
    "layout",
    [
        _sgd_layout(0.1),  # 0.1 is not a float32
        _sgd_layout(float("nan")),
        _sgd_layout(float("inf")),
        [1.0, 1.0, float(OPTIMIZER_TAG_F32), 3.0, 0.5],  # length overruns
        [1.0, 1.0, 9.0, 1.0, 0.5],  # unknown tag
        [1.0, 0.0],  # a group without entries
        [1.0],  # truncated header
        _sgd_layout(0.5) + _sgd_layout(0.5),  # positions must increase
        [1.5, 1.0, float(OPTIMIZER_TAG_F32), 1.0, 0.5],  # non-integer position
    ],
)
def test_v4_optimizer_hash_rejects_malformed_layouts(layout):
    with pytest.raises(ValueError):
        optimizer_state_hash(layout, version=4)


def test_v4_hyper_hash_requires_frozen_root_and_keeps_v3_bytes():
    root = "ab" * 32
    with pytest.raises(ValueError):
        hyper_hash(**_V4_HYPER, pott_version=4)
    with pytest.raises(ValueError):
        hyper_hash(**_V4_HYPER, pott_version=4, frozen_root="AB" * 32)
    with pytest.raises(ValueError):
        hyper_hash(**_V4_HYPER, pott_version=3, frozen_root=root)
    v4 = hyper_hash(**_V4_HYPER, pott_version=4, frozen_root=root)
    assert v4 != hyper_hash(**_V4_HYPER, pott_version=4, frozen_root="cd" * 32)
    # v3 preimages carry no frozen_root, so their bytes did not change.
    assert hyper_hash(**_V4_HYPER, pott_version=3) == hyper_hash(
        **_V4_HYPER, pott_version=3, frozen_root=None
    )


def test_v4_frozen_root_binds_names_shapes_and_bytes():
    entries = [("a.weight", "torch.float32", (2,), struct.pack("<2f", 1.0, 2.0))]
    base = frozen_root_digest(entries)
    assert base == frozen_root_digest(list(entries))
    assert base != frozen_root_digest(
        [("a.weight", "torch.float32", (2,), struct.pack("<2f", 1.0, 2.5))]
    )
    assert base != frozen_root_digest(
        [("b.weight", "torch.float32", (2,), struct.pack("<2f", 1.0, 2.0))]
    )
    assert base != frozen_root_digest(
        [("a.weight", "torch.float32", (1, 2), struct.pack("<2f", 1.0, 2.0))]
    )
    assert frozen_root_digest([]) != base
    with pytest.raises(ValueError):
        frozen_root_digest([("b", "x", (), b""), ("a", "x", (), b"")])


def test_rollout_selection_preserves_uniform_anchors_and_cross_language_vectors():
    for byte in range(256):
        beacon = bytes([byte]) * 32
        anchors = derive_audit_steps(beacon, 50, 3)
        selected = derive_audit_steps(beacon, 50, 5)
        assert len(selected) == len(set(selected)) == 5
        assert set(anchors) <= set(selected)
        assert any(i + 1 in selected and i + 2 in selected for i in selected)
    assert derive_audit_steps(bytes([1]) * 32, 50, 5) == [20, 23, 34, 35, 36]
    assert derive_audit_steps(bytes([0xab]) * 32, 500, 5) == [192, 193, 194, 358, 479]


def test_verify_merkle_path_enforces_exact_depth_and_32b_siblings():
    from flchain_fl.pott import merkle_path_from_levels, merkle_tree_levels

    leaves = [bytes([i]) * 32 for i in range(4)]
    levels = merkle_tree_levels(leaves)
    root = merkle_root(leaves)
    assert levels[-1] == [root]

    for index in range(len(leaves)):
        path = merkle_path_from_levels(levels, index)
        assert path == merkle_path(leaves, index)
        assert verify_merkle_path(leaves[index], index, path, root, num_leaves=4)

    # Opening an internal node at a shallower depth must fail when num_leaves is enforced.
    internal_left = levels[1][0]
    shallow_path = [levels[1][1]]
    assert not verify_merkle_path(internal_left, 0, shallow_path, root, num_leaves=4)

    # Non-32-byte sibling must be rejected even without num_leaves.
    valid_path = merkle_path(leaves, 0)
    assert not verify_merkle_path(leaves[0], 0, [b"\x00" * 31, valid_path[1]], root)
    assert not verify_merkle_path(leaves[0], 0, [b"\x00" * 33, valid_path[1]], root)
    assert not verify_merkle_path(leaves[0], -1, valid_path, root)
    assert not verify_merkle_path(leaves[0], True, valid_path, root)
    # Truncated path where index exceeds 2**len(path) must fail even without num_leaves.
    assert not verify_merkle_path(leaves[2], 2, [valid_path[0]], root)


def test_round_state_store_clear_drops_prior_steps(tmp_path):
    from flchain_fl.pott import RoundStateStore

    store = RoundStateStore(str(tmp_path))
    for i in range(5):
        store.record(i, state_before=[float(i)], optimizer_before=[], state_after=[float(i + 1)])
    store.clear()
    store.record(0, state_before=[10.0], optimizer_before=[], state_after=[11.0])
    store.flush(task_id=1, epoch=2, shard_index=0)
    loaded = store.load(task_id=1, epoch=2, shard_index=0)
    assert list(loaded.keys()) == [0]
    assert loaded[0]["state_after"] == [11.0]

"""PoTT v2 state openings and update↔state coordinate mapping (ADR 0045)."""

from __future__ import annotations

import pytest

from flchain_fl.pott import (
    STATE_CHUNK,
    derive_update_coordinates,
    state_chunk_opening,
    state_hash,
    verify_state_chunk_opening,
)
from flchain_fl.update_binding import map_update_coordinate


@pytest.mark.parametrize("length", [1, STATE_CHUNK, STATE_CHUNK + 1, 5 * STATE_CHUNK + 3])
def test_every_coordinate_opens_against_the_v2_state_hash(length):
    values = [0.001 * (i - length / 2) for i in range(length)]
    digest = state_hash(values, version=2)
    for coordinate in range(length):
        opening = state_chunk_opening(values, coordinate)
        assert verify_state_chunk_opening(digest, opening, coordinate) == round(
            values[coordinate] * 2**16
        )


def test_v2_differs_from_v1_and_binds_the_length():
    values = [0.5] * 20
    assert state_hash(values, version=2) != state_hash(values, version=1)
    assert state_hash(values, version=2) != state_hash(values + [0.0], version=2)
    # v3 (ADR 0049) changes only the reveal, so it hashes exactly like v2.
    assert state_hash(values, version=3) == state_hash(values, version=2)
    # v4 (ADR 0052) changes which parameters the vector holds, not the hash.
    assert state_hash(values, version=4) == state_hash(values, version=2)
    with pytest.raises(ValueError):
        state_hash(values, version=5)


@pytest.mark.parametrize(
    "tamper",
    [
        lambda o: o.update(values=[v + 1 for v in o["values"]]),
        lambda o: o.update(chunk_index=o["chunk_index"] + 1),
        lambda o: o.update(length=o["length"] + STATE_CHUNK),
        lambda o: o.update(path=o["path"][:-1]),
        lambda o: o.update(path=o["path"] + ["00" * 32]),
        lambda o: o.update(values=o["values"][:-1]),
        lambda o: o.pop("path"),
    ],
    ids=["values", "relocate", "length", "short-path", "long-path", "width", "missing"],
)
def test_a_tampered_opening_is_rejected(tamper):
    values = [0.01 * i for i in range(4 * STATE_CHUNK + 5)]
    digest = state_hash(values, version=2)
    coordinate = 2 * STATE_CHUNK + 3
    opening = state_chunk_opening(values, coordinate)
    tamper(opening)
    assert verify_state_chunk_opening(digest, opening, coordinate) is None


def test_an_opening_for_one_coordinate_does_not_open_another():
    values = [0.01 * i for i in range(3 * STATE_CHUNK)]
    digest = state_hash(values, version=2)
    opening = state_chunk_opening(values, 5)
    assert verify_state_chunk_opening(digest, opening, STATE_CHUNK + 5) is None


def test_update_coordinates_are_deterministic_distinct_and_in_range():
    coords = derive_update_coordinates(b"\x01" * 32, 1000, 16)
    assert coords == derive_update_coordinates(b"\x01" * 32, 1000, 16)
    assert coords != derive_update_coordinates(b"\x02" * 32, 1000, 16)
    assert len(set(coords)) == 16 and all(0 <= c < 1000 for c in coords)
    assert derive_update_coordinates(b"\x01" * 32, 3, 16) == [0, 1, 2]


# Registration order b, a; state_dict sorted a, b; plus a buffer "m".
LAYOUTS = {
    "parameters": [["b", 2], ["a", 3]],
    "state": [["a", 3], ["b", 2], ["m", 1]],
}


def test_sorted_update_order_maps_onto_registration_order():
    targets = [
        map_update_coordinate(LAYOUTS, c, vector_len=6, num_shards=1, shard_index=0)
        for c in range(6)
    ]
    # update 0..2 = a -> state 2..4; update 3..4 = b -> state 0..1.
    assert [t.state_index for t in targets[:5]] == [2, 3, 4, 0, 1]
    assert targets[5].kind == "unbound"  # buffer: not in the PoTT state


def test_shard_windows_offset_and_pad():
    # full length 6, 4 shards -> window 2; shard 3 covers [6, 8) = padding.
    t = map_update_coordinate(LAYOUTS, 1, vector_len=2, num_shards=4, shard_index=1)
    assert (t.kind, t.state_index) == ("state", 0)  # full index 3 -> b[0]
    padding = map_update_coordinate(LAYOUTS, 0, vector_len=2, num_shards=4, shard_index=3)
    assert padding.kind == "padding"


@pytest.mark.parametrize("vector_len", [4, 7])
def test_an_unmodelled_layout_is_unbound_not_guessed(vector_len):
    # e.g. an adapter-only vector: neither the full state nor a shard window.
    t = map_update_coordinate(LAYOUTS, 0, vector_len=vector_len, num_shards=1, shard_index=0)
    assert t.kind == "unbound"


def test_v4_frozen_parameters_map_to_zero_only_coordinates():
    from flchain_fl.update_binding import map_update_coordinate

    layouts = {
        "parameters": [["base.weight", 4], ["head.weight", 2]],
        "state": [["base.weight", 4], ["head.weight", 2]],
        "frozen": ["base.weight"],
    }
    kwargs = dict(vector_len=6, num_shards=1, shard_index=0)
    # v3: the frozen base is part of the state.
    assert map_update_coordinate(layouts, 0, **kwargs).state_index == 0
    assert map_update_coordinate(layouts, 4, **kwargs).state_index == 4
    # v4: the state holds only the head, and base coordinates must be zero.
    frozen = map_update_coordinate(layouts, 1, trainable_only=True, **kwargs)
    assert (frozen.kind, frozen.full_index) == ("frozen", 1)
    head = map_update_coordinate(layouts, 5, trainable_only=True, **kwargs)
    assert (head.kind, head.state_index, head.full_index) == ("state", 1, 5)


# Registration order: z.lora (2), base (4, frozen), a.lora (3).
ADAPTER_LAYOUTS = {
    "parameters": [["z.lora", 2], ["base", 4], ["a.lora", 3]],
    "state": [["a.lora", 3], ["base", 4], ["z.lora", 2]],
    "frozen": ["base"],
}


def test_v4_adapter_only_update_maps_name_sorted_onto_trainable_state():
    # v4 state (registration order, trainable only): z.lora 0..1, a.lora 2..4.
    # Adapter update (name order): a.lora 0..2, z.lora 3..4.
    targets = [
        map_update_coordinate(
            ADAPTER_LAYOUTS, c, vector_len=5, num_shards=1, shard_index=0,
            trainable_only=True,
        )
        for c in range(5)
    ]
    assert [t.kind for t in targets] == ["state"] * 5
    assert [t.state_index for t in targets] == [2, 3, 4, 0, 1]
    assert [t.global_index for t in targets] == [0, 1, 2, 3, 4]
    # v3 never models the adapter layout.
    v3 = map_update_coordinate(
        ADAPTER_LAYOUTS, 0, vector_len=5, num_shards=1, shard_index=0
    )
    assert v3.kind == "unbound"


def test_v4_adapter_shard_windows_pad_and_an_ambiguous_window_is_unbound():
    # 5 adapter values in 2 shards -> window 3; shard 1 holds 3..4 + padding.
    kwargs = dict(vector_len=3, num_shards=2, shard_index=1, trainable_only=True)
    assert map_update_coordinate(ADAPTER_LAYOUTS, 0, **kwargs).state_index == 0
    assert map_update_coordinate(ADAPTER_LAYOUTS, 2, **kwargs).kind == "padding"
    # A window that fits both layouts cannot be told apart.
    clash = {
        "parameters": [["lora", 4], ["base", 1]],
        "state": [["base", 1], ["lora", 4]],
        "frozen": ["base"],
    }
    # full 5 and adapter 4 both give window 2 with 3 shards.
    target = map_update_coordinate(
        clash, 0, vector_len=2, num_shards=3, shard_index=0, trainable_only=True
    )
    assert target.kind == "unbound"


def test_v4_full_layout_global_index_skips_frozen_parameters():
    # Full update (name order): a.lora 0..2, base 3..6, z.lora 7..8.
    kwargs = dict(vector_len=9, num_shards=1, shard_index=0, trainable_only=True)
    assert map_update_coordinate(ADAPTER_LAYOUTS, 4, **kwargs).kind == "frozen"
    z0 = map_update_coordinate(ADAPTER_LAYOUTS, 7, **kwargs)
    assert (z0.state_index, z0.full_index, z0.global_index) == (0, 7, 3)

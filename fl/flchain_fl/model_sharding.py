from __future__ import annotations


def assign_layers(num_layers: int, num_shards: int) -> list[tuple[int, range]]:
    if num_layers <= 0 or num_shards <= 0:
        return []
    base, remainder = divmod(num_layers, num_shards)
    start = 0
    assignments: list[tuple[int, range]] = []
    for shard_index in range(num_shards):
        width = base + (1 if shard_index < remainder else 0)
        stop = start + width
        assignments.append((shard_index, range(start, stop)))
        start = stop
    return assignments


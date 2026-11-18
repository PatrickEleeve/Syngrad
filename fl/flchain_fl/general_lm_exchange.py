"""Bounded byte transfer for private, one-rank-per-host snapshot replicas.

No Python objects/pickle cross this collective. The installed caller supplies
the exact member names. Each host publishes only after every member is present.
This provides transport integrity, not independent training verification.
"""

import hashlib
from pathlib import Path

MAX_BYTES = 256 * 1024**2
CHUNK_BYTES = 1024 * 1024


def exchange_files(root, members, device, *, max_bytes=MAX_BYTES):
    import torch
    import torch.distributed as dist

    root = Path(root)
    world, rank = dist.get_world_size(), dist.get_rank()
    if (
        set(members) != set(range(world))
        or not 2 <= world <= 8
        or type(max_bytes) is not int
        or not 1 <= max_bytes <= MAX_BYTES
    ):
        raise ValueError("bounded exact snapshot partition required")
    names = [name for r in range(world) for name in members[r]]
    if len(set(names)) != len(names) or any(
        not isinstance(n, str) or Path(n).name != n or n in ("", ".", "..")
        for n in names
    ):
        raise ValueError("distinct flat installed snapshot members required")
    total = 0
    for source in range(world):
        for name in members[source]:
            path = root / name
            if source == rank:
                if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
                    raise ValueError("ordinary private snapshot file required")
                size = path.stat().st_size
                if size > max_bytes:
                    raise ValueError("snapshot exceeds byte bound")
                digest = hashlib.sha256(path.read_bytes()).digest()
                raw = size.to_bytes(8, "big") + digest
                header = torch.tensor(list(raw), dtype=torch.uint8, device=device)
            else:
                header = torch.empty(40, dtype=torch.uint8, device=device)
            dist.broadcast(header, src=source)
            raw = bytes(header.cpu().tolist())
            size, expected = int.from_bytes(raw[:8], "big"), raw[8:]
            total += size
            if total > max_bytes:
                raise ValueError("aggregate snapshot exceeds byte bound")
            temporary = path.with_name(path.name + ".transfer")
            digest = hashlib.sha256()
            with (path.open("rb") if source == rank else temporary.open("xb")) as stream:
                for offset in range(0, size, CHUNK_BYTES):
                    count = min(CHUNK_BYTES, size - offset)
                    if source == rank:
                        block = stream.read(count)
                        if len(block) != count:
                            raise ValueError("snapshot changed during transfer")
                        tensor = torch.frombuffer(bytearray(block), dtype=torch.uint8).to(device)
                    else:
                        tensor = torch.empty(count, dtype=torch.uint8, device=device)
                    dist.broadcast(tensor, src=source)
                    block = tensor.cpu().numpy().tobytes()
                    digest.update(block)
                    if source != rank:
                        stream.write(block)
            if digest.digest() != expected:
                raise ValueError("snapshot transfer digest mismatch")
            if source != rank:
                temporary.replace(path)
            from .general_lm_checkpoint import sync_file

            sync_file(path)
    dist.barrier()

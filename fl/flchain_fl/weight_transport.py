"""Lossless, bounded local-FL weight packets over an authenticated file channel.

This is not the FL chain/gRPC wire format. The caller authenticates the packet
SHA256 and its context (e.g. over SSH); a hash supplied by an attacker is not auth.
Transport bases are independent of the training base used for stale aggregation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import stat
import struct
from pathlib import Path

import numpy as np

from .federated_local import _arrays, _json, _name, model_root

MAGIC = b"FLWGT01\0"
MAX_HEADER = 1024 * 1024
DEFAULT_LIMIT = 64 * 1024 * 1024
_ZSTD_MIN_WINDOW_LOG = 10  # 1 KiB
_ZSTD_MAX_WINDOW_LOG = 23  # 8 MiB


def _zstd_window_log(limit: int) -> int:
    clamped = min(max(1 << _ZSTD_MIN_WINDOW_LOG, limit), 1 << _ZSTD_MAX_WINDOW_LOG)
    return max(
        _ZSTD_MIN_WINDOW_LOG,
        min(_ZSTD_MAX_WINDOW_LOG, clamped.bit_length() - 1),
    )


def _hashes_equal(actual: str, expected: object) -> bool:
    return isinstance(expected, str) and hmac.compare_digest(actual, expected)


class MissingTransportBase(ValueError):
    """Retry with a full packet; never reinterpret XOR bytes as full weights."""


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _limit(limit):
    if type(limit) is not int or not 1 <= limit <= 1024**3:
        raise ValueError("invalid weight byte limit")


def _context(context):
    if type(context) is not dict or len(_json(context).encode()) > 16384:
        raise ValueError("bounded context mapping required")
    return context


def _canonical(model, limit):
    model = _arrays(model, limit)
    schema = [
        [n, a.dtype.newbyteorder("<").str, list(a.shape)] for n, a in model.items()
    ]
    raw = b"".join(
        a.astype(a.dtype.newbyteorder("<"), copy=False).tobytes()
        for a in model.values()
    )
    return model, schema, raw


def _packet(header, payload):
    raw = _json(header).encode()
    if len(raw) > MAX_HEADER:
        raise ValueError("weight header too large")
    return MAGIC + struct.pack(">I", len(raw)) + raw + payload


def encode_weights(
    model, *, context, base=None, receiver_roots=(), limit=DEFAULT_LIMIT
):
    """Choose XOR only when a shared exact base saves >=256 bytes and >=1%.

    Full packets choose raw or Zstd by total packet size. No common base, schema
    mismatch, or insufficient savings always produces a self-contained packet.
    Compression savings are byte savings, not a promise of faster CPU execution.
    """
    import zstandard as zstd

    _limit(limit)
    if isinstance(receiver_roots, (str, bytes, bytearray)):
        raise TypeError(
            "receiver_roots must be a collection of root strings, not a bare string"
        )
    receiver_root_set = set(receiver_roots)
    window_log = _zstd_window_log(limit)
    compressor = zstd.ZstdCompressor(
        compression_params=zstd.ZstdCompressionParameters.from_level(
            3, window_log=window_log
        )
    )
    model, schema, raw = _canonical(model, limit)
    header = dict(
        format="flchain-local-weights-v1",
        context=_context(context),
        schema=schema,
        raw_bytes=len(raw),
        target_root=model_root(model),
        target_sha256=sha256(raw),
        base_root=None,
        mode="full",
    )

    def candidate(body, h):
        packets = []
        for codec, payload in [
            ("raw", body),
            ("zstd", compressor.compress(body)),
        ]:
            packets.append(
                _packet(dict(h, codec=codec, payload_sha256=sha256(payload)), payload)
            )
        return min(packets, key=len)

    full = candidate(raw, header)
    selected, reason = full, "no_common_base"
    if base is not None:
        base, bs, previous = _canonical(base, limit)
        root = model_root(base)
        if root in receiver_root_set and bs == schema:
            delta = np.bitwise_xor(
                np.frombuffer(raw, dtype="u1"), np.frombuffer(previous, dtype="u1")
            ).tobytes()
            diff = candidate(delta, dict(header, mode="xor", base_root=root))
            if len(full) - len(diff) >= max(256, math.ceil(len(full) * 0.01)):
                selected, reason = diff, "shared_base_savings"
            else:
                reason = "no_savings"
    return selected, dict(
        packet_sha256=sha256(selected),
        wire_bytes=len(selected),
        full_wire_bytes=len(full),
        reason=reason,
        mode="xor" if reason == "shared_base_savings" else "full",
        target_root=model_root(model),
    )


def decode_weights(packet, *, expected_sha256, context, base=None, limit=DEFAULT_LIMIT):
    """Authenticate and bound before decompressing; expose no partially decoded model."""
    _limit(limit)
    if len(packet) > limit + MAX_HEADER + 12 or not _hashes_equal(
        sha256(packet), expected_sha256
    ):
        raise ValueError("weight packet size/hash mismatch")
    if len(packet) < 12 or packet[:8] != MAGIC:
        raise ValueError("weight packet format mismatch")
    size = struct.unpack(">I", packet[8:12])[0]
    if not 0 < size <= MAX_HEADER or len(packet) < 12 + size:
        raise ValueError("invalid weight header size")
    encoded = packet[12 : 12 + size]
    h = json.loads(encoded)
    keys = {
        "format",
        "context",
        "schema",
        "raw_bytes",
        "target_root",
        "target_sha256",
        "base_root",
        "mode",
        "codec",
        "payload_sha256",
    }
    if type(h) is not dict or set(h) != keys or _json(h).encode() != encoded:
        raise ValueError("noncanonical weight header")
    if (
        h["format"] != "flchain-local-weights-v1"
        or h["mode"] not in ("full", "xor")
        or h["codec"] not in ("raw", "zstd")
    ):
        raise ValueError("unsupported weight encoding")
    if _json(h["context"]) != _json(_context(context)):
        raise ValueError("weight context mismatch")
    if type(h["raw_bytes"]) is not int or not 0 < h["raw_bytes"] <= limit:
        raise ValueError("expanded weight size exceeds bound")
    schema = h["schema"]
    if type(schema) is not list or not 0 < len(schema) <= 4096:
        raise ValueError("invalid weight schema")
    count, names = 0, []
    for entry in schema:
        if type(entry) is not list or len(entry) != 3:
            raise ValueError("invalid tensor entry")
        name, dtype, shape = entry
        _name(name)
        if (
            dtype not in ("<f4", "<f8")
            or type(shape) is not list
            or len(shape) > 8
            or any(type(n) is not int or n <= 0 for n in shape)
        ):
            raise ValueError("invalid tensor schema")
        count += math.prod(shape) * np.dtype(dtype).itemsize
        if count > limit:
            raise ValueError("tensor size exceeds bound")
        names.append(name)
    if names != sorted(set(names)) or count != h["raw_bytes"]:
        raise ValueError("tensor layout mismatch")
    payload = packet[12 + size :]
    if not _hashes_equal(sha256(payload), h["payload_sha256"]):
        raise ValueError("weight payload hash mismatch")
    previous = None
    if h["mode"] == "xor":
        if base is None:
            raise MissingTransportBase("full retry required: transport base absent")
        base, bs, previous = _canonical(base, limit)
        if bs != schema or not _hashes_equal(model_root(base), h["base_root"]):
            raise MissingTransportBase("full retry required: transport base mismatch")
    elif h["base_root"] is not None:
        raise ValueError("full packet must not depend on a base")
    if h["codec"] == "zstd":
        import zstandard as zstd

        if zstd.frame_content_size(payload) != count:
            raise ValueError("compressed weight size mismatch")
        window_size = 1 << _zstd_window_log(limit)
        raw = zstd.ZstdDecompressor(
            max_window_size=window_size
        ).decompress(payload, max_output_size=count, allow_extra_data=False)
    else:
        raw = payload
    if len(raw) != count:
        raise ValueError("decoded weight size mismatch")
    if previous is not None:
        raw = np.bitwise_xor(
            np.frombuffer(raw, dtype="u1"), np.frombuffer(previous, dtype="u1")
        ).tobytes()
    if not _hashes_equal(sha256(raw), h["target_sha256"]):
        raise ValueError("decoded target hash mismatch")
    model, offset = {}, 0
    for name, dtype, shape in schema:
        n = math.prod(shape) * np.dtype(dtype).itemsize
        model[name] = (
            np.frombuffer(raw[offset : offset + n], dtype=dtype)
            .reshape(shape)
            .astype(np.dtype(dtype).newbyteorder("="), copy=True)
        )
        offset += n
    model = _arrays(model, limit)
    if not _hashes_equal(model_root(model), h["target_root"]):
        raise ValueError("decoded model root mismatch")
    return model


def transfer_weights(
    model, *, context, receiver, base=None, receiver_roots=(), limit=DEFAULT_LIMIT
):
    """Send via a caller-authenticated channel; retry lost-base responses once.

    receiver(packet, packet_sha256) must return its application result or raise
    MissingTransportBase. Integrity/context/aggregation errors never retry.
    """
    _limit(limit)
    # A worker can continue training while a receiver negotiates. Retain one
    # immutable logical target/context across both attempts, even if its caller
    # mutates the original arrays or metadata during the callback.
    model = _arrays(model, limit)
    context = json.loads(_json(_context(context)))
    packet, info = encode_weights(
        model, context=context, base=base, receiver_roots=receiver_roots, limit=limit
    )
    attempted = len(packet)
    try:
        result = receiver(packet, info["packet_sha256"])
    except MissingTransportBase:
        if info["mode"] != "xor":
            raise
        packet, info = encode_weights(model, context=context, limit=limit)
        attempted += len(packet)
        info["reason"] = "receiver_base_missing"
        result = receiver(packet, info["packet_sha256"])
    return result, dict(info, attempted_wire_bytes=attempted)


def read_packet(path, limit=DEFAULT_LIMIT):
    _limit(limit)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(os.fspath(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("weight packet must be a regular file")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            raw = f.read(limit + MAX_HEADER + 13)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > limit + MAX_HEADER + 12:
        raise ValueError("weight packet too large")
    return raw


def publish_file(output, data):
    # Validate completely before publishing; do not replace a prior output.
    import tempfile

    output_path = Path(output)
    parent = output_path.parent
    fd, pending_name = tempfile.mkstemp(dir=parent)
    pending = Path(pending_name)
    try:
        try:
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        os.link(pending, output_path)
        if os.name == "posix":
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            dir_fd = os.open(parent, dir_flags)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        try:
            pending.unlink()
        except FileNotFoundError:
            pass


def main():
    import argparse
    from .federated_local import load_model_file, _pack

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation", choices=["encode", "decode"])
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--context", type=Path, required=True)
    p.add_argument("--base", type=Path)
    p.add_argument("--peer-root", action="append", default=[])
    p.add_argument("--sha256")
    p.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    args = p.parse_args()
    context = json.loads(args.context.read_text())
    base = load_model_file(args.base, args.limit) if args.base else None
    if args.operation == "encode":
        data, result = encode_weights(
            load_model_file(args.input, args.limit),
            context=context,
            base=base,
            receiver_roots=args.peer_root,
            limit=args.limit,
        )
    else:
        model = decode_weights(
            read_packet(args.input, args.limit),
            expected_sha256=args.sha256,
            context=context,
            base=base,
            limit=args.limit,
        )
        data, result = _pack(model), {"root": model_root(model)}
    publish_file(args.output, data)
    print(_json(result))


if __name__ == "__main__":
    main()

import json
import struct

import numpy as np
import pytest

pytest.importorskip("zstandard")
from flchain_fl.federated_local import LocalFederatedAggregator, model_root
from flchain_fl.weight_transport import (
    encode_weights,
    decode_weights,
    MissingTransportBase,
    sha256,
    MAGIC,
    publish_file,
)


def models():
    b = {"w": np.random.default_rng(17).normal(size=16384).astype("float32")}
    t = {"w": b["w"].copy()}
    t["w"][::32] += 0.0001
    return b, t


def packet(base, target, context=None, roots=None):
    return encode_weights(
        target,
        context=context or {},
        base=base,
        receiver_roots=[model_root(base)] if roots is None else roots,
    )


def decode(raw, base, context=None):
    return decode_weights(
        raw, expected_sha256=sha256(raw), context=context or {}, base=base
    )


def mutate(raw, **changes):
    n = struct.unpack(">I", raw[8:12])[0]
    h = json.loads(raw[12 : 12 + n])
    h.update(changes)
    header = json.dumps(h, sort_keys=True, separators=(",", ":")).encode()
    return MAGIC + struct.pack(">I", len(header)) + header + raw[12 + n :]


def test_shared_base_lossless_and_order_independent():
    b, t = models()
    raw, info = packet(b, t)
    assert info["mode"] == "xor" and info["wire_bytes"] < info["full_wire_bytes"]
    assert decode(raw, b)["w"].tobytes() == t["w"].tobytes()
    raw, info = packet(b, b)
    assert decode(raw, b)["w"].tobytes() == b["w"].tobytes()


@pytest.mark.parametrize("reason", ["absent", "mismatch", "no_savings", "schema"])
def test_full_fallback(reason):
    b, t = models()
    roots = [model_root(b)]
    if reason == "absent":
        roots = []
    if reason == "mismatch":
        roots = ["0" * 64]
    if reason == "schema":
        t = {"other": t["w"]}
    if reason == "no_savings":
        t = {"w": np.zeros_like(t["w"])}
    raw, info = packet(b, t, roots=roots)
    assert info["mode"] == "full"
    assert info["reason"] == (
        "no_savings" if reason == "no_savings" else "no_common_base"
    )
    actual = decode(raw, None)
    assert model_root(actual) == model_root(t)


def test_evicted_base_retry_full_does_not_weaken_hash_checks():
    b, t = models()
    raw, _ = packet(b, t)
    for missing in [None, t]:
        with pytest.raises(MissingTransportBase):
            decode(raw, missing)
    corrupted = raw[:-1] + bytes([raw[-1] ^ 1])
    with pytest.raises(ValueError, match="payload hash"):
        decode(corrupted, None)
    full, _ = encode_weights(t, context={})
    assert model_root(decode(full, None)) == model_root(t)


@pytest.mark.parametrize(
    "changes",
    [
        {"raw_bytes": 2**40},
        {"raw_bytes": True},
        {"target_sha256": "0" * 64},
        {"target_root": "0" * 64},
        {"mode": "unknown"},
        {"codec": "unknown"},
        {"schema": [["w", "<f4", [2**40]]]},
        {"schema": [["w", "<f4", [0]]]},
        {"schema": [["w", "<f4", [True]]]},
        {"schema": [["w", "O", [1]]]},
        {"schema": [["w", "<f4", [8192]], ["w", "<f4", [8192]]]},
    ],
)
def test_malformed_authenticated_packet_rejected(changes):
    b, t = models()
    raw, _ = packet(b, t)
    with pytest.raises(ValueError):
        decode(mutate(raw, **changes), b)


def test_auth_context_limits_and_immutable_output(tmp_path):
    b, t = models()
    raw, _ = packet(b, t, {"id": "x"})
    with pytest.raises(ValueError, match="hash"):
        decode_weights(raw, expected_sha256="0" * 64, context={"id": "x"}, base=b)
    with pytest.raises(ValueError, match="context"):
        decode(raw, b, {"id": "y"})
    with pytest.raises(ValueError):
        decode_weights(
            raw, expected_sha256=sha256(raw), context={"id": "x"}, base=b, limit=10
        )
    path = tmp_path / "packet"
    publish_file(path, raw)
    with pytest.raises(FileExistsError):
        publish_file(path, b"bad")
    assert path.read_bytes() == raw
    assert sorted(p.name for p in tmp_path.iterdir()) == ["packet"]


@pytest.mark.parametrize("mode", ["federated-sync", "federated-async"])
def test_sync_async_same_results_restart_replay_and_bad_packet(tmp_path, mode):
    b, t = models()
    u = {"w": b["w"].copy()}
    u["w"][1::32] += 0.0002

    def engine(path):
        return LocalFederatedAggregator(
            path,
            b,
            workers=["a", "b"],
            mode=mode,
            deployment_mode="local",
            max_staleness=1,
        )

    e = engine(tmp_path / "encoded.sqlite")
    ref = engine(tmp_path / "reference.sqlite")
    for worker, target in [("a", t), ("b", u)]:
        update = dict(
            update_id=worker, worker=worker, base_version=0, base_root=model_root(b)
        )
        raw, _ = packet(b, target, dict(update, kind="update"))
        before = e.snapshot()["root"]
        with pytest.raises(ValueError):
            e.submit_transfer(
                raw[:-1], expected_sha256=sha256(raw), transport_base=b, **update
            )
        assert e.snapshot()["root"] == before
        expected = ref.submit(model=target, **update)
        assert (
            e.submit_transfer(
                raw, expected_sha256=sha256(raw), transport_base=b, **update
            )
            == expected
        )
        e.close()
        e = engine(tmp_path / "encoded.sqlite")
        # Same logical update resent as full packet is idempotent.
        full, _ = encode_weights(target, context=dict(update, kind="update"))
        assert (
            e.submit_transfer(full, expected_sha256=sha256(full), **update) == expected
        )
    assert e.snapshot()["root"] == ref.snapshot()["root"]
    assert e.snapshot()["version"] == (1 if mode == "federated-sync" else 2)
    download, info = e.snapshot_transfer(base=b, receiver_roots=[model_root(b)])
    assert model_root(decode(download, b, info["context"])) == e.snapshot()["root"]
    with pytest.raises(PermissionError):
        update = dict(
            update_id="stale", worker="a", base_version=0, base_root=model_root(b)
        )
        full, _ = encode_weights(t, context=dict(update, kind="update"))
        e.submit_transfer(full, expected_sha256=sha256(full), **update)
    e.close()
    ref.close()


def test_lost_cache_automatic_full_retry_and_integrity_no_retry():
    from flchain_fl.weight_transport import transfer_weights

    b, t = models()
    seen = []

    def receiver(raw, digest):
        seen.append(digest)
        return decode_weights(raw, expected_sha256=digest, context={})

    actual, info = transfer_weights(
        t, context={}, receiver=receiver, base=b, receiver_roots=[model_root(b)]
    )
    assert len(seen) == 2 and info["reason"] == "receiver_base_missing"
    assert model_root(actual) == model_root(t)
    seen.clear()

    def broken(raw, digest):
        seen.append(digest)
        raise ValueError("integrity")

    with pytest.raises(ValueError, match="integrity"):
        transfer_weights(
            t, context={}, receiver=broken, base=b, receiver_roots=[model_root(b)]
        )
    assert len(seen) == 1


def test_compressed_trailing_data_and_content_length_rejected():
    b, t = models()
    raw, _ = packet(b, t)
    n = struct.unpack(">I", raw[8:12])[0]
    payload = raw[12 + n :] + b"extra"
    altered = mutate(raw, payload_sha256=sha256(payload)) + b"extra"
    with pytest.raises(Exception):
        decode(altered, b)


def test_existing_cli_transfers_snapshot_and_submits_encoded_update(tmp_path):
    import subprocess
    import sys
    import time

    b, t = models()
    np.savez(tmp_path / "initial.npz", **b)
    np.savez(tmp_path / "trained.npz", **t)
    config = dict(
        journal=str(tmp_path / "cli.sqlite"),
        initial_model=str(tmp_path / "initial.npz"),
        workers=["a"],
        mode="federated-async",
        deployment_mode="local",
    )
    (tmp_path / "config.json").write_text(json.dumps(config))

    def cli(module, *args):
        result = subprocess.run(
            [sys.executable, "-B", "-m", module, *map(str, args)],
            text=True,
            capture_output=True,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    snap = cli(
        "flchain_fl.federated_local",
        "--config",
        tmp_path / "config.json",
        "snapshot",
        "--output",
        tmp_path / "snapshot.wgt",
        "--transport",
        "--transport-base",
        tmp_path / "initial.npz",
        "--peer-root",
        model_root(b),
    )
    assert snap["mode"] == "xor"
    (tmp_path / "context.json").write_text(json.dumps(snap["context"]))
    decoded = cli(
        "flchain_fl.weight_transport",
        "decode",
        "--input",
        tmp_path / "snapshot.wgt",
        "--output",
        tmp_path / "decoded.npz",
        "--context",
        tmp_path / "context.json",
        "--base",
        tmp_path / "initial.npz",
        "--sha256",
        snap["packet_sha256"],
    )
    assert decoded["root"] == model_root(b)
    update = dict(update_id="cli", worker="a", base_version=0, base_root=model_root(b))
    (tmp_path / "update.json").write_text(json.dumps(update))
    (tmp_path / "context.json").write_text(json.dumps(dict(update, kind="update")))
    encoded = cli(
        "flchain_fl.weight_transport",
        "encode",
        "--input",
        tmp_path / "trained.npz",
        "--output",
        tmp_path / "update.wgt",
        "--context",
        tmp_path / "context.json",
        "--base",
        tmp_path / "initial.npz",
        "--peer-root",
        model_root(b),
    )
    now = int(time.time())
    network = dict(
        budget=dict(
            mode="federated-async",
            upload_bytes=1 << 20,
            download_bytes=1 << 20,
            exchanges=2,
            compute_seconds=1,
            deadline=now + 300,
        ),
        measurement=dict(
            upload_mbps=10,
            download_mbps=10,
            rtt_ms=100,
            measured_at=now,
            measurement_ttl=300,
        ),
    )
    (tmp_path / "network.json").write_text(json.dumps(network))
    args = [
        "--config",
        tmp_path / "config.json",
        "submit",
        "--update",
        tmp_path / "update.json",
        "--weights",
        tmp_path / "update.wgt",
        "--network",
        tmp_path / "network.json",
        "--transport-sha256",
        encoded["packet_sha256"],
        "--transport-base",
        tmp_path / "initial.npz",
    ]
    applied = cli("flchain_fl.federated_local", *args)
    assert applied["state"] == "APPLIED" and applied["root"] == model_root(t)
    assert cli("flchain_fl.federated_local", *args) == applied


def test_async_transport_base_can_differ_from_training_base(tmp_path):
    b, t = models()
    u = {"w": t["w"].copy()}
    u["w"][::64] += 0.00001
    e = LocalFederatedAggregator(
        tmp_path / "async.sqlite",
        b,
        workers=["a", "b"],
        mode="federated-async",
        deployment_mode="local",
        max_staleness=1,
    )
    e.submit(
        update_id="a", worker="a", base_version=0, base_root=model_root(b), model=t
    )
    update = dict(update_id="b", worker="b", base_version=0, base_root=model_root(b))
    raw, info = packet(t, u, dict(update, kind="update"))
    assert info["mode"] == "xor"
    e.submit_transfer(
        raw, expected_sha256=info["packet_sha256"], transport_base=t, **update
    )
    expected = {
        "w": (t["w"].astype("float64") * 0.5 + u["w"].astype("float64") * 0.5).astype(
            "float32"
        )
    }
    assert e.snapshot()["root"] == model_root(expected)
    e.close()


def test_context_integer_is_not_boolean():
    b, t = models()
    raw, _ = packet(b, t, {"version": 1})
    with pytest.raises(ValueError, match="context"):
        decode(raw, b, {"version": True})


@pytest.mark.parametrize("dtype", ["float32", "float64"])
def test_scalar_signed_zero_and_multitensor_bytes(dtype):
    target = {
        "z": np.array(-0.0, dtype=dtype),
        "a": np.array([[1.25, -2.5]], dtype=dtype),
    }
    raw, _ = encode_weights(target, context={})
    restored = decode(raw, None)
    assert list(restored) == ["a", "z"]
    for name in target:
        assert restored[name].tobytes() == target[name].tobytes()


def test_nonfinite_target_rejected():
    with pytest.raises(ValueError, match="nonfinite"):
        encode_weights({"w": np.array([float("nan")], dtype="float32")}, context={})


def test_full_retry_freezes_target_and_context_while_worker_continues():
    from flchain_fl.weight_transport import transfer_weights

    b, t = models()
    expected = t["w"].tobytes()
    context = {"id": "original"}
    attempts = []

    def receiver(raw, digest):
        attempts.append(digest)
        if len(attempts) == 1:
            t["w"][:] = 0
            context["id"] = "changed"
            raise MissingTransportBase("lost")
        return decode_weights(raw, expected_sha256=digest, context={"id": "original"})

    restored, info = transfer_weights(
        t, context=context, receiver=receiver, base=b, receiver_roots=[model_root(b)]
    )
    assert restored["w"].tobytes() == expected
    assert info["reason"] == "receiver_base_missing"


def test_large_model_over_64kib_zstd_roundtrip():
    rng = np.random.default_rng(42)
    base = {"w": rng.normal(size=65536).astype("float32")}
    target = {"w": base["w"].copy()}
    target["w"][::16] += 0.001

    full_pkt, full_info = encode_weights(target, context={"kind": "large-full"})
    decoded_full = decode_weights(
        full_pkt,
        expected_sha256=full_info["packet_sha256"],
        context={"kind": "large-full"},
    )
    assert decoded_full["w"].tobytes() == target["w"].tobytes()

    xor_pkt, xor_info = encode_weights(
        target,
        context={"kind": "large-xor"},
        base=base,
        receiver_roots=[model_root(base)],
    )
    assert xor_info["mode"] == "xor"
    decoded_xor = decode_weights(
        xor_pkt,
        expected_sha256=xor_info["packet_sha256"],
        context={"kind": "large-xor"},
        base=base,
    )
    assert decoded_xor["w"].tobytes() == target["w"].tobytes()


def test_bare_string_receiver_roots_rejected():
    b, t = models()
    with pytest.raises(TypeError, match="not a bare string"):
        encode_weights(t, context={}, base=b, receiver_roots=model_root(b))


def test_read_packet_rejects_symlink(tmp_path):
    from flchain_fl.weight_transport import read_packet

    target = tmp_path / "real.pkt"
    target.write_bytes(b"hello")
    link = tmp_path / "link.pkt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        read_packet(link)

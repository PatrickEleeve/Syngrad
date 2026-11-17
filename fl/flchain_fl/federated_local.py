"""Durable local FL aggregation, explicitly outside secure/paid chain rounds.

Full model weights are visible to the trusted operator. This module implements
neither secure aggregation, DP, authentication nor contribution verification.
Callers must authenticate worker identity before invoking submit. No rewards or
receipts are emitted. SQLite is local-disk only, not a shared network mailbox.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path

import numpy as np

from .config import normalize_deployment_mode
from .training_admission import finite, integer, require_aggregation_mode


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _name(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
        raise ValueError("bounded canonical identifier required")
    return value


def _arrays(model, limit):
    if type(model) is not dict or not model or len(model) > 4096:
        raise ValueError("bounded named parameter mapping required")
    result = {}
    size = 0
    for name, array in sorted(model.items()):
        _name(name)
        if (
            not isinstance(array, np.ndarray)
            or array.dtype not in (np.dtype("float32"), np.dtype("float64"))
            or array.size == 0
            or array.ndim > 8
        ):
            raise ValueError("nonempty float32/float64 parameters required")
        size += array.nbytes
        if size > limit:
            raise ValueError("model byte limit exceeded")
        if not np.isfinite(array).all():
            raise ValueError("nonfinite parameters")
        result[name] = np.array(array, copy=True, order="C")
    return result


def _schema(model):
    return [(n, a.dtype.str, list(a.shape)) for n, a in model.items()]


def model_root(model):
    h = hashlib.sha256(b"flchain-local-model-v1\0" + _json(_schema(model)).encode())
    for a in model.values():
        h.update(a.tobytes())
    return h.hexdigest()


def _pack(model):
    b = io.BytesIO()
    np.savez(b, **model)
    return b.getvalue()


def _unpack(raw):
    with np.load(io.BytesIO(raw), allow_pickle=False) as a:
        return {n: a[n] for n in a.files}


class LocalFederatedAggregator:
    """Sample-count-independent buffered model interpolation.

    Sync: one update from every configured worker, current version only.
    Async: buffer_size distinct workers per flush; bounded old base versions;
    alpha/(1+staleness) interpolation weights, divided by buffer size. This is
    an experimental algorithm, not a claimed FedBuff implementation/proof.
    """

    def __init__(
        self,
        path,
        initial_model,
        *,
        workers,
        mode,
        deployment_mode,
        buffer_size=1,
        max_staleness=2,
        alpha=1.0,
        max_model_bytes=64 * 1024 * 1024,
        max_updates=10000,
    ):
        if (
            normalize_deployment_mode(deployment_mode) != "local"
            or normalize_deployment_mode(os.getenv("FLCHAIN_DEPLOYMENT_MODE", "local"))
            != "local"
        ):
            raise PermissionError("local FL engine cannot run in production")
        require_aggregation_mode(mode, production=False)
        integer(max_model_bytes, "max_model_bytes", minimum=1, maximum=1024**3)
        integer(max_updates, "max_updates", minimum=1, maximum=1000000)
        if type(workers) not in (list, tuple) or not workers or len(workers) > 1024:
            raise ValueError("bounded server-owned worker roster required")
        self.workers = tuple(sorted(_name(w) for w in workers))
        if len(set(self.workers)) != len(self.workers):
            raise ValueError("duplicate worker")
        integer(buffer_size, "buffer_size", minimum=1, maximum=len(workers))
        integer(max_staleness, "max_staleness", maximum=1000)
        finite(alpha, "alpha", minimum=0)
        if not 0 < alpha <= 1:
            raise ValueError("alpha must be in (0,1]")
        self.mode = mode
        self.limit = max_model_bytes
        self.max_updates = max_updates
        self.buffer_size = len(workers) if mode == "federated-sync" else buffer_size
        self.max_staleness = 0 if mode == "federated-sync" else max_staleness
        self.alpha = float(alpha)
        model = _arrays(initial_model, self.limit)
        self.schema = _schema(model)
        config = _json(
            {
                "format": 1,
                "workers": self.workers,
                "mode": mode,
                "buffer_size": self.buffer_size,
                "max_staleness": self.max_staleness,
                "alpha": self.alpha,
                "max_model_bytes": max_model_bytes,
                "max_updates": max_updates,
                "initial_root": model_root(model),
                "schema": self.schema,
            }
        )
        path = Path(path)
        if path.is_symlink():
            raise ValueError("journal symlink forbidden")
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        try:
            with self._transaction():
                self.db.execute(
                    "CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)"
                )
                self.db.execute(
                    "CREATE TABLE IF NOT EXISTS models (version INTEGER PRIMARY KEY, root TEXT NOT NULL, payload BLOB NOT NULL)"
                )
                self.db.execute(
                    "CREATE TABLE IF NOT EXISTS updates (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, worker TEXT NOT NULL, base_version INTEGER NOT NULL, payload BLOB, result_version INTEGER, UNIQUE(worker,base_version))"
                )
                old = self.db.execute("SELECT value FROM config WHERE id=1").fetchone()
                if old is None:
                    self.db.execute("INSERT INTO config VALUES (1,?)", (config,))
                    self.db.execute(
                        "INSERT INTO models VALUES (0,?,?)",
                        (model_root(model), _pack(model)),
                    )
                elif old["value"] != config:
                    raise ValueError("journal configuration/initial model mismatch")
                self.snapshot()
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def _transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def close(self):
        self.db.close()

    def snapshot(self):
        row = self.db.execute(
            "SELECT * FROM models ORDER BY version DESC LIMIT 1"
        ).fetchone()
        if row is None:
            raise ValueError("journal model missing")
        model = _arrays(_unpack(row["payload"]), self.limit)
        if _schema(model) != self.schema or model_root(model) != row["root"]:
            raise ValueError("journal model integrity mismatch")
        return {"version": row["version"], "root": row["root"], "model": model}

    def snapshot_transfer(self, *, base=None, receiver_roots=()):
        """Optional lossless encoding for the existing trusted file transport."""
        from .weight_transport import encode_weights

        snap = self.snapshot()
        context = {"kind": "snapshot", "version": snap["version"], "root": snap["root"]}
        packet, info = encode_weights(
            snap["model"],
            context=context,
            base=base,
            receiver_roots=receiver_roots,
            limit=self.limit,
        )
        return packet, dict(info, context=context)

    def submit_transfer(
        self, packet, *, expected_sha256, transport_base=None, **update
    ):
        from .weight_transport import decode_weights

        # Decoding is lossless only. All original training-base, roster, replay,
        # staleness and transaction checks remain in submit().
        model = decode_weights(
            packet,
            expected_sha256=expected_sha256,
            context=dict(update, kind="update"),
            base=transport_base,
            limit=self.limit,
        )
        return self.submit(**update, model=model)

    def _result(self, row):
        version = row["result_version"]
        return {
            "update_id": row["id"],
            "state": "BUFFERED" if version is None else "APPLIED",
            "version": version,
            "root": None
            if version is None
            else self.db.execute(
                "SELECT root FROM models WHERE version=?", (version,)
            ).fetchone()["root"],
            "verification": "UNVERIFIED_LOCAL_AGGREGATION",
            "settlement": "UNSUPPORTED",
        }

    def submit(self, *, update_id, worker, base_version, base_root, model):
        _name(update_id)
        _name(worker)
        integer(base_version, "base_version")
        if worker not in self.workers:
            raise PermissionError("worker outside server-owned roster")
        candidate = _arrays(model, self.limit)
        if _schema(candidate) != self.schema:
            raise ValueError("whole update schema mismatch")
        fingerprint = hashlib.sha256(
            _json([worker, base_version, base_root, model_root(candidate)]).encode()
        ).hexdigest()
        with self._transaction():
            prior = self.db.execute(
                "SELECT * FROM updates WHERE id=?", (update_id,)
            ).fetchone()
            if prior:
                if prior["fingerprint"] != fingerprint:
                    raise ValueError("conflicting update id")
                return self._result(prior)
            if (
                self.db.execute("SELECT COUNT(*) FROM updates").fetchone()[0]
                >= self.max_updates
            ):
                raise PermissionError(
                    "journal update capacity reached; explicit new session required"
                )
            current = self.snapshot()
            staleness = current["version"] - base_version
            known = self.db.execute(
                "SELECT root FROM models WHERE version=?", (base_version,)
            ).fetchone()
            if (
                not known
                or known["root"] != base_root
                or not 0 <= staleness <= self.max_staleness
            ):
                raise PermissionError("unknown, future, stale or mismatched base model")
            if self.db.execute(
                "SELECT 1 FROM updates WHERE worker=? AND (base_version=? OR result_version IS NULL)",
                (worker, base_version),
            ).fetchone():
                raise PermissionError("worker/base replay or worker already buffered")
            self.db.execute(
                "INSERT INTO updates VALUES (?,?,?,?,?,NULL)",
                (update_id, fingerprint, worker, base_version, _pack(candidate)),
            )
            pending = self.db.execute(
                "SELECT * FROM updates WHERE result_version IS NULL ORDER BY id"
            ).fetchall()
            if len(pending) == self.buffer_size:
                weights = [
                    self.alpha
                    / (1 + current["version"] - u["base_version"])
                    / len(pending)
                    for u in pending
                ]
                # Convex combination, no client-supplied sample weights.
                arrays = [_unpack(u["payload"]) for u in pending]
                merged = {}
                for name, old in current["model"].items():
                    value = old.astype(np.float64) * (1 - sum(weights))
                    for weight, update in zip(weights, arrays):
                        value = value + update[name].astype(np.float64) * weight
                    with np.errstate(over="raise", invalid="raise"):
                        merged[name] = value.astype(old.dtype)
                merged = _arrays(merged, self.limit)
                version = current["version"] + 1
                self.db.execute(
                    "INSERT INTO models VALUES (?,?,?)",
                    (version, model_root(merged), _pack(merged)),
                )
                # Keep all version roots for base binding, only the latest weights.
                self.db.execute(
                    "UPDATE models SET payload=x'' WHERE version<?", (version,)
                )
                self.db.execute(
                    "UPDATE updates SET result_version=?, payload=NULL WHERE result_version IS NULL",
                    (version,),
                )
            return self._result(
                self.db.execute(
                    "SELECT * FROM updates WHERE id=?", (update_id,)
                ).fetchone()
            )


def load_model_file(path, limit):
    """Validate ZIP and NPY metadata before allocating worker-supplied arrays."""
    import zipfile

    path = Path(path)
    # Inspect and decode the same bounded byte snapshot, even if the source file
    # is replaced or grows concurrently.
    with path.open("rb") as stream:
        raw = stream.read(limit + 1024**2 + 1)
    if len(raw) > limit + 1024**2:
        raise ValueError("weights file exceeds limit")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        if (
            not infos
            or len(infos) > 4096
            or len({i.filename for i in infos}) != len(infos)
        ):
            raise ValueError("invalid parameter archive")
        if sum(i.file_size for i in infos) > limit + 1024**2:
            raise ValueError("expanded weights exceed limit")
        total = 0
        for info in infos:
            if not info.filename.endswith(".npy"):
                raise ValueError("NPY parameter entries required")
            _name(info.filename[:-4])
            with archive.open(info) as stream:
                version = np.lib.format.read_magic(stream)
                if version == (1, 0):
                    shape, _, dtype = np.lib.format.read_array_header_1_0(stream)
                elif version == (2, 0):
                    shape, _, dtype = np.lib.format.read_array_header_2_0(stream)
                else:
                    raise ValueError("unsupported NPY header version")
                if (
                    len(shape) > 8
                    or dtype not in (np.dtype("float32"), np.dtype("float64"))
                    or any(type(n) is not int or n <= 0 for n in shape)
                ):
                    raise ValueError("invalid parameter header")
                size = math.prod(shape) * dtype.itemsize
                total += size
                if total > limit or info.file_size != stream.tell() + size:
                    raise ValueError(
                        "parameter header byte size exceeds bound or payload"
                    )
    return _arrays(_unpack(raw), limit)


def main():
    """Trusted local operator CLI; files may be transported separately over SSH."""
    import argparse
    import time

    from .training_admission import CommunicationBudget

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    sub = p.add_subparsers(dest="command", required=True)
    snapshot = sub.add_parser("snapshot")
    snapshot.add_argument("--output", type=Path, required=True)
    snapshot.add_argument("--transport", action="store_true")
    snapshot.add_argument("--transport-base", type=Path)
    snapshot.add_argument("--peer-root", action="append", default=[])
    submit = sub.add_parser("submit")
    submit.add_argument("--update", type=Path, required=True)
    submit.add_argument("--weights", type=Path, required=True)
    submit.add_argument("--network", type=Path, required=True)
    submit.add_argument("--transport-sha256")
    submit.add_argument("--transport-base", type=Path)
    args = p.parse_args()
    config = json.loads(args.config.read_text())

    def load(path):
        return load_model_file(path, config.get("max_model_bytes", 64 * 1024 * 1024))

    initial = load(Path(config.pop("initial_model")))
    journal = config.pop("journal")
    engine = LocalFederatedAggregator(journal, initial, **config)
    try:
        if args.command == "snapshot":
            if args.transport:
                data, result = engine.snapshot_transfer(
                    base=load(args.transport_base) if args.transport_base else None,
                    receiver_roots=args.peer_root,
                )
            else:
                if args.transport_base or args.peer_root:
                    raise ValueError("transport options require --transport")
                result = engine.snapshot()
                data = _pack(result.pop("model"))
            from .weight_transport import publish_file

            publish_file(args.output, data)
        else:
            network = json.loads(args.network.read_text())
            budget = CommunicationBudget(**network["budget"])
            if budget.mode != engine.mode:
                raise PermissionError("network policy aggregation mode mismatch")
            budget.assess(**network["measurement"], now=int(time.time()))
            update = json.loads(args.update.read_text())
            if args.transport_sha256:
                from .weight_transport import decode_weights, read_packet

                model = decode_weights(
                    read_packet(args.weights, engine.limit),
                    expected_sha256=args.transport_sha256,
                    context=dict(update, kind="update"),
                    base=load(args.transport_base) if args.transport_base else None,
                    limit=engine.limit,
                )
            else:
                if args.transport_base:
                    raise ValueError("transport base requires packet hash")
                model = load(args.weights)
            if budget.upload_bytes < sum(
                a.nbytes for a in model.values()
            ) or budget.download_bytes < sum(a.nbytes for a in initial.values()):
                raise PermissionError("FL budget must cover full download and upload")
            result = engine.submit(**update, model=model)
        print(_json(result))
    finally:
        engine.close()


if __name__ == "__main__":
    main()

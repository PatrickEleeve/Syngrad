"""Explicit checkpoint v2: immutable bounded shards and verified resumable files.

No v1 artifact or output-bundle encoding changes. A root is small canonical JSON;
its SHA256 commits file names, whole-file hashes, ordered shard offsets and full
immutable artifact manifests. Every shard remains <= the existing 64 MiB limit.
The trusted settlement service alone may close root retention obligations.
Use pin_checkpoint_obligations/close_checkpoint_obligation for roots, never the
single-object artifact-store helpers: root and child responsibility rows must
change together. Remote root PUT may stage a plan before children arrive; root
GET and materialization require every referenced child to exist. A root is not
a completed checkpoint merely because its index uploaded successfully.

Hard bounds are 8 MiB per canonical index, 64 MiB per shard, 4096 files, 65536
shard references and 1 TiB aggregate. Operators must additionally authorize
per-job storage/resource budgets before issuing grants. These bounds do not
claim that arbitrary models or training profiles are supported by a backend.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tempfile
from typing import BinaryIO, Callable, Mapping

from .compute_artifacts import ArtifactManifest, LocalArtifactStore, safe_name
from .compute_artifact_transport import MAX_ARTIFACT_BYTES, manifest_from_dict

CHECKPOINT_FORMAT = "application/vnd.flchain.checkpoint.v2+json"
MAX_INDEX_BYTES = 8 * 1024 * 1024
MAX_FILES = 4096
MAX_SHARDS = 65536
MAX_TOTAL_BYTES = 1024**4
IO_BLOCK = 64 * 1024
DEFAULT_SHARD_BYTES = 8 * 1024 * 1024
_MARKER = ".flchain-checkpoint-v2.json"


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _digest(value):
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError("lowercase SHA256 required")
    return value


def _uint(value, limit=MAX_TOTAL_BYTES):
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError("integer outside checkpoint bounds")
    return value


def checkpoint_path(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 1024
        or "\\" in value
        or "\x00" in value
    ):
        raise ValueError("unsafe checkpoint path")
    p = PurePosixPath(value)
    if (
        p.is_absolute()
        or p.as_posix() != value
        or any(part in {"", ".", "..", _MARKER} for part in value.split("/"))
    ):
        raise ValueError("unsafe checkpoint path")
    return value


@dataclass(frozen=True)
class CheckpointMetadata:
    kind: str
    workload_digest: str
    environment_digest: str
    step: int
    format: str
    world_size: int = 1
    rank_cursors: tuple[int, ...] = (0,)
    epoch: int = 0
    model_files: tuple[str, ...] = ()
    optimizer_files: tuple[str, ...] = ()
    rng_files: tuple[str, ...] = ()
    config_files: tuple[str, ...] = ()

    def __post_init__(self):
        if self.kind not in {"checkpoint", "model", "output"}:
            raise ValueError("unsupported checkpoint kind")
        _digest(self.workload_digest)
        _digest(self.environment_digest)
        _uint(self.step, 2**64 - 1)
        _uint(self.epoch, 2**64 - 1)
        if (
            type(self.world_size) is not int
            or not 1 <= self.world_size <= 4096
            or not isinstance(self.rank_cursors, tuple)
            or len(self.rank_cursors) != self.world_size
        ):
            raise ValueError("invalid checkpoint world size")
        for cursor in self.rank_cursors:
            _uint(cursor, 2**64 - 1)
        if not isinstance(self.format, str) or not 1 <= len(self.format) <= 256:
            raise ValueError("invalid checkpoint format")
        for field in (
            self.model_files,
            self.optimizer_files,
            self.rng_files,
            self.config_files,
        ):
            if (
                not isinstance(field, tuple)
                or len(field) > MAX_FILES
                or tuple(sorted(set(field))) != field
            ):
                raise ValueError("noncanonical checkpoint role paths")
            for path in field:
                checkpoint_path(path)
        if self.kind == "checkpoint" and not all(
            (self.model_files, self.optimizer_files, self.rng_files, self.config_files)
        ):
            raise ValueError(
                "resumable checkpoints require model/config/optimizer/RNG state"
            )


@dataclass(frozen=True)
class CheckpointShard:
    offset: int
    manifest: ArtifactManifest

    def __post_init__(self):
        _uint(self.offset)
        if (
            not isinstance(self.manifest, ArtifactManifest)
            or manifest_from_dict(asdict(self.manifest)) != self.manifest
        ):
            raise ValueError("immutable typed shard manifest required")

    @property
    def size(self):
        return self.manifest.size


@dataclass(frozen=True)
class CheckpointFile:
    path: str
    size: int
    content_sha256: str
    shards: tuple[CheckpointShard, ...]

    def __post_init__(self):
        checkpoint_path(self.path)
        _uint(self.size)
        _digest(self.content_sha256)
        if not isinstance(self.shards, tuple) or len(self.shards) > MAX_SHARDS:
            raise ValueError("too many checkpoint shards")
        offset = 0
        for shard in self.shards:
            if not isinstance(shard, CheckpointShard):
                raise ValueError("invalid shard")
            _uint(shard.offset)
            manifest_from_dict(asdict(shard.manifest))
            if shard.offset != offset or not 1 <= shard.size <= MAX_ARTIFACT_BYTES:
                raise ValueError("noncontiguous checkpoint shard")
            offset += shard.size
        if offset != self.size or (self.size == 0 and self.shards):
            raise ValueError("checkpoint length mismatch")
        if self.size == 0 and self.content_sha256 != hashlib.sha256(b"").hexdigest():
            raise ValueError("empty file digest mismatch")


@dataclass(frozen=True)
class CheckpointManifest:
    metadata: CheckpointMetadata
    tenant: str
    readers: tuple[str, ...]
    retain_until: int
    safety_period: int
    files: tuple[CheckpointFile, ...]
    version: int = 2

    def __post_init__(self):
        if (
            type(self.version) is not int
            or self.version != 2
            or not isinstance(self.metadata, CheckpointMetadata)
        ):
            raise ValueError("checkpoint v2 required")
        safe_name(self.tenant)
        if (
            not isinstance(self.readers, tuple)
            or not self.readers
            or len(self.readers) > 4096
            or tuple(sorted(set(self.readers))) != self.readers
        ):
            raise ValueError("canonical checkpoint ACL required")
        for reader in self.readers:
            safe_name(reader)
        _uint(self.retain_until, 2**64 - 1)
        _uint(self.safety_period, 2**64 - 1)
        if not isinstance(self.files, tuple) or not 1 <= len(self.files) <= MAX_FILES:
            raise ValueError("invalid checkpoint file count")
        paths = tuple(f.path for f in self.files)
        if paths != tuple(sorted(set(paths))):
            raise ValueError("duplicate or unsorted checkpoint path")
        # A file cannot be a parent directory of another file.
        for path in paths:
            if any(
                parent.as_posix() in paths
                for parent in PurePosixPath(path).parents
                if parent.as_posix() != "."
            ):
                raise ValueError("checkpoint path collision")
        if (
            sum(f.size for f in self.files) > MAX_TOTAL_BYTES
            or sum(len(f.shards) for f in self.files) > MAX_SHARDS
        ):
            raise ValueError("checkpoint aggregate limit exceeded")
        for f in self.files:
            for shard in f.shards:
                m = shard.manifest
                if m.environment_digest != self.metadata.environment_digest:
                    raise ValueError("shard environment differs from checkpoint")
                if (m.tenant, m.readers, m.retain_until, m.safety_period) != (
                    self.tenant,
                    self.readers,
                    self.retain_until,
                    self.safety_period,
                ):
                    raise ValueError("shard ACL or retention differs from root")
        roles = (
            self.metadata.model_files
            + self.metadata.optimizer_files
            + self.metadata.rng_files
            + self.metadata.config_files
        )
        if any(path not in paths for path in roles):
            raise ValueError("checkpoint role references absent file")

    def canonical_bytes(self):
        raw = _canonical(asdict(self))
        if len(raw) > MAX_INDEX_BYTES:
            raise ValueError("checkpoint index exceeds bound")
        return raw

    @property
    def content_sha256(self):
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def file(self, path: str) -> CheckpointFile:
        checkpoint_path(path)
        for item in self.files:
            if item.path == path:
                return item
        raise FileNotFoundError(path)

    def shard_manifests(self):
        return tuple(
            {
                s.manifest.manifest_hash: s.manifest
                for f in self.files
                for s in f.shards
            }.values()
        )


def checkpoint_from_bytes(raw: bytes) -> CheckpointManifest:
    if not isinstance(raw, bytes) or len(raw) > MAX_INDEX_BYTES:
        raise ValueError("bounded checkpoint index required")
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != set(
        CheckpointManifest.__dataclass_fields__
    ):
        raise ValueError("invalid checkpoint fields")
    metadata = value["metadata"]
    if not isinstance(metadata, dict) or set(metadata) != set(
        CheckpointMetadata.__dataclass_fields__
    ):
        raise ValueError("invalid checkpoint metadata")
    metadata = dict(metadata)
    for key in (
        "rank_cursors",
        "model_files",
        "optimizer_files",
        "rng_files",
        "config_files",
    ):
        if not isinstance(metadata[key], list):
            raise ValueError("invalid checkpoint metadata list")
        metadata[key] = tuple(metadata[key])
    files = value["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise ValueError("invalid checkpoint file count")
    parsed = []
    count = 0
    for f in files:
        if (
            not isinstance(f, dict)
            or set(f) != set(CheckpointFile.__dataclass_fields__)
            or not isinstance(f["shards"], list)
        ):
            raise ValueError("invalid checkpoint file")
        count += len(f["shards"])
        if count > MAX_SHARDS:
            raise ValueError("too many checkpoint shards")
        shards = []
        for s in f["shards"]:
            if not isinstance(s, dict) or set(s) != {"offset", "manifest"}:
                raise ValueError("invalid checkpoint shard fields")
            shards.append(
                CheckpointShard(s["offset"], manifest_from_dict(s["manifest"]))
            )
        parsed.append(
            CheckpointFile(f["path"], f["size"], f["content_sha256"], tuple(shards))
        )
    result = CheckpointManifest(
        CheckpointMetadata(**metadata),
        value["tenant"],
        tuple(value["readers"]),
        value["retain_until"],
        value["safety_period"],
        tuple(parsed),
        value["version"],
    )
    if result.canonical_bytes() != raw:
        raise ValueError("noncanonical checkpoint index")
    return result


def _no_symlink_ancestors(path: Path):
    for part in (path.absolute(), *path.absolute().parents):
        if part.is_symlink():
            raise ValueError("symlink checkpoint path rejected")


def _open_regular(path: Path):
    _no_symlink_ancestors(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("regular checkpoint file required")
    return os.fdopen(fd, "rb")


def publish_checkpoint(
    store: LocalArtifactStore,
    files: Mapping[str, Path],
    *,
    metadata: CheckpointMetadata,
    tenant: str,
    readers: tuple[str, ...],
    obligations: tuple[str, ...],
    retain_until: int,
    safety_period: int,
    shard_size: int = DEFAULT_SHARD_BYTES,
):
    if type(shard_size) is not int or not 1 <= shard_size <= MAX_ARTIFACT_BYTES:
        raise ValueError("invalid shard size")
    if (
        not isinstance(files, Mapping)
        or not 1 <= len(files) <= MAX_FILES
        or not obligations
    ):
        raise ValueError("bounded files and retention obligations required")
    for obligation in obligations:
        safe_name(obligation)
    # Preflight aggregate lengths before any file allocation or publication.
    total = 0
    for name, path in files.items():
        checkpoint_path(name)
        with _open_regular(Path(path)) as source:
            total += os.fstat(source.fileno()).st_size
        if total > MAX_TOTAL_BYTES:
            raise ValueError("checkpoint aggregate limit exceeded")
    entries = []
    shards_count = 0
    index_bound = 4096
    for name, path in sorted(files.items()):
        hasher = hashlib.sha256()
        offset = 0
        shards = []
        with _open_regular(Path(path)) as source:
            original = os.fstat(source.fileno())
            while True:
                data = source.read(shard_size)
                if not data:
                    break
                offset += len(data)
                total_bound = sum(f.size for f in entries) + offset
                if total_bound > MAX_TOTAL_BYTES or shards_count >= MAX_SHARDS:
                    raise ValueError("checkpoint aggregate limit exceeded")
                hasher.update(data)
                shard = store.publish(
                    data,
                    tenant=tenant,
                    readers=readers,
                    obligations=obligations,
                    retain_until=retain_until,
                    safety_period=safety_period,
                    environment_digest=metadata.environment_digest,
                )
                index_bound += len(shard.canonical_bytes()) + 256
                if index_bound > MAX_INDEX_BYTES:
                    raise ValueError("checkpoint index exceeds bound")
                shards.append(CheckpointShard(offset - len(data), shard))
                shards_count += 1
            final = os.fstat(source.fileno())
            if original.st_size != offset or (
                original.st_size,
                original.st_mtime_ns,
                original.st_ctime_ns,
            ) != (final.st_size, final.st_mtime_ns, final.st_ctime_ns):
                raise ValueError("checkpoint source changed during snapshot")
        entries.append(CheckpointFile(name, offset, hasher.hexdigest(), tuple(shards)))
    manifest = CheckpointManifest(
        metadata,
        tenant,
        tuple(sorted(set(readers))),
        retain_until,
        safety_period,
        tuple(entries),
    )
    raw = manifest.canonical_bytes()
    pin = "root-" + manifest.content_sha256
    preview = ArtifactManifest(
        hashlib.sha256(raw).hexdigest(),
        len(raw),
        tuple(
            hashlib.sha256(raw[i : i + 1024 * 1024]).hexdigest()
            for i in range(0, len(raw), 1024 * 1024)
        ),
        1024 * 1024,
        CHECKPOINT_FORMAT,
        metadata.environment_digest,
        "sha256:" + hashlib.sha256(raw).hexdigest(),
        tenant,
        tuple(sorted(set(readers))),
        retain_until,
        safety_period,
    )
    pin_checkpoint_manifest(store, manifest, preview.manifest_hash, obligations)
    root = store.publish(
        raw,
        tenant=tenant,
        readers=readers,
        obligations=tuple(obligations) + (pin,),
        retain_until=retain_until,
        safety_period=safety_period,
        format=CHECKPOINT_FORMAT,
        environment_digest=metadata.environment_digest,
    )
    return manifest, root


def _checkpoint_objects(manifest, root_id):
    _digest(root_id)
    return tuple({root_id, *(s.manifest_hash for s in manifest.shard_manifests())})


def pin_checkpoint_manifest(
    store: LocalArtifactStore,
    manifest: CheckpointManifest,
    root_id: str,
    obligations: tuple[str, ...],
    *,
    require_root: bool = False,
):
    """Trusted atomic root+child responsibility attachment, including future shards.

    Use before publishing a remote root whose children will upload afterward.
    Obligation rows can precede bytes; later immutable publication preserves them.
    """
    if not isinstance(manifest, CheckpointManifest) or not obligations:
        raise ValueError("checkpoint responsibilities required")
    for obligation in obligations:
        safe_name(obligation)
    pin = "root-" + manifest.content_sha256
    objects = _checkpoint_objects(manifest, root_id)
    store.db.execute("BEGIN IMMEDIATE")
    try:
        if require_root:
            root = store.manifest(root_id)
            if (
                root.content_sha256,
                root.tenant,
                root.readers,
                root.retain_until,
                root.safety_period,
                root.environment_digest,
                root.format,
            ) != (
                manifest.content_sha256,
                manifest.tenant,
                manifest.readers,
                manifest.retain_until,
                manifest.safety_period,
                manifest.metadata.environment_digest,
                CHECKPOINT_FORMAT,
            ):
                raise ValueError("root policy differs from checkpoint")
            for shard in manifest.shard_manifests():
                if store.manifest(shard.manifest_hash) != shard:
                    raise ValueError("checkpoint child manifest differs")
                path = store._path(shard.manifest_hash)
                if not path.is_file() or path.stat().st_size != shard.size:
                    raise FileNotFoundError("checkpoint child unavailable")
        for identifier in objects:
            for obligation in tuple(obligations) + (pin,):
                store.db.execute(
                    "INSERT OR IGNORE INTO obligations VALUES (?,?)",
                    (identifier, obligation),
                )
            store.db.execute(
                "UPDATE artifacts SET closed_at=NULL WHERE id=?", (identifier,)
            )
        store.db.commit()
    except BaseException:
        store.db.rollback()
        raise


def _load_checkpoint(store, root_id, tenant, principal):
    root = store.manifest(root_id)
    if root.format != CHECKPOINT_FORMAT:
        raise ValueError("checkpoint v2 root required")
    manifest = checkpoint_from_bytes(
        store.read(root_id, tenant=tenant, principal=principal)
    )
    if (
        root.tenant,
        root.readers,
        root.retain_until,
        root.safety_period,
        root.environment_digest,
    ) != (
        manifest.tenant,
        manifest.readers,
        manifest.retain_until,
        manifest.safety_period,
        manifest.metadata.environment_digest,
    ):
        raise ValueError("root policy differs from checkpoint")
    return manifest


def pin_checkpoint_obligations(
    store: LocalArtifactStore,
    root_id: str,
    obligations: tuple[str, ...],
    *,
    tenant: str,
    principal: str,
):
    """Trusted checkpoint-aware replacement for generic add_obligations(root).

    Loading precedes the transaction; a cleanup winner can only fail closed.
    Concurrent close cannot remove a subsequently attached responsibility because
    all root and child rows update under one SQLite write lock.
    """
    manifest = _load_checkpoint(store, root_id, tenant, principal)
    pin_checkpoint_manifest(store, manifest, root_id, obligations, require_root=True)


def close_checkpoint_obligation(
    store: LocalArtifactStore,
    root_id: str,
    obligation: str,
    *,
    tenant: str,
    principal: str,
    now: int,
):
    """Trusted settlement-only closure of a published, authenticated root."""
    manifest = _load_checkpoint(store, root_id, tenant, principal)
    close_checkpoint_manifest_obligation(store, manifest, root_id, obligation, now=now)


def close_checkpoint_manifest_obligation(
    store: LocalArtifactStore,
    index: CheckpointManifest,
    root_id: str,
    obligation: str,
    *,
    now: int,
):
    """Trusted atomic closure of a durable root plan, even before root publication.

    The coordinator must have validated and persisted this exact index/root ID
    before granting upload authority, and independently confirmed all related
    settlement rights are terminal. Never expose this function as a worker RPC.
    It releases missing future-child rows as well as uploaded child artifacts.
    """
    if not isinstance(index, CheckpointManifest):
        raise ValueError("trusted typed checkpoint plan required")
    index.canonical_bytes()
    _digest(root_id)
    _uint(now, 2**64 - 1)
    safe_name(obligation)
    store.db.execute("BEGIN IMMEDIATE")
    try:
        manifest = index
        if (
            store.db.execute(
                "SELECT 1 FROM artifacts WHERE id=?", (root_id,)
            ).fetchone()
            is not None
        ):
            root = store.manifest(root_id)
            if (
                root.content_sha256,
                root.tenant,
                root.readers,
                root.retain_until,
                root.safety_period,
                root.environment_digest,
                root.format,
            ) != (
                manifest.content_sha256,
                manifest.tenant,
                manifest.readers,
                manifest.retain_until,
                manifest.safety_period,
                manifest.metadata.environment_digest,
                CHECKPOINT_FORMAT,
            ):
                raise ValueError("durable checkpoint plan differs from published root")
        pin = "root-" + manifest.content_sha256
        if obligation == pin:
            raise PermissionError("root protection closes only after all liabilities")
        objects = _checkpoint_objects(manifest, root_id)
        changed = set()
        for identifier in objects:
            if store.db.execute(
                "DELETE FROM obligations WHERE artifact=? AND obligation=?",
                (identifier, obligation),
            ).rowcount:
                changed.add(identifier)
        pending = store.db.execute(
            "SELECT 1 FROM obligations WHERE artifact=? AND obligation<>?",
            (root_id, pin),
        ).fetchone()
        if pending is None:
            for identifier in objects:
                if store.db.execute(
                    "DELETE FROM obligations WHERE artifact=? AND obligation=?",
                    (identifier, pin),
                ).rowcount:
                    changed.add(identifier)
        for identifier in changed:
            store.db.execute(
                "UPDATE artifacts SET closed_at=COALESCE(closed_at,?) WHERE id=? AND NOT EXISTS (SELECT 1 FROM obligations WHERE artifact=?)",
                (now, identifier, identifier),
            )
        store.db.commit()
    except BaseException:
        store.db.rollback()
        raise


def _verify_file(path: Path, size: int, digest: str):
    h = hashlib.sha256()
    count = 0
    with _open_regular(path) as source:
        while part := source.read(IO_BLOCK):
            count += len(part)
            if count > size:
                raise ValueError("checkpoint file exceeds declared size")
            h.update(part)
    if count != size or h.hexdigest() != digest:
        raise ValueError("checkpoint file integrity failure")


def _verify_shard(path: Path, manifest: ArtifactManifest):
    _verify_file(path, manifest.size, manifest.content_sha256)
    with _open_regular(path) as source:
        for expected in manifest.chunks:
            h = hashlib.sha256()
            remaining = min(manifest.chunk_size, manifest.size - source.tell())
            while remaining:
                part = source.read(min(IO_BLOCK, remaining))
                if not part:
                    raise ValueError("truncated shard")
                remaining -= len(part)
                h.update(part)
            if h.hexdigest() != expected:
                raise ValueError("checkpoint shard chunk mismatch")


def _fsync_directory(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _cached_shard(shard: ArtifactManifest, cache: Path, fetch):
    _no_symlink_ancestors(cache)
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    if cache.is_symlink():
        raise ValueError("symlink checkpoint cache rejected")
    path = cache / shard.manifest_hash
    if path.exists() or path.is_symlink():
        try:
            _verify_shard(path, shard)
            return path
        except (OSError, ValueError):
            path.unlink()
    fd, temporary = tempfile.mkstemp(prefix="transfer-", dir=cache)
    try:
        with os.fdopen(fd, "w+b") as target:
            fetch(shard, target)
            target.flush()
            os.fsync(target.fileno())
        _verify_shard(Path(temporary), shard)
        # Atomic content publication. Identical concurrent transfers are harmless.
        os.replace(temporary, path)
        os.chmod(path, 0o400)
        _fsync_directory(cache)
        return path
    finally:
        Path(temporary).unlink(missing_ok=True)


def materialize_file(
    file: CheckpointFile,
    destination: Path,
    *,
    fetch_shard: Callable[[ArtifactManifest, BinaryIO], None],
    resume_dir: Path,
):
    """Cache only verified shards; publish a whole verified file atomically."""
    if not isinstance(file, CheckpointFile):
        raise ValueError("typed checkpoint file required")
    destination = Path(destination)
    cache = Path(resume_dir)
    _no_symlink_ancestors(destination.parent)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        _verify_file(destination, file.size, file.content_sha256)
        return destination
    fd, temporary = tempfile.mkstemp(prefix="checkpoint-", dir=destination.parent)
    try:
        hasher = hashlib.sha256()
        count = 0
        with os.fdopen(fd, "wb") as out:
            for shard in file.shards:
                path = _cached_shard(shard.manifest, cache, fetch_shard)
                with _open_regular(path) as source:
                    while part := source.read(IO_BLOCK):
                        out.write(part)
                        hasher.update(part)
                        count += len(part)
            out.flush()
            os.fsync(out.fileno())
        if count != file.size or hasher.hexdigest() != file.content_sha256:
            raise ValueError("whole checkpoint file integrity failure")
        # Hard-link provides atomic no-replace publication, including against
        # concurrent publishers. Filesystems must support local hard links.
        try:
            os.link(temporary, destination, follow_symlinks=False)
        except FileExistsError:
            _verify_file(destination, file.size, file.content_sha256)
        _fsync_directory(destination.parent)
        return destination
    finally:
        Path(temporary).unlink(missing_ok=True)


def materialize_checkpoint(
    manifest: CheckpointManifest,
    destination: Path,
    *,
    fetch_shard: Callable[[ArtifactManifest, BinaryIO], None],
    resume_dir: Path,
):
    """Verify every file, then expose the complete checkpoint directory at once."""
    if not isinstance(manifest, CheckpointManifest):
        raise ValueError("typed checkpoint required")
    destination = Path(destination)
    _no_symlink_ancestors(destination.parent)
    destination.parent.mkdir(parents=True, exist_ok=True)
    lock = destination.parent / (
        ".checkpoint-lock-"
        + hashlib.sha256(str(destination.absolute()).encode()).hexdigest()
    )
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        if destination.exists() or destination.is_symlink():
            if destination.is_symlink() or not destination.is_dir():
                raise FileExistsError(destination)
            expected = {f.path for f in manifest.files} | {_MARKER}
            actual = {
                p.relative_to(destination).as_posix()
                for p in destination.rglob("*")
                if not p.is_dir() or p.is_symlink()
            }
            if actual != expected:
                raise FileExistsError("existing checkpoint differs")
            for file in manifest.files:
                _verify_file(destination / file.path, file.size, file.content_sha256)
            with _open_regular(destination / _MARKER) as marker:
                if marker.read(MAX_INDEX_BYTES + 1) != manifest.canonical_bytes():
                    raise FileExistsError("checkpoint root differs")
            return destination
        staged = Path(
            tempfile.mkdtemp(prefix="checkpoint-tree-", dir=destination.parent)
        )
        try:
            for file in manifest.files:
                materialize_file(
                    file,
                    staged / file.path,
                    fetch_shard=fetch_shard,
                    resume_dir=resume_dir,
                )
            with (staged / _MARKER).open("xb") as marker:
                marker.write(manifest.canonical_bytes())
                marker.flush()
                os.fsync(marker.fileno())
            for directory in sorted(
                (p for p in staged.rglob("*") if p.is_dir()),
                key=lambda p: len(p.parts),
                reverse=True,
            ):
                _fsync_directory(directory)
            _fsync_directory(staged)
            os.rename(staged, destination)
            _fsync_directory(destination.parent)
            return destination
        finally:
            if staged.exists():
                shutil.rmtree(staged)

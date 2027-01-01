"""Local immutable artifact adapter. Storage ACLs are enforced by this adapter.

The directory is trusted operator storage, not a sandbox against its owner.
Only authenticated trusted services may call this adapter. Principal and tenant
claims and timestamps must be authenticated by that service.
Retention obligations must be closed by the authoritative settlement service.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
import tempfile
from pathlib import Path
import sqlite3


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_name(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value in {".", ".."}
        or any(
            c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
            for c in value
        )
    ):
        raise ValueError("unsafe identifier")
    return value


@dataclass(frozen=True)
class ArtifactManifest:
    content_sha256: str
    size: int
    chunks: tuple[str, ...]
    chunk_size: int
    format: str
    environment_digest: str
    logical_uri: str
    tenant: str
    readers: tuple[str, ...]
    retain_until: int
    safety_period: int
    version: int = 1

    def canonical_bytes(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()

    @property
    def manifest_hash(self) -> str:
        return digest(self.canonical_bytes())


class LocalArtifactStore:
    def __init__(self, root: Path):
        import time

        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(self.root / "catalog.sqlite", timeout=10)
        self.db.execute("PRAGMA busy_timeout=10000")
        deadline = time.monotonic() + 10.0
        delay = 0.005
        while True:
            try:
                self.db.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError:
                if time.monotonic() >= deadline:
                    self.db.close()
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 0.1)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS artifacts (id TEXT PRIMARY KEY, manifest BLOB NOT NULL, closed_at INTEGER)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS obligations (artifact TEXT, obligation TEXT, PRIMARY KEY(artifact, obligation))"
        )
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> LocalArtifactStore:
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def _path(self, identifier: str) -> Path:
        safe_name(identifier)
        path = self.root / identifier
        if path.is_symlink():
            raise ValueError("symlink artifact rejected")
        return path

    def publish(
        self,
        data: bytes,
        *,
        tenant: str,
        readers: tuple[str, ...],
        obligations: tuple[str, ...],
        retain_until: int,
        safety_period: int,
        format: str = "application/octet-stream",
        environment_digest: str = "",
        chunk_size: int = 1024 * 1024,
    ) -> ArtifactManifest:
        safe_name(tenant)
        for reader in readers:
            safe_name(reader)
        for obligation in obligations:
            safe_name(obligation)
        if type(chunk_size) is not int or chunk_size <= 0:
            raise ValueError("positive chunk size required")
        if any(type(v) is not int or v < 0 for v in (retain_until, safety_period)):
            raise ValueError("invalid retention")
        if not isinstance(data, bytes):
            raise TypeError("artifact must be bytes")
        manifest = ArtifactManifest(
            digest(data),
            len(data),
            tuple(
                digest(data[i : i + chunk_size])
                for i in range(0, len(data), chunk_size)
            ),
            chunk_size,
            format,
            environment_digest,
            "sha256:" + digest(data),
            tenant,
            tuple(sorted(set(readers))),
            retain_until,
            safety_period,
        )
        identifier = manifest.manifest_hash
        path = self._path(identifier)
        self.db.execute("BEGIN IMMEDIATE")
        temporary = None
        try:
            if path.exists():
                if path.read_bytes() != data:
                    raise ValueError("immutable artifact conflict")
            else:
                fd, temporary = tempfile.mkstemp(prefix="upload-", dir=self.root)
                with os.fdopen(fd, "wb") as out:
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
                os.chmod(temporary, 0o400)
                os.link(temporary, path)
                directory_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            self.db.execute(
                "INSERT OR IGNORE INTO artifacts VALUES (?, ?, NULL)",
                (identifier, manifest.canonical_bytes()),
            )
            for obligation in obligations:
                self.db.execute(
                    "INSERT OR IGNORE INTO obligations VALUES (?, ?)",
                    (identifier, obligation),
                )
            if obligations:
                self.db.execute(
                    "UPDATE artifacts SET closed_at=NULL WHERE id=?", (identifier,)
                )
            self.db.commit()
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise
        finally:
            if temporary is not None:
                Path(temporary).unlink(missing_ok=True)
        return manifest

    def manifest(self, identifier: str) -> ArtifactManifest:
        safe_name(identifier)
        row = self.db.execute(
            "SELECT manifest FROM artifacts WHERE id=?", (identifier,)
        ).fetchone()
        if row is None:
            raise FileNotFoundError(identifier)
        values = json.loads(row[0])
        values["chunks"], values["readers"] = (
            tuple(values["chunks"]),
            tuple(values["readers"]),
        )
        result = ArtifactManifest(**values)
        if result.manifest_hash != identifier:
            raise ValueError("manifest digest mismatch")
        return result

    def read(self, identifier: str, *, tenant: str, principal: str) -> bytes:
        manifest = self.manifest(identifier)
        if tenant != manifest.tenant or principal not in manifest.readers:
            raise PermissionError("artifact access denied")
        data = self._path(identifier).read_bytes()
        chunks = tuple(
            digest(data[i : i + manifest.chunk_size])
            for i in range(0, len(data), manifest.chunk_size)
        )
        if (
            len(data) != manifest.size
            or digest(data) != manifest.content_sha256
            or chunks != manifest.chunks
        ):
            raise ValueError("artifact integrity failure")
        return data

    def add_obligations(self, identifier: str, obligations: tuple[str, ...]) -> None:
        """Trusted settlement service attaches additional immutable uses."""
        for obligation in obligations:
            safe_name(obligation)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.manifest(identifier)
            for obligation in obligations:
                self.db.execute(
                    "INSERT OR IGNORE INTO obligations VALUES (?, ?)",
                    (identifier, obligation),
                )
            if obligations:
                self.db.execute(
                    "UPDATE artifacts SET closed_at=NULL WHERE id=?", (identifier,)
                )
            self.db.commit()
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def close_obligation(self, identifier: str, obligation: str, *, now: int) -> None:
        if type(now) is not int or now < 0:
            raise ValueError("authoritative nonnegative closure time required")
        safe_name(obligation)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.manifest(identifier)
            self.db.execute(
                "DELETE FROM obligations WHERE artifact=? AND obligation=?",
                (identifier, obligation),
            )
            if not self.db.execute(
                "SELECT 1 FROM obligations WHERE artifact=?", (identifier,)
            ).fetchone():
                self.db.execute(
                    "UPDATE artifacts SET closed_at=COALESCE(closed_at,?) WHERE id=?",
                    (now, identifier),
                )
            self.db.commit()
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def cleanup(self, identifier: str, *, now: int) -> bool:
        if type(now) is not int or now < 0:
            raise ValueError("authoritative nonnegative cleanup time required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            manifest = self.manifest(identifier)
            row = self.db.execute(
                "SELECT closed_at FROM artifacts WHERE id=?", (identifier,)
            ).fetchone()
            pending = self.db.execute(
                "SELECT 1 FROM obligations WHERE artifact=?", (identifier,)
            ).fetchone()
            if (
                pending
                or row[0] is None
                or now < max(manifest.retain_until, row[0] + manifest.safety_period)
            ):
                self.db.commit()
                return False
            self._path(identifier).unlink(missing_ok=True)
            self.db.execute("DELETE FROM artifacts WHERE id=?", (identifier,))
            self.db.commit()
            return True
        except BaseException:
            self.db.rollback()
            raise

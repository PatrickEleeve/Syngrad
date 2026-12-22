#!/usr/bin/env python3
"""Download the MNIST IDX files for WORKER_MODEL=mnist-cnn.

Usage:
  python scripts/fetch_mnist.py --out data/mnist
Then point the worker at it:
  MNIST_DATA_DIR=data/mnist WORKER_MODEL=mnist-cnn python -m flchain_fl.worker

Files are kept gzipped (the loader reads .gz transparently) and are verified
by parsing their IDX headers after download.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MIRROR = "https://ossci-datasets.s3.amazonaws.com/mnist"
#: Hard download cap per file (the largest official MNIST archive is ~9.9 MiB).
MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024
FILES = {
    "train-images-idx3-ubyte.gz": 2051,
    "train-labels-idx1-ubyte.gz": 2049,
    "t10k-images-idx3-ubyte.gz": 2051,
    "t10k-labels-idx1-ubyte.gz": 2049,
}
#: Canonical SHA-256 digests of the official gzipped MNIST IDX archives.
EXPECTED_SHA256 = {
    "train-images-idx3-ubyte.gz": (
        "440fcabf73cc546fa21475e81ea370265605f56be210a4024d2ca8f203523609"
    ),
    "train-labels-idx1-ubyte.gz": (
        "3552534a0a558bbed6aed32b30c495cca23d567ec52cac8be1a0730e8010255c"
    ),
    "t10k-images-idx3-ubyte.gz": (
        "8d422c7b0a1c1c79245a5bcf07fe86e33eeafee792b84584aec276f5a2dbc4e6"
    ),
    "t10k-labels-idx1-ubyte.gz": (
        "f7ae60f92e00ec6debd23a6088c31dbd2371eca3ffa0defaefb259924204aec6"
    ),
}


def validate_mirror_url(url: str) -> str:
    """Require an explicit HTTPS mirror URL without credentials."""
    parsed = urllib.parse.urlsplit(url.strip())
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            f"--mirror must be a credential-free https:// URL (got: {url!r})"
        )
    return url.strip().rstrip("/")


class _StrictHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if urllib.parse.urlsplit(resolved).scheme.lower() != "https":
            raise urllib.error.URLError(f"refusing non-HTTPS redirect to {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _fetch(
    url: str,
    target: Path,
    timeout: float,
    retries: int = 3,
    *,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> None:
    """Download *url* to *target* atomically over HTTPS with a hard size cap.

    Writes to a ``.part`` sibling first so an interrupted or corrupt download
    never leaves a half-written file under the final name; the rename is the
    last step and is atomic on POSIX.
    """
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        raise ValueError(f"refusing non-HTTPS download URL: {url!r}")
    opener = urllib.request.build_opener(_StrictHTTPSRedirectHandler())
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        tmp = target.with_name(target.name + ".part")
        try:
            with opener.open(url, timeout=timeout) as response:
                if urllib.parse.urlsplit(response.geturl()).scheme.lower() != "https":
                    raise ValueError(
                        f"refusing non-HTTPS final URL: {response.geturl()!r}"
                    )
                raw_length = response.headers.get("Content-Length")
                if raw_length is not None:
                    try:
                        content_length = int(raw_length)
                    except ValueError:
                        content_length = None
                    if content_length is not None and content_length > max_bytes:
                        raise ValueError(
                            f"download exceeds size cap ({content_length} > {max_bytes} bytes)"
                        )
                total = 0
                with tmp.open("wb") as handle:
                    while True:
                        chunk = response.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise ValueError(
                                f"download exceeds size cap ({max_bytes} bytes)"
                            )
                        handle.write(chunk)
                if total == 0:
                    raise ValueError("download was empty")
            tmp.replace(target)
            return
        except Exception as exc:  # noqa: BLE001 - URLError/timeout/interrupted transfer
            last_error = exc
            tmp.unlink(missing_ok=True)
            if attempt < retries:
                print(
                    f"  download failed (attempt {attempt}/{retries}): {exc}",
                    file=sys.stderr,
                )
                time.sleep(2 * attempt)
    assert last_error is not None
    raise last_error


def _download_and_verify(
    url: str,
    target: Path,
    timeout: float,
    *,
    expected_sha256: str | None = None,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> int | bool:
    """Ensure *target* matches its official SHA-256 digest and IDX magic.

    Redownloads once if the file on disk is corrupt or fails checksum
    verification (for example a previous interruption), returning the parsed
    magic on success or ``False`` on failure so the caller can exit non-zero.
    """
    expected_digest = (
        expected_sha256
        if expected_sha256 is not None
        else EXPECTED_SHA256.get(target.name)
    )
    for attempt in (1, 2):
        if not target.exists():
            try:
                _fetch(url, target, timeout=timeout, max_bytes=max_bytes)
            except Exception as exc:
                print(f"error: failed to download {target.name}: {exc}", file=sys.stderr)
                return False
        if expected_digest is not None:
            actual_digest = _sha256_file(target)
            if actual_digest != expected_digest:
                print(
                    f"error: {target} SHA-256 mismatch "
                    f"(got {actual_digest}, expected {expected_digest})",
                    file=sys.stderr,
                )
                target.unlink(missing_ok=True)
                if attempt == 2:
                    return False
                continue
        try:
            with gzip.open(target, "rb") as handle:
                header = handle.read(4)
                if len(header) != 4:
                    raise OSError("truncated IDX header")
                (magic,) = struct.unpack(">I", header)
        except OSError as exc:
            # Corrupt/partial file: delete and redownload on the final pass.
            print(f"error: {target} is not a readable gzip file ({exc})", file=sys.stderr)
            target.unlink(missing_ok=True)
            if attempt == 2:
                print(f"error: {target} still unreadable after redownload", file=sys.stderr)
                return False
            continue
        return magic
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="data/mnist")
    parser.add_argument("--mirror", default=MIRROR)
    parser.add_argument("--timeout", type=float, default=60.0, help="per-request timeout seconds")
    args = parser.parse_args(argv)

    try:
        mirror = validate_mirror_url(args.mirror)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, expected_magic in FILES.items():
        target = out / name
        url = f"{mirror}/{name}"
        if not target.exists():
            print(f"fetching {url}")
        magic = _download_and_verify(
            url,
            target,
            args.timeout,
            expected_sha256=EXPECTED_SHA256[name],
        )
        if magic != expected_magic:
            print(
                f"error: {target} has IDX magic {magic}, expected {expected_magic}",
                file=sys.stderr,
            )
            return 1
        print(f"  ok {target} (sha256 verified)")
    print(f"done — set MNIST_DATA_DIR={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

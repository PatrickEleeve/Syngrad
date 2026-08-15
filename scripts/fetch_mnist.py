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
import struct
import sys
import time
import urllib.request
from pathlib import Path

MIRROR = "https://ossci-datasets.s3.amazonaws.com/mnist"
FILES = {
    "train-images-idx3-ubyte.gz": 2051,
    "train-labels-idx1-ubyte.gz": 2049,
    "t10k-images-idx3-ubyte.gz": 2051,
    "t10k-labels-idx1-ubyte.gz": 2049,
}


def _fetch(url: str, target: Path, timeout: float, retries: int = 3) -> None:
    """Download *url* to *target* atomically, retrying on network errors.

    Writes to a ``.part`` sibling first so an interrupted or corrupt download
    never leaves a half-written file under the final name; the rename is the
    last step and is atomic on POSIX.
    """
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        tmp = target.with_name(target.name + ".part")
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response, open(
                tmp, "wb"
            ) as handle:
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    handle.write(chunk)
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


def _download_and_verify(url: str, target: Path, timeout: float) -> int | bool:
    """Ensure *target* holds a readable gzip with the expected IDX magic.

    Redownloads once if the file on disk is corrupt (a previous interruption),
    returning the parsed magic on success or ``False`` on failure so the
    caller can exit non-zero.
    """
    import gzip

    for attempt in (1, 2):
        if not target.exists():
            try:
                _fetch(url, target, timeout=timeout)
            except Exception as exc:
                print(f"error: failed to download {target.name}: {exc}", file=sys.stderr)
                return False
        try:
            with gzip.open(target, "rb") as handle:
                (magic,) = struct.unpack(">I", handle.read(4))
        except OSError as exc:
            # Corrupt/partial file: delete and redownload on the final pass.
            print(f"error: {target} is not a readable gzip file ({exc})", file=sys.stderr)
            target.unlink(missing_ok=True)
            if attempt == 2:
                print(f"error: {target} still unreadable after redownload", file=sys.stderr)
                return False
            continue
        return magic


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="data/mnist")
    parser.add_argument("--mirror", default=MIRROR)
    parser.add_argument("--timeout", type=float, default=60.0, help="per-request timeout seconds")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, expected_magic in FILES.items():
        target = out / name
        url = f"{args.mirror}/{name}"
        if not target.exists():
            print(f"fetching {url}")
        magic = _download_and_verify(url, target, args.timeout)
        if magic != expected_magic:
            print(
                f"error: {target} has IDX magic {magic}, expected {expected_magic}",
                file=sys.stderr,
            )
            return 1
        print(f"  ok {target}")
    print(f"done — set MNIST_DATA_DIR={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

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
import urllib.request
from pathlib import Path

MIRROR = "https://ossci-datasets.s3.amazonaws.com/mnist"
FILES = {
    "train-images-idx3-ubyte.gz": 2051,
    "train-labels-idx1-ubyte.gz": 2049,
    "t10k-images-idx3-ubyte.gz": 2051,
    "t10k-labels-idx1-ubyte.gz": 2049,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="data/mnist")
    parser.add_argument("--mirror", default=MIRROR)
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, expected_magic in FILES.items():
        target = out / name
        if not target.exists():
            url = f"{args.mirror}/{name}"
            print(f"fetching {url}")
            urllib.request.urlretrieve(url, target)  # noqa: S310 - fixed https mirror
        import gzip

        with gzip.open(target, "rb") as handle:
            (magic,) = struct.unpack(">I", handle.read(4))
        if magic != expected_magic:
            print(f"error: {target} has IDX magic {magic}, expected {expected_magic}", file=sys.stderr)
            return 1
        print(f"  ok {target}")
    print(f"done — set MNIST_DATA_DIR={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

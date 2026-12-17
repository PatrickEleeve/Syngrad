#!/usr/bin/env python3
"""Check a locally built FL wheel, outside the working tree, before publication."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


_PROBE = """import json, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
from flchain_fl import runtime_profile as rp
if not Path(rp.__file__).resolve().is_relative_to(root):
    raise RuntimeError('imported outside the isolated install')
print(json.dumps(rp.source_digests()))
"""


def verify(wheel: Path) -> int:
    # Use the checkout's inventory and hash every input directly. The package
    # may not drop a required file or replace its bytes with a stored digest.
    sys.path.insert(0, str(ROOT / "fl"))
    from flchain_fl.runtime_profile import RUNTIME_SOURCE_FILES

    expected = {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        for name in RUNTIME_SOURCE_FILES
    }
    with tempfile.TemporaryDirectory(prefix="syngrad-wheel-") as directory:
        target = Path(directory) / "installed"
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-compile",
                "--no-deps",
                "--target",
                str(target),
                str(wheel.resolve(strict=True)),
            ],
            cwd=directory,
            check=True,
        )
        # Ignore user site, PYTHONPATH, the editable checkout and .pth files.
        probe = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _PROBE,
                str(target),
            ],
            cwd=directory,
            check=True,
            stdout=subprocess.PIPE,
            text=True,
        )
    actual = json.loads(probe.stdout)
    if not expected or expected != actual:
        changed = sorted(
            name
            for name in expected.keys() | actual.keys()
            if actual.get(name) != expected.get(name)
        )
        raise ValueError(f"installed PoTT inputs disagree with checkout: {changed}")
    return len(expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    count = verify(parser.parse_args().wheel)
    print(f"Verified {count} PoTT source digests in the isolated wheel")

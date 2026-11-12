"""Check frozen source manifest before installing or running anything."""

import hashlib
import json
from pathlib import Path


def verify(root):
    manifest = json.loads((root / "MANIFEST.json").read_text())
    for name, expected in manifest["files"].items():
        path = root / name
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("unsafe manifest path")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"source digest mismatch: {name}")
    return manifest


if __name__ == "__main__":
    info = verify(Path(__file__).resolve().parents[2])
    print(
        f"Verified {len(info['files'])} files; base {info['base_commit']}; GPU NOT_RUN"
    )

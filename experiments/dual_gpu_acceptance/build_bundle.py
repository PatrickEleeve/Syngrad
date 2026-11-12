"""Build a source-only deployment archive; no wheels, credentials or checkpoints."""

import argparse
import gzip
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def build(output):
    paths = sorted((ROOT / "fl/flchain_fl").glob("*.py"))
    paths += sorted(
        p for p in Path(__file__).parent.iterdir() if p.suffix in (".py", ".sh", ".md")
    )
    files = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
    manifest = {
        "base_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "gpu_status": "NOT_RUN",
        "paid_eligible": False,
        "files": {
            name: hashlib.sha256(data).hexdigest()
            for name, data in sorted(files.items())
        },
    }
    files["MANIFEST.json"] = json.dumps(manifest, indent=2, sort_keys=True).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with (
        output.open("xb") as raw,
        gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w") as tar,
    ):
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo("dual-gpu-acceptance/" + name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(output.suffix + ".sha256").write_text(
        f"{digest}  {output.name}\n"
    )
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    print(json.dumps(build(parser.parse_args().output), indent=2))

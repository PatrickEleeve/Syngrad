"""Stage the exact reviewed dev-node builds for the isolated cutover test."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory


REPO = "PatrickEleeve/Syngrad"
REVISIONS = {
    54: "91bc0ea8f6b15a526737f3ade18f5091027c1cdf",
    55: "f19aa3fcdb8b1f42c818ac77ff47eedff1667ec2",
    56: "0cf8ada5beb53ecba7680946f2dd7cf81a427f27",
    57: "3d0e680506064db73e37ef186c8ddde682b68b6b",
    58: "398a6feed77cd5fdf222a013ca0163d0c97d7548",
    59: None,  # The candidate must be built from this checkout.
}


def expected_commit(spec):
    pinned = REVISIONS[spec]
    if pinned is not None:
        return pinned
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "HEAD"],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        timeout=10,
    ).strip()
    if not re.fullmatch("[a-f0-9]{40}", commit):
        raise ValueError("cannot establish candidate revision")
    return commit


def run_ids(raw: str) -> dict[int, str]:
    parts = raw.strip().split(",")
    if (
        len(parts) != len(REVISIONS)
        or len(set(parts)) != len(parts)
        or any(not re.fullmatch("[1-9][0-9]{0,19}", part) for part in parts)
    ):
        raise ValueError("provide six distinct numeric run IDs separated by commas")
    return dict(zip(REVISIONS, parts, strict=True))


def verify_origin(spec, info):
    if not (
        info.get("path") == ".github/workflows/smoke.yml"
        and info.get("event") in {"workflow_dispatch", "schedule"}
        and info.get("repository", {}).get("full_name") == REPO
        and info.get("head_repository", {}).get("full_name") == REPO
        and info.get("head_sha") == expected_commit(spec)
    ):
        raise ValueError(f"expected the reviewed spec {spec} Linux smoke build")


def stage(raw, dest):
    runs = run_ids(raw)
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest = {}
    for spec, run_id in runs.items():
        info = json.loads(
            subprocess.check_output(
                ["gh", "api", f"repos/{REPO}/actions/runs/{run_id}"], timeout=60
            )
        )
        verify_origin(spec, info)
        binary = dest / f"node-{spec}"
        with TemporaryDirectory() as tmp:
            subprocess.run(
                [
                    "gh",
                    "run",
                    "download",
                    run_id,
                    "-R",
                    REPO,
                    "--name",
                    "live-smoke-linux-build",
                    "--dir",
                    tmp,
                ],
                check=True,
                timeout=240,
            )
            source = Path(tmp) / "flchain-node"
            if source.is_symlink() or not source.is_file():
                raise ValueError(f"missing regular node binary for spec {spec}")
            shutil.copyfile(source, binary)
        binary.chmod(0o700)
        manifest[spec] = dict(
            commit=expected_commit(spec),
            run_id=run_id,
            sha256=sha256(binary.read_bytes()).hexdigest(),
        )
        print(spec, manifest[spec], flush=True)
    (dest / "builds.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", required=True)
    parser.add_argument("--nodes", required=True, type=Path)
    args = parser.parse_args()
    stage(args.runs, args.nodes)

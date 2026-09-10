"""Re-execute one private local artifact; never import it as fleet evidence."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from . import fixtures as f
from .run import configure, outcome


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    args = parser.parse_args()
    artifact = f.cal.read_json_artifact(args.artifact)
    config = artifact["config"]
    for key, value in config["numeric_environment"].items():
        os.environ[key] = value
    configure(config)
    context = dict(artifact["chain_context"])
    context["data_root"] = bytes.fromhex(context["data_root"])
    context["metadata"] = {
        key: bytes.fromhex(value)
        if key in {"training_commitment", "transcript_root", "update_root"}
        else value
        for key, value in context["metadata"].items()
    }
    chain = f.LocalChainContext(**context)
    result = f.audit(
        config,
        chain,
        f.decode_reveal(artifact["reveal"]),
        artifact["steps"],
        artifact["runtime_fingerprint"],
        artifact["case"],
    )
    output = outcome(result)
    if "edge_control_reveal" in artifact:
        control = f.audit(
            config,
            chain,
            f.decode_reveal(artifact["edge_control_reveal"]),
            [0, 1, 2],
            artifact["runtime_fingerprint"],
        )
        output["edge_control"] = outcome(control)
    print(json.dumps(output, allow_nan=False, indent=2))


if __name__ == "__main__":
    main()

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
        and isinstance(value, str)
        else value
        for key, value in context["metadata"].items()
    }
    if isinstance(context.get("update_root"), str):
        context["update_root"] = bytes.fromhex(context["update_root"])
    elif context.get("update_root") is None and "update_root" in context["metadata"]:
        context["update_root"] = context["metadata"]["update_root"]
    if isinstance(context.get("audit_beacon"), str):
        context["audit_beacon"] = bytes.fromhex(context["audit_beacon"])
    elif not context.get("audit_beacon") and context.get("update_root") is not None:
        context["audit_beacon"] = f.seed_for(config, context["epoch"], "audit-beacon")
    if context.get("vector_len") is not None:
        context["vector_len"] = int(context["vector_len"])
    elif context.get("update_root") is not None:
        reveal_binding = (artifact.get("reveal") or {}).get("update_binding") or {}
        if "vector_len" in reveal_binding:
            context["vector_len"] = int(reveal_binding["vector_len"])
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

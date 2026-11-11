#!/usr/bin/env python3
"""Development-only real coordinator process for external fault campaigns.

Uses an already funded configured remote/gang port. It never provisions, edits
authorization, fabricates a verdict, or signs outside the normal service path.
An armed cut durably records its boundary and SIGKILLs this process exactly once.
Restart with the same config/marker to exercise database and signer recovery.
The marker is injection evidence, NOT evidence of recovery or payment safety.
"""

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl"))

CUTS = (
    "executed",
    "output",
    "verified",
    "signed",
    "delivered",
    "receipt_pending",
    "receipt_finalized",
)


def arm_cut(loop, port, *, cut, marker, job, unit):
    """Install test-driver-only hooks; all delegated operations run unchanged."""
    marker = Path(marker)

    def kill_once():
        # Exclusive durable marker prevents a restart from repeating the cut.
        try:
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            record = json.loads(marker.read_text())
            if (record["cut"], record["job"], record["unit"]) != (cut, job, unit):
                raise ValueError("fault marker belongs to another case")
            return
        with os.fdopen(fd, "w") as stream:
            json.dump(
                {
                    "cut": cut,
                    "job": job,
                    "unit": unit,
                    "pid": os.getpid(),
                    "utc": time.time(),
                },
                stream,
            )
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(marker.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        os.kill(os.getpid(), signal.SIGKILL)

    if cut in ("output", "receipt_pending", "receipt_finalized"):
        original = loop._phase

        def phase(epoch, job_id, unit_id, value, **fields):
            if (job_id, unit_id, value) == (job, unit, cut):
                kill_once()
            return original(epoch, job_id, unit_id, value, **fields)

        loop._phase = phase
    else:
        method = {
            "executed": "execute",
            "verified": "verify",
            "signed": "receipt_intent",
            "delivered": "deliver_receipt",
        }[cut]
        original = getattr(port, method)

        def operation(*args, **kwargs):
            result = original(*args, **kwargs)
            # A dedicated one-unit configuration is required for delivery cuts:
            # its receipt carries chain IDs, not control-plane logical IDs.
            if method == "deliver_receipt" or args[:2] == (job, unit):
                kill_once()
            return result

        setattr(port, method, operation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--unit", required=True)
    parser.add_argument(
        "--owner",
        help="stable service owner; reuse only after confirming prior process death",
    )
    parser.add_argument("--allow-dev-keys", action="store_true")
    parser.add_argument("--cut", choices=CUTS)
    parser.add_argument("--marker", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=900)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    if not args.allow_dev_keys or config.get("deployment") != "local-dev":
        parser.error("explicit local-dev and --allow-dev-keys required")
    if args.seconds <= 0 or (args.cut and not args.marker):
        parser.error("positive seconds and a durable marker for cuts required")
    contracts = json.loads(Path(config["contracts_file"]).read_text())
    if contracts["job"]["job_id"] != args.job or len(contracts["bindings"]) != 1:
        parser.error("a dedicated one-unit job configuration is required")
    if contracts["bindings"][0]["unit_id"] != args.unit:
        parser.error("logical unit must match the dedicated binding")

    from flchain_fl.compute.service import WorkerLoop
    from flchain_fl.compute_service_remote import configured_remote_port

    control, port = configured_remote_port(config)
    servers = []
    try:
        for server in (port.remote_server, port.artifact_server):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        loop = WorkerLoop(
            control,
            port,
            owner=args.owner,
            coordinator_ttl=config["coordinator_ttl"],
            attempt_ttl=config["attempt_ttl"],
        )
        if args.cut:
            arm_cut(
                loop,
                port,
                cut=args.cut,
                marker=args.marker,
                job=args.job,
                unit=args.unit,
            )
        deadline = time.monotonic() + args.seconds
        while time.monotonic() < deadline:
            loop.run_once()
            row = control.db.execute(
                "SELECT phase,errors,last_error FROM workflow_queue WHERE job_id=? AND unit_id=?",
                (args.job, args.unit),
            ).fetchone()
            report = {
                "job": args.job,
                "unit": args.unit,
                "workflow": dict(row) if row else None,
                "financial_acceptance": "NOT_CHECKED",
                "utc": time.time(),
            }
            args.report.write_text(json.dumps(report, indent=2) + "\n")
            if row and row["phase"] in ("settled", "cancelled"):
                return
            time.sleep(0.5)
        raise TimeoutError(
            "fault worker deadline reached; inspect evidence before restart"
        )
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        port.close()
        control.close()


if __name__ == "__main__":
    main()

"""External Vast watchdog; default is offline planning, never creates instances.

Run on the controller, not the rented host. DELETE only with --arm, a matching
instance label, and an absolute deadline. API/network failure cannot guarantee a
billing cap: keep a provider-console fallback and verify deletion independently.
"""

import argparse
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from budget import plan

API = "https://console.vast.ai/api/v0"


def target(instances, instance_id, label):
    matches = [v for v in instances if v["id"] == instance_id]
    if not matches:
        return None
    item = matches[0]
    if item.get("label") != label or item.get("num_gpus") != 2:
        raise ValueError(
            "instance identity/label/GPU count mismatch; refusing mutation"
        )
    return item


def evidence_ready(receipt, instance_id):
    if receipt is None or not receipt.exists():
        return False
    info = json.loads(receipt.read_text())
    if info["instance_id"] != instance_id:
        raise ValueError("evidence receipt instance mismatch")
    archive = receipt.parent / info["archive"]
    if archive.parent.resolve() != receipt.parent.resolve() or archive.is_symlink():
        raise ValueError("unsafe evidence receipt")
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != info["sha256"]:
        raise ValueError("incomplete/corrupt evidence archive")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quote", type=Path, required=True)
    parser.add_argument("--arm", action="store_true")
    parser.add_argument("--instance-id", type=int)
    parser.add_argument("--label")
    parser.add_argument(
        "--created-at", help="provider instance creation timestamp, ISO8601 UTC"
    )
    parser.add_argument("--evidence-receipt", type=Path)
    parser.add_argument("--journal", type=Path)
    args = parser.parse_args()
    budget = plan(json.loads(args.quote.read_text()))
    if not args.arm:
        print(json.dumps(budget, indent=2))
        return
    if not all((args.instance_id, args.label, args.created_at, args.journal)):
        parser.error(
            "arming requires exact instance ID, label, creation time and journal"
        )
    created = datetime.fromisoformat(args.created_at).timestamp()
    if created > time.time() or time.time() - created > 300:
        raise ValueError(
            "arm within five minutes of provider creation; never reset the clock"
        )
    import requests

    session = requests.Session()
    session.headers["Authorization"] = "Bearer " + os.environ["VAST_API_KEY"]
    deadline = created + budget["max_lifetime_seconds"]
    args.journal.parent.mkdir(parents=True, exist_ok=True)
    with args.journal.open("x") as journal:

        def record(event, **fields):
            journal.write(
                json.dumps(
                    {
                        "at": datetime.now(timezone.utc).isoformat(),
                        "event": event,
                        **fields,
                    }
                )
                + "\n"
            )
            journal.flush()
            os.fsync(journal.fileno())

        record(
            "armed",
            instance_id=args.instance_id,
            label=args.label,
            deadline_epoch=deadline,
            budget=budget,
        )
        while True:
            try:
                response = session.get(API + "/instances/", timeout=15)
                response.raise_for_status()
                item = target(
                    response.json()["instances"], args.instance_id, args.label
                )
                if item is None:
                    record("absence_verified")
                    return
                deadline = min(
                    deadline, float(item["start_date"]) + budget["max_lifetime_seconds"]
                )
                try:
                    finished = evidence_ready(args.evidence_receipt, args.instance_id)
                except (ValueError, KeyError, OSError) as exc:
                    record("invalid_evidence_receipt", error_type=type(exc).__name__)
                    finished = False
                if finished or time.time() >= deadline:
                    # Deletes only this explicitly armed rental, including its local disk.
                    response = session.delete(
                        API + f"/instances/{args.instance_id}/", timeout=15
                    )
                    response.raise_for_status()
                    record("delete_requested", evidence_collected=finished)
            except requests.RequestException as exc:
                record("api_error", error_type=type(exc).__name__)
            time.sleep(15)


if __name__ == "__main__":
    main()

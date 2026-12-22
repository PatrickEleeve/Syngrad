"""Bounded operator rental/watchdog. Secrets stay in a local mode-0600 file."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time

API = "https://console.vast.ai/api/v0"


def api(method, path, key_file, body=None):
    key_file = Path(key_file)
    if key_file.stat().st_mode & 0o077:
        raise PermissionError("owner-only API key required")
    key = key_file.read_text().strip()
    if not key or any(c not in "0123456789abcdef" for c in key):
        raise ValueError("invalid local API key encoding")
    command = ["curl", "--silent", "--show-error", "--fail-with-body", "--max-time", "25",
               "--config", "-", "--request", method, API + path]
    if body is not None:
        command += ["--header", "Content-Type: application/json", "--data-binary", json.dumps(body)]
    result = subprocess.run(command, input='header = "Authorization: Bearer ' + key + '"\n',
                            text=True, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError("provider request failed: " + str(result.returncode))
    return json.loads(result.stdout)


def targets(instances, plan, *, on_error=None):
    matches = []
    for item in instances:
        try:
            if item.get("label") in plan["labels"]:
                if item.get("num_gpus") != 1 or item.get("machine_id") not in plan["machines"]:
                    raise PermissionError("rental identity mismatch")
                if type(item.get("id")) is not int or item["id"] <= 0:
                    raise ValueError("missing or invalid instance id")
                matches.append(item)
        except Exception as exc:
            if on_error is None:
                raise
            on_error(item, exc)
    return matches


def _delete_with_backoff(instance_id, key_file, *, attempts=3, base_delay=1.0):
    last_exc = None
    for attempt in range(attempts):
        try:
            return api("DELETE", f"/instances/{instance_id}/", key_file)
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(base_delay * (2 ** attempt))
    raise last_exc


def watch(path):
    path = Path(path)
    consecutive_errors = 0
    with path.with_suffix(".watchdog.jsonl").open("a", buffering=1) as log:
        def write_event(payload):
            log.write(json.dumps(payload) + "\n")
            log.flush()
            os.fsync(log.fileno())

        while True:
            try:
                plan = json.loads(path.read_text())
                raw_instances = api("GET", "/instances/", plan["key_file"])["instances"]
                if not isinstance(raw_instances, list):
                    raise ValueError("invalid instance inventory")
                mismatches = 0

                def record_mismatch(item, exc):
                    nonlocal mismatches
                    mismatches += 1
                    write_event({
                        "at": time.time(),
                        "event": "instance_mismatch",
                        "id": item.get("id") if isinstance(item, dict) else None,
                        "type": type(exc).__name__,
                    })

                items = targets(raw_instances, plan, on_error=record_mismatch)
                consecutive_errors = 0
                write_event({"at": time.time(), "ids": [x["id"] for x in items], "event": "poll"})
                # A partial inventory can identify valid release targets, but
                # only a clean follow-up poll can confirm that none remain.
                if plan.get("creation_done") and not items and not mismatches:
                    write_event({"at": time.time(), "event": "absence_verified"})
                    return
                if time.time() >= plan["deadline"] or plan.get("release"):
                    for item in items:
                        instance_id = item.get("id")
                        try:
                            write_event(
                                {"at": time.time(), "event": "delete_requested", "id": instance_id}
                            )
                            _delete_with_backoff(instance_id, plan["key_file"])
                            write_event(
                                {"at": time.time(), "event": "delete_acknowledged", "id": instance_id}
                            )
                        except Exception as exc:
                            write_event(
                                {
                                    "at": time.time(),
                                    "event": "delete_error",
                                    "id": instance_id,
                                    "type": type(exc).__name__,
                                }
                            )
            except Exception as exc:
                consecutive_errors += 1
                write_event({"at": time.time(), "event": "error", "type": type(exc).__name__})
            delay = min(60, 15 * (2 ** min(consecutive_errors, 2))) if consecutive_errors else 15
            time.sleep(delay)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["watch", "status", "release"])
    parser.add_argument("plan", type=Path)
    args = parser.parse_args()
    if args.command == "watch":
        return watch(args.plan)
    plan = json.loads(args.plan.read_text())
    if args.command == "release":
        failures = []
        raw_instances = api("GET", "/instances/", plan["key_file"])["instances"]
        for item in targets(
            raw_instances,
            plan,
            on_error=lambda item, exc: failures.append((item.get("id") if isinstance(item, dict) else None, repr(exc))),
        ):
            try:
                _delete_with_backoff(item["id"], plan["key_file"])
            except Exception as exc:
                failures.append((item.get("id"), repr(exc)))
        if failures:
            raise RuntimeError(f"release completed with per-instance errors: {failures}")
    items = targets(api("GET", "/instances/", plan["key_file"])["instances"], plan)
    print(json.dumps([{k: i.get(k) for k in ("id", "machine_id", "label", "actual_status", "ssh_host", "ssh_port", "public_ipaddr", "ports", "start_date")} for i in items], indent=2))


if __name__ == "__main__":
    main()

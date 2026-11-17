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


def targets(instances, plan):
    matches = []
    for item in instances:
        if item.get("label") in plan["labels"]:
            if item.get("num_gpus") != 1 or item.get("machine_id") not in plan["machines"]:
                raise PermissionError("rental identity mismatch")
            matches.append(item)
    return matches


def watch(path):
    path = Path(path)
    with path.with_suffix(".watchdog.jsonl").open("a", buffering=1) as log:
        while True:
            try:
                plan = json.loads(path.read_text())
                items = targets(api("GET", "/instances/", plan["key_file"])["instances"], plan)
                log.write(json.dumps({"at": time.time(), "ids": [x["id"] for x in items], "event": "poll"}) + "\n")
                if plan.get("creation_done") and not items:
                    log.write(json.dumps({"at": time.time(), "event": "absence_verified"}) + "\n")
                    return
                if time.time() >= plan["deadline"] or plan.get("release"):
                    for item in items:
                        api("DELETE", f"/instances/{item['id']}/", plan["key_file"])
                        log.write(json.dumps({"at": time.time(), "event": "delete_requested", "id": item["id"]}) + "\n")
                log.flush()
                os.fsync(log.fileno())
            except Exception as exc:
                log.write(json.dumps({"at": time.time(), "event": "error", "type": type(exc).__name__}) + "\n")
            time.sleep(15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["watch", "status", "release"])
    parser.add_argument("plan", type=Path)
    args = parser.parse_args()
    if args.command == "watch":
        return watch(args.plan)
    plan = json.loads(args.plan.read_text())
    if args.command == "release":
        for item in targets(api("GET", "/instances/", plan["key_file"])["instances"], plan):
            api("DELETE", f"/instances/{item['id']}/", plan["key_file"])
    items = targets(api("GET", "/instances/", plan["key_file"])["instances"], plan)
    print(json.dumps([{k: i.get(k) for k in ("id", "machine_id", "label", "actual_status", "ssh_host", "ssh_port", "public_ipaddr", "ports", "start_date")} for i in items], indent=2))


if __name__ == "__main__":
    main()

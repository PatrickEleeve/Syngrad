"""Read-only Vast offer lookup. Never create, rent, start, or reserve a machine."""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from budget import plan


def search(output):
    import requests

    query = {
        "verified": {"eq": True},
        "rentable": {"eq": True},
        "rented": {"eq": False},
        "num_gpus": {"eq": 2},
        "gpu_name": {"in": ["RTX 3090", "RTX 4090"]},
        "cpu_ram": {"gte": 32768},
        "cuda_max_good": {"gte": 12.6},
        "reliability2": {"gte": 0.98},
        "disk_space": {"gte": 40},
        "dph_total": {"lte": 0.95},
        "type": "on-demand",
        "limit": 40,
        "order": [["dph_total", "asc"]],
        "allocated_storage": 40,
    }
    response = requests.get(
        "https://cloud.vast.ai/api/v0/bundles/",
        params={"q": json.dumps(query)},
        timeout=30,
    )
    response.raise_for_status()
    observed = datetime.now(timezone.utc).isoformat()
    data = response.json()
    output.mkdir(parents=True, exist_ok=False)
    (output / "raw.json").write_text(
        json.dumps(
            {"observed_at": observed, "query": query, "response": data}, indent=2
        )
    )
    candidates = []
    for offer in data["offers"]:
        quote = dict(offer, observed_at=observed)
        try:
            budget = plan(quote)
        except (ValueError, KeyError):
            continue
        (output / f"offer-{offer['id']}.json").write_text(json.dumps(quote, indent=2))
        candidates.append(
            dict(
                budget,
                gpu=offer["gpu_name"],
                location=offer.get("geolocation"),
                cpu_ram_mib=offer["cpu_ram"],
                observed_at=observed,
            )
        )
    (output / "shortlist.json").write_text(json.dumps(candidates, indent=2))
    print(json.dumps(candidates, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    search(p.parse_args().output)

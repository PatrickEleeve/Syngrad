"""Offline cost gate. Does not create/start instances or claim billing enforcement."""

from datetime import datetime, timezone
from decimal import Decimal


def plan(quote, *, now=None):
    now = datetime.now(timezone.utc) if now is None else now
    observed = datetime.fromisoformat(quote["observed_at"])
    age = (now - observed).total_seconds()
    if not 0 <= age <= 900:
        raise ValueError("quote must be refreshed within 15 minutes")
    if quote["num_gpus"] != 2 or quote["rented"] or not quote["rentable"]:
        raise ValueError("two available physical GPUs required")
    if quote["verification"] != "verified" or quote["gpu_name"] not in (
        "RTX 3090",
        "RTX 4090",
    ):
        raise ValueError("reviewed verified dual 3090/4090 offer required")
    if quote["cpu_ram"] < 32768 or quote["gpu_ram"] < 24000:
        raise ValueError("32 GiB host RAM and 24 GB per GPU required")

    def decimal(key):
        value = Decimal(str(quote[key]))
        if not value.is_finite() or value < 0:
            raise ValueError("finite nonnegative prices required")
        return value

    # dph_total was queried with allocated_storage=40; independently recompute.
    hourly = max(
        decimal("dph_total"), decimal("dph_base") + decimal("storage_cost") * 40 / 720
    )
    if hourly <= 0 or hourly > 1:
        raise ValueError("whole-instance compute plus storage exceeds $1/hour")
    # Reserve 12 GB downloads (CUDA wheels etc), 2 GB evidence upload, $0.50
    # account/tax/other fees, and 15 minutes for collection/deletion retry.
    transfer = decimal("inet_down_cost") * 12 + decimal("inet_up_cost") * 2
    total = hourly * Decimal("1.75") + transfer + Decimal("0.50")
    if total > 3:
        raise ValueError("first-round estimate exceeds $3 including reserves")
    return {
        "offer_id": quote["id"],
        "hourly_usd": str(hourly),
        "max_lifetime_seconds": 5400,
        "transfer_reserve_usd": str(transfer),
        "total_with_reserves_usd": str(total),
        "total_cap_usd": "3",
        "created_instance": False,
    }

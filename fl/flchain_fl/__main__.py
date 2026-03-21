from __future__ import annotations

import argparse

from .aggregator import main as aggregator_main
from .worker import main as worker_main


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m flchain_fl")
    parser.add_argument(
        "service",
        choices=("worker", "aggregator"),
        help="Which FLChain service to start",
    )
    args = parser.parse_args()

    if args.service == "worker":
        return worker_main()
    return aggregator_main()


if __name__ == "__main__":
    raise SystemExit(main())

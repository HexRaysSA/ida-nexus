"""List registered databases without acquiring a lease."""

from __future__ import annotations

import argparse


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ida-nexus list",
        description="List registered databases.",
    )
    parser.parse_args(argv)

    from ida_nexus import list_databases

    result = list_databases()
    if not result["instances"]:
        print("No registered databases.")
    else:
        print(f"{'STATUS':<11}  {'BACKEND':<7}  PATH")
        for instance in result["instances"]:
            print(
                f"{instance['status']:<11}  {instance['backend']:<7}  {instance['path']}"
            )
            if instance["error"]:
                print(f"  {instance['error']}")
    return 0

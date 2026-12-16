"""One-shot idat -t -S export, after startup plugins have registered their docs."""

import json
import traceback
from contextlib import suppress
from pathlib import Path

import ida_pro
import idc


def _main() -> int:
    try:
        from ida_nexus.reference import _local_reference

        index = _local_reference()
        with Path(idc.ARGV[1]).open("w", encoding="utf-8") as file:
            json.dump(
                {
                    "version": index.version,
                    "entries": index.entries.items,
                    "packages": index.entries.packages,
                    "examples": index.examples.items,
                    "documents": index.documents.items,
                },
                file,
                ensure_ascii=False,
                separators=(",", ":"),
            )
        return 0
    except Exception:  # noqa: BLE001 -- never leave idat running on a failed export
        traceback.print_exc()
        return 1
    finally:
        with suppress(Exception):
            import ida_loader

            ida_loader.set_database_flag(ida_loader.DBFL_KILL)


ida_pro.qexit(_main())

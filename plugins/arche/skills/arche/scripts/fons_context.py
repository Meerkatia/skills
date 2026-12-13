#!/usr/bin/env python3
"""Optional step after fons_link: write fons-context.json, the SQL's definitions for fons to give an agent."""
import sys

if sys.version_info < (3, 9):
    sys.stderr.write("arche: Python 3.9 or newer is required\n")
    sys.exit(2)

import argparse
import os
import time
from pathlib import Path

from arche_lib import __version__, cli
from arche_lib import fons_context
from arche_lib.langs import python_sql
from arche_lib.errors import UsageError
from arche_lib.jsonio import read_snapshot, write_json
from arche_lib.runlog import record_step

CONTEXT_FILE = "fons-context.json"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="run directory that holds columns.json and fons.json")
    parser.add_argument("--max-chars", type=int, default=fons_context.MAX_CHARS,
                        help="longest text that holds every definition; past it the text is one line and fons "
                             "hands out definitions on request (0: always)")
    args = parser.parse_args(argv)
    out_dir = Path(os.path.realpath(args.out))
    started = time.time()
    for name in ("columns.json", "fons.json", "inventory.json"):
        if not (out_dir / name).is_file():
            raise UsageError(f"{name} is missing; run arche.py with --fons first")
    repo = read_snapshot(out_dir / "inventory.json").get("repo") or {}
    root = repo.get("root")

    def read_file(path):
        try:
            return (Path(root) / path).read_text(encoding="utf-8") if root else None
        except (OSError, UnicodeDecodeError):
            return None

    def read_sql(path):
        return python_sql.read_virtual(path, read_file) if python_sql.split_virtual(path) else read_file(path)

    document = fons_context.build(read_snapshot(out_dir / "columns.json"), read_snapshot(out_dir / "fons.json"),
                                  str(repo.get("name") or out_dir.name), str(repo.get("commit") or ""), __version__,
                                  read_sql, args.max_chars)
    write_json(out_dir / CONTEXT_FILE, document)
    record_step(out_dir, "fons_context", started)
    return {"step": "fons_context", "fons_context": str(out_dir / CONTEXT_FILE), "tables": len(document["tables"]),
            "chars": len(document["text"])}


if __name__ == "__main__":
    cli.run(main)

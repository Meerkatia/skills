#!/usr/bin/env python3
"""Optional step after imports: link the tables the SQL names to the user's fons sources. Writes fons.json."""
import sys

if sys.version_info < (3, 9):
    sys.stderr.write("arche: Python 3.9 or newer is required\n")
    sys.exit(2)

import argparse
import os
import time
from pathlib import Path

from arche_lib import cli
from arche_lib import fons
from arche_lib.errors import UsageError
from arche_lib.jsonio import read_snapshot, write_json
from arche_lib.runlog import record_step

FONS_FILE = "fons.json"


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="run directory that holds inventory.json and graph.json")
    given = parser.add_mutually_exclusive_group()
    given.add_argument("--fons", metavar="PATH", help="fons executable (default: fons on PATH)")
    given.add_argument("--catalog", metavar="FILE", help="saved output of `fons catalog --json`; fons is not run")
    return parser


def tables_of(graph: dict) -> list:
    return sorted({item["table"] for item in graph.get("written_tables", [])}
                  | {item["table"] for item in graph.get("external_tables", [])})


def main(argv):
    args = _parser().parse_args(argv)
    out_dir = Path(os.path.realpath(args.out))
    started = time.time()
    if not (out_dir / "graph.json").is_file():
        raise UsageError("graph.json is missing; run imports.py first")
    graph = read_snapshot(out_dir / "graph.json")
    tables = tables_of(graph)
    if args.catalog:
        catalog, origin = fons.read_catalog(Path(args.catalog)), "file"
    else:
        catalog, origin = fons.run_catalog(args.fons, fons.schemas_named(tables)), "fons"
    linked = fons.link(tables, catalog)
    document = {
        "fons_version": fons.FONS_VERSION,
        "inventory_sha256": graph["inventory_sha256"],
        "catalog_from": origin,
        "sources": fons.summary(catalog),
        **linked,
    }
    write_json(out_dir / FONS_FILE, document)
    record_step(out_dir, "fons", started, extra={"catalog_from": origin})
    statuses = [item["status"] for item in linked["links"]]
    return {
        "step": "fons", "fons": str(out_dir / FONS_FILE), "tables": len(tables),
        "linked_tables": len({item["table"] for item in linked["links"]}),
        "verified": statuses.count("verified"), "inferred": statuses.count("inferred"),
        "tables_without_source": len(linked["tables_without_source"]),
        "sources_with_errors": sum(1 for item in document["sources"] if "error" in item),
    }


if __name__ == "__main__":
    cli.run(main)

#!/usr/bin/env python3
"""Render changes.json as the markdown body of a pull request comment."""
import sys

if sys.version_info < (3, 9):
    sys.stderr.write("arche: Python 3.9 or newer is required\n")
    sys.exit(2)

import argparse
from pathlib import Path

from arche_lib import __version__, cli, pr_comment
from arche_lib.errors import IntegrityError
from arche_lib.i18n import LANGUAGES
from arche_lib.jsonio import read_json


def _hotspots(folder):
    """The `hotspots` list of a run's audit.json, or None."""
    if folder is None or not (folder / "audit.json").is_file():
        return None
    audit = read_json(folder / "audit.json")
    spots = audit.get("hotspots") if isinstance(audit, dict) else None
    return spots if isinstance(spots, list) else None


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="run directory containing changes.json")
    parser.add_argument("--output", required=True, type=Path, help="file to write the comment to")
    parser.add_argument("--lang", choices=LANGUAGES, default="en")
    parser.add_argument("--run-url", help="link to the workflow run")
    parser.add_argument("--failed", action="store_true", help="write the analysis-failed comment")
    parser.add_argument("--base-out", type=Path, help="base run directory, whose columns.json draws removed columns' paths")
    parser.add_argument("--no-diagram", action="store_true", help="leave out the Mermaid path diagram and change map")
    args = parser.parse_args(argv)
    if args.failed:
        text = pr_comment.failure(args.lang, __version__, args.run_url)
    else:
        changes = read_json(args.out / "changes.json")
        if not isinstance(changes, dict):
            raise IntegrityError(f"{args.out / 'changes.json'} is malformed; run changes.py again")
        columns = None if args.no_diagram else [read_json(folder / "columns.json") for folder in (args.out, args.base_out)
                                                 if folder is not None and (folder / "columns.json").is_file()]
        atlas = None if args.no_diagram or not (args.out / "atlas.json").is_file() else read_json(args.out / "atlas.json")
        spots = [_hotspots(folder) for folder in (args.out, args.base_out)]
        text = pr_comment.build(changes, args.lang, __version__, args.run_url, columns, atlas, spots[0], spots[1])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    return {"step": "pr_comment", "output": str(args.output), "chars": len(text)}


if __name__ == "__main__":
    cli.run(main)

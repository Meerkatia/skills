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


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="run directory containing changes.json")
    parser.add_argument("--output", required=True, type=Path, help="file to write the comment to")
    parser.add_argument("--lang", choices=LANGUAGES, default="en")
    parser.add_argument("--run-url", help="link to the workflow run")
    parser.add_argument("--failed", action="store_true", help="write the analysis-failed comment")
    args = parser.parse_args(argv)
    if args.failed:
        text = pr_comment.failure(args.lang, __version__, args.run_url)
    else:
        changes = read_json(args.out / "changes.json")
        if not isinstance(changes, dict):
            raise IntegrityError(f"{args.out / 'changes.json'} is malformed; run changes.py again")
        text = pr_comment.build(changes, args.lang, __version__, args.run_url)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    return {"step": "pr_comment", "output": str(args.output), "chars": len(text)}


if __name__ == "__main__":
    cli.run(main)

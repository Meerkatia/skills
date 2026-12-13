#!/bin/sh
# Entry point for the pre-commit framework: scan the repository being committed, not this one.
here=$(cd "$(dirname "$0")" && pwd)
exec python3 "$here/scan.py" "$(pwd)" --min-severity high

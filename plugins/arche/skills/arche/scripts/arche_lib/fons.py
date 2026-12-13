"""Link the tables the scanned SQL names to the fons sources that hold them.

fons keeps the user's data sources in sources.yaml and
lists which tables each one holds with `fons catalog --json`. Only names cross over: no
rows, no URLs, no secrets. A link is `verified` when the source holds a table of exactly
that name (a bare name completed with the source's default schema), and `inferred` when only
part of the name matched (a run-time schema such as `{}_marts`, a database prefix fons
does not list, or a files source of the same name)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from .errors import UsageError

FONS_VERSION = 1
CATALOG_VERSION = 1
MAX_SCHEMAS = 50
TIMEOUT_SECONDS = 300
_NAME = re.compile(r"^[A-Za-z0-9_$.{}-]+$")


def check_catalog(doc) -> dict:
    """The catalog document as fons prints it, or a UsageError naming what is wrong."""
    if not isinstance(doc, dict) or doc.get("version") != CATALOG_VERSION or not isinstance(doc.get("sources"), list):
        raise UsageError('the fons catalog must be {"version": 1, "sources": [...]} (fons catalog --json)')
    for position, source in enumerate(doc["sources"], 1):
        if not isinstance(source, dict) or not isinstance(source.get("name"), str) or not isinstance(source.get("kind"), str) \
                or not isinstance(source.get("tables"), list) or not all(isinstance(t, str) for t in source["tables"]):
            raise UsageError(f"fons catalog source {position} needs a name, a kind and a list of tables")
        for key in ("catalog", "schema", "error"):
            if key in source and not isinstance(source[key], str):
                raise UsageError(f"fons catalog source {source['name']!r}: {key} must be text")
    return doc


def schemas_named(tables: Iterable[str]) -> List[str]:
    """The schemas the tables name, for `fons catalog --schema`; run-time parts are left out."""
    found = set()
    for table in tables:
        parts = table.split(".")
        if len(parts) >= 2 and "{}" not in parts[-2] and _NAME.match(parts[-2]):
            found.add(parts[-2].lower())
    return sorted(found)


def run_catalog(fons: Optional[str], schemas: List[str]) -> dict:
    """Run `fons catalog --json` (read-only: it lists names) and return its document."""
    exe = fons or shutil.which("fons")
    if not exe:
        raise UsageError("fons is not on PATH; pass --fons PATH or --catalog FILE")
    args = [exe, "catalog", "--json"]
    if 0 < len(schemas) <= MAX_SCHEMAS:
        for schema in schemas:
            args += ["--schema", schema]
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UsageError(f"cannot run fons catalog: {exc}") from None
    # exit 1 means some sources could not be listed; the others are in the document
    if done.returncode not in (0, 1):
        raise UsageError(f"fons catalog failed: {done.stderr.strip()[:500]}")
    try:
        return check_catalog(json.loads(done.stdout))
    except json.JSONDecodeError:
        raise UsageError("fons catalog did not print JSON; upgrade fons to 0.2 or newer") from None


def read_catalog(path: Path) -> dict:
    try:
        return check_catalog(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UsageError(f"cannot read the fons catalog {path}: {exc}") from None


def _pattern(part: str):
    """A name part with run-time pieces ({}) as a regular expression."""
    return re.compile("^" + ".+".join(re.escape(piece) for piece in part.split("{}")) + "$")


def _match(parts: List[str], source: dict, names: Dict[str, str]):
    """(status, source table name) for one table, or None."""
    if source["kind"] == "files":
        if parts[-1] == source["name"].lower():
            return "inferred", source["name"]
        return None
    default = (source.get("schema") or "").lower()
    catalog = (source.get("catalog") or "").lower()
    if any("{}" in part for part in parts):
        wanted = [_pattern(part) for part in parts[-2:]]
        hits = [original for lower, original in names.items()
                if len(lower.split(".")) == len(wanted) and all(p.match(x) for p, x in zip(wanted, lower.split(".")))]
        return ("inferred", hits[0]) if len(hits) == 1 else None
    if len(parts) == 1:
        name = names.get(f"{default}.{parts[0]}") if default else None
        return ("verified", name) if name else None
    if len(parts) == 2:
        name = names.get(".".join(parts))
        return ("verified", name) if name else None
    name = names.get(".".join(parts[-2:]))
    if not name:
        return None
    return ("verified" if catalog and parts[-3] == catalog else "inferred"), name


def command(source: dict, name: str) -> str:
    """The fons command that shows a few rows of the table."""
    if source["kind"] == "files":
        return f"fons peek {source['name']}"
    return f"fons peek {source['name']}.{name}"


def link(tables: Iterable[str], catalog: dict) -> dict:
    """Links from each table to the sources holding it, and the tables no source holds."""
    usable = [s for s in catalog["sources"] if not s.get("error")]
    lowered = [{t.lower(): t for t in s["tables"]} for s in usable]
    links, unlinked = [], []
    for table in sorted(set(tables)):
        parts = table.lower().split(".")
        found = False
        for source, names in zip(usable, lowered):
            hit = _match(parts, source, names)
            if hit:
                found = True
                links.append({"table": table, "source": source["name"], "kind": source["kind"], "name": hit[1],
                              "status": hit[0], "command": command(source, hit[1])})
        if not found:
            unlinked.append(table)
    return {"links": links, "tables_without_source": unlinked}


def summary(catalog: dict) -> List[dict]:
    """Each source with its table count (not the names, which can run to thousands) and any error."""
    out = []
    for source in catalog["sources"]:
        item = {"name": source["name"], "kind": source["kind"], "tables": len(source["tables"])}
        if source.get("error"):
            item["error"] = source["error"][:300]
        out.append(item)
    return out

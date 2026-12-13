#!/usr/bin/env python3
"""Write brief.txt: what an agent should read before naming the parts of a repository."""
import sys

if sys.version_info < (3, 9):
    sys.stderr.write("arche: Python 3.9 or newer is required\n")
    sys.exit(2)

import argparse
import re
from collections import Counter, defaultdict
from pathlib import Path

from arche_lib import cli
from arche_lib.atlas import load_inputs
from arche_lib.gaps import load_gaps
from arche_lib.jsonio import write_text
from arche_lib.routelike import TEST_PATH, unread_route_lines
from arche_lib.sources import make_reader

TREE_DEPTH = 3
TOP = 15
_TEST = TEST_PATH

# Where a build names Jsonnet library directories: `jsonnet -J lib`, `--jpath=lib`, `JSONNET_PATH=lib`.
_JPATH_LIKE = re.compile(r"(?:^|[\s\"'])(?:-J\s*[^\s\-]|--jpath[=\s]|JSONNET_PATH\s*[=:])")


def unread_routes(graph, read_path):
    """`path:line` of each line shaped like a route declaration that the extractors did not turn into a route."""
    return [f"{path}:{line}" for path, line, _ in unread_route_lines(graph, read_path)]


def jpath_lines(text_paths, read_path):
    """Lines in scanned text files that pass Jsonnet library directories; the map does not read them."""
    found = []
    for path in sorted(text_paths):
        for number, line in enumerate((read_path(path) or "").splitlines(), 1):
            if _JPATH_LIKE.search(line):
                found.append(f"{path}:{number}")
    return found


def gap_lines(gaps):
    """The GAPS section: the top `TOP` gaps, one line each, the rest left to gaps.json."""
    if gaps is None:
        return ["GAPS (gaps.json is missing or from another scan; run imports.py)"]
    total = gaps["total"]
    lines = [f'GAPS ({total} the scan could not settle; answer them in map.json "links", see references/answering-gaps.md)']
    items = gaps["gaps"]
    for item in items[:TOP]:
        what = (f"{item['request']['method']} {item['request']['path']}" if item["kind"] == "http" and item.get("request")
                else " ".join(item.get("quote", "").split()))
        lines.append(f"  {item['kind']} {item['reason']}  {item['path']}:{item['line']}  {what}   {item['id']}")
    if total > min(len(items), TOP):
        lines.append(f"  … {total - min(len(items), TOP)} more in gaps.json")
    return lines if items else lines + ["  none"]


def build(graph, read_path=None, text_paths=(), gaps=None):
    files = {node["id"][5:]: node for node in graph["nodes"] if node["type"] == "file"}
    lines = [f"REPOSITORY {graph['repo']['name']} · {len(files)} parsed files · {sum(n['lines'] for n in files.values())} lines", ""]

    folders = defaultdict(lambda: [0, 0])
    for path, node in files.items():
        parts = path.split("/")[:-1]
        for depth in range(1, min(len(parts), TREE_DEPTH) + 1):
            entry = folders["/".join(parts[:depth])]
            entry[0] += 1
            entry[1] += node["lines"]
    lines.append(f"CODE TREE (folders to depth {TREE_DEPTH}: files, lines)")
    for folder in sorted(folders):
        lines.append(f"  {'  ' * folder.count('/')}{folder}/  {folders[folder][0]} files, {folders[folder][1]} lines")
    root = sorted(path for path in files if "/" not in path)
    if root:
        lines.append("  (root) " + ", ".join(root))

    fan_in, fan_out, between, referenced, table_reads = Counter(), Counter(), Counter(), Counter(), Counter()
    resolved = {(e["from"][5:], e["to"][5:], e.get("kind", "IMPORTS")) for e in graph["edges"] if e["to"] and e["to"][5:] in files}
    for source, target, kind in sorted(resolved):
        if source == target:
            continue
        fan_out[source] += 1
        fan_in[target] += 1
        a, b = ("/".join(p.split("/")[:-1][:2]) or "." for p in (source, target))
        if a != b:
            {"REFERENCES": referenced, "READS": table_reads}.get(kind, between)[a, b] += 1
    entries = sorted((p for p in files if fan_out[p] and not fan_in[p] and not _TEST.search(p)), key=lambda p: (-fan_out[p], p))
    lines += ["", "ENTRY POINT CANDIDATES (imported by nothing, importing others; tests left out)"]
    lines += [f"  {path}  imports {fan_out[path]}" for path in entries[:TOP]] or ["  none"]
    lines += ["", "MOST IMPORTED FILES"]
    lines += [f"  {path}  imported by {count}" for path, count in sorted(fan_in.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP]] or ["  none"]
    lines += ["", "IMPORTS BETWEEN FOLDERS (two levels deep)"]
    lines += [f"  {a} -> {b}  {count}" for (a, b), count in sorted(between.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP * 2]] or ["  none"]
    lines += ["", "FILE REFERENCES BETWEEN FOLDERS (a SQL path in Python or YAML, or a path a Compose, Actions or Helm file writes; two levels deep)"]
    lines += [f"  {a} -> {b}  {count}" for (a, b), count in sorted(referenced.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP * 2]] or ["  none"]
    lines += ["", "TABLE READS BETWEEN FOLDERS (a SQL file reading a table another SQL file writes; two levels deep)"]
    lines += [f"  {a} -> {b}  {count}" for (a, b), count in sorted(table_reads.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP * 2]] or ["  none"]

    connections = graph.get("http_connections", [])
    lines += ["", f"HTTP ({len(graph.get('http_routes', []))} routes read, {len(connections)} requests read)"]
    for item in connections:
        request = item["request"]
        target = item["candidates"][0]["file"] if item["status"] == "inferred" and item["candidates"] else item["reason"]
        host = f" host {request['host']}" if request.get("host") else ""
        lines.append(f"  {request['method']} {request['path']}{host}  {request['file']}:{request['line']} -> {target}")
    lines += [""] + gap_lines(gaps)
    unread = unread_routes(graph, read_path) if read_path else []
    lines += ["", f"ROUTE-LIKE LINES NOT READ ({len(unread)}; check these by hand, the map will not show them)"]
    lines += ["  " + ", ".join(unread[:TOP])] if unread else ["  none"]
    hosts = sorted({item["request"]["host"] for item in connections if item["request"].get("host")})
    builtin = getattr(sys, "stdlib_module_names", frozenset())
    packages = Counter(item["package"] for item in graph["externals"]
                       if item["package"].split(".")[0] not in builtin and not item["package"].startswith(("dart:", "node:")))
    lines += ["", "EXTERNAL HOSTS", "  " + (", ".join(hosts) or "none"), "", "EXTERNAL PACKAGES (files using each; standard libraries left out)"]
    lines += [f"  {name}  {count}" for name, count in sorted(packages.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP * 2]] or ["  none"]
    if any(node.get("lang") == "jsonnet" for node in files.values()):
        given = graph.get("options", {}).get("jpath", [])
        hints = jpath_lines(text_paths, read_path) if read_path else []
        lines += ["", "JSONNET LIBRARY PATHS (--jpath given: " + (", ".join(given) or "none") + ")"]
        lines += [f"  lines passing -J, --jpath or JSONNET_PATH ({len(hints)}; rerun with --jpath DIR for each directory they name)"]
        lines += ["  " + ", ".join(hints[:TOP])] if hints else ["  none"]
    skipped = Counter(item["reason"] for item in graph["skipped"])
    lines += ["", "NOT PARSED", "  " + (", ".join(f"{reason} {count}" for reason, count in sorted(skipped.items())) or "none")]
    return "\n".join(lines) + "\n"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="directory holding inventory.json and graph.json")
    args = parser.parse_args(argv)
    inventory, graph = load_inputs(args.out)
    path = args.out / "brief.txt"
    text_paths = [entry["path"] for entry in inventory["files"] if "sha256" in entry and entry.get("reason") != "secret"]
    write_text(path, build(graph, make_reader(inventory), text_paths, load_gaps(args.out, graph)[0]))
    return {"step": "brief", "brief": str(path.resolve())}


if __name__ == "__main__":
    cli.run(main)

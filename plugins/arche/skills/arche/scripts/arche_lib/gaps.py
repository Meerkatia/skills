"""The imports, references and requests a scan could not settle, listed for an agent to answer."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .routelike import TEST_PATH, unread_route_lines

GAPS_FILE = "gaps.json"
GAPS_VERSION = 1
MAX_GAPS = 200
PRIORITY = 20
QUOTE_CHARS = 300
# Not gaps: the target was not parsed, or the answer lies outside the repository.
SKIP_REASONS = frozenset({"target_skipped", "outside_root", "external_host", "parse_error"})
EDGE_KINDS = frozenset({"IMPORTS", "REFERENCES", "READS"})
DEFAULT_HINT = "Read the line and decide what it connects to, or that it connects to nothing in the repository."
HINTS: Dict[str, str] = {
    "dynamic": "Read the call site and list the files it can load.",
    "ambiguous": "Several files match; read the importer and name the one it uses.",
    "ambiguous_module": "Several modules share this name; read the importer and name the one it uses.",
    "module_not_found": "No file matches the module name; look for a generated, vendored or renamed file.",
    "not_found": "No file exists at this path; look for a generated, moved or renamed file.",
    "alias_no_match": "No configured alias matches; read the alias settings and name the file it points to.",
    "symbol_not_found": "The file exists but the name is not defined there; find where it is defined or re-exported.",
    "no_literal_handler": "No handler matched this request; find the route that serves it, or say none exists in the repository.",
    "dynamic_request_path": "The request path is built at run time; read how it is built and name the route it reaches.",
    "multiple_handlers": "Several routes match this request; read the call site and name the one it reaches.",
    "route_line": "This line looks like a route declaration the scan did not read; give its method and path, or say it is not a route.",
    "library_name": "This part names its library instead of a file; find the file that declares that library.",
    "absolute_path": "The import starts at the file system root; read the build settings and name the repository file it means.",
    "subpath_import": "This is a package.json subpath import; read the \"imports\" field and name the file it maps to.",
    "workspace_package": "The workspace package has no matching file; read its package.json entry points and name the file.",
    "namespace_package": "The folder has no module file; name the file the importer actually uses, or say it is only a namespace.",
    "relative_beyond_root": "The relative import climbs above the repository root; say it is external or name the file it means.",
}

_Reader = Callable[[str], Optional[str]]


def gap_id(kind: str, path: str, key: str, quote: str, occurrence: int) -> str:
    """Stable across line shifts: the line number is not part of the id."""
    raw = "|".join([kind, path, key, quote.strip(), str(occurrence)])
    return "g-" + hashlib.sha1(raw.encode()).hexdigest()[:12]


def _cut(text: str) -> str:
    return text.strip()[:QUOTE_CHARS]


def _weights(graph: dict) -> Counter:
    """Fan-in plus fan-out over resolved edges, counted as `brief.build` counts them."""
    files = {node["id"][5:] for node in graph["nodes"] if node["type"] == "file"}
    resolved = {(e["from"][5:], e["to"][5:], e.get("kind", "IMPORTS"))
                for e in graph["edges"] if e.get("to") and e["to"][5:] in files}
    weight: Counter = Counter()
    for source, target, _ in resolved:
        if source != target:
            weight[source] += 1
            weight[target] += 1
    return weight


def _paths(items) -> List[str]:
    return sorted({item[5:] if isinstance(item, str) and item.startswith("file:") else
                   item["file"] if isinstance(item, dict) else item for item in items})


def _edge_gaps(graph: dict) -> List[dict]:
    found = []
    for edge in graph["edges"]:
        reason = edge.get("reason", "unknown")
        if edge.get("status") != "unresolved" or edge.get("kind") not in EDGE_KINDS or reason in SKIP_REASONS:
            continue
        evidence = edge.get("evidence") or {}
        found.append({"kind": "edge", "edge_kind": edge["kind"], "reason": reason,
                      "path": evidence.get("path") or edge["from"][5:], "line": evidence.get("line", 0),
                      "quote": _cut(evidence.get("quote") or ""), "spec": edge.get("spec", ""),
                      "candidates": _paths(edge.get("candidates", ())), "key": edge.get("spec", "")})
    return found


def _http_gaps(graph: dict, read_path: Optional[_Reader]) -> List[dict]:
    found = []
    for item in graph.get("http_connections", ()):
        if item.get("status") != "unresolved" or item.get("reason") in SKIP_REASONS:
            continue
        request = item["request"]
        text = (read_path(request["file"]) or "") if read_path else ""
        lines = text.splitlines()
        quote = lines[request["line"] - 1] if 0 < request["line"] <= len(lines) else ""
        found.append({"kind": "http", "reason": item.get("reason", "unknown"), "path": request["file"],
                      "line": request["line"], "quote": _cut(quote),
                      "request": {"method": request["method"], "path": request["path"],
                                  "dynamic": bool(request.get("dynamic"))},
                      "candidates": _paths(item.get("candidates", ())),
                      "key": f"{request['method']} {request['path']}"})
    return found


def _route_gaps(graph: dict, read_path: Optional[_Reader]) -> List[dict]:
    if read_path is None:
        return []
    return [{"kind": "route_line", "reason": "route_line", "path": path, "line": line, "quote": _cut(text),
             "candidates": [], "key": ""} for path, line, text in unread_route_lines(graph, read_path)]


def build_gaps(graph: dict, read_path: Optional[_Reader] = None) -> dict:
    """The `gaps.json` document for one graph; route-like lines need `read_path`."""
    found = _edge_gaps(graph) + _http_gaps(graph, read_path) + _route_gaps(graph, read_path)
    found.sort(key=lambda gap: (gap["path"], gap["line"]))  # stable: line order decides the occurrence
    weights = _weights(graph)
    seen: Counter = Counter()
    for gap in found:
        group: Tuple[str, str, str, str] = (gap["kind"], gap["path"], gap["key"], gap["quote"].strip())
        gap["id"] = gap_id(*group, seen[group])
        seen[group] += 1
        gap["weight"] = 0 if TEST_PATH.search(gap["path"]) else weights[gap["path"]]
        gap["hint"] = HINTS.get(gap["reason"], DEFAULT_HINT)
        del gap["key"]
    found.sort(key=lambda gap: (-gap["weight"], gap["path"], gap["line"], gap["id"]))
    listed = found[:MAX_GAPS]
    ranked = [gap for gap in listed if gap["weight"] > 0][:PRIORITY]
    top = {id(gap) for gap in ranked}
    for gap in listed:
        gap["priority"] = id(gap) in top
    counts = Counter(gap["kind"] for gap in found)
    return {"gaps_version": GAPS_VERSION, "inventory_sha256": graph.get("inventory_sha256"),
            "total": len(found), "listed": len(listed), "truncated": len(found) > len(listed),
            "by_kind": {kind: counts[kind] for kind in ("edge", "http", "route_line")}, "gaps": listed}


def load_gaps(out_dir: Path, graph: dict) -> Tuple[Optional[dict], Optional[str]]:
    """(document, None) when gaps.json belongs to this graph, else (None, warning)."""
    warning = "gaps.json is missing or from another scan; run imports.py"
    try:
        doc = json.loads((Path(out_dir) / GAPS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, warning
    if not isinstance(doc, dict) or doc.get("inventory_sha256") != graph.get("inventory_sha256"):
        return None, warning
    return doc, None

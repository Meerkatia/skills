"""Lines shaped like a route declaration that the extractors did not turn into a route."""
from __future__ import annotations

import re
from typing import Callable, List, Optional, Tuple

TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|specs?|fixtures)(/|$)|(^|/)(test_[^/]*|[^/]*_test|[^/]*\.(test|spec))\.[^/.]+$")

_ROUTE_LIKE = {
    "python": re.compile(r"^\s*@\w[\w.]*\.(?:get|post|put|patch|delete|route|websocket)\("),
    "typescript": re.compile(r"\.(?:get|post|put|patch|delete|all)\(\s*[\"'`]/"),
}
_ROUTE_LIKE["javascript"] = _ROUTE_LIKE["typescript"]


def unread_route_lines(graph: dict, read_path: Callable[[str], Optional[str]]) -> List[Tuple[str, int, str]]:
    """(path, line, text) for each route-like line no route or request accounts for."""
    known = {(route["file"], route["line"]) for route in graph.get("http_routes", ())}
    known |= {(c["request"]["file"], c["request"]["line"]) for c in graph.get("http_connections", ())}
    found = []
    for node in graph["nodes"]:
        pattern = _ROUTE_LIKE.get(node.get("lang")) if node["type"] == "file" else None
        if pattern is None:
            continue
        path = node["id"][5:]
        for number, line in enumerate((read_path(path) or "").splitlines(), 1):
            if pattern.search(line) and (path, number) not in known:
                found.append((path, number, line))
    return sorted(found, key=lambda item: (item[0], item[1]))

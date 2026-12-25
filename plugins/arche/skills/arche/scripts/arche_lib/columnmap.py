"""The column graph as map.html carries it: compact enough to embed, complete enough to walk.

columns.json is the source. The map keeps each edge's ends, kind, status, the map file that holds
its evidence and the line, and a short expression; it drops every other field. The viewer walks
this graph with the same rules as `column_impact.downstream`, so the path it lights is the one
the PR comment counts. No source text is embedded beyond the expression the edge already quotes."""
from __future__ import annotations

from typing import Dict, List, Optional

from .column_impact import _RANK, _edges, _evidence_path, _incoming, _produced

MAX_EDGES = 20000
EXPRESSION_CHARS = 200


def _line(edge: dict) -> int:
    evidence = edge.get("evidence")
    line = evidence.get("line") if isinstance(evidence, dict) else None
    return line if type(line) is int and line > 0 else 0


def column_block(doc: Optional[dict], file_paths: List[str], limit: int = MAX_EDGES) -> Optional[dict]:
    """The `columns` entry of the map's data, or None when the scan read no SQL.

    `ids` holds every column (`col:`) and table (`table:`) an edge names; an edge is
    `[from, to, kind, status, file, line, expression]`, with `from`, `to`, `kind` and `expression`
    as indexes into `ids`, `kinds` and `exprs` (expression -1 for none), `status` as the rank
    column_impact uses (2 verified, 1 inferred, 0 other) and `file` as the index of the evidence
    file in the map's file list (-1 when the map does not hold it). `made` pairs a column with the
    file that defines it, so the viewer can place a column on the map. Over `limit` edges the
    block says so and holds none: the viewer then says the column paths were too large to embed."""
    if not isinstance(doc, dict):
        return None
    edges = [edge for edge in _edges(doc) if isinstance(edge.get("from"), str)]
    if len(edges) > limit:
        return {"too_large": True, "edges_total": len(edges), "limit": limit}
    file_index = {path: position for position, path in enumerate(file_paths)}
    ids: Dict[str, int] = {}
    kinds: Dict[str, int] = {}
    exprs: Dict[str, int] = {}

    def key(table: Dict[str, int], value: str) -> int:
        return table.setdefault(value, len(table))

    rows = []
    for edge in edges:
        expression = edge.get("expression")
        expression = expression[:EXPRESSION_CHARS] if isinstance(expression, str) and expression else None
        path = _evidence_path(edge)
        rows.append([key(ids, edge["from"]), key(ids, edge["to"]), key(kinds, str(edge.get("kind") or "")),
                     _RANK.get(edge.get("status"), 0), file_index.get(path, -1) if path is not None else -1,
                     _line(edge), key(exprs, expression) if expression is not None else -1])
    made = []
    for column, path in sorted(_produced(doc, _incoming(doc)).items()):
        if column in ids and path in file_index:
            made.append([ids[column], file_index[path]])
    return {"ids": list(ids), "kinds": list(kinds), "exprs": list(exprs), "edges": rows, "made": made,
            "truncated": bool(doc.get("truncated"))}

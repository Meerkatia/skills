"""Streams a YAML file defines: a Hasta stream (`source: {type: kafka, topic}`, `sink: {type, table}`)
copies a Kafka topic into a table. Gives the same step records as `python_dataflow`."""
from __future__ import annotations

from typing import List, Sequence

from . import sql_tables
from .yaml_reader import Scalar

MAX_QUOTE_CHARS = 200


def _record(kind: str, name: str, line: int, lines: Sequence[str]) -> dict:
    return {"kind": kind, "name": name, "line": line, "quote": lines[line - 1].strip()[:MAX_QUOTE_CHARS] if 1 <= line <= len(lines) else "",
            "sure": True, "dynamic": "{}" in name}


def streams(documents: Sequence[Sequence[Scalar]], lines: Sequence[str]) -> List[dict]:
    steps = []
    for document in documents:
        found = {key: (value, line) for key, value, line in document}
        kind, topic = found.get(("source", "type")), found.get(("source", "topic"))
        table, sink = found.get(("sink", "table")), found.get(("sink", "type"))
        if not kind or kind[0] != "kafka" or not topic or not sink:
            continue
        hole = "${" in topic[0]
        writes = []
        if table:
            catalog = found.get(("sink", "catalog", "name"))
            written = f"{catalog[0]}.{table[0]}" if catalog and sink[0] == "iceberg" and table[0].count(".") == 1 else table[0]
            name = sql_tables.table_name("{}" if "${" in written else written)
            writes = [_record("table", name, table[1], lines)] if name else []
        steps.append({"line": table[1] if table else sink[1], "mode": "stream", "ops": [],
                      "reads": [_record("topic", "{}" if hole else topic[0], topic[1], lines)], "writes": writes})
    return steps

"""Python adapter: the three functions every language adapter provides."""
from __future__ import annotations

from .python_dataflow import dataflow
from .python_extract import extract as extract_imports
from .python_filerefs import file_refs
from .python_http import routes_and_mounts
from .python_yamlrefs import yaml_refs
from .python_resolve import Context, build_context, resolve
from .python_sql import embedded_sql

__all__ = ["Context", "build_context", "extract", "resolve"]


def extract(path: str, text: str) -> dict:
    result, tree = extract_imports(path, text, keep_tree=True)
    result["http_routes"], result["http_mounts"], result["http_routers"] = routes_and_mounts(path, text, tree)
    result["file_refs"] = file_refs(path, text, tree)
    result["path_refs"] = yaml_refs(path, text, tree)
    queries = embedded_sql(tree)
    if queries:
        result["embedded_sql"] = [{"name": q["name"], "line": q["line"]} for q in queries]
        result["_embedded_sql_text"] = {q["name"]: q["sql"] for q in queries}
    found = dataflow(tree, text)
    result.update({"data_" + key: found[key] for key in ("steps", "dags") if key in found})
    if found.get("degraded"):
        result["degraded"] = True
    return result

"""SQL kept in Python as module-level string constants, read without running the code.

A data project often writes its report SQL as constants (`FUNNEL_SQL = f"WITH a AS ({ACTIVITY}) ..."`)
and builds them from smaller constants with f-strings or `+`. This folds those constants the way
Python would at import time, using only other module-level string constants, and keeps each one
whose text is a query (it starts with SELECT or WITH). Nothing is imported or run; a constant that
uses anything else (a call, a format spec, a name that is not a folded constant) is left out.

Each kept query becomes a virtual SQL file named `<file>#<CONSTANT>` holding
`create view <constant> as <query>`, so column lineage and the fons context can read it like a
model. The view name is the constant's name in lower case."""
from __future__ import annotations

import ast
import re
from typing import Dict, List, Optional

SEPARATOR = "#"
MAX_SQL_CHARS = 200_000
_QUERY = re.compile(r"^\s*(?:\(\s*)*(select|with)\b", re.IGNORECASE)


def _fold(node: ast.AST, known: Dict[str, str]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return known.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left, known), _fold(node.right, known)
        return left + right if left is not None and right is not None else None
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                if value.conversion not in (-1, None) or value.format_spec is not None:
                    return None
                folded = _fold(value.value, known)
            else:
                folded = _fold(value, known)
            if folded is None:
                return None
            parts.append(folded)
        return "".join(parts)
    return None


def embedded_sql(tree: ast.Module) -> List[dict]:
    """[{"name", "line", "sql"}] for each module-level string constant that is a query."""
    known: Dict[str, str] = {}
    found: List[dict] = []
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            name, value = node.target.id, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name, value = node.targets[0].id, node.value
        else:
            continue
        folded = _fold(value, known)
        if folded is None or len(folded) > MAX_SQL_CHARS:
            known.pop(name, None)  # reassigned to something we cannot fold
            continue
        known[name] = folded
        if _QUERY.match(folded):
            found.append({"name": name, "line": node.lineno, "sql": folded.strip().rstrip(";").strip()})
    return found


def virtual_path(path: str, name: str) -> str:
    return f"{path}{SEPARATOR}{name}"


def split_virtual(path: str):
    """(python file, constant) for a virtual path, else None."""
    if SEPARATOR not in path:
        return None
    file, _, name = path.rpartition(SEPARATOR)
    return (file, name) if file.endswith(".py") and name.isidentifier() else None


def virtual_text(name: str, sql: str) -> str:
    return f"create view {name.lower()} as\n{sql};\n"


def read_virtual(path: str, read_path) -> Optional[str]:
    """The text of a virtual SQL file, read again from its Python file."""
    parts = split_virtual(path)
    if parts is None:
        return None
    text = read_path(parts[0])
    if text is None:
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    for item in embedded_sql(tree):
        if item["name"] == parts[1]:
            return virtual_text(item["name"], item["sql"])
    return None

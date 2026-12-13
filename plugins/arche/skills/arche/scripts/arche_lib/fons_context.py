"""What the repository's SQL says about the tables fons serves, as a short text for an agent.

fons puts this text into the instructions it gives an agent at the start of a session
(`fons mcp --context fons-context.json`). The agent then knows from its first query which
tables the code reads, how it joins them, which rows it keeps and how it computes each
column, so it can answer with the code's definitions instead of guessing and checking.
Everything here is read from the SQL with its file and line; nothing is run."""
from __future__ import annotations

import re
from collections import OrderedDict
from typing import Callable, Dict, List, Optional

from .langs import python_sql
from .sqlcol import MAX_CONDITION_CHARS

CONTEXT_VERSION = 1
MAX_CHARS = 4000  # fons drops a context past its own limit; stay well under it
_MAX_DEFINITION_CHARS = 400
_MAX_NOTE_CHARS = 400
_SHARED_MIN_CHARS = 60  # shorter conditions are cheaper to repeat than to name
_KEEP_KINDS = ("direct", "transform", "aggregate", "window", "case", "constant")


def _fons_names(fons_doc: Optional[dict]) -> Dict[str, str]:
    """Repository table name (lower case) -> the name an agent uses in fons."""
    names: Dict[str, str] = {}
    for link in (fons_doc or {}).get("links", []):
        if isinstance(link, dict) and link.get("status") == "verified" and link.get("kind") != "files":
            names.setdefault(str(link["table"]).lower(), f"{link['source']}.{link['name']}")
    return names


def _table(node: str) -> str:
    """`col:a.b.c` -> `a.b`, `table:a.b` -> `a.b`."""
    kind, _, rest = node.partition(":")
    return rest.rsplit(".", 1)[0] if kind == "col" else rest


def build(columns_doc: dict, fons_doc: Optional[dict], repo: str, commit: str, version: str,
          read_sql: Optional[Callable[[str], Optional[str]]] = None, max_chars: int = MAX_CHARS) -> dict:
    names = _fons_names(fons_doc)
    starts = {str(st.get("target")): {"path": st.get("path"), "line": st.get("line")}
              for st in columns_doc.get("statements", []) if isinstance(st, dict) and st.get("target")}
    blocks: "OrderedDict[str, dict]" = OrderedDict()

    def block(target: str) -> dict:
        return blocks.setdefault(target, {"reads": [], "joins": [], "filters": [], "columns": [], "where": None})

    def add(items: List[str], value: str) -> None:
        if value and value not in items:
            items.append(value)

    for edge in sorted(columns_doc.get("edges", []), key=lambda e: (e.get("evidence", {}).get("path", ""),
                                                                    e.get("evidence", {}).get("line", 0))):
        source = _table(edge.get("from") or "").lower()
        target = _table(edge.get("to") or "")
        if not target or source not in names:
            continue
        entry = block(target)
        if entry["where"] is None:
            entry["where"] = starts.get(target) or edge.get("evidence")
        add(entry["reads"], names[source])
        kind, expression = edge.get("kind"), " ".join(str(edge.get("expression") or "").split())
        if kind == "join_key":
            add(entry["joins"], expression)
        elif kind == "filter":
            add(entry["filters"], expression)
        elif kind in _KEEP_KINDS and expression and str(edge.get("to") or "").startswith("col:"):
            add(entry["columns"], expression)

    used = sorted({name for entry in blocks.values() for name in entry["reads"]})
    for target, entry in blocks.items():
        where = entry["where"] or {}
        found = _from_sql(where.get("path"), target, read_sql)
        # Conditions lineage cannot tie to a source column: `HAVING count(*) >= 2`, or a CTE's
        # `WHERE mature = 1`. Without them the agent counts every customer as a repeat buyer.
        for condition in found["conditions"]:
            if not any(condition in other for other in entry["filters"]):
                entry["filters"].append(condition)
        # A condition nested inside a longer one of the same table (a subquery's WHERE inside
        # `x IN (SELECT ... WHERE ...)`) says nothing new.
        entry["filters"] = [f for f in entry["filters"]
                            if not any(f != other and f in other for other in entry["filters"])]
        shown = " ".join(entry["joins"] + entry["filters"] + entry["columns"])
        entry["missing"] = [m for m in found["finals"] if m not in shown]
        entry["defined"] = _used_definitions(found["ctes"], shown + " " + " ".join(entry["missing"]))
        entry["notes"] = found["notes"] if _says_more(found["notes"], target, entry) else ""
    # A long condition that two or more tables keep (alone or inside a longer one) is written
    # once as a rule; blocks then name it. Shorter rules come first so longer ones can name them.
    texts = sorted({f for entry in blocks.values() for f in entry["filters"] if len(f) > _SHARED_MIN_CHARS},
                   key=len)
    shared = [f for f in texts
              if sum(any(_holds(other, f) for other in entry["filters"]) for entry in blocks.values()) > 1]
    rule_of = {f: f"R{i + 1}" for i, f in enumerate(shared)}
    head = (f"Definitions in the SQL of {repo} ({commit[:7]}, arche {version}), one block per table it builds. "
            "Use them unless the question says otherwise.")
    rules = []
    if shared:
        rules.append("Rules several tables keep (written once):")
        rules += [f"  {rule_of[f]}: {_with_rules(f, {r: n for r, n in rule_of.items() if r != f})}"
                  for f in shared]
    full = [_render(target, entry, rule_of) for target, entry in blocks.items()]
    # Each block on its own, rules written out, for fons to hand out when an agent asks for it.
    alone = [{"name": target, "reads": sorted(entry["reads"]), "text": _render(target, entry, {})}
             for target, entry in blocks.items()]
    text = "\n".join([head] + rules + full)
    if len(text) > max_chars:
        text = _index(repo, commit, version, len(blocks))
    return {"version": CONTEXT_VERSION, "repo": repo, "commit": commit, "tables": used,
            "text": text if blocks else "", "blocks": alone}


_NOTE_WORDS = re.compile(r"[a-z][a-z0-9]{2,}")
_FILLER = frozenset("the for and with from this that are was all any per its into of".split())


def _says_more(note: str, target: str, entry: dict) -> bool:
    """False for a comment that only restates the table's name and SQL (`-- orders daily for the
    stg layer.` above `stg_orders_daily`): in a small repository every such line costs tokens."""
    if not note:
        return False
    said = set(_NOTE_WORDS.findall(" ".join([target] + entry["reads"] + entry["joins"] + entry["filters"]
                                             + entry["columns"]).lower().replace("_", " ")))
    new = [w for w in _NOTE_WORDS.findall(note.lower()) if w not in _FILLER and w.rstrip("s") not in said
           and w not in said]
    return len(new) >= 2


def _render(target: str, entry: dict, rule_of: Dict[str, str]) -> str:
    where = entry["where"] or {}
    lines = [f"{target} ({_place(where)}) reads {', '.join(sorted(entry['reads']))}"]
    if entry["notes"]:
        lines.append("  note: " + entry["notes"])
    lines += [f"  join: {j}" for j in entry["joins"]]
    lines += [f"  keeps: {_with_rules(f, rule_of)}" for f in entry["filters"]]
    columns = entry["columns"] + entry["missing"]
    if columns:
        lines.append("  columns: " + "; ".join(columns))
    if entry["defined"]:
        lines.append("  where " + "; ".join(entry["defined"]))
    return "\n".join(lines)


def _index(repo: str, commit: str, version: str, count: int) -> str:
    """Too many tables to show every definition: say so in one line, and let the agent fetch the
    few a question needs through fons's definitions tool. Every word here is sent with every
    request of the session, so not even the table names are listed."""
    return (f"The SQL of {repo} ({commit[:7]}, arche {version}) defines {count} tables built from these "
            "sources. Before writing SQL for a business term, call definitions with words from the question.")


def _holds(condition: str, rule: str) -> bool:
    return re.search(r"(?<![\w.])" + re.escape(rule), condition) is not None


def _with_rules(condition: str, rule_of: Dict[str, str]) -> str:
    """The condition with each shared rule it holds written as its name."""
    if condition in rule_of:
        return f"rule {rule_of[condition]}"
    for rule, name in sorted(rule_of.items(), key=lambda kv: -len(kv[0])):
        # Only where the rule starts a word: `id IN (...)` is not inside `user_id IN (...)`.
        condition = re.sub(r"(?<![\w.])" + re.escape(rule), lambda _m: f"(rule {name})", condition)
    return condition


def _place(where: dict) -> str:
    path = str(where.get("path", "?"))
    parts = python_sql.split_virtual(path)
    if parts is not None:
        return f"{parts[0]}, constant {parts[1]}"
    return f"{path}:{where.get('line', '?')}"


def _cte_items(query, text: str, found: Dict[str, str]) -> None:
    """name -> `expression AS name` for each computed column of each CTE, inner ones too."""
    if query is None:
        return
    for cte in getattr(query, "ctes", ()):
        body = getattr(cte.query, "body", None)
        _cte_items(cte.query, text, found)
        for item in getattr(body, "items", ()) or ():
            if item.name and item.expr is not None and not item.expr.bare:
                found.setdefault(item.name, " ".join(text[item.start:item.end].split()))


def _from_sql(path: Optional[str], target: str, read_sql) -> dict:
    """What lineage edges leave out of the statement that builds `target`: its final computed
    columns (count(*), a sum of a CTE flag), every CTE column definition, every WHERE, HAVING and
    QUALIFY condition, and its comments, which often say what the table means."""
    found: dict = {"finals": [], "ctes": {}, "conditions": [], "notes": ""}
    if not path or read_sql is None:
        return found
    text = read_sql(path)
    if not text:
        return found
    from .column_lineage import parse_file  # the parser is only needed here
    from .sqlcol.tokens import comments, statements
    parsed = [item for item in parse_file(text) if item.statement is not None]
    mine = [item for item in parsed
            if str(getattr(item.statement.target, "name", "") or "").lower() == target.lower()]
    if not mine:
        mine = parsed if len(parsed) == 1 else [p for p in parsed if p.statement.target is None] or parsed
    for item in mine:
        query = item.statement.query
        _cte_items(query, text, found["ctes"])
        body = getattr(query, "body", None)
        for out in getattr(body, "items", ()) or ():
            if out.name and out.expr is not None and not out.expr.bare:
                expression = " ".join(text[out.start:out.end].split())
                if len(expression) <= _MAX_DEFINITION_CHARS and expression not in found["finals"]:
                    found["finals"].append(expression)
        for condition in _conditions(query, text):
            if condition not in found["conditions"]:
                found["conditions"].append(condition)
    # Comments from the end of the previous statement to the end of this one.
    ends = [(chunk.tokens[0].start, chunk.tokens[-1].end) for chunk in statements(text) if chunk.tokens]
    notes: List[str] = []
    for item in mine:
        low = 0
        for first, last in ends:
            if first <= item.start <= last:
                for place, words in comments(text):
                    if low <= place <= last and words and words not in notes:
                        notes.append(words)
                break
            low = last
    note = " ".join(notes)
    found["notes"] = note if len(note) <= _MAX_NOTE_CHARS else note[:_MAX_NOTE_CHARS] + " ..."
    return found


def _conditions(query, text: str) -> List[str]:
    """The text of each WHERE, HAVING and QUALIFY condition in the query and its CTEs."""
    out: List[str] = []
    if query is None:
        return out
    for cte in getattr(query, "ctes", ()):
        out += _conditions(cte.query, text)
    bodies = [getattr(query, "body", None)]
    while bodies:
        body = bodies.pop(0)
        if body is None:
            continue
        if hasattr(body, "branches"):
            bodies += list(body.branches)
        elif hasattr(body, "ctes"):
            out += _conditions(body, text)
        for condition in getattr(body, "where", ()) or ():
            words = " ".join(text[condition.start:condition.end].split())
            if words and len(words) <= MAX_CONDITION_CHARS:
                out.append(words)
    return out


def _used_definitions(found: Dict[str, str], shown: str) -> List[str]:
    """Definitions of the CTE columns the block's text uses, and of those they use in turn: the
    meaning of `mature` in `sum(mature) AS m_signed_up` lives in a CTE, not in the final SELECT."""
    used: List[str] = []
    pending = [name for name in found if re.search(rf"(?<!\w){re.escape(name)}\b", shown)]
    while pending:
        name = pending.pop(0)
        if name in used:
            continue
        used.append(name)
        pending += [other for other in found if other not in used and other != name
                    and re.search(rf"(?<!\w){re.escape(other)}\b", found[name])]
    out = []
    for name in used:
        expression = found[name]
        if len(expression) > _MAX_DEFINITION_CHARS:
            expression = expression[:_MAX_DEFINITION_CHARS] + " ..."
        out.append(expression)
    return out

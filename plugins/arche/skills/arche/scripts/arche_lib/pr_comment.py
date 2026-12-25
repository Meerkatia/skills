"""PR impact comment: safe rendering of untrusted names."""
import re
from typing import Optional

from arche_lib import column_impact, names
from arche_lib.i18n import translator

MARKER = "<!-- arche:pr-impact -->"
MAX_CHARS = 60000
TOP = 10
NAME_LIMIT = 200

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_PIPE_SLASHES = re.compile(r"\\+(?=\|)")
_TICKS = re.compile(r"`+")


def code(text):
    """Render a name as one inert inline-code span."""
    text = _CONTROL.sub("?", str(text))
    if len(text) > NAME_LIMIT:
        text = text[:NAME_LIMIT - 1] + "…"
    longest = max((len(run) for run in _TICKS.findall(text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if longest else ""
    return fence + pad + text + pad + fence


def cell(text):
    """`code` for use inside a Markdown table cell."""
    # A backslash run before a pipe could pair up with our escape and expose the pipe,
    # so those backslashes become U+2216 (a look-alike) before the pipe is escaped.
    text = _PIPE_SLASHES.sub(lambda m: "\u2216" * len(m.group()), code(text))
    return text.replace("|", "\\|")


REPO_URL = "https://github.com/Meerkatia/arche"
_DETAIL_CAPS = (None, 2000, 500, 100, 20, 0)
_SEED_ORDER = {"removed": 0, "redefined": 1, "added": 2, "file": 3}
_SEED_LABEL = {"removed": "Removed", "redefined": "Redefined", "added": "Added",
               "file": "Written by this file"}
_FILE_LABEL = {"added": "Added", "modified": "Modified", "deleted": "Deleted",
               "renamed": "Renamed"}
_STATUS_LABEL = {"verified": "verified", "inferred": "inferred · needs review",
                 "unresolved": "unresolved · needs review"}
_REASON_NOTE = {
    "columns_disabled": "Column lineage is off (`columns: false`).",
    "base_without_columns": "The base commit has no column data, so column changes could not be compared.",
    "graph_mismatch": "The two column graphs were built differently, so column changes could not be compared.",
}
_KIND_LABEL = {"filter": "filter", "join_key": "join key", "group_key": "group key", "order_key": "order key"}


def _strip(value, prefix):
    return value[len(prefix):] if value.startswith(prefix) else value


def _shown(value, prefix):
    return names.display(_strip(value, prefix))


def _named(items, key, prefix):
    """Items whose id (after the prefix) is not a path-keyed `query:` output."""
    return [i for i in items if not _strip(_id(i, key), prefix).startswith("query:")]


def _id(item, key):
    return item[key] if isinstance(item, dict) else item


def _named_column(column):
    """Copy of the column impact without unnamed `query:` seeds, columns and tables."""
    return dict(column,
                seeds=_named(column.get("seeds", []), "column", "col:"),
                affected=_named(column.get("affected", []), "column", "col:"),
                used_by=_named(column.get("used_by", []), "table", "table:"),
                affected_tables=_named(column.get("affected_tables", []), "table", "table:"))


def _unnamed_line(column, t):
    count = len(column.get("seeds", [])) - len(_named(column.get("seeds", []), "column", "col:"))
    return t("{n} unnamed query outputs changed (not listed).").format(n=count) if count else ""


def _capped(lines, cap):
    """Return (lines to show, whether some were cut)."""
    if cap is None or len(lines) <= cap:
        return list(lines), False
    return lines[:cap] + (["- …"] if cap else []), True


def _details(summary, lines, cap):
    shown, cut = _capped(lines, cap)
    if not shown:
        return [], cut
    return ["<details><summary>" + summary + "</summary>", ""] + shown + ["", "</details>", ""], cut


def _head_line(changes, t, run_url):
    parts = [code(str(changes.get("base", ""))[:7]) + " → " + code(str(changes.get("head", ""))[:7]),
             t("Changed files: {n}").format(n=len(changes.get("files", [])))]
    if run_url:
        parts.append("[" + t("Full report") + "](" + run_url + ")")
    return " · ".join(parts)


def _footer(t, version):
    note = t("Dependent candidates are possible impacts found from static references (imports and table use); they do not guarantee an execution path.")
    return "<sub>" + note + " · arche v" + str(version) + " · [Arche](" + REPO_URL + ")</sub>"


def _notes(changes, t):
    notes = []
    if not changes.get("impact_available", True):
        notes.append(t("The dependency graph could not be built for this commit, so dependent candidates were not calculated."))
    column = changes.get("column_impact") or {}
    if column.get("truncated"):
        notes.append(t("Downstream search hit its limit, so only part of the result is shown."))
    if column.get("reason") in _REASON_NOTE:
        notes.append(t(_REASON_NOTE[column["reason"]]))
    return ["> " + note for note in notes]


def _more(count, t):
    return [t("and {n} more").format(n=count - TOP), ""] if count > TOP else []


def _column_summary(column, t):
    used = len(column.get("used_by", []))
    args = dict(c=len(column["seeds"]), d=len(column.get("affected", [])),
                t=len(column.get("affected_tables", [])), u=used,
                f=len(column.get("affected_files", [])))
    key = ("Changed columns ({c}) may reach {d} downstream columns, {t} tables "
           "({u} using them as keys) and {f} files.") if used else \
          "Changed columns ({c}) may reach {d} downstream columns, {t} tables and {f} files."
    return t(key).format(**args)


def _seed_rows(column, t):
    seeds = sorted(column["seeds"], key=lambda s: (_SEED_ORDER.get(s.get("change"), 9), s["column"]))
    rows = ["| " + " | ".join([t("Changed column"), t("Change"), t("Defining file")]) + " |", "|---|---|---|"]
    for seed in seeds[:TOP]:
        path = cell(seed["path"]) if seed.get("path") else "—"
        label = t(_SEED_LABEL.get(seed.get("change"), "Redefined"))
        rows.append("| " + cell(_shown(seed["column"], "col:")) + " | " + label + " | " + path + " |")
    return rows + [""] + _more(len(seeds), t)


def _downstream_lines(column, t):
    ordered = sorted(column.get("affected", []), key=lambda a: (a.get("depth", 0), a["column"]))
    return ["- " + code(_shown(a["column"], "col:")) + " (" + t(_STATUS_LABEL.get(a.get("status"), "unresolved · needs review")) + ")"
            for a in ordered]


def _used_table(used, t):
    kinds = [t(_KIND_LABEL[k]) for k in used.get("kinds", []) if k in _KIND_LABEL]
    return code(_shown(used["table"], "table:")) + (" (" + ", ".join(kinds) + ")" if kinds else "")


def _column_section(column, t, cap, unnamed="", docs=None):
    out = ["#### " + t("Column impact"), _column_summary(column, t), ""]
    out += _seed_rows(column, t)
    out += [unnamed, ""] if unnamed else []
    lines = _downstream_lines(column, t)
    tables = [_used_table(u, t) for u in column.get("used_by", [])]
    shown, cut = _capped(lines, cap)
    if tables:
        shown_t, cut_t = _capped(tables, cap)
        shown = (shown + [""] if shown else []) + [t("Tables using them as keys (filter, join, group, order): {tables}").format(tables=", ".join(shown_t))]
        cut = cut or cut_t
    if shown:
        summary = t("Affected downstream columns: {n}").format(n=len(lines))
        out += ["<details><summary>" + summary + "</summary>", ""] + shown + ["", "</details>", ""]
    if docs:
        out += _diagram(column, docs, t)
    shown_names = [s["column"] for s in column["seeds"]] + [a["column"] for a in column.get("affected", [])] \
        + [u["table"] for u in column.get("used_by", [])]
    if any(names.has_run_time_part(name) for name in shown_names):
        out += [t("`{template}` stands for a name part set at run time (a template).").format(template=names.TEMPLATE), ""]
    return out, cut


DIAGRAM_NODES = 15
DIAGRAM_EDGES = 40
LABEL_LIMIT = 60
_LABEL_KEEP = frozenset(" _.-:/…")


def _label(text):
    """A Mermaid label that can only be text: every character but letters, digits and a few marks
    becomes a numeric entity, so quotes, brackets, pipes, backticks, `%%` and `<` can't end the label,
    start a directive or close the code fence."""
    text = _CONTROL.sub("", str(text))
    if len(text) > LABEL_LIMIT:
        text = text[:LABEL_LIMIT - 1] + "…"
    return "".join(ch if ch.isalnum() or ch in _LABEL_KEEP else "#" + str(ord(ch)) + ";" for ch in text) or "#160;"


def _diagram_nodes(column):
    """Seeds first, then reached columns by depth, then the tables that use them as keys."""
    seeds = sorted(column["seeds"], key=lambda s: (_SEED_ORDER.get(s.get("change"), 9), s["column"]))
    affected = sorted(column.get("affected", []), key=lambda a: (a.get("depth", 0), a["column"]))
    ids = [s["column"] for s in seeds] + [a["column"] for a in affected] + sorted(u["table"] for u in column.get("used_by", []))
    return list(dict.fromkeys(ids))


def _diagram(column, docs, t):
    """A small `flowchart LR` of the shown path: one box per table, solid lines for verified steps,
    dashed for the rest. Only edges between names the walk reported are drawn."""
    every = _diagram_nodes(column)
    if len(every) < 2:
        return []
    shown = every[:DIAGRAM_NODES]
    ids = {name: "n" + str(i + 1) for i, name in enumerate(shown)}
    tables = column_impact._tables(docs)
    links = {}
    for doc in docs:
        for edge in column_impact._edges(doc):
            source, to, kind = edge.get("from"), edge["to"], str(edge.get("kind") or "")
            if source not in ids or to not in ids or source == to:
                continue
            if to.startswith("table:") and kind not in column_impact.USAGE_KINDS:
                continue
            rank = column_impact._RANK.get(edge.get("status"), 0)
            old = links.get((source, to))
            links[(source, to)] = (max(rank, old[0]) if old else rank, kind if to.startswith("table:") else "")
    if not links:
        return []
    lines = ["flowchart LR"]
    groups = {}
    for name in shown:
        if name.startswith("col:"):
            groups.setdefault(tables.get(name), []).append(name)
    boxes = {}
    for index, (table, members) in enumerate(sorted(groups.items(), key=lambda item: (item[0] is None, shown.index(item[1][0])))):
        if table is not None:
            boxes["table:" + table] = box = "s" + str(index + 1)
            lines.append("  subgraph " + box + "[\"" + _label(names.display(table)) + "\"]")
        for name in members:
            short = _strip(name, "col:")
            if table is not None and short.startswith(table + "."):
                short = short[len(table) + 1:]
            lines.append(("    " if table is not None else "  ") + ids[name] + "[\"" + _label(names.display(short)) + "\"]")
        if table is not None:
            lines.append("  end")
    # A table that uses a column as a key and also has columns on the path is its box; the rest are drums.
    for name in shown:
        if name.startswith("table:"):
            if name in boxes:
                ids[name] = boxes[name]
            else:
                lines.append("  " + ids[name] + "[(\"" + _label(_shown(name, "table:")) + "\")]")
    order = {name: i for i, name in enumerate(shown)}
    for (source, to), (rank, kind) in sorted(links.items(), key=lambda item: (order[item[0][0]], order[item[0][1]]))[:DIAGRAM_EDGES]:
        if boxes.get("table:" + str(tables.get(source))) == ids[to]:
            continue  # Mermaid can't link a node to the box it sits in.
        arrow = "-->" if rank == 2 else "-.->"
        label = "|" + _label(t(_KIND_LABEL[kind])) + "|" if kind in _KIND_LABEL else ""
        lines.append("  " + ids[source] + " " + arrow + label + " " + ids[to])
    seeds = [ids[s["column"]] for s in column["seeds"] if s["column"] in ids]
    if seeds:
        lines += ["  classDef seed stroke-width:3px", "  class " + ",".join(seeds) + " seed"]
    note = t("Solid lines are verified steps, dashed lines inferred ones; thick boxes are the changed columns.")
    if len(every) > len(shown):
        note += " " + t("Showing {n} of {m} names; the map in the full report has the rest.").format(n=len(shown), m=len(every))
    return ["<details><summary>" + t("Path diagram") + "</summary>", "", "```mermaid"] + lines + ["```", "", note, "", "</details>", ""]


CHANGE_MAP_NODES = 12


def _top_parts(atlas):
    """Each file's top-level part, through the parents the map was given; None for a file in no part."""
    parent = {part["id"]: part.get("parent") for part in atlas.get("parts", ())}
    def top(part):
        seen = set()
        while part is not None and parent.get(part) is not None and part not in seen:
            seen.add(part)
            part = parent[part]
        return part
    return {item["path"]: top(item.get("part")) for item in atlas.get("files", ())}, top


def _part_name(part, t):
    """A part's label; the two the scan makes from folders get the names the map gives them."""
    if part.get("unnamed") and part.get("label") == ".":
        return t("Root files")
    if part.get("unnamed") and part.get("id") == "other" and part.get("label") == "other folders":
        return t("Other folders")
    return part["label"]


def _change_map(changes, atlas, t):
    """A `flowchart LR` of the map's top-level parts this change touches: thick boxes hold changed
    files, the others hold the files that depend on them, and the lines are the scan's links between
    those parts (solid verified, dashed inferred). Nothing when fewer than two parts are involved."""
    if not isinstance(atlas, dict):
        return []
    owner, top = _top_parts(atlas)
    labels = {part["id"]: _part_name(part, t) for part in atlas.get("parts", ())}
    changed, reached = {}, {}
    for item in changes.get("files", []):
        path = item.get("old_path", item["path"]) if item.get("status") == "deleted" else item["path"]
        if path in owner:
            changed.setdefault(owner[path], set()).add(path)
        for dependent in _candidates(item) or ():
            if dependent in owner:
                reached.setdefault(owner[dependent], set()).add(dependent)
    for key in changed:
        reached.get(key, set()).difference_update(changed[key])
    reached = {key: files for key, files in reached.items() if files}
    order = sorted(changed, key=lambda key: (-len(changed[key]), str(labels.get(key, ""))))
    order += sorted((key for key in reached if key not in changed), key=lambda key: (-len(reached[key]), str(labels.get(key, ""))))
    if len(order) < 2:
        return []
    shown = order[:CHANGE_MAP_NODES]
    ids = {key: "p" + str(i + 1) for i, key in enumerate(shown)}
    lines = ["flowchart LR"]
    for key in shown:
        bits = [t("{n} changed").format(n=len(changed[key]))] if key in changed else []
        if reached.get(key):
            bits.append(t("{n} dependent").format(n=len(reached[key])))
        name = labels.get(key, key) if key is not None else t("Files in no part")
        lines.append("  " + ids[key] + "[\"" + _label(name) + " · " + _label(" · ".join(bits)) + "\"]")
    links = {}
    for link in atlas.get("links", ()):
        if link.get("status") not in ("verified", "inferred", "cited"):
            continue
        a, b = top(link.get("from")), top(link.get("to"))
        if a == b or a not in ids or b not in ids:
            continue
        links[a, b] = max(links.get((a, b), 0), 2 if link["status"] == "verified" else 1)
    for (a, b), rank in sorted(links.items(), key=lambda item: (shown.index(item[0][0]), shown.index(item[0][1])))[:DIAGRAM_EDGES]:
        lines.append("  " + ids[a] + (" --> " if rank == 2 else " -.-> ") + ids[b])
    hot = [ids[key] for key in shown if key in changed]
    if hot:  # a change that only deletes files has none, and `class` with no node is a Mermaid error
        lines += ["  classDef changed stroke-width:3px", "  class " + ",".join(hot) + " changed"]
    note = t("Thick boxes hold the changed files, the others files that depend on them. Arrows run from the part that uses to the part it uses; solid lines are verified, dashed inferred.")
    if len(order) > len(shown):
        note += " " + t("Showing {n} of {m} parts; the map in the full report has the rest.").format(n=len(shown), m=len(order))
    return ["<details><summary>" + t("Change map") + "</summary>", "", "```mermaid"] + lines + ["```", "", note, "", "</details>", ""]


def _candidates(item):
    comparison = item.get("comparison")
    if not comparison:
        return list(item.get("impact", []))
    side = comparison["base" if item.get("status") == "deleted" else "head"]
    return None if side.get("state") == "unknown" else list(side.get("paths", []))


def _file_cell(item, render=cell):
    if item.get("old_path"):
        return render(item["old_path"]) + " → " + render(item["path"])
    return render(item["path"])


def _file_rows(entries, t):
    rows = ["| " + " | ".join([t("Changed file"), t("Status"), t("Dependent candidates")]) + " |", "|---|---|---|"]
    for item, found in entries[:TOP]:
        count = t("Not analyzed") if found is None else str(len(found))
        rows.append("| " + _file_cell(item) + " | " + t(_FILE_LABEL.get(item.get("status"), "Modified")) + " | " + count + " |")
    return rows + [""] + _more(len(entries), t)


def _file_detail_lines(entries):
    lines = []
    for item, found in entries:
        if found:
            lines.append("- " + _file_cell(item, code) + " (" + str(len(found)) + ")")
            lines += ["  - " + code(path) for path in found]
    return lines


def _file_section(changes, t, cap):
    out = ["#### " + t("File impact")]
    if not changes.get("impact_available", True):
        return out + [""], False
    entries = [(item, _candidates(item)) for item in changes.get("files", [])]
    entries.sort(key=lambda e: (-(len(e[1]) if e[1] else 0), e[0]["path"]))
    union = {path for _, found in entries for path in (found or [])}
    if not union and all(found is not None for _, found in entries):
        return out + [t("No dependent candidates."), ""], False
    out += [t("Changed files ({files}) have {n} dependent file candidates.").format(
        files=len(entries), n=len(union)), ""]
    out += _file_rows(entries, t)
    block, cut = _details(t("All dependent candidates"), _file_detail_lines(entries), cap)
    return out + block, cut


def _hotspot_lines(changes, hotspots, base_hotspots, t):
    """The hotspots (complex files also coupled or often changed) that this change edits, with the
    branch count before when the base scan ranked the file too."""
    touched = {item["path"] for item in changes.get("files", ()) if item.get("status") != "deleted"}
    before = {spot["path"]: spot["branches"] for spot in base_hotspots or () if isinstance(spot, dict)}
    rows = []
    for spot in hotspots or ():
        if not isinstance(spot, dict) or not ({spot.get("path")} | set(spot.get("copies") or ())) & touched:
            continue
        count = str(spot["branches"])
        if spot["path"] in before and before[spot["path"]] != spot["branches"]:
            count = str(before[spot["path"]]) + " → " + count
        rows.append("- " + code(spot["path"]) + " · " + t("hotspot #{rank}, {n} branch points").format(rank=spot["rank"], n=count))
    if not rows:
        return []
    return ["**" + t("Hotspots this change edits") + "**", ""] + rows + ["", t("Hotspots are complex files that are also coupled or often changed. The full report has a fix task for each."), ""]


def _render(changes, t, version, run_url, cap, docs=None, atlas=None, hotspots=None, base_hotspots=None):
    column = changes.get("column_impact") or {}
    out = [MARKER, "### " + t("Arche impact"), "", _head_line(changes, t, run_url), ""]
    notes = _notes(changes, t)
    out += notes + [""] if notes else []
    cut = False
    named, unnamed = _named_column(column), _unnamed_line(column, t)
    if named["seeds"]:
        lines, cut = _column_section(named, t, cap, unnamed, docs)
        out += lines
        unnamed = ""
    lines, cut_files = _file_section(changes, t, cap)
    out += lines[:1] + ([unnamed, ""] if unnamed else []) + lines[1:]
    out += _hotspot_lines(changes, hotspots, base_hotspots, t)
    out += _change_map(changes, atlas, t)
    if cut or cut_files:
        out += [t("The list is long, so only part of it is shown. See the full report."), ""]
    return "\n".join(out + [_footer(t, version)]) + "\n"


def build(changes: dict, lang: str, version: str, run_url: Optional[str] = None,
          columns: Optional[list] = None, atlas: Optional[dict] = None,
          hotspots: Optional[list] = None, base_hotspots: Optional[list] = None) -> str:
    """Render changes.json as the PR comment body (<= MAX_CHARS). `columns` holds the head and base
    columns.json documents; with them the column section gets a path diagram. `atlas` is the head
    map's atlas.json; with it the file section gets a map of the parts the change touches. `hotspots`
    and `base_hotspots` are the `hotspots` lists of the head and base audit.json."""
    t = translator(lang)
    docs = [doc for doc in columns or () if isinstance(doc, dict)]
    out = ""
    for cap in _DETAIL_CAPS:
        out = _render(changes, t, version, run_url, cap, docs, atlas, hotspots, base_hotspots)
        if len(out) <= MAX_CHARS:
            break
    return out


def failure(lang: str, version: str, run_url: Optional[str] = None) -> str:
    """Comment body for a commit that could not be analyzed."""
    t = translator(lang)
    lines = [MARKER, "### " + t("Arche impact"), "", t("This commit could not be analyzed."), ""]
    if run_url:
        lines += ["[" + t("See the run log") + "](" + run_url + ")", ""]
    return "\n".join(lines + [_footer(t, version)]) + "\n"

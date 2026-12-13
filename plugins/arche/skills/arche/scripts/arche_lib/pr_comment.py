"""PR impact comment: safe rendering of untrusted names."""
import re
from typing import Optional

from arche_lib import names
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


def _column_section(column, t, cap, unnamed=""):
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
    shown_names = [s["column"] for s in column["seeds"]] + [a["column"] for a in column.get("affected", [])] \
        + [u["table"] for u in column.get("used_by", [])]
    if any(names.has_run_time_part(name) for name in shown_names):
        out += [t("`{template}` stands for a name part set at run time (a template).").format(template=names.TEMPLATE), ""]
    return out, cut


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


def _render(changes, t, version, run_url, cap):
    column = changes.get("column_impact") or {}
    out = [MARKER, "### " + t("Arche impact"), "", _head_line(changes, t, run_url), ""]
    notes = _notes(changes, t)
    out += notes + [""] if notes else []
    cut = False
    named, unnamed = _named_column(column), _unnamed_line(column, t)
    if named["seeds"]:
        lines, cut = _column_section(named, t, cap, unnamed)
        out += lines
        unnamed = ""
    lines, cut_files = _file_section(changes, t, cap)
    out += lines[:1] + ([unnamed, ""] if unnamed else []) + lines[1:]
    if cut or cut_files:
        out += [t("The list is long, so only part of it is shown. See the full report."), ""]
    return "\n".join(out + [_footer(t, version)]) + "\n"


def build(changes: dict, lang: str, version: str, run_url: Optional[str] = None) -> str:
    """Render changes.json as the PR comment body (<= MAX_CHARS)."""
    t = translator(lang)
    out = ""
    for cap in _DETAIL_CAPS:
        out = _render(changes, t, version, run_url, cap)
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

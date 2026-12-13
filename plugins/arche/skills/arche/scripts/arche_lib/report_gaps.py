"""Report HTML for gaps.json: the imports, references and requests the scan could not settle,
grouped by kind and reason, and what an agent answered. Every repository string is escaped."""
from __future__ import annotations

from collections import defaultdict
from html import escape
from typing import Callable, Optional

Translate = Callable[[str], str]  # interface text -> escaped HTML in the report's language
PathLink = Callable[[str], str]  # repository path -> HTML for it, a link to its file card when it has one

REASONS = {"dynamic": "Paths built at run time", "ambiguous": "Paths matching several files",
           "not_found": "Paths matching no scanned file",
           "ambiguous_module": "Modules sharing one name", "module_not_found": "Modules matching no scanned file",
           "alias_no_match": "Aliases matching no setting", "symbol_not_found": "Names not defined in the file",
           "no_literal_handler": "Requests with no matching route", "dynamic_request_path": "Request paths built at run time",
           "multiple_handlers": "Requests matching several routes", "route_line": "Lines that look like routes",
           "library_name": "Parts naming their library instead of a file",
           "absolute_path": "Imports starting at the file system root",
           "subpath_import": "Package subpath imports (#name)",
           "workspace_package": "Workspace packages with no matching file",
           "namespace_package": "Namespace packages with no module file",
           "relative_beyond_root": "Relative imports climbing above the repository"}
OUTCOMES = {"runtime_only": "Decided only at run time", "external": "Outside the repository",
            "not_code": "Not code (comment, example or document)", "not_route": "Not a route", "unknown": "Read but could not tell"}


def _code(text) -> str:
    return f"<code>{escape(str(text))}</code>"


def _cards(rows) -> str:
    return '<ul class="cards">' + "".join(f"<li>{row}</li>" for row in rows) + "</ul>"


def row(item: dict, answer: Optional[dict], T: Translate, path_link: PathLink) -> str:
    """One gap: where it is, what it says, and the answer when there is one."""
    request = item.get("request")
    quote = f"{request['method']} {request['path']}" if item["kind"] == "http" and request else item.get("quote", "")
    html = (f'<p>{path_link(item["path"])} · {T("line")} {item["line"]:d} · <code>{escape(quote)}</code> '
            f'<span class="label">{escape(item["id"])}</span></p>')
    if not answer:
        return html
    note = f' · {escape(answer["note"])}' if answer.get("note") else ""
    if answer["type"] == "close":
        return html + f'<p><strong>{T(OUTCOMES.get(answer["outcome"], answer["outcome"]))}</strong>{note}</p>'
    if answer["type"] == "route":
        route = answer["route"]
        return html + f'<p><span class="chip">{T("Cited by the agent")}</span> {_code(route["method"] + " " + route["path"])}{note}</p>'
    targets = ", ".join(path_link(target) for target in answer["to"])
    evidence = answer.get("evidence") or {}
    cite = f' · {path_link(evidence["path"])}:{evidence.get("start_line", "")}' if evidence.get("path") else ""
    return html + f'<p><span class="chip">{T("Cited by the agent")}</span> {_code(answer["from"])} → {targets}{cite}{note}</p>'


def body(gaps: Optional[dict], T: Translate, path_link: PathLink) -> str:
    """The section body. `gaps` is {"doc": gaps.json, "states": atlas["gaps"]} or None when there is no gaps.json."""
    if gaps is None:
        return f'<p class="empty">{T("No gaps.json for this scan; run imports.py.")}</p>'
    doc, states = gaps["doc"], gaps["states"] or {"items": []}
    if not doc["gaps"]:
        return f'<p class="empty">{T("No gaps: the scan settled every import, reference and request.")}</p>'
    state_of = {entry["id"]: entry for entry in states["items"]}
    groups = {"open": defaultdict(list), "answered": [], "closed": []}
    for item in doc["gaps"]:
        entry = state_of.get(item["id"], {"state": "open", "answer": None})
        if entry["state"] == "open":
            groups["open"][item["kind"], item["reason"]].append(row(item, None, T, path_link))
        else:
            groups[entry["state"]].append(row(item, entry["answer"], T, path_link))
    counts = " · ".join(f'{T(label)} {n:,}' for label, n in (("Open", sum(map(len, groups["open"].values()))),
                                                              ("Answered", len(groups["answered"])), ("Closed", len(groups["closed"]))))
    html = f'<p>{doc["total"]:,} · {counts}</p>'
    if doc.get("truncated"):
        html += f'<p class="callout" data-tone="warn">{T("Only the first 200 are listed.")}</p>'
    for (kind, reason), rows in sorted(groups["open"].items()):
        label = T(REASONS[reason]) if reason in REASONS else escape(reason)
        html += (f'<details class="group"><summary>{escape(kind)} · {label} <code>{escape(reason)}</code> '
                 f'<span class="count">{len(rows)}</span></summary>' + _cards(rows) + '</details>')
    for state, label in (("answered", "Answered"), ("closed", "Closed")):
        if groups[state]:
            html += f'<h3>{T(label)} <span class="count">{len(groups[state])}</span></h3>' + _cards(groups[state])
    return html

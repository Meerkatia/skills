"""Report HTML for the hotspots: ranked cards with the reasons, the most complex functions and a fix
task to copy. Every repository string is escaped."""
from __future__ import annotations

from html import escape
from typing import Callable

Translate = Callable[[str], str]  # interface text -> escaped HTML in the report's language
PathLink = Callable[[str], str]  # repository path -> HTML for it, a link to its file card when it has one

LEAD = ("Code files where complexity, coupling and frequent change meet. Complexity counts branch points (if, for, while, case, "
        "catch, and/or) in code; coupling counts files that import a file and files it imports; change counts recent commits "
        "that touched it. A file ranks high only when it is complex and also coupled or often changed. Tests, fixtures and "
        "generated paths are left out, and files with fewer than 10 branch points are not ranked. These are places to look "
        "first, not defects. Each card has a fix task to paste into an agent.")


def _card(spot, T: Translate, link: PathLink) -> str:
    facts = [T("{n} branch points").format(n=f'{spot["branches"]:,}'),
             T("{n} importers").format(n=spot["fan_in"]) + " · " + T("{n} imports").format(n=spot["fan_out"])]
    if spot["churn"] is not None:
        facts.append(T("changed in {n} of the last {m} commits").format(n=spot["churn"], m=spot["churn_window"]))
    if spot["cycle"]:
        facts.append(T("in an import cycle"))
    functions = ", ".join(f'<code>{escape(item["name"])}</code> ' + T("(line {line}, {n})").format(line=item["line"], n=item["branches"])
                          for item in spot["functions"])
    copies = (f'<p class="label">{T("Same content")}: ' + ", ".join(link(item) for item in spot["copies"]) + "</p>"
              if spot["copies"] else "")
    return (f'<li class="hotspot" data-rank="{spot["rank"]}"><p><span class="hot-rank">{spot["rank"]}</span>{link(spot["path"])}</p>'
            '<p class="hot-facts">' + "".join(f'<span class="chip">{fact}</span>' for fact in facts) + "</p>"
            + (f'<p class="label">{T("Most complex functions")}: {functions}</p>' if functions else "") + copies
            + f'<details class="task"><summary>{T("Fix task")}</summary><pre>{escape(spot["task"])}</pre>'
            f'<button type="button" data-copy-task data-done="{T("Copied")}">{T("Copy fix task")}</button></details></li>')


def body(hotspots, T: Translate, link: PathLink) -> str:
    """The ranked list; empty when there are no hotspots."""
    if not hotspots:
        return ""
    return '<ol class="hotspots">' + "".join(_card(spot, T, link) for spot in hotspots) + "</ol>"

"""Check the file level answers an agent writes in map.json "links" and turn them into gap states.

An answer is one of three shapes: a link (from -> to, with evidence), a route (METHOD path,
with evidence) or a close (an outcome and a note). Every error names the field, like
links[2].to[1], and is raised through the same IntegrityError as the rest of map.json.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from .atlas import _bad, _closest, _evidence, _list, _text

OUTCOMES = ("runtime_only", "external", "not_code", "not_route", "unknown")
KINDS = ("IMPORTS", "REFERENCES", "READS", "HTTP", "CALLS")
NOTE_CHARS = 500
_ANSWER_KEYS = ("index", "type", "gap", "from", "to", "kind", "route", "outcome", "note", "evidence")


def _note(raw: dict, where: str, required: bool) -> Optional[str]:
    note = _text(raw.get("note"), f"{where}.note", required=required)
    if len(note) > NOTE_CHARS:
        _bad(f"{where}.note", f"is {len(note)} characters; keep it to {NOTE_CHARS}")
    return note or None


def _file(value, where: str, parsed: set) -> str:
    path = _text(value, where)
    if path not in parsed:
        _bad(where, f"{path} is not a parsed file of this scan", _closest(path, parsed))
    return path


def _default_kind(gap: Optional[dict]) -> str:
    if gap is None:
        return "IMPORTS"
    if gap.get("kind") == "http":
        return "HTTP"
    return gap.get("edge_kind") or "IMPORTS"


def _read_one(index: int, raw: dict, inventory_files: dict, parsed: set, gap: Optional[dict], known: bool) -> dict:
    where = f"links[{index}]"
    answer = dict.fromkeys(_ANSWER_KEYS)
    answer["index"] = index
    is_route, is_close = "route" in raw, "outcome" in raw
    answer["type"] = "route" if is_route else "close" if is_close else "link"
    if raw.get("gap") is None and (is_route or is_close):
        _bad(f"{where}.gap", "is required for a route answer or a close" if is_route else "is required for a close")
    answer["gap"] = _text(raw["gap"], f"{where}.gap") if raw.get("gap") is not None else None
    if is_route:
        if known and gap.get("kind") != "route_line":
            _bad(f"{where}.route", "only answers a route_line gap")
        route = raw["route"]
        if not isinstance(route, dict):
            _bad(f"{where}.route", "must be an object with method and path")
        answer["route"] = {"method": _text(route.get("method"), f"{where}.route.method").upper(),
                           "path": _text(route.get("path"), f"{where}.route.path")}
    elif is_close:
        outcome = raw["outcome"]
        if outcome not in OUTCOMES:
            _bad(f"{where}.outcome", f"{outcome!r} is not one of {', '.join(OUTCOMES)}", _closest(str(outcome), OUTCOMES))
        if outcome == "not_route" and known and gap.get("kind") != "route_line":
            _bad(f"{where}.outcome", "not_route only closes a route_line gap")
        answer["outcome"] = outcome
    else:
        answer["from"] = _file(raw.get("from"), f"{where}.from", parsed)
        targets = raw.get("to")
        if not isinstance(targets, list) or not targets:
            _bad(f"{where}.to", "must be a non-empty list of file paths")
        answer["to"] = [_file(item, f"{where}.to[{number}]", parsed) for number, item in enumerate(targets)]
        kind = raw.get("kind") if raw.get("kind") is not None else _default_kind(gap)
        if kind not in KINDS:
            _bad(f"{where}.kind", f"{kind!r} is not one of {', '.join(KINDS)}", _closest(str(kind), KINDS))
        answer["kind"] = kind
    answer["note"] = _note(raw, where, required=is_close)
    if not is_close:
        if raw.get("evidence") is None:
            _bad(f"{where}.evidence", "is required; cite the lines that show where the target is chosen")
        answer["evidence"] = _evidence(raw["evidence"], f"{where}.evidence", inventory_files)
    elif raw.get("evidence") is not None:
        answer["evidence"] = _evidence(raw["evidence"], f"{where}.evidence", inventory_files)
    return answer


def read_links(document: Optional[dict], inventory_files: dict, parsed: set,
               gaps: Optional[dict]) -> Tuple[List[dict], List[str]]:
    """(normalized answers, warnings). Raises IntegrityError on a malformed answer."""
    by_id = {gap["id"]: gap for gap in (gaps or {}).get("gaps", ())}
    answers, warnings, seen = [], [], {}
    for index, raw in enumerate(_list((document or {}).get("links"), "links")):
        if not isinstance(raw, dict):
            _bad(f"links[{index}]", "must be an object")
        gap_id = raw.get("gap")
        gap = by_id.get(gap_id) if isinstance(gap_id, str) else None
        answer = _read_one(index, raw, inventory_files, parsed, gap, known=gap is not None)
        if answer["gap"] is not None:
            if answer["gap"] in seen:
                _bad(f"links[{index}].gap", f"{answer['gap']} is already answered by links[{seen[answer['gap']]}]")
            seen[answer["gap"]] = index
            if gaps is not None and gap is None:
                warnings.append(f"links[{index}] answers gap {answer['gap']} that this scan did not report")
        answers.append(answer)
    return answers, warnings


def gap_states(gaps: Optional[dict], answers: List[dict]) -> Optional[dict]:
    """Open, answered or closed for every listed gap, or None when there is no gaps.json."""
    if gaps is None:
        return None
    by_gap = {answer["gap"]: answer for answer in answers if answer["gap"] is not None}
    ids = {gap["id"] for gap in gaps["gaps"]}
    items = []
    for gap in gaps["gaps"]:
        answer = by_gap.get(gap["id"])
        state = "open" if answer is None else "closed" if answer["type"] == "close" else "answered"
        items.append({"id": gap["id"], "state": state, "answer": answer})
    count = lambda state: sum(1 for item in items if item["state"] == state)
    return {"total": gaps["total"], "listed": gaps["listed"], "truncated": gaps["truncated"],
            "open": count("open"), "answered": count("answered"), "closed": count("closed"),
            "unknown_answers": sum(1 for gap in by_gap if gap not in ids),
            "extra_links": sum(1 for answer in answers if answer["type"] == "link" and answer["gap"] is None),
            "items": items}

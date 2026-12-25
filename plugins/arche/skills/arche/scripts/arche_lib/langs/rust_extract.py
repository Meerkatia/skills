"""Rust modules, `use` trees, paths and items, read from masked source text.

Names are resolved per module, so every record carries `scope`: the inline `mod name { ... }`
blocks around it, outermost first. Items written out inside a macro call at module level
(`pin_project! { pub struct A { .. } }`, `cfg_if! { .. mod unix; .. }`) belong to that module; under a
`cfg_*!` macro or `#[cfg(...)]` they are `conditional`. Nothing here expands macros: a name that only
the macro's own rules write is not seen.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from typing import Dict, List, NamedTuple, Tuple

from ..lexer import RUST, line_of, mask
from .pathutil import source_line

Scope = Tuple[str, ...]
_BRACKET = re.compile(r"[{}()\[\]]")
_MOD_OPEN = re.compile(r"\bmod\s+(?:r#)?(\w+)\s*\{")
_CALLED_MACRO = re.compile(r"\b(\w+)\s*!\s*[{(]")
_VISIBILITY = r"(pub\b(?:\s*\([^()]*\))?\s*)?"
_MOD_FILE = re.compile(_VISIBILITY + r"\bmod\s+(?:r#)?(\w+)\s*;")
_USE = re.compile(_VISIBILITY + r"\buse\s+([^;]+);")
_EXTERN = re.compile(_VISIBILITY + r"\bextern\s+crate\s+(?:r#)?(\w+)(?:\s+as\s+(\w+))?\s*;")
_INCLUDE = re.compile(r"\binclude\s*!\s*[({\[]\s*(\")")
_ITEM = re.compile(_VISIBILITY + r"(?:\b(?:default|const|async|unsafe|safe|extern\s*(?:\"\s*\")?)\s+)*"
                   r"\b(fn|struct|enum|union|trait|type|const|static|mod)\s+(?:mut\s+)?(?:r#)?([A-Za-z_]\w*)")
_CALL = re.compile(r"(?<![\w:$.#'])(?:r#)?([A-Za-z_]\w*)\s*!\s*[({\[]")
_DERIVE = re.compile(r"\bproc_macro_derive\s*\(\s*(\w+)")
_MACRO = re.compile(r"\bmacro_rules\s*!\s*(?:r#)?(\w+)")
_PATH = re.compile(r"(?<![\w:$.#'])(?:r#)?([A-Za-z_]\w*)((?:\s*::\s*(?:r#)?[A-Za-z_]\w*)+)")
_WORD = re.compile(r"(?:r#)?([A-Za-z_]\w*)|::|[{},*]")
_PATH_ATTR = re.compile(r"\bpath\s*=\s*(\")")
_KINDS = {"fn": "function"}


class Regions(NamedTuple):
    starts: List[int]
    states: List[Tuple[Scope, bool, bool]]   # (module scope, directly in that module, under a cfg macro)

    def at(self, offset: int) -> Tuple[Scope, bool, bool]:
        return self.states[bisect_right(self.starts, offset) - 1]


def _regions(text: str) -> Regions:
    modules = {match.end() - 1: match.group(1) for match in _MOD_OPEN.finditer(text)}
    macros = {match.end() - 1: match.group(1).startswith("cfg_") for match in _CALLED_MACRO.finditer(text)}
    state = ((), True, False)
    starts, states, stack = [0], [state], []
    for match in _BRACKET.finditer(text):
        char, at = match.group(), match.start()
        if char in "({[":
            stack.append(state)
            scope, direct, cfg = state
            if at in modules and direct:
                state = (scope + (modules[at],), True, cfg)
            elif at in macros and direct:
                state = (scope, True, cfg or macros[at])
            elif char == "{" and cfg and direct and _cfg_branch(text, at):
                state = (scope, True, True)
            else:
                state = (scope, False, cfg)
        elif stack:
            state = stack.pop()
        if state != states[-1]:
            starts.append(at + 1)
            states.append(state)
    return Regions(starts, states)


def _cfg_branch(text: str, at: int) -> bool:
    """True for the brace of `if #[cfg(...)] {` and `else {` inside cfg_if!."""
    before = text[max(0, at - 6):at].rstrip()
    return before.endswith("]") or before.endswith("else")


def _attributes(text: str) -> Dict[int, Tuple[int, int]]:
    """Offset of the code after an attribute -> (start, end) of the attributes in front of it."""
    found: Dict[int, Tuple[int, int]] = {}
    for match in re.finditer(r"#\s*\[", text):
        depth, end = 0, None
        for bracket in _BRACKET.finditer(text, match.end() - 1):
            depth += 1 if bracket.group() in "({[" else -1
            if depth == 0:
                end = bracket.end()
                break
        if end is None:
            continue
        after = end
        while after < len(text) and text[after].isspace():
            after += 1
        first = found.pop(match.start(), (match.start(), 0))[0]
        found[after] = (first, end)
    return found


def _use_tree(text: str, start: int, stop: int) -> List[Tuple[Tuple[str, ...], str, int]]:
    """Leaves of a use tree: (path, bound name, offset). A glob's path ends in `*`."""
    leaves: List[Tuple[Tuple[str, ...], str, int]] = []
    stack: List[Tuple[str, ...]] = []
    prefix: Tuple[str, ...] = ()
    path: Tuple[str, ...] = ()
    alias, renaming, offset = "", False, start

    def close() -> None:
        nonlocal path, alias, renaming
        if len(path) > len(prefix):
            whole = path[:-1] if path[-1] == "self" and len(path) > 1 else path
            leaves.append((whole, alias or (whole[-1] if whole else ""), offset))
        path, alias, renaming = prefix, "", False

    for match in _WORD.finditer(text, start, stop):
        token = match.group()
        if token == "{":
            stack.append(prefix)
            prefix = path
        elif token in "},":
            close()
            if token == "}" and stack:
                prefix = stack.pop()
                path = prefix
        elif token == "::":
            if not path and not stack:
                path = ("",)  # a leading `::` names a crate, never a local module
        elif token == "as":
            renaming = True
        elif renaming:
            alias = match.group(1)
        else:
            if len(path) == len(prefix) or not path:
                offset = match.start()
            path += (match.group(1) or "*",)
    close()
    return leaves


def parse(text: str) -> dict:
    """What the resolver needs from one file: modules, uses, paths, items and exported macros."""
    masked = mask(text, RUST)
    code = masked.text
    regions = _regions(code)
    attributes = _attributes(code)

    def attrs(offset: int) -> str:
        span = attributes.get(offset)
        return code[span[0]:span[1]] if span else ""

    def conditional(offset: int, cfg: bool) -> bool:
        return cfg or bool(re.search(r"\bcfg\s*\(", attrs(offset)))

    modules, uses, symbols, macros, shared = [], [], [], {}, set()
    items = {scope: set() for scope, _, _ in regions.states}
    for match in _MOD_FILE.finditer(code):
        scope, direct, cfg = regions.at(match.start())
        if not direct:
            continue
        span = attributes.get(match.start())
        paths = []
        if span:
            for named in _PATH_ATTR.finditer(code, span[0], span[1]):
                paths.append((masked.strings.get(named.start(1), ""), "cfg_attr" in code[span[0]:named.start()]))
        modules.append({"name": match.group(2), "scope": scope, "line": line_of(masked, match.start(2)),
                        "paths": paths, "conditional": conditional(match.start(), cfg),
                        "macro_use": "macro_use" in attrs(match.start())})
        items[scope].add(match.group(2))
    covered = []
    for match in _USE.finditer(code):
        covered.append((match.start(), match.end()))
        if "$" in match.group(2):
            continue  # a macro's body: the names are its arguments
        scope, direct, cfg = regions.at(match.start())
        leaves = _use_tree(code, match.start(2), match.end(2))
        uses.append({"scope": scope, "direct": direct, "public": bool(match.group(1)), "leaves": leaves,
                     "conditional": conditional(match.start(), cfg)})
    for match in _EXTERN.finditer(code):
        scope, direct, cfg = regions.at(match.start())
        if match.group(2) != "self":
            uses.append({"scope": scope, "direct": direct, "public": bool(match.group(1)), "extern": True,
                         "leaves": [(("", match.group(2)), match.group(3) or match.group(2), match.start(2))],
                         "conditional": conditional(match.start(), cfg)})
    for match in _ITEM.finditer(code):
        scope, direct, _ = regions.at(match.start())
        name, kind = match.group(3), match.group(2)
        if not direct or name == "_" or (kind == "const" and name == "fn"):
            continue
        items[scope].add(name)
        if not scope and kind != "mod":
            symbols.append({"name": name, "kind": _KINDS.get(kind, kind), "line": line_of(masked, match.start(3)),
                            "exported": bool(match.group(1))})
    for match in _DERIVE.finditer(code):
        items[()].add(match.group(1))
        symbols.append({"name": match.group(1), "kind": "macro", "line": line_of(masked, match.start(1)), "exported": True})
    for match in _MACRO.finditer(code):
        exported = "macro_export" in attrs(match.start())
        macros[match.group(1)] = exported
        if regions.at(match.start())[:2] == ((), True):
            shared.add(match.group(1))  # one inside a function or an inline module stays there
        if not regions.at(match.start())[0]:
            symbols.append({"name": match.group(1), "kind": "macro", "line": line_of(masked, match.start(1)), "exported": exported})
    symbols.sort(key=lambda item: (item["line"], item["name"]))

    paths, seen = [], set()
    starts = [start for start, _ in covered]
    for match in _PATH.finditer(code):
        index = bisect_right(starts, match.start()) - 1
        if index >= 0 and match.start() < covered[index][1]:
            continue
        segments = (match.group(1),) + tuple(re.findall(r"[A-Za-z_]\w*", match.group(2).replace("r#", "")))
        # `a::b::Type::method` names Type; what follows it is found through the type.
        cut = next((at + 1 for at, segment in enumerate(segments) if segment[:1].isupper()), len(segments))
        segments = segments[:cut]
        scope = regions.at(match.start())[0]
        if len(segments) > 1 and (scope, segments) not in seen:
            seen.add((scope, segments))
            paths.append({"scope": scope, "segments": segments, "offset": match.start()})
    includes = [(masked.strings.get(match.start(1), ""), line_of(masked, match.start())) for match in _INCLUDE.finditer(code)]
    calls = {}
    for match in _CALL.finditer(code):
        if match.group(1) not in macros:
            calls.setdefault(match.group(1), (regions.at(match.start())[0], match.start()))
    return {"masked": masked, "modules": modules, "uses": uses, "items": items, "macros": macros,
            "shared_macros": shared, "symbols": symbols, "paths": paths, "calls": calls, "includes": includes}


def extract(path: str, text: str) -> dict:
    found = parse(text)
    masked, lines = found["masked"], text.split("\n")
    imports: List[dict] = []

    def record(line: int, spec: str, names: List[str], conditional: bool, **rest) -> None:
        imports.append({"spec": spec, "line": line, "quote": source_line(lines, line), "names": names,
                        **({"conditional": True} if conditional else {}), **rest})

    for module in found["modules"]:
        record(module["line"], "mod " + module["name"], [module["name"]], module["conditional"],
               form="mod", scope=module["scope"], paths=module["paths"])
    for use in found["uses"]:
        grouped: Dict[Tuple[int, Scope], List[Scope]] = {}
        for segments, _, offset in use["leaves"]:
            grouped.setdefault((line_of(masked, offset), segments[:-1]), []).append(segments)
        for (line, base), leaves in grouped.items():
            last = [segments[-1] for segments in leaves]
            spec = "::".join(base + (last[0] if len(last) == 1 else "{" + ", ".join(last) + "}",))
            record(line, spec, last, use["conditional"], form="use", scope=use["scope"], leaves=leaves,
                   **({"reexport": True} if use["public"] else {}))
    for item in found["paths"]:
        record(line_of(masked, item["offset"]), "::".join(item["segments"]), [item["segments"][-1]], False,
               form="path", scope=item["scope"], leaves=[item["segments"]])
    for name, (scope, offset) in found["calls"].items():
        record(line_of(masked, offset), name + "!", [name], False, form="macro", scope=scope)
    for name, line in found["includes"]:
        if name:
            record(line, name, [], False, form="include", scope=())
    imports.sort(key=lambda item: item["line"])
    return {"imports": imports, "symbols": found["symbols"], **({} if masked.balanced else {"degraded": True})}

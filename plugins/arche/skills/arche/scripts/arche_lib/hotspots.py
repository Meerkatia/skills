"""Hotspots: code files where complexity, coupling and frequent change meet.

Review candidates, not defects. Complexity is counted from source without running it:
for Python, branch points from the syntax tree (if, elif, for, while, except, boolean
operators, conditional expressions, comprehension conditions and match cases); for
TypeScript, JavaScript, Dart, Go, Java and Kotlin, the words if, for, while, case, catch
and when and the operators && and || in code (comments and strings are masked out); for
Rust, if, for, while, && and || and each match arm but `_`, outside `#[cfg(test)]` modules.
Coupling is the number of files that import a file plus the number it imports. Change
frequency is the number of recent commits that touched the file, when Git history is
readable. A file's score multiplies its complexity rank by the mean of its other ranks,
so a simple file never leads the list however often it changes.
"""
import ast
import re
from collections import defaultdict

from .langs.go import _RULES as GO
from .langs.jvm import _JAVA, _KOTLIN
from .lexer import DART, JS, RUST, line_of, mask

HOTSPOT_LIMIT = 10
MIN_BRANCHES = 10
FUNCTION_LIMIT = 3
IMPORTER_LIMIT = 8
CHURN_COMMITS = 500

_RULES = {"typescript": JS, "javascript": JS, "dart": DART, "go": GO, "java": _JAVA, "kotlin": _KOTLIN}
LANGS = frozenset(_RULES) | {"python", "rust"}
# Tests, fixtures and generated code: a generated file (`client.gen.ts`, `api_pb2.py`, `model.g.dart`) is
# complex by construction and is changed by running its generator, not by a fix task.
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|specs?|e2e|fixtures|examples|samples|generated|__generated__|testdata|vendor|third_party|node_modules)(/|$)"
                        r"|(^|/)test_[^/]*\.py$|_test\.(py|go|dart)$|(^|[/_])tests?\.rs$|\.(test|spec|d)\.[^/.]+$|(^|/)conftest\.py$"
                        r"|\.(gen|generated|g|freezed|pb|min)\.[^/.]+$|_pb2(_grpc)?\.pyi?$|_generated\.[^/.]+$")
_BRANCH = re.compile(r"\b(?:if|for|while|case|catch|when)\b|&&|\|\|")
_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "when", "return", "synchronized", "using", "with",
                       "function", "func", "fun", "else", "do", "try", "finally", "new", "await", "typeof", "sizeof", "foreach", "lock"})
# name(args) [: type | throws X | async] {   and   name = (args) => {
# What may stand between `)` and `{` (a return type, `throws X`) is short. Without the limit, a long
# run of calls with no `{`, `;` or `=` (a data table) is read again from every call in it.
_HEADER = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:<[^<>(){};]*>\s*)?\([^(){};]*\)[^{};=]{0,240}\{"
                     r"|([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^(){};]*\)|[A-Za-z_$][\w$]*)\s*(?::[^{};=]*)?=>\s*\{")


def _python(text):
    """(branch points, [(name, line, branches)]) or None when the file does not parse."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    functions = []
    total = 0

    def count(node):
        kind = node.__class__
        if kind in (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler):
            return 1
        if kind is ast.BoolOp:
            return len(node.values) - 1
        if kind is ast.comprehension:
            return len(node.ifs)
        if kind.__name__ == "match_case":
            return 1
        return 0

    def walk(node, prefix, owner):
        """Adds every branch point to the innermost function holding it (`owner`)."""
        nonlocal total
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                entry = [prefix + child.name, child.lineno, 0]
                functions.append(entry)
                walk(child, prefix + child.name + ".", entry)
                continue
            if isinstance(child, ast.ClassDef):
                walk(child, prefix + child.name + ".", owner)
                continue
            points = count(child)
            total += points
            if owner is not None:
                owner[2] += points
            walk(child, prefix, owner)

    try:
        walk(tree, "", None)
    except RecursionError:
        return None
    return total, [tuple(entry) for entry in functions]


def _braced(text, lang):
    """(branch points, [(name, line, branches)]) for a brace language, from masked source."""
    item = mask(text, _RULES[lang])
    masked = item.text
    closing, open_ = {}, []
    for index, char in enumerate(masked):
        if char == "{":
            open_.append(index)
        elif char == "}" and open_:
            closing[open_.pop()] = index
    regions = []
    position = 0
    while (match := _HEADER.search(masked, position)) is not None:
        name = match.group(1) or match.group(2)
        if name in _KEYWORDS:
            # `func (s *S) Run(...) {` and `if (a) {`: look again just past the word.
            position = match.start() + len(name)
            continue
        position = match.end()
        start = match.end() - 1
        regions.append((start, closing.get(start, len(masked)), name, line_of(item, match.start())))
    regions.sort(key=lambda region: (region[0], -region[1]))
    counts = [0] * len(regions)
    total = 0
    order = 0
    stack = []
    for match in _BRANCH.finditer(masked):
        position = match.start()
        total += 1
        while order < len(regions) and regions[order][0] <= position:
            while stack and regions[stack[-1]][1] < regions[order][0]:
                stack.pop()
            stack.append(order)
            order += 1
        while stack and regions[stack[-1]][1] < position:
            stack.pop()
        if stack:
            counts[stack[-1]] += 1
    return total, [(name, line, counts[index]) for index, (_, _, name, line) in enumerate(regions)]


# `for` also joins a trait to a type (`impl A for B {`) and opens a lifetime (`for<'a>`); `||` also
# opens a closure and `&&` a double reference.
_RUST_BRANCH = re.compile(r"\b(?:if|while)\b|\bfor\b(?=[^{};<]{1,200}?\bin\b)|[^_\s]\s*=>|&&(?=\s)"
                          r"|(?<=[\w)\]?}\"'])(?<!\bmove)(?<!\breturn)\s+\|\|(?=\s)")
_RUST_FN = re.compile(r"\bfn\s+(?:r#)?([A-Za-z_]\w*)")
_RUST_TESTS = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\s*\([^()]*\))?\s+)?mod\s+\w+\s*\{")


def _rust(text):
    """(branch points, [(name, line, branches)]) for Rust, without its `#[cfg(test)]` modules."""
    item = mask(text, RUST)
    masked = item.text
    closing, open_ = {}, []
    for match in re.finditer(r"[{}]", masked):
        if match.group() == "{":
            open_.append(match.start())
        elif open_:
            closing[open_.pop()] = match.start()
    tests = [(match.end() - 1, closing.get(match.end() - 1, len(masked))) for match in _RUST_TESTS.finditer(masked)]
    regions = []
    for match in _RUST_FN.finditer(masked):
        depth = 0
        for char in re.finditer(r"[()\[\]{;]", masked[match.end():match.end() + 4000]):
            if char.group() in "([":
                depth += 1
            elif char.group() in ")]":
                depth -= 1
            elif depth == 0:
                if char.group() == "{":
                    start = match.end() + char.start()
                    regions.append((start, closing.get(start, len(masked)), match.group(1), line_of(item, match.start())))
                break
    counts = [0] * len(regions)
    total = order = skip = 0
    stack = []
    for match in _RUST_BRANCH.finditer(masked):
        position = match.start()
        while skip < len(tests) and tests[skip][1] < position:
            skip += 1
        if skip < len(tests) and tests[skip][0] < position:
            continue
        total += 1
        while order < len(regions) and regions[order][0] <= position:
            stack.append(order)
            order += 1
        while stack and regions[stack[-1]][1] < position:
            stack.pop()
        if stack:
            counts[stack[-1]] += 1
    return total, [(name, line, counts[index]) for index, (start, _, name, line) in enumerate(regions)
                   if not any(begin < start < end for begin, end in tests)]


def complexity(text, lang):
    """(branch points, [(name, line, branches)]) or None for a language this does not count."""
    if lang == "python":
        return _python(text)
    if lang == "rust":
        return _rust(text)
    if lang in _RULES:
        return _braced(text, lang)
    return None


def _ranks(values):
    """Each key's place among `values` from 0 (lowest) to 1 (highest); ties share the mean place."""
    ordered = sorted(values.items(), key=lambda item: item[1])
    n = len(ordered)
    ranks = {}
    index = 0
    while index < n:
        end = index
        while end + 1 < n and ordered[end + 1][1] == ordered[index][1]:
            end += 1
        place = ((index + end) / 2) / (n - 1) if n > 1 else 1.0
        for key, _ in ordered[index:end + 1]:
            ranks[key] = place
        index = end + 1
    return ranks


def _strict(edge):
    return (edge.get("kind", "IMPORTS") == "IMPORTS" and edge.get("status") == "verified" and edge.get("to")
            and not any(edge.get(flag) for flag in ("type_only", "conditional", "dynamic", "same_crate")))


def _cycle_through(start, successors):
    """The shortest import loop from `start` back to it, as paths, or None."""
    previous = {start: None}
    queue = [start]
    for node in queue:
        for target in sorted(successors.get(node, ())):
            if target == start:
                loop = [start]
                while node is not None and node != start:
                    loop.insert(1, node)
                    node = previous[node]
                return loop + [start]
            if target not in previous:
                previous[target] = node
                queue.append(target)
    return None


def build_hotspots(graph, read_path, churn=None, churn_window=None):
    """Up to HOTSPOT_LIMIT hotspot entries, highest score first.

    `churn` maps a path to the number of recent commits that touched it (None when Git
    history was not readable); `churn_window` is how many commits were read."""
    files = {node["id"][5:]: node for node in graph["nodes"] if node["type"] == "file"}
    importers, imports, successors = defaultdict(set), defaultdict(set), defaultdict(set)
    for edge in graph["edges"]:
        if edge.get("kind", "IMPORTS") != "IMPORTS" or not edge.get("to"):
            continue
        source, target = edge["from"][5:], edge["to"][5:]
        if source == target:
            continue
        importers[target].add(source)
        imports[source].add(target)
        if _strict(edge):
            successors[source].add(target)
    measured = {}
    by_content = defaultdict(list)
    for path, node in sorted(files.items()):
        if node.get("lang") not in LANGS or _TEST_PATH.search(path.lower()):
            continue
        by_content[node.get("sha256") or path].append(path)
    for paths in by_content.values():
        # Of identical copies, the one changed most often (then the shortest path) is taken as
        # the original; the others are named in its entry.
        paths = sorted(paths, key=lambda item: (-(churn or {}).get(item, 0), len(item), item))
        path = paths[0]
        text = read_path(path)
        if text is None:
            continue
        counted = complexity(text, files[path]["lang"])
        if counted is None or counted[0] < MIN_BRANCHES:
            continue
        measured[path] = (counted, sorted(paths[1:]))
    if not measured:
        return []
    branch_rank = _ranks({path: counted[0] for path, (counted, _) in measured.items()})
    coupling_rank = _ranks({path: len(importers[path]) + len(imports[path]) for path in measured})
    churn_rank = _ranks({path: churn.get(path, 0) for path in measured}) if churn is not None else None
    scored = []
    for path in measured:
        others = [coupling_rank[path]] + ([churn_rank[path]] if churn_rank is not None else [])
        scored.append((branch_rank[path] * sum(others) / len(others), measured[path][0][0], path))
    scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
    hotspots = []
    for rank, (score, _, path) in enumerate(scored[:HOTSPOT_LIMIT], 1):
        (branches, functions), copies = measured[path]
        top = sorted(functions, key=lambda item: (-item[2], item[1]))[:FUNCTION_LIMIT]
        node = files[path]
        hotspots.append({
            "rank": rank,
            "path": path,
            "lang": node["lang"],
            "lines": node.get("lines", 0),
            "branches": branches,
            "functions": [{"name": name, "line": line, "branches": count} for name, line, count in top if count],
            "fan_in": len(importers[path]),
            "fan_out": len(imports[path]),
            "importers": sorted(importers[path])[:IMPORTER_LIMIT],
            "churn": churn.get(path, 0) if churn is not None else None,
            "churn_window": churn_window if churn is not None else None,
            "cycle": _cycle_through(path, successors),
            "copies": copies,
            "score": round(score, 3),
        })
    return hotspots


def fix_task(spot, t, commit=None):
    """Plain Markdown an agent can act on: what to change, why, what must keep working, how to check."""
    path = spot["path"]
    at = f" @ {commit[:7]}" if commit else ""
    lines = [t("Reduce the complexity of `{path}` without changing what it does.").format(path=path), "",
             t("Why this file (arche static scan{at}):").format(at=at)]
    lines.append("- " + t("{n} branch points in {lines} lines").format(n=spot["branches"], lines=spot["lines"]))
    if spot["functions"]:
        named = ", ".join(t("`{name}` (line {line}, {n})").format(name=item["name"], line=item["line"], n=item["branches"])
                          for item in spot["functions"])
        lines.append("- " + t("most complex functions: {list}").format(list=named))
    lines.append("- " + t("{n} files import it and it imports {m}").format(n=spot["fan_in"], m=spot["fan_out"]))
    if spot["churn"] is not None:
        lines.append("- " + t("changed in {n} of the last {m} commits").format(n=spot["churn"], m=spot["churn_window"]))
    if spot["cycle"]:
        lines.append("- " + t("in an import cycle: {loop}").format(loop=" → ".join(f"`{item}`" for item in spot["cycle"])))
    lines += ["", t("Steps:")]
    lines.append("1. " + t("Read the functions above and the tests that cover them."))
    lines.append("2. " + t("Split the most complex function into smaller named functions, or replace long condition chains with a table or early returns. Keep public names and signatures."))
    if spot["importers"]:
        shown = ", ".join(f"`{item}`" for item in spot["importers"])
        more = spot["fan_in"] - len(spot["importers"])
        lines.append("3. " + t("Keep every importer working: {list}").format(list=shown)
                     + (" " + t("and {n} more").format(n=more) if more > 0 else ""))
    else:
        lines.append("3. " + t("Keep its callers working."))
    if spot["cycle"]:
        lines.append("4. " + t("If it fits the change, break the import cycle by moving the shared part into its own module."))
    lines.append(f"{5 if spot['cycle'] else 4}. " + t("Run the tests, then scan again with arche and compare this file's branch points."))
    if spot["copies"]:
        lines += ["", t("These files have the same content: {list}. Apply the same change to them, or regenerate them from this file.").format(
            list=", ".join(f"`{item}`" for item in spot["copies"]))]
    return "\n".join(lines)

"""YAML files a Python file reads: literal paths, patterns, and the same-folder convention.

Teams often keep a DAG's configuration next to its code and load it with
`yaml.safe_load(open(DAG_DIR / "dag.yaml"))` or a helper such as `load_yaml_file`.
The YAML holds parameters, not paths, so the link lives in the Python file:

  - a string literal naming a .yaml/.yml file with a folder (`"conf/a.yml"`) is looked up
    next to the Python file, then from the repository root, then by a unique path suffix
    (`python:yaml_path`, inferred; a miss leaves nothing behind);
  - a literal pattern (`"configs/*.yaml"`) matches files under the Python file's folder
    (`python:yaml_glob`, inferred);
  - a file that loads YAML (a call whose name holds "yaml", or on the `yaml` module) but
    names no YAML file links to the YAML files in its own folder
    (`python:same_folder_yaml`, inferred, kept only when the folder has one);
  - a bare YAML file name (`CONF = "dag.yaml"`), or one attached to a folder chosen at
    run time (`dag_dir / "dag.yaml"`, `os.path.join(d, "dag.yaml")`, `d + "/dag.yaml"`,
    `f"{d}/dag.yaml"`), is the convention of a shared loader: it links to the file next to the Python file when
    there is one, else to every parsed file of that name (`python:yaml_name`, inferred).
    The second step needs evidence that the name is read as a path: it is attached to a
    folder, passed to `open`/`Path`/a YAML loader, or assigned to a name used that way
    (`d / CONF`). A name kept only in a tuple, a dict key, a comparison or another call
    (`_ACTION_FILES = ("action.yml",)`, `{"dbt_project.yml": ...}`) recognises files;
    it is marked `local_only` and links only to the file next to it;
  - any other f-string naming a YAML file is built at run time: it is recorded as dynamic
    and not followed.
"""
from __future__ import annotations

import ast
import posixpath
from typing import List, Optional, Sequence, Set

SUFFIXES = (".yaml", ".yml")
MAX_SPEC_CHARS = 200
MAX_QUOTE_CHARS = 200
_GLOB_CHARS = "*?["
_JOIN_NAMES = ("join", "joinpath")
_OPEN_NAMES = ("open", "Path", "PurePath", "PosixPath")


def _quote(lines: Sequence[str], line: int) -> str:
    return lines[line - 1].strip()[:MAX_QUOTE_CHARS] if 1 <= line <= len(lines) else ""


def _names_yaml_file(text: str) -> bool:
    """A single YAML path or pattern: a YAML suffix, a stem (or a pattern), no whitespace, no URL."""
    return (len(text) <= MAX_SPEC_CHARS and text.lower().endswith(SUFFIXES) and "://" not in text
            and not any(char.isspace() for char in text)
            and posixpath.splitext(posixpath.basename(text))[0] != "")


def _loads_yaml(node: ast.Call) -> bool:
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    if "yaml" in name.lower():
        return True
    return isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "yaml"


def _ref(path: str, spec: str, line: int, lines: Sequence[str], via: str, target: str, **extra) -> dict:
    return {"spec": spec, "line": line, "quote": _quote(lines, line), "via": via,
            "base": posixpath.dirname(path), "target": target, "markers": [], "inferred": True, **extra}


def _attached_names(tree: ast.AST) -> Set[int]:
    """Ids of string constants appended to a path built at run time: the right side of
    `/` or `+`, or the last argument of `os.path.join` / `Path.joinpath`."""
    found: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.Add)) and isinstance(node.right, ast.Constant):
            if not isinstance(node.left, ast.Constant):
                found.add(id(node.right))
        elif isinstance(node, ast.Call) and node.args and isinstance(node.args[-1], ast.Constant) and len(node.args) > 1:
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in _JOIN_NAMES and not all(isinstance(arg, ast.Constant) for arg in node.args):
                found.add(id(node.args[-1]))
    return found


def _call_name(node: ast.Call) -> str:
    func = node.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _path_positions(tree: ast.AST, attached: Set[int]) -> Set[int]:
    """Ids of string constants read as a path: attached to a folder (see `_attached_names`),
    passed first to `open`/`Path`/a YAML loader, or assigned to a name used in one of
    those places (`CONF = "x.yaml"` ... `d / CONF`)."""
    found = set(attached)
    names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            names.update(side.id for side in (node.left, node.right) if isinstance(side, ast.Name))
        elif (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and isinstance(node.right, ast.Name)
              and not isinstance(node.left, ast.Constant)):  # `d + CONF`, not the suffix `"/" + CONF`
            names.add(node.right.id)
        elif isinstance(node, ast.Call) and node.args:
            name = _call_name(node)
            if name in _JOIN_NAMES:
                names.update(arg.id for arg in node.args if isinstance(arg, ast.Name))
            elif name in _OPEN_NAMES or _loads_yaml(node):
                first = node.args[0]
                if isinstance(first, ast.Name):
                    names.add(first.id)
                elif isinstance(first, ast.Constant):
                    found.add(id(first))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Constant):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(target, ast.Name) and target.id in names for target in targets):
                found.add(id(node.value))
    return found


def _fstring_name(node: ast.JoinedStr) -> Optional[str]:
    """`f"{d}/dag.yaml"` -> "dag.yaml": the last path component when no field touches it."""
    last = node.values[-1] if node.values else None
    if not (isinstance(last, ast.Constant) and isinstance(last.value, str)) or "/" not in last.value:
        return None
    name = last.value.rsplit("/", 1)[1]
    return name if _names_yaml_file(name) and not any(char in name for char in _GLOB_CHARS) else None


def yaml_refs(path: str, text: str, tree: Optional[ast.AST] = None) -> List[dict]:
    """Path references (see `pathref`) to the YAML files this Python file reads."""
    lowered = text.lower()
    if "yaml" not in lowered and ".yml" not in lowered:
        return []
    if tree is None:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return []
    lines = text.splitlines()
    inside_fstrings: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            inside_fstrings.update(id(value) for value in node.values)
    attached = _attached_names(tree)
    read_as_path = _path_positions(tree, attached)
    refs: List[dict] = []
    seen = set()
    load_line = 0
    named = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _loads_yaml(node):
            load_line = min(load_line or node.lineno, node.lineno)
        elif isinstance(node, ast.JoinedStr):
            literal = "".join(value.value for value in node.values
                              if isinstance(value, ast.Constant) and isinstance(value.value, str))
            if literal.lower().endswith(SUFFIXES):
                named = True
                name = _fstring_name(node)
                spec = name or "".join(value.value if isinstance(value, ast.Constant) else "{}" for value in node.values)
                key = (node.lineno, spec)
                if key in seen:
                    continue
                seen.add(key)
                if name:
                    refs.append(_ref(path, name, node.lineno, lines, "python:yaml_name", "name", rule="same_name"))
                else:
                    refs.append(_ref(path, spec, node.lineno, lines, "python:yaml_path", "file", dynamic=True))
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in inside_fstrings
              and _names_yaml_file(node.value)):
            named = True
            spec = node.value.replace("\\", "/").lstrip("/")
            key = (node.lineno, spec)
            if key in seen:
                continue
            seen.add(key)
            if any(char in spec for char in _GLOB_CHARS):
                refs.append(_ref(path, spec, node.lineno, lines, "python:yaml_glob", "glob", quiet=True))
            elif id(node) in attached or "/" not in spec:
                # A bare name such as `CONF = "tasks.yaml"` is joined to a folder later;
                # without a path use it only recognises files, so it stays in its folder.
                extra = {} if id(node) in read_as_path else {"local_only": True}
                refs.append(_ref(path, spec, node.lineno, lines, "python:yaml_name", "name", rule="same_name", **extra))
            else:
                refs.append(_ref(path, spec, node.lineno, lines, "python:yaml_path", "file",
                                 fallback=True, rule="python_yaml"))
    if load_line and not named:
        refs.append(_ref(path, "*.{yaml,yml}", load_line, lines, "python:same_folder_yaml", "glob",
                         quiet=True, rule="same_folder"))
    return sorted(refs, key=lambda ref: (ref["line"], ref["spec"]))

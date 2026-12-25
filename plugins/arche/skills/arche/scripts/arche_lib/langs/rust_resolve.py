"""Link Rust `mod`, `use` and path records to files through the module tree.

Every crate root (src/lib.rs, src/main.rs, src/bin/*, tests/*, build.rs, targets named in
Cargo.toml) is walked through its `mod name;` lines, as rustc does, so a file's module path is
known and `crate::`, `self::` and `super::` mean what they mean to the compiler. An edge is
`verified` when the module exists and the name is declared or bound in it, or is the module
itself; `inferred` when the module exists but the name was not found there (a glob re-export or a
macro can supply it). The files of one crate compile together, so loops between them are ordinary:
edges inside a crate carry `same_crate` and stay out of the import-cycle check.
"""
from __future__ import annotations

import posixpath
from typing import Dict, FrozenSet, List, NamedTuple, Optional, Tuple

from .pathutil import join_norm
from .rust_cargo import Package, read_packages
from .rust_extract import parse

BUILT_IN = frozenset({"std", "core", "alloc", "proc_macro", "test"})
Module = Tuple[str, Tuple[str, ...]]           # (crate root file, module path)
MAX_DEPTH = 8


class Context(NamedTuple):
    parsed: FrozenSet[str]
    all_paths: FrozenSet[str]
    files: Dict[str, dict]                      # path -> what rust_extract.parse found
    modules: Dict[Module, Tuple[str, Tuple[str, ...]]]   # module -> (file, inline scope in it)
    module_of: Dict[str, Module]                # file -> its module, in the first crate that has it
    folders: Dict[str, str]                     # file -> folder its child modules live in
    packages: Dict[str, Package]
    package_of: Dict[str, Optional[Package]]    # file -> package
    libraries: Dict[str, Package]               # package name -> package with a library in this repository
    macros: Dict[str, Dict[str, str]]           # crate root -> exported macro -> file
    local_macros: Dict[str, Dict[str, dict]]    # crate root -> macro_rules! name -> file -> module whose code can call it
    bindings: Dict[Tuple[str, Tuple[str, ...]], Dict[str, Tuple[str, ...]]]   # (file, scope) -> name `use` binds -> path
    globs: FrozenSet[Tuple[str, Tuple[str, ...]]]   # (file, scope) with a `use a::*`


def _child_folder(path: str, mod_rs: bool) -> str:
    folder, name = posixpath.split(path)
    return folder if mod_rs or name == "mod.rs" else posixpath.join(folder, name[:-3])


def _module_files(path: str, module: dict, folder: str) -> List[Tuple[str, bool]]:
    """Files `mod name;` can mean, in order: (path, whether its children sit beside it)."""
    inner = posixpath.join(folder, *module["scope"]) if module["scope"] else folder
    found = []
    always = False
    for value, conditional in module["paths"]:
        base = inner if module["scope"] else posixpath.dirname(path)
        target = join_norm(base, value) if value else None
        if target:
            found.append((target, True))
        always = always or not conditional
    if not always:
        found += [(posixpath.join(inner, module["name"] + ".rs"), False), (posixpath.join(inner, module["name"], "mod.rs"), True)]
    return found


def build_context(parsed_paths, all_paths, read_path) -> Context:
    parsed, everything = frozenset(parsed_paths), frozenset(all_paths)
    files = {path: parse(read_path(path) or "") for path in sorted(parsed)}
    packages = read_packages(everything, parsed, read_path)
    package_of = {}
    for path in parsed:
        folder = posixpath.dirname(path)
        while folder and folder not in packages:
            folder = posixpath.dirname(folder)
        package_of[path] = packages.get(folder)
    bindings, globs = {}, set()
    for path, found in files.items():
        for use in found["uses"]:
            for segments, name, _ in use["leaves"]:
                if segments[-1] == "*":
                    globs.add((path, use["scope"]))
                else:
                    bindings.setdefault((path, use["scope"]), {})[name] = segments
    context = Context(parsed, everything, files, {}, {}, {}, packages, package_of,
                      {package.name: package for package in packages.values() if package.lib}, {}, {}, bindings, frozenset(globs))
    declared = {root for package in packages.values() for root in package.roots}
    roots = [root for package in packages.values() for root in package.roots]
    # Without a manifest, or for a file no root reaches, the usual root names and then the file itself.
    roots += sorted((path for path in parsed if posixpath.basename(path) in ("lib.rs", "main.rs")), key=lambda p: (p.count("/"), p))
    for root in dict.fromkeys(roots):
        if root in declared or root not in context.module_of:
            _walk(root, context)
    for path in sorted(parsed, key=lambda p: (p.count("/"), posixpath.basename(p) != "mod.rs", p)):
        if path not in context.module_of:
            _walk(path, context, orphan=True)
    return context


def _walk(root: str, ctx: Context, orphan: bool = False) -> None:
    queue = [(root, (), not orphan or posixpath.basename(root) == "mod.rs", ())]
    seen = set()
    while queue:
        path, module, mod_rs, reach = queue.pop(0)
        if path in seen or path not in ctx.files:
            continue
        seen.add(path)
        ctx.modules.setdefault((root, module), (path, ()))
        ctx.module_of.setdefault(path, (root, module))
        folder = ctx.folders.setdefault(path, _child_folder(path, mod_rs))
        found = ctx.files[path]
        for scope in found["items"]:
            for depth in range(1, len(scope) + 1):
                ctx.modules.setdefault((root, module + scope[:depth]), (path, scope[:depth]))
        for name, exported in found["macros"].items():
            if name in found["shared_macros"]:
                ctx.local_macros.setdefault(root, {}).setdefault(name, {})[path] = reach
            if exported:
                ctx.macros.setdefault(root, {}).setdefault(name, path)
        for item in found["modules"]:
            for target, beside in _module_files(path, item, folder):
                if target in ctx.files:
                    child = module + item["scope"] + (item["name"],)
                    # `#[macro_use] mod m;` lets the macros of m out into the module that declares it.
                    outer = child if not item["macro_use"] else module + item["scope"] if item["scope"] else reach
                    queue.append((target, child, beside, outer))
                    if not item["paths"]:
                        break


def _library(ctx: Context, importer: str, name: str) -> Optional[str]:
    """Root file of the crate `name` means in this file, when the repository holds it."""
    package = ctx.package_of.get(importer)
    if package is None:
        return None
    if package.lib and package.lib[0] == name and ctx.module_of[importer][0] != package.lib[1]:
        return package.lib[1]
    dependency = package.dependencies.get(name)
    target = ctx.libraries.get(dependency["package"]) if dependency else None
    if target is None:  # the library may be named differently from its package
        target = next((ctx.libraries[item["package"]] for item in package.dependencies.values()
                       if item["package"] in ctx.libraries and ctx.libraries[item["package"]].lib[0] == name), None)
    return target.lib[1] if target else None


def _start(segments: Tuple[str, ...], importer: str, scope: Tuple[str, ...], ctx: Context, depth: int = 0):
    """(module, remaining segments), or a crate name as text when the path leaves the repository,
    or None when the first name means nothing this scan can see."""
    root, own = ctx.module_of[importer]
    here = own + scope
    first, rest = segments[0], segments[1:]
    if first == "":
        library = _library(ctx, importer, rest[0]) if rest else None
        return ((library, ()), rest[1:]) if library else (rest[0] if rest else None)
    if first == "crate":
        return (root, ()), rest
    if first in ("self", "super"):
        module = here
        while segments and segments[0] in ("self", "super"):
            if segments[0] == "super":
                if not module:
                    return None
                module = module[:-1]
            segments = segments[1:]
        return (root, module), segments
    if (root, here + (first,)) in ctx.modules:
        return (root, here), segments
    bound = ctx.bindings.get((importer, scope), {}).get(first)
    if bound and bound != segments and bound[0] != first and depth < MAX_DEPTH:
        return _start(bound + rest, importer, scope, ctx, depth + 1)
    if first in ctx.files[importer]["items"].get(scope, ()):
        return (root, here), segments
    library = _library(ctx, importer, first)
    if library:
        return (library, ()), rest
    package = ctx.package_of.get(importer)
    if package is not None and first in package.dependencies:
        return first
    if first in BUILT_IN:
        return "std" if first in ("core", "alloc") else first
    if (package is None or package.edition in ("", "2015")) and (root, (first,)) in ctx.modules:
        return (root, ()), segments
    return None


def _land(module: Module, rest: Tuple[str, ...], ctx: Context):
    """(file, status, rule) for what a path names, or None when a module on the way is missing."""
    root, path = module
    while rest and (root, path + (rest[0],)) in ctx.modules:
        path, rest = path + (rest[0],), rest[1:]
    if (root, path) not in ctx.modules:
        return None
    file, scope = ctx.modules[(root, path)]
    if not rest or rest == ("*",):
        return file, "verified", "rust_module"
    name = rest[0]
    if name in ctx.files[file]["items"].get(scope, ()) or name in ctx.bindings.get((file, scope), ()):
        return file, "verified", "rust_module_item"
    if not path and name in ctx.macros.get(root, {}):
        return ctx.macros[root][name], "verified", "rust_exported_macro"
    if len(rest) == 1 or name[:1].isupper() or (file, scope) in ctx.globs:
        return file, "inferred", "rust_module_unseen_item"
    return None


def resolve(imp: dict, importer: str, ctx: Context) -> List[dict]:
    if imp["form"] == "mod":
        return _resolve_mod(imp, importer, ctx)
    if imp["form"] == "include":
        target = join_norm(posixpath.dirname(importer), imp["spec"])
        if target in ctx.parsed:
            return [{"status": "verified", "to": target, "names": [], "rule": "rust_include", "same_crate": True}]
        return []  # a data file, or one the build writes
    if imp["form"] == "macro":
        return _resolve_macro(imp, importer, ctx)
    results: Dict[tuple, dict] = {}
    for segments in imp["leaves"]:
        found = _resolve_path(segments, imp, importer, ctx)
        if found is None:
            continue
        kept = results.setdefault((found["status"], found.get("to"), found.get("package"), found.get("rule")), found)
        if kept is not found and "to" in found:
            kept["names"] += found["names"]
    return list(results.values())


def _resolve_macro(imp: dict, importer: str, ctx: Context) -> List[dict]:
    """The file whose `macro_rules!` a bare `name!` call runs. A macro reaches the child modules of its
    file, and the modules above it that `#[macro_use]` opens, for code written after it. The link is
    inferred because that order is not checked. A name that `use`
    brings in already has its own record, and a macro of another crate is not looked for."""
    name = imp["names"][0]
    scope = imp["scope"]
    if any(name in ctx.bindings.get((importer, scope[:depth]), ()) for depth in range(len(scope) + 1)):
        return []
    root, module = ctx.module_of[importer]
    defined = ctx.local_macros.get(root, {}).get(name, {})
    files = [path for path, reach in defined.items() if module[:len(reach)] == reach]
    if len(files) != 1:
        return []
    target = files[0]
    return [] if target == importer else [{"status": "inferred", "to": target, "names": [name],
                                           "rule": "rust_macro_in_scope", "same_crate": True}]


def _resolve_path(segments: Tuple[str, ...], imp: dict, importer: str, ctx: Context) -> Optional[dict]:
    """The edge or the outside crate one path names. None for the file itself, and for a path in an
    expression that leads nowhere: it may start with a type, an enum or a name a macro binds."""
    quiet = imp["form"] == "path"
    started = _start(segments, importer, imp["scope"], ctx)
    if started is None:
        # Without a manifest, a first name that is no module here is taken for a crate. With one, it is
        # an enum, a type or a module inside a function, or a crate Cargo.toml does not declare.
        unknown = quiet or ctx.package_of.get(importer) is not None or segments[0] in ("self", "super")
        return None if unknown else {"status": "external", "package": segments[0]}
    if isinstance(started, str):
        return None if quiet and started in BUILT_IN else {"status": "external", "package": started}
    landed = _land(*started, ctx)
    if landed is None:
        return None if quiet else {"status": "unresolved", "spec": "::".join(segments), "reason": "module_not_found"}
    file, status, rule = landed
    if file == importer:
        return None
    same = started[0][0] == ctx.module_of[importer][0]
    return {"status": status, "to": file, "names": [] if segments[-1] == "*" else [segments[-1]], "rule": rule,
            **({"same_crate": True} if same else {})}


def _resolve_mod(imp: dict, importer: str, ctx: Context) -> List[dict]:
    module = {"name": imp["names"][0], "scope": imp["scope"], "paths": imp["paths"]}
    candidates = [path for path, _ in _module_files(importer, module, ctx.folders[importer])]
    found = [path for path in candidates if path in ctx.parsed]
    if not imp["paths"]:
        found = found[:1]
    if found:
        return [{"status": "verified", "to": path, "names": imp["names"], "rule": "rust_mod", "same_crate": True}
                for path in found if path != importer]
    skipped = any(path in ctx.all_paths for path in candidates)
    return [{"status": "unresolved", "spec": imp["spec"], "reason": "target_skipped" if skipped else "module_not_found"}]

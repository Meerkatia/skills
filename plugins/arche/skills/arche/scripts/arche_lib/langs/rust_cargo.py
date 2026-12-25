"""Packages, crate roots and dependency names, read from Cargo.toml files.

Python 3.9 has no TOML reader, and only a few keys matter here, so this reads tables and
`key = value` lines and leaves the rest.
"""
from __future__ import annotations

import posixpath
import re
from typing import Dict, FrozenSet, List, NamedTuple, Optional, Tuple

from .pathutil import join_norm

_TABLE = re.compile(r"^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$")
_KEY = re.compile(r"""^\s*(["']?[\w.-]+["']?(?:\s*\.\s*[\w-]+)*)\s*=\s*(.*)$""")
_STRING = re.compile(r"""^\s*(?:"([^"]*)"|'([^']*)')""")
_INLINE = re.compile(r"""([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|(true|false))""")
_TARGET_FOLDERS = {"bin": "src/bin", "test": "tests", "example": "examples", "bench": "benches"}


class Package(NamedTuple):
    folder: str
    name: str
    edition: str                     # "" when the manifest does not say (the 2015 edition)
    lib: Optional[Tuple[str, str]]   # (crate name, root file)
    roots: Tuple[str, ...]           # every crate root file, the library first
    dependencies: Dict[str, dict]    # name used in code -> {"package"}


def _tables(text: str) -> List[Tuple[str, Dict[str, str]]]:
    tables: List[Tuple[str, Dict[str, str]]] = [("", {})]
    for line in text.splitlines():
        header = _TABLE.match(line)
        if header:
            tables.append((re.sub(r"[\"'\s]", "", header.group(2)), {}))
            continue
        pair = _KEY.match(line)
        if pair:
            tables[-1][1].setdefault(re.sub(r"[\"'\s]", "", pair.group(1)), pair.group(2))
    return tables


def _text(value: Optional[str]) -> str:
    match = _STRING.match(value or "")
    return (match.group(1) or match.group(2) or "") if match else ""


def crate_name(name: str) -> str:
    return name.replace("-", "_")


def _dependencies(tables: List[Tuple[str, Dict[str, str]]], shared: Dict[str, dict]) -> Dict[str, dict]:
    found: Dict[str, dict] = {}

    def add(key: str, fields: Dict[str, str]) -> None:
        base = shared.get(crate_name(key), {}) if fields.get("workspace") == "true" else {}
        found[crate_name(key)] = {"package": fields.get("package") or base.get("package") or key}

    for table, keys in tables:
        parts = table.split(".")
        at = next((i for i, part in enumerate(parts) if part in ("dependencies", "dev-dependencies", "build-dependencies")), None)
        if at is None:
            continue
        if at + 1 < len(parts):  # [dependencies.name]
            add(".".join(parts[at + 1:]), {key: _text(value) or value.strip() for key, value in keys.items()})
            continue
        for key, value in keys.items():
            name, _, field = key.partition(".")
            if field:  # name.workspace = true
                add(name, {field: _text(value) or value.split("#")[0].strip()})
            else:
                add(name, {k: a or b or c for k, a, b, c in _INLINE.findall(value)} if value.lstrip().startswith("{") else {})
    return found


def read_packages(all_paths: FrozenSet[str], parsed: FrozenSet[str], read_path) -> Dict[str, Package]:
    """Packages by folder. `parsed` are the .rs files the scan read."""
    manifests = {}
    for path in sorted(all_paths):
        if posixpath.basename(path) == "Cargo.toml":
            manifests[posixpath.dirname(path)] = _tables(read_path(path) or "")
    workspaces = {}
    for folder, tables in manifests.items():
        by_name = {}
        for table, keys in tables:
            by_name.setdefault(table, {}).update(keys)
        if "workspace" in by_name or any(table.startswith("workspace.") for table in by_name):
            shared = [(table[len("workspace."):], keys) for table, keys in tables if table.startswith("workspace.dependencies")]
            workspaces[folder] = (_dependencies(shared, {}), _text(by_name.get("workspace.package", {}).get("edition"))
                                  or _text(by_name.get("workspace", {}).get("package.edition")))
    by_folder: Dict[str, List[str]] = {}
    for path in parsed:
        by_folder.setdefault(posixpath.dirname(path), []).append(path)

    packages: Dict[str, Package] = {}
    for folder, tables in manifests.items():
        fields = next((keys for table, keys in tables if table == "package"), None)
        name = _text((fields or {}).get("name"))
        if not name:
            continue
        owners = [root for root in workspaces if not root or folder == root or folder.startswith(root + "/")]
        shared, shared_edition = workspaces[max(owners, key=len)] if owners else ({}, "")
        # `edition.workspace = true` takes the workspace's edition.
        edition = _text(fields.get("edition")) or (shared_edition if "edition.workspace" in fields else "")
        library = next((keys for table, keys in tables if table == "lib"), {})

        def at(relative: str) -> Optional[str]:
            return join_norm(folder, relative)

        lib_file = at(_text(library.get("path")) or "src/lib.rs")
        lib = (crate_name(_text(library.get("name")) or name), lib_file) if lib_file in parsed else None
        roots = [lib_file] if lib else []
        declared = [at(_text(keys["path"])) for table, keys in tables if table in _TARGET_FOLDERS and "path" in keys]
        build = at(_text(fields.get("build")) or "build.rs")
        for root in [at("src/main.rs"), build, *declared]:
            if root in parsed:
                roots.append(root)
        for relative in _TARGET_FOLDERS.values():
            target = at(relative)
            roots += sorted(by_folder.get(target, []))
            prefix = target + "/"
            roots += sorted(path for path in parsed if path.startswith(prefix) and path.endswith("/main.rs") and path.count("/") == prefix.count("/") + 1)
        packages[folder] = Package(folder, name, edition, lib, tuple(dict.fromkeys(roots)), _dependencies(tables, shared))
    return packages

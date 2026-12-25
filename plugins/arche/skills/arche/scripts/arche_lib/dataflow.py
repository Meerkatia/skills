"""Data that code moves, put together across files: which step writes the topic another step reads,
which Airflow task runs which file. Language independent; the steps come from
`langs/python_dataflow` and `langs/yaml_streams`.

A table a step names joins the tables SQL files name (`graph._reads`), under the same matching rules.
A Kafka topic or a storage path has one full name, so it is matched only when it is written the same
way on both sides, and appears as `kafka:<topic>` or `path:<path>`."""
from __future__ import annotations

import ast
import re
from typing import Dict, Iterable, List, Tuple

from . import fileref
from .langs.python_dataflow import THIS_NAME, dataflow, module_values

PREFIX = {"topic": "kafka:", "topic_pattern": "kafka:", "path": "path:", "table": ""}
TOPIC = PREFIX["topic"]
STREAM_RULE = "same_name"
MAX_TOPIC_CHARS = 249  # Kafka's own limit
_PLAIN_PATTERN = re.compile(r"(?:[\w-]|\\\.|\.[*+]?|\|)+")


def data_name(item: dict) -> str:
    return PREFIX[item["kind"]] + item["name"]


def _file_id(path: str) -> str:
    return "file:" + path


def _steps(extracted: Dict[str, dict]) -> List[Tuple[str, dict]]:
    return [(path, step) for path in sorted(extracted) for step in extracted[path].get("data_steps", ())]


def with_imported_names(extracted: Dict[str, dict], imported: Dict[str, dict], modules: Dict[str, Iterable[str]], read_path) -> Dict[str, dict]:
    """`extracted` with the steps of each Python file read again when a topic or table name in it was not
    known and the file imports names from other scanned Python files (`from settings import TOPIC`)."""
    values: Dict[str, tuple] = {}

    def parsed(path: str):
        text = read_path(path)
        try:
            return (ast.parse(text), text) if text is not None else None
        except (SyntaxError, ValueError, RecursionError):
            return None

    def values_of(path: str) -> tuple:
        if path not in values:
            found = parsed(path) if path.endswith(".py") else None
            values[path] = module_values(*found) if found else ({}, {})
        return values[path]

    renewed: Dict[str, dict] = {}
    for path in sorted(extracted):
        steps_here = extracted[path].get("data_steps", ())
        if not path.endswith(".py") or not any(item["dynamic"] for step in steps_here for item in step["reads"] + step["writes"]):
            continue
        given, members = {}, {}
        for local, found in sorted(imported.get(_file_id(path), {}).items()):
            if found:
                scope, inner = values_of(found[0])
                if found[1] in scope:
                    given[local] = scope[found[1]]
                    members.update(inner)
        for target in sorted(modules.get(_file_id(path), ())):
            scope, inner = values_of(target)
            stem = target.rsplit("/", 1)[-1][:-len(".py")]
            given.update({f"{stem}.{name}": value for name, value in scope.items()})
            members.update(inner)
        source = parsed(path) if given else None
        if source:
            again = dataflow(*source, given, members)
            renewed[path] = {**extracted[path], **{"data_" + key: again[key] for key in ("steps", "dags") if key in again}}
    return {**extracted, **renewed}


def with_tables(extracted: Dict[str, dict]) -> Dict[str, dict]:
    """`extracted` with the tables each step names added as table records, the way a SQL file lists its own."""
    added: Dict[str, dict] = {}
    for path, step in _steps(extracted):
        entry = added.setdefault(path, {**extracted[path], "tables": list(extracted[path].get("tables", ()))})
        for access, items in (("read", step["reads"]), ("write", step["writes"])):
            for item in items:
                if item["kind"] != "table":
                    continue
                record = {"table": item["name"], "access": access, "line": item["line"], "quote": item["quote"],
                          "dynamic": item["dynamic"], "temp": False, **({} if item["sure"] else {"sure": False})}
                if record not in entry["tables"]:
                    entry["tables"].append(record)
    return {**extracted, **added}


def _matches(item: dict, names: Iterable[str]) -> List[str]:
    if item["kind"] != "topic_pattern":
        return [item["name"]] if item["name"] in names else []
    # The pattern comes from the scanned repository: only plain ones are run, so none can take long.
    if not _PLAIN_PATTERN.fullmatch(item["name"]) or any(len(re.findall(r"\.[*+]", part)) > 2 for part in item["name"].split("|")):
        return []
    pattern = re.compile(item["name"])
    return sorted(name for name in names if len(name) <= MAX_TOPIC_CHARS and pattern.fullmatch(name))


def stream_reads(extracted: Dict[str, dict]) -> List[dict]:
    """READS edges from a file to each file that writes a topic or a path it reads."""
    writers: Dict[str, Dict[str, Dict[str, bool]]] = {"topic": {}, "path": {}}
    for path, step in _steps(extracted):
        for item in step["writes"]:
            if item["kind"] in writers and not item["dynamic"]:
                files = writers[item["kind"]].setdefault(item["name"], {})
                files[path] = files.get(path, False) or item["sure"]
    edges: Dict[tuple, dict] = {}
    for path, step in _steps(extracted):
        for item in step["reads"]:
            kind = "topic" if item["kind"] == "topic_pattern" else item["kind"]
            if kind not in writers or item["dynamic"] and item["kind"] != "topic_pattern":
                continue
            for name in _matches(item, writers[kind]):
                for source, sure in sorted(writers[kind][name].items()):
                    if source == path:
                        continue
                    status = "verified" if sure and item["sure"] and item["kind"] != "topic_pattern" else "inferred"
                    edge = {"kind": "READS", "from": _file_id(path), "origin": "script", "status": status, "table": PREFIX[kind] + name,
                            "evidence": {"path": path, "line": item["line"], "quote": item["quote"]},
                            "rule": STREAM_RULE, "to": _file_id(source)}
                    edges.setdefault((path, item["line"], source, name), edge)
    return list(edges.values())


def _status(item: dict) -> str:
    return "unresolved" if item["dynamic"] and item["kind"] != "topic_pattern" else "verified" if item["sure"] else "inferred"


def steps(extracted: Dict[str, dict]) -> List[dict]:
    """Every step for graph.json: {"from", "line", "mode", "ops", "reads", "writes", "task"?} with each
    read and write as {"data", "line", "status"}. A topic pattern is listed as the topics it matches here,
    or as written when it matches none."""
    topics = {item["name"] for _, step in _steps(extracted) for item in step["reads"] + step["writes"]
              if item["kind"] == "topic" and not item["dynamic"]}
    found = []
    for path, step in _steps(extracted):
        sides = {}
        for side in ("reads", "writes"):
            rows = []
            for item in step[side]:
                names = _matches(item, topics) if item["kind"] == "topic_pattern" else []
                rows += [{"data": TOPIC + name, "line": item["line"], "status": "inferred"} for name in names] or [
                    {"data": data_name(item), "line": item["line"], "status": _status(item)}]
            sides[side] = rows
        found.append({"from": _file_id(path), "line": step["line"], "mode": step["mode"], "ops": step["ops"], **sides,
                      **({"task": step["task"]} if "task" in step else {})})
    return found


def dags(extracted: Dict[str, dict], paths: Iterable[str], references: List[dict], imported: Dict[str, dict]) -> List[dict]:
    """Every Airflow DAG with its tasks in the order written: {"id", "file", "line", "schedule", "tasks",
    "edges"}. `tasks[].runs` are the scanned files a task runs (a script, a SQL file, the module of the
    function it calls); `edges` are [before, after] positions in `tasks`."""
    owners = [path for path in sorted(extracted) if extracted[path].get("data_dags")]
    if not owners:
        return []
    by_name = fileref.index(paths)
    referenced: Dict[str, List[dict]] = {}
    for edge in references:
        if edge.get("to"):
            referenced.setdefault(edge["from"][len("file:"):], []).append(edge)
    found = []
    for path in owners:
        for dag in extracted[path]["data_dags"]:
            tasks = []
            for task in dag["tasks"]:
                runs: Dict[str, str] = {}
                for edge in referenced.get(path, ()):
                    if task["line"] <= edge["evidence"]["line"] <= task["end"]:
                        runs.setdefault(edge["to"], edge["status"])
                for spec in task["files"]:
                    result = fileref.resolve(spec, path, by_name, "{" in spec)
                    if result.get("to"):
                        runs.setdefault(_file_id(result["to"]), result["status"])
                for name in task["calls"]:
                    source = imported.get(_file_id(path), {}).get(name.split(".")[0])
                    if source:
                        runs.setdefault(_file_id(source[0]), "verified")
                tasks.append({"id": task["id"], "line": task["line"], "operator": task["operator"],
                              "runs": [{"to": to, "status": status} for to, status in sorted(runs.items())],
                              **({"triggers": task["triggers"]} if task["triggers"] else {})})
            found.append({"id": dag["id"].replace(THIS_NAME, path.rsplit("/", 1)[-1][:-3]), "file": _file_id(path), "line": dag["line"], "schedule": dag["schedule"], "number": dag["number"],
                          "tasks": tasks, "edges": dag["edges"]})
    return found

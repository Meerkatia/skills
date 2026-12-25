"""Data that Python code moves: Spark reads and writes, Kafka topics, and Airflow tasks in order.

SQL files say what they read and write; a Spark job says it in calls spread over many lines
(`df = spark.readStream.format("kafka").option("subscribe", "orders").load()` here, `writeTo` in
another function). This follows such values through the file: assignments in order, branches and
loops as "either", loops over a constant list once per item, and functions of the same file from
where they are called. Nothing is imported or run, and a value it cannot follow is dropped, never
guessed.

`dataflow(tree, text)` returns {"steps", "dags"}, each only when the file has some.

A step is one write with everything that feeds it, or a read or a write alone (a Kafka consumer or
producer): {"line", "mode": "stream"|"batch", "ops": [[name, line, text]], "reads": [...],
"writes": [...], "task"?}. A read or write is {"kind": "table"|"topic"|"topic_pattern"|"path",
"name", "line", "quote", "sure", "dynamic"}. `sure` is false when the name is one of several, or a
default that the environment can replace."""
from __future__ import annotations

import ast
import re
from typing import Dict, List, Optional, Set, Tuple

from . import sql_tables
from .python_values import (HOLE, MAX_TEXTS, Class, Consumer, Dag, Delta, Frame, Function, Instance, Items, Label, Mapping, Producer,
                            Read, Reader, Session, Tasks, Text, Writer, concat, dotted, either, join_scopes, merge, text)

MAX_QUOTE_CHARS = 200
MAX_DEPTH = 12
MAX_WORK = 60_000  # expressions evaluated per file; a file past this is reported degraded
THIS_FILE, THIS_NAME = "{__file__}", "{__name__}"  # the file's own path, and its name without .py
_WORTH_READING = re.compile(r"spark|kafka|airflow|DeltaTable|\bdlt\b", re.IGNORECASE)
_KAFKA_PACKAGES = frozenset({"confluent_kafka", "kafka", "aiokafka"})
_SESSION_NAMES = frozenset({"spark", "spark_session", "sparksession"})
_FILE_FORMATS = frozenset({"parquet", "json", "csv", "orc", "text", "avro", "delta"})
_NO_DATASET = frozenset({"console", "memory", "noop", "rate", "rate-micro-batch", "socket"})
_FRAME_OPS = {"join": "join", "crossJoin": "join", "groupBy": "aggregate", "groupby": "aggregate", "agg": "aggregate",
              "rollup": "aggregate", "cube": "aggregate", "filter": "filter", "where": "filter",
              "withColumnRenamed": "rename", "withColumnsRenamed": "rename"}
_SQL_OPS = (("join", re.compile(r"\bJOIN\b", re.I)), ("aggregate", re.compile(r"\bGROUP\s+BY\b", re.I)),
            ("filter", re.compile(r"\bWHERE\b", re.I)), ("window", re.compile(r"\bOVER\s*\(", re.I)))
_V2_WRITES = frozenset({"append", "create", "createOrReplace", "replace", "overwrite", "overwritePartitions"})
_OPERATOR = re.compile(r"(Operator|Sensor)(Async)?$")
# Text from the scanned repository can be long and odd, so no pattern here may look at a character more
# than a fixed number of times: a word first, then its last extension; braces only as far as a name goes.
_WORD = re.compile(r"[\w./{}$-]+")
_EXTENSION = re.compile(r"\.(?:py|sql|hql|sh|yaml|yml|ipynb)\b")
_FILLED_IN = re.compile(r"\{\{.{0,200}?\}\}|\$\{[^}]{0,200}\}|\{[^{}]{0,200}\}")
_FORMAT_FIELD = re.compile(r"\{(\w{0,60})(?:[^\w{}][^{}]{0,200})?\}")


def _package_roots(tree: ast.Module) -> Set[str]:
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            roots.add(node.module.split(".")[0])
    return roots


class _TooMuch(Exception):
    pass


class _File:
    def __init__(self, tree: ast.Module, source: str):
        self.tree, self.lines = tree, source.split("\n")
        self.packages = _package_roots(tree)
        self.kafka = bool(self.packages & _KAFKA_PACKAGES)
        self.airflow = "airflow" in self.packages
        self.scope: Dict[str, object] = {}  # module names
        self.views: Dict[str, Frame] = {}
        self.steps: List[dict] = []
        self.names: Dict[tuple, int] = {}  # (DAG, groups, task or group name) -> times used
        self.known_steps: Dict[tuple, dict] = {}
        self.tasks: List[dict] = []
        self.links: Set[Tuple[int, int]] = set()
        self.dags: List[dict] = []
        self.dag: List[int] = []  # DAGs the statement being read is inside
        self.groups: List[str] = []
        self.task: List[int] = []  # the task whose function is being read
        self.streaming = 0
        self.active: List[object] = []
        self.called: Set[int] = set()
        self.work = 0
        self.members: Dict[int, Dict[str, object]] = {}  # class node -> its self.<name> values
        self.enclosing: Dict[int, Dict[str, object]] = {}  # function node -> the names where it was defined

    # Statements

    def run(self) -> None:
        self.block(self.tree.body, self.scope)
        # What nothing in the file calls is called from elsewhere: read it with unknown arguments.
        for node in self.tree.body:
            if isinstance(node, ast.ClassDef):
                for item in sorted((n for n in node.body if isinstance(n, _FUNCTIONS)), key=lambda n: n.name != "__init__"):
                    if id(item) not in self.called:
                        self.call_function(Function(item, node), [], {}, self.scope)
            elif isinstance(node, _FUNCTIONS) and id(node) not in self.called:
                self.call_function(Function(node), [], {}, self.scope)

    def block(self, statements: List[ast.stmt], scope: Dict[str, object]) -> None:
        for statement in statements:
            self.statement(statement, scope)

    def statement(self, node: ast.stmt, scope: Dict[str, object]) -> None:
        if isinstance(node, ast.Assign):
            value = self.value(node.value, scope)
            for target in node.targets:
                self.bind(target, value, scope)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self.bind(node.target, self.value(node.value, scope), scope)
        elif isinstance(node, ast.AugAssign):
            left, right = self.value(node.target, scope), self.value(node.value, scope)
            both = isinstance(left, Text) and isinstance(right, Text) and isinstance(node.op, ast.Add)
            self.bind(node.target, concat([left, right]) if both else None, scope)
        elif isinstance(node, ast.Expr):
            self.value(node.value, scope)
        elif isinstance(node, ast.Return):
            value = self.value(node.value, scope) if node.value is not None else None
            scope["return"] = either(scope.get("return"), value)
        elif isinstance(node, ast.If):
            self.value(node.test, scope)
            taken, other = dict(scope), dict(scope)
            self.block(node.body, taken)
            self.block(node.orelse, other)
            self.replace(scope, taken if _is_main(node.test) else join_scopes(taken, other))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.loop(node, scope)
        elif isinstance(node, ast.While):
            self.value(node.test, scope)
            self.maybe(node.body + node.orelse, scope)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            self.with_block(node, scope)
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            self.block(node.body, scope)
            for handler in node.handlers:
                self.maybe(handler.body, scope)
            self.block(node.orelse + node.finalbody, scope)
        elif isinstance(node, _FUNCTIONS):
            scope[node.name] = self.define(node, scope)
        elif isinstance(node, ast.ClassDef):
            scope[node.name] = Class(node)
            for item in node.body:  # class-level constants
                if isinstance(item, (ast.Assign, ast.AnnAssign)):
                    self.statement(item, self.members.setdefault(id(node), {}))
        elif type(node).__name__ == "Match":
            for case in node.cases:
                self.maybe(case.body, scope)

    @staticmethod
    def replace(scope: Dict[str, object], new: Dict[str, object]) -> None:
        scope.clear()
        scope.update(new)

    def maybe(self, statements: List[ast.stmt], scope: Dict[str, object]) -> None:
        inside = dict(scope)
        self.block(statements, inside)
        self.replace(scope, join_scopes(scope, inside))

    def loop(self, node, scope: Dict[str, object]) -> None:
        over = self.value(node.iter, scope)
        items = None
        if isinstance(over, Items):
            items = over.values
        elif isinstance(over, Mapping):
            items = tuple(Text((key,)) for key, _ in over.values)
        if items is not None and 0 < len(items) <= MAX_TEXTS:
            for item in items:
                self.bind(node.target, item, scope)
                self.block(node.body, scope)
        else:
            self.bind(node.target, None, scope)
            self.maybe(node.body, scope)
        self.block(node.orelse, scope)

    def with_block(self, node, scope: Dict[str, object]) -> None:
        dags = groups = 0
        opened: List[Tuple[ast.AST, int]] = []
        for item in node.items:
            value = self.value(item.context_expr, scope)
            if isinstance(value, Dag):
                self.dag.append(value.index)
                dags += 1
            elif self.airflow and isinstance(item.context_expr, ast.Call) and dotted(item.context_expr.func).endswith("TaskGroup"):
                name = self.argument(item.context_expr, 0, "group_id", scope)
                self.groups.append(name.values[0] if isinstance(name, Text) else HOLE)
                groups += 1
                if item.optional_vars is not None:
                    opened.append((item.optional_vars, len(self.tasks)))
            if item.optional_vars is not None:
                self.bind(item.optional_vars, value, scope)
        self.block(node.body, scope)
        for target, first in opened:
            self.bind(target, Tasks(tuple(range(first, len(self.tasks)))), scope)
        del self.dag[len(self.dag) - dags:]
        del self.groups[len(self.groups) - groups:]

    def bind(self, target: ast.AST, value: object, scope: Dict[str, object]) -> None:
        if isinstance(target, ast.Name):
            scope[target.id] = value
        elif isinstance(target, ast.Attribute):
            name = dotted(target)
            if name:
                scope[name] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            values = value.values if isinstance(value, Items) and len(value.values) == len(target.elts) else [None] * len(target.elts)
            for part, item in zip(target.elts, values):
                self.bind(part.value if isinstance(part, ast.Starred) else part, item, scope)

    # Functions

    def define(self, node, scope: Dict[str, object]) -> object:
        """The function, after its decorators: an Airflow DAG or task, or a Databricks pipeline table."""
        self.enclosing[id(node)] = scope
        for decorator in node.decorator_list:
            call = decorator if isinstance(decorator, ast.Call) else None
            name = dotted(call.func if call else decorator)
            if self.airflow and name.rsplit(".", 1)[-1] == "dag":
                self.called.add(id(node))
                self.open_dag(call, scope, node.name, node.lineno)
                self.call_function(Function(node), [], {}, scope)
                self.dag.pop()
                return None
            if name in ("dlt.table", "dlt.view", "dp.table", "dp.materialized_view", "dp.temporary_view"):
                self.called.add(id(node))
                frame = self.call_function(Function(node), [], {}, scope)
                named = self.argument(call, None, "name", scope) if call else None
                self.write(Read("table", "", True, node.lineno), named if isinstance(named, Text) else Text((node.name,)),
                           frame if isinstance(frame, Frame) else Frame(), False, node)
                return None
        return Function(node)

    def call_function(self, function: Function, args: list, keywords: Dict[str, object], scope: Dict[str, object]) -> object:
        node = function.node
        if node in self.active or len(self.active) >= MAX_DEPTH:
            return None
        self.called.add(id(node))
        self.active.append(node)
        inner = {name: value for name, value in {**self.scope, **self.enclosing.get(id(node), {})}.items() if name != "return"}
        if function.owner is not None:
            members = self.members.setdefault(id(function.owner), {})
            inner.update({"self." + name: value for name, value in members.items()})
            inner["self"] = inner["cls"] = Instance(function.owner)
        parameters = node.args.posonlyargs + node.args.args
        defaults = dict(zip([p.arg for p in parameters][len(parameters) - len(node.args.defaults):], node.args.defaults))
        defaults.update({p.arg: d for p, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d is not None})
        if function.owner is not None and parameters and parameters[0].arg in ("self", "cls"):
            parameters = parameters[1:]
        given = {p.arg: value for p, value in zip(parameters, args)}
        given.update(keywords)
        for parameter in parameters + node.args.kwonlyargs:
            name = parameter.arg
            if given.get(name) is not None:
                inner[name] = given[name]
                continue
            value = self.value(defaults[name], self.scope) if name in defaults else None
            if isinstance(value, Text):
                value = value._replace(sure=False)
            elif value is None and (name in _SESSION_NAMES or _annotation(parameter).endswith("SparkSession")):
                value = Session()
            elif value is None and _annotation(parameter).endswith("DataFrame"):
                value = Frame()
            inner[name] = value
        try:
            self.block(node.body, inner)
        finally:
            self.active.pop()
        if function.owner is not None:
            members.update({name[len("self."):]: either(members.get(name[len("self."):]), value) for name, value in inner.items()
                            if name.startswith("self.") and value is not None})
        return inner.get("return")

    # Expressions

    def value(self, node: Optional[ast.AST], scope: Dict[str, object]) -> object:
        self.work += 1
        if self.work > MAX_WORK:
            raise _TooMuch
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return text(node.value) if isinstance(node.value, str) else text(str(node.value)) if type(node.value) is int else None
        if isinstance(node, ast.Name):
            if node.id in scope:
                return scope[node.id]
            if node.id == "__file__":
                return Text((THIS_FILE,))
            return Session() if node.id in _SESSION_NAMES else None
        if isinstance(node, ast.Call):
            return self.call(node, scope)
        if isinstance(node, ast.Attribute):
            return self.attribute(node, scope)
        if isinstance(node, ast.JoinedStr):
            return concat([self.value(part.value if isinstance(part, ast.FormattedValue) else part, scope) for part in node.values])
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left, scope), self.value(node.right, scope)
            if isinstance(node.op, (ast.RShift, ast.LShift)):
                before, after = (left, right) if isinstance(node.op, ast.RShift) else (right, left)
                self.link(before, after)
                return left if isinstance(right, Label) else right
            if isinstance(left, Text) and isinstance(right, Text) and all(value.isdigit() for value in left.values + right.values):
                return self.arithmetic(node.op, left, right)
            if isinstance(node.op, ast.Add) and isinstance(left, Items) and isinstance(right, Items):
                return Items(left.values + right.values)
            if isinstance(node.op, (ast.Add, ast.Div)) and (isinstance(left, Text) or isinstance(right, Text)):
                return concat([left, right] if isinstance(node.op, ast.Add) else [left, Text(("/",)), right])
            if isinstance(node.op, ast.Mod) and isinstance(left, Text):
                return text(*(re.sub(r"%(\(\w+\))?[sdr]", HOLE, value) for value in left.values), sure=left.sure)
            return None
        if isinstance(node, ast.BoolOp):
            found = [self.value(part, scope) for part in node.values]
            if isinstance(node.op, ast.Or):
                known = [value for value in found if value is not None]
                if known and all(isinstance(value, Text) for value in known):
                    return text(*(item for value in known for item in value.values), sure=len(known) == len(found) == 1)
                return known[0] if len(known) == 1 else None
            return None
        if isinstance(node, ast.IfExp):
            self.value(node.test, scope)
            return either(self.value(node.body, scope), self.value(node.orelse, scope))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return Items(tuple(self.value(item, scope) for item in node.elts))
        if isinstance(node, ast.Dict):
            keys = [self.value(key, scope) for key in node.keys]
            values = [self.value(value, scope) for value in node.values]
            if all(isinstance(key, Text) and len(key.values) == 1 for key in keys):
                return Mapping(tuple((key.values[0], value) for key, value in zip(keys, values)))
            return None
        if isinstance(node, ast.Subscript):
            return self.pick(self.value(node.value, scope), self.value(node.slice, scope))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self.comprehension(node, scope)
        if isinstance(node, (ast.Await, ast.Starred)):
            return self.value(node.value, scope)
        if isinstance(node, ast.NamedExpr):
            value = self.value(node.value, scope)
            self.bind(node.target, value, scope)
            return value
        if isinstance(node, ast.Lambda):
            return None
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.value(child, scope)
        return None

    @staticmethod
    def arithmetic(op: ast.operator, left: Text, right: Text) -> Optional[Text]:
        """`i + 1` in a loop over numbers, which are kept as text because they end up in names."""
        if not (left.sure and right.sure) or not isinstance(op, (ast.Add, ast.Sub, ast.Mult)) or len(left.values[0] + right.values[0]) > 12:
            return None
        one, other = int(left.values[0]), int(right.values[0])
        return text(str(one + other if isinstance(op, ast.Add) else one - other if isinstance(op, ast.Sub) else one * other))

    @staticmethod
    def pick(base: object, key: object) -> object:
        """`TOPICS[feed]`: the entry, or any of them when the key is not known."""
        if isinstance(base, Mapping):
            known = dict(base.values)
            if isinstance(key, Text) and key.sure:
                return known.get(key.values[0])
            found = None
            for value in known.values():
                found = value if found is None else either(found, value)
            return found._replace(sure=False) if isinstance(found, Text) else found
        if isinstance(base, Items) and isinstance(key, Text) and key.values[0].isdigit() and int(key.values[0]) < len(base.values):
            return base.values[int(key.values[0])]
        return base if isinstance(base, (Frame, Tasks)) else None

    def comprehension(self, node, scope: Dict[str, object]) -> object:
        first = node.generators[0]
        over = self.value(first.iter, scope)
        inner = dict(scope)
        if len(node.generators) == 1 and isinstance(over, (Items, Mapping)) and len(over.values) <= MAX_TEXTS and not first.ifs:
            found = []
            for item in over.values if isinstance(over, Items) else [Text((key,)) for key, _ in over.values]:
                self.bind(first.target, item, inner)
                found.append(self.value(node.elt, inner))
            return Items(tuple(found))
        self.bind(first.target, None, inner)
        item = self.value(node.elt, inner)
        return Items((item,)) if isinstance(item, Tasks) else None

    def attribute(self, node: ast.Attribute, scope: Dict[str, object]) -> object:
        name = dotted(node)
        if name in scope:
            return scope[name]
        base = self.value(node.value, scope)
        if isinstance(base, Session):
            if node.attr in ("read", "readStream"):
                return Reader(node.attr == "readStream")
            return Session() if node.attr in ("builder", "newSession") else None
        if isinstance(base, Frame):
            if node.attr in ("write", "writeStream"):
                return Writer(base, node.attr == "writeStream")
            return Session() if node.attr in ("sparkSession", "sql_ctx") else base
        if isinstance(base, (Class, Instance)):
            value = self.members.get(id(base.node), {}).get(node.attr)
            # A settings object may read the environment, so what the class says is a default.
            return value._replace(sure=False) if isinstance(base, Instance) and isinstance(value, Text) else value
        if isinstance(base, (Mapping, Items)):
            return None
        if isinstance(base, Text):
            return Text((THIS_NAME,)) if node.attr == "stem" and base.values == (THIS_FILE,) else None
        if node.attr in _SESSION_NAMES or node.attr == "SparkSession" or name == "SparkSession.builder":
            return Session()
        return base if isinstance(base, (Tasks, Delta)) else None

    def argument(self, call: ast.Call, position: Optional[int], name: str, scope: Dict[str, object]) -> object:
        for keyword in call.keywords:
            if keyword.arg == name:
                return self.value(keyword.value, scope)
        if position is not None and position < len(call.args):
            return self.value(call.args[position], scope)
        return None

    def call(self, node: ast.Call, scope: Dict[str, object]) -> object:
        name = dotted(node.func)
        last = name.rsplit(".", 1)[-1] if name else node.func.attr if isinstance(node.func, ast.Attribute) else ""
        known = self.known_call(node, name, last, scope)
        if known is not NotImplemented:
            return known
        if isinstance(node.func, ast.Attribute):
            base = self.value(node.func.value, scope)
            handler = {Session: self.on_session, Reader: self.on_reader, Frame: self.on_frame, Writer: self.on_writer,
                       Delta: self.on_delta, Tasks: self.on_tasks, Dag: self.on_tasks, Text: self.on_text, Mapping: self.on_mapping,
                       Producer: self.on_producer, Consumer: self.on_consumer}.get(type(base))
            if handler is not None:
                return handler(base, node, last, scope)
            if isinstance(base, (Instance, Class)):
                method = next((n for n in base.node.body if isinstance(n, _FUNCTIONS) and n.name == last), None)
                if method is not None:
                    return self.apply(Function(method, base.node), node, scope)
            if self.kafka and last in ("produce", "send", "send_and_wait") and "producer" in dotted(node.func.value).lower():
                return self.on_producer(Producer(), node, last, scope)
        target = self.value(node.func, scope)
        if isinstance(target, Function):
            return self.apply(target, node, scope)
        if isinstance(target, Class):
            setup = next((n for n in target.node.body if isinstance(n, _FUNCTIONS) and n.name == "__init__"), None)
            if setup is not None:
                self.apply(Function(setup, target.node), node, scope)
            return Instance(target.node)
        values = [self.value(arg, scope) for arg in node.args] + [self.value(k.value, scope) for k in node.keywords]
        frames = [value for value in values if isinstance(value, Frame)]
        # A function from another file that takes a DataFrame most often gives one back.
        return merge(*frames) if frames else None

    def apply(self, function: Function, node: ast.Call, scope: Dict[str, object]) -> object:
        return self.call_function(function, [self.value(arg, scope) for arg in node.args],
                                  {k.arg: self.value(k.value, scope) for k in node.keywords if k.arg}, scope)

    def known_call(self, node: ast.Call, name: str, last: str, scope: Dict[str, object]) -> object:
        """Calls known by their name, or NotImplemented."""
        if name in ("os.environ.get", "os.getenv", "environ.get", "getenv"):
            default = self.argument(node, 1, "default", scope)
            return default._replace(sure=False) if isinstance(default, Text) else None
        if name in ("str", "Path", "pathlib.Path", "list", "tuple", "sorted", "set") and len(node.args) == 1:
            return self.value(node.args[0], scope)
        if name in ("range", "enumerate", "zip"):
            return self.counted(name, [self.value(arg, scope) for arg in node.args])
        if last == "getOrCreate" or last == "getActiveSession":
            return Session()
        if name.endswith("DeltaTable.forName") or name.endswith("DeltaTable.forPath"):
            target = self.argument(node, 1, "tableOrViewName" if last == "forName" else "path", scope) or self.argument(node, 0, "path", scope)
            found = self.datasets("table" if last == "forName" else "path", target, node)
            return Delta(found[0]) if len(found) == 1 else None
        if last in ("read", "read_stream", "readStream") and name.split(".")[0] in ("dlt", "dp") and node.args:
            return Frame(frozenset(self.datasets("table", self.value(node.args[0], scope), node)))
        if self.kafka and last in ("Producer", "KafkaProducer", "AIOKafkaProducer", "SerializingProducer", "AvroProducer"):
            return Producer()
        if self.kafka and last in ("Consumer", "KafkaConsumer", "AIOKafkaConsumer", "DeserializingConsumer", "AvroConsumer"):
            topics = [] if last in ("Consumer", "DeserializingConsumer", "AvroConsumer") else node.args
            for arg in topics:
                self.consume(self.value(arg, scope), node)
            return Consumer()
        if self.airflow:
            return self.airflow_call(node, name, last, scope)
        return NotImplemented

    @staticmethod
    def counted(name: str, given: list) -> Optional[Items]:
        """`range(3)`, `enumerate(FEEDS)` and `zip(a, b)` over what is written in the file."""
        if name == "range":
            if not given or not all(isinstance(value, Text) and value.sure and value.values[0].isdigit() for value in given):
                return None
            steps = range(*(int(value.values[0][:9]) for value in given)) if given[2:] == [] or int(given[2].values[0]) else range(0)
            return Items(tuple(Text((str(step),)) for step in steps)) if len(steps) <= MAX_TEXTS else None
        if not given or not all(isinstance(value, Items) for value in (given if name == "zip" else given[:1])):
            return None
        if name == "enumerate":
            return Items(tuple(Items((Text((str(index),)) if len(given) == 1 else None, value)) for index, value in enumerate(given[0].values)))
        return Items(tuple(Items(row) for row in zip(*(value.values for value in given))))

    # Text

    def on_text(self, base: Text, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method == "format":
            given = [self.value(arg, scope) for arg in node.args]
            named = {k.arg: self.value(k.value, scope) for k in node.keywords if k.arg}
            found = [_formatted(value, given, named) for value in base.values]
            if all(isinstance(value, Text) for value in found):
                return text(*(item for value in found for item in value.values), sure=base.sure and all(v.sure for v in found))
            return None
        if method in ("strip", "lower", "upper", "rstrip", "lstrip") and not node.args:
            return text(*(getattr(value, method)() for value in base.values), sure=base.sure)
        if method == "join" and node.args:
            items = self.value(node.args[0], scope)
            if isinstance(items, Items) and items.values:
                parts = [part for item in items.values for part in (base, item)][1:]
                return concat(parts)
        for arg in node.args:
            self.value(arg, scope)
        return None

    def on_mapping(self, base: Mapping, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method == "get" and node.args:
            found = self.pick(base, self.value(node.args[0], scope))
            return found if found is not None else self.argument(node, 1, "default", scope)
        if method == "items":
            return Items(tuple(Items((Text((key,)), value)) for key, value in base.values))
        if method == "values":
            return Items(tuple(value for _, value in base.values))
        if method == "keys":
            return Items(tuple(Text((key,)) for key, _ in base.values))
        return None

    # Spark

    def datasets(self, kind: str, value: object, node: ast.AST) -> List[Read]:
        """The reads or writes a name stands for; a name that is only known at run time is one hole."""
        line = _line(node)
        names = [value] if isinstance(value, Text) else [v for v in value.values if isinstance(v, Text)] if isinstance(value, Items) else []
        if not names:
            return [Read(kind, HOLE, False, line)]
        found = []
        for name in names:
            for item in name.values:
                for part in item.split(",") if kind == "topic" else [item]:
                    part = part.strip()
                    if kind == "table":
                        part = sql_tables.table_name(_holes(part)) or ""
                    if part:
                        found.append(Read(kind, part, name.sure, line))
        return list(dict.fromkeys(found))

    def table(self, value: object, node: ast.AST) -> Frame:
        """A table by name, or the DataFrame behind a temporary view of that name."""
        if isinstance(value, Text) and len(value.values) == 1 and value.values[0].lower() in self.views:
            return self.views[value.values[0].lower()]
        return Frame(frozenset(self.datasets("table", value, node)))

    def on_session(self, base: Session, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method == "table":
            return self.table(self.argument(node, 0, "tableName", scope), node)
        if method == "sql":
            return self.sql(self.argument(node, 0, "sqlQuery", scope), node)
        for arg in node.args:
            self.value(arg, scope)
        if method in ("createDataFrame", "range"):
            return Frame()
        return Session() if method in ("appName", "master", "config", "enableHiveSupport", "remote", "newSession") else None

    def sql(self, query: object, node: ast.Call, task: bool = False) -> Optional[Frame]:
        """What a SQL text reads; a statement that writes is a step of its own."""
        if not isinstance(query, Text):
            return Frame() if not task else None
        result = Frame()
        for statement in query.values:
            found = sql_tables.tables("", _holes(statement))["tables"]
            made = {item["table"] for item in found if item["temp"]}
            reads, frames = [], []
            for item in found:
                if item["access"] != "read" or item["table"] in made:
                    continue
                view = self.views.get(item["table"])
                frames.append(view if view is not None else Frame())
                if view is None:
                    reads.append(Read("table", item["table"], query.sure, _line(node)))
            masked = sql_tables.mask(statement)[0]
            ops = frozenset((op, _line(node), self.quote(_line(node))) for op, pattern in _SQL_OPS if pattern.search(masked))
            frame = merge(Frame(frozenset(reads), ops), *frames)
            writes = [item["table"] for item in found if item["access"] == "write"]
            for name in writes:
                if name in made:
                    self.views[name.rsplit(".", 1)[-1]] = frame
                else:
                    self.write(Read("table", "", True, _line(node)), Text((name,), query.sure), frame, self.streaming > 0, node)
            if not writes:
                result = merge(result, frame)
        return result

    def on_reader(self, base: Reader, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        first = self.value(node.args[0], scope) if node.args else None
        if method == "format":
            return base._replace(format=first.values[0].lower() if isinstance(first, Text) else "?")
        if method in ("option", "options"):
            return base._replace(options=base.options + self.options(node, method, scope))
        if method == "table":
            return self.table(first, node)
        if method == "jdbc":
            return Frame()
        if method == "load" or method in _FILE_FORMATS:
            form = base.format if method == "load" else method
            options = dict(base.options)
            if form == "kafka":
                pattern = options.get("subscribepattern")
                if pattern is not None:
                    return Frame(frozenset(self.datasets("topic_pattern", pattern, node)))
                return Frame(frozenset(self.datasets("topic", options.get("subscribe"), node)))
            where = first if first is not None else options.get("path")
            if form in _NO_DATASET or form == "jdbc" or where is None:
                return Frame()
            return Frame(frozenset(self.datasets(_place(form, where), where, node)))
        return base

    def options(self, node: ast.Call, method: str, scope: Dict[str, object]) -> Tuple[Tuple[str, object], ...]:
        if method == "option" and len(node.args) == 2:
            key = self.value(node.args[0], scope)
            return ((key.values[0].lower(), self.value(node.args[1], scope)),) if isinstance(key, Text) else ()
        found = []
        for keyword in node.keywords:
            value = self.value(keyword.value, scope)
            if keyword.arg:
                found.append((keyword.arg.lower(), value))
            elif isinstance(value, Mapping):
                found.extend((key.lower(), item) for key, item in value.values)
        return tuple(found)

    def on_frame(self, base: Frame, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method == "writeTo":
            return Writer(base, False, table=self.value(node.args[0], scope) if node.args else None)
        values = [self.value(arg, scope) for arg in node.args] + [self.value(k.value, scope) for k in node.keywords]
        if method in ("createOrReplaceTempView", "createTempView", "registerTempTable", "createOrReplaceGlobalTempView", "createGlobalTempView"):
            if values and isinstance(values[0], Text):
                for name in values[0].values:
                    self.views[name.lower()] = base
                    if "Global" in method:
                        self.views["global_temp." + name.lower()] = base
            return None
        if method == "transform" and values and isinstance(values[0], Function):
            result = self.call_function(values[0], [base] + values[1:], {}, scope)
            return result if isinstance(result, Frame) else base
        ops = set(base.ops)
        line = _line(node)
        if method in _FRAME_OPS:
            ops.add((_FRAME_OPS[method], line, self.quote(line)))
        if any(isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr == "over"
               for arg in node.args for child in ast.walk(arg)):
            ops.add(("window", line, self.quote(line)))
        return merge(Frame(base.reads, frozenset(ops)), *(value for value in values if isinstance(value, Frame)))

    def on_writer(self, base: Writer, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        first = self.value(node.args[0], scope) if node.args else None
        if method == "format":
            return base._replace(format=first.values[0].lower() if isinstance(first, Text) else "?")
        if method in ("option", "options"):
            return base._replace(options=base.options + self.options(node, method, scope))
        if method == "foreachBatch":
            return base._replace(each=first)
        if base.table is not None and method in _V2_WRITES:
            self.write(Read("table", "", True, _line(node)), base.table, base.frame, False, node)
            return None
        if method in ("saveAsTable", "insertInto", "toTable"):
            name = first if first is not None else self.argument(node, None, "name" if method != "toTable" else "tableName", scope)
            self.write(Read("table", "", True, _line(node)), name, base.frame, base.stream, node)
            return None
        if method in ("save", "start") or (method in _FILE_FORMATS and not base.stream):
            if isinstance(base.each, Function):
                self.streaming += 1
                self.call_function(base.each, [base.frame], {}, scope)
                self.streaming -= 1
                return None
            form = base.format if method in ("save", "start") else method
            options = dict(base.options)
            if form == "kafka":
                self.write(Read("topic", "", True, _line(node)), options.get("topic"), base.frame, base.stream, node)
                return None
            where = first if first is not None else self.argument(node, None, "path", scope) or options.get("path")
            if form in _NO_DATASET or form == "jdbc" or where is None or base.each is not None:
                return None
            self.write(Read(_place(form, where), "", True, _line(node)), where, base.frame, base.stream, node)
            return None
        return base

    def on_delta(self, base: Delta, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method == "merge" and node.args:
            source = self.value(node.args[0], scope)
            return base._replace(source=source if isinstance(source, Frame) else Frame())
        if method == "toDF":
            return Frame(frozenset({base.target}))
        if method == "execute" and base.source is not None:
            line = _line(node)
            frame = merge(base.source, Frame(ops=frozenset({("join", line, self.quote(line))})))
            self.add([base.target._replace(line=line)], frame, self.streaming > 0, line)
            return None
        return base

    def write(self, kind: Read, name: object, frame: Frame, stream: bool, node: ast.AST) -> None:
        self.add(self.datasets(kind.kind, name, node), frame, stream or self.streaming > 0, _line(node))

    def add(self, writes: List[Read], frame: Frame, stream: bool, line: int) -> None:
        step = {"line": line, "mode": "stream" if stream else "batch", "reads": set(frame.reads), "writes": writes,
                "ops": set(frame.ops), "task": self.task[-1] if self.task else None}
        same = self.known_steps.setdefault((line, tuple(writes), step["task"], stream), step)
        if same is step:
            self.steps.append(step)
        else:  # the same write reached again, from another call or another turn of a loop
            same["reads"] |= step["reads"]
            same["ops"] |= step["ops"]

    def quote(self, line: int) -> str:
        return self.lines[line - 1].strip()[:MAX_QUOTE_CHARS] if 1 <= line <= len(self.lines) else ""

    # Kafka clients

    def on_producer(self, base: Producer, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method in ("produce", "send", "send_and_wait"):
            self.add(self.datasets("topic", self.argument(node, 0, "topic", scope), node), Frame(), True, _line(node))
        else:
            for arg in node.args:
                self.value(arg, scope)
        return base if method == "__enter__" else None

    def on_consumer(self, base: Consumer, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method == "subscribe":
            pattern = self.argument(node, None, "pattern", scope)
            if pattern is not None:
                self.add([], Frame(frozenset(self.datasets("topic_pattern", pattern, node))), True, _line(node))
            else:
                self.consume(self.argument(node, 0, "topics", scope), node)
        return None

    def consume(self, topics: object, node: ast.AST) -> None:
        self.add([], Frame(frozenset(self.datasets("topic", topics, node))), True, _line(node))

    # Airflow

    def open_dag(self, call: Optional[ast.Call], scope: Dict[str, object], fallback: str, line: int) -> Dag:
        name = self.argument(call, 0, "dag_id", scope) if call else None
        schedule = None
        for key in ("schedule", "schedule_interval", "timetable"):
            for keyword in call.keywords if call else ():
                if keyword.arg == key:
                    value = self.value(keyword.value, scope)
                    schedule = value.values[0] if isinstance(value, Text) else self.source(keyword.value)
        self.dags.append({"id": name.values[0] if isinstance(name, Text) else fallback, "line": line, "schedule": schedule})
        self.dag.append(len(self.dags) - 1)
        return Dag(len(self.dags) - 1)

    def source(self, node: ast.AST) -> str:
        if node.lineno != node.end_lineno:
            return HOLE
        return self.lines[node.lineno - 1].encode("utf-8")[node.col_offset:node.end_col_offset].decode("utf-8", "replace")[:80]

    def airflow_call(self, node: ast.Call, name: str, last: str, scope: Dict[str, object]) -> object:
        if last == "DAG":
            found = self.open_dag(node, scope, HOLE, node.lineno)
            self.dag.pop()
            return found
        if last in ("chain", "cross_downstream") and node.args:
            steps = []
            for arg in node.args:
                value = self.value(arg, scope)
                steps += value.values if isinstance(arg, ast.Starred) and isinstance(value, Items) else [] if isinstance(value, Label) else [value]
            for before, after in zip(steps, steps[1:]):
                self.link(before, after, pairwise=last == "chain")
            return None
        if last == "Label":
            return Label()
        if any(k.arg == "task_id" for k in node.keywords) and last not in ("partial", "override"):
            return self.operator(node, last, scope)
        # `Operator.partial(task_id=...).expand(...)` and a TaskFlow function: `extract()`, `load.expand(x=...)`.
        base, given = node.func, [(None, arg) for arg in node.args] + [(k.arg, k.value) for k in node.keywords]
        renamed = None
        while isinstance(base, (ast.Attribute, ast.Call)):
            inner = base.func if isinstance(base, ast.Call) else base
            if isinstance(base, ast.Call):
                if isinstance(inner, ast.Attribute) and inner.attr == "partial" and any(k.arg == "task_id" for k in base.keywords):
                    found = self.operator(base, dotted(inner.value).rsplit(".", 1)[-1], scope)
                    self.link(Items(tuple(self.value(arg, scope) for _, arg in given)), found)
                    return found
                if isinstance(inner, ast.Attribute) and inner.attr == "override":
                    renamed = self.argument(base, None, "task_id", scope)
                given += [(None, arg) for arg in base.args] + [(k.arg, k.value) for k in base.keywords]
            if not isinstance(inner, ast.Attribute) or inner.attr not in ("expand", "partial", "override", "expand_kwargs"):
                break
            base = inner.value
        target = scope.get(base.id) if isinstance(base, ast.Name) else None
        kind = _task_decorator(target.node) if isinstance(target, Function) else ""
        if not kind:
            return NotImplemented
        values = [(key, self.value(arg, scope)) for key, arg in given]
        placed, named = [value for key, value in values if key is None], {key: value for key, value in values if key}
        label = renamed or self.decorated_id(target.node, scope)
        label = self.free_id(label.values[0] if isinstance(label, Text) else target.node.name)
        if kind == "task_group":
            first = len(self.tasks)
            self.groups.append(label)
            try:
                returned = self.call_function(target, placed, named, scope)
            finally:
                self.groups.pop()
            return returned if isinstance(returned, (Tasks, Items, Mapping)) else Tasks(tuple(range(first, len(self.tasks))))
        found = self.add_task(label, node, "@" + kind)
        self.link(Items(tuple(value for _, value in values)), found)
        self.task.append(found.ids[0])
        self.call_function(target, placed, named, scope)
        self.task.pop()
        return found

    def free_id(self, name: str) -> str:
        """Airflow names the second call of a task function `load__1`, and a second group the same way."""
        prefix = (self.dag[-1] if self.dag else None, *self.groups)
        while True:
            count = self.names.get((*prefix, name), 0)
            self.names[(*prefix, name)] = count + 1
            if not count:
                return name
            option = f"{name}__{count}"
            if (*prefix, option) not in self.names:
                self.names[(*prefix, option)] = 1
                return option

    def decorated_id(self, node, scope: Dict[str, object]) -> object:
        return next((self.argument(d, None, "task_id", scope) for d in node.decorator_list if isinstance(d, ast.Call)), None)

    def add_task(self, name: str, node: ast.Call, operator: str) -> Tasks:
        dag = self.dag[-1] if self.dag else None
        self.names.setdefault((dag, *self.groups, name), 1)
        self.tasks.append({"id": ".".join(self.groups + [name]), "line": node.lineno, "end": node.end_lineno, "operator": operator, "dag": dag,
                           "files": [], "calls": [], "triggers": None})
        return Tasks((len(self.tasks) - 1,))

    def operator(self, node: ast.Call, name: str, scope: Dict[str, object]) -> Tasks:
        label = self.argument(node, None, "task_id", scope)
        found = self.add_task(label.values[0] if isinstance(label, Text) else HOLE, node, name)
        index = found.ids[0]
        task = self.tasks[index]
        self.task.append(index)
        for keyword in node.keywords:
            if keyword.arg in ("task_id", None):
                continue
            value = self.value(keyword.value, scope)
            if keyword.arg == "dag" and isinstance(value, Dag):
                task["dag"] = value.index
            elif keyword.arg == "python_callable":
                task["calls"].append(dotted(keyword.value))
                if isinstance(value, Function):
                    self.call_function(value, [], {}, scope)
            elif self.ends(value, last=True):
                self.link(value, found)
            elif keyword.arg == "trigger_dag_id" and isinstance(value, Text):
                task["triggers"] = value.values[0]
            else:
                texts = [value] if isinstance(value, Text) else [v for v in value.values if isinstance(v, Text)] if isinstance(value, Items) else []
                if not texts:  # a path passed through a helper (`sql=read_sql("sql/load.sql")`) is still in the code
                    texts = [Text((c.value,)) for c in ast.walk(keyword.value) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                for item in (value for found_text in texts for value in found_text.values):
                    for match in _file_tokens(item):
                        if match not in task["files"]:
                            task["files"].append(match)
                if keyword.arg in ("sql", "hql", "query") and isinstance(value, Text) and not value.values[0].rstrip().lower().endswith((".sql", ".hql")):
                    self.sql(value, node, task=True)
        self.task.pop()
        return found

    def on_tasks(self, base: object, node: ast.Call, method: str, scope: Dict[str, object]) -> object:
        if method in ("set_downstream", "set_upstream") and node.args:
            other = self.value(node.args[0], scope)
            self.link(base, other) if method == "set_downstream" else self.link(other, base)
            return None
        for arg in node.args:
            self.value(arg, scope)
        if method == "as_teardown":
            self.link(self.argument(node, None, "setups", scope), base)
        return base

    def link(self, before: object, after: object, pairwise: bool = False) -> None:
        if pairwise and isinstance(before, Items) and isinstance(after, Items) and len(before.values) == len(after.values):
            for one, other in zip(before.values, after.values):
                self.link(one, other)
            return
        for one in self.ends(before, last=True):
            for other in self.ends(after, last=False):
                if one != other:
                    self.links.add((one, other))

    def ends(self, value: object, last: bool) -> List[int]:
        """Tasks that a link touches: of a group, only those nothing in it comes after (or before)."""
        if isinstance(value, (Items, Mapping)):
            items = value.values if isinstance(value, Items) else [item for _, item in value.values]
            return [task for item in items for task in self.ends(item, last)]
        if not isinstance(value, Tasks):
            return []
        if len(value.ids) == 1:
            return list(value.ids)
        inside = set(value.ids)
        covered = {(a if last else b) for a, b in self.links if a in inside and b in inside}
        return [task for task in value.ids if task not in covered]


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _is_main(test: ast.AST) -> bool:
    return isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"


def _annotation(parameter: ast.arg) -> str:
    node = parameter.annotation
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else dotted(node) if node is not None else ""


def _task_decorator(node) -> str:
    for decorator in node.decorator_list:
        parts = dotted(decorator.func if isinstance(decorator, ast.Call) else decorator).split(".")
        if parts[0] == "task" or parts[-1] in ("task", "task_group", "setup", "teardown"):
            return ".".join(parts[parts.index("task"):]) if "task" in parts else parts[-1]
    return ""


def _line(node: ast.AST) -> int:
    """The line a chained call is named on: `.saveAsTable(` rather than where the chain began."""
    return node.func.end_lineno if isinstance(node, ast.Call) else node.lineno


def _holes(value: str) -> str:
    """Values filled in at run time, in the form the SQL reader uses."""
    return _FILLED_IN.sub(HOLE, value)


def _file_tokens(value: str) -> List[str]:
    """The words of a command that name a file: `sql/load.sql` in "spark-sql -f sql/load.sql"."""
    found = []
    for word in _WORD.findall(value):
        ends = [match.end() for match in _EXTENSION.finditer(word) if match.start()]
        if ends:
            found.append(word[:ends[-1]])
    return found


def _place(form: str, where: object) -> str:
    """Delta and Iceberg take a table name where other formats take a path."""
    names = where.values if isinstance(where, Text) else ()
    return "table" if form in ("iceberg", "hudi", "?") and names and not any("/" in name for name in names) else "path"


def _formatted(value: str, given: list, named: Dict[str, object]) -> Optional[Text]:
    parts: List[Optional[Text]] = []
    position = last = 0
    for match in _FORMAT_FIELD.finditer(value):
        parts.append(Text((value[last:match.start()],)))
        key = match.group(1)
        index = int(key) if key.isdigit() else position if not key else None
        position += 1 if not key else 0
        found = named.get(key) if index is None else given[index] if index < len(given) else None
        parts.append(found if isinstance(found, Text) else None)
        last = match.end()
    return concat(parts + [Text((value[last:],))])


def _record(file: _File, item: Read) -> dict:
    return {"kind": item.kind, "name": item.name, "line": item.line, "quote": file.quote(item.line), "sure": item.sure,
            "dynamic": HOLE in (item.name.rsplit(".", 1)[-1] if item.kind == "table" else item.name)}


def module_values(tree: ast.Module, source: str) -> Tuple[Dict[str, object], Dict[int, Dict[str, object]]]:
    """(names a module defines that another file can use as text, the members of its classes)."""
    file = _File(tree, source)
    try:
        file.block([node for node in tree.body if isinstance(node, (ast.Assign, ast.AnnAssign, ast.ClassDef))], file.scope)
    except (_TooMuch, RecursionError):
        return {}, {}
    return {name: value for name, value in file.scope.items() if isinstance(value, (Text, Items, Mapping, Class, Instance))}, file.members


def dataflow(tree: ast.Module, source: str, given: Optional[Dict[str, object]] = None,
             members: Optional[Dict[int, Dict[str, object]]] = None) -> dict:
    """{"steps", "dags"} of one Python file, each only when there are some. `given` holds imported names
    with the values other files give them (`module_values`)."""
    if not _WORTH_READING.search(source):
        return {}
    file = _File(tree, source)
    file.scope.update(given or {})
    file.members.update(members or {})
    degraded = False
    try:
        file.run()
    except (_TooMuch, RecursionError):
        degraded = True
    task_names = {index: (task["dag"], task["id"]) for index, task in enumerate(file.tasks)}
    steps = []
    for step in file.steps:
        ops: Dict[str, Tuple[int, str]] = {}
        for op, line, quote in sorted(step["ops"], key=lambda item: item[1]):
            ops.setdefault(op, (line, quote))
        steps.append({"line": step["line"], "mode": step["mode"], "ops": [[op, *ops[op]] for op in sorted(ops)],
                      "reads": [_record(file, item) for item in sorted(step["reads"], key=lambda r: (r.line, r.kind, r.name))],
                      "writes": [_record(file, item) for item in step["writes"]],
                      **({"task": list(task_names[step["task"]])} if step["task"] is not None else {})})
    dags = []
    for index, dag in enumerate(file.dags):
        members = [i for i, task in enumerate(file.tasks) if task["dag"] == index]
        if not members:
            continue
        place, first = {}, {}
        for i in members:  # one task written in two branches of the code is still one task
            task = file.tasks[i]
            key = (task["id"], task["line"] if HOLE in task["id"] else 0)
            place[i] = first.setdefault(key, len(first))
        members = [next(i for i in members if place[i] == position) for position in range(len(first))]
        dags.append({"id": _holes(dag["id"].replace(THIS_NAME, "\0")).replace("\0", THIS_NAME), "line": dag["line"], "schedule": dag["schedule"], "number": index,
                     "tasks": [{key: file.tasks[i][key] for key in ("id", "line", "end", "operator", "files", "calls", "triggers")} for i in members],
                     "edges": sorted([a, b] for a, b in {(place[a], place[b]) for a, b in file.links if a in place and b in place} if a != b)})
    return {**({"steps": sorted(steps, key=lambda step: step["line"])} if steps else {}), **({"dags": dags} if dags else {}),
            **({"degraded": True} if degraded else {})}

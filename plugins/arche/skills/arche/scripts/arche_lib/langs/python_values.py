"""Values the data-flow reader (`python_dataflow`) carries from line to line, without running the code.

Text is the set of strings an expression can be, because a pipeline often takes its topic or table
name from a constant with an environment override: `os.environ.get("TOPIC", "orders")` is "orders"
unless someone sets it. Such text is not `sure`, and what is read from it is inferred. A part that
is only known at run time is `{}`, as in SQL templates."""
from __future__ import annotations

import ast
from typing import Dict, FrozenSet, List, NamedTuple, Optional, Tuple

HOLE = "{}"
MAX_TEXTS = 20
MAX_TEXT_CHARS = 200_000


class Text(NamedTuple):
    values: Tuple[str, ...]
    sure: bool = True


class Items(NamedTuple):
    """A list, tuple or set display, in order."""
    values: tuple


class Mapping(NamedTuple):
    """A dict display whose keys are constant strings."""
    values: Tuple[Tuple[str, object], ...]


class Session(NamedTuple):
    """A Spark session."""


class Read(NamedTuple):
    """One dataset read: `kind` is table, topic, topic_pattern or path."""
    kind: str
    name: str
    sure: bool
    line: int


class Reader(NamedTuple):
    stream: bool
    format: str = ""
    options: Tuple[Tuple[str, object], ...] = ()


class Frame(NamedTuple):
    """A DataFrame: what it was read from and what was done to it (`ops` holds (name, line, text))."""
    reads: FrozenSet[Read] = frozenset()
    ops: FrozenSet[Tuple[str, int, str]] = frozenset()


class Writer(NamedTuple):
    frame: Frame
    stream: bool
    format: str = ""
    options: Tuple[Tuple[str, object], ...] = ()
    table: object = None
    each: object = None


class Delta(NamedTuple):
    """A DeltaTable, and after `.merge(source)` the frame merged into it."""
    target: Read
    source: Optional[Frame] = None


class Function(NamedTuple):
    node: object
    owner: object = None  # the class it is a method of


class Class(NamedTuple):
    node: object


class Instance(NamedTuple):
    node: object


class Producer(NamedTuple):
    """A Kafka producer."""


class Consumer(NamedTuple):
    """A Kafka consumer."""


class Tasks(NamedTuple):
    """Airflow tasks by their position in the reader's task list."""
    ids: Tuple[int, ...]


class Dag(NamedTuple):
    index: int


class Label(NamedTuple):
    """An Airflow edge label: `a >> Label("no errors") >> b` links a to b."""


def text(*values: str, sure: bool = True) -> Optional[Text]:
    found = tuple(dict.fromkeys(value for value in values if len(value) <= MAX_TEXT_CHARS))
    return Text(found, sure and len(found) == 1) if found and len(found) <= MAX_TEXTS else None


def concat(parts: List[Optional[Text]]) -> Optional[Text]:
    """Every combination of the parts; a part that is not text is a hole."""
    values, sure = [""], True
    for part in parts:
        part = part if isinstance(part, Text) else Text((HOLE,))
        values = [left + right for left in values for right in part.values]
        sure = sure and part.sure
        if len(values) > MAX_TEXTS:
            return None
    return text(*values, sure=sure)


def either(one: object, other: object) -> object:
    """The value after a branch that may or may not have been taken."""
    if one == other or other is None:
        return one
    if one is None:
        return other
    if isinstance(one, Text) and isinstance(other, Text):
        return text(*one.values, *other.values, sure=False)
    if isinstance(one, Frame) and isinstance(other, Frame):
        return merge(one, other)
    if isinstance(one, Tasks) and isinstance(other, Tasks):
        return Tasks(tuple(dict.fromkeys(one.ids + other.ids)))
    if isinstance(one, Writer) and isinstance(other, Writer):
        return other._replace(frame=merge(one.frame, other.frame))
    return other


def merge(*frames: Frame) -> Frame:
    return Frame(frozenset().union(*(f.reads for f in frames)), frozenset().union(*(f.ops for f in frames)))


def join_scopes(before: Dict[str, object], after: Dict[str, object]) -> Dict[str, object]:
    return {name: either(before.get(name), after.get(name)) for name in {**before, **after}}


def dotted(node: ast.AST) -> str:
    """`a.b.c` for a chain of plain names, else ""."""
    names: List[str] = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    return ".".join(reversed(names + [node.id])) if isinstance(node, ast.Name) else ""

"""Table and column names as people read them.

Arche writes a name part chosen at run time (a template such as `{{ params.schema }}`, or the schema a dbt
target picks) as `{}` in its ids: `{}.ledger`, `{}_marts.orders`. Ids keep that form; reports and comments
show it as a template, `{{…}}`, and say once what it means."""
from __future__ import annotations

TEMPLATE = "{{…}}"


def display(name: str) -> str:
    """The name with every run-time part shown as a template."""
    return name.replace("{}", TEMPLATE)


def has_run_time_part(name: str) -> bool:
    return "{}" in name

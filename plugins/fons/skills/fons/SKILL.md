---
name: fons
description: Look at and query the person's registered data sources (CSV/Parquet files, Postgres, MySQL, SQLite, DuckDB, Redshift, Trino or Presto including Hive tables, Snowflake, Spark) read-only with the fons command line. Use when they ask what is in a table, how many rows match, or to compare numbers across sources. Examples include “등록한 데이터 보여 줘” and “demo_plans에서 요금제별 인원을 세 줘”.
---

# fons

fons is a command-line program that reads the data sources the person registered with it,
read-only. You run it in the shell.

## Before the first query

Run `fons version`. If the command is not found, tell the person that fons is a separate
program that must already be on their computer, and that the fons project's own
[install guide](https://github.com/Meerkatia/fons#install) covers Linux and macOS. Suggest checking PATH if already installed. Do not try to get it yourself.

If `fons ls` shows no sources, tell the person that they need to register one with fons
first. Registering is their step, because a source can refer to a password.

If the source list is empty, link the [sample CSV](https://github.com/Meerkatia/fons#fons).
Explain that a project source appears only in its project context. Ask the user
to run `fons ls` there and retry the question. Never ask them to paste credentials.
For a bare invocation with sources available, offer to describe a table or count
rows and wait for their choice before reading records. Reply in their language.

## Steps

Each command's output goes into the conversation, so run few commands.

1. `fons ls` shows each source's name and kind. Skip it if you already know the name.
   `redshift`, `trino`, `presto`, `snowflake` and `spark` sources run remotely.
2. `fons tables <source>` lists tables with row estimates, or a file source's columns. For a
   large remote catalog add the schema: `fons tables <source>.<schema>`.
3. For a table's columns, `fons sql "describe <source>.<schema>.<table>"`. Check column
   names this way instead of guessing.
4. `fons peek <source>.<schema>.<table> -n 5` only when the shape of the values matters.
5. `fons sql "<one SELECT>"`:
   - Local kinds and files: DuckDB SQL, tables named `<source>.<schema>.<table>`, file
     sources by `<source>`. One query can join several local sources.
   - Remote kinds: `fons sql --on <source> "<query>"` in that engine's own SQL, with
     `<schema>.<table>` names and no source prefix. A remote query cannot join a local source.
   - Add `--format csv` or `--format json` when you need to read the result exactly.
6. Aggregate in SQL instead of pulling rows. Output stops at 1,000 rows, and sensitive-looking
   columns print as `•••` with a `masked:` line. Say when a result was cut or masked.
7. A message starting `policy of source ...` is the person's rule (allowed tables, masked
   columns, scan limit). Follow it: pick allowed tables, select masked columns only as they
   are, filter on partitions. Do not try to get around it; tell the person what it blocked.

## Never

- Pass `--no-mask`, or ask for or print credentials. Sources refer to environment variables,
  and fons reads them itself.
- Use any fons command other than the ones in the steps above, or try to write, create or
  change anything. fons refuses anything but a SELECT, and the person did not ask for it.

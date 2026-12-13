# Evaluate

Censor reads a project and grades it, with evidence for each check and a fix for
each failure. It never runs a pipeline and never writes to what it audits; its
only output is under `.arsenal/censor/`. That makes it safe to run at any time,
including on someone else's project.

Censor is a separate package. If `arsenal eval` prints an install hint, install
it on the same machine: ask the person to add Censor (the README's install table has the line).

## 1. Grade the project

Run in the project directory (the one with `arsenal.yaml`):

```bash
censor audit . --lang ko                  # quick: reads the project files only
censor audit . --tier standard --lang ko  # also reads run state and the data written
```

`arsenal eval . --tier standard` is the same command. Use `quick` before the
first run, `standard` once the pipeline has run at least once.

Read the JSON on stdout, not the summary on stderr. Exit code:

| Code | Meaning | What to do |
|---|---|---|
| 0 | no failed check | report the grade and any warnings |
| 1 | at least one failed check | fix (step 2), then rerun |
| 2 | Censor could not run or read the target | read the error; usually a wrong path or a missing install |

Dimensions on `quick`: correctness, quality guards, security, operability,
agent readiness. `standard` adds reliability, freshness and data health.
The JSON has `score`, `grade` and a `checks` list; each check has `id`,
`status` (`pass`, `warn`, `fail`, `na`), `evidence` and a `fix`. A freshly
scaffolded recipe exits 1 (no validation rules yet); that is the starting point,
not a broken install.

## 2. Turn failures into fixes

Work through failed checks first, then warnings. For each one, tell the person
what the check found, in their words, and which file the fix goes in. Typical
fixes and the guide that covers them:

| Finding | Fix | Guide |
|---|---|---|
| no validation, no contract | add rules or a `contract:` block | trust |
| secret in a spec or URL | move it to an environment variable | operate |
| output older than the limit | find why the schedule stopped | operate, doctor |
| rows set aside (DLQ) | look at them, fix the rule or the source | trust |
| key not unique, column all NULL | fix the transform or the key | transform |

The `agent.*` checks look for Claude Code files today (`CLAUDE.md`, the plugin,
permission rules). If the person works with another agent, say that these
checks do not apply to it rather than adding Claude files they will not use.

Change one thing, rerun the pipeline if the fix touched data, then audit again.
Do not edit a spec only to make a check pass when the data underneath is still
wrong; say so instead.

## 3. Freshness needs a limit

Without a limit, a last success older than a week only warns. Ask the person how
old is too old, and pass it:

```bash
censor audit . --tier standard --max-age-hours 26
```

For a daily job, 26 hours leaves room for a late run.

## 4. A dataset without a project

```bash
censor audit --files 'data/clean/*.parquet' --key id --time-column created_at
censor audit --duckdb .arsenal/dataset.duckdb --table published --key id
censor audit --table public.orders --postgres-dsn-env PG_DSN --key id --max-age-hours 24
```

`--key` is the column (or columns, comma-separated) that should identify a row.
Ask for it if it is not obvious; a wrong key reports false duplicates. The
Postgres DSN is read from the named variable and never printed.

Over 2,000 files, 5 GB or 50 million rows, the data-health checks are skipped
and the report says so. Then choose one of `--sample 1%`, `--since <date>`
(with `--time-column`) or `--full`, and tell the person which one was used. A
sample that finds no duplicate only warns; it does not prove there are none.

## 5. Compare before and after

```bash
censor report                      # grade history for this project
censor compare <run_a> <run_b>     # checks whose status changed
```

Run ids are in `censor report`. Use `compare` after a fix to show that the
failure went away and nothing else broke.

## Done when

- `censor audit . --tier standard` exits 0, or every remaining failure has been
  explained to the person with the reason it is left.
- The report under `.arsenal/censor/` exists and the person knows where.
- After a fix, `censor compare` shows the fixed check changed and no other check
  went from pass to fail.

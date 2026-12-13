# Ask

For a folder published with `arsenal dataset apply`, read `arsenal status` for
coverage, look at the published snapshot with
`arsenal peek '.arsenal/dataset.duckdb:published'` and query it with
`arsenal query "ATTACH '.arsenal/dataset.duckdb' AS ds (READ_ONLY); SELECT count(*) FROM ds.published"`.

The person asks in words and gets an answer in words, with the number, how it
was computed, and what it does not include. You write the SQL; they do not
need to see it unless they ask.

## 1. Know the table before answering

```bash
arsenal peek './data/clean/*.parquet'
arsenal query "SELECT status, count(*) FROM './data/clean/*.parquet' GROUP BY 1"
```

`arsenal peek` gives each column's type, class, share of NULLs, min and max
(numbers and dates only) and five sample rows with personal values shown as
`***`. Read it for the things that change an answer: the date range actually
present, NULLs in the column being summed, a status column with a "cancelled"
value. Raw rows go through `arsenal peek` only; `arsenal query` is for
aggregates (`count`, `sum`, `GROUP BY`). Never ask peek to reveal masked values:
that switch is for a person at their own terminal, not for you.

Where the data is:

| Output | Query it as |
|---|---|
| Parquet files | `'./data/clean/*.parquet'` |
| DuckDB sink | `arsenal peek 'warehouse.duckdb:orders'`; `ATTACH 'warehouse.duckdb' AS w (READ_ONLY); SELECT ... FROM w.orders` |
| Postgres sink | The database's own client; `arsenal query` does not connect to it |

Prefer the cleaned output over the raw collection when both exist.

## 2. Pin down the question

Words are looser than data. Settle the ambiguity that would change the number,
by looking first and asking only if the data cannot decide:

- **Which period?** "Last month" against today's date, in which timezone.
- **Which rows count?** Cancelled, refunded, test, internal.
- **Which measure?** "Sales" as order count, gross amount, or net.
- **Per what?** One row per order, per line item, per customer.

If there is one reasonable reading, use it and say which one you used. If two
readings give different answers, give both numbers rather than guessing.

## 3. Run it

```bash
arsenal query "
  SELECT customer, count(*) AS orders, sum(amount) AS revenue
  FROM './data/clean/*.parquet'
  WHERE order_date >= DATE '2026-10-01' AND order_date < DATE '2026-11-01'
  GROUP BY ALL ORDER BY revenue DESC LIMIT 10"
```

Useful shapes:

| Asked | SQL shape |
|---|---|
| Total, average, how many | `count(*)`, `sum(x)`, `avg(x)`, `count(DISTINCT x)` |
| By category | `GROUP BY ALL ORDER BY ... DESC` |
| Over time | `date_trunc('month', d)`, then `GROUP BY ALL ORDER BY 1` |
| Top N | `ORDER BY x DESC LIMIT n` |
| Share of total | `x / sum(x) OVER ()` |
| Change from the previous period | `x - lag(x) OVER (ORDER BY period)` |
| In one set but not the other | `LEFT JOIN ... WHERE other.key IS NULL` |
| Looks like a duplicate | `GROUP BY key HAVING count(*) > 1` |

## 4. Check the answer before saying it

- Does the total equal the sum of its parts? Run the ungrouped total too.
- How many rows were excluded by the filter, and how many had NULL in the
  measured column? `sum` skips NULLs without saying so.
- Does the result cover the whole period asked for, or does the data stop
  earlier?
- Is one value the person knows by heart right?

## 5. Answer

Lead with the answer. Then the basis in one line. Then the caveat, if any.

> 10월 매출은 **3억 4,120만 원**입니다 (주문 1,284건).
> 취소된 주문 41건은 뺐고, 주문일 기준입니다.
> 금액이 비어 있는 주문이 6건 있어 합계에 들어가지 않았습니다.

A small table when the answer is a list. The SQL only if they ask how.

To hand over a file:

```bash
arsenal query "SELECT ..." --format csv > answer.csv      # table | csv | jsonl
```

## When the question keeps coming back

A question asked every week should become a saved transform so the answer is a
file that refreshes with the pipeline: write it as a `sql:` step (see
`transform`) and add it to `arsenal.yaml`.

## Limits

- Answers come from what was collected. Say when the data is older than the
  question: `pugio status collect.yaml --cost` shows the last completion time.
- If the needed column does not exist, say so. Do not approximate it from
  another column without saying that is what you did.

## A question interface for others, or comparing models

You answer questions by writing the SQL yourself. Use Augur (experimental, `de-augur`)
only when the person wants something else: a command other people or a local
model can ask in plain words, or a measurement of how well a model writes SQL
for this data.

```bash
augur index sources.yaml                    # {tables: {orders: './data/clean/*.parquet'}}
augur ask "How many orders are paid?" --provider local --model <model-id>
augur eval cases.yaml --provider local --model <model-id>
augur report                                 # runs side by side, by provider and model
```

`<model-id>` is the id the local server lists (rapid-mlx, Ollama, LM Studio);
the server address is `AUGUR_LOCAL_BASE_URL` (default: port 8000 on this machine, path `/v1`).
With `--provider local` nothing leaves the machine and no key is needed. For
`anthropic` or `openai`, the key comes from `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`
or `augur auth set`; never pass it as an argument.

Augur runs only one SELECT, inside the catalog folders. A case file lists a
question, its golden SQL and the tables retrieval must find; `augur eval`
classifies each miss (retrieval, hallucinated column, wrong result, ...). Report
the counts per failure mode, not a single score.

To measure cost and reliability too, route the `anthropic` or `openai` calls
through Cloudflare AI Gateway and score the run on four axes:

```bash
export AUGUR_AI_GATEWAY=<account_id>/<gateway_id>   # token in CF_AIG_TOKEN
augur eval cases.yaml --provider anthropic --run-id baseline
augur scorecard baseline --fons-audit ~/.local/state/fons/audit.jsonl --libra diff.json
```

Without `AUGUR_AI_GATEWAY` the calls go straight to the provider as before.
`--provider workers-ai` runs a Cloudflare Workers AI model through the same
gateway (token with Workers AI Read in `CF_WORKERS_AI_TOKEN` or `CLOUDFLARE_API_TOKEN`).
`augur scorecard` reads the gateway logs with `CLOUDFLARE_API_TOKEN` (AI Gateway
Read), or from `--gateway-logs <file>`; without either it scores the eval only.

## Done when

- The answer states the number, how it was computed, and what it leaves out
  (filters, NULLs, the date range present).
- The SQL behind it ran with `arsenal query` and its result is the number given.

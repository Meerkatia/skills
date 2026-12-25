#!/usr/bin/env python3
"""guardmeerkat prove: replay what a stranger can do to your database, on your own computer.

The code scan says a policy *looks* open. This asks the database itself. Against the local
Supabase stack (`supabase start`, which applies your migrations), it acts as two strangers:

  anon      a visitor with only the anon key that ships in your frontend
  stranger  a freshly signed-up user who owns nothing

and, for every table and view, tries to read, change, delete and add rows the way the Data API
would (same roles, same JWT claims, same Row Level Security). Each attempt runs inside one
transaction that is always rolled back, so nothing is kept; tables that are empty get one
made-up row first (also rolled back) so there is something to reach. The result is a proof you
can paste into an issue: "anon deleted 3 of 3 rows of reservations", plus the scanner finding
it confirms.

Only a database on this computer is accepted (127.0.0.1, localhost, ::1, a Unix socket, or the
supabase_db container). For a deployed app, use liveprobe (read-only, needs --i-own-this).

Usage:
  python3 prove.py [PATH] [--db-url URL] [--container NAME] [--schema public]
                   [--json OUT.json] [--baseline BEFORE.json] [--quiet]

It talks to Postgres through `psql` if it is installed, otherwise through
`docker exec <supabase_db_...> psql`. Python standard library only.

Exit codes: 0 = nothing proven, 1 = a stranger could reach data, 2 = could not run.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"   # supabase start's database
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", ""}
ACTIONS = ("read", "update", "delete", "insert")
DB_RULES = {"PF004", "PF005", "PF023"}   # scanner rules about what the database lets a stranger do
NOTICE = re.compile(r"NOTICE:\s+(\{.*\})\s*$")

# One transaction, always rolled back. Each attempt also runs in its own sub-transaction that is
# undone right after it is counted, so a delete cannot hide rows from the next attempt.
SQL = r"""
\set ON_ERROR_STOP 1
BEGIN;
SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '3s';
DO $gm$
DECLARE
  schemas text[] := :'schemas';
  t record; total bigint; n bigint; col text; cols text; vals text; stmt text;
  triggers_off boolean := false; seeded boolean;
  actor text; actor_role text; claims text; sub text; act text;
  actors text[] := ARRAY['anon', 'stranger'];
  owner_col text; owner_val text; sc record; newval text; expr text;
BEGIN
  -- Keep triggers (emails, webhooks, audit rows) from firing, where this role may say so.
  BEGIN
    SET LOCAL session_replication_role = replica;
    triggers_off := true;
  EXCEPTION WHEN OTHERS THEN triggers_off := false;
  END;
  RAISE NOTICE '%', json_build_object('kind', 'meta', 'user', current_user, 'triggers_off', triggers_off,
    'anon', exists (select 1 from pg_roles where rolname = 'anon'),
    'authenticated', exists (select 1 from pg_roles where rolname = 'authenticated'),
    'can_be_anon', pg_has_role(current_user, 'anon', 'USAGE') OR (select rolsuper from pg_roles where rolname = current_user))::text;

  FOR t IN
    SELECT c.oid, s.nspname AS sch, c.relname AS rel, c.relkind AS kind, c.relrowsecurity AS rls
    FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace
    WHERE s.nspname = ANY (schemas) AND c.relkind IN ('r', 'p', 'v', 'm')
    ORDER BY 2, 3
  LOOP
    BEGIN
      EXECUTE format('SELECT count(*) FROM %I.%I', t.sch, t.rel) INTO total;
    EXCEPTION WHEN OTHERS THEN total := NULL;
    END;
    -- a value for every column that needs one, so a made-up row can be written
    SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum),
           string_agg(CASE
             WHEN a.atttypid = 'uuid'::regtype THEN 'gen_random_uuid()'
             WHEN a.atttypid IN ('int2'::regtype, 'int4'::regtype, 'int8'::regtype, 'numeric'::regtype, 'float4'::regtype, 'float8'::regtype) THEN '1'
             WHEN a.atttypid = 'bool'::regtype THEN 'false'
             WHEN a.atttypid IN ('timestamptz'::regtype, 'timestamp'::regtype, 'date'::regtype) THEN 'now()'
             WHEN a.atttypid IN ('json'::regtype, 'jsonb'::regtype) THEN quote_literal('{}') || '::' || format_type(a.atttypid, a.atttypmod)
             WHEN EXISTS (SELECT 1 FROM pg_enum e WHERE e.enumtypid = a.atttypid) THEN
               quote_literal((SELECT e.enumlabel FROM pg_enum e WHERE e.enumtypid = a.atttypid ORDER BY e.enumsortorder LIMIT 1)) || '::' || format_type(a.atttypid, a.atttypmod)
             ELSE quote_literal('gm-probe') || '::' || format_type(a.atttypid, a.atttypmod)
           END, ', ' ORDER BY a.attnum)
      INTO cols, vals
      FROM pg_attribute a
      WHERE a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attnotnull
        AND NOT a.atthasdef AND a.attidentity = '' AND a.attgenerated = '';
    stmt := CASE WHEN cols IS NULL THEN format('INSERT INTO %I.%I DEFAULT VALUES', t.sch, t.rel)
                 ELSE format('INSERT INTO %I.%I (%s) VALUES (%s)', t.sch, t.rel, cols, vals) END;
    seeded := false;
    IF t.kind IN ('r', 'p') AND total = 0 THEN
      BEGIN
        EXECUTE stmt;
        seeded := true;
      EXCEPTION WHEN OTHERS THEN seeded := false;
      END;
    END IF;
    SELECT quote_ident(a.attname) INTO col FROM pg_attribute a
      WHERE a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attidentity = '' AND a.attgenerated = ''
      ORDER BY a.attnum LIMIT 1;
    RAISE NOTICE '%', json_build_object('kind', 'table', 'schema', t.sch, 'table', t.rel,
      'view', t.kind IN ('v', 'm'), 'rls', t.rls, 'rows', total, 'seeded', seeded,
      'columns', (SELECT json_agg(a.attname ORDER BY a.attnum) FROM pg_attribute a
                  WHERE a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped))::text;

    FOREACH actor IN ARRAY actors LOOP
      sub := CASE WHEN actor = 'anon' THEN '' ELSE gen_random_uuid()::text END;
      actor_role := CASE WHEN actor = 'anon' THEN 'anon' ELSE 'authenticated' END;
      claims := CASE WHEN actor = 'anon' THEN json_build_object('role', 'anon')::text
                ELSE json_build_object('role', 'authenticated', 'aud', 'authenticated', 'sub', sub,
                                       'email', 'stranger@example.invalid')::text END;
      FOREACH act IN ARRAY ARRAY['read', 'update', 'delete', 'insert'] LOOP
        CONTINUE WHEN t.kind IN ('v', 'm') AND act <> 'read';
        CONTINUE WHEN act = 'update' AND col IS NULL;
        BEGIN
          PERFORM set_config('role', actor_role, true);
          PERFORM set_config('request.jwt.claims', claims, true);
          PERFORM set_config('request.jwt.claim.sub', sub, true);
          PERFORM set_config('request.jwt.claim.role', actor_role, true);
          IF act = 'read' THEN
            EXECUTE format('SELECT count(*) FROM %I.%I', t.sch, t.rel) INTO n;
          ELSE
            EXECUTE CASE act
              WHEN 'update' THEN format('UPDATE %I.%I SET %s = %s', t.sch, t.rel, col, col)
              WHEN 'delete' THEN format('DELETE FROM %I.%I', t.sch, t.rel)
              ELSE stmt END;
            GET DIAGNOSTICS n = ROW_COUNT;
          END IF;
          RAISE NOTICE '%', json_build_object('kind', 'try', 'schema', t.sch, 'table', t.rel, 'actor', actor,
            'action', act, 'status', 'ok', 'rows', n)::text;
          RAISE EXCEPTION 'gm-undo';
        EXCEPTION WHEN OTHERS THEN
          IF SQLERRM <> 'gm-undo' THEN
            RAISE NOTICE '%', json_build_object('kind', 'try', 'schema', t.sch, 'table', t.rel, 'actor', actor,
              'action', act, 'status', 'error', 'code', SQLSTATE, 'message', left(SQLERRM, 200))::text;
          END IF;
        END;
      END LOOP;
    END LOOP;

    -- The owner of a row changing a column they should not decide: their role, plan, credits,
    -- an invoice's status or amount. Set it to another value already in the table where there is one.
    CONTINUE WHEN t.kind NOT IN ('r', 'p');
    owner_col := NULL; owner_val := NULL;
    SELECT quote_ident(a.attname) INTO owner_col FROM pg_attribute a
      WHERE a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.atttypid = 'uuid'::regtype
        AND (a.attname IN ('user_id', 'owner_id', 'profile_id', 'created_by', 'author_id', 'account_id', 'member_id')
             OR (a.attname = 'id' AND t.rel ~* '^(profiles?|users?|accounts?|members?|customers?)$'))
      ORDER BY a.attname = 'id', a.attnum LIMIT 1;
    CONTINUE WHEN owner_col IS NULL;
    EXECUTE format('SELECT %s::text FROM %I.%I WHERE %s IS NOT NULL LIMIT 1', owner_col, t.sch, t.rel, owner_col) INTO owner_val;
    CONTINUE WHEN owner_val IS NULL;
    FOR sc IN
      SELECT a.attname, quote_ident(a.attname) AS q, a.atttypid, format_type(a.atttypid, a.atttypmod) AS typ FROM pg_attribute a
      WHERE a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = '' AND a.attidentity = ''
        AND a.attname ~* '^(role|roles|user_role|is_admin|admin|is_staff|is_superuser|plan|tier|subscription_(tier|plan|status)|credits?|balance|status|payment_status|paid|is_paid|amount(_cents)?|price(_cents)?|total(_cents)?|is_verified|verified|approved|is_approved|is_premium|premium)$'
      ORDER BY a.attnum
    LOOP
      EXECUTE format('SELECT x.%s::text FROM %I.%I x WHERE x.%s IS NOT NULL AND x.%s IS DISTINCT FROM (SELECT y.%s FROM %I.%I y WHERE y.%s = %L::uuid LIMIT 1) LIMIT 1',
                     sc.q, t.sch, t.rel, sc.q, sc.q, sc.q, t.sch, t.rel, owner_col, owner_val) INTO newval;
      expr := CASE
        WHEN newval IS NOT NULL THEN quote_literal(newval) || '::' || sc.typ
        WHEN sc.atttypid = 'bool'::regtype THEN 'NOT coalesce(' || sc.q || ', false)'
        WHEN sc.atttypid IN ('int2'::regtype, 'int4'::regtype, 'int8'::regtype, 'numeric'::regtype, 'float4'::regtype, 'float8'::regtype)
          THEN 'CASE WHEN ' || sc.q || ' = 0 THEN 1 ELSE 0 END'
        ELSE quote_literal('admin') || '::' || sc.typ END;
      BEGIN
        PERFORM set_config('role', 'authenticated', true);
        PERFORM set_config('request.jwt.claims', json_build_object('role', 'authenticated', 'aud', 'authenticated', 'sub', owner_val)::text, true);
        PERFORM set_config('request.jwt.claim.sub', owner_val, true);
        PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
        EXECUTE format('UPDATE %I.%I SET %s = %s WHERE %s = %L::uuid', t.sch, t.rel, sc.q, expr, owner_col, owner_val);
        GET DIAGNOSTICS n = ROW_COUNT;
        RAISE NOTICE '%', json_build_object('kind', 'try', 'schema', t.sch, 'table', t.rel, 'actor', 'owner',
          'action', 'own:' || sc.attname, 'status', 'ok', 'rows', n, 'to', left(coalesce(newval, expr), 40))::text;
        RAISE EXCEPTION 'gm-undo';
      EXCEPTION WHEN OTHERS THEN
        IF SQLERRM <> 'gm-undo' THEN
          RAISE NOTICE '%', json_build_object('kind', 'try', 'schema', t.sch, 'table', t.rel, 'actor', 'owner',
            'action', 'own:' || sc.attname, 'status', 'error', 'code', SQLSTATE, 'message', left(SQLERRM, 200))::text;
        END IF;
      END;
    END LOOP;
  END LOOP;
END
$gm$;
ROLLBACK;
"""


def is_local(url: str) -> bool:
    try:
        u = urlparse(url)
    except ValueError:
        return False
    if u.scheme not in ("postgres", "postgresql"):
        return False
    host = (u.hostname or "").lower()
    if host.startswith("/"):
        return True
    # a ?host=/path query means a Unix socket
    if not host and "host=" in (u.query or ""):
        return (u.query.split("host=", 1)[1].split("&", 1)[0]).startswith("/")
    return host in LOCAL_HOSTS


def find_container() -> str | None:
    if not shutil.which("docker"):
        return None
    try:
        out = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    names = [n for n in out.stdout.split() if n.startswith("supabase_db_")]
    return names[0] if len(names) == 1 else None


def runner(db_url: str | None, container: str | None) -> tuple[list[str] | None, str]:
    """The psql command to use, and a description of where it points (or why there is none)."""
    if container:
        return (["docker", "exec", "-i", container, "psql", "-U", "postgres", "-X", "-q", "-A", "-t"], f"container {container}")
    url = db_url or DEFAULT_URL
    if not is_local(url):
        return None, ("prove only runs against a database on this computer (supabase start). "
                      "For a deployed app, use liveprobe, which is read-only.")
    if shutil.which("psql"):
        return (["psql", url, "-X", "-q", "-A", "-t"], "local database " + re.sub(r"//[^@/]*@", "//", url))
    if db_url is None:
        found = find_container()
        if found:
            return runner(None, found)
    return None, "psql is not installed and no running supabase_db container was found (run `supabase start`)"


def probe(cmd: list[str], schemas: list[str]) -> tuple[list[dict], str]:
    lit = "{" + ",".join('"' + s.replace('"', "") + '"' for s in schemas) + "}"
    sql = SQL.replace(":'schemas'", "'" + lit.replace("'", "''") + "'")
    try:
        p = subprocess.run(cmd + ["-f", "-"], input=sql, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as e:
        return [], str(e)
    rows = []
    for line in (p.stderr + "\n" + p.stdout).splitlines():
        m = NOTICE.search(line)
        if m:
            try:
                rows.append(json.loads(m.group(1)))
            except ValueError:
                pass
    err = "" if p.returncode == 0 else (p.stderr.strip().splitlines() or ["psql failed"])[-1]
    return rows, err


def _heuristics():
    sys.path.insert(0, HERE)
    import scan as scanner   # the same folder's scan.py: one idea of "personal data" for both tools
    return scanner


def personal(t: dict) -> bool:
    """Does this table or view look like it holds people's data (by its name or its columns)?"""
    sc = _heuristics()
    cols = t.get("columns") or []
    return bool(sc.SENSITIVE_TABLE.search(t["table"]) or any(sc.SENSITIVE_COL.search(c) for c in cols))


def public_form(t: dict) -> bool:
    return bool(_heuristics().PUBLIC_FORM.search(t["table"]))


def verdicts(rows: list[dict]) -> dict:
    """Turn raw attempts into one entry per table: what each actor managed to do."""
    tables: dict[str, dict] = {}
    for r in rows:
        if r.get("kind") not in ("table", "try"):
            continue
        key = f"{r['schema']}.{r['table']}"
        if r["kind"] == "table":
            tables[key] = {"schema": r["schema"], "table": r["table"], "view": r["view"], "rls": r["rls"],
                           "rows": r["rows"], "seeded": r["seeded"], "columns": r.get("columns") or [],
                           "anon": {}, "stranger": {}, "owner": {}}
        elif r["kind"] == "try" and key in tables:
            if r["status"] == "ok":
                res = {"done": r["rows"]}
                if "to" in r:
                    res["to"] = r["to"]
            elif r["code"] == "42501" and "row-level security" in r["message"]:
                res = {"blocked": "row level security"}
            elif r["code"] == "42501":
                res = {"blocked": "not granted"}
            else:
                res = {"untested": r["message"]}
            tables[key][r["actor"]][r["action"]] = res
    for t in tables.values():
        t["reachable"] = (t["rows"] or 0) + (1 if t["seeded"] else 0)
        t["proven"] = []
        for actor in ("anon", "stranger", "owner"):
            for act, res in t[actor].items():
                if res.get("done", 0) > 0 or (act == "insert" and "done" in res):
                    t["proven"].append((actor, act))
        t["severity"] = severity(t)
    return tables


def severity(t: dict) -> str:
    """critical/high/medium: report it. low: usually intended, listed once. "": nothing reached."""
    p = set(t["proven"])
    if not p:
        return ""
    if any(("anon", a) in p for a in ("update", "delete")):
        return "critical"
    if any(("stranger", a) in p for a in ("update", "delete")) or any(a == "owner" for a, _ in p):
        return "high"
    reads = ("anon", "read") in p or ("stranger", "read") in p
    if reads and personal(t):
        return "high" if ("anon", "read") in p else "medium"
    if ("anon", "insert") in p and not public_form(t):
        return "medium"
    return "low"


def describe(t: dict, actor: str, only_done: bool = False) -> str:
    parts = []
    for act, res in t[actor].items():
        if only_done and not (res.get("done") or (act == "insert" and "done" in res)):
            continue
        if act.startswith("own:"):
            col = act[4:]
            if res.get("done"):
                parts.append(f"changed `{col}` on their own row (to {res.get('to', '?')!s})")
            elif "blocked" in res:
                parts.append(f"`{col}`: blocked ({res['blocked']})")
            elif "done" in res:
                parts.append(f"`{col}`: 0 rows")
            else:
                parts.append(f"`{col}`: not tested ({res['untested'][:60]})")
            continue
        if "done" in res:
            n = res["done"]
            if act == "insert":
                parts.append("added a row")
            elif n:
                verb = {"read": "read", "update": "changed", "delete": "deleted"}[act]
                parts.append(f"{verb} {n} of {t['reachable']} row{'s' if t['reachable'] != 1 else ''}")
            else:
                parts.append(f"{act}: 0 rows")
        elif "blocked" in res:
            parts.append(f"{act}: blocked ({res['blocked']})")
        else:
            parts.append(f"{act}: not tested ({res['untested'][:60]})")
    return " · ".join(parts)


WHO = {"anon": "Anyone with your anon key", "stranger": "Any signed-in stranger", "owner": "A signed-in user"}
REQUEST = {"read": "GET", "update": "PATCH", "delete": "DELETE", "insert": "POST"}


def headline(t: dict) -> str:
    name = f"`{t['table']}`" if t["schema"] == "public" else f"`{t['schema']}.{t['table']}`"
    p = t["proven"]
    for actor in ("anon", "stranger"):
        acts = [a for who, a in p if who == actor]
        if acts:
            words = {"read": "read", "update": "change", "delete": "delete", "insert": "add"}
            verbs = [words[a] for a in ACTIONS if a in acts]
            verb = verbs[0] if len(verbs) == 1 else ", ".join(verbs[:-1]) + " and " + verbs[-1]
            return f"{WHO[actor]} can {verb} {'rows to' if verbs == ['add'] else 'rows of'} {name}"
    cols = ", ".join(f"`{a[4:]}`" for who, a in p if who == "owner")
    return f"A signed-in user can set {cols} on their own row of {name}"


def scanner_matches(path: str | None) -> dict[str, list[dict]]:
    """Scanner findings that name a table, so a proof can say which lead it confirms."""
    if not path:
        return {}
    sys.path.insert(0, HERE)
    try:
        import scan as scanner   # the same folder's scan.py
        findings, _ = scanner.scan(os.path.abspath(path))
    except Exception:            # a proof does not depend on the scan
        return {}
    out: dict[str, list[dict]] = {}
    for f in findings:
        if f.rule in DB_RULES:
            names = set(re.findall(r"`(?:public\.)?([A-Za-z0-9_]+)`", f.title))
            m = re.search(r"views without security_invoker:\s*(.+)", f.evidence or "")
            if m:
                names |= {n.strip().split(".")[-1] for n in m.group(1).split(",")}
            for name in names:
                out.setdefault(name, []).append({"rule": f.rule, "fingerprint": f.fingerprint, "file": f.file, "line": f.line})
    return out


def render(tables: dict, where: str, meta: dict, matches: dict) -> str:
    proven = sorted((t for t in tables.values() if t["proven"]),
                    key=lambda t: (["critical", "high", "medium", "low"].index(t["severity"]), t["table"]))
    serious = [t for t in proven if t["severity"] != "low"]
    out = [f"## Guardmeerkat proof: {'PROVEN' if serious else 'NOTHING PROVEN'}",
           f"Ran against the {where}. Every attempt was rolled back; nothing was kept."]
    if not meta.get("triggers_off"):
        out.append("Triggers could not be switched off for this role, so they ran inside the rolled-back transaction.")
    for n, t in enumerate(serious, 1):
        out.append(f"\n{n}. {headline(t)}   [{t['severity']}]")
        for actor in ("anon", "stranger", "owner"):
            if any(a == actor for a, _ in t["proven"]):
                out.append(f"   {actor}: {describe(t, actor)}")
        if t["seeded"]:
            out.append("   The table was empty, so one made-up row was added first (rolled back with the rest).")
        for m in matches.get(t["table"], []):
            out.append(f"   confirms {m['rule']} #{m['fingerprint']}  ({m['file']}:{m['line']})")
        order = {"delete": 0, "update": 1, "insert": 2, "read": 3}
        actor, act = min(t["proven"], key=lambda p: (p[0] == "owner", p[0] != "anon", order.get(p[1], 9)))
        if actor == "owner":
            out.append(f"   Same thing over the Data API: PATCH /rest/v1/{t['table']} on their own row, with their own session.")
        else:
            out.append(f"   Same thing over the Data API: {REQUEST[act]} /rest/v1/{t['table']} with the "
                       f"{'anon key' if actor == 'anon' else 'session of any new account'}.")
    low = [t for t in proven if t["severity"] == "low"]
    if low:
        out.append(f"\nOpen, and usually on purpose ({len(low)}): public content anyone may read, forms anyone may fill in, "
                   "rows a user adds for themselves. Say so on purpose if that is the design:")
        for t in low:
            out.append(f"   · {t['table']}: " + "; ".join(f"{a} {describe(t, a, True)}" for a in ("anon", "stranger", "owner")
                                                           if any(x == a for x, _ in t["proven"])))
    safe = [t for t in tables.values() if not t["proven"]]
    if safe:
        out.append(f"\nNobody from outside got in ({len(safe)}): " + ", ".join(t["table"] for t in safe))
    gaps = [(t["table"], a, act) for t in tables.values() for a in ("anon", "stranger", "owner")
            for act, r in t[a].items() if "untested" in r]
    if gaps:
        out.append(f"\nNot tested ({len(gaps)}), usually because a made-up row broke a constraint:")
        for table, a, act in gaps[:12]:
            out.append(f"   · {table}: {a} {act}")
    out.append("\nThis proves what the database allows, not what your app's own server code allows; "
               "the code scan and your agent's reading pass cover that.")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Replay a stranger's requests against your local Supabase database, rolled back")
    ap.add_argument("path", nargs="?", help="the project, to link proofs to scanner findings (optional)")
    ap.add_argument("--db-url", help=f"local Postgres URL (default {DEFAULT_URL}, the one `supabase start` runs)")
    ap.add_argument("--container", help="run psql inside this Docker container (default: the running supabase_db_* one)")
    ap.add_argument("--schema", action="append", help="schema to test (default public; repeat for more)")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--baseline", help="a proof saved earlier with --json: shows what is fixed, what is left and what is new")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    cmd, where = runner(a.db_url, a.container)
    if cmd is None:
        print(where, file=sys.stderr)
        return 2
    rows, err = probe(cmd, a.schema or ["public"])
    meta = next((r for r in rows if r["kind"] == "meta"), None)
    if meta is None:
        print(f"could not run the proof: {err or 'no answer from the database'}", file=sys.stderr)
        return 2
    if not (meta["anon"] and meta["authenticated"]):
        print("this database has no anon/authenticated roles: is it a Supabase database?", file=sys.stderr)
        return 2
    if not meta["can_be_anon"]:
        print(f"the role {meta['user']} cannot act as anon here; connect as postgres", file=sys.stderr)
        return 2
    tables = verdicts(rows)
    matches = scanner_matches(a.path)
    report = {"tool": "guardmeerkat prove", "where": where, "triggers_off": meta["triggers_off"],
              "tables": [dict(t, proven=[list(p) for p in t["proven"]]) for t in tables.values()]}
    proven_now = {(t["table"], x, y) for t in tables.values() if t["severity"] not in ("", "low") for x, y in t["proven"]}
    compare = None
    if a.baseline:
        try:
            with open(a.baseline, encoding="utf-8") as fh:
                before = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"cannot read baseline {a.baseline}: {e}", file=sys.stderr)
            return 2
        old = {(t["table"], x, y) for t in before.get("tables", []) if t.get("severity") not in ("", "low", None)
               for x, y in t.get("proven", [])}
        compare = {"fixed": sorted(old - proven_now), "remaining": sorted(old & proven_now), "new": sorted(proven_now - old)}
        report["compare"] = compare
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    if not a.quiet:
        print(render(tables, where, meta, matches))
        if compare:
            print(f"\nCompared with {a.baseline}: fixed {len(compare['fixed'])}, remaining {len(compare['remaining'])}, new {len(compare['new'])}")
            for label in ("fixed", "new"):
                grouped: dict[str, dict[str, list[str]]] = {}
                for table, actor, act in compare[label]:
                    grouped.setdefault(table, {}).setdefault(actor, []).append(act.replace("own:", "own "))
                for table, by in grouped.items():
                    print(f"  {label:<6} {table}: " + "; ".join(f"{actor} {', '.join(acts)}" for actor, acts in by.items()))
    return 1 if proven_now else 0


if __name__ == "__main__":
    sys.exit(main())

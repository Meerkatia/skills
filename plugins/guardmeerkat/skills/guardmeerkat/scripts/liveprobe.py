#!/usr/bin/env python3
"""guardmeerkat liveprobe: prove what your *deployed* app exposes, the way a stranger would see it.

Given the public URL of an app YOU own, it:
  1. downloads the page and its JavaScript bundles and looks for secrets shipped to the browser;
  2. if it finds a Supabase project and anon key there, asks the Data API (read-only) which
     tables an anonymous visitor can read, and reports table names, row counts and column names;
     it also checks the storage buckets the site uses: which are public, and which let anyone
     list their files (reported as a count and file types, never file names);
  3. if it finds a Firebase config, checks whether the Realtime Database root or the Storage
     bucket listing is open to everyone;
  4. checks a few files that should never be served (/.env, /.git/config), and the files an AI
     coding assistant keeps (/.claude/.credentials.json, /.mcp.json and the like);
  5. checks what an attack tool downloads first to map an app: source maps of the site's own
     scripts, an API description (/openapi.json, /swagger.json, /docs) and the GraphQL schema.

Safety properties (do not weaken these):
  - Read requests only. Everything is a GET, except one request per storage bucket: Supabase's
    file-listing endpoint accepts only POST, so that one read is sent as a POST with a fixed
    body. It never writes, updates, deletes, uploads, signs up or logs in.
  - It never prints row values or full secrets: only counts, column names and 6-character prefixes.
  - It only uses keys the site already hands to every visitor.
  - It refuses to run without --i-own-this. Probing an app you do not own or have permission
    to test may be illegal. Do not do it.

Usage:
  python3 liveprobe.py https://your-app.example --i-own-this [--json OUT.json] [--quiet]

Exit codes: 0 = nothing exposed, 1 = confirmed exposure, 2 = usage / network error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, asdict

VERSION = "1.1.0"
UA = "guardmeerkat-liveprobe/" + VERSION
TIMEOUT = 15
MAX_JS = 25
MAX_BYTES = 4_000_000
MAX_TABLES = 40
MAX_BUCKETS = 20
MAX_MAPS = 8
NO_SUCH_PAGE = "/__guardmeerkat_no_such_page__"
ADMIN_PATH = re.compile(r"(?i)admin|internal|debug|private|backoffice|staff|impersonat|sudo|export|billing")
AGENT_FILES = ["/.claude/.credentials.json", "/.claude/settings.json", "/.claude/settings.local.json", "/.mcp.json",
               "/.cursor/mcp.json", "/.vscode/mcp.json"]
SPEC_PATHS = ["/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/api/openapi.json", "/api/swagger.json"]
DOC_PAGES = ["/docs", "/swagger-ui.html", "/redoc"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql"]
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

SECRET_PATTERNS = [
    ("Stripe live secret key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}"),
    ("OpenAI API key", r"\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_\-]{32,}"),
    ("Anthropic API key", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{40,}"),
    ("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{20,}"),
    ("Private key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ("SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("Resend API key", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}"),
]
SECRET_RES = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.([A-Za-z0-9_\-]{20,})\.[A-Za-z0-9_\-]{10,}")
SB_KEY_RE = re.compile(r"\bsb_publishable_[A-Za-z0-9_\-]{20,}")
SB_SECRET_RE = re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}")
FROM_RE = re.compile(r"\.from\(\s*[\"'`]([A-Za-z_][A-Za-z0-9_]{1,62})[\"'`]\s*\)")
SB_URL_RE = re.compile(r"https://[a-z0-9]{16,24}\.supabase\.co")
FB_DB_RE = re.compile(r"https://[a-z0-9\-]+(?:-default-rtdb)?(?:\.[a-z0-9\-]+)?\.(?:firebaseio\.com|firebasedatabase\.app)")
FB_BUCKET_RE = re.compile(r"[\"']([a-z0-9\-]+\.(?:appspot\.com|firebasestorage\.app))[\"']")
BUCKET_RES = [re.compile(r"storage\s*\.\s*from\(\s*[\"'`]([A-Za-z0-9][A-Za-z0-9_.\-]{0,99})[\"'`]\s*\)"),
              re.compile(r"/storage/v1/(?:object|render/image)/(?:public|sign|authenticated)/([A-Za-z0-9][A-Za-z0-9_.\-]{0,99})/")]
BUCKET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,99}")
PRIVATE_BUCKET = re.compile(r"(?i)document|upload|invoice|receipt|contract|passport|kyc|private|customer|client|user|patient|"
                            r"medical|resume|cv|attach|backup|export|report|statement|tax|signature|secret|internal|"
                            r"staff|admin|payment|order|message|chat|id[-_]?card|licen[cs]e|record")
PROBE_OBJECT = "__guardmeerkat_probe__"
SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
PRELOAD_RE = re.compile(r"<link[^>]+href=[\"']([^\"']+\.m?js(?:\?[^\"']*)?)[\"']", re.I)
PRIVATE_TABLE = re.compile(r"(?i)staff|internal|admin|private|secret|note|message|chat|invoice|payment|payout|order|audit|"
                           r"log|session|token|credential|customer|patient|employee|salary|ticket")
SENSITIVE_COL = re.compile(r"(?i)e[-_]?mail|phone|mobile|passw|token|secret|address|birth|ssn|card|iban|salary|api[-_]?key|stripe|"
                           r"full[-_]?name|first[-_]?name|last[-_]?name|ip[-_]?addr|lat|lng|location")


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    confidence: str
    where: str
    evidence: str
    why: str
    fix: str
    fingerprint: str = ""


class Probe:
    def __init__(self, base: str, extra_supabase: str | None = None, extra_tables: list[str] | None = None,
                 extra_buckets: list[str] | None = None):
        self.extra_buckets = [b for b in (extra_buckets or []) if BUCKET_NAME.fullmatch(b)]
        self.extra_tables = [t for t in (extra_tables or []) if re.fullmatch(r"[A-Za-z0-9_]+", t)]
        self.base = base.rstrip("/")
        self.findings: list[Finding] = []
        self.requests = 0
        self.notes: list[str] = []
        self.checked: list[str] = []      # what was actually looked at, so a clean result says what it covers
        self.not_checked: list[str] = []  # checks that did not apply to this site
        self.extra_supabase = extra_supabase
        self.ctx = ssl.create_default_context()

    def get(self, url: str, headers: dict | None = None, limit: int = MAX_BYTES):
        """GET. Returns (status, headers, body_text) or (None, {}, '')."""
        return self._send("GET", url, headers, None, limit)

    def list_bucket(self, url: str, bucket: str, headers: dict):
        """The one non-GET request this tool sends: Supabase lists a bucket's files only over POST.
        The body is fixed here and asks for the first page of names; it changes nothing."""
        body = json.dumps({"prefix": "", "limit": 100, "offset": 0}).encode()
        return self._send("POST", f"{url}/storage/v1/object/list/{urllib.parse.quote(bucket)}",
                          {**headers, "Content-Type": "application/json"}, body, 400_000)

    def _send(self, method: str, url: str, headers: dict | None, data: bytes | None, limit: int):
        self.requests += 1
        req = urllib.request.Request(url, method=method, data=data, headers={"User-Agent": UA, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=self.ctx) as r:
                return r.status, dict(r.headers), r.read(limit).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            try:
                body = e.read(20000).decode("utf-8", "replace")
            except Exception:
                body = ""
            return e.code, dict(e.headers or {}), body
        except Exception as e:  # network errors, TLS, timeouts
            self.notes.append(f"could not fetch {url.split('?')[0]}: {type(e).__name__}")
            return None, {}, ""

    def add(self, rule, title, sev, conf, where, evidence, why, fix):
        fp = hashlib.sha1(f"{rule}|{where}|{title}".encode()).hexdigest()[:12]
        if not any(f.fingerprint == fp for f in self.findings):
            self.findings.append(Finding(rule, title, sev, conf, where, evidence[:300], why, fix, fp))

    # ------------------------------------------------------------------ steps
    def collect_bundles(self) -> dict[str, str]:
        st, _, html = self.get(self.base + "/")
        if st is None:
            return {}
        texts = {self.base + "/": html}
        srcs = SCRIPT_RE.findall(html) + PRELOAD_RE.findall(html)
        origin = urllib.parse.urlsplit(self.base)
        seen = []
        for s in srcs:
            u = urllib.parse.urljoin(self.base + "/", s)
            pu = urllib.parse.urlsplit(u)
            if pu.netloc != origin.netloc:  # only the app's own files, never third-party CDNs
                continue
            if u not in seen:
                seen.append(u)
        for u in seen[:MAX_JS]:
            st, _, body = self.get(u)
            if st == 200:
                texts[u] = body
        if len(seen) > MAX_JS:
            self.notes.append(f"only the first {MAX_JS} of {len(seen)} script files were read")
        self.checked.append(f"the page and {len(texts) - 1} of its own script file(s) for keys and secrets")
        return texts

    def check_secrets(self, texts: dict[str, str]):
        for u, t in texts.items():
            path = urllib.parse.urlsplit(u).path or "/"
            for name, rx in SECRET_RES:
                m = rx.search(t)
                if m:
                    self.add("LP001", f"{name} is served to every visitor", "critical", "confirmed", path,
                             m.group(0)[:6] + "…******",
                             "Anyone who opens your site can copy this key from the page source.",
                             "Revoke and rotate it now, then move the call to server-side code.")
            m = SB_SECRET_RE.search(t)
            if m:
                self.add("LP001", "Supabase secret key is served to every visitor", "critical", "confirmed", path,
                         m.group(0)[:16] + "…******", "This key bypasses Row Level Security: full access to your database.",
                         "Rotate it in Supabase > Settings > API keys and use it only on the server.")
            for m in JWT_RE.finditer(t):
                claims = b64json(m.group(1))
                if claims.get("role") == "service_role":
                    self.add("LP001", "Supabase service_role key is served to every visitor", "critical", "confirmed", path,
                             m.group(0)[:6] + "…******", "This key bypasses Row Level Security: full access to your database.",
                             "Rotate the JWT secret in Supabase > Settings > API and use the key only on the server.")

    def check_supabase(self, texts: dict[str, str]):
        blob = "\n".join(texts.values())
        urls = list(dict.fromkeys(SB_URL_RE.findall(blob)))
        if self.extra_supabase:
            urls.insert(0, self.extra_supabase.rstrip("/"))
        keys = []
        for m in JWT_RE.finditer(blob):
            if b64json(m.group(1)).get("role") == "anon":
                keys.append(m.group(0))
        keys += SB_KEY_RE.findall(blob)
        keys = list(dict.fromkeys(keys))
        if not urls or not keys:
            self.not_checked.append("Supabase tables: " + ("a project URL but no anon key was found in what the site serves" if urls
                                    else "no Supabase project is used from the browser (pass --supabase-url if yours is loaded later)"))
            return
        url, key = urls[0], keys[0]
        hdr = {"apikey": key, "Authorization": "Bearer " + key}
        self.check_storage(url, hdr, blob)
        st, _, body = self.get(url + "/rest/v1/", hdr)
        tables: list[str] = []
        if st == 200:
            try:
                spec = json.loads(body)
                tables = sorted((spec.get("definitions") or {}).keys()) or \
                    sorted(p.strip("/") for p in (spec.get("paths") or {}) if p.strip("/") and not p.startswith("/rpc/"))
            except ValueError:
                pass
        source = "the project's table list"
        if not tables:
            # Since April 2026 Supabase no longer lists tables to the anon key. The names the app
            # itself queries are still in its own scripts (`.from("profiles")`), so try those.
            tables = sorted(set(FROM_RE.findall(blob)) | set(self.extra_tables))
            source = "table names found in the site's own scripts" + (" and --tables" if self.extra_tables else "")
        else:
            tables = sorted(set(tables) | set(self.extra_tables))
        if not tables:
            self.notes.append("Supabase project found, but it does not list its tables to the anon key and no table names were found in the site's scripts")
            self.not_checked.append("Supabase tables: no table names to try (pass them with --tables a,b,c)")
            return
        if source != "the project's table list":
            self.notes.append(f"Supabase tables tried came from {source}; a table the site never queries from the browser is not covered")
        if len(tables) > MAX_TABLES:
            self.notes.append(f"only the first {MAX_TABLES} of {len(tables)} tables were checked")
        host = urllib.parse.urlsplit(url).netloc
        tally = {"readable": [], "refused": [], "no rows visible": [], "not found": [], "other": []}
        checked_at = len(self.checked)
        self.checked.append("")  # filled in below, once every table has answered
        for tbl in tables[:MAX_TABLES]:
            st, h, body = self.get(f"{url}/rest/v1/{urllib.parse.quote(tbl)}?select=*&limit=1",
                                   {**hdr, "Prefer": "count=exact", "Range": "0-0"}, limit=200_000)
            if st not in (200, 206):
                tally["not found" if st == 404 else "refused" if st in (401, 403) else "other"].append(tbl)
                continue
            try:
                rows = json.loads(body)
            except ValueError:
                tally["other"].append(tbl)
                continue
            if not isinstance(rows, list) or not rows:
                tally["no rows visible"].append(tbl)  # RLS on (or empty): nothing visible to anonymous visitors
                continue
            tally["readable"].append(tbl)
            cols = sorted(rows[0].keys()) if isinstance(rows[0], dict) else []
            total = (h.get("Content-Range") or h.get("content-range") or "").split("/")[-1]
            total = total if total.isdigit() else "at least 1"
            sens = [c for c in cols if SENSITIVE_COL.search(c)]
            if sens:
                self.add("LP002", f"Anyone can read table `{tbl}` ({total} rows), including {', '.join(sens[:5])}", "critical",
                         "confirmed", f"{host}/rest/v1/{tbl}", f"columns: {', '.join(cols[:20])}",
                         "An anonymous visitor with the key from your page source can download these rows right now.",
                         f"If RLS is off: `alter table public.{tbl} enable row level security;` and add owner-scoped policies. If it is on, a policy with `using (true)` is letting everyone in: replace it.")
            elif PRIVATE_TABLE.search(tbl):
                self.add("LP002", f"Anyone can read table `{tbl}` ({total} rows), and its name does not sound public", "high",
                         "needs_validation", f"{host}/rest/v1/{tbl}", f"columns: {', '.join(cols[:20])}",
                         "An anonymous visitor with the key from your page source can download these rows right now.",
                         f"If RLS is off: `alter table public.{tbl} enable row level security;` and add policies for the people who should see it.")
            else:
                self.add("LP002", f"Anyone can read table `{tbl}` ({total} rows)", "medium", "needs_validation",
                         f"{host}/rest/v1/{tbl}", f"columns: {', '.join(cols[:20])}",
                         "Fine if this is public content (posts, products). A leak if it is per-user data.",
                         "If it is not meant to be public, enable RLS and add policies.")

        n = min(len(tables), MAX_TABLES)
        parts = [f"{len(v)} {k}" for k, v in tally.items() if v]
        self.checked[checked_at] = f"{n} Supabase table(s) for rows an anonymous visitor can read: " + ", ".join(parts)
        if tally["not found"]:
            self.notes.append("not found in this project (not created yet, or not exposed to the Data API): " + ", ".join(tally["not found"][:12]))
        if len(tally["not found"]) == n:
            self.notes.append("none of the tables exist here, so this run says nothing about your data: check the project URL or the table names")

    def check_storage(self, url: str, hdr: dict, blob: str):
        """Supabase storage: which buckets are public, and which let an anonymous visitor list files."""
        names: list[str] = []
        for rx in BUCKET_RES:
            names += rx.findall(blob)
        names += self.extra_buckets
        st, _, body = self.get(url + "/storage/v1/bucket", hdr, limit=200_000)
        if st == 200:
            try:
                listed = [b.get("name") or b.get("id") for b in json.loads(body) if isinstance(b, dict)]
            except (ValueError, AttributeError):
                listed = []
            listed = [b for b in listed if isinstance(b, str) and BUCKET_NAME.fullmatch(b)]
            if listed:
                names += listed
                self.notes.append(f"the storage bucket list itself is readable by anonymous visitors ({len(listed)} bucket(s))")
        names = list(dict.fromkeys(names))
        if not names:
            self.not_checked.append("Supabase storage: no bucket names found in the site's scripts (pass them with --buckets a,b)")
            return
        if len(names) > MAX_BUCKETS:
            self.notes.append(f"only the first {MAX_BUCKETS} of {len(names)} storage buckets were checked")
        host = urllib.parse.urlsplit(url).netloc
        tally = {"files listable by anyone": [], "public by link": [], "closed or not found": []}
        for b in names[:MAX_BUCKETS]:
            q = urllib.parse.quote(b)
            st, _, body = self.get(f"{url}/storage/v1/object/public/{q}/{PROBE_OBJECT}", limit=5_000)
            # A public bucket answers "object not found" for a file that does not exist;
            # a private or missing bucket answers "bucket not found".
            public = st is not None and "bucket not found" not in body.lower() and \
                ("object not found" in body.lower() or "nosuchkey" in body.lower())
            st, _, body = self.list_bucket(url, b, hdr)
            entries = []
            if st == 200:
                try:
                    entries = [e for e in json.loads(body) if isinstance(e, dict) and isinstance(e.get("name"), str)]
                except ValueError:
                    entries = []
            entries = [e for e in entries if e["name"] != ".emptyFolderPlaceholder"]
            sens = bool(PRIVATE_BUCKET.search(b))
            where = f"{host}/storage/v1/object/list/{b}"
            if entries:
                tally["files listable by anyone"].append(b)
                files = [e for e in entries if e.get("id")]
                exts = sorted({e["name"].rsplit(".", 1)[-1].lower()[:8] for e in files if "." in e["name"]})
                count = ("100 or more" if len(entries) >= 100 else str(len(entries))) + (" entry" if len(entries) == 1 else " entries") + " at the top level"
                ev = count + (f"; {len(entries) - len(files)} folder(s)" if len(files) < len(entries) else "") + \
                    ("; file types: " + ", ".join(exts[:8]) if exts else "")
                fix = ("Storage → Policies: remove the SELECT policy on storage.objects that applies to `anon` (or to everyone) for "
                       f"this bucket, and replace it with one scoped to the owner, e.g. `bucket_id = '{b}' and owner = auth.uid()`."
                       + (" Also make the bucket private and hand out signed URLs." if public else ""))
                if sens:
                    self.add("LP005", f"Anyone can list and download the files in storage bucket `{b}`", "critical", "confirmed",
                             where, ev, "A visitor with the key from your page source can list every file here and download each one, "
                             "without signing in.", fix)
                else:
                    self.add("LP005", f"Anyone can list the files in storage bucket `{b}`", "medium", "needs_validation",
                             where, ev, "Fine for assets meant for everyone (product photos). A leak if users upload their own files here, "
                             "because a visitor can enumerate and download all of them.", fix)
            elif public:
                tally["public by link"].append(b)
                if sens:
                    self.add("LP005", f"Storage bucket `{b}` is public, and its name does not sound public", "high", "needs_validation",
                             f"{host}/storage/v1/object/public/{b}/", "files cannot be listed, but any file opens for anyone who has or guesses its link",
                             "Links to these files work forever for anyone, signed in or not; they leak through chat, email and browser history, "
                             "and predictable names can be guessed.",
                             f"Make it private (`update storage.buckets set public = false where id = '{b}';`) and serve files with signed URLs.")
            else:
                tally["closed or not found"].append(b)
        n = min(len(names), MAX_BUCKETS)
        self.checked.append(f"{n} Supabase storage bucket(s): " + ", ".join(f"{len(v)} {k}" for k, v in tally.items() if v))
        quiet_public = [b for b in tally["public by link"] if not PRIVATE_BUCKET.search(b)]
        if quiet_public:
            self.notes.append("public storage bucket(s), fine if everything in them is meant for everyone: " + ", ".join(quiet_public[:8]))
        self.notes.append("storage: a bucket the site never names in its scripts is not covered, and files behind a sign-in were not tried")

    def check_firebase(self, texts: dict[str, str]):
        blob = "\n".join(texts.values())
        dbs, buckets = FB_DB_RE.findall(blob), FB_BUCKET_RE.findall(blob)
        if dbs or buckets:
            self.checked.append("Firebase database and storage for open read access")
        else:
            self.not_checked.append("Firebase: no Firebase database or bucket is referenced by the site")
        for db in list(dict.fromkeys(FB_DB_RE.findall(blob)))[:2]:
            st, _, body = self.get(db + "/.json?shallow=true&limitToFirst=1", limit=50_000)
            if st == 200 and body.strip() not in ("null", ""):
                try:
                    keys = sorted(json.loads(body).keys())[:15] if isinstance(json.loads(body), dict) else []
                except ValueError:
                    keys = []
                self.add("LP003", "Firebase Realtime Database is readable by everyone", "critical", "confirmed",
                         urllib.parse.urlsplit(db).netloc, "top-level keys: " + ", ".join(keys),
                         "Anyone can download the whole database without signing in.",
                         "Set rules to require auth and ownership; remove `\".read\": true`.")
        for bucket in list(dict.fromkeys(FB_BUCKET_RE.findall(blob)))[:2]:
            st, _, body = self.get(f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o?maxResults=1", limit=50_000)
            if st == 200 and '"items"' in body:
                self.add("LP003", "Firebase Storage bucket can be listed by everyone", "high", "confirmed", bucket,
                         "file listing returned without authentication",
                         "Anyone can enumerate and download every uploaded file.",
                         "In storage.rules, require `request.auth != null` and scope paths to the owner.")

    def check_files(self):
        checks = [("/.env", re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+", re.M), "Environment file is publicly downloadable"),
                  ("/.git/config", re.compile(r"\[core\]"), "Git repository is publicly downloadable"),
                  ("/.env.local", re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+", re.M), "Environment file is publicly downloadable")]
        self.checked.append("whether " + ", ".join(c[0] for c in checks) + " can be downloaded")
        for path, rx, title in checks:
            st, h, body = self.get(self.base + path, limit=20_000)
            ctype = (h.get("Content-Type") or h.get("content-type") or "").lower()
            if st == 200 and "text/html" not in ctype and rx.search(body):
                names = re.findall(r"^([A-Z][A-Z0-9_]{2,})\s*=", body, re.M)[:10]
                self.add("LP004", title, "critical", "confirmed", path,
                         ("variable names: " + ", ".join(names)) if names else "file contents returned",
                         "Every secret in it (or your whole source history) can be downloaded by anyone.",
                         "Stop serving the file, then rotate every key it contained.")

    def is_fallback(self, st, body: str) -> bool:
        """True when the answer is what this site sends for a page that does not exist. Many sites
        answer 200 with their front page for any path, so a 200 alone proves nothing. The first call
        asks for a path that cannot exist and remembers the answer."""
        if not hasattr(self, "_missing"):
            mst, _, mbody = self.get(self.base + NO_SUCH_PAGE, limit=20_000)
            self._missing = (mst, hashlib.sha1(mbody[:2000].encode()).hexdigest())
        return st != 200 or (self._missing[0] == 200 and hashlib.sha1(body[:2000].encode()).hexdigest() == self._missing[1])

    @staticmethod
    def _json(body: str):
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            return None

    def check_agent_files(self):
        self.checked.append("whether an AI assistant's files (" + ", ".join(AGENT_FILES[:1] + AGENT_FILES[3:4]) + " and the like) can be downloaded")
        for path in AGENT_FILES:
            st, h, body = self.get(self.base + path, limit=200_000)
            doc = None if self.is_fallback(st, body) else self._json(body)
            if not isinstance(doc, dict):
                continue
            blob = json.dumps(doc)
            if "credentials" in path and re.search(r"(?i)token|oauth", blob):
                self.add("LP006", "An AI assistant's sign-in tokens are publicly downloadable", "critical", "confirmed", path,
                         "keys: " + ", ".join(list(doc)[:5]),
                         "Whoever downloads this file can use the assistant as you, with your subscription and whatever it is connected to.",
                         "Stop serving the folder, then sign the assistant out everywhere and sign in again so the tokens change.")
            elif "mcpServers" in doc or "servers" in doc:
                servers = doc.get("mcpServers") or doc.get("servers") or {}
                secret = any(rx.search(blob) for _, rx in SECRET_RES) or re.search(r'(?i)"[^"]*(?:token|secret|password|api_?key)[^"]*"\s*:\s*"[^"$]{12,}"', blob)
                self.add("LP006", "An AI assistant's server list is publicly downloadable" + (", with a credential in it" if secret else ""),
                         "critical" if secret else "medium", "confirmed", path,
                         f"{len(servers)} server(s): " + ", ".join(list(servers)[:5]) if isinstance(servers, dict) else "server list returned",
                         "It names the tools and services your assistant is connected to, and such files often carry their tokens. Scanners ask for this path.",
                         "Stop serving the file" + ("; rotate every token in it." if secret else "; a project folder was probably published by mistake."))
            elif "hooks" in doc or "permissions" in doc or "env" in doc:
                self.add("LP006", "An AI assistant's settings file is publicly downloadable", "medium", "confirmed", path,
                         "keys: " + ", ".join(list(doc)[:5]),
                         "It shows which commands the assistant may run and can hold environment values. Its being served means a project or home folder was published.",
                         "Stop serving the folder and check what else in it is reachable.")

    def check_source_maps(self, texts: dict[str, str]):
        scripts = [u for u in texts if urllib.parse.urlsplit(u).path.endswith((".js", ".mjs"))][:MAX_MAPS]
        if not scripts:
            self.not_checked.append("source maps (the page loads no script files of its own)")
            return
        self.checked.append(f"whether {len(scripts)} of the site's script file(s) come with a source map")
        found, with_source = [], 0
        for u in scripts:
            m = re.search(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", texts[u][-400:])
            if m and m.group(1).startswith("data:"):
                found.append(urllib.parse.urlsplit(u).path)
                try:
                    inline = base64.b64decode(m.group(1).split(",", 1)[-1] + "==").decode("utf-8", "replace") if ";base64," in m.group(1) else m.group(1)
                except ValueError:
                    inline = ""
                with_source += '"sourcesContent"' in inline
                continue
            mu = urllib.parse.urljoin(u, m.group(1)) if m else u.split("?")[0] + ".map"
            if urllib.parse.urlsplit(mu).netloc != urllib.parse.urlsplit(self.base).netloc:
                continue
            st, _, body = self.get(mu, limit=400_000)
            if not self.is_fallback(st, body) and re.match(r"\s*\{", body) and re.search(r'"(?:mappings|sources|sourcesContent)"\s*:', body):
                found.append(urllib.parse.urlsplit(mu).path)
                with_source += '"sourcesContent"' in body
        if found:
            self.add("LP007", f"Source maps are served for {len(found)} script file(s)" + (", with your original source inside" if with_source else ""),
                     "medium" if with_source else "low", "confirmed", found[0],
                     ", ".join(found[:4]) + (f" and {len(found) - 4} more" if len(found) > 4 else ""),
                     "A source map gives back the files you wrote: every API route, hidden page and comment. Attack tools download them first to map an app.",
                     "Turn source maps off for production builds, or upload them to your error tracker and do not publish them.")

    def check_api_map(self):
        self.checked.append("whether an API description (" + ", ".join(SPEC_PATHS[:2] + DOC_PAGES[:1]) + " and the like) or the GraphQL schema is public")
        for path in SPEC_PATHS:
            st, _, body = self.get(self.base + path, limit=2_000_000)
            doc = None if self.is_fallback(st, body) else self._json(body)
            if isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc) and isinstance(doc.get("paths"), dict):
                paths = list(doc["paths"])
                risky = [p for p in paths if ADMIN_PATH.search(p)]
                self.add("LP008", f"The API's full description is public ({len(paths)} routes" + (f", {len(risky)} of them admin or internal" if risky else "") + ")",
                         "medium", "confirmed", path, ("for example: " + ", ".join(risky[:5])) if risky else "routes listed, none sounds private",
                         "It lists every route, parameter and response, including the ones no page links to. Attack tools read it, then call exactly those routes.",
                         "Serve the description only outside production, or behind sign-in. It hides nothing by itself: every route still has to check who is calling.")
                return
        for path in DOC_PAGES:
            st, _, body = self.get(self.base + path, limit=200_000)
            if not self.is_fallback(st, body) and re.search(r"(?i)swagger-ui|SwaggerUIBundle|redoc(?:\.standalone)?\.js|<redoc\b", body):
                self.add("LP008", "Interactive API documentation is public", "medium", "confirmed", path, "an API console page answered",
                         "The page lists every route and lets a visitor call them from the browser.",
                         "Turn it off in production (FastAPI: `docs_url=None, redoc_url=None, openapi_url=None`), or put it behind sign-in.")
                return

    def check_graphql(self):
        query = urllib.parse.quote("{__schema{types{name}}}")
        for path in GRAPHQL_PATHS:
            st, _, body = self.get(f"{self.base}{path}?query={query}", limit=400_000)
            doc = None if self.is_fallback(st, body) else self._json(body)
            types = doc.get("data", {}).get("__schema", {}).get("types") if isinstance(doc, dict) and isinstance(doc.get("data"), dict) and isinstance(doc["data"].get("__schema"), dict) else None
            if isinstance(types, list):
                own = [t.get("name", "") for t in types if isinstance(t, dict) and not str(t.get("name", "")).startswith("__")]
                self.add("LP009", f"The GraphQL schema can be read by anyone ({len(own)} types)", "medium", "confirmed", path,
                         "for example: " + ", ".join(n for n in own if n not in ("Query", "Mutation", "String", "Int", "Boolean", "ID", "Float"))[:200],
                         "Introspection hands out every query, mutation and field, including the ones your pages never use.",
                         "Turn introspection off in production. It hides nothing by itself: every field still has to check who is asking.")
                return

    def run(self):
        texts = self.collect_bundles()
        if not texts:
            return False
        self.check_secrets(texts)
        self.check_supabase(texts)
        self.check_firebase(texts)
        self.check_files()
        self.check_agent_files()
        self.check_source_maps(texts)
        self.check_api_map()
        self.check_graphql()
        self.findings.sort(key=lambda f: (-SEV_ORDER[f.severity], f.confidence != "confirmed", f.where))
        return True


def b64json(seg: str) -> dict:
    try:
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Prove what your deployed app exposes (read-only, your own app only)")
    ap.add_argument("url")
    ap.add_argument("--i-own-this", action="store_true", help="confirm you own this app or have written permission to test it")
    ap.add_argument("--supabase-url", help="your Supabase project URL, if it is not found in the page")
    ap.add_argument("--tables", help="comma-separated table names to try as well (e.g. from your migrations)")
    ap.add_argument("--buckets", help="comma-separated storage bucket names to try as well")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    pu = urllib.parse.urlsplit(a.url)
    local = pu.hostname in ("localhost", "127.0.0.1", "::1")
    if pu.scheme not in ("https", "http") or not pu.netloc or (pu.scheme == "http" and not local):
        print("give the full https:// URL of your deployed app", file=sys.stderr)
        return 2
    if not a.i_own_this:
        print("Refusing to run: liveprobe sends requests to a live site.\n"
              "Only use it on an app you own or have written permission to test, then add --i-own-this.", file=sys.stderr)
        return 2
    p = Probe(f"{pu.scheme}://{pu.netloc}{pu.path}", extra_supabase=a.supabase_url,
              extra_tables=[t.strip() for t in (a.tables or "").split(",") if t.strip()],
              extra_buckets=[b.strip() for b in (a.buckets or "").split(",") if b.strip()])
    ok = p.run()
    if not ok:
        print("could not reach " + a.url, file=sys.stderr)
        return 2
    bad = any(f.confidence == "confirmed" and SEV_ORDER[f.severity] >= 2 for f in p.findings)
    verdict = "EXPOSED" if bad else ("CHECK" if p.findings else "NOTHING-EXPOSED")
    report = {"tool": "guardmeerkat-liveprobe", "version": VERSION, "target": p.base, "verdict": verdict,
              "requests_sent": p.requests, "checked": p.checked, "not_checked": p.not_checked, "notes": p.notes, "findings": [asdict(f) for f in p.findings]}
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    if not a.quiet:
        print(f"guardmeerkat liveprobe {VERSION}: {verdict}  ({len(p.findings)} findings, {p.requests} read-only requests to {p.base})")
        for f in p.findings:
            tag = "" if f.confidence == "confirmed" else " (verify)"
            print(f"  [{f.severity.upper():8}] {f.rule} {f.title}{tag}\n             {f.where}  {f.evidence}\n             fix: {f.fix}")
        for c in p.checked:
            print("  checked: " + c)
        for c in p.not_checked:
            print("  not checked: " + c)
        print("  not checked: anything behind a login, and whether your API checks who is asking")
        for n in p.notes:
            print("  note: " + n)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

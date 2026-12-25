#!/usr/bin/env python3
"""guardmeerkat scan: zero-dependency pre-launch security scanner for AI-built apps.

Finds the mistakes that get vibe-coded apps breached on launch day:
leaked keys, open Supabase/Firebase data, unverified payment webhooks,
LLM keys in the browser and unauthenticated AI endpoints (billing abuse).

It only reads files. It never runs the target app and never uses a key it finds. The one
file it writes into a project is `.guardmeerkat-ignore`, and only when asked with --rule-out.

Usage:
  python3 scan.py [PATH] [--json OUT.json] [--min-severity low|medium|high|critical]
                  [--history] [--sarif OUT.sarif] [--html OUT.html] [--markdown OUT.md]
                  [--diff BASE] [--baseline BEFORE.json] [--quiet]
  python3 scan.py [PATH] --rule-out FINGERPRINT --because "file:line <the control that makes it safe>"

Exit codes: 0 = GO, 1 = NO-GO (a confirmed high/critical finding), 2 = usage error.
"""
from __future__ import annotations

import argparse
import math
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, asdict, field

VERSION = "0.7.0"

SKIP_DIRS = {
    ".git", "node_modules", "dist", "build", ".next", ".nuxt", ".svelte-kit", ".output",
    "vendor", "venv", ".venv", "env", "__pycache__", ".turbo", ".vercel", "coverage",
    ".expo", "Pods", "target", ".cache", ".idea", ".vscode", "out",
}
TEXT_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".py", ".rb", ".go", ".php", ".java", ".kt", ".swift", ".dart", ".rs",
    ".sql", ".json", ".yml", ".yaml", ".toml", ".env", ".rules", ".html", ".sh",
    ".tf", ".ini", ".cfg", ".conf", ".properties", ".xml", ".plist", ".md",
}
MAX_BYTES = 1_000_000
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
IGNORE_FILE = ".guardmeerkat-ignore"
# `path/to/file.ext:LINE` inside a reason: the control that makes a lead safe
CONTROL = re.compile(r"([A-Za-z0-9_@.\[\]()+-]+(?:/[A-Za-z0-9_@.\[\]()+-]+)*\.[A-Za-z0-9]+):(\d+)")
MARKDOWN_MARKER = "<!-- guardmeerkat -->"


@dataclass
class Finding:
    rule: str
    title: str
    severity: str           # low | medium | high | critical
    confidence: str         # confirmed | needs_validation
    file: str
    line: int
    evidence: str
    why: str
    fix: str
    fingerprint: str = field(default="")


# --------------------------------------------------------------------------- helpers

def redact(s: str) -> str:
    def _r(m: re.Match) -> str:
        v = m.group(0)
        return v[:6] + "…" + "*" * 6 if len(v) > 10 else "***"
    return SECRET_ANY.sub(_r, s)


def list_files(root: str) -> tuple[list[str], set[str] | None]:
    """Return (files to scan, tracked set or None if not a git repo)."""
    tracked: set[str] | None = None
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, timeout=60)
        if out.returncode == 0:
            tracked = {p for p in out.stdout.decode("utf-8", "replace").split("\0") if p}
            out2 = subprocess.run(["git", "-C", root, "ls-files", "-z", "-co", "--exclude-standard"],
                                  capture_output=True, timeout=60)
            files = [p for p in out2.stdout.decode("utf-8", "replace").split("\0") if p]
            files = [f for f in files if not any(part in SKIP_DIRS for part in f.split("/"))]
            return files, tracked
    except (OSError, subprocess.SubprocessError):
        pass
    files = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            files.append(os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/"))
    return files, tracked


def is_text_candidate(rel: str) -> bool:
    base = os.path.basename(rel)
    if base.startswith(".env") or base in {"firestore.rules", "storage.rules", "database.rules.json", "Dockerfile", "requirements.txt"}:
        return True
    return os.path.splitext(base)[1].lower() in TEXT_EXT


def read(root: str, rel: str) -> str | None:
    p = os.path.join(root, rel)
    try:
        if os.path.getsize(p) > MAX_BYTES:
            return None
        with open(p, "rb") as fh:
            data = fh.read()
        if b"\0" in data[:4096]:
            return None
        return data.decode("utf-8", "replace")
    except OSError:
        return None


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def line_text(text: str, ln: int) -> str:
    lines = text.splitlines()
    return lines[ln - 1].strip()[:200] if 0 < ln <= len(lines) else ""


def _entropy(v: str) -> float:
    """Shannon entropy in bits per character: random keys score high, words and slugs score low."""
    counts = {c: v.count(c) for c in set(v)}
    return -sum(n / len(v) * math.log2(n / len(v)) for n in counts.values())


def is_example_file(rel: str) -> bool:
    b = os.path.basename(rel).lower()
    return any(t in b for t in (".example", ".sample", ".template", ".dist", "example.", "sample.", ".test.", ".spec.", "_test.", "test_")) or \
        any(seg in ("test", "tests", "__tests__", "fixtures", "docs", "examples", "spec", "e2e", "__mocks__", "mocks")
            or "vulnerable" in seg or "insecure" in seg for seg in rel.lower().split("/"))


def is_client_file(rel: str, text: str, project: dict) -> bool:
    r = rel.lower()
    if re.search(r"^\s*['\"]use client['\"]", text, re.M):
        return True
    if "/api/" in r or r.startswith("api/") or "server" in r or "/functions/" in r or "supabase/functions" in r:
        return False
    if r.endswith((".py", ".rb", ".go", ".php", ".sql", ".rules")):
        return False
    if project.get("vite") and (r.startswith("src/") or "/src/" in r):
        return True
    if project.get("expo") and r.endswith((".js", ".jsx", ".ts", ".tsx")):
        return True
    if re.search(r"(^|/)(components|hooks|public|static)/", r):
        return True
    return False


# --------------------------------------------------------------------------- patterns

SECRET_PATTERNS = [
    ("Stripe live secret key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}"),
    ("OpenAI API key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}"),
    ("Anthropic API key", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{40,}"),
    ("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{20,}"),
    ("Google service account private key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/]{40,}"),
    ("Resend API key", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}"),
    ("Twilio auth/API key", r"\bSK[0-9a-f]{32}\b"),
    ("SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
]
SECRET_RES = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]
SECRET_ANY = re.compile("|".join(p for _, p in SECRET_PATTERNS) + r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.([A-Za-z0-9_\-]{20,})\.[A-Za-z0-9_\-]{10,}")
# Table names that usually hold per-person or business data, and names that are usually public forms.
SENSITIVE_TABLE = re.compile(r"user|profile|customer|client|patient|member|employee|staff|account|order|payment|invoice|billing|subscription|"
                             r"message|chat|conversation|email|phone|contact|lead|submission|application|booking|reservation|appointment|"
                             r"claim|health|medical|salary|payroll|credential|token|secret|key|session|audit|log|document|file|note|"
                             r"address|wallet|transaction|ticket|report", re.I)
SENSITIVE_COL = re.compile(r"e?mail|phone|mobile|address|passw|token|secret|api_?key|ssn|birth|dob|salary|iban|card|"
                           r"^ip$|ip_address|national_id|passport|license|lat(itude)?$|lng$|longitude|amount|price_paid|balance|stripe_|customer_id", re.I)
PERSON_TABLE = re.compile(r"user|profile|customer|client|member|patient|employee|staff|lead|contact|order|booking|reservation|payment|"
                          r"invoice|message|chat|feedback|submission|application|subscriber|account|session|ticket", re.I)
PERSON_COL = re.compile(r"(user|owner|customer|client|profile|member|author|patient|employee|created_by|sender|recipient)(_id)?", re.I)
PUBLIC_FORM = re.compile(r"waitlist|inquir|enquir|contact|feedback|submission|lead|reservation|newsletter|subscriber|comment|review|rsvp|survey|vote|analytics|event|page_?view|visit", re.I)
PRIVATE_BUCKET = re.compile(r"doc|receipt|invoice|private|kyc|passport|licen[cs]e|resume|contract|medical|health|attach|upload|report|"
                            r"statement|identity|id[-_]?card|signature|payslip|tax|bank|chat|message|record|evidence|proof|certificate", re.I)
OWNER_CHECK = re.compile(r"user\??\.id|userId|user_id|owner|created_by|author_id|org(?:anization)?_?id|team_?id|tenant|workspace_?id|"
                         r"member|claims\??\.sub|\.sub\b|is_?admin|\brole\b|auth\.uid", re.I)
# A Convex file checks its caller if it reads the identity, calls a helper named like one, or takes a secret/code/session argument.
CONVEX_AUTH = re.compile(r"ctx\.auth|getUserIdentity|getAuthUserId|authComponent|"
                         r"\b(?:require|assert|verify|check|ensure|with|get|current|optional|validate)_?[A-Za-z]*"
                         r"(?:User|Auth|Admin|Role|Tenant|Session|Identity|Member|Owner|Access|Code|Viewer|Permission)[A-Za-z]*\s*\(|"
                         r"\b(?:accessCode|secret|token|password|[A-Za-z]*[sS]essionId|apiKey)\s*:\s*v\.|\.\.\.\w*[sS]ecret\w*")
EDGE_GUARD = re.compile(r"getUser\(|getClaims|verify|signature|x-[a-z-]*(?:secret|signature|token|key)|authorization|CRON_SECRET|"
                        r"timingSafeEqual|constructEvent|svix|hmac", re.I)
PLACEHOLDER = re.compile(r"x{6,}|your[_\-]?|example|placeholder|dummy|changeme|<.*?>|\.\.\.", re.I)

PUBLIC_PREFIX = r"(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|GATSBY_)"
PUBLIC_SECRET_NAME = re.compile(
    r"\b(" + PUBLIC_PREFIX + r"[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL|"
    r"REPLICATE|ELEVENLABS|STRIPE_SK|STRIPE_SECRET|RESEND|SENDGRID|TWILIO_AUTH|DATABASE_URL|DB_PASSWORD|ADMIN)[A-Z0-9_]*)\b")
PUBLIC_OK = re.compile(r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|MEASUREMENT|POSTHOG|SENTRY_DSN|MAPBOX", re.I)
PUBLIC_NEEDS = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|SERVICE_ROLE|DATABASE_URL|PRIVATE")


def b64json(seg: str) -> dict:
    import base64
    try:
        pad = "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg + pad))
    except Exception:
        return {}


# --------------------------------------------------------------------------- rules

def scan(root: str) -> tuple[list[Finding], dict]:
    files, tracked = list_files(root)
    findings: list[Finding] = []
    contents: dict[str, str] = {}
    for rel in files:
        if is_text_candidate(rel):
            t = read(root, rel)
            if t is not None:
                contents[rel] = t

    pkg = contents.get("package.json", "")
    project = {
        "vite": "vite" in pkg or any(os.path.basename(f).startswith("vite.config") for f in contents),
        "next": '"next"' in pkg,
        "expo": '"expo"' in pkg,
        "supabase": "supabase" in pkg or any(f.startswith("supabase/") for f in contents),
        "firebase": "firebase" in pkg or any(f.endswith(".rules") for f in contents),
        "stripe": "stripe" in pkg.lower(),
        "llm": any(x in pkg for x in ('"openai"', '"@anthropic-ai/sdk"', '"ai"', '"@google/generative-ai"', '"groq-sdk"')),
        "clerk": "@clerk/" in pkg,
        "authjs": '"next-auth"' in pkg or '"@auth/' in pkg,
        "convex": '"convex"' in pkg,
        "prisma": '"prisma"' in pkg or '"@prisma/client"' in pkg,
        "django": any(os.path.basename(f) == "manage.py" for f in contents),
        "fastapi": any("fastapi" in contents[f].lower() for f in contents if os.path.basename(f) in ("requirements.txt", "pyproject.toml")),
        "git": tracked is not None,
    }

    def add(rule, title, sev, conf, rel, ln, why, fix, evidence=None):
        ev = redact(evidence if evidence is not None else line_text(contents.get(rel, ""), ln))
        norm = re.sub(r"\s+", " ", ev)
        fp = hashlib.sha1(f"{rule}|{rel}|{norm}".encode()).hexdigest()[:12]
        findings.append(Finding(rule, title, sev, conf, rel, ln, ev, why, fix, fp))

    # PF003: committed .env
    for rel in (tracked if tracked is not None else contents.keys()):
        b = os.path.basename(rel)
        if re.fullmatch(r"\.env(\.[a-z]+)?", b) and not is_example_file(rel) and b not in (".env.example", ".env.sample"):
            t = contents.get(rel, "")
            pairs = re.findall(r"^[ \t]*(?:export[ \t]+)?([A-Za-z0-9_]+)[ \t]*=[ \t]*[\"']?(\S{8,})", t, re.M)
            def _is_private(n, v):
                if PLACEHOLDER.search(v):
                    return False
                jm = JWT_RE.search(v)
                if jm:
                    return b64json(jm.group(1)).get("role") == "service_role"
                if any(rx.search(v) for _, rx in SECRET_RES):
                    return True
                return bool(PUBLIC_NEEDS.search(n.upper())) and not PUBLIC_OK.search(n) and not re.search(r"(?i)^(sb_publishable_|pk_(live|test)_)", v)
            private = [n for n, v in pairs if _is_private(n, v)]
            has_value = bool(private)
            if tracked is not None and has_value:
                add("PF003", "Environment file committed to git", "critical", "confirmed", rel, 1,
                    "Anyone who can see the repo (or its history) gets every secret in this file.",
                    "Rotate every key in it, `git rm --cached` the file, add `.env*` to .gitignore, and purge history (git filter-repo).",
                    evidence=f"{rel} is tracked by git")

    for rel, t in contents.items():
        ex = is_example_file(rel)
        client = is_client_file(rel, t, project)
        low = rel.lower()
        is_doc = low.endswith((".md", ".mdx"))

        # PF001: hardcoded secrets
        if not ex:
            for name, rx in SECRET_RES:
                for m in rx.finditer(t):
                    if PLACEHOLDER.search(m.group(0)):
                        continue
                    ln = line_of(t, m.start())
                    sev = "critical"
                    add("PF001", f"Hardcoded {name}", sev, "confirmed", rel, ln,
                        ("It ships to every visitor's browser." if client else "Anyone with repo or build access can use it.")
                        + " Bots scrape public repos for keys within minutes.",
                        "Revoke/rotate the key now, move it to a server-side env var, and read it only in server code.")
            # Supabase service_role JWT anywhere outside server env
            for m in JWT_RE.finditer(t):
                claims = b64json(m.group(1))
                if claims.get("role") == "service_role" and claims.get("iss") != "supabase-demo" and not os.path.basename(rel).startswith(".env"):
                    add("PF001", "Hardcoded Supabase service_role key", "critical", "confirmed", rel, line_of(t, m.start()),
                        "The service_role key bypasses every Row Level Security policy: full read/write of your database.",
                        "Rotate it in Supabase > Settings > API (JWT secret), use it only in server code via env vars.")

        if is_doc:
            continue  # docs are only checked for real secrets

        # PF002: secret behind a public env prefix
        for m in ([] if low.endswith((".py", ".rb", ".go", ".php")) else PUBLIC_SECRET_NAME.finditer(t)):
            name = m.group(1)
            if PUBLIC_OK.search(name) or not PUBLIC_NEEDS.search(name) or ex or "FIREBASE_DATABASE_URL" in name:
                continue  # (a Firebase Realtime Database URL is public configuration)
            if low.startswith((".github/", ".agents/", ".cursor/", ".claude/", ".codex/")) or "/skills/" in low:
                continue  # CI plumbing and vendored agent skills are not the app's bundle
            ln = line_of(t, m.start())
            sev = "critical" if re.search(r"SERVICE_ROLE|SECRET|PRIVATE|OPENAI|ANTHROPIC|STRIPE", name) else "high"
            add("PF002", f"Secret exposed through public env var {name}", sev, "confirmed", rel, ln,
                "Variables with this prefix are inlined into the client bundle at build time: the value is public.",
                f"Rename it without the public prefix and call the API from a server route instead.",
                evidence=f"{name} ({rel})")

        # PF008: LLM SDK in the browser
        for m in re.finditer(r"dangerouslyAllowBrowser\s*:\s*true", t):
            if ex:
                continue
            # A key the app's owner ships (env var or literal) is exposed. A key each user types
            # in for themselves ("bring your own key") is not, so that case is left to verify.
            own_key = bool(re.search(r"apiKey\s*:\s*(?:import\.meta\.env|process\.env|Deno\.env|[\"'`]\S{20,})", t))
            add("PF008", "LLM API key used directly in the browser", "critical", "confirmed" if own_key else "needs_validation",
                rel, line_of(t, m.start()),
                "Your OpenAI/Anthropic key is readable in devtools; strangers can run up your bill." if own_key else
                "If the key is yours it is readable in devtools. If each user enters their own key, this is fine.",
                "Proxy the call through a server route that checks the user's session and rate-limits.")

        # PF009: service role referenced from client code
        # Only a file that is certainly browser code counts. A server-only `lib/supabase/admin.ts`
        # that reads a non-public variable is the correct pattern, and was 14 of 14 false alarms.
        if client and not ex and re.search(r"^\s*[\"']use client[\"']", t, re.M):
            code_only = re.sub(r"//[^\n]*|/\*.*?\*/|[\"'`][^\"'`\n]{40,}[\"'`]", "", t, flags=re.S)
            for m in re.finditer(r"\b\w*SERVICE_ROLE\w*|service_role|\bserviceRole\w*", code_only):
                m = re.search(re.escape(m.group(0)), t)
                add("PF009", "Supabase service_role referenced from client code", "critical", "needs_validation", rel,
                    line_of(t, m.start()),
                    "If this value reaches the browser it bypasses all RLS.",
                    "Only create the admin client in server-only modules (`import 'server-only'`).")
                break

        # PF006: open Firebase rules
        fb_test = re.search(r"(?:^|/)(?:emulators?|conformance|tests?|__tests__|fixtures?|e2e|mocks?)(?:/|$)", low) is not None  # rules for a local emulator or a test suite
        if not ex and not fb_test and (low.endswith(("firestore.rules", "storage.rules")) or os.path.basename(low) in ("firestore.rules", "storage.rules")):
            # "any signed-in user": the Firebase twin of the Supabase `to authenticated using (true)` policy
            helpers = set(re.findall(r"function\s+(\w+)\s*\(\s*\)\s*\{\s*return\s+request\.auth(?:\.uid)?\s*!=\s*null\s*;?\s*\}", t))
            cond = r"(?:request\.auth(?:\.uid)?\s*!=\s*null" + "".join("|" + re.escape(h) + r"\(\)" for h in sorted(helpers)) + ")"
            for m in re.finditer(r"allow\s+([a-z,\s]+?)\s*:\s*if\s+" + cond + r"\s*;", t):
                ops = {o.strip() for o in m.group(1).split(",")}
                if ops & {"write", "update", "delete"}:
                    before = t[:m.start()]
                    path = (re.findall(r"match\s+(/[^\s{]*(?:\{[^}]*\}[^\s{]*)*)\s*\{", before) or ["?"])[-1]
                    add("PF006", f"Firebase rule lets any signed-in user change or delete `{path}`", "high", "needs_validation", rel, line_of(t, m.start()),
                        "Anyone can create an account, so this protects the data only from people who have not signed up. Fine for a shared board; a hole for per-user data.",
                        "Add ownership, e.g. `&& request.auth.uid == resource.data.ownerId`, or restrict to an admin claim.")
            for m in re.finditer(r"allow\s+(?:read|write|read\s*,\s*write|write\s*,\s*read|get|list|create|update|delete)[^;]*?(?::\s*if\s+true\s*;|;)", t):
                frag = m.group(0)
                if ":" in frag and not re.search(r":\s*if\s+true\s*;$", frag):
                    continue  # `if x == true` is a real condition, only a bare `if true` is open
                if re.match(r"allow\s+(read|list)\s*:", frag):
                    add("PF006", "Firebase rule lets anyone read this path", "medium", "needs_validation", rel, line_of(t, m.start()),
                        "Fine for public assets (avatars, published posts); a leak for anything per-user.",
                        "If it is not meant to be public, require `request.auth != null` and ownership.")
                    continue
                if re.match(r"allow\s+get\s*:", frag):
                    add("PF006", "Firebase rule lets anyone fetch a document by its ID", "medium", "needs_validation", rel, line_of(t, m.start()),
                        "Fine for share-by-secret-link designs when listing is denied and IDs are unguessable; a leak otherwise.",
                        "Confirm `allow list` is false and document IDs are long random values.")
                    continue
                add("PF006", "Firebase rule allows access to everyone", "critical", "confirmed", rel, line_of(t, m.start()),
                    "Anyone with your (public) Firebase config can read or overwrite this data.",
                    "Require auth and ownership, e.g. `allow read, write: if request.auth != null && request.auth.uid == userId;`")
            for m in re.finditer(r"request\.time\s*<\s*timestamp\.date\(", t):
                add("PF006", "Firebase rules still in test mode (time-limited open access)", "critical", "confirmed", rel,
                    line_of(t, m.start()),
                    "Test-mode rules let anyone read and write the whole database until the date passes.",
                    "Replace with auth- and ownership-based rules before launch.")
        if not ex and not fb_test and os.path.basename(low) == "database.rules.json":
            for m in re.finditer(r"\"\.(read|write)\"\s*:\s*(true|\"true\")", t):
                add("PF006", "Realtime Database rule open to everyone", "critical", "confirmed", rel, line_of(t, m.start()),
                    "Anyone can read/write this path.", "Use `auth != null && auth.uid === $uid` style rules.")

        # PF004/PF005: Supabase SQL
        if low.endswith(".sql"):
            pass  # handled below across all migrations together

        # a comment that says "signature is never checked" or "no rate limit" must not count as the check being there
        tcode = re.sub(r"(?m)(?<![:\"'`])//[^\n]*|^\s*#[^\n]*", "", re.sub(r"/\*.*?\*/", "", t, flags=re.S)) if low.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py")) else t
        # PF007: Stripe webhook without signature verification
        if not ex and (re.search(r"stripe", t, re.I) or re.search(r"stripe|webhook", low)) and re.search(r"webhook|checkout\.session\.completed|invoice\.paid|customer\.subscription", t + low, re.I) \
                and re.search(r"(checkout\.session\.completed|payment_intent\.succeeded|invoice\.paid|customer\.subscription\.\w+)", t) \
                and not re.search(r"constructEvent(Async)?|construct_event|verifyHeader|Webhook\.construct|ConstructEvent|stripe-signature|Stripe-Signature|STRIPE_WEBHOOK_SECRET", tcode):
            m = re.search(r"(checkout\.session\.completed|payment_intent\.succeeded|invoice\.paid|customer\.subscription\.\w+)", t)
            add("PF007", "Stripe webhook handled without signature verification", "critical", "needs_validation", rel,
                line_of(t, m.start()),
                "Anyone can POST a fake 'payment succeeded' event and unlock paid features for free.",
                "Verify with `stripe.webhooks.constructEvent(rawBody, req.headers['stripe-signature'], STRIPE_WEBHOOK_SECRET)`.")

        # PF011: SQL built from strings
        if not ex and not low.endswith((".md", ".json")):
            for m in re.finditer(r"(\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw|\.raw)\s*\(\s*`[^`]*\$\{|"
                                 r"\.(?:query|execute)\s*\(\s*`[^`]*\$\{|"
                                 r"\.(?:execute|executescript)\s*\(\s*f[\"'][^\"']*\{|"
                                 r"\.(?:execute)\s*\(\s*[\"'][^\"']*[\"']\s*(?:%|\+)\s*\w|"
                                 r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(\s*(?:[\"'][^\"']*[\"']\s*\+|[A-Za-z_]\w*\s*[,)])", t):
                stmt = line_text(t, line_of(t, m.start()))
                if m.group(0).lstrip().startswith(".raw") and not re.search(r"\b(?:sql|knex|db|prisma|trx|tx|sequelize|database)\.raw\s*\($", t[max(0, m.start() - 12):m.start()] + m.group(0).split("(")[0] + "("):
                    continue  # `.raw(` on something that is not a database handle (i18n, markdown, ...)
                if len(stmt) > 600 or re.search(r"(^|/)(generated|scripts?|tools?|migrations?|seeds?|runtime)/|migrat|seed", low):
                    continue  # generated bundles and one-off maintenance scripts are not request handlers
                if re.fullmatch(r"(?:safe_?ident\([^)]*\)|[A-Z][A-Z0-9_]*|placeholders?|columns?|cols|fields?|where(?:Clause)?(?:\.join\([^)]*\))?|conditions?(?:\.join\([^)]*\))?|set(?:Clause|s)?|values?Sql)",
                                " ".join(re.findall(r"\$?\{([^}]*)\}", stmt)).strip() or "x"):
                    continue  # a constant, a quoted identifier or a parameter-placeholder list
                interp = re.findall(r"(\w+)\s+\$?\{[^}]*\}", stmt)
                if interp and all(w.lower() in ("from", "into", "table", "join", "update", "exists", "view", "index") for w in interp):
                    continue  # only table/identifier names are interpolated; verify by hand if they come from users
                add("PF011", "SQL query built with string interpolation", "high", "needs_validation", rel, line_of(t, m.start()),
                    "If any interpolated value comes from the user, this is SQL injection.",
                    "Use parameters: `db.query('... where id = $1', [id])` / Prisma tagged `$queryRaw`.")

        # PF012: debug on
        if not ex and low.endswith(".py"):
            for m in re.finditer(r"^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True", t, re.M):
                add("PF012", "Debug mode enabled", "medium", "needs_validation", rel, line_of(t, m.start()),
                    "Debug pages leak source, settings and sometimes give a remote shell (Werkzeug console).",
                    "Read DEBUG from env and default it to False.")

        # PF001: a real-looking secret hardcoded as the fallback for a missing variable
        if not ex and not low.endswith((".md", ".json", ".yml", ".yaml", ".lock")):
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_.]*(?:key|secret|token|password|passwd|credential)[A-Za-z0-9_]*(?:[\"'`]?\s*\))?)\s*(?:\|\||\?\?)\s*[\"'`]([A-Za-z0-9_\-+/=.]{16,200})[\"'`]", t, re.I):
                name, val = m.group(1), m.group(2)
                if PLACEHOLDER.search(val) or re.search(r"(?i)secret|default|change|local|test|demo|sample|dev|key$|^[a-z\-_.]+$|^sb_publishable_|^pk_(live|test)_|^https?:", val):
                    continue
                if PUBLIC_OK.search(name) or re.search(r"(?i)storage_?key|cache_?key|public|publishable|anon", name):
                    continue
                if _entropy(val) < 3.5:
                    continue
                if val.startswith("AIza") and (re.search(r"(?i)firebase", name) or re.search(r"authDomain|messagingSenderId|storageBucket", t[max(0, m.start() - 400):m.end() + 400])):
                    continue  # a Firebase web API key identifies the project and ships in every page; rules protect the data, not this key
                jm = JWT_RE.search(val)
                if jm and (b64json(jm.group(1)).get("iss") == "supabase-demo" or b64json(jm.group(1)).get("role") == "anon"):
                    continue  # the local-development demo key, or a public anon key
                add("PF001", "Secret hardcoded as a fallback value", "high", "confirmed", rel, line_of(t, m.start()),
                    "When the variable is unset this literal is used, and it sits in the repository for anyone to read either way.",
                    "Delete the literal, fail when the variable is missing, and rotate the key.",
                    evidence=line_text(t, line_of(t, m.start())).replace(val, val[:4] + "…******"))

        # PF014: weak JWT secret fallback
        if not ex:
            for m in re.finditer(r"(?<![A-Z_])(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|NEXTAUTH_SECRET|SECRET_KEY)\b[^\n]{0,40}(?:\|\||\?\?|\bor\b|getenv\([^,]+,)\s*[\"'][^\"']{1,32}[\"']", t):
                add("PF014", "Auth secret has a hardcoded fallback", "high", "confirmed", rel, line_of(t, m.start()),
                    "If the env var is missing in production, tokens are signed with a guessable secret and can be forged.",
                    "Fail fast when the secret is missing instead of falling back.")

        # PF016: Django settings
        base = os.path.basename(low)
        if not ex and low.endswith(".py") and (base.startswith("settings") or "/settings/" in low):
            for m in re.finditer(r"^SECRET_KEY\s*=\s*[\"']([^\"']{12,})[\"']", t, re.M):
                if PLACEHOLDER.search(m.group(1)) or re.search(r"(?i)test|synthetic|not[-_ ]for|unsafe|fake", m.group(1)):
                    continue
                if re.search(r"^SECRET_KEY\s*=\s*(?:os\.|env|config|getenv|environ|get_random)", t, re.M):
                    continue  # the literal is overridden from the environment further down
                # `django-insecure-` is what `startproject` writes: a problem only once this settings file is deployed
                starter = m.group(1).startswith("django-insecure-")
                add("PF016", "Django SECRET_KEY is hardcoded" + (" (the `startproject` default)" if starter else ""),
                    "high", "needs_validation" if starter else "confirmed", rel, line_of(t, m.start()),
                    "Whoever reads the repo can forge session cookies and password-reset links."
                    + (" Harmless on your laptop; a real hole if this settings file is the one you deploy." if starter else ""),
                    "`SECRET_KEY = os.environ['DJANGO_SECRET_KEY']`, then rotate the old value.")
            for m in re.finditer(r"^ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']\s*\]", t, re.M):
                add("PF016", "Django ALLOWED_HOSTS accepts any host", "medium", "needs_validation", rel, line_of(t, m.start()),
                    "Enables Host-header attacks (poisoned password-reset links, cache poisoning).",
                    "List your real domains.")

        # PF017: CSRF switched off on a Django view
        if not ex and low.endswith(".py"):
            for m in re.finditer(r"^\s*@csrf_exempt\b", t, re.M):
                add("PF017", "CSRF protection switched off for this view", "medium", "needs_validation", rel, line_of(t, m.start()),
                    "Fine for a webhook that verifies a signature. On a cookie-authenticated view, any website can act as the logged-in user.",
                    "Remove `@csrf_exempt`, or verify the caller's signature inside the view.")

        # PF018: Convex function callable by anyone
        if not ex and (low.startswith("convex/") or "/convex/" in low) and "_generated" not in low and low.endswith((".ts", ".js")):
            if not CONVEX_AUTH.search(t):
                m = re.search(r"export\s+const\s+\w+\s*=\s*(mutation|action)\s*\(", t) or re.search(r"export\s+const\s+\w+\s*=\s*(query)\s*\(", t)
                if m:
                    write_fn = m.group(1) != "query"
                    add("PF018", f"Convex {m.group(1)} with no auth check in this file", "high" if write_fn else "low", "needs_validation",  # read-only files are mostly public data
                        rel, line_of(t, m.start()),
                        "Every exported query/mutation/action is a public endpoint: anyone can call it with any arguments.",
                        "Start the handler with `const user = await ctx.auth.getUserIdentity(); if (!user) throw ...`, or make it `internalMutation`.")

        # PF019: Clerk middleware that protects nothing
        if not ex and re.fullmatch(r"(src/)?(middleware|proxy)\.(ts|js|mjs)", low) and "clerkMiddleware" in t:
            if not re.search(r"\.protect\s*\(|createRouteMatcher|redirectToSignIn|auth\(\)\.userId|userId", t):
                m = re.search(r"clerkMiddleware\s*\(", t)
                add("PF019", "Clerk middleware does not protect any route", "medium", "needs_validation", rel, line_of(t, m.start()),
                    "`clerkMiddleware()` on its own leaves every route public. That is safe only if each page and API route checks `auth()` itself.",
                    "Add `createRouteMatcher([...])` and `await auth.protect()` for the private routes.")

        # PF020: secret baked into a mobile app's config
        if not ex and base in ("app.json", "app.config.js", "app.config.ts", "eas.json"):
            for m in re.finditer(r"[\"']?([A-Za-z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE)[A-Za-z0-9_]*)[\"']?\s*:\s*[\"']([^\"'$\s]{16,})[\"']", t, re.I):
                if PLACEHOLDER.search(m.group(2)):
                    continue
                add("PF020", f"Secret `{m.group(1)}` is baked into the mobile app", "high", "confirmed", rel, line_of(t, m.start()),
                    "Everything in the app config ships inside the app binary; anyone can unzip it and read the value.",
                    "Keep the secret on a server (edge function) and have the app call that instead.")

        # PF021: JWT accepted without checking its signature
        if not ex and not low.endswith((".md", ".json")):
            for m in re.finditer(r"verify_signature[\"']?\s*:\s*False|algorithms\s*[:=]\s*\[\s*[\"']none[\"']|jwt\.decode\([^)\n]*verify\s*=\s*False", t):
                add("PF021", "Token accepted without verifying its signature", "high", "needs_validation", rel, line_of(t, m.start()),
                    "If this token decides who the user is, anyone can write their own token and log in as anybody.",
                    "Verify the signature with the issuer's key and a fixed algorithm list.")

        # PF010: CORS wildcard with credentials
        if not ex and low.endswith(".py") and re.search(r"allow_credentials\s*=\s*True", t):
            m = re.search(r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]|allow_origin_regex\s*=\s*[\"']\.\*[\"']", t)
            if m:
                add("PF010", "CORS allows any origin with credentials", "high", "needs_validation", rel, line_of(t, m.start()),
                    "Any website can make logged-in requests to your API on behalf of your users.",
                    "Allow-list your own origins explicitly.")
        if not ex and re.search(r"credentials\s*:\s*true|Allow-Credentials['\"]?\s*[,:]\s*['\"]?true", t, re.I):
            m = re.search(r"origin\s*:\s*(?:true|['\"]\*['\"])|Allow-Origin['\"]?\s*[,:]\s*['\"]\*", t)
            if m:
                add("PF010", "CORS reflects any origin with credentials", "high", "needs_validation", rel, line_of(t, m.start()),
                    "Any website can make logged-in requests to your API on behalf of your users.",
                    "Allow-list your own origins explicitly.")

        if not ex and re.search(r"Allow-Credentials['\"]?\s*[,:]\s*['\"]?true", tcode, re.I) and not any(f.rule == "PF010" and f.file == rel for f in findings):
            m = re.search(r"Allow-Origin['\"]?\s*[,:]\s*(?:origin|reqOrigin|requestOrigin)\b", tcode)
            if m and re.search(r"headers\.get\(\s*['\"]origin['\"]\s*\)|headers\.origin\b|headers\[['\"]origin['\"]\]", tcode, re.I) \
                    and not re.search(r"includes\(\s*(?:req)?[oO]rigin|\.has\(\s*origin|allowed|allowlist|whitelist|ALLOWED|origin\s*===?\s*|endsWith\(|\.test\(\s*origin", tcode):
                m = re.search(re.escape(m.group(0)), t) or m
                add("PF010", "CORS reflects any origin with credentials", "high", "needs_validation", rel, line_of(t, m.start()),
                    "The response copies whatever Origin the request sent and allows cookies, so any website can make logged-in requests to your API on behalf of your users.",
                    "Compare the origin with a fixed list of your own sites before echoing it.")

        # PF026: the browser tells the server what to charge
        if not ex and not client and low.endswith((".ts", ".tsx", ".js", ".mjs")) and re.search(r"unit_amount|paymentIntents\.create|payment_intents", tcode):
            from_body = set()
            for bm in re.finditer(r"(?:const|let|var)\s*\{([^}]{1,400})\}\s*=\s*(?:await\s+)?(?:\w+\.json\(\)|\w+\.body\b|body\b|payload\b|\w+\.formData\(\))", tcode):
                from_body.update(x.split(":")[-1].split("=")[0].strip() for x in bm.group(1).split(","))
            from_body = {x for x in from_body if re.fullmatch(r"[A-Za-z_]\w*", x or "")}
            m = re.search(r"\b(?:unit_amount|amount)\s*:\s*(?:Math\.\w+\(\s*)?(?:Number\(\s*)?(?:(?:body|payload|data|input)\.(\w*(?:amount|price|total|cost)\w*)|([A-Za-z_]\w*))", tcode, re.I)
            name = (m.group(1) or m.group(2)) if m else None
            if m and (m.group(1) or name in from_body) and not re.search(r"donat|tip|pay.?what|custom.?amount|top.?up|gift", t, re.I):
                m2 = re.search(re.escape(m.group(0)), t) or m
                add("PF026", f"The amount to charge (`{name}`) comes from the request", "high", "needs_validation", rel, line_of(t, m2.start()),
                    "The buyer's browser tells your server the price, so a changed request buys the item for one cent.",
                    "Send only the product id and quantity; look the price up on the server (your table or a Stripe Price id).")

        # PF013: unauthenticated AI endpoint (billing abuse)
        is_route = re.search(r"(^|/)(api|routes|functions|server)/|route\.(t|j)s$|supabase/functions/", low) and not client
        defines_handler = re.search(r"export\s+(?:async\s+)?function\s+(?:POST|GET|PUT|PATCH)\b|export\s+const\s+(?:POST|GET)\b|export\s+default\s+(?:async\s+)?function|"
                                    r"\b(?:app|router|server)\.(?:post|get|all|put)\s*\(|Deno\.serve|serve\s*\(|@(?:app|router)\.(?:post|get)|defineEventHandler|"
                                    r"NextApiRequest|RequestHandler|onRequest(?:Post|Get)?\b", t)
        global_guard = re.search(r"\.use\s*\(\s*[\"'`][^\"'`]*[\"'`]\s*,\s*\w*(?:auth|access|guard|jwt|admin|session)\w*", t, re.I)
        guard_import = re.search(r"from\s+[\"'][^\"']*(?:auth|guard|session|limit|protect)[^\"']*[\"']|require\([\"'][^\"']*(?:auth|guard|session|limit)[^\"']*[\"']\)", t, re.I)
        own_check = re.search(r"\bsession\b|authorization|x-api-key|CRON_SECRET|api[_-]?key\s*[!=]==?|bearer", tcode, re.I)
        if is_route and defines_handler and not global_guard and not guard_import and not own_check and not ex and "/_lib/" not in low \
                and re.search(r"openai|anthropic|generativeai|groq|chat\.completions|messages\.create|generateText|streamText", t, re.I):
            if not re.search(r"getUser|getSession|auth\(\)|currentUser|getServerSession|verifyIdToken|requireAuth|isAuthenticated|"
                             r"clerk|jwt\.verify|jwtVerify|Authorization|withAuth|session\.user|auth\.uid|@login_required|Depends\(|"
                             r"\b(?:get|require|check|verify|validate|ensure)\w*(?:User|Profile|Session|Auth|Token|ApiKey)\w*\(", tcode) \
                    and not re.search(r"rate.?limit|limiter|Ratelimit|upstash|throttle|turnstile|recaptcha|hcaptcha", tcode, re.I):
                m = re.search(r"openai|anthropic|generativeai|groq|chat\.completions|messages\.create|generateText|streamText", t, re.I)
                add("PF013", "AI endpoint with no auth and no rate limit", "high", "needs_validation", rel, line_of(t, m.start()),
                    "Anyone can script this endpoint and spend your LLM budget (the #1 surprise bill for AI apps).",
                    "Require a signed-in user and add a per-user rate limit (e.g. Upstash Ratelimit) plus a hard spend cap.")

    # PF004/PF005 across all SQL
    other_db = re.compile(r"(^|/)(neon|planetscale|turso|d1|prisma|drizzle|sqlite|mysql|flyway|liquibase|alembic)(/|[-_.])", re.I)
    def _docs_sql(r: str) -> bool:  # hand-run migrations often live under docs/: keep them, as leads
        return "docs" in r.lower().split("/")[:-1] and not is_example_file(r.lower().replace("docs/", "", 1))
    sql = {r: t for r, t in contents.items() if r.lower().endswith(".sql") and not other_db.search(r)
           and (not is_example_file(r) or _docs_sql(r))}
    has_supabase_dir = any(r.startswith("supabase/") or "/supabase/" in r for r in sql)
    created: dict[str, tuple[str, int]] = {}
    rls_on: set[str] = set()
    rls_on_elsewhere: dict[str, str] = {}  # enabled only by a hand-run file outside supabase/: nothing shows it was applied
    bulk_rls = False
    grant_all = False
    # with sign-up switched off in supabase/config.toml, "any signed-in user" means invited staff only
    def _signup_off(toml: str) -> bool:
        section = ""
        for line in toml.splitlines():
            sm = re.match(r"\s*\[([A-Za-z0-9_.]+)\]\s*$", line)
            if sm:
                section = sm.group(1)
            elif section == "auth" and re.match(r"\s*enable_signup\s*=\s*false", line):
                return True
        return False
    signup_off = any(_signup_off(t) for r, t in contents.items() if r.endswith("supabase/config.toml"))
    granted: set[str] = set()
    revoked: set[str] = set()
    dropped_tables: list[tuple[str, str, int]] = []
    table_cols: dict[str, set[str]] = {}
    dropped: list[tuple[str, str, str, int]] = []
    policy_leads: list = []
    policy_leads_own: list = []  # update policies scoped to the user's own row
    for rel, raw in sorted(sql.items()):
        # blank out comments but keep offsets so line numbers stay right
        t = re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), raw)
        t = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), t, flags=re.S)
        if re.search(r"(?:execute|format)\s*\(?[^;]{0,200}enable\s+row\s+level\s+security", t, re.I | re.S) or \
                re.search(r"pg_tables|information_schema\.tables", t, re.I) and re.search(r"row\s+level\s+security", t, re.I):
            bulk_rls = True  # RLS is switched on in a loop; table-by-table matching cannot see it
        for m in re.finditer(r"create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?:\"?([A-Za-z0-9_]+)\"?\.)?\"?([A-Za-z0-9_]+)\"?\s*\(", t, re.I):
            if m.group(1) and m.group(1).lower() != "public":
                continue  # other schemas are not exposed through the Data API by default
            body = re.match(r"(.*?)\)\s*(?:;|with\b|partition\b|tablespace\b|inherits\b)", t[m.end():], re.S | re.I)
            if body:
                cols = {c.lower() for c in re.findall(r"(?:^|,)\s*\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s+[A-Za-z]", body.group(1), re.M)}
                table_cols.setdefault(m.group(2).lower(), set()).update(cols - {"constraint", "primary", "foreign", "unique", "check", "exclude"})
            if not _docs_sql(rel):
                created.setdefault(m.group(2).lower(), (rel, line_of(t, m.start())))
        for m in re.finditer(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?\s+enable\s+row\s+level\s+security", t, re.I):
            if rel.startswith("supabase/") or "/supabase/" in rel or not has_supabase_dir:
                rls_on.add(m.group(1).lower())
            else:
                rls_on_elsewhere[m.group(1).lower()] = rel
        for m in re.finditer(r"grant\s+([^;]{1,200}?)\s+on\s+([^;]{1,400}?)\s+to\s+([^;]{1,200}?);", t, re.I | re.S):
            if not re.search(r"\b(anon|authenticated|public)\b", m.group(3), re.I) or re.fullmatch(r"\s*usage\s*", m.group(1), re.I):
                continue
            target = m.group(2).lower()
            if re.search(r"all\s+tables\s+in\s+schema\s+\"?public", target) or (re.search(r"^\s*tables\s*$", target) and "default privileges" in t[max(0, m.start() - 200):m.start()].lower()):
                grant_all = True
            elif not re.search(r"\b(schema|function|sequence|routine|type)s?\b", target):
                for name in re.split(r"\s*,\s*", re.sub(r"^\s*table\s+", "", target)):
                    granted.add(name.strip().strip('"').split(".")[-1].strip('"'))
        for m in re.finditer(r"revoke\s+all(?:\s+privileges)?\s+on\s+([^;]{1,400}?)\s+from\s+([^;]{1,200}?);", t, re.I | re.S):
            if re.search(r"\banon\b", m.group(2), re.I) and re.search(r"\bauthenticated\b", m.group(2), re.I):
                for name in re.split(r"\s*,\s*", re.sub(r"^\s*table\s+", "", m.group(1).lower())):
                    revoked.add(name.strip().strip('"').split(".")[-1].strip('"'))
        for m in re.finditer(r"drop\s+table\s+(?:if\s+exists\s+)?(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?", t, re.I):
            dropped_tables.append((m.group(1).lower(), rel, line_of(t, m.start())))
        for m in re.finditer(r"drop\s+policy\s+(?:if\s+exists\s+)?(\"[^\"]+\"|[A-Za-z0-9_]+)\s+on\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?", t, re.I):
            dropped.append((m.group(1).strip('"').lower(), m.group(2).lower(), rel, m.start()))
        undo_file = re.search(r"(?:^|/)(?:rollback|revert|undo|down)[^/]*\.sql$|\.down\.sql$", rel, re.I) is not None  # restores an old state; not what runs going forward
        for m in re.finditer(r"create\s+policy\s+[^;]*?;", t, re.I | re.S):
            if undo_file:
                break
            pol = m.group(0)
            head = re.match(r"create\s+policy\s+(\"[^\"]+\"|[A-Za-z0-9_]+)\s+on\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?", pol, re.I)
            if head:
                pname, ptable = head.group(1).strip('"').lower(), head.group(2).lower()
                pol = pol[head.end():]  # the policy's name is free text: "... for all users" is not `for all`
            else:
                pname = ptable = ""

            def lead(*a, _key=(pname, ptable, rel, m.start())):
                policy_leads.append((_key, a))
            if ptable and re.search(r"\bfor\s+(?:update|all)\b", pol, re.I) and re.search(r"auth\.uid\(\)", pol, re.I) \
                    and not re.search(r"\bto\s+service_role\b", pol, re.I) and not re.search(r"\b(?:in|exists)\s*\(\s*select", pol, re.I):
                policy_leads_own.append(((pname, ptable, rel, m.start()), (pol, line_of(t, m.start()))))
            if re.search(r"user_metadata", pol, re.I) and not re.search(r"\bto\s+service_role\b", pol, re.I):
                where = f" on `{ptable}`" if ptable else ""
                add("PF005", f"RLS policy{where} trusts user_metadata, which every user can edit", "high", "confirmed", rel, line_of(t, m.start()),
                    "Any signed-in user can write their own `user_metadata` from the browser (`supabase.auth.updateUser({ data: { role: 'admin' } })`), so a policy that reads a role from it lets anyone pass.",
                    "Read the role from `app_metadata` (only the server can write it) or from a table the user cannot change.")
            # "is signed in" written as a condition is the same as `to authenticated using (true)`
            signed_in_only = r"(using|with\s+check)\s*\(\s*\(?\s*(?:auth\.role\(\)\s*=\s*'authenticated'|\(?\s*(?:select\s+)?auth\.uid\(\)\s*\)?\s+is\s+not\s+null)\s*\)?\s*\)"
            any_user_cond = re.search(signed_in_only, pol, re.I) is not None
            if any_user_cond:
                pol = re.sub(signed_in_only, lambda mm: mm.group(1) + " (true)", pol, flags=re.I)
                if not re.search(r"\bto\s+[A-Za-z0-9_\", ]+?\s+(?:using|with)\b", pol, re.I):
                    pol = re.sub(r"\b(using|with\s+check)\s*\(\s*true\s*\)", r"to authenticated \1 (true)", pol, count=1, flags=re.I)
            if re.search(r"(using|with\s+check)\s*\(\s*true\s*\)", pol, re.I):
                cmd = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", pol, re.I)
                cmd = cmd.group(1).lower() if cmd else "all"
                role_m = re.search(r"\bto\s+([A-Za-z0-9_\", ]+?)\s+(?:using|with)\b", pol, re.I)
                roles = [x.strip(' "').lower() for x in role_m.group(1).split(",")] if role_m else []
                if roles and not any(x in ("anon", "public", "authenticated") for x in roles):
                    continue  # service_role or a custom database role: not reachable with the browser keys
                to_anon = (not roles or any(x in ("anon", "public") for x in roles)) and not any_user_cond
                form_like = bool(PUBLIC_FORM.search(ptable))
                sensitive = bool(SENSITIVE_TABLE.search(ptable)) and not form_like
                if cmd == "insert":
                    lead("PF005", f"RLS policy lets {'anyone' if to_anon else 'any signed-in user'} insert rows",
                         "low" if form_like or not to_anon else "medium", "needs_validation",
                        rel, line_of(t, m.start()),
                        "Normal for public forms (contact, orders, waitlist). A problem if inserted rows can spoof another user or flood the table.",
                        "Add a check where it matters, e.g. `with check (auth.uid() = user_id)`, plus rate limiting or a captcha for public forms.")
                elif cmd == "select":
                    lead("PF005", "@select:" + ("anyone" if to_anon else "any signed-in user"),
                         "medium" if sensitive else "low", "needs_validation", rel, line_of(t, m.start()),
                        "Fine for truly public data (e.g. blog posts); a leak for anything per-user.",
                        "If this table is meant to be public, leave it. If not, scope it: `using (auth.uid() = user_id)`.")
                else:
                    verb = "read and change" if cmd == "all" else cmd
                    where = f" of `{ptable}`" if ptable else ""
                    lead("PF005", f"RLS policy lets {'anyone' if to_anon else 'any signed-in user'} {verb} every row{where}",
                        "critical" if to_anon else "high", "confirmed" if to_anon or not signup_off else "needs_validation",
                        rel, line_of(t, m.start()),
                        "`using (true)`/`with check (true)` turns RLS off for this operation."
                        + (" Postgres still applies the table's select policies to an update or delete, so the reach is every row that person can read, their own included (think: marking their own invoice as paid)." if cmd in ("update", "delete") else ""),
                        "Scope it to the owner: `using (auth.uid() = user_id) with check (auth.uid() = user_id)`.")
    for (pname, ptable, rel, pos), a in policy_leads:
        # a later migration (or a later line of the same file) that drops the policy wins
        if pname and any(d[0] == pname and d[1] == ptable and (d[2] > rel or (d[2] == rel and d[3] > pos)) for d in dropped):
            continue
        if a[1].startswith("@select:"):
            # Judge a read-everything policy by the columns it exposes when we saw the table being
            # created, and by the table's name only when we did not.
            who = a[1].split(":", 1)[1]
            cols = table_cols.get(ptable)
            if cols is not None:
                hot = sorted(c for c in cols if SENSITIVE_COL.search(c))
                title = (f"RLS policy lets {who} read every row of `{ptable}`, including {', '.join(hot[:4])}" if hot
                         else f"RLS policy makes `{ptable}` readable by {who}")
                # contact details on a shop or a venue are public; on a person they are not
                personal = bool(PERSON_TABLE.search(ptable)) or any(PERSON_COL.fullmatch(c) for c in cols)
                contact = any(re.search(r"(?i)e[-_]?mail|phone|mobile|address", c) for c in hot)
                sev = "low" if not (hot and personal) else ("high" if who == "anyone" and contact and PERSON_TABLE.search(ptable) else "medium")
                a = (a[0], title, sev) + a[3:]
            else:
                a = (a[0], f"RLS policy lets {who} read every row of `{ptable}`" if a[2] == "medium"
                     else f"RLS policy makes `{ptable}` readable by {who}") + a[2:]
        if _docs_sql(rel):
            a = a[:3] + ("needs_validation",) + a[4:]  # we cannot tell whether a script under docs/ was ever run
        add(*a)

    # PF022 / PF023: Supabase storage buckets and views
    all_sql = "\n".join(sql.values())
    for rel, raw in sorted(sql.items()):
        t = re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), raw)
        for m in re.finditer(r"insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*(.*?);", t, re.I | re.S):
            cols = [c.strip().strip('"').lower() for c in m.group(1).split(",")]
            if "public" not in cols:
                continue
            for row in re.findall(r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)", m.group(2)):
                vals = [v.strip() for v in re.split(r",(?![^\[]*\])", row)]
                if len(vals) < len(cols):
                    continue
                d = dict(zip(cols, vals))
                name = d.get("id", d.get("name", "")).strip("'")
                made_private = re.search(r"update\s+storage\.buckets\s+set\s+[^;]*\bpublic\s*=\s*false[^;]*\b(?:id|name)\s*=\s*'"
                                         + re.escape(name) + "'", all_sql, re.I)
                if d.get("public", "").lower() == "true" and PRIVATE_BUCKET.search(name) and not made_private:
                    add("PF022", f"Storage bucket `{name}` is public", "high", "needs_validation", rel, line_of(t, m.start()),
                        "Every file in a public bucket can be downloaded by anyone who has or guesses its URL, with no sign-in and no policy check.",
                        "Make the bucket private (`public = false`) and hand out signed URLs, unless these files are meant for everyone.",
                        evidence=f"storage bucket '{name}' created with public = true")
        views = []
        for m in re.finditer(r"create\s+(?:or\s+replace\s+)?view\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?\s*(with\s*\([^)]*\))?\s*as\b", t, re.I):
            v = m.group(1)
            if m.group(2) and re.search(r"security_invoker\s*=\s*(true|on|1)", m.group(2), re.I):
                continue
            if re.search(r"alter\s+view\s+(?:\"?public\"?\.)?\"?" + re.escape(v) + r"\"?\s+set\s*\(\s*security_invoker\s*=\s*(true|on|1)", all_sql, re.I):
                continue
            if re.search(r"revoke\s+[^;]*\bon\s+(?:table\s+)?(?:\"?public\"?\.)?\"?" + re.escape(v) + r"\"?\s+from[^;]*\banon\b", all_sql, re.I):
                continue
            views.append((v, line_of(t, m.start())))
        if views and project["supabase"] and not _docs_sql(rel):
            names = ", ".join(v for v, _ in views[:6]) + (f" and {len(views) - 6} more" if len(views) > 6 else "")
            add("PF023", "View skips Row Level Security", "high", "needs_validation", rel, views[0][1],
                "A Postgres view runs with its owner's rights unless it is created `with (security_invoker = true)`, so it returns rows that the tables' RLS policies would hide.",
                "`create view ... with (security_invoker = true) as ...`, or revoke the view from `anon`/`authenticated` if only the server reads it.",
                evidence=f"views without security_invoker: {names}")

    # PF025: server code that fetches or changes a row by an id from the request, with the RLS-bypassing key,
    # and never mentions an owner. The classic "change the id in the request, get someone else's data".
    for rel, t in contents.items():
        low = rel.lower()
        if is_example_file(rel) or not low.endswith((".ts", ".tsx", ".js", ".mjs")):
            continue
        serverish = ("supabase/functions/" in low or "/api/" in "/" + low or low.startswith(("server/", "src/server/"))
                     or re.search(r"(^|/)(route|actions?)\.(ts|js)$", low) or re.search(r"^\s*[\"']use server[\"']", t, re.M))
        if not serverish or re.search(r"webhook|cron|seed|migrat|script", low):
            continue
        if not re.search(r"SERVICE_ROLE|service_role|serviceRole|ServiceRole|supabaseAdmin|adminClient|createAdminClient|createServiceClient|\badmin\s*\.\s*from\(|/admin(\.ts)?[\"']", t):
            continue
        if not re.search(r"req(uest)?\.json\(\)|\.body\b|searchParams|params\b|req\.query|formData\(\)", t):
            continue
        tc = re.sub(r"(?m)(?<![:\"'`])//[^\n]*", "", re.sub(r"/\*.*?\*/", "", t, flags=re.S))  # a comment about the owner is not a check
        if OWNER_CHECK.search(tc) or re.search(r"constructEvent|signature|CRON_SECRET|x-[a-z-]*secret", tc, re.I):
            continue
        # Only where a visitor must sign in: an endpoint with no sign-in at all is public by design or another rule's job.
        if not re.search(r"getUser\(|getSession\(|getServerSession|currentUser|getClaims|\bauth\(\)|\bget\w*User\w*\(|\brequire(?:User|Auth|Session)\w*\(|\bverify(?:Token|Jwt|JWT|Session)\w*\(", t):
            continue
        # An admin-only route may look rows up by id; so may code that also queries as the caller.
        if "/admin/" in "/" + low or re.search(r"(?:get|require|assert|is|check|verify)_?Admin|adminOnly|userClient|\bguard\(", t):
            continue
        m = re.search(r"\.from\(\s*[\"'`]([A-Za-z0-9_]+)[\"'`]\s*\)[^;]{0,300}?\.(?:eq|in)\(\s*[\"'`]id[\"'`]\s*,\s*[A-Za-z_$]", t, re.S)
        if not m:
            continue
        add("PF025", f"`{m.group(1)}` row fetched by an id from the request, with no owner check", "high", "needs_validation",
            rel, line_of(t, m.start()),
            "This code uses the service role key, which skips Row Level Security, and looks a row up by an id the caller sends. "
            "Nothing in the file compares the row to the signed-in user, so changing the id may return or change someone else's row.",
            "Add the owner to the query, e.g. `.eq(\"user_id\", user.id)`, or query with the caller's own token so RLS applies.",
            evidence=f"{m.group(1)}: lookup by request id, no user/owner filter in this file")

    # PF027: an "admin" API route that uses the service role key and never asks who is calling
    mw = "\n".join(t for r, t in contents.items() if re.search(r"(^|/)(middleware|proxy)\.(ts|js)$", r.lower()))
    for rel, t in contents.items():
        low = rel.lower()
        if is_example_file(rel) or not low.endswith((".ts", ".js", ".mjs")) or not re.search(r"(^|/)api/(?:.*/)?admin(/|\.)", low):
            continue
        tc = re.sub(r"(?m)(?<![:\"'`])//[^\n]*", "", re.sub(r"/\*.*?\*/", "", t, flags=re.S))
        if not re.search(r"SERVICE_ROLE|service_role|serviceRole|ServiceRole|supabaseAdmin|adminClient|createAdminClient|createServiceClient", tc):
            continue
        if re.search(r"getUser|getSession|\bauth\(|currentUser|authorization|cookies\(|headers\(|\.headers\b|session|token|secret|verify|require[A-Z]\w*\(|guard|isAdmin|assert[A-Z]\w*\(|check[A-Z]\w*\(|apiKey|api_key|password", tc, re.I):
            continue
        if re.search(r"admin", mw, re.I) or re.search(r"matcher[^\n]{0,80}/api", mw):
            continue  # a middleware may guard it
        m = re.search(r"\.from\(\s*[\"'`]([A-Za-z0-9_]+)[\"'`]\s*\)", t)
        if m:
            add("PF027", f"Admin route reads or changes `{m.group(1)}` with the service role key and never checks the caller", "critical", "needs_validation", rel, line_of(t, m.start()),
                "Nothing in this file, and no middleware, looks at who is calling. The service role key skips Row Level Security, so anyone who finds the URL gets what an admin gets.",
                "Read the session at the top of the handler and return 401/403 unless the user is an admin (a role in `app_metadata` or your own table).")

    # PF005: the update policy protects the row, not the column that decides what the user may do
    PRIV_COL = re.compile(r"^(?:role|user_role|is_admin|admin|is_staff|is_superuser|plan|tier|subscription_tier|subscription_status|is_premium|is_pro|credits|balance|permissions)$")
    all_sql = "\n".join(sql.values())
    seen_tbl = set()
    for (pname, ptable, rel, pos), a in policy_leads_own:
        hot = sorted(c for c in table_cols.get(ptable, ()) if PRIV_COL.match(c))
        if not hot or ptable in seen_tbl or not re.search(r"profile|user|account|member|customer|staff|employee|perfil|usuario", ptable) or re.search(r"message|chat|log|event|session", ptable):
            continue  # `role` on a chat message is who spoke, not what the user may do
        if any(d[0] == pname and d[1] == ptable and (d[2] > rel or (d[2] == rel and d[3] > pos)) for d in dropped):
            continue
        guard = (re.search(r"grant\s+update\s*\([^)]*\)\s*on\s+(?:table\s+)?(?:\"?public\"?\.)?\"?" + re.escape(ptable) + r"\b", all_sql, re.I)
                 or re.search(r"revoke\s+(?:update|all)[^;]{0,80}\bon\s+(?:table\s+)?(?:\"?public\"?\.)?\"?" + re.escape(ptable) + r"\b", all_sql, re.I)
                 or any(re.search(r"\b(?:new|old)\." + re.escape(c) + r"\b", all_sql, re.I) for c in hot)
                 or any(re.search(r"\b" + re.escape(c) + r"\b", a[0], re.I) for c in hot))
        if guard:
            continue
        seen_tbl.add(ptable)
        add("PF005", f"Users can change their own `{hot[0]}` in `{ptable}`", "high", "needs_validation", rel, a[1],
            f"The update policy checks which row a user may edit, not which columns. `{', '.join(hot)}` sits in the same row, so a signed-in user can set it from the browser "
            f"(`supabase.from('{ptable}').update({{ {hot[0]}: ... }})`).",
            f"Keep `{hot[0]}` out of reach: `revoke update on public.{ptable} from authenticated; grant update (name, avatar_url) on public.{ptable} to authenticated;`, "
            "or move it to a table users cannot write, or reject the change in a trigger.")

    # PF028: a SECURITY DEFINER function that returns or changes rows by an argument and never asks who is calling
    pf28: dict = {}  # the last definition of a function wins
    for rel, raw in sorted(sql.items()):
        if re.search(r"(?:^|/)(?:rollback|revert|undo|down)[^/]*\.sql$|\.down\.sql$", rel, re.I) or (has_supabase_dir and not (rel.startswith("supabase/") or "/supabase/" in rel)):
            continue
        t = re.sub(r"--[^\n]*", lambda mm: " " * len(mm.group(0)), raw)
        for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?\s*\(([^)]*)\)(.{0,400}?)\bas\s+(\$[A-Za-z_]*\$)(.*?)\4(.{0,200})", t, re.I | re.S):
            fname, args, head, body, tail = m.group(1), m.group(2), m.group(3), m.group(5), m.group(6)
            if not re.search(r"security\s+definer", head + tail, re.I) or re.search(r"returns\s+(?:event_)?trigger", head, re.I) or not args.strip():
                continue
            if re.search(r"token|secret|code|slug|key|hash|password", args, re.I):
                continue  # the argument is itself the proof (a share link, an invite code)
            if re.search(r"auth\.(?:uid|jwt|role|email)\s*\(|current_user|session_user|current_setting|raise\s+exception|request\.jwt|"
                         r"\b\w*(?:require|assert|check|guard|ensure|authori[sz]e|permission|is_admin|is_staff|is_member|has_role|can_|exig|verific|valid)\w*\s*\(", body, re.I):
                continue  # asks who is calling, directly or through a helper
            rm = re.search(r"returns\s+(?:setof\s+)?(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?", head, re.I)
            rtype = rm.group(1).lower() if rm else ""
            if not (rtype in created or rtype in ("table", "json", "jsonb", "record")):
                continue  # helpers that answer yes/no or return one number are how policies are written
            if not re.search(r"\bwhere\b[^;]{0,200}?=\s*(?:\$\d|" + "|".join(re.escape(a_.strip().split()[0]) for a_ in args.split(",") if a_.strip()) + r")\b", body, re.I | re.S):
                continue  # no row picked by an argument
            tm = re.search(r"\b(?:from|update|delete\s+from|into)\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?", body, re.I)
            if not tm or tm.group(1).lower() not in created:
                continue
            if re.search(r"revoke\s+(?:all|execute)[^;]{0,60}on\s+function\s+(?:\"?public\"?\.)?\"?" + re.escape(fname) + r"\b[^;]*from\s+[^;]*\b(?:public|anon|authenticated)\b", all_sql, re.I) \
                    and not re.search(r"grant\s+execute[^;]{0,60}on\s+function\s+(?:\"?public\"?\.)?\"?" + re.escape(fname) + r"\b[^;]*to\s+[^;]*\b(?:anon|authenticated)\b", all_sql, re.I):
                continue
            granted_fn = re.search(r"grant\s+execute[^;]{0,60}on\s+function\s+(?:\"?public\"?\.)?\"?" + re.escape(fname) + r"\b[^;]*to\s+[^;]*\b(?:anon|authenticated|public)\b", all_sql, re.I)
            called = any(re.search(r"\.rpc\(\s*[\"'`]" + re.escape(fname) + r"[\"'`]", ct) for cr, ct in contents.items() if cr.lower().endswith((".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte", ".dart")))
            if not granted_fn and not called:
                continue  # nothing shows the browser can reach it
            # Whole rows handed back are the clear case. A function that returns a few chosen columns or a
            # count is often the right way to publish part of a private table, so it is only a note.
            whole = rtype in created or re.search(r"select\s+(?:\w+\.)?\*\s+from", body, re.I) is not None
            pf28[fname.lower()] = (whole, fname, tm.group(1), rel, line_of(t, m.start()))
    for whole, fname, tbl, rel, ln in pf28.values():
        add("PF028", f"Function `{fname}` " + (f"returns whole rows of `{tbl}` past Row Level Security and never checks the caller" if whole
                                              else f"reads `{tbl}` past Row Level Security for any caller"),
            "high" if whole else "low", "needs_validation", rel, ln,
            "`security definer` runs with the owner's rights, so the table's policies do not apply inside it. The function takes an argument and nothing in its body looks at `auth.uid()`, "
            "so anyone who can call it through the API gets rows that are not theirs." if whole else
            "Fine when the function is how you publish a safe part of a private table (booked dates, a rating average). Check that the columns it returns are meant for every caller.",
            f"Add the owner to the query (`and user_id = auth.uid()`), or make it `security invoker`, or `revoke execute on function public.{fname} from public, anon, authenticated`.")

    # PF022: a storage policy that opens a whole bucket to every signed-in user
    for rel, raw in sorted(sql.items()):
        if re.search(r"(?:^|/)(?:rollback|revert|undo|down)[^/]*\.sql$|\.down\.sql$", rel, re.I):
            continue
        t = re.sub(r"--[^\n]*", lambda mm: " " * len(mm.group(0)), raw)
        for m in re.finditer(r"create\s+policy\s+(\"[^\"]+\"|\w+)\s+on\s+storage\.objects\b([^;]*);", t, re.I | re.S):
            pol = m.group(2)
            if not re.search(r"\bfor\s+(?:select|all)\b", pol, re.I) or not re.search(r"\bto\s+authenticated\b", pol, re.I):
                continue
            um = re.search(r"using\s*\(\s*\(?\s*bucket_id\s*=\s*'([^']+)'\s*(?:::text)?\s*\)?\s*(?:and\s+\(?\s*(?:auth\.role\(\)\s*=\s*'authenticated'|auth\.uid\(\)\s+is\s+not\s+null)\s*\)?\s*)?\)", pol, re.I)
            if not um or re.search(r"avatar|public|image|logo|asset|cover|thumb|media|product|banner|icon|photo|gallery", um.group(1), re.I):
                continue
            if any(d[0] == m.group(1).strip('"').lower() and d[1] == "objects" for d in dropped):
                continue
            add("PF022", f"Any signed-in user can read every file in storage bucket `{um.group(1)}`", "high", "needs_validation", rel, line_of(t, m.start()),
                "The policy checks the bucket and that someone is signed in, not whose file it is. Anyone can sign up, then list and download other people's files.",
                "Scope it to the owner's folder: `using (bucket_id = '" + um.group(1) + "' and (storage.foldername(name))[1] = auth.uid()::text)`.")

    # PF024: Supabase edge function that anyone can call
    for cfg in [r for r in contents if r.endswith("supabase/config.toml") and not is_example_file(r)]:
        section = ""
        for i, line in enumerate(contents[cfg].splitlines(), 1):
            sm = re.match(r"\s*\[([A-Za-z0-9_.\-]+)\]\s*$", line)
            if sm:
                section = sm.group(1)
                continue
            if not (section.startswith("functions.") and re.match(r"\s*verify_jwt\s*=\s*false", line)):
                continue
            fn = section.split(".", 1)[1]
            base_dir = cfg[: -len("config.toml")] + f"functions/{fn}/"
            src = "\n".join(t for r, t in contents.items() if r.startswith(base_dir + "index."))
            src = re.sub(r"[^\n]*Access-Control-Allow-Headers[^\n]*", "", src)  # a CORS header list is not a check
            if not src or EDGE_GUARD.search(src):
                continue
            if any(f.rule == "PF007" and f.file.startswith(base_dir) for f in findings):
                continue  # already reported as an unverified payment webhook
            add("PF024", f"Edge function `{fn}` can be called by anyone", "high", "needs_validation", cfg, i,
                "`verify_jwt = false` removes Supabase's sign-in check, and nothing in the function checks a user, a signature or a shared secret. Anyone who knows the URL can run it.",
                "Check the caller inside the function (`supabase.auth.getUser`, a webhook signature, or a secret header for cron jobs), or turn `verify_jwt` back on.",
                evidence=f"[functions.{fn}] verify_jwt = false")
    if project["supabase"]:
        for tbl, (rel, ln) in created.items():
            if any(d[0] == tbl and (d[1] > rel or (d[1] == rel and d[2] > ln)) for d in dropped_tables):
                continue  # a later migration removed the table
            if tbl not in rls_on and not (tbl in revoked and tbl not in granted):
                in_sb = rel.startswith("supabase/") or "/supabase/" in rel
                if has_supabase_dir and not in_sb:
                    continue  # the project keeps its Supabase schema elsewhere; this SQL is for another database
                if bulk_rls:
                    continue  # enabled dynamically for many tables at once
                # Supabase projects created after 30 May 2026 (and every table created after
                # 30 Oct 2026) reach the Data API only through an explicit GRANT. Without one in
                # the SQL we cannot tell from the repo alone whether the table is exposed.
                exposed = grant_all or tbl in granted
                if tbl in rls_on_elsewhere:
                    add("PF004", f"Row Level Security for `{tbl}` is switched on only in `{rls_on_elsewhere[tbl]}`, not in a migration", "medium", "needs_validation", rel, ln,
                        "The migrations create the table without RLS; a separate SQL file turns it on. If that file was not run on the live database, anyone holding the anon key can read and write the table.",
                        "Move the `enable row level security` line and the policies into a migration, or confirm with the live check.")
                    continue
                add("PF004", f"Supabase table `{tbl}` has no Row Level Security",
                    "critical" if exposed else "high",
                    "confirmed" if in_sb and exposed else "needs_validation", rel, ln,
                    ("The SQL grants this table to the browser roles, so anyone holding the anon key (it ships in your frontend) can read and write it. "
                     "One exception: a project created with Supabase's \"Enable automatic RLS\" option turns RLS on by itself, which this file cannot show. "
                     "The live check tells you which case you are in; writing the line into the migration makes it true everywhere."
                     if exposed else
                     "If this table is exposed to the Data API (older project, a GRANT run elsewhere, or the dashboard toggle), anyone holding the anon key can read and write it. Check the table's API access, or prove it with the live check."),
                    f"`alter table public.{tbl} enable row level security;` then add owner-scoped policies.")

    # A Convex app with no sign-in anywhere (a game, a demo, a public board) is public on purpose: say so once.
    pf18 = [f for f in findings if f.rule == "PF018"]
    if pf18:
        convex_files = [t for r, t in contents.items() if ("/convex/" in "/" + r.lower()) and "_generated" not in r]
        has_auth = any(CONVEX_AUTH.search(t) for t in convex_files) or project.get("clerk") or project.get("authjs") \
            or any("convex-dev/auth" in t or "better-auth" in t for r, t in contents.items() if r.endswith("package.json"))
        if not has_auth:
            first = pf18[0]
            findings[:] = [f for f in findings if f.rule != "PF018"]
            add("PF018", "This Convex app has no sign-in: every function is public", "low", "needs_validation", first.file, first.line,
                "Fine for a public demo or a game. If anything here should belong to one user, add auth and check it in each function.",
                "If it is meant to be public, nothing to do.", evidence=f"{len(pf18)} file(s) with public functions, no auth anywhere in convex/")

    # The same finding in many files (a course repo with twenty settings.py) is one thing to fix, not twenty.
    groups: dict = {}
    for f in findings:
        if f.rule in ("PF012", "PF016", "PF017", "PF018"):
            groups.setdefault((f.rule, f.title, f.confidence), []).append(f)
    for (rule, title, conf), fs in groups.items():
        if len(fs) > 3:
            fs.sort(key=lambda f: (f.file, f.line))
            extra = {id(f) for f in fs[1:]}
            findings[:] = [f for f in findings if id(f) not in extra]
            fs[0].title = f"{title} (in {len(fs)} files)"
            fs[0].fix += " Other files: " + ", ".join(f.file for f in fs[1:6]) + (f" and {len(fs) - 6} more" if len(fs) > 6 else "") + "."

    # de-duplicate by fingerprint
    seen, uniq = set(), []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            uniq.append(f)
    uniq.sort(key=lambda f: (-SEV_ORDER[f.severity], f.confidence != "confirmed", f.file, f.line))
    return uniq, project


def scan_history(root: str, max_commits: int = 2000) -> list[Finding]:
    """Find secrets that were committed once and later removed: they are still in git history."""
    try:
        proc = subprocess.Popen(["git", "-C", root, "log", "--all", "-p", "--no-color", "--unified=0", f"-n{max_commits}",
                                 "--format=%x01%h %ad", "--date=short"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return []
    live_text = ""
    try:
        ls = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, timeout=60).stdout
        for rel in ls.decode("utf-8", "replace").split("\0"):
            if rel and is_text_candidate(rel):
                t = read(root, rel)
                if t:
                    live_text += t
    except (OSError, subprocess.SubprocessError):
        pass
    out: list[Finding] = []
    seen: set[str] = set()
    commit, path = "", ""
    assert proc.stdout is not None
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        if line.startswith("\x01"):
            commit = line[1:]
            continue
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
            continue
        if not line.startswith("+") or not path or len(line) > 5000 or is_example_file(path):
            continue
        hits = [(n, m.group(0)) for n, rx in SECRET_RES for m in rx.finditer(line)]
        for m in JWT_RE.finditer(line):
            c = b64json(m.group(1))
            if c.get("role") == "service_role" and c.get("iss") != "supabase-demo":
                hits.append(("Supabase service_role key", m.group(0)))
        for name, val in hits:
            if PLACEHOLDER.search(val) or val in live_text:
                continue  # placeholders, or still present today (reported by PF001)
            h = hashlib.sha1(val.encode()).hexdigest()[:12]
            if h in seen:
                continue
            seen.add(h)
            out.append(Finding("PF015", f"{name} is still in git history", "critical", "confirmed", path, 0,
                               f"added in commit {commit}: {redact(val)}",
                               "Deleting a secret from the code does not remove it: anyone who can clone the repo can read old commits.",
                               "Rotate the key (that is what actually fixes it). Rewriting history with git filter-repo is optional and does not un-leak it.",
                               h))
            if len(out) >= 50:
                proc.kill()
                return out
    proc.wait()
    return out


def to_sarif(findings: list[Finding]) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = {}
    for f in findings:
        rules.setdefault(f.rule, {"id": f.rule, "name": f.rule, "shortDescription": {"text": f.title},
                                  "help": {"text": f.why + " Fix: " + f.fix}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "guardmeerkat", "version": VERSION,
                                          "informationUri": "https://github.com/Meerkatia/guardmeerkat", "rules": list(rules.values())}},
                      "results": [{"ruleId": f.rule, "level": level[f.severity],
                                   "message": {"text": f"{f.title}. {f.why} Fix: {f.fix}"},
                                   "partialFingerprints": {"guardmeerkat/v1": f.fingerprint},
                                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                                        "region": {"startLine": max(f.line, 1)}}}]}
                                  for f in findings]}]}


def load_ignore(root: str) -> dict[str, str]:
    """`.guardmeerkat-ignore`: one fingerprint per line; text after `#` is the reason it is safe."""
    p = os.path.join(root, IGNORE_FILE)
    out: dict[str, str] = {}
    if os.path.exists(p):
        with open(p, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        for ln in lines:
            fp, _, why = ln.partition("#")
            fp = fp.strip()
            if fp:
                out[fp] = why.strip()
    return out


def named_control(root: str, reason: str) -> str:
    """The `file:line` in a reason, if that file exists in the project and has that line, else ""."""
    for m in CONTROL.finditer(reason or ""):
        rel, ln = m.group(1), int(m.group(2))
        path = os.path.normpath(os.path.join(root, rel))
        if not path.startswith(os.path.normpath(root) + os.sep) or not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as fh:
                count = fh.read(MAX_BYTES * 5).count(b"\n") + 1
        except OSError:
            continue
        if 0 < ln <= count:
            return f"{rel}:{ln}"
    return ""


def rule_out(root: str, fingerprint: str, because: str, findings: list[Finding]) -> str | None:
    """Record a lead as safe on purpose. Returns an error message, or None when it was written."""
    fingerprint = fingerprint.lstrip("#").strip()
    if not any(f.fingerprint == fingerprint for f in findings):
        return f"no current finding has fingerprint {fingerprint}; copy it from the report (#...)"
    if "\n" in because or "#" in because:
        return "keep the reason on one line, without '#'"
    if not named_control(root, because):
        return ("name the control that makes it safe, as file:line of this project, for example\n"
                "  --because \"middleware.ts:14 requireUser() runs before every /api/admin route\"\n"
                "A lead you can neither confirm nor rule out stays open: leave it in the report.")
    p = os.path.join(root, IGNORE_FILE)
    lead = ""
    if os.path.exists(p) and os.path.getsize(p):
        with open(p, "rb") as fh:
            lead = "" if fh.read().endswith(b"\n") else "\n"
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(f"{lead}{fingerprint}  # {because.strip()}\n")
    return None


def changed_files(root: str, base: str) -> set[str] | None:
    """Files changed since the merge base with `base` (committed, staged, unstaged or new), relative to root."""
    def git(*args):
        r = subprocess.run(["git", "-C", root, *args], capture_output=True, timeout=60)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
    mb = (git("merge-base", base, "HEAD") or "").strip() or base
    diff = git("diff", "--name-only", "--relative", "--no-renames", "-z", mb)
    if diff is None:
        return None
    new = git("ls-files", "-z", "-o", "--exclude-standard") or ""
    return {p for p in (diff + new).split("\0") if p}


def to_markdown(findings, verdict, stack, ruled=(), diff=None) -> str:
    """A short report for a pull request comment. Never shows evidence lines, so never any part of a secret."""
    fix_now = [f for f in findings if f.confidence == "confirmed" and SEV_ORDER[f.severity] >= 2]
    look = [f for f in findings if f not in fix_now and SEV_ORDER[f.severity] >= 1]
    notes = [f for f in findings if SEV_ORDER[f.severity] == 0]
    icon = {"NO-GO": "\U0001F534", "CHECK": "\U0001F7E1", "GO": "\U0001F7E2"}[verdict]
    cell = lambda t: str(t).replace("|", "\\|").replace("\n", " ")
    out = [MARKDOWN_MARKER, f"### {icon} Guardmeerkat: {verdict}", ""]
    if diff is not None:
        out.append(f"Only the {diff['files']} file(s) this change touches (since `{cell(diff['base'])[:40]}`) were judged. "
                   "Findings elsewhere in the repository are not shown.")
        out.append("")

    def table(title, items):
        out.extend([f"**{title} ({len(items)})**", "", "| | Where | Problem | Fix |", "|---|---|---|---|"])
        for n, f in enumerate(items, 1):
            loc = f"{f.file}:{f.line}" if f.line else f.file
            out.append(f"| {n} | `{cell(loc)}` | {cell(f.title)} ({f.severity}, {f.rule}) | {cell(f.fix)} |")
        out.append("")

    if fix_now:
        table("Fix before merging", fix_now)
    if look:
        table("Look at these: likely problems to confirm", look)
    if notes:
        out.append(f"{len(notes)} low note(s), probably fine. ")
    if ruled:
        out.append(f"{len(ruled)} lead(s) ruled out on purpose in `{IGNORE_FILE}`"
                   + (f", {sum(1 for r in ruled if not r['control'])} without a named control." if any(not r["control"] for r in ruled) else "."))
    if not findings:
        out.append("Nothing found by the scanner in what it judged.")
    out += ["", f"<sub>guardmeerkat {VERSION} read code and config only: no app was run, no key was used. "
            "Logic bugs need a reading pass (ask your agent: \"is this change safe to ship?\").</sub>"]
    return "\n".join(out) + "\n"


def render(findings, verdict, stack, comparing=False, ruled=(), diff=None) -> str:
    """The report a person reads: what to fix first, what to look at, what is probably fine, and what to do next."""
    import textwrap
    out = [f"guardmeerkat {VERSION}: {verdict}   (stack: {', '.join(stack) or 'unknown'})"]
    if diff is not None:
        out.append(f"Diff mode: judged only the {diff['files']} file(s) changed since {diff['base']}; findings elsewhere are not shown.")
    fix_now = [f for f in findings if f.confidence == "confirmed" and SEV_ORDER[f.severity] >= 2]
    look = [f for f in findings if f not in fix_now and SEV_ORDER[f.severity] >= 1]
    notes = [f for f in findings if SEV_ORDER[f.severity] == 0]

    def wrap(label, text):
        return textwrap.fill(text, 100, initial_indent=f"     {label} ", subsequent_indent=" " * (6 + len(label)))

    def block(title, items, start):
        out.append(f"\n{title} ({len(items)})")
        for n, f in enumerate(items, start):
            loc = f"{f.file}:{f.line}" if f.line else f.file
            out.append(f" {n:>2}. {f.title}")
            out.append(f"     {loc}   [{f.severity} · {f.rule} · #{f.fingerprint}]")
            if f.evidence:
                out.append(f"     > {f.evidence[:140]}")
            if f.why:
                out.append(wrap("Why:", f.why))
            out.append(wrap("Fix:", f.fix))

    if fix_now:
        block("Fix before launch", fix_now, 1)
    if look:
        block("Look at these first: likely problems that need a person or your agent to confirm", look, len(fix_now) + 1)
    if notes:
        out.append(f"\nProbably fine, listed so you can say so on purpose ({len(notes)})")
        for f in notes:
            out.append(f"   · {f.title}   {f.file}:{f.line}")
    if ruled:
        out.append(f"\nRuled out on purpose, with the reason recorded in {IGNORE_FILE} ({len(ruled)})")
        for r in ruled:
            out.append(f"   · {r['title']}   {r['file']}:{r['line']}  [{r['rule']} · #{r['fingerprint']}]")
            if r["control"]:
                out.append(wrap("Safe because:", r["reason"]))
            else:
                out.append(wrap("No named control:", (r["reason"] or "no reason given") +
                                ". Name the file:line that makes it safe, or take it out of the ignore file so it is judged again."))
    if not findings:
        out.append("\nNothing found by the scanner. It reads code and config only: logic bugs (one user reading another's data)\n"
                   "and your live app are not covered. Ask your agent for the full check, or run liveprobe.py on your own URL.")
    elif not comparing:
        out.append("\nNext: ask your agent to \"fix these and prove it\", or save this run with `--json before.json`, fix, and rerun\n"
                   "with `--baseline before.json` to see what is fixed, what is left and what is new.")
    return "\n".join(out)


def to_html(findings, verdict, stack, name) -> str:
    """One self-contained page (no scripts, no outside requests) to keep or send to a teammate."""
    from html import escape as e
    color = {"NO-GO": "#d1242f", "CHECK": "#9a6700", "GO": "#1a7f37"}[verdict]
    fix_now = [f for f in findings if f.confidence == "confirmed" and SEV_ORDER[f.severity] >= 2]
    look = [f for f in findings if f not in fix_now and SEV_ORDER[f.severity] >= 1]
    notes = [f for f in findings if SEV_ORDER[f.severity] == 0]

    def card(f):
        loc = f"{f.file}:{f.line}" if f.line else f.file
        return (f"<article><h3>{e(f.title)}</h3><p class=m>{e(loc)} · {e(f.severity)} · {e(f.rule)} · #{e(f.fingerprint)}</p>"
                + (f"<pre>{e(f.evidence[:200])}</pre>" if f.evidence else "")
                + (f"<p><b>Why</b> {e(f.why)}</p>" if f.why else "") + f"<p><b>Fix</b> {e(f.fix)}</p></article>")

    def section(title, items):
        return f"<h2>{e(title)} ({len(items)})</h2>" + "".join(card(f) for f in items) if items else ""

    body = (section("Fix before launch", fix_now) + section("Look at these first (need a person or an agent to confirm)", look)
            + (f"<h2>Probably fine ({len(notes)})</h2><ul>" + "".join(f"<li>{e(f.title)} <span class=m>{e(f.file)}:{f.line}</span></li>" for f in notes) + "</ul>" if notes else "")
            + ("" if findings else "<p>Nothing found by the scanner.</p>"))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>guardmeerkat: {e(verdict)} · {e(name)}</title>
<style>body{{font:16px/1.55 system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 20px;color:#1f2328;background:#fff}}
@media(prefers-color-scheme:dark){{body{{background:#0d1117;color:#e6edf3}}article{{border-color:#30363d!important}}pre{{background:#161b22!important}}}}
.v{{display:inline-block;padding:6px 18px;border-radius:999px;background:{color};color:#fff;font-weight:700;font-size:22px}}
h1{{font-size:22px;margin:18px 0 4px}}h2{{font-size:17px;margin:34px 0 10px}}h3{{font-size:16px;margin:0 0 4px}}
article{{border:1px solid #d0d7de;border-radius:10px;padding:14px 16px;margin:10px 0}}.m{{color:#848d97;font-size:13px;margin:0 0 8px}}
pre{{background:#f6f8fa;padding:8px 10px;border-radius:6px;overflow:auto;font-size:13px;margin:8px 0}}p{{margin:6px 0}}footer{{margin:40px 0;color:#848d97;font-size:13px}}</style>
<span class=v>{e(verdict)}</span><h1>{e(name)}</h1>
<p class=m>{len(fix_now)} to fix before launch · {len(look)} to look at · {len(notes)} probably fine · stack: {e(', '.join(stack) or 'unknown')}</p>
{body}
<footer>guardmeerkat {VERSION} read this project's code and config only. It did not run the app, and logic bugs and the live site are not covered by this page.
Secrets are never shown in full.</footer></html>"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Pre-launch security scan for AI-built apps")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--min-severity", default="low", choices=list(SEV_ORDER))
    ap.add_argument("--history", action="store_true", help="also look for secrets that were committed and later deleted")
    ap.add_argument("--sarif", dest="sarif_out", help="write findings as SARIF 2.1.0 (GitHub code scanning)")
    ap.add_argument("--baseline", help="a report saved earlier with --json; shows what was fixed, what is left and what is new")
    ap.add_argument("--html", dest="html_out", help="write a one-page report to keep or share")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--diff", metavar="BASE", help="judge only files changed since BASE (a branch, tag or commit), as in a pull request")
    ap.add_argument("--markdown", dest="markdown_out", help="write a short Markdown report for a pull request comment")
    ap.add_argument("--rule-out", metavar="FINGERPRINT", help="record a lead as safe on purpose (needs --because)")
    ap.add_argument("--because", metavar="REASON", help='why it is safe, naming the control as file:line, e.g. "middleware.ts:14 requireUser() runs first"')
    a = ap.parse_args(argv)
    root = os.path.abspath(a.path)
    if not os.path.isdir(root):
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    if bool(a.rule_out) != bool(a.because):
        print("--rule-out and --because go together", file=sys.stderr)
        return 2
    findings, project = scan(root)
    if a.history and project.get("git"):
        findings += scan_history(root)
        findings.sort(key=lambda f: (-SEV_ORDER[f.severity], f.confidence != "confirmed", f.file, f.line))
    if a.rule_out:
        err = rule_out(root, a.rule_out, a.because, findings)
        if err:
            print(err, file=sys.stderr)
            return 2
    diff = None
    if a.diff:
        changed = changed_files(root, a.diff)
        if changed is None:
            print(f"--diff: cannot compare with {a.diff!r} (not a git checkout, or the commit is missing: fetch-depth 0?)", file=sys.stderr)
            return 2
        diff = {"base": a.diff, "files": len(changed)}
        findings = [f for f in findings if f.file in changed]
    ignored = load_ignore(root)
    ruled = [dict(asdict(f), reason=ignored[f.fingerprint], control=named_control(root, ignored[f.fingerprint]))
             for f in findings if f.fingerprint in ignored]
    findings = [f for f in findings if f.fingerprint not in ignored and SEV_ORDER[f.severity] >= SEV_ORDER[a.min_severity]]
    nogo = any(f.confidence == "confirmed" and SEV_ORDER[f.severity] >= 2 for f in findings)
    # low-severity notes alone do not hold up a launch; they are still listed
    verdict = "NO-GO" if nogo else ("CHECK" if any(SEV_ORDER[f.severity] >= 1 for f in findings) else "GO")
    report = {"tool": "guardmeerkat", "version": VERSION, "verdict": verdict, "stack": {k: v for k, v in project.items() if v},
              "counts": {s: sum(1 for f in findings if f.severity == s) for s in SEV_ORDER},
              "findings": [asdict(f) for f in findings], "ruled_out": ruled}
    if diff is not None:
        report["diff"] = diff
    compare = None
    if a.baseline:
        try:
            with open(a.baseline, encoding="utf-8") as fh:
                before = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"cannot read baseline {a.baseline}: {e}", file=sys.stderr)
            return 2
        old = {f["fingerprint"]: f for f in before.get("findings", [])}
        now = {f.fingerprint for f in findings}
        compare = {"before_verdict": before.get("verdict"), "after_verdict": verdict,
                   "fixed": [f for fp, f in old.items() if fp not in now],
                   "remaining": [asdict(f) for f in findings if f.fingerprint in old],
                   "new": [asdict(f) for f in findings if f.fingerprint not in old]}
        report["compare"] = compare
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    if a.html_out:
        with open(a.html_out, "w", encoding="utf-8") as fh:
            fh.write(to_html(findings, verdict, report["stack"], os.path.basename(root)))
    if a.sarif_out:
        with open(a.sarif_out, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(findings), fh, indent=2)
    if a.markdown_out:
        with open(a.markdown_out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(findings, verdict, report["stack"], ruled, diff))
    if not a.quiet:
        print(render(findings, verdict, report["stack"], bool(compare), ruled, diff))
    if compare and not a.quiet:
        print(f"\nBefore: {compare['before_verdict']}  ->  After: {verdict}")
        print(f"  fixed {len(compare['fixed'])}, remaining {len(compare['remaining'])}, new {len(compare['new'])}")
        for f in compare["fixed"]:
            print(f"  fixed   {f['rule']} {f['title']}  ({f['file']})")
        for f in compare["new"]:
            print(f"  ! new     {f['rule']} {f['title']}  ({f['file']}:{f['line']})")
    return 1 if nogo else 0


if __name__ == "__main__":
    sys.exit(main())

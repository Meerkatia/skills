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

try:                                    # the checks of build and deploy files live next to this file
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import flows
    import infra
except ImportError:                     # scan.py copied somewhere by itself still runs
    flows = infra = None
finally:
    sys.path.pop(0)

VERSION = "1.1.0"

SKIP_DIRS = {
    ".git", "node_modules", "dist", "build", ".next", ".nuxt", ".svelte-kit", ".output",
    "vendor", "venv", ".venv", "env", "__pycache__", ".turbo", ".vercel", "coverage",
    "dist-node", "dist-ssr", ".expo", "Pods", "target", ".cache", ".idea", ".vscode", "out",
}
TEXT_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".ejs", ".hbs", ".handlebars", ".njk", ".jinja", ".jinja2", ".j2",
    ".py", ".rb", ".go", ".php", ".java", ".kt", ".swift", ".dart", ".rs",
    ".sql", ".json", ".yml", ".yaml", ".toml", ".env", ".rules", ".html", ".sh",
    ".tf", ".ini", ".cfg", ".conf", ".properties", ".xml", ".plist", ".md", ".prisma",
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
    if base.startswith(".env") or base in {"firestore.rules", "storage.rules", "database.rules.json", "Dockerfile", "requirements.txt", ".dockerignore", "Containerfile"}:
        return True
    if re.fullmatch(r"(?i)(?:[\w.-]*\.)?dockerfile(?:\.[\w.-]+)?", base):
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
                            r"statement|[-_]files?$|identity|id[-_]?card|signature|payslip|tax|bank|chat|message|record|evidence|proof|certificate", re.I)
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

# a condition that is true for every row, however it is spelled
ALWAYS_TRUE = re.compile(r"\b(using|with\s+check)\s*\(\s*\(*\s*(?:"
                         r"([\w.\"]+)\s+is\s+not\s+null\s+or\s+\2\s+is\s+null|([\w.\"]+)\s+is\s+null\s+or\s+\3\s+is\s+not\s+null|"
                         r"(\d+|'[^']*')\s*=\s*\4|([a-z_][\w.]*)\s*=\s*\5|not\s+false|true\s+or\s+[^()]*|(?:[^()]|\([^()]*\))*?\s+or\s+(?:true|1\s*=\s*1))\s*\)*\s*\)(?=\s*(?:;|with\b|using\b|$))", re.I)

PUBLIC_PREFIX = r"(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|GATSBY_)"
PUBLIC_SECRET_NAME = re.compile(
    r"\b(" + PUBLIC_PREFIX + r"[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL|"
    r"DEEPSEEK|OPENROUTER|PERPLEXITY|COHERE|HUGGINGFACE|CLAUDE|(?<=_)AI_(?:API_)?(?=KEY|TOKEN)|(?<=_)LLM_(?:API_)?(?=KEY|TOKEN)|REPLICATE|ELEVENLABS|STRIPE_SK|STRIPE_SECRET|RESEND|SENDGRID|TWILIO_AUTH|DATABASE_URL|DB_PASSWORD|ADMIN)[A-Z0-9_]*)\b")
PUBLIC_OK = re.compile(r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|MEASUREMENT|POSTHOG|SENTRY_DSN|MAPBOX", re.I)
PUBLIC_NEEDS = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|SERVICE_ROLE|DATABASE_URL|PRIVATE")


def b64json(seg: str) -> dict:
    import base64
    try:
        pad = "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg + pad))
    except Exception:
        return {}


# --------------------------------------------------------------------------- routes (any backend, not only Supabase)
#
# A small reader for servers: which routes exist, what stands in front of each one, and what the
# handler does. It follows a route to its controller and one step further to the service it calls,
# through relative imports. It never guesses: a handler it cannot find is not judged.

JS_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
WRITE = {"POST", "PUT", "PATCH", "DELETE", "ACTION"}
SIGNED_IN = re.compile(r"auth|session|token|jwt|protect|log_?in|signed|current_?user|get_?user|require_?user|identity|clerk|passport|guard|verif|secur|api_?key|bearer", re.I)
ROLE_GUARD = re.compile(r"admin|role|permission|authori[sz]e(?!d?_?user)|rbac|moderator|staff|superuser|\bcan[A-Z(]|abilit|owner|\bown[A-Z]|scope|polic|access|member|tenant|manager|seller|instructor|teacher|editor|doctor|restrict|\bonly|only\b|\ballow|\bgrant|\bis[A-Z]\w+(?<!Authenticated)(?<!LoggedIn)(?<!Auth)|\b\w*(?:auth|protect|guard|verify)\w*\(\s*(?!\)|'x'\s*,\s*\{|\{|supabase|options|config)[^)\s]", re.I)
# inside a handler: something refuses people who are signed in but not entitled
ROLE_LIST = r"(?-i:\b(?!\w*SERVICE_ROLE)[A-Z][A-Z_]*_(?:ROLES?|ONLY)\b)|x-[\w-]*(?:admin|internal|service)[\w-]*(?:key|secret|token)|"
REFUSES = re.compile(ROLE_LIST + r"\b403\b|forbidden|\.roles?\b\s*(?:[!=]==?|\.|\?|\)|\]|not\b|in\b)|[\"']role[\"']\s*\]?\)?\s*[!=]=|\brole\s*(?:[!=]==?|not in\b|in\b)|(?:===?|!==?|includes\()\s*[\w.?!]*\brole\b|\w_?[rR]ole[\"']?\s*\]?\)?\s*(?:[!=]=|not in|in )|is_?admin|is_?staff|is_?superuser|permission|require_?(?:admin|role|owner|access|member)|"
                     r"(?:assert|ensure|check|verify|can|has|authorize)_?(?:own|access|admin|role|permission|member|can|belongs|project|workspace|org|team)\w*\s*\(|not.{0,3}author|ownership", re.I)
ADMIN_CHECK = re.compile(ROLE_LIST + r"(?:user|session|auth|me|caller|current_?user|token|payload|claims|decoded|profile|actor|viewer|member\w*|account|locals|request|req)\w*(?:!|\?)?(?:\.\w+(?:!|\?)?)*(?:\.|\[[\"'])(?:\w*role\w*|permissions?)\b|is_?admin|is_?staff|is_?superuser|require_?(?:admin|role)|(?:has|check|assert|verify|can|ensure)_?\w*(?:admin|role|permission|access|can)\w*\s*\(|\b(?:organization|org|tenant|team|company|workspace|school|clinic)_?id\b", re.I)
SIGN_CHECK = re.compile(r"getUser\s*\(|getSession\w*\s*\(|getServerSession|getClaims|\bauth\s*\(|auth\.api|currentUser|getAuth\s*\(|getToken\s*\(|verifyIdToken|jwtVerify|jwt\.(?:verify|decode)|"
                        r"\bverify\w*(?:Token|Jwt|Session|Auth|User)\w*\s*\(|\b(?:require|check|validate|ensure|with|assert|authenticate)_?\w*(?:User|Auth|Session|Login|Admin|Member|Identity|Caller|Principal|Token|Role|Permission)\w*\s*\(|authenticate\w*\s*\(|"
                        r"\bget_?(?:current|auth\w*?|session|server|signed_?in|logged_?in|request|my|active|optional|verified)?_?(?:user|session|auth|member|viewer|identity|caller|principal|actor|account)(?:_?(?:id|session|info|or\w+|from\w+|by_?(?:token|session)\w*))?\s*\(|"
                        r"req(?:uest)?\.(?:user|session|auth|userId)\b|ctx\.(?:state\.)?user\b|locals\.(?:user|session|auth)\b|event\.context\.(?:user|auth|session)\b|serverSupabase(?:User|Session)\s*\(|isAuthenticated\s*\(|c\.get\(\s*[\"'](?:user|session|auth|jwt)|\b401\b|\bcurrent_user\s*\(|authorization|constructEvent|signature|timingSafeEqual|CRON_SECRET|x-[a-z-]*(?:secret|key|token)|api_?key", re.I)
CALLER_WORD = r"(?:user|session|currentUser|current_user|authUser|auth_user|auth|me|caller|claims|payload|decoded|viewer|actor|principal|account|profile|dbUser|token|tokenData|jwtPayload|identity)"
CALLER_USE = re.compile(r"\b(?:req|request|ctx|c|context|event|res)\.(?:state\.|locals\.|context\.|var\.)?(?:user|auth|session|userId|user_id|uid|account|currentUser|jwt)\b(?!\s*(?:=[^=>]|\?\.?\s*\)|[!=]==?\s*(?:null|undefined)))|"
                        r"\b(?:req|request)\.(?:application|client|tenant|org\w*|customer|company|store|shop|merchant|workspace|project|member|student|teacher|employee|admin|agent|identity|principal|claims|apiKey|device|participant)\b(?!\s*=[^=])|"
                        r"\b[aA]uthorization[\"']?\s*:\s*[`\"'\w]|"
                        r"\b" + CALLER_WORD + r"!?\??\.(?:user!?\??\.)?(?:_?\w*[iI]d|sub|uid|email|role\w*|org\w*|tenant\w*|team\w*|workspace\w*|is_?[aA]dmin|username|company\w*)\b|"
                        r"\b(?:user|session|current_user|payload|claims)\[[\"'](?:id|_id|sub|user_id|uid|email|role|user)[\"']\]|"
                        r"c\.get\(\s*[\"'](?:user\w*|session|auth|jwtPayload|tenant\w*|org\w*)[\"']|res\.locals")
PRIVATE_RES = re.compile(r"user|profile|customer|client|patient|member|employee|account|order|payment|invoice|billing|subscription|contract|message|chat|conversation|thread|"
                         r"contact|lead|application|booking|reservation|appointment|claim|medical|prescription|salary|payroll|document|file|upload|note|address|wallet|transaction|transfer|"
                         r"ticket|report|notification|setting|card|loan|expense|receipt|statement|session|credential|secret|api-?_?key|deposit|withdraw", re.I)
OPEN_PATH = re.compile(r"(?<![a-z])(?:upvotes?|downvotes?|reposts?|follow|unfollow|track|view|views|check|event|events|like|likes|vote|votes|quote|search|share|install|setup|status|health|ping|metrics?|public|seed|demo|guest|lookup|validate|cron|socket|token|survey|feedback|contact|submissions?|submit|support)(?![a-z])|log-?_?in|log-?_?out|register|sign-?_?(?:up|in|out)|/auth\b|oauth|forgot|reset|verify|verification|confirm|webhook|callback|newsletter|subscribe|waitlist|analytics|"
                       r"refresh|otp|password|rsvp|inquir|enquir|csrf|captcha|anonymous|estimate|graphql|trpc|inngest|uploadthing|revalidate|preview", re.I)
DB_OP = re.compile(r"\.(?:find\w*|get\w*|select|where|update\w*|delete\w*|destroy|remove\w*|query|execute|scalar\w*|first|one\w*|all|run|filter\w*|save|create\w*|insert\w*|upsert|add|put|set)\s*\(|\b(?:select|update|delete|insert)\b.{0,40}\b(?:from|set|into)\b|\bdb\b|service|repo", re.I)
PRIV_FIELD = re.compile(r"\b(?:role|roles|isAdmin|is_admin|is_superuser|isStaff|is_staff|permissions|credits|balance|plan|tier|isPremium|is_premium|isVerified|is_verified|emailVerified)\b")
USER_RES = re.compile(r"user|profile|(?<![\w-])accounts?\b(?!-)|register|sign-?up|member|employee|customer|/me\b", re.I)
# middleware that never decides who may call: its options must not read as a guard
NEUTRAL = re.compile(r"\s*(?:\(?\s*(?:require\(\s*[\"'])?(?:helmet|cors|morgan|express|compression|cookie\w*|body\w*|session|csrf|csurf|hpp|xss\w*|mongoSanitize|\w*[lL]imit\w*|\w*[lL]ogger\w*|\w*[uU]pload\w*|multer|static|serve\w*|passport\.initialize|passport\.session|i18n\w*|favicon|flash|secureHeaders|prettyJSON|timing|request[iI]d\w*|metrics\w*|error\w*|not[fF]ound\w*)\b)")
PRICE_FIELD = r"(?:price|unit_?price|total|total_?price|total_?amount|sub_?total|amount|discount|discount_?percent|shipping_?(?:cost|fee)|grand_?total)"
SHOP_PATH = re.compile(r"order|checkout|cart|purchase|payment|booking|escrow|invoice/pay", re.I)


# words a guard's text may hold without deciding who may call
KNOWN_GUARD = re.compile(r"auth(?!ori[sz]e)|session|token|jwt|protect|log_?in|signed|current_?user|get_?user|require_?user|identity|clerk|passport|verif|bearer|valid|schema|zod|joi|celebrate|param|query|body|check|parse|sanit|async|wrap|handle|catch|"
                         r"middleware|cache|^(?:io|req|res|next)$|upload|limit|log|response_model|status|tags|summary|description|prefix|depends|security|include_in|deprecated|responses|dependencies|name|operation|user$|user_?model|optional", re.I)
PY_CALLER = re.compile(r"(?:Depends|Security)\(\s*(?:\w+\.)*\w*(?:user|auth|bearer|api_?key|credential|token|principal|identity|claims|admin|actor|member|caller|tenant|role)", re.I)
HELPER_GUARD = re.compile(r"(?:\bawait\s+(?:\w+\.)?|\(\s*|=\s*)(?!\w*[sS]upabase|create\w*Admin|get\w*Admin(?:Client|Db|Supabase)?\()\w*(?:Owned|Owner|Authori[sz]ed|Accessible|Permission|Permitted|Access|Admin|Member|Tenant|Workspace|Compan(?:y|ies)|Organi[sz]ation|Scoped|_owned|_owner|_member|_access|_tenant|_company|_admin)\w*\s*\(|\bauthori[sz]ed[A-Z_]\w*\s*\(|\b(?:require|assert|ensure|check|verify)\w*(?:Staff|Roles?|Moderator|Manager|Superuser|_staff|_role)\w*\s*\(")
SIGNED_HELPER = re.compile(r"(?:\bawait\s+|=\s*|^\s*)(?:require|page|ensure|assert|current|guard|protect|with|my|session)\w*(?:User|Auth|Session|Identity|Login|SignedIn|Principal|Guard|Page|Voter|Actor)\w*\s*\(", re.M)


def guard_text(a: str) -> str:
    """One guard, its strings shortened so that words inside them do not count as code."""
    return re.sub(r"\"[^\"\n]*\"|'[^'\n]*'|`[^`]*`", "'x'", a)[:600]


@dataclass
class Route:
    method: str
    path: str
    file: str
    line: int
    guards: str          # everything that runs before the handler, as text
    own: str             # the handler itself, comments blanked
    deep: str            # the handler plus the services it calls
    where: str = ""      # file of the handler
    where_line: int = 0
    params: str = ""     # Python: the function's parameters
    caller: str = ""     # Python: the parameter that holds the signed-in user
    upstream_unknown: bool = False
    fw_guarded: bool = False   # the framework's own gate (SvelteKit hooks, Nitro middleware, a Nest global guard, Django middleware) asks who is calling
    inputs: str = ""           # names of handler parameters that hold what the client sent (NestJS, Django)
    typed: str = ""            # parameters the framework turns into a number or a UUID: they cannot carry SQL or a path
    unknown_guard: bool = False  # a decorator in front whose name says nothing we know


def _spaces(m: re.Match) -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


def code_only(t: str, rel: str) -> str:
    """The file with comments blanked, offsets kept."""
    if rel.endswith(".py"):
        t = re.sub(r"(?m)^[ \t]*(\"{3}|'{3}).*?\1", _spaces, t, flags=re.S)      # docstrings
        return re.sub(r"(?m)(?:^|(?<=\s))#[^\n\"']*$", _spaces, t)
    t = re.sub(r"(?<![\"'`*\w/])/\*.*?\*/", _spaces, t, flags=re.S)
    t = re.sub(r"\(\s*(req|request|c|ctx)\s+as\s+[\w.<>, \[\]&|]+\)(?=\s*[.?])", r"\1", t)       # (req as AuthedRequest).userId
    return re.sub(r"(?m)(?<![:\"'`\\/])//[^\n]*", _spaces, t)


def split_args(t: str, i: int) -> tuple[list[str], int]:
    """Arguments of the call whose `(` is at i, and the index after its `)`."""
    out, depth, start, j, end = [], 0, i + 1, i, min(len(t), i + 40000)
    while j < end:
        c = t[j]
        if c in "\"'`":
            k = j + 1
            while k < end and t[k] != c and not (c != "`" and t[k] == "\n"):
                k += 2 if t[k] == "\\" else 1
            j = k + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                if t[start:j].strip():
                    out.append(t[start:j].strip())
                return out, j + 1
        elif c == "," and depth == 1:
            out.append(t[start:j].strip())
            start = j + 1
        j += 1
    return out, end


def block_from(t: str, i: int) -> str:
    """The definition that starts on the line of i: up to the line that closes it at the same indent."""
    bol = t.rfind("\n", 0, i) + 1
    indent = re.match(r"[ \t]*", t[bol:]).group(0)
    m = re.compile(r"\n" + re.escape(indent) + r"[}\])][^\n]*").search(t, i)
    eol = t.find("\n", i)
    first = t[i:eol if eol > 0 else len(t)]
    if first.count("{") and first.count("{") == first.count("}") and first.rstrip().endswith((";", "}", ")", ",")):
        return first
    # `async function f(\n  a,\n) {` closes its parameter list first: go on to the body's own brace
    while m and re.match(r"\n[ \t]*\)[^\n]*\{\s*$|\n[ \t]*\}[^\n]*(?:\{|=>)\s*$|\n[ \t]*\}\s*,\s*$", m.group(0)) and m.end() - i < 20000:
        n = re.compile(r"\n" + re.escape(indent) + r"[}\])][^\n]*").search(t, m.end())
        if not n:
            break
        m = n
    return t[i:m.end() if m else min(len(t), i + 6000)]


class Server:
    """Routes of a repository, resolved through its imports."""

    def __init__(self, contents: dict[str, str]):
        self.src = {r: code_only(t, r) for r, t in contents.items()
                    if r.endswith(JS_EXT + (".py",)) and not is_example_file(r) and not re.search(r"\.d\.ts$|\.min\.js$|(^|/)(scripts?|seeds?|migrations?|generated|public|solutions?|mocks?|fixtures?|templates?)/|mock\w*\.\w+$", r, re.I)}
        self.imports = {r: self._imports(r, t) for r, t in self.src.items() if r.endswith(JS_EXT)}
        self.routes: list[Route] = []
        # FastAPI dependencies, by name: what they ask for and what they do
        py = "\n".join(t for r, t in self.src.items() if r.endswith(".py") and re.search(r"\bDepends\b|\bSecurity\b", t))
        self.alias = {m.group(1): " ".join(split_args(py, m.end() - 1)[0]) for m in re.finditer(r"(?m)^(\w+)\s*(?::\s*TypeAlias\s*)?=\s*(?:Annotated\s*\[|(?=(?:Depends|Security)\s*\()\w+\s*\()", py)}
        self.alias.update({m.group(1): m.group(2) for m in re.finditer(r"(?m)^(\w+)\s*=\s*((?:Depends|Security)\([^\n]*\))\s*$", py)})
        self.deps = {}
        for m in re.finditer(r"(?m)^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(", py):
            sig, k = split_args(py, m.end() - 1)
            if any(re.search(r"\bDepends\b|\bSecurity\b", self.named(a)) for a in sig):
                self.deps[m.group(2)] = sig
        self.mounts: dict[str, list[tuple[str, str, str]]] = {}   # router file -> (prefix, guards, mounting file)
        for r, t in self.src.items():
            if r.endswith(JS_EXT) and re.search(r"\.(?:use|route|register)\s*\(", t):
                self._find_mounts(r, t)
        for r, t in self.src.items():
            if r.endswith(".py"):
                self._python(r, t)
                self._django(r, t)
            else:
                if re.search(r"\b(?:express|fastify|hono|koa|@koa/router|elysia|polka|restify)\b|Router\s*\(", t, re.I):
                    self._express(r, t)
                self._next(r, t)
                self._sveltekit(r, t)
                self._nitro(r, t)
                self._remix(r, t)
                if "@Controller" in t:
                    self._nest(r, t)
                if re.search(r"createServer\s*\(|req(?:uest)?\.method\s*===", t) and not re.search(r"[\"']express[\"']|(^|/)(app|pages)/", t[:3000] + r):
                    self._plain_node(r, t)
        mw = [t for r, t in contents.items() if re.search(r"(^|/)(middleware|proxy)\.(ts|js|mjs)$", r)]
        self.next_guarded = any(SIGN_CHECK.search(t) or SIGNED_IN.search(t) for t in mw)

    # -- imports
    def named(self, a: str) -> str:
        """A parameter with its type alias written out: `user: CurrentUser` -> what CurrentUser stands for."""
        ty = re.match(r"\s*(?:\w+\s*:\s*)?(\w+)\s*(?:=|$)", a)
        return a + " = " + self.alias[ty.group(1)] if ty and ty.group(1) in self.alias else a

    def asks_who(self, a: str, depth: int = 0) -> bool:
        """Does this dependency itself depend on the caller? `note = Depends(get_owned_note)` does."""
        return depth < 4 and any(PY_CALLER.search(d) or self.asks_who(d, depth + 1)
                                 for fn in re.findall(r"\b(?:Depends|Security)\(\s*(?:\w+\.)*(\w+)", self.named(a))
                                 for d in map(self.named, self.deps.get(fn, [])))

    def _file(self, base: str, spec: str) -> str | None:
        if spec.startswith("."):
            p = [os.path.normpath(os.path.join(os.path.dirname(base), spec)).replace(os.sep, "/")]
        elif spec.startswith(("@/", "~/")):
            top = re.match(r"(.*?)(?:src|app)/", base)
            pre = top.group(1) if top else ""
            p = [pre + "src/" + spec[2:], pre + spec[2:]]
        else:
            return None
        for q in p:
            q = re.sub(r"\.(?:js|mjs|cjs|ts)$", "", q)
            for ext in (".ts", ".js", ".tsx", ".mjs", ".cjs", ".jsx", "/index.ts", "/index.js"):
                if q + ext in self.src:
                    return q + ext
        return None

    def _imports(self, rel: str, t: str) -> dict[str, tuple[str, str]]:
        out: dict[str, tuple[str, str]] = {}
        for m in re.finditer(r"import\s+(?:type\s+)?([^;\"']{1,1500}?)\s+from\s*[\"']([^\"']+)[\"']|(?:const|let|var)\s+(\w+|\{[^}]*\})\s*=\s*require\(\s*[\"']([^\"']+)[\"']\s*\)", t):
            names, spec = m.group(1) or m.group(3), m.group(2) or m.group(4)
            f = self._file(rel, spec)
            if not f:
                continue
            br = re.search(r"\{(.*)\}", names, re.S)
            for part in (br.group(1).split(",") if br else []):
                a = re.split(r"\s+as\s+|\s*:\s*", part.strip().replace("type ", ""))
                if a[0]:
                    out[a[-1]] = (f, a[0])
            rest = re.sub(r"\{.*\}", "", names, flags=re.S)
            for nm in re.findall(r"\*\s+as\s+(\w+)|(\w+)", rest):
                out[nm[0] or nm[1]] = (f, "*")
        return out

    # -- definitions
    def _define(self, rel: str, name: str) -> tuple[str, int] | None:
        t = self.src.get(rel)
        if t is None or not re.fullmatch(r"[\w$]+", name or ""):
            return None
        n = re.escape(name)
        m = re.search(r"(?m)(?:^[ \t]*|;[ \t]*)(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*" + n + r"\b"
                      r"|^[ \t]*(?:export\s+)?(?:const|let|var)\s+" + n + r"\s*(?::[^=\n]+)?=(?!=)"
                      r"|^[ \t]*(?:module\.)?exports\." + n + r"\s*="
                      r"|^[ \t]*(?:public\s+|private\s+|static\s+)*(?:async\s+)?" + n + r"\s*(?:=\s*async\b|:\s*async\b|:\s*\(|=\s*\(|\([^;\n]*\{\s*$|\(\s*$|\([^;\n]*\)\s*:\s*Promise)", t)
        if m:
            start = m.start() + len(re.match(r"[\s;]*", m.group(0)).group(0))
            return block_from(t, start), line_of(t, start)
        im = self.imports.get(rel, {}).get(name)
        if im and im[0] != rel:
            return self._define(im[0], im[1]) if im[1] != "*" else None
        return None

    def _call_target(self, rel: str, obj: str, fn: str) -> tuple[str, int, str] | None:
        im = self.imports.get(rel, {}).get(obj or fn)
        if im:
            d = self._define(im[0], fn if obj else (im[1] if im[1] != "*" else fn))
            return (*d, im[0]) if d else None
        d = self._define(rel, fn)
        return (*d, rel) if d else None

    def _deep(self, rel: str, body: str) -> str:
        out, seen = [body], set()
        for obj, fn in re.findall(r"\b(?:(\w+)\.)?(\w+)\s*\(", body):
            if (obj, fn) in seen or len(seen) > 40 or fn in ("if", "for", "while", "switch", "catch", "return", "function", "json", "status", "send", "next"):
                continue
            seen.add((obj, fn))
            if obj in ("req", "res", "console", "Math", "JSON", "Object") or not (obj in self.imports.get(rel, {}) or fn in self.imports.get(rel, {}) or not obj or obj == "this"):
                continue
            d = self._call_target(rel, "" if obj == "this" else obj, fn)
            if d and d[0] != body:
                out.append(d[0][:8000])
        return "\n".join(out)[:60000]

    def _handler(self, rel: str, arg: str, at: int) -> tuple[str, str, int] | None:
        """(code, file, line) of a handler given inline, by name, or inside a wrapper such as asyncHandler(...)."""
        if re.search(r"=>|\bfunction\b", arg):
            return arg, rel, at
        m = re.fullmatch(r"(?:(?:\w+\.)?(\w+)\(\s*)?(?:(\w+)\.)?(\w+)(?:\.bind\([^)]*\))?(?:\s*\))?", arg.strip())
        if not m:
            return None
        d = self._call_target(rel, m.group(2) or "", m.group(3))
        return (d[0], d[2], d[1]) if d else None

    # -- Express, Fastify, Hono, Koa
    def _uses(self, t: str, upto: int, path: str | None = None) -> str:
        """Middleware switched on for the whole file before this point."""
        out = []
        for m in re.finditer(r"\b\w+\.(?:use|addHook|register)\s*\(", t[:upto]):
            args, _ = split_args(t, m.end() - 1)
            if args and args[0][:1] in "\"'`":
                pre = args[0].strip("\"'`").rstrip("*").rstrip("/")
                if path is None or not path.startswith(pre):
                    continue
                args = args[1:]
            elif args and "addHook" in m.group(0):
                args = args[1:]
            if len(args) == 1 and args[0] in self._routers(t):
                continue
            out += args
        # a function written in place that never turns anybody away (locale, CORS, a view variable) is no guard
        out = [a for a in out if not re.search(r"=>|\bfunction\b", a[:200]) or re.search(r"\b40[13]\b|[uU]nauthori|[fF]orbidden|redirect\([^)]*(?:log-?_?in|sign-?_?in|auth)|next\(\s*(?:new|err|create)|\bthrow\b", a)]
        return "\n".join(guard_text(a) for a in out if not NEUTRAL.match(a))

    def _routers(self, t: str) -> set[str]:
        return set(re.findall(r"(\w*[rR]out\w*)", t))

    def _find_mounts(self, rel: str, t: str) -> None:
        for m in re.finditer(r"\b\w+\.(?:use|route|register)\s*\(", t):
            args, _ = split_args(t, m.end() - 1)
            pre = ""
            if args and args[0][:1] in "\"'`":
                pre, args = args[0].strip("\"'`"), args[1:]
            if not args:
                continue
            opt = re.search(r"prefix\s*:\s*[\"'`]([^\"'`]+)", args[-1])
            if opt:
                pre, args = opt.group(1), args[:-1]
            if not args:
                continue
            target = args[-1]
            rq = re.fullmatch(r"require\(\s*[\"']([^\"']+)[\"']\s*\)(?:\.\w+)?", target)
            f = self._file(rel, rq.group(1)) if rq else None
            nm = re.match(r"(\w+)(?:\.\w+|\(\))*$", target)
            if not f and nm:
                f = self.imports.get(rel, {}).get(nm.group(1), (None,))[0]
            if f and f != rel and re.search(r"Router\s*\(|new\s+(?:Hono|Elysia)|\.(?:get|post)\s*\(\s*[\"'`]/|\.use\(", self.src.get(f, "")):
                self.mounts.setdefault(f, []).append((pre, self._uses(t, m.start(), pre or "/") + " " + " ".join(guard_text(a) for a in args[:-1] if not NEUTRAL.match(a)), rel))

    def _prefixes(self, rel: str, depth: int = 0) -> list[tuple[str, str]]:
        if depth > 4 or rel not in self.mounts:
            return [("", "")]
        out = []
        for pre, guards, by in self.mounts[rel][:4]:
            for p2, g2 in self._prefixes(by, depth + 1):
                out.append((p2.rstrip("/") + "/" + pre.strip("/") if pre.strip("/") else p2, g2 + " " + guards))
        return out

    def _express(self, rel: str, t: str) -> None:
        pre, up = self._prefixes(rel)[0]
        is_app = re.search(r"\bexpress\s*\(\s*\)|\.listen\s*\(|new\s+Hono\b|[fF]astify\s*\(", t) is not None
        found = [(m.start(), m.group(2), m.group(4), m.group(0).index("(") + m.start())
                 for m in re.finditer(r"\b(\w+)\s*\.\s*(get|post|put|patch|delete)\s*(?:<[^>(]*>)?\(\s*([\"'`])([^\"'`\n]*)\3\s*,", t)
                 if not re.search(r"axios|http|client|api$|cache|redis|store|map|config|headers|params", m.group(1), re.I) or re.search(re.escape(m.group(1)) + r"\s*=\s*(?:new\s+\w+|express|\w*\.?Router)", t)]
        for pos, meth, path, paren in found:
            if re.search(r"\+=\s*[\"'`]", t[t.rfind("\n", 0, pos) + 1:pos]):
                continue        # a generator writing somebody else's server
            args, _ = split_args(t, paren)
            self._add(rel, t, pos, meth, path, args[1:], pre, up, is_app)
        for m in re.finditer(r"\.route\(\s*[\"'`]([^\"'`]*)[\"'`]\s*\)", t):
            j = m.end()
            while True:
                n = re.compile(r"\s*\.\s*(get|post|put|patch|delete|all)\s*\(").match(t, j)
                if not n:
                    break
                args, j = split_args(t, n.end() - 1)
                self._add(rel, t, n.start() + len(n.group(0)) - len(n.group(0).lstrip()), n.group(1), m.group(1), args, pre, up, is_app)

    def _add(self, rel, t, pos, meth, path, args, pre, up, is_app) -> None:
        if not args:
            return
        full = (pre.rstrip("/") + "/" + path.strip("/")).rstrip("/") or "/"
        h = self._handler(rel, args[-1], line_of(t, pos))
        if not h:
            return
        self.routes.append(Route(meth.upper(), full if full.startswith("/") else "/" + full, rel, line_of(t, pos),
                                 f"{up} {self._uses(t, pos, path)} {' '.join(guard_text(a) for a in args[:-1] if not NEUTRAL.match(a))} " + (re.match(r"[\w.]*", args[-1]).group(0) if not re.match(r"async|function|\(", args[-1]) and "(" in args[-1] else ""),
                                 h[0], self._deep(h[1], h[0]), h[1], h[2], upstream_unknown=not is_app and rel not in self.mounts))

    # -- Next.js route handlers and server actions
    def _next(self, rel: str, t: str) -> None:
        m = re.search(r"(?:^|/)app/(.*?)/?route\.(?:ts|js|tsx|mjs)$", rel)
        if m:
            path = "/" + re.sub(r"\([^)]*\)/?", "", m.group(1))
            for f in re.finditer(r"(?m)^export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b", t):
                body = block_from(t, f.start())
                w = re.match(r"export\s+const\s+\w+\s*(?::[^=]+)?=\s*([\w.]+)\s*\(", body)
                self.routes.append(Route(f.group(1), path, rel, line_of(t, f.start()), w.group(1) if w else "", body, self._deep(rel, body), rel, line_of(t, f.start())))
            return
        m = re.search(r"(?:^|/)app/(.*\[\w+\].*?)/?page\.(?:tsx|jsx|js)$", rel)
        d = m and re.search(r"export\s+default\s+(?:async\s+)?(?:function\b|\w+)", t)
        if d and not re.search(r"[\"']use client[\"']", t[:300]):
            body = t[d.start():]
            self.routes.append(Route("GET", "/" + re.sub(r"\([^)]*\)/?", "", m.group(1)), rel, line_of(t, d.start()), "", body, self._deep(rel, t), rel, line_of(t, d.start())))
            return
        m = re.search(r"(?:^|/)pages/(api/.*)\.(?:ts|js)$", rel)
        if m:
            d = re.search(r"export\s+default\s+", t)
            if d:
                self.routes.append(Route("ANY", "/" + m.group(1), rel, line_of(t, d.start()), "", t, self._deep(rel, t), rel, 1))
            return
        m = re.search(r"(?:^|/)pages/(.*)\.(?:tsx?|jsx?)$", rel)
        d = m and re.search(r"(?m)^export\s+(?:async\s+function|function|const)\s+getServerSideProps\b", t)
        if d:
            body = block_from(t, d.start())
            self.routes.append(Route("GET", "/" + m.group(1), rel, line_of(t, d.start()), "", body, self._deep(rel, body), rel, line_of(t, d.start())))
            return
        if re.match(r"\s*[\"']use server[\"']", t):
            for f in re.finditer(r"(?m)^export\s+(?:async\s+function\s+(\w+)|const\s+(\w+)\s*=\s*(?:async\s*)?\()", t):
                body = block_from(t, f.start())
                i = body.find("(")
                args = split_args(body, i)[0] if i >= 0 else []
                self.routes.append(Route("ACTION", (f.group(1) or f.group(2)) + "()", rel, line_of(t, f.start()), "", body, self._deep(rel, body), rel, line_of(t, f.start()), ", ".join(args)))

    # -- SvelteKit: +server endpoints and the form actions of +page.server
    def _fw_gate(self, pattern: str, rel: str) -> bool:
        """Is there a gate file of the framework (in the same app) that asks who is calling and turns strangers away?"""
        top = re.match(r"(.*?)(?:src|server|app)/", rel)
        pre = top.group(1) if top else ""
        return any(f.startswith(pre) and re.search(pattern, f) and (SIGN_CHECK.search(t) or SIGNED_IN.search(t)) and re.search(r"\b40[13]\b|redirect|throw|sendRedirect|createError|Unauthorized|Forbidden", t)
                   for f, t in self.src.items())

    def _sveltekit(self, rel: str, t: str) -> None:
        m = re.search(r"(?:^|/)src/routes/(.*?)/?\+(server|page\.server)\.(?:ts|js)$", rel)
        if not m:
            return
        path = "/" + re.sub(r"\[\[?(?:\.\.\.)?(\w+)(?:=\w+)?\]?\]", r"[\1]", re.sub(r"\([^)]*\)/?", "", m.group(1))).strip("/")
        gate = self._fw_gate(r"(?:^|/)src/hooks\.server\.(?:ts|js)$", rel)
        layouts = " ".join(guard_text(x) for f, x in self.src.items() if re.search(r"\+layout\.server\.(?:ts|js)$", f) and rel.startswith(os.path.dirname(f) + "/") and SIGN_CHECK.search(x))[:600] if m.group(2) != "server" else ""
        if m.group(2) == "server":
            for f in re.finditer(r"(?m)^export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b", t):
                body = block_from(t, f.start())
                self.routes.append(Route(f.group(1), path, rel, line_of(t, f.start()), "", body, self._deep(rel, body), rel, line_of(t, f.start()), fw_guarded=gate))
            return
        a = re.search(r"(?m)^export\s+const\s+actions\b[^=]*=\s*\{", t)
        if not a:
            return
        block = block_from(t, a.start())
        for f in re.finditer(r"(?m)^([ \t]+)(?:async\s+)?(\w+)\s*(?::\s*async\s*)?\(", block):
            if len(f.group(1).replace("\t", "  ")) > 4 or f.group(2) in ("if", "for", "while", "switch", "return", "catch", "fail", "redirect", "error"):
                continue
            b = block.find("{", split_args(block, f.end() - 1)[1])
            if b < 0:
                continue
            body = block[f.start() + len(f.group(1)):split_args(block, b)[1]]
            at = line_of(t, a.start() + f.start())
            self.routes.append(Route("POST", path + "?/" + f.group(2), rel, at, layouts, body, self._deep(rel, body), rel, at, fw_guarded=gate))

    # -- Nuxt and Nitro: one file per endpoint under server/api or server/routes
    def _nitro(self, rel: str, t: str) -> None:
        m = re.search(r"(?:^|/)server/(api/.*|routes/.*)\.(?:ts|js|mjs)$", rel)
        d = m and re.search(r"export\s+default\s+(?:define(?:Cached)?EventHandler|eventHandler|defineWebSocketHandler|\w*[hH]andler)\s*\(", t)
        if not d or "defineWebSocketHandler" in d.group(0):
            return
        path = re.sub(r"^routes/", "", m.group(1))
        meth = re.search(r"\.(get|post|put|patch|delete)$", path)
        path = "/" + re.sub(r"\.(?:get|post|put|patch|delete)$", "", path)
        path = re.sub(r"/index$", "", re.sub(r"\[(?:\.\.\.)?(\w+)\]", r"[\1]", path)) or "/"
        body = t[d.start():]
        w = re.match(r"export\s+default\s+(\w+)", body)
        method = meth.group(1).upper() if meth else ("ANY" if re.search(r"\b(?:readBody|readValidatedBody|readMultipartFormData|readFormData)\s*\(|\.method\s*[!=]==?\s*[\"'](?:POST|PUT|PATCH|DELETE)", body) else "GET")
        guard = w.group(1) if w and not re.fullmatch(r"define(?:Cached)?EventHandler|eventHandler", w.group(1)) else ""
        self.routes.append(Route(method, path, rel, line_of(t, d.start()), guard, body, self._deep(rel, body), rel, line_of(t, d.start()),
                                 fw_guarded=self._fw_gate(r"(?:^|/)server/middleware/[^/]+\.(?:ts|js)$", rel)))

    # -- Remix and React Router: loader and action of a route file
    def _remix(self, rel: str, t: str) -> None:
        m = re.search(r"(?:^|/)app/routes/(.*)\.(?:tsx?|jsx?)$", rel)
        if not m or not re.search(r"@remix-run/|react-router|@shopify/remix", t):
            return
        seg = re.sub(r"(?:^|/)(?:route|index|_index)$", "", m.group(1)).replace(".", "/")
        path = "/" + "/".join(re.sub(r"^\$(\w*)$", lambda x: "[" + (x.group(1) or "splat") + "]", p).rstrip("_") for p in seg.split("/") if p and not p.startswith("_") and not re.fullmatch(r"\(.*\)", p))
        for f in re.finditer(r"(?m)^export\s+(?:async\s+function\s+(loader|action)\b|const\s+(loader|action)\b[^=]*=)", t):
            kind = f.group(1) or f.group(2)
            body = block_from(t, f.start())
            self.routes.append(Route("POST" if kind == "action" else "GET", path, rel, line_of(t, f.start()), "", body, self._deep(rel, body), rel, line_of(t, f.start())))

    # -- NestJS controllers
    def _nest(self, rel: str, t: str) -> None:
        if not hasattr(self, "_nest_global"):
            mods = "\n".join(self.src.values())
            self._nest_global = re.search(r"provide\s*:\s*APP_GUARD|useGlobalGuards\s*\(", mods) is not None
            self._nest_classes = {c.group(1): f for f, x in self.src.items() for c in re.finditer(r"(?m)^export\s+(?:default\s+)?class\s+(\w+)", x)}
        deco = r"@(\w+)\s*\(((?:[^()]|\([^()]*\))*)\)"
        for c in re.finditer(r"@Controller\s*\(\s*(?:[\"'`]([^\"'`]*)[\"'`]|\{[^}]*path\s*:\s*[\"'`]([^\"'`]*)[\"'`][^}]*\}|\[[^\]]*\])?\s*\)\s*((?:\s*" + deco + r")*)\s*export\s+class\s+(\w+)[^{]*\{", t):
            pre = (c.group(1) or c.group(2) or "").strip("/")
            before = t[max(0, c.start() - 600):c.start()]
            cls_guards = " ".join(re.findall(r"@(?:UseGuards|Auth\w*|Public|SkipAuth|ApiBearerAuth|ApiSecurity|Require\w*|\w*(?:Role|Permission|Admin|Guard|Polic)\w*)\s*\([^)]*\)", before.split("\n\n")[-1] + " " + (c.group(3) or "")))
            end = split_args(t, c.end() - 1)[1]
            cls = t[c.end():end]
            types = dict(re.findall(r"(?:private|public|protected)?\s*(?:readonly\s+)?(\w+)\s*:\s*(\w+)", " ".join(split_args(cls, cls.index("(", cls.index("constructor")))[0]) if "constructor" in cls and "(" in cls[cls.index("constructor"):] else ""))
            for m in re.finditer(r"(?P<d1>(?:[ \t]*@\w+\s*\((?:[^()]|\([^()]*\))*\)[ \t]*\n)*)[ \t]*@(?P<verb>Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:[\"'`](?P<sub>[^\"'`]*)[\"'`]|\[[^\]]*\])?\s*\)\s*\n(?P<d2>(?:[ \t]*@\w+\s*\((?:[^()]|\([^()]*\))*\)[ \t]*\n)*)[ \t]*(?:public\s+|private\s+)?(?:async\s+)?(?P<name>\w+)\s*\(", cls):
                decos = m.group("d1") + " " + m.group("d2")
                sig, j = split_args(cls, m.end() - 1)
                b = cls.find("{", j)
                if b < 0 or b - j > 200:
                    continue
                body = cls[m.start("name"):split_args(cls, b)[1]]
                inputs = [re.search(r"(\w+)\s*\??\s*(?::|$)", re.sub(r"@\w+\s*\((?:[^()]|\([^()]*\))*\)", "", a).strip()) for a in sig if re.search(r"@(?:Param|Body|Query|Headers)\s*\(", a)]
                inputs = [x.group(1) for x in inputs if x]
                who = [re.search(r"(\w+)\s*\??\s*(?::|$)", re.sub(r"@\w+\s*\((?:[^()]|\([^()]*\))*\)", "", a).strip()) for a in sig if re.search(r"@(?:\w*User\w*|Auth\w*|Session|Me|Principal|Caller|Jwt\w*|Account|Tenant\w*|Org\w*)\s*\(", a) and not re.search(r"@(?:Param|Body|Query|Headers|Req|Request|Res|Response)\s*\(", a)]
                who = [x.group(1) for x in who if x]
                typed = [x.group(1) for a in sig if re.search(r"Parse(?:Int|Float|UUID|Bool)Pipe", a) for x in [re.search(r"(\w+)\s*\??\s*:\s*\w+$", a.strip())] if x]
                deep = [body]
                for prop, fn in set(re.findall(r"\bthis\.(\w+)\.(\w+)\s*\(", body)):
                    f = self._nest_classes.get(types.get(prop, ""))
                    d = self._define(f, fn) if f else None
                    if d:
                        deep.append(d[0][:8000])
                public = re.search(r"@(?:Public|SkipAuth|AllowAnonymous|NoAuth|IsPublic)\s*\(", decos + " " + cls_guards) is not None
                guards = " ".join(re.findall(r"@(?:UseGuards|Auth\w*|ApiBearerAuth|ApiSecurity|Require\w*|\w*(?:Role|Permission|Admin|Guard|Polic)\w*)\s*\([^)]*\)", decos)) + " " + cls_guards
                # `@UseGuards(JwtAuthGuard)` is a list of names, not a call that was given a role
                guards = re.sub(r"[@()\[\],]|\bnew\b", " ", re.sub(r"@(?:UseGuards|ApiBearerAuth|ApiSecurity)\s*\(", " ", guard_text(guards)))
                if public:
                    guards = ""
                elif self._nest_global and not SIGNED_IN.search(guards):
                    guards += " GlobalAuthGuard"
                sub = (m.group("sub") or "").strip("/")
                path = "/" + "/".join(x for x in (pre, sub) if x)
                line = line_of(t, c.end() + m.start("verb"))
                self.routes.append(Route("ANY" if m.group("verb") == "All" else m.group("verb").upper(), path, rel, line, guards, body, "\n".join(deep)[:60000], rel, line,
                                         caller=who[0] if who else "", inputs=",".join(inputs), typed=",".join(typed)))

    # -- Django: function views, class-based views and REST framework viewsets
    def _django(self, rel: str, t: str) -> None:
        if not re.search(r"\bdjango\b|rest_framework", t) or re.search(r"(^|/)(?:admin|urls|settings\w*|apps|forms|serializers|models|signals|managers?)\.py$|/management/", rel):
            return
        if not hasattr(self, "_dj"):
            st = "\n".join(x for f, x in self.src.items() if re.search(r"settings[\w/]*\.py$", f))
            gate = re.search(r"DEFAULT_PERMISSION_CLASSES[\"']?\s*:\s*[\[(][^\])]*(?:IsAuthenticated\b|IsAdminUser|DjangoModelPermissions\b)", st) is not None
            mw = re.search(r"LoginRequiredMiddleware|login_required_middleware|RequireLoginMiddleware", st) is not None
            self._dj = (gate, mw)
        drf_gate, mw_gate = self._dj
        known = r"login_required|permission_required|user_passes_test|staff_member_required|superuser_required|api_view|require_\w+|csrf_exempt|csrf_protect|ensure_csrf_cookie|never_cache|cache_page|transaction\.\w+|action|permission_classes|authentication_classes|throttle_classes|renderer_classes|parser_classes|method_decorator|vary_on_\w+|xframe_options_\w+|sensitive_\w+|extend_schema|swagger_auto_schema|ratelimit|property|staticmethod|classmethod"
        for m in re.finditer(r"(?m)^((?:@[^\n]*\n)*)(?:async\s+)?def\s+(\w+)\s*\(\s*request\b([^)]*)\)\s*(?:->[^:]+)?:", t):
            name, decos = m.group(2), m.group(1)
            e = re.compile(r"\n(?=[^\s#)])").search(t, m.end())
            body = t[m.end():e.start() if e else len(t)]
            if name.startswith("_") or not re.search(r"\b(?:render|redirect|\w*Response|Http\w+|get_object_or_404|JsonResponse)\b", body):
                continue
            ids = [a.split(":")[0].split("=")[0].strip() for a in m.group(3).split(",") if a.strip()]
            writes = re.search(r"\.(?:save|delete|update|create|bulk_create|set|add|remove)\s*\(", body) is not None and re.search(r"request\.method\s*[!=]=\s*[\"'](?:POST|PUT|PATCH|DELETE)|request\.(?:POST|data|body|FILES)\b|require_POST|require_http_methods|api_view\(\s*\[[^\]]*(?:POST|PUT|PATCH|DELETE)", decos + body) is not None
            unknown = [d for d in re.findall(r"@([\w.]+)", decos) if not re.fullmatch(known, d.split(".")[-1]) and not SIGNED_IN.search(d) and not ROLE_GUARD.search(d)]
            guards = guard_text(decos) + (" login_required" if (drf_gate and "api_view" in decos and "AllowAny" not in decos) or mw_gate else "")
            body = re.sub(r"\bget_(?:object|list)_or_404\(\s*(\w+)\s*,", r"\1.objects.get(", body)
            path = "/" + re.sub(r"_+", "-", re.sub(r"_?(?:view|api|detail|endpoint)$", "", name)) + "".join("/:" + i for i in ids if re.search(r"(?:^|_)(?:pk|id|slug|uuid)$", i))
            line = line_of(t, m.start(2))
            self.routes.append(Route("POST" if writes else "GET", path, rel, line, guards, body, body, rel, line, m.group(3), inputs=",".join(ids), unknown_guard=bool(unknown)))
        for m in re.finditer(r"(?m)^class\s+(\w+)\s*\(([^)]*)\)\s*:((?:\n[ \t]+[^\n]*|\n[ \t]*(?=\n))+)", t):
            name, bases, body = m.group(1), m.group(2), m.group(3)
            if not re.search(r"ModelViewSet|RetrieveUpdateDestroyAPIView|RetrieveUpdateAPIView|RetrieveDestroyAPIView|RetrieveAPIView|UpdateAPIView|DestroyAPIView|\b(?:DetailView|UpdateView|DeleteView)\b", bases):
                continue
            qs = re.search(r"(?m)^[ \t]+queryset\s*=\s*(\w+)\.objects\.all\(\)|^[ \t]+model\s*=\s*(\w+)", body)
            if not qs or re.search(r"def\s+(?:get_queryset|get_object|filter_queryset|has_object_permission|check_object_permissions|dispatch|test_func)\s*\(", body) or re.search(r"filter_backends|UserPassesTestMixin|Owner|PermissionRequiredMixin", bases + body):
                continue
            model = qs.group(1) or qs.group(2)
            perms = re.search(r"permission_classes\s*=\s*[\[(]([^\])]*)", body)
            ptxt = perms.group(1) if perms else ("IsAuthenticated" if drf_gate and "View" in bases and "rest_framework" in t else "")
            if re.search(r"AllowAny|ReadOnly", ptxt):
                continue
            guards = guard_text(ptxt + " " + " ".join(b for b in bases.split(",") if re.search(r"Mixin", b))) + (" IsAuthenticated" if mw_gate else "")
            guards = re.sub(r"\bIsAuthenticated\b", "login_required", guards)
            unknown = [w for w in re.findall(r"\b([A-Z]\w+)\b", ptxt) if w not in ("IsAuthenticated", "IsAdminUser", "DjangoModelPermissions", "TokenHasReadWriteScope")]
            writes = re.search(r"ModelViewSet|Update|Destroy|Delete", bases) is not None
            line = line_of(t, m.start())
            own = f"{model}.objects.get(pk=pk)" + ("\nobj.save()" if writes else "") + re.sub(r"(?m)^[ \t]+(?:permission|authentication)_classes\s*=[^\n]*", "", body)
            self.routes.append(Route("PUT" if writes else "GET", "/" + re.sub(r"(?<!^)(?=[A-Z])", "-", model).lower() + "s/:pk", rel, line, guards, own, own, rel, line, "pk", inputs="pk", unknown_guard=bool(unknown)))

    # -- a server written on Node's http module
    def _plain_node(self, rel: str, t: str) -> None:
        rx = {m.group(1): re.sub(r"\([^)]*\)", ":id", m.group(2).replace("\\/", "/")).strip("^$") for m in re.finditer(r"(?:const|let)\s+(\w+)\s*=\s*(?:\w+\.match\(\s*)?/(\^?(?:\\/|[^/\n])+)/\w*(?:\.exec\(|\s*\))", t)}
        spans: list[tuple[int, int]] = []
        for m in re.finditer(r"\bif\s*\(", t):
            args, j = split_args(t, m.end() - 1)
            cond = ", ".join(args)
            p = re.search(r"(?:path\w*|url\w*|route)\b[\w.]*\s*(?:===|==|\.startsWith\()\s*[\"'`](/[^\"'`]*)[\"'`]", cond)
            path = p.group(1) if p else next((v for k, v in rx.items() if re.search(r"\b" + k + r"\b", cond)), None)
            if not path or not path.startswith("/") or not re.match(r"\s*\{", t[j:j + 5]):
                continue
            k = t.index("{", j)
            end = split_args(t, k)[1]
            body = t[k:end]
            meth = re.search(r"method\s*===?\s*[\"'](\w+)[\"']", cond)
            fn = max((x.start() for x in re.finditer(r"\bfunction\s+\w+\s*\(|=>\s*\{", t[:m.start()])), default=0)
            before = "\n".join(l for l in t[fn:m.start()].split("\n") if SIGN_CHECK.search(l) and not re.search(r"^\s*(?:if|function|const\s+\w+\s*=\s*(?:async\s*)?\()", l))
            before += "\n".join(t[a:m.start()] for a, b in spans if a < m.start() < b)    # checks at the top of an outer `if (path.startsWith("/admin"))`
            spans.append((k, end))
            only = re.fullmatch(r"\{\s*return\s+(?:await\s+)?(\w+)\([^{}]*\);?\s*\}", body)    # the branch only hands over: the handler is what counts
            d = self._call_target(rel, "", only.group(1)) if only else None
            if d:
                self.routes.append(Route(meth.group(1).upper() if meth else "ANY", path, rel, line_of(t, m.start()), before, d[0], self._deep(d[2], d[0]), d[2], d[1]))
                continue
            self.routes.append(Route(meth.group(1).upper() if meth else "ANY", path, rel, line_of(t, m.start()), before, body, self._deep(rel, body), rel, line_of(t, m.start())))

    # -- FastAPI and Flask
    def _python(self, rel: str, t: str) -> None:
        if not re.search(r"\bfastapi\b|\bflask\b|APIRouter|Blueprint", t, re.I):
            return
        mod = os.path.splitext(os.path.basename(rel))[0]
        if mod == "__init__":
            return
        made = re.search(r"\b(?:APIRouter|FastAPI|Blueprint)\s*\(", t)
        given = split_args(t, made.end() - 1)[0] if made else []
        pre = "".join(re.findall(r"(?:url_)?prefix\s*=\s*[\"']([^\"']*)", " ".join(given))[:1])
        up = " ".join(a for a in given if a.startswith("dependencies"))
        for o, ot in self.src.items():
            if o.endswith(".py") and "include_router" in ot:
                alias = set(re.findall(r"from\s+[\w.]*\b" + re.escape(mod) + r"\s+import\s+(?:router\s+as\s+)?(\w+)", ot)) | {mod}
                for m in re.finditer(r"include_router\s*\(", ot):
                    args, _ = split_args(ot, m.end() - 1)
                    if args and args[0].split(".")[0] in alias:
                        extra = " ".join(args[1:])
                        q = re.search(r"prefix\s*=\s*f?[\"']([^\"']*)", extra)
                        pre = (q.group(1) if q else "") + pre
                        up += " " + extra
                        break
        for m in re.finditer(r"(?m)^([ \t]*)@(\w+)\.(get|post|put|patch|delete|route)\s*\(", t):
            args, j = split_args(t, m.end() - 1)
            if not args or args[0][:1] not in "\"'":
                continue
            d = re.compile(r"\s*((?:@[^\n]*\n\s*)*)(?:async\s+)?def\s+(\w+)\s*\(").match(t, j)
            if not d:
                continue
            sig, k = split_args(t, d.end() - 1)
            e = re.compile(r"\n" + m.group(1) + r"(?=[^\s#)])").search(t, k)
            body = t[k:e.start() if e else len(t)]
            meth = m.group(3).upper()
            if meth == "ROUTE":
                mm = re.search(r"methods\s*=\s*\[([^\]]*)\]", " ".join(args))
                meth = (re.findall(r"\w+", mm.group(1)) or ["GET"])[0].upper() if mm else "GET"
            sigt = ", ".join(sig)
            sig = [self.named(s) for s in sig]
            caller = [s.split(":")[0].split("=")[0].strip() for s in sig if re.search(r"Depends|Security|CurrentUser|Annotated|User\b", s) and re.search(r"user|auth|token|principal|identity|claims|admin|actor|member|caller|viewer|account|profile|current_", s, re.I)
                      and not re.search(r"form|get_db|session\b", s, re.I)]
            caller += [n for n, ty in (map(str.strip, (s + ":").split(":")[:2]) for s in sig) if n not in caller and not re.search(r"Depends|Body|Query|Path", ty)
                       and (re.search(r"^(?:Current|Auth|Org|Admin|Principal|Actor|Caller|Login|Signed|Verified|Active|Require)\w*|(?:Principal|Actor|Admin|CurrentUser|AuthUser)(?:Dep)?\b", ty) or n in ("principal", "actor", "current_user", "admin"))]
            owned = [n for n, s in ((re.split(r"[:=]", s)[0].strip(), s) for s in sig) if n not in caller and self.asks_who(s)]
            caller = owned + caller
            args = args[:1] + [re.sub(r"\b(\w+)\b", lambda w: self.alias.get(w.group(1), w.group(1)), a) if a.startswith("dependencies") else a for a in args[1:]]
            line = line_of(t, m.start() + len(m.group(1)))
            path = pre.rstrip("/") + "/" + args[0].strip("\"'").strip("/")
            guards = " ".join([up] + [guard_text(s) for s in sig if re.split(r"[:=]", s)[0].strip() in caller] + [ guard_text(" ".join(args[1:])), guard_text(d.group(1))] + [guard_text(s) for s in sig if re.search(r"Depends|Security|CurrentUser|Annotated", s) and not re.search(r"get_db|get_session|Session\s*=|OAuth2PasswordRequestForm", s)])
            typed = re.findall(r"<(?:int|float|uuid):(\w+)>", args[0]) + [n for n, ty in re.findall(r"(\w+)\s*:\s*(?:Annotated\[\s*)?(int|float|bool|UUID|uuid\.UUID|UUID4)\b", sigt)]
            self.routes.append(Route(meth, re.sub(r"<(?:\w+:)?(\w+)>|\{(\w+)[^}]*\}", r":\1\2", path) or "/", rel, line, guards, body, body, rel, line, sigt, caller[0] if caller else "", typed=",".join(typed)))


def request_names(r: Route) -> set[str]:
    """Variables of a handler that hold what the client sent."""
    b, out = r.own, set()
    src = r"\(?\s*(?:await\s+)?(?:req|request|ctx\.request|c\.req)\.(?:body|query|params|json\(\)|query\(\)|param\(\)|parseBody\(\))"
    whole = set(re.findall(r"(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*" + src + r"(?:\s*\.catch\([^\n]*\))?\s*(?:as\s+[^;\n]+)?;?\s*(?:\n|$)", b))
    for names in re.findall(r"(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=\n]+)?=\s*(?:" + src + (r"|(?:" + "|".join(map(re.escape, whole)) + r")\b(?!\.)" if whole else "") + r")", b):
        out |= {re.split(r"[:=]", p)[-1 if ":" in p and "=" not in p else 0].strip().lstrip(".") for p in names.split(",")}
    out |= set(re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:String\(|Number\(|parseInt\()?\s*(?:req|request|c\.req)\.(?:body|query|params)\??\.\w+", b))
    out |= set(re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:String\(|Number\()?\s*(?:\w+\.)*(?:searchParams|formData|form|query)\.get\(", b))
    # pages/: getServerSideProps({ query }), const to = typeof query.to === 'string' ? query.to : '/'
    if "getServerSideProps" in b[:200]:
        out |= set(re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*[^;\n]*(?<!typeof )\b(?:\w+\.)?(?:query|params)\??\.\w+", b))
    for w in whole:
        out |= set(re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:String\(|Number\()?\s*" + re.escape(w) + r"\??\.\w+", b))
    if r.file.endswith(".py"):
        out |= {s.split(":")[0].split("=")[0].strip() for s in r.params.split(",") if s.strip() and not re.search(r"Depends|Request\b|Response\b|Session\b|BackgroundTasks|=\s*Security", s)}
        out |= set(re.findall(r"(\w+)\s*=\s*request\.(?:args|form|json|values|query_params|get_json\(\)|GET|POST|data)(?:\.get\(|\[)", b))
    if r.method == "ACTION":
        out |= {re.split(r"[:=]", s)[0].strip() for s in r.params.split(",")}
    out |= {x for x in r.inputs.split(",") if x}
    whole |= {x for x in r.inputs.split(",") if re.fullmatch(r"body|dto|input|data|payload|query|\w+(?:Dto|Input|Data|Body)", x)} if r.file.endswith(JS_EXT) else set()      # NestJS: @Body() dto
    # SvelteKit, Remix, Nitro: params.id, readBody(event), getRouterParam(event, 'id'), getQuery(event)
    out |= set(re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:String\(|Number\(|parseInt\()?\s*(?:(?:event\.|context\.|ctx\.)?params\??\.\w+|getRouterParam\(|(?:event\.)?url\.searchParams\.get\(|\w+\.get\(\s*[\"']\w+[\"']\s*\)\s*(?:as\s+string|\?\.toString\(\)|;|\n))", b))
    for names in re.findall(r"(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=\n]+)?=\s*(?:(?:event\.|context\.|ctx\.)?params\b|(?:await\s+)?(?:readBody|readValidatedBody|getQuery|getRouterParams)\s*(?:<[^>]*>)?\(|Object\.fromEntries\(\s*(?:await\s+request\.formData\(\)|\w*[fF]ormData))", b):
        out |= {re.split(r"[:=]", p)[-1 if ":" in p and "=" not in p else 0].strip().lstrip(".") for p in names.split(",")}
    return {x for x in out if re.fullmatch(r"\w+", x or "")} | {w + "." for w in whole}


def body_names(r: Route) -> set[str]:
    """Expressions that are the whole request body, unchecked."""
    b = r.own
    out = {r"req\.body", r"request\.body", r"ctx\.request\.body"}
    src = r"(?:await\s+)?(?:req|request|ctx\.request|c\.req)\.(?:body|json\(\))"
    out |= {re.escape(x) for x in re.findall(r"(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*" + src + r"(?:\s*\.catch\([^\n]*\))?\s*(?:as\s+[^;\n]+)?;?\s*(?:\n|$)", b)}
    out |= {re.escape(x) for x in re.findall(r"\{[^}]*\.\.\.(\w+)\s*\}\s*(?::[^=\n]+)?=\s*" + src, b)}
    out |= {re.escape(x) for x in re.findall(r"@Body\(\s*\)\s*(\w+)\s*:\s*(?:any|object|unknown|Record<|Partial<)", b)}
    out |= {re.escape(x) for x in re.findall(r"(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?(?:readBody\s*(?:<[^>]*>)?\(|Object\.fromEntries\(\s*(?:await\s+request\.formData\(\)|\w*[fF]ormData))", b)}
    return out


def names_caller(r: Route, deep: bool = False) -> bool:
    """Does the handler use who is calling for anything beyond 'is somebody signed in'?"""
    if r.caller:
        return r.caller != "_" and re.search(r"\b" + re.escape(r.caller) + r"\b", r.own) is not None
    # the whole request goes to another function: what counts happens there
    passed = [x for x in re.findall(r"(?<![\w.])((?:\w+\.)*\w+)\(\s*(?:req|request|c|ctx)\s*[,)]", re.sub(r"^[^{=]*?(?:=>|\{)", "", r.own, count=1))
              if not SIGN_CHECK.search(x + "()") and not re.search(r"limit|log|parse|json|body|valid|ip\b|next|status|param|query|header|cookie|render|redirect|messages?\b|paginat|reverse|csrf", x, re.I)]
    if passed and not deep:
        return names_caller(r, True) or r.deep == r.own or SIGN_CHECK.search(r.deep[len(r.own):]) is not None
    b = re.sub(r"if\s*\(\s*!\s*[\w.?!]+(?:\s*\|\|\s*![\w.?!]+)*\s*\)", " ", r.deep if deep else r.own)
    if CALLER_USE.search(b):
        return True
    for names in re.findall(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:auth|getAuth|currentUser|require\w*|get\w*(?:User|Session|Auth)\w*|req\.(?:user|auth))\b", b) + \
            re.findall(r"(?:(?:const|let|var)\s+|(?<=\n)\s*)(\w*(?:[uU]ser|[oO]wner|[mM]ember|[aA]uth|[cC]aller|[sS]ession|[oO]rg|[tT]enant)\w*)\s*=\s*(?:await\s+)?(?!(?:prisma|db|User|Users|knex|pool|req\.(?:body|params|query))\b)[\w.]+\s*\(", b):
        for n in re.split(r"[,:]", names):
            n = n.strip()
            if re.fullmatch(r"\w+", n) and len(re.findall(r"\b" + n + r"\b", b)) >= 2:
                return True
    return False


def route_leads(contents: dict[str, str]):
    """Yield (rule, title, severity, file, line, why, fix, evidence) for what the routes show."""
    sv = Server(contents)
    routes = sv.routes
    if not routes:
        return
    # one repository can hold several apps: judge each by its own sign-in and sign-up
    tops = sorted({os.path.dirname(f) for f in contents if os.path.basename(f) in ("package.json", "requirements.txt", "pyproject.toml")}, key=len, reverse=True)

    def app_of(f):
        return next((d for d in tops if not d or f.startswith(d + "/")), "")
    everything = "\n".join(sv.src.values())
    apps = {}
    for top in {app_of(r.file) for r in routes}:
        mine = [r for r in routes if app_of(r.file) == top]
        paths = " ".join(r.path for r in mine)
        files = [f for f in contents if app_of(f) == top or not top]
        text_ = "\n".join(sv.src[f] for f in files if f in sv.src)
        apps[top] = (
            # can a stranger get an account? If not, "any signed-in user" is the owner and their staff
            re.search(r"/(?:register|registration|sign-?_?up|join)\b", paths + " " + " ".join("/" + os.path.splitext(f)[0] for f in files), re.I) is not None or
            re.search(r"\bsignUp\w*\s*\(|createUserWith|@clerk/|(?:Google|GitHub|Github|Discord|Facebook|Apple)(?:Provider)?\(\{|<SignUp\b", text_) is not None,
            re.search(r"log-?_?in|sign-?_?in|/auth|/token", paths, re.I) is not None or any(SIGNED_IN.search(r.guards) for r in mine))
    unknown_guard = any(re.search(r"\.use\([^)]*(?:auth|protect|jwt|session)", t, re.I) for t in sv.src.values())
    models = "\n".join(t for f, t in contents.items() if re.search(r"schema|model|entit|types|\.prisma$|\.sql$", f, re.I))
    nested_query = re.search(r"[\"']express[\"']\s*:\s*[\"'][^\w\"']*[1-4]\.", "\n".join(t for f, t in contents.items() if os.path.basename(f) == "package.json")) is not None      # `?a[$ne]=1` becomes an object only there
    mongo = re.search(r"[\"'](?:mongodb|mongoose)[\"']", "\n".join(contents.values())) is not None and not re.search(r"mongo-sanitize|sanitizeFilter[\"']?\s*[,:]\s*true", "\n".join(contents.values()))
    buckets: dict[tuple, list] = {}

    def put(rule, r, sev, title, at=None):
        # `at`: where in the handler, so that the line shown is the line to read
        line = (r.where_line or r.line) + (r.own[:at].count("\n") if at is not None else 0)
        buckets.setdefault((rule, r.file, title, sev), []).append((r, line))

    for r in routes:
        signs_up, has_login = apps[app_of(r.file)]
        path, low = r.path, r.path.lower()
        webhook = re.search(r"webhook|cron|stripe", low + r.file.lower())
        idp = re.search(r":\w+|\[\w+\]", path) or (r.method == "ACTION" and re.search(r"\b\w*[iI]d\b", r.params))
        body = r.own + "\n" + r.deep
        role = ROLE_GUARD.search(r.guards) or REFUSES.search(body)
        in_guard = SIGNED_IN.search(r.guards) is not None
        signed = in_guard or bool(r.caller) or SIGN_CHECK.search(r.own) is not None
        res = [s for s in re.split(r"/", path) if s and not re.match(r"[:\[]|api$|v\d+$", s)]
        res = res[:1] + [s for s in res[1:] if not re.fullmatch(r"(?:by-?)?users?(?:-?id)?|me", s, re.I)]    # /gigs/user/:id is about gigs
        what = res[-1] if res else ""
        what = re.sub(r"\.(?:csv|json|xlsx?|pdf|xml)$", "", what)
        if r.method == "ACTION":
            what = re.sub(r"^(?:get|fetch|update|delete|remove|create|add|edit|set|save|toggle|mark)|ById|Action|\(\)", "", path) or path
        page = re.search(r"(^|/)page\.\w+$", r.file) is not None
        writes = (r.method in WRITE and r.method != "ACTION") or (r.method == "ACTION" and not re.match(r"(?:get|fetch|list|load|check|is|has|find|search|read|count)(?![a-z])", path)
                                                                  and re.search(r"\.(?:insert|update|delete|create|upsert|save|destroy|remove|execute)\w*\s*\(", body)) or (r.method == "ANY" and re.search(r"DELETE|PUT|PATCH", r.own))
        caller = names_caller(r) or HELPER_GUARD.search(r.own) is not None or re.search(r"get\w*(?:Company|Org|Tenant|Workspace|Account|Business)\w*\(\s*req", r.own) is not None
        # a guard whose name says nothing we know: it may well be the check, so stay silent
        unknown = [w for w in re.findall(r"(?<![.\w'])([A-Za-z_]\w{2,})\b(?!\s*[:=.])", re.sub(r"\{.*\}", "", r.guards, flags=re.S)) if not KNOWN_GUARD.search(w) and w not in ("const", "let", "var", "await", "function", "new", "return", "caller")] if r.file.endswith(JS_EXT) else \
                  re.findall(r"(?:Depends|Security)\(\s*(?:\w+\.)*(?!get_|(?!require_(?!user|auth|log_?in|session))\w*(?:user|auth|token|session|db|settings))(\w+)", r.guards)
        rls = re.search(r"supabase", body, re.I) and not re.search(r"service_?role|admin_?client|createAdmin|supabase_?Admin|getAdmin|serviceClient", body, re.I)
        admin = re.search(r"(^|/)admin(?![a-z])", low) is not None
        openp = OPEN_PATH.search(low)
        manage = (re.search(r"(?:users|members|employees|customers|accounts)(?:/[:\[]\w+\]?)?/(?:role|roles|permissions|ban|promote)$", low) and writes) or \
                 (re.search(r"(?:^|/)(?:users|employees|customers)$", low) and r.method == "GET") or (re.search(r"(?:^|/)users/[:\[]\w+\]?$", low) and r.method == "DELETE")
        nextjs = re.search(r"(^|/)(app|pages)/", r.file) and r.file.endswith(JS_EXT) and not in_guard

        if webhook or not DB_OP.search(body) or unknown or r.unknown_guard or rls or \
                (page and not re.search(r"\b(?:prisma|db|sql|pool|knex|mongoose)\b\s*[.`(]|\b[A-Z]\w+\.find", r.own)):
            pass
        elif admin and not page and not role and not openp and not caller:
            if signed:
                put("PF030", r, "high" if signs_up else "low", "Admin route open to every signed-in user")
            elif has_login and (writes or PRIVATE_RES.search(" ".join(res))) and not (nextjs and sv.next_guarded) and not r.fw_guarded and not (r.upstream_unknown and unknown_guard):
                put("PF030", r, "critical", "Admin route with no check at all")
        elif manage and not page and signed and not ROLE_GUARD.search(r.guards) and not ADMIN_CHECK.search(body) and (not caller or low.endswith("role")):
            put("PF030", r, "high" if signs_up else "medium", "Managing users is open to everyone who is signed in")
        elif not signed:
            private = PRIVATE_RES.search(what) or (idp and PRIVATE_RES.search(" ".join(res)))
            by_key = re.search(r"\b\w*[pP]ublic\w*\(|[tT]oken|[sS]ecret|accessCode|access_code|api_?[kK]ey", r.own) is not None
            keyed = r.method == "ACTION" and writes and re.search(r"service_?role|supabase_?Admin|admin_?client|createAdmin|getAdmin|serviceClient", body, re.I)    # PF051 says it
            if has_login and not keyed and not page and not by_key and not SIGNED_HELPER.search(r.own) and not openp and not (nextjs and sv.next_guarded) and not r.fw_guarded and not (r.upstream_unknown and unknown_guard) and not caller and not role:
                if writes and idp:
                    put("PF031", r, "high", "Rows can be changed or deleted without signing in")
                elif not writes and private and re.search(r"^(?:all[-_]?|my[-_]?|get[-_]?)*(?:user|customer|order|invoice|payment|patient|employee|message|transaction|account|contract|booking|appointment|member|student|client|lead|conversation|chat)s?(?:[-_]?(?:list|all|history))?$", what, re.I) or \
                        (not writes and re.search(r"(?:users?|customers?|accounts?|patients?|clients?)/[:\[]\w+\]?/(?:settings|orders|payments|invoices|messages|address(?:es)?|notifications|transactions|documents|preferences)$", low)):
                    put("PF031", r, "high", "Private rows can be read without signing in")
            elif idp and ((nextjs and sv.next_guarded) or r.fw_guarded) and not page and not by_key and not openp and not caller and not role and (writes or private) and re.search(r"service_?role|supabase_?Admin|\b(?:prisma|knex|drizzle|pool)\b|\bdb\.", body, re.I):
                # the middleware lets in everybody who has a session, and the handler looks the row up by the id alone
                put("PF029", r, ("high" if private else "medium") if signs_up else "low", "Any signed-in user can " + ("change" if writes else "read") + " any row by its id")
        elif idp and not role and not caller and not openp and not re.search(r"headers?\.get\(\s*[\"']authorization", r.own, re.I):
            private = PRIVATE_RES.search(" ".join(res) if r.method != "ACTION" else what)
            if writes or private:
                sev = ("high" if private else "medium") if signs_up else "low"
                put("PF029", r, sev, "Any signed-in user can " + ("change" if writes else "read") + " any row by its id")

        # PF032: the whole request body becomes the row
        checked = re.search(r"validat|schema|zod|celebrate|joi|dto|sanitiz|pick\(", r.guards, re.I)
        users = USER_RES.search(low + " " + os.path.basename(r.where or r.file))
        if writes and not checked and not webhook:
            hit = None
            if r.file.endswith(".py"):
                loop = re.search(r"for\s+(\w+)\s*,\s*(\w+)\s+in\s+[\w.()]*(?:dict|model_dump|json|items)[^\n]*:\s*\n\s*(setattr\(\s*\w+\s*,\s*\1\s*,\s*\2)|\w+\(\s*\*\*\s*(?:await\s+request\.json\(\)|request\.(?:json|form)|\w+(?:\.(?:dict|model_dump)\([^)]*\))?)", r.own)
                if loop:
                    dumped = set(re.findall(r"(\w+)\.(?:model_dump|dict|items)\(|\*\*\s*(\w+)\b", r.own))
                    dumped = {x for pair in dumped for x in pair if x}
                    for ty in [ty for n, ty in re.findall(r"(\w+)\s*:\s*(?:Annotated\[)?(\w+)", ", ".join(a for a in split_args("(" + r.params + ")", 0)[0] if not re.search(r"Depends|Security", a))) if n in dumped]:
                        c = re.search(r"class\s+" + re.escape(ty) + r"\s*\(([^)]*)\)\s*:((?:\n[ \t]+[^\n]*|\n\s*(?=\n))+)", everything)
                        base = re.search(r"class\s+" + re.escape(c.group(1).strip()) + r"\s*\([^)]*\)\s*:((?:\n[ \t]+[^\n]*)+)", everything) if c else None
                        f = PRIV_FIELD.search((c.group(2) if c else "") + (base.group(1) if base else ""))
                        if f or ty in ("dict", "Dict"):
                            hit = (loop, f.group(0) if f else "role")
            else:
                for bn in body_names(r):
                    m = re.search(r"\bdata\s*:\s*" + bn + r"\b(?![.?\[])|\.\.\.\s*" + bn + r"\b(?![.?\[])|\bnew\s+[A-Z]\w*\(\s*" + bn + r"\s*\)|(?:Object\.assign|_\.(?:merge|assign|extend|defaultsDeep)|\bmerge)\(\s*\w+\s*,\s*" + bn + r"\s*\)|"
                                  r"\.(?:create|insert|insertOne|update|updateOne|upsert|set|merge|values|findByIdAndUpdate|findOneAndUpdate|updateById|patch)\((?:[^(){}]*,|[^(){}]*\{[^{}]*\}\s*,)?\s*" + bn + r"\s*[,)]", r.own)
                    if m:
                        f = PRIV_FIELD.search(models)
                        after = re.search(r"\b(?:role|isAdmin|is_admin)\s*:", r.own[m.end():m.end() + 200].split(";")[0])
                        hit = (m, f.group(0) if f else "") if not after else None
                        break
            if hit and not (role and admin):
                dropped = re.search(r"delete\s+\w+(?:\.\w+)?\.(?:role|admin|is_?admin)\b", r.own, re.I)
                into = re.search(r"\b([A-Z]\w+)\.\w+\($", r.own[:hit[0].start() + 1]) or re.search(r"([A-Z]\w+)\.(?:create|insert\w*|update\w*|find\w+)\(", r.own)
                own_model = next((t for f, t in contents.items() if into and re.search(r"(^|/)models?/", f) and os.path.basename(f).split(".")[0].lower() in (into.group(1).lower(), into.group(1).lower() + "model")), None)
                if dropped or (own_model is not None and not PRIV_FIELD.search(own_model)):
                    pass
                elif users and hit[1] and not (ROLE_GUARD.search(r.guards)):
                    put("PF032", r, "high", f"The request body is written to the user's row as it is, `{hit[1]}` included", hit[0].start())
                elif not users and not r.file.endswith(".py") and signs_up and not unknown and not role:
                    put("PF032", r, "low", "The request body is written to the row as it is", hit[0].start())

        # PF033 to PF035: what the client sent reaches a command, a file path or an outgoing request
        names = request_names(r)
        plain = sorted(n for n in names if not n.endswith(".") and n not in r.typed.split(","))
        direct = r"(?:(?:req|request|c\.req)\.(?:body|query|params)\b[\w.?\[\]\"']*|request\.(?:args|form|json|query_params|GET|POST)\b[^\s,)]*" + "".join("|" + re.escape(n) + r"\w+" for n in names if n.endswith(".")) + \
                 (r"|\b(?:" + "|".join(map(re.escape, plain)) + r")\b(?!\s*[:=(])" if plain else "") + ")"
        m = re.search(r"\b(?:exec|execSync|execAsync|execPromise|system|popen|check_output|getoutput)\s*\(\s*(?:`[^`]*\$\{[^}`]*" + direct + r"|f[\"'][^\"'\n]*\{[^}\n]*" + direct + r"|[\"'][^\"'\n]*[\"']\s*(?:\+|%)\s*" + direct + ")|"
                      r"subprocess\.\w+\(\s*(?:f[\"'][^\"'\n]*\{[^}\n]*" + direct + r"|[\"'][^\"'\n]*[\"']\s*\+\s*" + direct + r")[^\n]*shell\s*=\s*True", r.own)
        if not m:
            # the whole command, or a variable the request was glued into
            made = re.findall(r"(?:(?:const|let|var)\s+)?(\w+)\s*=\s*(?:`[^`]*\$\{[^}`]*" + direct + r"|f[\"'][^\"'\n]*\{[^}\n]*" + direct + r"|[\"'][^\n]*[\"']\s*\+\s*" + direct + ")", r.own)
            arg = "(?:" + direct + "".join(r"|\b" + re.escape(v) + r"\b" for v in made) + ")"
            m = re.search(r"(?<![.\w])(?:child_process\.)?(?:exec|execSync|execAsync|execPromise)\(\s*(?:[\"'][^\"'\n]*[\"']\s*\+\s*)?" + arg + r"|\)\.exec(?:Sync)?\(\s*(?:[\"'][^\"'\n]*[\"']\s*\+\s*)?" + arg + r"|\bos\.(?:system|popen)\(\s*" + arg + r"|subprocess\.\w+\(\s*" + arg + r"[^\n]*shell\s*=\s*True", r.own)
        if m:
            called = re.search(r"([\w.]+)\.exec\(", m.group(0) if "." in m.group(0)[:20] else r.own[max(0, m.start() - 30):m.end()])
            if not (called and called.group(1) != "child_process" and not re.search(r"(?i)ssh|shell|docker|container|util|cp$|process", called.group(1))):    # `db.exec(` runs SQL: PF011 says it
                put("PF033", r, "critical", "What the client sends becomes part of a shell command", m.start())
        m = re.search(r"(?<![.\w])(?:eval|exec|new\s+Function|vm\.run\w+)\(\s*" + direct + r"\s*[,)]", r.own)
        if m and (r.file.endswith(".py") or not m.group(0).startswith("exec")):
            put("PF033", r, "critical", "What the client sends is run as code", m.start())
        m = r.file.endswith(".py") and re.search(r"\b(?:yaml\.(?:load|unsafe_load|full_load)|(?:c?[pP]ickle|dill|jsonpickle|marshal)\.(?:loads?|decode))\(\s*(?:base64\.\w+\(\s*)?(?:request\.(?:data|get_data\(\)|files|stream|form|args|cookies)|await\s+\w+\.(?:body|read)\(\)|" + direct + r")[^\n]*", r.own)
        if m and not re.search(r"SafeLoader|CSafe", m.group(0)):
            put("PF033", r, "critical", "What the client sends is unpacked in a way that can run code", m.start())
        m = re.search(r"(?:\b(?:res|reply|response)\w*\.(?:sendFile|download)|readFile(?:Sync)?|createReadStream|\bopen|FileResponse|send_file|unlink(?:Sync)?)\s*\(\s*(?:await\s+)?[^;\n]{0,120}?" + direct, r.own)
        assigned = re.search(r"(\w+)\s*=\s*(?:path\.(?:join|resolve)|os\.path\.join)\([^\n;]*" + direct + r"|(\w+)\s*=\s*\w+\s*/\s*" + direct, r.own)
        if not m and assigned:
            v = assigned.group(1) or assigned.group(2)
            m = re.search(r"(?:\b(?:res|reply|response)\w*\.(?:sendFile|download)|readFile(?:Sync)?|createReadStream|\bopen|FileResponse|send_file|unlink(?:Sync)?)\s*\(\s*" + re.escape(v) + r"\b|\b" + re.escape(v) + r"\.(?:read_text|read_bytes|open)\(", r.own)
        if m and not re.search(r"basename|startsWith|startswith|normalize|is_relative_to|relative_to|secure_filename|\.\.[\"'/]|realpath|commonpath|root\s*:|allowed|parseInt|UUID|upload\.|req\.file\b", r.own) and not re.search(r"\bopen\s*\(\s*[A-Z_]+\s*[,)]", m.group(0)):
            put("PF034", r, "high", "The client picks which file the server opens", m.start())
        m = re.search(r"\b(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?|needle(?:\.\w+)?|requests\.(?:get|post|head|request)|httpx\.(?:get|post|head)|urlopen|\w*client\.(?:get|post))\s*\(\s*(?:[\"'](?:GET|POST)[\"']\s*,\s*|\{\s*(?:method:[^,]*,\s*)?url\s*:\s*)?(" + direct + r")\s*[,)}]", r.own)
        if not m and DB_OP.search(r.own):
            sent = re.search(r"\b\w+\([^()]*\b(" + direct + r")\s*[,)]", r.own)
            for x in re.finditer(r"\b(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?|requests\.get|https?\.get)\s*\(\s*(\w*(?:[uU]rl|[uU]ri|[lL]ink|[hH]ref|[eE]ndpoint))\s*[,)]", r.deep[len(r.own):]):
                if sent and re.search(r"function[^({]*\([^)]*\b" + x.group(1) + r"\b|\([^()]*\b" + x.group(1) + r"\b[^()]*\)\s*(?::[^={]+)?(?:=>|\{)", r.deep[len(r.own):]) and re.search(r"\([^()]*(?:[uU]rl|[uU]ri|[lL]ink)\b[^()]*\)", r.own):
                    m = re.search(r"\([^()]*?((?:\w+\.)*\w*(?:[uU]rl|[uU]ri|[lL]ink))\b[^()]*\)", r.own)
                    if not re.search(direct, m.group(1)):
                        m = None
                    break
        if m and re.search(r"url|uri|link|href|endpoint|target|webhook|image|avatar|src|site|feed|callback|address", m.group(1), re.I) \
                and not re.search(r"hostname|allow_?list|allowed|whitelist|isPrivate|is_private|private_?ip|ssrf|safeFetch|validateUrl|validate_url|assertPublic|\.host\b|netloc", body, re.I):
            put("PF035", r, "low" if REFUSES.search(r.own) or ADMIN_CHECK.search(r.own) or ROLE_GUARD.search(r.guards) else "high", "The server fetches any address the client sends", m.start())
        m = re.search(r"(?<![\w)>])(?:`\s*(?:select|update|delete|insert|with)\b[^`]*?\$\{\s*(?!Number\(|parseInt)[^}`]*?" + direct + r"|[\"']\s*(?:select|update|delete|insert)\b[^\"\n]*?[\"']\s*\+\s*(?!Number\(|parseInt)" + direct +
                      r"|f(?:\"\"\"|\"|')\s*(?:select|update|delete|insert)\b[^\"]*?\{[^}\"]*?" + direct + r")", r.own, re.I)
        if not m:
            # glued together in a helper this handler hands the value to
            for x in re.finditer(r"(?<![\w)>])(?:`\s*(?:select|update|delete|insert)\b[^`]*?\$\{\s*(\w+)\s*\}|[\"']\s*(?:select|update|delete|insert)\b[^\"\n]*?[\"']\s*\+\s*(\w+)|f(?:\"\"\"|\"|')\s*(?:select|update|delete|insert)\b[^\"]*?\{(\w+)\})", r.deep[len(r.own):], re.I):
                v, before = next(g for g in x.groups() if g), r.deep[len(r.own):][:x.start()]
                fns = re.findall(r"(?:function\s+(\w+)|(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?|def\s+(\w+))\s*\(([^)]*)\)", before)
                fn = next((g for g in fns[-1] if g), "") if fns else ""
                if fn and re.search(r"\b" + v + r"\b", fns[-1][3]) and not re.search(v + r"\s*:\s*(?:number|int)\b", fns[-1][3]):
                    m = re.search(r"\b" + re.escape(fn) + r"\([^()\n]*" + direct, r.own)
                    if m:
                        break
        # a table or column name looked up in a fixed list first (`TABLES.get(name) or abort(404)`, `if name not in ALLOWED`)
        listed = [n for n in plain if re.search(r"\b[A-Z][A-Z_]+(?:\.get\(\s*" + n + r"\b|\[\s*" + n + r"\s*\]|\.(?:includes|has)\(\s*" + n + r"\b)|\b" + n + r"\s+(?:not\s+)?in\s+[A-Z][A-Z_]+\b", r.own)]
        if m and any(re.search(r"\b" + n + r"\b", m.group(0)) for n in listed):
            m = None
        if m:
            put("PF011", r, "high", "SQL text is glued together with what the client sends", m.start())

        # PF026: the shop believes the price in the request
        if writes and SHOP_PATH.search(low) and not re.search(r"invoices?$", low) and not webhook and re.search(r"\.(?:create|insert\w*|save|add|update\w*)\s*\(|insert\s+into", body, re.I) and not admin and not ROLE_GUARD.search(r.guards):
            took = [n for n in plain if re.fullmatch(PRICE_FIELD, n, re.I)] + re.findall(r"(?:req|request)\.body\.(" + PRICE_FIELD + r")\b", r.own, re.I)
            if r.file.endswith(".py"):
                for p, ty in re.findall(r"(\w+)\s*:\s*(\w+)", r.params):
                    c = re.search(r"class\s+" + re.escape(ty) + r"\s*\([^)]*\)\s*:((?:\n[ \t]+[^\n]*|\n\s*(?=\n))+)", everything)
                    if c:
                        took += [x for x in re.findall(r"\b" + re.escape(p) + r"\.(\w+)", r.own) if re.fullmatch(PRICE_FIELD, x, re.I) and re.search(r"\b" + x + r"\b\s*:", c.group(1))]
            took = [n for n in took if not re.search(r"(?:!==?|===?|<|>)\s*(?:(?:Number|parseFloat|parseInt|String|Decimal|BigInt|Math\.\w+)\(\s*)*(?:\w+\.)*" + n + r"\b|\b" + n + r"\s*(?:!==?|===?)\s*(?!undefined|null|0\b|['\"])", r.own)]
            if took and not re.search(r"donat|tip\b|top-?_?up|deposit|transfer|budget|debt|\bmin\(|expense|bid\b|offer|quote|wallet|loan", low + r.own[:4000], re.I):
                put("PF026", r, "high", f"The amount (`{took[0]}`) comes from the request")

        # PF051: a server action with the key that skips every database rule, and nobody asks who calls it
        if r.method == "ACTION" and writes and not signed and not caller and not role and not SIGNED_HELPER.search(r.own) and not PUBLIC_FORM.search(low + r.file.lower()) and not openp \
                and re.search(r"service_?role|supabase_?Admin|admin_?client|createAdmin|getAdmin|serviceClient", body, re.I) and not re.search(r"captcha|turnstile|token", r.own, re.I):
            put("PF051", r, "high", "Server action changes rows with the service role key and never asks who is calling")

        # PF044: a payment webhook of the app's own or of a service not in the list
        if webhook and re.search(r"webhook|ipn\b|callback", low + r.file.lower()) and re.search(r"[\"'](?:paid|PAID|completed|succeeded|active)[\"']", r.own) and re.search(r"payment|checkout|charge|invoice|order|subscription", r.own, re.I) \
                and re.search(r"\.(?:update|save|insert|upsert|create|set|execute|query)\w*\s*\(", body) and not re.search(r"stripe", r.own + r.file, re.I) \
                and not re.search(r"signature|hmac|verif|timingSafeEqual|secret|authorization|constructEvent|validat\w*\(|unwrap|svix|\bfetch\(|axios|retrieve\(|401|403", re.sub(r"\"[^\"\n]* [^\"\n]*\"|'[^'\n]* [^'\n]*'", "''", body + r.guards), re.I):
            put("PF044", r, "critical", "Payment webhook acts on an event without checking who sent it")

        # PF026: prices inside a list of lines from the browser
        m = re.search(r"\b(\w+)\.(?:price|unit_?price|amount)\s*\*\s*(?:Number\()?\1\.(?:quantity|qty|count)", r.own, re.I)
        if m and writes and not webhook and not admin and SHOP_PATH.search(low + r.file.lower()):
            src_list = re.search(r"\b(\w+)\s*\.(?:reduce|forEach|map)\([^;]{0,200}$", r.own[:m.start()])
            if src_list and (src_list.group(1) in plain or re.search(r"(?:body|dto|data|input)\.$", r.own[:src_list.start(1)])):
                put("PF026", r, "high", "The price of each line comes from the request", m.start())

        # PF045: the tenant or the user in the request wins over the one in the session
        m = re.search(r"\b(?:dto|body|input|data|payload|req\.body)\.((?:org(?:anization)?|tenant|workspace|company|team|user|owner|account)_?[iI]d)\s*(?:\?\?|\|\|)\s*(?:req\.|ctx\.|session\.)?(?:user|session|auth|current\w*|tenant)\b", r.own)
        if m and not role and not admin:
            put("PF045", r, "high", f"`{m.group(1)}` in the request wins over the one of the signed-in user", m.start())

        # PF052: the client sends an object where the MongoDB query expects a text (`{"$ne": null}` matches every row)
        if mongo and not r.file.endswith(".py"):
            numbers = re.findall(r"(\w+)\s*=\s*(?:Number|parseInt|parseFloat)\(", r.own)
            sent = direct if not numbers else r"(?!(?:" + "|".join(numbers) + r")\b)" + direct
            m = re.search(r"(?:\$where[\"']?|\$function[\"']?\s*:\s*\{\s*body)\s*:\s*(?:`[^`]*\$\{\s*(?!Number\(|parseInt)[^}]*?" + sent + r"|[\"'][^\"'\n]*[\"']\s*\+\s*" + sent + r"|" + sent + ")", r.own)
            whole = r"(?:JSON\.parse\(\s*" + direct + r"[^;\n]*\)|(?:" + "|".join(body_names(r)) + r")(?:\??\.\w+)?" + (r"|(?:req|request)\.query" if nested_query else "") + ")"
            held = "".join("|" + re.escape(v) + r"\b" for v in re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*" + whole + r"\s*(?:\?\?[^;\n]*|\|\|[^;\n]*)?(?:;|\n|$)", r.own) if v + "." not in names)
            call = r"\.(?:find|findOne|findOneAnd\w+|count\w*|update(?:One|Many)|replaceOne|delete(?:One|Many)|aggregate)\(\s*"
            m = m or re.search(call + "(?:" + whole + held + r")\s*(?:\?\?[^,)]*)?[,)]|" + call + r"\{[^{}]*\.\.\.\s*(?:" + whole + r")\s*[,}]|\$match[\"']?\s*:\s*" + whole + r"\s*(?:\?\?[^,}]*(?:\{\})?)?\s*[,}]", r.own)
            loose = m is not None
            secret = r"(?:password|passphrase|pass|passcode|pin|otp|code|token|\w+(?:Token|Code|Pin|Otp))"
            if not m:
                for x in re.finditer(r"\.(?:findOne|find|findOneAnd\w+|countDocuments|updateOne|deleteOne)\(\s*\{([^{}]*)\}", r.own):
                    for f in split_args("(" + x.group(1) + ")", 0)[0]:
                        k = re.fullmatch(r"\s*[\"']?(" + secret + r")[\"']?\s*(?::\s*(.+?))?\s*", f, re.S)
                        v = (k.group(2) or k.group(1)) if k else ""
                        # only what arrives as JSON can be an object; a path segment is always text
                        if not v or not re.fullmatch(direct, v) or not re.search(r"\bbody\b|\bjson\(|readBody", r.own):
                            continue
                        n = re.escape(re.split(r"\W+", v)[-1])
                        if re.search(r"(?:params|searchParams|\bquery)\b[^\n;]*\b" + n + r"\b|\b" + n + r"\b[^\n;]*=[^\n;]*(?:params|searchParams|\.query)\b|typeof\s+(?:\w+\??\.)*" + n + r"\b|(?:String|createHash|\w*[hH]ash\w*|Number|parseInt)\([^)\n]*\b" + n + r"\b|\b" + n + r"\??\.(?:trim|toString|toLowerCase|toUpperCase)\(|\b" + n + r"\s*=\s*(?:String|Number)\(", r.own):
                            continue
                        m = x
            if m and not re.search(r"\.(?:safe)?[pP]arse(?:Async)?\((?!\s*(?:req|request)\.(?:query|cookies|headers|body))|Joi|\.validate\w*\(|sanitiz|isString|validationResult|\bz\.|yup|zod|ajv" + (r"|typeof\s|\bString\(" if loose else ""), r.own + r.guards):
                put("PF052", r, "high", "What the client sends can change the meaning of a MongoDB query", m.start())

        # PF049: the address to go to next comes from the link
        src = direct
        for v in re.findall(r"(?:const|let|var)?\s*(\w+)\s*=\s*(?:(?:req|request)\.(?:query|body|args|GET|POST|values)\b[^\n;]*)", r.own):
            src = src[:-1] + r"|\b" + re.escape(v) + r"\b)"
        m = re.search(r"\b(?:res|reply|response|c|NextResponse|Response)\.redirect\(\s*(?:\d+\s*,\s*)?" + src + r"\s*[,)|?]|\bredirect\s*:\s*\{[^{}]*\bdestination\s*:\s*" + src + r"\s*[,)|?]|(?<![.\w])(?:redirect|HttpResponseRedirect|RedirectResponse)\(\s*(?:url\s*=\s*)?" + src + r"\s*[,)|?]", r.own)
        if m and not re.search(r"startsWith\(|startswith\(|url_has_allowed_host|is_safe_url|allowed|safe\w*(?:Url|Redirect|Path|Next)|\.origin\b|\.host(?:name)?\b|netloc|whitelist|sanitiz", body, re.I) and not re.search(r"\bid\b|slug|code\b|short", m.group(0), re.I):
            put("PF049", r, "low", "The address to go to next is taken from the request", m.start())

        # PF050: an answer that carries the server's own secrets
        m = re.search(r"(?:json|send|JSONResponse|jsonify|JsonResponse|return)\s*\(?\s*\{?[^;]{0,900}?\b((?:jwt|session|api|webhook|service|stripe|encryption|cookie)?_?(?:secret|private_?key|service_?role_?key|database_?url|db_?password)\w*)[\"']?\s*:\s*(?:process\.env\.\w+|os\.environ[\w.]*[\[(][^\])]*[\])]|os\.getenv\([^)]*\)|\w*(?:[cC]onfig|[sS]ettings|env)\.\w+|\w*[sS]ecret\w*)\s*(?=[,}\n])", r.own, re.I) or \
            re.search(r"(?:json|send|jsonify|JSONResponse|JsonResponse)\s*\(\s*(?:\{\s*(?:env\s*:\s*)?(?:\.\.\.)?)?(?:process\.env|dict\(os\.environ\)|os\.environ)\s*[,)}]", r.own)
        if m and not re.search(r"client_?secret|integration|challenge|X-[A-Z]|jwt\.(?:sign|encode)|createHmac|!!\s*process|Boolean\(|headers\s*:", m.group(0), re.I):
            put("PF050", r, "high" if not role else "medium", "The answer carries the server's own secrets", m.start())

        # Django: this model is looked up together with its owner elsewhere, but not here
        if r.file.endswith(".py") and ".objects." in r.own and not admin and not ROLE_GUARD.search(r.guards) and \
                not any(k[0] == "PF029" and any(h[0] is r for h in v) for k, v in buckets.items()):
            for x in re.finditer(r"\b([A-Z]\w+)\.objects\.(?:get|filter)\(", r.own):
                args, _ = split_args(r.own, x.end() - 1)
                a = " ".join(args)
                by_id = re.search(r"\b(?:id|pk|uuid)\s*=\s*(?:request\.(?:GET|POST|data)|" + "|".join(map(re.escape, plain or ["\0"])) + r")", a)
                if not by_id or re.search(r"\b\w*(?:user|owner|author|profile|account|org|team|tenant|customer|created_by)\w*\s*=", a, re.I) or signed is False:
                    continue
                if re.search(r"\b" + x.group(1) + r"\.objects\.(?:filter|get)\([^)]*\b(?:user|owner|author|created_by|customer)\s*=\s*(?:self\.)?request\.user", everything) and \
                        not re.search(r"\.(?:user|owner|author|created_by|customer)(?:_id)?\s*(?:!=|==|is\b)|(?:!=|==)\s*\w+\.(?:user|owner|author)", r.own):
                    put("PF029", r, "high", "One lookup goes by id alone, while others of the same table ask for the owner", x.start())
                    break

        # PF045: who is acting is read from the request, not from the session
        if writes and not webhook and not openp and not admin and not role and not rls and not unknown and not r.unknown_guard and DB_OP.search(body):
            whole = [n for n in names if n.endswith(".")]
            who = r"(?:user_?[iI]d|uid|sender(?:_?[iI]d)?|from_?(?:[uU]ser|[aA]ccount)?_?[iI]d|owner_?[iI]d|author_?[iI]d|created_?[bB]y|customer_?[iI]d|payer_?[iI]d)"
            acts = [n for n in plain if re.fullmatch(who, n)] + re.findall(r"\b(?:req|request|c\.req)\.body\.(" + who + r")\b", r.own) + [x for w in whole for x in re.findall(r"(?<![\w.])" + re.escape(w) + r"(" + who + r")\b", r.own)]
            in_path = set(re.findall(r"[:\[](\w+)", path))
            acts = [n for n in acts if n not in in_path]
            if acts and (signed or has_login) and not names_caller(r) and not caller and re.search(r"\b" + re.escape(acts[0]) + r"\b", r.own):
                at = re.search(r"\b" + re.escape(acts[0]) + r"\b", r.own).start()
                put("PF045", r, "high" if signs_up else "medium", f"Who is acting (`{acts[0]}`) is taken from the request", at)

        # PF046: money or stock moves by an amount nobody checked for a minus sign
        if writes and not webhook and re.search(r"transfer|withdraw|send|pay|wallet|credit|balance|redeem|bet\b|wager|cart|order|checkout|purchase|tip|refund|points|stock|inventory", low) and not REFUSES.search(r.guards):
            for n in [n for n in plain if re.fullmatch(r"(?:amount|quantity|qty|points|credits|coins|tokens|stake|bet)", n, re.I)]:
                moved = re.search(r"(?:decrement|increment)\s*:\s*(?:\w+\()?\s*" + n + r"\b|(?:balance|credits?|points|coins|stock|wallet\w*|total|price)\w*[\])\"']*\s*(?:-=|\+=|[-+*])\s*(?:\w+\()?\s*" + n + r"\b|\b" + n + r"\)?\s*\*\s*\w*\.?(?:price|cost)|\$inc\s*:\s*\{[^}]*-?\s*" + n + r"\b|(?:balance|credits|points|stock)\s*=\s*\w+\s*[-+]\s*(?:\?|\$\d|%s|:\w+)", r.own, re.I)
                if not moved:
                    continue
                bounded = re.search(r"\b" + n + r"\)?\s*(?:<=?|>=?)\s*(?:0|1|MIN|min)\b|\b(?:0|1)\s*(?:<=?|>=?)\s*" + n + r"\b|" + n + r"\b[^\n]*(?:positive|nonnegative|min\(|gt\(|gte\(|gt=|ge=|isInt\(\s*\{\s*(?:min|gt)|Positive)|Math\.(?:abs|max)\([^)]*" + n + r"|\babs\(\s*" + n + r"|isPositive|PositiveInt|validat\w*(?:Amount|Quantity)", r.own + "\n" + r.guards + "\n" + "\n".join(re.findall(r"[^\n]*\b" + n + r"\b[^\n]*(?:positive|min\(|gt\(|gt=|ge=|@Min|@IsPositive)[^\n]*|@(?:Min|IsPositive)\([^\n]*\n(?:\s*@[^\n]*\n)*\s*(?:readonly\s+)?" + n + r"\b", everything)), re.I)
                if not bounded:
                    put("PF046", r, "high" if re.search(r"transfer|withdraw|wallet|balance|credit|redeem|bet|points", low) else "medium", f"`{n}` from the request moves money or stock and is never checked for a minus sign", moved.start())
                    break

        # PF048: read the balance, compare, write it back: two requests at once both pass
        if writes and not webhook and re.search(r"transfer|withdraw|redeem|coupon|promo|voucher|claim|wallet|spend|purchase|gift", low):
            chk = re.search(r"(?:\.(?:balance|credits|points|stock|usedCount|used_count|uses|redeemed|used|claimed|isUsed|is_used)\b[^\n;]{0,60}(?:<|>|\)\s*(?:\{|return|throw)))", r.own)
            if chk and re.search(r"\.(?:update|save|updateOne|update_one|set)\s*\(|\bupdate\s+\w+\s+set\b|db\.commit\(", r.own[chk.end():], re.I) and \
                    not re.search(r"transaction|FOR\s+UPDATE|with_for_update|select_for_update|atomic|\block\b|Lock\(|mutex|\$inc|updateMany\([^)]*(?:gte|used)|findOneAndUpdate|\.rpc\(|idempoten|F\(\s*[\"']|begin\(|BEGIN\b", body, re.I):
                put("PF048", r, "low", "A balance or a coupon is checked first and changed after, with nothing holding it in between", chk.start())

    text = {
        "PF045": ("Anyone can put another person's id in the request and act as them: post, pay or change things in their name.",
                  "Take the id from the session (`session.user.id`, `req.user.id`, `auth.uid()`) and ignore the one in the request."),
        "PF051": ("Every exported function of a `'use server'` file is a public address. Protecting the page that shows the button does not protect it, and this key skips Row Level Security.",
                  "Ask who is calling as the first line (`const user = await requireAdmin()`), or use the client that carries the user's session."),
        "PF044": ("Anyone who knows the address can send a made-up \"payment succeeded\" and get for free what you sell.",
                  "Check the sender's signature over the raw body before acting, or ask the payment service for the payment again and trust only that answer."),
        "PF052": ("JSON can carry an object where you expect a text. `{\"$ne\": null}` as a password or a reset code matches every row, so a stranger signs in without knowing it.",
                  "Turn the value into text first (`String(code)`), or check the body with a schema (`z.string()`), and never pass the body itself as the filter. In Mongoose, set `sanitizeFilter: true`."),
        "PF049": ("A link to your own site can send people on to a copy of it that asks for their password.",
                  "Accept only a path on your own site: it starts with one `/` and not with `//`."),
        "PF050": ("Whoever calls this gets the keys that sign sessions or open the database, and can then act as any user.",
                  "Remove the route, or leave the secret out of the answer. Change every key it has shown."),
        "PF046": ("A request with `-100` turns a payment around: the sender's balance goes up, or an order costs less than nothing.",
                  "Refuse anything that is not a positive number before using it (`z.number().int().positive()`, `Field(gt=0)`), and add a check to the column (`check (balance >= 0)`)."),
        "PF048": ("Two requests sent at the same moment both see the old value, so one coupon or one balance is spent twice.",
                  "Do both in one step: `update … set used = true where id = $1 and used = false` and check that a row changed, or lock the row inside a transaction."),
        "PF029": ("The handler checks that someone is signed in, then looks the row up by an id from the request. Nothing in it compares the row with the caller, so changing the id reaches other people's rows.",
                  "Add the owner to the query (`where: { id, userId: user.id }`), or compare after loading and answer 404."),
        "PF030": ("The path says admin, but nothing on the way to the handler or in it looks at a role. Hiding the page in the menu protects nothing.",
                  "Check the role on the server before the handler runs, for every admin route at once if you can (`router.use(requireAdmin)`)."),
        "PF031": ("Other routes of this app ask who is calling; this one does not, and nothing in front of it does either. Anyone who knows the URL can call it.",
                  "Put the same sign-in check in front of it, and check that the row belongs to the caller."),
        "PF032": ("Every field the client sends is saved, also the ones your form does not have. A user can add a field such as `role`, `userId` or `price` to the request.",
                  "Pick the allowed fields by name, or parse the body with a schema that lists only them."),
        "PF033": ("Shell characters in the value run as commands on your server.", "Call the program without a shell and pass the value as a separate argument (`execFile`, `subprocess.run([...])`)."),
        "PF034": ("A name such as `../../.env` walks out of the folder, so the server hands over (or deletes) files it was never meant to.",
                  "Take only the file name (`path.basename`), resolve the full path and check that it still starts with your folder."),
        "PF035": ("Your server can reach addresses the visitor cannot: cloud metadata, internal services, localhost. This lets them read those through you.",
                  "Allow only the hosts you need, refuse private and local addresses after resolving the name, and do not follow redirects blindly."),
        "PF026": ("The buyer's browser tells your server what to charge, so a changed request buys the item for one cent.",
                  "Take only the product id and quantity from the request and compute the amount on the server."),
    }
    text["PF011"] = ("A value with a quote in it changes the query itself: other people's rows can be read, changed or deleted.",
                     "Use parameters: `db.query('... where id = $1', [id])`.")
    for (rule, file, title, sev), hits in buckets.items():
        hits.sort(key=lambda h: h[0].line)
        r = hits[0][0]
        label = [f"{h[0].method} {h[0].path}" if h[0].method != "ACTION" else h[0].path for h in hits]
        if rule in ("PF011", "PF026", "PF032", "PF033", "PF034", "PF035", "PF044", "PF045", "PF046", "PF048", "PF049", "PF050", "PF052"):
            file, line = r.where or file, hits[0][1]
        else:
            line = r.line
        more = f" ({len(hits)} routes)" if len(hits) > 1 else ""
        yield rule, title + ": " + label[0] + more, sev, file, line, text[rule][0], text[rule][1], "; ".join(label[:8]) + (f" and {len(label) - 8} more" if len(label) > 8 else "")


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

    # IC001-IC012: the files that build and ship the app (Dockerfile, Compose, GitHub Actions, Terraform, Kubernetes)
    if infra is not None:
        for row in infra.findings(contents, tracked if tracked is not None else set(files)):
            add(*row)
    # PF043 stored XSS, PF044 webhooks of other payment services
    if flows is not None:
        for row in flows.findings(contents):
            add(*row)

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
                                 r"\.(?:prepare|exec|all|get|run)\s*\(\s*`\s*(?i:select|insert|update|delete)\b[^`]*'%?\$\{|"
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
            for m in re.finditer(r"(?<![A-Z_])(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|NEXTAUTH_SECRET|SECRET_KEY)\b[^\n]{0,40}(?:\|\||\?\?|\bor\b|getenv\([^,]+,)\s*[\"'][^\"']{1,80}[\"']|\b(?:jwt|session|auth|token)_?[sS]ecret\w*\s*=\s*(?:process\.env\.\w+|os\.(?:getenv|environ\.get)\([^)\n]*\))\s*(?:\|\||\?\?|\bor\b)\s*[\"'][^\"']{1,80}[\"']", t):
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

        # PF038-PF042: the shortcuts an attack agent tries first, because they worked in real intrusions.
        if not ex and low.endswith(JS_EXT + (".py",)):
            limited = re.search(r"(?i)rate.?limit|\blimiter\b|throttl|slowapi", tcode)
            # PF038: a request limit counted per address, where the address is whatever the request says it is
            m = limited and re.search(r"(?i)headers(?:\(\))?\s*(?:\.get\(\s*|\[\s*)[\"'](?:x-forwarded-for|x-real-ip|x-client-ip|true-client-ip)[\"']"
                                      r"|[\"']trust proxy[\"']\s*,\s*true\b|\.headers\.x_forwarded_for\b|HTTP_X_FORWARDED[_]FOR", tcode)
            # Code that reasons about which proxy wrote the header, or takes the last hop, has already dealt with this.
            if m and not re.search(r"(?i)trusted|trust_?prox|x-vercel-forwarded-for|cf-connecting-ip|fly-client-ip|length\s*-\s*1|\.at\(\s*-1\s*\)|\.pop\(\)|\[-1\]|rightmost|spoof|falsific", t):
                m = re.search(re.escape(m.group(0)), t) or m
                add("PF038", "Request limit is counted per address, and the address comes from a header the sender can set", "medium", "needs_validation",
                    rel, line_of(t, m.start()),
                    "A caller who sends a new X-Forwarded-For value with each request is a new visitor every time, so the limit never applies. "
                    "A rate limiter fell to exactly this in a reported AI-driven intrusion.",
                    "Count per signed-in user where you can. For the address, use the value your host sets (`request.ip`, or the last hop your own proxy added), "
                    "never the raw header. On Express, set `trust proxy` to the number of proxies in front of you, not `true`.")
            # PF039: a check that steps aside for a User-Agent
            for m in re.finditer(r"(?is)\bif\s*\(([^{};]{0,200}?(?:user-?agent|\bua\b)[^{};]{0,200}?)\)\s*\{?\s*(?:return\s+(?:next\s*\(\s*\)|NextResponse\.next\s*\()|next\s*\(\s*\))"
                                 r"|\bskip\s*:\s*(?:async\s*)?\(?[\w\s,]*\)?\s*=>[^\n]{0,200}user-?agent", tcode):
                if not re.search(r"(?i)rate.?limit|\blimiter\b|throttl|auth|session|token|waf|firewall|block|protect|middleware", tcode + low):
                    continue  # nothing here to be let through
                if re.search(r"(?i)\b(?:block|deny|bad|banned|blacklist)", m.group(0)) and "!" in m.group(0):
                    continue  # lets through whoever is NOT on a block list
                m2 = re.search(re.escape(m.group(0)[:60]), t) or m
                add("PF039", "A check is skipped for requests with a certain User-Agent", "medium", "needs_validation", rel, line_of(t, m2.start()),
                    "The User-Agent is text the sender types. Anyone who copies the exempt name (a monitoring bot, a payment provider) walks past the check; "
                    "an exemption like this became the way into internal tools in a reported intrusion.",
                    "Recognise trusted callers by something they cannot copy: a signed request, a secret header, or the provider's published addresses.")
                break
            # PF041: the API hands out its own map
            for m in re.finditer(r"\b(introspection|playground|graphiql)\s*:\s*true\b", tcode):
                m2 = re.search(re.escape(m.group(0)), t)  # comments are cut out of tcode, so its line numbers are not the file's
                if m2 and re.search(r"(?i)graphql|apollo|yoga|mercurius", tcode) and not re.search(r"NODE_ENV|isDev|isProd|__DEV__|development|production", line_text(t, line_of(t, m2.start()))):
                    add("PF041", f"GraphQL `{m.group(1)}` is switched on for every environment", "medium", "needs_validation", rel, line_of(t, m2.start()),
                        "Anyone can download the full list of queries, mutations and fields, including the ones your pages never show. Attack tools ask for it first.",
                        "Turn it on only outside production: `introspection: process.env.NODE_ENV !== 'production'`.")
                    break
            # PF053: the cookie that says who you are can be read by any script on the page
            for m in re.finditer(r"(?i)(?:\.cookie|cookies(?:\(\))?\)?\.set|\bsetCookie)\(\s*(?:\w+\s*,\s*)?[\"'`]([\w.-]*(?:token|session|sess_?id|\bsid\b|\bauth\b|jwt)[\w.-]*)[\"'`]\s*,|[\"']set-cookie[\"']\s*,\s*\[?\s*[`\"']([\w.-]*(?:token|session|sid|auth|jwt)[\w.-]*)=", tcode):
                name = m.group(1) or m.group(2)
                if m.group(2) and not re.match(r"[^`\"'\n]*\$\{|[\"'`]\s*\+", tcode[m.end():]):
                    continue  # always the same value: it says nothing about who this is
                if re.search(r"(?i)csrf|xsrf|public|expired?|theme|has_|is_|flag", name) or re.search(r"(?i)[\"']use client[\"']|js-cookie|document\.cookie", t):
                    continue
                k = tcode.find("(", m.start())
                call = tcode[k:split_args(tcode, k)[1]] if m.group(1) else re.split(r"[\n;]\s*\n|\n", tcode[m.start():m.start() + 400])[0]
                args = split_args(tcode, k)[0] if m.group(1) else []
                named = re.fullmatch(r"\w+(?:\.\w+)*|\w+\([^()]*\)", args[2].strip()) if len(args) > 2 else None
                if named or "..." in call or re.search(r"(?i)httponly(?![\"']?\s*:\s*false)", call) or re.search(r"(?i)max-?age[\"']?\s*[:=]\s*(?:0|-1)\b|expires\S*\s*new Date\(0|deleted?\b", call) or (len(args) > 1 and re.fullmatch(r"\s*[\"']{2}\s*", args[1])):
                    continue
                m2 = re.search(re.escape(m.group(0)), t) or m
                add("PF053", f"The sign-in cookie `{name}` can be read by scripts on the page", "medium", "needs_validation", rel, line_of(t, m2.start()),
                    "One injected script, or one bad package in the page, can send this cookie away and use the account from somewhere else.",
                    "Set it with `httpOnly: true, secure: true, sameSite: 'lax'`.")
                break
            # PF054: passwords kept with a fast hash, sign-in tokens from a predictable source
            m = re.search(r"createHash\(\s*[\"'](?:md5|sha-?1|sha-?256)[\"']\s*\)\s*\.update\(\s*(?:\w+\.)*(?:plain)?(?:password|passwd|pwd)(?!\w*[hH]ash)\w*\s*[,)+]|hashlib\.(?:md5|sha1|sha256)\(\s*(?:\w+\.)*(?:password|passwd|pwd)\w*\.encode|\bmd5\(\s*(?:\w+\.)*(?:password|passwd|pwd)\w*\s*\)", tcode)
            if m and not re.search(r"(?i)pwned|hibp|bcrypt\.|argon2|scrypt|pbkdf2", tcode):
                m2 = re.search(re.escape(m.group(0)), t) or m
                add("PF054", "Passwords are stored with a fast hash", "medium", "needs_validation", rel, line_of(t, m2.start()),
                    "A graphics card tries billions of these a second. If the table leaks, most of the passwords are known the same day.",
                    "Use bcrypt, scrypt or argon2, which are slow on purpose and salt each password.")
            m = re.search(r"(?i)\b(?:(?:const|let|var)\s+)?\w*(?:session_?token|access_?token|auth_?token|reset_?(?:token|code)|api_?key|session_?id|\botp|verification_?code)\w*\s*[:=]\s*[^;\n]*\b(?:Math\.random\(|random\.(?:randint|choices?|random)\()|function\s+\w*(?:SessionToken|SessionId|AuthToken|ResetToken|ResetCode|ApiKey|Otp)\w*\([^)]*\)[^{]*\{\s*return[^;\n]*Math\.random\(", tcode)
            if m and not re.search(r"[\"']use client[\"']|localStorage|sessionStorage|SystemRandom", t) and not low.endswith((".tsx", ".jsx", ".vue", ".svelte")):
                m2 = re.search(re.escape(m.group(0)[:80]), t) or m
                add("PF054", "A sign-in token or code comes from a predictable random source", "medium", "needs_validation", rel, line_of(t, m2.start()),
                    "`Math.random()` and Python's `random` are made for games. Someone who sees a few values can work out the next ones.",
                    "Use `crypto.randomBytes(32).toString('hex')` or `crypto.randomInt(...)`; in Python, the `secrets` module.")
            # PF042: sign-in or reset answers differently for an address that has no account
            if re.search(r"(?i)log-?_?in|sign-?_?in|auth|forgot|reset|password", low):
                m = re.search(r"(?i)[\"'`](?:[^\"'`\n]{0,40}\b(?:user|account|e-?mail)\b[^\"'`\n]{0,30}\b(?:not found|does(?:n't| not) exist|not registered|no such|unknown)\b[^\"'`\n]{0,20}"
                              r"|no (?:user|account)\b[^\"'`\n]{0,40}(?:found|with (?:that|this) e-?mail)[^\"'`\n]{0,20})[\"'`]", tcode)
                if m and re.search(r"(?i)passw|reset|otp|sign.?in|log.?in", tcode):
                    m2 = re.search(re.escape(m.group(0)), t) or m
                    add("PF042", "Sign-in or password reset says whether an account exists", "low", "needs_validation", rel, line_of(t, m2.start()),
                        "The different answer lets a caller sort a list of addresses into customers and strangers, then try passwords only on the real ones.",
                        "Give one answer for both cases: \"wrong email or password\", and for resets \"if that address has an account, we sent a link\".")
        # PF040: source maps published with the site
        if not ex and re.match(r"(?:next|vite|nuxt|astro|svelte)\.config\.", os.path.basename(low)):
            m = re.search(r"productionBrowserSourceMaps\s*:\s*true\b|\bsourcemap\s*:\s*(?:true\b|[\"']inline[\"'])", tcode)
            if m:
                m2 = re.search(re.escape(m.group(0)), t) or m
                add("PF040", "Source maps are built into the published site", "low", "needs_validation", rel, line_of(t, m2.start()),
                    "A source map gives back your original files, comments and all. Attack tools read them to list every API route and hidden page.",
                    "Turn it off, or use `sourcemap: 'hidden'` and upload the maps to your error tracker without serving them. "
                    "`guardmeerkat live` shows whether your deployed site serves them.")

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

    # PF029 to PF035 (and PF026): what the routes show, on any backend
    for rule, title, sev, rel, ln, why, fix, ev in route_leads(contents):
        if rule == "PF011" and any(f.rule == rule and f.file == rel and abs(f.line - ln) < 4 for f in findings):
            continue  # the same query, already reported by its text
        # one entry per rule, file and kind ("read any row" and "change any row" are two things to fix)
        if not any(f.rule == rule and f.file == rel and f.title.split(":")[0] == title.split(":")[0] for f in findings):
            add(rule, title, sev, "needs_validation", rel, ln, why, fix, evidence=ev)

    # PF011: a database function that glues its parameter into dynamic SQL
    for rel, t in contents.items():
        if rel.lower().endswith(".sql") and not is_example_file(rel):
            for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)\s*\(([^)]*)\)(.*?)(\$\w*\$)(.*?)\4", t, re.I | re.S):
                args = [a.split()[0].strip('"') for a in m.group(2).split(",") if len(a.split()) > 1 and re.search(r"\b(?:text|varchar|character|json)", a, re.I)]
                for a in args:
                    g = re.search(r"\bexecute\b[^;]*?(?:\|\|\s*" + re.escape(a) + r"\b|format\s*\([^;]*%s[^;]*\b" + re.escape(a) + r"\b)", m.group(5), re.I | re.S)
                    if g and not re.search(r"%[IL]", g.group(0)):
                        definer = re.search(r"security\s+definer", m.group(3) + t[m.end():m.end() + 200], re.I)
                        add("PF011", f"Database function `{m.group(1)}` glues `{a}` into SQL text", "high" if definer else "medium", "needs_validation", rel, line_of(t, m.start(5) + g.start()),
                            "A value with a quote in it changes the query." + (" The function runs as its owner, past Row Level Security, so every table is open to it." if definer else ""),
                            f"Pass it as a parameter: `execute '… ilike $1' using '%' || {a} || '%'`, or `quote_literal({a})`.")
                        break

    # a secret-looking name with a random value written into the code, or a real-looking one in the example env file
    for rel, t in contents.items():
        b = os.path.basename(rel)
        sample = re.fullmatch(r"\.env\.(?:example|sample|template)", b)
        if sample:
            m = re.search(r"(?m)^\s*(?:export\s+)?((?:JWT|SESSION|AUTH|NEXTAUTH|APP|COOKIE|ENCRYPTION)_?(?:SECRET|KEY)(?:_KEY)?)\s*=\s*[\"']?([A-Za-z0-9+/=_-]{24,})[\"']?\s*$", t)
            if m and not PLACEHOLDER.search(m.group(2)) and _entropy(m.group(2)) >= 4.0:
                add("PF001", f"`{m.group(1)}` in the example env file looks like a real one", "medium", "needs_validation", rel, line_of(t, m.start(1)),
                    "People copy this file and keep the value, so everyone who can read the repository can sign their own sessions.",
                    "Leave it empty, with a comment on how to make one (`openssl rand -base64 32`), and change it wherever it was used.", evidence=f"{m.group(1)}={m.group(2)[:4]}…******")
        elif rel.endswith((".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rb", ".php")) and not is_example_file(rel) and not any(f.rule == "PF001" and f.file == rel for f in findings):
            m = re.search(r"(?m)^\s*(?:export\s+)?(?:const|let|var)?\s*\$?((?:[A-Z][A-Z0-9]*_)*(?:API_KEY|SECRET_KEY|SECRET|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY))\s*(?::\s*\w+\s*)?=\s*[\"']([A-Za-z0-9+/=_-]{24,120})[\"']", t)
            if m and not re.search(r"PUBLIC|ANON|PUBLISHABLE|TEST|DUMMY|FAKE|EXAMPLE", m.group(1)) and not PLACEHOLDER.search(m.group(2)) and not re.match(r"(?i)test|dev|local|demo|AIza|sb_publishable|pk_|eyJ", m.group(2)) and re.search(r"\d", m.group(2)) and _entropy(m.group(2)) >= 3.6 and m.group(1) != "SECRET_KEY":
                add("PF001", f"`{m.group(1)}` is written into the code", "high", "needs_validation", rel, line_of(t, m.start(1)),
                    "Everyone who can read the repository, now or later, has this key.", "Read it from the environment and change the key.", evidence=f"{m.group(1)} = {m.group(2)[:4]}…******")
        if rel.endswith(JS_EXT + (".py",)) and not is_example_file(rel):
            m = re.search(r"ignoreExpiration\s*:\s*true|[\"']verify_exp[\"']\s*:\s*False|algorithms\s*[:=]\s*\[[^\]]*[\"']none[\"']", t)
            if m and re.search(r"jwt|jose|token", t, re.I):
                none = "none" in m.group(0)
                add("PF021", "A token with no signature is accepted" if none else "A sign-in token never expires", "high" if none else "medium", "needs_validation", rel, line_of(t, m.start()),
                    "Anyone can write their own token and be any user." if none else "A stolen token works for ever, also after the person signs out or changes the password.",
                    "List only the algorithm you sign with (`algorithms: ['HS256']`)." if none else "Remove the option, and give tokens a short life.")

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
            pol = ALWAYS_TRUE.sub(lambda mm: mm.group(1) + " (true)", pol)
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
    # ... and one that takes no argument but hands out everybody's contact details
    loose_path: list[tuple[str, str, int]] = []
    for rel, raw in sorted(sql.items()):
        if re.search(r"(?:^|/)(?:rollback|revert|undo|down)[^/]*\.sql$|\.down\.sql$", rel, re.I) or (has_supabase_dir and not (rel.startswith("supabase/") or "/supabase/" in rel)):
            continue
        t = re.sub(r"--[^\n]*", lambda mm: " " * len(mm.group(0)), raw)
        for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?\s*\(([^)]*)\)(.{0,900}?)\bas\s+(\$[A-Za-z_]*\$)(.*?)\4(.{0,200})", t, re.I | re.S):
            fname, args, head, body = m.group(1), m.group(2), m.group(3), m.group(5)
            tail = m.group(6).split(";")[0]
            if not re.search(r"security\s+definer", head + tail, re.I):
                continue
            loose_path = [x for x in loose_path if x[0] != fname]
            if not re.search(r"set\s+\"?search_path", head + tail, re.I) and \
                    not re.search(r"alter\s+function\s+(?:\"?public\"?\.)?\"?" + re.escape(fname) + r"\b[^;]*set\s+search_path", all_sql, re.I):
                loose_path.append((fname, rel, line_of(t, m.start())))
            if args.strip() or re.search(r"returns\s+(?:event_)?trigger", head, re.I) or \
                    re.search(r"auth\.(?:uid|jwt|role|email)\s*\(|current_user|session_user|current_setting|raise\s+exception|"
                              r"\b\w*(?:require|assert|check|guard|ensure|authori[sz]e|permission|is_admin|is_staff|is_member|has_role|can_)\w*\s*\(", body, re.I):
                continue
            cols_out = re.search(r"returns\s+table\s*\(([^;]*)\)", head, re.I | re.S)
            of = re.search(r"returns\s+setof\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)", head, re.I)
            hot = re.findall(r"\b(\w*(?:e_?mail|phone|address|salary|iban)\w*)\s+\w", cols_out.group(1), re.I) if cols_out else \
                [c for c in table_cols.get(of.group(1).lower(), ()) if re.search(r"e_?mail|phone|address|salary|iban", c)] if of and PERSON_TABLE.search(of.group(1)) else []
            if not hot or re.search(r"revoke\s+(?:all|execute)[^;]{0,60}on\s+function\s+(?:\"?public\"?\.)?\"?" + re.escape(fname) + r"\b[^;]*from\s+[^;]*\b(?:public|anon|authenticated)\b", all_sql, re.I):
                continue
            tm = re.search(r"\bfrom\s+(?:\"?public\"?\.)?\"?([A-Za-z0-9_]+)\"?", body, re.I)
            pf28[fname.lower()] = (True, fname, tm.group(1) if tm else "users", rel, line_of(t, m.start()))
    if loose_path and project["supabase"]:
        names = ", ".join(x[0] for x in loose_path[:6]) + (f" and {len(loose_path) - 6} more" if len(loose_path) > 6 else "")
        add("PF036", "`security definer` function without a fixed `search_path`", "low", "needs_validation", loose_path[0][1], loose_path[0][2],
            "The function runs with its owner's rights and looks tables up by whatever `search_path` the caller has. Someone who can create objects in a schema on that path can make it use theirs.",
            "Add `set search_path = ''` and write table names in full (`public.orders`).", evidence=f"without search_path: {names}")
    for whole, fname, tbl, rel, ln in pf28.values():
        add("PF028", f"Function `{fname}` " + (f"returns whole rows of `{tbl}` past Row Level Security and never checks the caller" if whole
                                              else f"reads `{tbl}` past Row Level Security for any caller"),
            "high" if whole else "low", "needs_validation", rel, ln,
            "`security definer` runs with the owner's rights, so the table's policies do not apply inside it. Nothing in its body looks at `auth.uid()`, "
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

    # PF022: a storage policy that lets people change or delete files that are not theirs
        for m in re.finditer(r"create\s+policy\s+(\"[^\"]+\"|\w+)\s+on\s+storage\.objects\b([^;]*);", t, re.I | re.S):
            pol = ALWAYS_TRUE.sub(lambda mm: mm.group(1) + " (true)", m.group(2))
            cmd = re.search(r"\bfor\s+(all|update|delete|select|insert)\b", pol, re.I)
            cmd = cmd.group(1).lower() if cmd else "all"
            role = re.search(r"\bto\s+([\w\", ]+?)\s+(?:using|with)\b", pol, re.I)
            roles = {x.strip(' "').lower() for x in role.group(1).split(",")} if role else {"public"}
            if cmd not in ("all", "update", "delete") or not roles & {"public", "anon", "authenticated"} or \
                    any(d[0] == m.group(1).strip('"').lower() and d[1] == "objects" for d in dropped):
                continue
            um = re.search(r"using\s*\(\s*\(*\s*(?:bucket_id\s*=\s*'([^']+)'\s*(?:::text)?|(true))\s*\)*\s*"
                           r"(and\s+\(*\s*(?:\(?\s*(?:select\s+)?auth\.role\(\)\s*\)?\s*=\s*'authenticated'|\(?\s*(?:select\s+)?auth\.uid\(\)\s*\)?\s+is\s+not\s+null)\s*\)*\s*)?(?:\)|$)\s*(?:with\b|$)", pol, re.I)
            if not um:
                continue
            anyone = bool(roles & {"public", "anon"}) and not um.group(3)
            what = f"in storage bucket `{um.group(1)}`" if um.group(1) else "in every storage bucket"
            add("PF022", ("Anyone, signed in or not," if anyone else "Any signed-in user") + f" can {'read, replace and delete' if cmd == 'all' else ('replace' if cmd == 'update' else 'delete')} files {what}",
                "high" if anyone else "medium", "needs_validation", rel, line_of(t, m.start()),
                "The policy checks only which bucket the file is in, not whose file it is.",
                "Scope changes to the owner's folder: `to authenticated using (bucket_id = '...' and (storage.foldername(name))[1] = auth.uid()::text)`.")

    # PF037: sign-in settings kept at the weak local defaults
    for cfg in [r for r in contents if r.endswith("supabase/config.toml") and not is_example_file(r)]:
        section, weak = "", {}
        for i, line in enumerate(contents[cfg].splitlines(), 1):
            sm = re.match(r"\s*\[([A-Za-z0-9_.\-]+)\]\s*$", line)
            if sm:
                section = sm.group(1)
            elif section == "auth" and (lm := re.match(r"\s*minimum_password_length\s*=\s*(\d+)", line)) and int(lm.group(1)) < 8:
                weak["length"] = (i, line.strip())
            elif section == "auth.email" and re.match(r"\s*enable_confirmations\s*=\s*false", line):
                weak["confirm"] = (i, line.strip())
        if len(weak) == 2 and not signup_off:
            add("PF037", "Short passwords and no email confirmation in `supabase/config.toml`", "low", "needs_validation", cfg, weak["length"][0],
                "These are Supabase's defaults for local work. If you push this file (`supabase config push`) or your hosted project has the same settings, anyone can sign up with an address that is not theirs and a password that is quick to guess.",
                "Set `minimum_password_length = 8` or more and `enable_confirmations = true`, and check the same two settings in the Supabase dashboard (Authentication > Sign In / Providers).",
                evidence="; ".join(x[1] for x in weak.values()))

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
        if f.rule in ("PF012", "PF016", "PF017", "PF018", "PF038", "PF043"):
            groups.setdefault((f.rule, f.title if f.rule != "PF043" else "Text users can save is put into the page as HTML" if "users can save" in f.title else "A value is put into the page as HTML", f.confidence), []).append(f)
    for (rule, title, conf), fs in groups.items():
        if len(fs) > 3:
            fs.sort(key=lambda f: (-SEV_ORDER[f.severity], f.file, f.line))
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

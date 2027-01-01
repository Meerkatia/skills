#!/usr/bin/env python3
"""Checks that follow a value from one file to another: stored XSS, and payment webhooks beyond Stripe.

scan.py calls `findings(contents)` and reports what comes back with its other findings.

  PF043  text a user saved is put into a page as HTML (stored XSS), or a request value is (reflected XSS)
  PF044  a payment or identity webhook (Paddle, Lemon Squeezy, PayPal, Polar, Razorpay, Paystack,
         Toss Payments, PortOne, Clerk, Shopify) acts on an event without checking who sent it

  PF047  a tool the AI may call changes or reads rows by an id the model filled in, and never asks who is chatting

All are leads: the scanner sees the sink and the write, not whether something in between cleans the text.
Standard library only, no network.
"""
from __future__ import annotations

import os
import re

# ---------------------------------------------------------------- PF043

CLEANED = re.compile(r"DOMPurify|\bpurify\b|sanitiz|sanitis|escapeHtml|escape_html|\bescape\(|encodeURI|\bxss\(|filterXSS|insane\(|bleach|nh3\.|rehype-sanitize|striptags|strip_tags|JSON\.stringify|htmlspecialchars|format_html|conditional_escape|createTextNode|\besc\(", re.I)
# text that ships with the app or is drawn by a library, not typed by a user
OWN_HTML = re.compile(r"jsonLd|json_?ld|schema|structuredData|highlight|shiki|prism|hljs|codeToHtml|katex|mermaid|\bsvg|icons?\b|\bcss\b|styles?\b|theme|script|translat|i18n|\bt\(|\$t\(|\$_\(|\bm\.\w+\(|qr|logo|emoji|chart|gtag|analytics|snippet|frontmatter|\bmdx?\b|nonce", re.I)
SINKS = [
    (re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]{1,200})\}"), "dangerouslySetInnerHTML"),
    (re.compile(r"\bv-html\s*=\s*\"([^\"]{1,200})\""), "v-html"),
    (re.compile(r"\{@html\s+([^}]{1,200})\}"), "{@html}"),
    (re.compile(r"<%-\s*([^%]{1,200}?)\s*%>"), "<%- %>"),
    (re.compile(r"\{\{\{\s*([\w.@/\[\]]{1,100})\s*\}\}\}"), "{{{ }}}"),
    (re.compile(r"\{\{\s*([\w.\[\]'\"]{1,100})\s*\|\s*safe\b"), "|safe"),
    (re.compile(r"\{!!\s*([^!]{1,200}?)\s*!!\}"), "{!! !!}"),
    (re.compile(r"\b(?:mark_safe|Markup)\(\s*((?!\s*[\"'][^\"'{%]*[\"']\s*\))[^\n]{1,200})"), "mark_safe"),
    (re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*(`[^`]{1,3000}`|[^;\n]{1,300})"), "innerHTML"),
    (re.compile(r"bypassSecurityTrustHtml\(\s*([^)\n]{1,200})\)"), "bypassSecurityTrustHtml"),
    (re.compile(r"\.insertAdjacentHTML\(\s*[\"'`]\w+[\"'`]\s*,\s*(`[^`]{1,3000}`|[^;\n]{1,300})"), "insertAdjacentHTML"),
]
VIEW_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte", ".astro", ".html", ".ejs", ".hbs", ".handlebars", ".njk", ".jinja", ".jinja2", ".j2", ".php", ".py")
# a field people type text into
TYPED_FIELD = re.compile(r"(?i)^(?:\w*(?:comment|message|bio|about|review|reply|note|notes|description|content|body|text|title|name|caption|summary|feedback|address|question|answer|post|html|signature|headline|subject|details|nick\w*|username))$")
SERVER_FILE = re.compile(r"(^|/)(?:api|server|routes?|controllers?|actions?|functions|services?|handlers?|views?|resolvers?|models?|backend|convex)(?:/|\.|$)|\.server\.\w+$|(^|/)(?:app|main|server|index|views|routes)\.(?:py|js|ts|mjs)$", re.I)
WRITE_CALL = re.compile(r"\.(?:insert|insertOne|insertMany|create|createMany|update|updateOne|upsert|save|set|values|add|patch|push|addDoc|setDoc|run|execute|query)\s*\(|\b(?:addDoc|setDoc|updateDoc|push|set)\s*\(|\binsert\s+into\b|\bupdate\s+\w+\s+set\b", re.I)


def _line(t: str, i: int) -> int:
    return t.count("\n", 0, i) + 1


def _is_example(rel: str) -> bool:
    low = rel.lower()
    return any(s in ("test", "tests", "__tests__", "fixtures", "docs", "examples", "spec", "e2e", "__mocks__", "mocks", "stories", "public", "static", "dist", "vendor", "scripts") or "vulnerable" in s or "insecure" in s
               for s in low.split("/")[:-1]) or bool(re.search(r"\.(?:test|spec|stories|min)\.|\.example|\.sample|\.d\.ts$", low))


def _fields(expr: str) -> list[str]:
    """Names of the values an expression puts into the page: `post.body` gives body, `${c.text}` gives text."""
    parts = re.findall(r"\$\{([^}]*)\}", expr) if "`" in expr else [expr]
    out = []
    for p in parts:
        if CLEANED.search(p):
            continue
        p = re.sub(r"\"[^\"]*\"|'[^']*'", " ", p)
        for m in re.finditer(r"\b[A-Za-z_$][\w$]*(?:(?:\?\.|!?\.)[A-Za-z_$][\w$]*|\[[\w\"']+\])+(?!\s*\()", p):
            last = re.split(r"\?\.|!?\.", m.group(0))[-1]
            if re.match(r"(?:e|ex|err|error|exc|exception|reason|field|form)\b", m.group(0)) or last in ("innerHTML", "outerHTML", "help_text"):
                continue            # the program's own message, a form's own help text, HTML that is already on the page
            if last not in ("length", "id", "map", "join", "toString", "value"):
                out.append(last)
    return out


def _stored_fields(contents: dict) -> dict:
    """Field name -> file:line of a server-side write that saves it from a request."""
    out: dict = {}
    for rel, t in contents.items():
        if not rel.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".py", ".php")) or _is_example(rel):
            continue
        takes = re.search(r"\breq(?:uest)?\.(?:body|json|form|POST|data|formData|get_json|params|query)\b|\breadBody\(|formData\(\)|[\"']use server[\"']|@Body\(|\bargs\s*:\s*\{|\$_POST", t)
        client_write = re.search(r"\.from\(\s*[\"']\w+[\"']\s*\)\s*\.(?:insert|update|upsert)\(|\b(?:addDoc|setDoc|updateDoc)\s*\(", t)
        if not (takes or client_write) or not WRITE_CALL.search(t):
            continue
        for m in WRITE_CALL.finditer(t):
            for f in re.findall(r"(?<![\w.$?])[\"']?([A-Za-z_]\w*)[\"']?\s*(?=[:,}=)])", t[m.end():m.end() + 700]):
                if TYPED_FIELD.match(f):
                    out.setdefault(f.lower(), f"{rel}:{_line(t, m.start())}")
    return out


def xss(contents: dict, out: list) -> None:
    stored = None
    for rel, t in contents.items():
        low = rel.lower()
        if not low.endswith(VIEW_EXT) or _is_example(rel):
            continue
        best = None
        for rx, name in SINKS:
            for m in rx.finditer(t):
                expr = m.group(1).strip()
                line_start = t.rfind("\n", 0, m.start()) + 1
                if re.match(r"\s*(?://|\*|#|<!--)", t[line_start:m.start() + 1]):
                    continue
                if name in ("<%- %>",) and re.match(r"include|body\b|content\b|partial", expr):
                    continue
                if name == "|safe" and not re.search(r"\.", expr):
                    expr = "x." + expr
                if name == "{{{ }}}" and ("." not in expr) and expr not in ("body", "content"):
                    expr = "x." + expr
                if CLEANED.search(expr) and "${" not in expr or OWN_HTML.search(re.sub(r"<[^>]*>", " ", expr) if "`" not in expr else "") or name == "mark_safe" and re.match(r"\s*(?:json|render)", expr):
                    continue
                # a variable: look at how it was made
                v = re.fullmatch(r"(\w+)", expr)
                if v:
                    a = re.search(r"\b" + v.group(1) + r"\s*(?::[^=\n]+)?=\s*(?!=)([^;\n]*(?:\n[^;\n]*){0,2})", t)
                    if not a or CLEANED.search(a.group(1)) or OWN_HTML.search(a.group(1)):
                        continue
                    expr = a.group(1)
                fields = [f for f in _fields(expr) if TYPED_FIELD.match(f) and not OWN_HTML.search(f)]
                if not fields:
                    continue
                if stored is None:
                    stored = _stored_fields(contents)
                hit = next((f for f in fields if f.lower() in stored), None)
                # a post, page or article written by the site's own editor is HTML on purpose
                editorial = re.search(r"(?i)(^|/)(?:blog|posts?|articles?|news|docs|pages?|cms|content|legal|changelog|guides?)(/|\.|\[)|sanity|contentful|strapi|ghost|wordpress|prismic|getStaticProps|gray-matter|marked\(|markdown", rel + " " + expr + (t[:1500] if hit is None else ""))
                generic = hit and hit.lower() in ("title", "name", "description", "content", "body", "html", "summary", "text")
                sev = ("medium" if editorial and generic else "high") if hit else "low"
                rank = {"low": 0, "medium": 1, "high": 2}[sev]
                if best is None or rank > best[0]:
                    best = (rank, sev, name, hit or fields[0], stored.get((hit or "").lower()), m.start())
        if best:
            _, sev, name, field, where, at = best
            out.append(("PF043", f"`{field}` is put into the page as HTML (`{name}`)" + (", and users can save it" if where else ""), sev, "needs_validation", rel, _line(t, at),
                        ("What a user types is saved at " + where + " and shown here without being cleaned. " if where else "If a user can write this value, ")
                        + ("A" if where else "a") + " saved `<img src=x onerror=…>` runs in the browser of everyone who opens the page, with their session.",
                        "Show it as text (`{value}`, `{{ value }}`, `textContent`). If it has to be HTML, clean it where it is shown: `DOMPurify.sanitize(value)` (JavaScript), `nh3.clean(value)` (Python)."))
    # reflected: a request value inside an HTML answer
    for rel, t in contents.items():
        if not rel.endswith((".js", ".ts", ".mjs", ".cjs", ".py", ".php")) or _is_example(rel):
            continue
        m = re.search(r"\b(?:res|reply|ctx|c)\.(?:send|end|write|html)\(\s*`[^`]*<[a-z][^`]*\$\{\s*(?:req|request|ctx|c\.req)\.(?:query|params|body)[^}]*\}[^`]*`", t) or \
            re.search(r"return\s+(?:HTMLResponse\(\s*(?:content\s*=\s*)?|HttpResponse\(\s*|make_response\(\s*)?f(?:\"\"\"|\"|')[^\"\n]*<[a-z][^\"\n]*\{\s*request\.(?:args|form|GET|POST|query_params)[^}]*\}", t) or \
            re.search(r"\becho\s+[^;\n]*\$_(?:GET|REQUEST|POST)\[[^\]]*\](?![^;\n]*htmlspecialchars)", t) or \
            re.search(r"render_template_string\(\s*(?:f[\"']|[^)\n]*(?:request\.(?:args|form)|%\s|\.format\())", t)
        if m and not CLEANED.search(m.group(0)):
            out.append(("PF043", "A value from the request is written into the page as HTML", "high", "needs_validation", rel, _line(t, m.start()),
                        "A link with a script in it runs that script in the browser of whoever clicks it, on your site and with their session.",
                        "Escape the value before it goes into HTML, or use a template that does it for you (React, EJS `<%= %>`, Jinja `{{ }}`)."))


# ---------------------------------------------------------------- PF044

PROVIDERS = [
    # name, looks like this provider, an event that changes something, proof that the sender is checked, how to check it
    ("Paddle", r"paddle", r"transaction\.(?:completed|paid)|subscription\.(?:created|activated|updated|canceled)|alert_name|subscription_created", r"unmarshal\(|paddle-signature|isSignatureValid|p_signature|PADDLE_WEBHOOK_SECRET|PADDLE_NOTIFICATION", "`paddle.webhooks.unmarshal(rawBody, secret, req.headers['paddle-signature'])`"),
    ("Lemon Squeezy", r"lemon-?_?squeezy", r"order_created|subscription_(?:created|updated|cancelled|payment_success)|event_name", r"x-signature|createHmac|timingSafeEqual|hmac\.|LEMON\w*(?:WEBHOOK|SIGNING)\w*SECRET", "an HMAC-SHA256 of the raw body, compared with the `x-signature` header"),
    ("PayPal", r"paypal", r"PAYMENT\.CAPTURE\.COMPLETED|CHECKOUT\.ORDER\.(?:APPROVED|COMPLETED)|BILLING\.SUBSCRIPTION\.\w+|payment_status", r"verify-webhook-signature|paypal-transmission-sig|cmd=_notify-validate|verifyWebhook|PAYPAL_WEBHOOK_ID|/v2/checkout/orders", "PayPal's `verify-webhook-signature` call with the `paypal-transmission-*` headers"),
    ("Polar", r"polar(?:\.sh|sh)|@polar-sh", r"order\.(?:created|paid)|subscription\.(?:active|created|updated|canceled|revoked)|checkout\.updated", r"validateEvent|Webhooks\(|webhook-signature|POLAR_WEBHOOK_SECRET|standardwebhooks", "`validateEvent(body, headers, POLAR_WEBHOOK_SECRET)`"),
    ("Razorpay", r"razorpay", r"payment\.captured|order\.paid|subscription\.(?:activated|charged)|payment_link\.paid", r"validateWebhookSignature|x-razorpay-signature|createHmac|verify_webhook_signature|hmac\.", "`Razorpay.validateWebhookSignature(rawBody, signature, secret)`"),
    ("Paystack", r"paystack", r"charge\.success|subscription\.create|transfer\.success", r"x-paystack-signature|createHmac|hmac\.|transaction/verify", "an HMAC-SHA512 of the raw body, compared with `x-paystack-signature`"),
    ("Toss Payments", r"toss-?payments?|tosspayments", r"PAYMENT_STATUS_CHANGED|DEPOSIT_CALLBACK|virtualAccount", r"tosspayments\.com/v1/payments/|\.secret\b|tosspayments-webhook-signature|createHmac", "asking Toss for the payment again (`GET /v1/payments/{paymentKey}`) and trusting only that answer"),
    ("PortOne", r"portone|iamport", r"imp_uid|Transaction\.Paid|paymentId", r"Webhook\.verify|webhook-signature|api\.portone\.io|api\.iamport\.kr|getPayment\(", "`Webhook.verify(secret, rawBody, headers)`, or asking PortOne for the payment again"),
    ("Clerk", r"clerk", r"user\.(?:created|updated|deleted)|organization\w*\.(?:created|deleted)", r"svix|verifyWebhook|CLERK_WEBHOOK\w*SECRET", "`verifyWebhook(req)` from `@clerk/backend/webhooks`"),
    ("Shopify", r"shopify", r"orders/(?:create|paid)|app/uninstalled|customers/redact", r"authenticate\.webhook|x-shopify-hmac|webhooks\.(?:process|validate)|createHmac|hmac\.", "`authenticate.webhook(request)`, or an HMAC of the raw body against `x-shopify-hmac-sha256`"),
]


def webhooks(contents: dict, out: list) -> None:
    for rel, t in contents.items():
        if not rel.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx", ".py", ".php", ".go", ".rb")) or _is_example(rel):
            continue
        if not re.search(r"webhook|/hooks?/|callback|\bipn\b|notif", rel + " " + " ".join(re.findall(r"[\"'`]/[\w/:.\-\[\]]*(?:webhook|ipn|hooks?)[\w/\-]*[\"'`]", t)), re.I):
            continue
        # it has to receive a request and change something
        if not re.search(r"\breq(?:uest)?\.(?:body|json|text|get_json|data)\b|readBody\(|readRawBody\(|\$_POST|php://input|c\.req\.|@Body\(", t) or \
                not re.search(r"\.(?:update|insert|create|upsert|save|set|delete|updateOne|execute|query|findOneAndUpdate|rpc)\w*\s*\(", t):
            continue
        code = re.sub(r"(?m)^\s*(?://|#|\*).*$", "", t)
        for name, who, event, proof, how in PROVIDERS:
            if not re.search(who, rel + "\n" + code, re.I):
                continue
            ev = re.search(r"[\"'`]?(?:" + event + r")\b", code)
            if not ev or re.search(proof, code, re.I) or re.search(r"\bverify\w*\s*\(|signature|CRON_SECRET|WEBHOOK_(?:SECRET|TOKEN|KEY)|authorization", code, re.I):
                continue
            pays = name != "Clerk"
            out.append(("PF044", f"{name} webhook acts on an event without checking who sent it", "critical" if pays and name not in ("PortOne", "Toss Payments", "Shopify") else "high", "needs_validation", rel, _line(t, max(t.find(ev.group(0)), 0)),
                        "Anyone who knows the address can send a made-up event: " + ("\"payment completed\" unlocks what you sell for free." if pays else "accounts can be created, changed or deleted with it."),
                        f"Check the sender before acting: {how}."))
            break


# ---------------------------------------------------------------- PF047

def ai_tools(contents: dict, out: list) -> None:
    for rel, t in contents.items():
        if not rel.endswith((".js", ".ts", ".mjs", ".tsx", ".py")) or _is_example(rel):
            continue
        for m in re.finditer(r"\btool\(\s*\{|\b(?:createTool|defineTool|betaZodTool)\(\s*\{|\b\w+\.(?:tool|registerTool)\(\s*[\"'`]", t):
            depth, j, end = 0, t.index("(", m.start()), min(len(t), m.start() + 8000)
            while j < end:
                depth += {"(": 1, ")": -1}.get(t[j], 0)
                j += 1
                if depth == 0:
                    break
            block = t[m.start():j]
            ids = re.search(r"\b((?:user|customer|account|owner|member|patient|order|invoice|booking|tenant|org|team|project|document|file|ticket|subscription|appointment|reservation)_?[iI]d|email)\s*:\s*z\.", block)
            if not ids:
                continue
            n = ids.group(1)
            rest = block[ids.end():]
            db = re.search(r"\.(?:update|delete|insert|create|upsert|findUnique|findFirst|findMany|findOne|findById|select|query|execute|from|eq)\w*\s*\(", rest)
            if not db or not re.search(r"\b" + n + r"\b", rest[re.search(r"execute|handler|async|=>", rest).start():] if re.search(r"execute|handler|async|=>", rest) else rest):
                continue
            # the tool compares with, or filters by, the person who is signed in
            if re.search(r"\b(?:session|user|currentUser|auth|ctx|context|caller|viewer|extra|authInfo)\??\.(?:user\??\.)?\w*(?:[iI]d|sub|email|auth\w*)\b|auth\.uid|getUser\(|\bauth\(|requireUser|needsApproval|assert\w*\(|\b(?:currentUserId|sessionUserId|callerId|ownerId|authUserId)\b" + (r"|\buserId\b" if not re.match(r"user", n, re.I) else ""), block):
                continue
            writes = re.search(r"\.(?:update|delete|insert|create|upsert)\w*\s*\(", rest) is not None
            out.append(("PF047", f"The AI can {'change' if writes else 'read'} rows by a `{n}` it fills in itself", "high" if writes else "medium", "needs_validation", rel, _line(t, m.start()),
                        "The model takes the id from the conversation, so a visitor only has to write another person's id, and text the model reads (a web page, a file, an e-mail) can do the same.",
                        "Take the owner from the session outside the tool and filter by it (`where: { id, userId: session.user.id }`). Ask the person before anything that deletes, pays or sends."))
            break


def ai_switch(contents: dict, out: list) -> None:
    """Tools written as `case 'refund_order': … input.order_id …`, the shape of the plain Anthropic and OpenAI SDKs."""
    for rel, t in contents.items():
        if not rel.endswith((".js", ".ts", ".mjs", ".py")) or _is_example(rel) or not re.search(r"input_schema|tool_use|tool_calls|toolDefinitions", t):
            continue
        for m in re.finditer(r"(?:\bcase\s+[\"'](\w+)[\"']\s*:|\b(?:el)?if\s*\(?\s*(?:tool_?)?name\s*={2,3}\s*[\"'](\w+)[\"'])(.*?)(?=\bcase\s+[\"']|\bdefault\s*:|\bel(?:se\s+)?if\s*\(?\s*(?:tool_?)?name\b|\Z)", t, re.S):
            block = m.group(3)[:3000]
            ids = re.search(r"\b(?:input|args|arguments|params|tool_?[iI]nput)(?:\.|\[[\"'])(\w*(?:_id|Id|email))\b", block)
            write = re.search(r"\b(?:update|delete|insert)\s+(?:from\s+|into\s+)?\w+|\.(?:update|delete|insert|create|upsert)\w*\s*\(|refunds?\.create", block, re.I)
            if ids and write and not re.search(r"\b(?:user|session|ctx|context|caller|customer|auth|current_?user)\??\.(?:\w*[iI]d|sub|email|org\w*|tenant\w*)\b|[\"']user_id[\"']\]|approv|confirm", block):
                out.append(("PF047", f"The AI tool `{m.group(1) or m.group(2)}` changes rows by a `{ids.group(1)}` it fills in itself", "high", "needs_validation", rel, _line(t, m.start()),
                            "The model takes the id from the conversation, so a visitor only has to write another person's id. A sentence in the system prompt is not a lock.",
                            "Add the signed-in person to the query (`… and customer_id = $2`), and ask a human before anything that pays, refunds or deletes."))
                break


def findings(contents: dict) -> list:
    """(rule, title, severity, confidence, file, line, why, fix)"""
    out: list = []
    xss(contents, out)
    webhooks(contents, out)
    ai_tools(contents, out)
    ai_switch(contents, out)
    return out

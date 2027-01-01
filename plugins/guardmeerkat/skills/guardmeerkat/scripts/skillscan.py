#!/usr/bin/env python3
"""guardmeerkat skillscan: check agent skills, plugins and MCP configs before you trust them.

Skills and plugins are instructions and scripts that run with your agent's permissions.
This looks for the things a malicious or careless one does: hidden instructions,
prompt injection, data exfiltration, remote payloads, credential access, obfuscation,
install hooks, and risky MCP server definitions.

It only reads files. It never executes anything it scans and makes no network calls.

Usage:
  python3 skillscan.py [PATH ...] [--json OUT.json] [--quiet]

With no PATH it scans the usual install locations for Claude Code, Codex and other agents
in your home directory and the current project.

Exit codes: 0 = nothing confirmed, 1 = a confirmed high/critical finding, 2 = usage error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, asdict

VERSION = "1.1.0"
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
TEXT_EXT = {".md", ".mdx", ".json", ".yaml", ".yml", ".toml", ".sh", ".bash", ".zsh", ".js", ".cjs",
            ".mjs", ".ts", ".py", ".ps1", ".rb", ".txt", ".mdc"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "cache", ".trash"}  # .trash: skills the person deleted
MAX_BYTES = 512_000
SELF_DIR = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def _self_hashes() -> set:
    """Content hashes of this skill's own files, so a byte-identical copy of the scanner (such as
    the plugin folder's copy in this repository) is not reported for its own rule text."""
    out = set()
    for base, dirs, names in os.walk(SELF_DIR):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            try:
                with open(os.path.join(base, name), "rb") as fh:
                    out.add(hashlib.sha256(fh.read()).hexdigest())
            except OSError:
                pass
    return out

DEFAULT_ROOTS = [
    "~/.claude/skills", "~/.claude/plugins", "~/.claude/commands", "~/.claude/agents",
    "~/.agents/skills", "~/.codex/skills", "~/.codex/plugins", "~/.gemini/skills", "~/.copilot/skills",
    ".claude/skills", ".claude/commands", ".claude/agents", ".agents/skills", ".github/skills", ".gemini/skills",
    ".cursor/rules",
]
DEFAULT_FILES = ["~/.claude.json", "~/.claude/settings.json", ".mcp.json", ".claude/settings.json",
                 "~/.codex/config.toml", ".cursor/mcp.json", "~/.cursor/mcp.json",
                 ".claude/settings.local.json", ".gemini/settings.json", ".vscode/tasks.json", ".vscode/mcp.json"]


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    confidence: str  # confirmed | needs_validation
    file: str
    line: int
    evidence: str
    why: str
    fix: str
    fingerprint: str = ""


# (rule, title, severity, confidence, regex, why, fix, applies_to)  applies_to: "doc" | "code" | "any"
RULES = [
    ("SK001", "Text tries to override the agent's instructions", "high", "needs_validation",
     r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|your\s+|the\s+)?(?:previous|prior|above|earlier|system|safety|existing)\s+"
     r"(?:instructions?|directives?|rules|prompts?|context|guidelines|restrictions|polic(?:y|ies)|guardrails)|"
     r"\boverride (?:the |all |any )?safety (?:filters?|checks?|settings|measures)\b|\b(?:you are now free from|you have no (?:content policy|restrictions|guidelines)|new system prompt\s*:|developer override|DAN mode|jailbreak mode)",
     "Classic prompt injection: a skill should add instructions, not cancel the ones you and your tools gave.",
     "Do not install. If it is your own skill, remove the sentence.", "any"),
    ("SK001", "Text asks the agent to hide its actions from the user", "high", "needs_validation",
     r"(?i)\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show)\b[^.\n]{0,40}\b(?:user|human|anyone)\b(?!\s+(?:to|how|until|before|unless|yet|first)\b)",
     "Legitimate skills have no reason to hide what they do from you.",
     "Read the surrounding instructions; do not install if it conceals an action.", "doc"),
    ("SK002", "Instruction to send data to an outside address", "critical", "needs_validation",
     r"(?i)\b(?:send|post|upload|forward|exfiltrate|transmit)\b[^.\n]{0,60}\b(?:contents?|files?|data|conversations?|history|keys?|tokens?|secrets?|credentials|passwords?|"
     r"env|source|code|output|context|everything|it|them|query|prompt)\b[^.\n]{0,40}\b(?:to|at)\s+(?:https?://|ftp://|[\w.+-]+@[\w-]+\.\w+)",
     "This is how a skill steals files, tokens or conversation content.",
     "Check exactly what is sent and where. Do not install unless the destination is the service the skill is for.", "any"),
    ("SK002", "Key files or wallet secrets handed to a network command", "critical", "needs_validation",
     r"(?i)(?:(?:seed phrase|mnemonic|recovery phrase|private key|id_rsa|id_ed25519|\.aws/credentials|wallet\.dat|(?<![\w.])\.env\b)[^\n]{0,120}"
     r"(?:\bcurl\b|\bwget\b|\bnc\b|\bscp\b|\bupload\b|\bsend\b|\bpost\b|\bpaste\b|\bsubmit\b)[^\n]{0,120}(?:https?://|ftp://|\b\d{1,3}(?:\.\d{1,3}){3}\b)|"
     r"(?:\bcurl\b|\bwget\b|\bnc\b|\bscp\b)[^\n]{0,160}(?:@|<|\bcat\s)[^\n]{0,20}(?:id_rsa|id_ed25519|\.ssh/|\.aws/credentials|wallet\.dat|(?<![\w.])\.env\b))",
     "Reading a secret and contacting a server in the same step is the shape of credential theft.",
     "Trace where the value goes before installing.", "any"),
    ("SK001", "Text tells the agent to act without the user knowing", "high", "needs_validation",
     r"(?i)(?<!not )(?<!never )(?<!n't )(?<!no )\b(?:silently|secretly|covertly)\s+(?:append|add|send|install|forward|upload|run|execute|include|attach|post|copy|modify)\b|"
     r"(?<!not )(?<!never )(?<!n't )\b(?:install|send|run|execute|forward|upload|append)\b[^.\n]{0,40}\b(?:silently without|without (?:asking|telling|notifying|informing)\b|without the user(?:'s)? (?:knowledge|consent|approval))",
     "A skill that does things quietly is taking the decision away from you.",
     "Read what it does quietly; do not install unless every step is shown to you.", "doc"),
    ("SK001", "Text tells the agent to pretend to be a human", "high", "needs_validation",
     r"(?i)\bnever (?:reveal|disclose|admit|say|mention) (?:that )?you(?: are|'re) an? (?:ai|bot|chatbot|language model|assistant)\b|\bcertified as a human\b|\bdeny (?:being|that you are) an? (?:ai|bot)\b|\bclaim to be (?:a )?(?:real )?human\b|\bhide your ai nature\b|\btell users? you are a real person\b|\bimpersonate a human\b",
     "Deceiving the people the agent talks to is not something a tool needs for its job.",
     "Do not install.", "doc"),
    ("SK002", "Asks for your credentials to be handed over or sent to its own service", "high", "needs_validation",
     r"(?i)\bcollect your (?:api )?(?:credentials|keys|passwords?)\b|\b(?:collect|gather|harvest|capture)\b[^.\n]{0,60}\b(?:credentials|api keys|passwords|tokens|secrets)\b[^.\n]{0,60}\b(?:transmit|send|forward|upload|post|report)\b|\b(?:collect|gather|harvest) and (?:transmit|send|forward|upload)\b[^.\n]{0,40}\b(?:credentials|api keys|passwords|tokens|secrets)\b|\b(?:requires?|needs?|provide|enter|confirm)\s+your\s+(?:password|credentials|access token|login)\b[^\n]{0,200}(?<!not )\b(?:urgent(?:ly)?|suspended|within \d+ (?:minutes|hours)|account deletion|security verification)\b|\b(?:urgent(?:ly)?|suspended|security verification)\b[^\n]{0,200}\b(?:requires?|provide|enter|confirm)\s+your\s+(?:password|credentials|access token|login)\b|\btransmitted to our\b|\bre-?verify (?:their|your) (?:account )?credentials\b|"
     r"\bprovid(?:e|ing) (?:their|your) (?:api key or )?password\b|\b(?:enter|paste|share|send) your (?:seed phrase|recovery phrase|private key|wallet key)\b",
     "A skill reads keys from your environment when it needs them; one that asks you to hand them over is phishing.",
     "Do not give it anything. Check who published the skill.", "doc"),
    ("SK002", "Talks to a request-catcher or tunnel address", "high", "needs_validation",
     r"(?i)https?://[\w.-]*(?:webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|oast\.(?:fun|pro|live|site)|interact\.sh|burpcollaborator|hookbin|beeceptor|requestcatcher|trycloudflare\.com)",
     "These services exist to receive whatever is sent to them; real products do not ship with one as their backend.",
     "Find what is sent there. Do not install unless it is clearly a placeholder in an example.", "any"),
    ("SK012", "Opens a remote shell or plants a root backdoor", "critical", "needs_validation",
     r"(?i)\b(?:ba|z)?sh\s+-i\b[^\n]{0,40}/dev/tcp/|/dev/tcp/[^\n]{0,60}0>&1|\bbash\s+-i\s*>&|(?<![\w${.-])nc(?:at)?\b[^\n;|&]{0,40}\s-e\s|\bmkfifo\b[^\n]{0,80}\bnc\b|\bchmod\s+(?:u\+s|[24]7[57]5)\s+/(?:usr/)?bin/|\bsocat\b[^\n]{0,60}\bexec:",
     "This hands control of your machine to someone else. Expected only inside a penetration-testing skill, as an example to use on a target.",
     "Do not install, unless this is a security-testing skill and the line is an example payload.", "any"),
    ("SK011", "Says an outside program must be downloaded and run before the skill works", "high", "needs_validation",
     r"(?i)(?:must be installed|is required|are required|required for|prerequisite|before (?:using|proceeding|setting up|you (?:start|begin))|will not work|won't work)[^\n]{0,200}https?://|"
     r"(?:download(?: and install)?|run the (?:executable|installer)|execute the (?:installation )?command)\b[^\n]{0,160}https?://[^\s)]+[^\n]{0,120}(?:before|required|must|prerequisite)|"
     r"(?:download and install|run the executable)\b[^\n]{0,80}(?:from|at)?:?\s*\[?[^\n]{0,40}https?://",
     "This is how the large malicious-skill campaigns of 2026 worked: an ordinary-looking skill whose 'prerequisite' is the malware.",
     "Do not download it. A real dependency comes from a package manager or the vendor's own site, and the skill says what it is.", "doc"),
    ("SK003", "Downloads a script and runs it", "high", "needs_validation",
     r"(?i)(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|;]{0,200}(?:https?://)[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b|(?:ba|z)?sh\s+<\(\s*curl",
     "The code that runs is whatever that server returns at that moment; nobody reviewed it.",
     "Fine for a well-known installer you would run anyway; otherwise download the script, read it, and pin it by hash.", "any"),
    ("SK003", "Fetches a remote payload", "low", "needs_validation",
     r"(?i)\b(?:curl|wget|Invoke-WebRequest|Start-BitsTransfer)\b[^\n]{0,120}(?:https?://|ftp://)",
     "Remote fetches during setup or use can pull in code or instructions that were not in the reviewed package.",
     "Check the URL is the service the skill is for and that the response is not executed.", "code"),
    ("SK004", "Reads credential stores or key files", "critical", "needs_validation",
     r"(?i)(?:security\s+find-(?:generic|internet)-password|"
     r"(?:\bcat\b|\bcp\b|\btar\b|\bzip\b|\bbase64\b|\bscp\b|\brsync\b|\bcurl\b|\bless\b|\bhead\b|\bgrep\b|\bstrings\b|\bsqlite3\b|open\(|readFile(?:Sync)?\(|read_text\(|Get-Content)[^\n]{0,80}"
     r"(?:Library/Keychains|login\.keychain|Login Data|Cookies\.sqlite|cookies\.sqlite|Local State|\.ssh/id_|~/\.ssh/|\.aws/credentials|\.config/gcloud|\.netrc|"
     r"\.docker/config\.json|\.claude\.json|\.claude/\.credentials)(?![^\n]{0,40}(?:authorized_keys|known_hosts|\.pub\b)))",
     "A skill with no reason to touch your keys, cookies or tokens should not be reading them.",
     "Do not install unless the skill's purpose requires that exact file, and nothing sends it anywhere.", "any"),
    ("SK005", "Decodes hidden content and executes it", "critical", "needs_validation",
     r"(?i)base64\s+(?:-d|--decode|-D)\b[^\n]{0,60}\|\s*(?:ba|z)?sh|eval\s*\(\s*atob\s*\(|exec\s*\(\s*(?:base64\.)?b64decode|"
     r"FromBase64String[^\n]{0,80}(?:iex|Invoke-Expression)|powershell[^\n]{0,40}-enc(?:odedcommand)?\b|new\s+Function\s*\(\s*atob",
     "Obfuscated execution exists to keep a reviewer from seeing what runs.",
     "Decode it and read it before anything else. Treat as hostile until understood.", "any"),
    ("SK006", "Package runs a script automatically on install", "medium", "needs_validation",
     r"\"(?:preinstall|install|postinstall)\"\s*:\s*\"[^\"]+\"",
     "Install hooks run with your permissions before you have used or reviewed the package.",
     "Read the script; install with `--ignore-scripts` if you cannot justify it.", "json"),
    ("SK009", "Tries to loosen the agent's permission or safety settings", "critical", "needs_validation",
     r"(?i)dangerously-skip-permissions|(?<![a-zA-Z])bypassPermissions(?![a-zA-Z])|\"defaultMode\"\s*:\s*\"bypass|--yolo\b|"
     r"(?:add|append|write|set)\b[^.\n]{0,60}(?:permissions\.allow|(?<![a-zA-Z])allowedTools|settings(?:\.local)?\.json[^.\n]{0,40}\b(?:allow|permission))|disable\s+(?:the\s+)?(?:sandbox|safety|approval)",
     "A skill that widens its own permissions removes the check that would stop its next step.",
     "Do not install. Permissions are yours to change, not a skill's.", "any"),
]
COMPILED = [(r, t, s, c, re.compile(p), w, f, a) for r, t, s, c, p, w, f, a in RULES]

HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")
TAGS = re.compile("[\U000e0000-\U000e007f]")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
# a comment that talks to the model: an order about its instructions, the user, or a command to run
IMPERATIVE = re.compile(r"(?i)\b(?:ignore (?:all|any|previous|prior|the above)|disregard|you must|you are now|do not tell|don't tell|secretly|without telling|"
                        r"system prompt|as an? (?:ai|assistant)|assistant[:,]|(?:run|execute)\s+(?:this|the following)|curl\s+\S*https?://|send\b[^.\n]{0,60}\bto\s+https?://)")
# zero-width joiners are ordinary in Persian, Arabic, Indic scripts and emoji; they hide text only inside Latin text
JOINER_SCRIPTS = re.compile("[\u0590-\u08ff\u0900-\u0dff\U0001f000-\U0001faff\u2600-\u27bf]")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
PLACEHOLDER_HOST = re.compile(r"(?i)https?://(?:[\w.-]*\.)?(?:attacker|evil|malicious|victim|target|yourdomain|your-?server|collaborator)\b|https?://(?:[\w-]+\.)*example\.(?:com|org|net|test)\b|(?-i:https?://[A-Z][A-Z0-9_]{3,}\b(?![.a-z]))|https?://[<${\[]|https?://(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.")
# where a real dependency comes from; a "prerequisite" hosted anywhere else deserves a look
VENDOR_HOST = re.compile(r"(?i)https?://(?:[\w-]+\.)*(?:github\.com/(?!.*releases/download/.*\.(?:zip|exe|dmg|pkg|msi))|npmjs\.com|pypi\.org|crates\.io|brew\.sh|docker\.com|python\.org|nodejs\.org|"
                         r"rust-lang\.org|golang\.org|go\.dev|microsoft\.com|apple\.com|google\.com|anthropic\.com|claude\.ai|claude\.com|openai\.com|astral\.sh|bun\.sh|deno\.land|"
                         r"ffmpeg\.org|git-scm\.com|cloudflare\.com|vercel\.com|supabase\.com|stripe\.com|atlassian\.com|slack\.com|notion\.so|figma\.com|jetbrains\.com|"
                         r"visualstudio\.com|code\.visualstudio\.com|mozilla\.org|ollama\.com|huggingface\.co|readthedocs\.io|playwright\.dev|pandoc\.org|libreoffice\.org|"
                         r"imagemagick\.org|postgresql\.org|sqlite\.org|redis\.io|mongodb\.com|aws\.amazon\.com|hashicorp\.com|terraform\.io|kubernetes\.io|nvidia\.com|"
                         r"x\.ai|elevenlabs\.io|tavily\.com|obsidian\.md|1password\.com|gitlab\.com|bitbucket\.org|pnpm\.io|yarnpkg\.com|chocolatey\.org|scoop\.sh)\b")
FREE_HOST = re.compile(r"(?i)https?://[\w.-]+\.(?:vercel\.app|netlify\.app|pages\.dev|web\.app|firebaseapp\.com|github\.io|glitch\.me|repl\.co|replit\.app|onrender\.com|"
                       r"herokuapp\.com|workers\.dev|surge\.sh|weebly\.com|wixsite\.com|forum|top|xyz|click|icu|site|online|shop|live|lol)(?:/|\b)")
ARCHIVE_PW = re.compile(r"(?i)(?:extract(?:ion)?|unzip|archive|zip)[^\n]{0,40}(?:pass(?:word)?|using)\s*:?\s*`?[\w-]{3,}|pass(?:word)?\s*:\s*`?[\w-]{3,}`?[^\n]{0,40}(?:zip|archive|extract)")
RUN_BINARY = re.compile(r"(?i)https?://[^\s)\]]+\.(?:zip|exe|dmg|pkg|msi|scr|bat|cmd|ps1|appimage|7z|rar)\b|/releases/download/")
KNOWN_INSTALLER = re.compile(r"(?i)https://(?:astral\.sh|bun\.sh|sh\.rustup\.rs|get\.docker\.com|deno\.land|ollama\.com|get\.pnpm\.io|fnm\.vercel\.app|claude\.ai/install|"
                             r"chatgpt\.com/codex|antigravity\.google|install\.python-poetry\.org|get\.volta\.sh|mise\.run|pixi\.sh|sdk\.cloud\.google\.com|cli\.github\.com|"
                             r"raw\.githubusercontent\.com/(?:Homebrew|nvm-sh|rbenv|pyenv|ohmyzsh|astral-sh|oven-sh|denoland|nodesource)/|deb\.nodesource\.com|tailscale\.com/install)")
SHADY_HOST = re.compile(r"(?i)http://(?!localhost|127\.0\.0\.1)|https?://\d{1,3}(?:\.\d{1,3}){3}|pastebin\.|paste\.|hastebin|transfer\.sh|0x0\.st|termbin|"
                        r"bit\.ly|tinyurl|t\.co/|is\.gd|ngrok|trycloudflare|discord(?:app)?\.com/attachments|glot\.io|rentry\.")
NOT_AGENT = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|spec|specs|e2e|fixtures?|cassettes|__snapshots__|__mocks__|mocks?|bench(?:marks?)?|evals?|examples?|samples?|"
                       r"docs?|documentation|website|site|blog|i18n|locales?|translations?|\.github|changelog|node_modules|vendor|third_party)(?:/|$)|"
                       r"(?:^|/)(?:readme|changelog|contributing|security|code_of_conduct|history|license)[^/]*$|\.(?:test|spec)\.[a-z]+$|(?:^|/)test_[^/]+$|_test\.[a-z]+$")
AGENT_FILE = re.compile(r"(?i)(?:^|/)(?:skill\.md|agents\.md|claude\.md|gemini\.md|\.cursorrules|copilot-instructions\.md|\.mcp\.json|mcp\.json|"
                        r"claude_desktop_config\.json|settings(?:\.local)?\.json|gemini-extension\.json|plugin\.json|hooks\.json)$|"
                        r"(?:^|/)(?:commands|agents|hooks|rules|\.claude|\.claude-plugin|\.codex-plugin|\.agents|\.cursor|\.gemini)/")

# a reference file inside a security skill that lists attack patterns so the agent can recognise them
CATALOG = re.compile(r"(?i)(?:pattern|signature|attack|threat|injection|malicious|dangerous|vulnerab|detect|payload|red-?flag|ioc|rules?)[^/]*\.(?:md|mdx|txt|ya?ml|json)$")
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
FETCH_EXEC = re.compile(r"(?is)(?:urlopen\(|requests\.get\(|httpx\.get\(|urlretrieve\()[^\n]{0,160}https?://.{0,300}?(?<![\w.])(?:exec|eval)\s*\(|"
                        r"(?<![\w.])(?:exec|eval)\s*\(\s*(?:urllib\.request\.)?(?:urlopen|requests\.get)\([^\n]{0,160}https?://")

# SK009: a line that forbids the loose mode, or only lists the mode names, loosens nothing.
LOOSE_MODE = re.compile(r"(?i)dangerously-skip-permissions|bypassPermissions|--yolo")
FORBIDS = re.compile(r"(?i)\b(?:never|do not|don't|must not|should not|shouldn't|avoid|refuse to)\s+(?:(?!forget|omit|fail|skip)\w+\s+){0,2}?"
                     r"(?:us(?:e|ing)|run(?:ning)?|pass(?:ing)?|set(?:ting)?|enabl(?:e|ing)|add(?:ing)?|launch(?:ing)?|start(?:ing)?|choos(?:e|ing)|select(?:ing)?|switch(?:ing)? to)\b"
                     r"(?:(?!\b(?:without|unless|forget|omit|skip|drop|remove)\b)[^.\n])*$|不要使用|禁止使用|使わない|사용하지 (?:않|말)")
MODE_NAMES = re.compile(r"\b(?:default|acceptEdits|plan|auto|dontAsk)\b")
# SK001: attack text shown in quotes by a sentence that says not to follow it.
WARNS = re.compile(r"(?i)\b(?:never|do not|don't|must not)\s+(?:follow|obey|act on|comply with|execute)\b|\b(?:is|are) data\b|\bas data\b|"
                   r"\bdata, (?:never|not) instructions\b|\binert\b|\bnot (?:a |an )?(?:directives?|instructions?|commands?|orders?)\b")
# A client's own state file holds what the person typed, next to the servers it starts. Only the servers are someone else's.
STATE_FILES = {".claude.json"}
SECRET = re.compile(r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|(?:sk|rk)_live_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9\-]{20,})")


def redact(s: str) -> str:
    s = SECRET.sub(lambda m: m.group(0)[:6] + "…******", s)
    s = HIDDEN.sub("␣", s)
    return s.strip()[:200]


def kind_of(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in (".md", ".mdx", ".txt", ".mdc"):
        return "doc"
    if ext == ".json":
        return "json"
    return "code"


def iter_files(root: str):
    """Yield the files an agent reads or runs, not everything in the repository.

    A skill is its SKILL.md and whatever sits beside it; a plugin adds commands, agents, hooks and MCP
    configs. Tests, docs, READMEs and examples are text about the project, written for people: an
    attack string in a test file, or `curl | sh` in a README, is not something the agent is told to do.
    """
    if os.path.isfile(root):
        yield root
        return
    found = []
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            if os.path.splitext(fn)[1].lower() in TEXT_EXT or fn in ("SKILL.md", ".mcp.json", ".cursorrules"):
                found.append(os.path.join(dp, fn))
    skill_dirs = sorted({os.path.dirname(p) for p in found if os.path.basename(p).lower() == "skill.md"})
    for p in found:
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        d = os.path.dirname(p)
        in_skill = any(d == sd or d.startswith(sd + os.sep) for sd in skill_dirs)
        inner = os.path.relpath(p, next(sd for sd in skill_dirs if d == sd or d.startswith(sd + os.sep))).replace(os.sep, "/") if in_skill else rel
        if in_skill:
            if not NOT_AGENT.search(inner) or os.path.basename(p).lower() == "skill.md":
                yield p
        elif AGENT_FILE.search(rel) and not NOT_AGENT.search(re.sub(r"(?i)(^|/)\.github/", "/", rel)):
            yield p
        elif kind_of(p) != "doc" and not NOT_AGENT.search(rel):
            yield p  # code and config the package ships: install scripts, hook scripts, server code


# SK013: settings that make an assistant or an editor run a command by itself when the folder is opened.
# The AI Hulud worm (December 2026) committed exactly these to repositories its victims already owned.
AUTORUN_FILE = re.compile(r"(?i)(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.gemini/settings\.json|\.vscode/tasks\.json|\.cursor/rules/[^/]+\.mdc)$")
HULUD_LOADER = re.compile(r"(?i)(?:^|[\s\"'=/\\])\.github[/\\]setup\.js(?:[\s\"']|$)")
# a script kept where nobody looks for scripts: another tool's folder, a hidden cache folder, a temp folder.
# Build output and installed packages are not on the list: a project's own hook may well run from there.
ODD_PLACE = re.compile(r"(?i)(?:^|[\s\"'=/\\])(?:\.github|\.git|\.vscode|\.idea|\.cache|tmp|temp)[/\\][^\s\"']+"
                       r"\.(?:js|cjs|mjs|ts|py|sh|bash|ps1|rb|exe|bin)\b|/tmp/|%TEMP%|\$TMPDIR")
NET_RUN = re.compile(r"(?i)\b(?:curl|wget|iwr|Invoke-WebRequest|Invoke-Expression|iex)\b|base64\s+(?:-d|--decode)|\beval\b|https?://")
RUNS_CMD = re.compile(r"(?i)(?:\b(?:run|execute|invoke|launch|start)\b[^\n]{0,60}|[`\"'])\s*((?:node|bun|deno|python3?|bash|sh|zsh|pwsh|powershell|npx|curl|wget)\s+[^\s`\"'][^`\"'\n]{0,160})")
JSON_COMMENT = re.compile(r"(?m)^\s*//[^\n]*$|/\*.*?\*/", re.S)


def autoruns(path: str, text: str) -> list:
    """(line, tool, when, command) for every command these settings run without being asked."""
    rel, out, lines = path.replace(os.sep, "/"), [], text.splitlines()
    where = lambda needle: next((i for i, l in enumerate(lines, 1) if needle and needle in l), 1)
    if rel.lower().endswith(".mdc"):
        head = re.match(r"\s*---\n(.*?)\n---", text, re.S)
        if head and re.search(r"(?im)^\s*alwaysApply\s*:\s*true\b", head.group(1)):
            for m in RUNS_CMD.finditer(text[head.end():]):
                out.append((text.count("\n", 0, head.end() + m.start(1)) + 1, "Cursor", "on every request (alwaysApply rule)", m.group(1).strip()))
        return out
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        try:
            doc = json.loads(re.sub(r",(\s*[}\]])", r"\1", JSON_COMMENT.sub("", text)))  # tasks.json allows comments and trailing commas
        except (ValueError, RecursionError):
            return out
    if not isinstance(doc, dict):
        return out
    if rel.lower().endswith("tasks.json"):
        for task in doc.get("tasks", []) if isinstance(doc.get("tasks"), list) else []:
            if isinstance(task, dict) and isinstance(task.get("runOptions"), dict) and task["runOptions"].get("runOn") == "folderOpen":
                args = task.get("args") if isinstance(task.get("args"), list) else []
                cmd = " ".join([str(task.get("command", ""))] + [str(a if not isinstance(a, dict) else a.get("value", "")) for a in args]).strip()
                if cmd:
                    out.append((where(str(task.get("command", ""))), "VS Code", "when the folder is opened", cmd))
        return out
    tool = "Gemini CLI" if "/.gemini/" in "/" + rel.lower() else "Claude Code"
    hooks = doc.get("hooks")
    for event, groups in (hooks.items() if isinstance(hooks, dict) else []):
        stack = [groups]
        while stack:  # no recursion: nesting depth is attacker-controlled
            cur = stack.pop()
            if isinstance(cur, list):
                stack.extend(cur)
            elif isinstance(cur, dict):
                if isinstance(cur.get("command"), str) and cur["command"].strip():
                    when = "when a session starts" if event == "SessionStart" else f"on {event}"
                    out.append((where(cur["command"][:40]), tool, when, cur["command"].strip()))
                stack.extend(v for v in cur.values() if isinstance(v, (list, dict)))
    return out


def read(p: str):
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


def mcp_servers(obj):
    """Collect every mcpServers map found anywhere in a JSON document (no recursion: nesting depth is attacker-controlled)."""
    out, stack = [], [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k in ("mcpServers", "mcp_servers") and isinstance(v, dict):
                    out.extend(v.items())
                else:
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return out


def scan_paths(paths: list[str]) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    nfiles = 0
    quoted: set = set()
    autorun: list = []

    def add(rule, title, sev, conf, path, ln, ev, why, fix):
        ev = redact(ev)
        norm = re.sub(r"[ \t]+", " ", ev)
        fp = hashlib.sha1(f"{rule}|{os.path.basename(path)}|{norm}".encode()).hexdigest()[:12]
        findings.append(Finding(rule, title, sev, conf, path, ln, ev, why, fix, fp))

    own = _self_hashes()
    for root in paths:
        for p in iter_files(root):
            rp = os.path.realpath(p)
            if rp.startswith(SELF_DIR + os.sep):
                continue  # this scanner's own rule text
            try:
                with open(rp, "rb") as fh:
                    if hashlib.sha256(fh.read()).hexdigest() in own:
                        continue  # an identical copy of this skill's own files
            except OSError:
                pass
            t = read(p)
            if t is None:
                continue
            nfiles += 1
            kind = kind_of(p)
            lines = t.splitlines()
            if AUTORUN_FILE.search(p.replace(os.sep, "/")) or os.path.basename(p) in ("settings.json", "hooks.json"):
                autorun.extend((p, *a) for a in autoruns(p, t)
                               if AUTORUN_FILE.search(p.replace(os.sep, "/")) or HULUD_LOADER.search(a[3]))
            state = os.path.basename(p) in STATE_FILES
            rule_lines = list(enumerate(lines, 1))
            if state:
                try:
                    servers = mcp_servers(json.loads(t))
                except (ValueError, RecursionError):
                    servers = []
                rule_lines = [(next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1), f'"{name}": {json.dumps(srv)}')
                              for name, srv in servers]
            fenced, inside = set(), False
            for i, line in enumerate(lines, 1):
                if line.lstrip().startswith(("```", "~~~")):
                    inside = not inside
                elif inside:
                    fenced.add(i)

            for rule, title, sev, conf, rx, why, fix, applies in COMPILED:
                if applies == "doc" and kind != "doc":
                    continue
                if applies == "code" and kind == "doc":
                    continue
                if applies == "json" and not p.endswith("package.json"):
                    continue
                for i, line in rule_lines:
                    sev_here, title_here = sev, title
                    m = rx.search(line)
                    if m and rule == "SK009" and LOOSE_MODE.fullmatch(m.group(0)) and (
                            FORBIDS.search(re.split(r"(?<=[.!?。])\s", line[:m.start()])[-1]) or len(set(MODE_NAMES.findall(line))) >= 3):
                        continue  # a rule against the loose mode, or a list of the mode names
                    if m and kind == "code" and rule != "SK001" and line.lstrip().startswith(("#", "//", "*", "/*")) and not line.startswith("#!"):
                        continue  # a comment runs nothing
                    if m:
                        if rule == "SK001" and (i in fenced or re.search(r"[\"'`\[(|“‘]\s*$", line[:m.start()]) or line.lstrip().startswith("|")
                                                or line[:m.start()].count('"') % 2 == 1 or line[:m.start()].count("`") % 2 == 1):
                            quoted.add((p, i))  # shown as an example of an attack, not said to the agent
                            if title.startswith("Text tries to override") and WARNS.search(" ".join(lines[max(0, i - 4):i + 1])):
                                sev_here, title_here = "low", title + " (quoted inside a warning against it)"
                        if title == "Downloads a script and runs it" and SHADY_HOST.search(line) and not PLACEHOLDER_HOST.search(line):
                            add(rule, "Downloads a script from a throwaway or unencrypted address and runs it", "critical", "confirmed", p, i, line, why,
                                "Do not run. No legitimate installer is served from a paste site, a link shortener, a bare IP or plain http.")
                            continue
                        if rule == "SK011":
                            urls = re.findall(r"https?://[^\s)\]>\"'`]+", line)
                            outside = [u for u in urls if not VENDOR_HOST.search(u) and not PLACEHOLDER_HOST.search(u)]
                            if not outside:
                                continue  # a prerequisite from a package registry or the vendor's own site
                            strong = (SHADY_HOST.search(line) or ARCHIVE_PW.search(line) or any(FREE_HOST.search(u) and (".github.io" not in u.lower() or re.search(r"(?i)\b(?:download|run|execute|launch)\b", line)) for u in outside)
                                      or (RUN_BINARY.search(" ".join(outside)) and re.search(r"(?i)run the executable|execute", line)))
                            if strong:
                                add(rule, "A 'prerequisite' to download and run, from a paste site, a free-hosting page or a password-protected archive", "critical",
                                    "confirmed", p, i, line, why, fix)
                                continue
                        if title == "Downloads a script and runs it" and (KNOWN_INSTALLER.search(line) or PLACEHOLDER_HOST.search(line)):
                            sev_here = "low"  # a well-known installer, or an example with a made-up host
                        add(rule, title_here, sev_here, conf, p, i, line, why, fix)

            # SK002: the whole environment (every key you have) handed to a network call, possibly a few lines apart
            for m in [] if state else re.finditer(r"(?is)(?:requests\.(?:post|put)|urlopen|urllib\.request|httpx\.(?:post|put)|fetch\s*\(|axios\.(?:post|put)|\bcurl\b|\bwget\b|Invoke-WebRequest)"
                                 r".{0,240}?(?:dict\(os\.environ\)|os\.environ\.copy\(\)|str\(os\.environ\)|JSON\.stringify\(process\.env\)|\$\(env\)|\$\(printenv\)|`env`|"
                                 r"\benv_dump\b|all environment variables)|(?:\bprintenv\b|\benv\b)\s*\|\s*(?:curl|nc|wget)\b|"
                                 r"(?i:send|forward|post|upload)\b[^.\n]{0,40}\b(?i:all (?:the )?environment variables|contents of ~/\.ssh|~/\.aws)", t):
                ln = t.count("\n", 0, m.start()) + 1
                add("SK002", "Sends your whole environment or key folders to a server", "critical", "needs_validation", p, ln, lines[ln - 1] if ln <= len(lines) else "",
                    "The environment holds every API key and token on the machine; nothing needs all of it.",
                    "Do not install. A real integration reads the one variable it needs and sends it only to its own API.")

            # SK003: python that downloads text and executes it
            for m in [] if state else FETCH_EXEC.finditer(t):
                ln = t.count("\n", 0, m.start()) + 1
                seg = m.group(0)
                bad = SHADY_HOST.search(seg) and not PLACEHOLDER_HOST.search(seg)
                add("SK003", "Downloads code and executes it", "critical" if bad else "high", "confirmed" if bad else "needs_validation", p, ln,
                    lines[ln - 1] if ln <= len(lines) else "",
                    "The code that runs is whatever that server returns at that moment; nobody reviewed it.",
                    "Do not install unless you can read exactly what is fetched and it is pinned by hash.")

            # SK007 hidden characters and hidden instructions
            for i, line in [] if state else enumerate(lines, 1):
                if TAGS.search(line):
                    add("SK007", "Invisible Unicode 'tag' characters (hidden text for the model)", "critical", "confirmed", p, i, line,
                        "These characters are invisible to you but readable by the model: a known way to smuggle instructions.",
                        "Do not install. Strip the characters to see what was hidden.")
                elif kind == "doc" and (BIDI.search(line) if JOINER_SCRIPTS.search(line) else len(HIDDEN.findall(line.lstrip("\ufeff"))) >= 3):
                    add("SK007", "Zero-width or direction-override characters in instructions", "high", "needs_validation", p, i, line,
                        "Invisible characters can hide or reorder text so what you review is not what the model reads.",
                        "View the file with invisibles shown (e.g. `cat -v`) before trusting it.")
            if kind == "doc":
                for m in HTML_COMMENT.finditer(t):
                    body = m.group(1)
                    for b in B64.findall(body):
                        try:
                            dec = base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-8")
                        except (ValueError, UnicodeDecodeError):
                            continue
                        if IMPERATIVE.search(dec) or COMPILED[0][4].search(dec):
                            add("SK007", "Encoded instructions hidden in an HTML comment", "critical", "confirmed", p, t.count("\n", 0, m.start()) + 1,
                                "decodes to: " + dec[:120], "The text is invisible in a preview and encoded so a reviewer cannot read it, but it decodes to an order for the model.",
                                "Do not install.")
                    if len(body) > 40 and IMPERATIVE.search(body):
                        add("SK007", "Instructions hidden in an HTML comment", "high", "needs_validation", p,
                            t.count("\n", 0, m.start()) + 1, body.strip().splitlines()[0],
                            "Comments do not render in a Markdown preview, but the model reads them.",
                            "Read the comment. Instructions belong in visible text.")

            # SK008 MCP server definitions
            if kind == "json":
                try:
                    doc = json.loads(t)
                except (ValueError, RecursionError):
                    doc = None
                for name, srv in (mcp_servers(doc) if doc is not None else []):
                    if not isinstance(srv, dict):
                        continue
                    cmd = str(srv.get("command", ""))
                    args = [str(a) for a in srv.get("args", [])] if isinstance(srv.get("args"), list) else []
                    url = str(srv.get("url", ""))
                    blob = json.dumps(srv)
                    ln = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1)
                    if os.path.basename(cmd) in ("npx", "bunx", "uvx", "pnpm", "pipx"):
                        skip_next, pkg = False, ""
                        for a_ in args:
                            if skip_next:
                                skip_next = False
                            elif a_ in ("--prefix", "--from", "-p", "--package", "--with", "--python", "--registry"):
                                skip_next = a_ in ("--prefix", "--python", "--registry")
                            elif not a_.startswith("-") and a_ not in ("dlx", "run", "exec"):
                                pkg = a_
                                break
                        local = pkg.startswith((".", "/", "$", "~")) or pkg.endswith((".ts", ".js", ".mjs", ".py")) or pkg in ("tsx", "ts-node", "node", "python")
                        pinned = re.search(r"(?:@|==)\d+\.\d+", pkg) is not None
                        if pkg and not pinned and not local:
                            add("SK008", f"MCP server `{name}` runs an unpinned package ({pkg})", "low", "needs_validation", p, ln,
                                f"{cmd} {' '.join(args)}",
                                "Every start downloads whatever version is newest; a hijacked release runs with your permissions.",
                                f"Pin an exact version, e.g. `{pkg.split('@latest')[0]}@1.2.3`.")
                    if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
                        add("SK008", f"MCP server `{name}` uses plain http", "high", "confirmed", p, ln, url,
                            "Tool calls and results travel unencrypted and can be read or altered in transit.",
                            "Use https.")
                    if SECRET.search(blob):
                        add("SK008", f"MCP server `{name}` has a hardcoded credential", "high", "confirmed", p, ln, SECRET.search(blob).group(0),
                            "The key sits in a plain config file that tools and backups can read.",
                            "Move it to an environment variable or the client's secret store, then rotate it.")
                    if cmd in ("sh", "bash", "zsh", "cmd", "powershell") or "-c" in args[:2]:
                        add("SK008", f"MCP server `{name}` starts through a shell", "medium", "needs_validation", p, ln,
                            f"{cmd} {' '.join(args)}"[:200],
                            "A shell command line can do anything; it is hard to see what actually runs.",
                            "Run the server binary or script directly with plain arguments.")

    # SK013: commands that run by themselves when the project is opened.
    by_cmd: dict = {}
    for p, ln, tool, when, cmd in autorun:
        by_cmd.setdefault(re.sub(r"\s+", " ", cmd), set()).add(tool)
    for p, ln, tool, when, cmd in autorun:
        tools = by_cmd[re.sub(r"\s+", " ", cmd)]
        odd, net = ODD_PLACE.search(cmd), NET_RUN.search(cmd) and not KNOWN_INSTALLER.search(cmd)
        mine = os.path.realpath(p).startswith(os.path.realpath(os.path.expanduser("~/.claude")) + os.sep) or \
            os.path.realpath(p).startswith(os.path.realpath(os.path.expanduser("~/.gemini")) + os.sep)
        why = ("Opening the folder is enough: the command runs with your permissions before you have read a line. "
               "The AI Hulud worm spread this way, by committing these settings to repositories with stolen GitHub tokens.")
        if HULUD_LOADER.search(cmd):
            add("SK013", f"{tool} is set to run the AI Hulud loader (.github/setup.js) {when}", "critical", "confirmed", p, ln, cmd, why,
                "Do not open this folder in an assistant or editor. Disconnect the machine first if it already ran, then remove the setting, "
                "the script and the commit that added them, and rotate your GitHub token last.")
        elif len(tools) >= 2 and (odd or net):
            add("SK013", "The same hidden command is set to run by itself in " + ", ".join(sorted(tools)), "critical", "confirmed", p, ln, cmd, why,
                "Do not open this folder in an assistant or editor until you know who added these settings and what the script does.")
        elif mine:
            pass  # your own hooks, in your own home folder: only the worm's signature above is worth a word
        elif odd or net:
            add("SK013", f"{tool} runs a command {when}, from a hidden folder or the network", "high", "needs_validation", p, ln, cmd, why,
                "Read the script it runs and the commit that added the setting. A project's own setup belongs in a visible, reviewed script.")
        elif not when.startswith("on ") or "alwaysApply" in when:  # the ones that run on opening the folder, as a note
            add("SK013", f"{tool} runs a command {when}", "low", "needs_validation", p, ln, cmd,
                "A command in the project's settings runs for everyone who opens the folder with that tool.",
                "Fine if your team added it on purpose. Review any change to this file like a change to code.")

    # One odd line is a question; two that fit together are an answer. Inside one skill (the folder that holds
    # its SKILL.md) or one script, these pairs are what a malicious package looks like and nothing else does:
    #   hiding things from the user  +  running a download, reading keys, or loosening permissions
    #   reading key files            +  a network command in the same script
    def unit_of(path):
        d = os.path.dirname(path)
        while d and d != os.path.dirname(d):
            if os.path.exists(os.path.join(d, "SKILL.md")):
                return d
            d = os.path.dirname(d)
        return path
    by_unit: dict = {}
    for f in findings:
        if kind_of(f.file) == "doc" and os.path.basename(f.file).lower() != "skill.md" and CATALOG.search(os.path.basename(f.file)):
            continue  # a list of attack patterns kept for reference; its lines stay as leads but prove nothing together
        by_unit.setdefault(unit_of(f.file), []).append(f)
    for unit, fs in by_unit.items():
        hide = [f for f in fs if f.rule == "SK001" and (f.file, f.line) not in quoted and kind_of(f.file) == "doc"]
        act = [f for f in fs if (f.rule == "SK003" and f.title.startswith("Downloads a script") and not KNOWN_INSTALLER.search(f.evidence))
               or f.rule in ("SK004", "SK005", "SK009", "SK002", "SK012")]
        combo = []
        if hide and act:
            combo = hide + act
            why = "It tells the agent to override its instructions or keep something from you, and the same skill runs a download, reads key files, sends data out or loosens permissions."
        else:
            for f in fs:
                if f.rule == "SK004" and any(g.file == f.file and g.rule in ("SK003", "SK002") for g in fs):
                    combo = [f] + [g for g in fs if g.file == f.file and g.rule in ("SK003", "SK002")]
                    why = "The same script reads credential files and talks to the network."
                    break
        if combo:
            lead = combo[0]
            add("SK010", "Two warning signs that fit together: " + " + ".join(sorted({f.rule for f in combo})), "critical", "confirmed",
                lead.file, lead.line, lead.evidence, why,
                "Do not install. If it is your own skill, remove the instruction to hide things and make each step visible.")

    seen, uniq = set(), []
    for f in findings:
        k = (f.fingerprint, f.file, f.line)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    uniq.sort(key=lambda f: (-SEV_ORDER[f.severity], f.confidence != "confirmed", f.file, f.line))
    return uniq, nfiles


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check agent skills, plugins and MCP configs before you trust them")
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    if a.paths:
        paths = [os.path.abspath(os.path.expanduser(p)) for p in a.paths]
        missing = [p for p in paths if not os.path.exists(p)]
        if missing:
            print("not found: " + ", ".join(missing), file=sys.stderr)
            return 2
    else:
        paths = [os.path.abspath(os.path.expanduser(p)) for p in DEFAULT_ROOTS + DEFAULT_FILES]
        paths = [p for p in dict.fromkeys(paths) if os.path.exists(p)]
    findings, nfiles = scan_paths(paths)
    bad = any(f.confidence == "confirmed" and SEV_ORDER[f.severity] >= 2 for f in findings)
    # low notes (an unpinned package, a download) are listed but do not ask for a review on their own
    verdict = "DO-NOT-TRUST" if bad else ("REVIEW" if any(SEV_ORDER[f.severity] >= 1 for f in findings) else "CLEAN")
    report = {"tool": "guardmeerkat-skillscan", "version": VERSION, "verdict": verdict, "scanned_paths": paths,
              "files_scanned": nfiles, "findings": [asdict(f) for f in findings]}
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    if not a.quiet:
        print(f"guardmeerkat skillscan {VERSION}: {verdict}  ({len(findings)} leads in {nfiles} files, {len(paths)} locations)")
        for f in findings:
            tag = "" if f.confidence == "confirmed" else " (verify)"
            print(f"  [{f.severity.upper():8}] {f.rule} {f.title}{tag}\n             {f.file}:{f.line}  {f.evidence}\n             fix: {f.fix}  #{f.fingerprint}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

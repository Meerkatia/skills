#!/usr/bin/env python3
"""guardmeerkat deps: known vulnerabilities and known malware in what your app installs.

Reads the lockfiles of a project (npm, pnpm, yarn, bun, pip, Poetry, uv, PDM, Pipenv, Go, Cargo,
Bundler, Composer, pub) and asks the OSV database (osv.dev) about each exact version.

    python3 deps.py [PATH]            # report
    python3 deps.py PATH --json FILE  # the same as JSON
    python3 deps.py PATH --list       # only show what would be asked, send nothing

What leaves your computer: package names and versions, to api.osv.dev. No code, no file names,
no project name. `--list` sends nothing.

Verdict: a package the database lists as malware is NO-GO. A critical or high advisory in a
package your app asks for by name, outside its dev tools, is CHECK. Everything else is a note:
most advisories in a dependency of a dependency cannot be reached from your code.

It does not read container images or operating system packages, and it does not tell you
whether your code reaches the vulnerable function. Standard library only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys
import urllib.error
import urllib.request

VERSION = "1.1.0"
API = os.environ.get("GUARDMEERKAT_OSV_URL", "https://api.osv.dev").rstrip("/")
SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", ".nuxt", ".svelte-kit", ".output", "vendor", "venv", ".venv", "env",
             "__pycache__", ".turbo", ".vercel", "coverage", ".expo", "Pods", "target", ".cache", "out", "examples", "fixtures", "testdata"}
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MAX_DETAILS = 600
BATCH = 500


class Pkg:
    __slots__ = ("eco", "name", "version", "file", "direct", "dev")

    def __init__(self, eco, name, version, file, direct=None, dev=False):
        self.eco, self.name, self.version, self.file, self.direct, self.dev = eco, name, version, file, direct, dev

    def key(self):
        return (self.eco, self.name, self.version)


# ---------------------------------------------------------------- lockfiles

def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _manifest_names(folder: str) -> tuple[set[str], set[str]]:
    """(names the app asks for, names it asks for as dev tools) from package.json next to a lockfile."""
    try:
        with open(os.path.join(folder, "package.json"), encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return set(), set()
    if not isinstance(d, dict):
        return set(), set()
    run = set(d.get("dependencies") or {}) | set(d.get("optionalDependencies") or {})
    return run, set(d.get("devDependencies") or {}) - run


def npm_lock(text, rel, folder):
    d = _json(text)
    if not isinstance(d, dict):
        return []
    run, dev = _manifest_names(folder)
    out = []
    if isinstance(d.get("packages"), dict):
        for path, p in d["packages"].items():       # "" is the app, "apps/web" a workspace: what they ask for is asked for by name
            if "node_modules/" not in path and isinstance(p, dict):
                run |= set(p.get("dependencies") or {}) | set(p.get("optionalDependencies") or {})
                dev |= set(p.get("devDependencies") or {})
        dev -= run
        for path, p in d["packages"].items():
            if not path or not isinstance(p, dict) or p.get("link") or not p.get("version"):
                continue
            name = p.get("name") or path.rsplit("node_modules/", 1)[-1]
            top = path.count("node_modules/") == 1
            out.append(Pkg("npm", name, str(p["version"]), rel, top and (name in run or name in dev), bool(p.get("dev")) or (top and name in dev)))
        return out

    def walk(deps, top):
        for name, p in (deps or {}).items():
            if isinstance(p, dict) and p.get("version") and not str(p["version"]).startswith(("file:", "git", "http", "link:")):
                out.append(Pkg("npm", name, str(p["version"]), rel, top and (name in run or name in dev), bool(p.get("dev"))))
                walk(p.get("dependencies"), False)
    walk(d.get("dependencies"), True)
    return out


def pnpm_lock(text, rel, folder):
    run, dev = _manifest_names(folder)
    out, seen = [], set()
    for m in re.finditer(r"(?m)^  ['\"]?/?((?:@[^/@\s'\"]+/)?[^/@\s'\"]+)[@/](\d[^\s:'\"()_]*)[^\n]*:\s*$", text):
        k = (m.group(1), m.group(2))
        if k not in seen:
            seen.add(k)
            out.append(Pkg("npm", k[0], k[1], rel, k[0] in run or k[0] in dev, k[0] in dev))
    return out


def yarn_lock(text, rel, folder):
    run, dev = _manifest_names(folder)
    out, seen = [], set()
    for m in re.finditer(r"(?m)^\"?((?:@[^/@\s\"]+/)?[^@\s\"]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?[ \t]+\"?([^\s\"]+)\"?", text):
        k = (m.group(1), m.group(2))
        if k not in seen and k[0] != "__metadata" and re.match(r"\d", k[1]):
            seen.add(k)
            out.append(Pkg("npm", k[0], k[1], rel, k[0] in run or k[0] in dev, k[0] in dev))
    return out


def bun_lock(text, rel, folder):
    run, dev = _manifest_names(folder)
    out, seen = [], set()
    for m in re.finditer(r"\[\s*\"((?:@[^/@\"]+/)?[^@\"]+)@(\d[^\"]*)\"", text):
        k = (m.group(1), m.group(2))
        if k not in seen:
            seen.add(k)
            out.append(Pkg("npm", k[0], k[1], rel, k[0] in run or k[0] in dev, k[0] in dev))
    return out


def py_name(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def requirements(text, rel, folder):
    out = []
    dev = bool(re.search(r"dev|test|lint|docs", os.path.basename(rel), re.I))
    for line in text.replace("\\\n", " ").splitlines():
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.!+*_-]+)", line)
        if m and "*" not in m.group(2):
            out.append(Pkg("PyPI", py_name(m.group(1)), m.group(2), rel, True, dev))
    return out


def _asked_by_name(folder: str, manifest: str) -> set[str] | None:
    """Names a pyproject.toml, Cargo.toml or composer.json mentions as a dependency (loosely: any key or leading word of a string)."""
    try:
        with open(os.path.join(folder, manifest), encoding="utf-8", errors="replace") as fh:
            t = fh.read()
    except OSError:
        return None
    return {py_name(x) for x in re.findall(r"(?m)^\s*[\"']?([A-Za-z0-9][A-Za-z0-9._/-]*)[\"']?\s*[=:]|[\"']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~^;@ ][^\"']*)?[\"']", t) for x in x if x}


def toml_packages(eco):
    def parse(text, rel, folder):
        out = []
        named = _asked_by_name(folder, "Cargo.toml" if eco == "crates.io" else "pyproject.toml")
        for block in re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]:
            block = re.split(r"(?m)^\[(?!\[?package\.)", block)[0]
            n = re.search(r"(?m)^name\s*=\s*\"([^\"]+)\"", block)
            v = re.search(r"(?m)^version\s*=\s*\"([^\"]+)\"", block)
            if not n or not v or re.search(r"(?m)^source\s*=\s*\{\s*(?:editable|virtual|directory|path)\b", block):
                continue
            if eco == "crates.io" and re.search(r"(?m)^source\s*=", block) is None:
                continue                      # the workspace's own crates
            dev = bool(re.search(r"(?m)^category\s*=\s*\"dev\"", block))
            out.append(Pkg(eco, py_name(n.group(1)) if eco == "PyPI" else n.group(1), v.group(1), rel, None if named is None else py_name(n.group(1)) in named, dev))
        return out
    return parse


def pipfile_lock(text, rel, folder):
    d = _json(text)
    out = []
    for part, dev in (("default", False), ("develop", True)):
        for name, p in ((d or {}).get(part) or {}).items():
            v = str((p or {}).get("version", "")).lstrip("=") if isinstance(p, dict) else ""
            if v:
                out.append(Pkg("PyPI", py_name(name), v, rel, True, dev))
    return out


def go_mod(text, rel, folder):
    out = []
    for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.~-]+\.[\w.~-]+(?:/[\w.~/@-]+)?)\s+v(\d[\w.+-]*)[ \t]*(//\s*indirect)?", text):
        out.append(Pkg("Go", m.group(1), m.group(2), rel, not m.group(3)))
    return out


def gemfile_lock(text, rel, folder):
    direct = set()
    dm = re.search(r"(?ms)^DEPENDENCIES\n(.*?)(?:^\S|\Z)", text)
    if dm:
        direct = {x.strip().split(" ")[0].rstrip("!") for x in dm.group(1).splitlines() if x.strip()}
    out = []
    for sec in re.finditer(r"(?ms)^GEM\n(.*?)(?:^\S|\Z)", text):
        for m in re.finditer(r"(?m)^    ([A-Za-z0-9._-]+) \(([^)\s]+)\)\s*$", sec.group(1)):
            out.append(Pkg("RubyGems", m.group(1), m.group(2).split("-")[0] if re.search(r"-(?:x86|arm|aarch|java|universal|x64|musl)", m.group(2)) else m.group(2), rel, m.group(1) in direct))
    return out


def composer_lock(text, rel, folder):
    d = _json(text)
    out = []
    named = _asked_by_name(folder, "composer.json")
    for part, dev in (("packages", False), ("packages-dev", True)):
        for p in (d or {}).get(part) or []:
            if isinstance(p, dict) and p.get("name") and p.get("version") and not str(p["version"]).startswith("dev-"):
                out.append(Pkg("Packagist", p["name"], str(p["version"]).lstrip("v"), rel, None if named is None else py_name(p["name"]) in named, dev))
    return out


def pubspec_lock(text, rel, folder):
    out = []
    for m in re.finditer(r"(?m)^  ([a-z0-9_]+):\n((?:    [^\n]*\n?)+)", text):
        v = re.search(r"version:\s*\"?([^\s\"]+)", m.group(2))
        if v and re.search(r"source:\s*hosted", m.group(2)):
            out.append(Pkg("Pub", m.group(1), v.group(1), rel, "direct" in m.group(2), "direct dev" in m.group(2)))
    return out


LOCKFILES = [
    (re.compile(r"^(?:package-lock|npm-shrinkwrap)\.json$"), npm_lock),
    (re.compile(r"^pnpm-lock\.ya?ml$"), pnpm_lock),
    (re.compile(r"^yarn\.lock$"), yarn_lock),
    (re.compile(r"^bun\.lock$"), bun_lock),
    (re.compile(r"^requirements[\w.-]*\.txt$|^constraints[\w.-]*\.txt$"), requirements),
    (re.compile(r"^(?:poetry|uv|pdm)\.lock$"), toml_packages("PyPI")),
    (re.compile(r"^Pipfile\.lock$"), pipfile_lock),
    (re.compile(r"^go\.mod$"), go_mod),
    (re.compile(r"^Cargo\.lock$"), toml_packages("crates.io")),
    (re.compile(r"^Gemfile\.lock$"), gemfile_lock),
    (re.compile(r"^composer\.lock$"), composer_lock),
    (re.compile(r"^pubspec\.lock$"), pubspec_lock),
]
# a project file whose versions float until one of these lockfiles pins them
NEEDS_LOCK = {"package.json": ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")}


def collect(root: str) -> tuple[list[Pkg], list[str], list[str]]:
    """(packages, lockfiles read, folders whose package.json has no lockfile)."""
    pkgs, read, floating = [], [], []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        rel_dir = os.path.relpath(dp, root).replace(os.sep, "/")
        for fn in sorted(fns):
            parser = next((p for rx, p in LOCKFILES if rx.match(fn)), None)
            if not parser:
                continue
            path = os.path.join(dp, fn)
            try:
                if os.path.getsize(path) > 30_000_000:
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            rel = fn if rel_dir == "." else rel_dir + "/" + fn
            found = parser(text, rel, dp)
            if found:
                read.append(rel)
                pkgs += found
        for manifest, locks in NEEDS_LOCK.items():
            if manifest in fns and not any(l in fns for l in locks):
                up, locked = dp, False
                while not locked and os.path.abspath(up) != os.path.abspath(root):
                    up = os.path.dirname(up)
                    locked = any(os.path.exists(os.path.join(up, l)) for l in locks)    # a workspace locks at its root
                try:
                    with open(os.path.join(dp, manifest), encoding="utf-8") as fh:
                        d = json.load(fh)
                except (OSError, ValueError):
                    d = {}
                if not locked and isinstance(d, dict) and (d.get("dependencies") or d.get("devDependencies")):
                    floating.append(rel_dir if rel_dir != "." else ".")
    uniq: dict = {}
    for p in pkgs:
        q = uniq.get(p.key())
        if q is None:
            uniq[p.key()] = p
        else:                                   # asked for by name anywhere wins; a dev tool only if it is one everywhere
            q.direct = bool(q.direct) or bool(p.direct) if (q.direct is not None or p.direct is not None) else None
            q.dev = q.dev and p.dev
    return list(uniq.values()), read, floating


# ---------------------------------------------------------------- the database

def _post(path: str, body: dict, timeout: int = 30):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "User-Agent": "guardmeerkat-deps"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _get(path: str, timeout: int = 30):
    req = urllib.request.Request(API + path, headers={"User-Agent": "guardmeerkat-deps"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def ask(pkgs: list[Pkg]) -> dict:
    """(ecosystem, name, version) -> advisory ids."""
    hits: dict = {}
    for i in range(0, len(pkgs), BATCH):
        part = pkgs[i:i + BATCH]
        todo = [(p, None) for p in part]
        for _ in range(20):                     # follow next_page_token for the few packages with long lists
            if not todo:
                break
            body = {"queries": [dict({"package": {"name": p.name, "ecosystem": p.eco}, "version": p.version}, **({"page_token": t} if t else {})) for p, t in todo]}
            res = _post("/v1/querybatch", body).get("results") or []
            nxt = []
            for (p, _t), r in zip(todo, res):
                r = r or {}
                for v in r.get("vulns") or []:
                    if v.get("id"):
                        hits.setdefault(p.key(), [])
                        if v["id"] not in hits[p.key()]:
                            hits[p.key()].append(v["id"])
                if r.get("next_page_token"):
                    nxt.append((p, r["next_page_token"]))
            todo = nxt
    return hits


def details(ids: list[str]) -> dict:
    out = {}

    def one(i):
        try:
            return i, _get("/v1/vulns/" + urllib.request.quote(i, safe=""))
        except (urllib.error.URLError, OSError, ValueError):
            return i, None
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for i, d in ex.map(one, ids):
            if d:
                out[i] = d
    return out


# ---------------------------------------------------------------- reading an advisory

def cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS 3.x vector."""
    m = dict(x.split(":", 1) for x in vector.split("/")[1:] if ":" in x)
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        c, i, a = ({"H": 0.56, "L": 0.22, "N": 0.0}[m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    base = min((1.08 if changed else 1.0) * (impact + 8.22 * av * ac * pr * ui), 10)
    return int(base * 10 + 0.999999) / 10       # round up to one decimal


def severity(v: dict) -> str:
    if str(v.get("id", "")).startswith("MAL-"):
        return "critical"
    words = [str((v.get("database_specific") or {}).get("severity", ""))] + [str((a.get("database_specific") or {}).get("severity", "")) for a in v.get("affected") or []]
    for w in words:
        w = w.lower()
        if w in ("critical", "high", "low"):
            return w
        if w in ("moderate", "medium"):
            return "medium"
    best = None
    for s in v.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            sc = cvss3_score(str(s.get("score", "")))
            if sc is not None:
                best = max(best or 0.0, sc)
    if best is None:
        return "medium"                        # the database gives no level
    return "critical" if best >= 9 else "high" if best >= 7 else "medium" if best >= 4 else "low"


def vkey(v: str):
    """A version as something that sorts: numbers by value, a pre-release below its release."""
    core, _, pre = v.lstrip("vV=").partition("-")
    nums = tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.+]", core)[:6])
    return (nums + (0,) * (6 - len(nums)), 0 if pre else 1, pre)


def fixed_in(v: dict, p: Pkg) -> str | None:
    """The lowest fixed version above the installed one, if the advisory names one."""
    best = None
    for a in v.get("affected") or []:
        pk = a.get("package") or {}
        if pk.get("ecosystem", "").split(":")[0] != p.eco or (py_name(pk.get("name", "")) if p.eco == "PyPI" else pk.get("name")) != p.name:
            continue
        for r in a.get("ranges") or []:
            if r.get("type") == "GIT":
                continue
            for e in r.get("events") or []:
                f = e.get("fixed")
                try:
                    if f and vkey(f) > vkey(p.version) and (best is None or vkey(f) < vkey(best)):
                        best = f
                except (TypeError, ValueError):
                    continue
    return best


def judge(pkgs: list[Pkg], hits: dict, info: dict) -> list[dict]:
    rows = []
    for p in pkgs:
        ids = hits.get(p.key())
        if not ids:
            continue
        seen_alias: set = set()
        advisories = []
        for i in ids:
            v = info.get(i) or {"id": i}
            names = {i} | set(v.get("aliases") or [])
            if names & seen_alias:
                continue                        # the same advisory under two names
            seen_alias |= names
            advisories.append({"id": i, "aliases": [a for a in v.get("aliases") or [] if a.startswith("CVE-")][:2], "severity": severity(v) if i in info or i.startswith("MAL-") else "medium",
                               "summary": " ".join(str(v.get("summary") or "").split())[:140], "fixed": fixed_in(v, p), "malware": i.startswith("MAL-")})
        advisories.sort(key=lambda a: (-a["malware"], -SEV_ORDER[a["severity"]], a["id"]))
        fixes = [a["fixed"] for a in advisories if a["fixed"]]
        rows.append({"ecosystem": p.eco, "name": p.name, "version": p.version, "file": p.file, "direct": p.direct, "dev": p.dev,
                     "malware": any(a["malware"] for a in advisories), "severity": max((a["severity"] for a in advisories), key=SEV_ORDER.get),
                     "fix": max(fixes, key=vkey) if fixes and len(fixes) == sum(1 for a in advisories if not a["malware"]) else None,
                     "advisories": advisories})
    rows.sort(key=lambda r: (-r["malware"], not (r["direct"] and not r["dev"]), -SEV_ORDER[r["severity"]], r["name"]))
    return rows


def verdict_of(rows: list[dict]) -> str:
    if any(r["malware"] for r in rows):
        return "NO-GO"
    if any(r["direct"] and not r["dev"] and SEV_ORDER[r["severity"]] >= 2 for r in rows):
        return "CHECK"
    return "GO"


# ---------------------------------------------------------------- report

def render(rows, verdict, n_pkgs, read, floating, show_all=False) -> str:
    out = [f"Guardmeerkat deps {VERSION}   {n_pkgs} packages in {len(read)} lockfile(s): {', '.join(read[:6])}{' ...' if len(read) > 6 else ''}", ""]
    out.append({"NO-GO": "NO-GO: a package the OSV database lists as malware is installed. Remove it and change every key this machine or build has seen.",
                "CHECK": "CHECK: a package your app asks for by name has a critical or high advisory. Update it, or read the advisory and decide.",
                "GO": "GO: nothing that holds up a launch."}[verdict])
    mine = [r for r in rows if r["malware"] or (r["direct"] and not r["dev"])]
    rest = [r for r in rows if r not in mine]

    def line(r):
        a = r["advisories"][0]
        more = f" (+{len(r['advisories']) - 1} more)" if len(r["advisories"]) > 1 else ""
        fix = f"  update to {r['fix']}" if r["fix"] else ("  no fixed version listed" if not r["malware"] else "")
        tag = "MALWARE " if r["malware"] else r["severity"].upper().ljust(8)
        return [f"  {tag} {r['name']} {r['version']}{fix}", f"           {a['id']}{' ' + a['aliases'][0] if a['aliases'] else ''}  {a['summary']}{more}", f"           {r['file']}"]
    if mine:
        out += ["", "Malware, and packages your app asks for by name:" if any(r["malware"] for r in mine) else "In packages your app asks for by name:"]
        for r in mine:
            out += line(r)
    if rest:
        by = {s: sum(1 for r in rest if r["severity"] == s) for s in SEV_ORDER}
        out += ["", f"In dev tools and in dependencies of dependencies: {len(rest)} package(s) "
                f"({by['critical']} critical, {by['high']} high, {by['medium']} medium, {by['low']} low). Most cannot be reached from your code; updating clears them."]
        shown = rest if show_all else [r for r in rest if SEV_ORDER[r["severity"]] >= 3][:5]
        for r in shown:
            out += line(r)
        if not show_all and len(shown) < len(rest):
            out.append("  (--all lists every one)")
    if not rows:
        out += ["", "No known advisory for any installed version."]
    for f in floating:
        out += ["", f"Note: {f}/package.json has no lockfile, so every install may bring different versions. Commit a lockfile; nothing in that folder was checked."]
    out += ["", "Checked against osv.dev: package names and versions were sent, nothing else. Container images and system packages are not read."]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Known vulnerabilities and known malware in a project's dependencies (asks osv.dev)")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", dest="json_out", help="write the report as JSON")
    ap.add_argument("--list", action="store_true", help="show the packages that would be asked about and send nothing")
    ap.add_argument("--all", action="store_true", help="list every affected package, also dev tools and dependencies of dependencies")
    ap.add_argument("--fail-on", choices=["malware", "check"], default="malware", help="what makes the exit code 1 (default: malware only)")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.path)
    if not os.path.isdir(root):
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    pkgs, read, floating = collect(root)
    if a.list:
        for p in sorted(pkgs, key=lambda p: (p.eco, p.name, p.version)):
            print(f"{p.eco}\t{p.name}\t{p.version}")
        print(f"{len(pkgs)} packages in {len(read)} lockfile(s). Nothing was sent.", file=sys.stderr)
        return 0
    if not pkgs:
        print("Guardmeerkat deps: no lockfile found here (package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, requirements.txt, poetry.lock, uv.lock, "
              "Pipfile.lock, go.mod, Cargo.lock, Gemfile.lock, composer.lock, pubspec.lock). Nothing was checked.")
        for f in floating:
            print(f"Note: {f}/package.json has no lockfile, so every install may bring different versions.")
        return 0
    try:
        hits = ask(pkgs)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"Guardmeerkat deps: could not reach {API} ({e}). Nothing was checked; this is not a GO.", file=sys.stderr)
        return 2
    ids = sorted({i for v in hits.values() for i in v}, key=lambda i: (not i.startswith("MAL-"), i))
    info = details(ids[:MAX_DETAILS])
    rows = judge(pkgs, hits, info)
    verdict = verdict_of(rows)
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump({"tool": "guardmeerkat deps", "version": VERSION, "verdict": verdict, "packages": len(pkgs), "lockfiles": read,
                       "no_lockfile": floating, "affected": rows}, fh, indent=2)
    print(render(rows, verdict, len(pkgs), read, floating, a.all))
    if len(ids) > MAX_DETAILS:
        print(f"Note: {len(ids)} advisories matched; details were fetched for the first {MAX_DETAILS}, the rest are listed as medium.")
    return 1 if verdict == "NO-GO" or (a.fail_on == "check" and verdict == "CHECK") else 0


if __name__ == "__main__":
    sys.exit(main())

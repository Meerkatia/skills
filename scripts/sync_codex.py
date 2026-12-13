"""Build the Codex catalog from the four local Git repos at the Claude pins."""
import argparse
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "arche": ("Developer Tools", "Map source files, dependencies and SQL lineage in a local HTML report."),
    "fons": ("Data", "Query registered files and databases read-only with the fons CLI."),
    "de-arsenal": ("Data", "Build and verify repeatable local pipelines with the arsenal CLI."),
    "guardmeerkat": ("Security", "Review app code, configuration and installed skills for security risks."),
}


def encode(data):
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode()


def build(repos):
    entries = []
    files = {}
    catalog = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
    assert sorted(p["name"] for p in catalog["plugins"]) == sorted(TOOLS)
    for item in catalog["plugins"]:
        name = item["name"]
        category, description = TOOLS[name]
        sha = item["source"]["sha"]
        if not re.fullmatch("[a-f0-9]{40}", sha):
            raise ValueError(name)
        repo = repos / name
        plugin = Path("plugins") / name
        skill = Path("skills") / name
        source = Path("plugins/fons") / skill if name == "fons" else skill

        def git(*args):
            return subprocess.check_output(["git", "-C", repo, *args])

        manifest = ".codex-plugin/plugin.json" if name == "guardmeerkat" else f"plugins/{name}/.claude-plugin/plugin.json"
        version = json.loads(git("show", f"{sha}:{manifest}"))["version"]
        files[plugin / ".codex-plugin/plugin.json"] = encode(dict(
            name=name, version=version, description=description, skills="./skills/",
            homepage=f"https://meerkatia.github.io/projects/{name}/",
            repository=f"https://github.com/Meerkatia/{name}"))
        files[plugin / "SOURCE.json"] = encode(dict(url=item["source"]["url"], sha=sha, path=str(source)))
        for line in git("ls-tree", "-r", "-z", sha, "--", str(source), "LICENSE", "NOTICE").decode().split("\0"):
            if not line:
                continue
            meta, path = line.split("\t", 1)
            mode, kind, oid = meta.split()
            if kind != "blob" or mode not in ("100644", "100755"):
                raise ValueError(path)
            dest = plugin / path if path in ("LICENSE", "NOTICE") else plugin / skill / Path(path).relative_to(source)
            files[dest] = (git("cat-file", "blob", oid), mode == "100755")
        assert plugin / skill / "SKILL.md" in files and plugin / "LICENSE" in files
        entries.append(dict(name=name, source=dict(source="local", path="./" + str(plugin)),
                            policy=dict(installation="AVAILABLE", authentication="ON_INSTALL"), category=category))
    files[Path(".agents/plugins/marketplace.json")] = encode(dict(name="meerkatia", plugins=entries))
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repos", type=Path, help="Parent of arche, fons, de-arsenal and guardmeerkat clones")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = build(args.repos)
    stale = {p.relative_to(ROOT) for name in TOOLS for p in (ROOT / "plugins" / name).rglob("*") if p.is_file()} - files.keys()
    if stale:
        raise SystemExit(f"Review and remove obsolete files first: {sorted(stale)}")
    for path, value in files.items():
        data, executable = value if isinstance(value, tuple) else (value, False)
        target = ROOT / path
        if args.check:
            if target.read_bytes() != data or bool(target.stat().st_mode & 0o111) != executable:
                raise SystemExit(f"Out of sync: {path}")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(0o755 if executable else 0o644)
    print(f"{len(files)} files across {len(TOOLS)} Codex plugins")


if __name__ == "__main__":
    main()

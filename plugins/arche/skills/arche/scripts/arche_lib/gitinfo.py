"""Read-only git queries. Never runs hooks or programs named by repo config."""
from __future__ import annotations

import hashlib
import os
import subprocess
from datetime import date, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

GIT_TIMEOUT_SECONDS = 60
COMMIT_LIMIT = 5000
SUBJECT_LIMIT = 120

# A hostile repository can set core.fsmonitor to a command that `git status`
# would execute. Override it on every call, and pass --no-optional-locks so
# that asking for status never rewrites the index inside .git.
_SAFE_PREFIX = (
    "git",
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
)


def _git(root: Path, *args: str) -> Optional[bytes]:
    """Run a git query in `root`. None means git failed or is unavailable."""
    command = [*_SAFE_PREFIX, "-C", str(root), *args]
    try:
        done = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def is_git_repo(root: Path) -> bool:
    out = _git(root, "rev-parse", "--is-inside-work-tree")
    return out is not None and out.strip() == b"true"


def head_commit(root: Path) -> Optional[str]:
    out = _git(root, "rev-parse", "--verify", "HEAD")
    return out.decode("ascii").strip() if out else None


def list_files(root: Path) -> Optional[List[str]]:
    """Tracked files plus untracked files that are not ignored, sorted."""
    out = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if out is None:
        return None
    names = {raw.decode("utf-8", errors="replace") for raw in out.split(b"\0") if raw}
    return sorted(names)


def status_bytes(root: Path) -> Optional[bytes]:
    return _git(root, "status", "--porcelain=v1", "-z")


def status_hash(root: Path) -> Optional[str]:
    """Fingerprint of the working-tree state, compared before and after a run."""
    status = status_bytes(root)
    return None if status is None else hashlib.sha256(status).hexdigest()


def is_dirty(root: Path) -> Optional[bool]:
    status = status_bytes(root)
    return None if status is None else bool(status)


def recent_commits(root: Path, commit: str) -> Optional[List[dict]]:
    """Return up to 12 commits reachable from the scanned revision."""
    out = _git(
        root, "log", "--no-show-signature", "--no-notes", "--no-decorate",
        "--max-count=12", "--format=%H %cI %s", commit, "--", ".",
    )
    if out is None:
        return None
    commits = []
    for line in out.decode("utf-8", errors="replace").splitlines():
        revision, date, *subject = line.split(" ", 2)
        commits.append({"commit": revision, "date": date, "subject": subject[0][:SUBJECT_LIMIT] if subject else ""})
    return commits


def _commit_date(root: Path, commit: str) -> Optional[str]:
    out = _git(root, "show", "-s", "--no-show-signature", "--format=%cI", commit)
    stamp = out.decode("ascii", errors="replace").strip() if out else ""
    return stamp or None


def weekly_commits(root: Path, commit: str, weeks: int = 26, limit: int = COMMIT_LIMIT) -> Optional[dict]:
    """Commits per ISO week (Monday start) for `weeks` weeks ending with the scanned commit's own week.

    The window hangs off the scanned commit's committer date, not the wall clock, so a report is reproducible.
    One log call gives it when the scanned commit touched this folder; otherwise (a subfolder, an empty or
    TREESAME commit) one extra `git show` reads that date.
    """
    out = _git(root, "log", "--no-show-signature", "--no-notes", "--no-decorate", "--format=%H %cI",
               f"--max-count={limit}", commit, "--", ".")
    if out is None:
        return None
    rows = out.decode("ascii", errors="replace").split()
    hashes, lines = rows[0::2], rows[1::2]
    if not lines:
        return None
    head_stamp = lines[0] if hashes[0] == commit else _commit_date(root, commit)
    if head_stamp is None:
        return None
    try:
        head_day = date.fromisoformat(head_stamp[:10])
    except ValueError:
        return None
    last = head_day - timedelta(days=head_day.weekday())
    first = last - timedelta(weeks=weeks - 1)
    counts = [0] * weeks
    oldest = None
    for stamp in lines:
        try:
            day = date.fromisoformat(stamp[:10])
        except ValueError:
            continue
        index = (day - timedelta(days=day.weekday()) - first).days // 7
        oldest = index
        if 0 <= index < weeks:
            counts[index] += 1
    return {"weeks": [{"start": (first + timedelta(weeks=n)).isoformat(), "count": count}
                      for n, count in enumerate(counts)],
            "truncated": len(lines) >= limit and oldest is not None and oldest >= 0}


def file_churn(root: Path, commit: str, limit: int = 500) -> Optional[Tuple[Dict[str, int], int]]:
    """({path: commits that touched it}, commits read) over the last `limit` commits up to `commit`.

    Paths are relative to `root` (`--relative`), so a scanned subfolder gets its own paths.
    Renames are not followed: a renamed file counts from its rename. Names come NUL-separated
    (`-z`), so Git does not quote the ones with non-ASCII letters. In a shallow clone the commits
    where the history was cut are left out: Git shows each as adding every file, which says nothing
    about how often a file changes. None when no other commit is left (`git clone --depth 1`)."""
    out = _git(root, "log", "-z", "--no-show-signature", "--no-notes", "--no-decorate", "--no-renames", "--relative",
               "--name-only", "--format=%x01%P%x02", f"--max-count={limit}", commit, "--", ".")
    if out is None:
        return None
    shallow = (_git(root, "rev-parse", "--is-shallow-repository") or b"").strip() == b"true"
    counts: Dict[str, int] = {}
    commits = 0
    for block in out.decode("utf-8", errors="replace").split("\x01")[1:]:
        parents, _, names = block.partition("\x02")
        if shallow and not parents.strip():
            continue
        commits += 1
        for path in {name.lstrip("\n") for name in names.split("\x00")} - {""}:
            counts[path] = counts.get(path, 0) + 1
    return (counts, commits) if commits or not shallow else None

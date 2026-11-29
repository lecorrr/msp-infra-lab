"""Back up RouterOS configuration exports into a git repository and report drift.

Each run exports every router over SSH, normalises the text so that only real configuration
changes produce a diff, writes one file per router and commits. A router whose export changed
since the previous commit is reported as drifted, with the changed lines.
"""

from __future__ import annotations

import difflib
import re
import shutil
import subprocess
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from msptools.errors import MspToolsError, RemoteError
from msptools.ssh import RunnerFactory, SshTarget

# RouterOS 7 hides passwords, keys and secrets in exports unless show-sensitive is given.
EXPORT_COMMAND = "/export terse"
_HEADER = re.compile(r"^# \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} by (RouterOS [\w.]+)\s*$")
MAX_WORKERS = 8


class Outcome(Enum):
    NEW = "new"
    CHANGED = "changed"
    UNCHANGED = "unchanged"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class BackupResult:
    router: str
    outcome: Outcome
    detail: str = ""
    diff: tuple[str, ...] = ()


def normalize_export(text: str, router: str) -> str:
    """Drop the export timestamp and trailing whitespace; keep everything else verbatim."""
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]
    while lines and not lines[-1]:
        lines.pop()
    if not lines or not lines[0].startswith("#"):
        raise MspToolsError(f"{router}: export does not start with the RouterOS header")
    header = _HEADER.match(lines[0])
    if header:
        lines[0] = f"# {header.group(1)}"
    if not any(line.startswith("/") for line in lines):
        raise MspToolsError(f"{router}: export contains no configuration lines")
    return "\n".join(lines) + "\n"


def summarize_diff(old: str, new: str, router: str) -> tuple[str, ...]:
    diff = difflib.unified_diff(
        old.splitlines(), new.splitlines(), f"{router} (previous)", f"{router} (now)", lineterm=""
    )
    return tuple(diff)


class GitRepo:
    def __init__(self, path: Path, author: str = "msptools <msptools@localhost>") -> None:
        git = shutil.which("git")
        if git is None:
            raise MspToolsError("git is not installed")
        self._git = git
        self.path = path
        self._author = author

    def _run(self, *args: str) -> str:
        done = subprocess.run(  # noqa: S603 - fixed git binary, arguments built here
            [self._git, *args], cwd=self.path, capture_output=True, text=True, check=False
        )
        if done.returncode != 0:
            raise MspToolsError(f"git {' '.join(args)} failed: {done.stderr.strip()}")
        return done.stdout

    def ensure(self) -> None:
        self.path.mkdir(parents=True, exist_ok=True)
        if not (self.path / ".git").exists():
            self._run("init", "--quiet", "--initial-branch=main")

    def commit(self, files: Sequence[str], message: str) -> bool:
        if not files:
            return False
        self._run("add", "--", *files)
        if not self._run("status", "--porcelain", "--", *files).strip():
            return False
        name, _, email = self._author.partition(" <")
        self._run(
            "-c",
            f"user.name={name}",
            "-c",
            f"user.email={email.rstrip('>')}",
            "commit",
            "--quiet",
            "-m",
            message,
        )
        return True


def _export(target: SshTarget, factory: RunnerFactory) -> str:
    with factory(target) as runner:
        result = runner.run(EXPORT_COMMAND, timeout_s=60)
    if not result.ok:
        raise RemoteError(
            f"{target.name}: export failed: {result.stderr.strip() or result.exit_code}"
        )
    return normalize_export(result.stdout, target.name)


def _store(repo: GitRepo, router: str, text: str) -> BackupResult:
    path = repo.path / f"{router}.rsc"
    if not path.exists():
        path.write_text(text, encoding="utf-8")
        return BackupResult(router, Outcome.NEW, f"{len(text.splitlines())} lines")
    old = path.read_text(encoding="utf-8")
    if old == text:
        return BackupResult(router, Outcome.UNCHANGED)
    path.write_text(text, encoding="utf-8")
    diff = summarize_diff(old, text, router)
    added = sum(1 for d in diff if d.startswith("+") and not d.startswith("+++"))
    removed = sum(1 for d in diff if d.startswith("-") and not d.startswith("---"))
    return BackupResult(router, Outcome.CHANGED, f"+{added} -{removed} lines", diff)


def backup_routers(
    targets: Iterable[SshTarget], repo: GitRepo, factory: RunnerFactory
) -> list[BackupResult]:
    repo.ensure()
    targets = sorted(targets, key=lambda t: t.name)
    with ThreadPoolExecutor(max_workers=max(1, min(MAX_WORKERS, len(targets)))) as pool:
        exports = list(pool.map(lambda t: _try_export(t, factory), targets))
    results = []
    for target, export in zip(targets, exports, strict=True):
        if isinstance(export, MspToolsError):
            results.append(BackupResult(target.name, Outcome.FAILED, str(export)))
        else:
            results.append(_store(repo, target.name, export))
    changed = [r for r in results if r.outcome in {Outcome.NEW, Outcome.CHANGED}]
    if changed:
        summary = ", ".join(f"{r.router} ({r.outcome.value})" for r in changed)
        repo.commit([f"{r.router}.rsc" for r in changed], f"Router config backup: {summary}")
    return results


def _try_export(target: SshTarget, factory: RunnerFactory) -> str | MspToolsError:
    try:
        return _export(target, factory)
    except MspToolsError as e:
        return e

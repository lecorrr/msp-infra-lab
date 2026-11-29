from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from helpers import FIXTURES, FakeRunner, fail, ok

from msptools import routeros_backup as rb
from msptools.errors import MspToolsError
from msptools.ssh import CommandResult, Runner, SshTarget

EXPORT = (FIXTURES / "routeros" / "sitea-rtr.rsc").read_text(encoding="utf-8")


def test_normalize_drops_timestamp_keeps_version() -> None:
    text = rb.normalize_export(EXPORT.replace("\n", "\r\n") + "\n\n", "r1")
    assert text.splitlines()[0] == "# RouterOS 7.23.5"
    assert text.endswith("name=sitea-rtr\n")
    assert "\r" not in text


def test_same_config_at_different_times_is_identical() -> None:
    later = EXPORT.replace("2026-11-30 01:23:45", "2026-12-01 09:00:00")
    assert rb.normalize_export(EXPORT, "r1") == rb.normalize_export(later, "r1")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "does not start with the RouterOS header"),
        ("/system identity set name=x\n", "does not start with the RouterOS header"),
        ("# 2026-11-30 01:23:45 by RouterOS 7.23.5\n# software id =\n", "no configuration lines"),
    ],
)
def test_degenerate_exports_are_refused(text: str, message: str) -> None:
    with pytest.raises(MspToolsError, match=message):
        rb.normalize_export(text, "r1")


class Routers:
    """Fake fleet: router name -> current export text, or None when unreachable."""

    def __init__(self) -> None:
        self.exports: dict[str, str | None] = {}

    def factory(self, target: SshTarget) -> Runner:
        export = self.exports[target.name]

        def handle(command: str) -> CommandResult:
            assert command == rb.EXPORT_COMMAND
            return ok(command, export) if export is not None else fail(command, "timed out")

        return FakeRunner(handle)


def _targets(*names: str) -> list[SshTarget]:
    return [SshTarget(name, "192.0.2.1", "admin") for name in names]


def _log(repo: Path) -> list[str]:
    git = shutil.which("git")
    assert git
    out = subprocess.run(
        [git, "log", "--format=%s"], cwd=repo, capture_output=True, text=True, check=True
    )
    return out.stdout.splitlines()


def test_backup_lifecycle_new_changed_unchanged(tmp_path: Path) -> None:
    fleet = Routers()
    fleet.exports = {"hq-rtr": EXPORT.replace("sitea-rtr", "hq-rtr"), "sitea-rtr": EXPORT}
    repo = rb.GitRepo(tmp_path / "configs")

    first = rb.backup_routers(_targets("sitea-rtr", "hq-rtr"), repo, fleet.factory)
    assert [(r.router, r.outcome) for r in first] == [
        ("hq-rtr", rb.Outcome.NEW),
        ("sitea-rtr", rb.Outcome.NEW),
    ]

    fleet.exports["sitea-rtr"] = EXPORT.replace("lease-time=1h", "lease-time=8h")
    second = {
        r.router: r for r in rb.backup_routers(_targets("sitea-rtr", "hq-rtr"), repo, fleet.factory)
    }
    assert second["hq-rtr"].outcome is rb.Outcome.UNCHANGED
    assert second["sitea-rtr"].outcome is rb.Outcome.CHANGED
    assert second["sitea-rtr"].detail == "+1 -1 lines"
    assert any(
        line.startswith("+") and "lease-time=8h" in line for line in second["sitea-rtr"].diff
    )

    third = rb.backup_routers(_targets("sitea-rtr", "hq-rtr"), repo, fleet.factory)
    assert {r.outcome for r in third} == {rb.Outcome.UNCHANGED}
    assert _log(repo.path) == [
        "Router config backup: sitea-rtr (changed)",
        "Router config backup: hq-rtr (new), sitea-rtr (new)",
    ]


def test_unreachable_router_does_not_stop_the_others(tmp_path: Path) -> None:
    fleet = Routers()
    fleet.exports = {"hq-rtr": None, "sitea-rtr": EXPORT}
    results = rb.backup_routers(
        _targets("hq-rtr", "sitea-rtr"), rb.GitRepo(tmp_path), fleet.factory
    )
    by_name = {r.router: r for r in results}
    assert by_name["hq-rtr"].outcome is rb.Outcome.FAILED
    assert "export failed: timed out" in by_name["hq-rtr"].detail
    assert by_name["sitea-rtr"].outcome is rb.Outcome.NEW
    assert not (tmp_path / "hq-rtr.rsc").exists()


def test_commit_without_files_is_a_no_op(tmp_path: Path) -> None:
    repo = rb.GitRepo(tmp_path)
    repo.ensure()
    assert repo.commit([], "nothing") is False


def test_git_errors_are_reported(tmp_path: Path) -> None:
    repo = rb.GitRepo(tmp_path)
    repo.ensure()
    with pytest.raises(MspToolsError, match=r"git add -- missing\.rsc failed"):
        repo.commit(["missing.rsc"], "x")

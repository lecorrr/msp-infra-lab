from __future__ import annotations

import json
from typing import Any

import pytest
import yaml
from helpers import ROOT, FakeRunner, fail, ok

from msptools import restore
from msptools.ssh import CommandResult

COUNT_SQL = (ROOT / "ansible/roles/pg_backup/files/table-counts.sql").read_text(encoding="utf-8")
TABLES = {"public.customers": 200, "public.orders": 1000}
REPORT: dict[str, Any] = {
    "dump": "appdb-20261130T021500Z.dump",
    "dump_bytes": 10310,
    "restore_seconds": 2,
    "tables": TABLES,
    "finished_at": "2026-11-30T02:15:03Z",
}


class BackupHost:
    """The backup server: its two units, the restore report and the shared count query."""

    def __init__(self, report: Any = REPORT, failing_unit: str = "") -> None:
        self.report = report
        self.failing_unit = failing_unit
        self.started: list[str] = []
        self.runner = FakeRunner(self._handle)

    def _handle(self, command: str) -> CommandResult:
        if command.startswith("sudo -n systemctl start "):
            unit = command.rsplit(" ", 1)[1]
            self.started.append(unit)
            return fail(command, "Job failed", 1) if unit == self.failing_unit else ok(command)
        if command.startswith("sudo -n journalctl -u "):
            return ok(command, "pg_restore: error: could not read from input file\n")
        if command == f"sudo -n cat {restore.REPORT_PATH}":
            if self.report is None:
                return fail(command, "cat: No such file or directory")
            text = self.report if isinstance(self.report, str) else json.dumps(self.report)
            return ok(command, text)
        if command == f"cat {restore.COUNT_SQL_PATH}":
            return ok(command, COUNT_SQL)
        raise AssertionError(command)


def _source(counts: dict[str, int], *, broken: bool = False) -> FakeRunner:
    def handle(command: str) -> CommandResult:
        assert command.startswith("sudo -n -u postgres psql "), command
        assert command.endswith("-d appdb -f -"), command
        if broken:
            return fail(command, 'psql: error: database "appdb" does not exist')
        line = f"{json.dumps(counts)}|{len(counts)}|{sum(counts.values())}\n"
        return ok(command, line)

    return FakeRunner(handle)


def _check(host: BackupHost, source: FakeRunner) -> restore.RestoreCheck:
    return restore.RestoreCheck(host.runner, source)


def test_restored_rows_match_the_source() -> None:
    host = BackupHost()
    source = _source(TABLES)

    report = _check(host, source).run(fresh_backup=True)

    assert report.passed
    assert host.started == [restore.BACKUP_UNIT, restore.RESTORE_UNIT]
    # the source is counted with the very query file the restore test used
    assert source.stdin == [COUNT_SQL]
    markdown = report.to_markdown()
    assert "`public.orders`: 1000 rows restored, 1000 in the source" in markdown
    assert "taken just now by msp-pg-backup.service" in markdown
    assert "**PASS**" in markdown
    assert json.loads(report.to_json())["passed"] is True


def test_without_a_fresh_backup_only_the_restore_test_runs() -> None:
    host = BackupHost()
    _check(host, _source(TABLES)).run()
    assert host.started == [restore.RESTORE_UNIT]


@pytest.mark.parametrize(
    ("source", "difference"),
    [
        (
            {"public.customers": 200, "public.orders": 1001},
            "public.orders: 1000 restored, 1001 in the source",
        ),
        (
            {"public.customers": 200, "public.orders": 1000, "public.invoices": 5},
            "public.invoices: missing restored, 5 in the source",
        ),
    ],
)
def test_differences_fail_the_check(source: dict[str, int], difference: str) -> None:
    report = _check(BackupHost(), _source(source)).run()
    assert not report.passed
    assert report.differences == [difference]
    assert f"- Mismatch: {difference}" in report.to_markdown()


def test_an_empty_restore_is_not_a_pass() -> None:
    report = _check(BackupHost({**REPORT, "tables": {}}), _source({})).run()
    assert not report.passed


@pytest.mark.parametrize(
    ("host", "source", "message"),
    [
        (
            BackupHost(failing_unit=restore.RESTORE_UNIT),
            _source({}),
            "msp-pg-restore-test.service failed:\npg_restore: error",
        ),
        (BackupHost(failing_unit=restore.BACKUP_UNIT), _source({}), "msp-pg-backup.service failed"),
        (BackupHost(report=None), _source({}), "cannot read the restore test report"),
        (BackupHost(report="{not json"), _source({}), "unexpected restore test report"),
        (BackupHost(report={"dump": "x"}), _source({}), "unexpected restore test report"),
        (BackupHost(), _source({}, broken=True), "counting the source failed"),
    ],
)
def test_failures_say_which_step(host: BackupHost, source: FakeRunner, message: str) -> None:
    with pytest.raises(restore.RestoreError, match=message):
        _check(host, source).run(fresh_backup=True)


@pytest.mark.parametrize(
    "output",
    [
        "",
        "{}|1|0",
        '{"public.t": 3}|1|4',
        '["public.t"]|1|3',
        '{"public.t": "many"}|1|3',
        "no separators here",
    ],
)
def test_count_output_that_does_not_add_up_is_refused(output: str) -> None:
    with pytest.raises(restore.RestoreError):
        restore.parse_counts(output)


def test_count_output_with_a_pipe_in_a_table_name() -> None:
    counts = {'public."a|b"': 2, "public.t": 3}
    assert restore.parse_counts(f"{json.dumps(counts)}|2|5\n") == counts


def test_paths_match_the_backup_role() -> None:
    defaults = yaml.safe_load(
        (ROOT / "ansible/roles/pg_backup/defaults/main.yml").read_text("utf-8")
    )
    assert defaults["pg_backup_restore_report"] == restore.REPORT_PATH
    assert defaults["pg_backup_count_sql"] == restore.COUNT_SQL_PATH

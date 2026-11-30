"""Prove that a backup restores, and that it holds what the source holds.

The backup server's restore test (msp-pg-restore-test, from the pg_backup role) restores the
newest dump into a throwaway PostgreSQL server and writes the row count of every table to a
JSON report. This check can take a fresh backup first, starts the restore test through
systemd exactly as its timer does, then counts the source with the same query file and
compares table by table. In the lab nothing writes between the backup and the count, so the
counts must match exactly.
"""

from __future__ import annotations

import json
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any

from msptools.errors import MspToolsError
from msptools.ssh import Runner

BACKUP_UNIT = "msp-pg-backup.service"
RESTORE_UNIT = "msp-pg-restore-test.service"
# The pg_backup role's pg_backup_restore_report and pg_backup_count_sql
REPORT_PATH = "/var/lib/msp-pg-backup/restore-test.json"
COUNT_SQL_PATH = "/usr/local/share/msp-pg-backup/table-counts.sql"
# A real restore of a large database takes a while; the lab's takes seconds.
UNIT_TIMEOUT_S = 900.0


class RestoreError(MspToolsError):
    """The backup or the restore test could not be run, or answered nonsense."""


@dataclass
class RestoreReport:
    dump: str
    dump_bytes: int
    restore_seconds: float
    restored: dict[str, int]
    source: dict[str, int]
    fresh_backup: bool = False
    differences: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        tables = sorted(set(self.restored) | set(self.source))
        self.differences = [
            f"{t}: {self.restored.get(t, 'missing')} restored, {self.source.get(t, 'missing')} "
            "in the source"
            for t in tables
            if self.restored.get(t) != self.source.get(t)
        ]

    @property
    def passed(self) -> bool:
        return bool(self.restored) and not self.differences

    def to_json(self) -> str:
        return json.dumps({**asdict(self), "passed": self.passed}, indent=2)

    def to_markdown(self) -> str:
        taken = f", taken just now by {BACKUP_UNIT}" if self.fresh_backup else ""
        lines = [
            "# Restore test",
            "",
            f"- Backup restored: `{self.dump}` ({self.dump_bytes} bytes){taken}",
            f"- Restored into a throwaway PostgreSQL server in {self.restore_seconds:g} s",
            *(
                f"- `{t}`: {n} rows restored, {self.source.get(t, 'missing')} in the source"
                for t, n in sorted(self.restored.items())
            ),
            *(f"- Mismatch: {d}" for d in self.differences),
            f"- Result: **{'PASS' if self.passed else 'FAIL'}**",
            "",
        ]
        return "\n".join(lines)


def parse_counts(output: str) -> dict[str, int]:
    """table-counts.sql prints one line, "json|tables|rows"; the JSON maps table to rows."""
    line = output.strip()
    try:
        counts_json, tables, rows = line.rsplit("|", 2)
        counts = json.loads(counts_json)
        result = {str(k): int(v) for k, v in counts.items()}
    except (ValueError, AttributeError) as e:
        raise RestoreError(f"unexpected row count output: {line[:200]!r}") from e
    if len(result) != int(tables) or sum(result.values()) != int(rows):
        raise RestoreError(f"row count output does not add up: {line[:200]!r}")
    return result


@dataclass(frozen=True, slots=True)
class RestoreCheck:
    backup: Runner
    source: Runner
    database: str = "appdb"
    report_path: str = REPORT_PATH
    count_sql_path: str = COUNT_SQL_PATH

    def _start(self, unit: str) -> None:
        result = self.backup.run(f"sudo -n systemctl start {unit}", timeout_s=UNIT_TIMEOUT_S)
        if not result.ok:
            journal = self.backup.run(f"sudo -n journalctl -u {unit} -n 20 --no-pager -o cat")
            detail = journal.stdout.strip() or result.stderr.strip() or f"exit {result.exit_code}"
            raise RestoreError(f"{unit} failed:\n{detail}")

    def _read(self, command: str, what: str) -> str:
        result = self.backup.run(command)
        if not result.ok:
            raise RestoreError(f"cannot read the {what}: {result.stderr.strip()}")
        return result.stdout

    def _source_counts(self, sql: str) -> dict[str, int]:
        command = (
            "sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 -At -F '|' "
            f"-d {shlex.quote(self.database)} -f -"
        )
        result = self.source.run(command, stdin=sql)
        if not result.ok:
            raise RestoreError(f"counting the source failed: {result.stderr.strip()}")
        return parse_counts(result.stdout)

    def run(self, *, fresh_backup: bool = False) -> RestoreReport:
        if fresh_backup:
            self._start(BACKUP_UNIT)
        self._start(RESTORE_UNIT)
        raw = self._read(f"sudo -n cat {shlex.quote(self.report_path)}", "restore test report")
        try:
            data: dict[str, Any] = json.loads(raw)
            restored = {str(k): int(v) for k, v in data["tables"].items()}
            dump, size, seconds = (
                str(data["dump"]),
                int(data["dump_bytes"]),
                float(data["restore_seconds"]),
            )
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise RestoreError(f"unexpected restore test report: {raw[:200]!r}") from e
        sql = self._read(f"cat {shlex.quote(self.count_sql_path)}", "row count query")
        return RestoreReport(dump, size, seconds, restored, self._source_counts(sql), fresh_backup)

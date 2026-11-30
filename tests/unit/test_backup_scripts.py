"""The backup and restore test scripts, rendered from the role and run against a real
PostgreSQL in a temporary directory.

On the backup server both run as root and the restore test starts its throwaway server as
postgres. Here root does the same; any other user runs everything as itself, which the restore
test allows through MSP_AS_POSTGRES.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from helpers import ROOT, render_role_template, required_tool

from msptools import restore

ROLE = ROOT / "ansible" / "roles" / "pg_backup"
AS_POSTGRES = ["runuser", "-u", "postgres", "--"] if os.geteuid() == 0 else []
SAMPLE_ROWS = {"public.customers": 200, "public.orders": 1000}


def _pg_bin() -> Path:
    found = sorted(Path("/usr/lib/postgresql").glob("*/bin/initdb"), key=lambda p: int(p.parts[-3]))
    if found:
        return found[-1].parent
    if os.environ.get("CI"):
        pytest.fail("PostgreSQL server binaries are missing, so the backup scripts cannot run")
    pytest.skip("PostgreSQL server binaries are not installed")


def _sample_data_sql() -> str:
    tasks = yaml.safe_load((ROOT / "ansible/roles/postgresql/tasks/primary.yml").read_text("utf-8"))
    task = next(t for t in tasks if t["name"].startswith("Sample client data"))
    return str(task["community.postgresql.postgresql_query"]["query"])


@dataclass(frozen=True)
class Lab:
    base: Path
    bin: Path
    source: Path

    @property
    def backups(self) -> Path:
        return self.base / "backups"

    @property
    def scratch(self) -> Path:
        return self.base / "tmp"

    def psql(self, sql: str, database: str = "postgres") -> str:
        done = subprocess.run(
            [
                *AS_POSTGRES,
                str(self.bin / "psql"),
                *("-h", str(self.source), "-U", "postgres", "-d", database),
                *("-XAtq", "-v", "ON_ERROR_STOP=1", "-F", "|", "-f", "-"),
            ],
            input=sql,
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        return done.stdout

    def script(self, name: str, **overrides: Any) -> Path:
        values: dict[str, Any] = {
            "pg_backup_dir": str(self.backups),
            "pg_backup_keep": 2,
            "pg_backup_textfile_dir": str(self.base / "metrics"),
            "app_database": "appdb",
            "pg_backup_source_ip": str(self.source),
            "pg_backup_server_version": self.bin.parts[-2],
            "pg_backup_restore_report": str(self.base / "report" / "restore-test.json"),
            "pg_backup_count_sql": str(self.base / "table-counts.sql"),
            **overrides,
        }
        path = self.base / f"{name}-{len(overrides)}"
        path.write_text(render_role_template(ROLE / "templates" / f"{name}.sh.j2", values), "utf-8")
        path.chmod(0o755)
        return path

    def run(self, script: Path) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "TMPDIR": str(self.scratch)}
        if not AS_POSTGRES:
            env["MSP_AS_POSTGRES"] = ""
        return subprocess.run(
            [str(script)], capture_output=True, text=True, timeout=120, check=False, env=env
        )

    def metric(self, name: str) -> str:
        files = (self.base / "metrics").glob("*.prom")
        lines = [line for f in files for line in f.read_text("utf-8").splitlines()]
        return next((line.rsplit(" ", 1)[1] for line in lines if line.startswith(name)), "")


@pytest.fixture(scope="module")
def lab() -> Iterator[Lab]:
    pg_bin = _pg_bin()
    # short and outside the home directory: postgres must reach it, and socket paths are short
    base = Path(tempfile.mkdtemp(prefix="msp-backup-", dir="/tmp"))
    base.chmod(0o755)
    source = base / "src"
    for directory in (source, base / "backups", base / "metrics", base / "tmp"):
        directory.mkdir()
    (base / "tmp").chmod(0o1777)
    if AS_POSTGRES:
        shutil.chown(source, "postgres", "postgres")
    shutil.copy(ROLE / "files" / "table-counts.sql", base / "table-counts.sql")
    (base / "table-counts.sql").chmod(0o644)
    data = str(source / "data")
    server = [*AS_POSTGRES, str(pg_bin / "pg_ctl"), "-D", data]
    initdb = [*AS_POSTGRES, str(pg_bin / "initdb"), "-D", data, "-A", "trust", "-U", "postgres"]
    subprocess.run([*initdb, "--no-sync"], capture_output=True, check=True, timeout=120)
    options = f"-c listen_addresses='' -k {source}"
    subprocess.run(
        [*server, "-l", str(source / "log"), "-w", "-o", options, "start"],
        capture_output=True,
        check=True,
        timeout=60,
    )
    try:
        lab = Lab(base, pg_bin, source)
        for sql in ("create role app nologin", "create role backup login"):
            lab.psql(sql)
        lab.psql("grant pg_read_all_data to backup")
        lab.psql("create database appdb owner app")
        lab.psql(_sample_data_sql(), "appdb")
        yield lab
    finally:
        subprocess.run([*server, "-m", "immediate", "stop"], capture_output=True, check=False)
        shutil.rmtree(base, ignore_errors=True)


def test_scripts_pass_shellcheck(lab: Lab) -> None:
    shellcheck = required_tool("shellcheck", "the backup scripts")
    scripts = [str(lab.script("msp-pg-backup")), str(lab.script("msp-pg-restore-test"))]
    done = subprocess.run(
        [shellcheck, *scripts], capture_output=True, text=True, check=False, timeout=60
    )
    assert done.returncode == 0, done.stdout


def test_backup_then_restore_test_bring_back_every_row(lab: Lab) -> None:
    backup = lab.run(lab.script("msp-pg-backup"))
    assert backup.returncode == 0, backup.stderr
    assert lab.metric('msp_backup_last_run_success{database="appdb"}') == "1"

    restored = lab.run(lab.script("msp-pg-restore-test"))

    assert restored.returncode == 0, restored.stderr
    report = json.loads((lab.base / "report" / "restore-test.json").read_text("utf-8"))
    assert report["tables"] == SAMPLE_ROWS
    assert report["dump"].startswith("appdb-")
    # timed to the millisecond, so a fast restore does not read as zero
    assert 0 < report["restore_seconds"] < 120
    assert lab.metric('msp_restore_test_last_run_success{database="appdb"}') == "1"
    assert lab.metric('msp_restore_test_rows{database="appdb"}') == "1200"
    # the throwaway server and its files are gone
    assert list(lab.scratch.iterdir()) == []
    # msptools counts the source with the same file and gets the same numbers
    counts = (lab.base / "table-counts.sql").read_text("utf-8")
    assert restore.parse_counts(lab.psql(counts, "appdb")) == SAMPLE_ROWS


def test_a_broken_dump_fails_the_restore_test_and_cleans_up(lab: Lab) -> None:
    assert lab.run(lab.script("msp-pg-backup")).returncode == 0
    newest = max(lab.backups.glob("*.dump"), key=lambda p: p.stat().st_mtime)
    broken = lab.backups / "appdb-29991231T000000Z.dump"
    broken.write_bytes(newest.read_bytes()[:3000])
    try:
        done = lab.run(lab.script("msp-pg-restore-test"))
    finally:
        broken.unlink()

    assert done.returncode != 0
    assert "pg_restore: error" in done.stderr
    assert lab.metric('msp_restore_test_last_run_success{database="appdb"}') == "0"
    assert list(lab.scratch.iterdir()) == []


def test_a_failed_backup_is_recorded_and_leaves_no_partial_file(lab: Lab) -> None:
    done = lab.run(lab.script("msp-pg-backup", pg_backup_source_ip=str(lab.base / "nowhere")))

    assert done.returncode != 0
    assert lab.metric('msp_backup_last_run_success{database="appdb"}') == "0"
    assert list(lab.backups.glob("*.partial")) == []


def test_no_dump_at_all_is_a_failed_restore_test(lab: Lab) -> None:
    empty = lab.base / "empty"
    empty.mkdir(exist_ok=True)
    done = lab.run(lab.script("msp-pg-restore-test", pg_backup_dir=str(empty)))

    assert done.returncode != 0
    assert "no dump to restore" in done.stderr
    assert lab.metric('msp_restore_test_last_run_success{database="appdb"}') == "0"

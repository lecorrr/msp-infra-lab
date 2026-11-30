"""PostgreSQL failover drill: lose the primary, promote the replica, measure RTO and RPO.

The drill is destructive on purpose: it stops the primary. Afterwards the old primary stays
down until it is rebuilt as a replica of the new primary (docs/runbooks/db-failover.md).
Given the monitoring server, the drill also waits for the alert the loss must raise, so the
report says how long the MSP took to hear about it.
"""

from __future__ import annotations

import json
import secrets
import shlex
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime

from msptools.errors import MspToolsError
from msptools.monitoring import AlertWait, MonitoringError
from msptools.ssh import Runner

Clock = Callable[[], float]
Sleep = Callable[[float], None]


class DrillError(MspToolsError):
    """The drill could not be completed; the message says at which step."""


@dataclass(frozen=True, slots=True)
class DrillSettings:
    database: str = "appdb"
    cluster: str = "17/main"
    replication_timeout_s: float = 30.0
    promotion_timeout_s: float = 60.0
    poll_interval_s: float = 0.5
    # the alert the loss must raise, when the monitoring server is part of the drill
    alert: AlertWait | None = None

    @property
    def unit(self) -> str:
        version, name = self.cluster.split("/", 1)
        return f"postgresql@{version}-{name}"


@dataclass
class DrillReport:
    started_at: str
    primary: str
    replica: str
    replication_delay_s: float = 0.0
    rto_s: float = 0.0
    marker_survived: bool = False
    write_after_failover: bool = False
    alert: str = ""
    alert_s: float | None = None
    alert_error: str = ""
    steps: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        alerted = not self.alert or self.alert_s is not None
        return self.marker_survived and self.write_after_failover and alerted

    def to_json(self) -> str:
        return json.dumps({**asdict(self), "passed": self.passed}, indent=2)

    def to_markdown(self) -> str:
        lines = [
            f"# Failover drill {self.started_at}",
            "",
            f"- Primary lost: `{self.primary}`, promoted: `{self.replica}`",
            f"- Replication delay before failure: {self.replication_delay_s:.2f} s",
            f"- Recovery time (stop to verified write): {self.rto_s:.2f} s",
            f"- Committed marker survived (RPO 0): {'yes' if self.marker_survived else 'NO'}",
            f"- New primary accepts writes: {'yes' if self.write_after_failover else 'NO'}",
            *self._alert_lines(),
            f"- Result: **{'PASS' if self.passed else 'FAIL'}**",
            "",
            "## Steps",
            "",
            *(f"{i}. {step}" for i, step in enumerate(self.steps, 1)),
        ]
        return "\n".join(lines) + "\n"

    def _alert_lines(self) -> list[str]:
        if not self.alert:
            return []
        if self.alert_s is None:
            return [f"- `{self.alert}` in Alertmanager: NO ({self.alert_error})"]
        return [f"- `{self.alert}` in Alertmanager after: {self.alert_s:.0f} s"]


def psql(database: str, sql: str) -> str:
    return (
        "sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 -tA "
        f"-d {shlex.quote(database)} -c {shlex.quote(sql)}"
    )


class Drill:
    def __init__(
        self,
        primary: tuple[str, Runner],
        replica: tuple[str, Runner],
        settings: DrillSettings,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = time.sleep,
    ) -> None:
        self._primary_name, self._primary = primary
        self._replica_name, self._replica = replica
        self._s = settings
        self._clock = clock
        self._sleep = sleep
        self.report = DrillReport(
            started_at=datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            primary=self._primary_name,
            replica=self._replica_name,
            alert=settings.alert.name if settings.alert else "",
        )

    def _sql(self, runner: Runner, host: str, sql: str) -> str:
        result = runner.run(psql(self._s.database, sql))
        if not result.ok:
            raise DrillError(f"{host}: {sql!r} failed: {result.stderr.strip()}")
        return result.stdout.strip()

    def _sql_or_none(self, runner: Runner, sql: str) -> str | None:
        """For polling: an error (table not replicated yet, server restarting) means "not yet"."""
        result = runner.run(psql(self._s.database, sql))
        return result.stdout.strip() if result.ok else None

    def _step(self, text: str) -> None:
        self.report.steps.append(text)

    def _wait_for(self, what: str, timeout_s: float, condition: Callable[[], bool]) -> float:
        started = self._clock()
        while True:
            if condition():
                return self._clock() - started
            if self._clock() - started > timeout_s:
                raise DrillError(f"timed out after {timeout_s:g}s waiting for {what}")
            self._sleep(self._s.poll_interval_s)

    def preflight(self) -> None:
        if self._sql(self._primary, self._primary_name, "select pg_is_in_recovery()") != "f":
            raise DrillError(f"{self._primary_name} is not a primary")
        if self._sql(self._replica, self._replica_name, "select pg_is_in_recovery()") != "t":
            raise DrillError(f"{self._replica_name} is not a replica")
        streaming = self._sql(
            self._primary,
            self._primary_name,
            "select count(*) from pg_stat_replication where state = 'streaming'",
        )
        if streaming in {"", "0"}:
            raise DrillError(f"{self._primary_name} has no streaming replica")
        self._step(
            f"Preflight: {self._primary_name} primary, {self._replica_name} streaming replica"
        )

    def run(self) -> DrillReport:
        self.preflight()
        # The token is hex from secrets, so formatting it into SQL is safe; psql over SSH has
        # no parameter binding.
        token = secrets.token_hex(8)
        marker = f"select count(*) from msp_drill where token = '{token}'"  # noqa: S608
        self._sql(
            self._primary,
            self._primary_name,
            "create table if not exists msp_drill "
            "(id bigserial primary key, token text not null, written_at timestamptz default now())",
        )
        self._sql(
            self._primary,
            self._primary_name,
            f"insert into msp_drill (token) values ('{token}')",  # noqa: S608
        )
        self._step(f"Committed marker {token} on {self._primary_name}")

        delay = self._wait_for(
            "the marker on the replica",
            self._s.replication_timeout_s,
            lambda: self._sql_or_none(self._replica, marker) == "1",
        )
        self.report.replication_delay_s = delay
        self._step(f"Marker visible on {self._replica_name} after {delay:.2f}s")

        failed_at = self._clock()
        stop = self._primary.run(f"sudo -n systemctl stop {self._s.unit}")
        if not stop.ok:
            raise DrillError(
                f"{self._primary_name}: could not stop {self._s.unit}: {stop.stderr.strip()}"
            )
        self._step(f"Stopped {self._s.unit} on {self._primary_name} (simulated loss)")

        version, name = self._s.cluster.split("/", 1)
        promote = self._replica.run(f"sudo -n -u postgres pg_ctlcluster {version} {name} promote")
        if not promote.ok:
            raise DrillError(f"{self._replica_name}: promote failed: {promote.stderr.strip()}")
        self._wait_for(
            "the replica to leave recovery",
            self._s.promotion_timeout_s,
            lambda: self._sql_or_none(self._replica, "select pg_is_in_recovery()") == "f",
        )
        self._step(f"Promoted {self._replica_name}")

        self.report.marker_survived = self._sql(self._replica, self._replica_name, marker) == "1"
        self._sql(
            self._replica,
            self._replica_name,
            "insert into msp_drill (token) values ('after-failover')",
        )
        self.report.write_after_failover = True
        self.report.rto_s = self._clock() - failed_at
        self._step(f"Verified marker and a new write on {self._replica_name}")
        if self._s.alert is not None:
            self._wait_for_alert(self._s.alert, failed_at)
        return self.report

    def _wait_for_alert(self, alert: AlertWait, failed_at: float) -> None:
        try:
            alert.delivered()
        except MonitoringError as e:
            self.report.alert_error = str(e)
            self._step(f"{alert.name} never reached Alertmanager")
            return
        self.report.alert_s = self._clock() - failed_at
        self._step(f"{alert.name} reached Alertmanager {self.report.alert_s:.0f}s after the loss")

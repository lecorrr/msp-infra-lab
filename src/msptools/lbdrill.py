"""Load balancer drill: take an application server away; clients must not notice, the MSP must.

The drill stops nginx on one backend while a client keeps requesting the site. It passes when
every request still gets an answer (HAProxy retries a refused connection on another server),
HAProxy takes the backend out of rotation, LoadBalancerBackendDown reaches Alertmanager, and
once nginx runs again the backend returns to rotation and the alert clears. nginx is started
again even when the drill fails half way, so a failed drill does not leave the site degraded.
"""

from __future__ import annotations

import csv
import io
import json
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
ALERT = "LoadBalancerBackendDown"


class LbDrillError(MspToolsError):
    """The drill could not be run; the message says at which step."""


@dataclass(frozen=True, slots=True)
class LbDrillSettings:
    url: str
    proxy: str = "apps"
    stats_url: str = "http://127.0.0.1:8405/stats;csv"
    service: str = "nginx"
    requests: int = 40
    request_gap_s: float = 0.1
    state_timeout_s: float = 60.0
    poll_interval_s: float = 1.0


@dataclass(frozen=True, slots=True)
class Hosts:
    """Who plays which part: the load balancer, the backend to stop and a client."""

    balancer: tuple[str, Runner]
    backend: tuple[str, Runner]
    client: tuple[str, Runner]


@dataclass
class Burst:
    sent: int = 0
    failed: int = 0
    served_by: dict[str, int] = field(default_factory=dict)


@dataclass
class LbDrillReport:
    started_at: str
    balancer: str
    backend: str
    client: str
    during: Burst = field(default_factory=Burst)
    after: Burst = field(default_factory=Burst)
    redispatched: int = 0
    detection_s: float | None = None
    alert_s: float | None = None
    recovery_s: float | None = None
    cleared_s: float | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.problems and None not in (
            self.detection_s,
            self.alert_s,
            self.recovery_s,
            self.cleared_s,
        )

    def to_json(self) -> str:
        return json.dumps({**asdict(self), "passed": self.passed}, indent=2)

    def to_markdown(self) -> str:
        def seconds(value: float | None) -> str:
            return "not reached" if value is None else f"{value:.0f} s"

        others = ", ".join(f"{host} {n}" for host, n in sorted(self.after.served_by.items()))
        lines = [
            f"# Load balancer drill {self.started_at}",
            "",
            f"- Stopped nginx on `{self.backend}` behind `{self.balancer}`; client `{self.client}`",
            f"- Failed requests while HAProxy noticed: {self.during.failed} of {self.during.sent}"
            f" ({self.redispatched} retried on another server)",
            f"- Backend out of rotation after: {seconds(self.detection_s)}",
            f"- Requests after that: {self.after.sent - self.after.failed} of {self.after.sent}"
            f" answered ({others or 'by nobody'})",
            f"- `{ALERT}` in Alertmanager after: {seconds(self.alert_s)}",
            f"- Backend back in rotation after nginx started: {seconds(self.recovery_s)}",
            f"- Alert cleared after: {seconds(self.cleared_s)}",
            *(f"- Problem: {p}" for p in self.problems),
            f"- Result: **{'PASS' if self.passed else 'FAIL'}**",
            "",
        ]
        return "\n".join(lines)


def server_stats(csv_text: str, proxy: str) -> dict[str, dict[str, str]]:
    """HAProxy's stats CSV, as {server: row} for one proxy; the header line starts with '# '."""
    rows = csv.DictReader(io.StringIO(csv_text.removeprefix("# ")))
    return {r["svname"]: r for r in rows if r.get("pxname") == proxy}


class LbDrill:
    def __init__(
        self,
        hosts: Hosts,
        settings: LbDrillSettings,
        alert: AlertWait,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = time.sleep,
    ) -> None:
        self._balancer_name, self._balancer = hosts.balancer
        self._backend_name, self._backend = hosts.backend
        self._client_name, self._client = hosts.client
        self._s = settings
        self._alert = alert
        self._clock = clock
        self._sleep = sleep
        self.report = LbDrillReport(
            started_at=datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            balancer=self._balancer_name,
            backend=self._backend_name,
            client=self._client_name,
        )

    def _stats(self) -> dict[str, dict[str, str]]:
        result = self._balancer.run(f"curl -fsS -m 5 {shlex.quote(self._s.stats_url)}")
        if not result.ok:
            raise LbDrillError(f"{self._balancer_name}: no HAProxy stats: {result.stderr.strip()}")
        servers = server_stats(result.stdout, self._s.proxy)
        if self._backend_name not in servers:
            raise LbDrillError(f"{self._balancer_name}: {self._backend_name} is not in HAProxy")
        return servers

    def _status(self) -> str:
        return self._stats()[self._backend_name]["status"]

    def _wait_status(self, prefix: str, started: float) -> float | None:
        """Seconds from `started` until HAProxy reports the backend as `prefix` (UP or DOWN)."""
        while self._clock() - started <= self._s.state_timeout_s:
            row = self._stats()[self._backend_name]
            if row["status"] == prefix:
                # lastchg is how long ago the status changed, so this is not rounded up to a poll
                return max(0.0, self._clock() - started - float(row.get("lastchg") or 0))
            self._sleep(self._s.poll_interval_s)
        return None

    def _burst(self) -> Burst:
        url = shlex.quote(self._s.url)
        command = (
            f"for i in $(seq 1 {self._s.requests}); do "
            f"curl -s -m 2 -o /dev/null -w '%{{http_code}} %header{{x-served-by}}\\n' {url}"
            f" || true; sleep {self._s.request_gap_s:g}; done"
        )
        budget = self._s.requests * (2 + self._s.request_gap_s) + 10
        result = self._client.run(command, timeout_s=budget)
        burst = Burst()
        for line in result.stdout.splitlines():
            code, _, served_by = line.partition(" ")
            burst.sent += 1
            if code != "200" or not served_by:
                burst.failed += 1
            else:
                burst.served_by[served_by] = burst.served_by.get(served_by, 0) + 1
        if burst.sent != self._s.requests:
            raise LbDrillError(f"{self._client_name}: {burst.sent} of {self._s.requests} answered")
        return burst

    def _service(self, action: str) -> None:
        result = self._backend.run(f"sudo -n systemctl {action} {self._s.service}")
        if not result.ok:
            raise LbDrillError(
                f"{self._backend_name}: systemctl {action} {self._s.service}: "
                f"{result.stderr.strip()}"
            )

    def _wait_alert(self, step: Callable[[], float], what: str) -> float | None:
        try:
            return step()
        except MonitoringError as e:
            self.report.problems.append(f"{what}: {e}")
            return None

    def run(self) -> LbDrillReport:
        before = self._stats()
        down = sorted(n for n, row in before.items() if n != "BACKEND" and row["status"] != "UP")
        if down:
            raise LbDrillError(f"not every backend is UP before the drill: {', '.join(down)}")
        redispatched = int(before.get("BACKEND", {}).get("wredis") or 0)

        self._service("stop")
        stopped_at = self._clock()
        try:
            self._failover(stopped_at, redispatched)
        finally:
            self._service("start")
        started_at = self._clock()
        self.report.recovery_s = self._wait_status("UP", started_at)
        if self.report.recovery_s is None:
            self.report.problems.append("the backend did not return to rotation")
        else:
            self.report.cleared_s = self._wait_alert(self._alert.cleared, "alert")
        return self.report

    def _failover(self, stopped_at: float, redispatched_before: int) -> None:
        report = self.report
        report.during = self._burst()
        report.detection_s = self._wait_status("DOWN", stopped_at)
        stats = self._stats()
        report.redispatched = int(stats.get("BACKEND", {}).get("wredis") or 0) - redispatched_before
        if report.during.failed:
            report.problems.append(f"{report.during.failed} requests failed during the failover")
        if report.detection_s is None:
            report.problems.append("HAProxy kept the stopped backend in rotation")
            return
        report.after = self._burst()
        if report.after.failed or self._backend_name in report.after.served_by:
            report.problems.append(
                "requests after the failover failed or reached the stopped server"
            )
        delivered = self._wait_alert(self._alert.delivered, "alert")
        report.alert_s = None if delivered is None else self._clock() - stopped_at

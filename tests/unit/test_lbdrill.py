from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
import yaml
from fakes import FakeMonitoringStack
from helpers import FIXTURES, ROOT, FakeRunner, fail, ok

from msptools import lbdrill
from msptools.errors import RemoteError
from msptools.monitoring import AlertWait, MonitoringClient
from msptools.ssh import CommandResult

EXPECTED: dict[str, Any] = yaml.safe_load(
    (ROOT / "tests" / "monitoring" / "expected.yml").read_text(encoding="utf-8")
)
STATS_HEADER = "# pxname,svname,qcur,status,wredis,lastchg,"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self._actions: list[tuple[float, Callable[[], object]]] = []

    def __call__(self) -> float:
        return self.now

    def at(self, when: float, action: Callable[[], object]) -> None:
        self._actions.append((when, action))

    def sleep(self, seconds: float) -> None:
        self.advance(seconds)

    def advance(self, seconds: float) -> None:
        self.now += seconds
        due = [a for a in self._actions if a[0] <= self.now]
        self._actions = [a for a in self._actions if a[0] > self.now]
        for _, action in due:
            action()


class Site:
    """HAProxy in front of app1 and app2, a client, and the monitoring that watches them.

    HAProxy notices a stopped server `detect_s` after it stops and a started one `rise_s`
    after it starts; without redispatch every other request during that window fails.
    """

    def __init__(self, *, redispatch: bool = True, detect_s: float | None = 2.0) -> None:
        self.clock = FakeClock()
        self.redispatch = redispatch
        self.detect_s = detect_s
        # a stopped server that keeps answering, as when something else listens on its port
        self.zombie = False
        self.rise_s = 4.0
        self.running = True
        self.changed_at = -3600.0
        self.redispatched = 0
        self.actions: list[str] = []
        self.client_down = False
        self.monitoring = FakeMonitoringStack(EXPECTED)

    def _haproxy_status(self) -> str:
        since = self.clock.now - self.changed_at
        if not self.running and self.detect_s is not None and since >= self.detect_s:
            return "DOWN"
        if self.running and since >= self.rise_s:
            return "UP"
        return "DOWN 1/2" if self.running else "UP 1/2"

    def stats(self) -> str:
        status = self._haproxy_status()
        # seconds since HAProxy changed the status, whole seconds as HAProxy reports them
        changed = self.changed_at
        if status == "DOWN" and self.detect_s is not None:
            changed += self.detect_s
        elif status == "UP":
            changed += self.rise_s
        lastchg = int(self.clock.now - changed)
        return "\n".join(
            [
                STATS_HEADER,
                "web,FRONTEND,,,0,,",
                f"apps,sitea-app1,0,{status},0,{lastchg},",
                "apps,sitea-app2,0,UP,0,9999,",
                f"apps,BACKEND,0,UP,{self.redispatched},9999,",
                "",
            ]
        )

    def backend(self, command: str) -> CommandResult:
        action = command.split()[-2]
        self.actions.append(action)
        self.running = action == "start"
        self.changed_at = self.clock.now
        return ok(command)

    def balancer(self, command: str) -> CommandResult:
        assert command == "curl -fsS -m 5 'http://127.0.0.1:8405/stats;csv'", command
        return ok(command, self.stats())

    def client(self, command: str) -> CommandResult:
        if self.client_down:
            raise RemoteError("sitea-pc: ssh failed: timed out")
        assert "http://10.20.20.10/" in command
        lines = []
        for i in range(40):
            self.clock.advance(0.1)
            noticed = self._haproxy_status() == "DOWN"
            if self.zombie and i % 2:
                lines.append("200 sitea-app1")
            elif self.running or noticed or i % 2:
                lines.append(f"200 sitea-app{2 if not self.running or i % 2 else 1}")
            elif self.redispatch:
                self.redispatched += 1
                lines.append("200 sitea-app2")
            else:
                lines.append("503 ")
        return ok(command, "\n".join(lines) + "\n")

    def alert_arrives_after(self, seconds: float) -> None:
        labels = {"host": "sitea-lb", "proxy": "apps"}
        self.clock.at(seconds, lambda: self.monitoring.fire(lbdrill.ALERT, labels))
        self.clock.at(seconds, lambda: self.monitoring.deliver(lbdrill.ALERT, labels))

    def drill(self, timeout_s: float = 300) -> lbdrill.LbDrill:
        client = MonitoringClient(self.monitoring.client(), "172.30.30.12")
        alert = AlertWait(
            client,
            lbdrill.ALERT,
            {"host": "sitea-lb"},
            timeout_s=timeout_s,
            clock=self.clock,
            sleep=self.clock.sleep,
        )
        hosts = lbdrill.Hosts(
            ("sitea-lb", FakeRunner(self.balancer)),
            ("sitea-app1", FakeRunner(self.backend)),
            ("sitea-pc", FakeRunner(self.client)),
        )
        settings = lbdrill.LbDrillSettings(url="http://10.20.20.10/")
        return lbdrill.LbDrill(hosts, settings, alert, clock=self.clock, sleep=self.clock.sleep)


def _clear_when_back(site: Site) -> None:
    """The alert clears 30 s after the backend is back in rotation."""
    original = site.backend

    def backend(command: str) -> CommandResult:
        result = original(command)
        if command.endswith("start nginx"):
            site.clock.at(site.clock.now + 30, site.monitoring.alerts.clear)
        return result

    site.backend = backend  # type: ignore[method-assign]


def test_nobody_notices_and_the_msp_does() -> None:
    site = Site()
    site.alert_arrives_after(150)
    _clear_when_back(site)

    report = site.drill().run()

    assert report.passed, report.problems
    assert site.actions == ["stop", "start"]
    assert (report.during.sent, report.during.failed) == (40, 0)
    assert report.redispatched > 0
    # measured from HAProxy's own change time, not from when the drill looked
    assert report.detection_s == pytest.approx(2, abs=0.5)
    assert report.after.served_by == {"sitea-app2": 40}
    assert report.alert_s == pytest.approx(150, abs=10)
    assert report.recovery_s == pytest.approx(4, abs=1)
    assert report.cleared_s is not None
    markdown = report.to_markdown()
    assert "Failed requests while HAProxy noticed: 0 of 40" in markdown
    assert "**PASS**" in markdown


def test_client_errors_without_redispatch_fail_the_drill() -> None:
    site = Site(redispatch=False)
    site.alert_arrives_after(150)
    _clear_when_back(site)

    report = site.drill().run()

    assert not report.passed
    assert report.during.failed > 0
    assert f"{report.during.failed} requests failed during the failover" in report.problems


def test_a_backend_haproxy_never_takes_out_fails_and_is_started_again() -> None:
    site = Site(detect_s=None)

    report = site.drill().run()

    assert not report.passed
    assert "HAProxy kept the stopped backend in rotation" in report.problems
    assert site.actions == ["stop", "start"]
    assert report.alert_s is None
    assert "not reached" in report.to_markdown()


def test_a_stopped_server_that_still_answers_fails_the_drill() -> None:
    site = Site()
    site.zombie = True
    site.alert_arrives_after(150)
    _clear_when_back(site)

    report = site.drill().run()

    assert not report.passed
    assert "requests after the failover failed or reached the stopped server" in report.problems


def test_an_alert_that_never_arrives_fails_the_drill() -> None:
    site = Site()
    report = site.drill(timeout_s=60).run()

    assert not report.passed
    assert any("did not reach Alertmanager" in p for p in report.problems)


def test_a_degraded_pool_is_not_drilled() -> None:
    site = Site()
    site.running = False
    site.changed_at = -100
    with pytest.raises(lbdrill.LbDrillError, match="not every backend is UP"):
        site.drill().run()
    assert site.actions == []


def test_nginx_is_started_again_when_the_drill_breaks() -> None:
    site = Site()
    site.client_down = True
    with pytest.raises(RemoteError):
        site.drill().run()
    assert site.actions == ["stop", "start"]


@pytest.mark.parametrize(
    ("balancer", "message"),
    [
        (lambda c: fail(c, "curl: (7) Failed to connect"), "no HAProxy stats"),
        (lambda c: ok(c, f"{STATS_HEADER}\napps,sitea-app2,0,UP,0,1,\n"), "is not in HAProxy"),
    ],
)
def test_stats_problems_stop_the_drill_before_anything_is_stopped(
    balancer: Callable[[str], CommandResult], message: str
) -> None:
    site = Site()
    drill = site.drill()
    drill._balancer = FakeRunner(balancer)
    with pytest.raises(lbdrill.LbDrillError, match=message):
        drill.run()
    assert site.actions == []


def test_real_haproxy_stats() -> None:
    text = (FIXTURES / "haproxy" / "stats-app1-down.csv").read_text(encoding="utf-8")
    servers = lbdrill.server_stats(text, "apps")
    assert set(servers) == {"sitea-app1", "sitea-app2", "BACKEND"}
    assert servers["sitea-app1"]["status"] == "DOWN"
    assert int(servers["sitea-app1"]["lastchg"]) >= 0
    assert servers["BACKEND"]["wredis"].isdigit()

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fakes import FakeMonitoringStack
from helpers import ROOT

from msptools import monitoring as mon
from msptools.errors import ApiError, ConfigError, RemoteError

EXPECTED_FILE = ROOT / "tests" / "monitoring" / "expected.yml"
EXPECTED: dict[str, Any] = yaml.safe_load(EXPECTED_FILE.read_text(encoding="utf-8"))


class FakeClock:
    """Time moves only when the code under test sleeps; actions run once their time comes."""

    def __init__(self) -> None:
        self.now = 0.0
        self._actions: list[tuple[float, Callable[[], object]]] = []

    def __call__(self) -> float:
        return self.now

    def at(self, when: float, action: Callable[[], object]) -> None:
        self._actions.append((when, action))

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        due = [a for a in self._actions if a[0] <= self.now]
        self._actions = [a for a in self._actions if a[0] > self.now]
        for _, action in due:
            action()


def _client(stack: FakeMonitoringStack, password: str = "grafana-pw") -> mon.MonitoringClient:
    return mon.MonitoringClient(stack.client(), "172.30.30.12", ("admin", password))


def _check(stack: FakeMonitoringStack, clock: FakeClock | None = None) -> mon.HealthReport:
    clock = clock or FakeClock()
    expect = mon.load_expectations(EXPECTED_FILE)
    return mon.check_healthy(_client(stack), expect, 60, clock=clock, sleep=clock.sleep)


def test_healthy_lab_passes_and_is_reported() -> None:
    report = _check(FakeMonitoringStack(EXPECTED))

    assert report.jobs == dict.fromkeys(EXPECTED["jobs"], 1)
    assert report.alert_rules == len(EXPECTED["alerts"])
    markdown = report.to_markdown()
    assert f"Scrape targets up: {len(EXPECTED['jobs'])}" in markdown
    assert "dashboard 'MSP fleet' provisioned" in markdown
    assert "Alerts pending or firing: none" in markdown


def test_a_target_that_comes_up_while_waiting_is_fine() -> None:
    stack = FakeMonitoringStack(EXPECTED)
    stack.targets[1].update(health="unknown", lastError="")
    clock = FakeClock()
    clock.at(15, lambda: stack.targets[1].update(health="up"))

    report = _check(stack, clock)

    assert report.waited_s == pytest.approx(15)


@pytest.mark.parametrize(
    ("breakage", "message"),
    [
        (
            lambda s: s.targets[2].update(health="down", lastError="connection refused"),
            "target haproxy haproxy-1: connection refused",
        ),
        (lambda s: s.targets.pop(0), "job prometheus has no targets"),
        (lambda s: s.missing_series.add('pg_up{job="postgres"}'), "PostgresDown reads pg_up"),
        (lambda s: s.rules.pop(0), "alert rule SiteTunnelDown is not loaded"),
        (
            lambda s: s.rules.append({"name": "Extra", "health": "ok"}),
            "alert rule Extra has no expected series listed",
        ),
        (
            lambda s: s.rules[0].update(health="err", lastError="vector cannot contain metrics"),
            "SiteTunnelDown fails to evaluate: vector cannot contain metrics",
        ),
        (
            lambda s: s.fire("DiskSpaceLow", {"host": "hq-mon"}, state="pending"),
            "alert DiskSpaceLow pending (host=hq-mon)",
        ),
    ],
)
def test_problems_are_waited_out_then_listed(breakage: Any, message: str) -> None:
    stack = FakeMonitoringStack(EXPECTED)
    breakage(stack)
    with pytest.raises(mon.MonitoringError, match="not healthy after 60 s") as caught:
        _check(stack)
    assert message in str(caught.value)


@pytest.mark.parametrize(
    ("breakage", "message"),
    [
        (lambda s: s.alertmanagers.clear(), "no active Alertmanager"),
        (lambda s: s.grafana.update(database="failing"), "Grafana database is not ok"),
        (lambda s: s.dashboard["meta"].update(provisioned=False), "is not provisioned"),
    ],
)
def test_alerting_path_and_grafana_are_checked(breakage: Any, message: str) -> None:
    stack = FakeMonitoringStack(EXPECTED)
    breakage(stack)
    with pytest.raises(mon.MonitoringError, match=message):
        _check(stack)


def test_wrong_grafana_password_is_an_api_error() -> None:
    stack = FakeMonitoringStack(EXPECTED)
    expect = mon.load_expectations(EXPECTED_FILE)
    with pytest.raises(ApiError, match="HTTP 401"):
        mon.check_healthy(_client(stack, "wrong"), expect, 5)


def _wait(stack: FakeMonitoringStack, clock: FakeClock, timeout_s: float = 120) -> mon.AlertWait:
    return mon.AlertWait(
        _client(stack),
        "PostgresDown",
        {"host": "sitea-db1"},
        timeout_s=timeout_s,
        clock=clock,
        sleep=clock.sleep,
    )


def test_alert_counts_as_delivered_once_alertmanager_holds_it() -> None:
    stack = FakeMonitoringStack(EXPECTED)
    clock = FakeClock()
    labels = {"host": "sitea-db1", "severity": "critical"}
    clock.at(60, lambda: stack.fire("PostgresDown", labels))
    clock.at(90, lambda: stack.deliver("PostgresDown", labels))
    # the same alert for another host proves nothing
    stack.fire("PostgresDown", {"host": "sitea-db2"})
    stack.deliver("PostgresDown", {"host": "sitea-db2"})

    assert _wait(stack, clock).delivered() == pytest.approx(90)


def test_alert_that_never_fires_times_out_with_what_prometheus_has() -> None:
    stack = FakeMonitoringStack(EXPECTED)
    stack.fire("PostgresDown", {"host": "sitea-db1"}, state="pending")
    clock = FakeClock()
    with pytest.raises(mon.MonitoringError) as caught:
        _wait(stack, clock, timeout_s=30).delivered()
    text = str(caught.value)
    assert "PostgresDown{host=sitea-db1} did not reach Alertmanager within 30 s" in text
    assert "PostgresDown pending (host=sitea-db1)" in text


def test_alert_clears() -> None:
    stack = FakeMonitoringStack(EXPECTED)
    stack.fire("PostgresDown", {"host": "sitea-db1"})
    clock = FakeClock()
    clock.at(20, stack.alerts.clear)

    assert _wait(stack, clock).cleared() == pytest.approx(20)


@pytest.mark.parametrize(
    ("reply", "error", "message"),
    [
        (httpx.Response(503, text="unavailable"), ApiError, "HTTP 503"),
        (httpx.Response(200, text="<html>"), ApiError, "not JSON"),
        (httpx.Response(200, json={"status": "error", "error": "bad"}), ApiError, "bad"),
    ],
)
def test_bad_replies_are_errors(
    reply: httpx.Response, error: type[Exception], message: str
) -> None:
    http = httpx.Client(transport=httpx.MockTransport(lambda request: reply))
    with pytest.raises(error, match=message):
        mon.MonitoringClient(http, "10.0.0.1").targets()


def test_unreachable_monitoring_host_is_a_remote_error() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    http = httpx.Client(transport=httpx.MockTransport(refuse))
    with pytest.raises(RemoteError, match=r"GET http://10\.0\.0\.1:9093/api/v2/alerts"):
        mon.MonitoringClient(http, "10.0.0.1").alertmanager_alerts()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("jobs: [node]\ndashboard: d\nalerts: {A: ['up{job=\"x\"} == 0']}\n", "single PromQL"),
        ("jobs: []\ndashboard: d\nalerts: {A: [up]}\n", "at least 1"),
        ("jobs: [node]\ndashboard: d\nalerts: {A: []}\n", "at least 1"),
        ("jobs: [node]\ndashboard: 'a b'\nalerts: {A: [up]}\n", "pattern"),
        ("jobs: [node\n", "while parsing"),
    ],
)
def test_bad_expectations(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "expected.yml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        mon.load_expectations(path)


def test_missing_expectations_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read expectations"):
        mon.load_expectations(tmp_path / "nope.yml")

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml
from fakes import Cluster, FakeMonitoringStack
from helpers import ROOT

from msptools.drill import Drill, DrillError, DrillSettings
from msptools.monitoring import AlertWait, MonitoringClient

EXPECTED: dict[str, Any] = yaml.safe_load(
    (ROOT / "tests" / "monitoring" / "expected.yml").read_text(encoding="utf-8")
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _drill(cluster: Cluster, clock: FakeClock | None = None) -> Drill:
    clock = clock or FakeClock()
    settings = DrillSettings(replication_timeout_s=5, promotion_timeout_s=5)
    return Drill(
        ("db1", cluster.runner("db1")),
        ("db2", cluster.runner("db2")),
        settings,
        clock=clock,
        sleep=clock.sleep,
    )


def test_successful_failover() -> None:
    cluster = Cluster()
    report = _drill(cluster).run()

    assert report.passed
    assert report.marker_survived
    assert report.write_after_failover
    assert cluster.running["db1"] is False
    assert cluster.recovery["db2"] is False
    assert "after-failover" in cluster.rows["db2"]
    assert json.loads(report.to_json())["passed"] is True
    markdown = report.to_markdown()
    assert "**PASS**" in markdown
    assert "Stopped postgresql@17-main on db1" in markdown


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        (lambda c: c.recovery.update(db1=True), "db1 is not a primary"),
        (lambda c: c.recovery.update(db2=False), "db2 is not a replica"),
        (lambda c: setattr(c, "replicating", False), "no streaming replica"),
    ],
)
def test_preflight_refuses_unsafe_state(setup: object, message: str) -> None:
    cluster = Cluster()
    assert callable(setup)
    setup(cluster)
    with pytest.raises(DrillError, match=message):
        _drill(cluster).run()
    assert cluster.running["db1"] is True


def test_marker_that_never_replicates_times_out_before_anything_is_stopped() -> None:
    cluster = Cluster()
    drill = _drill(cluster)
    drill.preflight()
    cluster.replicating = False
    clock = FakeClock()
    drill = _drill(cluster, clock)
    drill.preflight = lambda: None  # type: ignore[method-assign]
    with pytest.raises(DrillError, match="timed out after 5s waiting for the marker"):
        drill.run()
    assert cluster.running["db1"] is True


def test_marker_table_not_yet_on_the_replica_is_waited_for() -> None:
    cluster = Cluster()
    cluster.replica_lag_reads = 3
    report = _drill(cluster).run()
    assert report.passed
    assert report.replication_delay_s > 0


def test_failed_promotion_is_reported() -> None:
    cluster = Cluster(promote_works=False)
    with pytest.raises(DrillError, match="db2: promote failed: server is not in standby mode"):
        _drill(cluster).run()


def test_settings_derive_unit_name() -> None:
    assert DrillSettings(cluster="16/prod").unit == "postgresql@16-prod"


def _with_alert(stack: FakeMonitoringStack, clock: FakeClock, timeout_s: float = 120) -> Drill:
    alert = AlertWait(
        MonitoringClient(stack.client(), "172.30.30.12"),
        "PostgresDown",
        {"host": "db1"},
        timeout_s=timeout_s,
        clock=clock,
        sleep=clock.sleep,
    )
    settings = DrillSettings(replication_timeout_s=5, promotion_timeout_s=5, alert=alert)
    cluster = Cluster()
    return Drill(
        ("db1", cluster.runner("db1")),
        ("db2", cluster.runner("db2")),
        settings,
        clock=clock,
        sleep=clock.sleep,
    )


def test_the_loss_must_reach_alertmanager() -> None:
    stack = FakeMonitoringStack(EXPECTED)
    stack.fire("PostgresDown", {"host": "db1", "severity": "critical"})
    stack.deliver("PostgresDown", {"host": "db1", "severity": "critical"})

    report = _with_alert(stack, FakeClock()).run()

    assert report.passed
    assert report.alert == "PostgresDown"
    assert report.alert_s is not None
    assert "`PostgresDown` in Alertmanager after:" in report.to_markdown()


def test_a_loss_nobody_hears_about_fails_the_drill() -> None:
    stack = FakeMonitoringStack(EXPECTED)

    report = _with_alert(stack, FakeClock(), timeout_s=30).run()

    assert not report.passed
    assert report.marker_survived
    assert "did not reach Alertmanager within 30 s" in report.alert_error
    assert "`PostgresDown` in Alertmanager: NO" in report.to_markdown()

"""Check the running monitoring stack through the APIs an operator's browser would use.

The healthy check asks Prometheus whether every scrape target is up, whether every alert
rule reads series that exist (a misspelt metric would otherwise leave its alert silent for
good) and whether anything is pending or firing; it then asks whether Prometheus hands alerts
to Alertmanager and whether Grafana serves the provisioned dashboard. The drills use the same
client to wait for the alert that the failure they cause must raise.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Annotated, Any

import httpx
import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from msptools.errors import ApiError, ConfigError, MspToolsError, RemoteError

PROMETHEUS_PORT = 9090
ALERTMANAGER_PORT = 9093
GRAFANA_PORT = 3000
POLL_INTERVAL_S = 5.0

Clock = Callable[[], float]
Sleep = Callable[[float], None]

_SELECTOR = re.compile(r"^[A-Za-z_:][A-Za-z0-9_:]*(\{[^{}]*\})?$")


class MonitoringError(MspToolsError):
    """The monitoring stack is not in the state the check requires; the message says why."""


def _selector(value: str) -> str:
    if not _SELECTOR.match(value):
        raise ValueError(f"not a single PromQL series selector: {value!r}")
    return value


Selector = Annotated[str, AfterValidator(_selector)]


class Expectations(BaseModel):
    """What the healthy lab must show (tests/monitoring/expected.yml)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    jobs: Annotated[list[str], Field(min_length=1)]
    dashboard: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,40}$")]
    alerts: Annotated[
        dict[str, Annotated[list[Selector], Field(min_length=1)]], Field(min_length=1)
    ]


def load_expectations(path: Path) -> Expectations:
    try:
        return Expectations.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except OSError as e:
        raise ConfigError(f"{path}: cannot read expectations: {e.strerror}") from e
    except (yaml.YAMLError, ValidationError) as e:
        raise ConfigError(f"{path}: {e}") from e


@dataclass(frozen=True, slots=True)
class Alert:
    name: str
    state: str
    labels: Mapping[str, str]

    def matches(self, name: str, labels: Mapping[str, str]) -> bool:
        return self.name == name and all(self.labels.get(k) == v for k, v in labels.items())

    def __str__(self) -> str:
        extra = ", ".join(
            f"{k}={v}" for k, v in sorted(self.labels.items()) if k not in {"alertname"}
        )
        return f"{self.name} {self.state} ({extra})"


class MonitoringClient:
    """Prometheus, Alertmanager and Grafana on the monitoring host."""

    def __init__(
        self, http: httpx.Client, host: str, grafana_auth: tuple[str, str] | None = None
    ) -> None:
        self._http = http
        self._host = host
        self._grafana_auth = grafana_auth

    def _get(
        self,
        port: int,
        path: str,
        params: Mapping[str, str] | None = None,
        *,
        grafana: bool = False,
    ) -> Any:
        url = f"http://{self._host}:{port}{path}"
        auth = self._grafana_auth if grafana and self._grafana_auth else None
        try:
            response = self._http.get(url, params=params, auth=auth)
        except httpx.HTTPError as e:
            raise RemoteError(f"GET {url}: {type(e).__name__}: {e}") from e
        if response.status_code != 200:
            raise ApiError(f"GET {url}: HTTP {response.status_code}: {response.text[:300]}")
        try:
            return response.json()
        except ValueError as e:
            raise ApiError(f"GET {url}: response is not JSON: {response.text[:200]}") from e

    def _prometheus(self, path: str, params: Mapping[str, str] | None = None) -> Any:
        reply = self._get(PROMETHEUS_PORT, path, params)
        if not isinstance(reply, dict) or reply.get("status") != "success":
            raise ApiError(f"Prometheus {path}: {str(reply)[:300]}")
        return reply["data"]

    def targets(self) -> list[dict[str, Any]]:
        data = self._prometheus("/api/v1/targets", {"state": "active"})
        return list(data["activeTargets"])

    def series_count(self, selector: str) -> int:
        data = self._prometheus("/api/v1/query", {"query": f"count({selector})"})
        result = data["result"]
        return int(float(result[0]["value"][1])) if result else 0

    def alert_rules(self) -> list[dict[str, Any]]:
        data = self._prometheus("/api/v1/rules", {"type": "alert"})
        return [rule for group in data["groups"] for rule in group["rules"]]

    def alerts(self) -> list[Alert]:
        data = self._prometheus("/api/v1/alerts")
        return [
            Alert(a["labels"]["alertname"], a["state"], dict(a["labels"])) for a in data["alerts"]
        ]

    def alertmanagers(self) -> list[str]:
        data = self._prometheus("/api/v1/alertmanagers")
        return [str(a["url"]) for a in data["activeAlertmanagers"]]

    def alertmanager_alerts(self) -> list[Alert]:
        """Alerts Alertmanager holds and has not resolved."""
        reply = self._get(ALERTMANAGER_PORT, "/api/v2/alerts")
        if not isinstance(reply, list):
            raise ApiError(f"Alertmanager /api/v2/alerts: {str(reply)[:300]}")
        return [
            Alert(a["labels"]["alertname"], a["status"]["state"], dict(a["labels"])) for a in reply
        ]

    def grafana_health(self) -> dict[str, Any]:
        reply = self._get(GRAFANA_PORT, "/api/health")
        if not isinstance(reply, dict):
            raise ApiError(f"Grafana /api/health: {str(reply)[:300]}")
        return reply

    def grafana_dashboard(self, uid: str) -> dict[str, Any]:
        reply = self._get(GRAFANA_PORT, f"/api/dashboards/uid/{uid}", grafana=True)
        if not isinstance(reply, dict) or not isinstance(reply.get("dashboard"), dict):
            raise ApiError(f"Grafana dashboard {uid}: {str(reply)[:300]}")
        return reply


def _problems(client: MonitoringClient, expect: Expectations) -> tuple[list[str], Counter[str]]:
    """Everything that is not yet as expected, and the number of targets per job."""
    problems: list[str] = []
    targets = client.targets()
    jobs = Counter(str(t["labels"].get("job", "")) for t in targets)
    for t in targets:
        if t.get("health") != "up":
            labels = t["labels"]
            reason = t.get("lastError") or "not scraped yet"
            problems.append(f"target {labels.get('job')} {labels.get('instance')}: {reason}")
    problems.extend(f"job {job} has no targets" for job in expect.jobs if jobs[job] == 0)

    rules = client.alert_rules()
    loaded = {str(r["name"]) for r in rules}
    problems.extend(f"alert rule {n} is not loaded" for n in sorted(set(expect.alerts) - loaded))
    problems.extend(
        f"alert rule {n} has no expected series listed" for n in sorted(loaded - set(expect.alerts))
    )
    problems.extend(
        f"alert rule {r['name']} fails to evaluate: {r.get('lastError')}"
        for r in rules
        if r.get("health") == "err"
    )
    for name, selectors in expect.alerts.items():
        problems.extend(
            f"alert rule {name} reads {s}, which has no series"
            for s in selectors
            if client.series_count(s) == 0
        )
    problems.extend(f"alert {a}" for a in client.alerts() if a.state in {"pending", "firing"})
    return problems, jobs


@dataclass
class HealthReport:
    jobs: dict[str, int] = field(default_factory=dict)
    alert_rules: int = 0
    alertmanagers: list[str] = field(default_factory=list)
    grafana_version: str = ""
    dashboard: str = ""
    waited_s: float = 0.0

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    def to_markdown(self) -> str:
        targets = sum(self.jobs.values())
        per_job = ", ".join(f"{job} {count}" for job, count in sorted(self.jobs.items()))
        return "\n".join(
            [
                "# Monitoring check",
                "",
                f"- Scrape targets up: {targets} ({per_job})",
                f"- Alert rules loaded, each reading live series: {self.alert_rules}",
                "- Alerts pending or firing: none",
                f"- Prometheus sends alerts to: {', '.join(self.alertmanagers)}",
                f"- Grafana {self.grafana_version}: dashboard '{self.dashboard}' provisioned",
                f"- Healthy after waiting {self.waited_s:.0f} s",
                "",
            ]
        )


def check_healthy(
    client: MonitoringClient,
    expect: Expectations,
    timeout_s: float,
    *,
    clock: Clock = time.monotonic,
    sleep: Sleep = time.sleep,
) -> HealthReport:
    """Wait until targets, rules and alerts are as expected, then check the rest once."""
    started = clock()
    while True:
        problems, jobs = _problems(client, expect)
        if not problems:
            break
        if clock() - started > timeout_s:
            listed = "\n  ".join(problems)
            raise MonitoringError(f"not healthy after {timeout_s:g} s:\n  {listed}")
        sleep(POLL_INTERVAL_S)
    report = HealthReport(jobs=dict(jobs), alert_rules=len(expect.alerts))
    report.waited_s = clock() - started
    report.alertmanagers = client.alertmanagers()
    if not report.alertmanagers:
        raise MonitoringError("Prometheus has no active Alertmanager to send alerts to")
    health = client.grafana_health()
    if health.get("database") != "ok":
        raise MonitoringError(f"Grafana database is not ok: {health}")
    report.grafana_version = str(health.get("version", ""))
    dashboard = client.grafana_dashboard(expect.dashboard)
    report.dashboard = str(dashboard["dashboard"].get("title", expect.dashboard))
    if not dashboard.get("meta", {}).get("provisioned"):
        raise MonitoringError(f"Grafana dashboard {expect.dashboard} is not provisioned")
    return report


@dataclass(frozen=True, slots=True)
class AlertWait:
    """Waits for one alert; the drills hold one and call it at the right moment."""

    client: MonitoringClient
    name: str
    labels: Mapping[str, str]
    timeout_s: float = 240.0
    clock: Clock = time.monotonic
    sleep: Sleep = time.sleep

    def _describe(self) -> str:
        labels = ", ".join(f"{k}={v}" for k, v in sorted(self.labels.items()))
        return f"{self.name}{{{labels}}}"

    def _poll(self, done: Callable[[], bool], what: str) -> float:
        started = self.clock()
        while not done():
            if self.clock() - started > self.timeout_s:
                seen = ", ".join(str(a) for a in self.client.alerts()) or "no alerts"
                raise MonitoringError(
                    f"{self._describe()} {what} within {self.timeout_s:g} s; Prometheus has {seen}"
                )
            self.sleep(POLL_INTERVAL_S)
        return self.clock() - started

    def delivered(self) -> float:
        """Seconds until Prometheus fires the alert and Alertmanager holds it."""

        def done() -> bool:
            firing = any(
                a.state == "firing" and a.matches(self.name, self.labels)
                for a in self.client.alerts()
            )
            return firing and any(
                a.matches(self.name, self.labels) for a in self.client.alertmanager_alerts()
            )

        return self._poll(done, "did not reach Alertmanager")

    def cleared(self) -> float:
        """Seconds until Prometheus no longer has the alert pending or firing."""
        return self._poll(
            lambda: not any(a.matches(self.name, self.labels) for a in self.client.alerts()),
            "did not clear",
        )


def build_http(timeout_s: float = 10.0) -> httpx.Client:
    return httpx.Client(timeout=timeout_s)

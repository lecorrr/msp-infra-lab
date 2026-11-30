"""In-memory stand-ins for OPNsense and a PostgreSQL pair, shared by several test modules."""

from __future__ import annotations

import base64
import json
import os
import re
import shlex
import subprocess
import uuid
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import httpx
from helpers import FIXTURES, FakeRunner, fail, ok, required_tool

from msptools import opnsense
from msptools.ssh import CommandResult

OPTION_FIELDS = {
    "action": ["pass", "block", "reject"],
    "direction": ["in", "out"],
    "ipprotocol": ["inet", "inet6", "inet46"],
    "rr": ["A", "AAAA", "MX", "TXT"],
}


def _render(fields: dict[str, str], relations: dict[str, dict[str, str]]) -> dict[str, Any]:
    """Shape a stored record like OPNsense's get_* responses."""
    out: dict[str, Any] = {}
    for key, value in fields.items():
        if key in OPTION_FIELDS:
            out[key] = {
                opt: {"value": opt, "selected": int(opt == value)} for opt in OPTION_FIELDS[key]
            }
        elif key in relations:
            chosen = set(value.split(",")) if value else set()
            out[key] = {
                k: {"value": v, "selected": int(k in chosen)} for k, v in relations[key].items()
            }
        else:
            out[key] = value
    return out


class FakeOpnsense:
    """The REST API of a firewall whose interfaces have already been assigned."""

    def __init__(self) -> None:
        # what interfaces/assignment/search_item returns after configure_interfaces
        self.interfaces = {
            "lan": {"identifier": "lan", "if": "vtnet0", "descr": "LAN"},
            "wan": {"identifier": "wan", "if": "vtnet1", "descr": "WAN"},
            "opt1": {"identifier": "opt1", "if": "vtnet2", "descr": "SITEB_LAN"},
        }
        self.tables: dict[str, dict[str, dict[str, str]]] = {
            "route": {},
            "gateway": {},
            "client": {},
            "server": {},
            "rule": {},
            "forward": {},
            "host": {},
        }
        self.tables["rule"]["u-legacy"] = {
            "description": "Allow LAN to any",
            "interface": "lan",
            "action": "pass",
        }
        self.general = {"enabled": "0"}
        # Unbound is on in a fresh install
        self.unbound_general = {"enabled": "1", "port": "53"}
        self.applied: list[str] = []
        # every write and reconfigure in order, e.g. "add route", "routes/routes/reconfigure"
        self.events: list[str] = []
        self.failing_service: str | None = None
        # path -> reply, for answers OPNsense should not give
        self.overrides: dict[str, Any] = {}
        self.read_timeouts: dict[str, float | None] = {}
        self.writes = 0

    def _relations(self) -> dict[str, dict[str, str]]:
        return {"peers": {u: r["name"] for u, r in self.tables["client"].items()}}

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/")
        self.read_timeouts[path] = request.extensions["timeout"]["read"]
        body = json.loads(request.content) if request.content else {}
        reply = self._route(request.method, path, body)
        if reply is None:
            return httpx.Response(404, text="not found")
        return httpx.Response(200, json=reply)

    def _route(self, method: str, path: str, body: dict[str, Any]) -> Any:
        if path in self.overrides:
            return self.overrides[path]
        # each controller answers in its own shape, as OPNsense 26.7 does
        services = {
            "routes/routes/reconfigure": {"status": "ok"},
            "routing/settings/reconfigure": {"status": "ok"},
            "wireguard/service/reconfigure": {"result": "ok"},
            "firewall/filter/apply": {"status": "OK\n"},
            "unbound/service/reconfigure": {"status": "ok"},
        }
        if path in services:
            self.applied.append(path)
            self.events.append(path)
            if path == self.failing_service:
                return {"status": "error reloading routes (exit 1)"}
            return services[path]
        settings: dict[str, Callable[[], Any]] = {
            "interfaces/assignment/search_item": lambda: {
                "rows": [{"uuid": k, **v} for k, v in self.interfaces.items()]
            },
            "wireguard/general/get": lambda: {"general": dict(self.general)},
            "wireguard/general/set": lambda: self._save(self.general, body["general"], "wireguard"),
            "unbound/settings/get": lambda: {
                "unbound": {"general": dict(self.unbound_general), "hosts": {"host": {}}}
            },
            "unbound/settings/set": lambda: self._save(
                self.unbound_general, body["unbound"]["general"], "unbound"
            ),
        }
        if path in settings:
            return settings[path]()
        return self._crud(path, body)

    def _save(self, store: dict[str, str], values: dict[str, str], name: str) -> Any:
        store.update(values)
        self.writes += 1
        self.events.append(f"set {name}")
        return {"result": "saved"}

    def _crud(self, path: str, body: dict[str, Any]) -> Any:  # noqa: PLR0911
        # (prefix, table, wrapper, action stem); the routes API spells its actions searchroute
        tables = [
            ("routes/routes/", "route", "route", "route"),
            ("routing/settings/", "gateway", "gateway_item", "_gateway"),
            ("wireguard/client/", "client", "client", "_client"),
            ("wireguard/server/", "server", "server", "_server"),
            ("firewall/filter/", "rule", "rule", "_rule"),
            ("unbound/settings/", "forward", "dot", "_forward"),
            ("unbound/settings/", "host", "host", "_host_override"),
        ]
        for prefix, table, wrapper, stem in tables:
            if not path.startswith(prefix):
                continue
            action = path.removeprefix(prefix)
            store = self.tables[table]
            if action == f"search{stem}":
                return {"rows": [{"uuid": u, **r} for u, r in store.items()]}
            if action.startswith(f"get{stem}/"):
                return {wrapper: _render(store[action.split("/")[1]], self._relations())}
            if action == f"add{stem}":
                if "name" in body[wrapper] and body[wrapper]["name"] == "invalid-name":
                    return {"result": "failed", "validations": {f"{wrapper}.name": "bad"}}
                new_id = str(uuid.uuid4())
                store[new_id] = dict(body[wrapper])
                self.writes += 1
                self.events.append(f"add {table}")
                return {"result": "saved", "uuid": new_id}
            if action.startswith(f"set{stem}/"):
                store[action.split("/")[1]].update(body[wrapper])
                self.writes += 1
                self.events.append(f"set {table}")
                return {"result": "saved"}
            if action.startswith(f"del{stem}/"):
                del store[action.split("/")[1]]
                self.writes += 1
                self.events.append(f"delete {table}")
                return {"result": "deleted"}
        return None


# interfaces of the OPNsense nano image as vrnetlab boots it: LAN for management, WAN on DHCP
NANO_INTERFACES = {
    "lan": {"if": "vtnet0", "descr": "LAN", "enable": "1", "ipaddr": "dhcp"},
    "wan": {
        "if": "vtnet1",
        "descr": "WAN",
        "enable": "1",
        "ipaddr": "dhcp",
        "blockpriv": "1",
        "blockbogons": "1",
    },
}


def php_binary() -> str:
    return required_tool("php", "the scripts sent to OPNsense")


class FirewallShell:
    """Runs what the tools send to OPNsense with the local php, against stand-ins for its includes.

    The stand-ins in tests/fixtures/opnsense-php keep config.xml as JSON and log each OPNsense
    function the scripts call. PHP notices go to stderr, which callers can assert is empty.
    """

    def __init__(self, workdir: Path, interfaces: dict[str, dict[str, str]]) -> None:
        self._php = php_binary()
        self._config = workdir / "config.json"
        self._calls = workdir / "calls.log"
        self._config.write_text(json.dumps({"interfaces": interfaces}), encoding="utf-8")
        self._calls.write_text("", encoding="utf-8")
        self.commands: list[str] = []
        self.stderr: list[str] = []

    @property
    def interfaces(self) -> dict[str, dict[str, str]]:
        data: dict[str, dict[str, dict[str, str]]] = json.loads(self._config.read_text("utf-8"))
        return data["interfaces"]

    def set_field(self, ident: str, key: str, value: str) -> None:
        data = json.loads(self._config.read_text(encoding="utf-8"))
        data["interfaces"][ident][key] = value
        self._config.write_text(json.dumps(data), encoding="utf-8")

    def calls(self) -> list[list[Any]]:
        """OPNsense functions called since the last look."""
        lines = self._calls.read_text(encoding="utf-8").splitlines()
        self._calls.write_text("", encoding="utf-8")
        return [json.loads(line) for line in lines]

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    def run(
        self, command: str, timeout_s: float | None = None, stdin: str | None = None
    ) -> CommandResult:
        self.commands.append(command)
        argv = shlex.split(command)
        assert argv[0] == opnsense.PHP, command
        done = subprocess.run(
            [
                self._php,
                "-n",
                "-d",
                f"include_path={FIXTURES / 'opnsense-php'}",
                "-d",
                "display_errors=stderr",
                *argv[1:],
            ],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={
                **os.environ,
                "MSP_TEST_CONFIG": str(self._config),
                "MSP_TEST_CALLS": str(self._calls),
            },
        )
        self.stderr.append(done.stderr)
        return CommandResult(command, done.returncode, done.stdout, done.stderr)


SPEC: dict[str, Any] = {
    "interfaces": [
        {
            "identifier": "wan",
            "settings": {
                "ipaddr": "203.0.113.10",
                "subnet": 30,
                "gateway": "WAN_GW",
                "blockpriv": False,
                "blockbogons": False,
            },
        },
        {
            "device": "vtnet2",
            "settings": {
                "descr": "SITEB_LAN",
                "enable": True,
                "ipaddr": "10.30.10.1",
                "subnet": 24,
            },
        },
    ],
    "routes": [
        {
            "description": "msp: management network",
            "settings": {"network": "172.30.30.0/24", "gateway": "LAN_DHCP"},
        }
    ],
    "gateways": [
        {
            "name": "WAN_GW",
            "settings": {"interface": "wan", "gateway": "203.0.113.9", "defaultgw": True},
        }
    ],
    "wireguard_enabled": True,
    "wireguard_peers": [
        {
            "name": "hq",
            "settings": {
                "pubkey": "HQKEY=",
                "serveraddress": "203.0.113.2",
                "tunneladdress": ["10.255.0.0/24", "10.10.0.0/16"],
            },
        }
    ],
    "wireguard_servers": [
        {
            "name": "wg-msp",
            "settings": {"privkey": "SBKEY=", "tunneladdress": "10.255.0.3/24"},
            "peers": ["hq"],
        }
    ],
    "dns_resolver_enabled": True,
    "dns_forwarders": [
        {"description": "msp: upstream resolver", "settings": {"server": "203.0.113.1", "port": 53}}
    ],
    "dns_hosts": [
        {
            "description": "msp: siteb-pc",
            "settings": {
                "hostname": "pc",
                "domain": "siteb.internal",
                "rr": "A",
                "server": "10.30.10.50",
            },
        }
    ],
    "rules": [
        {
            "description": "msp: LAN out",
            "settings": {
                "interface": "@vtnet2",
                "action": "pass",
                "direction": "in",
                "ipprotocol": "inet",
                "source_net": "@vtnet2",
            },
        },
        {
            "description": "msp: HQ to LAN",
            "settings": {"interface": "wireguard", "action": "pass", "source_net": "10.10.0.0/16"},
        },
    ],
}


class Cluster:
    """Two PostgreSQL nodes with just enough behaviour for the drill."""

    def __init__(self, *, replicating: bool = True, promote_works: bool = True) -> None:
        self.recovery = {"db1": False, "db2": True}
        self.running = {"db1": True, "db2": True}
        self.rows: dict[str, list[str]] = {"db1": [], "db2": []}
        self.replicating = replicating
        self.promote_works = promote_works
        # Reads on the replica that fail as if the marker table had not replicated yet.
        self.replica_lag_reads = 0

    def runner(self, host: str) -> FakeRunner:
        return FakeRunner(lambda command: self._handle(host, command))

    def _handle(self, host: str, command: str) -> CommandResult:
        if "systemctl stop" in command:
            self.running[host] = False
            return ok(command)
        if "pg_ctlcluster" in command:
            if self.promote_works:
                self.recovery[host] = False
                return ok(command)
            return fail(command, "server is not in standby mode")
        if not self.running[host]:
            return fail(command, "connection refused")
        sql = shlex.split(command)[-1]
        if host == "db2" and "msp_drill" in sql and self.replica_lag_reads > 0:
            self.replica_lag_reads -= 1
            return fail(command, 'ERROR:  relation "msp_drill" does not exist')
        return ok(command, self._sql(host, sql) + "\n")

    def _sql(self, host: str, sql: str) -> str:
        if sql == "select pg_is_in_recovery()":
            return "t" if self.recovery[host] else "f"
        if "pg_stat_replication" in sql:
            return "1" if self.replicating else "0"
        if sql.startswith("create table"):
            return ""
        if sql.startswith("insert"):
            token = re.search(r"values \('([^']+)'\)", sql)
            assert token
            self.rows[host].append(token.group(1))
            if host == "db1" and self.replicating and self.recovery["db2"]:
                self.rows["db2"].append(token.group(1))
            return ""
        token = re.search(r"token = '([^']+)'", sql)
        assert token, sql
        return str(self.rows[host].count(token.group(1)))


class FakeMonitoringStack:
    """Prometheus, Alertmanager and Grafana APIs of a healthy lab, as their real replies look."""

    def __init__(self, expected: dict[str, Any], password: str = "grafana-pw") -> None:
        self.password = password
        self.targets: list[dict[str, Any]] = [
            {"labels": {"job": job, "instance": f"{job}-1"}, "health": "up", "lastError": ""}
            for job in expected["jobs"]
        ]
        self.missing_series: set[str] = set()
        self.rules: list[dict[str, Any]] = [
            {"name": name, "type": "alerting", "health": "ok", "lastError": ""}
            for name in expected["alerts"]
        ]
        self.alerts: list[dict[str, Any]] = []
        self.am_alerts: list[dict[str, Any]] = []
        self.alertmanagers = [{"url": "http://localhost:9093/api/v2/alerts"}]
        self.grafana = {"database": "ok", "version": "12.3.0"}
        self.dashboard: dict[str, Any] = {
            "dashboard": {"uid": expected["dashboard"], "title": "MSP fleet"},
            "meta": {"provisioned": True},
        }
        self.requests: list[str] = []

    def fire(self, name: str, labels: dict[str, str], *, state: str = "firing") -> None:
        self.alerts.append({"labels": {"alertname": name, **labels}, "state": state})

    def deliver(self, name: str, labels: dict[str, str]) -> None:
        self.am_alerts.append(
            {"labels": {"alertname": name, **labels}, "status": {"state": "active"}}
        )

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(f"{request.url.port} {request.url.path}")
        port, path = request.url.port, request.url.path
        if port == 9090:
            return httpx.Response(200, json={"status": "success", "data": self._prom(request)})
        if port == 9093 and path == "/api/v2/alerts":
            return httpx.Response(200, json=self.am_alerts)
        if port == 3000 and path == "/api/health":
            return httpx.Response(200, json=self.grafana)
        if port == 3000 and path.startswith("/api/dashboards/uid/"):
            token = base64.b64encode(f"admin:{self.password}".encode()).decode()
            if request.headers.get("authorization") != f"Basic {token}":
                return httpx.Response(401, json={"message": "invalid username or password"})
            return httpx.Response(200, json=self.dashboard)
        return httpx.Response(404, text="not found")

    def _prom(self, request: httpx.Request) -> Any:
        path = request.url.path
        if path == "/api/v1/targets":
            return {"activeTargets": self.targets, "droppedTargets": []}
        if path == "/api/v1/query":
            selector = request.url.params["query"].removeprefix("count(").removesuffix(")")
            if selector in self.missing_series:
                return {"resultType": "vector", "result": []}
            return {"resultType": "vector", "result": [{"metric": {}, "value": [1.0, "3"]}]}
        if path == "/api/v1/rules":
            return {"groups": [{"name": "msp", "rules": self.rules}]}
        if path == "/api/v1/alerts":
            return {"alerts": self.alerts}
        if path == "/api/v1/alertmanagers":
            return {"activeAlertmanagers": self.alertmanagers, "droppedAlertmanagers": []}
        raise AssertionError(f"unexpected Prometheus request {path}")

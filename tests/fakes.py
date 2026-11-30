"""In-memory stand-ins for OPNsense and a PostgreSQL pair, shared by several test modules."""

from __future__ import annotations

import json
import re
import shlex
import uuid
from typing import Any

import httpx
from helpers import FakeRunner, fail, ok

from msptools.ssh import CommandResult

OPTION_FIELDS = {
    "type4": ["staticv4", "dhcp", "pppoe"],
    "action": ["pass", "block", "reject"],
    "direction": ["in", "out"],
    "ipprotocol": ["inet", "inet6", "inet46"],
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
    def __init__(self) -> None:
        self.interfaces = {
            "lan": {
                "identifier": "lan",
                "if": "vtnet0",
                "descr": "LAN",
                "type4": "dhcp",
                "ipaddr": "",
            },
            "wan": {
                "identifier": "wan",
                "if": "vtnet1",
                "descr": "WAN",
                "type4": "dhcp",
                "ipaddr": "",
                "blockpriv": "1",
                "blockbogons": "1",
            },
        }
        self.tables: dict[str, dict[str, dict[str, str]]] = {
            "gateway": {},
            "client": {},
            "server": {},
            "rule": {},
        }
        self.tables["rule"]["u-legacy"] = {
            "description": "Allow LAN to any",
            "interface": "lan",
            "action": "pass",
        }
        self.general = {"enabled": "0"}
        self.applied: list[str] = []
        self.writes = 0

    def _relations(self) -> dict[str, dict[str, str]]:
        return {"peers": {u: r["name"] for u, r in self.tables["client"].items()}}

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/")
        body = json.loads(request.content) if request.content else {}
        reply = self._route(request.method, path, body)
        if reply is None:
            return httpx.Response(404, text="not found")
        return httpx.Response(200, json=reply)

    def _route(self, method: str, path: str, body: dict[str, Any]) -> Any:  # noqa: C901, PLR0911, PLR0912
        tables = {
            "routing/settings/": ("gateway", "gateway", "gateway_item"),
            "wireguard/client/": ("client", "client", "client"),
            "wireguard/server/": ("server", "server", "server"),
            "firewall/filter/": ("rule", "rule", "rule"),
        }
        if path in {
            "interfaces/assignment/reconfigure",
            "routing/settings/reconfigure",
            "wireguard/service/reconfigure",
            "firewall/filter/apply",
        }:
            self.applied.append(path)
            return {"status": "ok"}
        if path == "interfaces/assignment/search_item":
            return {"rows": [{"uuid": k, **v} for k, v in self.interfaces.items()]}
        if path.startswith("interfaces/assignment/get_item/"):
            return {"interface": _render(self.interfaces[path.rsplit("/", 1)[1]], {})}
        if path == "interfaces/assignment/add_item":
            new = body["interface"]
            if any(i["if"] == new["if"] for i in self.interfaces.values()):
                return {"result": "failed", "validations": {"interface.if": "already assigned"}}
            ident = f"opt{len(self.interfaces) - 1}"
            self.interfaces[ident] = {"identifier": ident, **new}
            self.writes += 1
            return {"result": "saved", "uuid": ident}
        if path.startswith("interfaces/assignment/set_item/"):
            self.interfaces[path.rsplit("/", 1)[1]].update(body["interface"])
            self.writes += 1
            return {"result": "saved"}
        if path == "wireguard/general/get":
            return {"general": dict(self.general)}
        if path == "wireguard/general/set":
            self.general.update(body["general"])
            self.writes += 1
            return {"result": "saved"}
        for prefix, (table, noun, wrapper) in tables.items():
            if not path.startswith(prefix):
                continue
            action = path.removeprefix(prefix)
            store = self.tables[table]
            if action == f"search_{noun}":
                return {"rows": [{"uuid": u, **r} for u, r in store.items()]}
            if action.startswith(f"get_{noun}/"):
                return {wrapper: _render(store[action.split("/")[1]], self._relations())}
            if action == f"add_{noun}":
                if "name" in body[wrapper] and body[wrapper]["name"] == "invalid-name":
                    return {"result": "failed", "validations": {f"{wrapper}.name": "bad"}}
                new_id = str(uuid.uuid4())
                store[new_id] = dict(body[wrapper])
                self.writes += 1
                return {"result": "saved", "uuid": new_id}
            if action.startswith(f"set_{noun}/"):
                store[action.split("/")[1]].update(body[wrapper])
                self.writes += 1
                return {"result": "saved"}
            if action.startswith(f"del_{noun}/"):
                del store[action.split("/")[1]]
                self.writes += 1
                return {"result": "deleted"}
        return None


SPEC: dict[str, Any] = {
    "interfaces": [
        {
            "identifier": "wan",
            "settings": {
                "type4": "staticv4",
                "ipaddr": "203.0.113.10/30",
                "blockpriv": False,
                "blockbogons": False,
            },
        },
        {
            "device": "vtnet2",
            "settings": {
                "descr": "SITEB_LAN",
                "enable": True,
                "type4": "staticv4",
                "ipaddr": "10.30.10.1/24",
            },
        },
    ],
    "gateways": [
        {
            "name": "WAN_GW",
            "settings": {"interface": "wan", "gateway": "203.0.113.9", "defaultgw": True},
        }
    ],
    "interface_upstreams": {"wan": "WAN_GW"},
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

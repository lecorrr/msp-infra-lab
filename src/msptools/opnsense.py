"""Desired-state configuration of OPNsense.

The spec lists interfaces, gateways, WireGuard instances and peers, firewall rules and the
Unbound resolver's forwarders and host overrides. Each object is matched by a stable key
(interface identifier or device, gateway and WireGuard name, or the description), created when
missing and updated only in the fields the spec sets.

Interfaces go over SSH: OPNsense 26.7 has no API for interface addresses, so a PHP script
edits config.xml and applies it with the functions the console menu uses. Everything else
goes through the REST API, where each affected subsystem is reconfigured once per phase.
Routes, rules and DNS entries whose description starts with the managed prefix and that are no
longer in the spec are deleted; others are left alone. OPNsense validates every API change
itself and its messages are passed through unchanged.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Annotated, Any, Self

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from msptools.errors import ApiError, ConfigError
from msptools.ssh import Runner

log = logging.getLogger(__name__)

MANAGED_PREFIX = "msp:"
Scalar = str | int | bool
# Reconfiguring a subsystem also reloads the firewall, one reload at a time, and OPNsense
# gives each action behind an API call up to 120 s.
SERVICE_TIMEOUT_S = 180.0


def _as_api_value(value: Scalar | list[str]) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, list):
        return ",".join(value)
    return str(value)


class _Spec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class InterfaceSpec(_Spec):
    """An interface by identifier (wan) or by device (vtnet2, assigned as the next optN).

    Settings are the interface's config.xml fields (descr, enable, ipaddr, subnet, gateway,
    blockpriv, blockbogons); true is stored as "1" and false removes the field.
    """

    identifier: str | None = None
    device: str | None = None
    settings: dict[str, Scalar] = Field(default_factory=dict)

    @field_validator("settings")
    @classmethod
    def _no_device_key(cls, value: dict[str, Scalar]) -> dict[str, Scalar]:
        if "if" in value:
            raise ValueError("set the device with 'device', not settings.if")
        return value

    @model_validator(mode="after")
    def _one_key(self) -> Self:
        if (self.identifier is None) == (self.device is None):
            raise ValueError("give exactly one of identifier or device")
        return self


class NamedSpec(_Spec):
    name: Annotated[str, Field(min_length=1, pattern=r"^[0-9A-Za-z._-]{1,64}$")]
    settings: dict[str, Scalar | list[str]] = Field(default_factory=dict)


class WireguardServerSpec(NamedSpec):
    peers: list[str] = Field(default_factory=list)


class DescribedSpec(_Spec):
    """A static route, rule or DNS entry. These have no name, so the description identifies them."""

    description: Annotated[str, Field(min_length=1)]
    settings: dict[str, Scalar] = Field(default_factory=dict)

    @field_validator("description")
    @classmethod
    def _managed(cls, value: str) -> str:
        if not value.startswith(MANAGED_PREFIX):
            raise ValueError(f"managed descriptions must start with {MANAGED_PREFIX!r}")
        return value


class FirewallSpec(_Spec):
    interfaces: list[InterfaceSpec] = Field(default_factory=list)
    routes: list[DescribedSpec] = Field(default_factory=list)
    gateways: list[NamedSpec] = Field(default_factory=list)
    wireguard_enabled: bool | None = None
    wireguard_peers: list[NamedSpec] = Field(default_factory=list)
    wireguard_servers: list[WireguardServerSpec] = Field(default_factory=list)
    rules: list[DescribedSpec] = Field(default_factory=list)
    dns_resolver_enabled: bool | None = None
    dns_forwarders: list[DescribedSpec] = Field(default_factory=list)
    dns_hosts: list[DescribedSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        described = (
            ("route", self.routes),
            ("rule", self.rules),
            ("dns forwarder", self.dns_forwarders),
            ("dns host", self.dns_hosts),
        )
        for kind, items in described:
            descriptions = [i.description for i in items]
            duplicates = sorted({d for d in descriptions if descriptions.count(d) > 1})
            if duplicates:
                raise ValueError(f"duplicate {kind} descriptions: {', '.join(duplicates)}")
        peer_names = {p.name for p in self.wireguard_peers}
        for server in self.wireguard_servers:
            unknown = sorted(set(server.peers) - peer_names)
            if unknown:
                raise ValueError(f"server {server.name}: unknown peers {', '.join(unknown)}")
        return self


def load_spec(path: Path) -> FirewallSpec:
    try:
        return FirewallSpec.model_validate_json(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise ConfigError(f"{path}: cannot read spec: {e.strerror}") from e
    except ValidationError as e:
        raise ConfigError(f"{path}: {e}") from e


def flatten(node: Mapping[str, Any]) -> dict[str, str]:
    """Turn an OPNsense get_* model into plain strings.

    Option and relation fields come back as {"key": {"value": label, "selected": 0|1}}; the
    selected keys are joined with commas, which is also how such fields are written.
    """
    flat: dict[str, str] = {}
    for key, value in node.items():
        if (
            isinstance(value, dict)
            and value
            and all(isinstance(v, dict) and "selected" in v for v in value.values())
        ):
            flat[key] = ",".join(k for k, v in value.items() if int(v["selected"]))
        elif isinstance(value, dict | list):
            continue
        else:
            flat[key] = "" if value is None else str(value)
    return flat


def differences(current: Mapping[str, str], desired: Mapping[str, str]) -> dict[str, str]:
    changed = {}
    for key, want in desired.items():
        have = current.get(key, "")
        if "," in want or "," in have:
            if set(filter(None, have.split(","))) == set(filter(None, want.split(","))):
                continue
        elif have == want:
            continue
        changed[key] = want
    return changed


@dataclass
class Change:
    kind: str
    name: str
    action: str
    fields: tuple[str, ...] = ()

    def __str__(self) -> str:
        suffix = f" ({', '.join(self.fields)})" if self.fields else ""
        return f"{self.action} {self.kind} {self.name}{suffix}"


@dataclass
class _Plan:
    changes: list[Change] = field(default_factory=list)
    reconfigure: set[str] = field(default_factory=set)


class OpnsenseClient:
    def __init__(self, client: httpx.Client) -> None:
        self._http = client

    def call(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> Any:
        timeout = httpx.USE_CLIENT_DEFAULT if timeout_s is None else timeout_s
        try:
            response = self._http.request(method, f"/api/{path}", json=body, timeout=timeout)
        except httpx.TimeoutException as e:
            limit = timeout_s if timeout_s is not None else self._http.timeout.read
            raise ApiError(
                f"{method} /api/{path}: no answer within {limit} s ({type(e).__name__})"
            ) from e
        except httpx.HTTPError as e:
            raise ApiError(f"{method} /api/{path}: {type(e).__name__}: {e}") from e
        if response.status_code != 200:
            raise ApiError(
                f"{method} /api/{path}: HTTP {response.status_code}: {response.text[:300]}"
            )
        try:
            return response.json()
        except json.JSONDecodeError as e:
            raise ApiError(
                f"{method} /api/{path}: response is not JSON: {response.text[:200]}"
            ) from e

    def save(self, path: str, wrapper: str, values: Mapping[str, str]) -> Any:
        reply = self.call("POST", path, {wrapper: dict(values)})
        if not isinstance(reply, dict) or reply.get("result") != "saved":
            raise ApiError(f"POST /api/{path} was refused: {json.dumps(reply)[:500]}")
        return reply

    def rows(self, path: str) -> list[dict[str, Any]]:
        reply = self.call("GET", path)
        rows = reply.get("rows") if isinstance(reply, dict) else None
        if not isinstance(rows, list):
            raise ApiError(f"GET /api/{path}: no rows in {json.dumps(reply)[:200]}")
        return rows

    def model(self, path: str, wrapper: str) -> dict[str, str]:
        reply = self.call("GET", path)
        if not isinstance(reply, dict) or not isinstance(reply.get(wrapper), dict):
            raise ApiError(f"GET /api/{path}: missing {wrapper!r}")
        return flatten(reply[wrapper])


@dataclass(frozen=True)
class _Kind:
    """How one MVC model is reached over the API."""

    label: str
    search: str
    get: str
    add: str
    set: str
    wrapper: str
    key_field: str
    service: str
    delete: str = ""


ROUTE = _Kind(
    "route",
    "routes/routes/searchroute",
    "routes/routes/getroute",
    "routes/routes/addroute",
    "routes/routes/setroute",
    "route",
    "descr",
    "routes/routes/reconfigure",
    "routes/routes/delroute",
)
GATEWAY = _Kind(
    "gateway",
    "routing/settings/search_gateway",
    "routing/settings/get_gateway",
    "routing/settings/add_gateway",
    "routing/settings/set_gateway",
    "gateway_item",
    "name",
    "routing/settings/reconfigure",
)
WG_PEER = _Kind(
    "wireguard peer",
    "wireguard/client/search_client",
    "wireguard/client/get_client",
    "wireguard/client/add_client",
    "wireguard/client/set_client",
    "client",
    "name",
    "wireguard/service/reconfigure",
)
WG_SERVER = _Kind(
    "wireguard instance",
    "wireguard/server/search_server",
    "wireguard/server/get_server",
    "wireguard/server/add_server",
    "wireguard/server/set_server",
    "server",
    "name",
    "wireguard/service/reconfigure",
)
DNS_FORWARDER = _Kind(
    "dns forwarder",
    "unbound/settings/search_forward",
    "unbound/settings/get_forward",
    "unbound/settings/add_forward",
    "unbound/settings/set_forward",
    "dot",
    "description",
    "unbound/service/reconfigure",
    "unbound/settings/del_forward",
)
DNS_HOST = _Kind(
    "dns host",
    "unbound/settings/search_host_override",
    "unbound/settings/get_host_override",
    "unbound/settings/add_host_override",
    "unbound/settings/set_host_override",
    "host",
    "description",
    "unbound/service/reconfigure",
    "unbound/settings/del_host_override",
)
_SERVICE_ORDER = [
    "routes/routes/reconfigure",
    "routing/settings/reconfigure",
    "wireguard/service/reconfigure",
    "firewall/filter/apply",
    "unbound/service/reconfigure",
]

RULE = _Kind(
    "rule",
    "firewall/filter/search_rule",
    "firewall/filter/get_rule",
    "firewall/filter/add_rule",
    "firewall/filter/set_rule",
    "rule",
    "description",
    "firewall/filter/apply",
    "firewall/filter/del_rule",
)


class Applier:
    def __init__(self, api: OpnsenseClient, *, dry_run: bool = False) -> None:
        self._api = api
        self._dry_run = dry_run
        self._plan = _Plan()

    def apply(self, spec: FirewallSpec) -> list[Change]:
        """Apply in phases, reconfiguring each subsystem before the next phase depends on it.

        Interfaces are configured beforehand by configure_interfaces; here the assignments are
        only read, to resolve '@device' in rules. Static routes come before gateways: a new
        default gateway must not take away the route our own API connection returns by.
        Rules come after WireGuard because they reference interfaces, and the "wireguard"
        interface group exists only after the WireGuard service has been reconfigured once.
        The resolver depends on nothing else and goes last.
        """
        devices = _devices(self._api.rows("interfaces/assignment/search_item"))
        self._ensure_described(ROUTE, spec.routes, devices)
        self._flush()
        for gateway in spec.gateways:
            self._ensure(
                GATEWAY, gateway.name, {k: _as_api_value(v) for k, v in gateway.settings.items()}
            )
        self._flush()
        if spec.wireguard_enabled is not None:
            self._ensure_wireguard_enabled(spec.wireguard_enabled)
        peer_ids = {
            peer.name: self._ensure(
                WG_PEER, peer.name, {k: _as_api_value(v) for k, v in peer.settings.items()}
            )
            for peer in spec.wireguard_peers
        }
        for server in spec.wireguard_servers:
            values = {k: _as_api_value(v) for k, v in server.settings.items()}
            values["peers"] = ",".join(peer_ids[name] for name in server.peers)
            self._ensure(WG_SERVER, server.name, values)
        self._flush()
        self._ensure_described(RULE, spec.rules, devices)
        self._flush()
        if spec.dns_resolver_enabled is not None:
            self._ensure_resolver_enabled(spec.dns_resolver_enabled)
        self._ensure_described(DNS_FORWARDER, spec.dns_forwarders, devices)
        self._ensure_described(DNS_HOST, spec.dns_hosts, devices)
        self._flush()
        return self._plan.changes

    def _record(self, change: Change, service: str) -> None:
        log.info("%s%s", "[dry run] " if self._dry_run else "", change)
        self._plan.changes.append(change)
        self._plan.reconfigure.add(service)

    def _find(self, kind: _Kind, key: str) -> str | None:
        matches = [r for r in self._api.rows(kind.search) if str(r.get(kind.key_field, "")) == key]
        if len(matches) > 1:
            raise ApiError(
                f"{kind.label} {key!r} exists {len(matches)} times; remove the duplicates"
            )
        return str(matches[0]["uuid"]) if matches else None

    def _ensure(self, kind: _Kind, key: str, values: dict[str, str]) -> str:
        values = {kind.key_field: key, **values}
        uuid = self._find(kind, key)
        if uuid is None:
            self._record(Change(kind.label, key, "create"), kind.service)
            if self._dry_run:
                return f"<new {key}>"
            reply = self._api.save(kind.add, kind.wrapper, values)
            return str(reply["uuid"])
        changed = differences(self._api.model(f"{kind.get}/{uuid}", kind.wrapper), values)
        if changed:
            self._record(Change(kind.label, key, "update", tuple(sorted(changed))), kind.service)
            if not self._dry_run:
                self._api.save(f"{kind.set}/{uuid}", kind.wrapper, changed)
        return uuid

    def _ensure_wireguard_enabled(self, enabled: bool) -> None:
        want = {"enabled": _as_api_value(enabled)}
        if differences(self._api.model("wireguard/general/get", "general"), want):
            self._record(
                Change("wireguard", "service", "enable" if enabled else "disable"),
                "wireguard/service/reconfigure",
            )
            if not self._dry_run:
                self._api.save("wireguard/general/set", "general", want)

    def _ensure_resolver_enabled(self, enabled: bool) -> None:
        reply = self._api.call("GET", "unbound/settings/get")
        general = reply.get("unbound", {}).get("general") if isinstance(reply, dict) else None
        if not isinstance(general, dict):
            raise ApiError(f"GET /api/unbound/settings/get: no general settings in {reply!r:.200}")
        want = {"enabled": _as_api_value(enabled)}
        if differences(flatten(general), want):
            self._record(
                Change("dns resolver", "unbound", "enable" if enabled else "disable"),
                DNS_HOST.service,
            )
            if not self._dry_run:
                saved = self._api.call(
                    "POST", "unbound/settings/set", {"unbound": {"general": want}}
                )
                if not isinstance(saved, dict) or saved.get("result") != "saved":
                    raise ApiError(f"POST /api/unbound/settings/set was refused: {saved!r:.300}")

    def _ensure_described(
        self, kind: _Kind, items: Sequence[DescribedSpec], devices: Mapping[str, str]
    ) -> None:
        """Ensure each item, then delete managed items of this kind that the spec dropped."""
        wanted = set()
        for item in items:
            values = {
                k: self._resolve(item.description, _as_api_value(v), devices)
                for k, v in item.settings.items()
            }
            self._ensure(kind, item.description, values)
            wanted.add(item.description)
        for row in self._api.rows(kind.search):
            description = str(row.get(kind.key_field, ""))
            if description.startswith(MANAGED_PREFIX) and description not in wanted:
                self._record(Change(kind.label, description, "delete"), kind.service)
                if not self._dry_run:
                    self._api.call("POST", f"{kind.delete}/{row['uuid']}", {})

    def _resolve(self, description: str, value: str, devices: Mapping[str, str]) -> str:
        """'@vtnet2' in a rule stands for whatever identifier that device was assigned (opt1)."""
        if not value.startswith("@"):
            return value
        device = value[1:]
        if device in devices:
            return devices[device]
        if self._dry_run:
            # a dry run of configure_interfaces reports the assignment without making it
            return f"<unassigned {device}>"
        raise ConfigError(
            f"rule {description!r}: no interface assigned to {device}; "
            "configure the interfaces first (msptools opnsense-interfaces)"
        )

    def _flush(self) -> None:
        for service in sorted(self._plan.reconfigure, key=_SERVICE_ORDER.index):
            if not self._dry_run:
                reply = self._api.call("POST", service, {}, timeout_s=SERVICE_TIMEOUT_S)
                # "status" or "result" depending on the controller; the firewall passes
                # configd's own answer through, which is "OK" on success
                status = (
                    reply.get("status", reply.get("result")) if isinstance(reply, dict) else None
                )
                if str(status).strip().lower() != "ok":
                    raise ApiError(f"POST /api/{service} reported {json.dumps(reply)[:300]}")
        self._plan.reconfigure.clear()


PHP = "/usr/local/bin/php"


def _run_php(
    runner: Runner, script: str, args: Sequence[str], what: str, *, timeout_s: float
) -> Any:
    """Run a bundled script from msptools/php on the firewall; returns the JSON it printed last.

    The script goes in on stdin, so the root login shell (csh) only parses `php -- args`.
    OPNsense functions may print progress first, so only the last line is the result.
    """
    source = resources.files("msptools").joinpath("php", script).read_text(encoding="utf-8")
    command = " ".join([PHP, "--", *(shlex.quote(a) for a in args)])
    result = runner.run(command, timeout_s=timeout_s, stdin=source)
    if not result.ok:
        # PHP prints fatal errors on stdout unless display_errors says otherwise
        detail = result.stderr.strip() or result.stdout.strip()[-300:]
        raise ApiError(f"{what} failed: {detail or f'exit {result.exit_code}'}")
    lines = result.stdout.strip().splitlines()
    try:
        return json.loads(lines[-1]) if lines else None
    except json.JSONDecodeError as e:
        raise ApiError(f"{what} returned {result.stdout[-300:]!r}") from e


def bootstrap_api_key(runner: Runner, username: str) -> tuple[str, str]:
    """Create an API key for an existing OPNsense user over SSH; returns (key, secret)."""
    data = _run_php(runner, "api_key.php", [username], "api key bootstrap", timeout_s=60)
    try:
        key, secret = str(data["key"]), str(data["secret"])
    except (KeyError, TypeError) as e:
        raise ApiError(f"api key bootstrap returned {json.dumps(data)[:200]}") from e
    if not key or not secret:
        raise ApiError("api key bootstrap returned an empty key")
    return key, secret


def configure_interfaces(
    runner: Runner, interfaces: Sequence[InterfaceSpec], *, dry_run: bool = False
) -> list[Change]:
    """Assign and address interfaces over SSH, applying only those that changed."""
    payload = [
        {
            **({"device": i.device} if i.identifier is None else {"identifier": i.identifier}),
            "settings": {k: v if isinstance(v, bool) else str(v) for k, v in i.settings.items()},
        }
        for i in interfaces
    ]
    args = [base64.b64encode(json.dumps(payload).encode()).decode()]
    if dry_run:
        args.append("dry-run")
    # Applying an address also reloads the services bound to it, which is slow on a small VM.
    data = _run_php(runner, "interfaces.php", args, "interface configuration", timeout_s=300)
    try:
        changes = [
            Change(
                "interface",
                c["interface"] if c["action"] == "update" else f"{c['device']} as {c['interface']}",
                c["action"],
                tuple(sorted(c["fields"])),
            )
            for c in data["changes"]
        ]
    except (KeyError, TypeError) as e:
        raise ApiError(f"interface configuration returned {json.dumps(data)[:200]}") from e
    for change in changes:
        log.info("%s%s", "[dry run] " if dry_run else "", change)
    return changes


def write_api_key(path: Path, key: str, secret: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump({"key": key, "secret": secret}, handle)


def _devices(rows: list[dict[str, Any]]) -> dict[str, str]:
    return {
        str(r.get("if") or r.get("device", "")): str(r.get("identifier") or r["uuid"]) for r in rows
    }


def read_api_key(path: Path) -> tuple[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return str(data["key"]), str(data["secret"])
    except (OSError, json.JSONDecodeError, KeyError) as e:
        raise ConfigError(f"{path}: expected JSON with 'key' and 'secret': {e}") from e


def build_client(
    base_url: str, key_file: Path, *, verify: bool | str, timeout_s: float = 30.0
) -> httpx.Client:
    key, secret = read_api_key(key_file)
    return httpx.Client(base_url=base_url, auth=(key, secret), verify=verify, timeout=timeout_s)

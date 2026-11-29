"""Desired-state configuration of OPNsense over its REST API.

The spec lists interfaces, gateways, WireGuard instances and peers, and firewall rules. Each
object is matched by a stable key (interface identifier or device, gateway and WireGuard name,
rule description), created when missing, updated only in the fields the spec sets, and the
affected subsystem is reconfigured once at the end. Rules whose description starts with the
managed prefix and that are no longer in the spec are deleted; other rules are left alone.
OPNsense validates every change itself and its messages are passed through unchanged.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Self

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from msptools.errors import ApiError, ConfigError
from msptools.ssh import Runner

log = logging.getLogger(__name__)

MANAGED_PREFIX = "msp:"
Scalar = str | int | bool


def _as_api_value(value: Scalar | list[str]) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, list):
        return ",".join(value)
    return str(value)


class _Spec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class InterfaceSpec(_Spec):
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


class RuleSpec(_Spec):
    description: Annotated[str, Field(min_length=1)]
    settings: dict[str, Scalar] = Field(default_factory=dict)

    @field_validator("description")
    @classmethod
    def _managed(cls, value: str) -> str:
        if not value.startswith(MANAGED_PREFIX):
            raise ValueError(f"managed rule descriptions must start with {MANAGED_PREFIX!r}")
        return value


class FirewallSpec(_Spec):
    interfaces: list[InterfaceSpec] = Field(default_factory=list)
    gateways: list[NamedSpec] = Field(default_factory=list)
    # interface identifier -> gateway name; set after gateways exist (the WAN needs its
    # upstream gateway for OPNsense to generate automatic outbound NAT)
    interface_upstreams: dict[str, str] = Field(default_factory=dict)
    wireguard_enabled: bool | None = None
    wireguard_peers: list[NamedSpec] = Field(default_factory=list)
    wireguard_servers: list[WireguardServerSpec] = Field(default_factory=list)
    rules: list[RuleSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        descriptions = [r.description for r in self.rules]
        duplicates = sorted({d for d in descriptions if descriptions.count(d) > 1})
        if duplicates:
            raise ValueError(f"duplicate rule descriptions: {', '.join(duplicates)}")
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

    def call(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> Any:
        try:
            response = self._http.request(method, f"/api/{path}", json=body)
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
_SERVICE_ORDER = [
    "interfaces/assignment/reconfigure",
    "routing/settings/reconfigure",
    "wireguard/service/reconfigure",
    "firewall/filter/apply",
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
)


class Applier:
    def __init__(self, api: OpnsenseClient, *, dry_run: bool = False) -> None:
        self._api = api
        self._dry_run = dry_run
        self._plan = _Plan()

    def apply(self, spec: FirewallSpec) -> list[Change]:
        """Apply in phases, reconfiguring each subsystem before the next phase depends on it.

        Rules come last because they reference interfaces, and the "wireguard" interface group
        exists only after the WireGuard service has been reconfigured once.
        """
        devices = self._ensure_interfaces(spec.interfaces)
        self._flush()
        for gateway in spec.gateways:
            self._ensure(
                GATEWAY, gateway.name, {k: _as_api_value(v) for k, v in gateway.settings.items()}
            )
        self._flush()
        for ident, gateway_name in spec.interface_upstreams.items():
            self._ensure_interface_setting(ident, "gateway", gateway_name)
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
        self._ensure_rules(spec.rules, devices)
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

    def _ensure_interface_setting(self, ident: str, key: str, value: str) -> None:
        changed = differences(
            self._api.model(f"interfaces/assignment/get_item/{ident}", "interface"), {key: value}
        )
        if changed:
            self._record(
                Change("interface", ident, "update", (key,)), "interfaces/assignment/reconfigure"
            )
            if not self._dry_run:
                self._api.save(f"interfaces/assignment/set_item/{ident}", "interface", changed)

    def _ensure_wireguard_enabled(self, enabled: bool) -> None:
        want = {"enabled": _as_api_value(enabled)}
        if differences(self._api.model("wireguard/general/get", "general"), want):
            self._record(
                Change("wireguard", "service", "enable" if enabled else "disable"),
                "wireguard/service/reconfigure",
            )
            if not self._dry_run:
                self._api.save("wireguard/general/set", "general", want)

    def _ensure_interfaces(self, interfaces: list[InterfaceSpec]) -> dict[str, str]:
        """Assign and configure interfaces; returns device -> identifier (vtnet2 -> opt1)."""
        rows = self._api.rows("interfaces/assignment/search_item")
        by_device = _devices(rows)
        known = set(by_device.values())
        for spec in interfaces:
            values = {k: _as_api_value(v) for k, v in spec.settings.items()}
            if spec.identifier is not None:
                if spec.identifier not in known:
                    raise ApiError(f"interface {spec.identifier} is not assigned on the firewall")
                ident = spec.identifier
            elif spec.device in by_device:
                ident = by_device[spec.device]
            else:
                self._record(
                    Change("interface", str(spec.device), "assign"),
                    "interfaces/assignment/reconfigure",
                )
                if self._dry_run:
                    by_device[str(spec.device)] = f"<new {spec.device}>"
                    continue
                self._api.save(
                    "interfaces/assignment/add_item",
                    "interface",
                    {"if": str(spec.device), **values},
                )
                refreshed = self._api.rows("interfaces/assignment/search_item")
                by_device = _devices(refreshed)
                continue
            changed = differences(
                self._api.model(f"interfaces/assignment/get_item/{ident}", "interface"), values
            )
            if changed:
                self._record(
                    Change("interface", ident, "update", tuple(sorted(changed))),
                    "interfaces/assignment/reconfigure",
                )
                if not self._dry_run:
                    self._api.save(f"interfaces/assignment/set_item/{ident}", "interface", changed)
        return by_device

    def _ensure_rules(self, rules: list[RuleSpec], devices: Mapping[str, str]) -> None:
        wanted = set()
        for rule in rules:
            values = {
                k: self._resolve(rule.description, _as_api_value(v), devices)
                for k, v in rule.settings.items()
            }
            self._ensure(RULE, rule.description, values)
            wanted.add(rule.description)
        for row in self._api.rows(RULE.search):
            description = str(row.get("description", ""))
            if description.startswith(MANAGED_PREFIX) and description not in wanted:
                self._record(Change(RULE.label, description, "delete"), RULE.service)
                if not self._dry_run:
                    self._api.call("POST", f"firewall/filter/del_rule/{row['uuid']}", {})

    @staticmethod
    def _resolve(description: str, value: str, devices: Mapping[str, str]) -> str:
        """'@vtnet2' in a rule stands for whatever identifier that device was assigned (opt1)."""
        if not value.startswith("@"):
            return value
        device = value[1:]
        if device not in devices:
            raise ConfigError(f"rule {description!r}: no interface assigned to {device}")
        return devices[device]

    def _flush(self) -> None:
        for service in sorted(self._plan.reconfigure, key=_SERVICE_ORDER.index):
            if not self._dry_run:
                self._api.call("POST", service, {})
        self._plan.reconfigure.clear()


# Runs on the firewall through `php -r`. It uses OPNsense's own user model, exactly as the API
# endpoint auth/user/add_api_key does, so the key is stored hashed in config.xml.
_BOOTSTRAP_PHP = (
    "require_once('legacy_bindings.inc');"
    "use OPNsense\\Core\\Config; use OPNsense\\Auth\\User;"
    "Config::getInstance()->lock();"
    "$mdl = new User(); $user = $mdl->getUserByName($argv[1]);"
    'if ($user === null) { fwrite(STDERR, "no such user\\n"); exit(1); }'
    "$k = $user->apikeys->add(); $mdl->serializeToConfig(false, true);"
    "Config::getInstance()->save();"
    "echo json_encode(['key' => $k['key'], 'secret' => $k['secret']]), PHP_EOL;"
)


def bootstrap_api_key(runner: Runner, username: str) -> tuple[str, str]:
    """Create an API key for an existing OPNsense user over SSH; returns (key, secret)."""
    command = f"/usr/local/bin/php -r {shlex.quote(_BOOTSTRAP_PHP)} -- {shlex.quote(username)}"
    result = runner.run(command, timeout_s=60)
    if not result.ok:
        raise ApiError(f"api key bootstrap failed: {result.stderr.strip() or result.exit_code}")
    lines = result.stdout.strip().splitlines()
    try:
        data = json.loads(lines[-1]) if lines else {}
        key, secret = str(data["key"]), str(data["secret"])
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        raise ApiError(f"api key bootstrap returned {result.stdout[:200]!r}") from e
    if not key or not secret:
        raise ApiError("api key bootstrap returned an empty key")
    return key, secret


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

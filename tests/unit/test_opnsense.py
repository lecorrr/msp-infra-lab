from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fakes import SPEC, FakeOpnsense

from msptools import opnsense as opn
from msptools.errors import ApiError, ConfigError


@pytest.fixture
def fake() -> FakeOpnsense:
    return FakeOpnsense()


def _apply(fake: FakeOpnsense, spec: dict[str, Any] = SPEC, dry_run: bool = False) -> list[str]:
    with httpx.Client(transport=httpx.MockTransport(fake.handle), base_url="https://fw") as http:
        changes = opn.Applier(opn.OpnsenseClient(http), dry_run=dry_run).apply(
            opn.FirewallSpec.model_validate(spec)
        )
    return [str(c) for c in changes]


def test_first_apply_builds_everything_reconfiguring_each_phase(fake: FakeOpnsense) -> None:
    changes = _apply(fake)

    assert "update interface wan (blockbogons, blockpriv, ipaddr, type4)" in changes
    assert "assign interface vtnet2" in changes
    assert "create wireguard peer hq" in changes
    assert fake.interfaces["opt1"]["ipaddr"] == "10.30.10.1/24"
    rule = next(r for r in fake.tables["rule"].values() if r["description"] == "msp: LAN out")
    assert rule["interface"] == "opt1"
    assert rule["source_net"] == "opt1"
    assert fake.interfaces["wan"]["gateway"] == "WAN_GW"
    server = next(iter(fake.tables["server"].values()))
    assert server["peers"] == next(iter(fake.tables["client"]))
    assert fake.general == {"enabled": "1"}
    assert fake.applied == [
        "interfaces/assignment/reconfigure",
        "routing/settings/reconfigure",
        "interfaces/assignment/reconfigure",
        "wireguard/service/reconfigure",
        "firewall/filter/apply",
    ]


def test_second_apply_changes_nothing(fake: FakeOpnsense) -> None:
    _apply(fake)
    fake.applied.clear()
    writes = fake.writes

    assert _apply(fake) == []
    assert fake.applied == []
    assert fake.writes == writes


def test_drift_is_corrected_field_by_field(fake: FakeOpnsense) -> None:
    _apply(fake)
    rule = next(r for r in fake.tables["rule"].values() if r["description"] == "msp: HQ to LAN")
    rule["action"] = "block"
    fake.applied.clear()

    assert _apply(fake) == ["update rule msp: HQ to LAN (action)"]
    assert rule["action"] == "pass"
    assert fake.applied == ["firewall/filter/apply"]


def test_stale_managed_rules_are_removed_unmanaged_kept(fake: FakeOpnsense) -> None:
    _apply(fake)
    spec = {**SPEC, "rules": SPEC["rules"][:1]}

    assert _apply(fake, spec) == ["delete rule msp: HQ to LAN"]
    descriptions = {r["description"] for r in fake.tables["rule"].values()}
    assert descriptions == {"msp: LAN out", "Allow LAN to any"}


def test_dry_run_reports_without_writing(fake: FakeOpnsense) -> None:
    changes = _apply(fake, dry_run=True)
    assert "create rule msp: LAN out" in changes
    assert fake.writes == 0
    assert fake.applied == []


def test_refused_change_shows_opnsense_validation(fake: FakeOpnsense) -> None:
    spec = {**SPEC, "gateways": [{"name": "invalid-name", "settings": {}}]}
    with pytest.raises(ApiError, match=r"add_gateway was refused: .*gateway_item.name"):
        _apply(fake, spec)


def test_unassigned_identifier_is_an_error(fake: FakeOpnsense) -> None:
    spec = {"interfaces": [{"identifier": "opt7", "settings": {}}]}
    with pytest.raises(ApiError, match="interface opt7 is not assigned"):
        _apply(fake, spec)


def test_rule_on_unknown_device_is_an_error(fake: FakeOpnsense) -> None:
    spec = {"rules": [{"description": "msp: x", "settings": {"interface": "@vtnet9"}}]}
    with pytest.raises(ConfigError, match="no interface assigned to vtnet9"):
        _apply(fake, spec)


def test_duplicate_objects_on_the_firewall_are_reported(fake: FakeOpnsense) -> None:
    fake.tables["gateway"]["a"] = {"name": "WAN_GW"}
    fake.tables["gateway"]["b"] = {"name": "WAN_GW"}
    with pytest.raises(ApiError, match="gateway 'WAN_GW' exists 2 times"):
        _apply(fake, {"gateways": [{"name": "WAN_GW"}]})


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"interfaces": [{"settings": {}}]}, "exactly one of identifier or device"),
        ({"interfaces": [{"device": "vtnet2", "settings": {"if": "x"}}]}, "settings.if"),
        ({"rules": [{"description": "LAN out"}]}, "must start with 'msp:'"),
        ({"rules": [{"description": "msp: a"}, {"description": "msp: a"}]}, "duplicate rule"),
        ({"wireguard_servers": [{"name": "wg", "peers": ["ghost"]}]}, "unknown peers ghost"),
        ({"gateways": [{"name": "bad name"}]}, "name"),
        ({"colour": "blue"}, "colour"),
    ],
)
def test_invalid_specs_are_refused(tmp_path: Path, spec: dict[str, Any], message: str) -> None:
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        opn.load_spec(path)


def test_flatten_handles_option_relation_and_plain_fields() -> None:
    node = {
        "type4": {
            "staticv4": {"value": "Static", "selected": 1},
            "dhcp": {"value": "DHCP", "selected": 0},
        },
        "peers": {"a": {"value": "A", "selected": "1"}, "b": {"value": "B", "selected": "1"}},
        "descr": "LAN",
        "mtu": None,
        "nested": {"x": "y"},
    }
    assert opn.flatten(node) == {"type4": "staticv4", "peers": "a,b", "descr": "LAN", "mtu": ""}


@pytest.mark.parametrize(
    ("have", "want", "changed"),
    [
        ({"a": "1"}, {"a": "1"}, {}),
        ({"a": "1"}, {"a": "0"}, {"a": "0"}),
        ({}, {"a": ""}, {}),
        ({"l": "x,y"}, {"l": "y,x"}, {}),
        ({"l": "x"}, {"l": "x,y"}, {"l": "x,y"}),
    ],
)
def test_differences(have: dict[str, str], want: dict[str, str], changed: dict[str, str]) -> None:
    assert opn.differences(have, want) == changed


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(401, text="unauthorized"), "HTTP 401"),
        (httpx.Response(200, text="<html>"), "not JSON"),
        (httpx.Response(200, json={"total": 0}), "no rows"),
    ],
)
def test_bad_api_answers_are_errors(response: httpx.Response, message: str) -> None:
    transport = httpx.MockTransport(lambda request: response)
    with httpx.Client(transport=transport, base_url="https://fw") as http:
        api = opn.OpnsenseClient(http)
        with pytest.raises(ApiError, match=message):
            api.rows("firewall/filter/search_rule")


def test_network_error_is_an_api_error() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with (
        httpx.Client(transport=httpx.MockTransport(refuse), base_url="https://fw") as http,
        pytest.raises(ApiError, match="ConnectError"),
    ):
        opn.OpnsenseClient(http).call("GET", "core/firmware/status")


def test_api_key_file(tmp_path: Path) -> None:
    path = tmp_path / "key.json"
    path.write_text('{"key": "k", "secret": "s"}', encoding="utf-8")
    assert opn.read_api_key(path) == ("k", "s")
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigError, match="expected JSON with 'key' and 'secret'"):
        opn.read_api_key(path)


class _Shell:
    def __init__(self, stdout: str, code: int = 0, stderr: str = "") -> None:
        self.stdout, self.code, self.stderr = stdout, code, stderr
        self.commands: list[str] = []

    def run(self, command: str, timeout_s: float | None = None) -> Any:
        from msptools.ssh import CommandResult

        self.commands.append(command)
        return CommandResult(command, self.code, self.stdout, self.stderr)


def test_bootstrap_reads_the_key_from_the_last_line() -> None:
    shell = _Shell('PHP Notice: something\n{"key": "abc", "secret": "def"}\n')
    assert opn.bootstrap_api_key(shell, "root") == ("abc", "def")  # type: ignore[arg-type]
    assert shell.commands[0].startswith("/usr/local/bin/php -r ")
    assert shell.commands[0].endswith(" -- root")


@pytest.mark.parametrize(
    ("shell", "message"),
    [
        (_Shell("", 1, "no such user"), "bootstrap failed: no such user"),
        (_Shell("not json"), "bootstrap returned 'not json'"),
        (_Shell('{"key": "", "secret": ""}'), "empty key"),
    ],
)
def test_bootstrap_failures(shell: _Shell, message: str) -> None:
    with pytest.raises(ApiError, match=message):
        opn.bootstrap_api_key(shell, "root")  # type: ignore[arg-type]


def test_api_key_file_is_private(tmp_path: Path) -> None:
    path = tmp_path / "keys" / "fw.json"
    opn.write_api_key(path, "k", "s")
    assert path.stat().st_mode & 0o777 == 0o600
    assert opn.read_api_key(path) == ("k", "s")

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from fakes import NANO_INTERFACES, SPEC, FakeOpnsense, FirewallShell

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

    assert "create gateway WAN_GW" in changes
    assert "enable wireguard service" in changes
    assert "create wireguard peer hq" in changes
    rule = next(r for r in fake.tables["rule"].values() if r["description"] == "msp: LAN out")
    assert rule["interface"] == "opt1"
    assert rule["source_net"] == "opt1"
    server = next(iter(fake.tables["server"].values()))
    assert server["peers"] == next(iter(fake.tables["client"]))
    assert fake.general == {"enabled": "1"}
    assert "create dns forwarder msp: upstream resolver" in changes
    host = next(iter(fake.tables["host"].values()))
    assert (host["hostname"], host["domain"], host["server"]) == (
        "pc",
        "siteb.internal",
        "10.30.10.50",
    )
    # Unbound is on in a fresh install, so only the entries change
    assert not any("dns resolver" in c for c in changes)
    assert fake.applied == [
        "routes/routes/reconfigure",
        "routing/settings/reconfigure",
        "wireguard/service/reconfigure",
        "firewall/filter/apply",
        "unbound/service/reconfigure",
    ]


def test_management_route_is_live_before_the_default_gateway_moves(fake: FakeOpnsense) -> None:
    _apply(fake)

    route = next(iter(fake.tables["route"].values()))
    assert route == {
        "descr": "msp: management network",
        "network": "172.30.30.0/24",
        "gateway": "LAN_DHCP",
    }
    assert fake.events.index("routes/routes/reconfigure") < fake.events.index("add gateway")


def test_stale_managed_routes_are_removed(fake: FakeOpnsense) -> None:
    _apply(fake)

    assert _apply(fake, {**SPEC, "routes": []}) == ["delete route msp: management network"]
    assert fake.tables["route"] == {}
    assert fake.applied[-1] == "routes/routes/reconfigure"


def test_a_failed_reconfigure_stops_the_run(fake: FakeOpnsense) -> None:
    fake.failing_service = "routes/routes/reconfigure"

    with pytest.raises(ApiError, match=r"routes/reconfigure reported .*error reloading routes"):
        _apply(fake)
    assert "add gateway" not in fake.events


def test_reconfigure_calls_may_wait_for_reloads_already_running(fake: FakeOpnsense) -> None:
    _apply(fake)

    for service in fake.applied:
        assert fake.read_timeouts[service] == opn.SERVICE_TIMEOUT_S
    assert fake.read_timeouts["firewall/filter/search_rule"] == 5.0  # the client's own default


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


def test_a_disabled_resolver_is_enabled_before_it_is_reconfigured(fake: FakeOpnsense) -> None:
    fake.unbound_general["enabled"] = "0"

    assert "enable dns resolver unbound" in _apply(fake)
    assert fake.unbound_general["enabled"] == "1"
    assert fake.events.index("set unbound") < fake.events.index("unbound/service/reconfigure")


def test_stale_managed_dns_entries_are_removed_unmanaged_kept(fake: FakeOpnsense) -> None:
    fake.tables["host"]["u-own"] = {"description": "printer added by the client", "hostname": "p"}
    _apply(fake)

    assert _apply(fake, {**SPEC, "dns_hosts": []}) == ["delete dns host msp: siteb-pc"]
    assert list(fake.tables["host"]) == ["u-own"]
    assert fake.applied[-1] == "unbound/service/reconfigure"


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        (
            lambda f: f.overrides.update({"unbound/settings/get": {"unbound": {}}}),
            "no general settings",
        ),
        (
            lambda f: (
                f.unbound_general.update(enabled="0"),
                f.overrides.update({"unbound/settings/set": {"result": "failed"}}),
            ),
            "unbound/settings/set was refused",
        ),
    ],
)
def test_resolver_api_surprises_are_errors(fake: FakeOpnsense, setup: Any, message: str) -> None:
    setup(fake)
    with pytest.raises(ApiError, match=message):
        _apply(fake)


def test_dry_run_reports_without_writing(fake: FakeOpnsense) -> None:
    changes = _apply(fake, dry_run=True)
    assert "create rule msp: LAN out" in changes
    assert fake.writes == 0
    assert fake.applied == []


def test_refused_change_shows_opnsense_validation(fake: FakeOpnsense) -> None:
    spec = {**SPEC, "gateways": [{"name": "invalid-name", "settings": {}}]}
    with pytest.raises(ApiError, match=r"add_gateway was refused: .*gateway_item.name"):
        _apply(fake, spec)


def test_rule_on_unknown_device_is_an_error(fake: FakeOpnsense) -> None:
    spec = {"rules": [{"description": "msp: x", "settings": {"interface": "@vtnet9"}}]}
    with pytest.raises(ConfigError, match="no interface assigned to vtnet9; configure the"):
        _apply(fake, spec)


def test_dry_run_tolerates_a_device_the_interface_step_would_assign(fake: FakeOpnsense) -> None:
    del fake.interfaces["opt1"]

    assert "create rule msp: LAN out" in _apply(fake, dry_run=True)
    assert fake.writes == 0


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
        ({"routes": [{"description": "msp: a"}, {"description": "msp: a"}]}, "duplicate route"),
        ({"routes": [{"description": "management"}]}, "must start with 'msp:'"),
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
        "action": {
            "pass": {"value": "Pass", "selected": 1},
            "block": {"value": "Block", "selected": 0},
        },
        "peers": {"a": {"value": "A", "selected": "1"}, "b": {"value": "B", "selected": "1"}},
        "descr": "LAN",
        "mtu": None,
        "nested": {"x": "y"},
    }
    assert opn.flatten(node) == {"action": "pass", "peers": "a,b", "descr": "LAN", "mtu": ""}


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


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (httpx.ConnectError("connection refused"), "ConnectError: connection refused"),
        (httpx.ReadTimeout("timed out"), r"no answer within 5\.0 s \(ReadTimeout\)"),
    ],
)
def test_network_errors_are_api_errors(error: httpx.HTTPError, message: str) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise error

    with (
        httpx.Client(transport=httpx.MockTransport(fail), base_url="https://fw") as http,
        pytest.raises(ApiError, match=message),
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
    """Answers every command with one canned result."""

    def __init__(self, stdout: str, code: int = 0, stderr: str = "") -> None:
        self.stdout, self.code, self.stderr = stdout, code, stderr
        self.commands: list[str] = []
        self.stdin: list[str | None] = []

    def run(self, command: str, timeout_s: float | None = None, stdin: str | None = None) -> Any:
        from msptools.ssh import CommandResult

        self.commands.append(command)
        self.stdin.append(stdin)
        return CommandResult(command, self.code, self.stdout, self.stderr)


def test_bootstrap_sends_the_script_on_stdin_and_reads_the_last_line() -> None:
    shell = _Shell('PHP Notice: something\n{"key": "abc", "secret": "def"}\n')

    assert opn.bootstrap_api_key(shell, "root") == ("abc", "def")  # type: ignore[arg-type]
    assert shell.commands == ["/usr/local/bin/php -- root"]
    assert (shell.stdin[0] or "").startswith("<?php")


@pytest.mark.parametrize(
    ("shell", "message"),
    [
        (_Shell("", 1, "no such user"), "bootstrap failed: no such user"),
        (_Shell("", 255), "bootstrap failed: exit 255"),
        (_Shell("PHP Fatal error:  Uncaught Error", 255), "bootstrap failed: PHP Fatal error"),
        (_Shell("not json"), "bootstrap returned 'not json'"),
        (_Shell('{"other": 1}'), "bootstrap returned"),
        (_Shell('{"key": "", "secret": ""}'), "empty key"),
    ],
)
def test_bootstrap_failures(shell: _Shell, message: str) -> None:
    with pytest.raises(ApiError, match=message):
        opn.bootstrap_api_key(shell, "root")  # type: ignore[arg-type]


def test_interface_payload_leaves_the_login_shell_nothing_to_interpret() -> None:
    shell = _Shell('{"devices": {}, "changes": []}')

    assert opn.configure_interfaces(shell, _interfaces(SPEC)) == []  # type: ignore[arg-type]
    php, separator, payload = shell.commands[0].split(" ")
    assert (php, separator) == (opn.PHP, "--")
    assert re.fullmatch(r"[A-Za-z0-9+/=]+", payload)
    assert json.loads(base64.b64decode(payload))[0] == {
        "identifier": "wan",
        "settings": {
            "ipaddr": "203.0.113.10",
            "subnet": "30",
            "gateway": "WAN_GW",
            "blockpriv": False,
            "blockbogons": False,
        },
    }


@pytest.mark.parametrize(
    ("shell", "message"),
    [
        (_Shell("", 2, "interface opt7 is not assigned"), "failed: interface opt7 is not assigned"),
        (_Shell("Configuring wan...\n"), "interface configuration returned 'Configuring wan"),
        (_Shell('{"devices": {}}'), "interface configuration returned"),
    ],
)
def test_interface_step_failures(shell: _Shell, message: str) -> None:
    with pytest.raises(ApiError, match=message):
        opn.configure_interfaces(shell, _interfaces(SPEC))  # type: ignore[arg-type]


def _interfaces(spec: dict[str, Any]) -> list[opn.InterfaceSpec]:
    return opn.FirewallSpec.model_validate(spec).interfaces


# The scripts themselves, run with the local php against stand-ins for OPNsense's includes.


@pytest.fixture
def firewall(tmp_path: Path) -> FirewallShell:
    return FirewallShell(tmp_path, NANO_INTERFACES)


def test_interfaces_are_assigned_addressed_and_applied(firewall: FirewallShell) -> None:
    changes = opn.configure_interfaces(firewall, _interfaces(SPEC))

    assert [str(c) for c in changes] == [
        "update interface wan (blockbogons, blockpriv, gateway, ipaddr, subnet)",
        "assign interface vtnet2 as opt1 (descr, enable, ipaddr, subnet)",
    ]
    assert firewall.interfaces["wan"] == {
        "if": "vtnet1",
        "descr": "WAN",
        "enable": "1",
        "ipaddr": "203.0.113.10",
        "subnet": "30",
        "gateway": "WAN_GW",
    }
    assert firewall.interfaces["opt1"] == {
        "if": "vtnet2",
        "descr": "SITEB_LAN",
        "enable": "1",
        "ipaddr": "10.30.10.1",
        "subnet": "24",
    }
    assert firewall.calls() == [
        ["write_config", "msp: interface assignment and addressing"],
        ["interface_reset", "wan"],
        ["interface_configure", "wan", True],
        ["interface_reset", "opt1"],
        ["interface_configure", "opt1", True],
        ["filter_configure_sync"],
    ]
    assert firewall.stderr == [""]


def test_unchanged_interfaces_are_left_alone(firewall: FirewallShell) -> None:
    opn.configure_interfaces(firewall, _interfaces(SPEC))
    firewall.calls()

    assert opn.configure_interfaces(firewall, _interfaces(SPEC)) == []
    assert firewall.calls() == []


def test_only_the_drifted_interface_is_reapplied(firewall: FirewallShell) -> None:
    opn.configure_interfaces(firewall, _interfaces(SPEC))
    firewall.calls()
    firewall.set_field("opt1", "ipaddr", "10.30.10.254")

    changes = opn.configure_interfaces(firewall, _interfaces(SPEC))

    assert [str(c) for c in changes] == ["update interface opt1 (ipaddr)"]
    assert firewall.interfaces["opt1"]["ipaddr"] == "10.30.10.1"
    assert [c[:2] for c in firewall.calls()[1:3]] == [
        ["interface_reset", "opt1"],
        ["interface_configure", "opt1"],
    ]


def test_interface_dry_run_reports_without_writing(firewall: FirewallShell) -> None:
    changes = opn.configure_interfaces(firewall, _interfaces(SPEC), dry_run=True)

    assert len(changes) == 2
    assert firewall.interfaces == NANO_INTERFACES
    assert firewall.calls() == []


def test_unassigned_identifier_is_refused_on_the_firewall(firewall: FirewallShell) -> None:
    spec = {"interfaces": [{"identifier": "opt7", "settings": {"enable": True}}]}
    with pytest.raises(ApiError, match="interface configuration failed: interface opt7 is not"):
        opn.configure_interfaces(firewall, _interfaces(spec))
    assert firewall.calls() == []


def test_api_key_is_created_through_the_user_model(firewall: FirewallShell) -> None:
    assert opn.bootstrap_api_key(firewall, "root") == ("test-key", "test-secret")
    assert firewall.calls() == [
        ["lock"],
        ["apikeys_add"],
        ["serializeToConfig", False, True],
        ["save"],
    ]


def test_api_key_for_an_unknown_user_releases_the_lock(firewall: FirewallShell) -> None:
    with pytest.raises(ApiError, match="no such user: nobody"):
        opn.bootstrap_api_key(firewall, "nobody")
    assert firewall.calls() == [["lock"], ["unlock"]]


def test_api_key_file_is_private(tmp_path: Path) -> None:
    path = tmp_path / "keys" / "fw.json"
    opn.write_api_key(path, "k", "s")
    assert path.stat().st_mode & 0o777 == 0o600
    assert opn.read_api_key(path) == ("k", "s")

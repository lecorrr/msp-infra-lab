"""Each subcommand end to end against fakes: argument wiring, output and exit codes."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fakes import (
    NANO_INTERFACES,
    SPEC,
    Cluster,
    FakeMonitoringStack,
    FakeOpnsense,
    FirewallShell,
)
from helpers import FIXTURES, ROOT, FakeRunner, fail, ok

from msptools import cli, monitoring, opnsense
from msptools.errors import RemoteError
from msptools.ssh import CommandResult, Runner, SshRunner, SshTarget

INVENTORY = str(ROOT / "ansible" / "inventory" / "lab" / "hosts.yml")
EXPORT = (FIXTURES / "routeros" / "sitea-rtr.rsc").read_text(encoding="utf-8")


def _ssh_args(tmp_path: Path) -> list[str]:
    return ["-i", INVENTORY, "--known-hosts", str(tmp_path / "kh"), "--accept-new-host-keys"]


def _use_runners(monkeypatch: pytest.MonkeyPatch, make: Any) -> list[SshTarget]:
    seen: list[SshTarget] = []

    def factory(args: Any) -> Any:
        def build(target: SshTarget) -> Runner:
            seen.append(target)
            runner: Runner = make(target)
            return runner

        return build

    monkeypatch.setattr(cli, "_factory", factory)
    return seen


def test_routeros_backup_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen = _use_runners(monkeypatch, lambda t: FakeRunner(lambda c: ok(c, EXPORT)))
    args = ["routeros-backup", *_ssh_args(tmp_path), "--repo", str(tmp_path / "repo")]

    assert cli.main(args) == cli.EXIT_OK
    assert {t.name for t in seen} == {"hq-rtr", "sitea-rtr"}
    assert {(t.username, t.password) for t in seen} == {("admin", "admin")}
    assert "new" in capsys.readouterr().out
    assert (tmp_path / "repo" / "sitea-rtr.rsc").exists()


def test_routeros_backup_drift_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exports = iter([EXPORT, EXPORT, EXPORT.replace("1h", "8h"), EXPORT.replace("1h", "8h")])
    _use_runners(monkeypatch, lambda t: FakeRunner(lambda c: ok(c, next(exports))))
    args = [
        "routeros-backup",
        *_ssh_args(tmp_path),
        "--repo",
        str(tmp_path / "r"),
        "--fail-on-drift",
    ]
    assert cli.main(args) == cli.EXIT_OK
    assert cli.main([*args, "--show-diff"]) == cli.EXIT_FAILED


def test_routeros_backup_reports_unreachable_router(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_runners(monkeypatch, lambda t: FakeRunner(lambda c: fail(c, "timed out")))
    args = ["routeros-backup", *_ssh_args(tmp_path), "--repo", str(tmp_path / "r")]
    assert cli.main(args) == cli.EXIT_FAILED


def test_reachability_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _use_runners(monkeypatch, lambda t: FakeRunner(lambda c: fail(c, "", 1)))
    args = [
        "reachability",
        *_ssh_args(tmp_path),
        "--key",
        str(tmp_path / "k"),
        "--matrix",
        str(ROOT / "tests/network/matrix.yml"),
    ]

    assert cli.main(args) == cli.EXIT_FAILED
    out = capsys.readouterr().out
    assert "MISMATCH" in out
    assert "site A cannot reach site B" in out


def test_dr_drill_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cluster = Cluster()
    names = {"10.20.20.31": "db1", "172.30.30.26": "db1", "172.30.30.27": "db2"}
    _use_runners(monkeypatch, lambda t: cluster.runner(names[t.address]))
    monkeypatch.setattr("msptools.drill.time.sleep", lambda s: None)
    args = [
        "dr-drill",
        *_ssh_args(tmp_path),
        "--key",
        str(tmp_path / "k"),
        "--primary",
        "sitea-db1",
        "--replica",
        "sitea-db2",
        "--report-dir",
        str(tmp_path / "out"),
    ]

    assert cli.main(args) == cli.EXIT_OK
    report = json.loads((tmp_path / "out" / "failover-drill.json").read_text(encoding="utf-8"))
    assert report["passed"] is True
    assert (tmp_path / "out" / "failover-drill.md").exists()


def test_opnsense_apply_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeOpnsense()
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC), encoding="utf-8")
    key = tmp_path / "key.json"
    opnsense.write_api_key(key, "k", "s")
    verify_values: list[bool | str] = []

    def build_client(
        url: str, key_file: Path, *, verify: bool | str, timeout_s: float = 30
    ) -> httpx.Client:
        verify_values.append(verify)
        return httpx.Client(transport=httpx.MockTransport(fake.handle), base_url=url)

    monkeypatch.setattr(opnsense, "build_client", build_client)
    base = ["opnsense-apply", "--url", "https://fw", "--key-file", str(key), "--spec", str(spec)]

    assert cli.main([*base, "--insecure", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["changed"] is True
    assert cli.main([*base, "--ca", str(key)]) == cli.EXIT_OK
    assert capsys.readouterr().out.strip() == "no changes"
    assert verify_values == [False, str(key)]


def test_opnsense_interfaces_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    firewall = FirewallShell(tmp_path, NANO_INTERFACES)
    seen = _use_runners(monkeypatch, lambda t: firewall)
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC), encoding="utf-8")
    monkeypatch.setenv("FW_PW", "opnsense")
    args = [
        "opnsense-interfaces",
        *_ssh_args(tmp_path),
        "--host",
        "siteb-fw",
        "--password-env",
        "FW_PW",
        "--spec",
        str(spec),
    ]

    assert cli.main([*args, "--dry-run", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["changed"] is True
    assert firewall.interfaces == NANO_INTERFACES
    assert cli.main([*args, "--json"]) == cli.EXIT_OK
    assert len(json.loads(capsys.readouterr().out)["changes"]) == 2
    assert cli.main(args) == cli.EXIT_OK
    assert capsys.readouterr().out.strip() == "no changes"
    assert (seen[0].name, seen[0].username, seen[0].password) == ("siteb-fw", "root", "opnsense")


def test_opnsense_bootstrap_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen = _use_runners(
        monkeypatch, lambda t: FakeRunner(lambda c: ok(c, '{"key": "a", "secret": "b"}'))
    )
    out = tmp_path / "fw.json"
    args = [
        "opnsense-bootstrap",
        *_ssh_args(tmp_path),
        "--host",
        "siteb-fw",
        "--password-env",
        "FW_PW",
        "--out",
        str(out),
    ]

    monkeypatch.delenv("FW_PW", raising=False)
    assert cli.main(args) == cli.EXIT_USAGE
    monkeypatch.setenv("FW_PW", "opnsense")
    assert cli.main(args) == cli.EXIT_OK
    assert opnsense.read_api_key(out) == ("a", "b")
    assert (seen[0].username, seen[0].password) == ("root", "opnsense")
    assert cli.main(args) == cli.EXIT_OK
    assert "key exists" in capsys.readouterr().out
    assert len(seen) == 1


def _closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return port


def test_ssh_runner_names_the_host_when_connection_fails(tmp_path: Path) -> None:
    target = SshTarget("r1", "127.0.0.1", "admin", port=_closed_port(), password="x")
    runner = SshRunner(target, known_hosts=tmp_path / "kh", policy="accept-new", timeout_s=2)
    with pytest.raises(RemoteError, match=r"r1 \(127\.0\.0\.1:\d+\): ssh failed"), runner:
        pass
    assert (tmp_path / "kh").exists()


def test_ssh_runner_outside_context_is_refused(tmp_path: Path) -> None:
    runner = SshRunner(SshTarget("r1", "127.0.0.1", "admin"), known_hosts=tmp_path / "kh")
    with pytest.raises(RemoteError, match="outside its context manager"):
        runner.run("true")


class _Channel:
    def __init__(self) -> None:
        self.eof_sent = False

    def recv_exit_status(self) -> int:
        return 0

    def shutdown_write(self) -> None:
        self.eof_sent = True


class _ChannelFile:
    def __init__(self, channel: _Channel, data: bytes = b"") -> None:
        self.channel, self._data = channel, data
        self.written: list[str] = []

    def write(self, data: str) -> None:
        self.written.append(data)

    def read(self) -> bytes:
        return self._data


def test_ssh_runner_feeds_stdin_then_signals_end_of_input(tmp_path: Path) -> None:
    channel = _Channel()
    stdin, stdout, stderr = (
        _ChannelFile(channel),
        _ChannelFile(channel, b"done\n"),
        _ChannelFile(channel),
    )

    class Client:
        def exec_command(self, command: str, timeout: float) -> tuple[_ChannelFile, ...]:
            return stdin, stdout, stderr

    runner = SshRunner(SshTarget("fw", "127.0.0.1", "root"), known_hosts=tmp_path / "kh")
    runner._client = Client()  # type: ignore[assignment]

    result = runner.run("/usr/local/bin/php --", stdin="<?php echo 1;")

    assert stdin.written == ["<?php echo 1;"]
    assert channel.eof_sent
    assert (result.exit_code, result.stdout) == (0, "done\n")


def test_real_factory_builds_ssh_runners(tmp_path: Path) -> None:
    import argparse

    args = argparse.Namespace(known_hosts=tmp_path / "kh", accept_new_host_keys=False)
    runner = cli._factory(args)(SshTarget("r1", "127.0.0.1", "admin"))
    assert isinstance(runner, SshRunner)


def test_command_result_ok() -> None:
    assert CommandResult("x", 0, "", "").ok
    assert not CommandResult("x", 2, "", "").ok


EXPECTED = ROOT / "tests" / "monitoring" / "expected.yml"


def _monitoring_args(tmp_path: Path) -> list[str]:
    (tmp_path / "grafana_admin").write_text("pw\n", encoding="utf-8")
    return [
        "monitoring-check",
        "-i",
        INVENTORY,
        "--monitoring-host",
        "hq-mon",
        "--expect",
        str(EXPECTED),
        "--grafana-password-file",
        str(tmp_path / "grafana_admin"),
        "--timeout",
        "0",
    ]


def test_monitoring_check_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    expected = yaml.safe_load(EXPECTED.read_text(encoding="utf-8"))
    stack = FakeMonitoringStack(expected, password="pw")
    monkeypatch.setattr(monitoring, "build_http", stack.client)
    args = [*_monitoring_args(tmp_path), "--report-dir", str(tmp_path / "out")]

    assert cli.main(args) == cli.EXIT_OK
    assert "Scrape targets up" in capsys.readouterr().out
    report = json.loads((tmp_path / "out" / "monitoring-check.json").read_text(encoding="utf-8"))
    assert report["alert_rules"] == len(expected["alerts"])
    assert "9090 /api/v1/targets" in stack.requests


def test_monitoring_check_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    expected = yaml.safe_load(EXPECTED.read_text(encoding="utf-8"))
    stack = FakeMonitoringStack(expected, password="pw")
    stack.fire("BackupFailed", {"database": "appdb"})
    monkeypatch.setattr(monitoring, "build_http", stack.client)
    args = _monitoring_args(tmp_path)

    assert cli.main(args) == cli.EXIT_FAILED
    assert "alert BackupFailed firing (database=appdb)" in capsys.readouterr().err
    missing = [*args[:-4], "--grafana-password-file", str(tmp_path / "none")]
    assert cli.main(missing) == cli.EXIT_USAGE


def test_restore_check_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    counts = '{"public.orders": 1000}|1|1000\n'
    report = json.dumps(
        {"dump": "appdb-1.dump", "dump_bytes": 1, "restore_seconds": 1, "tables": {}}
    )

    def backup(command: str) -> CommandResult:
        if command.startswith("sudo -n cat"):
            return ok(command, report.replace('"tables": {}', '"tables": {"public.orders": 1000}'))
        return ok(command, "select 1;" if command.startswith("cat ") else "")

    hosts = {
        "172.30.30.13": FakeRunner(backup),
        "172.30.30.27": FakeRunner(lambda c: ok(c, counts)),
    }
    _use_runners(monkeypatch, lambda t: hosts[t.address])
    args = [
        "restore-check",
        *_ssh_args(tmp_path),
        "--key",
        str(tmp_path / "k"),
        "--backup-host",
        "hq-backup",
        "--source",
        "sitea-db2",
        "--fresh-backup",
        "--report-dir",
        str(tmp_path / "out"),
    ]

    assert cli.main(args) == cli.EXIT_OK
    result = json.loads((tmp_path / "out" / "restore-test.json").read_text(encoding="utf-8"))
    assert result["passed"] is True
    assert hosts["172.30.30.13"].commands[0] == "sudo -n systemctl start msp-pg-backup.service"

    counts = '{"public.orders": 999}|1|999\n'
    assert cli.main(args) == cli.EXIT_FAILED


def test_lb_drill_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    expected = yaml.safe_load(EXPECTED.read_text(encoding="utf-8"))
    stack = FakeMonitoringStack(expected)
    labels = {"host": "sitea-lb", "proxy": "apps"}
    stack.fire("LoadBalancerBackendDown", labels)
    stack.deliver("LoadBalancerBackendDown", labels)
    monkeypatch.setattr(monitoring, "build_http", stack.client)
    nginx = {"running": True}

    def backend(command: str) -> CommandResult:
        nginx["running"] = command.endswith("start nginx")
        if nginx["running"]:
            stack.alerts.clear()
        return ok(command)

    def balancer(command: str) -> CommandResult:
        status = "UP" if nginx["running"] else "DOWN"
        return ok(
            command,
            "# pxname,svname,status,wredis,lastchg,\n"
            f"apps,sitea-app1,{status},0,0,\napps,sitea-app2,UP,0,0,\napps,BACKEND,UP,0,0,\n",
        )

    hosts = {
        "172.30.30.23": FakeRunner(balancer),
        "172.30.30.24": FakeRunner(backend),
        "172.30.30.22": FakeRunner(lambda c: ok(c, "200 sitea-app2\n" * 40)),
    }
    _use_runners(monkeypatch, lambda t: hosts[t.address])
    args = [
        "lb-drill",
        *_ssh_args(tmp_path),
        "--key",
        str(tmp_path / "k"),
        "--balancer",
        "sitea-lb",
        "--backend",
        "sitea-app1",
        "--client",
        "sitea-pc",
        "--url",
        "http://10.20.20.10/",
        "--monitoring-host",
        "hq-mon",
        "--report-dir",
        str(tmp_path / "out"),
    ]

    assert cli.main(args) == cli.EXIT_OK
    report = json.loads((tmp_path / "out" / "lb-drill.json").read_text(encoding="utf-8"))
    assert report["passed"] is True
    assert hosts["172.30.30.24"].commands == [
        "sudo -n systemctl stop nginx",
        "sudo -n systemctl start nginx",
    ]


def test_dr_drill_waits_for_the_alert_when_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = yaml.safe_load(EXPECTED.read_text(encoding="utf-8"))
    stack = FakeMonitoringStack(expected)
    stack.fire("PostgresDown", {"host": "sitea-db1"})
    stack.deliver("PostgresDown", {"host": "sitea-db1"})
    monkeypatch.setattr(monitoring, "build_http", stack.client)
    cluster = Cluster()
    names = {"172.30.30.26": "db1", "172.30.30.27": "db2"}
    _use_runners(monkeypatch, lambda t: cluster.runner(names[t.address]))
    args = [
        "dr-drill",
        *_ssh_args(tmp_path),
        "--key",
        str(tmp_path / "k"),
        "--primary",
        "sitea-db1",
        "--replica",
        "sitea-db2",
        "--monitoring-host",
        "hq-mon",
        "--report-dir",
        str(tmp_path / "out"),
    ]

    assert cli.main(args) == cli.EXIT_OK
    report = json.loads((tmp_path / "out" / "failover-drill.json").read_text(encoding="utf-8"))
    assert report["alert"] == "PostgresDown"
    assert report["alert_s"] is not None

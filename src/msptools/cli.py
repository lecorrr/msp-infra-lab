from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from msptools import (
    lbdrill,
    monitoring,
    opnsense,
    reachability,
    restore,
    routeros_backup,
    wgkeys,
)
from msptools.drill import Drill, DrillSettings
from msptools.errors import ConfigError, MspToolsError
from msptools.inventory import Host, Inventory, load_inventory
from msptools.ssh import RunnerFactory, SshTarget, ssh_runner_factory

if TYPE_CHECKING:
    import httpx

    Subparsers = argparse._SubParsersAction[argparse.ArgumentParser]

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def _factory(args: argparse.Namespace) -> RunnerFactory:
    return ssh_runner_factory(
        args.known_hosts, "accept-new" if args.accept_new_host_keys else "reject"
    )


def _linux_target(host: Host, args: argparse.Namespace) -> SshTarget:
    return host.ssh_target(key_file=args.key)


def _cmd_wg_key(args: argparse.Namespace) -> int:
    out = {}
    for name in args.names:
        _, public, created = wgkeys.ensure_keypair(args.dir, name)
        out[name] = {"public": public, "created": created}
    print(json.dumps(out, indent=2))
    return EXIT_OK


def _router_password(host: Host, args: argparse.Namespace) -> str:
    if args.password_env:
        value = os.environ.get(args.password_env, "")
        if not value:
            raise ConfigError(f"environment variable {args.password_env} is empty")
        return value
    return host.get_str("routeros_password")


def _cmd_routeros_backup(args: argparse.Namespace) -> int:
    inventory = load_inventory(args.inventory)
    targets = [
        h.ssh_target(password=_router_password(h, args), user_var="routeros_user")
        for h in inventory.group(args.group)
    ]
    repo = routeros_backup.GitRepo(args.repo)
    results = routeros_backup.backup_routers(targets, repo, _factory(args))
    for r in results:
        print(f"{r.router:<14} {r.outcome.value:<9} {r.detail}")
        if r.diff and args.show_diff:
            print("\n".join(r.diff))
    if any(r.outcome is routeros_backup.Outcome.FAILED for r in results):
        return EXIT_FAILED
    drift = any(r.outcome is routeros_backup.Outcome.CHANGED for r in results)
    return EXIT_FAILED if drift and args.fail_on_drift else EXIT_OK


def _print_changes(changes: Sequence[opnsense.Change], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps({"changed": bool(changes), "changes": [str(c) for c in changes]}))
    else:
        print("\n".join(str(c) for c in changes) or "no changes")


def _firewall(args: argparse.Namespace) -> tuple[Host, SshTarget]:
    host = load_inventory(args.inventory).host(args.host)
    password = os.environ.get(args.password_env, "")
    if not password:
        raise ConfigError(f"environment variable {args.password_env} is empty")
    return host, host.ssh_target(password=password, user_var="opnsense_ssh_user")


def _cmd_opnsense_apply(args: argparse.Namespace) -> int:
    spec = opnsense.load_spec(args.spec)
    verify: bool | str = str(args.ca) if args.ca else not args.insecure
    with opnsense.build_client(args.url, args.key_file, verify=verify) as http:
        changes = opnsense.Applier(opnsense.OpnsenseClient(http), dry_run=args.dry_run).apply(spec)
    _print_changes(changes, as_json=args.json)
    return EXIT_OK


def _cmd_opnsense_interfaces(args: argparse.Namespace) -> int:
    spec = opnsense.load_spec(args.spec)
    _, target = _firewall(args)
    with _factory(args)(target) as runner:
        changes = opnsense.configure_interfaces(runner, spec.interfaces, dry_run=args.dry_run)
    _print_changes(changes, as_json=args.json)
    return EXIT_OK


def _cmd_opnsense_bootstrap(args: argparse.Namespace) -> int:
    if args.out.exists() and not args.force:
        opnsense.read_api_key(args.out)
        print(f"{args.out}: key exists")
        return EXIT_OK
    host, target = _firewall(args)
    with _factory(args)(target) as runner:
        key, secret = opnsense.bootstrap_api_key(runner, host.get_str("opnsense_api_user"))
    opnsense.write_api_key(args.out, key, secret)
    print(f"{args.out}: key created")
    return EXIT_OK


def _cmd_reachability(args: argparse.Namespace) -> int:
    inventory = load_inventory(args.inventory)
    matrix = reachability.load_matrix(args.matrix)
    outcomes = reachability.run_matrix(
        matrix, lambda name: _linux_target(inventory.host(name), args), _factory(args)
    )
    print(reachability.render(outcomes))
    ok = all(o.verdict is reachability.Verdict.OK for o in outcomes)
    return EXIT_OK if ok else EXIT_FAILED


def _alert_wait(
    args: argparse.Namespace,
    inventory: Inventory,
    http: httpx.Client,
    alert: tuple[str, dict[str, str]],
) -> monitoring.AlertWait:
    address = inventory.host(args.monitoring_host).get_str("ansible_host")
    name, labels = alert
    client = monitoring.MonitoringClient(http, address)
    return monitoring.AlertWait(client, name, labels, timeout_s=args.alert_timeout)


def _cmd_dr_drill(args: argparse.Namespace) -> int:
    inventory = load_inventory(args.inventory)
    factory = _factory(args)
    primary_host, replica_host = inventory.host(args.primary), inventory.host(args.replica)
    with (
        monitoring.build_http() as http,
        factory(_linux_target(primary_host, args)) as primary,
        factory(_linux_target(replica_host, args)) as replica,
    ):
        alert = (
            _alert_wait(args, inventory, http, ("PostgresDown", {"host": args.primary}))
            if args.monitoring_host
            else None
        )
        settings = DrillSettings(database=args.database, cluster=args.cluster, alert=alert)
        report = Drill((args.primary, primary), (args.replica, replica), settings).run()
    markdown = report.to_markdown()
    print(markdown)
    _write_report(args.report_dir, "failover-drill", markdown, report.to_json())
    return EXIT_OK if report.passed else EXIT_FAILED


def _cmd_lb_drill(args: argparse.Namespace) -> int:
    inventory = load_inventory(args.inventory)
    factory = _factory(args)
    names = (args.balancer, args.backend, args.client)
    balancer, backend, client = (_linux_target(inventory.host(n), args) for n in names)
    with (
        monitoring.build_http() as http,
        factory(balancer) as balancer_runner,
        factory(backend) as backend_runner,
        factory(client) as client_runner,
    ):
        alert = _alert_wait(args, inventory, http, (lbdrill.ALERT, {"host": args.balancer}))
        hosts = lbdrill.Hosts(
            (args.balancer, balancer_runner),
            (args.backend, backend_runner),
            (args.client, client_runner),
        )
        report = lbdrill.LbDrill(hosts, lbdrill.LbDrillSettings(url=args.url), alert).run()
    markdown = report.to_markdown()
    print(markdown)
    _write_report(args.report_dir, "lb-drill", markdown, report.to_json())
    return EXIT_OK if report.passed else EXIT_FAILED


def _grafana_auth(path: Path | None) -> tuple[str, str] | None:
    if path is None:
        return None
    try:
        return ("admin", path.read_text(encoding="utf-8").strip())
    except OSError as e:
        raise ConfigError(f"{path}: cannot read the Grafana password: {e.strerror}") from e


def _write_report(report_dir: Path | None, stem: str, markdown: str, data: str) -> None:
    if report_dir is None:
        return
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / f"{stem}.md").write_text(markdown, encoding="utf-8")
    (report_dir / f"{stem}.json").write_text(data + "\n", encoding="utf-8")


def _cmd_monitoring_check(args: argparse.Namespace) -> int:
    expect = monitoring.load_expectations(args.expect)
    host = load_inventory(args.inventory).host(args.monitoring_host)
    with monitoring.build_http() as http:
        client = monitoring.MonitoringClient(
            http, host.get_str("ansible_host"), _grafana_auth(args.grafana_password_file)
        )
        report = monitoring.check_healthy(client, expect, args.timeout)
    markdown = report.to_markdown()
    print(markdown)
    _write_report(args.report_dir, "monitoring-check", markdown, report.to_json())
    return EXIT_OK


def _cmd_restore_check(args: argparse.Namespace) -> int:
    inventory = load_inventory(args.inventory)
    factory = _factory(args)
    with (
        factory(_linux_target(inventory.host(args.backup_host), args)) as backup,
        factory(_linux_target(inventory.host(args.source), args)) as source,
    ):
        check = restore.RestoreCheck(backup, source, args.database)
        report = check.run(fresh_backup=args.fresh_backup)
    markdown = report.to_markdown()
    print(markdown)
    _write_report(args.report_dir, "restore-test", markdown, report.to_json())
    return EXIT_OK if report.passed else EXIT_FAILED


COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "wg-key": _cmd_wg_key,
    "routeros-backup": _cmd_routeros_backup,
    "opnsense-apply": _cmd_opnsense_apply,
    "opnsense-interfaces": _cmd_opnsense_interfaces,
    "opnsense-bootstrap": _cmd_opnsense_bootstrap,
    "reachability": _cmd_reachability,
    "dr-drill": _cmd_dr_drill,
    "monitoring-check": _cmd_monitoring_check,
    "restore-check": _cmd_restore_check,
    "lb-drill": _cmd_lb_drill,
}


def _ssh_options() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "-i", "--inventory", type=Path, required=True, help="Ansible YAML inventory"
    )
    common.add_argument("--known-hosts", type=Path, required=True)
    common.add_argument(
        "--accept-new-host-keys",
        action="store_true",
        help="record unknown host keys (disposable lab only); changed keys are still refused",
    )
    return common


def _add_device_commands(sub: Subparsers, ssh: argparse.ArgumentParser) -> None:
    wg = sub.add_parser("wg-key", help="create WireGuard key pairs once, print public keys")
    wg.add_argument("--dir", type=Path, required=True)
    wg.add_argument("names", nargs="+")

    backup = sub.add_parser("routeros-backup", parents=[ssh], help="export routers into git")
    backup.add_argument("--group", default="routeros")
    backup.add_argument("--repo", type=Path, required=True)
    backup.add_argument("--password-env", help="read the router password from this variable")
    backup.add_argument("--fail-on-drift", action="store_true", help="exit 1 if an export changed")
    backup.add_argument("--show-diff", action="store_true")

    opn = sub.add_parser("opnsense-apply", help="apply a desired-state spec to OPNsense")
    opn.add_argument("--url", required=True, help="https://host[:port]")
    opn.add_argument("--key-file", type=Path, required=True, help="JSON with key and secret")
    opn.add_argument("--spec", type=Path, required=True)
    tls = opn.add_mutually_exclusive_group()
    tls.add_argument("--ca", type=Path, help="CA bundle for the firewall certificate")
    tls.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
    opn.add_argument("--dry-run", action="store_true")
    opn.add_argument("--json", action="store_true")

    ifs = sub.add_parser(
        "opnsense-interfaces", parents=[ssh], help="assign and address OPNsense interfaces over SSH"
    )
    ifs.add_argument("--host", required=True, help="firewall name in the inventory")
    ifs.add_argument("--password-env", required=True, help="variable holding the SSH password")
    ifs.add_argument("--spec", type=Path, required=True)
    ifs.add_argument("--dry-run", action="store_true")
    ifs.add_argument("--json", action="store_true")

    boot = sub.add_parser("opnsense-bootstrap", parents=[ssh], help="create an API key over SSH")
    boot.add_argument("--host", required=True, help="firewall name in the inventory")
    boot.add_argument("--password-env", required=True, help="variable holding the SSH password")
    boot.add_argument("--out", type=Path, required=True, help="where to write the key JSON")
    boot.add_argument("--force", action="store_true", help="create a new key even if --out exists")


def _add_check_commands(sub: Subparsers, ssh: argparse.ArgumentParser) -> None:
    reach = sub.add_parser("reachability", parents=[ssh], help="verify the network policy matrix")
    reach.add_argument("--matrix", type=Path, required=True)
    reach.add_argument("--key", type=Path, required=True, help="SSH private key for the hosts")

    mon = sub.add_parser(
        "monitoring-check", help="check that Prometheus, Alertmanager and Grafana are healthy"
    )
    mon.add_argument("-i", "--inventory", type=Path, required=True, help="Ansible YAML inventory")
    mon.add_argument("--monitoring-host", required=True, help="monitoring server in the inventory")
    mon.add_argument("--expect", type=Path, required=True, help="expected jobs, rules and series")
    mon.add_argument("--grafana-password-file", type=Path, help="Grafana admin password")
    mon.add_argument("--timeout", type=float, default=300.0, help="seconds to wait for health")
    mon.add_argument("--report-dir", type=Path)

    rst = sub.add_parser(
        "restore-check", parents=[ssh], help="restore the newest backup and compare with the source"
    )
    rst.add_argument("--backup-host", required=True, help="backup server in the inventory")
    rst.add_argument("--source", required=True, help="database host the backups are taken from")
    rst.add_argument("--database", default="appdb")
    rst.add_argument("--fresh-backup", action="store_true", help="take a backup first")
    rst.add_argument("--key", type=Path, required=True)
    rst.add_argument("--report-dir", type=Path)


def _add_drill_commands(sub: Subparsers, ssh: argparse.ArgumentParser) -> None:
    alerts = argparse.ArgumentParser(add_help=False)
    alerts.add_argument("--alert-timeout", type=float, default=300.0, help="seconds to wait")
    alerts.add_argument("--key", type=Path, required=True, help="SSH private key for the hosts")
    alerts.add_argument("--report-dir", type=Path)

    drill = sub.add_parser("dr-drill", parents=[ssh, alerts], help="PostgreSQL failover drill")
    drill.add_argument("--primary", required=True)
    drill.add_argument("--replica", required=True)
    drill.add_argument("--database", default="appdb")
    drill.add_argument("--cluster", default="17/main")
    drill.add_argument("--monitoring-host", help="also wait for PostgresDown on this server")

    lb = sub.add_parser("lb-drill", parents=[ssh, alerts], help="load balancer failover drill")
    lb.add_argument("--balancer", required=True, help="HAProxy host in the inventory")
    lb.add_argument("--backend", required=True, help="application server to stop")
    lb.add_argument("--client", required=True, help="host that keeps requesting the site")
    lb.add_argument("--url", required=True, help="the site, as clients reach it")
    lb.add_argument("--monitoring-host", required=True, help="where the alert must arrive")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="msptools", description="MSP lab operations tooling")
    parser.add_argument("-v", "--verbose", action="count", default=0)
    sub = parser.add_subparsers(dest="command", required=True)
    ssh = _ssh_options()
    _add_device_commands(sub, ssh)
    _add_check_commands(sub, ssh)
    _add_drill_commands(sub, ssh)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    level = logging.WARNING - 10 * min(args.verbose, 2)
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("paramiko").setLevel(logging.WARNING if args.verbose < 2 else level)
    try:
        return COMMANDS[args.command](args)
    except MspToolsError as e:
        print(f"msptools: {e}", file=sys.stderr)
        return EXIT_USAGE if isinstance(e, ConfigError) else EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())

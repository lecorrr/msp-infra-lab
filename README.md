# msp-infra-lab

[![ci](https://github.com/lecorrr/msp-infra-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/lecorrr/msp-infra-lab/actions/workflows/ci.yml)

A managed service provider's infrastructure as code: an HQ and two client sites on real
MikroTik RouterOS and OPNsense, joined by WireGuard, with servers, monitoring, backups and a
tested network policy. Everything is built by Ansible, and CI runs the whole lab on every push.

```mermaid
flowchart LR
  subgraph HQ["MSP HQ 10.10.0.0/16"]
    hqr["hq-rtr<br/>MikroTik CHR<br/>WireGuard hub"]
    mon["hq-mon<br/>Prometheus, Grafana,<br/>Alertmanager, NTP"]
    bak["hq-backup<br/>nightly dumps"]
  end
  subgraph A["Client A 10.20.0.0/16"]
    ar["sitea-rtr<br/>MikroTik CHR"]
    lb["HAProxy"] --> app1["app1"] & app2["app2"]
    db1["PostgreSQL primary"] -->|streaming| db2["replica"]
    pc["staff PC (DHCP)"]
  end
  subgraph B["Client B 10.30.0.0/16"]
    fw["siteb-fw<br/>OPNsense"]
    pcb["staff PC"]
  end
  isp(("ISP"))
  hqr --- isp --- ar
  isp --- fw
  hqr -. WireGuard .- ar
  hqr -. WireGuard .- fw
```

## What it shows

| Area | Implementation |
|---|---|
| MikroTik | VLAN-filtering bridge, DHCP, NAT, default-deny firewall with exact rule order, WireGuard, SNMP, restricted services; all through `community.routeros.api_modify` |
| OPNsense | Gateway, outbound NAT, WireGuard, rules and the Unbound resolver through the REST API (`msptools opnsense-apply`); interface addresses over SSH, which 26.7 has no API for (`msptools opnsense-interfaces`); both idempotent |
| Multi-site | Hub-and-spoke WireGuard; HQ reaches every client, clients cannot reach each other or HQ |
| DNS | Each site edge resolves its own `.internal` names, generated from the inventory, and forwards the rest upstream: RouterOS `ip dns` plus the DHCP option, OPNsense Unbound over the API; no edge answers the internet |
| Linux | nftables host firewalls, SSH hardening, chrony, node_exporter, systemd units; Debian 13 |
| Services | HAProxy with health checks in front of two Nginx nodes, retrying a refused connection on the other one; PostgreSQL 17 primary and streaming replica |
| Monitoring | Prometheus over the tunnels: node, HAProxy, PostgreSQL, SNMP from routers, ICMP, HTTP and DNS probes; alert rules linked to runbooks and unit-tested with `promtool`; Grafana dashboard |
| Backup and DR | Nightly `pg_dump` from the replica to HQ with retention and staleness alerts; a weekly restore test into a throwaway PostgreSQL server, which CI also runs and compares table by table with the source; drills that take away an application server and the database primary, measure what clients and the data lost, and wait for the alert in Alertmanager |
| Config management | RouterOS exports versioned in git with drift reports (`msptools routeros-backup`) |
| Verification | 35 allow/deny checks run from inside the network (`tests/network/matrix.yml`); a second Ansible run must change nothing; the live monitoring must show every target up, every alert rule reading real series and nothing firing (`msptools monitoring-check`); a fresh backup must restore and match the source; both drills must pass; the same checkout deployed again, with a secret left empty as a power cut leaves it, must configure and pass the matrix and the monitoring check |

## What a CI run shows

Every run uploads its reports as the `lab-reports` artifact. From
[run 46529969318](https://github.com/lecorrr/msp-infra-lab/actions/runs/46529969318)
(30 November 2026):

| Check | Result |
|---|---|
| Policy matrix | 35 of 35 checks as expected, from inside the network |
| Second Ansible run | no changes on any router, firewall or server |
| Monitoring | 21 targets up, 13 alert rules reading live series, nothing firing |
| Restore test | a fresh backup restored into a throwaway server in 0.5 s, with 200 and 1,000 rows matching the source |
| Load balancer drill | 0 of 40 client requests failed (21 retried on the other server); server out of rotation in 2 s; alert in Alertmanager after 134 s, cleared 10 s after recovery |
| Database drill | replica promoted and writing 0.5 s after the primary stopped; committed data kept (RPO 0); alert in Alertmanager after 76 s |
| Second deploy | the same checkout deployed again over the first deployment's state, with the Grafana secret emptied: every node configured, 35 of 35 checks, 21 targets up and nothing firing |

## Running the lab

Needs a Linux host with KVM, Docker, [containerlab](https://containerlab.dev) 0.83+,
[uv](https://docs.astral.sh/uv/) and `qemu-utils`, about 4 GB of free RAM (half of it for the
OPNsense VM) and 20 GB of free disk. Measured in CI, building and running the lab takes 19 GB:
6 GB of images, 5.7 GB for the 13 containers, 6.6 GB of Docker build cache, which
`docker builder prune` frees once the images exist, and 0.5 GB of downloads. Each run's job
summary shows the current figures.

```bash
make install       # Python tools, Ansible and linters from uv.lock
make lab-images    # MikroTik CHR 7.23.5 and OPNsense 26.7 from the vendors' own images
make lab-all       # deploy, configure, idempotency, policy matrix, monitoring, backups, drills
make lab-down
```

The steps of `lab-all` can be run one at a time (`lab-up`, `lab-configure`, `lab-idempotency`,
`lab-test`, `lab-monitoring`, `lab-backup`, `lab-restore`, `lab-lb-drill`, `lab-drill`). Reports land in `lab/artifacts/`. Grafana is on
`http://172.30.30.12:3000` (user `admin`, password in `lab/.secrets/grafana_admin`).

`lab-up` replaces every node, so it forgets what the old ones handed out (their SSH host keys
and the firewall's API key) and keeps the passwords and keys that Ansible installs on the new
ones. A run cut short by a power cut or Ctrl-C needs no cleanup: run it again. A download that
did not finish is fetched again, and a secret left empty is made again.

## Development

```bash
make check         # ruff, yamllint, shellcheck, mypy --strict, pytest (coverage floor), ansible-lint (production)
```

The tests run the PHP scripts that `msptools` sends to OPNsense against stand-ins for its
includes, so they need `php` (8.1+) on the machine; the alert rule tests need `promtool` (from
the `prometheus` package), and the backup script tests run against a throwaway PostgreSQL
server, so they need its binaries (`postgresql`).

| Path | Contents |
|---|---|
| `ansible/` | Inventory with the addressing plan, playbooks and roles |
| `src/msptools/` | Operations tooling: router backups, OPNsense applier, policy matrix, failover drill, WireGuard keys |
| `lab/` | containerlab topology, image builds, scripts |
| `tests/` | Unit tests, lab contract tests, network policy matrix |
| `docs/` | [Architecture](docs/architecture.md) and [runbooks](docs/runbooks/) |

## Lab shortcuts

These are deliberate and limited to the lab; [docs/architecture.md](docs/architecture.md#lab-versus-production)
lists what changes in production: default appliance credentials, the RouterOS API without TLS
on the management network, a self-signed OPNsense certificate and secrets kept in
`lab/.secrets/` instead of Ansible Vault. The free CHR licence limits each interface to 1 Mbit/s,
which is plenty for the lab.

## License

MIT

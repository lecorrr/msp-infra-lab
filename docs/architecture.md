# Architecture

## Sites and addressing

The plan lives in `ansible/inventory/lab/group_vars/all.yml` and the host_vars next to it;
`tests/unit/test_lab_contract.py` checks that the containerlab topology matches it.

| Site | Network | Edge | Segments |
|---|---|---|---|
| MSP HQ | 10.10.0.0/16 | hq-rtr (RouterOS) | VLAN 10 servers 10.10.10.0/24: hq-mon .10, hq-backup .20 |
| Client A | 10.20.0.0/16 | sitea-rtr (RouterOS) | VLAN 10 users 10.20.10.0/24 (DHCP .100-.199); VLAN 20 servers 10.20.20.0/24: lb .10, app1 .21, app2 .22, db1 .31, db2 .32 |
| Client B | 10.30.0.0/16 | siteb-fw (OPNsense) | LAN 10.30.10.0/24: pc .50 |
| Tunnels | 10.255.0.0/24 | WireGuard, UDP 51820 | hq .1 (hub), sitea .2, siteb .3 |
| ISP | 203.0.113.0/24 | isp | /30 per site: hq .2, sitea .6, siteb .10 |
| Management | 172.30.30.0/24 | containerlab | out-of-band; Ansible and msptools only |

Each site edge is that site's resolver for `<site>.internal` (`hq`, `sitea`, `siteb`): every
Linux host `<site>-<name>` with a fixed address is `<name>.<site>.internal`, plus aliases such
as `app.sitea.internal` for the load balancer. Everything else is forwarded to the ISP's
resolver. `.internal` is reserved for private use, so these names cannot clash with real ones.

## Traffic policy

Every row is a check in `tests/network/matrix.yml`.

| From | To | Result | Enforced by |
|---|---|---|---|
| Client staff | Internet | allowed, NAT | site edge |
| Client A staff | Client A web tier (LB only) | allowed | sitea-rtr inter-VLAN rule |
| Client A staff | App servers, database | denied | sitea-rtr default deny |
| Client A | Client B, and back | denied | hq-rtr isolation rule, no spoke routes |
| Clients | MSP HQ LAN | denied | spoke and hub forward chains |
| MSP HQ | Client networks | allowed | hub, spoke and OPNsense rules |
| MSP monitoring | Client databases | denied | nftables on the database hosts |
| MSP backup server | Client A replica, 5432 | allowed | nftables and pg_hba |
| Internet | Router and firewall management | denied | input chains, OPNsense WAN default |
| Site clients | Their edge's resolver, port 53 | allowed | input rule for the LAN list, OPNsense LAN rule |
| Client B | Client A's resolver | denied | hub isolation |
| MSP HQ | Every site's resolver | allowed | MSP operations rule, OPNsense rule for HQ |
| Internet | Any edge's resolver | denied | input chains, OPNsense WAN default |

## Design decisions

- **Hub-and-spoke WireGuard.** Client sites have only the MSP routes, and the hub drops
  spoke-to-spoke traffic, so one compromised client cannot reach another.
- **Declarative router config.** `api_modify` with `handle_absent_entries: remove` and
  `ensure_order` makes the inventory the full description of firewall, NAT, VLANs and routes;
  anything added by hand is removed on the next run and shows up first in the
  `routeros-backup` drift report.
- **OPNsense over its API where it has one.** The applier matches objects by name, updates only
  differing fields and applies each subsystem before the next phase depends on it, so
  OPNsense validates every change. OPNsense 26.7 has no API for interface addresses, so
  those, and the one-time API key, go over SSH: short PHP scripts in `msptools/php` that use
  the same functions as the console menu and change only what differs.
- **DNS at the edge.** Each site resolves its own names even when the tunnel is down, and the
  records come from the inventory, so a new server is in DNS on the next run. The resolvers
  answer only their LAN and the MSP: an edge that answers the internet becomes an open
  resolver for reflection attacks, so the matrix asks every edge from the internet side.
- **Monitoring over the tunnels.** Prometheus reaches clients the way an engineer would, so a
  broken tunnel shows up as `SiteTunnelDown` and failed scrapes, not as silence.
- **Backups from the replica, pulled to HQ.** The primary carries no backup load, backups
  leave the client site, and each run publishes its result for the `BackupStale` and
  `BackupFailed` alerts.
- **A backup counts once it has been restored.** Every week the backup server restores the
  newest dump into a throwaway PostgreSQL server that exists only for that run; CI does the
  same with a fresh backup and compares every table with the source. Roles and grants are code
  in the `postgresql` role, so the dump carries data only.
- **Alerts that can fire.** Every rule has a `promtool` unit test, and the lab check fails when
  a rule reads a series that does not exist, which is how an alert usually goes silent for
  good. `PostgresDown` watches `pg_up`, because the exporter keeps answering when the
  database behind it stops.
- **Failures are rehearsed.** The load balancer drill stops an application server while a
  client keeps requesting the site: HAProxy retries a refused connection on the other server,
  so the client must see no errors, and `LoadBalancerBackendDown` must reach Alertmanager.
  The database drill loses the primary for good and waits for `PostgresDown` the same way.
- **A lab that can be run twice.** Deploying again replaces every node, so the deploy forgets
  their host keys and the firewall's API key, and a run cut short leaves nothing that the next
  one trusts. CI deploys a second time over the first deployment's state, with a secret left
  empty as a power cut leaves it.
- **Proof, not intent.** The policy matrix, the idempotency run, the monitoring check, the
  restore test and both drills run in CI against the real network operating systems.

## Lab versus production

| Lab | Production |
|---|---|
| `admin/admin` on CHR, `root/opnsense` on OPNsense | Named accounts; passwords and keys in Ansible Vault |
| RouterOS API on 8728 over the management network | `api-ssl` (8729) with a certificate, `routeros_api_tls: true` |
| OPNsense self-signed certificate, `--insecure` | CA-signed GUI certificate, `opnsense_ca_file` |
| Static route to the management network via the LAN port's DHCP gateway (`opnsense_mgmt_gateway`) | Management over the WireGuard tunnel or a dedicated management interface |
| `accept-new` host keys in a known_hosts emptied on every deploy | Pinned host keys from provisioning |
| Chrony with `-x` (containers share the host clock) | Chrony steers the clock |
| Generated secrets in `lab/.secrets/` | Vault or a secrets manager |
| The ISP's dnsmasq stands in for public DNS and knows one name | The ISP's or a public resolver |
| OPNsense forwards the lab's public zone on its own, so Unbound's rebinding protection, which counts TEST-NET-3 as private, keeps its answers | One forwarder for everything |
| Servers resolve through Docker's DNS on the management network, so packages install | Servers use their site's edge resolver |

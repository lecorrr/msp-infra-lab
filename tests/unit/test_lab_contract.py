"""The topology, the inventory and the documentation must describe the same lab."""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any
from urllib.parse import urlparse

import pytest
import yaml
from helpers import ROOT

from msptools.inventory import Inventory, load_inventory

INVENTORY = ROOT / "ansible" / "inventory" / "lab" / "hosts.yml"


@pytest.fixture(scope="module")
def topology() -> dict[str, Any]:
    text = (ROOT / "lab" / "topology.clab.yml").read_text(encoding="utf-8")
    text = re.sub(r"\$\{(\w+):=([^}]*)\}", lambda m: m.group(2), text)
    data: dict[str, Any] = yaml.safe_load(text)
    return data


@pytest.fixture(scope="module")
def inventory() -> Inventory:
    return load_inventory(INVENTORY)


@pytest.fixture(scope="module")
def all_vars() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(
        (INVENTORY.parent / "group_vars" / "all.yml").read_text(encoding="utf-8")
    )
    return data


def _links(topology: dict[str, Any]) -> dict[str, dict[str, str]]:
    """node -> {its interface: peer node}"""
    links: dict[str, dict[str, str]] = defaultdict(dict)
    for link in topology["topology"]["links"]:
        (a_node, a_if), (b_node, b_if) = (e.split(":") for e in link["endpoints"])
        links[a_node][a_if] = b_node
        links[b_node][b_if] = a_node
    return links


def test_same_nodes_and_management_addresses(
    topology: dict[str, Any], inventory: Inventory
) -> None:
    nodes = topology["topology"]["nodes"]
    assert set(nodes) == set(inventory.hosts)
    for name, node in nodes.items():
        assert node["mgmt-ipv4"] == inventory.host(name).get_str("ansible_host"), name


def test_node_kinds_match_inventory_groups(topology: dict[str, Any], inventory: Inventory) -> None:
    expected = {"routeros": "mikrotik_ros", "opnsense": "generic_vm", "linux": "linux"}
    for name, node in topology["topology"]["nodes"].items():
        group = next(g for g in expected if g in inventory.host(name).groups)
        assert node["kind"] == expected[group], name


def test_router_access_ports_are_cabled_to_hosts_on_that_vlan(
    topology: dict[str, Any], inventory: Inventory
) -> None:
    links = _links(topology)
    for router in inventory.group("routeros"):
        for vlan in router.vars["routeros_vlans"]:
            network = vlan["address"].rsplit(".", 1)[0]
            for port in vlan["ports"]:
                host = inventory.host(links[router.name][port])
                iface = host.vars["linux_interfaces"][0]
                assert iface["gateway"] == vlan["address"].split("/")[0], (router.name, port)
                if not iface.get("dhcp"):
                    assert iface["address"].startswith(network + "."), (router.name, port)
        wan_peer = links[router.name][router.vars["routeros_wan"]["interface"]]
        assert wan_peer == "isp"


def test_links_carry_standard_frames(topology: dict[str, Any]) -> None:
    # Containerlab defaults to 9500; the VMs on these links take 1500-byte frames.
    for link in topology["topology"]["links"]:
        assert link.get("mtu") == 1500, link["endpoints"]


def test_isp_links_match_wan_addresses(topology: dict[str, Any], inventory: Inventory) -> None:
    links = _links(topology)["isp"]
    isp_addresses = {
        i["name"]: i["address"] for i in inventory.host("isp").vars["linux_interfaces"]
    }
    for iface, peer in links.items():
        peer_vars = inventory.host(peer).vars
        wan = peer_vars.get("routeros_wan") or peer_vars["opnsense_wan"]
        assert wan["gateway"] == isp_addresses[iface].split("/")[0], peer


def test_wireguard_members_are_the_site_edges(
    all_vars: dict[str, Any], inventory: Inventory
) -> None:
    wg = all_vars["msp_wireguard"]
    edges = {site["edge"] for site in all_vars["msp_sites"].values()}
    assert set(wg["members"]) == edges
    assert wg["hub"] in wg["members"]
    hub_wan = inventory.host(wg["hub"]).vars["routeros_wan"]["address"].split("/")[0]
    assert wg["hub_endpoint"] == hub_wan


def test_lab_routes_cover_every_probed_address_and_nothing_else(all_vars: dict[str, Any]) -> None:
    # msp_lab_prefixes in group_vars/all.yml; hosts route exactly these through the lab, so a
    # probe outside them would test the management network, and a wider prefix can capture
    # the CI runner's own services (its DNS server sits in 10/8).
    prefixes = [
        ipaddress.ip_network(net)
        for site in all_vars["msp_sites"].values()
        for net in site["networks"]
    ]
    prefixes += [
        ipaddress.ip_network(all_vars["msp_wireguard"]["subnet"]),
        ipaddress.ip_network(all_vars["msp_lab_internet"]),
    ]
    matrix = yaml.safe_load((ROOT / "tests" / "network" / "matrix.yml").read_text("utf-8"))
    for check in matrix["checks"]:
        target = ipaddress.ip_address(check.get("target") or urlparse(check["url"]).hostname)
        assert any(target in net for net in prefixes), check["name"]
    management = ipaddress.ip_network(all_vars["msp_mgmt_subnet"])
    assert not any(net.overlaps(management) for net in prefixes)
    assert all(net.prefixlen >= 16 for net in prefixes)


def test_every_alert_points_to_an_existing_runbook() -> None:
    alerts = (ROOT / "ansible/roles/monitoring/templates/alerts.yml.j2").read_text(encoding="utf-8")
    runbooks = set(re.findall(r"runbook: (docs/runbooks/[\w-]+\.md)", alerts))
    assert runbooks
    for runbook in runbooks:
        assert (ROOT / runbook).is_file(), runbook


def test_matrix_sources_are_linux_hosts(inventory: Inventory) -> None:
    matrix = yaml.safe_load((ROOT / "tests/network/matrix.yml").read_text(encoding="utf-8"))
    linux = {h.name for h in inventory.group("linux")}
    assert {c["from"] for c in matrix["checks"]} <= linux


def test_secrets_never_tracked() -> None:
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "lab/.secrets/" in ignore


def _matrix() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(
        (ROOT / "tests/network/matrix.yml").read_text(encoding="utf-8")
    )
    return data


def test_site_names_in_the_matrix_resolve_to_inventory_addresses(
    all_vars: dict[str, Any], inventory: Inventory
) -> None:
    # The edges derive their records from the inventory; the matrix must expect the same.
    domains = {site["domain"]: (key, site) for key, site in all_vars["msp_sites"].items()}
    public = all_vars["msp_dns_public_name"]
    checked = 0
    for check in _matrix()["checks"]:
        if check["probe"] != "dns" or check["expect"] != "allow":
            continue
        name, _, domain = check["query"].partition(".")
        if check["query"] == public["name"]:
            assert check["answer"] == public["address"], check["name"]
            continue
        key, site = domains[domain]
        host = f"{key}-{site.get('aliases', {}).get(name, name)}"
        address = inventory.host(host).vars["linux_interfaces"][0]["address"].split("/")[0]
        assert check["answer"] == address, check["name"]
        checked += 1
    assert checked >= len(domains)


def test_sites_use_the_private_internal_domain(all_vars: dict[str, Any]) -> None:
    for key, site in all_vars["msp_sites"].items():
        assert site["domain"] == f"{key}.internal"


def test_readme_counts_the_policy_checks() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    counted = re.search(r"(\d+) allow/deny checks", readme)
    assert counted
    assert int(counted.group(1)) == len(_matrix()["checks"])

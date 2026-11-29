from __future__ import annotations

from pathlib import Path

import pytest
from helpers import ROOT

from msptools.errors import ConfigError
from msptools.inventory import load_inventory

INVENTORY = """
all:
  vars: {ansible_user: ops, tier: all}
  children:
    sites:
      vars: {tier: sites}
      children:
        sitea:
          vars: {tier: sitea}
          hosts:
            sitea-db1: {ansible_host: 172.30.30.26, tier: host}
            sitea-pc: {ansible_host: 172.30.30.22}
    routeros:
      hosts:
        sitea-rtr: {ansible_host: 172.30.30.21}
"""


@pytest.fixture
def inventory_file(tmp_path: Path) -> Path:
    path = tmp_path / "hosts.yml"
    path.write_text(INVENTORY, encoding="utf-8")
    (tmp_path / "group_vars").mkdir()
    (tmp_path / "group_vars" / "routeros.yml").write_text(
        "routeros_user: admin\nansible_user: admin\n", encoding="utf-8"
    )
    (tmp_path / "host_vars").mkdir()
    (tmp_path / "host_vars" / "sitea-pc.yml").write_text("tier: host_vars\n", encoding="utf-8")
    return path


def test_more_specific_groups_and_hosts_win(inventory_file: Path) -> None:
    inv = load_inventory(inventory_file)
    assert inv.host("sitea-db1").vars["tier"] == "host"
    assert inv.host("sitea-pc").vars["tier"] == "host_vars"
    assert inv.host("sitea-rtr").vars["tier"] == "all"
    assert inv.host("sitea-rtr").vars["ansible_user"] == "admin"


def test_hosts_know_all_their_groups(inventory_file: Path) -> None:
    inv = load_inventory(inventory_file)
    assert inv.host("sitea-db1").groups == {"all", "sites", "sitea"}
    assert [h.name for h in inv.group("sitea")] == ["sitea-db1", "sitea-pc"]


def test_ssh_target_from_inventory(inventory_file: Path) -> None:
    host = load_inventory(inventory_file).host("sitea-rtr")
    target = host.ssh_target(password="pw", user_var="routeros_user")
    assert (target.address, target.username, target.port, target.password) == (
        "172.30.30.21",
        "admin",
        22,
        "pw",
    )


def test_templated_value_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "hosts.yml"
    path.write_text(
        'all:\n  hosts:\n    h1: {ansible_host: \'{{ lookup("env", "X") }}\'}\n', encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="h1: ansible_host is templated"):
        load_inventory(path).host("h1").get_str("ansible_host")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("hosts: {}\n", "must start with an 'all' group"),
        ("[", "not valid YAML"),
        ("- a\n", "mapping"),
    ],
)
def test_malformed_inventory(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "hosts.yml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        load_inventory(path)


def test_unknown_host_and_empty_group(inventory_file: Path) -> None:
    inv = load_inventory(inventory_file)
    with pytest.raises(ConfigError, match="'nope' is not in the inventory"):
        inv.host("nope")
    with pytest.raises(ConfigError, match="group 'empty' has no hosts"):
        inv.group("empty")


def test_missing_variable_is_named(inventory_file: Path) -> None:
    with pytest.raises(ConfigError, match="sitea-pc: variable routeros_password is not set"):
        load_inventory(inventory_file).host("sitea-pc").get_str("routeros_password")


def test_lab_inventory_loads() -> None:
    inv = load_inventory(ROOT / "ansible" / "inventory" / "lab" / "hosts.yml")
    assert {h.name for h in inv.group("routeros")} == {"hq-rtr", "sitea-rtr"}
    for host in inv.hosts.values():
        host.get_str("ansible_host")

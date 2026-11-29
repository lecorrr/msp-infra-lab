"""Read-only view of the Ansible YAML inventory, so tools and playbooks share one host list.

Only literal values are understood. Variables the tools rely on (ansible_host, ansible_user,
ansible_port and the msp_* variables) must not be Jinja
expressions; a templated value is reported as an error instead of being used verbatim.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from msptools.errors import ConfigError
from msptools.ssh import SshTarget


@dataclass(frozen=True, slots=True)
class Host:
    name: str
    groups: frozenset[str]
    vars: Mapping[str, Any] = field(default_factory=dict)

    def get_str(self, key: str, default: str | None = None) -> str:
        value = self.vars.get(key, default)
        if value is None:
            raise ConfigError(f"host {self.name}: variable {key} is not set")
        text = str(value)
        if "{{" in text or "{%" in text:
            raise ConfigError(
                f"host {self.name}: {key} is templated ({text!r}); tools need a literal"
            )
        return text

    def ssh_target(
        self, *, key_file: Path | None = None, password: str | None = None, user_var: str = ""
    ) -> SshTarget:
        username = self.get_str(user_var) if user_var else self.get_str("ansible_user")
        return SshTarget(
            name=self.name,
            address=self.get_str("ansible_host"),
            username=username,
            port=int(self.get_str("ansible_port", "22")),
            key_file=key_file,
            password=password,
        )


@dataclass(frozen=True, slots=True)
class Inventory:
    hosts: Mapping[str, Host]
    base_dir: Path

    def host(self, name: str) -> Host:
        try:
            return self.hosts[name]
        except KeyError:
            raise ConfigError(f"host {name!r} is not in the inventory") from None

    def group(self, name: str) -> list[Host]:
        members = [h for h in self.hosts.values() if name in h.groups]
        if not members:
            raise ConfigError(f"group {name!r} has no hosts")
        return sorted(members, key=lambda h: h.name)


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ConfigError(f"{path}: not valid YAML: {e}") from e
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def _walk(
    group: str,
    node: Mapping[str, Any],
    lineage: tuple[str, ...],
    found: dict[str, list[tuple[tuple[str, ...], dict[str, Any]]]],
    group_vars: dict[str, dict[str, Any]],
) -> None:
    group_vars.setdefault(group, {}).update(node.get("vars") or {})
    path = (*lineage, group)
    for host, host_vars in (node.get("hosts") or {}).items():
        found.setdefault(host, []).append((path, dict(host_vars or {})))
    for child, child_node in (node.get("children") or {}).items():
        _walk(child, child_node or {}, path, found, group_vars)


def load_inventory(path: Path) -> Inventory:
    """Load a YAML inventory plus group_vars/ and host_vars/ next to it.

    Precedence follows Ansible for the cases used here: all, then parent groups, then child
    groups, then host variables in the inventory, then host_vars files.
    """
    root = _read_yaml(path)
    if "all" not in root:
        raise ConfigError(f"{path}: inventory must start with an 'all' group")
    found: dict[str, list[tuple[tuple[str, ...], dict[str, Any]]]] = {}
    inline_group_vars: dict[str, dict[str, Any]] = {}
    _walk("all", root["all"] or {}, (), found, inline_group_vars)

    base = path.parent
    hosts: dict[str, Host] = {}
    for name, placements in found.items():
        groups = {g for lineage, _ in placements for g in lineage}
        ordered = sorted(
            {g: min(lin.index(g) for lin, _ in placements if g in lin) for g in groups}.items(),
            key=lambda item: (item[1], item[0]),
        )
        merged: dict[str, Any] = {}
        for group, _depth in ordered:
            merged.update(inline_group_vars.get(group, {}))
            merged.update(_read_yaml(base / "group_vars" / f"{group}.yml"))
        for _, host_vars in placements:
            merged.update(host_vars)
        merged.update(_read_yaml(base / "host_vars" / f"{name}.yml"))
        hosts[name] = Host(name=name, groups=frozenset(groups), vars=merged)
    return Inventory(hosts=hosts, base_dir=base)

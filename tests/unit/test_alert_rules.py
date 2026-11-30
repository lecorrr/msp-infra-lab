"""Alert rules: rendered from the Ansible template, then unit-tested by promtool."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import jinja2
import yaml
from helpers import ROOT, required_tool

TEMPLATE = ROOT / "ansible" / "roles" / "monitoring" / "templates" / "alerts.yml.j2"
RULE_TESTS = ROOT / "tests" / "alerts" / "msp-alerts.test.yml"
EXPECTED = ROOT / "tests" / "monitoring" / "expected.yml"
ALL_VARS = ROOT / "ansible" / "inventory" / "lab" / "group_vars" / "all.yml"


def _render_rules() -> str:
    lab: dict[str, Any] = yaml.safe_load(ALL_VARS.read_text(encoding="utf-8"))
    # the template renders YAML for Prometheus, not HTML, so there is nothing to escape
    env = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    template = env.from_string(TEMPLATE.read_text(encoding="utf-8"))
    return template.render(app_backends=lab["app_backends"])


def _rule_names() -> set[str]:
    rules = yaml.safe_load(_render_rules())
    return {r["alert"] for group in rules["groups"] for r in group["rules"]}


def test_alert_rules_pass_their_unit_tests(tmp_path: Path) -> None:
    promtool = required_tool("promtool", "the alert rules")
    (tmp_path / "msp-alerts.yml").write_text(_render_rules(), encoding="utf-8")
    shutil.copy(RULE_TESTS, tmp_path / RULE_TESTS.name)

    done = subprocess.run(
        [promtool, "test", "rules", RULE_TESTS.name],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert done.returncode == 0, done.stdout + done.stderr


def test_every_alert_rule_has_a_unit_test() -> None:
    tests = yaml.safe_load(RULE_TESTS.read_text(encoding="utf-8"))["tests"]
    tested = {case["alertname"] for test in tests for case in test["alert_rule_test"]}
    assert tested == _rule_names()


def test_every_alert_rule_lists_the_series_it_reads() -> None:
    # tests/monitoring/expected.yml drives the runtime check against the lab's Prometheus
    expected = yaml.safe_load(EXPECTED.read_text(encoding="utf-8"))
    assert set(expected["alerts"]) == _rule_names()

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

import pytest
from helpers import ROOT, FakeRunner, fail, ok

from msptools import reachability as rc
from msptools.errors import ConfigError, RemoteError
from msptools.ssh import CommandResult, Runner, SshTarget


def _check(**values: Any) -> rc.Check:
    base: dict[str, Any] = {
        "name": "c",
        "from": "pc",
        "probe": "icmp",
        "target": "10.0.0.1",
        "expect": "allow",
    }
    return rc.Check.model_validate({**base, **values})


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"probe": "tcp"}, "port is required for tcp"),
        ({"port": 22}, "port is required for tcp checks and only for them"),
        ({"target": None}, "need a target"),
        ({"target": "10.0.0.1; rm -rf /"}, "not an IP address or hostname"),
        ({"probe": "http", "target": None}, "plain http"),
        ({"probe": "http", "target": None, "url": "http://x/$(id)"}, "plain http"),
        ({"probe": "http", "url": "http://10.0.0.1/"}, "url, not target"),
        ({"contains": "x"}, "only for http"),
        ({"expect": "maybe"}, "expect"),
        ({"query": "app.sitea.internal"}, "only for dns checks"),
        ({"probe": "dns", "answer": "10.0.0.2"}, "need a query"),
        ({"probe": "dns", "query": "app", "answer": "10.0.0.2"}, "fully qualified"),
        ({"probe": "dns", "query": "a.b;id", "answer": "10.0.0.2"}, "fully qualified"),
        ({"probe": "dns", "query": "a.internal"}, "need the answer they expect"),
        ({"probe": "dns", "query": "a.internal", "answer": "x"}, "answer must be an IPv4"),
        ({"probe": "dns", "query": "a.internal", "target": "ns1.isp"}, "target must be an IPv4"),
        (
            {"probe": "dns", "query": "a.internal", "answer": "10.0.0.2", "expect": "deny"},
            "take no answer",
        ),
        ({"probe": "dns", "query": "a.internal", "answer": "10.0.0.2", "port": 53}, "port"),
    ],
)
def test_invalid_checks(values: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _check(**values)


def test_commands_are_quoted_and_bounded() -> None:
    assert rc.probe_command(_check(), 3) == "ping -c 2 -W 3 -q 10.0.0.1"
    tcp = rc.probe_command(_check(probe="tcp", port=5432), 2.5)
    assert shlex.split(tcp) == ["timeout", "2.5", "bash", "-c", "exec 3<>/dev/tcp/10.0.0.1/5432"]
    http = rc.probe_command(_check(probe="http", target=None, url="http://10.20.20.10/"), 3)
    assert http == "curl -fsS -m 3 http://10.20.20.10/"
    dns = rc.probe_command(_dns("allow", answer="10.20.20.10"), 3)
    assert dns == "dig +time=3 +tries=1 +noall +comments +answer @10.0.0.1 app.sitea.internal A"


def _dns(expect: str, answer: str | None = None) -> rc.Check:
    return _check(probe="dns", query="app.sitea.internal", answer=answer, expect=expect)


# What dig prints, recorded against dnsmasq: an answer, a name it does not have, a query it
# refuses, and no server listening.
DIG_ANSWER = """;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 14190
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
;; ANSWER SECTION:
app.sitea.internal.\t0\tIN\tA\t10.20.20.10

"""
DIG_NXDOMAIN = """;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 53547
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
"""
DIG_REFUSED = """;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 29314
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
"""
DIG_SILENCE = """;; communications error to 10.0.0.1#53: timed out
;; no servers could be reached
"""


OK, MISMATCH = rc.Verdict.OK, rc.Verdict.MISMATCH


@pytest.mark.parametrize(
    ("check", "exit_code", "stdout", "expected"),
    [
        (_dns("allow", "10.20.20.10"), 0, DIG_ANSWER, ("allow", OK, "")),
        (
            _dns("allow", "10.20.20.99"),
            0,
            DIG_ANSWER,
            ("allow", MISMATCH, "answered NOERROR 10.20.20.10, not 10.20.20.99"),
        ),
        (
            _dns("allow", "10.20.20.10"),
            0,
            DIG_NXDOMAIN,
            ("allow", MISMATCH, "answered NXDOMAIN without an address, not 10.20.20.10"),
        ),
        (_dns("allow", "10.20.20.10"), 9, DIG_SILENCE, ("deny", MISMATCH, "no reply")),
        (_dns("deny"), 9, DIG_SILENCE, ("deny", OK, "")),
        (_dns("deny"), 0, DIG_REFUSED, ("deny", OK, "")),
        # an open resolver answers the internet even when it has no such name
        (
            _dns("deny"),
            0,
            DIG_NXDOMAIN,
            ("allow", MISMATCH, "answered NXDOMAIN without an address"),
        ),
    ],
)
def test_dns_outcomes(
    check: rc.Check, exit_code: int, stdout: str, expected: tuple[str, rc.Verdict, str]
) -> None:
    outcome = rc._evaluate(check, exit_code, stdout)
    assert (outcome.observed, outcome.verdict, outcome.detail) == expected


class Network:
    """Answers probes from a set of (source, command-fragment) pairs that succeed."""

    def __init__(
        self, open_paths: set[tuple[str, str]], body: str = "", down: frozenset[str] = frozenset()
    ) -> None:
        self.open = open_paths
        self.body = body
        self.down = down
        self.connections: list[str] = []

    def factory(self, target: SshTarget) -> Runner:
        if target.name in self.down:
            raise RemoteError(f"{target.name}: ssh failed: timed out")
        self.connections.append(target.name)

        def handle(command: str) -> CommandResult:
            if any(src == target.name and frag in command for src, frag in self.open):
                return ok(command, self.body)
            return fail(command, "", 1)

        return FakeRunner(handle)


def _resolve(name: str) -> SshTarget:
    return SshTarget(name, "172.30.30.1", "ops")


MATRIX = rc.Matrix.model_validate(
    {
        "checks": [
            {
                "name": "pc to internet",
                "from": "pc",
                "probe": "icmp",
                "target": "203.0.113.1",
                "expect": "allow",
            },
            {
                "name": "pc to site B",
                "from": "pc",
                "probe": "icmp",
                "target": "10.30.10.50",
                "expect": "deny",
            },
            {
                "name": "mon to db",
                "from": "mon",
                "probe": "tcp",
                "target": "10.20.20.31",
                "port": 5432,
                "expect": "deny",
            },
            {
                "name": "mon to app",
                "from": "mon",
                "probe": "http",
                "url": "http://10.20.20.10/",
                "contains": "app",
                "expect": "allow",
            },
        ]
    }
)


def test_matrix_passes_when_policy_holds() -> None:
    net = Network({("pc", "203.0.113.1"), ("mon", "http://10.20.20.10/")}, body="served by app1")
    outcomes = rc.run_matrix(MATRIX, _resolve, net.factory)
    assert [o.verdict for o in outcomes] == [rc.Verdict.OK] * 4
    assert [o.check.name for o in outcomes] == [c.name for c in MATRIX.checks]
    assert sorted(net.connections) == ["mon", "pc"]


def test_open_path_that_must_be_closed_is_a_mismatch() -> None:
    net = Network(
        {("pc", "203.0.113.1"), ("pc", "10.30.10.50"), ("mon", "http://10.20.20.10/")}, body="app"
    )
    outcomes = {o.check.name: o for o in rc.run_matrix(MATRIX, _resolve, net.factory)}
    assert outcomes["pc to site B"].verdict is rc.Verdict.MISMATCH
    assert outcomes["pc to site B"].observed == "allow"


def test_wrong_http_body_is_a_mismatch() -> None:
    net = Network({("pc", "203.0.113.1"), ("mon", "http://10.20.20.10/")}, body="502 Bad Gateway")
    outcomes = {o.check.name: o for o in rc.run_matrix(MATRIX, _resolve, net.factory)}
    assert outcomes["mon to app"].verdict is rc.Verdict.MISMATCH
    assert "lacks 'app'" in outcomes["mon to app"].detail


def test_unreachable_source_is_an_error_not_a_deny() -> None:
    net = Network({("pc", "203.0.113.1")}, down=frozenset({"mon"}))
    outcomes = {o.check.name: o for o in rc.run_matrix(MATRIX, _resolve, net.factory)}
    assert outcomes["mon to db"].verdict is rc.Verdict.ERROR
    assert outcomes["mon to db"].observed is None
    text = rc.render(list(outcomes.values()))
    assert "mon to db: mon: ssh failed: timed out" in text
    assert text.endswith("2/4 checks as expected")


def test_lab_matrix_is_valid_and_has_isolation_checks() -> None:
    matrix = rc.load_matrix(ROOT / "tests" / "network" / "matrix.yml")
    deny = [c for c in matrix.checks if c.expect == "deny"]
    assert any(
        c.source.startswith("sitea") and c.target and c.target.startswith("10.30.") for c in deny
    )


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("checks: []\n", "at least 1"),
        ("checks: [", "while parsing"),
        (
            "checks:\n  - {name: a, from: x, probe: icmp, target: 1.1.1.1, expect: allow}\n"
            "  - {name: a, from: x, probe: icmp, target: 1.1.1.1, expect: allow}\n",
            "duplicate check names",
        ),
    ],
)
def test_bad_matrix_files(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "m.yml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        rc.load_matrix(path)

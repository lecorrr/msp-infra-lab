"""Verify network policy by probing from inside the network.

A matrix file lists checks: from which host, what to probe (ICMP, a TCP port, an HTTP URL or
a DNS query) and whether it must succeed ("allow") or fail ("deny"). Deny checks matter as
much as allow checks: they are what proves that client sites are isolated from each other and
that no resolver answers the internet.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
from collections import defaultdict
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from msptools.errors import ConfigError, MspToolsError
from msptools.ssh import Runner, SshTarget

_HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_URL = re.compile(r"^https?://[A-Za-z0-9.:\[\]-]+(?:/[A-Za-z0-9._~/%-]*)?$")
# dig's header line and A records, e.g. "www.example.net.\t300\tIN\tA\t203.0.113.1"
_DNS_STATUS = re.compile(r"->>HEADER<<-.*\bstatus: ([A-Z]+)")
_DNS_A_RECORD = re.compile(r"^\S+\s+\d+\s+IN\s+A\s+(\S+)\s*$", re.MULTILINE)


def _check_destination(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        if not _HOSTNAME.match(value):
            raise ValueError(f"not an IP address or hostname: {value!r}") from None
    return value


class Check(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    name: Annotated[str, Field(min_length=1)]
    source: Annotated[str, Field(min_length=1, alias="from")]
    probe: Literal["icmp", "tcp", "http", "dns"]
    target: str | None = None
    port: Annotated[int, Field(ge=1, le=65535)] | None = None
    url: str | None = None
    contains: str | None = None
    query: str | None = None
    answer: str | None = None
    expect: Literal["allow", "deny"]

    @model_validator(mode="after")
    def _fields_fit_probe(self) -> Self:
        if self.probe == "http":
            if not self.url or not _URL.match(self.url):
                raise ValueError("http checks need a plain http(s) url")
            if self.target or self.port:
                raise ValueError("http checks take url, not target/port")
        else:
            if self.target is None:
                raise ValueError(f"{self.probe} checks need a target")
            _check_destination(self.target)
            if (self.probe == "tcp") != (self.port is not None):
                raise ValueError("port is required for tcp checks and only for them")
            if self.url or self.contains:
                raise ValueError("url and contains are only for http checks")
        if self.probe == "dns":
            self._fits_dns()
        elif self.query or self.answer:
            raise ValueError("query and answer are only for dns checks")
        return self

    def _fits_dns(self) -> None:
        """The target is the resolver; an allow check names the address it must answer with."""
        if not self.query or not _HOSTNAME.match(self.query) or "." not in self.query:
            raise ValueError("dns checks need a query: a fully qualified name")
        for field_name in ("target", "answer"):
            value = getattr(self, field_name)
            if field_name == "answer" and value is None:
                continue
            try:
                ipaddress.IPv4Address(value)
            except ValueError:
                raise ValueError(f"dns {field_name} must be an IPv4 address: {value!r}") from None
        if self.expect == "allow":
            if self.answer is None:
                raise ValueError("allow dns checks need the answer they expect")
        elif self.answer is not None:
            raise ValueError("deny dns checks take no answer: the resolver must not reply")


class Matrix(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    timeout_s: Annotated[float, Field(gt=0, le=30)] = 3.0
    checks: Annotated[list[Check], Field(min_length=1)]

    @model_validator(mode="after")
    def _unique_names(self) -> Self:
        names = [c.name for c in self.checks]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        if duplicates:
            raise ValueError(f"duplicate check names: {', '.join(duplicates)}")
        return self


def load_matrix(path: Path) -> Matrix:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return Matrix.model_validate(raw)
    except OSError as e:
        raise ConfigError(f"{path}: cannot read matrix: {e.strerror}") from e
    except (yaml.YAMLError, ValidationError) as e:
        raise ConfigError(f"{path}: {e}") from e


def probe_command(check: Check, timeout_s: float) -> str:
    t = f"{timeout_s:g}"
    if check.probe == "icmp":
        return f"ping -c 2 -W {t} -q {shlex.quote(str(check.target))}"
    if check.probe == "tcp":
        target = f"/dev/tcp/{check.target}/{check.port}"
        return f"timeout {t} bash -c {shlex.quote(f'exec 3<>{target}')}"
    if check.probe == "dns":
        # one try, so a dropped query takes timeout_s and not three times as long
        seconds = max(1, round(timeout_s))
        return (
            f"dig +time={seconds} +tries=1 +noall +comments +answer "
            f"@{shlex.quote(str(check.target))} {shlex.quote(str(check.query))} A"
        )
    return f"curl -fsS -m {t} {shlex.quote(str(check.url))}"


class Verdict(Enum):
    OK = "ok"
    MISMATCH = "mismatch"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Outcome:
    check: Check
    observed: Literal["allow", "deny"] | None
    verdict: Verdict
    detail: str = ""


def _evaluate_dns(check: Check, stdout: str) -> Outcome:
    """A resolver that answers at all, even NXDOMAIN, took the query; REFUSED or silence did not."""
    status = _DNS_STATUS.search(stdout)
    if status is None or status.group(1) == "REFUSED":
        seen = "refused" if status else "no reply"
        verdict = Verdict.OK if check.expect == "deny" else Verdict.MISMATCH
        return Outcome(check, "deny", verdict, "" if verdict is Verdict.OK else seen)
    addresses = _DNS_A_RECORD.findall(stdout)
    answered = f"answered {status.group(1)} {', '.join(addresses) or 'without an address'}"
    if check.expect == "deny":
        return Outcome(check, "allow", Verdict.MISMATCH, answered)
    if check.answer not in addresses:
        return Outcome(check, "allow", Verdict.MISMATCH, f"{answered}, not {check.answer}")
    return Outcome(check, "allow", Verdict.OK)


def _evaluate(check: Check, exit_code: int, stdout: str) -> Outcome:
    if check.probe == "dns":
        return _evaluate_dns(check, stdout)
    observed: Literal["allow", "deny"] = "allow" if exit_code == 0 else "deny"
    if observed == "allow" and check.contains is not None and check.contains not in stdout:
        return Outcome(check, observed, Verdict.MISMATCH, f"response lacks {check.contains!r}")
    verdict = Verdict.OK if observed == check.expect else Verdict.MISMATCH
    return Outcome(check, observed, verdict)


def _run_source(
    source: SshTarget,
    checks: Sequence[Check],
    factory: Callable[[SshTarget], Runner],
    timeout_s: float,
) -> list[Outcome]:
    try:
        with factory(source) as runner:
            return [
                _evaluate(c, r.exit_code, r.stdout)
                for c in checks
                for r in [runner.run(probe_command(c, timeout_s), timeout_s=timeout_s + 10)]
            ]
    except MspToolsError as e:
        return [Outcome(c, None, Verdict.ERROR, str(e)) for c in checks]


def run_matrix(
    matrix: Matrix,
    resolve: Callable[[str], SshTarget],
    factory: Callable[[SshTarget], Runner],
) -> list[Outcome]:
    by_source: dict[str, list[Check]] = defaultdict(list)
    for check in matrix.checks:
        by_source[check.source].append(check)
    targets = {name: resolve(name) for name in by_source}
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(by_source)))) as pool:
        futures = [
            pool.submit(_run_source, targets[name], checks, factory, matrix.timeout_s)
            for name, checks in by_source.items()
        ]
        outcomes = [o for f in futures for o in f.result()]
    order = {c.name: i for i, c in enumerate(matrix.checks)}
    return sorted(outcomes, key=lambda o: order[o.check.name])


def render(outcomes: Sequence[Outcome]) -> str:
    rows = [("RESULT", "EXPECT", "SEEN", "FROM", "CHECK")]
    for o in outcomes:
        label = o.verdict.name if o.verdict is not Verdict.OK else "ok"
        rows.append((label, o.check.expect, o.observed or "-", o.check.source, o.check.name))
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    lines = [
        "  ".join([*(c.ljust(w) for c, w in zip(r, widths, strict=False)), r[4]]) for r in rows
    ]
    lines.extend(f"  {o.check.name}: {o.detail}" for o in outcomes if o.detail)
    passed = sum(o.verdict is Verdict.OK for o in outcomes)
    lines.append(f"\n{passed}/{len(outcomes)} checks as expected")
    return "\n".join(lines)

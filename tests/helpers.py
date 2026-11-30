from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Self

import pytest

from msptools.ssh import CommandResult

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"

Handler = Callable[[str], CommandResult]


def required_tool(name: str, purpose: str) -> str:
    """Path of a tool a test runs; missing is a skip on a laptop and a failure in CI."""
    found = shutil.which(name)
    if found:
        return found
    if os.environ.get("CI"):
        pytest.fail(f"{name} is not installed, so {purpose} cannot be tested")
    pytest.skip(f"{name} is not installed")


def ok(command: str, stdout: str = "") -> CommandResult:
    return CommandResult(command, 0, stdout, "")


def fail(command: str, stderr: str = "error", code: int = 1) -> CommandResult:
    return CommandResult(command, code, "", stderr)


class FakeRunner:
    """Answers each command through a handler; records what was run."""

    def __init__(self, handler: Handler) -> None:
        self._handler = handler
        self.commands: list[str] = []
        self.stdin: list[str | None] = []

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    def run(
        self, command: str, timeout_s: float | None = None, stdin: str | None = None
    ) -> CommandResult:
        self.commands.append(command)
        self.stdin.append(stdin)
        return self._handler(command)

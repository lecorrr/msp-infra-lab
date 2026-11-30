from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Literal, Protocol, Self

import paramiko

from msptools.errors import RemoteError

log = logging.getLogger(__name__)

HostKeyPolicy = Literal["reject", "accept-new"]


@dataclass(frozen=True, slots=True)
class CommandResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


@dataclass(frozen=True, slots=True)
class SshTarget:
    name: str
    address: str
    username: str
    port: int = 22
    key_file: Path | None = None
    password: str | None = None


class Runner(Protocol):
    """Runs commands on one host. Implementations are used as context managers."""

    def run(
        self, command: str, timeout_s: float | None = None, stdin: str | None = None
    ) -> CommandResult: ...

    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...


class RunnerFactory(Protocol):
    def __call__(self, target: SshTarget) -> Runner: ...


class SshRunner:
    """SSH command runner with an explicit host key policy.

    "reject" is the default and the only policy for real networks. "accept-new" exists for
    the disposable lab, where hosts are recreated with new keys on every deploy; new keys are
    then recorded in the given known_hosts file, and a changed key is still refused.
    """

    def __init__(
        self,
        target: SshTarget,
        *,
        known_hosts: Path,
        policy: HostKeyPolicy = "reject",
        timeout_s: float = 10.0,
    ) -> None:
        self._target = target
        self._known_hosts = known_hosts
        self._policy = policy
        self._timeout_s = timeout_s
        self._client: paramiko.SSHClient | None = None

    def __enter__(self) -> Self:
        t = self._target
        client = paramiko.SSHClient()
        if self._known_hosts.exists():
            client.load_host_keys(str(self._known_hosts))
        if self._policy == "accept-new":
            self._known_hosts.parent.mkdir(parents=True, exist_ok=True)
            self._known_hosts.touch(exist_ok=True)
            client.load_host_keys(str(self._known_hosts))
            # Lab only, chosen explicitly by the caller; see the class docstring.
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # noqa: S507
        else:
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(
                t.address,
                port=t.port,
                username=t.username,
                key_filename=str(t.key_file) if t.key_file else None,
                password=t.password,
                timeout=self._timeout_s,
                banner_timeout=self._timeout_s,
                auth_timeout=self._timeout_s,
                allow_agent=False,
                look_for_keys=False,
            )
        except (paramiko.SSHException, OSError) as e:
            client.close()
            detail = (e.strerror if isinstance(e, OSError) else None) or str(e)
            raise RemoteError(f"{t.name} ({t.address}:{t.port}): ssh failed: {detail}") from e
        self._client = client
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def run(
        self, command: str, timeout_s: float | None = None, stdin: str | None = None
    ) -> CommandResult:
        if self._client is None:
            raise RemoteError(f"{self._target.name}: runner used outside its context manager")
        log.debug("%s: %s", self._target.name, command)
        try:
            # Commands come from this package or from checked lab files, never from a network peer.
            channel_in, stdout, stderr = self._client.exec_command(
                command, timeout=timeout_s or self._timeout_s
            )
            if stdin is not None:
                channel_in.write(stdin)
                channel_in.channel.shutdown_write()
            exit_code = stdout.channel.recv_exit_status()
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
        except (TimeoutError, paramiko.SSHException, OSError) as e:
            raise RemoteError(f"{self._target.name}: {command!r} failed: {e}") from e
        return CommandResult(command, exit_code, out, err)


def ssh_runner_factory(
    known_hosts: Path, policy: HostKeyPolicy = "reject", timeout_s: float = 10.0
) -> RunnerFactory:
    def factory(target: SshTarget) -> Runner:
        return SshRunner(target, known_hosts=known_hosts, policy=policy, timeout_s=timeout_s)

    return factory

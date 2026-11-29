from __future__ import annotations

import argparse
import json
import stat
from pathlib import Path

import pytest
from helpers import ROOT

from msptools import cli, wgkeys
from msptools.errors import ConfigError

# RFC 7748 section 6.1, Alice's key pair, base64-encoded as WireGuard prints keys.
RFC_PRIVATE = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
RFC_PUBLIC = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="


def test_public_key_matches_rfc_7748() -> None:
    assert wgkeys.public_from_private(RFC_PRIVATE) == RFC_PUBLIC


def test_generated_pair_is_consistent() -> None:
    private, public = wgkeys.generate_keypair()
    assert wgkeys.public_from_private(private) == public


@pytest.mark.parametrize(
    ("key", "message"), [("not base64!", "not a base64"), ("AAAA", "32 bytes")]
)
def test_bad_private_keys(key: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        wgkeys.public_from_private(key)


def test_keypair_is_created_once_with_private_permissions(tmp_path: Path) -> None:
    first = wgkeys.ensure_keypair(tmp_path, "hq-rtr")
    second = wgkeys.ensure_keypair(tmp_path, "hq-rtr")
    assert first[2] is True
    assert second[2] is False
    assert first[:2] == second[:2]
    assert stat.S_IMODE((tmp_path / "hq-rtr.key").stat().st_mode) == 0o600


def test_missing_public_file_is_restored(tmp_path: Path) -> None:
    _, public, _ = wgkeys.ensure_keypair(tmp_path, "r1")
    (tmp_path / "r1.pub").unlink()
    assert wgkeys.ensure_keypair(tmp_path, "r1")[1] == public
    assert (tmp_path / "r1.pub").read_text(encoding="utf-8").strip() == public


@pytest.mark.parametrize("name", ["", "../x", ".hidden"])
def test_unsafe_key_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(ConfigError, match="invalid key name"):
        wgkeys.ensure_keypair(tmp_path, name)


def test_every_command_has_a_handler() -> None:
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(sub.choices) == set(cli.COMMANDS)


def test_wg_key_prints_only_public_keys(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["wg-key", "--dir", str(tmp_path), "hq-rtr", "sitea-rtr"]) == cli.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert set(out) == {"hq-rtr", "sitea-rtr"}
    private = (tmp_path / "hq-rtr.key").read_text(encoding="utf-8").strip()
    assert private not in json.dumps(out)


def test_config_errors_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(
        [
            "reachability",
            "-i",
            str(tmp_path / "missing.yml"),
            "--known-hosts",
            str(tmp_path / "kh"),
            "--matrix",
            str(ROOT / "tests" / "network" / "matrix.yml"),
            "--key",
            str(tmp_path / "k"),
        ]
    )
    assert code == cli.EXIT_USAGE
    assert "must start with an 'all' group" in capsys.readouterr().err


def test_opnsense_spec_error_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    spec = tmp_path / "spec.json"
    spec.write_text('{"rules": [{"description": "no prefix"}]}', encoding="utf-8")
    code = cli.main(
        [
            "opnsense-apply",
            "--url",
            "https://fw",
            "--key-file",
            str(tmp_path / "k.json"),
            "--spec",
            str(spec),
            "--insecure",
        ]
    )
    assert code == cli.EXIT_USAGE
    assert "must start with 'msp:'" in capsys.readouterr().err


def test_router_password_from_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from msptools.inventory import Host

    host = Host("r1", frozenset({"routeros"}), {"routeros_password": "lab"})
    args = argparse.Namespace(password_env="")
    assert cli._router_password(host, args) == "lab"
    monkeypatch.setenv("RTR_PW", "vault-secret")
    assert cli._router_password(host, argparse.Namespace(password_env="RTR_PW")) == "vault-secret"
    monkeypatch.delenv("RTR_PW")
    with pytest.raises(ConfigError, match="RTR_PW is empty"):
        cli._router_password(host, argparse.Namespace(password_env="RTR_PW"))

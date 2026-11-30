"""The scripts that run before the lab exists: preparing the secrets a deploy needs, and
fetching what the images are built from.

Both are run again on the same checkout: a second deploy replaces every node, and a run can be
cut short by a power cut or Ctrl-C. Nothing left behind may be taken for valid.
"""

from __future__ import annotations

import bz2
import os
import subprocess
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
from helpers import ROOT, required_tool

SETUP_SECRETS = ROOT / "lab" / "scripts" / "setup-secrets.sh"
BUILD_IMAGES = ROOT / "lab" / "scripts" / "build-images.sh"
DISK = b"disk image " * 20_000


def _setup_secrets(secrets: Path) -> subprocess.CompletedProcess[str]:
    bash = required_tool("bash", "the lab scripts")
    required_tool("ssh-keygen", "the lab SSH key")
    return subprocess.run(
        [bash, str(SETUP_SECRETS)],
        env={**os.environ, "LAB_SECRETS_DIR": str(secrets)},
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )


def _public_key(private: Path) -> str:
    """The base64 part of the public key that a private key file loads as."""
    result = subprocess.run(
        [required_tool("ssh-keygen", "the lab SSH key"), "-y", "-P", "", "-f", str(private)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return result.stdout.split()[1]


def _stored_public_key(secrets: Path) -> str:
    return (secrets / "id_ed25519.pub").read_text(encoding="utf-8").split()[1]


def test_a_first_deploy_gets_a_key_pair_and_an_empty_known_hosts(tmp_path: Path) -> None:
    secrets = tmp_path / ".secrets"

    _setup_secrets(secrets)

    assert _stored_public_key(secrets) == _public_key(secrets / "id_ed25519")
    assert (secrets / "known_hosts").read_text(encoding="utf-8") == ""
    assert secrets.stat().st_mode & 0o777 == 0o700


def test_a_second_deploy_forgets_what_the_old_nodes_handed_out(tmp_path: Path) -> None:
    secrets = tmp_path / ".secrets"
    _setup_secrets(secrets)
    key = (secrets / "id_ed25519").read_bytes()
    (secrets / "known_hosts").write_text("172.30.30.12 ssh-ed25519 AAAAold\n", encoding="utf-8")
    (secrets / "opnsense-siteb-fw.json").write_text('{"key": "k", "secret": "s"}\n', "utf-8")
    (secrets / "opnsense-siteb-fw-spec.json").write_text("{}\n", encoding="utf-8")
    installed_by_ansible = {"grafana_admin": "pw\n", "wireguard/hq-rtr.key": "private\n"}
    (secrets / "wireguard").mkdir()
    for name, text in installed_by_ansible.items():
        (secrets / name).write_text(text, encoding="utf-8")

    _setup_secrets(secrets)

    assert (secrets / "known_hosts").read_text(encoding="utf-8") == ""
    assert not list(secrets.glob("opnsense-*.json"))
    kept = {name: (secrets / name).read_text(encoding="utf-8") for name in installed_by_ansible}
    assert kept == installed_by_ansible
    assert (secrets / "id_ed25519").read_bytes() == key


def test_a_secret_left_empty_is_removed_so_it_is_made_again(tmp_path: Path) -> None:
    secrets = tmp_path / ".secrets"
    (secrets / "wireguard").mkdir(parents=True)
    empty = [secrets / "grafana_admin", secrets / "wireguard" / "hq-rtr.key"]
    for path in empty:
        path.touch()

    result = _setup_secrets(secrets)

    for path in empty:
        assert not path.exists()
        assert str(path) in result.stdout


@pytest.mark.parametrize(
    "content",
    [b"", b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA", b"\0" * 64],
    ids=["empty", "cut short", "garbage"],
)
def test_a_key_that_does_not_load_is_replaced(tmp_path: Path, content: bytes) -> None:
    secrets = tmp_path / ".secrets"
    secrets.mkdir()
    (secrets / "id_ed25519").write_bytes(content)
    (secrets / "id_ed25519.pub").write_text("ssh-ed25519 AAAAstale\n", encoding="utf-8")

    _setup_secrets(secrets)

    assert _stored_public_key(secrets) == _public_key(secrets / "id_ed25519")


def test_a_public_key_left_empty_is_derived_from_the_kept_private_key(tmp_path: Path) -> None:
    secrets = tmp_path / ".secrets"
    _setup_secrets(secrets)
    public = _stored_public_key(secrets)
    (secrets / "id_ed25519.pub").write_bytes(b"")

    _setup_secrets(secrets)

    assert _stored_public_key(secrets) == public


@dataclass(frozen=True)
class Archive:
    """One kind of download the image build unpacks."""

    name: str
    write: Callable[[Path], None]
    command: Callable[[Path], list[str]]
    unpacked: Callable[[Path], Path]


def _write_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("chr.vmdk", DISK)


def _write_bz2(path: Path) -> None:
    path.write_bytes(bz2.compress(DISK))


ARCHIVES = [
    Archive(
        "chr.vmdk.zip",
        _write_zip,
        lambda base: ["unzip", "-o", "-q", "-d", str(base / "routeros")],
        lambda base: base / "routeros" / "chr.vmdk",
    ),
    Archive(
        "nano.img.bz2",
        _write_bz2,
        lambda base: ["bunzip2", "-k", "-f"],
        lambda base: base / "nano.img",
    ),
]


@pytest.fixture(params=ARCHIVES, ids=lambda archive: archive.name)
def archive(request: pytest.FixtureRequest) -> Archive:
    kind: Archive = request.param
    return kind


@dataclass(frozen=True)
class Mirror:
    """A complete archive to download, and one cut short."""

    complete: Path
    cut_short: Path

    @staticmethod
    def url(path: Path) -> str:
        return path.as_uri()


@pytest.fixture
def mirror(tmp_path: Path, archive: Archive) -> Mirror:
    served = tmp_path / "mirror"
    served.mkdir()
    complete = served / archive.name
    archive.write(complete)
    cut_short = served / f"cut-{archive.name}"
    cut_short.write_bytes(complete.read_bytes()[: complete.stat().st_size // 2])
    return Mirror(complete, cut_short)


def _unpack(build: Path, url: str, archive: Archive) -> subprocess.CompletedProcess[str]:
    for tool in ("curl", archive.command(build)[0]):
        required_tool(tool, "downloading and unpacking the image sources")
    return subprocess.run(
        [
            required_tool("bash", "the lab scripts"),
            "-c",
            'source "$1"; shift; unpack "$@"',
            "unpack",
            str(BUILD_IMAGES),
            url,
            str(build / archive.name),
            *archive.command(build),
        ],
        env={**os.environ, "LAB_BUILD_DIR": str(build)},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def test_an_archive_is_downloaded_once_and_unpacked(
    tmp_path: Path, archive: Archive, mirror: Mirror
) -> None:
    build = tmp_path / "build"
    build.mkdir()

    result = _unpack(build, Mirror.url(mirror.complete), archive)

    assert result.returncode == 0, result.stderr
    assert (build / archive.name).read_bytes() == mirror.complete.read_bytes()
    assert archive.unpacked(build).read_bytes() == DISK
    assert not list(build.glob("*.part"))


def test_a_kept_archive_is_unpacked_without_downloading_it(
    tmp_path: Path, archive: Archive, mirror: Mirror
) -> None:
    build = tmp_path / "build"
    build.mkdir()
    (build / archive.name).write_bytes(mirror.complete.read_bytes())

    result = _unpack(build, Mirror.url(tmp_path / "gone"), archive)

    assert result.returncode == 0, result.stderr
    assert archive.unpacked(build).read_bytes() == DISK


def test_a_kept_archive_cut_short_is_downloaded_again(
    tmp_path: Path, archive: Archive, mirror: Mirror
) -> None:
    build = tmp_path / "build"
    build.mkdir()
    (build / archive.name).write_bytes(mirror.cut_short.read_bytes())

    result = _unpack(build, Mirror.url(mirror.complete), archive)

    assert result.returncode == 0, result.stderr
    assert "downloading it again" in result.stderr
    assert (build / archive.name).read_bytes() == mirror.complete.read_bytes()
    assert archive.unpacked(build).read_bytes() == DISK


def test_a_failed_download_leaves_nothing_under_the_archive_name(
    tmp_path: Path, archive: Archive, mirror: Mirror
) -> None:
    build = tmp_path / "build"
    build.mkdir()

    result = _unpack(build, Mirror.url(tmp_path / "gone"), archive)

    assert result.returncode != 0
    assert not (build / archive.name).exists()


def test_a_download_that_does_not_unpack_fails_the_build(
    tmp_path: Path, archive: Archive, mirror: Mirror
) -> None:
    build = tmp_path / "build"
    build.mkdir()

    result = _unpack(build, Mirror.url(mirror.cut_short), archive)

    assert result.returncode != 0
    assert not archive.unpacked(build).exists()


def _git(*args: str | Path) -> str:
    result = subprocess.run(
        [
            required_tool("git", "fetching vrnetlab"),
            "-c",
            "user.name=lab",
            "-c",
            "user.email=lab@example.net",
            *map(str, args),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return result.stdout.strip()


@pytest.fixture
def vrnetlab_upstream(tmp_path: Path) -> tuple[Path, str]:
    """A stand-in for the vrnetlab repository, and the commit the build pins."""
    required_tool("git", "fetching vrnetlab")
    upstream = tmp_path / "upstream"
    (upstream / "opnsense").mkdir(parents=True)
    (upstream / "opnsense" / "Makefile").write_text("build:\n", encoding="utf-8")
    _git("init", "--quiet", upstream)
    _git("-C", upstream, "add", ".")
    _git("-C", upstream, "commit", "--quiet", "-m", "vrnetlab")
    return upstream, _git("-C", upstream, "rev-parse", "HEAD")


def _fetch_vrnetlab(build: Path, upstream: Path, commit: str) -> None:
    subprocess.run(
        [
            required_tool("bash", "the lab scripts"),
            "-c",
            'source "$1"; VRNETLAB_REPO=$2; VRNETLAB_COMMIT=$3; fetch_vrnetlab',
            "fetch",
            str(BUILD_IMAGES),
            str(upstream),
            commit,
        ],
        env={**os.environ, "LAB_BUILD_DIR": str(build)},
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )


def test_a_clone_cut_short_is_cloned_again(
    tmp_path: Path, vrnetlab_upstream: tuple[Path, str]
) -> None:
    upstream, commit = vrnetlab_upstream
    build = tmp_path / "build"
    (build / "vrnetlab.part" / ".git").mkdir(parents=True)

    _fetch_vrnetlab(build, upstream, commit)

    assert _git("-C", build / "vrnetlab", "rev-parse", "HEAD") == commit
    assert not (build / "vrnetlab.part").exists()


def test_a_file_an_interrupted_build_left_empty_is_restored(
    tmp_path: Path, vrnetlab_upstream: tuple[Path, str]
) -> None:
    upstream, commit = vrnetlab_upstream
    build = tmp_path / "build"
    _fetch_vrnetlab(build, upstream, commit)
    makefile = build / "vrnetlab" / "opnsense" / "Makefile"
    makefile.write_bytes(b"")

    _fetch_vrnetlab(build, upstream, commit)

    assert makefile.read_text(encoding="utf-8") == "build:\n"

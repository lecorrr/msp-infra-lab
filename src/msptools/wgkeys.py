"""WireGuard key pairs (Curve25519, base64 as wg(8) prints them)."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from msptools.errors import ConfigError


def generate_keypair() -> tuple[str, str]:
    private = X25519PrivateKey.generate()
    raw_private = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    raw_public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw_private).decode(), base64.b64encode(raw_public).decode()


def public_from_private(private_b64: str) -> str:
    try:
        raw = base64.b64decode(private_b64, validate=True)
    except ValueError as e:
        raise ConfigError(f"not a base64 WireGuard key: {e}") from e
    if len(raw) != 32:
        raise ConfigError(f"WireGuard private keys are 32 bytes, got {len(raw)}")
    public = X25519PrivateKey.from_private_bytes(raw).public_key()
    return base64.b64encode(public.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def ensure_keypair(directory: Path, name: str) -> tuple[str, str, bool]:
    """Create <name>.key and <name>.pub once; later calls return the stored pair."""
    if not name or "/" in name or name.startswith("."):
        raise ConfigError(f"invalid key name {name!r}")
    key_path, pub_path = directory / f"{name}.key", directory / f"{name}.pub"
    if key_path.exists():
        private = key_path.read_text(encoding="utf-8").strip()
        public = public_from_private(private)
        if not pub_path.exists() or pub_path.read_text(encoding="utf-8").strip() != public:
            pub_path.write_text(public + "\n", encoding="utf-8")
        return private, public, False
    directory.mkdir(parents=True, exist_ok=True)
    private, public = generate_keypair()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(private + "\n")
    pub_path.write_text(public + "\n", encoding="utf-8")
    return private, public, True

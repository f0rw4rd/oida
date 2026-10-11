"""Single-key Fernet encryption for lab files.

Everything that knows about the cipher is in this module, so moving to
per-maintainer keys later (sops + age) only replaces this file.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from tools.lab.errors import LabError
from tools.lab.paths import key_file

# Every Fernet token starts with version byte 0x80 + timestamp, which base64s
# to this prefix. Cheap check that a committed .enc file really is encrypted.
TOKEN_PREFIX = b"gAAAAA"


def _fernet_cls():
    try:
        from cryptography.fernet import Fernet, InvalidToken
    except ImportError as e:
        raise LabError("cryptography missing: run `uv sync --all-extras`") from e
    return Fernet, InvalidToken


def load_key() -> bytes:
    """The key from $OIDA_LAB_KEY, else from the key file (must be 0600-ish)."""
    env = os.environ.get("OIDA_LAB_KEY")
    if env:
        return env.strip().encode()
    path = key_file()
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        raise LabError(
            f"no lab key at {path}: get it from a maintainer, or run "
            "`python -m tools.lab keygen` for a new lab"
        ) from None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise LabError(f"{path} is readable by others; chmod 600 it")
    return path.read_bytes().strip()


def generate_key(path: Path) -> None:
    """Write a new key to ``path``, refusing to overwrite an existing one."""
    Fernet, _ = _fernet_cls()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise LabError(f"{path} already exists; not overwriting a key") from None
    with os.fdopen(fd, "wb") as f:
        f.write(Fernet.generate_key() + b"\n")


def encrypt(data: bytes, key: bytes) -> bytes:
    Fernet, _ = _fernet_cls()
    return Fernet(key).encrypt(data)


def decrypt(token: bytes, key: bytes) -> bytes:
    Fernet, InvalidToken = _fernet_cls()
    try:
        return Fernet(key).decrypt(token.strip())
    except InvalidToken:
        raise LabError("decryption failed: wrong key or corrupted file") from None


def read_encrypted(path: Path, key: bytes) -> bytes:
    try:
        token = path.read_bytes()
    except FileNotFoundError:
        raise LabError(f"{path} does not exist") from None
    if not token.startswith(TOKEN_PREFIX):
        raise LabError(f"{path} is not a Fernet token (plaintext committed?)")
    return decrypt(token, key)


def write_encrypted(path: Path, data: bytes, key: bytes) -> None:
    """Encrypt to a sibling temp file and rename, so a crash never truncates."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(encrypt(data, key) + b"\n")
    os.replace(tmp, path)

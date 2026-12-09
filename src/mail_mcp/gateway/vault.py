"""Authenticated encryption for stored mailbox passwords (AES-256-GCM). The key lives in a file outside the database."""

import base64
import binascii
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise VaultError("master key must be 32 bytes")
        self._aes = AESGCM(key)

    @classmethod
    def from_file(cls, path) -> "Vault":
        p = Path(path)
        if p.stat().st_mode & 0o077:
            raise VaultError(f"{p} has unsafe permissions: it must not be readable by group or others (chmod 600)")
        try:
            return cls(base64.b64decode(p.read_text().strip(), validate=True))
        except (binascii.Error, ValueError):
            raise VaultError("master key file must contain 32 bytes, base64 encoded") from None

    def encrypt(self, plaintext: bytes, context: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aes.encrypt(nonce, plaintext, context)

    def decrypt(self, blob: bytes, context: bytes) -> bytes:
        if len(blob) < 12 + 16:
            raise VaultError("stored secret is corrupt")
        try:
            return self._aes.decrypt(blob[:12], blob[12:], context)
        except InvalidTag:
            raise VaultError("stored secret cannot be decrypted (wrong key or context)") from None

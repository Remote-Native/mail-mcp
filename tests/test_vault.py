import base64
import os

import pytest

from mail_mcp.gateway.vault import Vault, VaultError

KEY = bytes(range(32))


def test_roundtrip_and_nonce_is_fresh():
    v = Vault(KEY)
    a, b = v.encrypt(b"secret", b"ctx"), v.encrypt(b"secret", b"ctx")
    assert a != b and b"secret" not in a
    assert v.decrypt(a, b"ctx") == b"secret"


def test_wrong_context_or_tampering_fails():
    v = Vault(KEY)
    blob = v.encrypt(b"secret", b"user1:info")
    with pytest.raises(VaultError):
        v.decrypt(blob, b"user2:info")
    with pytest.raises(VaultError):
        v.decrypt(blob[:-1] + bytes([blob[-1] ^ 1]), b"user1:info")
    with pytest.raises(VaultError):
        Vault(bytes(32)).decrypt(blob, b"user1:info")
    with pytest.raises(VaultError):
        v.decrypt(b"short", b"x")


def test_key_must_be_32_bytes():
    with pytest.raises(VaultError):
        Vault(b"short")


def test_from_file(tmp_path):
    f = tmp_path / "master.key"
    f.write_text(base64.b64encode(KEY).decode() + "\n")
    os.chmod(f, 0o600)
    assert Vault.from_file(f).decrypt(Vault(KEY).encrypt(b"x", b""), b"") == b"x"


def test_from_file_refuses_loose_permissions_and_bad_content(tmp_path):
    f = tmp_path / "master.key"
    f.write_text(base64.b64encode(KEY).decode())
    os.chmod(f, 0o644)
    with pytest.raises(VaultError, match="permissions"):
        Vault.from_file(f)
    os.chmod(f, 0o600)
    f.write_text("not base64 !!")
    with pytest.raises(VaultError):
        Vault.from_file(f)

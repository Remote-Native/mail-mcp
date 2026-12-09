import pytest

from mail_mcp.engine.utf7 import decode, encode

CASES = [
    ("INBOX", "INBOX"),
    ("Sent Items", "Sent Items"),
    ("Entwürfe", "Entw&APw-rfe"),
    ("INBOX.Gelöscht", "INBOX.Gel&APY-scht"),
    ("日本語", "&ZeVnLIqe-"),
    ("R&D", "R&-D"),
    ("&", "&-"),
    ("a€b", "a&IKw-b"),
    ("😀", "&2D3eAA-"),
]


@pytest.mark.parametrize("plain,wire", CASES)
def test_encode(plain, wire):
    assert encode(plain) == wire


@pytest.mark.parametrize("plain,wire", CASES)
def test_decode(plain, wire):
    assert decode(wire) == plain


def test_roundtrip_mixed():
    s = "Archiv/2026/Ärger & Übung"
    assert decode(encode(s)) == s


def test_decode_rejects_garbage():
    with pytest.raises(ValueError):
        decode("&@@@-")

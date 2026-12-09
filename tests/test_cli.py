import re
import stat

import pytest

from mail_mcp import cli
from mail_mcp.engine.imap import Endpoint
from mail_mcp.gateway.store import MailboxSpec, Store
from mail_mcp.gateway.vault import Vault


@pytest.fixture
def adm(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_MCP_HOST", "micfil.remote-native.com")
    monkeypatch.setenv("MAIL_MCP_BASE_PATH", "/mail")
    db, key = tmp_path / "gw.db", tmp_path / "keys" / "master.key"
    base = ["--db", str(db), "--key-file", str(key)]
    cli.main([*base, "genkey"])

    def run(*argv):
        cli.main([*base, *argv])

    run.store = lambda: Store(db, Vault.from_file(key))
    run.key = key
    return run


def test_genkey_makes_a_private_file_prints_no_secret_and_never_overwrites(tmp_path, capsys):
    key = tmp_path / "k" / "master.key"
    cli.main(["--key-file", str(key), "genkey"])
    out = capsys.readouterr().out
    assert stat.S_IMODE(key.stat().st_mode) == 0o600 and key.read_text().strip() not in out
    Vault.from_file(key)
    with pytest.raises(SystemExit, match="refusing to overwrite"):
        cli.main(["--key-file", str(key), "genkey"])


def test_user_add_prints_an_invite_link_that_can_be_claimed_once(adm, capsys):
    adm("user-add", "neu@micfil.com")
    url = re.search(r"https://\S+", capsys.readouterr().out).group(0)
    assert url.startswith("https://micfil.remote-native.com/mail/invite/")
    store = adm.store()
    code = url.rsplit("/", 1)[1]
    assert store.claim_invite(code) == store.user_by_email("neu@micfil.com").id and store.claim_invite(code) is None
    with pytest.raises(SystemExit, match="already exists"):
        adm("user-add", "neu@micfil.com")


def test_invite_for_an_existing_user_and_unknown_user(adm, capsys):
    adm("user-add", "a@micfil.com")
    capsys.readouterr()
    adm("user-invite", "a@micfil.com")
    assert "/invite/" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="no such user"):
        adm("user-invite", "x@micfil.com")


def test_disable_and_enable_and_list(adm, capsys):
    adm("user-add", "a@micfil.com")
    adm("user-disable", "a@micfil.com")
    assert adm.store().user_by_email("a@micfil.com").disabled
    capsys.readouterr()
    adm("user-list")
    assert "a@micfil.com\tdisabled" in capsys.readouterr().out
    adm("user-enable", "a@micfil.com")
    assert not adm.store().user_by_email("a@micfil.com").disabled


def test_mailbox_access_switches_sending_on_only_with_an_allowlist(adm, capsys):
    adm("user-add", "a@micfil.com")
    store = adm.store()
    uid = store.user_by_email("a@micfil.com").id
    smtp = Endpoint("s", 465, "ssl", "u", "p")
    store.add_mailbox(uid, MailboxSpec("info", "info@micfil.com", Endpoint("h", 993, "ssl", "u", "p"), smtp))
    capsys.readouterr()
    adm("mailbox-list", "a@micfil.com")
    assert "draft only" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="--allow"):
        adm("mailbox-access", "a@micfil.com", "info", "--send")
    adm("mailbox-access", "a@micfil.com", "info", "--send", "--allow", "*@kunde.de", "--allow", "x@y.de")
    assert adm.store().mailbox_info(uid)[0]["allowed_recipients"] == ["*@kunde.de", "x@y.de"]
    capsys.readouterr()
    adm("mailbox-list", "a@micfil.com")
    assert "send to *@kunde.de, x@y.de" in capsys.readouterr().out
    adm("mailbox-access", "a@micfil.com", "info")
    assert not adm.store().mailbox_info(uid)[0]["can_send"]
    with pytest.raises(SystemExit, match="no mailbox"):
        adm("mailbox-access", "a@micfil.com", "nope")


def test_host_is_required_and_serve_wires_the_gateway(adm, monkeypatch):
    seen = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: seen.update(kw))
    adm("serve", "--port", "9000")
    assert seen["port"] == 9000 and seen["proxy_headers"] is True
    monkeypatch.delenv("MAIL_MCP_HOST")
    with pytest.raises(SystemExit, match="MAIL_MCP_HOST"):
        adm("serve")

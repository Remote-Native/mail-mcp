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


def test_groups_and_shares_from_the_command_line(adm, capsys):
    for email in ("anna@micfil.com", "ben@micfil.com", "cara@micfil.com"):
        adm("user-add", email)
    store = adm.store()
    anna = store.user_by_email("anna@micfil.com").id
    store.add_mailbox(
        anna, MailboxSpec("info", "info@micfil.com", Endpoint("h", 993, "ssl", "u", "p"), Endpoint("s", 465, "ssl", "u", "p"))
    )
    adm("group-add", "buchhaltung")
    adm("group-member-add", "buchhaltung", "ben@micfil.com")
    adm("mailbox-grant", "anna@micfil.com", "info", "--group", "buchhaltung")
    adm("mailbox-grant", "anna@micfil.com", "info", "--user", "cara@micfil.com", "--send", "--allow", "*@kunde.de")
    store = adm.store()
    assert "info" in store.accessible(store.user_by_email("ben@micfil.com").id)
    cara = store.accessible(store.user_by_email("cara@micfil.com").id)["info"]
    assert cara.allowed_recipients == ("*@kunde.de",)
    capsys.readouterr()
    adm("mailbox-grants")
    adm("group-list")
    adm("mailbox-list", "anna@micfil.com")
    out = capsys.readouterr().out
    assert "group:buchhaltung\tdraft only" in out and "cara@micfil.com\tsend to *@kunde.de" in out
    assert "buchhaltung\tben@micfil.com" in out and "shared with" in out
    adm("mailbox-grants", "anna@micfil.com")
    adm("mailbox-revoke", "anna@micfil.com", "info", "--group", "buchhaltung")
    adm("group-member-remove", "buchhaltung", "ben@micfil.com")
    adm("group-delete", "buchhaltung")
    store = adm.store()
    assert store.accessible(store.user_by_email("ben@micfil.com").id) == {} and store.groups() == []


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["mailbox-grant", "anna@micfil.com", "info"], "exactly one"),
        (["mailbox-grant", "anna@micfil.com", "info", "--user", "ben@micfil.com", "--group", "g"], "exactly one"),
        (["mailbox-grant", "anna@micfil.com", "info", "--group", "nope"], "no such group"),
        (["mailbox-grant", "anna@micfil.com", "info", "--user", "ben@micfil.com", "--send"], "--allow"),
        (["mailbox-grant", "anna@micfil.com", "zzz", "--user", "ben@micfil.com"], "no mailbox"),
        (["mailbox-revoke", "anna@micfil.com", "info", "--user", "ben@micfil.com"], "no such grant"),
        (["group-add", "Bad Name"], "group name"),
        (["group-delete", "nope"], "no such group"),
        (["group-member-add", "nope", "ben@micfil.com"], "no such group"),
        (["group-member-remove", "g", "ben@micfil.com"], "not in"),
    ],
)
def test_share_commands_refuse_bad_input(adm, argv, message):
    for email in ("anna@micfil.com", "ben@micfil.com"):
        adm("user-add", email)
    store = adm.store()
    store.add_mailbox(store.user_by_email("anna@micfil.com").id, MailboxSpec("info", "i@micfil.com", Endpoint("h", 993, "ssl", "u", "p")))
    adm("group-add", "g")
    with pytest.raises(SystemExit, match=message):
        adm(*argv)

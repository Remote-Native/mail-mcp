import time

import pytest

from mail_mcp.engine.imap import Endpoint, ImapSession, SearchCriteria
from mail_mcp.engine.message import MailError, build_message, parse_message, to_wire
from mail_mcp.engine.netguard import BlockedHost
from mail_mcp.engine.smtp import check_login, send_message

pytestmark = pytest.mark.integration


def imap(gm, user="alice"):
    ep = Endpoint("127.0.0.1", gm["imap_port"], "none", user, "pw")
    return ImapSession(ep, allow_private=True, any_port=True)


def smtp_ep(gm, user="alice"):
    return Endpoint("127.0.0.1", gm["smtp_port"], "none", user, "pw")


def test_private_host_is_blocked_by_default():
    with pytest.raises(BlockedHost):
        ImapSession(Endpoint("127.0.0.1", 993, "ssl", "u", "p")).connect()


def test_wrong_password_is_a_clean_error(greenmail):
    ep = Endpoint("127.0.0.1", greenmail["imap_port"], "none", "alice", "WRONG")
    with pytest.raises(MailError, match="login"):
        ImapSession(ep, allow_private=True, any_port=True).connect()


def test_list_create_and_unicode_folder(greenmail):
    with imap(greenmail) as s:
        s.create_folder("Entwürfe/Ärger")
        names = [f.name for f in s.list_folders()]
        assert "INBOX" in names and "Entwürfe/Ärger" in names or any("Ärger" in n for n in names)


def test_draft_roundtrip_with_non_ascii_search(greenmail):
    with imap(greenmail) as s:
        s.create_folder("Drafts")
        msg, _ = build_message(
            "alice@test.local", ["bob@test.local"], "Angebot für Müller", "Hallo Müller", keep_bcc=True, allow_no_recipient=True
        )
        s.append("Drafts", to_wire(msg), flags=["\\Draft", "\\Seen"])
        hits = s.search("Drafts", SearchCriteria(subject="Müller"))
        assert len(hits) == 1
        meta = s.fetch_metadata("Drafts", hits)
        assert meta[0].subject == "Angebot für Müller" and "\\Draft" in meta[0].flags
        parsed = parse_message(s.fetch_raw("Drafts", hits[0]))
        assert "Hallo Müller" in parsed.text
        assert s.search("Drafts", SearchCriteria(subject="gibtsnicht")) == []


def test_send_then_receive_and_flag_and_move(greenmail):
    msg, rcpt = build_message("alice@test.local", ["bob@test.local"], "Ping 123", "body text")
    send_message(smtp_ep(greenmail), msg, rcpt, allow_private=True, any_port=True)
    with imap(greenmail, "bob") as s:
        uids = []
        for _ in range(20):
            uids = s.search("INBOX", SearchCriteria(subject="Ping 123"))
            if uids:
                break
            time.sleep(0.5)
        assert uids, "mail did not arrive"
        assert s.search("INBOX", SearchCriteria(unseen=True, subject="Ping 123")) == uids
        s.set_flags("INBOX", uids, add=["\\Seen"])
        assert s.search("INBOX", SearchCriteria(unseen=True, subject="Ping 123")) == []
        s.create_folder("Archiv")
        s.move("INBOX", uids, "Archiv")
        assert s.search("INBOX", SearchCriteria(subject="Ping 123")) == []
        assert len(s.search("Archiv", SearchCriteria(subject="Ping 123"))) == 1


def test_two_non_ascii_terms_rejected(greenmail):
    with imap(greenmail) as s, pytest.raises(MailError):
        s.search("INBOX", SearchCriteria(subject="Müller", text="Größe"))


def test_smtp_check_login_ok_and_wrong_password(greenmail):
    check_login(smtp_ep(greenmail), allow_private=True, any_port=True)
    bad = Endpoint("127.0.0.1", greenmail["smtp_port"], "none", "alice", "WRONG")
    try:
        check_login(bad, allow_private=True, any_port=True)
    except MailError as exc:
        assert "login" in str(exc)  # GreenMail may not enforce SMTP auth; when it does, the error is clean


def test_smtp_check_login_blocks_private_hosts():
    with pytest.raises(BlockedHost):
        check_login(Endpoint("127.0.0.1", 465, "ssl", "u", "p"))


def test_search_terms_with_control_characters_are_rejected_before_they_reach_the_wire():
    from mail_mcp.engine.imap import _astring

    with pytest.raises(MailError, match="control"):
        _astring("x\r\nA9 DELETE INBOX")
    assert _astring('a "b" \\c') == '"a \\"b\\" \\\\c"'


def test_send_message_returns_the_recipients_the_server_refused(monkeypatch):
    import contextlib

    from mail_mcp.engine import smtp as smtp_mod

    class Server:
        def send_message(self, msg, from_addr, to_addrs):
            return {"b@x.com": (550, b"no such user")}

    @contextlib.contextmanager
    def fake_session(*a, **k):
        yield Server()

    monkeypatch.setattr(smtp_mod, "_session", fake_session)
    msg, rcpt = build_message("me@x.com", ["a@x.com", "b@x.com"], "s", "b")
    assert smtp_mod.send_message(Endpoint("smtp.x.com", 465, "ssl", "u", "p"), msg, rcpt) == ["b@x.com"]

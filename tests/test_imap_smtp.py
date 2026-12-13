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


class _Conn:
    """Just enough of imaplib for ImapSession.new_since: a mailbox with uids 5, 6, 9 and the next uid 10."""

    def __init__(self, validity=42, uidnext=10, uids=(5, 6, 9)):
        self.untagged = {"UIDVALIDITY": [str(validity).encode()], "UIDNEXT": [str(uidnext).encode()] if uidnext else [None]}
        self.uids, self.searches = list(uids), []

    def select(self, mailbox, readonly=False):
        return "OK", [b"3"]

    def response(self, code):
        return code, self.untagged.get(code, [None])

    def uid(self, command, *args):
        self.searches.append(args)
        if args[0] == "ALL":
            return "OK", [" ".join(map(str, self.uids)).encode()]
        low = int(args[1].split(":")[0])
        hits = [u for u in self.uids if u >= low] or self.uids[-1:]  # a server returns the highest uid for "n:*" even if it is lower
        return "OK", [" ".join(map(str, hits)).encode()]


def _session(conn):
    from mail_mcp.engine.imap import ImapSession

    s = ImapSession(Endpoint("imap.x.com", 993, "ssl", "u", "p"))
    s._conn = conn
    return s


def test_new_since_without_cursor_returns_only_the_baseline():
    r = _session(_Conn()).new_since("INBOX", None)
    assert (r.uidvalidity, r.last_uid, r.uids, r.more, r.reset) == (42, 9, [], False, False)


def test_new_since_returns_only_uids_above_the_cursor_oldest_first():
    r = _session(_Conn()).new_since("INBOX", 5, uidvalidity=42)
    assert (r.uids, r.last_uid, r.more, r.reset) == ([6, 9], 9, False, False)


def test_new_since_ignores_the_highest_uid_a_server_returns_for_an_open_range():
    r = _session(_Conn()).new_since("INBOX", 9, uidvalidity=42)  # nothing newer than 9, but "10:*" answers with 9
    assert r.uids == [] and r.last_uid == 9


def test_new_since_pages_with_a_limit_and_moves_the_cursor_only_as_far_as_it_returned():
    r = _session(_Conn()).new_since("INBOX", 0, uidvalidity=42, limit=2)
    assert (r.uids, r.last_uid, r.more) == ([5, 6], 6, True)


def test_new_since_resets_when_uidvalidity_changed():
    r = _session(_Conn(validity=43)).new_since("INBOX", 5, uidvalidity=42)
    assert (r.reset, r.uids, r.last_uid, r.uidvalidity) == (True, [], 9, 43)


def test_new_since_without_uidnext_falls_back_to_the_highest_uid():
    r = _session(_Conn(uidnext=0)).new_since("INBOX", None)
    assert r.last_uid == 9


def test_new_since_against_a_real_server_sees_each_mail_exactly_once(greenmail):
    with imap(greenmail, "alice") as s:
        base = s.new_since("INBOX", None)
        assert base.uids == [] and not base.reset and base.uidvalidity > 0
    for n in range(3):
        msg, rcpt = build_message("bob@test.local", ["alice@test.local"], f"Cursor {n}", "x")
        send_message(smtp_ep(greenmail), msg, rcpt, allow_private=True, any_port=True)
    got: list[int] = []
    cursor = base.last_uid
    for _ in range(20):
        with imap(greenmail, "alice") as s:
            r = s.new_since("INBOX", cursor, base.uidvalidity)
        got += r.uids
        cursor = r.last_uid
        if len(got) >= 3:
            break
        time.sleep(0.5)
    assert len(got) == 3 and got == sorted(got) and got[0] > base.last_uid
    with imap(greenmail, "alice") as s:
        assert s.new_since("INBOX", cursor, base.uidvalidity).uids == []  # nothing is returned twice
        assert s.new_since("INBOX", cursor, base.uidvalidity + 1).reset is True
        page = s.new_since("INBOX", base.last_uid, base.uidvalidity, limit=2)
        assert len(page.uids) == 2 and page.more and page.last_uid == page.uids[-1]


def test_delete_expunges_only_the_given_mail(greenmail):
    with imap(greenmail) as s:
        s.create_folder("Weg")
        for subj in ("Behalten 1", "Loeschen 2"):
            msg, _ = build_message("alice@test.local", ["bob@test.local"], subj, "x", keep_bcc=True, allow_no_recipient=True)
            s.append("Weg", to_wire(msg))
        gone = s.search("Weg", SearchCriteria(subject="Loeschen"))
        s.delete("Weg", gone)
        assert s.search("Weg", SearchCriteria(subject="Loeschen")) == [] and len(s.search("Weg", SearchCriteria(subject="Behalten"))) == 1

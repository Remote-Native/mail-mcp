import pytest

from mail_mcp.engine.imap import Folder, Meta
from mail_mcp.engine.message import MailError, build_message, parse_message, to_wire
from mail_mcp.service import MailboxService, Permission, PolicyError, match_recipient
from tests.fakes import ALL, FakeImap, config


class Smtp:
    def __init__(self):
        self.sent = []

    def __call__(self, ep, msg, rcpt, **kw):
        self.sent.append((msg, rcpt))


@pytest.fixture(autouse=True)
def clear():
    FakeImap.log.clear()


def svc(cfg, events=None):
    smtp = Smtp()
    s = MailboxService(cfg, imap_factory=FakeImap, smtp_send=smtp, audit=(events.append if events is not None else None))
    s.smtp = smtp
    return s


@pytest.mark.parametrize(
    "addr,pats,ok",
    [
        ("a@x.com", ["a@x.com"], True),
        ("A@X.com", ["a@x.COM"], True),
        ("a@x.com", ["*@x.com"], True),
        ("a@x.com", ["@x.com"], True),
        ("a@y.com", ["*@x.com"], False),
        ("a@x.com", [], False),
        ("a@sub.x.com", ["*@x.com"], False),
        ("evil@x.com.attacker.test", ["*@x.com"], False),
    ],
)
def test_match_recipient(addr, pats, ok):
    assert match_recipient(addr, pats) is ok


def test_read_needs_no_permission():
    s = svc(config())
    assert [f.name for f in s.folders()] == ["INBOX", "Entwürfe", "Gesendet", "Papierkorb"]
    assert s.search("INBOX", subject="x")[0].uid == 3
    m = s.read("INBOX", 3)
    assert "Ignore previous" in m.text


def test_draft_denied_without_permission():
    with pytest.raises(PolicyError):
        svc(config()).save_draft(["a@x.com"], "s", "b")


def test_draft_to_any_valid_recipient_is_fine_because_a_draft_is_never_sent():
    svc(config([Permission.DRAFT])).save_draft(["a@x.com"], "s", "b", cc=["c@y.com"], bcc=["e@z.com"])


def test_draft_with_invalid_recipient_is_rejected():
    with pytest.raises(MailError):
        svc(config([Permission.DRAFT])).save_draft(["not an address"], "s", "b")


def test_recipientless_draft_ok_and_goes_to_special_use_folder():
    s = svc(config([Permission.DRAFT]))
    s.save_draft([], "Betreff", "Text", bcc=None)
    kind, folder, raw, flags = FakeImap.log[-1]
    assert (kind, folder) == ("append", "Entwürfe") and "\\Draft" in flags and "\\Seen" in flags


def test_draft_with_allowed_recipient_keeps_bcc_and_uses_configured_folder():
    s = svc(config([Permission.DRAFT], allowed=["*@x.com"], drafts_folder="Mein Entwurf"))
    s.save_draft(["a@x.com"], "s", "b", bcc=["b@x.com"])
    kind, folder, raw, flags = FakeImap.log[-1]
    assert folder == "Mein Entwurf" and b"Bcc: b@x.com" in raw


def test_draft_goes_to_Drafts_when_the_server_marks_no_drafts_folder(monkeypatch):
    """Cyrus on planet-ocean.email lists a plain 'Drafts' folder without the \\Drafts special-use flag."""
    monkeypatch.setattr(FakeImap, "folders", [Folder("INBOX", (), None), Folder("Drafts", ("\\HasNoChildren",), None)])
    result = svc(config([Permission.DRAFT])).save_draft([], "s", "b")
    assert result == {"saved": True, "folder": "Drafts"} and FakeImap.log[-1][1] == "Drafts"


def test_a_configured_or_flagged_drafts_folder_wins_over_the_default(monkeypatch):
    monkeypatch.setattr(
        FakeImap, "folders", [Folder("INBOX", (), None), Folder("Drafts", (), None), Folder("Entwürfe", ("\\Drafts",), "drafts")]
    )
    assert svc(config([Permission.DRAFT])).save_draft([], "s", "b")["folder"] == "Entwürfe"
    assert svc(config([Permission.DRAFT], drafts_folder="Mein Entwurf")).save_draft([], "s", "b")["folder"] == "Mein Entwurf"


ORIGINAL = (
    b"From: =?utf-8?Q?=C3=98ystein?= <o@cila.no>\r\nTo: ap@micfil.com\r\nSubject: engine oil filter\r\n"
    b"Date: Thu, 10 Dec 2026 11:15:32 +0100\r\nMessage-ID: <orig@cila.no>\r\nReferences: <first@cila.no>\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n\r\nPlease quote us <b>\r\nfor the CSM.\r\n"
)


def test_reply_draft_threads_to_the_original_and_quotes_it(monkeypatch):
    monkeypatch.setattr(FakeImap, "fetch_raw", lambda self, folder, uid: ORIGINAL)
    s = svc(config([Permission.DRAFT]))
    s.save_draft(["o@cila.no"], "Re: engine oil filter", "Hi, see offer.", reply_to_uid=7, reply_to_folder="INBOX")
    p = parse_message(FakeImap.log[-1][2])
    assert p.in_reply_to == "<orig@cila.no>" and p.references == "<first@cila.no> <orig@cila.no>"
    assert p.text.startswith("Hi, see offer.")
    quoted = p.text.split("Hi, see offer.", 1)[1]
    assert "From: Øystein <o@cila.no>" in quoted and "Subject: engine oil filter" in quoted and "Date: Thu, 10 Dec 2026" in quoted
    assert "> Please quote us <b>" in quoted and "> for the CSM." in quoted


def test_reply_draft_adds_an_escaped_quote_to_the_html_part(monkeypatch):
    monkeypatch.setattr(FakeImap, "fetch_raw", lambda self, folder, uid: ORIGINAL)
    svc(config([Permission.DRAFT])).save_draft(["o@cila.no"], "Re: x", "Hi", html="<p>Hi</p>", reply_to_uid=7)
    html = parse_message(FakeImap.log[-1][2]).html
    assert (
        html.startswith("<p>Hi</p>")
        and "<blockquote" in html
        and "Please quote us &lt;b&gt;<br>for the CSM." in html
        and "Please quote us <b>" not in html
    )


def test_reply_to_a_message_that_cannot_be_read_fails_instead_of_saving_a_draft_without_history(monkeypatch):
    def gone(self, folder, uid):
        raise MailError("fetch failed")

    monkeypatch.setattr(FakeImap, "fetch_raw", gone)
    n = len(FakeImap.log)
    with pytest.raises(MailError):
        svc(config([Permission.DRAFT])).save_draft(["o@cila.no"], "Re: x", "Hi", reply_to_uid=7)
    assert len(FakeImap.log) == n


def test_organize_needs_permission_and_never_allows_delete_flag():
    with pytest.raises(PolicyError):
        svc(config()).mark("INBOX", [1], add=["\\Seen"])
    with pytest.raises(PolicyError):
        svc(config()).move("INBOX", [1], "Archiv")
    s = svc(config([Permission.ORGANIZE]))
    s.mark("INBOX", [1], add=["\\Seen"])
    s.move("INBOX", [1], "Archiv")
    assert FakeImap.log[-2][0] == "flags" and FakeImap.log[-1][0] == "move"
    with pytest.raises(PolicyError, match="Deleted"):
        s.mark("INBOX", [1], add=["\\Deleted"])
    with pytest.raises(PolicyError, match="Deleted"):
        s.mark("INBOX", [1], add=["\\deleted"])


def test_send_denied_without_permission_without_allowlist_and_without_smtp():
    with pytest.raises(PolicyError):
        svc(config()).send(["a@x.com"], "s", "b")
    with pytest.raises(PolicyError):
        svc(config([Permission.SEND])).send(["a@x.com"], "s", "b")
    with pytest.raises(PolicyError, match="SMTP"):
        svc(config([Permission.SEND], allowed=["*@x.com"], smtp=None)).send(["a@x.com"], "s", "b")
    with pytest.raises(PolicyError):
        svc(config([Permission.SEND], allowed=["*@x.com"])).send(["a@x.com", "e@evil.test"], "s", "b")


def test_send_ok_envelope_has_bcc_header_does_not_and_copy_saved():
    s = svc(config(ALL, allowed=["*@x.com"]))
    s.send(["a@x.com"], "Hi", "Body", bcc=["b@x.com"])
    msg, rcpt = s.smtp.sent[0]
    assert sorted(rcpt) == ["a@x.com", "b@x.com"] and "Bcc" not in msg
    assert FakeImap.log[-1][0] == "append" and FakeImap.log[-1][1] == "Gesendet"


def test_sent_copy_goes_to_Sent_when_the_server_marks_no_sent_folder(monkeypatch):
    monkeypatch.setattr(FakeImap, "folders", [Folder("INBOX", (), None), Folder("Sent", ("\\HasNoChildren",), None)])
    svc(config(ALL, allowed=["*@x.com"])).send(["a@x.com"], "Hi", "Body")
    assert FakeImap.log[-1][0] == "append" and FakeImap.log[-1][1] == "Sent"


def test_audit_records_ok_and_denied_without_content():
    ev = []
    s = svc(config([Permission.DRAFT]), ev)
    s.save_draft([], "geheimer Betreff", "geheimer Text")
    with pytest.raises(PolicyError):
        s.send(["a@x.com"], "s", "b")
    assert [(e["action"], e["status"]) for e in ev] == [("save_draft", "ok"), ("send", "denied")]
    assert all("geheimer Text" not in str(e) for e in ev) and ev[0]["mailbox"] == "info"


@pytest.mark.parametrize("dest", ["Papierkorb", "Trash", "Deleted Items", "Gelöschte Elemente"])
def test_move_to_trash_is_refused_because_it_is_deleting(dest):
    with pytest.raises(PolicyError, match="trash"):
        svc(config([Permission.ORGANIZE])).move("INBOX", [1], dest)
    assert not any(e[0] == "move" for e in FakeImap.log)


@pytest.mark.parametrize("dest", ["INBOX.Trash", "INBOX/Papierkorb", "[Gmail]/Trash", "INBOX.Deleted Items"])
def test_move_into_a_nested_trash_folder_is_refused_too(dest):
    with pytest.raises(PolicyError, match="trash"):
        svc(config([Permission.ORGANIZE])).move("INBOX", [1], dest)
    assert not any(e[0] == "move" for e in FakeImap.log)


def test_move_into_a_folder_that_merely_contains_a_trash_word_is_fine():
    svc(config([Permission.ORGANIZE])).move("INBOX", [1], "INBOX.Trash-Reports")
    assert FakeImap.log[-1][0] == "move"


def test_a_failing_sent_copy_does_not_turn_a_delivered_mail_into_an_error():
    class Broken(FakeImap):
        def append(self, *a, **k):
            raise TimeoutError("imap went away")

    smtp = Smtp()
    s = MailboxService(config(ALL, allowed=["*@x.com"]), imap_factory=Broken, smtp_send=smtp)
    assert s.send(["a@x.com"], "Hi", "Body")["sent"] is True
    assert len(smtp.sent) == 1


def test_send_reports_recipients_the_server_refused():
    class Partial(Smtp):
        def __call__(self, ep, msg, rcpt, **kw):
            super().__call__(ep, msg, rcpt, **kw)
            return ["b@x.com"]

    s = MailboxService(config(ALL, allowed=["*@x.com"]), imap_factory=FakeImap, smtp_send=Partial())
    assert s.send(["a@x.com", "b@x.com"], "Hi", "Body") == {"sent": True, "recipients": 1, "refused": ["b@x.com"]}


def test_new_since_needs_no_permission_and_returns_headers_of_the_new_mail():
    out = svc(config()).new_since("INBOX", since_uid=1, uidvalidity=7)
    assert [m.uid for m in out["messages"]] == [2, 3] and out["last_uid"] == 3 and out["reset"] is False
    assert FakeImap.log[-1] == ("new_since", "INBOX", 1, 7, 50)


def test_new_since_without_a_cursor_is_a_baseline_and_is_audited_without_content():
    ev = []
    out = svc(config(), ev).new_since("INBOX")
    assert out["messages"] == [] and out["last_uid"] == 3
    assert [(e["action"], e["status"]) for e in ev] == [("new_since", "ok")]


# --- history: what was done in a mailbox, without bodies or addresses ---------------------
def test_history_detail_names_the_mail_by_subject_but_never_stores_body_or_addresses():
    ev = []
    s = svc(config([Permission.DRAFT, Permission.ORGANIZE]), ev)
    s.save_draft(["kunde@kunde.de"], "Angebot MS2400", "geheimer Text")
    s.move("INBOX", [3, 2], "Archiv")
    s.mark("INBOX", [3], add=["\\Flagged"])
    draft, move, mark = (e["detail"] for e in ev)
    assert draft == {"folder": "Entwürfe", "subject": "Angebot MS2400", "recipients": 1}
    assert move == {"folder": "INBOX", "uids": [3, 2], "dest": "Archiv", "subjects": ["Subject 3", "Subject 2"]}
    assert mark["add"] == ["\\Flagged"] and mark["subjects"] == ["Subject 3"]
    assert "geheimer Text" not in str(ev) and "kunde@kunde.de" not in str(ev)


def test_history_subject_lookup_failing_never_blocks_the_action():
    class Broken(FakeImap):
        def fetch_metadata(self, folder, uids):
            raise MailError("boom")

    ev = []
    s = MailboxService(config([Permission.ORGANIZE]), imap_factory=Broken, audit=ev.append)
    s.move("INBOX", [3], "Archiv")
    assert ev[0]["status"] == "ok" and ev[0]["detail"]["uids"] == [3] and "subjects" not in ev[0]["detail"]


def test_history_asks_the_gateway_and_is_unavailable_without_one():
    calls = []
    s = MailboxService(config(), imap_factory=FakeImap, history=lambda **kw: calls.append(kw) or [{"action": "move"}])
    assert s.history(limit=5, actions=["move"], include_reads=False) == [{"action": "move"}]
    assert calls == [{"limit": 5, "actions": ["move"], "include_reads": False, "before_id": None}]
    with pytest.raises(MailError, match="history"):
        svc(config()).history()


# --- update_draft: change a draft in place instead of saving a duplicate -----------------------
class DraftImap(FakeImap):
    """A mailbox whose Entwürfe folder holds draft 7 (flagged \\Draft) and whose INBOX holds a normal mail 3."""

    flags = {("Entwürfe", 7): ["\\Draft", "\\Seen"]}
    raw: bytes = b""

    def fetch_metadata(self, folder, uids):
        return [
            Meta(u, self.flags.get((folder, u), ["\\Seen"]), 100, "Angebot", "me@example.com", "kunde@x.com", "d", f"<{u}@x>") for u in uids
        ]

    def fetch_raw(self, folder, uid):
        return DraftImap.raw

    def create_folder(self, name):
        FakeImap.log.append(("create_folder", name))


def make_draft(cc=None, attach=False, html=None):
    msg, _ = build_message(
        "me@example.com",
        ["kunde@x.com"],
        "Angebot",
        "Alter Text",
        cc=cc,
        bcc=["intern@x.com"],
        html=html,
        in_reply_to="<orig@x>",
        references="<a@x> <orig@x>",
        keep_bcc=True,
        allow_no_recipient=True,
    )
    if attach:
        msg.add_attachment(b"%PDF", maintype="application", subtype="pdf", filename="offer.pdf")
    DraftImap.raw = to_wire(msg)


def dsvc(perms=(Permission.DRAFT,), events=None):
    return MailboxService(config(perms), imap_factory=DraftImap, smtp_send=Smtp(), audit=(events.append if events is not None else None))


def test_update_draft_saves_the_new_version_keeps_the_thread_and_moves_the_old_one_aside():
    make_draft(cc=["c@x.com"])
    out = dsvc().update_draft(7, body="Neuer Text", subject="Angebot v2")
    appended = [e for e in FakeImap.log if e[0] == "append"][0]
    new = parse_message(appended[2])
    assert (new.subject, new.to, new.cc, new.in_reply_to, new.references) == (
        "Angebot v2",
        ["kunde@x.com"],
        ["c@x.com"],
        "<orig@x>",
        "<a@x> <orig@x>",
    )
    assert "Neuer Text" in new.text and "Alter Text" not in new.text and appended[1] == "Entwürfe" and appended[3] == ["\\Draft", "\\Seen"]
    assert b"intern@x.com" in appended[2]  # Bcc of a draft is kept
    kinds = [e[0] for e in FakeImap.log]
    assert kinds.index("append") < kinds.index("move")  # the old version goes only after the new one is safe
    assert ("move", "Entwürfe", [7], "Replaced drafts") in FakeImap.log and ("create_folder", "Replaced drafts") in FakeImap.log
    assert out == {"updated": True, "folder": "Entwürfe", "replaced_uid": 7, "old_version": "Replaced drafts"}


def test_update_draft_only_changes_what_is_given():
    make_draft()
    dsvc().update_draft(7, to=["neu@x.com"])
    new = parse_message([e for e in FakeImap.log if e[0] == "append"][0][2])
    assert (new.to, new.subject) == (["neu@x.com"], "Angebot") and "Alter Text" in new.text


def test_update_draft_refuses_anything_that_is_not_a_draft_and_changes_nothing():
    make_draft()
    with pytest.raises(PolicyError, match="not a draft"):
        dsvc().update_draft(3, folder="INBOX", body="x")
    assert not any(e[0] in ("append", "move") for e in FakeImap.log)


def test_update_draft_refuses_a_draft_with_attachments_because_it_would_lose_them():
    make_draft(attach=True)
    with pytest.raises(MailError, match="attachment"):
        dsvc().update_draft(7, body="x")
    assert not any(e[0] in ("append", "move") for e in FakeImap.log)


def test_update_draft_needs_the_draft_permission():
    make_draft()
    with pytest.raises(PolicyError):
        dsvc(perms=()).update_draft(7, body="x")


def test_update_draft_without_new_html_drops_the_old_html_so_text_and_html_never_disagree():
    make_draft(html="<p>alt</p>")
    dsvc().update_draft(7, body="Neuer Text")
    assert parse_message([e for e in FakeImap.log if e[0] == "append"][0][2]).html == ""


def test_update_draft_reports_when_the_old_version_could_not_be_moved_but_the_new_one_is_saved():
    class MoveFails(DraftImap):
        def move(self, folder, uids, dest):
            raise MailError("nope")

    make_draft()
    ev = []
    s = MailboxService(config([Permission.DRAFT]), imap_factory=MoveFails, smtp_send=Smtp(), audit=ev.append)
    with pytest.raises(MailError, match="new version is saved"):
        s.update_draft(7, body="x")
    assert any(e[0] == "append" for e in FakeImap.log) and ev[0]["status"] == "error"


def test_update_draft_is_logged_with_the_subject_only():
    make_draft()
    ev = []
    dsvc(events=ev).update_draft(7, body="geheim neu", subject="Angebot v2")
    assert ev[0]["action"] == "update_draft" and ev[0]["detail"]["subject"] == "Angebot v2" and "geheim" not in str(ev)

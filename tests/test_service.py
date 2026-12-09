import pytest

from mail_mcp.engine.message import MailError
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


def test_draft_recipients_must_be_allowlisted_empty_list_denies_all():
    with pytest.raises(PolicyError):
        svc(config([Permission.DRAFT])).save_draft(["a@x.com"], "s", "b")
    with pytest.raises(PolicyError):
        svc(config([Permission.DRAFT], allowed=["*@x.com"])).save_draft(["a@y.com"], "s", "b")
    with pytest.raises(PolicyError):
        svc(config([Permission.DRAFT], allowed=["*@x.com"])).save_draft(["a@x.com"], "s", "b", bcc=["e@y.com"])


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


def test_draft_without_any_drafts_folder_is_a_clear_error(monkeypatch):
    monkeypatch.setattr(FakeImap, "folders", FakeImap.folders[:1])
    with pytest.raises(MailError, match="drafts"):
        svc(config([Permission.DRAFT])).save_draft([], "s", "b")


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


def test_audit_records_ok_and_denied_without_content():
    ev = []
    s = svc(config([Permission.DRAFT]), ev)
    s.save_draft([], "geheimer Betreff", "geheimer Text")
    with pytest.raises(PolicyError):
        s.send(["a@x.com"], "s", "b")
    assert [(e["action"], e["status"]) for e in ev] == [("save_draft", "ok"), ("send", "denied")]
    assert all("geheim" not in str(e) for e in ev) and ev[0]["mailbox"] == "info"


@pytest.mark.parametrize("dest", ["Papierkorb", "Trash", "Deleted Items", "Gelöschte Elemente"])
def test_move_to_trash_is_refused_because_it_is_deleting(dest):
    with pytest.raises(PolicyError, match="trash"):
        svc(config([Permission.ORGANIZE])).move("INBOX", [1], dest)
    assert not any(e[0] == "move" for e in FakeImap.log)

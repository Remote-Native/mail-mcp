from email.message import EmailMessage

import pytest

from mail_mcp.engine.message import MailError, build_message, parse_message, to_wire


def raw_multipart() -> bytes:
    m = EmailMessage()
    m["From"] = "Alice <alice@example.com>"
    m["To"] = "bob@example.com, Carol <carol@example.com>"
    m["Subject"] = "Rechnung Nr. 4711 für März"
    m["Message-ID"] = "<abc@example.com>"
    m["Date"] = "Tue, 08 Dec 2026 10:00:00 +0000"
    m.set_content("Plain text body")
    m.add_alternative("<p>HTML <b>body</b></p>", subtype="html")
    m.add_attachment(b"%PDF-1.4 data", maintype="application", subtype="pdf", filename="rechnung.pdf")
    return m.as_bytes()


def test_parse_headers_and_bodies():
    p = parse_message(raw_multipart())
    assert p.subject == "Rechnung Nr. 4711 für März"
    assert p.from_ == "Alice <alice@example.com>"
    assert p.to == ["bob@example.com", "Carol <carol@example.com>"]
    assert p.message_id == "<abc@example.com>"
    assert "Plain text body" in p.text
    assert "<b>body</b>" in p.html


def test_parse_lists_attachments_without_content():
    p = parse_message(raw_multipart())
    assert [(a.filename, a.content_type) for a in p.attachments] == [("rechnung.pdf", "application/pdf")]
    assert p.attachments[0].size == len(b"%PDF-1.4 data")
    assert not hasattr(p.attachments[0], "data")


def test_parse_encoded_word_subject():
    raw = b"From: a@example.com\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\r\n\r\nhi"
    assert parse_message(raw).subject == "Grüße"


def test_html_only_gets_text_fallback():
    m = EmailMessage()
    m["From"] = "a@example.com"
    m.set_content("<html><body><p>Hello</p><script>x()</script><p>World</p></body></html>", subtype="html")
    p = parse_message(m.as_bytes())
    assert p.html and "Hello" in p.text and "World" in p.text and "x()" not in p.text


def test_body_is_truncated():
    m = EmailMessage()
    m["From"] = "a@example.com"
    m.set_content("x" * 5000)
    p = parse_message(m.as_bytes(), max_body_chars=100)
    assert len(p.text) <= 100 and p.truncated is True


def test_build_basic():
    msg, rcpt = build_message(
        "me@example.com", ["a@example.com"], "Hi", "Body", cc=["c@example.com"], bcc=["b@example.com"], from_name="Me"
    )
    assert msg["Subject"] == "Hi" and msg["From"] == "Me <me@example.com>"
    assert msg["Message-ID"] and msg["Date"]
    assert "Bcc" not in msg
    assert sorted(rcpt) == ["a@example.com", "b@example.com", "c@example.com"]


def test_build_draft_keeps_bcc_header():
    msg, _ = build_message("me@example.com", ["a@example.com"], "Hi", "Body", bcc=["b@example.com"], keep_bcc=True)
    assert msg["Bcc"] == "b@example.com"


def test_build_html_and_reply_headers():
    msg, _ = build_message(
        "me@example.com", ["a@example.com"], "Re: Hi", "txt", html="<p>h</p>", in_reply_to="<x@e.com>", references="<w@e.com> <x@e.com>"
    )
    assert msg.is_multipart() and msg["In-Reply-To"] == "<x@e.com>" and msg["References"] == "<w@e.com> <x@e.com>"


@pytest.mark.parametrize("subject", ["x\r\nBcc: evil@attacker.test", "x\nSubject: y", "a\x00b"])
def test_header_injection_in_subject_rejected(subject):
    with pytest.raises(MailError):
        build_message("me@example.com", ["a@example.com"], subject, "b")


@pytest.mark.parametrize("bad", ["a@example.com\r\nBcc: e@x.test", "not-an-address", "", "a@b@c", "<a@example.com>x"])
def test_invalid_recipient_rejected(bad):
    with pytest.raises(MailError):
        build_message("me@example.com", [bad], "s", "b")


def test_needs_at_least_one_recipient_unless_draft():
    with pytest.raises(MailError):
        build_message("me@example.com", [], "s", "b")
    msg, rcpt = build_message("me@example.com", [], "s", "b", allow_no_recipient=True)
    assert rcpt == []


def test_non_ascii_headers_are_rfc2047_encoded_on_the_wire():
    msg, _ = build_message("me@example.com", ["a@example.com"], "Angebot für Müller", "Hallo Müller", from_name="Jürgen")
    wire = to_wire(msg)
    head = wire.split(b"\r\n\r\n", 1)[0]
    assert head.isascii(), head
    assert b"=?utf-8?" in head.lower()
    assert parse_message(wire).subject == "Angebot für Müller"


def test_unknown_charset_is_decoded_leniently_instead_of_failing():
    raw = b"From: a@b.de\r\nTo: c@d.de\r\nSubject: hi\r\nContent-Type: text/plain; charset=unknown-8bit\r\nContent-Transfer-Encoding: 8bit\r\n\r\nHallo \xc3\xbc\r\n"
    assert "Hallo" in parse_message(raw).text


def test_to_list_keeps_a_comma_inside_a_quoted_display_name_together():
    raw = b'From: a@b.de\r\nTo: "Doe, John" <j@d.de>, k@l.de, M\xc3\xbcller <m@x.de>\r\nSubject: x\r\n\r\nhi'
    assert parse_message(raw).to == ['"Doe, John" <j@d.de>', "k@l.de", "Müller <m@x.de>"]

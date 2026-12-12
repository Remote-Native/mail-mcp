"""Parse incoming mail and build outgoing mail. Standard library only."""

import re
from dataclasses import dataclass, field
from email import policy
from email.headerregistry import Address
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate, getaddresses, make_msgid
from html import escape as esc
from html.parser import HTMLParser


class MailError(ValueError):
    """Invalid input for a mail operation."""


@dataclass
class Attachment:
    filename: str | None
    content_type: str
    size: int


@dataclass
class ParsedMessage:
    subject: str = ""
    from_: str = ""
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)
    bcc: list[str] = field(default_factory=list)  # only drafts carry one
    date: str = ""
    message_id: str = ""
    in_reply_to: str = ""
    references: str = ""
    text: str = ""
    html: str = ""
    attachments: list[Attachment] = field(default_factory=list)
    truncated: bool = False


class _Strip(HTMLParser):
    SKIP = {"script", "style", "head"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1
        elif tag in {"p", "br", "div", "tr", "li", "h1", "h2", "h3"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def _html_to_text(html: str) -> str:
    p = _Strip()
    p.feed(html)
    return re.sub(r"\n\s*\n+", "\n\n", "".join(p.parts)).strip()


_NEEDS_QUOTES = re.compile(r'[",;<>()@:\\.\[\]]')


def _addr_list(value) -> list[str]:
    """Split an address header at real separators only: a comma inside a quoted display name stays in the name."""

    def one(name: str, addr: str) -> str:
        if not name:
            return addr
        if _NEEDS_QUOTES.search(name):
            name = '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'
        return f"{name} <{addr}>"

    return [one(n, a) for n, a in getaddresses([str(value)]) if a] if value else []


def _content(part) -> str:
    try:
        return part.get_content()
    except LookupError:  # an unknown charset label: show what is readable rather than fail the whole message
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def parse_message(raw: bytes, max_body_chars: int = 100_000) -> ParsedMessage:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    p = ParsedMessage(
        subject=str(msg.get("Subject", "") or ""),
        from_=str(msg.get("From", "") or ""),
        to=_addr_list(msg.get("To")),
        cc=_addr_list(msg.get("Cc")),
        bcc=_addr_list(msg.get("Bcc")),
        date=str(msg.get("Date", "") or ""),
        message_id=str(msg.get("Message-ID", "") or ""),
        in_reply_to=str(msg.get("In-Reply-To", "") or ""),
        references=str(msg.get("References", "") or ""),
    )
    plain = msg.get_body(preferencelist=("plain",))
    html = msg.get_body(preferencelist=("html",))
    if plain is not None:
        p.text = _content(plain)
    if html is not None:
        p.html = _content(html)
        if not p.text:
            p.text = _html_to_text(p.html)
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""
        p.attachments.append(Attachment(part.get_filename(), part.get_content_type(), len(payload)))
    if len(p.text) > max_body_chars:
        p.text, p.truncated = p.text[:max_body_chars], True
    if len(p.html) > max_body_chars:
        p.html, p.truncated = p.html[:max_body_chars], True
    return p


def quote_original(p: ParsedMessage, html: bool = False) -> str:
    """The history under a reply: a header block (From, Date, To, Subject) and the original text, quoted."""
    head = [("From", p.from_), ("Date", p.date), ("To", ", ".join(p.to)), ("Subject", p.subject)]
    if p.cc:
        head.insert(3, ("Cc", ", ".join(p.cc)))
    head = [(k, " ".join(v.split())) for k, v in head if v]
    text = p.text.replace("\r\n", "\n").strip()
    if html:
        lines = "".join(f"<b>{esc(k)}:</b> {esc(v)}<br>" for k, v in head)
        return f'<br><blockquote style="margin:0 0 0 .8em;padding-left:.8em;border-left:2px solid #ccc">{lines}<br>{esc(text).replace(chr(10), "<br>")}</blockquote>'
    quoted = "\n".join(("> " + line).rstrip() for line in text.split("\n"))
    return "\n".join(f"{k}: {v}" for k, v in head) + "\n\n" + quoted + "\n"


_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _clean(value: str, what: str) -> str:
    if _CTRL.search(value):
        raise MailError(f"{what} contains control characters")
    return value


def _check_address(value: str) -> str:
    _clean(value, "address")
    pairs = getaddresses([value])
    if len(pairs) != 1 or "@" not in pairs[0][1] or pairs[0][1].count("@") != 1 or not pairs[0][1].split("@")[1]:
        raise MailError(f"invalid address: {value!r}")
    addr = pairs[0][1]
    if value.strip() != addr and f"<{addr}>" not in value:
        raise MailError(f"invalid address: {value!r}")
    if re.search(r"[\s<>,;]", addr):
        raise MailError(f"invalid address: {value!r}")
    return addr


def build_message(
    from_addr: str,
    to: list[str],
    subject: str,
    body: str,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    html: str | None = None,
    in_reply_to: str | None = None,
    references: str | None = None,
    from_name: str | None = None,
    keep_bcc: bool = False,
    allow_no_recipient: bool = False,
) -> tuple[EmailMessage, list[str]]:
    """Return (message, envelope recipients). Bcc is only written into the header for drafts."""
    to_l = [_check_address(a) for a in to]
    cc_l = [_check_address(a) for a in (cc or [])]
    bcc_l = [_check_address(a) for a in (bcc or [])]
    envelope = to_l + cc_l + bcc_l
    if not envelope and not allow_no_recipient:
        raise MailError("at least one recipient is required")
    sender = _check_address(from_addr)
    msg = EmailMessage()  # default policy: non-ASCII headers become RFC 2047 encoded words
    msg["From"] = str(Address(_clean(from_name, "name"), addr_spec=sender)) if from_name else sender
    if to_l:
        msg["To"] = ", ".join(to_l)
    if cc_l:
        msg["Cc"] = ", ".join(cc_l)
    if bcc_l and keep_bcc:
        msg["Bcc"] = ", ".join(bcc_l)
    msg["Subject"] = _clean(subject, "subject")
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[1])
    if in_reply_to:
        msg["In-Reply-To"] = _clean(in_reply_to, "in_reply_to")
    if references:
        msg["References"] = _clean(references, "references")
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg, envelope


def to_wire(msg: EmailMessage) -> bytes:
    """Serialize with CRLF line endings, as IMAP APPEND and SMTP expect."""
    return msg.as_bytes(policy=policy.SMTP)


check_address = _check_address

"""IMAP mailbox names: "modified UTF-7" (RFC 3501 section 5.1.3)."""

import base64
import re

_RUN = re.compile(r"&([^-]*)-")


def _is_plain(ch: str) -> bool:
    return 0x20 <= ord(ch) <= 0x7E and ch != "&"


def _flush(buf: str) -> str:
    raw = base64.b64encode(buf.encode("utf-16-be")).decode("ascii")
    return "&" + raw.rstrip("=").replace("/", ",") + "-"


def encode(name: str) -> str:
    out: list[str] = []
    buf = ""
    for ch in name:
        if _is_plain(ch):
            if buf:
                out.append(_flush(buf))
                buf = ""
            out.append(ch)
        elif ch == "&":
            if buf:
                out.append(_flush(buf))
                buf = ""
            out.append("&-")
        else:
            buf += ch
    if buf:
        out.append(_flush(buf))
    return "".join(out)


def _unrun(match: re.Match) -> str:
    body = match.group(1)
    if body == "":
        return "&"
    data = body.replace(",", "/")
    data += "=" * (-len(data) % 4)
    try:
        return base64.b64decode(data, validate=True).decode("utf-16-be")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"invalid modified UTF-7 sequence: {match.group(0)!r}") from exc


def decode(wire: str) -> str:
    return _RUN.sub(_unrun, wire)

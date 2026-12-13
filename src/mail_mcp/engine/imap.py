"""IMAP session built on imaplib. Connects only to the address netguard pinned."""

import contextlib
import imaplib
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import date
from email import policy
from email.parser import BytesParser

from . import utf7
from .message import MailError
from .netguard import BlockedHost, resolve_public

imaplib.Commands.setdefault("MOVE", ("SELECTED",))
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_FLAG = re.compile(r"^\\?[A-Za-z0-9$_]{1,40}$")
_SPECIAL = {"\\Drafts": "drafts", "\\Sent": "sent", "\\Trash": "trash", "\\Junk": "junk", "\\Archive": "archive", "\\All": "all"}
_LIST = re.compile(rb'^\((?P<flags>[^)]*)\) (?P<delim>"(?:[^"\\]|\\.)*"|NIL) (?P<name>.+)$')


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    security: str  # "ssl" | "starttls" | "none"
    username: str
    password: str


@dataclass
class Folder:
    name: str
    flags: tuple[str, ...]
    special: str | None


@dataclass
class Meta:
    uid: int
    flags: list[str]
    size: int
    subject: str
    from_: str
    to: str
    date: str
    message_id: str


@dataclass
class SearchCriteria:
    from_: str | None = None
    to: str | None = None
    subject: str | None = None
    text: str | None = None
    since: date | None = None
    before: date | None = None
    unseen: bool | None = None
    flagged: bool | None = None
    limit: int = 50


@dataclass
class NewMail:
    """Result of asking for mail newer than a cursor. last_uid is the next cursor; reset means the cursor was void."""

    uidvalidity: int
    last_uid: int
    uids: list[int]
    more: bool
    reset: bool


def _quote(name: str) -> str:
    wire = utf7.encode(name)
    return '"' + wire.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _astring(value: str) -> str:
    if re.search(r"[\x00-\x1f\x7f]", value):
        raise MailError("search terms must not contain control characters")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _imap_date(d: date) -> str:
    return f"{d.day:02d}-{_MONTHS[d.month - 1]}-{d.year}"


def _uidset(uids: list[int]) -> str:
    if not uids or not all(isinstance(u, int) and u > 0 for u in uids):
        raise MailError("uids must be a non-empty list of positive integers")
    return ",".join(str(u) for u in uids)


class ImapSession:
    def __init__(
        self, endpoint: Endpoint, allow_private: bool = False, any_port: bool = False, timeout: int = 30, resolver=socket.getaddrinfo
    ):
        self.ep = endpoint
        self._allow_private, self._any_port, self._timeout, self._resolver = allow_private, any_port, timeout, resolver
        self._conn: imaplib.IMAP4 | None = None
        self._selected: tuple[str, bool] | None = None

    # --- connection -------------------------------------------------
    def connect(self) -> "ImapSession":
        ep = self.ep
        ip = resolve_public(ep.host, ep.port, resolver=self._resolver, allow_private=self._allow_private, any_port=self._any_port)
        ctx = ssl.create_default_context()
        use_ssl = ep.security == "ssl"
        base = imaplib.IMAP4_SSL if use_ssl else imaplib.IMAP4

        class Pinned(base):  # type: ignore[misc, valid-type]
            def _create_socket(self, timeout):
                sock = socket.create_connection((ip, self.port), timeout)
                return self.ssl_context.wrap_socket(sock, server_hostname=self.host) if use_ssl else sock

        try:
            self._conn = (
                Pinned(ep.host, ep.port, ssl_context=ctx, timeout=self._timeout)
                if use_ssl
                else Pinned(ep.host, ep.port, timeout=self._timeout)
            )
            if ep.security == "starttls":
                self._conn.starttls(ssl_context=ctx)
            self._conn.login(ep.username, ep.password)
        except imaplib.IMAP4.error as exc:
            self.close()
            raise MailError(f"IMAP login failed: {exc}"[:200]) from None
        except (OSError, ssl.SSLError) as exc:
            self.close()
            if isinstance(exc, BlockedHost):
                raise
            raise MailError(f"IMAP connection failed: {type(exc).__name__}") from None
        return self

    def close(self) -> None:
        conn, self._conn, self._selected = self._conn, None, None
        if conn is not None:
            with contextlib.suppress(Exception):  # best effort on shutdown
                conn.logout()

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    # --- helpers ----------------------------------------------------
    def _c(self) -> imaplib.IMAP4:
        if self._conn is None:
            raise MailError("not connected")
        return self._conn

    def _ok(self, result, what: str):
        typ, data = result
        if typ != "OK":
            detail = b" ".join(d for d in data if isinstance(d, bytes)).decode("utf-8", "replace")
            raise MailError(f"IMAP {what} failed: {detail}"[:200])
        return data

    def _select(self, folder: str, readonly: bool) -> None:
        if self._selected == (folder, readonly):
            return
        self._ok(self._c().select(_quote(folder), readonly=readonly), f"select {folder!r}")
        self._selected = (folder, readonly)

    # --- operations -------------------------------------------------
    def list_folders(self) -> list[Folder]:
        out = []
        for item in self._ok(self._c().list(), "list"):
            if not isinstance(item, bytes):
                continue
            m = _LIST.match(item)
            if not m:
                continue
            flags = tuple(m["flags"].decode().split())
            if "\\Noselect" in flags or "\\NonExistent" in flags:
                continue
            raw = m["name"]
            name = (raw[1:-1].replace(b'\\"', b'"').replace(b"\\\\", b"\\") if raw.startswith(b'"') else raw).decode()
            special = next((v for k, v in _SPECIAL.items() if k in flags), None)
            out.append(Folder(utf7.decode(name), flags, special))
        return out

    def create_folder(self, name: str) -> None:
        typ, data = self._c().create(_quote(name))
        if typ != "OK" and not any(b"EXIST" in d.upper() for d in data if isinstance(d, bytes)):
            self._ok((typ, data), f"create {name!r}")

    def search(self, folder: str, c: SearchCriteria) -> list[int]:
        self._select(folder, True)
        plain: list[str] = []
        wide: list[tuple[str, str]] = []
        for key, val in (("FROM", c.from_), ("TO", c.to), ("SUBJECT", c.subject), ("TEXT", c.text)):
            if val is None:
                continue
            (plain if val.isascii() else wide).append((key, val)) if False else None
            if val.isascii():
                plain += [key, _astring(val)]
            else:
                wide.append((key, val))
        if len(wide) > 1:
            raise MailError("only one non-ASCII search term is supported per query")
        if c.since:
            plain += ["SINCE", _imap_date(c.since)]
        if c.before:
            plain += ["BEFORE", _imap_date(c.before)]
        if c.unseen is not None:
            plain.append("UNSEEN" if c.unseen else "SEEN")
        if c.flagged is not None:
            plain.append("FLAGGED" if c.flagged else "UNFLAGGED")
        conn = self._c()
        if wide:
            key, val = wide[0]
            conn.literal = val.encode("utf-8")  # type: ignore[assignment]  # imaplib sends bytes here
            res = conn.uid("SEARCH", "CHARSET", "UTF-8", *(plain or []), key)
        else:
            res = conn.uid("SEARCH", *(plain or ["ALL"]))
        data = self._ok(res, "search")
        uids = sorted((int(x) for x in (data[0] or b"").split()), reverse=True)
        return uids[: max(1, min(c.limit, 500))]

    def _untagged_int(self, code: str) -> int | None:
        first = self._c().response(code)[1][0]
        return int(first) if first else None

    def new_since(self, folder: str, since_uid: int | None, uidvalidity: int | None = None, limit: int = 50) -> NewMail:
        """Mail with a uid above since_uid, oldest first, at most limit. Without a cursor, or when the folder's UIDVALIDITY no
        longer matches the caller's, nothing is listed and last_uid is the baseline to start from."""
        self._selected = None  # select again so the UIDVALIDITY/UIDNEXT of this very call are the ones we read
        self._select(folder, True)
        conn = self._c()
        validity = self._untagged_int("UIDVALIDITY") or 0
        nxt = self._untagged_int("UIDNEXT")
        if nxt is None:
            top = max((int(x) for x in (self._ok(conn.uid("SEARCH", "ALL"), "search")[0] or b"").split()), default=0)
        else:
            top = nxt - 1
        reset = since_uid is not None and uidvalidity is not None and uidvalidity != validity
        if since_uid is None or reset:
            return NewMail(validity, top, [], False, reset)
        data = self._ok(conn.uid("SEARCH", "UID", f"{since_uid + 1}:*"), "search")
        newer = sorted(u for u in (int(x) for x in (data[0] or b"").split()) if u > since_uid)  # "n:*" always includes the highest uid
        cap = max(1, min(limit, 200))
        page = newer[:cap]
        more = len(newer) > cap
        return NewMail(validity, page[-1] if more else top, page, more, False)

    def fetch_metadata(self, folder: str, uids: list[int]) -> list[Meta]:
        self._select(folder, True)
        spec = "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID)])"
        data = self._ok(self._c().uid("FETCH", _uidset(uids), spec), "fetch")
        out = []
        for item in data:
            if not isinstance(item, tuple):
                continue
            head, body = item
            uid = re.search(rb"UID (\d+)", head)
            flags = re.search(rb"FLAGS \(([^)]*)\)", head)
            size = re.search(rb"RFC822\.SIZE (\d+)", head)
            hdr = BytesParser(policy=policy.default).parsebytes(body, headersonly=True)
            out.append(
                Meta(
                    uid=int(uid[1]) if uid else 0,
                    flags=flags[1].decode().split() if flags else [],
                    size=int(size[1]) if size else 0,
                    subject=str(hdr.get("Subject", "") or ""),
                    from_=str(hdr.get("From", "") or ""),
                    to=str(hdr.get("To", "") or ""),
                    date=str(hdr.get("Date", "") or ""),
                    message_id=str(hdr.get("Message-ID", "") or ""),
                )
            )
        return sorted(out, key=lambda m: m.uid, reverse=True)

    def fetch_raw(self, folder: str, uid: int) -> bytes:
        self._select(folder, True)
        data = self._ok(self._c().uid("FETCH", _uidset([uid]), "(BODY.PEEK[])"), "fetch")
        for item in data:
            if isinstance(item, tuple):
                return item[1]
        raise MailError(f"message {uid} not found in {folder!r}")

    def set_flags(self, folder: str, uids: list[int], add: list[str] | None = None, remove: list[str] | None = None) -> None:
        for f in (add or []) + (remove or []):
            if not _FLAG.match(f):
                raise MailError(f"invalid flag {f!r}")
        self._select(folder, False)
        s = _uidset(uids)
        if add:
            self._ok(self._c().uid("STORE", s, "+FLAGS.SILENT", "(" + " ".join(add) + ")"), "store")
        if remove:
            self._ok(self._c().uid("STORE", s, "-FLAGS.SILENT", "(" + " ".join(remove) + ")"), "store")

    def move(self, folder: str, uids: list[int], dest: str) -> None:
        self._select(folder, False)
        s, conn = _uidset(uids), self._c()
        caps = conn.capabilities
        if "MOVE" in caps:
            self._ok(conn.uid("MOVE", s, _quote(dest)), "move")
        elif "UIDPLUS" in caps:
            self._ok(conn.uid("COPY", s, _quote(dest)), "copy")
            self._ok(conn.uid("STORE", s, "+FLAGS.SILENT", "(\\Deleted)"), "store")
            self._ok(conn.uid("EXPUNGE", s), "expunge")
        else:
            raise MailError("server supports neither MOVE nor UIDPLUS; refusing to move to avoid deleting other mail")

    def delete(self, folder: str, uids: list[int]) -> None:
        """Delete these messages for good. Needs UID EXPUNGE (UIDPLUS): a plain EXPUNGE would also remove other mail
        that a mail program has marked \\Deleted."""
        self._select(folder, False)
        s, conn = _uidset(uids), self._c()
        if "UIDPLUS" not in conn.capabilities:
            raise MailError("server does not support UIDPLUS; refusing to delete to avoid removing other mail")
        self._ok(conn.uid("STORE", s, "+FLAGS.SILENT", "(\\Deleted)"), "store")
        self._ok(conn.uid("EXPUNGE", s), "expunge")

    def append(self, folder: str, raw: bytes, flags: list[str] | None = None) -> None:
        for f in flags or []:
            if not _FLAG.match(f):
                raise MailError(f"invalid flag {f!r}")
        flag_s = "(" + " ".join(flags) + ")" if flags else None
        self._ok(self._c().append(_quote(folder), flag_s, imaplib.Time2Internaldate(time.time()), raw), "append")
        self._selected = None

"""Per-mailbox policy layer: what an agent may do with one mailbox.

Reading is always allowed. Everything else is a permission an admin grants. Deleting goes only through delete(),
in two steps: the first shows the mails and returns a token, only a second call with that token deletes. Moving mail
into a trash folder counts as deleting.
"""

import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from enum import StrEnum

from .engine.imap import Endpoint, ImapSession, SearchCriteria
from .engine.message import MailError, ParsedMessage, build_message, check_address, parse_message, quote_original, to_wire
from .engine.smtp import send_message


class Permission(StrEnum):
    DRAFT = "draft"
    ORGANIZE = "organize"
    SEND = "send"


class PolicyError(MailError):
    """The action is not allowed for this mailbox."""


@dataclass(frozen=True)
class MailboxConfig:
    name: str
    address: str
    imap: Endpoint
    smtp: Endpoint | None = None
    from_name: str | None = None
    permissions: frozenset = frozenset()
    allowed_recipients: tuple = ()
    drafts_folder: str | None = None
    sent_folder: str | None = None
    owner: tuple[int, str] | None = None  # (owner user id, the owner's name for the mailbox): shared mailboxes keep one history


DEFAULT_DRAFTS_FOLDER = "Drafts"
DEFAULT_SENT_FOLDER = "Sent"
CONFIRM_SECONDS = 300
_CONFIRM_KEY = secrets.token_bytes(32)  # per process: a restart only voids pending confirmations
_SUBJECT_CHARS = 80
_SUBJECT_LOOKUP_MAX = 20

_TRASH_NAMES = {
    "trash",
    "papierkorb",
    "deleted items",
    "deleted messages",
    "gelöscht",
    "gelöschte elemente",
    "gelöschte objekte",
    "bin",
    "corbeille",
    "cestino",
    "papelera",
}


def _subj(subjects: list[str]) -> dict:
    return {"subjects": subjects} if subjects else {}


def match_recipient(addr: str, patterns) -> bool:
    a = addr.strip().lower()
    for p in patterns:
        p = p.strip().lower()
        if p == a:
            return True
        if p.startswith(("*@", "@")) and a.endswith("@" + p.split("@", 1)[1]):
            return True
    return False


class MailboxService:
    def __init__(
        self, cfg: MailboxConfig, imap_factory=ImapSession, smtp_send=send_message, audit=None, history=None, clock=time.time, **net
    ):
        self.cfg, self._imap, self._smtp, self._audit, self._history, self._net = cfg, imap_factory, smtp_send, audit, history, net
        self._now = clock

    # --- helpers ----------------------------------------------------
    def _log(self, action: str, status: str, reason: str = "", detail: dict | None = None) -> None:
        """The history of a mailbox. Detail names folders, uids and subjects, never bodies or addresses."""
        if self._audit:
            event = {"ts": int(time.time()), "mailbox": self.cfg.name, "owner": self.cfg.owner, "action": action, "status": status}
            self._audit({**event, "reason": reason, **({"detail": detail} if detail else {})})

    def _subjects(self, s, folder: str, uids: list[int]) -> list[str]:
        """Subjects of the mails an action touches, so the history says which mails. Never blocks the action."""
        try:
            by_uid = {m.uid: m.subject for m in s.fetch_metadata(folder, uids[:_SUBJECT_LOOKUP_MAX])}
        except Exception:  # noqa: BLE001 - a log nicety must not stop the action
            return []
        return [by_uid[u][:_SUBJECT_CHARS] for u in uids if u in by_uid]

    def history(self, limit: int = 50, actions: list[str] | None = None, include_reads: bool = False, before_id: int | None = None):
        if self._history is None:
            raise MailError("history is not available here: it is kept by the gateway")
        return self._history(limit=limit, actions=actions, include_reads=include_reads, before_id=before_id)

    def _need(self, perm: Permission, action: str) -> None:
        if perm not in self.cfg.permissions:
            self._log(action, "denied", f"missing {perm.value}")
            raise PolicyError(f"mailbox {self.cfg.name!r} is not allowed to {perm.value} (not enabled by an admin)")

    def _deny(self, action: str, reason: str, message: str):
        self._log(action, "denied", reason)
        raise PolicyError(message)

    def _session(self):
        return self._imap(self.cfg.imap, **self._net)

    def _check_recipients(self, action: str, addrs: list[str]) -> list[str]:
        clean = [check_address(a) for a in addrs]
        for a in clean:
            if not match_recipient(a, self.cfg.allowed_recipients):
                self._deny(action, "recipient not in allowlist", f"recipient {a} is not in the allowlist for this mailbox")
        return clean

    @staticmethod
    def _is_trash(name: str, trash: set[str]) -> bool:
        low = name.strip().lower()
        return name in trash or low in _TRASH_NAMES or re.split(r"[./]", low)[-1] in _TRASH_NAMES

    def _folder_of(self, s, special: str, configured: str | None) -> str | None:
        if configured:
            return configured
        return next((f.name for f in s.list_folders() if f.special == special), None)

    # --- read -------------------------------------------------------
    def folders(self):
        with self._session() as s:
            out = s.list_folders()
        self._log("folders", "ok")
        return out

    def search(self, folder: str = "INBOX", **criteria):
        with self._session() as s:
            uids = s.search(folder, SearchCriteria(**criteria))
            out = s.fetch_metadata(folder, uids) if uids else []
        self._log("search", "ok")
        return out

    def new_since(self, folder: str = "INBOX", since_uid: int | None = None, uidvalidity: int | None = None, limit: int = 50) -> dict:
        """Headers of mail newer than a cursor (since_uid plus the folder's uidvalidity). The caller keeps the returned
        last_uid and uidvalidity for the next call, so a scheduled task sees every mail once."""
        with self._session() as s:
            r = s.new_since(folder, since_uid, uidvalidity, limit)
            metas = s.fetch_metadata(folder, r.uids) if r.uids else []
        self._log("new_since", "ok")
        messages = sorted(metas, key=lambda m: m.uid)
        return {"uidvalidity": r.uidvalidity, "last_uid": r.last_uid, "messages": messages, "more": r.more, "reset": r.reset}

    def read(self, folder: str, uid: int, max_body_chars: int = 20000) -> ParsedMessage:
        with self._session() as s:
            raw = s.fetch_raw(folder, uid)
        self._log("read", "ok")
        return parse_message(raw, max_body_chars=max_body_chars)

    # --- draft ------------------------------------------------------
    def save_draft(
        self, to, subject, body, cc=None, bcc=None, html=None, in_reply_to=None, references=None, reply_to_uid=None, reply_to_folder="INBOX"
    ):
        self._need(Permission.DRAFT, "save_draft")
        # A draft is never sent, so any valid address may appear in it. The allowlist guards sending only.
        to, cc, bcc = ([check_address(a) for a in x or []] for x in (to, cc, bcc))
        with self._session() as s:
            if reply_to_uid is not None:  # a reply: thread to the original and keep its text below the answer
                orig = parse_message(s.fetch_raw(reply_to_folder, reply_to_uid))
                in_reply_to = orig.message_id or in_reply_to
                references = " ".join(f"{orig.references} {orig.message_id}".split()) or references
                body = f"{body.rstrip()}\n\n{quote_original(orig)}"
                html = html and html + quote_original(orig, html=True)
            msg, _ = build_message(
                self.cfg.address,
                to,
                subject,
                body,
                cc=cc,
                bcc=bcc,
                html=html,
                in_reply_to=in_reply_to,
                references=references,
                from_name=self.cfg.from_name,
                keep_bcc=True,
                allow_no_recipient=True,
            )
            # Many servers (Cyrus on planet-ocean.email among them) mark no folder \\Drafts, so the default is "Drafts".
            folder = self._folder_of(s, "drafts", self.cfg.drafts_folder) or DEFAULT_DRAFTS_FOLDER
            s.append(folder, to_wire(msg), flags=["\\Draft", "\\Seen"])
        self._log("save_draft", "ok", detail={"folder": folder, "subject": subject[:_SUBJECT_CHARS], "recipients": len(to + cc + bcc)})
        return {"saved": True, "folder": folder}

    def update_draft(self, uid, to=None, subject=None, body=None, cc=None, bcc=None, html=None, folder=None):
        """Change a draft: the new version is saved first, then the old one is deleted (IMAP cannot edit in place).
        Fields left out keep their value. The HTML version stays only while body is left out; a new body without html
        makes a plain text draft, so text and HTML never disagree."""
        self._need(Permission.DRAFT, "update_draft")
        with self._session() as s:
            folder = folder or self._folder_of(s, "drafts", self.cfg.drafts_folder) or DEFAULT_DRAFTS_FOLDER
            meta = s.fetch_metadata(folder, [uid])
            if not meta:
                raise MailError(f"message {uid} not found in {folder!r}")
            if "\\Draft" not in meta[0].flags:
                self._deny("update_draft", "not a draft", f"message {uid} in {folder!r} is not a draft, so it is not changed")
            old = parse_message(s.fetch_raw(folder, uid))
            if old.attachments:  # building a new message would silently drop them
                raise MailError("this draft has attachments, which this server cannot keep: change it in your mail program")
            lists = (old.to if to is None else to, old.cc if cc is None else cc, old.bcc if bcc is None else bcc)
            to, cc, bcc = ([check_address(a) for a in x] for x in lists)
            subject = old.subject if subject is None else subject
            if html is None and body is None:
                html = old.html or None  # text unchanged, so the old formatting still matches it
            msg, _ = build_message(
                self.cfg.address,
                to,
                subject,
                old.text if body is None else body,
                cc=cc,
                bcc=bcc,
                html=html,
                in_reply_to=old.in_reply_to or None,
                references=old.references or None,
                from_name=self.cfg.from_name,
                keep_bcc=True,
                allow_no_recipient=True,
            )
            s.append(folder, to_wire(msg), flags=["\\Draft", "\\Seen"])
            detail = {"folder": folder, "replaced_uid": uid, "subject": subject[:_SUBJECT_CHARS], "recipients": len(to + cc + bcc)}
            try:
                s.delete(folder, [uid])
            except MailError as exc:
                self._log("update_draft", "error", "old version not deleted", detail)
                raise MailError(f"the new version is saved, but the old one (uid {uid}) could not be deleted: {exc}") from None
        self._log("update_draft", "ok", detail=detail)
        return {"updated": True, "folder": folder, "replaced_uid": uid, "old_version": "deleted"}

    # --- organize ---------------------------------------------------
    def mark(self, folder: str, uids: list[int], add=None, remove=None) -> None:
        self._need(Permission.ORGANIZE, "mark")
        if any(f.lower() == "\\deleted" for f in (add or [])):
            self._deny("mark", "deleted flag", "setting \\Deleted is not allowed here: use mail_delete, which asks for confirmation")
        with self._session() as s:
            s.set_flags(folder, uids, add=add, remove=remove)
            subjects = self._subjects(s, folder, uids)
        self._log("mark", "ok", detail={"folder": folder, "uids": uids, "add": add or [], "remove": remove or [], **_subj(subjects)})

    def move(self, folder: str, uids: list[int], dest: str) -> None:
        self._need(Permission.ORGANIZE, "move")
        with self._session() as s:
            trash = {f.name for f in s.list_folders() if f.special == "trash"}
            if self._is_trash(dest, trash):
                self._deny("move", "trash", "moving mail to a trash folder deletes it: use mail_delete, which asks for confirmation")
            subjects = self._subjects(s, folder, uids)  # before the move: afterwards the uids are gone from this folder
            s.move(folder, uids, dest)
        self._log("move", "ok", detail={"folder": folder, "uids": uids, "dest": dest, **_subj(subjects)})

    # --- delete -----------------------------------------------------
    def _token(self, folder: str, uids: list[int], permanent: bool, message_ids: list[str], expires: int) -> str:
        what = json.dumps([self.cfg.name, self.cfg.owner, folder, uids, permanent, message_ids, expires], ensure_ascii=False)
        return f"{expires}.{hmac.new(_CONFIRM_KEY, what.encode(), hashlib.sha256).hexdigest()}"

    def delete(self, folder: str, uids: list[int], permanent: bool = False, confirm_token: str | None = None) -> dict:
        """Two steps. Without confirm_token: nothing changes, the mails are listed with a token valid for five minutes.
        With it: the same mails are moved to the trash, or deleted for good when permanent is true or they already are in
        the trash. The token covers exactly these mails (by uid and Message-ID), this folder and this kind of delete."""
        self._need(Permission.ORGANIZE, "delete")
        uids = list(dict.fromkeys(uids))  # the same mail twice is still one mail
        with self._session() as s:
            metas = {m.uid: m for m in s.fetch_metadata(folder, uids)}
            if any(u not in metas for u in uids):
                raise MailError(f"not found in {folder!r}: {[u for u in uids if u not in metas]}")
            trash_names = {f.name for f in s.list_folders() if f.special == "trash"}
            trash = next(iter(sorted(trash_names)), None) or next((f.name for f in s.list_folders() if self._is_trash(f.name, set())), None)
            if self._is_trash(folder, trash_names):
                permanent = True  # out of the trash there is nowhere left to go
            if not permanent and trash is None:
                raise MailError("this mailbox has no trash folder; pass permanent=true to delete for good (cannot be undone)")
            ids = [metas[u].message_id for u in uids]
            if confirm_token is None:
                expires = int(self._now()) + CONFIRM_SECONDS
                action = "delete permanently, this cannot be undone" if permanent else f"move to the trash folder {trash!r}"
                return {
                    "confirm_required": True,
                    "action": action,
                    "folder": folder,
                    "messages": [{"uid": u, "subject": metas[u].subject, "from": metas[u].from_, "date": metas[u].date} for u in uids],
                    "confirm_token": self._token(folder, uids, permanent, ids, expires),
                    "expires_in_seconds": CONFIRM_SECONDS,
                    "notice": "Nothing is deleted yet. Show these mails to the user and ask. Only after they confirm, call "
                    "mail_delete again with the same arguments and this confirm_token.",
                }
            expires_s, _, _ = confirm_token.partition(".")
            valid = confirm_token.isascii() and expires_s.isdecimal() and int(expires_s) >= self._now()
            expected = self._token(folder, uids, permanent, ids, int(expires_s)) if valid else ""
            if not valid or not hmac.compare_digest(confirm_token.encode(), expected.encode()):
                self._deny("delete", "bad confirmation", "the confirmation does not match these mails or has expired: ask again")
            subjects = [metas[u].subject[:_SUBJECT_CHARS] for u in uids]
            if permanent:
                s.delete(folder, uids)
            else:
                s.move(folder, uids, trash)
        dest = {} if permanent else {"dest": trash}
        self._log("delete", "ok", detail={"folder": folder, "uids": uids, "permanent": permanent, **dest, "subjects": subjects})
        return {"deleted": len(uids), **({"to": trash} if not permanent else {}), "permanent": permanent}

    # --- send -------------------------------------------------------
    def send(self, to, subject, body, cc=None, bcc=None, html=None, in_reply_to=None, references=None):
        self._need(Permission.SEND, "send")
        if self.cfg.smtp is None:
            self._deny("send", "no smtp", "this mailbox has no SMTP server configured")
        if not self.cfg.allowed_recipients:
            self._deny("send", "empty allowlist", "sending needs a recipient allowlist for this mailbox")
        to, cc, bcc = (self._check_recipients("send", x or []) for x in (to, cc, bcc))
        msg, rcpt = build_message(
            self.cfg.address,
            to,
            subject,
            body,
            cc=cc,
            bcc=bcc,
            html=html,
            in_reply_to=in_reply_to,
            references=references,
            from_name=self.cfg.from_name,
        )
        refused = list(self._smtp(self.cfg.smtp, msg, rcpt, **self._net) or [])
        self._log("send", "ok", detail={"subject": subject[:_SUBJECT_CHARS], "recipients": len(rcpt)})
        try:  # keep a copy; failing to do so must not turn a delivered mail into an error
            with self._session() as s:
                folder = self._folder_of(s, "sent", self.cfg.sent_folder) or DEFAULT_SENT_FOLDER
                s.append(folder, to_wire(msg), flags=["\\Seen"])
        except Exception:  # noqa: BLE001 - the mail is already out; any failure here (timeout, abort, blocked host) is only logged
            self._log("save_sent_copy", "error")
        return {"sent": True, "recipients": len(rcpt) - len(refused), **({"refused": refused} if refused else {})}

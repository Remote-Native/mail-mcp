"""SQLite store: users, invites, sessions, mailboxes (passwords encrypted) and the audit log.

Keys, invite codes and session tokens are random and only their SHA-256 is stored.
"""

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass

from mail_mcp.engine.imap import Endpoint
from mail_mcp.service import MailboxConfig, Permission

from .vault import Vault

SESSION_TTL = 12 * 3600
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DEFAULT_PERMISSIONS = frozenset({Permission.DRAFT, Permission.ORGANIZE})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, disabled INTEGER NOT NULL DEFAULT 0,
  key_hash TEXT UNIQUE, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS invites(
  code_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires REAL NOT NULL,
  used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS mailboxes(
  user_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL, address TEXT NOT NULL, from_name TEXT,
  imap_host TEXT NOT NULL, imap_port INTEGER NOT NULL, imap_security TEXT NOT NULL, imap_user TEXT NOT NULL,
  smtp_host TEXT, smtp_port INTEGER, smtp_security TEXT, smtp_user TEXT,
  secret BLOB NOT NULL, permissions TEXT NOT NULL, allowed_recipients TEXT NOT NULL,
  drafts_folder TEXT, sent_folder TEXT, created REAL NOT NULL, PRIMARY KEY(user_id, name));
CREATE TABLE IF NOT EXISTS oauth_clients(client_id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_pending(id_hash TEXT PRIMARY KEY, data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_codes(
  code_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_tokens(
  token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, pair_id TEXT NOT NULL, user_id INTEGER NOT NULL,
  data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, user_id INTEGER NOT NULL, mailbox TEXT, action TEXT NOT NULL,
  status TEXT NOT NULL, reason TEXT);
"""


class StoreError(Exception):
    pass


@dataclass(frozen=True)
class User:
    id: int
    email: str
    disabled: bool = False


@dataclass(frozen=True)
class MailboxSpec:
    name: str
    address: str
    imap: Endpoint
    smtp: Endpoint | None = None
    from_name: str | None = None
    drafts_folder: str | None = None
    sent_folder: str | None = None


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Store:
    def __init__(self, path, vault: Vault, clock=time.time):
        self._vault, self._now = vault, clock
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(_SCHEMA)

    def _q(self, sql: str, args=()):
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _x(self, sql: str, args=()) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    # --- users, invites, keys -------------------------------------------------
    def create_user(self, email: str) -> int:
        email = email.strip().lower()
        if not _EMAIL.match(email):
            raise StoreError("not an email address")
        try:
            with self._lock:
                row_id = self._db.execute("INSERT INTO users(email, created) VALUES(?, ?)", (email, self._now())).lastrowid
                assert row_id is not None
                return row_id
        except sqlite3.IntegrityError:
            raise StoreError("user already exists") from None

    def users(self) -> list[User]:
        return [User(r["id"], r["email"], bool(r["disabled"])) for r in self._q("SELECT * FROM users ORDER BY id")]

    def user_by_email(self, email: str) -> User | None:
        rows = self._q("SELECT * FROM users WHERE email = ?", (email.strip().lower(),))
        return User(rows[0]["id"], rows[0]["email"], bool(rows[0]["disabled"])) if rows else None

    def set_disabled(self, user_id: int, disabled: bool) -> None:
        self._x("UPDATE users SET disabled = ? WHERE id = ?", (int(disabled), user_id))
        if disabled:
            self._x("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def create_invite(self, user_id: int, ttl: float = 7 * 86400) -> str:
        code = secrets.token_urlsafe(32)
        self._x("INSERT INTO invites(code_hash, user_id, expires) VALUES(?, ?, ?)", (_hash(code), user_id, self._now() + ttl))
        return code

    def invite_valid(self, code: str) -> bool:
        rows = self._q(
            "SELECT 1 FROM invites i JOIN users u ON u.id = i.user_id WHERE i.code_hash = ? AND i.used = 0 AND i.expires > ? AND u.disabled = 0",
            (_hash(code), self._now()),
        )
        return bool(rows)

    def claim_invite(self, code: str) -> int | None:
        rows = self._q(
            "SELECT i.user_id FROM invites i JOIN users u ON u.id = i.user_id "
            "WHERE i.code_hash = ? AND i.used = 0 AND i.expires > ? AND u.disabled = 0",
            (_hash(code), self._now()),
        )
        if not rows:
            return None
        if self._x("UPDATE invites SET used = 1 WHERE code_hash = ? AND used = 0", (_hash(code),)) != 1:
            return None
        return rows[0]["user_id"]

    def new_key(self, user_id: int) -> str:
        key = "mm_" + secrets.token_urlsafe(32)
        self._x("UPDATE users SET key_hash = ? WHERE id = ?", (_hash(key), user_id))
        return key

    def user_for_key(self, key: str) -> User | None:
        if not key:
            return None
        rows = self._q("SELECT * FROM users WHERE key_hash = ? AND disabled = 0", (_hash(key),))
        return User(rows[0]["id"], rows[0]["email"]) if rows else None

    # --- web sessions ---------------------------------------------------------
    def create_session(self, user_id: int) -> tuple[str, str]:
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(16)
        self._x(
            "INSERT INTO sessions(token_hash, user_id, csrf, expires) VALUES(?, ?, ?, ?)",
            (_hash(token), user_id, csrf, self._now() + SESSION_TTL),
        )
        return token, csrf

    def session(self, token: str) -> tuple[User, str] | None:
        rows = self._q(
            "SELECT u.id, u.email, s.csrf FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = ? AND s.expires > ? AND u.disabled = 0",
            (_hash(token), self._now()),
        )
        return (User(rows[0]["id"], rows[0]["email"]), rows[0]["csrf"]) if rows else None

    def delete_session(self, token: str) -> None:
        self._x("DELETE FROM sessions WHERE token_hash = ?", (_hash(token),))

    # --- mailboxes ------------------------------------------------------------
    @staticmethod
    def _context(user_id: int, name: str) -> bytes:
        return f"{user_id}:{name}".encode()

    def add_mailbox(self, user_id: int, s: MailboxSpec) -> None:
        if not NAME_RE.match(s.name):
            raise StoreError("mailbox name: 1 to 32 characters, lowercase letters, digits, - and _, starting with a letter or digit")
        secret = json.dumps({"imap": s.imap.password, "smtp": s.smtp.password if s.smtp else None}).encode()
        e = s.smtp
        try:
            self._x(
                "INSERT INTO mailboxes(user_id, name, address, from_name, imap_host, imap_port, imap_security, imap_user,"
                " smtp_host, smtp_port, smtp_security, smtp_user, secret, permissions, allowed_recipients,"
                " drafts_folder, sent_folder, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    user_id, s.name, s.address, s.from_name, s.imap.host, s.imap.port, s.imap.security, s.imap.username,
                    e.host if e else None, e.port if e else None, e.security if e else None, e.username if e else None,
                    self._vault.encrypt(secret, self._context(user_id, s.name)),
                    json.dumps(sorted(p.value for p in DEFAULT_PERMISSIONS)), "[]",
                    s.drafts_folder, s.sent_folder, self._now(),
                ),
            )  # fmt: skip
        except sqlite3.IntegrityError:
            raise StoreError(f"a mailbox named {s.name!r} already exists") from None

    def delete_mailbox(self, user_id: int, name: str) -> bool:
        return self._x("DELETE FROM mailboxes WHERE user_id = ? AND name = ?", (user_id, name)) == 1

    def mailboxes(self, user_id: int) -> dict[str, MailboxConfig]:
        out = {}
        for r in self._q("SELECT * FROM mailboxes WHERE user_id = ? ORDER BY name", (user_id,)):
            pw = json.loads(self._vault.decrypt(r["secret"], self._context(user_id, r["name"])))
            smtp = Endpoint(r["smtp_host"], r["smtp_port"], r["smtp_security"], r["smtp_user"], pw["smtp"]) if r["smtp_host"] else None
            out[r["name"]] = MailboxConfig(
                name=r["name"],
                address=r["address"],
                imap=Endpoint(r["imap_host"], r["imap_port"], r["imap_security"], r["imap_user"], pw["imap"]),
                smtp=smtp,
                from_name=r["from_name"],
                permissions=frozenset(Permission(p) for p in json.loads(r["permissions"])),
                allowed_recipients=tuple(json.loads(r["allowed_recipients"])),
                drafts_folder=r["drafts_folder"],
                sent_folder=r["sent_folder"],
            )
        return out

    def mailbox_info(self, user_id: int) -> list[dict]:
        rows = self._q("SELECT * FROM mailboxes WHERE user_id = ? ORDER BY name", (user_id,))
        return [
            {
                "name": r["name"],
                "address": r["address"],
                "imap": f"{r['imap_host']}:{r['imap_port']}",
                "smtp": f"{r['smtp_host']}:{r['smtp_port']}" if r["smtp_host"] else None,
                "permissions": json.loads(r["permissions"]),
                "allowed_recipients": json.loads(r["allowed_recipients"]),
                "can_send": "send" in json.loads(r["permissions"]) and bool(r["smtp_host"]),
            }
            for r in rows
        ]

    def set_mailbox_access(self, user_id: int, name: str, permissions, allowed_recipients) -> None:
        n = self._x(
            "UPDATE mailboxes SET permissions = ?, allowed_recipients = ? WHERE user_id = ? AND name = ?",
            (json.dumps(sorted(Permission(p).value for p in permissions)), json.dumps(list(allowed_recipients)), user_id, name),
        )
        if n != 1:
            raise StoreError(f"no mailbox {name!r} for this user")

    # --- audit ----------------------------------------------------------------
    def audit(self, user_id: int, event: dict) -> None:
        self._x(
            "INSERT INTO audit(ts, user_id, mailbox, action, status, reason) VALUES(?,?,?,?,?,?)",
            (self._now(), user_id, event.get("mailbox"), event["action"], event["status"], event.get("reason", "")),
        )

    def recent_audit(self, user_id: int, limit: int = 20) -> list[dict]:
        rows = self._q("SELECT * FROM audit WHERE user_id = ? ORDER BY id DESC LIMIT ?", (user_id, limit))
        return [dict(r) for r in rows]

    # --- OAuth state (used by gateway.oauth) -------------------------------------
    def oauth_save_client(self, client_id: str, data: str) -> None:
        self._x("INSERT OR REPLACE INTO oauth_clients(client_id, data) VALUES(?, ?)", (client_id, data))

    def oauth_client(self, client_id: str) -> str | None:
        rows = self._q("SELECT data FROM oauth_clients WHERE client_id = ?", (client_id,))
        return rows[0]["data"] if rows else None

    def oauth_put_pending(self, request_id: str, data: str, ttl: float = 600) -> None:
        self._x("DELETE FROM oauth_pending WHERE expires < ?", (self._now(),))
        self._x("INSERT INTO oauth_pending(id_hash, data, expires) VALUES(?, ?, ?)", (_hash(request_id), data, self._now() + ttl))

    def oauth_pending(self, request_id: str) -> str | None:
        rows = self._q("SELECT data FROM oauth_pending WHERE id_hash = ? AND expires > ?", (_hash(request_id), self._now()))
        return rows[0]["data"] if rows else None

    def oauth_drop_pending(self, request_id: str) -> None:
        self._x("DELETE FROM oauth_pending WHERE id_hash = ?", (_hash(request_id),))

    def oauth_put_code(self, code: str, user_id: int, data: str, ttl: float = 300) -> None:
        self._x(
            "INSERT INTO oauth_codes(code_hash, user_id, data, expires) VALUES(?, ?, ?, ?)", (_hash(code), user_id, data, self._now() + ttl)
        )

    def oauth_code(self, code: str) -> tuple[int, str] | None:
        rows = self._q("SELECT user_id, data FROM oauth_codes WHERE code_hash = ? AND expires > ?", (_hash(code), self._now()))
        return (rows[0]["user_id"], rows[0]["data"]) if rows else None

    def oauth_take_code(self, code: str) -> bool:
        """Consume a code. False if it was already used, so it works only once even under a race."""
        return self._x("DELETE FROM oauth_codes WHERE code_hash = ?", (_hash(code),)) == 1

    def oauth_put_token(self, token: str, kind: str, pair_id: str, user_id: int, data: str, ttl: float) -> None:
        self._x(
            "INSERT INTO oauth_tokens(token_hash, kind, pair_id, user_id, data, expires) VALUES(?, ?, ?, ?, ?, ?)",
            (_hash(token), kind, pair_id, user_id, data, self._now() + ttl),
        )

    def oauth_token(self, token: str, kind: str) -> tuple[int, str, str] | None:
        """(user_id, pair_id, data) of a live token of this kind whose user is not disabled."""
        rows = self._q(
            "SELECT t.user_id, t.pair_id, t.data FROM oauth_tokens t JOIN users u ON u.id = t.user_id "
            "WHERE t.token_hash = ? AND t.kind = ? AND t.expires > ? AND u.disabled = 0",
            (_hash(token), kind, self._now()),
        )
        return (rows[0]["user_id"], rows[0]["pair_id"], rows[0]["data"]) if rows else None

    def oauth_drop_pair(self, pair_id: str) -> None:
        self._x("DELETE FROM oauth_tokens WHERE pair_id = ?", (pair_id,))

    def oauth_pair_of(self, token: str) -> str | None:
        rows = self._q("SELECT pair_id FROM oauth_tokens WHERE token_hash = ?", (_hash(token),))
        return rows[0]["pair_id"] if rows else None

    def oauth_drop_user_tokens(self, user_id: int) -> None:
        self._x("DELETE FROM oauth_tokens WHERE user_id = ?", (user_id,))
        self._x("DELETE FROM oauth_codes WHERE user_id = ?", (user_id,))

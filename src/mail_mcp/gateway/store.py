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
from dataclasses import dataclass, replace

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
CREATE TABLE IF NOT EXISTS groups(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS group_members(
  group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY(group_id, user_id));
CREATE TABLE IF NOT EXISTS grants(
  id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL, mailbox_name TEXT NOT NULL,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, group_id INTEGER REFERENCES groups(id) ON DELETE CASCADE,
  permissions TEXT NOT NULL, allowed_recipients TEXT NOT NULL,
  CHECK((user_id IS NULL) != (group_id IS NULL)),
  FOREIGN KEY(owner_id, mailbox_name) REFERENCES mailboxes(user_id, name) ON DELETE CASCADE);
CREATE UNIQUE INDEX IF NOT EXISTS grants_user ON grants(owner_id, mailbox_name, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS grants_group ON grants(owner_id, mailbox_name, group_id) WHERE group_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS oauth_clients(client_id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_pending(id_hash TEXT PRIMARY KEY, data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_codes(
  code_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_tokens(
  token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, pair_id TEXT NOT NULL, user_id INTEGER NOT NULL,
  data TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, user_id INTEGER NOT NULL, mailbox TEXT, action TEXT NOT NULL,
  status TEXT NOT NULL, reason TEXT, owner_id INTEGER, box TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS audit_box ON audit(owner_id, box, id);
"""

# Columns added after the first release; an existing database gets them on start.
_AUDIT_COLUMNS = {"owner_id": "INTEGER", "box": "TEXT", "detail": "TEXT"}
_READ_ACTIONS = ("folders", "search", "new_since", "read")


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
        have = {r["name"] for r in self._db.execute("PRAGMA table_info(audit)")}
        for col, kind in _AUDIT_COLUMNS.items():
            if col not in have and have:
                self._db.execute(f"ALTER TABLE audit ADD COLUMN {col} {kind}")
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

    def delete_user_sessions(self, user_id: int, keep: str | None = None) -> None:
        """End every web session of a user, except the one whose token is given."""
        self._x("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (user_id, _hash(keep) if keep else ""))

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

    def _config(self, r, owner_id: int) -> MailboxConfig:
        pw = json.loads(self._vault.decrypt(r["secret"], self._context(owner_id, r["name"])))
        smtp = Endpoint(r["smtp_host"], r["smtp_port"], r["smtp_security"], r["smtp_user"], pw["smtp"]) if r["smtp_host"] else None
        return MailboxConfig(
            name=r["name"],
            address=r["address"],
            imap=Endpoint(r["imap_host"], r["imap_port"], r["imap_security"], r["imap_user"], pw["imap"]),
            smtp=smtp,
            from_name=r["from_name"],
            permissions=frozenset(Permission(p) for p in json.loads(r["permissions"])),
            allowed_recipients=tuple(json.loads(r["allowed_recipients"])),
            drafts_folder=r["drafts_folder"],
            sent_folder=r["sent_folder"],
            owner=(owner_id, r["name"]),
        )

    def mailboxes(self, user_id: int) -> dict[str, MailboxConfig]:
        """The mailboxes this user owns."""
        return {r["name"]: self._config(r, user_id) for r in self._q("SELECT * FROM mailboxes WHERE user_id = ? ORDER BY name", (user_id,))}

    def accessible(self, user_id: int) -> dict[str, MailboxConfig]:
        """Own mailboxes plus those shared with the user, directly or through a group, with the rights of the sharing."""
        out = self.mailboxes(user_id)
        for key, owner_id, name, m in self._shared(user_id, set(out)):
            row = self._q("SELECT * FROM mailboxes WHERE user_id = ? AND name = ?", (owner_id, name))[0]
            out[key] = replace(
                self._config(row, owner_id),
                name=key,
                permissions=frozenset(Permission(p) for p in m["perms"]),
                allowed_recipients=tuple(m["rec"]),
            )
        return out

    def _shared(self, user_id: int, taken: set[str]) -> list[tuple[str, int, str, dict]]:
        """Grants that reach this user, merged per mailbox (rights add up). A mailbox whose name is already taken gets '-<owner id>' appended."""
        rows = self._q(
            "SELECT g.owner_id, g.mailbox_name, g.permissions, g.allowed_recipients, o.email AS owner_email, gr.name AS group_name,"
            " mb.address, mb.smtp_host FROM grants g JOIN users o ON o.id = g.owner_id AND o.disabled = 0"
            " JOIN mailboxes mb ON mb.user_id = g.owner_id AND mb.name = g.mailbox_name LEFT JOIN groups gr ON gr.id = g.group_id"
            " WHERE g.owner_id != ? AND (g.user_id = ? OR g.group_id IN (SELECT group_id FROM group_members WHERE user_id = ?))"
            " ORDER BY g.owner_id, g.mailbox_name, g.id",
            (user_id, user_id, user_id),
        )
        merged: dict[tuple[int, str], dict] = {}
        for r in rows:
            m = merged.setdefault(
                (r["owner_id"], r["mailbox_name"]),
                {"perms": set(), "rec": [], "via": [], "owner": r["owner_email"], "address": r["address"], "smtp": bool(r["smtp_host"])},
            )
            m["perms"] |= set(json.loads(r["permissions"]))
            m["rec"] += [x for x in json.loads(r["allowed_recipients"]) if x not in m["rec"]]
            m["via"].append(f"Gruppe {r['group_name']}" if r["group_name"] else "direkt")
        used, out = set(taken), []
        for (owner_id, name), m in merged.items():
            key = name if name not in used else f"{name}-{owner_id}"
            while key in used:
                key += "_"
            used.add(key)
            out.append((key, owner_id, name, m))
        return out

    def shared_info(self, user_id: int) -> list[dict]:
        taken = {r["name"] for r in self._q("SELECT name FROM mailboxes WHERE user_id = ?", (user_id,))}
        return [
            {
                "name": key,
                "address": m["address"],
                "owner": m["owner"],
                "via": ", ".join(sorted(set(m["via"]))),
                "permissions": sorted(m["perms"]),
                "allowed_recipients": m["rec"],
                "can_send": "send" in m["perms"] and m["smtp"] and bool(m["rec"]),
            }
            for key, _, _, m in self._shared(user_id, taken)
        ]

    def mailbox_info(self, user_id: int) -> list[dict]:
        rows = self._q("SELECT * FROM mailboxes WHERE user_id = ? ORDER BY name", (user_id,))
        shared: dict[str, list[str]] = {}
        for g in self.grants(user_id):
            shared.setdefault(g["mailbox"], []).append(g["grantee"])
        return [
            {
                "name": r["name"],
                "shared_with": shared.get(r["name"], []),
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

    # --- groups and grants ----------------------------------------------------
    def create_group(self, name: str) -> int:
        if not NAME_RE.match(name):
            raise StoreError("group name: 1 to 32 characters, lowercase letters, digits, - and _, starting with a letter or digit")
        try:
            with self._lock:
                row_id = self._db.execute("INSERT INTO groups(name) VALUES(?)", (name,)).lastrowid
                assert row_id is not None
                return row_id
        except sqlite3.IntegrityError:
            raise StoreError("group already exists") from None

    def group_id(self, name: str) -> int | None:
        rows = self._q("SELECT id FROM groups WHERE name = ?", (name,))
        return rows[0]["id"] if rows else None

    def groups(self) -> list[dict]:
        return [
            {"name": g["name"], "members": [m["email"] for m in self._q(
                "SELECT u.email FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE gm.group_id = ? ORDER BY u.email", (g["id"],))]}
            for g in self._q("SELECT * FROM groups ORDER BY name")
        ]  # fmt: skip

    def delete_group(self, group_id: int) -> bool:
        return self._x("DELETE FROM groups WHERE id = ?", (group_id,)) == 1  # members and grants go with it

    def add_member(self, group_id: int, user_id: int) -> None:
        self._x("INSERT OR IGNORE INTO group_members(group_id, user_id) VALUES(?, ?)", (group_id, user_id))

    def remove_member(self, group_id: int, user_id: int) -> bool:
        return self._x("DELETE FROM group_members WHERE group_id = ? AND user_id = ?", (group_id, user_id)) == 1

    def grant(
        self, owner_id: int, name: str, permissions, allowed_recipients, *, user_id: int | None = None, group_id: int | None = None
    ) -> None:
        """Share one of the owner's mailboxes with a user or a group, with the rights given here (not the owner's)."""
        if (user_id is None) == (group_id is None):
            raise ValueError("give either a user or a group")
        if user_id == owner_id:
            raise StoreError("the owner already has this mailbox")
        col, who = ("user_id", user_id) if user_id is not None else ("group_id", group_id)
        perms = json.dumps(sorted(Permission(p).value for p in permissions))
        recipients = json.dumps(list(allowed_recipients))
        if not self._q("SELECT 1 FROM mailboxes WHERE user_id = ? AND name = ?", (owner_id, name)):
            raise StoreError(f"no mailbox {name!r} for this owner")
        if self._x(f"UPDATE grants SET permissions = ?, allowed_recipients = ? WHERE owner_id = ? AND mailbox_name = ? AND {col} = ?",
                   (perms, recipients, owner_id, name, who)) == 0:  # fmt: skip
            self._x(
                f"INSERT INTO grants(owner_id, mailbox_name, {col}, permissions, allowed_recipients) VALUES(?, ?, ?, ?, ?)",
                (owner_id, name, who, perms, recipients),
            )

    def revoke(self, owner_id: int, name: str, *, user_id: int | None = None, group_id: int | None = None) -> bool:
        col, who = ("user_id", user_id) if user_id is not None else ("group_id", group_id)
        return self._x(f"DELETE FROM grants WHERE owner_id = ? AND mailbox_name = ? AND {col} = ?", (owner_id, name, who)) == 1

    def grants(self, owner_id: int | None = None) -> list[dict]:
        rows = self._q(
            "SELECT g.*, o.email AS owner_email, u.email AS user_email, gr.name AS group_name FROM grants g"
            " JOIN users o ON o.id = g.owner_id LEFT JOIN users u ON u.id = g.user_id LEFT JOIN groups gr ON gr.id = g.group_id"
            " WHERE (? IS NULL OR g.owner_id = ?) ORDER BY o.email, g.mailbox_name, g.id",
            (owner_id, owner_id),
        )
        return [
            {
                "owner": r["owner_email"],
                "mailbox": r["mailbox_name"],
                "grantee": r["user_email"] or f"group:{r['group_name']}",
                "permissions": json.loads(r["permissions"]),
                "allowed_recipients": json.loads(r["allowed_recipients"]),
            }
            for r in rows
        ]

    # --- audit ----------------------------------------------------------------
    def audit(self, user_id: int, event: dict) -> None:
        owner = event.get("owner") or (None, None)
        detail = json.dumps(event["detail"], ensure_ascii=False) if event.get("detail") else None
        self._x(
            "INSERT INTO audit(ts, user_id, mailbox, action, status, reason, owner_id, box, detail) VALUES(?,?,?,?,?,?,?,?,?)",
            (self._now(), user_id, event.get("mailbox"), event["action"], event["status"], event.get("reason", ""), *owner, detail),
        )

    def mailbox_history(
        self,
        owner_id: int,
        box: str,
        limit: int = 50,
        actions: list[str] | None = None,
        include_reads: bool = False,
        before_id: int | None = None,
    ) -> list[dict]:
        """What was done in one mailbox, by everyone who has access to it, newest first. Reads are left out unless asked for."""
        sql = "SELECT a.id, a.ts, u.email AS user, a.action, a.status, a.reason, a.detail FROM audit a JOIN users u ON u.id = a.user_id"
        where, args = ["a.owner_id = ?", "a.box = ?"], [owner_id, box]
        if actions:
            where.append(f"a.action IN ({','.join('?' * len(actions))})")
            args += actions
        elif not include_reads:
            where.append(f"a.action NOT IN ({','.join('?' * len(_READ_ACTIONS))})")
            args += _READ_ACTIONS
        if before_id is not None:
            where.append("a.id < ?")
            args.append(before_id)
        rows = self._q(f"{sql} WHERE {' AND '.join(where)} ORDER BY a.id DESC LIMIT ?", (*args, limit))
        return [{**dict(r), "detail": json.loads(r["detail"]) if r["detail"] else None} for r in rows]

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

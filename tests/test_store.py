import sqlite3

import pytest

from mail_mcp.engine.imap import Endpoint
from mail_mcp.gateway.store import MailboxSpec, Store, StoreError
from mail_mcp.gateway.vault import Vault
from mail_mcp.service import Permission


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return Store(tmp_path / "gw.db", Vault(bytes(range(32))), clock=clock)


def spec(name="info", smtp=True, pw="geheim-ü"):
    return MailboxSpec(
        name=name,
        address=f"{name}@micfil.com",
        from_name="Info",
        imap=Endpoint("imap.example.com", 993, "ssl", f"{name}@micfil.com", pw),
        smtp=Endpoint("smtp.example.com", 465, "ssl", f"{name}@micfil.com", pw) if smtp else None,
    )


def test_invite_is_single_use_and_expires(store, clock):
    uid = store.create_user("a@micfil.com")
    code = store.create_invite(uid)
    assert store.claim_invite(code) == uid
    assert store.claim_invite(code) is None
    code2 = store.create_invite(uid, ttl=60)
    clock.t += 61
    assert store.claim_invite(code2) is None
    assert store.claim_invite("nonsense") is None


def test_disabled_user_cannot_claim_or_authenticate(store):
    uid = store.create_user("a@micfil.com")
    key = store.new_key(uid)
    code = store.create_invite(uid)
    store.set_disabled(uid, True)
    assert store.user_for_key(key) is None
    assert store.claim_invite(code) is None
    store.set_disabled(uid, False)
    assert store.user_for_key(key).email == "a@micfil.com"


def test_key_is_stored_hashed_and_rotation_invalidates_the_old_one(store, tmp_path):
    uid = store.create_user("a@micfil.com")
    k1 = store.new_key(uid)
    k2 = store.new_key(uid)
    assert store.user_for_key(k1) is None and store.user_for_key(k2).id == uid
    assert store.user_for_key("") is None
    dump = "\n".join(sqlite3.connect(tmp_path / "gw.db").iterdump())
    assert k2 not in dump


def test_duplicate_or_bad_email_rejected(store):
    store.create_user("a@micfil.com")
    with pytest.raises(StoreError):
        store.create_user("A@micfil.com")
    with pytest.raises(StoreError):
        store.create_user("no-at-sign")


def test_sessions_expire_and_can_be_deleted(store, clock):
    uid = store.create_user("a@micfil.com")
    token, csrf = store.create_session(uid)
    user, got_csrf = store.session(token)
    assert user.id == uid and got_csrf == csrf
    store.delete_session(token)
    assert store.session(token) is None
    token, _ = store.create_session(uid)
    clock.t += 13 * 3600
    assert store.session(token) is None
    assert store.session("nope") is None


def test_mailbox_roundtrip_defaults_and_password_not_in_database(store, tmp_path):
    uid = store.create_user("a@micfil.com")
    store.add_mailbox(uid, spec())
    cfg = store.mailboxes(uid)["info"]
    assert cfg.imap.password == "geheim-ü" and cfg.smtp.password == "geheim-ü"
    assert cfg.permissions == frozenset({Permission.DRAFT, Permission.ORGANIZE})
    assert cfg.allowed_recipients == ()
    raw = (tmp_path / "gw.db").read_bytes()
    assert b"geheim" not in raw


def test_mailbox_without_smtp_and_duplicate_name(store):
    uid = store.create_user("a@micfil.com")
    store.add_mailbox(uid, spec(smtp=False))
    assert store.mailboxes(uid)["info"].smtp is None
    with pytest.raises(StoreError):
        store.add_mailbox(uid, spec())


@pytest.mark.parametrize("name", ["", "Info", "a b", "../x", "x" * 33, "-x"])
def test_bad_mailbox_names_rejected(store, name):
    uid = store.create_user("a@micfil.com")
    with pytest.raises(StoreError):
        store.add_mailbox(uid, spec(name=name))


def test_users_only_see_their_own_mailboxes(store):
    a, b = store.create_user("a@micfil.com"), store.create_user("b@micfil.com")
    store.add_mailbox(a, spec("info"))
    store.add_mailbox(b, spec("ap"))
    assert set(store.mailboxes(a)) == {"info"} and set(store.mailboxes(b)) == {"ap"}
    assert store.delete_mailbox(a, "ap") is False
    assert set(store.mailboxes(b)) == {"ap"}
    assert store.delete_mailbox(a, "info") is True and store.mailboxes(a) == {}


def test_ciphertext_is_bound_to_owner_and_name(store, tmp_path):
    a, b = store.create_user("a@micfil.com"), store.create_user("b@micfil.com")
    store.add_mailbox(a, spec("info"))
    con = sqlite3.connect(tmp_path / "gw.db")
    con.execute("UPDATE mailboxes SET user_id = ?", (b,))
    con.commit()
    with pytest.raises(Exception, match="decrypt"):
        store.mailboxes(b)


def test_admin_sets_access(store):
    uid = store.create_user("a@micfil.com")
    store.add_mailbox(uid, spec())
    store.set_mailbox_access(uid, "info", {Permission.DRAFT, Permission.SEND}, ["*@kunde.de"])
    cfg = store.mailboxes(uid)["info"]
    assert cfg.permissions == frozenset({Permission.DRAFT, Permission.SEND}) and cfg.allowed_recipients == ("*@kunde.de",)
    with pytest.raises(StoreError):
        store.set_mailbox_access(uid, "missing", set(), [])


def test_listing_for_the_ui_has_no_secrets(store):
    uid = store.create_user("a@micfil.com")
    store.add_mailbox(uid, spec())
    info = store.mailbox_info(uid)
    assert info[0]["name"] == "info" and "geheim" not in str(info) and info[0]["can_send"] is False


def test_audit_is_per_user_newest_first_and_capped(store, clock):
    a, b = store.create_user("a@micfil.com"), store.create_user("b@micfil.com")
    for i in range(5):
        clock.t += 1
        store.audit(a, {"mailbox": "info", "action": f"a{i}", "status": "ok", "reason": ""})
    store.audit(b, {"mailbox": "ap", "action": "other", "status": "ok", "reason": ""})
    rows = store.recent_audit(a, 3)
    assert [r["action"] for r in rows] == ["a4", "a3", "a2"]

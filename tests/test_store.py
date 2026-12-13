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


# --- sharing: grants to users and groups --------------------------------------------
@pytest.fixture
def team(store):
    ids = {n: store.create_user(f"{n}@micfil.com") for n in ("anna", "ben", "cara", "dora")}
    store.add_mailbox(ids["anna"], spec("info"))
    return type("Team", (), {"store": store, "id": ids})


D = {Permission.DRAFT, Permission.ORGANIZE}


def test_nothing_is_shared_by_default(team):
    assert list(team.store.accessible(team.id["ben"])) == [] and team.store.shared_info(team.id["ben"]) == []
    assert list(team.store.accessible(team.id["anna"])) == ["info"]


def test_direct_grant_gives_the_grantee_the_mailbox_with_the_grants_rights_and_the_owners_password(team):
    s, i = team.store, team.id
    s.grant(i["anna"], "info", D, [], user_id=i["ben"])
    cfg = s.accessible(i["ben"])["info"]
    assert cfg.imap.password == "geheim-ü" and cfg.permissions == D and cfg.allowed_recipients == ()
    assert list(s.accessible(i["cara"])) == []  # nobody else gets it
    info = s.shared_info(i["ben"])[0]
    assert info["owner"] == "anna@micfil.com" and info["via"] == "direkt" and not info["can_send"]
    assert s.mailbox_info(i["anna"])[0]["shared_with"] == ["ben@micfil.com"]


def test_grant_rights_are_independent_of_the_owners(team):
    s, i = team.store, team.id
    s.set_mailbox_access(i["anna"], "info", {Permission.DRAFT, Permission.SEND}, ["*@kunde.de"])
    s.grant(i["anna"], "info", D, [], user_id=i["ben"])
    assert Permission.SEND not in s.accessible(i["ben"])["info"].permissions
    s.grant(i["anna"], "info", D | {Permission.SEND}, ["x@kunde.de"], user_id=i["ben"])  # updates in place
    cfg = s.accessible(i["ben"])["info"]
    assert Permission.SEND in cfg.permissions and cfg.allowed_recipients == ("x@kunde.de",)
    assert len(s.grants(i["anna"])) == 1


def test_group_grant_reaches_members_only_and_follows_membership(team):
    s, i = team.store, team.id
    gid = s.create_group("buchhaltung")
    s.add_member(gid, i["ben"])
    s.add_member(gid, i["ben"])  # idempotent
    s.grant(i["anna"], "info", D, [], group_id=gid)
    assert "info" in s.accessible(i["ben"]) and "info" not in s.accessible(i["cara"])
    assert s.shared_info(i["ben"])[0]["via"] == "Gruppe buchhaltung"
    s.add_member(gid, i["cara"])
    assert "info" in s.accessible(i["cara"])
    assert s.remove_member(gid, i["cara"]) and not s.remove_member(gid, i["cara"])
    assert "info" not in s.accessible(i["cara"])
    assert s.groups() == [{"name": "buchhaltung", "members": ["ben@micfil.com"]}]


def test_rights_from_direct_and_group_grants_add_up(team):
    s, i = team.store, team.id
    gid = s.create_group("vertrieb")
    s.add_member(gid, i["ben"])
    s.grant(i["anna"], "info", D, [], user_id=i["ben"])
    s.grant(i["anna"], "info", D | {Permission.SEND}, ["*@kunde.de"], group_id=gid)
    cfg = s.accessible(i["ben"])["info"]
    assert Permission.SEND in cfg.permissions and cfg.allowed_recipients == ("*@kunde.de",)
    assert s.shared_info(i["ben"])[0]["via"] == "Gruppe vertrieb, direkt" and s.shared_info(i["ben"])[0]["can_send"]
    assert len(s.accessible(i["ben"])) == 1  # one mailbox, not two


def test_revoke_withdraws_access_and_reports_unknown_grants(team):
    s, i = team.store, team.id
    s.grant(i["anna"], "info", D, [], user_id=i["ben"])
    assert s.revoke(i["anna"], "info", user_id=i["ben"]) and "info" not in s.accessible(i["ben"])
    assert not s.revoke(i["anna"], "info", user_id=i["ben"])


def test_deleting_the_mailbox_the_group_or_the_user_removes_the_shares(team):
    s, i = team.store, team.id
    gid = s.create_group("g")
    s.add_member(gid, i["ben"])
    s.grant(i["anna"], "info", D, [], group_id=gid)
    s.grant(i["anna"], "info", D, [], user_id=i["cara"])
    assert s.delete_group(gid) and "info" not in s.accessible(i["ben"]) and "info" in s.accessible(i["cara"])
    s.delete_mailbox(i["anna"], "info")
    assert s.grants() == [] and s.accessible(i["cara"]) == {}


def test_disabled_owner_suspends_the_shares(team):
    s, i = team.store, team.id
    s.grant(i["anna"], "info", D, [], user_id=i["ben"])
    s.set_disabled(i["anna"], True)
    assert s.accessible(i["ben"]) == {} and s.shared_info(i["ben"]) == []
    s.set_disabled(i["anna"], False)
    assert "info" in s.accessible(i["ben"])


def test_shared_mailbox_with_a_taken_name_gets_a_distinct_name(team):
    s, i = team.store, team.id
    s.add_mailbox(i["ben"], spec("info", pw="bens-eigenes"))
    s.add_mailbox(i["cara"], spec("info", pw="caras"))
    s.grant(i["anna"], "info", D, [], user_id=i["ben"])
    s.grant(i["cara"], "info", D, [], user_id=i["ben"])
    got = s.accessible(i["ben"])
    assert got["info"].imap.password == "bens-eigenes"  # own mailbox keeps its name
    assert got[f"info-{i['anna']}"].imap.password == "geheim-ü" and got[f"info-{i['cara']}"].imap.password == "caras"
    assert [m["name"] for m in s.shared_info(i["ben"])] == [f"info-{i['anna']}", f"info-{i['cara']}"]


def test_grant_input_is_checked(team):
    s, i = team.store, team.id
    with pytest.raises(StoreError, match="no mailbox"):
        s.grant(i["anna"], "nope", D, [], user_id=i["ben"])
    with pytest.raises(StoreError, match="owner already"):
        s.grant(i["anna"], "info", D, [], user_id=i["anna"])
    with pytest.raises(ValueError):
        s.grant(i["anna"], "info", D, [])
    with pytest.raises(ValueError):
        s.grant(i["anna"], "info", D, [], user_id=i["ben"], group_id=1)
    s.create_group("g")
    with pytest.raises(StoreError, match="exists"):
        s.create_group("g")
    with pytest.raises(StoreError, match="group name"):
        s.create_group("Bad Name")


# --- history of one mailbox ----------------------------------------------------------------
def test_history_is_per_mailbox_across_users_with_actor_and_detail(team, clock):
    store, ids = team.store, team.id
    store.grant(ids["anna"], "info", D, [], user_id=ids["ben"])
    owner = (ids["anna"], "info")
    for who, action in ((ids["anna"], "save_draft"), (ids["ben"], "move"), (ids["ben"], "read")):
        clock.t += 1
        store.audit(who, {"mailbox": "info", "owner": owner, "action": action, "status": "ok", "detail": {"folder": "INBOX", "uids": [1]}})
    store.audit(
        ids["cara"], {"mailbox": "info", "owner": (ids["cara"], "info"), "action": "move", "status": "ok"}
    )  # another owner's "info"
    rows = store.mailbox_history(*owner, limit=10, include_reads=False)
    assert [(r["action"], r["user"]) for r in rows] == [("move", "ben@micfil.com"), ("save_draft", "anna@micfil.com")]
    assert rows[0]["detail"] == {"folder": "INBOX", "uids": [1]} and "owner_id" not in rows[0]
    assert [r["action"] for r in store.mailbox_history(*owner, limit=10, include_reads=True)][0] == "read"
    assert [r["action"] for r in store.mailbox_history(*owner, limit=10, actions=["save_draft"])] == ["save_draft"]
    older = store.mailbox_history(*owner, limit=10, before_id=rows[0]["id"])
    assert [r["action"] for r in older] == ["save_draft"]


def test_audit_table_of_an_older_database_is_upgraded(tmp_path, clock):
    db = sqlite3.connect(tmp_path / "old.db")
    db.executescript(
        "CREATE TABLE audit(id INTEGER PRIMARY KEY, ts REAL NOT NULL, user_id INTEGER NOT NULL, mailbox TEXT, action TEXT NOT NULL,"
        " status TEXT NOT NULL, reason TEXT); INSERT INTO audit(ts, user_id, mailbox, action, status, reason) VALUES(1, 1, 'info', 'move', 'ok', '');"
    )
    db.close()
    store = Store(tmp_path / "old.db", Vault(bytes(range(32))), clock=clock)
    uid = store.create_user("a@micfil.com")
    store.audit(uid, {"mailbox": "info", "owner": (uid, "info"), "action": "move", "status": "ok", "detail": {"x": 1}})
    assert store.recent_audit(uid, 5)[0]["action"] == "move"

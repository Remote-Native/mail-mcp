import base64
import hashlib
import json
import re
import secrets
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from mail_mcp.engine.imap import Endpoint
from mail_mcp.engine.message import MailError
from mail_mcp.gateway.app import build_gateway
from mail_mcp.gateway.store import MailboxSpec, Store
from mail_mcp.gateway.vault import Vault
from mail_mcp.service import Permission
from tests.fakes import FakeImap

H = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
FORM = {
    "name": "info", "address": "info@micfil.com", "from_name": "Info", "imap_host": "imap.example.com", "imap_port": "993",
    "imap_security": "ssl", "username": "info@micfil.com", "password": "app-passwort", "smtp_host": "smtp.example.com",
    "smtp_port": "465", "smtp_security": "ssl", "smtp_username": "", "smtp_password": "",
}  # fmt: skip


class Smtp:
    def __init__(self):
        self.sent = []

    def __call__(self, ep, msg, rcpt, **kw):
        self.sent.append(rcpt)


@pytest.fixture
def env(tmp_path):
    store = Store(tmp_path / "gw.db", Vault(bytes(range(32))))
    checked = []

    def check(spec):
        checked.append(spec)
        if spec.imap.password == "falsch":
            raise MailError("IMAP login failed")

    smtp = Smtp()
    FakeImap.log.clear()
    app = build_gateway(store, host="micfil.remote-native.com", check_mailbox=check, imap_factory=FakeImap, smtp_send=smtp)
    return type("Env", (), {"store": store, "app": app, "checked": checked, "smtp": smtp})


def new_user(env, email="a@micfil.com"):
    uid = env.store.create_user(email)
    return uid, env.store.new_key(uid)


def client(env, **kw):
    return TestClient(env.app, base_url="https://micfil.remote-native.com", follow_redirects=False, **kw)


def login(c, key):
    r = c.post("/login", data={"key": key})
    assert r.status_code == 303, r.text
    return csrf(c)


def csrf(c):
    m = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text)
    assert m
    return m.group(1)


# --- OAuth helpers: what Claude and the user's browser do -------------------------------
def rpc(c, token, method, params=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return c.post("/mcp", json=body, headers={**H, "authorization": f"Bearer {token}"})


def call(c, token, tool, args=None):
    result = rpc(c, token, "tools/call", {"name": tool, "arguments": args or {}}).json()["result"]
    return result["isError"], result["content"][0]["text"] if result["isError"] else json.loads(result["content"][0]["text"])


def register(c, redirect=CALLBACK):
    return c.post(
        "/register",
        json={"redirect_uris": [redirect], "client_name": "Claude", "token_endpoint_auth_method": "none",
              "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": "mail"},
    )  # fmt: skip


def pkce():
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def start(c, client_id, challenge, state="st1"):
    r = c.get(
        "/authorize",
        params={"response_type": "code", "client_id": client_id, "redirect_uri": CALLBACK, "code_challenge": challenge,
                "code_challenge_method": "S256", "state": state, "scope": "mail"},
    )  # fmt: skip
    assert r.status_code == 302, r.text
    return urlparse(r.headers["location"])


def exchange(c, client_id, code, verifier, redirect=CALLBACK):
    return c.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )


def approve(c, client_id, challenge, decision="allow"):
    """Open the consent page the way the browser would and press a button. Returns the redirect back to Claude."""
    consent = start(c, client_id, challenge)
    page = c.get(f"{consent.path}?{consent.query}").text
    r = c.post(
        "/consent",
        data={
            "csrf": re.search(r'name="csrf" value="([^"]+)"', page).group(1),
            "request": re.search(r'name="request" value="([^"]+)"', page).group(1),
            "decision": decision,
        },
    )
    assert r.status_code == 303 and r.headers["location"].startswith(CALLBACK)
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["state"] == ["st1"]
    return q


def connect(c, key):
    """The whole dance. Returns the token response plus what is needed to replay parts of it."""
    login(c, key)
    client_id = register(c).json()["client_id"]
    verifier, challenge = pkce()
    code = approve(c, client_id, challenge)["code"][0]
    resp = exchange(c, client_id, code, verifier)
    assert resp.status_code == 200, resp.text
    return {**resp.json(), "client_id": client_id, "code": code, "verifier": verifier}


# --- web: sign-in ---------------------------------------------------------------
def test_health_is_open_and_pages_carry_security_headers(env):
    with client(env) as c:
        assert c.get("/healthz").text == "ok"
        r = c.get("/")
        assert r.status_code == 200 and "Zugangsschlüssel" in r.text
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"


def test_login_with_key_sets_a_locked_down_cookie(env):
    _, key = new_user(env)
    with client(env) as c:
        assert c.post("/login", data={"key": "mm_wrong"}).status_code == 401
        r = c.post("/login", data={"key": key})
        cookie = r.headers["set-cookie"].lower()
        assert r.status_code == 303 and "httponly" in cookie and "samesite=strict" in cookie and "secure" in cookie


def test_login_failures_are_rate_limited(env):
    with client(env) as c:
        codes = [c.post("/login", data={"key": f"mm_wrong{i}"}).status_code for i in range(12)]
    assert 429 in codes and codes[0] == 401


def test_invite_is_claimed_by_post_only_and_gives_a_working_key_once(env):
    uid = env.store.create_user("neu@micfil.com")
    code = env.store.create_invite(uid)
    with client(env) as c:
        assert c.get(f"/invite/{code}").status_code == 200
        assert c.get(f"/invite/{code}").status_code == 200  # a link preview must not use it up
        r = c.post(f"/invite/{code}")
        key = re.search(r"mm_[A-Za-z0-9_-]+", r.text).group(0)
        assert r.status_code == 200 and env.store.user_for_key(key).id == uid
        assert c.post(f"/invite/{code}").status_code == 404
        assert c.get(f"/invite/{code}").status_code == 404
        assert "Ihre Postfächer" in c.get("/").text  # claiming also signs the user in


def test_logout_ends_the_session(env):
    _, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        assert c.post("/logout", data={"csrf": token}).status_code == 303
        assert "Zugangsschlüssel" in c.get("/").text


# --- web: mailboxes -------------------------------------------------------------
def test_state_changing_posts_need_the_csrf_token(env):
    uid, key = new_user(env)
    with client(env) as c:
        login(c, key)
        assert c.post("/mailboxes", data=FORM).status_code == 403
        assert c.post("/mailboxes", data={**FORM, "csrf": "wrong"}).status_code == 403
        assert c.post("/key", data={}).status_code == 403
        assert c.post("/disconnect", data={}).status_code == 403
        assert c.post("/logout", data={}).status_code == 403
        assert env.store.mailbox_info(uid) == []


def test_add_mailbox_tests_the_login_then_stores_it(env):
    uid, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        r = c.post("/mailboxes", data={**FORM, "csrf": token})
        assert r.status_code == 303
        page = c.get("/").text
    assert "info@micfil.com" in page and "nicht freigeschaltet" in page
    cfg = env.store.mailboxes(uid)["info"]
    assert cfg.imap.username == "info@micfil.com" and cfg.smtp.password == "app-passwort"
    assert [s.imap.host for s in env.checked] == ["imap.example.com"] and env.checked[0].smtp.host == "smtp.example.com"


def test_a_user_can_connect_several_mailboxes_but_not_the_same_name_twice(env):
    uid, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        assert c.post("/mailboxes", data={**FORM, "csrf": token}).status_code == 303
        assert c.post("/mailboxes", data={**FORM, "csrf": token, "name": "ap", "address": "ap@micfil.com"}).status_code == 303
        assert c.post("/mailboxes", data={**FORM, "csrf": token}).status_code == 400
    assert set(env.store.mailboxes(uid)) == {"info", "ap"}


def test_failed_login_test_saves_nothing_and_shows_the_reason(env):
    uid, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        r = c.post("/mailboxes", data={**FORM, "csrf": token, "password": "falsch"})
    assert r.status_code == 400 and "IMAP login failed" in r.text and "falsch" not in r.text
    assert env.store.mailbox_info(uid) == []


def test_unreachable_server_is_reported_without_a_traceback(tmp_path):
    store = Store(tmp_path / "x.db", Vault(bytes(range(32))))
    uid = store.create_user("a@micfil.com")
    key = store.new_key(uid)

    def refuse(spec):
        raise ConnectionRefusedError("boom")

    app = build_gateway(store, host="h.example.com", check_mailbox=refuse)
    with TestClient(app, base_url="https://h.example.com", follow_redirects=False) as c:
        token = login_with(c, key)
        r = c.post("/mailboxes", data={**FORM, "csrf": token})
    assert r.status_code == 400 and "Verbindung" in r.text and "boom" not in r.text and store.mailbox_info(uid) == []


def login_with(c, key):
    c.post("/login", data={"key": key})
    return csrf(c)


@pytest.mark.parametrize(
    "patch",
    [
        {"imap_security": "none"},
        {"imap_port": "abc"},
        {"imap_port": "70000"},
        {"name": "Hat Leerzeichen"},
        {"address": "kein-at"},
        {"password": "pässwort"},
        {"password": ""},
        {"imap_host": ""},
        {"smtp_port": "0"},
        {"smtp_security": "plain"},
        {"from_name": "x" * 101},
    ],
)
def test_invalid_mailbox_input_is_refused_before_connecting(env, patch):
    uid, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        r = c.post("/mailboxes", data={**FORM, "csrf": token, **patch})
    assert r.status_code == 400 and env.checked == [] and env.store.mailbox_info(uid) == []


def test_mailbox_without_smtp_is_allowed(env):
    uid, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        assert c.post("/mailboxes", data={**FORM, "csrf": token, "smtp_host": ""}).status_code == 303
    assert env.store.mailboxes(uid)["info"].smtp is None


def test_user_supplied_text_is_escaped(env):
    uid, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        c.post("/mailboxes", data={**FORM, "csrf": token, "from_name": "<script>alert(1)</script>"})
        r = c.post("/mailboxes", data={**FORM, "csrf": token, "name": "zwei", "address": "<img src=x onerror=1>@a.de"})
        page = c.get("/").text
    assert "<script>alert" not in page and "<img src=x" not in page and "<img src=x" not in r.text and r.status_code == 400
    assert "&lt;script&gt;" in page or "&lt;img" in r.text


def test_delete_own_mailbox_only(env):
    a, key_a = new_user(env, "a@micfil.com")
    b, _ = new_user(env, "b@micfil.com")
    env.store.add_mailbox(b, MailboxSpec("ap", "ap@micfil.com", Endpoint("h", 993, "ssl", "u", "p")))
    env.store.add_mailbox(a, MailboxSpec("info", "info@micfil.com", Endpoint("h", 993, "ssl", "u", "p")))
    with client(env) as c:
        token = login(c, key_a)
        c.post("/mailboxes/ap/delete", data={"csrf": token})
        assert set(env.store.mailboxes(b)) == {"ap"}
        assert c.post("/mailboxes/info/delete", data={}).status_code == 403
        c.post("/mailboxes/info/delete", data={"csrf": token})
    assert env.store.mailboxes(a) == {}


def test_key_rotation_shows_the_new_key_and_kills_the_old_one(env):
    _, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        r = c.post("/key", data={"csrf": token})
        new = re.search(r"mm_[A-Za-z0-9_-]+", r.text).group(0)
        assert new != key and r.headers["cache-control"] == "no-store"
        c.cookies.clear()
        assert c.post("/login", data={"key": key}).status_code == 401
        assert c.post("/login", data={"key": new}).status_code == 303


def test_disabled_user_is_locked_out_of_the_web(env):
    uid, key = new_user(env)
    with client(env) as c:
        login(c, key)
        env.store.set_disabled(uid, True)
        assert "Zugangsschlüssel" in c.get("/").text
        assert c.post("/login", data={"key": key}).status_code == 401


def test_base_path_is_used_for_links_forms_and_cookie(tmp_path):
    store = Store(tmp_path / "x.db", Vault(bytes(range(32))))
    key = store.new_key(store.create_user("a@micfil.com"))
    app = build_gateway(store, host="h.example.com", base_path="/mail", check_mailbox=lambda s: None)
    with TestClient(app, base_url="https://h.example.com", follow_redirects=False) as c:
        r = c.post("/login", data={"key": key})
        cookie = r.headers["set-cookie"]
        assert r.headers["location"] == "/mail/" and "path=/mail" in cookie.lower()
        page = c.get("/", headers={"cookie": cookie.split(";")[0]}).text
    assert 'action="/mail/mailboxes"' in page and "https://h.example.com/mail/mcp" in page


# --- OAuth and MCP ---------------------------------------------------------------
def test_mcp_without_a_token_points_to_the_resource_metadata(env):
    with client(env) as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=H)
        assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"]
        assert rpc(c, "mat_unknown", "tools/list").status_code == 401


def test_discovery_documents(env):
    with client(env) as c:
        res = c.get("/.well-known/oauth-protected-resource/mcp").json()
        meta = c.get("/.well-known/oauth-authorization-server").json()
    assert res["resource"] == "https://micfil.remote-native.com/mcp"
    assert meta["registration_endpoint"].endswith("/register") and meta["code_challenge_methods_supported"] == ["S256"]


def test_discovery_under_a_path_prefix(tmp_path):
    store = Store(tmp_path / "x.db", Vault(bytes(range(32))))
    app = build_gateway(store, host="h.example.com", base_path="/mail", check_mailbox=lambda s: None)
    with TestClient(app, base_url="https://h.example.com") as c:
        res = c.get("/.well-known/oauth-protected-resource/mail/mcp").json()
        meta = c.get("/.well-known/oauth-authorization-server/mail").json()
    assert res["resource"] == "https://h.example.com/mail/mcp"
    assert meta["issuer"].rstrip("/") == "https://h.example.com/mail"
    assert meta["authorization_endpoint"] == "https://h.example.com/mail/authorize"


def test_only_claude_and_loopback_redirects_may_register(env):
    with client(env) as c:
        assert register(c).status_code == 201
        assert register(c, "http://localhost:53682/callback").status_code == 201
        assert register(c, "https://evil.example/cb").status_code == 400
        assert register(c, "http://evil.example/cb").status_code == 400
        assert register(c, "https://claude.ai.evil.example/api/mcp/auth_callback").status_code == 400


def test_consent_needs_a_signed_in_user_and_goes_back_to_the_request_after_login(env):
    _, key = new_user(env)
    with client(env) as c:
        cid = register(c).json()["client_id"]
        consent = start(c, cid, pkce()[1])
        r = c.get(f"{consent.path}?{consent.query}")
        assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")
        nxt = parse_qs(urlparse(r.headers["location"]).query)["next"][0]
        assert nxt.startswith("/consent?request=")
        assert c.post("/login", data={"key": key, "next": nxt}).headers["location"] == nxt
        assert c.post("/login", data={"key": key, "next": "https://evil.example/"}).headers["location"] == "/"


def test_consent_with_an_unknown_request_is_not_found(env):
    _, key = new_user(env)
    with client(env) as c:
        token = login(c, key)
        assert c.get("/consent?request=" + "x" * 30).status_code == 404
        r = c.post("/consent", data={"csrf": token, "request": "x" * 30, "decision": "allow"})
        assert r.status_code == 404


def test_full_flow_gives_a_working_token_and_denial_gives_an_error(env):
    _, key = new_user(env)
    with client(env) as c:
        tokens = connect(c, key)
        assert tokens["token_type"].lower() == "bearer" and tokens["expires_in"] == 3600 and tokens["refresh_token"]
        assert rpc(c, tokens["access_token"], "tools/list").status_code == 200
        client_id = register(c).json()["client_id"]
        assert approve(c, client_id, pkce()[1], decision="deny")["error"] == ["access_denied"]


def test_code_is_single_use_and_pkce_and_redirect_are_enforced(env):
    _, key = new_user(env)
    with client(env) as c:
        t = connect(c, key)
        assert exchange(c, t["client_id"], t["code"], t["verifier"]).status_code == 400  # replay
        verifier, challenge = pkce()
        code = approve(c, t["client_id"], challenge)["code"][0]
        assert exchange(c, t["client_id"], code, "x" * 50).status_code == 400  # wrong verifier
        assert exchange(c, t["client_id"], code, verifier, redirect="http://localhost:1/x").status_code == 400  # wrong redirect
        assert exchange(c, t["client_id"], code, verifier).status_code == 200  # and the right one still works


def test_a_code_cannot_be_redeemed_by_another_client(env):
    _, key = new_user(env)
    with client(env) as c:
        t = connect(c, key)
        other = register(c).json()["client_id"]
        verifier, challenge = pkce()
        code = approve(c, t["client_id"], challenge)["code"][0]
        assert exchange(c, other, code, verifier).status_code == 400


def test_refresh_rotates_and_the_old_tokens_die(env):
    _, key = new_user(env)
    with client(env) as c:
        t = connect(c, key)
        form = {"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": t["client_id"]}
        r = c.post("/token", data=form)
        new = r.json()
        assert r.status_code == 200 and new["access_token"] != t["access_token"] and new["refresh_token"] != t["refresh_token"]
        assert rpc(c, t["access_token"], "tools/list").status_code == 401
        assert rpc(c, new["access_token"], "tools/list").status_code == 200
        assert c.post("/token", data=form).status_code == 400  # the used refresh token is gone
        assert c.post("/token", data={**form, "refresh_token": new["refresh_token"], "scope": "mail admin"}).status_code == 400


def test_tokens_expire(tmp_path):
    now = [1_000_000.0]
    store = Store(tmp_path / "x.db", Vault(bytes(range(32))), clock=lambda: now[0])
    key = store.new_key(store.create_user("a@micfil.com"))
    app = build_gateway(store, host="h.example.com", check_mailbox=lambda s: None)
    import mail_mcp.gateway.oauth as oauth

    with TestClient(app, base_url="https://h.example.com", follow_redirects=False) as c:
        tokens = connect_to(c, key, now)
        assert rpc(c, tokens["access_token"], "tools/list").status_code == 200
        now[0] += oauth.ACCESS_TTL + 5
        assert rpc(c, tokens["access_token"], "tools/list").status_code == 401
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": tokens["client_id"]}
        assert c.post("/token", data=form).status_code == 200  # the refresh token outlives the access token
        now[0] += oauth.REFRESH_TTL + 5
        assert c.post("/token", data={**form, "refresh_token": tokens["refresh_token"]}).status_code == 400


def connect_to(c, key, now):
    login_with(c, key)
    client_id = register(c).json()["client_id"]
    verifier, challenge = pkce()
    code = approve(c, client_id, challenge)["code"][0]
    resp = exchange(c, client_id, code, verifier)
    assert resp.status_code == 200, resp.text
    return {**resp.json(), "client_id": client_id}


def test_an_old_unused_code_expires(tmp_path):
    now = [1_000_000.0]
    store = Store(tmp_path / "x.db", Vault(bytes(range(32))), clock=lambda: now[0])
    key = store.new_key(store.create_user("a@micfil.com"))
    app = build_gateway(store, host="h.example.com", check_mailbox=lambda s: None)
    with TestClient(app, base_url="https://h.example.com", follow_redirects=False) as c:
        login_with(c, key)
        client_id = register(c).json()["client_id"]
        verifier, challenge = pkce()
        code = approve(c, client_id, challenge)["code"][0]
        now[0] += 400
        assert exchange(c, client_id, code, verifier).status_code == 400


def test_tokens_die_when_the_user_is_disabled_disconnects_or_revokes(env):
    uid, key = new_user(env)
    with client(env) as c:
        t = connect(c, key)
        env.store.set_disabled(uid, True)
        assert rpc(c, t["access_token"], "tools/list").status_code == 401
        env.store.set_disabled(uid, False)
        assert rpc(c, t["access_token"], "tools/list").status_code == 200
        token = login(c, key)
        assert c.post("/disconnect", data={"csrf": token}).status_code == 303
        assert rpc(c, t["access_token"], "tools/list").status_code == 401
        t2 = connect(c, key)
        r = c.post(
            "/revoke", data={"token": t2["access_token"], "client_id": t2["client_id"], "client_secret": ""}
        )  # the SDK requires the field
        assert r.status_code == 200 and rpc(c, t2["access_token"], "tools/list").status_code == 401


def test_each_user_sees_only_their_own_mailboxes_through_mcp(env):
    a, key_a = new_user(env, "a@micfil.com")
    b, key_b = new_user(env, "b@micfil.com")
    env.store.add_mailbox(a, MailboxSpec("info", "info@micfil.com", Endpoint("h", 993, "ssl", "u", "p")))
    env.store.add_mailbox(b, MailboxSpec("ap", "ap@micfil.com", Endpoint("h", 993, "ssl", "u", "p")))
    with client(env) as c:
        ta = connect(c, key_a)["access_token"]
        c.cookies.clear()
        tb = connect(c, key_b)["access_token"]
        assert [m["name"] for m in call(c, ta, "mail_accounts")[1]["mailboxes"]] == ["info"]
        assert [m["name"] for m in call(c, tb, "mail_accounts")[1]["mailboxes"]] == ["ap"]
        is_err, text = call(c, ta, "mail_folders", {"mailbox": "ap"})
        assert is_err and "unknown mailbox" in text
        assert not call(c, tb, "mail_folders", {"mailbox": "ap"})[0]


def test_a_mailbox_added_later_shows_up_without_reconnecting(env):
    uid, key = new_user(env)
    with client(env) as c:
        token = connect(c, key)["access_token"]
        assert call(c, token, "mail_accounts")[1]["mailboxes"] == []
        csrf_token = csrf(c)
        assert c.post("/mailboxes", data={**FORM, "csrf": csrf_token}).status_code == 303
        assert [m["name"] for m in call(c, token, "mail_accounts")[1]["mailboxes"]] == ["info"]


def test_send_stays_off_until_an_admin_enables_it_and_everything_is_audited(env):
    uid, key = new_user(env)
    smtp = Endpoint("s", 465, "ssl", "u", "p")
    env.store.add_mailbox(uid, MailboxSpec("info", "info@micfil.com", Endpoint("h", 993, "ssl", "u", "p"), smtp))
    args = {"mailbox": "info", "to": ["kunde@kunde.de"], "subject": "s", "body": "b"}
    with client(env) as c:
        token = connect(c, key)["access_token"]
        names = {t["name"] for t in rpc(c, token, "tools/list").json()["result"]["tools"]}
        assert {"mail_search", "mail_save_draft", "mail_send"} <= names
        assert "mail_delete" in names and "mail_expunge" not in names  # deleting only through the confirmed two-step tool
        is_err, text = call(c, token, "mail_send", args)
        assert is_err and "not allowed" in text and env.smtp.sent == []
        assert not call(c, token, "mail_save_draft", {**args, "to": ["irgendwer@egal.test"]})[0]
        env.store.set_mailbox_access(uid, "info", {Permission.DRAFT, Permission.SEND}, ["*@kunde.de"])
        is_err, out = call(c, token, "mail_send", args)
        assert not is_err and out["sent"] is True and len(env.smtp.sent) == 1
        is_err, text = call(c, token, "mail_send", {**args, "to": ["fremd@evil.test"]})
        assert is_err and "allowlist" in text
    events = [(r["action"], r["status"]) for r in env.store.recent_audit(uid, 20)]
    assert ("send", "ok") in events and ("send", "denied") in events and ("claude_connected", "ok") in events
    assert "kunde@kunde.de" not in str(env.store.recent_audit(uid, 20))


# --- shared mailboxes through the whole stack -------------------------------------------
@pytest.fixture
def shared(env):
    ids, keys = {}, {}
    for n in ("anna", "ben", "cara", "dora"):
        ids[n], keys[n] = new_user(env, f"{n}@micfil.com")
    smtp = Endpoint("s", 465, "ssl", "u", "p")
    env.store.add_mailbox(ids["anna"], MailboxSpec("info", "info@micfil.com", Endpoint("h", 993, "ssl", "u", "p"), smtp))
    gid = env.store.create_group("buchhaltung")
    env.store.add_member(gid, ids["cara"])
    env.store.grant(ids["anna"], "info", {Permission.DRAFT, Permission.ORGANIZE}, [], user_id=ids["ben"])
    env.store.grant(ids["anna"], "info", {Permission.DRAFT, Permission.ORGANIZE}, [], group_id=gid)
    env.ids, env.keys, env.gid = ids, keys, gid
    return env


def tokens_for(env, c, names):
    out = {}
    for n in names:
        c.cookies.clear()
        out[n] = connect(c, env.keys[n])["access_token"]
    return out


def names_of(c, token):
    return [m["name"] for m in call(c, token, "mail_accounts")[1]["mailboxes"]]


def test_only_owner_grantees_and_group_members_reach_a_shared_mailbox(shared):
    with client(shared) as c:
        t = tokens_for(shared, c, ["anna", "ben", "cara", "dora"])
        assert [names_of(c, t[n]) for n in ("anna", "ben", "cara", "dora")] == [["info"], ["info"], ["info"], []]
        assert not call(c, t["ben"], "mail_folders", {"mailbox": "info"})[0]
        assert not call(c, t["cara"], "mail_folders", {"mailbox": "info"})[0]
        is_err, text = call(c, t["dora"], "mail_folders", {"mailbox": "info"})
        assert is_err and "unknown mailbox" in text
    assert any(r["mailbox"] == "info" for r in shared.store.recent_audit(shared.ids["ben"], 20))  # the grantee's own audit trail
    assert not any(r["mailbox"] == "info" for r in shared.store.recent_audit(shared.ids["dora"], 20))


def test_revoking_or_leaving_the_group_cuts_access_on_the_next_call_with_the_same_token(shared):
    with client(shared) as c:
        t = tokens_for(shared, c, ["ben", "cara"])
        shared.store.revoke(shared.ids["anna"], "info", user_id=shared.ids["ben"])
        shared.store.remove_member(shared.gid, shared.ids["cara"])
        assert names_of(c, t["ben"]) == [] and names_of(c, t["cara"]) == []
        assert call(c, t["ben"], "mail_folders", {"mailbox": "info"})[0]


def test_a_grantee_can_send_only_with_a_send_grant_and_only_to_its_allowlist(shared):
    args = {"mailbox": "info", "to": ["kunde@kunde.de"], "subject": "s", "body": "b"}
    with client(shared) as c:
        t = tokens_for(shared, c, ["ben", "cara"])
        # the owner enabling send on her own mailbox changes nothing for the grantees
        shared.store.set_mailbox_access(shared.ids["anna"], "info", {Permission.DRAFT, Permission.SEND}, ["*@kunde.de"])
        is_err, text = call(c, t["ben"], "mail_send", args)
        assert is_err and "not allowed" in text and shared.smtp.sent == []
        shared.store.grant(shared.ids["anna"], "info", {Permission.DRAFT, Permission.SEND}, ["*@kunde.de"], user_id=shared.ids["ben"])
        assert not call(c, t["ben"], "mail_send", args)[0] and len(shared.smtp.sent) == 1
        assert call(c, t["ben"], "mail_send", {**args, "to": ["x@evil.test"]})[0]
        assert call(c, t["cara"], "mail_send", args)[0] and len(shared.smtp.sent) == 1  # cara's group grant has no send
    ben = [(r["action"], r["status"]) for r in shared.store.recent_audit(shared.ids["ben"], 30)]
    assert ("send", "ok") in ben and ("send", "denied") in ben


def test_history_of_a_shared_mailbox_shows_what_everyone_with_access_did(shared):
    draft = {"mailbox": "info", "to": ["x@y.test"], "subject": "Angebot", "body": "geheim"}
    with client(shared) as c:
        t = tokens_for(shared, c, ["anna", "ben", "dora"])
        assert not call(c, t["ben"], "mail_save_draft", draft)[0]
        assert not call(c, t["anna"], "mail_move", {"mailbox": "info", "folder": "INBOX", "uids": [3], "dest": "Archiv"})[0]
        events = call(c, t["anna"], "mail_history", {"mailbox": "info"})[1]["events"]
        assert [(e["user"], e["action"]) for e in events] == [("anna@micfil.com", "move"), ("ben@micfil.com", "save_draft")]
        assert events[1]["detail"]["subject"] == "Angebot" and "geheim" not in str(events) and "x@y.test" not in str(events)
        assert call(c, t["ben"], "mail_history", {"mailbox": "info"})[1]["events"] == events  # same history for every grantee
        assert "unknown mailbox" in call(c, t["dora"], "mail_history", {"mailbox": "info"})[1]


def test_dashboard_shows_what_is_shared_with_whom(shared):
    with client(shared) as c:
        login(c, shared.keys["anna"])
        owner_page = c.get("/").text
        c.cookies.clear()
        login(c, shared.keys["ben"])
        ben_page = c.get("/").text
        c.cookies.clear()
        login(c, shared.keys["dora"])
        dora_page = c.get("/").text
    assert "Freigegeben für" in owner_page and "ben@micfil.com" in owner_page and "group:buchhaltung" in owner_page
    assert (
        "Mit Ihnen geteilt" in ben_page
        and "anna@micfil.com" in ben_page
        and "Entfernen" not in ben_page.split("Mit Ihnen geteilt")[1].split("Postfach hinzufügen")[0]
    )
    assert "Mit Ihnen geteilt" not in dora_page and "info@micfil.com" not in dora_page


# --- review fixes: consent is bound to the browser that started it; rotating the key ends every other access ---
def test_a_consent_link_forwarded_to_another_browser_is_refused(env):
    _, key = new_user(env)
    attacker, victim = client(env), client(env)  # two browsers; no lifespan needed for plain pages
    if True:
        cid = register(attacker).json()["client_id"]
        consent = start(attacker, cid, pkce()[1])  # the attacker starts the flow in their own browser
        link = f"{consent.path}?{consent.query}"
        token = login(victim, key)  # the victim signs in and opens the forwarded link
        r = victim.get(link)
        assert r.status_code == 400 and "anderen Browser" in r.text and 'value="allow"' not in r.text
        req = parse_qs(consent.query)["request"][0]
        r = victim.post("/consent", data={"csrf": token, "request": req, "decision": "allow"})
        assert r.status_code == 400 and "location" not in r.headers
        assert env.store.oauth_pending(req) is not None  # nothing was approved or dropped


def test_the_consent_cookie_is_locked_down_and_removed_once_decided(env):
    _, key = new_user(env)
    with client(env) as c:
        login(c, key)
        cid = register(c).json()["client_id"]
        r = c.get(
            "/authorize",
            params={"response_type": "code", "client_id": cid, "redirect_uri": CALLBACK, "code_challenge": pkce()[1],
                    "code_challenge_method": "S256", "state": "st1", "scope": "mail"},
        )  # fmt: skip
        cookie = r.headers["set-cookie"]
        assert all(flag in cookie for flag in ("HttpOnly", "SameSite=lax", "Secure", "Max-Age=600"))
        consent = urlparse(r.headers["location"])
        page = c.get(f"{consent.path}?{consent.query}").text
        done = c.post(
            "/consent",
            data={"csrf": re.search(r'name="csrf" value="([^"]+)"', page).group(1),
                  "request": parse_qs(consent.query)["request"][0], "decision": "allow"},
        )  # fmt: skip
        assert done.status_code == 303 and "Max-Age=0" in done.headers["set-cookie"]


def test_rotating_the_key_ends_other_sessions_and_claude_connections_but_not_this_one(env):
    _, key = new_user(env)
    here = client(env)  # a second browser without lifespan
    with client(env) as elsewhere:
        tokens = connect(elsewhere, key)  # a leaked key was used to sign in and connect a Claude
        token = login(here, key)
        assert rpc(elsewhere, tokens["access_token"], "tools/list").status_code == 200
        assert here.post("/key", data={"csrf": token}).status_code == 200
        assert "Angemeldet als" not in elsewhere.get("/").text  # signed out
        assert rpc(elsewhere, tokens["access_token"], "tools/list").status_code == 401
        refresh = elsewhere.post(
            "/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": tokens["client_id"]}
        )
        assert refresh.status_code == 400
        assert "Ihre Postfächer" in here.get("/").text  # the browser that rotated stays signed in


def test_the_server_introduces_itself_as_mail_mcp(env):
    _, key = new_user(env)
    with client(env) as c:
        t = connect(c, key)
        init = {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
        info = rpc(c, t["access_token"], "initialize", init).json()["result"]["serverInfo"]
        assert info["name"] == "Mail MCP"


def test_consent_page_lets_the_browser_follow_the_redirect_back_to_claude(env):
    """Chrome applies form-action to the redirect that follows a form post. With 'self' only, the click on Erlauben is
    blocked after the server has already used up the request, and the next click finds it gone."""
    _, key = new_user(env)
    with client(env) as c:
        login(c, key)
        cid = register(c).json()["client_id"]
        consent = start(c, cid, pkce()[1])
        csp = c.get(f"{consent.path}?{consent.query}").headers["content-security-policy"]
        assert "form-action 'self' https://claude.ai;" in csp
        assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
        assert "claude.ai" not in c.get("/").headers["content-security-policy"]  # every other page stays 'self' only


def test_consent_csp_allows_exactly_the_redirect_origin_of_this_request(env):
    _, key = new_user(env)
    with client(env) as c:
        login(c, key)
        cid = register(c, redirect="http://localhost:6274/callback").json()["client_id"]
        r = c.get("/authorize", params={"response_type": "code", "client_id": cid, "redirect_uri": "http://localhost:6274/callback",
                                        "code_challenge": pkce()[1], "code_challenge_method": "S256", "state": "s", "scope": "mail"})  # fmt: skip
        consent = urlparse(r.headers["location"])
        csp = c.get(f"{consent.path}?{consent.query}").headers["content-security-policy"]
        assert "form-action 'self' http://localhost:6274;" in csp and "claude.ai" not in csp

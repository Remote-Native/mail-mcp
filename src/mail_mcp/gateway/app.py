"""The gateway: OAuth for Claude, an onboarding site for users, and the MCP endpoint, served as one ASGI app.

Each user connects once from Claude (OAuth) and manages their own mailboxes on the site. The MCP tools only ever see
the mailboxes of the user whose access token made the request.
"""

import asyncio
import hmac
import re
import time
from collections import defaultdict, deque
from collections.abc import Iterator, Mapping
from urllib.parse import parse_qs, quote, urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.routes import build_metadata
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response

from mail_mcp.engine.imap import Endpoint, ImapSession
from mail_mcp.engine.message import MailError
from mail_mcp.engine.netguard import BlockedHost
from mail_mcp.engine.smtp import check_login
from mail_mcp.service import MailboxService
from mail_mcp.tools import build_server

from . import pages
from .oauth import DEFAULT_REDIRECTS, SCOPE, GatewayProvider
from .store import NAME_RE, SESSION_TTL, MailboxSpec, Store, StoreError

_COOKIE = "mm_session"
_NEXT = re.compile(r"^/consent\?request=[A-Za-z0-9_-]{16,64}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


_CONSENT_TTL = 600


def _consent_cookie(request_id: str) -> str:
    return f"mm_c_{request_id[:10]}"


class _ConsentBinding:
    """Ties a consent request to the browser that started it: the redirect from /authorize to the consent page also
    sets a cookie holding the request id. A link forwarded to someone else's browser then has no matching cookie."""

    def __init__(self, app, public: str, base: str, secure: bool):
        self.app, self._prefix, self._path, self._secure = app, f"{public}/consent?request=", base or "/", secure

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].endswith("/authorize"):
            await self.app(scope, receive, send)
            return

        async def bind(message):
            if message["type"] == "http.response.start":
                location = dict(message["headers"]).get(b"location", b"").decode()
                if location.startswith(self._prefix):
                    rid = location[len(self._prefix) :]
                    cookie = f"{_consent_cookie(rid)}={rid}; Max-Age={_CONSENT_TTL}; Path={self._path}; HttpOnly; SameSite=lax"
                    message = {
                        **message,
                        "headers": [*message["headers"], (b"set-cookie", (cookie + ("; Secure" if self._secure else "")).encode())],
                    }
            await send(message)

        await self.app(scope, receive, bind)


class Limiter:
    """Counts failures per key inside a sliding window."""

    def __init__(self, max_failures: int, window: float = 300):
        self._max, self._window = max_failures, window
        self._fails: defaultdict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str) -> deque:
        q = self._fails[key]
        while q and q[0] < time.monotonic() - self._window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        return len(self._prune(key)) >= self._max

    def fail(self, key: str) -> None:
        self._prune(key).append(time.monotonic())


def default_check(spec: MailboxSpec) -> None:
    """Log in to IMAP (and SMTP if configured) without doing anything else."""
    with ImapSession(spec.imap) as s:
        s.list_folders()
    if spec.smtp:
        check_login(spec.smtp)


class _UserMailboxes(Mapping):
    """The calling user's mailboxes, resolved from the access token of the current request."""

    def __init__(self, store: Store, service_kwargs: dict):
        self._store, self._kw = store, service_kwargs

    def _all(self) -> dict[str, MailboxService]:
        token = get_access_token()
        if token is None or token.subject is None:
            return {}
        uid = int(token.subject)
        return {
            name: MailboxService(
                cfg,
                audit=lambda ev, uid=uid: self._store.audit(uid, ev),
                history=lambda cfg=cfg, **q: self._store.mailbox_history(*cfg.owner, **q) if cfg.owner else [],
                **self._kw,
            )
            for name, cfg in self._store.accessible(uid).items()
        }

    def __getitem__(self, name: str) -> MailboxService:
        return self._all()[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._all())

    def __len__(self) -> int:
        return len(self._all())


def _form_to_spec(f: dict) -> MailboxSpec:
    """Validate the add-mailbox form. Raises ValueError with a message meant for the user."""

    def text(key: str, label: str, required: bool = True, limit: int = 200) -> str:
        v = f.get(key, "").strip()
        if required and not v:
            raise ValueError(f"{label} fehlt")
        if len(v) > limit or any(ord(c) < 32 for c in v):
            raise ValueError(f"{label} ist ungültig")
        return v

    def port(key: str, label: str) -> int:
        try:
            n = int(f.get(key, ""))
        except ValueError:
            raise ValueError(f"{label}: Port ist keine Zahl") from None
        if not 1 <= n <= 65535:
            raise ValueError(f"{label}: Port außerhalb 1 bis 65535")
        return n

    def security(key: str, label: str) -> str:
        if f.get(key) not in ("ssl", "starttls"):
            raise ValueError(f"{label}: Verschlüsselung muss SSL/TLS oder STARTTLS sein")
        return f[key]

    def secret(value: str, label: str) -> str:
        if not value.isascii() or any(ord(c) < 32 for c in value) or len(value) > 200:
            raise ValueError(f"{label}: nur ASCII-Zeichen werden unterstützt (bitte ein App-Passwort verwenden)")
        return value

    name = text("name", "Kurzname", limit=32)
    if not NAME_RE.match(name):
        raise ValueError("Kurzname: nur Kleinbuchstaben, Ziffern, - und _ (zum Beispiel info)")
    address = text("address", "E-Mail-Adresse")
    if not _EMAIL.match(address):
        raise ValueError("E-Mail-Adresse ist ungültig")
    username = text("username", "Benutzername", required=False) or address
    password = secret(f.get("password", ""), "Passwort")
    if not password:
        raise ValueError("Passwort fehlt")
    imap = Endpoint(
        text("imap_host", "IMAP-Server", limit=253), port("imap_port", "IMAP"), security("imap_security", "IMAP"), username, password
    )
    smtp = None
    if f.get("smtp_host", "").strip():
        smtp_user = text("smtp_username", "SMTP-Benutzername", required=False) or username
        smtp_pass = secret(f.get("smtp_password", ""), "SMTP-Passwort") or password
        smtp = Endpoint(
            text("smtp_host", "SMTP-Server", limit=253), port("smtp_port", "SMTP"), security("smtp_security", "SMTP"), smtp_user, smtp_pass
        )
    return MailboxSpec(
        name=name, address=address, imap=imap, smtp=smtp, from_name=text("from_name", "Absendername", required=False, limit=100) or None
    )


def build_gateway(
    store: Store,
    host: str,
    base_path: str = "",
    secure_cookies: bool = True,
    check_mailbox=default_check,
    allowed_redirects: tuple[str, ...] = DEFAULT_REDIRECTS,
    **service_kwargs,
):
    """Returns the ASGI app. base_path is the public prefix the reverse proxy strips (for example /mail)."""
    base = base_path.rstrip("/")
    public = f"https://{host}{base}"
    provider = GatewayProvider(store, public, allowed_redirects)
    registration = ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE])
    revocation = RevocationOptions(enabled=True)
    auth = AuthSettings(
        issuer_url=AnyHttpUrl(public),
        resource_server_url=AnyHttpUrl(f"{public}/mcp"),
        validate_token_resource=False,
        required_scopes=[SCOPE],
        client_registration_options=registration,
        revocation_options=revocation,
    )
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[host, "localhost", "127.0.0.1", "testserver"],
        allowed_origins=[f"https://{host}"],
    )
    mcp = build_server(
        _UserMailboxes(store, service_kwargs), register_all=True, transport_security=security, auth_server_provider=provider, auth=auth
    )
    login_limit = Limiter(10)

    def html(body: str, status: int = 200, form_target: str | None = None) -> HTMLResponse:
        headers = _HEADERS
        if form_target:  # the consent form is answered with a redirect to Claude, and browsers hold that redirect to form-action too
            origin = urlsplit(form_target)
            headers = {**_HEADERS, "Content-Security-Policy": _HEADERS["Content-Security-Policy"].replace(
                "form-action 'self'", f"form-action 'self' {origin.scheme}://{origin.netloc}")}  # fmt: skip
        return HTMLResponse(body, status, headers=headers)

    def redirect(path: str) -> RedirectResponse:
        return RedirectResponse(f"{base}{path}", 303, headers=_HEADERS)

    def session(request: Request):
        token = request.cookies.get(_COOKIE)
        found = store.session(token) if token else None
        return (token, found[0], found[1]) if token and found else None

    def sign_in(response: Response, user_id: int) -> None:
        token, _ = store.create_session(user_id)
        response.set_cookie(_COOKIE, token, max_age=SESSION_TTL, path=base or "/", httponly=True, samesite="strict", secure=secure_cookies)

    async def form(request: Request) -> dict[str, str]:
        body = await request.body()
        if len(body) > 20000:
            return {}
        return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}

    def csrf_ok(sess, f: dict) -> bool:
        return sess is not None and hmac.compare_digest(f.get("csrf", ""), sess[2])

    def dashboard(sess, error=None, values=None, status=200):
        _, user, csrf = sess
        return html(
            pages.dashboard(
                base,
                user.email,
                csrf,
                store.mailbox_info(user.id),
                store.recent_audit(user.id, 15),
                f"{public}/mcp",
                error,
                values,
                store.shared_info(user.id),
            ),
            status,
        )

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request: Request) -> Response:
        return PlainTextResponse("ok")

    @mcp.custom_route("/", methods=["GET"])
    async def home(request: Request) -> Response:
        sess = session(request)
        return dashboard(sess) if sess else html(pages.login(base, ""))

    @mcp.custom_route("/login", methods=["GET", "POST"])
    async def login(request: Request) -> Response:
        nxt = request.query_params.get("next", "")
        if request.method == "GET":
            return html(pages.login(base, nxt if _NEXT.match(nxt) else ""))
        f = await form(request)
        ip = request.client.host if request.client else "?"
        nxt = f.get("next", "")
        if login_limit.blocked(ip):
            return html(pages.login(base, nxt, "Zu viele Versuche. Bitte später erneut versuchen."), 429)
        user = store.user_for_key(f.get("key", "").strip())
        if user is None:
            login_limit.fail(ip)
            return html(pages.login(base, nxt, "Der Zugangsschlüssel ist ungültig."), 401)
        resp = redirect(nxt if _NEXT.match(nxt) else "/")
        sign_in(resp, user.id)
        return resp

    @mcp.custom_route("/logout", methods=["POST"])
    async def logout(request: Request) -> Response:
        sess, f = session(request), await form(request)
        if not csrf_ok(sess, f):
            return PlainTextResponse("forbidden", 403)
        store.delete_session(sess[0])
        resp = redirect("/")
        resp.delete_cookie(_COOKIE, path=base or "/")
        return resp

    @mcp.custom_route("/invite/{code}", methods=["GET", "POST"])
    async def invite(request: Request) -> Response:
        code = request.path_params["code"]
        if request.method == "GET":
            return html(pages.invite(base, code)) if store.invite_valid(code) else html(pages.not_found(), 404)
        uid = store.claim_invite(code)
        if uid is None:
            return html(pages.not_found(), 404)
        resp = html(pages.key_page(base, store.new_key(uid), f"{public}/mcp"))
        sign_in(resp, uid)
        return resp

    @mcp.custom_route("/key", methods=["POST"])
    async def rotate(request: Request) -> Response:
        sess = session(request)
        if not csrf_ok(sess, await form(request)):
            return PlainTextResponse("forbidden", 403)
        key = store.new_key(sess[1].id)
        store.delete_user_sessions(sess[1].id, keep=sess[0])  # a leaked key must not leave other sign-ins alive
        store.oauth_drop_user_tokens(sess[1].id)
        store.audit(sess[1].id, {"action": "key_rotated", "status": "ok"})
        return html(pages.key_page(base, key, f"{public}/mcp"))

    @mcp.custom_route("/disconnect", methods=["POST"])
    async def disconnect(request: Request) -> Response:
        sess = session(request)
        if not csrf_ok(sess, await form(request)):
            return PlainTextResponse("forbidden", 403)
        store.oauth_drop_user_tokens(sess[1].id)
        store.audit(sess[1].id, {"action": "disconnect_claude", "status": "ok"})
        return redirect("/")

    @mcp.custom_route("/mailboxes", methods=["POST"])
    async def add_mailbox(request: Request) -> Response:
        sess, f = session(request), await form(request)
        if not csrf_ok(sess, f):
            return PlainTextResponse("forbidden", 403)
        shown = {k: v for k, v in f.items() if "password" not in k and k != "csrf"}
        try:
            spec = _form_to_spec(f)
            await asyncio.to_thread(check_mailbox, spec)
            store.add_mailbox(sess[1].id, spec)
        except (ValueError, StoreError, MailError, BlockedHost) as exc:
            return dashboard(sess, str(exc), shown, 400)
        except OSError:
            return dashboard(sess, "Verbindung zum Server nicht möglich. Bitte Server und Port prüfen.", shown, 400)
        store.audit(sess[1].id, {"mailbox": spec.name, "action": "mailbox_added", "status": "ok"})
        return redirect("/")

    @mcp.custom_route("/mailboxes/{name}/delete", methods=["POST"])
    async def delete_mailbox(request: Request) -> Response:
        sess = session(request)
        if not csrf_ok(sess, await form(request)):
            return PlainTextResponse("forbidden", 403)
        name = request.path_params["name"]
        if store.delete_mailbox(sess[1].id, name):
            store.audit(sess[1].id, {"mailbox": name, "action": "mailbox_removed", "status": "ok"})
        return redirect("/")

    @mcp.custom_route("/consent", methods=["GET", "POST"])
    async def consent(request: Request) -> Response:
        sess = session(request)
        f = await form(request) if request.method == "POST" else {}
        req_id = f.get("request") or request.query_params.get("request", "")
        pending = provider.pending(req_id)
        if pending is None:
            return html(pages.not_found(), 404)
        if not hmac.compare_digest(request.cookies.get(_consent_cookie(req_id), ""), req_id):
            return html(pages.other_browser(), 400)
        if request.method == "GET":
            if sess is None:
                return redirect(f"/login?next={quote(f'/consent?request={req_id}', safe='')}")
            return html(pages.consent(base, sess[1].email, sess[2], req_id, pending["client_name"]), form_target=pending["redirect_uri"])
        if not csrf_ok(sess, f):
            return PlainTextResponse("forbidden", 403)
        target = provider.approve(req_id, sess[1].id) if f.get("decision") == "allow" else provider.deny(req_id)
        if target is None:
            return html(pages.not_found(), 404)
        if f.get("decision") == "allow":
            store.audit(sess[1].id, {"action": "claude_connected", "status": "ok", "reason": pending["client_name"][:60]})
        resp = RedirectResponse(target, 303, headers=_HEADERS)
        resp.delete_cookie(_consent_cookie(req_id), path=base or "/")
        return resp

    if base:  # RFC 8414 looks the metadata up under the issuer's path, which the reverse proxy does not strip

        @mcp.custom_route(f"/.well-known/oauth-authorization-server{base}", methods=["GET"])
        async def metadata(request: Request) -> Response:
            meta = build_metadata(auth.issuer_url, None, registration, revocation)
            return JSONResponse(meta.model_dump(mode="json", exclude_none=True))

    app = mcp.streamable_http_app()
    app.add_middleware(_ConsentBinding, public=public, base=base, secure=secure_cookies)
    return app

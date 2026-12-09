"""OAuth 2.1 authorization server for the MCP SDK: authorization code with PKCE, dynamic client registration,
rotating refresh tokens. The resource owner is a gateway user who signs in on the consent page.
"""

import json
import secrets
import time
from urllib.parse import urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from .store import Store

SCOPE = "mail"
ACCESS_TTL = 3600
REFRESH_TTL = 30 * 86400
CODE_TTL = 300

# Where Claude sends the browser back to. Claude Code uses a loopback address on a random port.
DEFAULT_REDIRECTS = ("https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback")


def _redirect_ok(uri: str, allowed: tuple[str, ...]) -> bool:
    if uri in allowed:
        return True
    u = urlparse(uri)
    return u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1") and not u.fragment


class GatewayProvider:
    def __init__(self, store: Store, base_url: str, allowed_redirects: tuple[str, ...] = DEFAULT_REDIRECTS, clock=time.time):
        self._s, self._base, self._allowed, self._now = store, base_url.rstrip("/"), allowed_redirects, clock

    # --- clients ------------------------------------------------------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        data = self._s.oauth_client(client_id)
        return OAuthClientInformationFull.model_validate_json(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        for uri in client_info.redirect_uris or []:
            if not _redirect_ok(str(uri), self._allowed):
                raise RegistrationError("invalid_redirect_uri", "this redirect URI is not allowed")
        if not client_info.client_id:
            raise RegistrationError("invalid_client_metadata", "missing client id")
        self._s.oauth_save_client(client_info.client_id, client_info.model_dump_json())

    # --- authorization (consent happens on our own page) -----------------------------
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        request_id = secrets.token_urlsafe(24)
        self._s.oauth_put_pending(
            request_id,
            json.dumps(
                {
                    "client_id": client.client_id, "client_name": client.client_name or "Claude", "redirect_uri": str(params.redirect_uri),
                    "explicit": params.redirect_uri_provided_explicitly, "state": params.state,
                    "scopes": params.scopes or [SCOPE], "code_challenge": params.code_challenge, "resource": params.resource,
                }
            ),
        )  # fmt: skip
        return f"{self._base}/consent?request={request_id}"

    def pending(self, request_id: str) -> dict | None:
        data = self._s.oauth_pending(request_id)
        return json.loads(data) if data else None

    def approve(self, request_id: str, user_id: int) -> str | None:
        p = self.pending(request_id)
        if p is None:
            return None
        self._s.oauth_drop_pending(request_id)
        code = secrets.token_urlsafe(32)
        model = AuthorizationCode(
            code=code, scopes=p["scopes"], expires_at=self._now() + CODE_TTL, client_id=p["client_id"],
            code_challenge=p["code_challenge"], redirect_uri=p["redirect_uri"],
            redirect_uri_provided_explicitly=p["explicit"], resource=p["resource"], subject=str(user_id),
        )  # fmt: skip
        self._s.oauth_put_code(code, user_id, model.model_dump_json(exclude={"code"}), CODE_TTL)
        return construct_redirect_uri(p["redirect_uri"], code=code, state=p["state"])

    def deny(self, request_id: str) -> str | None:
        p = self.pending(request_id)
        if p is None:
            return None
        self._s.oauth_drop_pending(request_id)
        return construct_redirect_uri(p["redirect_uri"], error="access_denied", state=p["state"])

    # --- codes and tokens ---------------------------------------------------------
    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        row = self._s.oauth_code(authorization_code)
        if row is None:
            return None
        code = AuthorizationCode.model_validate({**json.loads(row[1]), "code": authorization_code})
        return code if code.client_id == client.client_id else None

    def _issue(self, user_id: int, client_id: str, scopes: list[str], resource: str | None) -> OAuthToken:
        pair, access, refresh = secrets.token_urlsafe(12), "mat_" + secrets.token_urlsafe(32), "mrt_" + secrets.token_urlsafe(32)
        meta = {"client_id": client_id, "scopes": scopes, "resource": resource, "exp": self._now() + ACCESS_TTL}
        self._s.oauth_put_token(access, "access", pair, user_id, json.dumps(meta), ACCESS_TTL)
        self._s.oauth_put_token(refresh, "refresh", pair, user_id, json.dumps(meta), REFRESH_TTL)
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=ACCESS_TTL, scope=" ".join(scopes), refresh_token=refresh)

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        row = self._s.oauth_code(authorization_code.code)
        if row is None or not self._s.oauth_take_code(authorization_code.code):
            raise TokenError("invalid_grant", "authorization code is invalid or already used")
        return self._issue(row[0], authorization_code.client_id, authorization_code.scopes, authorization_code.resource)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        row = self._s.oauth_token(refresh_token, "refresh")
        if row is None:
            return None
        meta = json.loads(row[2])
        if meta["client_id"] != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token, client_id=meta["client_id"], scopes=meta["scopes"], resource=meta["resource"], subject=str(row[0])
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        if scopes and not set(scopes) <= set(refresh_token.scopes):
            raise TokenError("invalid_scope", "cannot widen the granted scope")
        pair = self._s.oauth_pair_of(refresh_token.token)
        if pair is None or refresh_token.subject is None:
            raise TokenError("invalid_grant", "refresh token is not valid")
        self._s.oauth_drop_pair(pair)  # rotation: the used refresh token and its access token die here
        return self._issue(int(refresh_token.subject), client.client_id or "", scopes or refresh_token.scopes, refresh_token.resource)

    async def load_access_token(self, token: str) -> AccessToken | None:
        row = self._s.oauth_token(token, "access")
        if row is None:
            return None
        meta = json.loads(row[2])
        return AccessToken(
            token=token, client_id=meta["client_id"], scopes=meta["scopes"], resource=meta["resource"], subject=str(row[0]),
            expires_at=int(meta["exp"]),
        )  # fmt: skip

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        pair = self._s.oauth_pair_of(token.token)
        if pair:
            self._s.oauth_drop_pair(pair)

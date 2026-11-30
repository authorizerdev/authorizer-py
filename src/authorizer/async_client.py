"""Asynchronous Authorizer client."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from types import TracebackType
from typing import Any

import httpx

from . import _dispatch as d
from . import ciba
from . import types as t
from ._core import (
    PROTOCOLS,
    ClientConfig,
    RequestSpec,
    absorb_set_cookie,
    build_graphql_request,
    build_headers,
    build_oauth_request,
    build_token_body,
    cookie_header,
    origin_is_secure,
    parse_graphql_data,
    parse_graphql_response,
    parse_oauth_response,
    parse_rest,
    prepare_http,
    unsupported_protocol_error,
)
from ._dispatch import MethodSpec
from .exceptions import AuthorizerConnectionError, AuthorizerError


class AsyncAuthorizerClient:
    """Asynchronous client for an Authorizer instance."""

    _ADMIN = False

    def __init__(
        self,
        client_id: str,
        authorizer_url: str,
        redirect_url: str = "",
        extra_headers: dict[str, str] | None = None,
        protocol: str = "graphql",
        grpc_endpoint: str = "",
    ) -> None:
        if not client_id or not client_id.strip():
            raise ValueError("client_id is required")
        if not authorizer_url or not authorizer_url.strip():
            raise ValueError("authorizer_url is required")
        if protocol not in PROTOCOLS:
            raise ValueError(f"protocol must be one of {PROTOCOLS}, got {protocol!r}")
        self._config = ClientConfig(
            client_id=client_id,
            authorizer_url=authorizer_url.strip().rstrip("/"),
            redirect_url=redirect_url.strip().rstrip("/"),
            extra_headers=dict(extra_headers or {}),
            protocol=protocol,
            grpc_endpoint=grpc_endpoint.strip(),
        )
        self._http = httpx.AsyncClient()
        self._channel: Any = None
        # One cookie store for every transport. The server identifies an
        # in-progress MFA session (and an admin_login session) only by a
        # cookie, so it has to survive between calls; see _core for why this
        # is a plain dict and not an http.cookiejar.
        self._cookies: dict[str, str] = {}
        # Whether this client's single origin may carry a Secure cookie.
        self._origin_secure = origin_is_secure(self._config.authorizer_url)

    # -- lifecycle -------------------------------------------------------- #
    async def aclose(self) -> None:
        await self._http.aclose()
        if self._channel is not None:
            await self._channel.close()
            self._channel = None

    async def __aenter__(self) -> AsyncAuthorizerClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    # -- low-level send --------------------------------------------------- #
    async def _send(self, spec: RequestSpec) -> httpx.Response:
        headers = self._with_cookies(spec.headers)
        try:
            res = await self._http.request(
                spec.method, spec.url, json=spec.json, headers=headers
            )
        except httpx.HTTPError as e:  # network/transport failure
            raise AuthorizerConnectionError(str(e)) from e
        self._absorb(res)
        return res

    def _with_cookies(self, headers: dict[str, str]) -> dict[str, str]:
        """Attach the stored cookies. Only ever called for this client's own
        base URL — every RequestSpec is built from config.authorizer_url, so
        origin scoping is structural rather than a check that could be
        forgotten. Never attach these to a caller-supplied URL."""
        out = dict(headers)
        header = cookie_header(self._cookies)
        if header:
            out["Cookie"] = header
        return out

    def _absorb(self, res: httpx.Response) -> None:
        absorb_set_cookie(
            res.headers.get_list("set-cookie"),
            self._cookies,
            origin_is_secure=self._origin_secure,
        )

    async def _oauth(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        spec = build_oauth_request(
            self._config.authorizer_url, path, body, build_headers(self._config, None)
        )
        res = await self._send(spec)
        return parse_oauth_response(res.status_code, res.content)

    async def _oauth_form(self, path: str, body: dict[str, str]) -> dict[str, Any]:
        """POST an application/x-www-form-urlencoded OAuth request (RFC 6749 §4.1.3)."""
        headers = build_headers(
            self._config, {"Content-Type": "application/x-www-form-urlencoded"}
        )
        try:
            res = await self._http.post(
                f"{self._config.authorizer_url}{path}",
                data=body,
                headers=self._with_cookies(headers),
            )
        except httpx.HTTPError as e:
            raise AuthorizerConnectionError(str(e)) from e
        self._absorb(res)
        return parse_oauth_response(res.status_code, res.content)

    async def _invoke(
        self,
        method: str,
        spec: MethodSpec,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any] | None:
        """Dispatch ``method`` over the configured protocol and return a dict."""
        proto = self._config.protocol
        if proto not in spec.protocols:
            raise unsupported_protocol_error(method, proto, spec.protocols)
        if proto == "grpc":
            from . import _grpc_transport as g

            if self._channel is None:
                self._channel = g.make_async_channel(
                    self._config.authorizer_url, self._config.grpc_endpoint
                )
            md = g.grpc_metadata(self._config, headers)
            return await g.grpc_acall(
                self._channel, spec, data, md, self._ADMIN, self._cookies
            )
        req, kind, unwrap = prepare_http(self._config, spec, data, headers)
        res = await self._send(req)
        if kind == "rest":
            return parse_rest(spec, res.status_code, res.content, unwrap, self._ADMIN)
        return parse_graphql_response(res.status_code, res.content, unwrap or "")

    # -- public auth flows ----------------------------------------------- #
    async def login(self, req: t.LoginRequest) -> t.AuthToken:
        res = await self._invoke("login", d.PUBLIC["login"], req.to_dict())
        return t.AuthToken.from_dict(res or {})

    async def signup(self, req: t.SignUpRequest) -> t.AuthToken:
        res = await self._invoke("signup", d.PUBLIC["signup"], req.to_dict())
        return t.AuthToken.from_dict(res or {})

    async def magic_link_login(self, req: t.MagicLinkLoginRequest) -> t.GenericResponse:
        payload = req.to_dict()
        if not payload.get("redirect_uri") and self._config.redirect_url:
            payload["redirect_uri"] = self._config.redirect_url
        res = await self._invoke("magic_link_login", d.PUBLIC["magic_link_login"], payload)
        return t.GenericResponse.from_dict(res or {})

    async def verify_otp(self, req: t.VerifyOTPRequest) -> t.AuthToken:
        res = await self._invoke("verify_otp", d.PUBLIC["verify_otp"], req.to_dict())
        return t.AuthToken.from_dict(res or {})

    async def verify_email(self, req: t.VerifyEmailRequest) -> t.AuthToken:
        res = await self._invoke("verify_email", d.PUBLIC["verify_email"], req.to_dict())
        return t.AuthToken.from_dict(res or {})

    async def resend_otp(self, req: t.ResendOTPRequest) -> t.GenericResponse:
        res = await self._invoke("resend_otp", d.PUBLIC["resend_otp"], req.to_dict())
        return t.GenericResponse.from_dict(res or {})

    async def resend_verify_email(self, req: t.ResendVerifyEmailRequest) -> t.GenericResponse:
        res = await self._invoke(
            "resend_verify_email", d.PUBLIC["resend_verify_email"], req.to_dict()
        )
        return t.GenericResponse.from_dict(res or {})

    async def forgot_password(self, req: t.ForgotPasswordRequest) -> t.ForgotPasswordResponse:
        payload = req.to_dict()
        if not payload.get("redirect_uri") and self._config.redirect_url:
            payload["redirect_uri"] = self._config.redirect_url
        res = await self._invoke("forgot_password", d.PUBLIC["forgot_password"], payload)
        return t.ForgotPasswordResponse.from_dict(res or {})

    async def reset_password(self, req: t.ResetPasswordRequest) -> t.GenericResponse:
        res = await self._invoke("reset_password", d.PUBLIC["reset_password"], req.to_dict())
        return t.GenericResponse.from_dict(res or {})

    async def validate_jwt_token(
        self, req: t.ValidateJWTTokenRequest
    ) -> t.ValidateJWTTokenResponse:
        res = await self._invoke(
            "validate_jwt_token", d.PUBLIC["validate_jwt_token"], req.to_dict()
        )
        return t.ValidateJWTTokenResponse.from_dict(res or {})

    async def validate_session(self, req: t.ValidateSessionRequest) -> t.ValidateSessionResponse:
        res = await self._invoke("validate_session", d.PUBLIC["validate_session"], req.to_dict())
        return t.ValidateSessionResponse.from_dict(res or {})

    async def get_meta_data(self) -> t.MetaData:
        res = await self._invoke("meta", d.PUBLIC["meta"], None)
        return t.MetaData.from_dict(res or {})

    # -- authenticated (credential headers) ------------------------------ #
    async def get_session(
        self, req: t.SessionQueryRequest | None = None, headers: dict[str, str] | None = None
    ) -> t.AuthToken:
        data = req.to_dict() if req is not None else None
        res = await self._invoke("session", d.PUBLIC["session"], data, headers)
        return t.AuthToken.from_dict(res or {})

    async def get_profile(self, headers: dict[str, str] | None = None) -> t.User:
        res = await self._invoke("profile", d.PUBLIC["profile"], None, headers)
        return t.User.from_dict(res or {})

    async def update_profile(
        self, req: t.UpdateProfileRequest, headers: dict[str, str] | None = None
    ) -> t.GenericResponse:
        res = await self._invoke(
            "update_profile", d.PUBLIC["update_profile"], req.to_dict(), headers
        )
        return t.GenericResponse.from_dict(res or {})

    async def logout(self, headers: dict[str, str] | None = None) -> t.GenericResponse:
        res = await self._invoke("logout", d.PUBLIC["logout"], None, headers)
        return t.GenericResponse.from_dict(res or {})

    async def deactivate_account(self, headers: dict[str, str] | None = None) -> t.GenericResponse:
        res = await self._invoke(
            "deactivate_account", d.PUBLIC["deactivate_account"], None, headers
        )
        return t.GenericResponse.from_dict(res or {})

    async def check_permissions(
        self, req: t.CheckPermissionsRequest, headers: dict[str, str] | None = None
    ) -> t.CheckPermissionsResponse:
        res = await self._invoke(
            "check_permissions", d.PUBLIC["check_permissions"], req.to_dict(), headers
        )
        return t.CheckPermissionsResponse.from_dict(res or {})

    async def list_permissions(
        self, req: t.ListPermissionsRequest, headers: dict[str, str] | None = None
    ) -> t.ListPermissionsResponse:
        res = await self._invoke(
            "list_permissions", d.PUBLIC["list_permissions"], req.to_dict(), headers
        )
        return t.ListPermissionsResponse.from_dict(res or {})

    # -- MFA setup / recovery ---------------------------------------------- #
    async def skip_mfa_setup(
        self, req: t.SkipMfaSetupRequest, headers: dict[str, str] | None = None
    ) -> t.AuthToken:
        res = await self._invoke(
            "skip_mfa_setup", d.PUBLIC["skip_mfa_setup"], req.to_dict(), headers
        )
        return t.AuthToken.from_dict(res or {})

    async def lock_mfa(
        self, req: t.LockMfaRequest, headers: dict[str, str] | None = None
    ) -> t.GenericResponse:
        """No OTP fallback? Locks the account; requires admin recovery afterward."""
        res = await self._invoke("lock_mfa", d.PUBLIC["lock_mfa"], req.to_dict(), headers)
        return t.GenericResponse.from_dict(res or {})

    async def email_otp_mfa_setup(
        self, req: t.OtpMfaSetupRequest | None = None, headers: dict[str, str] | None = None
    ) -> t.GenericResponse:
        data = req.to_dict() if req is not None else None
        res = await self._invoke(
            "email_otp_mfa_setup", d.PUBLIC["email_otp_mfa_setup"], data, headers
        )
        return t.GenericResponse.from_dict(res or {})

    async def sms_otp_mfa_setup(
        self, req: t.OtpMfaSetupRequest | None = None, headers: dict[str, str] | None = None
    ) -> t.GenericResponse:
        data = req.to_dict() if req is not None else None
        res = await self._invoke(
            "sms_otp_mfa_setup", d.PUBLIC["sms_otp_mfa_setup"], data, headers
        )
        return t.GenericResponse.from_dict(res or {})

    async def totp_mfa_setup(
        self, req: t.OtpMfaSetupRequest | None = None, headers: dict[str, str] | None = None
    ) -> t.AuthToken:
        data = req.to_dict() if req is not None else None
        res = await self._invoke("totp_mfa_setup", d.PUBLIC["totp_mfa_setup"], data, headers)
        return t.AuthToken.from_dict(res or {})

    # -- WebAuthn / passkeys ------------------------------------------------ #
    async def webauthn_registration_options(
        self,
        req: t.WebauthnRegistrationOptionsRequest | None = None,
        headers: dict[str, str] | None = None,
    ) -> t.WebauthnRegistrationOptionsResponse:
        data = req.to_dict() if req is not None else None
        res = await self._invoke(
            "webauthn_registration_options",
            d.PUBLIC["webauthn_registration_options"],
            data,
            headers,
        )
        return t.WebauthnRegistrationOptionsResponse.from_dict(res or {})

    async def webauthn_registration_verify(
        self, req: t.WebauthnRegistrationVerifyRequest, headers: dict[str, str] | None = None
    ) -> t.AuthToken:
        res = await self._invoke(
            "webauthn_registration_verify",
            d.PUBLIC["webauthn_registration_verify"],
            req.to_dict(),
            headers,
        )
        return t.AuthToken.from_dict(res or {})

    async def webauthn_login_options(
        self,
        req: t.WebauthnLoginOptionsRequest | None = None,
        headers: dict[str, str] | None = None,
    ) -> t.WebauthnLoginOptionsResponse:
        data = req.to_dict() if req is not None else None
        res = await self._invoke(
            "webauthn_login_options", d.PUBLIC["webauthn_login_options"], data, headers
        )
        return t.WebauthnLoginOptionsResponse.from_dict(res or {})

    async def webauthn_login_verify(
        self, req: t.WebauthnLoginVerifyRequest, headers: dict[str, str] | None = None
    ) -> t.AuthToken:
        res = await self._invoke(
            "webauthn_login_verify", d.PUBLIC["webauthn_login_verify"], req.to_dict(), headers
        )
        return t.AuthToken.from_dict(res or {})

    async def webauthn_delete_credential(
        self, req: t.WebauthnDeleteCredentialRequest, headers: dict[str, str] | None = None
    ) -> t.GenericResponse:
        """Destructive: permanently deletes the registered passkey."""
        res = await self._invoke(
            "webauthn_delete_credential",
            d.PUBLIC["webauthn_delete_credential"],
            req.to_dict(),
            headers,
        )
        return t.GenericResponse.from_dict(res or {})

    async def webauthn_credentials(
        self, headers: dict[str, str] | None = None
    ) -> list[t.WebauthnCredentialInfo]:
        """List the authenticated caller's own registered passkeys."""
        res = await self._invoke(
            "webauthn_credentials", d.PUBLIC["webauthn_credentials"], None, headers
        )
        items: list[Any] = res if isinstance(res, list) else []
        return [t.WebauthnCredentialInfo.from_dict(x) for x in items if isinstance(x, dict)]

    # -- OAuth REST ------------------------------------------------------- #
    async def get_token(self, req: t.GetTokenRequest) -> t.GetTokenResponse:
        """Exchange credentials for tokens at ``/oauth/token``.

        Supported grants: ``authorization_code`` (default), ``refresh_token``,
        ``client_credentials`` (RFC 6749 §4.4) and RFC 8693 token exchange
        (:data:`types.GRANT_TYPE_TOKEN_EXCHANGE`). The machine grants are for
        trusted server-side code only — never expose ``client_secret``,
        ``client_assertion``, or subject/actor tokens to untrusted code.
        """
        body = build_token_body(self._config.client_id, req)
        return t.GetTokenResponse.from_dict(await self._oauth_form("/oauth/token", body))

    # -- OpenID CIBA: human approval (Authorizer 2.5.0+) ------------------ #
    # SERVER-SIDE ONLY. client_id is the agent's service account, registered
    # for CIBA (backchannel_token_delivery_mode="poll").
    async def request_approval(self, req: t.ApprovalRequest) -> t.ApprovalRequestResponse:
        """Ask a user to approve one action. The user gets a link to
        Authorizer's approval page; poll with :meth:`poll_approval`."""
        body = ciba.build_approval_body(self._config.client_id, req)
        res = await self._oauth_form("/oauth/bc-authorize", body)
        return t.ApprovalRequestResponse.from_dict(res)

    async def poll_approval(
        self,
        auth_req_id: str,
        *,
        client_secret: str | None = None,
        client_assertion: str | None = None,
        client_assertion_type: str | None = None,
    ) -> t.ApprovalPollResult:
        """Poll once. ``pending``/``slow_down`` mean poll again (after the
        interval, plus 5 seconds for ``slow_down``)."""
        body = ciba.build_poll_body(
            self._config.client_id,
            auth_req_id,
            client_secret,
            client_assertion,
            client_assertion_type,
        )
        try:
            res = await self._oauth_form("/oauth/token", body)
        except AuthorizerError as e:
            status = ciba.poll_error_status(e)
            if status is None:
                raise
            return t.ApprovalPollResult(status=status)
        if not res.get("access_token"):
            raise AuthorizerError("CIBA token response has no access_token")
        return t.ApprovalPollResult(status="approved", tokens=t.ApprovalTokens.from_dict(res))

    async def require_approval(
        self,
        req: t.ApprovalRequest,
        on_requested: Callable[[t.ApprovalRequestResponse], None] | None = None,
    ) -> t.ApprovalTokens:
        """Ask a user to approve one action and wait: requests it, then polls
        at the server's interval (adding 5 seconds on slow_down). Returns the
        tokens; raises :class:`AuthorizerError` if denied or expired."""
        started = await self.request_approval(req)
        if on_requested:
            on_requested(started)
        interval = started.interval or 5
        deadline = time.monotonic() + started.expires_in + interval
        while time.monotonic() < deadline:
            await asyncio.sleep(interval)
            res = await self.poll_approval(
                started.auth_req_id,
                client_secret=req.client_secret,
                client_assertion=req.client_assertion,
                client_assertion_type=req.client_assertion_type,
            )
            if res.status == "approved" and res.tokens is not None:
                return res.tokens
            if res.status == "denied":
                # access_denied also covers a user revoked after approving.
                raise AuthorizerError("The request was denied", code="access_denied")
            if res.status == "expired":
                raise AuthorizerError("The request expired", code="expired_token")
            if res.status == "slow_down":
                interval += 5
        raise AuthorizerError("The request expired", code="expired_token")

    async def revoke_token(self, req: t.RevokeTokenRequest) -> t.GenericResponse:
        if not req.refresh_token or not req.refresh_token.strip():
            raise ValueError("refresh_token is required")
        body: dict[str, Any] = {
            "refresh_token": req.refresh_token,
            "client_id": self._config.client_id,
        }
        return t.GenericResponse.from_dict(await self._oauth("/oauth/revoke", body))

    # -- escape hatch ----------------------------------------------------- #
    async def graphql_query(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        spec = build_graphql_request(
            self._config.authorizer_url, query, variables, build_headers(self._config, headers)
        )
        res = await self._send(spec)
        return parse_graphql_data(res.status_code, res.content)

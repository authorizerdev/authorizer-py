"""OpenID CIBA helpers (Authorizer 2.5.0+): request building, poll results,
and the resource-server check for approval tokens."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import types as t
from .exceptions import AuthorizerError

_DELIVERY_MODE_FIELD = "backchannel_token_delivery_mode"


def check_delivery_mode_supported(protocol: str, req: Any) -> None:
    """Refuse to silently drop ``backchannel_token_delivery_mode``.

    REST and gRPC go through the installed ``authorizer-proto`` messages, which
    carry the field from 0.4.0. With an older package the value would be
    dropped on the way out and the client would quietly stay without CIBA.
    """
    if protocol == "graphql" or getattr(req, _DELIVERY_MODE_FIELD, None) is None:
        return
    from ._proto import admin_message_has_field

    if not admin_message_has_field("CreateClientRequest", _DELIVERY_MODE_FIELD):
        raise AuthorizerError(
            f"{_DELIVERY_MODE_FIELD} over {protocol} needs authorizer-proto 0.4.0 or "
            "newer; upgrade it or use protocol='graphql'"
        )

# OAuth error codes the CIBA token endpoint uses for request states.
_POLL_STATUS = {
    "authorization_pending": "pending",
    "slow_down": "slow_down",
    "access_denied": "denied",
    "expired_token": "expired",
}


def _credentials(req: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in ("client_secret", "client_assertion", "client_assertion_type"):
        value = getattr(req, key, None)
        if value:
            out[key] = value
    return out


def build_approval_body(client_id: str, req: t.ApprovalRequest) -> dict[str, str]:
    """Build the /oauth/bc-authorize form body."""
    if bool(req.login_hint) == bool(req.id_token_hint):
        raise ValueError("exactly one of login_hint or id_token_hint is required")
    body = {
        "client_id": client_id,
        **_credentials(req),
        "scope": req.scope,
        "binding_message": req.binding_message,
        "resource": req.resource,
    }
    if req.login_hint:
        body["login_hint"] = req.login_hint
    if req.id_token_hint:
        body["id_token_hint"] = req.id_token_hint
    if req.authorization_details is not None:
        body["authorization_details"] = json.dumps(req.authorization_details)
    if req.requested_expiry:
        body["requested_expiry"] = str(req.requested_expiry)
    return body


def build_poll_body(
    client_id: str,
    auth_req_id: str,
    client_secret: str | None = None,
    client_assertion: str | None = None,
    client_assertion_type: str | None = None,
) -> dict[str, str]:
    """Build the CIBA grant's /oauth/token form body."""
    body = {"client_id": client_id, "grant_type": t.GRANT_TYPE_CIBA, "auth_req_id": auth_req_id}
    if client_secret:
        body["client_secret"] = client_secret
    if client_assertion:
        body["client_assertion"] = client_assertion
    if client_assertion_type:
        body["client_assertion_type"] = client_assertion_type
    return body


def poll_error_status(err: AuthorizerError) -> str | None:
    """Map a CIBA poll error to a request state, or None for a real error."""
    return _POLL_STATUS.get(err.code or "")


@dataclass
class ApprovedActionCheck:
    ok: bool
    # Why the check failed, when it did.
    reason: str | None = None


def check_approved_action(
    claims: dict[str, Any],
    *,
    resource: str,
    agent: str,
    matches_authorization_details: Callable[[list[dict[str, Any]]], bool] | None = None,
    binding_message: str | None = None,
) -> ApprovedActionCheck:
    """Check already-verified access-token claims against the action a
    resource server is about to perform.

    The token stays valid for its lifetime (5 minutes): to make the action
    happen once, record ``claims["ciba"]["req"]`` (or ``jti``) until ``exp`` and
    refuse a token you have already acted on.

    Verify the JWT's signature, ``iss`` and ``exp`` against Authorizer's JWKS
    with your JWT library first. This then checks the token is a CIBA approval
    (``ciba`` claim) for this API (``aud``), acting for the expected agent
    (``act.sub``), and that ``authorization_details`` and the binding message
    match. A token carrying ``authorization_details`` requires
    ``matches_authorization_details``: skipping it would let "approve $40 to
    Acme" authorize any payment in scope.
    """
    ciba = claims.get("ciba")
    if not isinstance(ciba, dict):
        return ApprovedActionCheck(False, "not a CIBA approval token")
    aud = claims.get("aud")
    if not (aud == resource or (isinstance(aud, list) and resource in aud)):
        return ApprovedActionCheck(False, "aud is not this resource")
    act = claims.get("act")
    if not isinstance(act, dict) or act.get("sub") != agent:
        return ApprovedActionCheck(False, "act.sub is not the expected agent")
    if "authorization_details" not in claims and matches_authorization_details is not None:
        # A matcher means "this operation needs approved details": a token
        # approved without any (binding message only) must not pass it.
        return ApprovedActionCheck(False, "the token carries no authorization_details to match")
    if "authorization_details" in claims:
        details = claims["authorization_details"]
        if not isinstance(details, list):
            return ApprovedActionCheck(False, "authorization_details is malformed")
        if matches_authorization_details is None:
            return ApprovedActionCheck(
                False,
                "the token carries authorization_details; "
                "pass matches_authorization_details to check them",
            )
        if not matches_authorization_details(details):
            return ApprovedActionCheck(
                False, "the operation is not covered by authorization_details"
            )
    if binding_message is not None:
        if ciba.get("msg") != hashlib.sha256(binding_message.encode()).hexdigest():
            return ApprovedActionCheck(False, "binding message does not match")
    return ApprovedActionCheck(True)

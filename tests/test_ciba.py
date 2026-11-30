# tests/test_ciba.py — OpenID CIBA (human approval) on the Python SDK.
import hashlib
import json
from urllib.parse import parse_qs

import pytest
import respx
from httpx import Response

from authorizer import (
    GRANT_TYPE_CIBA,
    ApprovalRequest,
    AsyncAuthorizerClient,
    AuthorizerClient,
    AuthorizerError,
    check_approved_action,
)

BASE = "https://auth.example.com"


def _req(**kw):
    base = dict(
        scope="openid payments:write",
        binding_message="Pay $40 to Acme",
        resource="https://api.example.com/payments",
        login_hint="user-1",
        client_secret="agent-secret",
        authorization_details=[{"type": "payment_initiation", "amount": 40}],
    )
    base.update(kw)
    return ApprovalRequest(**base)


def _form(call):
    return {k: v[0] for k, v in parse_qs(call.request.content.decode()).items()}


@respx.mock
def test_request_approval_form_body():
    route = respx.post(f"{BASE}/oauth/bc-authorize").mock(
        return_value=Response(200, json={"auth_req_id": "r1", "expires_in": 300, "interval": 5})
    )
    with AuthorizerClient("agent", BASE) as c:
        out = c.request_approval(_req())
    assert out.auth_req_id == "r1"
    body = _form(route.calls.last)
    assert body == {
        "client_id": "agent",
        "client_secret": "agent-secret",
        "scope": "openid payments:write",
        "binding_message": "Pay $40 to Acme",
        "resource": "https://api.example.com/payments",
        "login_hint": "user-1",
        "authorization_details": json.dumps([{"type": "payment_initiation", "amount": 40}]),
    }


def test_request_approval_requires_one_hint():
    with AuthorizerClient("agent", BASE) as c:
        with pytest.raises(ValueError):
            c.request_approval(_req(id_token_hint="x"))


@respx.mock
def test_request_approval_error_carries_code():
    respx.post(f"{BASE}/oauth/bc-authorize").mock(
        return_value=Response(
            400, json={"error": "invalid_binding_message", "error_description": "bad"}
        )
    )
    with AuthorizerClient("agent", BASE) as c:
        with pytest.raises(AuthorizerError) as e:
            c.request_approval(_req())
    assert e.value.code == "invalid_binding_message"
    assert e.value.status == 400


@pytest.mark.parametrize(
    "error,status",
    [
        ("authorization_pending", "pending"),
        ("slow_down", "slow_down"),
        ("access_denied", "denied"),
        ("expired_token", "expired"),
    ],
)
@respx.mock
def test_poll_maps_states(error, status):
    route = respx.post(f"{BASE}/oauth/token").mock(
        return_value=Response(400, json={"error": error})
    )
    with AuthorizerClient("agent", BASE) as c:
        assert c.poll_approval("r1", client_secret="s").status == status
    assert _form(route.calls.last) == {
        "client_id": "agent",
        "grant_type": GRANT_TYPE_CIBA,
        "auth_req_id": "r1",
        "client_secret": "s",
    }


@respx.mock
def test_poll_approved_and_invalid_grant():
    respx.post(f"{BASE}/oauth/token").mock(
        side_effect=[
            Response(200, json={"access_token": "at", "id_token": "it", "expires_in": 300}),
            Response(400, json={"error": "invalid_grant", "error_description": "used"}),
        ]
    )
    with AuthorizerClient("agent", BASE) as c:
        ok = c.poll_approval("r1")
        assert ok.status == "approved" and ok.tokens.access_token == "at"
        with pytest.raises(AuthorizerError) as e:
            c.poll_approval("r1")
    assert e.value.code == "invalid_grant"


@respx.mock
def test_require_approval_polls_and_slows_down(monkeypatch):
    sleeps = []
    monkeypatch.setattr("authorizer.client.time.sleep", lambda s: sleeps.append(s))
    respx.post(f"{BASE}/oauth/bc-authorize").mock(
        return_value=Response(200, json={"auth_req_id": "r1", "expires_in": 300, "interval": 2})
    )
    respx.post(f"{BASE}/oauth/token").mock(
        side_effect=[
            Response(400, json={"error": "authorization_pending"}),
            Response(400, json={"error": "slow_down"}),
            Response(200, json={"access_token": "at", "id_token": "it", "expires_in": 300}),
        ]
    )
    seen = []
    with AuthorizerClient("agent", BASE) as c:
        tokens = c.require_approval(_req(), on_requested=seen.append)
    assert tokens.access_token == "at"
    assert sleeps == [2, 2, 7]
    assert seen[0].auth_req_id == "r1"


@respx.mock
def test_require_approval_denied(monkeypatch):
    monkeypatch.setattr("authorizer.client.time.sleep", lambda s: None)
    respx.post(f"{BASE}/oauth/bc-authorize").mock(
        return_value=Response(200, json={"auth_req_id": "r1", "expires_in": 300, "interval": 1})
    )
    respx.post(f"{BASE}/oauth/token").mock(
        return_value=Response(400, json={"error": "access_denied"})
    )
    with AuthorizerClient("agent", BASE) as c:
        with pytest.raises(AuthorizerError) as e:
            c.require_approval(_req())
    assert e.value.code == "access_denied"


@pytest.mark.asyncio
@respx.mock
async def test_async_require_approval(monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("authorizer.async_client.asyncio.sleep", no_sleep)
    respx.post(f"{BASE}/oauth/bc-authorize").mock(
        return_value=Response(200, json={"auth_req_id": "r1", "expires_in": 300, "interval": 1})
    )
    respx.post(f"{BASE}/oauth/token").mock(
        side_effect=[
            Response(400, json={"error": "authorization_pending"}),
            Response(200, json={"access_token": "at", "id_token": "it", "expires_in": 300}),
        ]
    )
    async with AsyncAuthorizerClient("agent", BASE) as c:
        tokens = await c.require_approval(_req())
    assert tokens.access_token == "at"


MSG = "Pay $40 to Acme"
CLAIMS = {
    "aud": "https://api.example.com/payments",
    "act": {"sub": "agent"},
    "authorization_details": [{"type": "payment_initiation", "amount": 40}],
    "ciba": {"msg": hashlib.sha256(MSG.encode()).hexdigest()},
}


def _matches(d):
    return any(x.get("type") == "payment_initiation" and x.get("amount") == 40 for x in d)


def test_check_approved_action_accepts():
    out = check_approved_action(
        CLAIMS,
        resource="https://api.example.com/payments",
        agent="agent",
        matches_authorization_details=_matches,
        binding_message=MSG,
    )
    assert out.ok


@pytest.mark.parametrize(
    "change",
    [
        {"ciba": None},
        {"aud": "https://other.example.com"},
        {"act": {"sub": "other"}},
        {"authorization_details": [{"type": "payment_initiation", "amount": 4000}]},
        {"ciba": {"msg": "x"}},
    ],
)
def test_check_approved_action_refuses(change):
    claims = {**CLAIMS, **change}
    if claims["ciba"] is None:
        del claims["ciba"]
    out = check_approved_action(
        claims,
        resource="https://api.example.com/payments",
        agent="agent",
        matches_authorization_details=_matches,
        binding_message=MSG,
    )
    assert not out.ok


def test_check_requires_details_matcher():
    out = check_approved_action(CLAIMS, resource="https://api.example.com/payments", agent="agent")
    assert not out.ok


def test_check_refuses_token_without_details_when_matcher_given():
    claims = {k: v for k, v in CLAIMS.items() if k != "authorization_details"}
    out = check_approved_action(
        claims,
        resource="https://api.example.com/payments",
        agent="agent",
        matches_authorization_details=_matches,
    )
    assert not out.ok


def test_check_accepts_token_without_details_when_no_matcher():
    claims = {k: v for k, v in CLAIMS.items() if k != "authorization_details"}
    out = check_approved_action(
        claims, resource="https://api.example.com/payments", agent="agent", binding_message=MSG
    )
    assert out.ok


@respx.mock
def test_poll_approved_without_access_token_is_an_error():
    respx.post(f"{BASE}/oauth/token").mock(return_value=Response(200, json={}))
    with AuthorizerClient("agent", BASE) as c:
        with pytest.raises(AuthorizerError):
            c.poll_approval("r1")


@pytest.mark.parametrize("protocol", ["rest", "grpc"])
def test_delivery_mode_not_silently_dropped(protocol, monkeypatch):
    from authorizer import _proto
    from authorizer import types as t
    from authorizer.admin_client import AuthorizerAdminClient

    monkeypatch.setattr(_proto, "admin_message_has_field", lambda *_: False)
    with AuthorizerAdminClient(BASE, "admin", protocol=protocol, grpc_endpoint="localhost:1") as a:
        with pytest.raises(AuthorizerError, match="authorizer-proto 0.4.0"):
            a.create_client(
                t.CreateClientRequest(
                    name="x", allowed_scopes=["openid"], backchannel_token_delivery_mode="poll"
                )
            )
        with pytest.raises(AuthorizerError, match="authorizer-proto 0.4.0"):
            a.update_client(t.UpdateClientRequest(id="c1", backchannel_token_delivery_mode=""))


def test_delivery_mode_unset_is_never_refused():
    from authorizer import types as t
    from authorizer.ciba import check_delivery_mode_supported

    check_delivery_mode_supported("grpc", t.CreateClientRequest(name="x", allowed_scopes=["a"]))
    check_delivery_mode_supported(
        "graphql",
        t.CreateClientRequest(
            name="x", allowed_scopes=["a"], backchannel_token_delivery_mode="poll"
        ),
    )

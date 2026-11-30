"""Live CIBA tests (Authorizer 2.5.0+), opt-in with AUTHORIZER_TEST_CIBA=1.

The server must run with ``--enable-ciba`` (and an http loopback or https
``--url``). Approving needs a browser session on the server-rendered page,
which the server's own smoke test covers; here the SDK side is exercised: the
admin opt-in field and the backchannel request and poll states.
"""

from __future__ import annotations

import os
import uuid

import pytest

from authorizer import types as t
from authorizer.admin_client import AuthorizerAdminClient
from authorizer.client import AuthorizerClient
from authorizer.exceptions import AuthorizerError

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("AUTHORIZER_TEST_CIBA") != "1",
        reason="needs a server with --enable-ciba (AUTHORIZER_TEST_CIBA=1)",
    ),
]

URL = os.environ.get("AUTHORIZER_TEST_URL", "http://localhost:8091")
CLIENT_ID = os.environ.get("AUTHORIZER_TEST_CLIENT_ID", "test-client")
ADMIN_SECRET = os.environ.get("AUTHORIZER_ADMIN_SECRET", "admin")


# GraphQL only: REST and gRPC responses are decoded through the published
# authorizer-proto messages, which carry backchannel_token_delivery_mode from
# authorizer-proto 0.4.0. Add "rest" (and "grpc") once that is the minimum.
@pytest.mark.parametrize("protocol", ["graphql"])
def test_client_opt_in(protocol: str) -> None:
    with AuthorizerAdminClient(URL, ADMIN_SECRET, protocol=protocol) as admin:
        created = admin.create_client(
            t.CreateClientRequest(
                name=f"ciba-{protocol}",
                allowed_scopes=["openid"],
                backchannel_token_delivery_mode="poll",
            )
        )
        assert created.client.backchannel_token_delivery_mode == "poll"
        off = admin.update_client(
            t.UpdateClientRequest(id=created.client.id, backchannel_token_delivery_mode="")
        )
        assert not off.backchannel_token_delivery_mode


def test_request_and_poll() -> None:
    with AuthorizerAdminClient(URL, ADMIN_SECRET) as admin:
        created = admin.create_client(
            t.CreateClientRequest(
                name="py-payments-agent",
                allowed_scopes=["openid", "payments:write"],
                backchannel_token_delivery_mode="poll",
            )
        )
    email = f"py-ciba-{uuid.uuid4().hex[:10]}@authorizer.dev"
    with AuthorizerClient(CLIENT_ID, URL) as user:
        auth = user.signup(
            t.SignUpRequest(email=email, password="Test@12345", confirm_password="Test@12345")
        )
    assert auth.user is not None
    req = t.ApprovalRequest(
        scope="openid payments:write",
        login_hint=auth.user.id,
        binding_message="Pay $40 to Acme Corp",
        resource="https://api.example.com/payments",
        client_secret=created.client_secret,
    )
    with AuthorizerClient(created.client.client_id, URL) as agent:
        started = agent.request_approval(req)
        assert len(started.auth_req_id) == 43
        polled = agent.poll_approval(started.auth_req_id, client_secret=created.client_secret)
        assert polled.status == "pending"

        unknown = agent.request_approval(
            t.ApprovalRequest(**{**req.__dict__, "login_hint": str(uuid.uuid4())})
        )
        assert len(unknown.auth_req_id) == 43

        with pytest.raises(AuthorizerError) as e:
            agent.request_approval(
                t.ApprovalRequest(**{**req.__dict__, "binding_message": "x" * 65})
            )
        assert e.value.code == "invalid_binding_message"

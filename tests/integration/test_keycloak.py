# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""The gateway against a real Keycloak: user tokens, a tenant's service account, and the
gateway's own client-credentials login towards the upstream. Uses PostgreSQL and Redis
too when they are configured."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from redis.asyncio import Redis
from scripts.token_rejection import Keycloak, run_keycloak

from inference_gateway.app import create_app
from inference_gateway.devdb import app_url
from inference_gateway.fake_upstream import create_fake_upstream
from inference_gateway.settings import Settings
from tenant_guard.auth import JWKSCache, TokenPolicy, TokenValidator

from .conftest import KEYCLOAK_URL, OWNER_URL, REDIS_URL, Pg, needs_keycloak, needs_postgres

pytestmark = [pytest.mark.integration, needs_keycloak, needs_postgres]

CHAT = {"model": "fake-small", "messages": [{"role": "user", "content": "hello from a real token"}]}


@pytest.fixture
async def kc() -> AsyncIterator[Keycloak]:
    assert KEYCLOAK_URL
    keycloak = Keycloak(KEYCLOAK_URL, "admin", "admin")
    yield keycloak
    await keycloak.http.aclose()


@pytest.fixture
async def gateway(pg: Pg, kc: Keycloak) -> AsyncIterator[httpx.AsyncClient]:  # noqa: ARG001
    assert OWNER_URL
    issuer = kc.realm_url()
    upstream_validator = TokenValidator(
        TokenPolicy(issuer=issuer, audience="inference-upstream", tenant_claim=None, require_tenant=False),
        JWKSCache(issuer + "/protocol/openid-connect/certs"),
    )
    upstream = create_fake_upstream(upstream_validator, "upstream-invoke")
    settings = Settings(
        oidc_issuer=issuer,
        database_url=app_url(OWNER_URL),
        redis_url=None,
        upstream_url="http://upstream.test",
        upstream_token_url=issuer + "/protocol/openid-connect/token",
        upstream_client_id="gateway-service",
        upstream_client_secret="gateway-service-secret",
        rate_limit_capacity=100,
    )
    redis = Redis.from_url(REDIS_URL) if REDIS_URL else FakeAsyncRedis()
    app = create_app(settings, upstream_transport=httpx.ASGITransport(app=upstream), redis=redis)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gw.test") as client:
        yield client
    state = app.state.gateway
    await state.upstream.aclose()
    await redis.aclose()
    await state.engine.dispose()
    await upstream_validator.jwks.aclose()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_real_tokens_end_to_end(gateway: httpx.AsyncClient, kc: Keycloak) -> None:
    alice = bearer(await kc.user_token("alice"))  # acme, member
    response = await gateway.post("/v1/chat/completions", json=CHAT, headers=alice)
    assert response.status_code == 200, response.text  # the upstream accepted the gateway's service token

    service = bearer(
        await kc.token({"grant_type": "client_credentials"}, auth=("batch-acme", "batch-acme-secret"))
    )
    assert (await gateway.post("/v1/chat/completions", json=CHAT, headers=service)).status_code == 200

    arno = bearer(await kc.user_token("arno"))  # acme, admin
    records = (await gateway.get("/v1/usage", headers=arno)).json()["data"]
    assert {r["tenant_id"] for r in records} == {"acme"}
    assert {r["client_id"] for r in records} == {"tg-cli", "batch-acme"}

    bob = bearer(await kc.user_token("bob"))  # globex, member
    assert (await gateway.get("/v1/usage", headers=bob)).json()["data"] == []
    assert (await gateway.get(f"/v1/usage/{records[0]['id']}", headers=bob)).status_code == 404

    anna = bearer(await kc.user_token("anna"))  # acme, viewer
    assert (await gateway.post("/v1/chat/completions", json=CHAT, headers=anna)).status_code == 403


async def test_service_token_without_upstream_role_is_refused_by_the_upstream(kc: Keycloak) -> None:
    issuer = kc.realm_url()
    validator = TokenValidator(
        TokenPolicy(issuer=issuer, audience="inference-upstream", tenant_claim=None, require_tenant=False),
        JWKSCache(issuer + "/protocol/openid-connect/certs"),
    )
    upstream = create_fake_upstream(validator, "upstream-invoke")
    tenant_service = await kc.token(
        {"grant_type": "client_credentials"}, auth=("batch-acme", "batch-acme-secret")
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=upstream), base_url="http://u.test"
    ) as client:
        response = await client.post("/v1/chat/completions", json=CHAT, headers=bearer(tenant_service))
    assert response.status_code == 401  # wrong audience: tenant tokens are not for the upstream
    await validator.jwks.aclose()


async def test_token_rejection_experiment(kc: Keycloak) -> None:  # noqa: ARG001
    """Last on purpose: it rotates the realm's signing key."""
    assert KEYCLOAK_URL
    result = await run_keycloak(KEYCLOAK_URL, "admin", "admin")
    assert result["summary"]["accepted_but_should_not"] == 0
    assert result["summary"]["accepted"] == result["summary"]["should_accept"]

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

import asyncio

import httpx
import pytest

from tenant_guard.auth import ClientCredentials, TokenEndpointError, TokenValidator
from tenant_guard.testing import LocalIssuer, ManualClock


@pytest.fixture
def secret(issuer: LocalIssuer) -> str:
    return issuer.register_client("batch-job", tenant_id="acme", roles=["service"])


async def test_token_is_fetched_once_and_reused(
    issuer: LocalIssuer, idp_client: httpx.AsyncClient, secret: str, validator: TokenValidator
) -> None:
    auth = ClientCredentials(issuer.token_url, "batch-job", secret, http_client=idp_client)
    tokens = {await auth.get_token() for _ in range(20)}
    assert len(tokens) == 1
    assert issuer.token_requests == 1
    principal = await validator.validate(tokens.pop())
    assert principal.is_service_account
    assert principal.tenant_id == "acme"
    assert principal.roles == {"service"}
    assert principal.client_id == "batch-job"


async def test_concurrent_callers_share_one_fetch(
    issuer: LocalIssuer, idp_client: httpx.AsyncClient, secret: str
) -> None:
    auth = ClientCredentials(issuer.token_url, "batch-job", secret, http_client=idp_client)
    await asyncio.gather(*(auth.get_token() for _ in range(30)))
    assert issuer.token_requests == 1


async def test_refreshes_before_expiry(
    issuer: LocalIssuer, idp_client: httpx.AsyncClient, secret: str
) -> None:
    clock = ManualClock()
    auth = ClientCredentials(
        issuer.token_url, "batch-job", secret, http_client=idp_client, clock=clock, refresh_skew=30
    )
    await auth.get_token()
    clock.advance(300 - 31)
    await auth.get_token()
    assert issuer.token_requests == 1
    clock.advance(2)  # now inside the 30 s skew window
    await auth.get_token()
    assert issuer.token_requests == 2


async def test_wrong_secret(
    issuer: LocalIssuer,
    idp_client: httpx.AsyncClient,
    secret: str,  # noqa: ARG001
) -> None:
    auth = ClientCredentials(issuer.token_url, "batch-job", "wrong", http_client=idp_client)
    with pytest.raises(TokenEndpointError):
        await auth.get_token()


async def test_upstream_401_triggers_one_refetch_and_retry(
    issuer: LocalIssuer, idp_client: httpx.AsyncClient, secret: str
) -> None:
    seen: list[str] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["Authorization"])
        return httpx.Response(401 if len(seen) == 1 else 200, json={})

    auth = ClientCredentials(issuer.token_url, "batch-job", secret, http_client=idp_client)
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream), auth=auth) as client:
        response = await client.post("https://upstream.test/v1/chat/completions", json={})
    assert response.status_code == 200
    assert len(seen) == 2
    assert issuer.token_requests == 2


def test_sync_client_is_refused(issuer: LocalIssuer, secret: str) -> None:
    auth = ClientCredentials(issuer.token_url, "batch-job", secret, http_client=httpx.AsyncClient())
    transport = httpx.MockTransport(lambda _r: httpx.Response(200))
    with httpx.Client(transport=transport, auth=auth) as client, pytest.raises(RuntimeError):
        client.get("https://upstream.test/")

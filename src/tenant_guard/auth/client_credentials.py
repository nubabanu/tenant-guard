# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""OAuth2 client-credentials grant for service-to-service calls.

Use it as an ``httpx`` auth flow::

    auth = ClientCredentials(token_url, "gateway-service", secret)
    async with httpx.AsyncClient(base_url=upstream, auth=auth) as client:
        await client.post("/v1/chat/completions", json=...)

The token is fetched once, reused until shortly before it expires, and fetched again
once if the upstream answers 401 (for example after the identity provider revoked it).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncGenerator, Callable, Generator
from dataclasses import dataclass

import httpx


class TokenEndpointError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class _CachedToken:
    value: str
    expires_at: float


class ClientCredentials(httpx.Auth):
    def __init__(
        self,
        token_url: str,
        client_id: str,
        client_secret: str,
        *,
        scope: str | None = None,
        audience: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        refresh_skew: float = 30.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.token_url = token_url
        self.client_id = client_id
        self._client_secret = client_secret
        self.scope = scope
        self.audience = audience
        self._http = http_client or httpx.AsyncClient(timeout=5.0)
        self._owns_http = http_client is None
        self.refresh_skew = refresh_skew
        self._clock = clock
        self._token: _CachedToken | None = None
        self._lock = asyncio.Lock()
        self.fetch_count = 0

    def _valid(self, token: _CachedToken | None) -> bool:
        return token is not None and self._clock() < token.expires_at - self.refresh_skew

    async def get_token(self) -> str:
        token = self._token
        if token is not None and self._valid(token):
            return token.value
        async with self._lock:
            token = self._token
            if token is not None and self._valid(token):
                return token.value  # fetched by a concurrent caller
            token = await self._fetch()
            self._token = token
            return token.value

    def invalidate(self) -> None:
        self._token = None

    async def _fetch(self) -> _CachedToken:
        self.fetch_count += 1
        form = {"grant_type": "client_credentials"}
        if self.scope:
            form["scope"] = self.scope
        if self.audience:
            form["audience"] = self.audience
        response = await self._http.post(
            self.token_url,
            data=form,
            auth=httpx.BasicAuth(self.client_id, self._client_secret),  # client_secret_basic
            headers={"Accept": "application/json"},
        )
        if response.status_code != 200:
            raise TokenEndpointError(f"token endpoint answered {response.status_code}: {response.text[:200]}")
        body = response.json()
        access_token = body.get("access_token")
        if not isinstance(access_token, str):
            raise TokenEndpointError("token endpoint response has no access_token")
        expires_in = body.get("expires_in", 60)
        return _CachedToken(access_token, self._clock() + float(expires_in))

    def sync_auth_flow(self, _request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        raise RuntimeError("ClientCredentials only works with httpx.AsyncClient")

    async def async_auth_flow(self, request: httpx.Request) -> AsyncGenerator[httpx.Request, httpx.Response]:
        request.headers["Authorization"] = f"Bearer {await self.get_token()}"
        response = yield request
        if response.status_code == 401:
            self.invalidate()
            request.headers["Authorization"] = f"Bearer {await self.get_token()}"
            yield request

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

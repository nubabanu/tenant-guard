# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""HTTP client for the upstream inference server, logged in with client credentials."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx


class UpstreamError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


_PASS_THROUGH = frozenset({400, 404, 413, 422, 429})


def _client_status(upstream_status: int) -> int:
    """Client errors the caller can fix pass through; anything else is the gateway's problem (502).

    An upstream 401 means the *gateway's* service token was refused, which must not look
    to the caller as if *their* token was bad.
    """
    return upstream_status if upstream_status in _PASS_THROUGH else 502


class Upstream:
    def __init__(
        self,
        base_url: str,
        *,
        auth: httpx.Auth | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.client = httpx.AsyncClient(
            base_url=base_url,
            auth=auth,
            transport=transport,
            timeout=httpx.Timeout(timeout, connect=5.0),
        )

    async def complete(self, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        try:
            response = await self.client.post("/v1/chat/completions", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise UpstreamError(502, f"upstream unreachable: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            raise UpstreamError(
                _client_status(response.status_code), f"upstream answered {response.status_code}"
            )
        body: dict[str, Any] = response.json()
        return body

    @asynccontextmanager
    async def stream(self, payload: dict[str, Any], headers: dict[str, str]) -> AsyncIterator[httpx.Response]:
        try:
            async with self.client.stream(
                "POST", "/v1/chat/completions", json=payload, headers=headers
            ) as response:
                if response.status_code >= 400:
                    raise UpstreamError(
                        _client_status(response.status_code), f"upstream answered {response.status_code}"
                    )
                yield response
        except httpx.HTTPError as exc:
            raise UpstreamError(502, f"upstream unreachable: {type(exc).__name__}") from exc

    async def aclose(self) -> None:
        await self.client.aclose()

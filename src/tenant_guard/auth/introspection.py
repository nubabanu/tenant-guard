# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""RFC 7662 token introspection.

A local signature check cannot see a revocation. This client posts the access token to
an introspection endpoint and refuses it when the answer is not ``active: true``.
Point ``endpoint`` at the identity provider or at a test double. Redirects are not
followed, so the token is not sent on to another host.
"""

from __future__ import annotations

from collections.abc import Mapping

import httpx

from tenant_guard.errors import AuthenticationError, IdentityProviderUnavailable, RejectReason


class TokenIntrospector:
    def __init__(
        self,
        endpoint: str,
        *,
        client_id: str | None = None,
        client_secret: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.endpoint = endpoint
        self._client_id = client_id or None
        self._client_secret = client_secret or None
        self._http = http_client or httpx.AsyncClient(timeout=5.0)
        self._owns_http = http_client is None

    async def require_active(self, token: str) -> None:
        data = {"token": token, "token_type_hint": "access_token"}
        headers = {"Accept": "application/json"}
        try:
            if self._client_id and self._client_secret:
                response = await self._http.post(
                    self.endpoint,
                    data=data,
                    auth=httpx.BasicAuth(self._client_id, self._client_secret),
                    headers=headers,
                    follow_redirects=False,
                )
            else:
                response = await self._http.post(
                    self.endpoint,
                    data=data,
                    headers=headers,
                    follow_redirects=False,
                )
        except httpx.HTTPError as exc:
            raise _unavailable("introspection endpoint unreachable") from exc
        if response.status_code != 200:
            raise _unavailable(f"introspection endpoint answered {response.status_code}")
        try:
            body = response.json()
        except ValueError as exc:
            raise _unavailable("introspection endpoint returned invalid JSON") from exc
        if not isinstance(body, Mapping) or body.get("active") is not True:
            raise AuthenticationError(RejectReason.REVOKED, "token is inactive")

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()


def _unavailable(detail: str) -> IdentityProviderUnavailable:
    return IdentityProviderUnavailable(detail, reason=RejectReason.INTROSPECTION_UNAVAILABLE)

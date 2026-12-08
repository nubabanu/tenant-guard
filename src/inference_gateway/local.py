# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""The whole gateway in one process, for tests and the measurement scripts.

An in-process OIDC issuer stands in for Keycloak, the fake upstream is mounted through
an ASGI transport, and the database is whatever engine the caller passes (SQLite for
unit tests, PostgreSQL for the RLS experiments).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import httpx
from fastapi import FastAPI
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from inference_gateway.app import create_app
from inference_gateway.fake_upstream import create_fake_upstream
from inference_gateway.settings import Settings
from tenant_guard.auth import JWKSCache, TokenPolicy, TokenValidator
from tenant_guard.testing import LocalIssuer

UPSTREAM_AUDIENCE = "inference-upstream"
UPSTREAM_ROLE = "upstream-invoke"


@dataclass
class LocalStack:
    app: FastAPI
    upstream_app: FastAPI
    issuer: LocalIssuer
    engine: AsyncEngine
    _clients: list[httpx.AsyncClient] = field(default_factory=list)

    def token(self, tenant: str, *roles: str, sub: str | None = None, **claims: Any) -> str:
        """A user token. Roles go into the gateway's client roles, as Keycloak would put them."""
        return self.issuer.token(
            sub=sub or f"{tenant}-{'-'.join(roles) or 'noroles'}",
            tenant_id=tenant,
            client_roles={self.issuer.client_id: roles},
            **claims,
        )

    def client(self, token: str | None = None) -> httpx.AsyncClient:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, raise_app_exceptions=False),
            base_url="http://gateway.test",
            headers=headers,
        )
        self._clients.append(client)
        return client

    async def aclose(self) -> None:
        for client in self._clients:
            await client.aclose()
        state = self.app.state.gateway
        await state.upstream.aclose()
        if state.redis is not None:
            await state.redis.aclose()


def build_local_stack(
    engine: AsyncEngine,
    *,
    redis: Redis | None = None,
    app_filter: bool = True,
    rate_limit: tuple[float, float] = (1000.0, 1000.0),
    models: Iterable[str] = ("fake-small", "fake-large"),
    span_exporter: Any = None,
    issuer: LocalIssuer | None = None,
    jwks_ttl: float = 300.0,
    jwks_min_refresh: float = 10.0,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    introspection: bool = False,
) -> LocalStack:
    issuer = issuer or LocalIssuer()
    secret = issuer.register_client("gateway-service", roles=[UPSTREAM_ROLE], audience=[UPSTREAM_AUDIENCE])
    upstream_validator = TokenValidator(
        TokenPolicy(
            issuer=issuer.issuer, audience=UPSTREAM_AUDIENCE, tenant_claim=None, require_tenant=False
        ),
        JWKSCache(issuer.jwks_url, http_client=httpx.AsyncClient(transport=issuer.transport())),
    )
    upstream_app = create_fake_upstream(upstream_validator, UPSTREAM_ROLE)
    settings = Settings(
        oidc_issuer=issuer.issuer,
        oidc_audience=issuer.audience,
        oidc_role_client=issuer.client_id,
        upstream_url="http://upstream.test",
        upstream_token_url=issuer.token_url,
        upstream_client_id="gateway-service",
        upstream_client_secret=secret,
        redis_url=None,
        rate_limit_capacity=rate_limit[0],
        rate_limit_per_second=rate_limit[1],
        models=list(models),
        jwks_ttl_seconds=jwks_ttl,
        jwks_min_refresh_seconds=jwks_min_refresh,
        oidc_introspection_url=issuer.introspection_url if introspection else None,
    )
    app = create_app(
        settings,
        idp_transport=issuer.transport(),
        upstream_transport=upstream_transport or httpx.ASGITransport(app=upstream_app),
        redis=redis,
        engine=engine,
        app_filter=app_filter,
        span_exporter=span_exporter,
    )
    return LocalStack(app=app, upstream_app=upstream_app, issuer=issuer, engine=engine)

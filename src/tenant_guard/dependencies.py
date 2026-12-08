# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""FastAPI wiring: one ``TenantGuard`` per app, used through plain dependencies.

    guard = TenantGuard(validator, permissions, sessionmaker=maker, limiter=limiter)
    install(app, guard)

    @app.get("/v1/usage")
    async def usage(principal: Annotated[Principal, Depends(require("usage:read"))], db: TenantDB): ...

Order inside one request: bearer token -> signature and claims -> permission check
-> rate limit for the tenant -> database session bound to the tenant. FastAPI caches
``authenticate`` per request, so the token is validated once however many
dependencies ask for the principal.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Coroutine
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tenant_guard.auth.principal import Principal
from tenant_guard.auth.tokens import TokenValidator
from tenant_guard.errors import (
    AuthenticationError,
    CrossTenantWriteError,
    IdentityProviderUnavailable,
    PermissionDenied,
    RejectReason,
    TenantContextError,
)
from tenant_guard.ratelimit import RateDecision, TokenBucketLimiter
from tenant_guard.rbac import RolePermissions
from tenant_guard.tenancy.orm import tenant_session


class RateLimited(Exception):
    def __init__(self, decision: RateDecision) -> None:
        super().__init__("rate limit exceeded")
        self.decision = decision


@dataclass
class TenantGuard:
    validator: TokenValidator
    permissions: RolePermissions
    sessionmaker: async_sessionmaker[AsyncSession] | None = None
    limiter: TokenBucketLimiter | None = None
    app_filter: bool = True
    """Turn the ORM tenant filter off. Exists so experiments can show what RLS alone does."""
    on_reject: Callable[[str], None] | None = None
    """Called with a reason code for every refused request (for metrics)."""

    def _record(self, reason: str) -> None:
        if self.on_reject is not None:
            self.on_reject(reason)


def get_guard(request: Request) -> TenantGuard:
    guard = getattr(request.app.state, "tenant_guard", None)
    if not isinstance(guard, TenantGuard):
        raise RuntimeError("tenant_guard.install(app, guard) was not called")
    return guard


_bearer = HTTPBearer(auto_error=False)


async def authenticate(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Principal:
    guard = get_guard(request)
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        guard._record(RejectReason.MISSING_TOKEN.value)
        raise AuthenticationError(RejectReason.MISSING_TOKEN, "send 'Authorization: Bearer <token>'")
    try:
        principal = await guard.validator.validate(credentials.credentials)
    except AuthenticationError as exc:
        guard._record(exc.reason.value)
        raise
    request.state.principal = principal
    return principal


CurrentPrincipal = Annotated[Principal, Depends(authenticate)]


def require(*permissions: str) -> Callable[..., Coroutine[Any, Any, Principal]]:
    """Dependency that returns the principal if it holds every listed permission."""
    required = frozenset(permissions)

    async def dependency(request: Request, principal: CurrentPrincipal) -> Principal:
        guard = get_guard(request)
        try:
            guard.permissions.check(principal, required)
        except PermissionDenied:
            guard._record("forbidden")
            raise
        return principal

    dependency.__name__ = "require_" + "_".join(sorted(p.replace(":", "_") for p in required))
    return dependency


async def tenant_db(request: Request, principal: CurrentPrincipal) -> AsyncIterator[AsyncSession]:
    """A database session bound to the caller's tenant (app filter plus ``SET LOCAL``)."""
    guard = get_guard(request)
    if guard.sessionmaker is None:
        raise RuntimeError("TenantGuard has no sessionmaker")
    if principal.tenant_id is None:
        raise AuthenticationError(RejectReason.MISSING_TENANT, "this endpoint needs a tenant")
    async with tenant_session(
        guard.sessionmaker, principal.tenant_id, app_filter=guard.app_filter
    ) as session:
        yield session


TenantDB = Annotated[AsyncSession, Depends(tenant_db)]


def rate_limit(cost: float = 1.0) -> Callable[..., Coroutine[Any, Any, RateDecision | None]]:
    """Dependency that takes ``cost`` tokens from the caller's tenant bucket or answers 429."""

    async def dependency(
        request: Request, response: Response, principal: CurrentPrincipal
    ) -> RateDecision | None:
        guard = get_guard(request)
        if guard.limiter is None or principal.tenant_id is None:
            return None
        decision = await guard.limiter.take(principal.tenant_id, cost)
        if not decision.allowed:
            guard._record("rate_limited")
            raise RateLimited(decision)
        response.headers.update(decision.headers())
        return decision

    return dependency


def _error(
    status: int, kind: str, message: str, code: str, headers: dict[str, str] | None = None
) -> JSONResponse:
    # The OpenAI error shape, so OpenAI client libraries surface the message.
    body = {"error": {"message": message, "type": kind, "code": code, "param": None}}
    return JSONResponse(body, status_code=status, headers=headers)


async def _on_authentication_error(_request: Request, exc: Exception) -> Response:
    assert isinstance(exc, AuthenticationError)
    if isinstance(exc, IdentityProviderUnavailable):
        message = (
            "identity provider keys unavailable"
            if exc.reason is RejectReason.JWKS_UNAVAILABLE
            else "token introspection unavailable"
        )
        return _error(
            503,
            "service_unavailable",
            message,
            exc.reason.value,
            {"Retry-After": "5"},
        )
    challenge = f'Bearer error="invalid_token", error_description="{exc.reason.value}"'
    if exc.reason is RejectReason.MISSING_TOKEN:
        challenge = "Bearer"
    return _error(
        401,
        "authentication_error",
        f"invalid token: {exc.reason.value}",
        exc.reason.value,
        {"WWW-Authenticate": challenge},
    )


async def _on_permission_denied(_request: Request, exc: Exception) -> Response:
    assert isinstance(exc, PermissionDenied)
    return _error(
        403,
        "permission_error",
        str(exc),
        "insufficient_permission",
        {"WWW-Authenticate": 'Bearer error="insufficient_scope"'},
    )


async def _on_rate_limited(_request: Request, exc: Exception) -> Response:
    assert isinstance(exc, RateLimited)
    return _error(
        429, "rate_limit_error", "tenant rate limit exceeded", "rate_limited", exc.decision.headers()
    )


async def _on_cross_tenant_write(_request: Request, _exc: Exception) -> Response:
    return _error(403, "permission_error", "cross-tenant write refused", "cross_tenant_write")


async def _on_tenant_context(_request: Request, _exc: Exception) -> Response:
    return _error(500, "server_error", "tenant context missing", "tenant_context_missing")


def install(app: FastAPI, guard: TenantGuard) -> None:
    app.state.tenant_guard = guard
    app.add_exception_handler(AuthenticationError, _on_authentication_error)
    app.add_exception_handler(PermissionDenied, _on_permission_denied)
    app.add_exception_handler(RateLimited, _on_rate_limited)
    app.add_exception_handler(CrossTenantWriteError, _on_cross_tenant_write)
    app.add_exception_handler(TenantContextError, _on_tenant_context)

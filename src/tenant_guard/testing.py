# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""An in-process OIDC issuer for tests: RSA keys, a JWKS endpoint, a token endpoint,
and an introspection endpoint.

It speaks just enough of Keycloak's dialect (``realm_access``, ``resource_access``,
``typ: Bearer``, ``azp``) that the same validator settings work against it and
against a real Keycloak realm.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey


class ManualClock:
    """A clock that only moves when told to, for cache-expiry tests."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class _Key:
    kid: str
    private: RSAPrivateKey
    published: bool = True


@dataclass
class _Client:
    secret: str
    tenant_id: str | None
    roles: tuple[str, ...]
    audience: tuple[str, ...]


@dataclass
class LocalIssuer:
    issuer: str = "https://idp.test/realms/tenant-guard"
    audience: str = "inference-gateway"
    client_id: str = "inference-gateway"
    _keys: list[_Key] = field(default_factory=list)
    _clients: dict[str, _Client] = field(default_factory=dict)
    jwks_requests: int = 0
    token_requests: int = 0
    _revoked_tokens: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if not self._keys:
            self.rotate()

    # -- keys ---------------------------------------------------------------------------
    @property
    def active_kid(self) -> str:
        return self._keys[-1].kid

    def rotate(self) -> str:
        """Add a new signing key and sign with it from now on. The old key stays published."""
        key = _Key(kid=f"k-{uuid.uuid4().hex[:12]}", private=rsa.generate_private_key(65537, 2048))
        self._keys.append(key)
        return key.kid

    def retire(self, kid: str) -> None:
        """Stop publishing a key (the identity provider deleted it)."""
        for key in self._keys:
            if key.kid == kid:
                key.published = False

    def private_key(self, kid: str | None = None) -> RSAPrivateKey:
        kid = kid or self.active_kid
        return next(k.private for k in self._keys if k.kid == kid)

    def jwks(self) -> dict[str, Any]:
        keys = []
        for key in self._keys:
            if not key.published:
                continue
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.private.public_key()))
            jwk.update(kid=key.kid, use="sig", alg="RS256")
            keys.append(jwk)
        return {"keys": keys}

    # -- tokens -------------------------------------------------------------------------
    def claims(
        self,
        *,
        sub: str = "user-1",
        tenant_id: str | None = "acme",
        roles: Iterable[str] = (),
        client_roles: Mapping[str, Iterable[str]] | None = None,
        audience: str | list[str] | None = None,
        issuer: str | None = None,
        lifetime: float = 300.0,
        now: float | None = None,
        nbf: float | None = None,
        typ: str = "Bearer",
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = time.time() if now is None else now
        claims: dict[str, Any] = {
            "iss": issuer or self.issuer,
            "sub": sub,
            "aud": audience if audience is not None else self.audience,
            "exp": int(now + lifetime),
            "iat": int(now),
            "jti": uuid.uuid4().hex,
            "typ": typ,
            "azp": "test-client",
            "scope": "openid profile",
            "preferred_username": sub,
            "realm_access": {"roles": list(roles)},
        }
        if client_roles:
            claims["resource_access"] = {c: {"roles": list(r)} for c, r in client_roles.items()}
        if tenant_id is not None:
            claims["tenant_id"] = tenant_id
        if nbf is not None:
            claims["nbf"] = int(nbf)
        if extra:
            claims.update(extra)
        return claims

    def sign(
        self,
        claims: Mapping[str, Any],
        *,
        kid: str | None = None,
        key: RSAPrivateKey | None = None,
        headers: Mapping[str, Any] | None = None,
    ) -> str:
        kid = kid or self.active_kid
        if key is None:
            # An unknown kid is still signed with a real key, so only the kid is wrong.
            known = {k.kid for k in self._keys}
            key = self.private_key(kid if kid in known else None)
        return jwt.encode(
            dict(claims),
            key,
            algorithm="RS256",
            headers={"kid": kid, **(headers or {})},
        )

    def token(self, **claim_options: Any) -> str:
        return self.sign(self.claims(**claim_options))

    def revoke(self, token: str) -> None:
        """Mark a token inactive at the introspection endpoint."""
        self._revoked_tokens.add(token)

    # -- client credentials ---------------------------------------------------------------
    def register_client(
        self,
        client_id: str,
        *,
        tenant_id: str | None = None,
        roles: Iterable[str] = (),
        audience: Iterable[str] = (),
    ) -> str:
        secret = secrets.token_urlsafe(24)
        self._clients[client_id] = _Client(
            secret, tenant_id, tuple(roles), tuple(audience) or (self.audience,)
        )
        return secret

    # -- HTTP -----------------------------------------------------------------------------
    @property
    def jwks_url(self) -> str:
        return self.issuer + "/protocol/openid-connect/certs"

    @property
    def token_url(self) -> str:
        return self.issuer + "/protocol/openid-connect/token"

    @property
    def introspection_url(self) -> str:
        return self.issuer + "/protocol/openid-connect/token/introspect"

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == self.jwks_url:
            self.jwks_requests += 1
            return httpx.Response(200, json=self.jwks())
        if url == self.issuer + "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": self.issuer,
                    "jwks_uri": self.jwks_url,
                    "token_endpoint": self.token_url,
                    "introspection_endpoint": self.introspection_url,
                },
            )
        if url == self.introspection_url and request.method == "POST":
            return self._introspect(request)
        if url == self.token_url and request.method == "POST":
            return self._token_endpoint(request)
        return httpx.Response(404)

    def _introspect(self, request: httpx.Request) -> httpx.Response:
        form = dict(httpx.QueryParams(request.content.decode()))
        token = form.get("token", "")
        return httpx.Response(200, json={"active": bool(token) and token not in self._revoked_tokens})

    def _token_endpoint(self, request: httpx.Request) -> httpx.Response:
        self.token_requests += 1
        form = dict(httpx.QueryParams(request.content.decode()))
        if form.get("grant_type") != "client_credentials":
            return httpx.Response(400, json={"error": "unsupported_grant_type"})
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return httpx.Response(401, json={"error": "invalid_client"})
        client_id, _, secret = base64.b64decode(auth[6:]).decode().partition(":")
        client = self._clients.get(client_id)
        if client is None or not secrets.compare_digest(client.secret, secret):
            return httpx.Response(401, json={"error": "invalid_client"})
        claims = self.claims(
            sub=f"service-account-{client_id}",
            tenant_id=client.tenant_id,
            roles=client.roles,
            audience=list(client.audience) if len(client.audience) > 1 else client.audience[0],
            lifetime=300,
            extra={"azp": client_id, "preferred_username": f"service-account-{client_id}"},
        )
        return httpx.Response(
            200, json={"access_token": self.sign(claims), "token_type": "Bearer", "expires_in": 300}
        )

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

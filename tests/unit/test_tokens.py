# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tenant_guard.auth import JWKSCache, TokenIntrospector, TokenPolicy, TokenValidator, extract_tenant
from tenant_guard.errors import AuthenticationError, IdentityProviderUnavailable, RejectReason
from tenant_guard.testing import LocalIssuer, ManualClock


async def reason(validator: TokenValidator, token: str) -> RejectReason:
    with pytest.raises(AuthenticationError) as info:
        await validator.validate(token)
    return info.value.reason


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


async def test_valid_token_builds_principal(issuer: LocalIssuer, validator: TokenValidator) -> None:
    token = issuer.token(
        sub="alice",
        tenant_id="acme",
        roles=["member"],
        client_roles={issuer.client_id: ["admin"], "other-client": ["ignored"]},
    )
    principal = await validator.validate(token)
    assert principal.subject == "alice"
    assert principal.tenant_id == "acme"
    assert principal.roles == {"member", "admin"}
    assert principal.scopes == {"openid", "profile"}


async def test_expired_token(issuer: LocalIssuer, validator: TokenValidator) -> None:
    token = issuer.token(now=time.time() - 400, lifetime=300)  # expired 100 s ago, leeway is 30 s
    assert await reason(validator, token) is RejectReason.EXPIRED


async def test_expiry_within_leeway_is_accepted(issuer: LocalIssuer, validator: TokenValidator) -> None:
    token = issuer.token(now=time.time() - 310, lifetime=300)  # expired 10 s ago
    assert (await validator.validate(token)).tenant_id == "acme"


async def test_not_yet_valid(issuer: LocalIssuer, validator: TokenValidator) -> None:
    token = issuer.token(nbf=time.time() + 600)
    assert await reason(validator, token) is RejectReason.NOT_YET_VALID


async def test_issued_in_the_future(issuer: LocalIssuer, validator: TokenValidator) -> None:
    token = issuer.token(now=time.time() + 600)
    assert await reason(validator, token) is RejectReason.NOT_YET_VALID


async def test_wrong_audience(issuer: LocalIssuer, validator: TokenValidator) -> None:
    assert await reason(validator, issuer.token(audience="some-other-api")) is RejectReason.BAD_AUDIENCE


async def test_audience_list_containing_ours(issuer: LocalIssuer, validator: TokenValidator) -> None:
    token = issuer.token(audience=["account", issuer.audience])
    assert (await validator.validate(token)).subject == "user-1"


async def test_wrong_issuer(issuer: LocalIssuer, validator: TokenValidator) -> None:
    token = issuer.token(issuer="https://idp.test/realms/another-realm")
    assert await reason(validator, token) is RejectReason.BAD_ISSUER


async def test_unknown_key_id(issuer: LocalIssuer, validator: TokenValidator) -> None:
    stranger = rsa.generate_private_key(65537, 2048)
    token = issuer.sign(issuer.claims(), kid="not-a-real-kid", key=stranger)
    assert await reason(validator, token) is RejectReason.UNKNOWN_KEY


async def test_known_kid_but_different_key_fails_signature(
    issuer: LocalIssuer, validator: TokenValidator
) -> None:
    stranger = rsa.generate_private_key(65537, 2048)
    token = issuer.sign(issuer.claims(), kid=issuer.active_kid, key=stranger)
    assert await reason(validator, token) is RejectReason.BAD_SIGNATURE


async def test_tampered_signature(issuer: LocalIssuer, validator: TokenValidator) -> None:
    head, payload, sig = issuer.token().split(".")
    raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
    raw[10] ^= 0xFF
    assert await reason(validator, f"{head}.{payload}.{b64(bytes(raw))}") is RejectReason.BAD_SIGNATURE


async def test_tampered_payload_tenant_switch(issuer: LocalIssuer, validator: TokenValidator) -> None:
    head, payload, sig = issuer.token(tenant_id="acme").split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["tenant_id"] = "globex"
    forged = f"{head}.{b64(json.dumps(claims).encode())}.{sig}"
    assert await reason(validator, forged) is RejectReason.BAD_SIGNATURE


async def test_alg_none(issuer: LocalIssuer, validator: TokenValidator) -> None:
    head = b64(json.dumps({"alg": "none", "kid": issuer.active_kid, "typ": "JWT"}).encode())
    body = b64(json.dumps(issuer.claims()).encode())
    assert await reason(validator, f"{head}.{body}.") is RejectReason.UNSUPPORTED_ALGORITHM


async def test_hs256_with_public_key_as_secret(issuer: LocalIssuer, validator: TokenValidator) -> None:
    public_pem = (
        issuer.private_key()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    head = b64(json.dumps({"alg": "HS256", "kid": issuer.active_kid, "typ": "JWT"}).encode())
    body = b64(json.dumps(issuer.claims()).encode())
    sig = hmac.new(public_pem, f"{head}.{body}".encode(), hashlib.sha256).digest()
    assert await reason(validator, f"{head}.{body}.{b64(sig)}") is RejectReason.UNSUPPORTED_ALGORITHM


async def test_missing_exp(issuer: LocalIssuer, validator: TokenValidator) -> None:
    claims = issuer.claims()
    del claims["exp"]
    assert await reason(validator, issuer.sign(claims)) is RejectReason.MISSING_CLAIM


async def test_missing_tenant(issuer: LocalIssuer, validator: TokenValidator) -> None:
    assert await reason(validator, issuer.token(tenant_id=None)) is RejectReason.MISSING_TENANT


@pytest.mark.parametrize("bad", ["", " acme", "acme;drop", "a" * 64, "../etc"])
async def test_malformed_tenant(issuer: LocalIssuer, validator: TokenValidator, bad: str) -> None:
    assert await reason(validator, issuer.token(tenant_id=bad)) is RejectReason.MISSING_TENANT


async def test_id_token_is_not_an_access_token(issuer: LocalIssuer, validator: TokenValidator) -> None:
    assert await reason(validator, issuer.token(typ="ID")) is RejectReason.BAD_TOKEN_TYPE


async def test_garbage(validator: TokenValidator) -> None:
    assert await reason(validator, "not.a.jwt") is RejectReason.MALFORMED
    assert await reason(validator, "x") is RejectReason.MALFORMED


async def test_key_rotation_new_key_accepted_without_restart(
    issuer: LocalIssuer, validator: TokenValidator, clock: ManualClock
) -> None:
    await validator.validate(issuer.token())
    assert validator.jwks.fetch_count == 1
    clock.advance(validator.jwks.min_refresh_interval)
    issuer.rotate()
    principal = await validator.validate(issuer.token())  # unknown kid -> one refresh -> accepted
    assert principal.tenant_id == "acme"
    assert validator.jwks.fetch_count == 2


async def test_key_rotation_retired_key_rejected_after_refresh(
    issuer: LocalIssuer, validator: TokenValidator, clock: ManualClock
) -> None:
    old_kid = issuer.active_kid
    old_token = issuer.token()
    await validator.validate(old_token)
    issuer.rotate()
    issuer.retire(old_kid)
    clock.advance(validator.jwks.ttl + 1)
    assert await reason(validator, old_token) is RejectReason.UNKNOWN_KEY


async def test_introspection_accepts_active_token_and_rejects_revoked(
    issuer: LocalIssuer, policy: TokenPolicy, clock: ManualClock, idp_client: httpx.AsyncClient
) -> None:
    endpoint = "https://double.test/introspect"
    revoked: set[str] = set()
    calls = 0

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert str(request.url) == endpoint
        assert request.method == "POST"
        assert request.headers["authorization"].startswith("Basic ")
        form = dict(httpx.QueryParams(request.content.decode()))
        assert form.get("token_type_hint") == "access_token"
        presented = form.get("token", "")
        return httpx.Response(200, json={"active": presented not in revoked})

    jwks = JWKSCache(issuer.jwks_url, http_client=idp_client, clock=clock)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as http:
        validator = TokenValidator(
            policy,
            jwks,
            introspection=TokenIntrospector(
                endpoint,
                client_id="inference-gateway",
                client_secret="test-introspect-secret",
                http_client=http,
            ),
        )
        active = issuer.token(sub="alice", tenant_id="acme")
        assert (await validator.validate(active)).subject == "alice"
        revoked.add(active)
        assert await reason(validator, active) is RejectReason.REVOKED
        assert (await validator.validate(issuer.token(sub="bob", tenant_id="acme"))).subject == "bob"
        assert await reason(validator, "not.a.jwt") is RejectReason.MALFORMED
    assert calls == 3  # the malformed token never reaches the double


async def test_introspection_outage_fails_closed(
    issuer: LocalIssuer, policy: TokenPolicy, clock: ManualClock, idp_client: httpx.AsyncClient
) -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    jwks = JWKSCache(issuer.jwks_url, http_client=idp_client, clock=clock)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as http:
        validator = TokenValidator(
            policy,
            jwks,
            introspection=TokenIntrospector("https://double.test/introspect", http_client=http),
        )
        with pytest.raises(IdentityProviderUnavailable) as info:
            await validator.validate(issuer.token())
    assert info.value.reason is RejectReason.INTROSPECTION_UNAVAILABLE


async def test_introspection_does_not_follow_redirects(
    issuer: LocalIssuer, policy: TokenPolicy, clock: ManualClock, idp_client: httpx.AsyncClient
) -> None:
    endpoint = "https://double.test/introspect"
    redirect_target = "https://redirected.test/steal"
    seen_urls: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        if str(request.url) == endpoint:
            return httpx.Response(302, headers={"Location": redirect_target})
        return httpx.Response(200, json={"active": True})

    jwks = JWKSCache(issuer.jwks_url, http_client=idp_client, clock=clock)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle), follow_redirects=True) as http:
        validator = TokenValidator(
            policy,
            jwks,
            introspection=TokenIntrospector(endpoint, http_client=http),
        )
        with pytest.raises(IdentityProviderUnavailable) as info:
            await validator.validate(issuer.token())
    assert info.value.reason is RejectReason.INTROSPECTION_UNAVAILABLE
    assert seen_urls == [endpoint]


async def test_introspection_invalid_json_fails_closed(
    issuer: LocalIssuer, policy: TokenPolicy, clock: ManualClock, idp_client: httpx.AsyncClient
) -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json", headers={"Content-Type": "application/json"})

    jwks = JWKSCache(issuer.jwks_url, http_client=idp_client, clock=clock)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as http:
        validator = TokenValidator(
            policy,
            jwks,
            introspection=TokenIntrospector("https://double.test/introspect", http_client=http),
        )
        with pytest.raises(IdentityProviderUnavailable) as info:
            await validator.validate(issuer.token())
    assert info.value.reason is RejectReason.INTROSPECTION_UNAVAILABLE


@pytest.mark.parametrize(
    "payload",
    [{"active": 1}, {"active": "true"}, {}],
    ids=["int-one", "str-true", "missing-active"],
)
async def test_introspection_requires_boolean_true_active(
    issuer: LocalIssuer,
    policy: TokenPolicy,
    clock: ManualClock,
    idp_client: httpx.AsyncClient,
    payload: dict[str, object],
) -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    jwks = JWKSCache(issuer.jwks_url, http_client=idp_client, clock=clock)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as http:
        validator = TokenValidator(
            policy,
            jwks,
            introspection=TokenIntrospector("https://double.test/introspect", http_client=http),
        )
        assert await reason(validator, issuer.token()) is RejectReason.REVOKED


def test_extract_tenant_from_keycloak_organization_claim() -> None:
    assert extract_tenant({"organization": ["acme"]}, "organization") == "acme"
    assert extract_tenant({"organization": {"acme": {"id": "1"}}}, "organization") == "acme"
    assert extract_tenant({"organization": ["acme", "globex"]}, "organization") is None
    assert extract_tenant({"org": {"id": "acme"}}, "org.id") == "acme"
    assert extract_tenant({}, "tenant_id") is None


def test_pyjwt_refuses_to_sign_hs256_with_a_pem_key(issuer: LocalIssuer) -> None:
    # Defence in depth: even if HS256 were allowed, PyJWT refuses PEM keys as HMAC secrets.
    pem = (
        issuer.private_key()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"a": 1}, pem, algorithm="HS256")

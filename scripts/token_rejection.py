# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Result 2: every bad token is refused, every good one accepted.

Each case sends one request to the gateway's ``GET /v1/models`` (needs a valid token and
the ``models:read`` permission) and records the HTTP status and the reason code.

Two sources of tokens:

* ``local``: an in-process issuer, which can forge any token shape (alg=none, HS256 with
  the public key, missing claims, ...).
* ``keycloak``: real tokens from a Keycloak with ``keycloak/realm-*.json`` imported,
  including a real key rotation through the Keycloak admin API.

    python -m scripts.token_rejection local
    python -m scripts.token_rejection keycloak --keycloak-url http://localhost:8080
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import platform
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import create_async_engine

from inference_gateway.app import create_app
from inference_gateway.local import build_local_stack
from inference_gateway.settings import Settings
from tenant_guard.testing import LocalIssuer

PROBE = "/v1/models"


@dataclass
class Case:
    name: str
    expect: str  # "accept" or "reject"
    status: int
    code: str | None
    note: str = ""

    @property
    def accepted(self) -> bool:
        return self.status == 200

    @property
    def as_expected(self) -> bool:
        return self.accepted == (self.expect == "accept")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def flip_signature(token: str) -> str:
    head, body, sig = token.split(".")
    raw = bytearray(unb64(sig))
    raw[len(raw) // 2] ^= 0x01
    return f"{head}.{body}.{b64(bytes(raw))}"


def switch_tenant(token: str, tenant: str) -> str:
    head, body, sig = token.split(".")
    claims = json.loads(unb64(body))
    claims["tenant_id"] = tenant
    return f"{head}.{b64(json.dumps(claims).encode())}.{sig}"


def alg_none(token: str) -> str:
    _, body, _ = token.split(".")
    header = jwt.get_unverified_header(token)
    return f"{b64(json.dumps({**header, 'alg': 'none'}).encode())}.{body}."


def hs256_with_public_key(token: str, public_key: RSAPublicKey) -> str:
    _, body, _ = token.split(".")
    header = {**jwt.get_unverified_header(token), "alg": "HS256"}
    head = b64(json.dumps(header).encode())
    pem = public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return f"{head}.{body}.{b64(hmac.new(pem, f'{head}.{body}'.encode(), hashlib.sha256).digest())}"


def resign_with_stranger_key(token: str) -> str:
    claims = jwt.decode(token, options={"verify_signature": False})
    stranger = rsa.generate_private_key(65537, 2048)
    return jwt.encode(claims, stranger, algorithm="RS256", headers={"kid": "not-in-the-jwks"})


class Probe:
    def __init__(self, app: FastAPI) -> None:
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://gateway.test"
        )
        self.cases: list[Case] = []

    async def check(self, name: str, token: str | None, expect: str, note: str = "") -> Case:
        headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
        response = await self.client.get(PROBE, headers=headers)
        code = None
        if response.status_code != 200:
            code = response.json().get("error", {}).get("code")
        case = Case(name, expect, response.status_code, code, note)
        self.cases.append(case)
        return case

    def summary(self) -> dict[str, Any]:
        bad = [c for c in self.cases if c.expect == "reject"]
        good = [c for c in self.cases if c.expect == "accept"]
        return {
            "should_reject": len(bad),
            "rejected": sum(not c.accepted for c in bad),
            "accepted_but_should_not": sum(c.accepted for c in bad),
            "should_accept": len(good),
            "accepted": sum(c.accepted for c in good),
            "all_as_expected": all(c.as_expected for c in self.cases),
        }

    def result(self, **extra: Any) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "cases": [
                {**asdict(c), "accepted": c.accepted, "as_expected": c.as_expected} for c in self.cases
            ],
            **extra,
        }


# -- local issuer ----------------------------------------------------------------------------
async def run_local() -> dict[str, Any]:
    issuer = LocalIssuer()
    # ttl 0.5 s and no refresh guard, so the rotation cases do not have to wait
    stack = build_local_stack(
        create_async_engine("sqlite+aiosqlite://"), issuer=issuer, jwks_ttl=0.5, jwks_min_refresh=0.0
    )
    probe = Probe(stack.app)

    def tok(**kw: Any) -> str:
        return stack.token("acme", "viewer", **kw)

    now = time.time()
    await probe.check("valid token (control)", tok(), "accept")
    await probe.check("expired 5 minutes ago", tok(now=now - 600, lifetime=300), "reject")
    await probe.check("not valid before +10 minutes (nbf)", tok(nbf=now + 600), "reject")
    await probe.check("issued 10 minutes in the future (iat)", tok(now=now + 600), "reject")
    await probe.check("wrong audience", tok(audience="another-api"), "reject")
    await probe.check("wrong issuer", tok(issuer="https://idp.test/realms/another-realm"), "reject")
    await probe.check("unknown key id", resign_with_stranger_key(tok()), "reject")
    forged = issuer.sign(
        issuer.claims(tenant_id="acme", client_roles={issuer.client_id: ["admin"]}),
        kid=issuer.active_kid,
        key=rsa.generate_private_key(65537, 2048),
    )
    await probe.check("known key id, signed by another key", forged, "reject")
    await probe.check("tampered signature", flip_signature(tok()), "reject")
    await probe.check("tampered payload (tenant switched)", switch_tenant(tok(), "globex"), "reject")
    await probe.check("alg=none", alg_none(tok()), "reject")
    await probe.check(
        "HS256 signed with the RSA public key",
        hs256_with_public_key(tok(), issuer.private_key().public_key()),
        "reject",
    )
    claims = issuer.claims(tenant_id="acme", client_roles={issuer.client_id: ["viewer"]})
    del claims["exp"]
    await probe.check("no exp claim", issuer.sign(claims), "reject")
    await probe.check(
        "no tenant claim", issuer.token(client_roles={issuer.client_id: ["viewer"]}, tenant_id=None), "reject"
    )
    await probe.check(
        "malformed tenant claim",
        issuer.token(client_roles={issuer.client_id: ["viewer"]}, tenant_id="acme' OR '1'='1"),
        "reject",
    )
    await probe.check("ID token used as access token (typ=ID)", tok(typ="ID"), "reject")
    await probe.check("valid token, missing role", stack.token("acme"), "reject", "403 expected")
    await probe.check("no token", None, "reject")
    await probe.check("garbage", "definitely-not-a-jwt", "reject")

    # Key rotation, as an identity provider does it: publish a new key and sign with it,
    # keep the old one published for a while, then remove it.
    old_token = tok()
    old_kid = issuer.active_kid
    issuer.rotate()
    await probe.check(
        "rotation: token signed with the new key (control)",
        tok(),
        "accept",
        "unknown kid triggers one JWKS refresh; no restart",
    )
    await probe.check("rotation: old key still published (control)", old_token, "accept")
    issuer.retire(old_kid)
    await asyncio.sleep(0.6)  # past the cache TTL
    await probe.check("rotation: old key retired, cache refreshed", old_token, "reject")

    await probe.client.aclose()
    await stack.aclose()
    return probe.result(issuer="in-process LocalIssuer (RS256, 2048-bit keys)")


# -- real Keycloak ---------------------------------------------------------------------------
class Keycloak:
    def __init__(self, base: str, admin_user: str, admin_password: str) -> None:
        self.base = base.rstrip("/")
        self.http = httpx.AsyncClient(timeout=10)
        self.admin_user, self.admin_password = admin_user, admin_password

    def realm_url(self, realm: str = "tenant-guard") -> str:
        return f"{self.base}/realms/{realm}"

    async def token(
        self,
        data: dict[str, str],
        realm: str = "tenant-guard",
        auth: tuple[str, str] | None = None,
        field: str = "access_token",
    ) -> str:
        response = await self.http.post(
            f"{self.realm_url(realm)}/protocol/openid-connect/token",
            data=data,
            auth=httpx.BasicAuth(*auth) if auth else httpx.USE_CLIENT_DEFAULT,
        )
        response.raise_for_status()
        value: str = response.json()[field]
        return value

    async def user_token(
        self,
        username: str,
        client: str = "tg-cli",
        realm: str = "tenant-guard",
        scope: str | None = None,
        field: str = "access_token",
    ) -> str:
        data = {
            "grant_type": "password",
            "client_id": client,
            "username": username,
            "password": "test-password",
        }
        if scope:
            data["scope"] = scope
        return await self.token(data, realm, field=field)

    async def admin(self) -> dict[str, str]:
        token = await self.token(
            {
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": self.admin_user,
                "password": self.admin_password,
            },
            realm="master",
        )
        return {"Authorization": f"Bearer {token}"}

    async def rotate(self) -> tuple[str, str]:
        """Add a new RSA key with higher priority and make the current one passive."""
        headers = await self.admin()
        admin = f"{self.base}/admin/realms/tenant-guard"
        keys = (await self.http.get(f"{admin}/keys", headers=headers)).json()
        old_kid = keys["active"]["RS256"]
        old = next(k for k in keys["keys"] if k["kid"] == old_kid)
        component = (await self.http.get(f"{admin}/components/{old['providerId']}", headers=headers)).json()
        new = {
            "name": f"rsa-rotated-{int(time.time())}",
            "providerId": "rsa-generated",
            "providerType": "org.keycloak.keys.KeyProvider",
            "parentId": component["parentId"],
            "config": {
                "priority": [str(int(old.get("providerPriority", 100)) + 100)],
                "keySize": ["2048"],
                "active": ["true"],
                "enabled": ["true"],
                "algorithm": ["RS256"],
            },
        }
        (await self.http.post(f"{admin}/components", json=new, headers=headers)).raise_for_status()
        component["config"]["active"] = ["false"]
        (
            await self.http.put(f"{admin}/components/{component['id']}", json=component, headers=headers)
        ).raise_for_status()
        self._retired_component = component["id"]
        new_kid = (await self.http.get(f"{admin}/keys", headers=headers)).json()["active"]["RS256"]
        return old_kid, new_kid

    async def delete_retired_key(self) -> None:
        headers = await self.admin()
        (
            await self.http.delete(
                f"{self.base}/admin/realms/tenant-guard/components/{self._retired_component}", headers=headers
            )
        ).raise_for_status()

    async def public_key(self) -> RSAPublicKey:
        jwks = (await self.http.get(f"{self.realm_url()}/protocol/openid-connect/certs")).json()
        key = next(k for k in jwks["keys"] if k.get("use") == "sig" and k["kty"] == "RSA")
        public = jwt.PyJWK(key).key
        assert isinstance(public, RSAPublicKey)
        return public


async def run_keycloak(base: str, admin_user: str, admin_password: str) -> dict[str, Any]:
    kc = Keycloak(base, admin_user, admin_password)
    settings = Settings(
        oidc_issuer=kc.realm_url(),
        oidc_audience="inference-gateway",
        oidc_role_client="inference-gateway",
        jwks_ttl_seconds=2.0,  # short, so the experiment sees a retired key disappear quickly
        jwks_min_refresh_seconds=1.0,
        token_leeway_seconds=5.0,
        redis_url=None,
        database_url="sqlite+aiosqlite://",
    )
    app = create_app(settings, engine=create_async_engine("sqlite+aiosqlite://"))  # the probe needs no DB
    probe = Probe(app)

    short = await kc.user_token("anna", client="tg-short")  # 2 s lifetime
    await probe.check("valid user token, viewer (control)", await kc.user_token("anna"), "accept")
    await probe.check("valid user token, member (control)", await kc.user_token("alice"), "accept")
    service = await kc.token({"grant_type": "client_credentials"}, auth=("batch-acme", "batch-acme-secret"))
    await probe.check("client-credentials token of a tenant service (control)", service, "accept")

    alice = await kc.user_token("alice")
    await probe.check(
        "wrong audience (token for another API)", await kc.user_token("alice", client="tg-otherapi"), "reject"
    )
    await probe.check(
        "wrong issuer (token from another realm)", await kc.user_token("eve", realm="other-realm"), "reject"
    )
    await probe.check(
        "unknown key id (re-signed with a key not in the JWKS)", resign_with_stranger_key(alice), "reject"
    )
    await probe.check("tampered signature", flip_signature(alice), "reject")
    await probe.check("tampered payload (tenant switched)", switch_tenant(alice, "globex"), "reject")
    await probe.check("alg=none", alg_none(alice), "reject")
    await probe.check(
        "HS256 signed with the realm's public key",
        hs256_with_public_key(alice, await kc.public_key()),
        "reject",
    )
    id_token = await kc.user_token("alice", scope="openid", field="id_token")
    await probe.check("ID token used as access token", id_token, "reject")
    await probe.check("user without tenant attribute", await kc.user_token("nora"), "reject")
    await probe.check("valid token, user without role", await kc.user_token("rolf"), "reject", "403 expected")
    await probe.check("no token", None, "reject")

    expires = jwt.decode(short, options={"verify_signature": False})["exp"]
    await asyncio.sleep(max(0.0, expires + settings.token_leeway_seconds + 1 - time.time()))
    await probe.check("expired (2 s lifetime, checked after expiry + 5 s leeway)", short, "reject")

    before_rotation = await kc.user_token("alice")
    old_kid, new_kid = await kc.rotate()
    await asyncio.sleep(settings.jwks_min_refresh_seconds + 0.1)
    after_rotation = await kc.user_token("alice")
    assert jwt.get_unverified_header(after_rotation)["kid"] == new_kid != old_kid
    await probe.check(
        "rotation: token signed with the new key (control)",
        after_rotation,
        "accept",
        "unknown kid triggers one JWKS refresh; no restart",
    )
    await probe.check("rotation: old key passive, still published (control)", before_rotation, "accept")
    await kc.delete_retired_key()
    await asyncio.sleep(settings.jwks_ttl_seconds + 0.5)
    await probe.check("rotation: old key deleted, cache expired", before_rotation, "reject")

    server = (await kc.http.get(f"{kc.base}/admin/serverinfo", headers=await kc.admin())).json()
    await probe.client.aclose()
    await kc.http.aclose()
    return probe.result(
        issuer=f"Keycloak {server['systemInfo']['version']} at {base}",
        rotated_kids={"old": old_kid, "new": new_kid},
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mode", choices=["local", "keycloak"])
    parser.add_argument("--keycloak-url", default=os.environ.get("TG_KEYCLOAK_URL", "http://localhost:8080"))
    parser.add_argument("--admin-user", default=os.environ.get("TG_KEYCLOAK_ADMIN", "admin"))
    parser.add_argument("--admin-password", default=os.environ.get("TG_KEYCLOAK_ADMIN_PASSWORD", "admin"))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.mode == "local":
        cases = asyncio.run(run_local())
    else:
        cases = asyncio.run(run_keycloak(args.keycloak_url, args.admin_user, args.admin_password))
    result: dict[str, Any] = {
        "what": "gateway answer to each token: 200 accepted, 401/403 rejected",
        "generated_by": f"scripts/token_rejection.py {args.mode}",
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "ci_run": os.environ.get("CI_RUN_URL"),
        },
        **cases,
    }
    out = args.out or Path(f"results/token_rejection_{args.mode}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    for case in result["cases"]:
        mark = "ok " if case["as_expected"] else "BAD"
        print(f"{mark} {case['expect']:6} {case['status']} {case['code'] or '':24} {case['name']}")
    print(json.dumps(result["summary"]))


if __name__ == "__main__":
    main()

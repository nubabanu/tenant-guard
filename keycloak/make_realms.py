# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Writes the Keycloak realm imports used by the integration tests and the token experiment.

    python keycloak/make_realms.py

Everything here is for test environments: passwords and client secrets are fixed and public.

* ``tenant-guard``: the realm the gateway trusts. Users carry a ``tenant_id`` attribute that
  only admins can edit (otherwise a user could move themselves into another tenant), and
  client roles of the ``inference-gateway`` client.
* ``other-realm``: a second issuer with its own keys, for the wrong-issuer case.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
PASSWORD = "test-password"


def _token_claims() -> dict[str, str]:
    return {
        "access.token.claim": "true",
        "id.token.claim": "false",
        "userinfo.token.claim": "false",
        "introspection.token.claim": "true",
    }


def audience(client: str | None = None, custom: str | None = None) -> dict[str, Any]:
    config = _token_claims()
    if client:
        config["included.client.audience"] = client
    if custom:
        config["included.custom.audience"] = custom
    return {
        "name": f"audience-{client or custom}",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": config,
    }


def tenant_from_attribute() -> dict[str, Any]:
    return {
        "name": "tenant",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            **_token_claims(),
            "user.attribute": "tenant_id",
            "claim.name": "tenant_id",
            "jsonType.label": "String",
        },
    }


def tenant_hardcoded(tenant: str) -> dict[str, Any]:
    return {
        "name": "tenant",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {
            **_token_claims(),
            "claim.name": "tenant_id",
            "claim.value": tenant,
            "jsonType.label": "String",
        },
    }


def public_cli(
    client_id: str, *, mappers: list[dict[str, Any]], full_scope: bool = True, lifespan: int | None = None
) -> dict[str, Any]:
    client: dict[str, Any] = {
        "clientId": client_id,
        "enabled": True,
        "publicClient": True,
        "directAccessGrantsEnabled": True,
        "standardFlowEnabled": False,
        "fullScopeAllowed": full_scope,
        "protocolMappers": mappers,
        "attributes": {},
    }
    if lifespan is not None:
        client["attributes"]["access.token.lifespan"] = str(lifespan)
    return client


def service_client(client_id: str, secret: str, mappers: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "clientId": client_id,
        "enabled": True,
        "publicClient": False,
        "secret": secret,
        "clientAuthenticatorType": "client-secret",
        "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "protocolMappers": mappers,
    }


def user(username: str, tenant: str | None, roles: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "username": username,
        "enabled": True,
        "emailVerified": True,
        "email": f"{username}@example.test",
        "firstName": username.title(),
        "lastName": "Test",
        "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}],
        "clientRoles": {"inference-gateway": roles} if roles else {},
    }
    if tenant:
        out["attributes"] = {"tenant_id": [tenant]}
    return out


def user_profile() -> dict[str, Any]:
    everyone = {"view": ["admin", "user"], "edit": ["admin", "user"]}
    config = {
        "attributes": [
            {
                "name": "username",
                "displayName": "${username}",
                "permissions": everyone,
                "multivalued": False,
                "validations": {
                    "length": {"min": 3, "max": 255},
                    "username-prohibited-characters": {},
                    "up-username-not-idn-homograph": {},
                },
            },
            {
                "name": "email",
                "displayName": "${email}",
                "permissions": everyone,
                "multivalued": False,
                "validations": {"email": {}, "length": {"max": 255}},
            },
            {
                "name": "firstName",
                "displayName": "${firstName}",
                "permissions": everyone,
                "multivalued": False,
                "validations": {"length": {"max": 255}, "person-name-prohibited-characters": {}},
            },
            {
                "name": "lastName",
                "displayName": "${lastName}",
                "permissions": everyone,
                "multivalued": False,
                "validations": {"length": {"max": 255}, "person-name-prohibited-characters": {}},
            },
            # Only admins may see or change the tenant. If users could edit it in the account
            # console, they could move themselves into another tenant.
            {
                "name": "tenant_id",
                "displayName": "Tenant",
                "multivalued": False,
                "permissions": {"view": ["admin"], "edit": ["admin"]},
                "validations": {
                    "pattern": {
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$",
                        "error-message": "invalid tenant id",
                    }
                },
            },
        ],
        "groups": [
            {
                "name": "user-metadata",
                "displayHeader": "User metadata",
                "displayDescription": "Attributes, which refer to user metadata",
            }
        ],
    }
    return {
        "org.keycloak.userprofile.UserProfileProvider": [
            {
                "providerId": "declarative-user-profile",
                "subComponents": {},
                "config": {"kc.user.profile.config": [json.dumps(config)]},
            }
        ]
    }


def tenant_guard_realm() -> dict[str, Any]:
    gateway_mappers = [audience(client="inference-gateway"), tenant_from_attribute()]
    return {
        "id": "tenant-guard",
        "realm": "tenant-guard",
        "enabled": True,
        "sslRequired": "none",
        "accessTokenLifespan": 300,
        "roles": {
            "realm": [{"name": "upstream-invoke", "description": "may call the internal inference upstream"}],
            "client": {"inference-gateway": [{"name": r} for r in ("viewer", "member", "admin", "service")]},
        },
        "clients": [
            # The resource server. No login flows: it only receives tokens.
            {
                "clientId": "inference-gateway",
                "enabled": True,
                "publicClient": False,
                "bearerOnly": False,
                "secret": "unused-resource-server-secret",
                "standardFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": False,
            },
            # Test login client (password grant, test realm only).
            public_cli("tg-cli", mappers=gateway_mappers),
            # Same, but access tokens live 2 seconds: for the expired-token case.
            public_cli("tg-short", mappers=gateway_mappers, lifespan=2),
            # Tokens for a different API and no gateway roles in scope: the wrong-audience case.
            public_cli(
                "tg-otherapi",
                mappers=[audience(custom="some-other-api"), tenant_from_attribute()],
                full_scope=False,
            ),
            # A tenant's batch job: client credentials, tenant fixed on the client.
            service_client(
                "batch-acme",
                "batch-acme-secret",
                [audience(client="inference-gateway"), tenant_hardcoded("acme")],
            ),
            # The gateway's own identity towards the upstream inference server.
            service_client(
                "gateway-service", "gateway-service-secret", [audience(custom="inference-upstream")]
            ),
        ],
        "users": [
            user("alice", "acme", ["member"]),
            user("anna", "acme", ["viewer"]),
            user("arno", "acme", ["admin"]),
            user("bob", "globex", ["member"]),
            user("rolf", "acme", []),  # tenant but no role
            user("nora", None, ["member"]),  # role but no tenant
            {
                "username": "service-account-batch-acme",
                "enabled": True,
                "serviceAccountClientId": "batch-acme",
                "clientRoles": {"inference-gateway": ["service"]},
            },
            {
                "username": "service-account-gateway-service",
                "enabled": True,
                "serviceAccountClientId": "gateway-service",
                "realmRoles": ["upstream-invoke"],
            },
        ],
        "components": user_profile(),
    }


def other_realm() -> dict[str, Any]:
    return {
        "id": "other-realm",
        "realm": "other-realm",
        "enabled": True,
        "sslRequired": "none",
        "roles": {"client": {"inference-gateway": [{"name": "member"}]}},
        "clients": [
            {
                "clientId": "inference-gateway",
                "enabled": True,
                "publicClient": False,
                "secret": "unused-resource-server-secret",
                "standardFlowEnabled": False,
            },
            public_cli("tg-cli", mappers=[audience(client="inference-gateway"), tenant_from_attribute()]),
        ],
        "users": [user("eve", "acme", ["member"])],
        "components": user_profile(),
    }


if __name__ == "__main__":
    for name, realm in (
        ("realm-tenant-guard.json", tenant_guard_realm()),
        ("realm-other.json", other_realm()),
    ):
        (HERE / name).write_text(json.dumps(realm, indent=2) + "\n", encoding="utf-8", newline="\n")
        print("wrote", HERE / name)

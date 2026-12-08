# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Principal:
    """Who is calling, for which tenant, with which roles. Built only from a verified token."""

    subject: str
    tenant_id: str | None
    roles: frozenset[str]
    scopes: frozenset[str] = frozenset()
    client_id: str | None = None
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def is_service_account(self) -> bool:
        """Keycloak marks client-credentials tokens with a ``service-account-`` username."""
        username = self.claims.get("preferred_username", "")
        return isinstance(username, str) and username.startswith("service-account-")

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Role-based access control: identity-provider roles map to application permissions.

Roles live in Keycloak (realm roles or client roles) and change per organisation.
Permissions live in the code and change per endpoint. Keeping a mapping between the
two means endpoints never mention role names, and a new role is a config change.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from tenant_guard.auth.principal import Principal
from tenant_guard.errors import PermissionDenied

_PERMISSION = re.compile(r"^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*$")


class RolePermissions:
    def __init__(self, mapping: Mapping[str, Iterable[str]]) -> None:
        normalized: dict[str, frozenset[str]] = {}
        for role, permissions in mapping.items():
            perms = frozenset(permissions)
            bad = sorted(p for p in perms if not _PERMISSION.fullmatch(p))
            if bad:
                raise ValueError(f"role {role!r} has malformed permissions {bad}; use 'resource:action'")
            normalized[role] = perms
        self._mapping = normalized

    @property
    def roles(self) -> frozenset[str]:
        return frozenset(self._mapping)

    @property
    def permissions(self) -> frozenset[str]:
        return frozenset().union(*self._mapping.values()) if self._mapping else frozenset()

    def permissions_for(self, roles: Iterable[str]) -> frozenset[str]:
        granted: set[str] = set()
        for role in roles:
            granted |= self._mapping.get(role, frozenset())
        return frozenset(granted)

    def check(self, principal: Principal, required: Iterable[str]) -> None:
        """Raise :class:`PermissionDenied` unless *every* required permission is granted."""
        missing = frozenset(required) - self.permissions_for(principal.roles)
        if missing:
            raise PermissionDenied(missing)

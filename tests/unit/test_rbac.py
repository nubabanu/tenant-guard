# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

import pytest

from inference_gateway.app import ROLE_PERMISSIONS
from tenant_guard import Principal, RolePermissions
from tenant_guard.errors import PermissionDenied


def principal(*roles: str) -> Principal:
    return Principal(subject="s", tenant_id="acme", roles=frozenset(roles))


def test_union_of_roles() -> None:
    rbac = RolePermissions({"viewer": ["usage:read"], "billing": ["usage:export"]})
    assert rbac.permissions_for(["viewer", "billing", "unknown"]) == {"usage:read", "usage:export"}


def test_check_requires_every_permission() -> None:
    rbac = RolePermissions({"viewer": ["usage:read"]})
    rbac.check(principal("viewer"), ["usage:read"])
    with pytest.raises(PermissionDenied) as info:
        rbac.check(principal("viewer"), ["usage:read", "usage:delete"])
    assert info.value.missing == {"usage:delete"}


def test_unknown_role_grants_nothing() -> None:
    with pytest.raises(PermissionDenied):
        RolePermissions({"viewer": ["usage:read"]}).check(principal("superuser"), ["usage:read"])


def test_malformed_permission_is_refused_at_startup() -> None:
    with pytest.raises(ValueError, match="resource:action"):
        RolePermissions({"admin": ["*"]})


def test_gateway_role_table_is_strictly_growing() -> None:
    rbac = RolePermissions(ROLE_PERMISSIONS)
    viewer, member, admin = (rbac.permissions_for([r]) for r in ("viewer", "member", "admin"))
    assert viewer < member < admin
    assert "inference:invoke" not in viewer
    assert "usage:delete" not in member

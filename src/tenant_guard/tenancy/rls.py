# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""PostgreSQL row-level security DDL for tenant tables: the second, independent layer.

Things that are easy to get wrong and are handled here:

* ``FORCE ROW LEVEL SECURITY`` so the policy also binds the table owner.
  (Superusers and roles with ``BYPASSRLS`` still skip RLS, so the application must
  connect as an ordinary role; :func:`app_role_ddl` creates one.)
* ``current_setting(name, true)`` returns NULL when the setting was never set, and
  ``''`` once a pooled connection has seen it set and reset. ``NULLIF(..., '')`` turns
  both into NULL, and ``tenant_id = NULL`` is never true, so a missing tenant means no
  rows, not all rows.
* ``WITH CHECK`` applies the same rule to rows being written, so an ``INSERT`` or
  ``UPDATE`` cannot place a row into another tenant.
"""

from __future__ import annotations

import re

from tenant_guard.tenancy.orm import TENANT_SETTING

_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _ident(name: str) -> str:
    if not _IDENT.fullmatch(name):
        raise ValueError(f"unsafe SQL identifier {name!r}")
    return name


def current_tenant_expr(setting: str = TENANT_SETTING) -> str:
    if not re.fullmatch(r"^[a-z_]+\.[a-z_]+$", setting):
        raise ValueError(f"unsafe setting name {setting!r}")
    return f"NULLIF(current_setting('{setting}', true), '')"


def enable_rls_ddl(
    table: str,
    *,
    column: str = "tenant_id",
    policy: str = "tenant_isolation",
    setting: str = TENANT_SETTING,
) -> list[str]:
    table, column, policy = _ident(table), _ident(column), _ident(policy)
    predicate = f"{column} = {current_tenant_expr(setting)}"
    return [
        f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY",
        f"DROP POLICY IF EXISTS {policy} ON {table}",
        f"CREATE POLICY {policy} ON {table} USING ({predicate}) WITH CHECK ({predicate})",
    ]


def disable_rls_ddl(table: str, *, policy: str = "tenant_isolation") -> list[str]:
    """Only for experiments that show what happens without the second layer."""
    table, policy = _ident(table), _ident(policy)
    return [
        f"DROP POLICY IF EXISTS {policy} ON {table}",
        f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY",
        f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY",
    ]


def app_role_ddl(role: str, password: str, tables: list[str]) -> list[str]:
    """An ordinary login role: no superuser, no BYPASSRLS, only DML on the given tables.

    ``CREATE ROLE`` takes no bind parameters, so the password travels as an escaped
    literal inside a DO block and is quoted again with ``format('%L')`` on the server.
    """
    role = _ident(role)
    if "$$" in password or "\x00" in password:
        raise ValueError("password must not contain '$$' or NUL")
    escaped = password.replace("'", "''")
    statements = [
        f"""DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN
    EXECUTE format('CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD %L', '{escaped}');
  ELSE
    EXECUTE format('ALTER ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD %L', '{escaped}');
  END IF;
END
$$""",
        f"GRANT USAGE ON SCHEMA public TO {role}",
    ]
    statements += [f"GRANT SELECT, INSERT, UPDATE, DELETE ON {_ident(t)} TO {role}" for t in tables]
    return statements

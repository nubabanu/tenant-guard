# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Tenant isolation inside SQLAlchemy: the first of two independent layers.

Layer 1 (this module, in the application):

* every ORM ``SELECT``, ``UPDATE`` and ``DELETE`` that touches a model with
  :class:`TenantScoped` gets ``WHERE tenant_id = :current_tenant`` added automatically;
* every flush stamps new rows with the session's tenant and refuses to write rows of
  another tenant.

Layer 2 (PostgreSQL row-level security, see :mod:`tenant_guard.tenancy.rls`):

* when a session begins a transaction it runs
  ``SELECT set_config('app.tenant_id', :tenant, true)`` (the parameterised form of
  ``SET LOCAL``), and RLS policies compare every row to that setting.

Layer 1 gives correct results and clean errors; layer 2 catches what layer 1 cannot
see, such as raw SQL, a query that opted out of the filter by mistake, or a future
code path nobody thought of. A query has to defeat both to read another tenant's rows.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import String, event, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import (
    Mapped,
    ORMExecuteState,
    Session,
    SessionTransaction,
    mapped_column,
    with_loader_criteria,
)
from sqlalchemy.orm.attributes import get_history

from tenant_guard.errors import CrossTenantWriteError, TenantContextError

TENANT_KEY = "tenant_guard.tenant_id"
BYPASS_KEY = "tenant_guard.bypass"
APP_FILTER_KEY = "tenant_guard.app_filter"
SKIP_FILTER_OPTION = "tenant_guard_skip_filter"
"""Execution option that turns the automatic filter off for one statement. RLS still applies."""

TENANT_SETTING = "app.tenant_id"


class TenantScoped:
    """Mixin for models whose rows belong to exactly one tenant."""

    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)


class TenantSession(Session):
    """A Session that enforces the tenant bound in ``session.info``."""


def _tenant_of(session: Session) -> str | None:
    tenant = session.info.get(TENANT_KEY)
    return tenant if isinstance(tenant, str) else None


def _bypass(session: Session) -> bool:
    return bool(session.info.get(BYPASS_KEY, False))


def _extract_bound_val(raw: Any) -> Any:
    return getattr(raw, "value", raw)


def _iter_mapping_tenants(mapping: dict[Any, Any]) -> list[Any]:
    return [
        _extract_bound_val(bind) for col, bind in mapping.items() if getattr(col, "key", col) == "tenant_id"
    ]


def _collect_dml_tenants(stmt: Any, params: Any) -> list[Any]:
    found: list[Any] = []
    raw_values = getattr(stmt, "_values", None)
    if isinstance(raw_values, dict):
        found.extend(_iter_mapping_tenants(raw_values))

    multi_values = getattr(stmt, "_multi_values", None)
    if multi_values:
        for group in multi_values:
            rows = group if isinstance(group, list | tuple) else [group]
            for row in rows:
                if isinstance(row, dict):
                    found.extend(_iter_mapping_tenants(row))

    param_dicts: list[dict[str, Any]] = []
    if isinstance(params, dict):
        param_dicts = [params]
    elif isinstance(params, list | tuple):
        param_dicts = [p for p in params if isinstance(p, dict)]
    for pdict in param_dicts:
        if "tenant_id" in pdict:
            found.append(pdict["tenant_id"])
    return found


def _check_dml_tenant_values(state: ORMExecuteState, tenant: str) -> None:
    if not any(issubclass(m.class_, TenantScoped) for m in state.all_mappers):
        return

    stmt: Any = state.statement
    explicit_vals = _collect_dml_tenants(stmt, state.parameters)
    for val in explicit_vals:
        if val is not None and val != tenant:
            raise CrossTenantWriteError(f"write for tenant {val!r} in a {tenant!r} session")

    if (
        state.is_insert
        and not explicit_vals
        and not getattr(stmt, "_multi_values", None)
        and not state.parameters
    ):
        state.statement = stmt.values(tenant_id=tenant)


@event.listens_for(TenantSession, "do_orm_execute")
def _add_tenant_criteria(state: ORMExecuteState) -> None:
    if not (state.is_select or state.is_update or state.is_delete or state.is_insert):
        return
    if state.is_column_load or state.is_relationship_load:
        return  # criteria from the parent statement already propagate to these loads
    session = state.session
    if _bypass(session) or not session.info.get(APP_FILTER_KEY, True):
        return
    if state.execution_options.get(SKIP_FILTER_OPTION, False):
        return
    tenant = _tenant_of(session)
    if tenant is None:
        raise TenantContextError("tenant-scoped query on a session without a tenant")
    if state.is_insert or state.is_update:
        _check_dml_tenant_values(state, tenant)
    if state.is_select or state.is_update or state.is_delete:
        state.statement = state.statement.options(
            with_loader_criteria(
                TenantScoped,
                lambda cls: cls.tenant_id == tenant,
                include_aliases=True,
            )
        )


@event.listens_for(TenantSession, "after_begin")
def _set_transaction_tenant(
    session: Session, _transaction: SessionTransaction, connection: Connection
) -> None:
    if _bypass(session):
        return
    tenant = _tenant_of(session)
    if tenant is None:
        raise TenantContextError("transaction started on a session without a tenant")
    if connection.dialect.name == "postgresql":
        # is_local=true: the setting ends with the transaction, so a pooled connection
        # never carries one tenant's id into the next request.
        connection.execute(
            text("SELECT set_config(:name, :tenant, true)"),
            {"name": TENANT_SETTING, "tenant": tenant},
        )


@event.listens_for(TenantSession, "before_flush")
def _guard_writes(session: Session, _flush_context: Any, _instances: Any) -> None:
    if _bypass(session):
        return
    tenant = _tenant_of(session)
    checks = session.info.get(APP_FILTER_KEY, True)  # off only in isolation experiments
    for obj in session.new:
        if isinstance(obj, TenantScoped):
            if tenant is None:
                raise TenantContextError("insert of a tenant-scoped row on a session without a tenant")
            if getattr(obj, "tenant_id", None) is None:
                obj.tenant_id = tenant
            elif checks and obj.tenant_id != tenant:
                raise CrossTenantWriteError(f"insert for tenant {obj.tenant_id!r} in a {tenant!r} session")
    if not checks:
        return
    for obj in (*session.dirty, *session.deleted):
        if not isinstance(obj, TenantScoped):
            continue
        history = get_history(obj, "tenant_id")
        original = history.deleted[0] if history.deleted else obj.tenant_id
        if original != tenant or obj.tenant_id != tenant:
            raise CrossTenantWriteError(f"write to a row of tenant {original!r} in a {tenant!r} session")


def tenant_sessionmaker(bind: Any, **kwargs: Any) -> async_sessionmaker[AsyncSession]:
    """An ``async_sessionmaker`` whose sessions enforce tenant isolation."""
    kwargs.setdefault("expire_on_commit", False)
    return async_sessionmaker(bind, sync_session_class=TenantSession, **kwargs)


@asynccontextmanager
async def tenant_session(
    maker: async_sessionmaker[AsyncSession],
    tenant_id: str,
    *,
    app_filter: bool = True,
) -> AsyncIterator[AsyncSession]:
    """A session bound to one tenant. ``app_filter=False`` exists for experiments only."""
    async with maker(info={TENANT_KEY: tenant_id, APP_FILTER_KEY: app_filter}) as session:
        yield session


@asynccontextmanager
async def system_session(maker: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    """A session with no tenant, for migrations and health checks.

    It skips the application filter, but row-level security still applies: unless the
    connection's role owns the tables without ``FORCE`` or has ``BYPASSRLS``, it sees no
    tenant rows at all.
    """
    async with maker(info={BYPASS_KEY: True}) as session:
        yield session

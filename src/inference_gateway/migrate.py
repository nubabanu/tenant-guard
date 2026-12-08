# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Create the schema, turn on row-level security and create the application role.

Runs as the database owner (a Helm hook Job, or ``python -m inference_gateway.migrate``)::

    GATEWAY_MIGRATE_OWNER_URL=postgresql+asyncpg://postgres:...@db/tenant_guard \\
    GATEWAY_MIGRATE_APP_ROLE=tg_app GATEWAY_MIGRATE_APP_PASSWORD=... \\
    python -m inference_gateway.migrate

The gateway itself then connects as the application role, which owns nothing and has
no BYPASSRLS, so the RLS policies bind it.
"""

from __future__ import annotations

import asyncio
import os
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from inference_gateway.models import TENANT_TABLES, Base
from tenant_guard.tenancy.rls import app_role_ddl, disable_rls_ddl, enable_rls_ddl


async def migrate(owner_engine: AsyncEngine, app_role: str, app_password: str, *, rls: bool = True) -> None:
    async with owner_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        for table in TENANT_TABLES:
            for statement in enable_rls_ddl(table) if rls else disable_rls_ddl(table):
                await conn.execute(text(statement))
        for statement in app_role_ddl(app_role, app_password, TENANT_TABLES):
            await conn.execute(text(statement))


async def set_rls(owner_engine: AsyncEngine, enabled: bool) -> None:
    """Switch the second layer on or off (experiments only)."""
    async with owner_engine.begin() as conn:
        for table in TENANT_TABLES:
            for statement in enable_rls_ddl(table) if enabled else disable_rls_ddl(table):
                await conn.execute(text(statement))


async def _main() -> int:
    owner_url = os.environ.get("GATEWAY_MIGRATE_OWNER_URL")
    role = os.environ.get("GATEWAY_MIGRATE_APP_ROLE", "tg_app")
    password = os.environ.get("GATEWAY_MIGRATE_APP_PASSWORD")
    if not owner_url or not password:
        print("set GATEWAY_MIGRATE_OWNER_URL and GATEWAY_MIGRATE_APP_PASSWORD", file=sys.stderr)
        return 2
    engine = create_async_engine(owner_url)
    try:
        await migrate(engine, role, password)
    finally:
        await engine.dispose()
    print(f"schema ready, RLS on for {', '.join(TENANT_TABLES)}, application role {role}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))

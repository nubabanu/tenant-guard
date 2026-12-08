# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Helpers for tests and experiments that need a fresh PostgreSQL schema."""

from __future__ import annotations

from sqlalchemy import make_url, text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from inference_gateway.migrate import migrate
from inference_gateway.models import TENANT_TABLES

APP_ROLE = "tg_app"
APP_PASSWORD = "tg_app_local_only"


def app_url(owner_url: str, role: str = APP_ROLE, password: str = APP_PASSWORD) -> str:
    """The same database, reached as the unprivileged application role."""
    return make_url(owner_url).set(username=role, password=password).render_as_string(hide_password=False)


async def ensure_database(owner_url: str) -> None:
    url = make_url(owner_url)
    name = url.database
    if not name or not name.replace("_", "").isalnum():
        raise ValueError(f"unexpected database name {name!r}")
    maintenance = create_async_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    try:
        async with maintenance.connect() as conn:
            exists = await conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": name})
            if not exists:
                await conn.execute(text(f'CREATE DATABASE "{name}"'))
    finally:
        await maintenance.dispose()


async def fresh_schema(owner_engine: AsyncEngine, *, rls: bool = True) -> None:
    async with owner_engine.begin() as conn:
        for table in TENANT_TABLES:
            await conn.execute(text(f"DROP TABLE IF EXISTS {table} CASCADE"))
    await migrate(owner_engine, APP_ROLE, APP_PASSWORD, rls=rls)

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Integration tests need real services, named by environment variables:

* ``TG_PG_OWNER_URL``  PostgreSQL URL of a superuser or database owner
  (``postgresql+asyncpg://postgres:postgres@localhost:5432/tenant_guard``)
* ``TG_REDIS_URL``     ``redis://localhost:6379/0``
* ``TG_KEYCLOAK_URL``  ``http://localhost:8080`` with ``keycloak/realm-tenant-guard.json`` imported

Run them with ``pytest -m integration``. A test whose service is not configured is skipped.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from dataclasses import dataclass

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from inference_gateway.devdb import app_url, ensure_database, fresh_schema
from tenant_guard.tenancy import tenant_sessionmaker

OWNER_URL = os.environ.get("TG_PG_OWNER_URL")
REDIS_URL = os.environ.get("TG_REDIS_URL")
KEYCLOAK_URL = os.environ.get("TG_KEYCLOAK_URL")

needs_postgres = pytest.mark.skipif(not OWNER_URL, reason="TG_PG_OWNER_URL not set")
needs_redis = pytest.mark.skipif(not REDIS_URL, reason="TG_REDIS_URL not set")
needs_keycloak = pytest.mark.skipif(not KEYCLOAK_URL, reason="TG_KEYCLOAK_URL not set")


@dataclass
class Pg:
    owner: AsyncEngine
    app: AsyncEngine

    @property
    def maker(self) -> async_sessionmaker[AsyncSession]:
        return tenant_sessionmaker(self.app)


@pytest.fixture
async def pg() -> AsyncIterator[Pg]:
    assert OWNER_URL
    await ensure_database(OWNER_URL)
    owner = create_async_engine(OWNER_URL, poolclass=NullPool)
    await fresh_schema(owner, rls=True)
    app = create_async_engine(app_url(OWNER_URL), pool_size=1, max_overflow=0)
    yield Pg(owner, app)
    await app.dispose()
    await owner.dispose()

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""PostgreSQL row-level security: the layer that holds when the application filter does not."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from inference_gateway.models import UsageRecord
from tenant_guard.tenancy import SKIP_FILTER_OPTION, system_session, tenant_session

from .conftest import Pg, needs_postgres

pytestmark = [pytest.mark.integration, needs_postgres]


def record(tenant: str | None = None, **kw: object) -> UsageRecord:
    values: dict[str, object] = dict(
        request_id="r",
        subject="s",
        client_id=None,
        model="m",
        prompt_tokens=1,
        completion_tokens=1,
        total_tokens=2,
    )
    values.update(kw)
    if tenant is not None:
        values["tenant_id"] = tenant
    return UsageRecord(**values)


async def seed(pg: Pg) -> None:
    for tenant in ("acme", "globex"):
        async with tenant_session(pg.maker, tenant) as s:
            s.add_all([record(), record()])
            await s.commit()


async def test_app_role_cannot_bypass_rls(pg: Pg) -> None:
    async with pg.app.connect() as conn:
        row = (
            await conn.execute(
                text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            )
        ).one()
    assert tuple(row) == (False, False)
    async with pg.owner.connect() as conn:
        forced = await conn.scalar(
            text("SELECT relforcerowsecurity FROM pg_class WHERE relname = 'usage_records'")
        )
    assert forced is True


async def test_raw_sql_sees_only_own_rows(pg: Pg) -> None:
    await seed(pg)
    async with tenant_session(pg.maker, "acme") as s:
        tenants = (await s.execute(text("SELECT tenant_id FROM usage_records"))).scalars().all()
    assert tenants == ["acme", "acme"]


async def test_orm_query_that_skips_the_filter_is_still_isolated(pg: Pg) -> None:
    await seed(pg)
    async with tenant_session(pg.maker, "globex") as s:
        rows = (await s.scalars(select(UsageRecord).execution_options(**{SKIP_FILTER_OPTION: True}))).all()
    assert {r.tenant_id for r in rows} == {"globex"}


async def test_with_app_filter_off_rls_alone_isolates(pg: Pg) -> None:
    await seed(pg)
    async with tenant_session(pg.maker, "acme", app_filter=False) as s:
        assert len((await s.scalars(select(UsageRecord))).all()) == 2


async def test_raw_update_and_delete_cannot_touch_foreign_rows(pg: Pg) -> None:
    await seed(pg)
    async with tenant_session(pg.maker, "acme") as s:
        updated = await s.execute(text("UPDATE usage_records SET cost_center = 'x'"))
        deleted = await s.execute(text("DELETE FROM usage_records WHERE tenant_id = 'globex'"))
        await s.commit()
    assert updated.rowcount == 2  # type: ignore[attr-defined]
    assert deleted.rowcount == 0  # type: ignore[attr-defined]
    query = "SELECT tenant_id, count(*) FILTER (WHERE cost_center IS NULL) FROM usage_records GROUP BY 1"
    async with pg.owner.connect() as conn:
        counts = {t: n for t, n in (await conn.execute(text(query))).all()}
    assert counts == {"acme": 0, "globex": 2}


async def test_raw_insert_into_another_tenant_is_refused_by_with_check(pg: Pg) -> None:
    async with tenant_session(pg.maker, "acme") as s:
        with pytest.raises(DBAPIError, match="row-level security"):
            await s.execute(
                text(
                    "INSERT INTO usage_records (id, tenant_id, request_id, subject, model, prompt_tokens,"
                    " completion_tokens, total_tokens, streamed, estimated)"
                    " VALUES (:id, 'globex', 'r', 's', 'm', 1, 1, 2, false, false)"
                ),
                {"id": uuid.uuid4()},
            )


async def test_moving_a_row_to_another_tenant_is_refused_by_with_check(pg: Pg) -> None:
    await seed(pg)
    async with tenant_session(pg.maker, "acme") as s:
        with pytest.raises(DBAPIError, match="row-level security"):
            await s.execute(text("UPDATE usage_records SET tenant_id = 'globex'"))


async def test_no_tenant_means_no_rows(pg: Pg) -> None:
    await seed(pg)
    async with system_session(pg.maker) as s:  # app role, no tenant set: RLS fails closed
        assert (await s.execute(text("SELECT count(*) FROM usage_records"))).scalar() == 0


async def test_tenant_setting_does_not_leak_through_the_pool(pg: Pg) -> None:
    # The app engine has exactly one pooled connection, so both sessions share it.
    await seed(pg)
    async with tenant_session(pg.maker, "acme") as s:
        assert (await s.execute(text("SELECT current_setting('app.tenant_id', true)"))).scalar() == "acme"
        await s.commit()
    async with system_session(pg.maker) as s:
        setting = (await s.execute(text("SELECT current_setting('app.tenant_id', true)"))).scalar()
        visible = (await s.execute(text("SELECT count(*) FROM usage_records"))).scalar()
    assert setting in ("", None)  # SET LOCAL ended with the transaction
    assert visible == 0


async def test_superuser_bypasses_rls_which_is_why_the_app_never_uses_one(pg: Pg) -> None:
    await seed(pg)
    async with pg.owner.connect() as conn:
        assert await conn.scalar(text("SELECT count(*) FROM usage_records")) == 4

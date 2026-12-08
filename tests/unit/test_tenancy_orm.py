# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""The application-side filter, checked on SQLite (no RLS there, so this layer stands alone)."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from sqlalchemy import ForeignKey, String, delete, func, insert, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, selectinload

from tenant_guard import CrossTenantWriteError, TenantContextError
from tenant_guard.tenancy import (
    SKIP_FILTER_OPTION,
    TenantScoped,
    system_session,
    tenant_session,
    tenant_sessionmaker,
)


class Base(DeclarativeBase):
    pass


class Project(TenantScoped, Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(50))
    notes: Mapped[list[Note]] = relationship(back_populates="project")


class Note(TenantScoped, Base):
    __tablename__ = "notes"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    body: Mapped[str] = mapped_column(String(50))
    project: Mapped[Project] = relationship(back_populates="notes")


class Setting(Base):
    """Not tenant-scoped: shared by everyone, never filtered."""

    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(20), primary_key=True)


@pytest.fixture
async def maker() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = tenant_sessionmaker(engine)
    async with system_session(maker) as s:
        s.add_all(
            [
                Project(id=1, tenant_id="acme", name="a1"),
                Project(id=2, tenant_id="acme", name="a2"),
                Project(id=3, tenant_id="globex", name="g1"),
                Note(id=1, tenant_id="acme", project_id=1, body="n-a"),
                Note(id=2, tenant_id="globex", project_id=1, body="n-g-planted"),
                Setting(key="shared"),
            ]
        )
        await s.commit()
    yield maker
    await engine.dispose()


async def test_select_sees_only_own_rows(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        assert sorted(p.name for p in await s.scalars(select(Project))) == ["a1", "a2"]
    async with tenant_session(maker, "globex") as s:
        assert [p.name for p in await s.scalars(select(Project))] == ["g1"]


async def test_lookup_by_foreign_id_finds_nothing(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        assert await s.scalar(select(Project).where(Project.id == 3)) is None
        assert await s.get(Project, 3) is None


async def test_aggregates_and_column_selects_are_filtered(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "globex") as s:
        assert await s.scalar(select(func.count()).select_from(Project)) == 1
        assert list(await s.scalars(select(Project.name))) == ["g1"]


async def test_relationship_loads_are_filtered(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        project = await s.scalar(select(Project).where(Project.id == 1).options(selectinload(Project.notes)))
        assert project is not None
        assert [n.body for n in project.notes] == ["n-a"]  # the planted globex note is invisible


async def test_bulk_update_and_delete_are_filtered(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        result = await s.execute(update(Project).values(name="renamed"))
        assert result.rowcount == 2  # type: ignore[attr-defined]
        result = await s.execute(delete(Note))
        assert result.rowcount == 1  # type: ignore[attr-defined]
        await s.commit()
    async with tenant_session(maker, "globex") as s:
        assert [p.name for p in await s.scalars(select(Project))] == ["g1"]
        assert await s.scalar(select(func.count()).select_from(Note)) == 1


async def test_insert_is_stamped_with_session_tenant(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        s.add(Project(id=10, name="new"))
        await s.commit()
    async with system_session(maker) as s:
        assert await s.scalar(select(Project.tenant_id).where(Project.id == 10)) == "acme"


async def test_insert_for_another_tenant_is_refused(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        s.add(Project(id=11, tenant_id="globex", name="smuggled"))
        with pytest.raises(CrossTenantWriteError):
            await s.flush()


async def test_moving_a_row_to_another_tenant_is_refused(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        project = await s.scalar(select(Project).where(Project.id == 1))
        assert project is not None
        project.tenant_id = "globex"
        with pytest.raises(CrossTenantWriteError):
            await s.flush()


async def test_object_from_another_session_cannot_be_deleted(maker: async_sessionmaker[AsyncSession]) -> None:
    async with system_session(maker) as admin:
        foreign = await admin.scalar(select(Project).where(Project.id == 3))
    assert foreign is not None
    async with tenant_session(maker, "acme") as s:
        merged = await s.merge(foreign, load=False)
        await s.delete(merged)
        with pytest.raises(CrossTenantWriteError):
            await s.flush()


async def test_no_tenant_no_query(maker: async_sessionmaker[AsyncSession]) -> None:
    async with maker() as s:
        with pytest.raises(TenantContextError):
            await s.execute(select(Project))


async def test_skip_option_turns_the_app_filter_off_for_one_statement(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    # This is the "deliberately buggy query" on SQLite: without RLS it really leaks.
    # tests/integration/test_rls.py shows PostgreSQL RLS stopping the same statement.
    async with tenant_session(maker, "acme") as s:
        rows = await s.scalars(select(Project).execution_options(**{SKIP_FILTER_OPTION: True}))
        assert len(rows.all()) == 3


async def test_raw_sql_is_not_seen_by_the_app_filter(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        assert (await s.execute(text("SELECT count(*) FROM projects"))).scalar() == 3


async def test_shared_tables_are_not_filtered(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        assert list(await s.scalars(select(Setting.key))) == ["shared"]


async def test_app_filter_can_be_disabled_for_experiments(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme", app_filter=False) as s:
        assert len((await s.scalars(select(Project))).all()) == 3


async def test_core_insert_and_update_enforce_session_tenant(maker: async_sessionmaker[AsyncSession]) -> None:
    async with tenant_session(maker, "acme") as s:
        await s.execute(insert(Project).values(id=20, name="core-stamped"))
        await s.commit()
        with pytest.raises(CrossTenantWriteError):
            await s.execute(insert(Project).values(id=21, tenant_id="globex", name="smuggled"))
        with pytest.raises(CrossTenantWriteError):
            await s.execute(update(Project).values(tenant_id="globex"))
    async with system_session(maker) as s:
        assert await s.scalar(select(Project.tenant_id).where(Project.id == 20)) == "acme"

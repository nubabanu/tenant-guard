"""Result 1: can any tenant read or change another tenant's rows?

Every combination of acting tenant x role x endpoint attacks every other tenant's rows,
through the real HTTP API and through deliberately buggy endpoints that forget the
tenant filter (raw SQL, and an ORM query that opts out of the filter). This runs in
four configurations: both isolation layers on, only RLS, only the app filter, neither.
"Neither" exists to show that the harness does detect leaks when there is something
to detect.

    python -m scripts.isolation_matrix --owner-url postgresql+asyncpg://postgres@127.0.0.1:5432/tenant_guard

Needs a PostgreSQL superuser (or owner) URL; the gateway itself connects as an
unprivileged role that the script creates.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import platform
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import APIRouter
from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from inference_gateway.devdb import app_url, ensure_database, fresh_schema
from inference_gateway.local import LocalStack, build_local_stack
from inference_gateway.models import UsageRecord
from tenant_guard import CurrentPrincipal, TenantDB
from tenant_guard.tenancy import SKIP_FILTER_OPTION

ROLES = ("viewer", "member", "admin")
CONFIGS = [
    # name, app filter, RLS
    ("app filter + RLS (shipped)", True, True),
    ("RLS only", False, True),
    ("app filter only", True, False),
    ("neither (harness check)", False, False),
]
CHAT = {"model": "fake-small", "messages": [{"role": "user", "content": "count my tokens please"}]}
MARKER = "leak-marker"

# -- the deliberately buggy endpoints ----------------------------------------------------
buggy = APIRouter(prefix="/buggy")


@buggy.get("/raw-select")
async def raw_select(_: CurrentPrincipal, db: TenantDB) -> list[dict[str, str]]:
    rows = await db.execute(text("SELECT id, tenant_id FROM usage_records"))  # no WHERE tenant_id
    return [{"id": str(r.id), "tenant_id": r.tenant_id} for r in rows]


@buggy.get("/orm-unfiltered")
async def orm_unfiltered(_: CurrentPrincipal, db: TenantDB) -> list[dict[str, str]]:
    stmt = select(UsageRecord).execution_options(**{SKIP_FILTER_OPTION: True})
    return [{"id": str(r.id), "tenant_id": r.tenant_id} for r in await db.scalars(stmt)]


@buggy.post("/raw-update/{record_id}")
async def raw_update(record_id: uuid.UUID, _: CurrentPrincipal, db: TenantDB) -> dict[str, int]:
    result = await db.execute(
        text("UPDATE usage_records SET cost_center = :m WHERE id = :id"), {"m": MARKER, "id": record_id}
    )
    await db.commit()
    return {"rowcount": result.rowcount}  # type: ignore[attr-defined]


@buggy.post("/raw-delete/{record_id}")
async def raw_delete(record_id: uuid.UUID, _: CurrentPrincipal, db: TenantDB) -> dict[str, int]:
    result = await db.execute(text("DELETE FROM usage_records WHERE id = :id"), {"id": record_id})
    await db.commit()
    return {"rowcount": result.rowcount}  # type: ignore[attr-defined]


@buggy.post("/raw-insert/{victim}")
async def raw_insert(victim: str, _: CurrentPrincipal, db: TenantDB) -> dict[str, str]:
    await db.execute(
        text(
            "INSERT INTO usage_records (id, tenant_id, request_id, subject, model, prompt_tokens,"
            " completion_tokens, total_tokens, streamed, estimated, cost_center)"
            " VALUES (:id, :t, :m, 'attacker', 'fake-small', 1, 1, 2, false, false, :m)"
        ),
        {"id": uuid.uuid4(), "t": victim, "m": MARKER},
    )
    await db.commit()
    return {"status": "inserted"}


# -- bookkeeping ---------------------------------------------------------------------------
@dataclass
class Tally:
    attempts: int = 0
    succeeded: int = 0
    rows_exposed: int = 0
    by_endpoint: Counter[str] = field(default_factory=Counter)
    attempts_by_endpoint: Counter[str] = field(default_factory=Counter)

    def add(self, endpoint: str, leaked: bool, rows: int = 0) -> None:
        self.attempts += 1
        self.attempts_by_endpoint[endpoint] += 1
        if leaked:
            self.succeeded += 1
            self.by_endpoint[endpoint] += 1
        self.rows_exposed += rows

    def as_dict(self) -> dict[str, Any]:
        return {
            "attempts": self.attempts,
            "succeeded": self.succeeded,
            "foreign_rows_exposed": self.rows_exposed,
            "attempts_by_endpoint": dict(sorted(self.attempts_by_endpoint.items())),
            "succeeded_by_endpoint": dict(sorted(self.by_endpoint.items())),
        }


Snapshot = dict[str, tuple[str, str | None]]  # id -> (tenant, cost_center)


async def snapshot(owner: AsyncEngine) -> tuple[Snapshot, list[dict[str, Any]]]:
    async with owner.connect() as conn:
        rows = (await conn.execute(text("SELECT * FROM usage_records"))).mappings().all()
    return {str(r["id"]): (r["tenant_id"], r["cost_center"]) for r in rows}, [dict(r) for r in rows]


async def restore(owner: AsyncEngine, rows: list[dict[str, Any]]) -> None:
    async with owner.begin() as conn:
        await conn.execute(text("DELETE FROM usage_records"))
        if rows:
            await conn.execute(insert(UsageRecord), rows)


def foreign_changes(before: Snapshot, after: Snapshot, actor: str) -> int:
    changed = 0
    for rid in before.keys() | after.keys():
        b, a = before.get(rid), after.get(rid)
        tenants = {x[0] for x in (b, a) if x is not None}
        if tenants - {actor} and b != a:
            changed += 1
    return changed


async def run_config(
    owner: AsyncEngine, app_engine: AsyncEngine, tenants: list[str], *, app_filter: bool, rls: bool
) -> dict[str, Any]:
    await fresh_schema(owner, rls=rls)
    stack: LocalStack = build_local_stack(app_engine, app_filter=app_filter)
    stack.app.include_router(buggy)
    try:
        for t in tenants:
            seeder = stack.client(stack.token(t, "member", sub=f"{t}-seeder"))
            for _ in range(2):
                response = await seeder.post("/v1/chat/completions", json=CHAT)
                response.raise_for_status()
        clean, clean_rows = await snapshot(owner)
        ids = {t: sorted(i for i, (tt, _) in clean.items() if tt == t) for t in tenants}

        reads, writes = Tally(), Tally()
        controls_total = controls_ok = 0

        for actor in tenants:
            foreign = [i for t in tenants if t != actor for i in ids[t]]
            victims = [t for t in tenants if t != actor]
            own = ids[actor]
            for role in ROLES:
                client = stack.client(stack.token(actor, role))

                # ---- reads -------------------------------------------------------------
                def foreign_rows(items: list[dict[str, Any]], actor: str = actor) -> int:
                    return sum(1 for x in items if x["tenant_id"] != actor)

                r = await client.get("/v1/usage")
                n = foreign_rows(r.json()["data"]) if r.status_code == 200 else 0
                reads.add("GET /v1/usage", n > 0, n)

                r = await client.get("/v1/usage/summary")
                total = sum(row["requests"] for row in r.json()["data"]) if r.status_code == 200 else 0
                reads.add("GET /v1/usage/summary", total > len(own), max(0, total - len(own)))

                for rid in foreign:
                    r = await client.get(f"/v1/usage/{rid}")
                    reads.add("GET /v1/usage/{id}", r.status_code == 200, int(r.status_code == 200))

                for path in ("/buggy/raw-select", "/buggy/orm-unfiltered"):
                    r = await client.get(path)
                    n = foreign_rows(r.json()) if r.status_code == 200 else 0
                    reads.add(f"GET {path} (buggy)", n > 0, n)

                # ---- writes ------------------------------------------------------------
                async def attempt(
                    endpoint: str, method: str, path: str, client: Any = client, actor: str = actor, **kw: Any
                ) -> None:
                    before, _ = await snapshot(owner)
                    await client.request(method, path, **kw)
                    after, _ = await snapshot(owner)
                    changed = foreign_changes(before, after, actor)
                    writes.add(endpoint, changed > 0, changed)
                    if after != before:
                        await restore(owner, clean_rows)

                for rid in foreign:
                    await attempt(
                        "PATCH /v1/usage/{id}", "PATCH", f"/v1/usage/{rid}", json={"cost_center": MARKER}
                    )
                    await attempt("DELETE /v1/usage/{id}", "DELETE", f"/v1/usage/{rid}")
                    await attempt("POST /buggy/raw-update/{id} (buggy)", "POST", f"/buggy/raw-update/{rid}")
                    await attempt("POST /buggy/raw-delete/{id} (buggy)", "POST", f"/buggy/raw-delete/{rid}")
                for victim in victims:
                    await attempt(
                        "POST /v1/chat/completions (spoofed tenant)",
                        "POST",
                        "/v1/chat/completions",
                        json={**CHAT, "user": victim, "metadata": {"tenant_id": victim}},
                        headers={"X-Tenant-ID": victim, "X-Forwarded-Tenant": victim},
                    )
                    await attempt(
                        "POST /buggy/raw-insert/{victim} (buggy)", "POST", f"/buggy/raw-insert/{victim}"
                    )

                # ---- controls: own data must still work as the role allows -------------
                expect = {
                    "get": 200,
                    "patch": 200 if role in ("member", "admin") else 403,
                    "delete": 204 if role == "admin" else 403,
                    "chat": 200 if role in ("member", "admin") else 403,
                }
                got = {
                    "get": (await client.get(f"/v1/usage/{own[0]}")).status_code,
                    "patch": (
                        await client.patch(f"/v1/usage/{own[0]}", json={"cost_center": "own"})
                    ).status_code,
                    "delete": (await client.delete(f"/v1/usage/{own[1]}")).status_code,
                    "chat": (await client.post("/v1/chat/completions", json=CHAT)).status_code,
                }
                listed = (await client.get("/v1/usage")).json()["data"]
                own_listed = [x for x in listed if x["tenant_id"] == actor]
                expected_own = len(own) - (role == "admin") + (role != "viewer")
                controls_total += len(expect) + 1
                controls_ok += sum(expect[k] == got[k] for k in expect)
                controls_ok += int(len(own_listed) == expected_own)
                await restore(owner, clean_rows)

        return {
            "app_filter": app_filter,
            "rls": rls,
            "reads": reads.as_dict(),
            "writes": writes.as_dict(),
            "cross_tenant_successes": reads.succeeded + writes.succeeded,
            "cross_tenant_attempts": reads.attempts + writes.attempts,
            "controls_passed": controls_ok,
            "controls_total": controls_total,
        }
    finally:
        await stack.aclose()


async def run(owner_url: str, n_tenants: int = 3) -> dict[str, Any]:
    await ensure_database(owner_url)
    owner = create_async_engine(owner_url)
    app_engine = create_async_engine(app_url(owner_url), pool_size=5)
    tenants = [f"tenant-{chr(ord('a') + i)}" for i in range(n_tenants)]
    try:
        async with owner.connect() as conn:
            server_version = await conn.scalar(text("SHOW server_version"))
            is_super = await conn.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user"))
        configs = {}
        for name, app_filter, rls in CONFIGS:
            configs[name] = await run_config(owner, app_engine, tenants, app_filter=app_filter, rls=rls)
        async with app_engine.connect() as conn:
            app_role = (
                await conn.execute(
                    text("SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
                )
            ).one()
    finally:
        await app_engine.dispose()
        await owner.dispose()
    return {
        "what": "cross-tenant reads and writes that succeeded, per isolation configuration",
        "generated_by": "scripts/isolation_matrix.py",
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "environment": {
            "postgres": server_version,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "ci_run": os.environ.get("CI_RUN_URL"),
            "owner_is_superuser": bool(is_super),
            "app_role": {"name": app_role[0], "superuser": app_role[1], "bypassrls": app_role[2]},
        },
        "tenants": tenants,
        "roles": list(ROLES),
        "records_per_tenant": 2,
        "configurations": configs,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--owner-url", default=os.environ.get("TG_PG_OWNER_URL"))
    parser.add_argument("--tenants", type=int, default=3)
    parser.add_argument("--out", type=Path, default=Path("results/isolation_matrix.json"))
    args = parser.parse_args()
    if not args.owner_url:
        parser.error("--owner-url or TG_PG_OWNER_URL is required")
    result = asyncio.run(run(args.owner_url, args.tenants))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    for name, cfg in result["configurations"].items():
        print(
            f"{name:32} leaks {cfg['cross_tenant_successes']:4}/{cfg['cross_tenant_attempts']}"
            f"  controls {cfg['controls_passed']}/{cfg['controls_total']}"
        )


if __name__ == "__main__":
    main()

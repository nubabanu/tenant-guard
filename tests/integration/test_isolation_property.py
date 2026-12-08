# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Property test: whatever sequence of reads and writes tenants run, nobody sees or changes
another tenant's rows, even through SQL that ignores the tenant filter entirely.

Hypothesis generates the sequences (and shrinks any failing one to a minimal example);
a plain dict is the model of what the table must contain afterwards.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from inference_gateway.models import UsageRecord
from tenant_guard.tenancy import SKIP_FILTER_OPTION, tenant_session

from .conftest import Pg, needs_postgres

pytestmark = [pytest.mark.integration, needs_postgres]

TENANTS = ["t1", "t2", "t3"]


@dataclass(frozen=True)
class Op:
    kind: str
    tenant: str
    target: int  # index into the rows created so far (wraps around)
    other: str


ops = st.lists(
    st.builds(
        Op,
        kind=st.sampled_from(
            [
                "insert",
                "raw_select",
                "orm_unfiltered_select",
                "raw_update",
                "raw_delete",
                "orm_update_all",
                "raw_insert_forged",
            ]
        ),
        tenant=st.sampled_from(TENANTS),
        target=st.integers(0, 50),
        other=st.sampled_from(TENANTS),
    ),
    min_size=1,
    max_size=25,
)


@pytest.mark.parametrize("app_filter", [True, False], ids=["filter+rls", "rls-only"])
@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(sequence=ops)
async def test_no_sequence_crosses_tenants(pg: Pg, app_filter: bool, sequence: list[Op]) -> None:
    async with pg.owner.begin() as conn:
        await conn.execute(text("DELETE FROM usage_records"))
    model: dict[uuid.UUID, tuple[str, str | None]] = {}  # id -> (tenant, cost_center)
    order: list[uuid.UUID] = []

    for step, op in enumerate(sequence):
        async with tenant_session(pg.maker, op.tenant, app_filter=app_filter) as s:
            target = order[op.target % len(order)] if order else uuid.uuid4()
            if op.kind == "insert":
                rid = uuid.uuid4()
                s.add(
                    UsageRecord(
                        id=rid,
                        request_id=f"r{step}",
                        subject="s",
                        client_id=None,
                        model="m",
                        prompt_tokens=1,
                        completion_tokens=1,
                        total_tokens=2,
                    )
                )
                await s.commit()
                model[rid] = (op.tenant, None)
                order.append(rid)
            elif op.kind == "raw_select":
                seen = {r for (r,) in await s.execute(text("SELECT id FROM usage_records"))}
                assert seen == {r for r, (t, _) in model.items() if t == op.tenant}
            elif op.kind == "orm_unfiltered_select":
                unfiltered = select(UsageRecord.id).execution_options(**{SKIP_FILTER_OPTION: True})
                seen = set((await s.scalars(unfiltered)).all())
                assert seen == {r for r, (t, _) in model.items() if t == op.tenant}
            elif op.kind == "raw_update":
                await s.execute(
                    text("UPDATE usage_records SET cost_center = :c WHERE id = :id"),
                    {"c": f"s{step}", "id": target},
                )
                await s.commit()
                if target in model and model[target][0] == op.tenant:
                    model[target] = (op.tenant, f"s{step}")
            elif op.kind == "raw_delete":
                await s.execute(text("DELETE FROM usage_records WHERE id = :id"), {"id": target})
                await s.commit()
                if target in model and model[target][0] == op.tenant:
                    del model[target]
            elif op.kind == "orm_update_all":
                await s.execute(update(UsageRecord).values(cost_center=f"s{step}"))
                await s.commit()
                for rid, (t, _) in list(model.items()):
                    if t == op.tenant:
                        model[rid] = (t, f"s{step}")
            elif op.kind == "raw_insert_forged":
                stmt = text(
                    "INSERT INTO usage_records (id, tenant_id, request_id, subject, model, prompt_tokens,"
                    " completion_tokens, total_tokens, streamed, estimated)"
                    " VALUES (:id, :t, 'forged', 's', 'm', 1, 1, 2, false, false)"
                )
                rid = uuid.uuid4()
                if op.other == op.tenant:
                    await s.execute(stmt, {"id": rid, "t": op.other})
                    await s.commit()
                    model[rid] = (op.tenant, None)
                    order.append(rid)
                else:
                    with pytest.raises(DBAPIError, match="row-level security"):
                        await s.execute(stmt, {"id": rid, "t": op.other})

    async with pg.owner.connect() as conn:
        actual = {
            r.id: (r.tenant_id, r.cost_center)
            for r in await conn.execute(text("SELECT id, tenant_id, cost_center FROM usage_records"))
        }
    assert actual == model

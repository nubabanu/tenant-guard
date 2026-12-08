# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Runs the same experiment as scripts/isolation_matrix.py and fails CI if a leak appears."""

from __future__ import annotations

import pytest
from scripts.isolation_matrix import run

from .conftest import OWNER_URL, needs_postgres

pytestmark = [pytest.mark.integration, needs_postgres]


async def test_isolation_matrix() -> None:
    assert OWNER_URL
    result = await run(OWNER_URL, n_tenants=3)
    configs = result["configurations"]
    for cfg in configs.values():
        assert cfg["controls_passed"] == cfg["controls_total"]  # isolation never broke legitimate use
    assert configs["app filter + RLS (shipped)"]["cross_tenant_successes"] == 0
    assert configs["RLS only"]["cross_tenant_successes"] == 0
    filter_only = configs["app filter only"]
    leaked = {
        **filter_only["reads"]["succeeded_by_endpoint"],
        **filter_only["writes"]["succeeded_by_endpoint"],
    }
    assert leaked
    assert all("(buggy)" in endpoint for endpoint in leaked)  # only the buggy SQL gets through
    assert (
        configs["neither (harness check)"]["cross_tenant_successes"] > filter_only["cross_tenant_successes"]
    )

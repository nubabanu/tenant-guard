# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""The safe 0-of-252 result depends on RLS. These checks do not install the chart."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tenant_guard.tenancy.rls import app_role_ddl, enable_rls_ddl

ROOT = Path(__file__).resolve().parents[2]


def _top_level_mapping(values_text: str, section: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    in_section = False
    child_indent: int | None = None
    for raw_line in values_text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if in_section:
                break
            if line.strip() == f"{section}:":
                in_section = True
            continue
        if in_section:
            if child_indent is None:
                child_indent = indent
            if indent == child_indent and ":" in line:
                key, value = line.split(":", 1)
                entries[key.strip()] = value.strip()
    return entries


def test_rls_ddl_forces_the_policy_and_the_role_cannot_bypass() -> None:
    statements = "\n".join(enable_rls_ddl("usage_records"))
    assert "ENABLE ROW LEVEL SECURITY" in statements
    assert "FORCE ROW LEVEL SECURITY" in statements
    assert "WITH CHECK" in statements
    assert "NULLIF(current_setting('app.tenant_id', true), '')" in statements
    role = "\n".join(app_role_ddl("tg_app", "kind-app-password", ["usage_records"]))
    assert "NOSUPERUSER NOBYPASSRLS" in role
    assert "GRANT SELECT, INSERT, UPDATE, DELETE ON usage_records" in role
    with pytest.raises(ValueError, match="unsafe SQL identifier"):
        enable_rls_ddl("Usage-Records")
    chart = (ROOT / "deploy" / "helm" / "inference-gateway" / "templates" / "migration-job.yaml").read_text(
        encoding="utf-8"
    )
    values = (ROOT / "deploy" / "helm" / "inference-gateway" / "values.yaml").read_text(encoding="utf-8")
    assert 'command: ["python", "-m", "inference_gateway.migrate"]' in chart
    migration = _top_level_mapping(values, "migration")
    assert migration.get("appRole") == "tg_app"
    assert migration.get("enabled") == "true"


def test_committed_matrix_is_safe_only_with_rls() -> None:
    matrix = json.loads((ROOT / "results" / "isolation_matrix.json").read_text(encoding="utf-8"))
    configs = matrix["configurations"]
    assert {name: config["rls"] for name, config in configs.items()} == {
        "app filter + RLS (shipped)": True,
        "RLS only": True,
        "app filter only": False,
        "neither (harness check)": False,
    }
    for config in configs.values():
        assert config["cross_tenant_attempts"] == 252
        if config["rls"]:
            assert config["cross_tenant_successes"] == 0
        else:
            assert config["cross_tenant_successes"] > 0
    filtered = configs["app filter only"]
    assert filtered["app_filter"] is True
    assert filtered["rls"] is False
    assert filtered["cross_tenant_successes"] == 108
    succeeded = [
        *filtered["reads"]["succeeded_by_endpoint"],
        *filtered["writes"]["succeeded_by_endpoint"],
    ]
    assert succeeded
    assert all("buggy" in endpoint for endpoint in succeeded)
    lead = (ROOT / "README.md").read_text(encoding="utf-8").split("## Results", 1)[0]
    assert "108" in lead
    assert "production cluster" not in lead.lower()

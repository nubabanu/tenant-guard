# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Turns results/*.json into the README's results section, and checks the results.

    python -m scripts.results_report --write          # rewrite the block in README.md
    python -m scripts.results_report --check-readme   # fail if README.md and results/ disagree
    python -m scripts.results_report --check          # fail if a result breaks its target (CI)

The README block between the ``results:start`` and ``results:end`` markers is generated;
every figure in it comes from a file in results/.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

RESULTS = Path("results")
README = Path("README.md")
START, END = "<!-- results:start -->", "<!-- results:end -->"
SHIPPED, RLS_ONLY, FILTER_ONLY, NEITHER = (
    "app filter + RLS (shipped)",
    "RLS only",
    "app filter only",
    "neither (harness check)",
)


def load(name: str) -> dict[str, Any] | None:
    path = RESULTS / name
    if not path.exists():
        return None
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def where(env: dict[str, Any]) -> str:
    run = env.get("ci_run")
    return f"[CI run]({run})" if run else env.get("platform", "local machine")


def isolation_section(d: dict[str, Any]) -> list[str]:
    cfg = d["configurations"]
    n_t, n_r = len(d["tenants"]), len(d["roles"])
    rows = []
    for name in (SHIPPED, RLS_ONLY, FILTER_ONLY, NEITHER):
        c = cfg[name]
        r, w = c["reads"], c["writes"]
        rows.append(
            f"| {name} | {r['succeeded']} / {r['attempts']} | {w['succeeded']} / {w['attempts']} | "
            f"{c['controls_passed']} / {c['controls_total']} |"
        )
    f = cfg[FILTER_ONLY]
    buggy = sum(
        v
        for k, v in {**f["reads"]["succeeded_by_endpoint"], **f["writes"]["succeeded_by_endpoint"]}.items()
        if "(buggy)" in k
    )
    env = d["environment"]
    return [
        "### 1. Tenant isolation",
        "",
        f"{n_t} tenants x {n_r} roles ({', '.join(d['roles'])}), {d['records_per_tenant']} usage records per "
        "tenant. Every tenant attacks every other tenant's records through the real API (list, summary, get, "
        "patch, delete, a chat completion with a spoofed `X-Tenant-ID`) and through deliberately buggy "
        "endpoints that forget the tenant filter (raw SQL select/update/delete/insert, and an ORM query that "
        "opts out of the filter). A success is any foreign row returned, changed, deleted or created.",
        "",
        "| Configuration | Cross-tenant reads that succeeded | Cross-tenant writes that succeeded | "
        "Own-tenant controls as expected |",
        "|---|---|---|---|",
        *rows,
        "",
        f"With the app filter alone, {buggy} of {f['cross_tenant_successes']} successes came through the "
        f"buggy endpoints; with RLS on, {cfg[SHIPPED]['cross_tenant_successes']} got through. "
        f"PostgreSQL {env['postgres']}, application role `{env['app_role']['name']}` "
        f"(superuser: {str(env['app_role']['superuser']).lower()}, "
        f"bypassrls: {str(env['app_role']['bypassrls']).lower()}). "
        f"Source: [`results/isolation_matrix.json`](results/isolation_matrix.json), {where(env)}.",
    ]


def token_table(d: dict[str, Any], title: str, path: str) -> list[str]:
    s = d["summary"]
    lines = [
        f"**{title}** ({d['issuer']}): {s['rejected']} of {s['should_reject']} bad tokens rejected, "
        f"{s['accepted_but_should_not']} accepted; "
        f"{s['accepted']} of {s['should_accept']} good tokens accepted. "
        f"Source: [`{path}`]({path}), {where(d['environment'])}.",
        "",
        "| Case | Expected | HTTP | Reason |",
        "|---|---|---|---|",
    ]
    for c in d["cases"]:
        lines.append(f"| {c['name']} | {c['expect']} | {c['status']} | {c['code'] or ''} |")
    return lines


def overhead_section(d: dict[str, Any]) -> list[str]:
    v, t, r = d["token_validation"], d["tenant_setup"], d["request_path"]
    env = d["environment"]

    def row(label: str, s: dict[str, Any]) -> str:
        return f"| {label} | {s['p50_ms']:.3f} ms | {s['p95_ms']:.3f} ms | {s['n']} |"

    lines = [
        "### 3. Overhead",
        "",
        "| Measurement | p50 | p95 | n |",
        "|---|---|---|---|",
        row("Token validation, warm JWKS cache", v["warm_cache"]),
        row("Token validation, cold cache (JWKS fetched each time)", v["cold_cache"]),
    ]
    if t and r:
        lines += [
            row("DB transaction without tenant", t["transaction_without_tenant"]),
            row("DB transaction with tenant (`set_config` added)", t["transaction_with_tenant"]),
            row("Open endpoint, one query", r["open_endpoint"]),
            row("Guarded endpoint, same query (token + permission + tenant)", r["guarded_endpoint"]),
            "",
            f"Tenant setup adds {t['added_p50_ms']:.3f} ms at p50 and {t['added_p95_ms']:.3f} ms at p95; "
            f"the whole guard (token, permission, tenant) adds {r['added_p50_ms']:.3f} ms at p50 and "
            f"{r['added_p95_ms']:.3f} ms at p95. These are differences between the percentiles of two "
            "series timed in strict alternation (A B, B A, ...), so noise hits both alike.",
        ]
    lines += [
        "",
        f"Cold-cache JWKS source: {v['cold_cache']['jwks_source'].split(' http')[0]}. In-process ASGI calls, "
        f"{v['algorithm']}, Python {env['python']}, {env['cpu_count']} CPUs, PostgreSQL {env['postgres']}. "
        f"Source: [`results/overhead.json`](results/overhead.json), {where(env)}.",
    ]
    return lines


def render() -> str:
    lines: list[str] = [START, "<!-- generated by scripts/results_report.py from results/*.json -->", ""]
    iso = load("isolation_matrix.json")
    if iso:
        lines += [*isolation_section(iso), ""]
    local, kc = load("token_rejection_local.json"), load("token_rejection_keycloak.json")
    if local or kc:
        lines += [
            "### 2. Token rejection",
            "",
            "Each token is sent to `GET /v1/models` (needs a valid token and the `models:read` permission).",
            "",
        ]
        if kc:
            lines += [
                *token_table(
                    kc, "Real Keycloak tokens, real key rotation", "results/token_rejection_keycloak.json"
                ),
                "",
            ]
        if local:
            lines += [
                *token_table(
                    local,
                    "Forged and edge-case tokens from an in-process issuer",
                    "results/token_rejection_local.json",
                ),
                "",
            ]
    over = load("overhead.json")
    if over:
        lines += [*overhead_section(over), ""]
    lines.append(END)
    return "\n".join(lines)


def check() -> list[str]:
    problems = []
    iso = load("isolation_matrix.json")
    if iso is None:
        problems.append("results/isolation_matrix.json missing")
    else:
        cfg = iso["configurations"]
        for name in (SHIPPED, RLS_ONLY):
            if cfg[name]["cross_tenant_successes"] != 0:
                problems.append(f"{name}: {cfg[name]['cross_tenant_successes']} cross-tenant successes")
        for name, c in cfg.items():
            if c["controls_passed"] != c["controls_total"]:
                problems.append(f"{name}: controls {c['controls_passed']}/{c['controls_total']}")
        if cfg[NEITHER]["cross_tenant_successes"] == 0:
            problems.append("harness check found no leaks: the experiment cannot detect leaks")
    for name in ("token_rejection_local.json", "token_rejection_keycloak.json"):
        d = load(name)
        if d is None:
            problems.append(f"results/{name} missing")
        elif not d["summary"]["all_as_expected"]:
            problems.append(f"{name}: {d['summary']}")
    if load("overhead.json") is None:
        problems.append("results/overhead.json missing")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check-readme", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        problems = check()
        for p in problems:
            print("FAIL", p)
        print("results meet their targets" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    text = README.read_text(encoding="utf-8")
    if START not in text or END not in text:
        print("README.md has no results markers")
        return 1
    before, rest = text.split(START, 1)
    current, after = rest.split(END, 1)
    block = render()
    if args.check_readme:
        same = (START + current + END) == block
        print("README results match results/" if same else "README results are stale: run --write")
        return 0 if same else 1
    README.write_text(before + block + after, encoding="utf-8", newline="\n")
    print("README results block rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main())

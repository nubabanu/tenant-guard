# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Result 3: what does the guard cost per request?

1. Token validation with a warm JWKS cache (signature + claims, no I/O).
2. Token validation with a cold cache: a fresh cache per call, so every call also
   fetches the JWKS over HTTP (from Keycloak when ``--keycloak-url`` is given, otherwise
   from a local HTTP server).
3. Tenant setup in PostgreSQL: a transaction with ``set_config('app.tenant_id', ...)``
   versus the same transaction without it.
4. The whole path inside the gateway: a protected endpoint (token, permission, tenant
   session, one query) versus an open endpoint that runs the same query.

    python -m scripts.overhead --owner-url postgresql+asyncpg://postgres@127.0.0.1:5432/tenant_guard \\
        [--keycloak-url http://localhost:8080]
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import platform
import socket
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any

import httpx
import uvicorn
from fastapi import APIRouter, Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from inference_gateway.devdb import app_url, ensure_database, fresh_schema
from inference_gateway.local import build_local_stack
from tenant_guard import Principal, TenantDB, require, system_session, tenant_session, tenant_sessionmaker
from tenant_guard.auth import JWKSCache, TokenPolicy, TokenValidator
from tenant_guard.testing import LocalIssuer


def percentile(sorted_ms: list[float], q: float) -> float:
    return sorted_ms[min(len(sorted_ms) - 1, round(q * (len(sorted_ms) - 1)))]


def stats(samples_ns: list[int]) -> dict[str, float]:
    ms = sorted(s / 1e6 for s in samples_ns)
    return {
        "n": len(ms),
        "p50_ms": round(percentile(ms, 0.50), 4),
        "p95_ms": round(percentile(ms, 0.95), 4),
        "p99_ms": round(percentile(ms, 0.99), 4),
        "mean_ms": round(sum(ms) / len(ms), 4),
    }


async def timed(fn: Callable[[], Awaitable[Any]], n: int, warmup: int) -> list[int]:
    for _ in range(warmup):
        await fn()
    samples = []
    for _ in range(n):
        start = time.perf_counter_ns()
        await fn()
        samples.append(time.perf_counter_ns() - start)
    return samples


async def timed_pair(
    a: Callable[[], Awaitable[Any]], b: Callable[[], Awaitable[Any]], n: int, warmup: int
) -> tuple[list[int], list[int]]:
    """Time two calls in strict alternation (A B, B A, ...), so noise and drift hit both alike."""
    for _ in range(warmup):
        await a()
        await b()
    samples_a: list[int] = []
    samples_b: list[int] = []
    for i in range(n):
        order = ((a, samples_a), (b, samples_b)) if i % 2 == 0 else ((b, samples_b), (a, samples_a))
        for fn, out in order:
            start = time.perf_counter_ns()
            await fn()
            out.append(time.perf_counter_ns() - start)
    return samples_a, samples_b


def serve_jwks(issuer: LocalIssuer) -> tuple[str, uvicorn.Server]:
    app = FastAPI()

    @app.get("/certs")
    async def certs() -> dict[str, Any]:
        return issuer.jwks()

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    return f"http://127.0.0.1:{port}/certs", server


async def keycloak_token(base: str) -> tuple[str, str, str]:
    realm = base.rstrip("/") + "/realms/tenant-guard"
    async with httpx.AsyncClient() as client:
        response = await client.post(
            realm + "/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "tg-cli",
                "username": "alice",
                "password": "test-password",
            },
        )
        response.raise_for_status()
    return response.json()["access_token"], realm, realm + "/protocol/openid-connect/certs"


async def measure_validation(keycloak_url: str | None, n_warm: int, n_cold: int) -> dict[str, Any]:
    issuer = LocalIssuer()
    policy = TokenPolicy(
        issuer=issuer.issuer, audience=issuer.audience, role_clients=(issuer.client_id,), token_type="Bearer"
    )
    token = issuer.token(client_roles={issuer.client_id: ["viewer"]})
    async with httpx.AsyncClient(transport=issuer.transport()) as mock:
        warm = TokenValidator(policy, JWKSCache(issuer.jwks_url, http_client=mock))
        warm_samples = await timed(lambda: warm.validate(token), n_warm, warmup=200)

    server = None
    if keycloak_url:
        cold_token, kc_issuer, jwks_url = await keycloak_token(keycloak_url)
        cold_policy = TokenPolicy(
            issuer=kc_issuer,
            audience="inference-gateway",
            role_clients=("inference-gateway",),
            token_type="Bearer",
        )
        source = f"Keycloak JWKS endpoint {jwks_url}"
    else:
        jwks_url, server = serve_jwks(issuer)
        cold_token, cold_policy = token, policy
        source = f"local HTTP server {jwks_url}"

    async with httpx.AsyncClient() as client:  # keep-alive: we measure the fetch, not TCP setup

        async def cold() -> None:
            await TokenValidator(cold_policy, JWKSCache(jwks_url, http_client=client)).validate(cold_token)

        cold_samples = await timed(cold, n_cold, warmup=20)
    if server is not None:
        server.should_exit = True
    return {
        "warm_cache": stats(warm_samples),
        "cold_cache": {**stats(cold_samples), "jwks_source": source},
        "algorithm": "RS256, 2048-bit key",
    }


async def measure_database(owner_url: str, n: int) -> tuple[dict[str, Any], dict[str, Any]]:
    await ensure_database(owner_url)
    owner = create_async_engine(owner_url)
    await fresh_schema(owner, rls=True)
    await owner.dispose()
    engine = create_async_engine(app_url(owner_url), pool_size=1, max_overflow=0)
    maker = tenant_sessionmaker(engine)

    async def with_tenant() -> None:
        async with tenant_session(maker, "acme") as s:
            await s.execute(text("SELECT 1"))
            await s.commit()

    async def without_tenant() -> None:
        async with system_session(maker) as s:
            await s.execute(text("SELECT 1"))
            await s.commit()

    plain, tenant = await timed_pair(without_tenant, with_tenant, n, warmup=100)
    p, t = stats(plain), stats(tenant)
    tenant_setup = {
        "transaction_without_tenant": p,
        "transaction_with_tenant": t,
        "added_p50_ms": round(t["p50_ms"] - p["p50_ms"], 4),
        "added_p95_ms": round(t["p95_ms"] - p["p95_ms"], 4),
    }

    # Whole request path inside the gateway (in-process ASGI, no network).
    stack = build_local_stack(engine)
    bench = APIRouter(prefix="/bench")

    @bench.get("/open")
    async def open_endpoint() -> dict[str, int]:
        async with system_session(maker) as s:
            await s.execute(text("SELECT 1"))
        return {"ok": 1}

    @bench.get("/guarded")
    async def guarded_endpoint(
        _: Annotated[Principal, Depends(require("usage:read"))], db: TenantDB
    ) -> dict[str, int]:
        await db.execute(text("SELECT 1"))
        return {"ok": 1}

    stack.app.include_router(bench)
    client = stack.client(stack.token("acme", "viewer"))

    async def call(path: str) -> None:
        response = await client.get(path)
        assert response.status_code == 200, response.text

    open_s, guarded_s = await timed_pair(
        lambda: call("/bench/open"), lambda: call("/bench/guarded"), n, warmup=100
    )
    await stack.aclose()
    await engine.dispose()
    o, g = stats(open_s), stats(guarded_s)
    request_path = {
        "open_endpoint": o,
        "guarded_endpoint": g,
        "added_p50_ms": round(g["p50_ms"] - o["p50_ms"], 4),
        "added_p95_ms": round(g["p95_ms"] - o["p95_ms"], 4),
        "note": "both endpoints run SELECT 1 on PostgreSQL; the guarded one also validates a token "
        "(warm JWKS cache), checks a permission and binds the tenant (app filter + SET LOCAL)",
    }
    return tenant_setup, request_path


async def run(owner_url: str | None, keycloak_url: str | None, n: int) -> dict[str, Any]:
    validation = await measure_validation(keycloak_url, n_warm=n, n_cold=max(200, n // 10))
    tenant_setup = request_path = None
    postgres = None
    if owner_url:
        tenant_setup, request_path = await measure_database(owner_url, n)
        engine = create_async_engine(owner_url)
        async with engine.connect() as conn:
            postgres = await conn.scalar(text("SHOW server_version"))
        await engine.dispose()
    return {
        "what": "added latency of token validation and tenant setup",
        "generated_by": "scripts/overhead.py",
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
            "cpu_count": os.cpu_count(),
            "postgres": postgres,
            "ci_run": os.environ.get("CI_RUN_URL"),
        },
        "token_validation": validation,
        "tenant_setup": tenant_setup,
        "request_path": request_path,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--owner-url", default=os.environ.get("TG_PG_OWNER_URL"))
    parser.add_argument("--keycloak-url", default=os.environ.get("TG_KEYCLOAK_URL"))
    parser.add_argument("-n", type=int, default=3000)
    parser.add_argument("--out", type=Path, default=Path("results/overhead.json"))
    args = parser.parse_args()
    result = asyncio.run(run(args.owner_url, args.keycloak_url, args.n))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    v = result["token_validation"]
    print("validate warm  ", v["warm_cache"])
    print("validate cold  ", v["cold_cache"])
    if result["tenant_setup"]:
        print("tenant setup   ", {k: result["tenant_setup"][k] for k in ("added_p50_ms", "added_p95_ms")})
        print("request path   ", {k: result["request_path"][k] for k in ("added_p50_ms", "added_p95_ms")})


if __name__ == "__main__":
    main()

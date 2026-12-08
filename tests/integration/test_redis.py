# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""The token bucket on a real Redis (the Lua script, TIME and PEXPIRE behave as in production)."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator

import pytest
from redis.asyncio import Redis

from tenant_guard import BucketConfig, TokenBucketLimiter

from .conftest import REDIS_URL, needs_redis

pytestmark = [pytest.mark.integration, needs_redis]


@pytest.fixture
async def redis() -> AsyncIterator[Redis]:
    assert REDIS_URL
    client = Redis.from_url(REDIS_URL)
    yield client
    await client.aclose()


async def test_concurrent_replicas_share_one_bucket(redis: Redis) -> None:  # noqa: ARG001
    prefix = f"test:{uuid.uuid4().hex}:"
    # Four "replicas", each with its own client and limiter, all hammering one tenant.
    replicas = [
        TokenBucketLimiter(Redis.from_url(REDIS_URL or ""), BucketConfig(20, 0.001), prefix=prefix)
        for _ in range(4)
    ]
    decisions = await asyncio.gather(*(r.take("acme") for r in replicas for _ in range(25)))
    assert sum(d.allowed for d in decisions) == 20
    for r in replicas:
        await r.redis.aclose()


async def test_refill_and_expiry(redis: Redis) -> None:
    prefix = f"test:{uuid.uuid4().hex}:"
    limiter = TokenBucketLimiter(redis, BucketConfig(2, 10), prefix=prefix)
    assert (await limiter.take("acme")).allowed
    assert (await limiter.take("acme")).allowed
    denied = await limiter.take("acme")
    assert not denied.allowed
    assert 0 < denied.retry_after <= 0.1
    await asyncio.sleep(0.25)
    assert (await limiter.take("acme")).allowed
    ttl = await redis.pttl(prefix + "acme")
    assert 0 < ttl <= 1200  # idle buckets expire instead of piling up

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

import asyncio

import pytest
from fakeredis import FakeAsyncRedis
from redis.asyncio import Redis

from tenant_guard import BucketConfig, TokenBucketLimiter


@pytest.fixture
def redis() -> FakeAsyncRedis:
    return FakeAsyncRedis()


async def test_burst_up_to_capacity_then_refuse(redis: FakeAsyncRedis) -> None:
    limiter = TokenBucketLimiter(redis, BucketConfig(capacity=5, refill_per_second=0.01))
    decisions = [await limiter.take("acme") for _ in range(7)]
    assert [d.allowed for d in decisions] == [True] * 5 + [False] * 2
    assert decisions[-1].retry_after > 0
    assert decisions[-1].headers()["Retry-After"].isdigit()


async def test_buckets_are_per_tenant(redis: FakeAsyncRedis) -> None:
    limiter = TokenBucketLimiter(redis, BucketConfig(capacity=2, refill_per_second=0.01))
    for _ in range(2):
        assert (await limiter.take("acme")).allowed
    assert not (await limiter.take("acme")).allowed
    assert (await limiter.take("globex")).allowed  # acme's flood does not touch globex


async def test_refill_over_time(redis: FakeAsyncRedis) -> None:
    limiter = TokenBucketLimiter(redis, BucketConfig(capacity=2, refill_per_second=20))
    assert (await limiter.take("acme")).allowed
    assert (await limiter.take("acme")).allowed
    assert not (await limiter.take("acme")).allowed
    await asyncio.sleep(0.12)  # 20 tokens/s -> ~2 tokens back
    assert (await limiter.take("acme")).allowed


async def test_per_tenant_override(redis: FakeAsyncRedis) -> None:
    limiter = TokenBucketLimiter(
        redis,
        BucketConfig(1, 0.01),
        per_tenant={"big-customer": BucketConfig(capacity=10, refill_per_second=1)},
    )
    assert sum([(await limiter.take("big-customer")).allowed for _ in range(10)]) == 10
    assert sum([(await limiter.take("small")).allowed for _ in range(10)]) == 1


async def test_cost_larger_than_capacity_is_never_allowed(redis: FakeAsyncRedis) -> None:
    limiter = TokenBucketLimiter(redis, BucketConfig(capacity=3, refill_per_second=1))
    assert not (await limiter.take("acme", cost=4)).allowed


async def test_concurrent_takes_never_exceed_capacity(redis: FakeAsyncRedis) -> None:
    limiter = TokenBucketLimiter(redis, BucketConfig(capacity=10, refill_per_second=0.001))
    decisions = await asyncio.gather(*(limiter.take("acme") for _ in range(50)))
    assert sum(d.allowed for d in decisions) == 10


@pytest.mark.parametrize(("fail_open", "allowed"), [(True, True), (False, False)])
async def test_redis_down(fail_open: bool, allowed: bool) -> None:
    dead = Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)
    limiter = TokenBucketLimiter(dead, BucketConfig(5, 1), fail_open=fail_open)
    assert (await limiter.take("acme")).allowed is allowed
    assert limiter.errors == 1
    await dead.aclose()


def test_bucket_config_validation() -> None:
    with pytest.raises(ValueError, match="positive"):
        BucketConfig(0, 1)

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Per-tenant token-bucket rate limiting in Redis.

One Lua script does read, refill, take and write in a single atomic step, so any
number of gateway replicas share one bucket per tenant without races. The script
reads the clock from Redis (``TIME``), so replicas with skewed clocks cannot hand
out extra tokens.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

log = logging.getLogger(__name__)

_TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local state = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(state[1])
local ts = tonumber(state[2])
if tokens == nil or ts == nil then
  tokens = capacity
  ts = now
end
tokens = math.min(capacity, tokens + math.max(0, now - ts) * rate)
local allowed = 0
local retry_after = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
else
  retry_after = (cost - tokens) / rate
end
redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(now))
redis.call('PEXPIRE', key, math.ceil(capacity / rate * 1000) + 1000)
return {allowed, tostring(tokens), tostring(retry_after)}
"""


@dataclass(frozen=True, slots=True)
class BucketConfig:
    capacity: float
    """Largest burst, in requests."""
    refill_per_second: float
    """Sustained rate, in requests per second."""

    def __post_init__(self) -> None:
        if self.capacity <= 0 or self.refill_per_second <= 0:
            raise ValueError("capacity and refill_per_second must be positive")


@dataclass(frozen=True, slots=True)
class RateDecision:
    allowed: bool
    remaining: float
    retry_after: float
    limit: float

    def headers(self) -> dict[str, str]:
        out = {
            "X-RateLimit-Limit": f"{self.limit:g}",
            "X-RateLimit-Remaining": str(math.floor(self.remaining)),
        }
        if not self.allowed:
            out["Retry-After"] = str(max(1, math.ceil(self.retry_after)))
        return out


class TokenBucketLimiter:
    def __init__(
        self,
        redis: Redis,
        default: BucketConfig,
        *,
        per_tenant: Mapping[str, BucketConfig] | None = None,
        prefix: str = "tg:rl:",
        fail_open: bool = True,
    ) -> None:
        self.redis = redis
        self.default = default
        self.per_tenant = dict(per_tenant or {})
        self.prefix = prefix
        self.fail_open = fail_open
        self._script: Any = redis.register_script(_TOKEN_BUCKET_LUA)
        self.errors = 0

    def config_for(self, tenant_id: str) -> BucketConfig:
        return self.per_tenant.get(tenant_id, self.default)

    async def take(self, tenant_id: str, cost: float = 1.0) -> RateDecision:
        config = self.config_for(tenant_id)
        if cost > config.capacity:
            return RateDecision(False, config.capacity, math.inf, config.capacity)
        try:
            allowed, remaining, retry_after = await self._script(
                keys=[self.prefix + tenant_id],
                args=[config.capacity, config.refill_per_second, cost],
            )
        except RedisError as exc:
            # A rate limiter protects capacity; it is not the security boundary (auth and
            # tenancy are). Failing open keeps the service up when Redis is down.
            self.errors += 1
            log.warning(
                "rate limiter unavailable (%s); %s", exc, "allowing" if self.fail_open else "refusing"
            )
            return RateDecision(self.fail_open, 0.0, 1.0, config.capacity)
        return RateDecision(
            allowed=int(allowed) == 1,
            remaining=float(remaining),
            retry_after=float(retry_after),
            limit=config.capacity,
        )

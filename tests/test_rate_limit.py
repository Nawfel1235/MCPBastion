import asyncio

import pytest

from mcp_auth.api_key import SlidingWindowRateLimiter


@pytest.mark.asyncio
async def test_rate_limit_is_enforced() -> None:
    limiter = SlidingWindowRateLimiter(limit=2, window_seconds=60)
    assert (await limiter.consume("client-a"))[0]
    assert (await limiter.consume("client-a"))[0]
    allowed, retry_after = await limiter.consume("client-a")
    assert not allowed
    assert retry_after > 0


@pytest.mark.asyncio
async def test_rate_limit_resets_after_window() -> None:
    limiter = SlidingWindowRateLimiter(limit=1, window_seconds=0.02)
    assert (await limiter.consume("client-a"))[0]
    await asyncio.sleep(0.03)
    assert (await limiter.consume("client-a"))[0]


@pytest.mark.asyncio
async def test_rate_limits_are_isolated_per_key() -> None:
    limiter = SlidingWindowRateLimiter(limit=1, window_seconds=60)
    assert (await limiter.consume("client-a"))[0]
    assert (await limiter.consume("client-b"))[0]
    assert not (await limiter.consume("client-a"))[0]


@pytest.mark.asyncio
async def test_manual_rate_limit_reset() -> None:
    limiter = SlidingWindowRateLimiter(limit=1, window_seconds=60)
    await limiter.consume("client-a")
    await limiter.reset("client-a")
    assert (await limiter.consume("client-a"))[0]

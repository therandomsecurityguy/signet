import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

import { DurableObjectRateLimitStore } from '../../adapters/rate-limit-do.js';

// Runs against the real Durable Object runtime inside workerd: the store
// talks to `RateLimiterDO` instances through the RATE_LIMITER namespace, so
// these tests cover the DO class, its storage/alarm handling, and the
// strictly ordered counter semantics.
describe('DurableObjectRateLimitStore (workerd Durable Object)', () => {
  it('counts a fixed window per key with a stable reset', async () => {
    const store = new DurableObjectRateLimitStore(env.RATE_LIMITER);
    const windowMs = 60_000;

    const first = await store.increment('auth:one', windowMs);
    expect(first.count).toBe(1);
    expect(first.resetAt).toBeGreaterThan(Date.now());

    const second = await store.increment('auth:one', windowMs);
    expect(second.count).toBe(2);
    // Same window: the reset time must not move on subsequent increments.
    expect(second.resetAt).toBe(first.resetAt);

    await expect(store.peek('auth:one')).resolves.toEqual(second);
  });

  it('isolates keys (one object per key)', async () => {
    const store = new DurableObjectRateLimitStore(env.RATE_LIMITER);
    await store.increment('auth:a', 60_000);
    await store.increment('auth:a', 60_000);

    await expect(store.peek('auth:b')).resolves.toMatchObject({ count: 0 });
    await expect(store.increment('auth:b', 60_000)).resolves.toMatchObject({ count: 1 });
  });

  it('serializes concurrent increments across callers (strict per-key ordering)', async () => {
    const store = new DurableObjectRateLimitStore(env.RATE_LIMITER);
    const results = await Promise.all(
      Array.from({ length: 10 }, () => store.increment('auth:burst', 60_000)),
    );
    // Every increment lands exactly once — the counts are a permutation of
    // 1..10 with the same window, which a lost update or double count would
    // break. This is the property the Redis INCR window provides on the k8s
    // lane.
    expect(results.map((result) => result.count).sort((a, b) => a - b)).toEqual([
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    ]);
  });

  it('expires windows', async () => {
    const store = new DurableObjectRateLimitStore(env.RATE_LIMITER);
    await store.increment('auth:short', 50);
    await new Promise((resolve) => setTimeout(resolve, 80));
    await expect(store.peek('auth:short')).resolves.toMatchObject({ count: 0 });
    // The next increment starts a fresh window.
    await expect(store.increment('auth:short', 50)).resolves.toMatchObject({ count: 1 });
  });
});

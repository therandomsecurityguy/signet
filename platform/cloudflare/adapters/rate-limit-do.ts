import type {
  RateLimitResult,
  RateLimitStore,
} from '../../../service/mcp/src/app/middleware/rate-limit-store.js';

// Durable Object rate limiter for the Workers lane.
//
// One Durable Object per rate-limit key (the object id derives from the key),
// fixed window in DO storage. A DO is single-threaded and serializes requests
// that reach the same object, so concurrent increments from any number of
// Worker isolates are strictly ordered — the Cloudflare-native equivalent of
// the Redis INCR window, with the same { count, resetAt } contract. The
// object schedules an alarm at window end to delete its state, so abandoned
// keys do not accumulate; the alarm is rescheduled defensively if it fires
// before the window actually elapses.
//
// Each Worker (mcp, api) hosts its own RateLimiterDO class — limits are per
// plane on this lane. Sharing one limiter across both planes would bind one
// Worker's DO class from the other via `script_name`; that is a deliberate
// deployment-coupling choice left out of the POC (see README).
const WINDOW_KEY = 'window';

export class RateLimiterDO {
  constructor(private readonly state: DurableObjectStateLike) {}

  async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);

    if (request.method === 'POST' && pathname === '/increment') {
      const body = (await request.json()) as { window_ms: number };
      const now = Date.now();
      const entry = await this.state.storage.get<RateLimitResult>(WINDOW_KEY);
      const next: RateLimitResult =
        entry && now <= entry.resetAt
          ? { count: entry.count + 1, resetAt: entry.resetAt }
          : { count: 1, resetAt: now + body.window_ms };
      await this.state.storage.put(WINDOW_KEY, next);
      await this.state.storage.setAlarm(next.resetAt);
      return Response.json(next);
    }

    if (request.method === 'POST' && pathname === '/peek') {
      const now = Date.now();
      const entry = await this.state.storage.get<RateLimitResult>(WINDOW_KEY);
      if (!entry || now > entry.resetAt) {
        return Response.json({ count: 0, resetAt: now } satisfies RateLimitResult);
      }
      return Response.json(entry);
    }

    return new Response('not found', { status: 404 });
  }

  async alarm(): Promise<void> {
    const entry = await this.state.storage.get<RateLimitResult>(WINDOW_KEY);
    if (entry && Date.now() < entry.resetAt) {
      await this.state.storage.setAlarm(entry.resetAt);
      return;
    }
    await this.state.storage.delete(WINDOW_KEY);
  }
}

// The store adapter the entries inject into `buildAppDependencies`
// (`rate_limit_store`): the service wraps it with its in-memory fallback, so
// a DO failure degrades to per-isolate limits instead of bypassing them.
export class DurableObjectRateLimitStore implements RateLimitStore {
  constructor(private readonly namespace: DurableObjectNamespaceLike) {}

  async increment(key: string, windowMs: number): Promise<RateLimitResult> {
    return await this.call(key, '/increment', windowMs);
  }

  async peek(key: string): Promise<RateLimitResult> {
    return await this.call(key, '/peek');
  }

  private async call(key: string, path: string, windowMs?: number): Promise<RateLimitResult> {
    const stub = this.namespace.get(this.namespace.idFromName(key));
    const response = await stub.fetch(`https://rate-limiter${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ window_ms: windowMs ?? 0 }),
    });
    if (!response.ok) {
      throw new Error(`rate limiter Durable Object failed with HTTP ${response.status}`);
    }
    return (await response.json()) as RateLimitResult;
  }
}

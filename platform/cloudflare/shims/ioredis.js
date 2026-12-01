// Workers shim for `ioredis`.
//
// The k8s services use Redis for the global rate limiter; Redis is TCP-only
// and not reachable from workerd. The read-plane middleware falls back to the
// in-memory store when REDIS_URL is unset, which is the Cloudflare-native
// configuration (a Durable Object rate-limit adapter is the planned global
// upgrade). This shim keeps the module graph loadable and fails explicitly
// if a Redis client is ever constructed.
//
// Plain JS on purpose: see shims/readable-stream.js.
const unavailable = () => {
  throw new Error(
    'ioredis is not available on the Cloudflare Workers target; unset REDIS_URL (in-memory limiter) or use the Durable Object rate-limit adapter.',
  );
};

export class Redis {
  constructor() {
    unavailable();
  }
}

export default { Redis };

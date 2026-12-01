import { collectDefaultMetrics, Counter, Histogram, Registry } from 'prom-client';

export const registry = new Registry();

// Default process metrics (CPU, memory, event loop, fds) are Node-only
// instrumentation: workerd implements only part of `process`, and
// collectDefaultMetrics probes `process.cpuUsage()` eagerly at registration
// (it throws there). Probe the exact capability and keep the service's own
// metrics registered either way — the Cloudflare-native lane scrapes those.
const hasNodeProcessMetrics = (() => {
  try {
    process.cpuUsage();
    return true;
  } catch {
    return false;
  }
})();

if (hasNodeProcessMetrics) {
  collectDefaultMetrics({ register: registry });
}

export const httpRequestsTotal = new Counter({
  name: 'http_requests_total',
  help: 'Total HTTP requests handled by the service.',
  labelNames: ['method', 'route', 'status'] as const,
  registers: [registry],
});

export const httpRequestDurationSeconds = new Histogram({
  name: 'http_request_duration_seconds',
  help: 'HTTP request duration in seconds.',
  labelNames: ['method', 'route', 'status'] as const,
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
  registers: [registry],
});

import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// Two Workers, one target: the mcp read plane and the api management plane
// each boot their own entry against their own wrangler config (same resource
// names — one Signet instance), and adapter tests run under the mcp project
// because the bindings they cover are identical on both.
//
// `resolve.alias` keeps Node-only packages loadable-but-inert on the Workers
// lane (they are reachable from the shared service code but never usable
// here); the same aliases live in wrangler.toml/wrangler.api.toml `[alias]`
// for `wrangler deploy`, so both lanes resolve identically. See shims/*.js.
const alias = {
  '@opentelemetry/api': fileURLToPath(new URL('./shims/opentelemetry-api.js', import.meta.url)),
  'readable-stream': fileURLToPath(new URL('./shims/readable-stream.js', import.meta.url)),
  ioredis: fileURLToPath(new URL('./shims/ioredis.js', import.meta.url)),
  '@duckdb/node-api': fileURLToPath(new URL('./shims/duckdb-node-api.js', import.meta.url)),
  'snowflake-sdk': fileURLToPath(new URL('./shims/snowflake-sdk.js', import.meta.url)),
  sqlite3: fileURLToPath(new URL('./shims/sqlite3.js', import.meta.url)),
  pg: fileURLToPath(new URL('./shims/pg.js', import.meta.url)),
};

export default defineConfig({
  test: {
    projects: [
      {
        plugins: [cloudflareTest({ wrangler: { configPath: './wrangler.toml' } })],
        resolve: { alias },
        test: {
          name: 'mcp',
          include: ['tests/mcp/**/*.spec.ts', 'tests/adapters/**/*.spec.ts'],
          // The e2e's first request composes the whole service graph under
          // workerd (module loading dominates); give cold composition room.
          testTimeout: 120_000,
        },
      },
      {
        plugins: [cloudflareTest({ wrangler: { configPath: './wrangler.api.toml' } })],
        resolve: { alias },
        test: {
          name: 'api',
          include: ['tests/api/**/*.spec.ts'],
          testTimeout: 120_000,
        },
      },
      {
        plugins: [cloudflareTest({ wrangler: { configPath: './wrangler.sidecars.toml' } })],
        resolve: { alias },
        test: {
          // The container workers share this project: sidecar routing and the
          // webapp transport both run under workerd against stubbed container
          // stubs. The webapp spec deliberately does NOT boot
          // wrangler.webapp.toml here — that config's container image build
          // (npm ci + native compile) is multi-minute and belongs in the
          // containers CI job, not in a vitest pool-start budget.
          name: 'containers',
          include: ['tests/sidecars/**/*.spec.ts', 'tests/webapp/**/*.spec.ts'],
          testTimeout: 120_000,
        },
      },
    ],
  },
});

import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// vitest contract: the Workers plugin boots the real entry under workerd with
// the bindings from the same wrangler.toml the deploy lane uses.
//
// `resolve.alias` keeps Node-only packages loadable-but-inert on the Workers
// lane (they are reachable from the shared service code but never usable
// here); the same aliases live in wrangler.toml `[alias]` for `wrangler
// deploy`, so both lanes resolve identically. See shims/*.ts.
export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.toml' },
    }),
  ],
  test: {
    // The e2e's first request composes the whole service graph under workerd
    // (module loading dominates); give cold composition room.
    testTimeout: 120_000,
  },
  resolve: {
    alias: {
      '@opentelemetry/api': fileURLToPath(new URL('./shims/opentelemetry-api.js', import.meta.url)),
      'readable-stream': fileURLToPath(new URL('./shims/readable-stream.js', import.meta.url)),
      '@duckdb/node-api': fileURLToPath(new URL('./shims/duckdb-node-api.js', import.meta.url)),
      ioredis: fileURLToPath(new URL('./shims/ioredis.js', import.meta.url)),
      'snowflake-sdk': fileURLToPath(new URL('./shims/snowflake-sdk.js', import.meta.url)),
      sqlite3: fileURLToPath(new URL('./shims/sqlite3.js', import.meta.url)),
      pg: fileURLToPath(new URL('./shims/pg.js', import.meta.url)),
    },
  },
});

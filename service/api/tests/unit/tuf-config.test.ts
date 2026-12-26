import { describe, expect, it } from 'vitest';

import { loadEnv } from '../../src/infrastructure/config/env.js';

const base = {
  NODE_ENV: 'test',
  LOG_LEVEL: 'silent',
  DATABASE_URL: ':memory:',
  REGISTRY_GRAPH_BACKEND: 'memory',
};

describe('TUF bootstrap configuration', () => {
  it('is disabled by default and accepts an empty bootstrap mapping', () => {
    const env = loadEnv(base);
    expect(env.TUF_ENABLED).toBe(false);
    expect(env.TUF_REQUIRE_PQC).toBe(false);
    expect(env.TUF_ROOT_BOOTSTRAP).toBe('{}');
  });

  it('requires at least one out-of-band root when enabled', () => {
    expect(() => loadEnv({ ...base, TUF_ENABLED: 'true' })).toThrow(/at least one TUF_ROOT_BOOTSTRAP/);
  });

  it('rejects malformed mappings and invalid repository IDs or digests', () => {
    for (const tufRootBootstrap of [
      'not-json',
      '[]',
      JSON.stringify({ signet: 'not-a-digest' }),
      JSON.stringify({ 'bad/repository': 'a'.repeat(64) }),
    ]) {
      expect(() => loadEnv({ ...base, TUF_ROOT_BOOTSTRAP: tufRootBootstrap })).toThrow();
    }
  });

  it('accepts a pinned bootstrap root when enabled', () => {
    const env = loadEnv({
      ...base,
      TUF_ENABLED: 'true',
      TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: 'a'.repeat(64) }),
    });
    expect(env.TUF_ENABLED).toBe(true);
    expect(env.TUF_REQUIRE_PQC).toBe(false);
    expect(JSON.parse(env.TUF_ROOT_BOOTSTRAP)).toEqual({ signet: 'a'.repeat(64) });
  });

  it('requires TUF_ENABLED=true for TUF_REQUIRE_PQC=true and rejects invalid values', () => {
    expect(() => loadEnv({ ...base, TUF_REQUIRE_PQC: 'true' })).toThrow(
      'TUF_REQUIRE_PQC=true requires TUF_ENABLED=true.',
    );
    expect(() =>
      loadEnv({
        ...base,
        TUF_ENABLED: 'true',
        TUF_REQUIRE_PQC: 'yes',
        TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: 'a'.repeat(64) }),
      }),
    ).toThrow();
    const env = loadEnv({
      ...base,
      TUF_ENABLED: 'true',
      TUF_REQUIRE_PQC: 'true',
      TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: 'a'.repeat(64) }),
    });
    expect(env.TUF_REQUIRE_PQC).toBe(true);
  });
});

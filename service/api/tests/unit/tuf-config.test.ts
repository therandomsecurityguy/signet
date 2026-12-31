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
    expect(env.TUF_REQUIRE_PQC).toBe(true);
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
    expect(env.TUF_REQUIRE_PQC).toBe(true);
    expect(JSON.parse(env.TUF_ROOT_BOOTSTRAP)).toEqual({ signet: 'a'.repeat(64) });
  });

  it('validates TUF signer and timestamp renewal configuration fail-closed', () => {
    const defaults = loadEnv(base);
    expect(defaults.TUF_SIGNER_TIMEOUT_MS).toBe(5000);
    expect(defaults.TUF_SIGNER_MAX_ATTEMPTS).toBe(2);
    expect(defaults.TUF_SIGNER_ALLOW_HTTP).toBe(false);
    expect(defaults.TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS).toBe(86400);
    expect(defaults.TUF_TIMESTAMP_MAX_LIFETIME_SECONDS).toBe(604800);
    expect(defaults.TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS).toBe(86400);

    const configured = loadEnv({
      ...base,
      TUF_SIGNER_URL: 'https://signer.example.test/sign',
      TUF_SIGNER_ALLOWED_ORIGINS: 'https://signer.example.test',
      TUF_SIGNER_TOKEN: 'secret-token',
      TUF_SIGNER_TIMEOUT_MS: '2500',
      TUF_SIGNER_MAX_ATTEMPTS: '3',
      TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS: '1800',
      TUF_TIMESTAMP_MAX_LIFETIME_SECONDS: '3600',
    });
    expect(configured.TUF_SIGNER_URL).toBe('https://signer.example.test/sign');
    expect(configured.TUF_SIGNER_TOKEN).toBe('secret-token');
    expect(configured.TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS).toBe(1800);

    for (const invalid of [
      { TUF_SIGNER_URL: 'http://signer.example.test/sign' },
      { TUF_SIGNER_URL: 'https://user:pass@signer.example.test/sign' },
      {
        TUF_SIGNER_URL: 'https://signer.example.test/sign',
        TUF_SIGNER_ALLOWED_ORIGINS: 'https://other.example.test',
      },
      {
        TUF_SIGNER_URL: 'https://signer.example.test/sign',
        TUF_SIGNER_ALLOWED_ORIGINS: 'https://signer.example.test/path',
      },
      { TUF_SIGNER_TOKEN: 'secret-without-url' },
      {
        TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS: '7200',
        TUF_TIMESTAMP_MAX_LIFETIME_SECONDS: '3600',
      },
      { TUF_SIGNER_TIMEOUT_MS: '50' },
      { TUF_SIGNER_MAX_ATTEMPTS: '6' },
    ]) {
      expect(() => loadEnv({ ...base, ...invalid })).toThrow();
    }

    const devHttp = loadEnv({
      ...base,
      TUF_SIGNER_URL: 'http://127.0.0.1:8787/sign',
      TUF_SIGNER_ALLOW_HTTP: 'true',
    });
    expect(devHttp.TUF_SIGNER_ALLOW_HTTP).toBe(true);
    expect(() =>
      loadEnv({
        ...base,
        NODE_ENV: 'production',
        TUF_SIGNER_URL: 'http://127.0.0.1:8787/sign',
        TUF_SIGNER_ALLOW_HTTP: 'true',
        AUTH_MODE: 'okta',
        OKTA_MODE: 'real',
        CORS_ALLOWED_ORIGINS: 'https://app.example.test',
        API_KEY_PEPPER: 'pepper',
      }),
    ).toThrow(/TUF_SIGNER_ALLOW_HTTP is not allowed in production/);
  });

  it('defaults TUF_REQUIRE_PQC to true, supports explicit opt-out, and rejects invalid values', () => {
    expect(loadEnv({ ...base, TUF_REQUIRE_PQC: 'true' }).TUF_REQUIRE_PQC).toBe(true);
    expect(() =>
      loadEnv({
        ...base,
        TUF_ENABLED: 'true',
        TUF_REQUIRE_PQC: 'yes',
        TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: 'a'.repeat(64) }),
      }),
    ).toThrow();
    const optOut = loadEnv({
      ...base,
      TUF_ENABLED: 'true',
      TUF_REQUIRE_PQC: 'false',
      TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: 'a'.repeat(64) }),
    });
    expect(optOut.TUF_REQUIRE_PQC).toBe(false);
  });
});

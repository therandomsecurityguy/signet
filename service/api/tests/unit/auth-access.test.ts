import { Hono } from 'hono';
import { requestId } from 'hono/request-id';
import { describe, expect, it } from 'vitest';

import type { AuditPublisher } from '../../src/application/ports/audit-publisher.js';
import { accessAuth } from '../../src/app/middleware/auth-access.js';
import type { AppEnv } from '../../src/app/server.js';
import { AccessJwtVerifier } from '../../src/infrastructure/auth/access-jwt-verifier.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

const TEAM = 'randomsecurity.cloudflareaccess.com';
const AUD = 'test-aud';

function buildTestApp(overrides: { verifier?: AccessJwtVerifier }) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    AUTH_MODE: 'dual',
    ACCESS_TEAM_DOMAIN: TEAM,
    ACCESS_AUD: AUD,
  });
  const events: Array<Record<string, unknown>> = [];
  const audit = { publishAuthEvent: async (event: Record<string, unknown>) => { events.push(event); } } as unknown as AuditPublisher;
  const app = new Hono<AppEnv>();
  app.use('*', requestId());
  app.use('*', accessAuth({ env, audit, ...(overrides.verifier ? { verifier: overrides.verifier } : {}) }));
  app.get('/probe', (c) => c.json({ principal: c.get('principal') }));
  return { app, events };
}

const okVerifier = (): AccessJwtVerifier =>
  new AccessJwtVerifier({ team_domain: TEAM, aud: AUD, fetch_fn: (async () => new Response('{}')) as typeof fetch });

describe('accessAuth middleware', () => {
  it('maps a verified assertion to an access_user principal', async () => {
    const { app, events } = buildTestApp({});
    // Replace the private verify result by stubbing the method via prototype patch:
    const stub = okVerifier();
    stub.verify = async () => ({
      ok: true,
      claims: { sub: 'u1', email: 'derek.chamorro@gmail.com', aud: AUD, iss: `https://${TEAM}`, groups: ['ops', 42] },
    });
    const app2 = buildTestApp({ verifier: stub });
    const res = await app2.app.request('/probe', { headers: { 'Cf-Access-Jwt-Assertion': 'stub.assertion.value' } });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { principal: { type: string; id: string; email?: string; groups: string[]; authMethod: string } };
    expect(body.principal).toMatchObject({
      type: 'access_user',
      id: 'derek.chamorro@gmail.com',
      email: 'derek.chamorro@gmail.com',
      groups: ['ops'],
      authMethod: 'cloudflare_access_jwt',
    });
    expect(app2.events).toHaveLength(0);
    void app; void events;
  });

  it('denies missing assertions and records the audit event', async () => {
    const { app, events } = buildTestApp({});
    const res = await app.request('/probe');
    expect(res.status).toBe(401);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ auth_method: 'cloudflare_access_jwt', policy_reason: 'missing_access_assertion', error_code: 'AUTH_UNAUTHENTICATED' });
  });

  it('denies failed verifications with the specific reason', async () => {
    const stub = okVerifier();
    stub.verify = async () => ({ ok: false, reason: 'expired' });
    const { app, events } = buildTestApp({ verifier: stub });
    const res = await app.request('/probe', { headers: { 'Cf-Access-Jwt-Assertion': 'stub' } });
    expect(res.status).toBe(401);
    expect(events[0]).toMatchObject({ policy_reason: 'access_jwt_expired' });
  });

  it('denies with access_not_configured when ACCESS_* env is absent', async () => {
    const env = loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent', DATABASE_URL: ':memory:', AUTH_MODE: 'dual' });
    const events: Array<Record<string, unknown>> = [];
    const audit = { publishAuthEvent: async (event: Record<string, unknown>) => { events.push(event); } } as unknown as AuditPublisher;
    const app = new Hono<AppEnv>();
    app.use('*', requestId());
    app.use('*', accessAuth({ env, audit }));
    app.get('/probe', (c) => c.json({ ok: true }));
    const res = await app.request('/probe', { headers: { 'Cf-Access-Jwt-Assertion': 'x' } });
    expect(res.status).toBe(401);
    expect(events[0]).toMatchObject({ policy_reason: 'access_not_configured' });
  });
});

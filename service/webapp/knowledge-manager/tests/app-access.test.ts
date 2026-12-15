import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import { AccessJwtVerifier } from '../src/server/auth/access-jwt-verifier.js';
import type { RegistryApiClient } from '../src/server/clients/registry-api.js';
import type { SemanticTurkeyClient } from '../src/server/clients/semantic-turkey.js';
import type { Env } from '../src/server/config/env.js';
import { InMemoryOperatorSessionStore } from '../src/server/session-store.js';

const TEAM = 'team.cloudflareaccess.com';
const AUD = 'webapp-aud';
const ASSERTION = 'header.payload.signature';

const accessEnv: Env = {
  HOST: '0.0.0.0',
  PORT: 3200,
  LOG_LEVEL: 'silent',
  API_ORIGIN: 'http://api:3100',
  FUSEKI_URL: 'http://fuseki:3030',
  DATABASE_URL: 'd1://acct/db',
  AUTH_MODE: 'access',
  OKTA_MODE: 'mock',
  OKTA_REDIRECT_URI: 'http://localhost:3200/session/callback',
  OKTA_SCOPES: 'openid profile email',
  OKTA_ADMIN_GROUPS: 'app_signet_admin',
  ACCESS_TEAM_DOMAIN: TEAM,
  ACCESS_AUD: AUD,
  REGISTRY_API_TOKEN: 'agk_server_key',
  ACCESS_SERVICE_TOKEN_ID: 'st-id',
  ACCESS_SERVICE_TOKEN_SECRET: 'st-secret',
  WEBAPP_ADMIN_EMAILS: 'admin@example.com',
  SESSION_COOKIE_NAME: 'knowledge_manager_session',
  SESSION_TTL_MINUTES: 60,
};

function stubVerifier(
  result: { ok: true; email: string } | { ok: false; reason: string },
): AccessJwtVerifier {
  const verifier = new AccessJwtVerifier({ team_domain: TEAM, aud: AUD });
  verifier.verify = async () =>
    result.ok
      ? {
          ok: true,
          claims: {
            sub: 'user-1',
            email: result.email,
            aud: AUD,
            iss: `https://${TEAM}`,
            exp: Math.floor(Date.now() / 1000) + 300,
          },
        }
      : { ok: false, reason: result.reason };
  return verifier;
}

function makeRegistryApi(): RegistryApiClient {
  return {
    health: async () => ({ ok: true }),
    getSession: async () => ({
      auth: { mode: 'dual', okta_mode: 'mock' },
      principal: {
        type: 'api_key',
        id: 'webapp-server-key',
        auth_method: 'api_key',
        scopes: ['registry.write'],
        groups: [],
      },
    }),
    listAgents: async () => ({ agents: [] }),
    listSkills: async () => ({ skills: [] }),
    listPendingReviews: async () => ({ pending: [] }),
    getUsageFeedback: async (input: { publicationUrn: string; windowDays?: 30 | 90 }) => ({
      publication_urn: input.publicationUrn,
      evaluated_at: '2026-12-15T00:00:00.000Z',
      window_days: 30,
      advisory: true,
      affects_trust_ranking: false,
      report_count: 0,
      distinct_reporters: 0,
      invocations: 0,
      outcomes: { success: 0, partial: 0, failure: 0, blocked: 0 },
      adverse_report_count: 0,
      distinct_adverse_reporters: 0,
      last_reported_at: null,
      last_adverse_at: null,
      environments: [],
      recertification: { posture: 'none', reasons: [] },
    }),
    getRecertificationQueue: async () => ({ items: [], total: 0, due_count: 0, approaching_count: 0 }),
    getAttention: async () => ({
      evaluated_at: '2026-12-15T00:00:00.000Z',
      items: [],
      categories: [],
      totals: { critical: 0, warning: 0, info: 0, total: 0, unavailable_categories: 0 },
    }),
  } as unknown as RegistryApiClient;
}

function buildTestApp(options: {
  env?: Partial<Env>;
  verifier?: AccessJwtVerifier;
} = {}) {
  const store = new InMemoryOperatorSessionStore({
    ttlMinutes: accessEnv.SESSION_TTL_MINUTES,
  });
  const app = buildApp({
    env: { ...accessEnv, ...options.env },
    registryApi: makeRegistryApi(),
    semanticTurkey: {
      listProjects: async () => ({ status: 'not_configured', projects: [] }),
    } satisfies SemanticTurkeyClient,
    sessionStore: store,
    ...(options.verifier ? { accessVerifier: options.verifier } : {}),
  });
  return { app, store };
}

async function login(app: ReturnType<typeof buildApp>): Promise<string> {
  const res = await app.request('/session/login', {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'cf-access-jwt-assertion': ASSERTION,
    },
    body: new URLSearchParams({ return_to: '/' }).toString(),
  });
  expect(res.status).toBe(303);
  const match = /knowledge_manager_session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '');
  expect(match?.[1]).toBeTruthy();
  return `knowledge_manager_session=${match?.[1]}`;
}

async function csrfTokenFor(app: ReturnType<typeof buildApp>, cookie: string): Promise<string> {
  const page = await app.request('/', { headers: { cookie } });
  const html = await page.text();
  const match = html.match(/name="_csrf" value="([^"]+)"/);
  if (!match?.[1]) {
    throw new Error('CSRF token not found on the home page.');
  }
  return match[1];
}

function reviewSubmit(app: ReturnType<typeof buildApp>, cookie: string, csrf: string) {
  return app.request('/reviews/skill/demo-key/versions/1', {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie,
    },
    body: new URLSearchParams({ _csrf: csrf, return_to: '/reviews' }).toString(),
  });
}

/** Parse the redirect query string (spaces arrive as `+`, decodeURIComponent alone is not enough). */
function locationParams(res: Response): URLSearchParams {
  const location = res.headers.get('location') ?? '';
  const queryStart = location.indexOf('?');
  return new URLSearchParams(queryStart >= 0 ? location.slice(queryStart + 1) : '');
}

describe('knowledge-manager Access identity path', () => {
  it('renders the verified identity on the login page', async () => {
    const { app } = buildTestApp({
      verifier: stubVerifier({ ok: true, email: 'operator@example.com' }),
    });
    const page = await app.request('/login', {
      headers: { 'cf-access-jwt-assertion': ASSERTION },
    });
    const html = await page.text();
    expect(html).toContain('Cloudflare Access verified your Google identity');
    expect(html).toContain('Continue as operator@example.com');
  });

  it('renders the verification failure reason on the login page', async () => {
    const { app } = buildTestApp({ verifier: stubVerifier({ ok: false, reason: 'expired' }) });
    const page = await app.request('/login', {
      headers: { 'cf-access-jwt-assertion': ASSERTION },
    });
    const html = await page.text();
    expect(html).toContain('did not provide a verifiable identity (expired)');
    expect(html).not.toContain('Continue as');
  });

  it('opens a session bound to the verified email and the server key', async () => {
    const { app, store } = buildTestApp({
      verifier: stubVerifier({ ok: true, email: 'operator@example.com' }),
    });
    const res = await app.request('/session/login', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'cf-access-jwt-assertion': ASSERTION,
      },
      body: new URLSearchParams({ return_to: '/' }).toString(),
    });
    expect(res.status).toBe(303);
    expect(locationParams(res).get('session_flash')).toBe(
      'Access session connected as operator@example.com.',
    );

    const sessionId = /knowledge_manager_session=([^;]+)/.exec(
      res.headers.get('set-cookie') ?? '',
    )?.[1];
    const session = await store.get(sessionId ?? '');
    expect(session).toMatchObject({
      apiToken: 'agk_server_key',
      principalType: 'access_user',
      principalId: 'operator@example.com',
      principalEmail: 'operator@example.com',
      groups: [],
      scopes: ['registry.write'],
      authMethod: 'cloudflare_access_jwt',
    });

    // The cookie opens signed-in pages: the verified email surfaces in the chrome.
    const home = await app.request('/', {
      headers: { cookie: `knowledge_manager_session=${sessionId}` },
    });
    expect(home.status).toBe(200);
    expect(await home.text()).toContain('operator@example.com');
  });

  it('rejects missing and unverifiable assertions without creating a session', async () => {
    const missing = buildTestApp({
      verifier: stubVerifier({ ok: true, email: 'operator@example.com' }),
    });
    const missingRes = await missing.app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/' }).toString(),
    });
    expect(locationParams(missingRes).get('session_error')).toBe(
      'Access sign-in failed (missing_assertion).',
    );
    expect(missingRes.headers.get('set-cookie')).toBeNull();

    const invalid = buildTestApp({ verifier: stubVerifier({ ok: false, reason: 'signature' }) });
    const invalidRes = await invalid.app.request('/session/login', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'cf-access-jwt-assertion': ASSERTION,
      },
      body: new URLSearchParams({ return_to: '/' }).toString(),
    });
    expect(locationParams(invalidRes).get('session_error')).toBe(
      'Access sign-in failed (signature).',
    );
    expect(invalidRes.headers.get('set-cookie')).toBeNull();
  });

  it('fails closed when the access configuration is missing', async () => {
    const { app } = buildTestApp({
      env: { ACCESS_TEAM_DOMAIN: undefined, ACCESS_AUD: undefined },
    });
    const res = await app.request('/session/login', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'cf-access-jwt-assertion': ASSERTION,
      },
      body: new URLSearchParams({ return_to: '/' }).toString(),
    });
    expect(locationParams(res).get('session_error')).toBe(
      'Access sign-in failed (not_configured).',
    );
    expect(res.headers.get('set-cookie')).toBeNull();
  });

  it('gates admin-only routes on the WEBAPP_ADMIN_EMAILS allowlist', async () => {
    // Allowlisted email: passes the admin gate (and stops at the next check —
    // a missing decision — which proves the request got past authorization).
    const allowed = buildTestApp({
      verifier: stubVerifier({ ok: true, email: 'admin@example.com' }),
    });
    const allowedCookie = await login(allowed.app);
    const allowedRes = await reviewSubmit(
      allowed.app,
      allowedCookie,
      await csrfTokenFor(allowed.app, allowedCookie),
    );
    expect(allowedRes.status).toBe(400);
    expect(await allowedRes.text()).toContain('Choose approve or reject.');

    // Non-allowlisted email: admin-only route is denied.
    const denied = buildTestApp({
      verifier: stubVerifier({ ok: true, email: 'operator@example.com' }),
    });
    const deniedCookie = await login(denied.app);
    const deniedRes = await reviewSubmit(
      denied.app,
      deniedCookie,
      await csrfTokenFor(denied.app, deniedCookie),
    );
    expect(deniedRes.status).toBe(403);
    expect(await deniedRes.text()).toContain('Admin access is required');

    // Unset allowlist fails closed even for the would-be admin email.
    const failClosed = buildTestApp({
      env: { WEBAPP_ADMIN_EMAILS: undefined },
      verifier: stubVerifier({ ok: true, email: 'admin@example.com' }),
    });
    const failClosedCookie = await login(failClosed.app);
    const failClosedRes = await reviewSubmit(
      failClosed.app,
      failClosedCookie,
      await csrfTokenFor(failClosed.app, failClosedCookie),
    );
    expect(failClosedRes.status).toBe(403);
  });
});

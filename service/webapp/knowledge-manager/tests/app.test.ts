import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  RegistryApiError,
  type ProvenanceRecord,
  type RegistryApiClient,
  type ReviewOperationResult,
  type SkillLifecycleOperationResult,
  type SkillVersionDetails,
} from '../src/server/clients/registry-api.js';
import type { SemanticTurkeyClient } from '../src/server/clients/semantic-turkey.js';
import { InMemoryOperatorSessionStore } from '../src/server/session-store.js';

const env: Env = {
  HOST: '0.0.0.0',
  PORT: 3200,
  LOG_LEVEL: 'silent',
  API_ORIGIN: 'http://api:3100',
  VOCBENCH_UI_URL: 'http://vocbench:1979/vocbench3',
  FUSEKI_URL: 'http://fuseki:3030',
  DATABASE_URL: 'file::memory:',
  AUTH_MODE: 'dual',
  OKTA_MODE: 'mock',
  OKTA_REDIRECT_URI: 'http://localhost:3200/session/callback',
  OKTA_SCOPES: 'openid profile email registry.write',
  OKTA_ADMIN_GROUPS: 'app_signet_admin',
  SESSION_COOKIE_NAME: 'knowledge_manager_session',
  SESSION_TTL_MINUTES: 60,
};

describe('knowledge-manager app', () => {
  async function csrfTokenFor(app: ReturnType<typeof buildApp>, cookie: string): Promise<string> {
    const page = await app.request('/', { headers: { cookie } });
    const html = await page.text();
    const match = html.match(/name="_csrf" value="([^"]+)"/);
    if (!match?.[1]) {
      throw new Error('CSRF token not found on the home page.');
    }
    return match[1];
  }

  it('reports health and readiness', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const health = await app.request('/healthz');
    expect(health.status).toBe(200);
    await expect(health.json()).resolves.toEqual({ ok: true });

    const ready = await app.request('/readyz');
    expect(ready.status).toBe(200);
    await expect(ready.json()).resolves.toEqual({ ok: true });
  });

  it('rejects protocol-relative, backslash, or absolute return_to targets', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });
    for (const unsafe of ['//evil.example/path', '/\\evil.example/path', 'https://evil.example/path']) {
      const response = await app.request('/session/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ return_to: unsafe }).toString(),
      });
      expect(response.status, unsafe).toBe(303);
      const location = response.headers.get('location') ?? '';
      expect(location, unsafe).toMatch(/^\/\?session_flash=/);
      expect(location, unsafe).not.toContain('evil.example');
    }
  });

  it('renders the home dashboard with work queues and API health', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listAgents: async () => ({ agents: [] }),
        listSkills: async () => ({ skills: [] }),
        listPendingReviews: async () => ({
          pending: [
            {
              publication_urn: 'urn:sg:skill-version:skill:example@v1',
              entity_type: 'SKILL_VERSION',
              logical_key: 'skill:example',
              lifecycle_status: 'published',
              review_status: 'pending',
            },
            {
              publication_urn: 'urn:sg:agent-version:cursor:test@v2',
              entity_type: 'AGENT_VERSION',
              logical_key: 'cursor:test',
              lifecycle_status: 'validated',
              review_status: 'pending',
            },
          ],
        }),
        getRecertificationQueue: async () => ({ items: [], total: 3, due_count: 1, approaching_count: 2 }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const home = await app.request('/');
    expect(home.status).toBe(200);
    const html = await home.text();
    // Work-queue tiles carry live counts and link into the queues.
    expect(html).toContain('href="/reviews"');
    expect(html).toContain('Pending reviews');
    expect(html).toContain('awaiting human review');
    expect(html).toContain('href="/recertification"');
    expect(html).toContain('Recertification due');
    expect(html).toContain('2 approaching expiry');
    // Attention tone on non-empty queues.
    expect(html).toContain('metric-attention');
    // Environment panel: healthy API dot + endpoint.
    expect(html).toContain('health-ok');
    expect(html).toContain('reachable');
    expect(html).toContain('http://api:3100');
  });

  it('degrades the home dashboard gracefully when registry probes fail', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listAgents: async () => {
          throw new Error('registry down');
        },
        listSkills: async () => {
          throw new Error('registry down');
        },
        listPendingReviews: async () => {
          throw new Error('registry down');
        },
        getRecertificationQueue: async () => {
          throw new Error('registry down');
        },
        health: async () => {
          throw new Error('registry down');
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const home = await app.request('/');
    expect(home.status).toBe(200);
    const html = await home.text();
    expect(html).toContain('queue unavailable');
    expect(html).toContain('health-down');
    expect(html).toContain('unreachable');
    // The launchpad still renders its navigation tiles.
    expect(html).toContain('href="/graph"');
    expect(html).toContain('href="/ontology-projects"');
  });

  it('renders the attention inbox page with severity items and category sources', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getAttention: async () => ({
          evaluated_at: '2026-12-15T00:00:00.000Z',
          items: [
            {
              item_id: 'trust_roots:revoked:kms://inbox/revoked',
              category: 'trust_roots',
              severity: 'critical',
              reason: 'revoked',
              subject: 'kms://inbox/revoked',
              title: 'Trust root revoked: kms://inbox/revoked',
              detail: 'Key was revoked.',
              href: '/v1/public-keys/trust-root-posture',
            },
            {
              item_id: 'ontology:current_undeclared:skill_area',
              category: 'ontology',
              severity: 'warning',
              reason: 'ontology_current_undeclared',
              subject: 'skill_area',
              title: 'Operator-current skill-area ontology undeclared',
              detail: 'Operator-current skill_area ontology is undeclared; impact reads fail closed.',
              href: '/v1/ontology-current',
            },
            {
              item_id: 'reviews:pending:urn:sg:skill-version:skill:inbox@v1',
              category: 'reviews',
              severity: 'warning',
              reason: 'review_pending',
              subject: 'urn:sg:skill-version:skill:inbox@v1',
              title: 'Human review pending: skill:inbox',
              detail: 'Lifecycle published, review status pending.',
              href: '/v1/reviews/pending',
            },
            {
              item_id: 'transparency:log_unverified:sg-main-log',
              category: 'transparency',
              severity: 'warning',
              reason: 'transparency_verification_unverified',
              subject: 'sg-main-log',
              title: 'Transparency log verdict unverified: sg-main-log',
              detail: 'Checkpoint verification is not verified.',
              href: '/v1/transparency-logs/sg-main-log/verification',
            },
          ],
          categories: [
            { category: 'trust_roots', status: 'ok', critical: 1, warning: 0, info: 0, total: 1 },
            { category: 'recertification', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
            { category: 'ontology', status: 'ok', critical: 0, warning: 1, info: 0, total: 1 },
            { category: 'reviews', status: 'ok', critical: 0, warning: 1, info: 0, total: 1 },
            { category: 'advisories', status: 'unavailable', critical: 0, warning: 0, info: 0, total: 0, error: 'advisory store offline' },
            { category: 'transparency', status: 'ok', critical: 0, warning: 1, info: 0, total: 1 },
          ],
          totals: { critical: 1, warning: 3, info: 0, total: 4, unavailable_categories: 1 },
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/attention');
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('Attention Inbox');
    expect(html).toContain('Trust root revoked: kms://inbox/revoked');
    expect(html).toContain('Operator-current skill-area ontology undeclared');
    expect(html).toContain('Ontology governance');
    expect(html).toContain('attention-critical');
    expect(html).toContain('attention-warning');
    expect(html).toContain('chip-attention');
    // Canonical API surface links + operator-page links.
    expect(html).toContain('href="/v1/public-keys/trust-root-posture"');
    expect(html).toContain('<a role="button" href="/trust-roots">Open operator page</a>');
    expect(html).toContain('<a role="button" href="/transparency">Open operator page</a>');
    expect(html).toContain('href="/skills/skill%3Ainbox"');
    expect(html).toContain('href="/ontology-governance"');
    // Unavailable category is surfaced, not hidden.
    expect(html).toContain('unavailable');
    expect(html).toContain('advisory store offline');
    expect(html).toContain('Unavailable sources: 1');

    // Home tile carries the aggregate count and attention tone.
    const home = await app.request('/');
    const homeHtml = await home.text();
    expect(homeHtml).toContain('href="/attention"');
    expect(homeHtml).toContain('Attention inbox');
    expect(homeHtml).toContain('1 critical, 3 warning');
    expect(homeHtml).toContain('metric-attention');
  });

  it('renders an empty attention inbox and degrades when the source fails', async () => {
    const empty = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });
    const page = await empty.request('/attention');
    expect(page.status).toBe(200);
    await expect(page.text()).resolves.toContain('Nothing needs attention right now.');

    const failing = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getAttention: async () => {
          throw new RegistryApiError('Attention source unavailable.', 503, 'ATTENTION_UNAVAILABLE');
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });
    const failed = await failing.request('/attention');
    expect(failed.status).toBe(503);
    await expect(failed.text()).resolves.toContain('Attention source unavailable.');
    // Home degrades to the unavailable hint instead of failing.
    const home = await failing.request('/');
    expect(home.status).toBe(200);
    await expect(home.text()).resolves.toContain('inbox unavailable');
  });

  it('serves the Pico stylesheet and links it from pages', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const css = await app.request('/assets/app.css');
    expect(css.status).toBe(200);
    expect(css.headers.get('content-type')).toContain('text/css');
    expect((await css.text()).length).toBeGreaterThan(100);

    const home = await app.request('/');
    expect(home.status).toBe(200);
    expect(await home.text()).toContain('/assets/app.css');
  });

  it('sets security headers and pins rendered inline scripts in the CSP', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const home = await app.request('/');
    expect(home.headers.get('x-frame-options')).toBe('DENY');
    expect(home.headers.get('x-content-type-options')).toBe('nosniff');
    expect(home.headers.get('referrer-policy')).toBe('strict-origin-when-cross-origin');
    const csp = home.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).not.toContain("'unsafe-inline'");

    // Every executable inline script in a rendered page must be covered by a
    // sha256 source in that page's CSP header; a new inline script without a
    // hash fails here instead of silently breaking in the browser.
    for (const pathname of ['/', '/graph', '/skills']) {
      const page = await app.request(pathname);
      expect(page.status).toBe(200);
      const header = page.headers.get('content-security-policy') ?? '';
      const html = await page.text();
      const inlineScripts = [
        ...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*application\/json)[^>]*>([\s\S]*?)<\/script>/g),
      ];
      expect(inlineScripts.length).toBeGreaterThan(0);
      for (const match of inlineScripts) {
        const digest = createHash('sha256').update(match[1] ?? '', 'utf8').digest('base64');
        expect(header).toContain(`'sha256-${digest}'`);
      }
    }
  });

  it('surfaces Okta authorization error redirects instead of a generic invalid-state error', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const state = 'state-123';
    const res = await app.request(
      `/session/callback?error=access_denied&error_description=${encodeURIComponent('User is not assigned to the application.')}&state=${state}`,
      { headers: { cookie: `${env.SESSION_COOKIE_NAME}_okta_state=${state}` } },
    );

    expect(res.status).toBe(303);
    const location = decodeURIComponent(res.headers.get('location') ?? '').replaceAll('+', ' ');
    expect(location).toContain('session_error=Okta sign-in failed: access_denied');
    expect(location).toContain('User is not assigned to the application.');
  });

  it('reports a missing authorization code distinctly when the state matches', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const state = 'state-456';
    const res = await app.request(`/session/callback?state=${state}`, {
      headers: {
        cookie: [
          `${env.SESSION_COOKIE_NAME}_okta_state=${state}`,
          `${env.SESSION_COOKIE_NAME}_okta_verifier=verifier-1`,
        ].join('; '),
      },
    });

    expect(res.status).toBe(303);
    expect(decodeURIComponent(res.headers.get('location') ?? '').replaceAll('+', ' ')).toContain(
      'did not include an authorization code',
    );
  });

  it('renders agents from the registry API', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listAgents: async () => ({
          agents: [{ agent_urn: 'urn:sg:agent:cursor:test', agent_key: 'cursor:test', harness_name: 'cursor' }],
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const res = await app.request('/agents');
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain('cursor:test');
    expect(text).toContain('/graph?root_urn=urn%3Asg%3Aagent%3Acursor%3Atest&depth=3');
  });

  it('labels skills without an active version instead of showing an unknown state', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listSkills: async () => ({
          skills: [
            {
              skill_urn: 'urn:sg:skill:skill:rejected-only',
              skill_key: 'skill:rejected-only',
              display_name: 'Rejected Only',
              source_path: 'skills/rejected-only.md',
            },
          ],
        }),
        getActiveSkillVersion: async () => null,
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const res = await app.request('/skills');
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain('skill:rejected-only');
    expect(text).toContain('no active version');
    expect(text).not.toContain('>unknown<');
  });

  it('renders freshness chips on list rows, details and version cards', async () => {
    const freshness = {
      freshness: 'fresh' as const,
      last_verified_at: '2026-11-24T00:00:00.000Z',
      verification_basis: 'certified_at' as const,
      age_days: 1,
      certification_expires_at: '2027-05-24T00:00:00.000Z',
      certification_expired: false,
      expires_in_days: 180,
      reasons: [] as string[],
    };
    const version = {
      skill_version: {
        urn: 'urn:sg:skill-version:skill:freshness-probe@v1',
        properties: { version: 1, lifecycle_status: 'published' },
      },
      artifacts: [],
      upstream_versions: [],
      governance_artifacts: [],
      freshness,
    };
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listSkills: async () => ({
          skills: [
            {
              skill_urn: 'urn:sg:skill:skill:freshness-probe',
              skill_key: 'skill:freshness-probe',
              display_name: 'Freshness Probe',
              trust: {
                score: 31,
                lifecycle_status: 'certified',
                tier_weight: 3,
                recency_days: 1,
                recency_component: 0.99,
                usage_loads: null,
                usage_component: 0,
              },
              freshness,
            },
          ],
        }),
        getSkill: async () => ({
          skill: { urn: 'urn:sg:skill:skill:freshness-probe', properties: { skill_key: 'skill:freshness-probe' } },
          active_version: version,
          artifacts: [],
        }),
        getActiveSkillVersion: async () => version,
        listSkillVersions: async () => ({ versions: [version] }),
        getUsageSignal: async () => ({
          kind: 'version' as const,
          publication_urn: version.skill_version.urn,
          load_count: 5,
          artifact_fetch_count: 2,
          verify_count: 3,
          verify_failure_count: 0,
          last_loaded_at: '2026-11-25T10:00:00.000Z',
          last_fetched_at: null,
          last_verified_at: null,
          last_verify_failed_at: null,
          updated_at: '2026-11-25T10:00:00.000Z',
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const list = await app.request('/skills');
    expect(list.status).toBe(200);
    const listText = await list.text();
    expect(listText).toContain('freshness-chip freshness-fresh');
    expect(listText).toContain('verified 1d ago');

    const details = await app.request('/skills/skill%3Afreshness-probe');
    expect(details.status).toBe(200);
    const detailsText = await details.text();
    expect(detailsText).toContain('freshness-chip freshness-fresh');
    expect(detailsText).toContain('certification expires in 180d');
    expect(detailsText).toContain('loaded 5×');
  });

  it('renders the recertification queue with actions for signed-in operators', async () => {
    const queueFixture = {
      items: [
        {
          publication_urn: 'urn:sg:skill-version:skill:stale@v1',
          entity_type: 'SKILL_VERSION' as const,
          logical_key: 'skill:stale',
          version: 1,
          lifecycle_status: 'certified',
          freshness: {
            freshness: 'stale' as const,
            last_verified_at: '2026-01-01T00:00:00.000Z',
            verification_basis: 'certified_at' as const,
            age_days: 328,
            certification_expires_at: null,
            certification_expired: false,
            expires_in_days: null,
            reasons: ['aged'],
          },
          last_revalidated_at: null,
          revalidation_status: null,
          recertification_state: 'due' as const,
          reasons: ['aged'],
          usage_loads: 7,
          last_loaded_at: '2026-11-20T00:00:00.000Z',
        },
      ],
      total: 1,
      due_count: 1,
      approaching_count: 0,
    };
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({ getRecertificationQueue: async () => queueFixture }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const anonymous = await app.request('/recertification');
    expect(anonymous.status).toBe(200);
    const anonymousText = await anonymous.text();
    expect(anonymousText).toContain('skill:stale');
    expect(anonymousText).toContain('Sign in to act.');
    expect(anonymousText).toContain('href="/revalidation"');

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/recertification' }).toString(),
    });
    expect(login.status).toBe(303);
    const cookie = login.headers.get('set-cookie') ?? '';
    const signedIn = await app.request('/recertification', { headers: { cookie } });
    expect(signedIn.status).toBe(200);
    const text = await signedIn.text();
    expect(text).toContain('/recertification/skills/skill%3Astale/versions/1/revalidate');
    expect(text).toContain('/recertification/skills/skill%3Astale/versions/1/recertify');
    expect(text).toContain('Recertify');
    expect(text).toContain('certification_expires_at');
    expect(text).toContain('7 loads');
  });

  it('posts queue actions with the operator session and expiry input', async () => {
    const calls: Array<{ action: string; token: string; payload: Record<string, unknown> }> = [];
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        recertifySkillVersion: async (_skillKey, _version, input, apiToken) =>
          recordLifecycleCall('recertify', input as unknown as Record<string, unknown>, apiToken, calls),
        getRecertificationQueue: async () => ({ items: [], total: 0, due_count: 0, approaching_count: 0 }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/recertification' }).toString(),
    });
    expect(login.status).toBe(303);
    const cookie = login.headers.get('set-cookie') ?? '';
    const csrf = await csrfTokenFor(app, cookie);

    const submit = await app.request('/recertification/skills/skill%3Astale/versions/1/recertify', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({
        _csrf: csrf,
        author: 'Jane Doe',
        certification_expires_at: '2027-06-01',
      }).toString(),
    });
    expect(submit.status).toBe(303);
    const location = submit.headers.get('location') ?? '';
    expect(location).toContain('/recertification');
    expect(location).toContain('session_flash');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.action).toBe('recertify');
    expect(calls[0]?.payload).toMatchObject({
      author: 'Jane Doe',
      governance: { certification_expires_at: '2027-06-01' },
    });
  });

  it('offers recertify with an expiry field on certified version cards', async () => {
    const version = {
      skill_version: {
        urn: 'urn:sg:skill-version:skill:certified@v2',
        properties: { version: 2, lifecycle_status: 'certified', certified: true, active: true },
      },
      artifacts: [],
      upstream_versions: [],
      governance_artifacts: [],
    };
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getSkill: async () => ({
          skill: { urn: 'urn:sg:skill:skill:certified', properties: { skill_key: 'skill:certified' } },
          active_version: version,
          artifacts: [],
        }),
        getActiveSkillVersion: async () => version,
        listSkillVersions: async () => ({ versions: [version] }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/skills/skill%3Acertified');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Recertify');
    expect(text).toContain('Revalidate');
    expect(text).toContain('certification_expires_at');
  });

  it('renders certification scope fields and summary chips, and posts scope metadata', async () => {
    const calls: Array<{ action: string; token: string; payload: Record<string, unknown> }> = [];
    const version = {
      skill_version: {
        urn: 'urn:sg:skill-version:skill:scoped@v1',
        properties: {
          version: 1,
          lifecycle_status: 'certified',
          certified: true,
          active: true,
          certification_scope: 'Read-only revenue reporting',
          certification_environment: 'prod-us-east-1',
          certification_trust_tier: 'gold',
          certification_systems: ['snowflake:REVENUE', 'kafka:orders-*'],
        },
      },
      artifacts: [],
      upstream_versions: [],
      governance_artifacts: [],
    };
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getSkill: async () => ({
          skill: { urn: 'urn:sg:skill:skill:scoped', properties: { skill_key: 'skill:scoped' } },
          active_version: version,
          artifacts: [],
        }),
        getActiveSkillVersion: async () => version,
        listSkillVersions: async () => ({ versions: [version] }),
        recertifySkillVersion: async (_skillKey, _version, input, apiToken) =>
          recordLifecycleCall('recertify', input as unknown as Record<string, unknown>, apiToken, calls),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/skills/skill%3Ascoped');
    expect(page.status).toBe(200);
    const text = await page.text();
    // Summary chips surface the declarations.
    expect(text).toContain('certification_scope:Read-only revenue reporting');
    expect(text).toContain('certification_environment:prod-us-east-1');
    expect(text).toContain('certification_trust_tier:gold');
    expect(text).toContain('certification_systems:snowflake:REVENUE, kafka:orders-*');
    // The lifecycle form offers the scope inputs for certify/recertify.
    expect(text).toContain('name="certification_scope"');
    expect(text).toContain('name="certification_environment"');
    expect(text).toContain('name="certification_trust_tier"');
    expect(text).toContain('name="certification_systems"');

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/skills/skill%3Ascoped' }).toString(),
    });
    expect(login.status).toBe(303);
    const cookie = login.headers.get('set-cookie') ?? '';
    const csrf = await csrfTokenFor(app, cookie);

    const submit = await app.request('/skills/skill%3Ascoped/versions/1/recertify', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({
        _csrf: csrf,
        author: 'Jane Doe',
        certification_scope: 'Expanded reporting scope',
        certification_environment: 'prod-eu-west-1',
        certification_trust_tier: 'silver',
        certification_systems: 'snowflake:REVENUE\nathena:finance',
      }).toString(),
    });
    expect(submit.status).toBe(200);
    await expect(submit.text()).resolves.toContain('Skill version recertified.');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.action).toBe('recertify');
    expect(calls[0]?.payload).toMatchObject({
      author: 'Jane Doe',
      governance: {
        certification_scope: 'Expanded reporting scope',
        certification_environment: 'prod-eu-west-1',
        certification_trust_tier: 'silver',
        certification_systems: ['snowflake:REVENUE', 'athena:finance'],
      },
    });
  });

  it('adds contextual graph links on agent and skill detail pages', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getAgent: async () => ({
          agent: {
            urn: 'urn:sg:agent:cursor:test',
            properties: { agent_key: 'cursor:test', harness_name: 'cursor' },
          },
          active_version: {
            agent_version: {
              urn: 'urn:sg:agent-version:cursor:test@v1',
              properties: {
                version: 1,
                publication_status: 'published',
                publisher: 'registry-operator',
              },
            },
            skills: [],
            artifacts: [],
            harnesses: [],
          },
          skills: [],
          artifacts: [],
          harnesses: [],
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const agent = await app.request('/agents/cursor%3Atest');
    expect(agent.status).toBe(200);
    const agentText = await agent.text();
    expect(agentText).toContain('/graph?root_urn=urn%3Asg%3Aagent%3Acursor%3Atest&depth=3');
    expect(agentText).toContain(
      '/attestations?entity_type=agent&entity_key=cursor%3Atest&version=1',
    );
    expect(agentText).toContain('Agent Version URN');
    expect(agentText).toContain('registry-operator');

    const skill = await app.request('/skills/skill%3Aexample');
    expect(skill.status).toBe(200);
    await expect(skill.text()).resolves.toContain('/graph?root_urn=urn%3Asg%3Askill%3Aexample&depth=3');
  });

  it('renders lifecycle state and performs lifecycle actions through the mock okta session token', async () => {
    const calls: Array<{ action: string; token: string; payload: Record<string, unknown> }> = [];

    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getSkill: async () => ({
          skill: {
            urn: 'urn:sg:skill:example',
            properties: { skill_key: 'skill:example', display_name: 'Example Skill' },
          },
          artifacts: [],
        }),
        listSkillVersions: async () => ({
          versions: [
            {
              skill_version: {
                urn: 'urn:sg:skill-version:example:1',
                properties: { version: 1, lifecycle_status: 'draft', active: false, certified: false },
              },
              artifacts: [],
              upstream_versions: [],
            },
            {
              skill_version: {
                urn: 'urn:sg:skill-version:example:2',
                properties: { version: 2, lifecycle_status: 'published', active: true, certified: false },
              },
              artifacts: [],
              upstream_versions: [],
            },
          ],
        }),
        publishSkillVersion: async (_skillKey, _version, input, apiToken) =>
          recordLifecycleCall('publish', input, apiToken, calls),
        validateSkillVersion: async (_skillKey, _version, input, apiToken) =>
          recordLifecycleCall('validate', input, apiToken, calls),
        promoteSkillVersion: async (_skillKey, _version, input, apiToken) =>
          recordLifecycleCall('promote', input, apiToken, calls),
        deprecateSkillVersion: async (_skillKey, _version, input, apiToken) =>
          recordLifecycleCall('deprecate', input, apiToken, calls),
        certifySkillVersion: async (_skillKey, _version, input, apiToken) =>
          recordLifecycleCall('certify', input, apiToken, calls),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/skills/skill%3Aexample');
    expect(page.status).toBe(200);
    const pageText = await page.text();
    expect(pageText).toContain('Version 2');
    expect(pageText).toContain('status:published');
    expect(pageText).toContain('active:yes');
    expect(pageText).toContain('Certify');

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        return_to: '/skills/skill%3Aexample',
      }).toString(),
    });

    expect(login.status).toBe(303);
    const cookie = login.headers.get('set-cookie');
    expect(cookie).toContain(env.SESSION_COOKIE_NAME);
    const csrf = await csrfTokenFor(app, cookie ?? '');

    const submit = await app.request('/skills/skill%3Aexample/versions/2/publish', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: cookie ?? '',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        author: 'Jane Doe',
        note: 'ready for release',
      }).toString(),
    });

    expect(submit.status).toBe(200);
    const submitText = await submit.text();
    expect(submitText).toContain('Skill version published.');
    expect(submitText).toContain('Last Operation Result');
    expect(submitText).toContain('urn:sg:task:publish');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.action).toBe('publish');
    expect(calls[0]?.token).toContain('webapp-okta-');
    expect(calls[0]?.payload).toEqual({ author: 'Jane Doe', note: 'ready for release' });
  });

  it('re-renders lifecycle errors on the skill page', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        publishSkillVersion: async () => {
          throw new RegistryApiError('Skill cannot be published.', 409, 'SKILL_VERSION_PUBLISH_CONFLICT');
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        return_to: '/skills/skill%3Aexample',
      }).toString(),
    });
    const cookie = login.headers.get('set-cookie');
    const csrf = await csrfTokenFor(app, cookie ?? '');

    const submit = await app.request('/skills/skill%3Aexample/versions/1/publish', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: cookie ?? '',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        author: 'Jane Doe',
        note: 'publish now',
      }).toString(),
    });

    expect(submit.status).toBe(409);
    await expect(submit.text()).resolves.toContain('Skill cannot be published.');
  });

  it('supports session logout', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        return_to: '/',
      }).toString(),
    });
    const cookie = login.headers.get('set-cookie');
    const csrf = await csrfTokenFor(app, cookie ?? '');

    const logout = await app.request('/session/logout', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: cookie ?? '',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        return_to: '/',
      }).toString(),
    });

    expect(logout.status).toBe(303);
    expect(logout.headers.get('location')).toContain('session_flash=');
  });

  it('supports api-key login when api_key mode is configured', async () => {
    const app = buildApp({
      env: {
        ...env,
        AUTH_MODE: 'api_key',
        OKTA_MODE: 'mock',
      },
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        api_token: 'agk_local_token',
        return_to: '/',
      }).toString(),
    });

    expect(login.status).toBe(303);
    expect(login.headers.get('set-cookie')).toContain(env.SESSION_COOKIE_NAME);
  });

  it('renders registry ontology state and reviews de-facto terms with the operator session', async () => {
    const calls: Array<{ term: string; action: string; token: string; author: string }> = [];

    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listOntologyPackages: async () => ({
          ontology_packages: [
            {
              artifact_urn: 'urn:sg:artifact:sha256:abc',
              sha256: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
              ontology_version: 'registry-shape/v1',
              superseded_by_ontology_versions: [],
              ontology_kind: 'registry_shape',
              ontology_format: 'legacy-json-v1',
              reasoning_profile: 'signet-owl-profile-v1',
              normalized_axiom_counts: {
                concepts: 1,
                subclass_relationships: 0,
                disjoint_pairs: 0,
                equivalences: 0,
                subclass_expressions: 0,
              },
              imports: [],
              canonical_rdf_sha256: 'b'.repeat(64),
              canonical_rdf_artifact_urn: 'urn:sg:artifact:sha256:rdf',
              created_by: 'signet-ci',
              created_at: '2026-11-12T00:00:00.000Z',
              description: 'Registry shape ontology',
              ontology: {},
            },
          ],
        }),
        listDeFactoTerms: async () => ({
          terms: [
            {
              urn: 'urn:sg:de-facto-term:otel',
              term: 'otel',
              status: 'candidate',
              first_seen_at: '2026-11-01T00:00:00.000Z',
              last_seen_at: '2026-11-12T00:00:00.000Z',
              seen_count: 3,
              example_publication_urns: [],
            },
          ],
        }),
        reviewDeFactoTerm: async (term, input, apiToken) => {
          calls.push({ term, action: input.action, token: apiToken, author: input.author });
          return {
            urn: `urn:sg:de-facto-term:${term}`,
            term,
            status: input.action === 'promote' ? 'promoted' : 'rejected',
            first_seen_at: '',
            last_seen_at: '',
            seen_count: 3,
            example_publication_urns: [],
          };
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/ontology-projects');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('/packages?ontology_version=registry-shape%2Fv1');
    expect(text).toContain('href="/de-facto-terms"');
    expect(text).toContain('registry-shape/v1');
    expect(text).toContain('otel');
    expect(text).toContain('vocabulary');

    const anon = await app.request('/ontology-projects/terms/otel/review', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ action: 'promote' }).toString(),
    });
    expect(anon.status).toBe(303);
    expect(anon.headers.get('location')).toContain('session_error');
    expect(calls).toHaveLength(0);

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/ontology-projects' }).toString(),
    });
    expect(login.status).toBe(303);
    const cookie = login.headers.get('set-cookie') ?? '';
    const csrf = await csrfTokenFor(app, cookie);

    const submit = await app.request('/ontology-projects/terms/otel/review', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie,
      },
      body: new URLSearchParams({ _csrf: csrf, action: 'promote' }).toString(),
    });
    expect(submit.status).toBe(303);
    expect(submit.headers.get('location')).toContain('session_flash');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.term).toBe('otel');
    expect(calls[0]?.action).toBe('promote');
    expect(calls[0]?.token).toContain('webapp-okta-');
  });

  it('rejects state-changing requests with a missing or wrong CSRF token', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/' }).toString(),
    });
    const cookie = login.headers.get('set-cookie') ?? '';

    const missing = await app.request('/agents/new', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({ agent_key: 'cursor:csrf-test', harness_name: 'cursor' }).toString(),
    });
    expect(missing.status).toBe(403);

    const csrf = await csrfTokenFor(app, cookie);
    const wrong = await app.request('/agents/new', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({
        _csrf: `wrong-${csrf}`,
        agent_key: 'cursor:csrf-test',
        harness_name: 'cursor',
      }).toString(),
    });
    expect(wrong.status).toBe(403);

    const crossOrigin = await app.request('/agents/new', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, origin: 'https://evil.example' },
      body: new URLSearchParams({
        _csrf: csrf,
        agent_key: 'cursor:csrf-test',
        harness_name: 'cursor',
      }).toString(),
    });
    expect(crossOrigin.status).toBe(403);
  });

  it('requires admin rights (Okta group or write scope) for governance actions', async () => {
    const reviewedTerms: string[] = [];
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getSession: async (apiToken) => ({
          auth: { mode: apiToken.startsWith('agk_') ? 'api_key' : 'dual', okta_mode: 'mock' },
          principal: {
            type: apiToken.startsWith('agk_') ? 'api_key' : 'okta_user',
            id: apiToken.startsWith('agk_') ? 'api-key-principal' : 'okta-principal',
            auth_method: apiToken.startsWith('agk_') ? 'api_key' : 'okta_access_token',
            // Read-only key scope and a non-admin Okta group: neither session
            // may promote governance terms.
            scopes: apiToken.startsWith('agk_') ? ['read'] : ['registry.write'],
            groups: apiToken.startsWith('agk_') ? [] : ['mock-group'],
          },
        }),
        reviewDeFactoTerm: async (term, input) => {
          reviewedTerms.push(`${term}:${input.action}`);
          return {
            urn: `urn:sg:de-facto-term:${term}`,
            term,
            status: 'promoted',
            first_seen_at: '',
            last_seen_at: '',
            seen_count: 1,
            example_publication_urns: [],
          };
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const oktaLogin = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/ontology-projects' }).toString(),
    });
    const oktaCookie = oktaLogin.headers.get('set-cookie') ?? '';
    const oktaCsrf = await csrfTokenFor(app, oktaCookie);
    const oktaAttempt = await app.request('/ontology-projects/terms/otel/review', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: oktaCookie },
      body: new URLSearchParams({ _csrf: oktaCsrf, action: 'promote' }).toString(),
    });
    expect(oktaAttempt.status).toBe(303);
    expect(oktaAttempt.headers.get('location')).toContain('session_error');
    expect(reviewedTerms).toHaveLength(0);

    const apiKeyApp = buildApp({
      env: { ...env, AUTH_MODE: 'api_key' },
      registryApi: makeRegistryApiClient({
        getSession: async () => ({
          auth: { mode: 'api_key', okta_mode: 'mock' },
          principal: {
            type: 'api_key',
            id: 'api-key-principal',
            auth_method: 'api_key',
            scopes: ['read'],
            groups: [],
          },
        }),
        reviewDeFactoTerm: async (term, input) => {
          reviewedTerms.push(`${term}:${input.action}`);
          return {
            urn: `urn:sg:de-facto-term:${term}`,
            term,
            status: 'promoted',
            first_seen_at: '',
            last_seen_at: '',
            seen_count: 1,
            example_publication_urns: [],
          };
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const keyLogin = await apiKeyApp.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ api_token: 'agk_test_readonly', return_to: '/ontology-projects' }).toString(),
    });
    const keyCookie = keyLogin.headers.get('set-cookie') ?? '';
    const keyCsrf = await csrfTokenFor(apiKeyApp, keyCookie);
    const keyAttempt = await apiKeyApp.request('/ontology-projects/terms/otel/review', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: keyCookie },
      body: new URLSearchParams({ _csrf: keyCsrf, action: 'promote' }).toString(),
    });
    expect(keyAttempt.status).toBe(303);
    expect(keyAttempt.headers.get('location')).toContain('session_error');
    expect(reviewedTerms).toHaveLength(0);
  });

  it('renders the review queue with validation evidence and records reviews through the session', async () => {
    const calls: Array<{ key: string; version: number; payload: Record<string, unknown>; token: string }> = [];
    const shaclSha = 'a'.repeat(64);

    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listPendingReviews: async () => ({
          pending: [
            {
              publication_urn: 'urn:sg:skill-version:example:2',
              entity_type: 'SKILL_VERSION',
              logical_key: 'skill:example',
              lifecycle_status: 'validated',
              review_status: 'pending',
              policy_version: 'demo-policy/v1',
            },
          ],
        }),
        listSkillVersions: async () => ({
          versions: [
            {
              skill_version: {
                urn: 'urn:sg:skill-version:example:1',
                properties: { version: 1, description: 'old text', lifecycle_status: 'published' },
              },
              artifacts: [],
              upstream_versions: [],
            },
            {
              skill_version: {
                urn: 'urn:sg:skill-version:example:2',
                properties: { version: 2, description: 'new text', lifecycle_status: 'validated', review_status: 'pending' },
              },
              artifacts: [],
              upstream_versions: [],
              governance_artifacts: [
                { role: 'validation_report', artifact_urn: `urn:sg:artifact:sha256:${shaclSha}`, sha256: shaclSha },
              ],
            },
          ],
        }),
        getArtifactJson: async (sha256) =>
          sha256 === shaclSha
            ? {
                role: 'validation_report',
                payload: {
                  validator: 'shacl-v1',
                  engine: 'shacl-engine@1.1.3+sparql',
                  conforms: true,
                  validated_at: '2026-11-24T00:00:00.000Z',
                  layers: [
                    {
                      layer: 'graph_shape',
                      shape_document: 'registry-graph-shape/builtin',
                      violations: [],
                    },
                  ],
                },
              }
            : null,
        reviewSkillVersion: async (skillKey, version, input, apiToken) => {
          calls.push({ key: skillKey, version, payload: { ...input }, token: apiToken });
          return defaultReviewResult();
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/reviews');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('skill:example');
    expect(text).toContain('Version 2');
    expect(text).toContain('demo-policy/v1');
    expect(text).toContain('Changes vs version 1');
    expect(text).toContain('new text');
    expect(text).toContain('Validation report');
    expect(text).toContain('graph_shape');
    expect(text).toContain('conforms');
    expect(text).toContain('Approve');
    expect(text).toContain('Reject');

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/reviews' }).toString(),
    });
    const cookie = login.headers.get('set-cookie') ?? '';
    const csrf = await csrfTokenFor(app, cookie);

    const submit = await app.request('/reviews/skill/skill%3Aexample/versions/2', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({
        _csrf: csrf,
        decision: 'approve',
        author: 'Jane Doe',
        review_role: 'security-reviewer',
        note: 'looks good',
      }).toString(),
    });

    expect(submit.status).toBe(200);
    await expect(submit.text()).resolves.toContain('Review recorded — approve for skill:example version 2.');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.key).toBe('skill:example');
    expect(calls[0]?.version).toBe(2);
    expect(calls[0]?.payload).toEqual({
      decision: 'approve',
      author: 'Jane Doe',
      review_role: 'security-reviewer',
      note: 'looks good',
    });
    expect(calls[0]?.token).toContain('webapp-okta-');
  });

  it('requires a session and admin rights to record reviews', async () => {
    const reviewCalls: string[] = [];

    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        reviewSkillVersion: async (skillKey, version) => {
          reviewCalls.push(`${skillKey}:${version}`);
          return defaultReviewResult();
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const anon = await app.request('/reviews/skill/skill%3Aexample/versions/2', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ decision: 'approve', author: 'Nobody' }).toString(),
    });
    expect(anon.status).toBe(401);
    await expect(anon.text()).resolves.toContain('Sign in with an API bearer token first.');
    expect(reviewCalls).toHaveLength(0);

    const apiKeyApp = buildApp({
      env: { ...env, AUTH_MODE: 'api_key' },
      registryApi: makeRegistryApiClient({
        getSession: async () => ({
          auth: { mode: 'api_key', okta_mode: 'mock' },
          principal: {
            type: 'api_key',
            id: 'api-key-principal',
            auth_method: 'api_key',
            scopes: ['read'],
            groups: [],
          },
        }),
        reviewSkillVersion: async (skillKey, version) => {
          reviewCalls.push(`${skillKey}:${version}`);
          return defaultReviewResult();
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const keyLogin = await apiKeyApp.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ api_token: 'agk_test_readonly', return_to: '/reviews' }).toString(),
    });
    const keyCookie = keyLogin.headers.get('set-cookie') ?? '';
    const keyCsrf = await csrfTokenFor(apiKeyApp, keyCookie);
    const attempt = await apiKeyApp.request('/reviews/skill/skill%3Aexample/versions/2', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: keyCookie },
      body: new URLSearchParams({ _csrf: keyCsrf, decision: 'approve', author: 'Read Only' }).toString(),
    });
    expect(attempt.status).toBe(403);
    await expect(attempt.text()).resolves.toContain('Admin access is required to review versions.');
    expect(reviewCalls).toHaveLength(0);
  });

  it('renders validation evidence and provenance history on the skill detail page', async () => {
    const shaclSha = 'b'.repeat(64);
    const skillUrn = 'urn:sg:skill:skill:example';
    const versionUrn = 'urn:sg:skill-version:skill:example:1';
    const provenanceDigest = 'd'.repeat(64);

    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getSkill: async () => ({
          skill: { urn: skillUrn, properties: { skill_key: 'skill:example', display_name: 'Example Skill' } },
          artifacts: [],
        }),
        listSkillVersions: async () => ({
          versions: [
            {
              skill_version: {
                urn: versionUrn,
                properties: { version: 1, lifecycle_status: 'published', active: true },
              },
              artifacts: [],
              upstream_versions: [],
              governance_artifacts: [
                { role: 'validation_report', artifact_urn: `urn:sg:artifact:sha256:${shaclSha}`, sha256: shaclSha },
              ],
            },
          ],
        }),
        getActiveSkillVersion: async () => ({
          skill_version: {
            urn: versionUrn,
            properties: { version: 1, lifecycle_status: 'published', active: true },
          },
          artifacts: [],
          upstream_versions: [],
          governance_artifacts: [
            { role: 'validation_report', artifact_urn: `urn:sg:artifact:sha256:${shaclSha}`, sha256: shaclSha },
          ],
        }),
        getArtifactJson: async (sha256) =>
          sha256 === shaclSha
            ? {
                payload: {
                  validator: 'shacl-v1',
                  engine: 'shacl-engine@1.1.3+sparql',
                  conforms: true,
                  validated_at: '2026-11-24T00:00:00.000Z',
                  layers: [
                    { layer: 'graph_shape', violations: [] },
                    {
                      layer: 'dedupe',
                      advisory: true,
                      validator: 'dedupe-v1',
                      threshold: 10,
                      checked_against: 3,
                      candidates: [
                        {
                          logical_key: 'skill:other',
                          score: 14,
                          shared_claims: ['pii-handling'],
                          shared_terms: ['pii'],
                          phrase_match: true,
                        },
                      ],
                      violations: [],
                    },
                  ],
                  rdf: { format: 'jsonld', report: { '@type': 'sh:ValidationReport', 'sh:conforms': true } },
                },
              }
            : null,
        getSkillProvenance: async () => ({
          entity: { urn: skillUrn, entity_type: 'SKILL' },
          derivation_chain: [],
          replay: [
            {
              occurred_at: '2026-11-20T10:00:00.000Z',
              operation: 'create_draft',
              actor: 'pablo',
              version_urn: versionUrn,
              status: 'completed',
            },
            {
              occurred_at: '2026-11-20T10:05:00.000Z',
              operation: 'validate',
              actor: 'pablo',
              version_urn: versionUrn,
              status: 'completed',
            },
            {
              occurred_at: '2026-11-21T09:00:00.000Z',
              operation: 'review',
              actor: 'Dana Reviewer',
              version_urn: versionUrn,
              status: 'completed',
            },
          ],
          evidence: {
            canonical_rdf_sha256: provenanceDigest,
            canonical_rdf_artifact_urn: `urn:sg:artifact:sha256:${provenanceDigest}`,
          },
          provenance_signatures: [],
          all_provenance_signatures_verified: false,
          current_provenance_signed: false,
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/skills/skill%3Aexample');
    expect(page.status).toBe(200);
    const text = await page.text();
    // Validation evidence (SHACL report + standardized JSON-LD report).
    expect(text).toContain('Validation evidence');
    expect(text).toContain('graph_shape');
    expect(text).toContain('sh:ValidationReport');
    // Advisory duplicate candidates render in the dedupe layer.
    expect(text).toContain('possible duplicate: skill:other');
    expect(text).toContain('shares pii-handling');
    expect(text).toContain('near-identical description');
    // Provenance timeline (History tab).
    expect(text).toContain('data-tab="history"');
    expect(text).toContain('create_draft');
    expect(text).toContain('validate');
    expect(text).toContain('Dana Reviewer');
    expect(text).toContain(`canonical ${provenanceDigest.slice(0, 12)}`);
  });

  it('requests trust-ranked agent lists and renders the trust indicator', async () => {
    const listCalls: Array<Record<string, unknown>> = [];
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listAgents: async (opts) => {
          listCalls.push({ ...opts });
          return {
            agents: [
              {
                agent_urn: 'urn:sg:agent:cursor:ranked',
                agent_key: 'cursor:ranked',
                harness_name: 'cursor',
                tags: ['platform'],
                trust: {
                  score: 20.5,
                  lifecycle_status: 'published',
                  tier_weight: 2,
                  recency_days: 3,
                  recency_component: 0.9833,
                  usage_loads: null,
                  usage_component: 0,
                },
              },
              { agent_urn: 'urn:sg:agent:cursor:bare', agent_key: 'cursor:bare' },
            ],
          };
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const res = await app.request('/agents');
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain('Trust');
    expect(text).toContain('20.5');
    expect(text).toContain('tier 2 (published)');
    expect(listCalls[0]?.sort).toBe('trust');

    // Tag links + tag filter passthrough.
    expect(text).toContain('href="/agents?tag=platform"');
    const filtered = await app.request('/agents?tag=platform');
    expect(filtered.status).toBe(200);
    const filteredText = await filtered.text();
    expect(listCalls[1]?.tag).toBe('platform');
    expect(filteredText).toContain('filtered by tag');
    expect(filteredText).toContain('href="/agents?tag=platform"');
  });

  it('renders advisory consumer feedback without presenting it as a trust verdict', async () => {
    const version: SkillVersionDetails = {
      skill_version: {
        urn: 'urn:sg:skill-version:skill:feedback@v1',
        properties: { skill_key: 'skill:feedback', version: 1, lifecycle_status: 'published', published_at: '2026-12-01T00:00:00.000Z' },
      },
      artifacts: [],
      upstream_versions: [],
      governance_artifacts: [],
      freshness: {
        freshness: 'fresh',
        last_verified_at: '2026-12-01T00:00:00.000Z',
        verification_basis: 'published_at',
        age_days: 14,
        certification_expires_at: null,
        certification_expired: false,
        expires_in_days: null,
        reasons: [],
      },
    };
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getSkill: async () => ({
          skill: { urn: 'urn:sg:skill:skill:feedback', properties: { skill_key: 'skill:feedback' } },
          active_version: version,
          artifacts: [],
        }),
        listSkillVersions: async () => ({ versions: [version] }),
        getActiveSkillVersion: async () => version,
        getUsageFeedback: async (input) => ({
          publication_urn: input.publicationUrn,
          evaluated_at: '2026-12-15T00:00:00.000Z',
          window_days: 30,
          advisory: true,
          affects_trust_ranking: false,
          report_count: 3,
          distinct_reporters: 3,
          invocations: 6,
          outcomes: { success: 0, partial: 0, failure: 3, blocked: 0 },
          adverse_report_count: 3,
          distinct_adverse_reporters: 3,
          last_reported_at: '2026-12-14T23:00:00.000Z',
          last_adverse_at: '2026-12-14T23:00:00.000Z',
          environments: [{ environment: 'production', report_count: 3, distinct_reporters: 3 }],
          recertification: { posture: 'review_recommended', reasons: ['multiple_independent_failure_reports'] },
        }),
      }),
      semanticTurkey: { listProjects: async () => ({ status: 'not_configured', projects: [] }) } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });
    const page = await app.request('/skills/skill%3Afeedback');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Consumer usage feedback');
    expect(text).toContain('3 report(s) from 3 distinct reporter(s)');
    expect(text).toContain('review recommended');
    expect(text).toContain('does not change trust ranking');
    expect(text).toContain('Actor identities are never returned');
  });

  it('renders semantic search results with match components and forwards the mode', async () => {
    const searchCalls: Array<Record<string, unknown>> = [];
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        searchRegistry: async (input) => {
          searchCalls.push({ ...input });
          return {
            query: input.query,
            mode: input.mode,
            skills: [
              {
                skill_urn: 'urn:sg:skill:skill:pii',
                skill_key: 'skill:pii',
                display_name: 'PII workflows',
                trust: {
                  score: 20.9,
                  lifecycle_status: 'published',
                  tier_weight: 2,
                  recency_days: 1,
                  recency_component: 0.9944,
                  usage_loads: null,
                  usage_component: 0,
                },
                match: {
                  mode: input.mode,
                  score: 9,
                  base_score: 6,
                  expansion_score: 3,
                  matched_claims: ['pii-handling'],
                  matched_terms: ['pii', 'handling'],
                  phrase_match: true,
                  ontology_expansion: {
                    applied: true,
                    reason: 'matched',
                    ontology_version: 'skill-area/v1',
                    matches: [
                      {
                        claim_id: 'pii-handling',
                        query_concept_id: 'data-processing',
                        matched_text: 'data-processing',
                        matched_surface: 'concept_id',
                        relation: 'claim_is_subclass_of_query',
                        distance: 1,
                        path: ['data-processing', 'pii-handling'],
                        points: 3,
                      },
                    ],
                    truncated: false,
                  },
                },
              },
            ],
            agents: [],
          };
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const res = await app.request('/skills?q=PII%20handling&mode=semantic');
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(searchCalls[0]).toMatchObject({ query: 'PII handling', type: 'skill', mode: 'semantic' });
    expect(text).toContain('1 semantic match');
    expect(text).toContain('relevance-ordered');
    expect(text).toContain('pii-handling');
    expect(text).toContain('ontology: data-processing → pii-handling');
    expect(text).toContain('base score 6');
    expect(text).toContain('ontology expansion +3');
    expect(text).toContain('semantic 9');
  });

  it('curates tags through the session and renders them as chips', async () => {
    const setCalls: Array<{ key: string; tags: string[]; token: string }> = [];
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getSkill: async () => ({
          skill: {
            urn: 'urn:sg:skill:skill:example',
            properties: {
              skill_key: 'skill:example',
              display_name: 'Example Skill',
              tags: ['security', 'onboarding'],
            },
          },
          artifacts: [],
        }),
        setSkillTags: async (skillKey, tags, apiToken) => {
          setCalls.push({ key: skillKey, tags, token: apiToken });
          return { tags };
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    // Detail page renders existing tags (linked to the tag filter) and the form.
    const page = await app.request('/skills/skill%3Aexample');
    expect(page.status).toBe(200);
    const pageText = await page.text();
    expect(pageText).toContain('href="/skills?tag=security"');
    expect(pageText).toContain('Curate tags');
    expect(pageText).toContain('value="security, onboarding"');

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/skills/skill%3Aexample' }).toString(),
    });
    const cookie = login.headers.get('set-cookie') ?? '';
    const csrf = await csrfTokenFor(app, cookie);

    const submit = await app.request('/skills/skill%3Aexample/tags', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({ _csrf: csrf, tags: 'Security, onboarding , security, ' }).toString(),
    });
    expect(submit.status).toBe(303);
    expect(decodeURIComponent(submit.headers.get('location') ?? '').replaceAll('+', ' ')).toContain('Tags updated.');
    expect(setCalls[0]).toMatchObject({ key: 'skill:example', tags: ['Security', 'onboarding', 'security'] });
    expect(setCalls[0]?.token).toContain('webapp-okta-');

    // Anonymous submissions redirect to sign-in without touching the registry.
    const anon = await app.request('/skills/skill%3Aexample/tags', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ tags: 'x' }).toString(),
    });
    expect(anon.status).toBe(303);
    expect(decodeURIComponent(anon.headers.get('location') ?? '')).toContain('session_error');
    expect(setCalls).toHaveLength(1);
  });

  it('exposes ontology project JSON and html views', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({
          status: 'configured',
          projects: [{ name: 'my_ontology' }],
        }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const json = await app.request('/api/knowledge/ontology-projects');
    expect(json.status).toBe(200);
    await expect(json.json()).resolves.toMatchObject({
      status: 'configured',
      projects: [{ name: 'my_ontology' }],
    });

    const html = await app.request('/ontology-projects');
    expect(html.status).toBe(200);
    const ontologyHtml = await html.text();
    expect(ontologyHtml).toContain('my_ontology');
    expect(ontologyHtml).toContain('href="/ontology-governance"');
    expect(ontologyHtml).toContain('Ontology governance');
  });

  it('exposes a Fuseki query shortcut page', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const home = await app.request('/');
    expect(home.status).toBe(200);
    await expect(home.text()).resolves.toContain('/fuseki-queries');

    const page = await app.request('/fuseki-queries');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Fuseki Query Shortcuts');
    expect(text).toContain('Count Nodes By Entity Type');
    expect(text).toContain('Artifact Linking Edges');
    expect(text).toContain('docs/fuseki-query-pack.md');
  });

  it('renders a graph explorer page', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getGraphSubgraph: async () => ({
          root_urn: 'urn:sg:agent:cursor:registry-agent',
          depth: 3,
          nodes: [
            {
              id: 'urn:sg:agent:cursor:registry-agent',
              urn: 'urn:sg:agent:cursor:registry-agent',
              entity_type: 'AGENT',
              label: 'Registry Demo Agent',
              properties: {
                agent_key: 'cursor:registry-agent',
                source_path: 'client/registry-cli/examples/signet-demo/agents/signet-demo-agent.md',
              },
            },
            {
              id: 'urn:sg:skill:skill:tame-llama',
              urn: 'urn:sg:skill:skill:tame-llama',
              entity_type: 'SKILL',
              label: 'Tame A Llama',
              properties: {},
            },
          ],
          edges: [
            {
              id: 'urn:sg:agent:cursor:registry-agent|sg:usesSkill|urn:sg:skill:skill:tame-llama',
              from_urn: 'urn:sg:agent:cursor:registry-agent',
              to_urn: 'urn:sg:skill:skill:tame-llama',
              predicate: 'sg:usesSkill',
              label: 'sg:usesSkill',
            },
          ],
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const home = await app.request('/');
    expect(home.status).toBe(200);
    await expect(home.text()).resolves.toContain('/graph');

    const page = await app.request('/graph');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Graph Explorer');
    expect(text).toContain('Registry Demo Agent');
    expect(text).toContain('/assets/cytoscape.min.js');
    expect(text).toContain('Selected Node');
    expect(text).toContain('Open canonical detail page');
    expect(text).toContain('"root_urn":"urn:sg:agent:cursor:registry-agent"');
    expect(text).not.toContain('&quot;root_urn&quot;');

    // Graph UX deepening (WS44): node/edge/demo filters, expand, navigation.
    expect(text).toContain('Demo pack only');
    expect(text).toContain('id="graph-edge-legend"');
    expect(text).toContain('data-edge-predicate="sg:usesSkill"');
    expect(text).toContain('Expand neighbors');
    expect(text).toContain('data-expand-neighbors="urn:sg:agent:cursor:registry-agent"');
    expect(text).toContain('Re-root here');
    expect(text).toContain('/graph?root_urn=urn%3Asg%3Aagent%3Acursor%3Aregistry-agent&amp;depth=3');
    // The blob carries the server-computed demo marker for the filter.
    expect(text).toContain('"demo":true');
    expect(text).toContain('"demo":false');

    // Phase 4 leftovers: in-graph search + export-selected-subgraph.
    expect(text).toContain('id="graph-search"');
    expect(text).toContain('id="graph-search-status"');
    expect(text).toContain('id="graph-export-visible"');
    expect(text).toContain('id="graph-export-selected"');
    expect(text).toContain('id="graph-clear-selection"');
    expect(text).toContain('id="graph-selection-count"');
    expect(text).toContain('Export visible subgraph');
    expect(text).toContain('Export selected nodes');
    // The explorer script wires search highlighting and the JSON download.
    expect(text).toContain('node.toggleClass');
    expect(text).toContain('signet-graph-subgraph/v1');
    expect(text).toContain('URL.createObjectURL');
  });

  it('serves the graph proxy used by expand-neighbors', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getGraphSubgraph: async (rootUrn, depth) => ({ root_urn: rootUrn, depth, nodes: [], edges: [] }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const missingRoot = await app.request('/api/registry/graph');
    expect(missingRoot.status).toBe(400);

    const res = await app.request('/api/registry/graph?root_urn=urn%3Asg%3Aagent%3Acursor%3Atest&depth=1');
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({
      root_urn: 'urn:sg:agent:cursor:test',
      depth: 1,
    });

    const failing = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getGraphSubgraph: async () => {
          throw new RegistryApiError('Graph root not found.', 404, 'GRAPH_ROOT_NOT_FOUND');
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });
    const notFound = await failing.request('/api/registry/graph?root_urn=urn%3Amissing');
    expect(notFound.status).toBe(404);
    await expect(notFound.json()).resolves.toMatchObject({ error: { code: 'GRAPH_ROOT_NOT_FOUND' } });
  });

  it('resolves the default graph root dynamically and suggests roots when one is missing', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getGraphSubgraph: async (rootUm: string, depth: number) => {
          if (rootUm === 'urn:sg:agent:cursor:missing') {
            throw new RegistryApiError('Graph root not found.', 404, 'GRAPH_ROOT_NOT_FOUND');
          }
          return { root_urn: rootUm, depth, nodes: [], edges: [] };
        },
        listAgents: async () => ({
          agents: [
            {
              agent_urn: 'urn:sg:agent:cursor:signet-security-agent',
              agent_key: 'cursor:signet-security-agent',
              display_name: 'Signet Security Agent',
            },
          ],
        }),
        listSkills: async () => ({
          skills: [
            {
              skill_urn: 'urn:sg:skill:skill:argocd-break-glass',
              skill_key: 'skill:argocd-break-glass',
              display_name: 'Argo CD Break-Glass',
            },
          ],
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    // No root parameter: the page resolves the first existing agent instead of
    // a hardcoded demo URN.
    const auto = await app.request('/graph');
    expect(auto.status).toBe(200);
    expect(await auto.text()).toContain('urn:sg:agent:cursor:signet-security-agent');

    // Missing root: honest error plus a pick-list, never a dead end.
    const page = await app.request('/graph?root_urn=urn%3Asg%3Aagent%3Acursor%3Amissing');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Graph root not found.');
    expect(text).toContain('Pick an existing root:');
    expect(text).toContain('Signet Security Agent');
    expect(text).toContain('Argo CD Break-Glass');
  });

  it('renders the policy playground and dry-runs a policy through a signed-in session', async () => {
    const calls: Array<{ policyVersion: string; urns: string[]; token: string }> = [];

    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listPolicyPackages: async () => ({
          policy_packages: [
            {
              artifact_urn: 'urn:sg:artifact:sha256:policy',
              sha256: 'a'.repeat(64),
              policy_version: 'registry-policy/demo-v1',
              created_by: 'pablo',
              created_at: '2026-01-01T00:00:00Z',
              description: 'Demo policy',
              shapes_format: 'shacl-turtle',
              shapes: 'example:Shape a sh:NodeShape .',
              gates: {
                require_human_review: false,
                require_validation: true,
                require_signature: true,
                require_trusted_publisher: false,
                require_build_provenance: false,
                require_sbom: false,
                require_pqc_signature: false,
                required_ontology_version: null,
              },
            },
          ],
        }),
        simulatePolicyPackage: async (policyVersion, input, apiToken) => {
          calls.push({ policyVersion, urns: input.publication_urns, token: apiToken });
          return {
            policy_version: policyVersion,
            policy_package_sha256: 'b'.repeat(64),
            conforms: false,
            targets: [
              {
                publication_urn: input.publication_urns[0] ?? '',
                found: true,
                conforms: true,
                failures: [],
                violations: [],
                policy: { resolved: true, shapes_format: 'shacl-turtle', engine: 'shacl-engine@1.1.3' },
              },
              {
                publication_urn: input.publication_urns[1] ?? '',
                found: true,
                conforms: false,
                failures: ['description_required'],
                violations: [
                  {
                    focusNode: input.publication_urns[1] ?? '',
                    resultPath: 'urn:sg:property:description',
                    sourceConstraintComponent: 'sh:MinCountConstraintComponent',
                    sourceShape: 'urn:policy:demo',
                    message: 'description_required',
                    severity: 'Violation',
                  },
                ],
                policy: { resolved: true },
              },
            ],
          };
        },
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    // Anonymous visitors see the form but cannot run simulations.
    const page = await app.request('/policy-playground');
    expect(page.status).toBe(200);
    const pageText = await page.text();
    expect(pageText).toContain('Dry-run a policy');
    expect(pageText).toContain('registry-policy/demo-v1');
    expect(pageText).toContain('Sign in with an API bearer token to run simulations.');

    const anonymous = await app.request('/policy-playground', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        policy_version: 'registry-policy/demo-v1',
        publication_urns: 'urn:sg:skill-version:skill:one@v1',
      }).toString(),
    });
    expect(anonymous.status).toBe(401);

    const login = await app.request('/session/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ return_to: '/policy-playground' }).toString(),
    });
    expect(login.status).toBe(303);
    const cookie = login.headers.get('set-cookie');
    const csrf = await csrfTokenFor(app, cookie ?? '');

    const submit = await app.request('/policy-playground', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: cookie ?? '',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        policy_version: 'registry-policy/demo-v1',
        publication_urns: 'urn:sg:skill-version:skill:one@v1\nurn:sg:skill-version:skill:two@v1',
      }).toString(),
    });
    expect(submit.status).toBe(200);
    const submitText = await submit.text();
    expect(submitText).toContain('Simulation result');
    expect(submitText).toContain('urn:sg:skill-version:skill:one@v1');
    expect(submitText).toContain('urn:sg:skill-version:skill:two@v1');
    expect(submitText).toContain('description_required');
    expect(submitText).toContain('failing');
    expect(submitText).toContain('no validation reports');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.policyVersion).toBe('registry-policy/demo-v1');
    expect(calls[0]?.urns).toEqual(['urn:sg:skill-version:skill:one@v1', 'urn:sg:skill-version:skill:two@v1']);
    expect(calls[0]?.token).toContain('webapp-okta-');
  });

  it('renders publish-time gate hints on skill version cards', async () => {
    const gatedHints = {
      publication_urn: 'urn:sg:skill-version:example:1',
      policy_version: 'hint-policy/v1',
      gates: [
        {
          gate: 'require_human_review',
          operation: 'publish' as const,
          applicable: true,
          satisfied: false,
          reason: 'review_status is unset; policy hint-policy/v1 requires an approved review',
        },
        {
          gate: 'require_signature',
          operation: 'certify' as const,
          applicable: false,
          satisfied: true,
          reason: 'policy does not configure this gate',
        },
      ],
      would_publish: false,
      would_certify: true,
    };

    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listSkillVersions: async () => ({
          versions: [
            {
              skill_version: {
                urn: 'urn:sg:skill-version:example:1',
                properties: { version: 1, lifecycle_status: 'draft', active: false, certified: false },
              },
              artifacts: [],
              upstream_versions: [],
            },
          ],
        }),
        getSkillGateHints: async (_skillKey, version) => ({
          ...gatedHints,
          publication_urn: `urn:sg:skill-version:example:${version}`,
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/skills/skill%3Aexample');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Gate hints (policy hint-policy/v1)');
    expect(text).toContain('publish: blocked');
    expect(text).toContain('certify: clear');
    expect(text).toContain('require_human_review');
    expect(text).toContain('review_status is unset');
    expect(text).toContain(
      '/attestations?entity_type=skill&entity_key=skill%3Aexample&version=1',
    );
    // Non-applicable gates stay out of the rendered list.
    expect(text).not.toContain('require_signature');
  });

  it('renders gate hints for the active agent version', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        getAgent: async () => ({
          agent: {
            urn: 'urn:sg:agent:cursor:test',
            properties: { agent_key: 'cursor:test', harness_name: 'cursor' },
          },
          active_version: {
            agent_version: {
              urn: 'urn:sg:agent-version:cursor:test@v1',
              properties: { version: 1, publication_status: 'published' },
            },
            skills: [],
            artifacts: [],
            harnesses: [],
          },
          skills: [],
          artifacts: [],
          harnesses: [],
        }),
        listAgentVersions: async () => ({
          versions: [
            {
              agent_version: {
                urn: 'urn:sg:agent-version:cursor:test@v1',
                properties: { version: 1, publication_status: 'published' },
              },
              artifacts: [],
              skills: [],
              harnesses: [],
            },
          ],
        }),
        getAgentGateHints: async () => ({
          publication_urn: 'urn:sg:agent-version:cursor:test@v1',
          policy_version: 'agent-hint/v1',
          gates: [
            {
              gate: 'require_signature',
              operation: 'certify',
              applicable: true,
              satisfied: false,
              reason: 'no verified qualified detached signature; policy agent-hint/v1 requires one before certify',
            },
          ],
          would_publish: true,
          would_certify: false,
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/agents/cursor%3Atest');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Gate hints (policy agent-hint/v1)');
    expect(text).toContain('certify: blocked');
    expect(text).toContain('require_signature');
    expect(text).toContain('no verified qualified detached signature');
  });

  it('renders the activity surface with task lineage', async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient({
        listTasks: async () => ({
          total: 2,
          tasks: [
            {
              urn: 'urn:sg:task:1',
              operation: 'certify',
              status: 'completed',
              author: 'pablo',
              occurred_at: '2026-11-28T10:00:00.000Z',
              skill_key: 'skill:demo',
              version: 2,
              agents: [],
              used: [],
            },
            {
              urn: 'urn:sg:task:2',
              operation: 'review',
              status: 'completed',
              author: 'dana',
              occurred_at: '2026-11-28T09:00:00.000Z',
              skill_key: 'skill:demo',
              version: 2,
              agents: [],
              used: [],
            },
          ],
        }),
        getTask: async (taskUrn) => ({
          urn: taskUrn,
          operation: 'review',
          status: 'completed',
          author: 'dana',
          occurred_at: '2026-11-28T09:00:00.000Z',
          skill_key: 'skill:demo',
          version: 2,
          approved_role: 'editor',
          note: 'looks good',
          target_urn: 'urn:sg:skill-version:skill:demo@v2',
          agents: [{ urn: 'urn:sg:provenance-agent:dana', agent_name: 'dana', role: 'author' }],
          used: [{ urn: 'urn:sg:artifact:sha256:review', entity_type: 'ARTIFACT' }],
        }),
      }),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const page = await app.request('/activity');
    expect(page.status).toBe(200);
    const text = await page.text();
    expect(text).toContain('Lifecycle tasks');
    expect(text).toContain('certify');
    expect(text).toContain('skill:demo@v2');
    expect(text).toContain('/skills/skill%3Ademo');
    expect(text).toContain('/activity/urn%3Asg%3Atask%3A1');
    expect(text).toContain('2 tasks recorded');

    const detail = await app.request('/activity/urn%3Asg%3Atask%3A2');
    expect(detail.status).toBe(200);
    const detailText = await detail.text();
    expect(detailText).toContain('approved_role:editor');
    expect(detailText).toContain('looks good');
    expect(detailText).toContain('Used evidence');
    expect(detailText).toContain('urn:sg:artifact:sha256:review');
    expect(detailText).toContain('dana');
  });
});

function makeRegistryApiClient(overrides?: Partial<RegistryApiClient>): RegistryApiClient {
  return {
    health: async () => ({ ok: true }),
    getSession: async (apiToken) => ({
      auth: {
        mode: apiToken.startsWith('agk_') ? 'api_key' : 'dual',
        okta_mode: 'mock',
      },
      principal: {
        type: apiToken.startsWith('agk_') ? 'api_key' : 'okta_user',
        id: apiToken.startsWith('agk_') ? 'api-key-principal' : 'okta-principal',
        auth_method: apiToken.startsWith('agk_') ? 'api_key' : 'okta_access_token',
        scopes: ['registry.write'],
        groups: ['mock-group', 'app_signet_admin'],
        ...(apiToken.startsWith('agk_') ? {} : { display_name: 'Mock Okta User' }),
      },
    }),
    getGraphSubgraph: async () => ({
      root_urn: 'urn:sg:agent:cursor:registry-agent',
      depth: 3,
      nodes: [],
      edges: [],
    }),
    listAgents: async () => ({ agents: [] }),
    getAgent: async () => ({
      agent: {
        urn: 'urn:sg:agent:cursor:test',
        properties: { agent_key: 'cursor:test', harness_name: 'cursor' },
      },
      skills: [],
      artifacts: [],
      harnesses: [],
    }),
    createAgent: async () => ({
      agent: {
        urn: 'urn:sg:agent:cursor:test',
        properties: { agent_key: 'cursor:test', harness_name: 'cursor' },
      },
      skills: [],
      artifacts: [],
      harnesses: [],
    }),
    listSkills: async () => ({ skills: [] }),
    getSkill: async () => ({
      skill: {
        urn: 'urn:sg:skill:example',
        properties: { skill_key: 'skill:example' },
      },
      artifacts: [],
    }),
    createSkill: async () => ({
      skill: {
        urn: 'urn:sg:skill:example',
        properties: { skill_key: 'skill:example' },
      },
      artifacts: [],
    }),
    listSkillVersions: async () => ({ versions: [] }),
    getActiveSkillVersion: async () => null,
    createSkillDraft: async () => ({
      task: {
        task: { urn: 'urn:sg:task:1', properties: {} },
        targets: [],
      },
      result: {
        skill_version: {
          urn: 'urn:sg:skill-version:example:1',
          properties: { version: 1, lifecycle_status: 'draft', active: false, certified: false },
        },
        artifacts: [],
        upstream_versions: [],
      },
    }),
    validateSkillVersion: async () => defaultLifecycleResult('validate'),
    publishSkillVersion: async () => defaultLifecycleResult('publish'),
    promoteSkillVersion: async () => defaultLifecycleResult('promote'),
    deprecateSkillVersion: async () => defaultLifecycleResult('deprecate'),
    certifySkillVersion: async () => defaultLifecycleResult('certify'),
    listOntologyPackages: async () => ({ ontology_packages: [] }),
    getOntologyPackage: async (ontologyVersion) => {
      throw new Error(`getOntologyPackage(${ontologyVersion}) not stubbed`);
    },
    getOntologyCurrent: async () => ({ ontology_current: [] }),
    getOntologyDrift: async () => {
      throw new Error('getOntologyDrift not stubbed');
    },
    getOntologyImpact: async () => {
      throw new Error('getOntologyImpact not stubbed');
    },
    getPublishedOntologyImpact: async () => {
      throw new Error('getPublishedOntologyImpact not stubbed');
    },
    getLatestPublishedOntologyImpact: async () => {
      throw new Error('getLatestPublishedOntologyImpact not stubbed');
    },
    listPolicyPackages: async () => ({ policy_packages: [] }),
    getPolicyPackage: async (policyVersion) => {
      throw new Error(`getPolicyPackage(${policyVersion}) not stubbed`);
    },
    simulatePolicyPackage: async (policyVersion, input) => ({
      policy_version: policyVersion,
      policy_package_sha256: null,
      conforms: true,
      targets: input.publication_urns.map((urn) => ({
        publication_urn: urn,
        found: true,
        conforms: true,
        failures: [],
        violations: [],
      })),
    }),
    getSkillGateHints: async (skillKey, version) => ({
      publication_urn: `urn:sg:skill-version:${skillKey}@v${version}`,
      policy_version: null,
      gates: [],
      would_publish: true,
      would_certify: true,
    }),
    getAgentGateHints: async (agentKey, version) => ({
      publication_urn: `urn:sg:agent-version:${agentKey}@v${version}`,
      policy_version: null,
      gates: [],
      would_publish: true,
      would_certify: true,
    }),
    listDeFactoTerms: async () => ({ terms: [] }),
    getDeFactoTermsAnalysis: async () => ({
      totals: {
        versions_analyzed: 0,
        versions_with_claims: 0,
        versions_without_ontology: 0,
        claims_total: 0,
        distinct_claims: 0,
        bound_claims: 0,
        unbound_claims: 0,
      },
      candidates: [],
      ontology_versions: [],
    }),
    reviewDeFactoTerm: async (term, input) => ({
      urn: `urn:sg:de-facto-term:${term}`,
      term,
      status: input.action === 'promote' ? 'promoted' : 'rejected',
      first_seen_at: '',
      last_seen_at: '',
      seen_count: 0,
      example_publication_urns: [],
    }),
    listPendingReviews: async () => ({ pending: [] }),
    listAgentVersions: async () => ({ versions: [] }),
    reviewSkillVersion: async () => defaultReviewResult(),
    reviewAgentVersion: async () => defaultReviewResult(),
    getArtifactJson: async () => null,
    getSkillProvenance: async () => defaultProvenance(),
    getAgentProvenance: async () => defaultProvenance('AGENT', 'urn:sg:agent:cursor:test'),
    listTasks: async () => ({ tasks: [], total: 0 }),
    getTask: async (taskUrn) => ({
      urn: taskUrn,
      operation: 'publish',
      status: 'completed',
      author: 'test',
      agents: [],
      used: [],
    }),
    searchRegistry: async (input) => ({
      query: input.query,
      mode: input.mode,
      skills: [],
      agents: [],
    }),
    setSkillTags: async () => ({ tags: [] }),
    setAgentTags: async () => ({ tags: [] }),
    revalidateSkillVersion: async () => {
      throw new Error('revalidateSkillVersion not stubbed');
    },
    recertifySkillVersion: async () => {
      throw new Error('recertifySkillVersion not stubbed');
    },
    revalidateAgentVersion: async () => {
      throw new Error('revalidateAgentVersion not stubbed');
    },
    recertifyAgentVersion: async () => {
      throw new Error('recertifyAgentVersion not stubbed');
    },
    getRecertificationQueue: async () => ({ items: [], total: 0, due_count: 0, approaching_count: 0 }),
    getAttention: async () => ({
      evaluated_at: '2026-12-15T00:00:00.000Z',
      items: [],
      categories: (
        ['trust_roots', 'recertification', 'ontology', 'reviews', 'advisories', 'transparency'] as const
      ).map(
        (category) => ({ category, status: 'ok' as const, critical: 0, warning: 0, info: 0, total: 0 }),
      ),
      totals: { critical: 0, warning: 0, info: 0, total: 0, unavailable_categories: 0 },
    }),
    listWebhookSubscriptions: async () => ({ subscriptions: [] }),
    getWebhookSubscription: async (subscriptionId) => ({
      subscription_id: subscriptionId,
      subscription_urn: `urn:sg:webhook-subscription:${subscriptionId}`,
      endpoint_url: 'https://hooks.example.test/signet',
      event_types: ['revoke'],
      publication_urns: [],
      logical_keys: [],
      enabled: true,
      cursor_position: 0,
      created_at: '2026-12-20T00:00:00.000Z',
      updated_at: '2026-12-20T00:00:00.000Z',
      created_by: 'operator',
    }),
    listWebhookDeliveries: async () => ({ deliveries: [] }),
    getTrustRootPosture: async () => ({
      evaluated_at: '2026-12-15T00:00:00.000Z',
      expiring_within_days: 30,
      keys: [],
      attention: [],
    }),
    listTransparencyLogs: async () => ({ transparency_logs: [] }),
    getTransparencyLog: async (logId) => ({
      transparency_log: {
        urn: `urn:sg:transparency-log:${logId}`,
        properties: { log_id: logId },
      },
      checkpoints: [],
      witnesses: [],
    }),
    getTransparencyLogVerification: async (logId) => ({
      transparency_log: {
        transparency_log: {
          urn: `urn:sg:transparency-log:${logId}`,
          properties: { log_id: logId },
        },
        witnesses: [],
      },
      checkpoint_signature_valid: false,
      checkpoint_consistency_verified: false,
      trusted_checkpoint_key_resolved: false,
      witness_quorum_required: 0,
      witness_quorum_met: false,
      witness_checks: [],
      checkpoint_chain: {
        status: 'empty',
        verified: false,
        total_checkpoints: 0,
        body_bindings_verified: false,
        checkpoint_signatures_verified: null,
        consistency_links_verified: true,
        entries: [],
        links: [],
      },
      checkpoint_history: [],
      observations: [],
      observation_provenance: [],
      split_view: {
        status: 'no_evidence',
        checkpoints: 0,
        observations: 0,
        evidence_sources: 0,
        observation_sources: 0,
        distinct_roots: 0,
        conflicting_tree_sizes: [],
        conflicting_sources: [],
        equivocating_sources: [],
        regressing_sources: [],
        witness_equivocation_ids: [],
        disagreement_kinds: [],
      },
      disagreements: [],
      gossip_events: [],
      verification_status: 'missing_checkpoint',
    }),
    getTransparencyLogTimeline: async () => ({ events: [] }),
    getWitnessCoverage: async () => ({
      totals: { logs: 0, witnesses: 0, cross_log_witnesses: 0 },
      witnesses: [],
    }),
    getGovernanceTransparencyComparison: async () => ({
      log_id: 'sg-main-log',
      internal_tree_size: 0,
      companion_tree_size: 0,
      internal_events_anchored: 0,
      missing_anchors: [],
      missing_anchor_count: 0,
      companion_records_verified: 0,
      companion_record_mismatches: [],
      status: 'companion_empty',
      compared_at: '2026-12-15T00:00:00.000Z',
    }),
    listEvents: async () => ({ events: [], latest_position: null }),
    getTufStatus: async (repositoryId) => ({
      repository_id: repositoryId,
      profile: 'signet-root-targets-v1',
      root_valid: false,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
      mirrors_valid: false,
    }),
    fetchTufMetadata: async (repositoryId, input) => ({
      repository_id: repositoryId,
      role: input.role,
      document: {},
      sha256: 'a'.repeat(64),
      content_digest: 'sha-256=:AAAA:',
      digest_verified: true,
    }),
    fetchTufTargetContent: async (repositoryId, targetPath) => ({
      repository_id: repositoryId,
      target_path: targetPath,
      document: {},
      sha256: 'a'.repeat(64),
      content_digest: 'sha-256=:AAAA:',
      digest_verified: true,
    }),
    verifyTufTarget: async (repositoryId, targetPath) => ({
      repository_id: repositoryId,
      target_path: targetPath,
      valid: false,
      reason: 'not bootstrapped',
    }),
    getGovernanceLog: async () => ({
      log_id: 'signet-governance-log',
      tree_size: 0,
      root_hash: null,
      leaves: [],
    }),
    getGovernanceLogProof: async (leafIndex) => ({
      log_id: 'signet-governance-log',
      leaf_index: leafIndex,
      tree_size: 1,
      leaf_hash: `hex:${'a'.repeat(64)}`,
      proof_hashes: [],
      root_hash: `hex:${'a'.repeat(64)}`,
    }),
    replayGovernanceLog: async () => ({
      log_id: 'signet-governance-log',
      tree_size: 0,
      recorded_root_hash: null,
      recomputed_root_hash: null,
      consistent: true,
    }),
    listCommits: async () => ({ commits: [] }),
    getCommit: async (commitId) => {
      throw new Error(`getCommit(${commitId}) not stubbed`);
    },
    getCommitDiff: async (commitId) => {
      throw new Error(`getCommitDiff(${commitId}) not stubbed`);
    },
    getCommitAncestry: async (commitId) => {
      throw new Error(`getCommitAncestry(${commitId}) not stubbed`);
    },
    getPointerTimeline: async () => {
      throw new Error('getPointerTimeline not stubbed');
    },
    getCommitDescendants: async (commitId) => {
      throw new Error(`getCommitDescendants(${commitId}) not stubbed`);
    },
    getCommitMergeBase: async (commitId, otherCommitId) => {
      throw new Error(
        `getCommitMergeBase(${commitId}, ${otherCommitId}) not stubbed`,
      );
    },
    getCommitRange: async (commitId, baseCommitId) => {
      throw new Error(
        `getCommitRange(${commitId}, ${baseCommitId}) not stubbed`,
      );
    },
    listRefs: async () => ({ refs: [] }),
    getRef: async (refName) => {
      throw new Error(`getRef(${refName}) not stubbed`);
    },
    getRefHistory: async (refName) => {
      throw new Error(`getRefHistory(${refName}) not stubbed`);
    },
    listTags: async () => ({ tags: [] }),
    getTag: async (tagName) => {
      throw new Error(`getTag(${tagName}) not stubbed`);
    },
    listWorkspaces: async () => ({ workspaces: [] }),
    getWorkspace: async (workspaceId) => {
      throw new Error(`getWorkspace(${workspaceId}) not stubbed`);
    },
    getWorkspaceHistory: async (workspaceId) => {
      throw new Error(`getWorkspaceHistory(${workspaceId}) not stubbed`);
    },
    listArtifactManifests: async () => ({ manifests: [] }),
    getArtifactManifest: async (manifestId) => {
      throw new Error(`getArtifactManifest(${manifestId}) not stubbed`);
    },
    getArtifactManifestDiff: async (manifestId) => {
      throw new Error(`getArtifactManifestDiff(${manifestId}) not stubbed`);
    },
    listRetentionRoots: async () => ({ retention_roots: [] }),
    analyzeRetentionRoot: async (rootId) => {
      throw new Error(`analyzeRetentionRoot(${rootId}) not stubbed`);
    },
    previewGcPlan: async (rootId) => {
      throw new Error(`previewGcPlan(${rootId}) not stubbed`);
    },
    listGcJobs: async () => ({ gc_jobs: [] }),
    getGcJob: async (jobId) => {
      throw new Error(`getGcJob(${jobId}) not stubbed`);
    },
    listGcJobExecutions: async (jobId) => {
      throw new Error(`listGcJobExecutions(${jobId}) not stubbed`);
    },
    getGcJobReclamationPreview: async (jobId) => {
      throw new Error(`getGcJobReclamationPreview(${jobId}) not stubbed`);
    },
    listGcJobReclamations: async (jobId) => {
      throw new Error(`listGcJobReclamations(${jobId}) not stubbed`);
    },
    listGcJobReclamationApprovals: async (jobId) => {
      throw new Error(`listGcJobReclamationApprovals(${jobId}) not stubbed`);
    },
    getArtifactRetention: async (sha256) => ({
      sha256,
      present: true,
      object_lock: null,
      immutability_enforced: false,
    }),
    fetchArtifactBytes: async (sha256) => {
      throw new Error(`fetchArtifactBytes(${sha256}) not stubbed`);
    },
    listSkillAttestations: async () => ({ attestations: [] }),
    listAgentAttestations: async () => ({ attestations: [] }),
    listRevalidationJobs: async () => ({ jobs: [] }),
    getRevalidationJob: async (jobId) => {
      throw new Error(`getRevalidationJob(${jobId}) not stubbed`);
    },
    listPublicKeys: async () => ({ public_keys: [] }),
    getPublicKey: async (keyRef) => ({
      public_key: {
        urn: `urn:sg:public-key:${keyRef}`,
        properties: { key_ref: keyRef, trust_status: 'trusted' },
      },
      artifacts: [],
    }),
    listAdvisories: async () => ({ advisories: [] }),
    getAdvisory: async (advisoryId) => ({
      advisory: {
        advisory_urn: `urn:sg:advisory:${advisoryId}`,
        advisory_sha256: 'a'.repeat(64),
        advisory_id: advisoryId,
        source: 'test',
        severity: 'low',
        summary: 'Test advisory',
        references: [],
        signer: 'test',
        key_ref: 'kms://test/key',
        algorithm: 'ed25519',
        signature: 'sig',
        signature_valid: true,
        mode: 'report',
        ingested_at: '2026-12-20T00:00:00.000Z',
        matches: [],
      },
    }),
    getUsageSignal: async () => null,
    getUsageFeedback: async (input) => ({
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
    ...overrides,
  };
}

function defaultProvenance(entityType = 'SKILL', urn = 'urn:sg:skill:example'): ProvenanceRecord {
  const digest = 'c'.repeat(64);
  return {
    entity: { urn, entity_type: entityType },
    derivation_chain: [],
    replay: [],
    evidence: {
      canonical_rdf_sha256: digest,
      canonical_rdf_artifact_urn: `urn:sg:artifact:sha256:${digest}`,
    },
    provenance_signatures: [],
    all_provenance_signatures_verified: false,
    current_provenance_signed: false,
  };
}

function defaultReviewResult(): ReviewOperationResult {
  return {
    task: {
      task: { urn: 'urn:sg:task:review', properties: { action: 'review' } },
      targets: [],
    },
    result: {
      skill_version: {
        urn: 'urn:sg:skill-version:example:1',
        properties: { version: 1, lifecycle_status: 'validated' },
      },
      artifacts: [],
      upstream_versions: [],
    },
  };
}

function defaultLifecycleResult(action: string): SkillLifecycleOperationResult {
  return {
    task: {
      task: { urn: `urn:sg:task:${action}`, properties: { action } },
      targets: [],
    },
    result: {
      skill_version: {
        urn: 'urn:sg:skill-version:example:1',
        properties: { version: 1, lifecycle_status: 'published', active: true, certified: false },
      },
      artifacts: [],
      upstream_versions: [],
    },
  };
}

function recordLifecycleCall(
  action: string,
  input: Record<string, unknown>,
  apiToken: string,
  calls: Array<{ action: string; token: string; payload: Record<string, unknown> }>,
): SkillLifecycleOperationResult {
  calls.push({ action, token: apiToken, payload: input });
  return defaultLifecycleResult(action);
}

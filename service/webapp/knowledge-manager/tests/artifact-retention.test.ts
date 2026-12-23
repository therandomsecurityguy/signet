import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type RegistryArtifactRetention,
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

const sha256 = 'a'.repeat(64);
const artifactUrn = `urn:sg:artifact:sha256:${sha256}`;

const wormRetention: RegistryArtifactRetention = {
  sha256,
  present: true,
  object_lock: {
    mode: 'GOVERNANCE',
    retain_until: '2030-01-01T00:00:00.000Z',
    legal_hold: true,
  },
  immutability_enforced: true,
};

const complianceRetention: RegistryArtifactRetention = {
  sha256,
  present: true,
  object_lock: {
    mode: 'COMPLIANCE',
    retain_until: null,
    legal_hold: null,
  },
  immutability_enforced: true,
};

const nonWormRetention: RegistryArtifactRetention = {
  sha256,
  present: true,
  object_lock: null,
  immutability_enforced: false,
};

function makeArtifactRetentionApp(
  options: {
    get?: (sha256: string) => Promise<RegistryArtifactRetention>;
  } = {},
) {
  const calls = { gets: [] as string[] };
  const registryApi = {
    getArtifactRetention: async (requestedSha256: string) => {
      calls.gets.push(requestedSha256);
      if (options.get) return await options.get(requestedSha256);
      return wormRetention;
    },
  } as unknown as RegistryApiClient;
  const app = buildApp({
    env,
    registryApi,
    semanticTurkey: {
      listProjects: async () => ({ status: 'not_configured', projects: [] }),
    } satisfies SemanticTurkeyClient,
    sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
  });
  return { app, calls };
}

describe('HttpRegistryApiClient artifact retention reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs the artifact retention report with CF headers and anonymous auth', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        seen.push({
          url: String(input),
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        return new Response(JSON.stringify(wormRetention), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.getArtifactRetention(sha256)).resolves.toEqual(wormRetention);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.url).toBe(`${apiOrigin}/v1/artifacts/${sha256}/retention`);
    expect(seen[0]?.method).toBe('GET');
    expect(seen[0]?.headers.get('accept')).toBe('application/json');
    expect(seen[0]?.headers.get('authorization')).toBeNull();
    expect(seen[0]?.headers.get('cf-access-client-id')).toBe('st-id.access');
    expect(seen[0]?.headers.get('cf-access-client-secret')).toBe('st-secret');
  });

  it('maps missing artifact errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.getArtifactRetention(sha256);
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'ARTIFACT_NOT_FOUND',
      message: 'Artifact not found.',
    });
  });
});

describe('GET /artifact-retention', () => {
  it('renders a GET-only lookup form with guidance and no API calls when no target is provided', async () => {
    const { app, calls } = makeArtifactRetentionApp();

    const res = await app.request('/artifact-retention');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.gets).toEqual([]);
    expect(html).toContain(
      '<a class="nav-link" href="/artifact-retention" aria-current="page">Artifact WORM</a>',
    );
    expect(html).toContain('<form method="get" action="/artifact-retention">');
    expect(html).toContain('name="sha256"');
    expect(html).toContain('type="text" maxlength="64"');
    expect(html).toContain('name="artifact_urn"');
    expect(html).toContain('type="text" maxlength="500"');
    expect(html).toContain(
      'Enter an artifact SHA-256 or artifact URN to inspect its immutability report.',
    );
    expect(html).not.toContain('id="artifact-retention-panel"');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/artifact-retention">']);
    expect(html).not.toContain('action="/v1/artifacts');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Write<');
    expect(html).not.toContain('>Update<');

    const post = await app.request('/artifact-retention', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.gets).toEqual([]);
  });

  it('renders a governed WORM report from a SHA-256 lookup', async () => {
    const { app, calls } = makeArtifactRetentionApp();

    const res = await app.request(`/artifact-retention?sha256=${sha256}`);
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.gets).toEqual([sha256]);
    expect(html).toContain('id="artifact-retention-panel"');
    expect(html).toContain('Artifact immutability report');
    expect(html).toContain(`<code>${artifactUrn}</code>`);
    expect(html).toContain(`<code>${sha256}</code>`);
    expect(html).toContain('Present');
    expect(html).toContain('Immutability enforced');
    expect(html).toContain('<span class="state-badge published">enforced</span>');
    expect(html).toContain('<code>GOVERNANCE</code>');
    expect(html).toContain('2030-01-01T00:00:00.000Z');
    expect(html).toContain('<code>true</code>');
    expect(html).toContain(
      'Read-only report from the storage backend; nothing on this page changes retention, legal hold, or artifact bytes.',
    );
    expect(html).toContain(`href="/artifacts?sha256=${sha256}">Inspect bytes</a>`);
    expect(html).toContain(`value="${sha256}"`);
    expect(html).not.toContain('Enter an artifact SHA-256');
  });

  it('resolves an artifact URN to its digest and renders compliance reports with nullable lock fields', async () => {
    const urnApp = makeArtifactRetentionApp();
    const urnRes = await urnApp.app.request(
      `/artifact-retention?artifact_urn=${encodeURIComponent(artifactUrn)}`,
    );
    expect(urnRes.status).toBe(200);
    const urnHtml = await urnRes.text();
    expect(urnApp.calls.gets).toEqual([sha256]);
    expect(urnHtml).toContain('id="artifact-retention-panel"');
    expect(urnHtml).toContain(`value="${artifactUrn}"`);

    const complianceApp = makeArtifactRetentionApp({
      get: async () => complianceRetention,
    });
    const complianceRes = await complianceApp.app.request(`/artifact-retention?sha256=${sha256}`);
    expect(complianceRes.status).toBe(200);
    const complianceHtml = await complianceRes.text();
    expect(complianceHtml).toContain('<code>COMPLIANCE</code>');
    expect(complianceHtml).toContain('<span class="state-badge published">enforced</span>');
    expect(complianceHtml).toContain('<span class="muted">—</span>');
  });

  it('renders non-WORM backend reports without Object Lock details', async () => {
    const { app } = makeArtifactRetentionApp({
      get: async () => nonWormRetention,
    });

    const res = await app.request(`/artifact-retention?sha256=${sha256}`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('<span class="state-badge revoked">not enforced</span>');
    expect(html).toContain('Object Lock reporting is not available on this backend');
    expect(html).toContain('Immutability is not enforced by the backend.');
    expect(html).not.toContain('<code>GOVERNANCE</code>');
  });

  it('trims inputs and treats blank values as absent', async () => {
    const { app, calls } = makeArtifactRetentionApp();

    const padded = await app.request(
      `/artifact-retention?sha256=${encodeURIComponent(` ${sha256} `)}`,
    );
    expect(padded.status).toBe(200);
    const paddedHtml = await padded.text();
    expect(calls.gets).toEqual([sha256]);
    expect(paddedHtml).toContain(`value="${sha256}"`);

    const paddedUrn = await app.request(
      `/artifact-retention?artifact_urn=${encodeURIComponent(` ${artifactUrn} `)}`,
    );
    expect(paddedUrn.status).toBe(200);
    expect(calls.gets).toEqual([sha256, sha256]);
    expect(await paddedUrn.text()).toContain(`value="${artifactUrn}"`);

    const blank = await app.request(`/artifact-retention?sha256=%20&artifact_urn=%20`);
    expect(blank.status).toBe(200);
    expect(calls.gets).toHaveLength(2);
    expect(await blank.text()).toContain('Enter an artifact SHA-256');
  });

  it('rejects dual targets, malformed SHA-256/URN values, and joined hostile errors locally', async () => {
    const { app, calls } = makeArtifactRetentionApp();

    const dual = await app.request(
      `/artifact-retention?sha256=${sha256}&artifact_urn=${encodeURIComponent(artifactUrn)}`,
    );
    expect(dual.status).toBe(400);
    expect(await dual.text()).toContain('Provide either sha256 or artifact_urn, not both.');

    for (const raw of [
      'abc',
      'a'.repeat(63),
      'a'.repeat(65),
      'A'.repeat(64),
      'g'.repeat(64),
    ]) {
      const res = await app.request(`/artifact-retention?sha256=${encodeURIComponent(raw)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('SHA-256 must be 64 lowercase hex characters.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).not.toContain('id="artifact-retention-panel"');
    }

    for (const raw of [
      'urn:sg:artifact:sha256:abc',
      `urn:sg:artifact:sha256:${'A'.repeat(64)}`,
      `urn:sg:artifact:md5:${sha256}`,
      sha256,
    ]) {
      const res = await app.request(
        `/artifact-retention?artifact_urn=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(
        'Artifact URN must be urn:sg:artifact:sha256:&lt;64 lowercase hex characters&gt;.',
      );
      expect(html).toContain(`value="${raw}"`);
    }

    const hostileSha = '"><script>alert(1)</script>';
    const hostileUrn = `"><script>alert(2)</script>`;
    const joined = await app.request(
      `/artifact-retention?sha256=${encodeURIComponent(hostileSha)}&artifact_urn=${encodeURIComponent(
        hostileUrn,
      )}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('Provide either sha256 or artifact_urn, not both.');
    expect(joinedHtml).toContain('SHA-256 must be 64 lowercase hex characters.');
    expect(joinedHtml).toContain(
      'Artifact URN must be urn:sg:artifact:sha256:&lt;64 lowercase hex characters&gt;.',
    );
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls.gets).toEqual([]);
  });

  it('maps 404 and 503 retention errors with retained input', async () => {
    const missing = makeArtifactRetentionApp({
      get: async () => {
        throw new RegistryApiError('Artifact not found.', 404, 'ARTIFACT_NOT_FOUND');
      },
    });
    const missingRes = await missing.app.request(`/artifact-retention?sha256=${sha256}`);
    expect(missingRes.status).toBe(404);
    const missingHtml = await missingRes.text();
    expect(missingHtml).toContain('Artifact not found.');
    expect(missingHtml).not.toContain('id="artifact-retention-panel"');
    expect(missingHtml).toContain(`value="${sha256}"`);
    expect(missing.calls.gets).toEqual([sha256]);

    const unavailable = makeArtifactRetentionApp({
      get: async () => {
        throw new RegistryApiError(
          'Artifact store unavailable.',
          503,
          'ARTIFACT_STORE_UNAVAILABLE',
        );
      },
    });
    const unavailableRes = await unavailable.app.request(
      `/artifact-retention?artifact_urn=${encodeURIComponent(artifactUrn)}`,
    );
    expect(unavailableRes.status).toBe(503);
    const unavailableHtml = await unavailableRes.text();
    expect(unavailableHtml).toContain('Artifact store unavailable.');
    expect(unavailableHtml).not.toContain('id="artifact-retention-panel"');
    expect(unavailableHtml).toContain(`value="${artifactUrn}"`);
  });

  it('escapes hostile report fields and data-copy attributes', async () => {
    const hostile = makeArtifactRetentionApp({
      get: async () => ({
        sha256: '<script>alert(1)</script>',
        present: true,
        object_lock: {
          mode: 'GOVERNANCE',
          retain_until: '<script>alert(2)</script>',
          legal_hold: true,
        },
        immutability_enforced: true,
      }),
    });

    const res = await hostile.app.request(`/artifact-retention?sha256=${sha256}`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).not.toContain('<script>alert(');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(html).toContain('data-copy="&lt;script&gt;alert(1)&lt;/script&gt;"');
  });
});

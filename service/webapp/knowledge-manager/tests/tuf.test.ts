import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type TufMetadataDetails,
  type TufMetadataFetch,
  type TufRepositoryStatus,
  type TufRole,
  type TufTargetContentFetch,
  type TufTargetVerification,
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

function digestFor(text: string): { header: string; sha256: string } {
  const bytes = Buffer.from(text, 'utf8');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const header = `sha-256=:${Buffer.from(sha256, 'hex').toString('base64')}:`;
  return { header, sha256 };
}

const metadataDocumentText = JSON.stringify({
  signed: { _type: 'root', version: 2 },
  signatures: [{ sig: 'abc' }],
});
const metadataDigest = digestFor(metadataDocumentText);
const metadataFetchFixture: TufMetadataFetch = {
  repository_id: 'signet',
  role: 'root',
  document: JSON.parse(metadataDocumentText) as Record<string, unknown>,
  sha256: metadataDigest.sha256,
  content_digest: metadataDigest.header,
  digest_verified: true,
};

const targetDocumentText = JSON.stringify({ skill_key: 'skill:demo', version: 1 });
const targetDigest = digestFor(targetDocumentText);
const targetContentFixture: TufTargetContentFetch = {
  repository_id: 'signet',
  target_path: 'skill-demo',
  document: JSON.parse(targetDocumentText) as Record<string, unknown>,
  sha256: targetDigest.sha256,
  content_digest: targetDigest.header,
  digest_verified: true,
};

const rootDetails: TufMetadataDetails = {
  repository_id: 'signet',
  role: 'root',
  version: 2,
  document_sha256: 'a'.repeat(64),
  signed_sha256: 'b'.repeat(64),
  length: 1234,
  expires: '2027-01-01T00:00:00.000Z',
  accepted_at: '2026-12-01T00:00:00.000Z',
  actor: 'operator',
  request_id: 'req-root',
  valid_signature_count: 2,
  threshold: 2,
};

const targetsDetails: TufMetadataDetails = {
  repository_id: 'signet',
  role: 'targets',
  version: 1,
  document_sha256: 'c'.repeat(64),
  signed_sha256: 'd'.repeat(64),
  length: 4321,
  expires: '2027-02-01T00:00:00.000Z',
  accepted_at: '2026-12-02T00:00:00.000Z',
  actor: 'operator',
  request_id: 'req-targets',
  valid_signature_count: 1,
  threshold: 1,
  root_version: 2,
  root_sha256: 'b'.repeat(64),
};

const statusFixture: TufRepositoryStatus = {
  repository_id: 'signet',
  profile: 'signet-root-targets-v1',
  root: rootDetails,
  targets: targetsDetails,
  root_valid: true,
  targets_valid: true,
  snapshot_valid: false,
  timestamp_valid: false,
  mirrors_valid: false,
  external_updater: {
    compatible: false,
    blockers: ['missing_snapshot_timestamp_roles', 'targets_invalid'],
    metadata_base_path: '/v1/tuf/repositories/signet/repository/metadata/',
    target_base_path: '/v1/tuf/repositories/signet/repository/targets/',
    target_filename_style: 'logical_path',
  },
};

const verificationFixture: TufTargetVerification = {
  repository_id: 'signet',
  target_path: 'skill-demo',
  valid: true,
  reason: 'verified',
  root_version: 2,
  targets_version: 1,
  target_sha256: targetDigest.sha256,
  publication_urn: 'urn:sg:skill-version:skill:demo@v1',
  publication_verification_status: 'verified',
  artifact_digest_checks: [{ sha256: 'e'.repeat(64), valid: true }],
};

function makeTufApp(
  options: {
    getStatus?: (repositoryId: string) => Promise<TufRepositoryStatus>;
    getMetadata?: (
      repositoryId: string,
      input: { role: TufRole; version?: number; roleName?: string },
    ) => Promise<TufMetadataFetch>;
    getTargetContent?: (
      repositoryId: string,
      targetPath: string,
    ) => Promise<TufTargetContentFetch>;
    verifyTarget?: (repositoryId: string, targetPath: string) => Promise<TufTargetVerification>;
  } = {},
) {
  const calls = {
    status: [] as string[],
    metadata: [] as Array<{ repositoryId: string; input: { role: TufRole; version?: number; roleName?: string } }>,
    targetContent: [] as Array<{ repositoryId: string; targetPath: string }>,
    verify: [] as Array<{ repositoryId: string; targetPath: string }>,
  };
  const registryApi = {
    getTufStatus: async (repositoryId: string) => {
      calls.status.push(repositoryId);
      if (options.getStatus) return await options.getStatus(repositoryId);
      return statusFixture;
    },
    fetchTufMetadata: async (
      repositoryId: string,
      input: { role: TufRole; version?: number; roleName?: string },
    ) => {
      calls.metadata.push({ repositoryId, input });
      if (options.getMetadata) return await options.getMetadata(repositoryId, input);
      return metadataFetchFixture;
    },
    fetchTufTargetContent: async (repositoryId: string, targetPath: string) => {
      calls.targetContent.push({ repositoryId, targetPath });
      if (options.getTargetContent) return await options.getTargetContent(repositoryId, targetPath);
      return targetContentFixture;
    },
    verifyTufTarget: async (repositoryId: string, targetPath: string) => {
      calls.verify.push({ repositoryId, targetPath });
      if (options.verifyTarget) return await options.verifyTarget(repositoryId, targetPath);
      return verificationFixture;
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

describe('HttpRegistryApiClient TUF reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs TUF status and target verification with encoded paths and CF headers', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        const url = String(input);
        seen.push({
          url,
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        const pathname = new URL(url).pathname;
        if (pathname.endsWith('/status')) {
          return new Response(JSON.stringify(statusFixture), { status: 200 });
        }
        return new Response(JSON.stringify(verificationFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.getTufStatus('signet')).resolves.toEqual(statusFixture);
    await expect(client.verifyTufTarget('signet', 'skill demo')).resolves.toEqual(
      verificationFixture,
    );

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/tuf/repositories/signet/status`,
      `${apiOrigin}/v1/tuf/repositories/signet/verify/skill%20demo`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('fetches digest-verified metadata documents with latest and explicit versions', async () => {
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
        return new Response(metadataDocumentText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': metadataDigest.header },
        });
      }) as unknown as typeof fetch,
    });

    const latest = await client.fetchTufMetadata('signet', { role: 'root' });
    const versioned = await client.fetchTufMetadata('signet', { role: 'targets', version: 2 });
    const mirrors = await client.fetchTufMetadata('signet', { role: 'mirrors', version: 4 });

    expect(latest).toEqual(metadataFetchFixture);
    expect(mirrors).toMatchObject({
      repository_id: 'signet',
      role: 'mirrors',
      digest_verified: true,
    });
    expect(versioned).toMatchObject({
      repository_id: 'signet',
      role: 'targets',
      document: metadataFetchFixture.document,
      sha256: metadataDigest.sha256,
      content_digest: metadataDigest.header,
      digest_verified: true,
    });
    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/tuf/repositories/signet/root`,
      `${apiOrigin}/v1/tuf/repositories/signet/targets/2`,
      `${apiOrigin}/v1/tuf/repositories/signet/mirrors/4`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
    }
  });

  it('fetches delegated targets metadata through the delegated path', async () => {
    const seen: string[] = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async (input: URL | string) => {
        seen.push(String(input));
        return new Response(metadataDocumentText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': metadataDigest.header },
        });
      }) as unknown as typeof fetch,
    });
    const delegated = await client.fetchTufMetadata('signet', {
      role: 'targets',
      roleName: 'skill-targets',
      version: 3,
    });
    expect(delegated).toMatchObject({
      repository_id: 'signet',
      role: 'targets',
      role_name: 'skill-targets',
      digest_verified: true,
    });
    expect(seen).toEqual([
      `${apiOrigin}/v1/tuf/repositories/signet/delegated/skill-targets/3`,
    ]);
  });

  it('fails closed on missing/mismatched Content-Digest or invalid metadata JSON', async () => {
    const makeClient = (body: string, headers: Record<string, string> = {}) =>
      new HttpRegistryApiClient({
        apiOrigin,
        fetchFn: (async () =>
          new Response(body, { status: 200, headers })) as unknown as typeof fetch,
      });

    const missing = makeClient(metadataDocumentText);
    await expect(missing.fetchTufMetadata('signet', { role: 'root' })).rejects.toMatchObject({
      status: 502,
      code: 'TUF_DIGEST_MISMATCH',
      message: 'TUF metadata response failed Content-Digest verification.',
    });

    const mismatched = makeClient(metadataDocumentText, {
      'content-digest': `sha-256=:${Buffer.from('0'.repeat(64), 'hex').toString('base64')}:`,
    });
    await expect(
      mismatched.fetchTufMetadata('signet', { role: 'root' }),
    ).rejects.toMatchObject({
      status: 502,
      code: 'TUF_DIGEST_MISMATCH',
    });

    const invalidJsonText = 'not-json';
    const invalidDigest = digestFor(invalidJsonText);
    const invalidJson = makeClient(invalidJsonText, {
      'content-digest': invalidDigest.header,
    });
    await expect(
      invalidJson.fetchTufMetadata('signet', { role: 'root' }),
    ).rejects.toMatchObject({
      status: 502,
      code: 'TUF_DOCUMENT_INVALID',
      message: 'TUF metadata response is not a valid JSON object.',
    });

    const arrayText = '[]';
    const arrayDigest = digestFor(arrayText);
    const arrayJson = makeClient(arrayText, { 'content-digest': arrayDigest.header });
    await expect(arrayJson.fetchTufMetadata('signet', { role: 'root' })).rejects.toMatchObject({
      status: 502,
      code: 'TUF_DOCUMENT_INVALID',
    });

    const malformedHeader = makeClient(metadataDocumentText, {
      'content-digest': 'md5=:AAAA:',
    });
    await expect(
      malformedHeader.fetchTufMetadata('signet', { role: 'root' }),
    ).rejects.toMatchObject({ status: 502, code: 'TUF_DIGEST_MISMATCH' });

    const bomText = `\uFEFF${metadataDocumentText}`;
    const bomDigest = digestFor(bomText);
    const bomJson = makeClient(bomText, { 'content-digest': bomDigest.header });
    await expect(bomJson.fetchTufMetadata('signet', { role: 'root' })).rejects.toMatchObject({
      status: 502,
      code: 'TUF_DOCUMENT_INVALID',
    });

    const nullText = 'null';
    const nullDigest = digestFor(nullText);
    const nullJson = makeClient(nullText, { 'content-digest': nullDigest.header });
    await expect(nullJson.fetchTufMetadata('signet', { role: 'root' })).rejects.toMatchObject({
      status: 502,
      code: 'TUF_DOCUMENT_INVALID',
    });
  });

  it('maps TUF API errors and verifies target content digests', async () => {
    const disabledClient = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({ error: { code: 'TUF_DISABLED', message: 'TUF is disabled.' } }),
          { status: 503, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });
    const disabledPromise = disabledClient.getTufStatus('signet');
    await expect(disabledPromise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(disabledPromise).rejects.toMatchObject({
      status: 503,
      code: 'TUF_DISABLED',
      message: 'TUF is disabled.',
    });

    const seen: string[] = [];
    const goodClient = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: { 'CF-Access-Client-Id': 'st-id.access' },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        seen.push(String(input));
        expect(new Headers(init?.headers).get('authorization')).toBeNull();
        return new Response(targetDocumentText, {
          status: 200,
          headers: { 'content-digest': targetDigest.header },
        });
      }) as unknown as typeof fetch,
    });
    await expect(
      goodClient.fetchTufTargetContent('signet', 'skill-demo'),
    ).resolves.toEqual(targetContentFixture);
    expect(seen).toEqual([
      `${apiOrigin}/v1/tuf/repositories/signet/target-content/skill-demo`,
    ]);

    const badDigestClient = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(targetDocumentText, { status: 200 })) as unknown as typeof fetch,
    });
    await expect(
      badDigestClient.fetchTufTargetContent('signet', 'skill-demo'),
    ).rejects.toMatchObject({
      status: 502,
      code: 'TUF_DIGEST_MISMATCH',
      message: 'TUF target response failed Content-Digest verification.',
    });
  });

  it('maps non-2xx raw TUF read errors including non-JSON error bodies', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async (input: URL | string) => {
        if (String(input).endsWith('/root')) {
          return new Response(
            JSON.stringify({ error: { code: 'TUF_DISABLED', message: 'TUF is disabled.' } }),
            { status: 503, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response('<html>bad gateway</html>', { status: 502 });
      }) as unknown as typeof fetch,
    });

    await expect(client.fetchTufMetadata('signet', { role: 'root' })).rejects.toMatchObject({
      status: 503,
      code: 'TUF_DISABLED',
      message: 'TUF is disabled.',
    });
    await expect(
      client.fetchTufTargetContent('signet', 'skill-demo'),
    ).rejects.toMatchObject({
      status: 502,
      code: undefined,
      message: 'Registry API request failed (502)',
    });
  });
});

describe('GET /tuf', () => {
  it('renders the read-only inspection form without API calls when no repository is given', async () => {
    const { app, calls } = makeTufApp();

    const res = await app.request('/tuf');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ status: [], metadata: [], targetContent: [], verify: [] });
    expect(html).toContain('<a class="nav-link" href="/tuf" aria-current="page">TUF</a>');
    expect(html).toContain('<form method="get" action="/tuf">');
    expect(html).toContain('name="repository_id"');
    expect(html).toContain('type="text" maxlength="63"');
    expect(html).toContain('name="role"');
    expect(html).toContain('<option value="" selected>Status only</option>');
    expect(html).toContain('<option value="root">root</option>');
    expect(html).toContain('<option value="targets">targets</option>');
    expect(html).toContain('<option value="snapshot">snapshot</option>');
    expect(html).toContain('<option value="timestamp">timestamp</option>');
    expect(html).toContain('<option value="mirrors">mirrors</option>');
    expect(html).toContain('name="version"');
    expect(html).toContain('type="number" min="1" max="2147483647" step="1"');
    expect(html).toContain('name="target_path"');
    expect(html).toContain('type="text" maxlength="512"');
    expect(html).toContain('Inspect TUF repository');
    expect(html).toContain('no bootstrap, root rotation, or targets/snapshot/timestamp/mirrors publication controls');
    expect(html).toContain('fail closed on mismatch or invalid JSON');
    expect(html).not.toContain('<h2>TUF repository status</h2>');
    expect(html).not.toContain('<h2>Metadata document');
    expect(html).not.toContain('<h2>Target verification');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/tuf">']);
    expect(html).not.toContain('action="/v1/tuf');
    expect(html).not.toContain('>Bootstrap<');
    expect(html).not.toContain('>Rotate<');

    const post = await app.request('/tuf', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.status).toEqual([]);
  });

  it('fetches delegated targets metadata and renders delegated status posture', async () => {
    const { app, calls } = makeTufApp({
      getStatus: async () => ({
        ...statusFixture,
        consistent_snapshot: true,
        delegated_targets: [{
          role_name: 'skill-targets',
          valid: true,
          details: { ...targetsDetails, role_name: 'skill-targets' },
        }],
      }),
      getMetadata: async (repositoryId, input) => ({
        ...metadataFetchFixture,
        repository_id: repositoryId,
        role: input.role,
        ...(input.roleName !== undefined ? { role_name: input.roleName } : {}),
      }),
    });

    for (const query of [
      'role=root&role_name=skill-targets',
      'role=targets&role_name=root',
      'role=targets&role_name=mirrors',
      'role=targets&role_name=Bad',
    ]) {
      const invalid = await app.request(`/tuf?repository_id=signet&${query}`);
      expect(invalid.status).toBe(400);
    }
    expect(calls.status).toEqual([]);
    expect(calls.metadata).toEqual([]);

    const res = await app.request(
      '/tuf?repository_id=signet&role=targets&role_name=skill-targets',
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(calls.metadata).toEqual([
      { repositoryId: 'signet', input: { role: 'targets', roleName: 'skill-targets' } },
    ]);
    expect(html).toContain('name="role_name"');
    expect(html).toContain('consistent_snapshot');
    expect(html).toContain('id="tuf-delegated-targets-table"');
    expect(html).toContain('<span class="chip">skill-targets</span>');
    expect(html).toContain('Metadata document <code>targets</code>');
    expect(html).toContain('Delegated role');
  });

  it('renders repository status and accepted metadata details for a status-only query', async () => {
    const { app, calls } = makeTufApp();

    const res = await app.request('/tuf?repository_id=signet');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.status).toEqual(['signet']);
    expect(calls.metadata).toEqual([]);
    expect(calls.targetContent).toEqual([]);
    expect(calls.verify).toEqual([]);
    expect(html).toContain('TUF repository status');
    expect(html).toContain('profile signet-root-targets-v1');
    expect(html).toContain('Repository <code>signet</code>');
    expect(html).toContain('<span class="state-badge published">valid</span>');
    expect(html).toContain('<span class="state-badge revoked">invalid</span>');
    expect(html).toContain('root_valid');
    expect(html).toContain('targets_valid');
    expect(html).toContain('snapshot_valid');
    expect(html).toContain('timestamp_valid');
    expect(html).toContain('mirrors_valid');
    expect(html).toContain('external_updater');
    expect(html).toContain('external_updater_blockers');
    expect(html).toContain('missing_snapshot_timestamp_roles');
    expect(html).toContain('/v1/tuf/repositories/signet/repository/metadata/');
    expect(html).toContain('/v1/tuf/repositories/signet/repository/targets/');
    expect(html).toContain('logical_path');
    expect(html).toContain('id="tuf-metadata-status-table"');
    expect(html).toContain('<span class="chip">root</span>');
    expect(html).toContain('<span class="chip">targets</span>');
    expect(html).toContain('<code>2</code>');
    expect(html).toContain('<code>1</code>');
    expect(html).toContain('aaaaaaaaaaaa…');
    expect(html).toContain('bbbbbbbbbbbb…');
    expect(html).toContain('cccccccccccc…');
    expect(html).toContain('dddddddddddd…');
    expect(html).toContain('<code>1234</code>');
    expect(html).toContain('<code>4321</code>');
    expect(html).toContain('2027-01-01T00:00:00.000Z');
    expect(html).toContain('2027-02-01T00:00:00.000Z');
    expect(html).toContain('2026-12-01T00:00:00.000Z');
    expect(html).toContain('operator');
    expect(html).toContain('<code>2/2</code>');
    expect(html).toContain('<code>1/1</code>');
    expect(html).toContain('value="signet"');
    expect(html).not.toContain('Metadata document');
    expect(html).not.toContain('Target content');
    expect(html).not.toContain('Target verification');
  });

  it('fetches and renders latest metadata and explicit versioned metadata', async () => {
    const { app, calls } = makeTufApp();

    const latest = await app.request('/tuf?repository_id=signet&role=root');
    expect(latest.status).toBe(200);
    const latestHtml = await latest.text();

    expect(calls.status).toEqual(['signet']);
    expect(calls.metadata).toEqual([{ repositoryId: 'signet', input: { role: 'root' } }]);
    expect(calls.targetContent).toEqual([]);
    expect(calls.verify).toEqual([]);
    expect(latestHtml).toContain('<option value="root" selected>root</option>');
    expect(latestHtml).toContain('Metadata document <code>root</code>');
    expect(latestHtml).toContain('<span class="state-badge published">verified</span>');
    expect(latestHtml).toContain(metadataDigest.header);
    expect(latestHtml).toContain('Signed metadata JSON');
    expect(latestHtml).toContain('&quot;_type&quot;: &quot;root&quot;');
    expect(latestHtml).toContain('&quot;version&quot;: 2');
    expect(latestHtml).toContain('&quot;sig&quot;: &quot;abc&quot;');
    expect(latestHtml).not.toContain('Target content');
    expect(latestHtml).not.toContain('Target verification');

    const versioned = await app.request(
      '/tuf?repository_id=signet&role=targets&version=2',
    );
    expect(versioned.status).toBe(200);
    const versionedHtml = await versioned.text();

    expect(calls.metadata).toEqual([
      { repositoryId: 'signet', input: { role: 'root' } },
      { repositoryId: 'signet', input: { role: 'targets', version: 2 } },
    ]);
    expect(versionedHtml).toContain('<option value="targets" selected>targets</option>');
    expect(versionedHtml).toContain('value="targets"');
    expect(versionedHtml).toContain('value="2"');
  });

  it('fetches and renders target content and its verification verdict', async () => {
    const { app, calls } = makeTufApp();

    const res = await app.request('/tuf?repository_id=signet&target_path=skill-demo');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.status).toEqual(['signet']);
    expect(calls.metadata).toEqual([]);
    expect(calls.targetContent).toEqual([{ repositoryId: 'signet', targetPath: 'skill-demo' }]);
    expect(calls.verify).toEqual([{ repositoryId: 'signet', targetPath: 'skill-demo' }]);

    expect(html).toContain('Target content <code>skill-demo</code>');
    expect(html).toContain('Signed target JSON');
    expect(html).toContain('&quot;skill_key&quot;: &quot;skill:demo&quot;');
    expect(html).toContain(targetDigest.header);
    expect(html).toContain('Target verification <code>skill-demo</code>');
    expect(html).toContain('<span class="state-badge published">valid</span>');
    expect(html).toContain('verified');
    expect(html).toContain('urn:sg:skill-version:skill:demo@v1');
    expect(html).toContain('Publication verification');
    expect(html).toContain('id="tuf-artifact-digest-checks-table"');
    expect(html).toContain('eeeeeeeeeeee…');
    expect(html).toContain('value="skill-demo"');
    expect(html).not.toContain('Metadata document');
  });

  it('accepts version boundary values 1 and 2147483647', async () => {
    const { app, calls } = makeTufApp();

    for (const version of ['1', '2147483647']) {
      const res = await app.request(
        `/tuf?repository_id=signet&role=root&version=${version}`,
      );
      expect(res.status).toBe(200);
      expect(await res.text()).toContain(`value="${version}"`);
    }
    expect(calls.metadata.map((entry) => entry.input.version)).toEqual([1, 2147483647]);
  });

  it('trims query values and fetches combined metadata, target content, and verification', async () => {
    const { app, calls } = makeTufApp();

    const res = await app.request(
      '/tuf?repository_id=%20signet%20&role=%20root%20&version=%202%20&target_path=%20skill-demo%20',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.status).toEqual(['signet']);
    expect(calls.metadata).toEqual([
      { repositoryId: 'signet', input: { role: 'root', version: 2 } },
    ]);
    expect(calls.targetContent).toEqual([{ repositoryId: 'signet', targetPath: 'skill-demo' }]);
    expect(calls.verify).toEqual([{ repositoryId: 'signet', targetPath: 'skill-demo' }]);
    expect(html).toContain('TUF repository status');
    expect(html).toContain('Metadata document <code>root</code>');
    expect(html).toContain('Target content <code>skill-demo</code>');
    expect(html).toContain('Target verification <code>skill-demo</code>');
    expect(html).toContain('value="signet"');
    expect(html).toContain('value="2"');
    expect(html).toContain('value="skill-demo"');
  });

  it('renders empty metadata, invalid verification, and 200-character target path states', async () => {
    const { app, calls } = makeTufApp({
      getStatus: async () => ({
        repository_id: 'signet',
        profile: 'signet-root-targets-v1',
        root_valid: false,
        targets_valid: false,
        snapshot_valid: false,
        timestamp_valid: false,
        mirrors_valid: false,
      }),
      verifyTarget: async (repositoryId, targetPath) => ({
        repository_id: repositoryId,
        target_path: targetPath,
        valid: false,
        reason: 'target digest mismatch',
      }),
    });

    const emptyStatus = await app.request('/tuf?repository_id=signet');
    expect(emptyStatus.status).toBe(200);
    const emptyStatusHtml = await emptyStatus.text();
    expect(emptyStatusHtml).toContain('No TUF metadata accepted for this repository.');
    expect(emptyStatusHtml).not.toContain('id="tuf-metadata-status-table"');

    const longPath = 'a'.repeat(200);
    const invalidVerify = await app.request(
      `/tuf?repository_id=signet&target_path=${longPath}`,
    );
    expect(invalidVerify.status).toBe(200);
    const invalidVerifyHtml = await invalidVerify.text();
    expect(calls.targetContent).toEqual([{ repositoryId: 'signet', targetPath: longPath }]);
    expect(invalidVerifyHtml).toContain('invalid');
    expect(invalidVerifyHtml).toContain('target digest mismatch');
    expect(invalidVerifyHtml).toContain('No artifact digest checks recorded.');
    expect(invalidVerifyHtml).not.toContain('id="tuf-artifact-digest-checks-table"');
  });

  it('accepts nested target paths and preserves the full path in API calls', async () => {
    const targetPath = 'nested/dir/skill-demo.json';
    const { app, calls } = makeTufApp();
    const res = await app.request(
      `/tuf?repository_id=signet&target_path=${encodeURIComponent(targetPath)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(calls.targetContent).toEqual([{ repositoryId: 'signet', targetPath }]);
    expect(calls.verify).toEqual([{ repositoryId: 'signet', targetPath }]);
    expect(html).toContain('nested/dir/skill-demo.json');
  });

  it('fetches and renders mirrors metadata and mirrors status posture', async () => {
    const mirrorsDetails: TufMetadataDetails = {
      ...targetsDetails,
      role: 'mirrors',
      version: 3,
      document_sha256: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
      signed_sha256: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
    };
    const { app, calls } = makeTufApp({
      getStatus: async () => ({
        ...statusFixture,
        mirrors: mirrorsDetails,
        mirrors_valid: true,
      }),
      getMetadata: async (repositoryId, input) => ({
        ...metadataFetchFixture,
        repository_id: repositoryId,
        role: input.role,
        document: { signed: { _type: 'mirrors', version: 3, mirrors: [] }, signatures: [] },
      }),
    });

    const statusRes = await app.request('/tuf?repository_id=signet');
    expect(statusRes.status).toBe(200);
    const statusHtml = await statusRes.text();
    expect(statusHtml).toContain('mirrors_valid');
    expect(statusHtml).toContain('<span class="chip">mirrors</span>');
    expect(statusHtml).toContain('<code>3</code>');
    expect(statusHtml).toContain('ffffffffffff…');

    const metadataRes = await app.request('/tuf?repository_id=signet&role=mirrors');
    expect(metadataRes.status).toBe(200);
    const metadataHtml = await metadataRes.text();
    expect(calls.metadata).toEqual([
      { repositoryId: 'signet', input: { role: 'mirrors' } },
    ]);
    expect(metadataHtml).toContain('<option value="mirrors" selected>mirrors</option>');
    expect(metadataHtml).toContain('Metadata document <code>mirrors</code>');
    expect(metadataHtml).toContain('&quot;_type&quot;: &quot;mirrors&quot;');
  });

  it('escapes hostile status, metadata, target, and verification values', async () => {
    const hostileStatus: TufRepositoryStatus = {
      ...statusFixture,
      repository_id: '"><script>alert(1)</script>',
      root: {
        ...rootDetails,
        actor: '<script>alert(2)</script>',
        expires: '<script>alert(3)</script>',
      },
    };
    const hostileMetadata: TufMetadataFetch = {
      ...metadataFetchFixture,
      repository_id: '"><script>alert(4)</script>',
      document: { signed: { note: '<script>alert(5)</script>' } },
      content_digest: '"><script>alert(12)</script>',
    };
    const hostileTarget: TufTargetContentFetch = {
      ...targetContentFixture,
      repository_id: '"><script>alert(6)</script>',
      document: { note: '<script>alert(7)</script>' },
      content_digest: '"><script>alert(13)</script>',
    };
    const hostileVerification: TufTargetVerification = {
      ...verificationFixture,
      target_path: '<script>alert(8)</script>',
      reason: '<script>alert(9)</script>',
      publication_urn: '"><script>alert(10)</script>',
      publication_verification_status: '<script>alert(14)</script>',
      artifact_digest_checks: [
        { sha256: '"><script>alert(11)</script>', valid: false },
      ],
    };
    const { app } = makeTufApp({
      getStatus: async () => hostileStatus,
      getMetadata: async () => hostileMetadata,
      getTargetContent: async () => hostileTarget,
      verifyTarget: async () => hostileVerification,
    });

    const res = await app.request(
      '/tuf?repository_id=signet&role=root&target_path=skill-demo',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (const marker of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(11)&lt;/script&gt;"');
  });

  it('validates repository_id, role, version, and target_path locally with no API calls', async () => {
    const { app, calls } = makeTufApp();

    for (const repositoryId of ['ab', 'Signet', '1signet', 'a_b', '-abc', 'a'.repeat(64)]) {
      const res = await app.request(`/tuf?repository_id=${encodeURIComponent(repositoryId)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(
        'Repository id must be 3-63 lowercase letters, digits, or dashes and start with a letter.',
      );
      expect(html).toContain(`value="${repositoryId}"`);
    }

    for (const query of ['role=root', 'target_path=skill-demo', 'version=2']) {
      const res = await app.request(`/tuf?${query}`);
      expect(res.status).toBe(400);
      expect(await res.text()).toContain('Repository id is required.');
    }

    const badRole = await app.request('/tuf?repository_id=signet&role=bogus');
    expect(badRole.status).toBe(400);
    expect(await badRole.text()).toContain(
      'Role must be one of: root, targets, snapshot, timestamp, mirrors.',
    );

    const badRoleWithVersion = await app.request(
      '/tuf?repository_id=signet&role=bogus&version=2',
    );
    expect(badRoleWithVersion.status).toBe(400);
    const badRoleWithVersionHtml = await badRoleWithVersion.text();
    expect(badRoleWithVersionHtml).toContain(
      'Role must be one of: root, targets, snapshot, timestamp, mirrors.',
    );
    expect(badRoleWithVersionHtml).not.toContain(
      'Role is required when version is specified.',
    );

    for (const raw of ['0', '-1', 'abc', '1.5', 'true', '1e2', '2147483648', '99999999999999999999']) {
      const res = await app.request(
        `/tuf?repository_id=signet&role=root&version=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Version must be an integer between 1 and 2147483647.');
      expect(html).toContain(`value="${raw}"`);
    }

    const versionWithoutRole = await app.request('/tuf?repository_id=signet&version=2');
    expect(versionWithoutRole.status).toBe(400);
    expect(await versionWithoutRole.text()).toContain(
      'Role is required when version is specified.',
    );

    for (const targetPath of ['a..b', 'a//b', 'dir/CON', '.hidden', 'name.', 'CON', 'com1.txt', 'has space', 'x'.repeat(201), Array.from({ length: 17 }, () => 'a').join('/')]) {
      const res = await app.request(
        `/tuf?repository_id=signet&target_path=${encodeURIComponent(targetPath)}`,
      );
      expect(res.status).toBe(400);
      expect(await res.text()).toContain(
        'Target path must be 1-16 safe relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total at most 512, no double-dot segments, no trailing dot).',
      );
    }

    expect(calls).toEqual({ status: [], metadata: [], targetContent: [], verify: [] });
  });

  it('joins validation errors and escapes hostile retained input values', async () => {
    const { app, calls } = makeTufApp();

    const res = await app.request(
      '/tuf?repository_id=%3Cscript%3Ealert(1)%3C%2Fscript%3E&role=bogus&version=abc&target_path=%3Cscript%3Ealert(2)%3C%2Fscript%3E',
    );
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual({ status: [], metadata: [], targetContent: [], verify: [] });
    expect(html).toContain(
      'Repository id must be 3-63 lowercase letters, digits, or dashes and start with a letter.',
    );
    expect(html).toContain('Role must be one of: root, targets, snapshot, timestamp, mirrors.');
    expect(html).toContain('Version must be an integer between 1 and 2147483647.');
    expect(html).toContain('Target path must be 1-16 safe relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total at most 512, no double-dot segments, no trailing dot).');
    expect(html).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).toContain('value="&lt;script&gt;alert(2)&lt;/script&gt;"');
    expect(html).not.toContain('<script>alert(');
  });

  it('renders read-only timestamp/snapshot expiry warnings', async () => {
    const { app } = makeTufApp({
      getStatus: async () => ({
        ...statusFixture,
        snapshot_valid: true,
        timestamp_valid: true,
        expiry_posture: {
          timestamp: {
            expires: '2030-01-01T01:00:00Z',
            remaining_seconds: 600,
            state: 'expiring',
          },
          snapshot: {
            expires: '2030-01-01T02:00:00Z',
            remaining_seconds: 0,
            state: 'expired',
          },
        },
      }),
    });
    const res = await app.request('/tuf?repository_id=signet');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('timestamp_expiry');
    expect(html).toContain('snapshot_expiry');
    expect(html).toContain('2030-01-01T01:00:00Z');
    expect(html).toContain('600s remaining');
    expect(html).toContain('expired');
    expect(html).not.toContain('name="renew');
  });

  it('maps TUF API and digest-verification errors with the mapped status', async () => {
    const disabled = makeTufApp({
      getStatus: async () => {
        throw new RegistryApiError('TUF is disabled.', 503, 'TUF_DISABLED');
      },
    });
    const disabledRes = await disabled.app.request('/tuf?repository_id=signet');
    expect(disabledRes.status).toBe(503);
    const disabledHtml = await disabledRes.text();
    expect(disabledHtml).toContain('TUF is disabled.');
    expect(disabledHtml).toContain('value="signet"');
    expect(disabledHtml).not.toContain('<h2>TUF repository status</h2>');
    expect(disabled.calls.metadata).toEqual([]);
    expect(disabled.calls.targetContent).toEqual([]);
    expect(disabled.calls.verify).toEqual([]);

    const digestFailure = makeTufApp({
      getMetadata: async () => {
        throw new RegistryApiError(
          'TUF metadata response failed Content-Digest verification.',
          502,
          'TUF_DIGEST_MISMATCH',
        );
      },
    });
    const digestRes = await digestFailure.app.request(
      '/tuf?repository_id=signet&role=root',
    );
    expect(digestRes.status).toBe(502);
    const digestHtml = await digestRes.text();
    expect(digestHtml).toContain('TUF metadata response failed Content-Digest verification.');
    expect(digestHtml).toContain('value="signet"');
    expect(digestHtml).not.toContain('<h2>TUF repository status</h2>');
    expect(digestFailure.calls.status).toEqual(['signet']);
    expect(digestFailure.calls.metadata).toHaveLength(1);
  });
});

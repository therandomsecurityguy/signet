import { afterEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const tempDirs: string[] = [];

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

async function buildTestApp() {
  const objectsDir = await mkdtemp(path.join(os.tmpdir(), 'signet-artifacts-'));
  tempDirs.push(objectsDir);
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_OBJECTS_DIR: objectsDir,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Artifact Reader' });
  return { app: buildApp(deps), token, objectsDir, deps };
}

type TestAppLike = {
  request: (input: string, init?: RequestInit) => Response | Promise<Response>;
};

async function publishSkillWithArtifact(
  app: TestAppLike,
  token: string,
  input: { skillKey: string; artifactContent: string; mediaType?: string },
): Promise<string> {
  const auth = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
  const draft = await app.request(`/v1/skills/${encodeURIComponent(input.skillKey)}/drafts`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({
      author: 'pablo',
      display_name: 'Artifact endpoint demo',
      artifact: {
        content: input.artifactContent,
        original_path: 'skills/artifact-endpoint.md',
        ...(input.mediaType ? { media_type: input.mediaType } : {}),
      },
    }),
  });
  expect(draft.status).toBe(200);

  const publish = await app.request(`/v1/skills/${encodeURIComponent(input.skillKey)}/versions/1/publish`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({ author: 'pablo' }),
  });
  expect(publish.status).toBe(200);

  const version = await app.request(`/v1/skills/${encodeURIComponent(input.skillKey)}/versions/1`);
  expect(version.status).toBe(200);
  const body = (await version.json()) as { artifacts: Array<{ sha256?: string }> };
  const sha256 = body.artifacts[0]?.sha256;
  if (!sha256) {
    throw new Error('Expected the published version to link a content-addressed artifact.');
  }
  return sha256;
}

function expectedContentDigest(sha256: string) {
  return `sha-256=:${Buffer.from(sha256, 'hex').toString('base64')}:`;
}

describe('artifact byte endpoint', () => {
  it('requires a live publication even for conditional reads of bytes shared with a draft', async () => {
    const { app, token } = await buildTestApp();
    const headers = { 'content-type': 'application/json', authorization: `Bearer ${token}` };
    const content = '# shared implementation';
    const digest = await publishSkillWithArtifact(app, token, { skillKey: 'skill:first', artifactContent: content });
    const draft = await app.request('/v1/skills/skill:second/drafts', {
      method: 'POST', headers,
      body: JSON.stringify({ author: 'pablo', artifact: { content, original_path: 'second.md' } }),
    });
    expect(draft.status).toBe(200);
    const url = `/v1/artifacts/${digest}`;
    expect((await app.request(url)).status).toBe(200);
    const transition = (key: string, action: string) => app.request(`/v1/skills/skill:${key}/versions/1/${action}`, {
      method: 'POST', headers, body: JSON.stringify({ author: 'pablo' }),
    });
    expect((await transition('first', 'revoke')).status).toBe(200);
    expect((await app.request(url, { headers: { 'if-none-match': '*' } })).status).toBe(404);
    expect((await app.request(url, { method: 'HEAD' })).status).toBe(404);
    expect((await transition('second', 'publish')).status).toBe(200);
    expect((await app.request(url)).status).toBe(200);
  });

  it('honors legacy revocation markers on otherwise published implementations', async () => {
    const { app, token, deps } = await buildTestApp();
    const skillKey = 'skill:legacy';
    const sha = await publishSkillWithArtifact(app, token, { skillKey, artifactContent: '# legacy' });
    const node = await deps.graph.getNode(skillVersionUrn(skillKey, 1));
    if (!node) throw new Error('Missing published skill.');
    await deps.graph.upsertNode({ ...node, properties: { ...node.properties, lifecycle_state: 'revoked' } });
    expect(await deps.registryCore.getActiveSkillVersion({ skill_key: skillKey })).toBeNull();
    const url = `/v1/artifacts/${sha}`;
    expect((await app.request(url)).status).toBe(404);
    expect((await app.request(url, { headers: { 'if-none-match': '*' } })).status).toBe(404);
  });

  it('serves content-addressed bytes with digest headers', async () => {
    const { app, token } = await buildTestApp();
    const content = '# Artifact endpoint demo\n';
    const sha256 = await publishSkillWithArtifact(app, token, {
      skillKey: 'skill:artifact-endpoint',
      artifactContent: content,
      mediaType: 'text/markdown',
    });
    expect(sha256).toBe(createHash('sha256').update(content, 'utf8').digest('hex'));

    const response = await app.request(`/v1/artifacts/${sha256}`);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/markdown');
    expect(response.headers.get('content-digest')).toBe(expectedContentDigest(sha256));
    expect(response.headers.get('x-artifact-digest-verified')).toBe('true');
    expect(response.headers.get('etag')).toBe(`"sha256:${sha256}"`);
    expect(response.headers.get('cache-control')).toBe('private, no-cache, must-revalidate');
    await expect(response.text()).resolves.toBe(content);
  });

  it('answers HEAD with the same headers and no body', async () => {
    const { app, token } = await buildTestApp();
    const content = '# Head probe\n';
    const sha256 = await publishSkillWithArtifact(app, token, {
      skillKey: 'skill:artifact-head',
      artifactContent: content,
      mediaType: 'text/markdown',
    });

    const response = await app.request(`/v1/artifacts/${sha256}`, { method: 'HEAD' });
    expect(response.status).toBe(200);
    expect(response.headers.get('content-digest')).toBe(expectedContentDigest(sha256));
    expect(response.headers.get('etag')).toBe(`"sha256:${sha256}"`);
    expect(response.headers.get('cache-control')).toBe('private, no-cache, must-revalidate');
    expect(response.headers.get('content-length')).toBe(String(Buffer.byteLength(content, 'utf8')));
    await expect(response.text()).resolves.toBe('');
  });

  it('serves verified 304 responses for matching If-None-Match validators', async () => {
    const { app, token, deps } = await buildTestApp();
    const content = '# Conditional artifact\n';
    const sha256 = await publishSkillWithArtifact(app, token, {
      skillKey: 'skill:artifact-conditional',
      artifactContent: content,
      mediaType: 'text/markdown',
    });
    const etag = `"sha256:${sha256}"`;

    for (const header of [etag, `W/${etag}`, `"other", ${etag}`, '"a,b", ' + etag, '*']) {
      const response = await app.request(`/v1/artifacts/${sha256}`, {
        headers: { 'if-none-match': header },
      });
      expect(response.status).toBe(304);
      expect(response.headers.get('etag')).toBe(etag);
      expect(response.headers.get('cache-control')).toBe('private, no-cache, must-revalidate');
      expect(response.headers.get('content-digest')).toBe(expectedContentDigest(sha256));
      expect(response.headers.get('x-artifact-digest-verified')).toBe('true');
      expect(response.headers.get('content-type')).toBeNull();
      expect(response.headers.get('content-length')).toBeNull();
      await expect(response.arrayBuffer()).resolves.toHaveProperty('byteLength', 0);

      const head = await app.request(`/v1/artifacts/${sha256}`, {
        method: 'HEAD',
        headers: { 'if-none-match': header },
      });
      expect(head.status).toBe(304);
      expect(head.headers.get('etag')).toBe(etag);
      expect(head.headers.get('content-length')).toBeNull();
      await expect(head.text()).resolves.toBe('');
    }

    // 304 responses serve no bytes and do not increment the artifact fetch
    // usage signal; a 200 fetch does.
    const beforeFetch = await deps.registryCore.getUsageSignal({ artifact_sha256: sha256 });
    expect(beforeFetch?.artifact_fetch_count ?? 0).toBe(0);

    // Malformed entity-tag lists are ignored (RFC 9110): full 200 response.
    for (const header of [
      `w/${etag}`,
      `W/ ${etag}`,
      `"other", *`,
      '"unterminated',
      '""',
    ]) {
      const malformedMatch = await app.request(`/v1/artifacts/${sha256}`, {
        headers: { 'if-none-match': header },
      });
      expect(malformedMatch.status).toBe(200);
      await expect(malformedMatch.text()).resolves.toBe(content);
    }
    const afterMalformed = await deps.registryCore.getUsageSignal({ artifact_sha256: sha256 });
    expect(afterMalformed?.artifact_fetch_count).toBe(5);

    const nonMatching = await app.request(`/v1/artifacts/${sha256}`, {
      headers: { 'if-none-match': '"sha256:other"' },
    });
    expect(nonMatching.status).toBe(200);
    await expect(nonMatching.text()).resolves.toBe(content);

    const unknown = await app.request(`/v1/artifacts/${'c'.repeat(64)}`, {
      headers: { 'if-none-match': '*' },
    });
    expect(unknown.status).toBe(404);
    const malformed = await app.request('/v1/artifacts/not-a-digest', {
      headers: { 'if-none-match': '*' },
    });
    expect(malformed.status).toBe(400);
  });

  it('rejects unknown and malformed digests', async () => {
    const { app } = await buildTestApp();

    const malformed = await app.request('/v1/artifacts/not-a-digest');
    expect(malformed.status).toBe(400);

    const unknown = await app.request(`/v1/artifacts/${'a'.repeat(64)}`);
    expect(unknown.status).toBe(404);
    await expect(unknown.json()).resolves.toMatchObject({ error: { code: 'ARTIFACT_NOT_FOUND' } });
  });

  it('refuses to transport tampered bytes', async () => {
    const { app, token, objectsDir } = await buildTestApp();
    const sha256 = await publishSkillWithArtifact(app, token, {
      skillKey: 'skill:artifact-tamper',
      artifactContent: '# Tamper target\n',
      mediaType: 'text/markdown',
    });

    const objectPath = path.join(objectsDir, sha256.slice(0, 2), sha256);
    await writeFile(objectPath, 'tampered bytes');

    const response = await app.request(`/v1/artifacts/${sha256}`);
    expect(response.status).toBe(409);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: 'ARTIFACT_DIGEST_MISMATCH' },
    });

    const head = await app.request(`/v1/artifacts/${sha256}`, { method: 'HEAD' });
    expect(head.status).toBe(409);

    // A matching validator must never mask a corrupted stored object.
    const conditional = await app.request(`/v1/artifacts/${sha256}`, {
      headers: { 'if-none-match': `"sha256:${sha256}"` },
    });
    expect(conditional.status).toBe(409);
    await expect(conditional.json()).resolves.toMatchObject({
      error: { code: 'ARTIFACT_DIGEST_MISMATCH' },
    });
    const conditionalHead = await app.request(`/v1/artifacts/${sha256}`, {
      method: 'HEAD',
      headers: { 'if-none-match': `"sha256:${sha256}"` },
    });
    expect(conditionalHead.status).toBe(409);
  });

  it('reports artifact retention: fs backends cannot enforce WORM', async () => {
    const { app, token } = await buildTestApp();
    const sha256 = await publishSkillWithArtifact(app, token, {
      skillKey: 'skill:artifact-retention',
      artifactContent: '# Retention target\n',
    });

    const retention = await app.request(`/v1/artifacts/${sha256}/retention`);
    expect(retention.status).toBe(200);
    await expect(retention.json()).resolves.toEqual({
      sha256,
      present: true,
      object_lock: null,
      immutability_enforced: false,
    });

    const invalid = await app.request('/v1/artifacts/not-a-digest/retention');
    expect(invalid.status).toBe(400);

    const missing = await app.request(`/v1/artifacts/${'b'.repeat(64)}/retention`);
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({ error: { code: 'ARTIFACT_NOT_FOUND' } });
  });
});

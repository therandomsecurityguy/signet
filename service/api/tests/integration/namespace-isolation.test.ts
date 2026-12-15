import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { NAMESPACE_HEADER } from '../../src/domain/principal/namespaces.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type { DbProvider } from '../../src/infrastructure/persistence/db-provider.js';
import { skillUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const tempDirs: string[] = [];
const providers: DbProvider[] = [];

afterEach(async () => {
  for (const provider of providers.splice(0)) await provider.close();
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

async function buildNamespaceApp(overrides: Record<string, string> = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-namespace-http-'));
  tempDirs.push(dir);
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_OBJECTS_DIR: path.join(dir, 'objects'),
    TIME_AWARE_OBJECTS_DIR: path.join(dir, 'time-aware-objects'),
    REGISTRY_NAMESPACE_ENFORCEMENT: 'true',
    REGISTRY_NAMESPACES: 'global,team-red,team-blue,team-green',
    RATE_LIMIT_ENABLED: 'false',
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  providers.push(deps.db);
  await deps.ready();
  const globalKey = await deps.apiKeys.create({ owner_label: 'global-writer', namespace_id: 'global' });
  const redKey = await deps.apiKeys.create({ owner_label: 'red-writer', namespace_id: 'team-red' });
  const blueKey = await deps.apiKeys.create({ owner_label: 'blue-writer', namespace_id: 'team-blue' });
  return {
    app: buildApp(deps),
    deps,
    globalToken: globalKey.token,
    redToken: redKey.token,
    blueToken: blueKey.token,
  };
}

function authHeaders(token: string, namespace?: string) {
  return {
    'content-type': 'application/json',
    Authorization: `Bearer ${token}`,
    ...(namespace ? { [NAMESPACE_HEADER]: namespace } : {}),
  };
}

async function json<T>(response: Response): Promise<T> {
  return (await response.json()) as T;
}

async function expectStatus(response: Response, status: number, label: string) {
  if (response.status !== status) {
    throw new Error(`${label}: expected ${status}, received ${response.status}: ${await response.text()}`);
  }
}

async function post(app: { request: (path: string, init?: RequestInit) => Response | Promise<Response> }, path: string, token: string, body: unknown, namespace?: string) {
  return await app.request(path, {
    method: 'POST',
    headers: authHeaders(token, namespace),
    body: JSON.stringify(body),
  });
}

type VersionProperties = Record<string, unknown>;
type SkillRootBody = { skill: { urn: string; properties: VersionProperties } };
type SkillDraftBody = { result: { skill_version: { urn: string; properties: VersionProperties } } };
type AgentDraftBody = { result: { agent_version: { urn: string; properties: VersionProperties } } };
type AgentRootBody = {
  agent: { urn: string; properties: VersionProperties };
  active_version: { agent_version: { urn: string; properties: VersionProperties } };
};

async function createSkillRecord(app: { request: (path: string, init?: RequestInit) => Response | Promise<Response> }, token: string, skillKey: string, description = 'Namespace catalog record') {
  const response = await post(app, '/v1/skills', token, { skill_key: skillKey, description });
  expectStatus(response, 201, `create ${skillKey}`);
  return await json<SkillRootBody>(response);
}

async function createPublishedSkill(
  app: { request: (path: string, init?: RequestInit) => Response | Promise<Response> },
  token: string,
  skillKey: string,
  namespace?: string,
) {
  const response = await post(
    app,
    '/v1/skills',
    token,
    { skill_key: skillKey, description: 'Shared catalog needle' },
    namespace,
  );
  expectStatus(response, 201, `create ${skillKey}`);
  const versionPath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
  await expectStatus(
    await post(app, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, token, {
      author: 'namespace-tester',
      artifact: { content: `# ${skillKey} v1`, original_path: `skills/${skillKey.replaceAll(':', '-')}.md` },
    }, namespace),
    200,
    `draft ${skillKey}`,
  );
  for (const action of ['validate', 'publish']) {
    await expectStatus(
      await post(app, `${versionPath}/${action}`, token, { author: 'namespace-tester' }, namespace),
      200,
      `${action} ${skillKey}`,
    );
  }
}

async function createAgentRecord(app: { request: (path: string, init?: RequestInit) => Response | Promise<Response> }, token: string, agentKey: string, namespace?: string) {
  const response = await post(app, '/v1/agents', token, {
    agent_key: agentKey,
    description: 'Shared catalog needle',
    source_path: `agents/${agentKey.replaceAll(':', '-')}.md`,
    artifact: { content: `# ${agentKey}`, original_path: `agents/${agentKey.replaceAll(':', '-')}.md` },
  }, namespace);
  expectStatus(response, 201, `create ${agentKey}`);
  return await json<AgentRootBody>(response);
}

function versionNodes(deps: AppDependencies) {
  return deps.graph.listNodesByType('SKILL_VERSION');
}

function expectVersionsAreNamespaceFree(nodes: Array<{ properties: VersionProperties }>) {
  expect(nodes.length).toBeGreaterThan(0);
  for (const node of nodes) expect(node.properties).not.toHaveProperty('namespace_id');
}

describe('writer-isolated namespaces over HTTP', () => {
  it('keeps legacy roots and default global keys writable in global without letting them cross namespaces', async () => {
    const { app, deps, globalToken, redToken } = await buildNamespaceApp();
    await deps.graph.upsertNode({
      urn: skillUrn('skill:legacy-root'),
      entity_type: 'SKILL',
      properties: { skill_key: 'skill:legacy-root', display_name: 'Legacy root' },
    });

    const publicList = await app.request('/v1/skills?namespace_id=global');
    expectStatus(publicList, 200, 'anonymous global list');
    await expect(publicList.json()).resolves.toMatchObject({
      skills: [expect.objectContaining({ skill_key: 'skill:legacy-root', namespace_id: 'global' })],
    });

    const draft = await post(app, '/v1/skills/skill%3Alegacy-root/drafts', globalToken, {
      author: 'global-writer',
      artifact: { content: '# legacy update', original_path: 'skills/legacy-update.md' },
    });
    expectStatus(draft, 200, 'global draft on legacy root');
    expect((await draft.json() as SkillDraftBody).result.skill_version.properties).not.toHaveProperty('namespace_id');
    const legacyRoot = await deps.graph.getNode(skillUrn('skill:legacy-root'));
    expect(legacyRoot?.properties).not.toHaveProperty('namespace_id');

    const created = await post(app, '/v1/skills', globalToken, {
      skill_key: 'skill:global-new',
      namespace_id: 'team-red',
      description: 'Body namespace must be ignored',
    });
    expectStatus(created, 201, 'global create uses key default');
    expect((await json<SkillRootBody>(created)).skill.properties).toMatchObject({ namespace_id: 'global' });

    const spoofedLifecycle = await post(app, '/v1/skills/skill%3Alegacy-root/versions/1/revoke', redToken, { author: 'red-writer' }, 'global');
    expectStatus(spoofedLifecycle, 403, 'red writer cannot inherit global');
    await expect(spoofedLifecycle.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });

    const spoofedCreate = await post(app, '/v1/skills', globalToken, { skill_key: 'skill:global-spoof' }, 'team-red');
    expectStatus(spoofedCreate, 403, 'global key cannot select team-red by header');
    await expect(spoofedCreate.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });
  });

  it('creates records in the selected namespace and conflicts on cross-namespace idempotent replays', async () => {
    const { app, deps, redToken, blueToken } = await buildNamespaceApp();
    const skillPayload = { skill_key: 'skill:shared-key', display_name: 'Shared skill', namespace_id: 'team-blue' };
    const first = await post(app, '/v1/skills', redToken, skillPayload, 'team-red');
    expectStatus(first, 201, 'red create');
    expect((await json<SkillRootBody>(first)).skill.properties['namespace_id']).toBe('team-red');

    const replay = await post(app, '/v1/skills', redToken, { ...skillPayload, namespace_id: 'team-green' });
    expectStatus(replay, 200, 'same-namespace replay');
    expect((await json<SkillRootBody>(replay)).skill.properties['namespace_id']).toBe('team-red');

    const skillConflict = await post(app, '/v1/skills', blueToken, skillPayload);
    expectStatus(skillConflict, 409, 'cross-namespace skill conflict');
    await expect(skillConflict.json()).resolves.toMatchObject({ error: { code: 'SKILL_CREATE_CONFLICT' } });

    const agentPayload = { agent_key: 'agent:shared-key', display_name: 'Shared agent', namespace_id: 'team-red' };
    const agent = await post(app, '/v1/agents', redToken, agentPayload, 'team-red');
    expectStatus(agent, 201, 'red agent create');
    const agentBody = await json<AgentRootBody>(agent);
    expect(agentBody.agent.properties['namespace_id']).toBe('team-red');
    expect(agentBody.active_version.agent_version.properties).not.toHaveProperty('namespace_id');

    const agentConflict = await post(app, '/v1/agents', blueToken, agentPayload);
    expectStatus(agentConflict, 409, 'cross-namespace agent conflict');
    await expect(agentConflict.json()).resolves.toMatchObject({ error: { code: 'AGENT_CREATE_CONFLICT' } });
    expect((await deps.graph.getNode(skillUrn('skill:shared-key')))?.properties['namespace_id']).toBe('team-red');
  });

  it('propagates trusted namespace context into direct drafts and compiled drafts and ignores body namespace spoofing', async () => {
    const { app, deps, redToken, blueToken } = await buildNamespaceApp();
    const skillDraft = await post(app, '/v1/skills/skill%3Anamespace-draft/drafts', redToken, {
      author: 'red-writer',
      namespace_id: 'team-blue',
      artifact: { content: '# namespaced skill', original_path: 'skills/namespace-draft.md' },
    });
    expectStatus(skillDraft, 200, 'skill draft inherits key namespace');
    const skillBody = await json<SkillDraftBody>(skillDraft);
    expect(skillBody.result.skill_version.properties).not.toHaveProperty('namespace_id');
    expect((await deps.graph.getNode(skillUrn('skill:namespace-draft')))?.properties['namespace_id']).toBe('team-red');

    const agentDraft = await post(app, '/v1/agents/agent%3Anamespace-draft/drafts', blueToken, {
      author: 'blue-writer',
      namespace_id: 'team-red',
      artifact: { content: '# namespaced agent', original_path: 'agents/namespace-draft.md' },
    });
    expectStatus(agentDraft, 200, 'agent draft inherits key namespace');
    const agentDraftBody = await json<AgentDraftBody>(agentDraft);
    expect(agentDraftBody.result.agent_version.properties).not.toHaveProperty('namespace_id');
    const agentVersions = await deps.graph.listNodesByType('AGENT_VERSION');
    expectVersionsAreNamespaceFree(agentVersions);

    const markdown = '---\nname: skill:compiled-namespace\n---\n# Compiled namespace\n';
    const compiled = await post(app, '/v1/compile/skill', redToken, {
      source_type: 'markdown',
      content: markdown,
      author: 'red-writer',
      create_draft: true,
      namespace_id: 'team-blue',
    });
    expectStatus(compiled, 200, 'compile with draft');
    const compiledBody = await json<{ draft: SkillDraftBody }>(compiled);
    expect(compiledBody.draft.result.skill_version.properties).not.toHaveProperty('namespace_id');
    expect((await deps.graph.getNode(skillUrn('skill:compiled-namespace')))?.properties['namespace_id']).toBe('team-red');

    const compileConflict = await post(app, '/v1/compile/skill', blueToken, {
      source_type: 'markdown',
      content: markdown,
      author: 'blue-writer',
      create_draft: true,
      skill_key: 'skill:compiled-namespace',
    });
    expectStatus(compileConflict, 409, 'cross-namespace compiled draft conflict');
    await expect(compileConflict.json()).resolves.toMatchObject({ error: { code: 'SKILL_CREATE_CONFLICT' } });
    expectVersionsAreNamespaceFree(await versionNodes(deps));
  });

  it('denies cross-namespace lifecycle, tags, signatures, reviews, and compile before mutation', async () => {
    const { app, deps, redToken, blueToken } = await buildNamespaceApp();
    const skillKey = 'skill:protected-namespace';
    await createPublishedSkill(app, redToken, skillKey);
    const versionPath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
    const allowedTags = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/tags`, {
      method: 'PUT',
      headers: authHeaders(redToken),
      body: JSON.stringify({ tags: ['red-owned'] }),
    });
    expectStatus(allowedTags, 200, 'red writer sets tags');

    const denials: Array<[method: string, path: string, body: unknown]> = [
      ['POST', `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, { author: 'blue', artifact: { content: '# inject' } }],
      ['POST', `${versionPath}/validate`, { author: 'blue' }],
      ['POST', `${versionPath}/publish`, { author: 'blue' }],
      ['POST', `${versionPath}/revoke`, { author: 'blue', namespace_id: 'team-red' }],
      ['POST', `${versionPath}/prepare-publication`, { author: 'blue' }],
      ['POST', `${versionPath}/review`, { decision: 'approve', author: 'blue', review_role: 'security' }],
      ['POST', `${versionPath}/signatures`, { signer: 'blue', key_ref: 'kms://blue', algorithm: 'ed25519', signature: 'base64:AA==' }],
      ['POST', `${versionPath}/provenance/signatures`, { signer: 'blue', key_ref: 'kms://blue', algorithm: 'ed25519', signature: 'base64:AA==', provenance_sha256: '0'.repeat(64) }],
      ['PUT', `/v1/skills/${encodeURIComponent(skillKey)}/tags`, { tags: ['blue-owned'] }],
      ['POST', '/v1/compile/skill', { source_type: 'markdown', content: `---\nname: ${skillKey}\n---\n# override\n`, author: 'blue', create_draft: true, skill_key: skillKey }],
    ];

    for (const [method, deniedPath, body] of denials) {
      const denied = await app.request(deniedPath, {
        method,
        headers: authHeaders(blueToken, 'team-red'),
        body: JSON.stringify(body),
      });
      expectStatus(denied, 403, `${method} ${deniedPath}`);
      await expect(denied.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });
    }

    const root = await deps.graph.getNode(skillUrn(skillKey));
    expect(root?.properties).toMatchObject({ namespace_id: 'team-red', tags: ['red-owned'] });
    const version = await app.request(versionPath);
    expectStatus(version, 200, 'read unchanged version');
    const versionBody = (await version.json()) as { skill_version: { properties: VersionProperties } };
    expect(versionBody.skill_version.properties['lifecycle_status']).toBe('published');
    expect(versionBody.skill_version.properties).not.toHaveProperty('namespace_id');
    const envelope = await app.request(`${versionPath}/publication-envelope`);
    expectStatus(envelope, 200, 'read unchanged envelope');
    expect((await envelope.json() as { detached_signatures: unknown[] }).detached_signatures).toEqual([]);

    // The owning key may send a different header: the root still decides the namespace.
    const ownerWithSpoof = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/tags`, {
      method: 'PUT',
      headers: authHeaders(redToken, 'team-blue'),
      body: JSON.stringify({ tags: ['still-red'] }),
    });
    expectStatus(ownerWithSpoof, 200, 'owner ignores spoofed existing-resource header');
    expect((await deps.graph.getNode(skillUrn(skillKey)))?.properties).toMatchObject({ namespace_id: 'team-red', tags: ['still-red'] });

    const db = await deps.db.getDb();
    const auditCount = await db.get<{ count: number }>("SELECT COUNT(*) AS count FROM audit_events WHERE policy_reason = 'NAMESPACE_FORBIDDEN'");
    expect(auditCount?.count).toBe(denials.length);
  });

  it('keeps reads anonymous and applies namespace filters before list/search limits', async () => {
    const { app, globalToken, redToken, blueToken } = await buildNamespaceApp();
    await createSkillRecord(app, globalToken, 'skill:catalog-global');
    await createPublishedSkill(app, redToken, 'skill:catalog-red-a');
    await createPublishedSkill(app, redToken, 'skill:catalog-red-b');
    await createPublishedSkill(app, blueToken, 'skill:catalog-blue');
    await createAgentRecord(app, globalToken, 'agent:catalog-global');
    await createAgentRecord(app, redToken, 'agent:catalog-red-a');
    await createAgentRecord(app, redToken, 'agent:catalog-red-b');
    await createAgentRecord(app, blueToken, 'agent:catalog-blue');

    const allSkills = await app.request('/v1/skills');
    expectStatus(allSkills, 200, 'anonymous unfiltered skill list');
    const allSkillsBody = (await allSkills.json()) as { skills: Array<{ skill_key: string; namespace_id: string }> };
    expect(allSkillsBody.skills.map((skill) => skill.skill_key)).toEqual([
      'skill:catalog-global',
      'skill:catalog-red-a',
      'skill:catalog-red-b',
      'skill:catalog-blue',
    ]);
    expect(allSkillsBody.skills.map((skill) => skill.namespace_id)).toEqual(['global', 'team-red', 'team-red', 'team-blue']);

    const firstRedPage = await app.request('/v1/skills?namespace_id=team-red&limit=1');
    expectStatus(firstRedPage, 200, 'namespace filter before skill limit');
    expect(((await firstRedPage.json()) as { skills: Array<{ skill_key: string; namespace_id: string }> }).skills).toEqual([
      expect.objectContaining({ skill_key: 'skill:catalog-red-a', namespace_id: 'team-red' }),
    ]);
    const secondRedPage = await app.request('/v1/skills?namespace_id=team-red&offset=1&limit=1');
    expectStatus(secondRedPage, 200, 'namespace filter before skill offset');
    expect(((await secondRedPage.json()) as { skills: Array<{ skill_key: string }> }).skills.map((skill) => skill.skill_key)).toEqual(['skill:catalog-red-b']);

    const redSearch = await app.request('/v1/search?query=catalog&type=skill&namespace_id=team-red&limit=1');
    expectStatus(redSearch, 200, 'namespace filter before search limit');
    const redSearchBody = (await redSearch.json()) as { skills: Array<{ skill_key: string; namespace_id: string }>; agents: unknown[] };
    expect(redSearchBody.skills).toHaveLength(1);
    expect(redSearchBody.skills[0]).toMatchObject({ namespace_id: 'team-red' });
    expect(redSearchBody.agents).toEqual([]);

    const redAgents = await app.request('/v1/agents?namespace_id=team-red&limit=1');
    expectStatus(redAgents, 200, 'namespace filter before agent limit');
    const redAgentsBody = (await redAgents.json()) as { agents: Array<{ agent_key: string; namespace_id: string }> };
    expect(redAgentsBody.agents).toHaveLength(1);
    expect(redAgentsBody.agents[0]).toMatchObject({ namespace_id: 'team-red' });
    const redAgentSearch = await app.request('/v1/search?query=catalog&type=agent&namespace_id=team-red&limit=1');
    expectStatus(redAgentSearch, 200, 'namespace filter before agent search limit');
    const redAgentSearchBody = (await redAgentSearch.json()) as { skills: unknown[]; agents: Array<{ namespace_id: string }> };
    expect(redAgentSearchBody.skills).toEqual([]);
    expect(redAgentSearchBody.agents).toHaveLength(1);
    expect(redAgentSearchBody.agents[0]?.namespace_id).toBe('team-red');

    const publicDetail = await app.request('/v1/skills/skill%3Acatalog-red-a', {
      headers: { [NAMESPACE_HEADER]: 'team-blue' },
    });
    expectStatus(publicDetail, 200, 'anonymous detail is not namespace-gated');
    const publicEnvelope = await app.request('/v1/skills/skill%3Acatalog-red-a/versions/1/publication-envelope', {
      headers: { [NAMESPACE_HEADER]: 'team-blue' },
    });
    expectStatus(publicEnvelope, 200, 'anonymous envelope is not namespace-gated');
  });

  it('keeps namespace headers inert when enforcement is disabled at the full route layer', async () => {
    const { app, globalToken } = await buildNamespaceApp({ REGISTRY_NAMESPACE_ENFORCEMENT: 'false' });
    const created = await post(app, '/v1/skills', globalToken, { skill_key: 'skill:enforcement-off' }, 'INVALID');
    expectStatus(created, 201, 'disabled enforcement ignores stray header');
    expect((await json<SkillRootBody>(created)).skill.properties['namespace_id']).toBe('global');
  });

  it('honors human namespace-writer groups from mock Okta auth', async () => {
    const { app, deps } = await buildNamespaceApp({
      AUTH_MODE: 'okta',
      OKTA_MODE: 'mock',
      OKTA_ADMIN_GROUPS: 'app-admin,signet:ns:team-green:write',
    });
    const humanHeaders = { Authorization: 'Bearer green-human', 'content-type': 'application/json' };
    const created = await app.request('/v1/skills', {
      method: 'POST',
      headers: { ...humanHeaders, [NAMESPACE_HEADER]: 'team-green' },
      body: JSON.stringify({ skill_key: 'skill:human-green', namespace_id: 'team-red' }),
    });
    expectStatus(created, 201, 'human group selects namespace');
    expect((await created.json() as SkillRootBody).skill.properties['namespace_id']).toBe('team-green');

    const forbidden = await app.request('/v1/skills', {
      method: 'POST',
      headers: { ...humanHeaders, [NAMESPACE_HEADER]: 'team-red' },
      body: JSON.stringify({ skill_key: 'skill:human-red' }),
    });
    expectStatus(forbidden, 403, 'human without red grant');
    await expect(forbidden.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });
    expect(await deps.graph.getNode(skillUrn('skill:human-red'))).toBeNull();
  });
});

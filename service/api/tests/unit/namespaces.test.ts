import { Hono, type Context } from 'hono';
import { requestId } from 'hono/request-id';
import { describe, expect, it } from 'vitest';

import type { AuditPublisher } from '../../src/application/ports/audit-publisher.js';
import { buildNamespaceWriteMiddleware } from '../../src/app/middleware/namespace.js';
import type { AppEnv } from '../../src/app/server.js';
import {
  GLOBAL_NAMESPACE,
  NAMESPACE_ADMIN_CLAIM,
  NAMESPACE_HEADER,
  NAMESPACE_WRITERS_CLAIM,
  effectiveNamespace,
  isNamespaceId,
  isPlatformNamespaceAdmin,
  namespaceIdOrDefault,
  normalizeNamespaceIds,
  writerNamespacesFor,
} from '../../src/domain/principal/namespaces.js';
import type { ApiKeyPrincipal, OktaUserPrincipal, Principal } from '../../src/domain/principal/principal.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { agentUrn, skillUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

function human(overrides: Partial<OktaUserPrincipal> = {}): OktaUserPrincipal {
  return {
    type: 'okta_user',
    id: 'user-1',
    scopes: [],
    groups: [],
    claims: {},
    authMethod: 'okta_access_token',
    ...overrides,
  };
}

function apiKey(namespace_id?: string): ApiKeyPrincipal {
  return {
    type: 'api_key',
    id: 'key-1',
    scopes: [],
    groups: [],
    claims: {},
    authMethod: 'api_key',
    ...(namespace_id !== undefined ? { namespace_id } : {}),
  };
}

async function buildMiddlewareApp(input?: {
  principal?: Principal;
  enforcement?: boolean;
  namespaces?: string;
  legacyRoot?: boolean;
}) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_NAMESPACE_ENFORCEMENT: input?.enforcement === false ? 'false' : 'true',
    REGISTRY_NAMESPACES: input?.namespaces ?? 'global, team-red, team-blue',
  });
  const graph = new InMemoryGraphStore();
  await graph.upsertNode({
    urn: skillUrn('skill:existing'),
    entity_type: 'SKILL',
    properties: {
      skill_key: 'skill:existing',
      ...(input?.legacyRoot ? {} : { namespace_id: 'team-red' }),
    },
  });
  await graph.upsertNode({
    urn: agentUrn('agent:existing'),
    entity_type: 'AGENT',
    properties: { agent_key: 'agent:existing', namespace_id: 'team-red' },
  });

  const events: Array<Record<string, unknown>> = [];
  const audit = {
    publishAuthEvent: async (event: Record<string, unknown>) => {
      events.push(event);
    },
  } as unknown as AuditPublisher;

  const app = new Hono<AppEnv>();
  app.use('*', requestId());
  app.use('*', async (c, next) => {
    if (input?.principal) c.set('principal', input.principal);
    await next();
  });
  app.use('*', buildNamespaceWriteMiddleware({ env, graph, audit }));

  const writeHandler = (c: Context<AppEnv>) =>
    c.json({ reached: true, namespace: c.get('namespace'), platformAdmin: c.get('namespacePlatformAdmin') });
  app.get('/probe', writeHandler);
  app.post('/v1/skills', writeHandler);
  app.post('/v1/agents', writeHandler);
  app.post('/v1/compile/skill', writeHandler);
  app.post('/v1/public-keys', writeHandler);
  app.all('/v1/skills/:logicalKey/*', writeHandler);
  app.all('/v1/agents/:logicalKey/*', writeHandler);

  return { app, graph, events, env };
}

async function writeRequest(app: { request: (path: string, init?: RequestInit) => Response | Promise<Response> }, path: string, method = 'POST') {
  return await app.request(path, { method, headers: { 'content-type': 'application/json' }, body: '{}' });
}

describe('namespace utilities and principal grants', () => {
  it('validates, defaults, trims, deduplicates, and sorts namespace ids', () => {
    expect(GLOBAL_NAMESPACE).toBe('global');
    for (const valid of ['global', 'abc', 'team-a', 'team-1', 'a'.repeat(63)]) {
      expect(isNamespaceId(valid), valid).toBe(true);
    }
    for (const invalid of ['', 'ab', 'Global', '1team', 'team_a', 'team.a', 'team/a', ' team-a ', 'a'.repeat(64)]) {
      expect(isNamespaceId(invalid), invalid).toBe(false);
    }
    expect(namespaceIdOrDefault(undefined)).toBe('global');
    expect(namespaceIdOrDefault(null)).toBe('global');
    expect(namespaceIdOrDefault('INVALID')).toBe('global');
    expect(namespaceIdOrDefault('team-red')).toBe('team-red');
    expect(effectiveNamespace({})).toBe('global');
    expect(effectiveNamespace({ namespace_id: 'team-red' })).toBe('team-red');
    expect(effectiveNamespace({ namespace_id: 'bad value' })).toBe('global');
    expect(normalizeNamespaceIds([' team-blue ', 'team-red', 'team-blue', 'global', 'INVALID', ''])).toEqual([
      'global',
      'team-blue',
      'team-red',
    ]);
  });

  it('combines human writer claims and groups without granting implicit global access', () => {
    const principal = human({
      claims: {
        [NAMESPACE_WRITERS_CLAIM]: ['team-blue', 'team-red', 'team-red', 'global', 'INVALID', 42, null],
      },
      groups: [
        'signet:ns:team-green:write',
        'signet:ns:team-red:write',
        'signet:ns:team-blue:admin',
        'signet:ns:INVALID:write',
        'other',
      ],
    });
    expect(writerNamespacesFor(principal)).toEqual(['global', 'team-blue', 'team-green', 'team-red']);
    expect(writerNamespacesFor(human({ claims: { [NAMESPACE_WRITERS_CLAIM]: 'team-red' } }))).toEqual([]);
    expect(writerNamespacesFor(human({ groups: ['signet:platform-admin'] }))).toEqual([]);
  });

  it('keeps API-key grants bound to the immutable key namespace and never treats keys as admins', () => {
    expect(writerNamespacesFor(apiKey('team-red'))).toEqual(['team-red']);
    expect(writerNamespacesFor(apiKey('global'))).toEqual(['global']);
    expect(writerNamespacesFor(apiKey())).toEqual([]);
    const keyWithGrants = apiKey('team-red');
    keyWithGrants.groups = ['signet:ns:team-blue:write', 'signet:platform-admin'];
    keyWithGrants.claims = { [NAMESPACE_WRITERS_CLAIM]: ['team-blue'], [NAMESPACE_ADMIN_CLAIM]: true };
    expect(writerNamespacesFor(keyWithGrants)).toEqual(['team-red']);
    expect(isPlatformNamespaceAdmin(keyWithGrants)).toBe(false);
  });

  it('requires the platform-admin claim or group for human principals', () => {
    expect(isPlatformNamespaceAdmin(human({ claims: { [NAMESPACE_ADMIN_CLAIM]: true } }))).toBe(true);
    expect(isPlatformNamespaceAdmin(human({ groups: ['signet:platform-admin'] }))).toBe(true);
    expect(isPlatformNamespaceAdmin(human({ claims: { [NAMESPACE_ADMIN_CLAIM]: 'true' } }))).toBe(false);
    expect(isPlatformNamespaceAdmin(human({ claims: { [NAMESPACE_ADMIN_CLAIM]: true }, groups: [] }))).toBe(true);
    expect(isPlatformNamespaceAdmin(human())).toBe(false);
  });
});

describe('namespace write middleware', () => {
  const WRITE_PLANE: ReadonlyArray<[method: string, path: string]> = [
    ['POST', '/v1/skills'],
    ['POST', '/v1/agents'],
    ['POST', '/v1/compile/skill'],
    ['POST', '/v1/skills/skill:new/drafts'],
    ['POST', '/v1/agents/agent:new/drafts'],
    ['POST', '/v1/skills/skill:existing/drafts'],
    ['POST', '/v1/skills/skill:existing/versions/1/validate'],
    ['POST', '/v1/skills/skill:existing/versions/1/publish'],
    ['POST', '/v1/skills/skill:existing/versions/1/prepare-publication'],
    ['POST', '/v1/skills/skill:existing/versions/1/review'],
    ['POST', '/v1/skills/skill:existing/versions/1/signatures'],
    ['POST', '/v1/skills/skill:existing/versions/1/provenance/signatures'],
    ['PUT', '/v1/skills/skill:existing/tags'],
    ['POST', '/v1/agents/agent:existing/versions/1/validate'],
    ['POST', '/v1/agents/agent:existing/versions/1/signatures'],
    ['PUT', '/v1/agents/agent:existing/tags'],
  ];

  it.each(WRITE_PLANE)('guards %s %s and derives the key namespace when no header is supplied', async (method, path) => {
    const { app } = await buildMiddlewareApp({ principal: apiKey('team-red') });
    const response = await writeRequest(app, path, method);
    expect(response.status, path).toBe(200);
    await expect(response.json()).resolves.toEqual({ reached: true, namespace: 'team-red', platformAdmin: false });
  });

  it('uses the header for missing roots and rejects a namespace outside the key grant', async () => {
    const { app } = await buildMiddlewareApp({ principal: apiKey('team-red') });
    const allowed = await app.request('/v1/skills/skill:new/drafts', {
      method: 'POST',
      headers: { [NAMESPACE_HEADER]: 'team-red' },
      body: '{}',
    });
    expect(allowed.status).toBe(200);
    await expect(allowed.json()).resolves.toMatchObject({ namespace: 'team-red' });

    const denied = await app.request('/v1/agents/agent:new/drafts', {
      method: 'POST',
      headers: { [NAMESPACE_HEADER]: 'team-blue' },
      body: '{}',
    });
    expect(denied.status).toBe(403);
    await expect(denied.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });
    await expect(app.request('/v1/skills', { method: 'POST', headers: { [NAMESPACE_HEADER]: 'unconfigured' } })).resolves.toMatchObject({ status: 403 });
    await expect(app.request('/v1/skills', { method: 'POST', headers: { [NAMESPACE_HEADER]: 'INVALID' } })).resolves.toMatchObject({ status: 400 });
  });

  it('derives existing-resource writes from the root even when a different namespace header is supplied', async () => {
    const { app, graph } = await buildMiddlewareApp({ principal: apiKey('team-red') });
    for (const [method, path] of WRITE_PLANE.filter(([, path]) => path.includes(':existing'))) {
      const response = await app.request(path, {
        method,
        headers: { 'content-type': 'application/json', [NAMESPACE_HEADER]: 'team-blue' },
        body: '{}',
      });
      expect(response.status, path).toBe(200);
      await expect(response.json()).resolves.toMatchObject({ namespace: 'team-red' });
    }
    expect((await graph.getNode(skillUrn('skill:existing')))?.properties['namespace_id']).toBe('team-red');
  });

  it('denies cross-namespace writes, ignores header spoofing, and audits the denial', async () => {
    const { app, events } = await buildMiddlewareApp({ principal: apiKey('team-blue') });
    const response = await app.request('/v1/skills/skill:existing/versions/1/revoke', {
      method: 'POST',
      headers: { 'content-type': 'application/json', [NAMESPACE_HEADER]: 'team-red' },
      body: '{}',
    });
    expect(response.status).toBe(403);
    await expect(response.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      path: '/v1/skills/skill:existing/versions/1/revoke',
      principal_id: 'key-1',
      policy_effect: 'deny',
      policy_reason: 'NAMESPACE_FORBIDDEN',
      error_code: 'NAMESPACE_FORBIDDEN',
    });
  });

  it('treats legacy roots as global and ignores spoofed headers on those roots', async () => {
    const { app } = await buildMiddlewareApp({ principal: apiKey('global'), legacyRoot: true });
    const response = await app.request('/v1/skills/skill:existing/versions/1/revoke', {
      method: 'POST',
      headers: { [NAMESPACE_HEADER]: 'team-red' },
      body: '{}',
    });
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ namespace: 'global' });
  });

  it('lets platform admins choose configured namespaces but still fails closed for unconfigured ids', async () => {
    const principal = human({ claims: { [NAMESPACE_ADMIN_CLAIM]: true } });
    const { app } = await buildMiddlewareApp({ principal, namespaces: 'team-red,team-blue' });
    const allowed = await app.request('/v1/agents', {
      method: 'POST',
      headers: { [NAMESPACE_HEADER]: 'team-blue' },
      body: '{}',
    });
    expect(allowed.status).toBe(200);
    await expect(allowed.json()).resolves.toEqual({ reached: true, namespace: 'team-blue', platformAdmin: true });

    const unconfigured = await app.request('/v1/skills', {
      method: 'POST',
      headers: { [NAMESPACE_HEADER]: 'team-green' },
      body: '{}',
    });
    expect(unconfigured.status).toBe(403);
    await expect(unconfigured.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });
  });

  it('requires authentication for writes while leaving anonymous public reads alone', async () => {
    const { app, events } = await buildMiddlewareApp();
    const denied = await writeRequest(app, '/v1/skills');
    expect(denied.status).toBe(401);
    await expect(denied.json()).resolves.toMatchObject({ error: { code: 'AUTH_UNAUTHENTICATED' } });
    expect(events).toEqual([]);

    const read = await app.request('/v1/skills/skill:existing/versions/1', {
      headers: { [NAMESPACE_HEADER]: 'team-blue' },
    });
    expect(read.status).toBe(200);
  });

  it('sanitizes backend failures instead of reporting them as namespace validation errors', async () => {
    const { app, graph, events } = await buildMiddlewareApp({ principal: apiKey('team-red') });
    graph.getNode = async () => { throw new Error('sensitive backend detail'); };
    const response = await writeRequest(app, '/v1/skills/skill:existing/versions/1/revoke');
    expect(response.status).toBe(500);
    const body = await response.json();
    expect(JSON.stringify(body)).not.toContain('sensitive backend detail');
    expect(body).toMatchObject({ error: { code: 'INTERNAL_ERROR' } });
    expect(events[0]).toMatchObject({ policy_reason: 'INTERNAL_ERROR' });
  });

  it('preserves write behavior when enforcement is disabled', async () => {
    const { app } = await buildMiddlewareApp({ principal: apiKey('team-red'), enforcement: false });
    const response = await app.request('/v1/skills', {
      method: 'POST',
      headers: { [NAMESPACE_HEADER]: 'INVALID' },
      body: '{}',
    });
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({ reached: true });
  });
});

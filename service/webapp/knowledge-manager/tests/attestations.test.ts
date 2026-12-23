import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type AttestationRecord,
  type RegistryApiClient,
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

const digestA = 'a'.repeat(64);
const digestB = 'b'.repeat(64);
const digestC = 'c'.repeat(64);

const validAttestation: AttestationRecord = {
  artifact_urn: `urn:sg:artifact:sha256:${digestB}`,
  sha256: digestB,
  signer: 'ci-runner',
  key_ref: 'kms://trust/ci',
  algorithm: 'ed25519',
  predicate_type: 'https://slsa.dev/provenance/v1',
  signature_valid: true,
  subject_bound: true,
  subject_digests: [digestA, digestC],
  attached_at: '2026-06-01T00:00:00.000Z',
};

const invalidAttestation: AttestationRecord = {
  artifact_urn: 'urn:sg:artifact:sha256:legacy',
  sha256: digestC,
  signer: 'sbom-bot',
  key_ref: 'kms://trust/sbom',
  algorithm: 'p256',
  predicate_type: 'https://cyclonedx.org/bom',
  signature_valid: false,
  subject_bound: false,
  subject_digests: [digestA],
  attached_at: '2026-06-02T00:00:00.000Z',
};

function makeAttestationsApp(
  options: {
    listSkills?: (
      skillKey: string,
      version: number,
    ) => Promise<{ attestations: AttestationRecord[] }>;
    listAgents?: (
      agentKey: string,
      version: number,
    ) => Promise<{ attestations: AttestationRecord[] }>;
  } = {},
) {
  const calls = {
    skills: [] as Array<{ skillKey: string; version: number }>,
    agents: [] as Array<{ agentKey: string; version: number }>,
  };
  const registryApi = {
    listSkillAttestations: async (skillKey: string, version: number) => {
      calls.skills.push({ skillKey, version });
      if (options.listSkills) return await options.listSkills(skillKey, version);
      return { attestations: [validAttestation, invalidAttestation] };
    },
    listAgentAttestations: async (agentKey: string, version: number) => {
      calls.agents.push({ agentKey, version });
      if (options.listAgents) return await options.listAgents(agentKey, version);
      return { attestations: [validAttestation] };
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

describe('HttpRegistryApiClient attestation reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs skill and agent attestations with encoded keys and CF headers', async () => {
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
        return new Response(JSON.stringify({ attestations: [validAttestation] }), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listSkillAttestations('skill/demo:1', 2)).resolves.toEqual({
      attestations: [validAttestation],
    });
    await expect(client.listAgentAttestations('agent:demo', 3)).resolves.toEqual({
      attestations: [validAttestation],
    });
    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/skills/skill%2Fdemo%3A1/versions/2/attestations`,
      `${apiOrigin}/v1/agents/agent%3Ademo/versions/3/attestations`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing version errors to RegistryApiError for skills and agents', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async (input: URL | string) => {
        const isSkill = String(input).includes('/v1/skills/');
        return new Response(
          JSON.stringify({
            error: isSkill
              ? { code: 'SKILL_VERSION_NOT_FOUND', message: 'Skill version not found.' }
              : { code: 'AGENT_VERSION_NOT_FOUND', message: 'Agent version not found.' },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        );
      }) as unknown as typeof fetch,
    });

    const skillPromise = client.listSkillAttestations('missing', 1);
    await expect(skillPromise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(skillPromise).rejects.toMatchObject({
      status: 404,
      code: 'SKILL_VERSION_NOT_FOUND',
      message: 'Skill version not found.',
    });

    const agentPromise = client.listAgentAttestations('missing', 1);
    await expect(agentPromise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(agentPromise).rejects.toMatchObject({
      status: 404,
      code: 'AGENT_VERSION_NOT_FOUND',
      message: 'Agent version not found.',
    });
  });
});

describe('GET /attestations', () => {
  it('renders a GET-only lookup form with guidance and no API calls when no target is provided', async () => {
    const { app, calls } = makeAttestationsApp();

    const res = await app.request('/attestations');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ skills: [], agents: [] });
    expect(html).toContain(
      '<a class="nav-link" href="/attestations" aria-current="page">Attestations</a>',
    );
    expect(html).toContain('<form method="get" action="/attestations">');
    expect(html).toContain('name="entity_type"');
    expect(html).toContain('<option value="" selected>Select type</option>');
    expect(html).toContain('<option value="skill">skill</option>');
    expect(html).toContain('<option value="agent">agent</option>');
    expect(html).toContain('name="entity_key"');
    expect(html).toContain('type="text" maxlength="200"');
    expect(html).toContain('name="version"');
    expect(html).toContain('type="number" min="1" step="1"');
    expect(html).toContain(
      'Enter an entity type, exact entity key, and version to inspect attached attestations.',
    );
    expect(html).not.toContain('id="attestations-panel"');
    expect(html).not.toContain('id="attestations-table"');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/attestations">']);
    expect(html).not.toContain('action="/v1/attestations"');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Attach<');
    expect(html).not.toContain('>Verify<');

    const post = await app.request('/attestations', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls).toEqual({ skills: [], agents: [] });
  });

  it('renders skill version attestations with predicate, verification badges, subjects, artifact, and timestamp', async () => {
    const { app, calls } = makeAttestationsApp();

    const res = await app.request('/attestations?entity_type=skill&entity_key=skill%3Ademo&version=2');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ skills: [{ skillKey: 'skill:demo', version: 2 }], agents: [] });
    expect(html).toContain('id="attestations-panel"');
    expect(html).toContain(
      'Attestations for skill <code>skill:demo</code> version <code>2</code>',
    );
    expect(html).toContain('2 attestations returned');
    expect(html).toContain(
      'Verification flags were recorded by the registry when each attestation was attached;',
    );
    expect(html).toContain('id="attestations-table"');
    expect(html).toContain('<code>https://slsa.dev/provenance/v1</code>');
    expect(html).toContain('ci-runner');
    expect(html).toContain('<code>kms://trust/ci</code>');
    expect(html).toContain('<code>ed25519</code>');
    expect(html).toContain('<span class="state-badge published">valid</span>');
    expect(html).toContain('<span class="state-badge published">bound</span>');
    expect(html).toContain('<span class="state-badge revoked">invalid</span>');
    expect(html).toContain('<span class="state-badge revoked">unbound</span>');
    expect(html).toContain('aaaaaaaaaaaa…');
    expect(html).toContain('cccccccccccc…');
    expect(html).toContain(`urn:sg:artifact:sha256:${digestB}`);
    expect(html).toContain('bbbbbbbbbbbb…');
    expect(html).toContain('2026-06-01T00:00:00.000Z');
    expect(html).toContain('urn:sg:artifact:sha256:legacy');
    expect(html).toContain('<option value="skill" selected>skill</option>');
    expect(html).toContain('value="skill:demo"');
    expect(html).toContain('value="2"');
    expect(html).not.toContain('Enter an entity type');
  });

  it('renders agent version attestations and subjectless attestations without calling the skill route', async () => {
    const { app, calls } = makeAttestationsApp({
      listAgents: async () => ({
        attestations: [{ ...invalidAttestation, subject_digests: [] }],
      }),
    });

    const res = await app.request(
      '/attestations?entity_type=agent&entity_key=agent%3Ademo&version=3',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ skills: [], agents: [{ agentKey: 'agent:demo', version: 3 }] });
    expect(html).toContain('Attestations for agent <code>agent:demo</code> version <code>3</code>');
    expect(html).toContain('1 attestation returned');
    expect(html).toContain('<code>https://cyclonedx.org/bom</code>');
    expect(html).toContain('<span class="state-badge revoked">invalid</span>');
    expect(html).toContain('<span class="state-badge pending">no subjects</span>');
    expect(html).not.toContain('>unbound</span>');
    expect(html).toContain('<span class="muted">—</span>');
    expect(html).toContain('<option value="agent" selected>agent</option>');
  });

  it('trims inputs, accepts the 200-char entity key boundary, and treats blanks as absent', async () => {
    const { app, calls } = makeAttestationsApp();

    const padded = await app.request(
      `/attestations?entity_type=${encodeURIComponent(' skill ')}&entity_key=${encodeURIComponent(
        ' skill:demo ',
      )}&version=${encodeURIComponent(' 2 ')}`,
    );
    expect(padded.status).toBe(200);
    const paddedHtml = await padded.text();
    expect(calls.skills).toEqual([{ skillKey: 'skill:demo', version: 2 }]);
    expect(paddedHtml).toContain('value="skill:demo"');
    expect(paddedHtml).toContain('value="2"');

    const longKey = 'k'.repeat(200);
    const boundary = await app.request(
      `/attestations?entity_type=agent&entity_key=${longKey}&version=1`,
    );
    expect(boundary.status).toBe(200);
    expect(calls.agents).toEqual([{ agentKey: longKey, version: 1 }]);

    const blank = await app.request(
      '/attestations?entity_type=%20&entity_key=%20&version=%20',
    );
    expect(blank.status).toBe(200);
    expect(await blank.text()).toContain('Enter an entity type');
    expect(calls.skills).toHaveLength(1);
    expect(calls.agents).toHaveLength(1);
  });

  it('rejects invalid types, keys, versions, partial targets, and joined hostile errors locally', async () => {
    const { app, calls } = makeAttestationsApp();

    for (const raw of ['all', 'Skill', 'skill,agent', '<script>x</script>']) {
      const res = await app.request(
        `/attestations?entity_type=${encodeURIComponent(raw)}&entity_key=skill%3Ademo&version=1`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Entity type must be skill or agent.');
      expect(html).not.toContain('<script>x</script>');
      expect(html).not.toContain('id="attestations-panel"');
    }

    const overlongKey = 'k'.repeat(201);
    const overlongRes = await app.request(
      `/attestations?entity_type=skill&entity_key=${overlongKey}&version=1`,
    );
    expect(overlongRes.status).toBe(400);
    const overlongHtml = await overlongRes.text();
    expect(overlongHtml).toContain('Entity key must be at most 200 characters.');
    expect(overlongHtml).toContain(`value="${overlongKey}"`);

    for (const raw of ['-bad', 'bad key', '<script>alert(1)</script>', 'skill:demo@v1', 'skill:demo#bad']) {
      const res = await app.request(
        `/attestations?entity_type=skill&entity_key=${encodeURIComponent(raw)}&version=1`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(
        'Entity key must start with a letter or digit and contain only letters, digits, and :._/- characters.',
      );
      expect(html).toContain(`value="${escapeForTest(raw)}"`);
    }

    for (const raw of ['0', '-1', '1.5', 'abc', '1e2', '99999999999999999999']) {
      const res = await app.request(
        `/attestations?entity_type=skill&entity_key=skill%3Ademo&version=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Version must be a positive integer.');
      expect(html).toContain(`value="${raw}"`);
    }

    for (const query of [
      'entity_type=skill',
      'entity_key=skill%3Ademo',
      'version=2',
      'entity_type=skill&version=2',
      'entity_key=skill%3Ademo&version=2',
    ]) {
      const res = await app.request(`/attestations?${query}`);
      expect(res.status).toBe(400);
      expect(await res.text()).toContain(
        'Provide entity_type, entity_key, and version together.',
      );
    }

    const hostileKey = '<script>alert(2)</script>';
    const hostileVersion = '<script>alert(3)</script>';
    const joined = await app.request(
      `/attestations?entity_type=skill&entity_key=${encodeURIComponent(
        hostileKey,
      )}&version=${encodeURIComponent(hostileVersion)}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain(
      'Entity key must start with a letter or digit and contain only letters, digits, and :._/- characters.',
    );
    expect(joinedHtml).toContain('Version must be a positive integer.');
    expect(joinedHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(3)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls).toEqual({ skills: [], agents: [] });
  });

  it('renders an empty attestations state', async () => {
    const { app } = makeAttestationsApp({
      listSkills: async () => ({ attestations: [] }),
    });

    const res = await app.request('/attestations?entity_type=skill&entity_key=skill%3Ademo&version=1');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('0 attestations returned');
    expect(html).toContain('No attestations attached to this version.');
    expect(html).not.toContain('id="attestations-table"');
  });

  it('maps missing skill/agent versions and service failures with retained input', async () => {
    const missingSkill = makeAttestationsApp({
      listSkills: async () => {
        throw new RegistryApiError('Skill version not found.', 404, 'SKILL_VERSION_NOT_FOUND');
      },
    });
    const skillRes = await missingSkill.app.request(
      '/attestations?entity_type=skill&entity_key=missing&version=9',
    );
    expect(skillRes.status).toBe(404);
    const skillHtml = await skillRes.text();
    expect(skillHtml).toContain('Skill version not found.');
    expect(skillHtml).not.toContain('id="attestations-panel"');
    expect(skillHtml).toContain('value="missing"');
    expect(skillHtml).toContain('value="9"');
    expect(missingSkill.calls.skills).toEqual([{ skillKey: 'missing', version: 9 }]);

    const missingAgent = makeAttestationsApp({
      listAgents: async () => {
        throw new RegistryApiError('Agent version not found.', 404, 'AGENT_VERSION_NOT_FOUND');
      },
    });
    const agentRes = await missingAgent.app.request(
      '/attestations?entity_type=agent&entity_key=missing&version=4',
    );
    expect(agentRes.status).toBe(404);
    const agentHtml = await agentRes.text();
    expect(agentHtml).toContain('Agent version not found.');
    expect(agentHtml).not.toContain('id="attestations-panel"');
    expect(missingAgent.calls.agents).toEqual([{ agentKey: 'missing', version: 4 }]);

    const unavailable = makeAttestationsApp({
      listSkills: async () => {
        throw new RegistryApiError(
          'Attestation store unavailable.',
          503,
          'ATTESTATION_STORE_UNAVAILABLE',
        );
      },
    });
    const unavailableRes = await unavailable.app.request(
      '/attestations?entity_type=skill&entity_key=skill%3Ademo&version=1',
    );
    expect(unavailableRes.status).toBe(503);
    const unavailableHtml = await unavailableRes.text();
    expect(unavailableHtml).toContain('Attestation store unavailable.');
    expect(unavailableHtml).not.toContain('id="attestations-panel"');
  });

  it('escapes hostile attestation fields and data-copy attributes', async () => {
    const hostileAttestation: AttestationRecord = {
      artifact_urn: '<script>alert(5)</script>',
      sha256: '<script>alert(6)</script>',
      signer: '<script>alert(2)</script>',
      key_ref: '<script>alert(3)</script>',
      algorithm: '<script>alert(4)</script>',
      predicate_type: '<script>alert(1)</script>',
      signature_valid: true,
      subject_bound: true,
      subject_digests: ['<script>alert(7)</script>'],
      attached_at: '<script>alert(8)</script>',
    };
    const { app } = makeAttestationsApp({
      listSkills: async () => ({ attestations: [hostileAttestation] }),
    });

    const res = await app.request('/attestations?entity_type=skill&entity_key=skill%3Ademo&version=1');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 8; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(5)&lt;/script&gt;"');
    expect(html).toContain('data-copy="&lt;script&gt;alert(7)&lt;/script&gt;"');
  });
});

function escapeForTest(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

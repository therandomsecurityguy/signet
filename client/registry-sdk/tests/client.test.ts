import { describe, expect, it } from 'vitest';

import { RegistryClient } from '../src/index.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function mockFetch(routes: Record<string, { body: unknown; status?: number }>) {
  return async (input: Request | string) => {
    const url = typeof input === 'string' ? input : input.url;
    const route = routes[url];
    if (!route) {
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'no mock route' } }, 404);
    }
    return jsonResponse(route.body, route.status ?? 200);
  };
}

describe('RegistryClient', () => {
  it('sends the bearer token and parses a list-skills response', async () => {
    let seenAuth: string | null = null;
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      seenAuth = req.headers.get('authorization');
      return jsonResponse({ skills: [{ skill_urn: 'urn:sg:skill:demo', skill_key: 'skill:demo' }] });
    };

    const client = new RegistryClient({ baseUrl: 'http://registry.test', apiToken: 'tok-123', fetch: fetchFn });
    const result = await client.listSkills();
    expect(seenAuth).toBe('Bearer tok-123');
    expect(result.skills).toHaveLength(1);
    expect(result.skills[0].skill_key).toBe('skill:demo');
  });

  it('forwards public namespace filters and returns namespace metadata unchanged', async () => {
    const seen: URL[] = [];
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      const url = new URL(req.url);
      seen.push(url);
      if (url.pathname === '/v1/search') return jsonResponse({ query: 'probe', mode: 'keyword', skills: [], agents: [] });
      if (url.pathname === '/v1/agents') {
        return jsonResponse({ agents: [{ agent_urn: 'urn:sg:agent:probe', agent_key: 'agent:probe', namespace_id: 'platform' }] });
      }
      return jsonResponse({ skills: [{ skill_urn: 'urn:sg:skill:probe', skill_key: 'skill:probe', namespace_id: 'platform' }] });
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    const skills = await client.listSkills({ namespace_id: 'platform', limit: 1, sort: 'default', tag: 'reviewed' });
    const agents = await client.listAgents({ namespace_id: 'platform', limit: 1 });
    await client.search({ query: 'probe', namespace_id: 'platform', limit: 1 });

    expect(skills.skills[0]?.namespace_id).toBe('platform');
    expect(agents.agents[0]?.namespace_id).toBe('platform');
    expect(seen.map((url) => url.searchParams.get('namespace_id'))).toEqual(['platform', 'platform', 'platform']);
    expect(seen[0]?.searchParams.get('limit')).toBe('1');
    expect(seen[0]?.searchParams.get('sort')).toBe('default');
    expect(seen[0]?.searchParams.get('tag')).toBe('reviewed');
  });

  it('sends configured extra headers (Cloudflare Access service token)', async () => {
    let seen: Headers | undefined;
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      seen = req.headers;
      return jsonResponse({ skills: [] });
    };

    const client = new RegistryClient({
      baseUrl: 'https://signet-api.example.com',
      apiToken: 'agk_x',
      headers: {
        'CF-Access-Client-Id': 'cf-id',
        'CF-Access-Client-Secret': 'cf-secret',
      },
      fetch: fetchFn,
    });
    await client.listSkills();
    expect(seen?.get('cf-access-client-id')).toBe('cf-id');
    expect(seen?.get('cf-access-client-secret')).toBe('cf-secret');
    expect(seen?.get('authorization')).toBe('Bearer agk_x');
  });

  it('interpolates path params for getSkill', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/skills/skill%3Ademo': {
        body: { skill: { urn: 'urn:sg:skill:demo', properties: {} } },
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const result = await client.getSkill('skill:demo');
    expect(result.skill.urn).toBe('urn:sg:skill:demo');
  });

  it('throws RegistryClientError on an error response', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/skills/skill%3Amissing': {
        body: { error: { code: 'SKILL_NOT_FOUND', message: 'Skill not found.' } },
        status: 404,
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getSkill('skill:missing')).rejects.toMatchObject({
      name: 'RegistryClientError',
      status: 404,
      code: 'SKILL_NOT_FOUND',
    });
  });

  it('exposes typed read methods for agents and transparency', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/agents': { body: { agents: [] } },
      'http://registry.test/v1/transparency-logs': { body: { logs: [] } },
      'http://registry.test/v1/public-keys': { body: { keys: [] } },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.listAgents()).resolves.toEqual({ agents: [] });
    await expect(client.listTransparencyLogs()).resolves.toEqual({ logs: [] });
    await expect(client.listPublicKeys()).resolves.toEqual({ keys: [] });
  });

  it('runs semantic search and preserves ontology-expansion evidence', async () => {
    const inbox = {
      query: 'dataprocessing',
      mode: 'semantic',
      skills: [
        {
          skill_urn: 'urn:sg:skill:skill:pii',
          skill_key: 'skill:pii',
          match: {
            mode: 'semantic',
            score: 3,
            base_score: 0,
            expansion_score: 3,
            matched_claims: [],
            matched_terms: [],
            phrase_match: false,
            ontology_expansion: { applied: true, matches: [], truncated: false },
          },
        },
      ],
      agents: [],
    };
    let seenUrl = '';
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse(inbox);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const out = await client.search({ query: 'data-processing', type: 'skill', mode: 'semantic' });
    expect(out.skills[0]?.match.ontology_expansion?.applied).toBe(true);
    expect(out.skills[0]?.match.expansion_score).toBe(3);
    expect(seenUrl).toContain('/v1/search?');
    expect(seenUrl).toContain('query=data-processing');
    expect(seenUrl).toContain('mode=semantic');
  });

  it('reads advisory usage feedback without actor identities', async () => {
    const feedback = {
      publication_urn: 'urn:sg:skill-version:skill:pii@v1',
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
      environments: [],
      recertification: { posture: 'review_recommended', reasons: ['multiple_independent_failure_reports'] },
    };
    let seenUrl = '';
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse(feedback);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getUsageFeedback({ publication_urn: feedback.publication_urn })).resolves.toMatchObject(feedback);
    expect(seenUrl).toContain('/v1/usage-feedback?');
    expect(seenUrl).toContain('publication_urn=urn%3Asg%3Askill-version%3Askill%3Apii%40v1');
  });

  it('reads the attention inbox with query filters', async () => {
    let seenUrl = '';
    const inbox = {
      evaluated_at: '2026-12-15T00:00:00.000Z',
      items: [],
      categories: [],
      totals: { critical: 0, warning: 0, info: 0, total: 0, unavailable_categories: 0 },
    };
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse(inbox);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getAttention({ category: 'trust_roots', severity: 'critical' })).resolves.toEqual(inbox);
    expect(seenUrl).toContain('/v1/attention?');
    expect(seenUrl).toContain('category=trust_roots');
    expect(seenUrl).toContain('severity=critical');
  });

  it('exposes typed gate-hints methods for skills and agents', async () => {
    const hints = {
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      policy_version: 'policy/demo/v1',
      gates: [
        {
          gate: 'require_human_review',
          operation: 'publish',
          applicable: true,
          satisfied: false,
          reason: 'review_status is unset',
        },
      ],
      would_publish: false,
      would_certify: true,
    };
    const fetchFn = mockFetch({
      'http://registry.test/v1/skills/skill%3Ademo/versions/1/gate-hints': { body: hints },
      'http://registry.test/v1/agents/agent%3Ademo/versions/2/gate-hints': {
        body: { ...hints, publication_urn: 'urn:sg:agent-version:agent:demo@v2' },
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const skillHints = await client.getSkillGateHints('skill:demo', 1);
    expect(skillHints.would_publish).toBe(false);
    expect(skillHints.gates[0]?.gate).toBe('require_human_review');
    const agentHints = await client.getAgentGateHints('agent:demo', 2);
    expect(agentHints.publication_urn).toBe('urn:sg:agent-version:agent:demo@v2');
  });

  it('exposes typed activity methods for tasks', async () => {
    const task = {
      urn: 'urn:sg:task:demo-1',
      operation: 'publish',
      status: 'completed',
      author: 'pablo',
      agents: [],
      used: [],
    };
    const fetchFn = mockFetch({
      'http://registry.test/v1/tasks': { body: { tasks: [task], total: 1 } },
      'http://registry.test/v1/tasks/urn%3Asg%3Atask%3Ademo-1': { body: task },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const listed = await client.listTasks();
    expect(listed.total).toBe(1);
    expect(listed.tasks[0]?.operation).toBe('publish');
    const detail = await client.getTask('urn:sg:task:demo-1');
    expect(detail.urn).toBe('urn:sg:task:demo-1');
  });

  it('exposes typed ontology governance reads with exact paths, query params, and headers', async () => {
    const requests: Request[] = [];
    const bodies: string[] = [];
    const results: unknown[] = [];
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      requests.push(req);
      bodies.push(await req.clone().text());
      return jsonResponse({ marker: 'ontology' });
    };
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      headers: {
        'CF-Access-Client-Id': 'cf-id',
        'CF-Access-Client-Secret': 'cf-secret',
      },
      fetch: fetchFn,
    });
    const sha = 'a'.repeat(64);
    const publicationUrn = 'urn:sg:skill-version:skill:demo@v1';
    const reportUrn = `urn:sg:artifact:sha256:${sha}`;

    results.push(await client.getOntologyCurrent());
    results.push(await client.getOntologyDrift('skill:area/v1'));
    results.push(await client.getOntologyDrift('skill:area/v1', { target_ontology_version: 'skill:area/v2' }));
    results.push(await client.getOntologyImpact());
    results.push(
      await client.getOntologyImpact({
        lifecycle: 'deprecated',
        entity_type: 'agent',
        base_ontology_version: 'skill:area/v1',
        limit: 25,
        offset: 50,
      }),
    );
    results.push(
      await client.getPublishedOntologyImpact({
        publication_urn: publicationUrn,
        validation_report_artifact_urn: reportUrn,
      }),
    );
    results.push(
      await client.getPublishedOntologyImpact({
        publication_urn: publicationUrn,
        validation_report_artifact_urn: reportUrn,
        target_ontology_version: 'skill:area/v2',
      }),
    );

    const encodedPublication = 'urn%3Asg%3Askill-version%3Askill%3Ademo%40v1';
    const encodedReport = `urn%3Asg%3Aartifact%3Asha256%3A${sha}`;
    expect(requests.map((req) => req.url)).toEqual([
      'http://registry.test/v1/ontology-current',
      'http://registry.test/v1/ontology-drift/skill%3Aarea%2Fv1',
      'http://registry.test/v1/ontology-drift/skill%3Aarea%2Fv1?target_ontology_version=skill%3Aarea%2Fv2',
      'http://registry.test/v1/recertification/ontology-impact?ontology_kind=skill_area',
      'http://registry.test/v1/recertification/ontology-impact?ontology_kind=skill_area&lifecycle=deprecated&entity_type=agent&base_ontology_version=skill%3Aarea%2Fv1&limit=25&offset=50',
      `http://registry.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=${encodedPublication}&validation_report_artifact_urn=${encodedReport}`,
      `http://registry.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=${encodedPublication}&validation_report_artifact_urn=${encodedReport}&target_ontology_version=skill%3Aarea%2Fv2`,
    ]);
    for (const req of requests) {
      expect(req.method).toBe('GET');
      expect(req.headers.get('authorization')).toBeNull();
      expect(req.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(req.headers.get('cf-access-client-secret')).toBe('cf-secret');
    }
    expect(bodies).toEqual(Array(requests.length).fill(''));
    expect(results).toEqual(Array(requests.length).fill({ marker: 'ontology' }));
  });

  it('maps ontology governance error responses to RegistryClientError', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/ontology-current': {
        body: {
          error: {
            code: 'ONTOLOGY_CURRENT_CONFLICT',
            message: 'Current ontology declaration conflicted.',
          },
        },
        status: 409,
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getOntologyCurrent()).rejects.toMatchObject({
      name: 'RegistryClientError',
      status: 409,
      code: 'ONTOLOGY_CURRENT_CONFLICT',
      message: 'Current ontology declaration conflicted.',
    });
  });
});
